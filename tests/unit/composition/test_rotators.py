"""The tests of the original handlers, ported to the composition roots, plus their environment configuration."""

import json
import re
from typing import ClassVar

import pytest

from secrets_rotation.composition import cloudflare_token, iam_access_key, postgres_alternating_users, random_value
from secrets_rotation.domain.errors import (
    ConfigurationError,
    CredentialTestError,
    RotationDisabledError,
    UnknownVersionError,
)
from tests.fakes import PENDING, PREVIOUS
from tests.unit.composition.helpers import event, rotate


def ok(result):
    return 200, {"success": True, "result": result}


DETAILS = {
    "name": "deploy (rotated 2026-01-01 00:00)",
    "policies": [
        {
            "id": "p",
            "effect": "allow",
            "resources": {"com.cloudflare.api.account.a": "*"},
            "permission_groups": [{"id": "g", "name": "Workers"}],
        }
    ],
}


class TestHandle:
    def test_refuses_disabled_rotation_and_unknown_versions(self, world, monkeypatch):
        monkeypatch.setenv("ROTATE_KEYS", "key")
        world.secrets.add("app", {"key": "old"})
        world.secrets.rotation = False
        with pytest.raises(RotationDisabledError):
            random_value.lambda_handler(event("app", "createSecret", "v1"), None)
        world.secrets.rotation = True
        with pytest.raises(UnknownVersionError):
            random_value.lambda_handler(event("app", "createSecret", "nope"), None)

    def test_create_is_idempotent(self, world, monkeypatch):
        monkeypatch.setenv("ROTATE_KEYS", "key")
        world.secrets.add("app", {"key": "old"})
        world.secrets.start("app", "v2")
        random_value.lambda_handler(event("app", "createSecret"), None)
        first = world.secrets.store["app"]["v2"]["value"]
        random_value.lambda_handler(event("app", "createSecret"), None)
        assert world.secrets.store["app"]["v2"]["value"] == first
        assert world.secrets.counter == 1


class TestRandomValue:
    def test_rotates_only_listed_keys(self, world, monkeypatch):
        monkeypatch.setenv("ROTATE_KEYS", " key , ,other")
        world.secrets.add("app", {"key": "old", "other": "old", "keep": "same"})
        assert rotate(random_value.lambda_handler, world.secrets, "app") == [None] * 4
        current = world.secrets.current("app")
        assert current["key"] == "generated-1-48"
        assert current["other"] == "generated-2-48"
        assert current["keep"] == "same"
        assert PREVIOUS in world.secrets.store["app"]["v1"]["stages"]

    def test_reads_length_and_punctuation(self, world, monkeypatch):
        monkeypatch.setenv("ROTATE_KEYS", "key")
        monkeypatch.setenv("VALUE_LENGTH", "64")
        monkeypatch.setenv("EXCLUDE_PUNCTUATION", "False")
        calls = []
        original = world.secrets.get_random_password

        def spy(PasswordLength, ExcludePunctuation):
            calls.append((PasswordLength, ExcludePunctuation))
            return original(PasswordLength=PasswordLength, ExcludePunctuation=ExcludePunctuation)

        world.secrets.get_random_password = spy
        world.secrets.add("app", {"key": "old"})
        rotate(random_value.lambda_handler, world.secrets, "app", steps=("createSecret",))
        assert calls == [(64, False)]

    def test_empty_rotate_keys_fails_every_step(self, world, monkeypatch):
        monkeypatch.delenv("ROTATE_KEYS", raising=False)
        world.secrets.add("app", {"key": "old"})
        with pytest.raises(ConfigurationError, match="ROTATE_KEYS is empty"):
            random_value.lambda_handler(event("app", "createSecret"), None)

    def test_invalid_value_length_fails(self, world, monkeypatch):
        monkeypatch.setenv("ROTATE_KEYS", "key")
        monkeypatch.setenv("VALUE_LENGTH", "long")
        with pytest.raises(ValueError, match="invalid literal"):
            random_value.lambda_handler(event("app", "createSecret"), None)


class TestIamAccessKey:
    def test_keeps_current_and_previous_key(self, world):
        world.secrets.add("smtp", {"user": "mailer", "access_key_id": "AKIAOLD", "secret_access_key": "x"})
        world.iam.keys = ["AKIAOLD", "AKIASTALE"]
        rotate(iam_access_key.lambda_handler, world.secrets, "smtp")
        assert world.secrets.current("smtp")["access_key_id"] == "AKIANEW1"
        assert sorted(world.iam.keys) == ["AKIANEW1", "AKIAOLD"]
        assert world.sts_credentials == [("AKIANEW1", "secret-1")]

    def test_fails_when_the_key_never_authenticates(self, world):
        world.secrets.add("smtp", {"user": "mailer", "access_key_id": "AKIAOLD", "secret_access_key": "x"})
        world.iam.keys = ["AKIAOLD"]
        world.sts.error = RuntimeError("InvalidClientTokenId")
        with pytest.raises(CredentialTestError):
            rotate(iam_access_key.lambda_handler, world.secrets, "smtp")
        assert world.secrets.current("smtp")["access_key_id"] == "AKIAOLD"
        assert world.secrets.store["smtp"]["v2"]["stages"] == [PENDING]


class TestCloudflareToken:
    def test_creates_a_new_token_and_deletes_the_one_from_two_rotations_ago(self, world, monkeypatch):
        monkeypatch.setenv("MINTER_SECRET_ID", "minter")
        world.secrets.add("deploy", {"account_id": "a", "token_id": "t1", "token": "old", "previous_token_id": "t0"})
        world.secrets.add("minter", {"token": "minter-token"})
        world.opener.routes = {
            ("GET", "/accounts/a/tokens/t1"): ok(DETAILS),
            ("POST", "/accounts/a/tokens"): ok({"id": "new1", "value": "value1"}),
            ("GET", "/accounts/a/tokens/verify"): ok({"status": "active"}),
            ("DELETE", "/accounts/a/tokens/t0"): ok({"id": "t0"}),
        }
        rotate(cloudflare_token.lambda_handler, world.secrets, "deploy")
        current = world.secrets.current("deploy")
        assert (current["token_id"], current["token"], current["previous_token_id"]) == ("new1", "value1", "t1")
        requests = [(request.get_method(), request) for request, _ in world.opener.requests]
        post = next(request for method, request in requests if method == "POST")
        assert post.get_header("Authorization") == "Bearer minter-token"
        body = json.loads(post.data)
        assert body["policies"][0]["permission_groups"] == [{"id": "g"}]
        assert re.fullmatch(r"deploy \(rotated \d{4}-\d{2}-\d{2} \d{2}:\d{2}\)", body["name"])
        delete = next(request for method, request in requests if method == "DELETE")
        assert delete.get_header("Authorization") == "Bearer minter-token"
        verify = next(request for _, request in requests if request.full_url.endswith("/verify"))
        assert verify.get_header("Authorization") == "Bearer value1"

    def test_a_token_already_deleted_does_not_fail_the_rotation(self, world, monkeypatch):
        monkeypatch.setenv("MINTER_SECRET_ID", "minter")
        world.secrets.add("deploy", {"token_id": "t1", "token": "old", "previous_token_id": "t0"})
        world.secrets.add("minter", {"token": "minter-token"})
        world.opener.routes = {
            ("GET", "/user/tokens/t1"): ok(DETAILS),
            ("POST", "/user/tokens"): ok({"id": "new1", "value": "value1"}),
            ("GET", "/user/tokens/verify"): ok({"status": "active"}),
            ("DELETE", "/user/tokens/t0"): (404, {"success": False, "errors": [{"message": "not found"}]}),
        }
        rotate(cloudflare_token.lambda_handler, world.secrets, "deploy")
        assert world.secrets.current("deploy")["token_id"] == "new1"

    def test_roll_mode_rolls_in_place(self, world, monkeypatch):
        monkeypatch.delenv("MINTER_SECRET_ID", raising=False)
        world.secrets.add("minter", {"account_id": "a", "token_id": "m", "token": "old", "mode": "roll"})
        world.opener.routes = {
            ("PUT", "/accounts/a/tokens/m/value"): ok("rolled"),
            ("GET", "/accounts/a/tokens/verify"): ok({"status": "active"}),
        }
        rotate(cloudflare_token.lambda_handler, world.secrets, "minter")
        assert world.secrets.current("minter")["token"] == "rolled"
        first = world.opener.requests[0][0]
        assert (first.get_method(), first.get_header("Authorization")) == ("PUT", "Bearer old")


class TestPostgresAlternatingUsers:
    APP: ClassVar[dict] = {"engine": "postgres", "host": "proxy.example.internal", "port": 5432, "dbname": "app"}

    @pytest.fixture
    def db(self, world, monkeypatch):
        monkeypatch.setenv("ADMIN_SECRET_ID", "rotator")
        monkeypatch.setenv("USER_SECRET_ID_FORMAT", "{secret_id}/proxy-{suffix}")
        world.secrets.add("rotator", {"host": "rds.example.internal", "username": "rotator", "password": "admin"})
        world.postgres.add_role("rotator", "admin")
        world.postgres.add_role("app_a")
        world.postgres.add_role("app_b")
        return world

    def test_bootstraps_from_a_seed_and_alternates(self, db):
        db.secrets.add("db", {**self.APP, "username": "app_b"})
        rotate(postgres_alternating_users.lambda_handler, db.secrets, "db", token="v2")
        first = db.secrets.current("db")
        assert (first["username"], first["password"]) == ("app_a", "generated-1-40")
        assert db.secrets.current("db/proxy-a") == {"username": "app_a", "password": "generated-1-40"}

        rotate(postgres_alternating_users.lambda_handler, db.secrets, "db", token="v3")
        second = db.secrets.current("db")
        assert (second["username"], second["password"]) == ("app_b", "generated-2-40")
        assert db.secrets.current("db/proxy-b")["password"] == "generated-2-40"
        assert db.secrets.current("db/proxy-a")["password"] == "generated-1-40"
        assert db.postgres.roles["app_a"].verifier.startswith("SCRAM-SHA-256$4096:")
        assert db.tls[0][:2] == ("verify-full", "")

    def test_reads_tls_and_suffix_configuration(self, db, monkeypatch):
        monkeypatch.setenv("SSL_MODE", "require")
        monkeypatch.setenv("SSL_ROOT_CERT", "")
        monkeypatch.setenv("USER_SUFFIXES", " _blue , _green ")
        monkeypatch.delenv("USER_SECRET_ID_FORMAT")
        db.postgres.add_role("app_green")
        db.secrets.add("db", {**self.APP, "username": "app_blue"})
        rotate(postgres_alternating_users.lambda_handler, db.secrets, "db")
        assert db.secrets.current("db")["username"] == "app_green"
        assert db.tls[0][:2] == ("require", "")
        assert sorted(db.secrets.store) == ["db", "rotator"]

    def test_failed_login_keeps_awscurrent(self, db, monkeypatch):
        monkeypatch.setenv("TEST_TIMEOUT_SECONDS", "0")
        db.secrets.add("db", {**self.APP, "username": "app_a", "password": "current"})
        rotate(postgres_alternating_users.lambda_handler, db.secrets, "db", steps=("createSecret", "setSecret"))
        db.postgres.fail_logins = 5
        with pytest.raises(CredentialTestError):
            postgres_alternating_users.lambda_handler(event("db", "testSecret"), None)
        assert db.secrets.current("db")["username"] == "app_a"
        assert db.secrets.store["db"]["v2"]["stages"] == [PENDING]

    @pytest.mark.parametrize(
        ("env", "match"),
        [
            ({"ADMIN_SECRET_ID": ""}, "ADMIN_SECRET_ID is empty"),
            ({"TEST_TIMEOUT_SECONDS": "soon"}, "TEST_TIMEOUT_SECONDS is not a number"),
            ({"SSL_MODE": "disable"}, "SSL mode 'disable'"),
        ],
    )
    def test_configuration_errors_fail_every_step(self, db, monkeypatch, env, match):
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        db.secrets.add("db", {**self.APP, "username": "app_a"})
        with pytest.raises(ConfigurationError, match=match):
            postgres_alternating_users.lambda_handler(event("db", "createSecret"), None)


def test_sts_client_uses_the_new_key(monkeypatch):
    seen = []
    monkeypatch.setattr(iam_access_key.boto3, "client", lambda service, **kwargs: seen.append((service, kwargs)))
    iam_access_key.sts_client("AKIANEW", "secret")
    assert seen == [("sts", {"aws_access_key_id": "AKIANEW", "aws_secret_access_key": "secret"})]
