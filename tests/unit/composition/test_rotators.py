"""The tests of the original handlers, ported to the composition roots, plus their environment configuration."""

import json
import re

import pytest

from secrets_rotation.composition import cloudflare_token, iam_access_key, random_value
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


def test_sts_client_uses_the_new_key(monkeypatch):
    seen = []
    monkeypatch.setattr(iam_access_key.boto3, "client", lambda service, **kwargs: seen.append((service, kwargs)))
    iam_access_key.sts_client("AKIANEW", "secret")
    assert seen == [("sts", {"aws_access_key_id": "AKIANEW", "aws_secret_access_key": "secret"})]
