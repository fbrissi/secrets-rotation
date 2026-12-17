"""No secret value ever reaches a log record, an exception, or a handler return value.

Every rotator runs every step with sentinel secret values, on the success path and on a failure path of that step.
"""

import json
import logging
import traceback

import pytest

from secrets_rotation.composition import cloudflare_token, iam_access_key, postgres_alternating_users, random_value
from secrets_rotation.domain.errors import RotationError
from tests.fakes import STEPS, client_error
from tests.unit.composition.helpers import event

SENTINEL = "sentinel-7f3a9c1e"


def ok(result):
    return 200, {"success": True, "result": result}


def setup_random_value(world, monkeypatch):
    monkeypatch.setenv("ROTATE_KEYS", "key")
    world.secrets.password = SENTINEL
    world.secrets.add("app", {"key": f"{SENTINEL}-old", "keep": SENTINEL})
    return random_value.lambda_handler, "app"


def setup_iam_access_key(world, monkeypatch):
    world.iam.secret = SENTINEL
    world.iam.keys = ["AKIAOLD"]
    world.secrets.add("smtp", {"user": "mailer", "access_key_id": "AKIAOLD", "secret_access_key": SENTINEL})
    return iam_access_key.lambda_handler, "smtp"


def setup_cloudflare_token(world, monkeypatch):
    monkeypatch.setenv("MINTER_SECRET_ID", "minter")
    world.secrets.add("deploy", {"token_id": "t1", "token": SENTINEL, "previous_token_id": "t0"})
    world.secrets.add("minter", {"token": f"{SENTINEL}-minter"})
    world.opener.routes = {
        ("GET", "/user/tokens/t1"): ok({"name": "deploy", "policies": [], "value": SENTINEL}),
        ("POST", "/user/tokens"): ok({"id": "t2", "value": f"{SENTINEL}-new"}),
        ("GET", "/user/tokens/verify"): ok({"status": "active"}),
        ("DELETE", "/user/tokens/t0"): ok({"id": "t0"}),
    }
    return cloudflare_token.lambda_handler, "deploy"


def setup_cloudflare_roll(world, monkeypatch):
    monkeypatch.delenv("MINTER_SECRET_ID", raising=False)
    world.secrets.add("minter", {"token_id": "m", "token": SENTINEL, "mode": "roll"})
    world.opener.routes = {
        ("PUT", "/user/tokens/m/value"): ok(f"{SENTINEL}-rolled"),
        ("GET", "/user/tokens/verify"): ok({"status": "active"}),
    }
    return cloudflare_token.lambda_handler, "minter"


def setup_postgres(world, monkeypatch):
    monkeypatch.setenv("ADMIN_SECRET_ID", "rotator")
    monkeypatch.setenv("USER_SECRET_ID_FORMAT", "{secret_id}/proxy-{suffix}")
    monkeypatch.setenv("SSL_MODE", "require")
    monkeypatch.setenv("TEST_TIMEOUT_SECONDS", "0")
    world.secrets.password = SENTINEL
    world.secrets.add("db", {"host": "proxy", "dbname": "app", "username": "app_a", "password": f"{SENTINEL}-current"})
    world.secrets.add("rotator", {"host": "rds", "username": "rotator", "password": f"{SENTINEL}-admin"})
    world.postgres.add_role("rotator", f"{SENTINEL}-admin")
    world.postgres.add_role("app_a", f"{SENTINEL}-current")
    world.postgres.add_role("app_b")
    return postgres_alternating_users.lambda_handler, "db"


ROTATORS = {
    "random_value": setup_random_value,
    "iam_access_key": setup_iam_access_key,
    "cloudflare_token": setup_cloudflare_token,
    "cloudflare_token_roll": setup_cloudflare_roll,
    "postgres_alternating_users": setup_postgres,
}


def pending_not_json(world, secret_id):
    world.secrets.store[secret_id]["v2"]["value"] = f"not json {SENTINEL}"


def fail_secrets(operation):
    def apply(world, secret_id):
        world.secrets.fail[operation] = client_error(operation, "InternalServiceError", "try again")

    return apply


def current_not_json(world, secret_id):
    world.secrets.store[secret_id]["v1"]["value"] = f"[{SENTINEL}"


def random_value_missing_key(world, secret_id):
    world.secrets.store[secret_id]["v2"]["value"] = json.dumps({"other": SENTINEL})


def iam_create_fails(world, secret_id):
    world.iam.fail["CreateAccessKey"] = client_error("CreateAccessKey", "LimitExceeded", "two keys already")


def iam_never_authenticates(world, secret_id):
    world.sts.error = RuntimeError(f"InvalidClientTokenId {SENTINEL}")


def iam_delete_fails(world, secret_id):
    world.iam.keys.append("AKIAEXTRA")
    world.iam.fail["DeleteAccessKey"] = client_error("DeleteAccessKey", "AccessDenied", "denied")


def postgres_admin_rejected(world, secret_id):
    world.postgres.add_role("rotator", f"{SENTINEL}-changed")


def postgres_role_missing(world, secret_id):
    del world.postgres.roles["app_b"]


def postgres_login_fails(world, secret_id):
    world.postgres.fail_logins = 10


def cloudflare_route(method, path, status, body):
    def apply(world, secret_id):
        world.opener.routes[(method, path)] = (status, body)

    return apply


FAILURES = {
    ("random_value", "createSecret"): [fail_secrets("GetRandomPassword"), current_not_json],
    ("random_value", "setSecret"): [pending_not_json],
    ("random_value", "testSecret"): [random_value_missing_key, pending_not_json],
    ("random_value", "finishSecret"): [fail_secrets("UpdateSecretVersionStage")],
    ("iam_access_key", "createSecret"): [iam_create_fails, current_not_json],
    ("iam_access_key", "setSecret"): [pending_not_json],
    ("iam_access_key", "testSecret"): [iam_never_authenticates, pending_not_json],
    ("iam_access_key", "finishSecret"): [iam_delete_fails, fail_secrets("UpdateSecretVersionStage")],
    ("cloudflare_token", "createSecret"): [
        cloudflare_route("POST", "/user/tokens", 400, {"errors": [{"message": "bad"}], "result": {"value": SENTINEL}}),
        cloudflare_route("POST", "/user/tokens", 200, {"success": True, "result": {"value": SENTINEL}}),
        cloudflare_route("GET", "/user/tokens/t1", 200, f"{{{SENTINEL}".encode()),
        current_not_json,
    ],
    ("cloudflare_token", "setSecret"): [pending_not_json],
    ("cloudflare_token", "testSecret"): [
        cloudflare_route("GET", "/user/tokens/verify", 401, SENTINEL.encode()),
        cloudflare_route("GET", "/user/tokens/verify", 200, {"success": True, "result": {"status": SENTINEL}}),
    ],
    ("cloudflare_token", "finishSecret"): [
        cloudflare_route("DELETE", "/user/tokens/t0", 403, {"errors": [{"message": "denied"}], "echo": SENTINEL}),
        fail_secrets("UpdateSecretVersionStage"),
    ],
    ("cloudflare_token_roll", "createSecret"): [
        cloudflare_route("PUT", "/user/tokens/m/value", 200, f"rolled {SENTINEL}".encode()),
        cloudflare_route("PUT", "/user/tokens/m/value", 500, {"errors": [{"message": "oops"}], "result": SENTINEL}),
    ],
    ("cloudflare_token_roll", "setSecret"): [pending_not_json],
    ("cloudflare_token_roll", "testSecret"): [
        cloudflare_route("GET", "/user/tokens/verify", 200, {"success": False, "errors": [], "result": SENTINEL}),
    ],
    ("cloudflare_token_roll", "finishSecret"): [fail_secrets("UpdateSecretVersionStage")],
    ("postgres_alternating_users", "createSecret"): [fail_secrets("GetRandomPassword"), current_not_json],
    ("postgres_alternating_users", "setSecret"): [
        pending_not_json,
        postgres_admin_rejected,
        postgres_role_missing,
        fail_secrets("PutSecretValue"),
    ],
    ("postgres_alternating_users", "testSecret"): [postgres_login_fails, pending_not_json],
    ("postgres_alternating_users", "finishSecret"): [fail_secrets("UpdateSecretVersionStage")],
}

CASES = [(rotator, step) for rotator in ROTATORS for step in STEPS]
FAILURE_CASES = [
    pytest.param(rotator, step, failure, id=f"{rotator}-{step}-{failure.__qualname__}-{index}")
    for (rotator, step), failures in FAILURES.items()
    for index, failure in enumerate(failures)
]


def assert_no_sentinel(caplog, results=(), error=None):
    assert caplog.records, "the rotation logged nothing; the check would be vacuous"
    assert SENTINEL not in caplog.text
    for record in caplog.records:
        assert SENTINEL not in record.getMessage()
        assert SENTINEL not in repr(record.args)
        assert record.exc_info is None or SENTINEL not in "".join(traceback.format_exception(*record.exc_info))
    for result in results:
        assert SENTINEL not in repr(result)
    if error is not None:
        assert SENTINEL not in str(error)
        assert SENTINEL not in repr(error)
        assert SENTINEL not in repr(error.args)
        assert SENTINEL not in "".join(traceback.format_exception(error))


def run_until(handler, world, secret_id, step):
    world.secrets.start(secret_id, "v2")
    results = []
    for previous in STEPS[: STEPS.index(step)]:
        results.append(handler(event(secret_id, previous), None))
    return results


def test_every_step_has_a_failure_case():
    assert sorted(FAILURES) == sorted(CASES)


@pytest.mark.parametrize(("rotator", "step"), CASES)
def test_success_path_never_exposes_the_secret(world, monkeypatch, caplog, rotator, step):
    caplog.set_level(logging.DEBUG)
    handler, secret_id = ROTATORS[rotator](world, monkeypatch)
    results = run_until(handler, world, secret_id, step)
    results.append(handler(event(secret_id, step), None))
    assert results == [None] * len(results)
    assert_no_sentinel(caplog, results)


@pytest.mark.parametrize(("rotator", "step", "failure"), FAILURE_CASES)
def test_failure_path_never_exposes_the_secret(world, monkeypatch, caplog, rotator, step, failure):
    caplog.set_level(logging.DEBUG)
    handler, secret_id = ROTATORS[rotator](world, monkeypatch)
    results = run_until(handler, world, secret_id, step)
    failure(world, secret_id)
    with pytest.raises(RotationError) as error:
        handler(event(secret_id, step), None)
    assert_no_sentinel(caplog, results, error.value)
