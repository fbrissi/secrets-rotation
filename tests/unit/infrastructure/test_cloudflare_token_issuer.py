import pytest

from secrets_rotation.domain.errors import (
    ConfigurationError,
    CredentialTestError,
    InvalidSecretValueError,
    SecretNotFoundError,
    UpstreamError,
)
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.cloudflare.token_issuer import CloudflareTokenIssuer
from tests.fakes import InMemoryStore

SECRET = "example/deploy"
MINTER = "example/minter"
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


class FakeApi:
    def __init__(self, responses=None, errors=None):
        self.calls = []
        self.responses = {"GET": DETAILS, "POST": {"id": "new1", "value": "value1"}, "PUT": "rolled", "DELETE": None}
        self.responses.update(responses or {})
        self.errors = errors or {}

    def __call__(self, method, path, token, body=None):
        self.calls.append((method, path, token, body))
        key = "VERIFY" if path.endswith("/verify") else method
        if key in self.errors:
            raise self.errors[key]
        return self.responses.get(key, {"status": "active"})


def make(api=None, minter=MINTER, minter_value=None):
    store = InMemoryStore()
    store.add(MINTER, minter_value if minter_value is not None else {"token": "minter-token"})
    return CloudflareTokenIssuer(store, minter, api or FakeApi(), clock=lambda: 0)


def test_create_mints_a_token_with_the_same_policies():
    api = FakeApi()
    current = SecretValue({"account_id": "a", "token_id": "t1", "token": "old", "previous_token_id": "t0", "x": 1})
    pending = make(api).create(SECRET, current)
    assert pending.as_dict() == {
        "account_id": "a",
        "token_id": "new1",
        "token": "value1",
        "previous_token_id": "t1",
        "x": 1,
    }
    assert api.calls[0] == ("GET", "/accounts/a/tokens/t1", "minter-token", None)
    method, path, token, body = api.calls[1]
    assert (method, path, token) == ("POST", "/accounts/a/tokens", "minter-token")
    assert body == {
        "name": "deploy (rotated 1970-01-01 00:00)",
        "policies": [
            {"effect": "allow", "resources": {"com.cloudflare.api.account.a": "*"}, "permission_groups": [{"id": "g"}]}
        ],
    }


def test_create_keeps_the_condition_and_user_tokens():
    api = FakeApi({"GET": {**DETAILS, "condition": {"request.ip": {"in": ["192.0.2.0/24"]}}}})
    make(api).create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))
    assert api.calls[0][1] == "/user/tokens/t1"
    assert api.calls[1][1] == "/user/tokens"
    assert api.calls[1][3]["condition"] == {"request.ip": {"in": ["192.0.2.0/24"]}}


@pytest.mark.parametrize("missing", ["token_id", "token"])
def test_create_requires_token_fields(missing):
    current = {"token_id": "t1", "token": "old"}
    current[missing] = ""
    with pytest.raises(InvalidSecretValueError, match=f"example/deploy has no '{missing}'"):
        make().create(SECRET, SecretValue(current))


def test_roll_mode_rolls_in_place():
    api = FakeApi()
    current = SecretValue({"account_id": "a", "token_id": "m", "token": "old", "mode": "roll"})
    pending = make(api, minter="").create(SECRET, current)
    assert pending.as_dict() == {"account_id": "a", "token_id": "m", "token": "rolled", "mode": "roll"}
    assert api.calls == [("PUT", "/accounts/a/tokens/m/value", "old", {})]


@pytest.mark.parametrize("rolled", [None, "", {"value": "x"}])
def test_roll_mode_refuses_a_missing_value(rolled):
    api = FakeApi({"PUT": rolled})
    with pytest.raises(UpstreamError, match="returned no token value"):
        make(api).create(SECRET, SecretValue({"token_id": "m", "token": "old", "mode": "roll"}))


def test_minter_secret_id_is_required():
    with pytest.raises(ConfigurationError, match="MINTER_SECRET_ID is not set"):
        make(minter="").create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))


def test_minter_secret_needs_a_token():
    with pytest.raises(InvalidSecretValueError, match="Minter secret has no 'token'"):
        make(minter_value={"other": "x"}).create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))


def test_missing_minter_secret():
    with pytest.raises(SecretNotFoundError):
        make(minter="example/absent").create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))


@pytest.mark.parametrize(
    "details", [None, [], {"name": "x"}, {"name": 1, "policies": []}, {"name": "x", "policies": [{}]}]
)
def test_create_malformed_token_details(details):
    with pytest.raises(UpstreamError, match="Cloudflare GET /user/tokens/t1 returned a malformed token"):
        make(FakeApi({"GET": details})).create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))


@pytest.mark.parametrize("created", [None, {"id": "x"}, {"value": "y"}])
def test_create_malformed_new_token(created):
    with pytest.raises(UpstreamError, match="Cloudflare POST /user/tokens returned a malformed token"):
        make(FakeApi({"POST": created})).create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))


def test_create_upstream_errors_propagate():
    api = FakeApi(errors={"POST": UpstreamError("Cloudflare POST /user/tokens failed with 403: denied", status=403)})
    with pytest.raises(UpstreamError, match="403"):
        make(api).create(SECRET, SecretValue({"token_id": "t1", "token": "old"}))


def test_apply_is_a_no_op():
    api = FakeApi()
    value = SecretValue({"token_id": "t1", "token": "old"})
    assert make(api).apply(SECRET, value, value) is None
    assert api.calls == []


def test_verify_checks_the_pending_token():
    api = FakeApi()
    make(api).verify(SECRET, SecretValue({"account_id": "a", "token_id": "t2", "token": "new"}))
    assert api.calls == [("GET", "/accounts/a/tokens/verify", "new", None)]


@pytest.mark.parametrize("result", [{"status": "disabled"}, None, ["active"]])
def test_verify_refuses_inactive_tokens(result):
    api = FakeApi()
    api.responses["VERIFY"] = result
    with pytest.raises(CredentialTestError, match="New token of example/deploy is not active"):
        make(api).verify(SECRET, SecretValue({"token_id": "t2", "token": "new"}))


def test_verify_requires_a_token():
    with pytest.raises(InvalidSecretValueError, match="has no 'token'"):
        make().verify(SECRET, SecretValue({"token_id": "t2"}))


def test_clean_up_deletes_the_token_from_two_rotations_ago():
    api = FakeApi()
    current = SecretValue({"account_id": "a", "token_id": "t2", "token": "v2", "previous_token_id": "t1"})
    previous = SecretValue({"account_id": "a", "token_id": "t1", "token": "v1", "previous_token_id": "t0"})
    make(api).clean_up(SECRET, current, previous)
    assert api.calls == [("DELETE", "/accounts/a/tokens/t0", "minter-token", None)]


@pytest.mark.parametrize(
    ("current", "previous"),
    [
        ({"token_id": "m", "mode": "roll"}, {"token_id": "m", "previous_token_id": "t0"}),
        ({"token_id": "t2"}, None),
        ({"token_id": "t2"}, {"token_id": "t1"}),
        ({"token_id": "t2"}, {"token_id": "t1", "previous_token_id": "t2"}),
        ({"token_id": "t2"}, {"token_id": "t1", "previous_token_id": "t1"}),
    ],
)
def test_clean_up_skips(current, previous):
    api = FakeApi()
    make(api).clean_up(SECRET, SecretValue(current), SecretValue(previous) if previous else None)
    assert api.calls == []


def test_clean_up_ignores_a_token_already_gone():
    api = FakeApi(errors={"DELETE": UpstreamError("Cloudflare DELETE /user/tokens/t0 failed with 404: gone", 404)})
    make(api).clean_up(
        SECRET, SecretValue({"token_id": "t2"}), SecretValue({"token_id": "t1", "previous_token_id": "t0"})
    )


def test_clean_up_raises_other_errors_even_when_the_token_id_contains_404():
    # Regression: the old handler matched "404" in the message, which includes the path and so the token id.
    stale = "ab404cd"
    error = UpstreamError(f"Cloudflare DELETE /user/tokens/{stale} failed with 403: Unauthorized", status=403)
    api = FakeApi(errors={"DELETE": error})
    with pytest.raises(UpstreamError, match="403"):
        make(api).clean_up(
            SECRET, SecretValue({"token_id": "t2"}), SecretValue({"token_id": "t1", "previous_token_id": stale})
        )


def test_clean_up_raises_errors_without_status():
    api = FakeApi(errors={"DELETE": UpstreamError("Cloudflare DELETE /user/tokens/t0 failed: 404 in message")})
    with pytest.raises(UpstreamError):
        make(api).clean_up(
            SECRET, SecretValue({"token_id": "t2"}), SecretValue({"token_id": "t1", "previous_token_id": "t0"})
        )
