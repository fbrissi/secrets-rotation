import json

import pytest

from secrets_rotation.domain.errors import (
    ConfigurationError,
    CredentialTestError,
    InvalidSecretValueError,
    RotationError,
    UpstreamError,
)
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.postgres import wire
from secrets_rotation.infrastructure.postgres.alternating_users import PostgresAlternatingUsersIssuer
from tests.fakes import CURRENT, PREVIOUS, InMemoryStore
from tests.postgres_fakes import FakePostgres, plain_tls

SECRET = "example/db/app"
ADMIN = "example/db/rotator"
APP = {"engine": "postgres", "host": "app.example.internal", "port": 5432, "dbname": "app", "username": "app_a"}


class Generator:
    def __init__(self):
        self.count = 0

    def generate(self):
        self.count += 1
        return f"generated{self.count}"


class Clock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def server():
    server = FakePostgres()
    server.add_role("rotator", "admin-password")
    server.add_role("app_a", "current-password")
    server.add_role("app_b", "old-password")
    return server


@pytest.fixture
def store():
    store = InMemoryStore()
    store.add(SECRET, {**APP, "password": "current-password", "extra": "kept"})
    store.add(ADMIN, {"host": "rds.example.internal", "username": "rotator", "password": "admin-password"})
    return store


def issuer(store, server, clock=None, **kwargs):
    clock = clock or Clock()
    connected = []

    def connector(endpoint):
        connected.append(endpoint)
        return wire.connect(endpoint, plain_tls, socket_factory=server.socket)

    result = PostgresAlternatingUsersIssuer(
        store, ADMIN, Generator(), connector, sleep=clock.sleep, clock=clock, **kwargs
    )
    result.connected = connected
    return result


def current(store):
    return store.get_value(SECRET, stage=CURRENT)


def test_create_switches_to_the_other_role(store, server):
    pending = issuer(store, server).create(SECRET, current(store))
    assert pending.as_dict() == {**APP, "username": "app_b", "password": "generated1", "extra": "kept"}
    back = issuer(store, server).create(SECRET, pending)
    assert back["username"] == "app_a"


def test_create_works_from_a_seed_without_password(store, server):
    seed = SecretValue({**APP, "username": "app_b"})
    assert issuer(store, server).create(SECRET, seed)["username"] == "app_a"


@pytest.mark.parametrize(
    ("value", "match"),
    [
        ({**APP, "username": "app"}, "does not end with one of the user suffixes"),
        ({**APP, "username": "_a"}, "does not end with one of the user suffixes"),
        ({**APP, "username": ""}, "no 'username'"),
        ({key: value for key, value in APP.items() if key != "host"}, "no 'host'"),
        ({key: value for key, value in APP.items() if key != "dbname"}, "no 'dbname'"),
    ],
)
def test_create_rejects_invalid_secrets(store, server, value, match):
    with pytest.raises(InvalidSecretValueError, match=match):
        issuer(store, server).create(SECRET, SecretValue(value))


def test_apply_sets_the_password_through_a_verifier(store, server):
    rotator = issuer(store, server)
    pending = rotator.create(SECRET, current(store))
    rotator.apply(SECRET, current(store), pending)
    alter = server.statements[-1]
    assert alter.startswith('ALTER ROLE "app_b" WITH LOGIN PASSWORD \'SCRAM-SHA-256$4096:')
    assert "generated1" not in "".join(server.statements)
    admin = rotator.connected[0]
    assert (admin.host, admin.port, admin.database, admin.user) == ("rds.example.internal", 5432, "postgres", "rotator")
    assert server.roles["app_a"].password == "current-password"
    with wire.connect(
        wire.Endpoint("x", 5432, "app", "app_b", "generated1"), plain_tls, socket_factory=server.socket
    ) as connection:
        assert connection.query("SELECT session_user") == [("app_b",)]


def test_apply_writes_the_user_secret(store, server):
    rotator = issuer(store, server, user_secret_id_format="{secret_id}/proxy-{suffix}")
    pending = rotator.create(SECRET, current(store))
    store.add(f"{SECRET}/proxy-b", {"username": "app_b", "password": "old-password"})
    rotator.apply(SECRET, current(store), pending)
    assert store.current(f"{SECRET}/proxy-b") == {"username": "app_b", "password": "generated1"}
    assert PREVIOUS in store.store[f"{SECRET}/proxy-b"]["v1"]["stages"]
    assert f"{SECRET}/proxy-a" not in store.store


def test_apply_names_the_user_secret_after_the_secret_name_not_the_arn(store, server):
    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example/db/app-AbCdEf"
    store.add(arn, {**APP, "password": "current-password"})
    store.names[arn] = SECRET
    rotator = issuer(store, server, user_secret_id_format="{secret_id}/proxy-{suffix}")
    before = store.get_value(arn, stage=CURRENT)
    rotator.apply(arn, before, rotator.create(arn, before))
    assert store.current(f"{SECRET}/proxy-b")["username"] == "app_b"
    assert not [key for key in store.store if key.startswith(f"{arn}/")]


def test_apply_writes_a_user_secret_that_has_no_value_yet(store, server):
    rotator = issuer(store, server, user_secret_id_format="{secret_id}-{suffix}", suffixes=("-blue", "-green"))
    store.add(SECRET, {**APP, "username": "app-blue", "password": "x"})
    server.add_role("app-green")
    pending = rotator.create(SECRET, current(store))
    rotator.apply(SECRET, current(store), pending)
    assert store.current(f"{SECRET}-green")["username"] == "app-green"


def test_apply_refuses_to_touch_the_current_role(store, server):
    with pytest.raises(RotationError, match="not the other login role"):
        issuer(store, server).apply(SECRET, current(store), SecretValue({**APP, "password": "new"}))
    assert server.logins == []


def test_apply_fails_when_the_role_does_not_exist(store, server):
    del server.roles["app_b"]
    rotator = issuer(store, server, user_secret_id_format="{secret_id}/proxy-{suffix}")
    pending = rotator.create(SECRET, current(store))
    with pytest.raises(ConfigurationError, match="does not exist; create it first"):
        rotator.apply(SECRET, current(store), pending)
    assert f"{SECRET}/proxy-b" not in store.store


def test_apply_uses_the_admin_database_and_port(store, server):
    store.add(
        ADMIN, {"host": "h", "port": "6432", "dbname": "admin", "username": "rotator", "password": "admin-password"}
    )
    rotator = issuer(store, server)
    rotator.apply(SECRET, current(store), rotator.create(SECRET, current(store)))
    assert (rotator.connected[0].port, rotator.connected[0].database) == (6432, "admin")


@pytest.mark.parametrize(
    ("admin", "match"),
    [
        ({"username": "rotator", "password": "p"}, f"Secret {ADMIN} has no 'host'"),
        ({"host": "h", "password": "p"}, f"Secret {ADMIN} has no 'username'"),
        ({"host": "h", "username": "rotator"}, f"Secret {ADMIN} has no 'password'"),
        ({"host": "h", "port": "x", "username": "rotator", "password": "p"}, "invalid 'port'"),
        ({"host": "h", "port": 70000, "username": "rotator", "password": "p"}, "invalid 'port'"),
    ],
)
def test_apply_rejects_an_invalid_admin_secret(store, server, admin, match):
    store.add(ADMIN, admin)
    rotator = issuer(store, server)
    with pytest.raises(InvalidSecretValueError, match=match):
        rotator.apply(SECRET, current(store), rotator.create(SECRET, current(store)))


def test_apply_fails_when_the_admin_cannot_log_in(store, server):
    store.add(ADMIN, {"host": "h", "username": "rotator", "password": "wrong"})
    rotator = issuer(store, server)
    with pytest.raises(UpstreamError, match="28P01"):
        rotator.apply(SECRET, current(store), rotator.create(SECRET, current(store)))


def test_verify_logs_in_through_the_secret_host(store, server):
    rotator = issuer(store, server)
    pending = rotator.create(SECRET, current(store))
    rotator.apply(SECRET, current(store), pending)
    rotator.verify(SECRET, pending)
    endpoint = rotator.connected[-1]
    assert (endpoint.host, endpoint.database, endpoint.user) == ("app.example.internal", "app", "app_b")


def test_verify_retries_until_the_proxy_picks_up_the_secret(store, server):
    clock = Clock()
    rotator = issuer(store, server, clock=clock, test_timeout=30)
    pending = rotator.create(SECRET, current(store))
    rotator.apply(SECRET, current(store), pending)
    server.fail_logins = 2
    rotator.verify(SECRET, pending)
    assert clock.sleeps == [10.0, 10.0]


def test_verify_gives_up_after_the_timeout(store, server):
    clock = Clock()
    rotator = issuer(store, server, clock=clock, test_timeout=15)
    pending = rotator.create(SECRET, current(store))
    with pytest.raises(CredentialTestError, match=r"does not log in: .*28P01"):
        rotator.verify(SECRET, pending)
    assert clock.sleeps == [10.0, 10.0]


def test_verify_fails_when_the_session_user_differs(store, server, monkeypatch):
    rotator = issuer(store, server)
    pending = rotator.create(SECRET, current(store))
    rotator.apply(SECRET, current(store), pending)
    monkeypatch.setattr(server, "query", lambda user, sql: FakePostgres.query(server, "app_a", sql))
    with pytest.raises(CredentialTestError, match="logs in as another role"):
        rotator.verify(SECRET, pending)


def test_verify_rejects_a_pending_value_outside_the_pair(store, server):
    with pytest.raises(InvalidSecretValueError, match="user suffixes"):
        issuer(store, server).verify(SECRET, SecretValue({**APP, "username": "postgres", "password": "x"}))
    assert server.logins == []


def test_clean_up_keeps_the_previous_role(store, server):
    issuer(store, server).clean_up(SECRET, current(store), current(store))
    assert server.logins == []


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"suffixes": ("_a",)}, "USER_SUFFIXES"),
        ({"suffixes": ("_a", "")}, "USER_SUFFIXES"),
        ({"suffixes": ("_a", "b_a")}, "USER_SUFFIXES"),
        ({"suffixes": ("x_b", "_b")}, "USER_SUFFIXES"),
        ({"user_secret_id_format": "{secret}/{suffix}"}, "USER_SECRET_ID_FORMAT"),
        ({"user_secret_id_format": "{0}"}, "USER_SECRET_ID_FORMAT"),
        ({"user_secret_id_format": "{secret_id"}, "USER_SECRET_ID_FORMAT"),
        ({"test_timeout": -1}, "TEST_TIMEOUT_SECONDS"),
    ],
)
def test_configuration_errors(store, server, kwargs, match):
    with pytest.raises(ConfigurationError, match=match):
        issuer(store, server, **kwargs)


def test_empty_admin_secret_id(store, server):
    with pytest.raises(ConfigurationError, match="ADMIN_SECRET_ID is empty"):
        PostgresAlternatingUsersIssuer(store, "", Generator(), lambda endpoint: None)


def test_full_rotation_twice_returns_to_the_first_role(store, server):
    rotator = issuer(store, server, user_secret_id_format="{secret_id}/proxy-{suffix}")
    for expected in ("app_b", "app_a"):
        before = current(store)
        pending = rotator.create(SECRET, before)
        rotator.apply(SECRET, before, pending)
        rotator.verify(SECRET, pending)
        store.add(SECRET, json.loads(pending.to_json()))
        assert current(store)["username"] == expected
    assert sorted(key for key in store.store if "proxy" in key) == [f"{SECRET}/proxy-a", f"{SECRET}/proxy-b"]
