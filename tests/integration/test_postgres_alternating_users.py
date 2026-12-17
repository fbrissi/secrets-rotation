"""The postgres_alternating_users issuer against a real PostgreSQL server over TLS.

Skipped unless POSTGRES_ROTATION_TEST_HOST is set. Run against a throwaway server only: the test creates roles and a
table. For example:

    docker run -d --name pg-rotation-test -e POSTGRES_PASSWORD=test -p 55432:5432 postgres:18 \\
      -c ssl=on -c ssl_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem \\
      -c ssl_key_file=/etc/ssl/private/ssl-cert-snakeoil.key
    POSTGRES_ROTATION_TEST_HOST=127.0.0.1 POSTGRES_ROTATION_TEST_PORT=55432 POSTGRES_ROTATION_TEST_PASSWORD=test \\
      pytest tests/integration --no-cov
    docker rm -f pg-rotation-test
"""

import json
import os
import secrets

import pytest

from secrets_rotation.domain.errors import CredentialTestError
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.postgres import wire
from secrets_rotation.infrastructure.postgres.alternating_users import PostgresAlternatingUsersIssuer
from tests.fakes import CURRENT, InMemoryStore

HOST = os.environ.get("POSTGRES_ROTATION_TEST_HOST", "")
PORT = int(os.environ.get("POSTGRES_ROTATION_TEST_PORT", "5432"))
SUPERUSER_PASSWORD = os.environ.get("POSTGRES_ROTATION_TEST_PASSWORD", "")

pytestmark = pytest.mark.skipif(not HOST, reason="POSTGRES_ROTATION_TEST_HOST is not set")

DATABASE = "postgres"
SECRET = "example/db/app"
ADMIN = "example/db/rotator"
WRAP = wire.tls_wrapper("require")


class Generator:
    def generate(self):
        return secrets.token_urlsafe(30).replace("-", "x").replace("_", "y")


def connect(user, password):
    return wire.connect(wire.Endpoint(HOST, PORT, DATABASE, user, password), WRAP)


def run(user, password, *statements):
    with connect(user, password) as connection:
        return [connection.query(statement) for statement in statements]


@pytest.fixture
def roles():
    suffix = secrets.token_hex(4)
    names = {
        "rotator": f"it_rotator_{suffix}",
        "group": f"it_app_{suffix}",
        "a": f"it_app_{suffix}_a",
        "b": f"it_app_{suffix}_b",
        "table": f"it_table_{suffix}",
    }
    rotator_password = Generator().generate()
    # As the master user: the rotator role, as stage 2 of the migration guide creates it.
    run(
        "postgres",
        SUPERUSER_PASSWORD,
        f"CREATE ROLE {names['rotator']} LOGIN CREATEROLE PASSWORD '{rotator_password}'",
    )
    # As the rotator: the group role and the two login roles, so the rotator holds ADMIN OPTION on them.
    run(
        names["rotator"],
        rotator_password,
        f"CREATE ROLE {names['group']} NOLOGIN",
        f"CREATE ROLE {names['a']} LOGIN IN ROLE {names['group']}",
        f"CREATE ROLE {names['b']} LOGIN IN ROLE {names['group']}",
        f"ALTER ROLE {names['a']} SET role = '{names['group']}'",
        f"ALTER ROLE {names['b']} SET role = '{names['group']}'",
    )
    # As the master user: privileges go to the group role.
    run("postgres", SUPERUSER_PASSWORD, f"GRANT CREATE ON SCHEMA public TO {names['group']}")
    yield names, rotator_password
    run(
        "postgres",
        SUPERUSER_PASSWORD,
        f"DROP TABLE IF EXISTS {names['table']}",
        f"REVOKE CREATE ON SCHEMA public FROM {names['group']}",
        f"DROP ROLE IF EXISTS {names['a']}",
        f"DROP ROLE IF EXISTS {names['b']}",
        f"DROP ROLE IF EXISTS {names['group']}",
        f"DROP ROLE IF EXISTS {names['rotator']}",
    )


def rotate(issuer, store):
    before = store.get_value(SECRET, stage=CURRENT)
    pending = issuer.create(SECRET, before)
    issuer.apply(SECRET, before, pending)
    issuer.verify(SECRET, pending)
    store.add(SECRET, json.loads(pending.to_json()))
    return pending


def test_alternating_rotation_on_postgres(roles):
    names, rotator_password = roles
    store = InMemoryStore()
    admin = {"host": HOST, "port": PORT, "dbname": DATABASE, "username": names["rotator"], "password": rotator_password}
    store.add(ADMIN, admin)
    # Seed: AWSCURRENT names the b role and has no password; the first rotation moves it to a.
    store.add(SECRET, {"engine": "postgres", "host": HOST, "port": PORT, "dbname": DATABASE, "username": names["b"]})
    issuer = PostgresAlternatingUsersIssuer(
        store,
        ADMIN,
        Generator(),
        lambda endpoint: wire.connect(endpoint, WRAP),
        user_secret_id_format="{secret_id}/proxy-{suffix}",
        test_timeout=0,
    )

    first = rotate(issuer, store)
    assert first["username"] == names["a"]
    assert store.current(f"{SECRET}/proxy-a") == {"username": names["a"], "password": first["password"]}
    # The login role acts as the group role, which owns what it creates.
    [[(current_user,)], _, [(owner,)]] = run(
        names["a"],
        first["password"],
        "SELECT current_user",
        f"CREATE TABLE {names['table']} (id int)",
        f"SELECT tableowner FROM pg_catalog.pg_tables WHERE tablename = '{names['table']}'",
    )
    assert (current_user, owner) == (names["group"], names["group"])
    # The verifier, never the clear password, reached the server.
    [[(verifier,)]] = run(
        "postgres", SUPERUSER_PASSWORD, f"SELECT rolpassword FROM pg_catalog.pg_authid WHERE rolname = '{names['a']}'"
    )
    assert verifier.startswith("SCRAM-SHA-256$4096:")

    second = rotate(issuer, store)
    assert second["username"] == names["b"]
    # The previous role still logs in with its password until the next rotation.
    assert run(names["a"], first["password"], "SELECT session_user") == [[(names["a"],)]]
    assert run(names["b"], second["password"], f"SELECT count(*) FROM {names['table']}") == [[("0",)]]

    third = rotate(issuer, store)
    assert third["username"] == names["a"]
    with pytest.raises(wire.PostgresError, match="28P01"):
        connect(names["a"], first["password"])


def test_wrong_password_fails_the_test_step(roles):
    names, rotator_password = roles
    store = InMemoryStore()
    store.add(ADMIN, {"host": HOST, "port": PORT, "username": names["rotator"], "password": rotator_password})
    issuer = PostgresAlternatingUsersIssuer(
        store, ADMIN, Generator(), lambda endpoint: wire.connect(endpoint, WRAP), test_timeout=0
    )
    pending = SecretValue(
        {"host": HOST, "port": PORT, "dbname": DATABASE, "username": names["a"], "password": "not-the-password"}
    )
    with pytest.raises(CredentialTestError, match="28P01"):
        issuer.verify(SECRET, pending)
