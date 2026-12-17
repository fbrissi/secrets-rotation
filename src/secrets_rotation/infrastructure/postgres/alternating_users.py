"""Rotates a PostgreSQL credential between two login roles (alternating users).

Secret shape: {"engine": "postgres", "host", "port", "dbname", "username", "password"}; other keys are kept. The
username ends with one of two suffixes (`_a` / `_b` by default), and each rotation moves the secret to the other
login role with a new password. The role consumers use now is never touched, so connections opened with the previous
value keep working until the rotation after this one. Both login roles should get their privileges from a shared
group role (`ALTER ROLE <user>_a SET role = <user>`) that owns the objects, so the swap changes no ownership.

The admin secret ({"host", "port", "dbname", "username", "password"}) holds a role with CREATEROLE and ADMIN OPTION
on both login roles (PostgreSQL 16+: the role that created them has it). The rotator sends it a SCRAM-SHA-256
verifier, never the clear password, so neither the statement log nor pgaudit sees it.

With a user secret id format, setSecret also writes the new `{"username", "password"}` as AWSCURRENT of the per-user
secret (RDS Proxy reads one secret per database user) before testSecret logs in through the secret's host.
"""

import logging
import time
import uuid
from collections.abc import Callable, Sequence

from secrets_rotation.domain.errors import (
    ConfigurationError,
    CredentialTestError,
    InvalidSecretValueError,
    RotationError,
    UpstreamError,
)
from secrets_rotation.domain.model import SecretValue, VersionStage
from secrets_rotation.domain.ports import SecretStore, ValueGenerator
from secrets_rotation.infrastructure.postgres.scram import password_verifier
from secrets_rotation.infrastructure.postgres.wire import Connection, Endpoint, quote_identifier, quote_literal

logger = logging.getLogger(__name__)

DEFAULT_PORT = 5432
DEFAULT_ADMIN_DATABASE = "postgres"
DEFAULT_SUFFIXES = ("_a", "_b")
DEFAULT_TEST_TIMEOUT_SECONDS = 60.0
TEST_INTERVAL_SECONDS = 10.0

Connector = Callable[[Endpoint], Connection]

# Utility statements take no bind parameters: every value is quoted with wire.quote_literal / quote_identifier.
ROLE_EXISTS = "SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = {role}"
SET_VERIFIER = "ALTER ROLE {role} WITH LOGIN PASSWORD {verifier}"


def _text(value: SecretValue, key: str, secret_id: str) -> str:
    item = value.get(key)
    if not isinstance(item, str) or not item:
        raise InvalidSecretValueError(f"Secret {secret_id} has no '{key}'.")
    return item


def _port(value: SecretValue, secret_id: str) -> int:
    port = value.get("port", DEFAULT_PORT)
    try:
        port = int(port)
    except (TypeError, ValueError):
        raise InvalidSecretValueError(f"Secret {secret_id} has an invalid 'port'.") from None
    if not 0 < port < 65536:
        raise InvalidSecretValueError(f"Secret {secret_id} has an invalid 'port'.")
    return port


def _endpoint(value: SecretValue, secret_id: str, database: str | None = None) -> Endpoint:
    return Endpoint(
        host=_text(value, "host", secret_id),
        port=_port(value, secret_id),
        database=database or _text(value, "dbname", secret_id),
        user=_text(value, "username", secret_id),
        password=_text(value, "password", secret_id),
    )


class PostgresAlternatingUsersIssuer:
    """CredentialIssuer for PostgreSQL alternating users.

    `connector(endpoint)` opens an authenticated TLS session (`wire.connect` with the configured TLS mode).
    `user_secret_id_format` names the per-user secret, with `{secret_id}` (the secret name, not its ARN) and
    `{suffix}` (the suffix without its leading `_` or `-`), for example `{secret_id}/proxy-{suffix}`; empty for none.
    """

    def __init__(
        self,
        store: SecretStore,
        admin_secret_id: str,
        generator: ValueGenerator,
        connector: Connector,
        suffixes: Sequence[str] = DEFAULT_SUFFIXES,
        user_secret_id_format: str = "",
        test_timeout: float = DEFAULT_TEST_TIMEOUT_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not admin_secret_id:
            raise ConfigurationError("ADMIN_SECRET_ID is empty.")
        suffixes = tuple(suffixes)
        if (
            len(suffixes) != 2
            or not all(suffixes)
            or suffixes[0].endswith(suffixes[1])
            or suffixes[1].endswith(suffixes[0])
        ):
            raise ConfigurationError("USER_SUFFIXES must be two suffixes where neither ends with the other.")
        if test_timeout < 0:
            raise ConfigurationError("TEST_TIMEOUT_SECONDS must not be negative.")
        self._store = store
        self._admin_secret_id = admin_secret_id
        self._generator = generator
        self._connector = connector
        self._suffixes = suffixes
        self._user_secret_id_format = user_secret_id_format
        self._test_timeout = test_timeout
        self._sleep = sleep
        self._clock = clock
        if user_secret_id_format:
            self._user_secret_id("example/secret", suffixes[0])

    def _user_secret_id(self, secret_id: str, suffix: str) -> str:
        try:
            return self._user_secret_id_format.format(secret_id=secret_id, suffix=suffix.lstrip("_-"))
        except (KeyError, IndexError, ValueError):
            raise ConfigurationError(
                "USER_SECRET_ID_FORMAT may only use the {secret_id} and {suffix} placeholders."
            ) from None

    def _split(self, username: str, secret_id: str) -> tuple[str, str]:
        """(base, suffix) of a login role name."""
        for suffix in self._suffixes:
            if username.endswith(suffix) and len(username) > len(suffix):
                return username[: -len(suffix)], suffix
        raise InvalidSecretValueError(f"Secret {secret_id} 'username' does not end with one of the user suffixes.")

    def _other(self, suffix: str) -> str:
        return self._suffixes[1] if suffix == self._suffixes[0] else self._suffixes[0]

    def create(self, secret_id: str, current: SecretValue) -> SecretValue:
        _text(current, "host", secret_id)
        _text(current, "dbname", secret_id)
        base, suffix = self._split(_text(current, "username", secret_id), secret_id)
        return current.with_values({"username": base + self._other(suffix), "password": self._generator.generate()})

    def apply(self, secret_id: str, current: SecretValue, pending: SecretValue) -> None:
        base, suffix = self._split(_text(current, "username", secret_id), secret_id)
        target = _text(pending, "username", secret_id)
        if target != base + self._other(suffix):
            raise RotationError(f"The pending version of {secret_id} is not the other login role of AWSCURRENT.")
        password = _text(pending, "password", secret_id)

        admin_value = self._store.get_value(self._admin_secret_id, stage=VersionStage.CURRENT)
        admin = Endpoint(
            host=_text(admin_value, "host", self._admin_secret_id),
            port=_port(admin_value, self._admin_secret_id),
            database=admin_value.get("dbname") or DEFAULT_ADMIN_DATABASE,
            user=_text(admin_value, "username", self._admin_secret_id),
            password=_text(admin_value, "password", self._admin_secret_id),
        )
        with self._connector(admin) as connection:
            if not connection.query(ROLE_EXISTS.format(role=quote_literal(target))):
                raise ConfigurationError(
                    f"The login role of the pending version of {secret_id} does not exist; create it first."
                )
            connection.query(
                SET_VERIFIER.format(role=quote_identifier(target), verifier=quote_literal(password_verifier(password)))
            )
        logger.info("setSecret: %s password set on the other login role", secret_id)

        if self._user_secret_id_format:
            # Rotation events carry the secret ARN; the per-user secret is named after the secret name.
            name = self._store.describe(secret_id).name or secret_id
            user_secret_id = self._user_secret_id(name, self._other(suffix))
            self._store.put_current(
                user_secret_id, str(uuid.uuid4()), SecretValue({"username": target, "password": password})
            )
            logger.info("setSecret: %s updated", user_secret_id)

    def verify(self, secret_id: str, pending: SecretValue) -> None:
        endpoint = _endpoint(pending, secret_id)
        self._split(endpoint.user, secret_id)
        deadline = self._clock() + self._test_timeout
        while True:
            try:
                with self._connector(endpoint) as connection:
                    rows = connection.query("SELECT session_user")
                break
            except UpstreamError as error:
                if self._clock() >= deadline:
                    raise CredentialTestError(f"The pending version of {secret_id} does not log in: {error}") from None
                logger.info("testSecret: %s login failed, retrying (%s)", secret_id, error)
                self._sleep(TEST_INTERVAL_SECONDS)
        if rows != [(endpoint.user,)]:
            raise CredentialTestError(f"The pending version of {secret_id} logs in as another role.")

    def clean_up(self, secret_id: str, current: SecretValue, previous: SecretValue | None) -> None:
        """Nothing to clean up: the previous login role keeps its password until the next rotation."""
