"""Composition root of the postgres_alternating_users rotator.

Environment:
- ADMIN_SECRET_ID: secret of the role that sets the passwords (CREATEROLE, ADMIN OPTION on both login roles).
- USER_SUFFIXES: the two login role suffixes, comma-separated (default `_a,_b`).
- USER_SECRET_ID_FORMAT: per-user secret written in setSecret, with `{secret_id}` and `{suffix}` (default empty).
- SSL_MODE: `verify-full` (default) or `require`; SSL_ROOT_CERT: CA bundle path for `verify-full` (default: the
  system store).
- TEST_TIMEOUT_SECONDS: how long testSecret retries the login through the secret's host (default 60).

Passwords come from Secrets Manager GetRandomPassword (letters and digits), so the Lambda needs
`secretsmanager:GetRandomPassword`.
"""

import os
from typing import Any

import boto3

from secrets_rotation.application.rotate_secret import RotateSecret
from secrets_rotation.composition.runtime import configure_logging
from secrets_rotation.domain.errors import ConfigurationError
from secrets_rotation.infrastructure.aws.secrets_manager import SecretsManagerRandomPassword, SecretsManagerStore
from secrets_rotation.infrastructure.postgres import wire
from secrets_rotation.infrastructure.postgres.alternating_users import (
    DEFAULT_SUFFIXES,
    DEFAULT_TEST_TIMEOUT_SECONDS,
    PostgresAlternatingUsersIssuer,
)
from secrets_rotation.interfaces.lambda_entrypoint import handle_rotation_event

configure_logging()

PASSWORD_LENGTH = 40


def _test_timeout() -> float:
    value = os.environ.get("TEST_TIMEOUT_SECONDS", "")
    try:
        return float(value) if value else DEFAULT_TEST_TIMEOUT_SECONDS
    except ValueError:
        raise ConfigurationError("TEST_TIMEOUT_SECONDS is not a number.") from None


def lambda_handler(event: Any, context: Any) -> None:
    suffixes = [suffix.strip() for suffix in os.environ.get("USER_SUFFIXES", "").split(",") if suffix.strip()]
    wrap = wire.tls_wrapper(os.environ.get("SSL_MODE", "verify-full"), os.environ.get("SSL_ROOT_CERT", ""))
    secrets = boto3.client("secretsmanager")
    store = SecretsManagerStore(secrets)
    issuer = PostgresAlternatingUsersIssuer(
        store,
        os.environ.get("ADMIN_SECRET_ID", ""),
        SecretsManagerRandomPassword(secrets, length=PASSWORD_LENGTH, exclude_punctuation=True),
        lambda endpoint: wire.connect(endpoint, wrap),
        suffixes=suffixes or DEFAULT_SUFFIXES,
        user_secret_id_format=os.environ.get("USER_SECRET_ID_FORMAT", ""),
        test_timeout=_test_timeout(),
    )
    handle_rotation_event(event, RotateSecret(store, issuer))
