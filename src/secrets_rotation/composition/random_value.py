"""Composition root of the random_value rotator.

Environment: ROTATE_KEYS (comma-separated keys to regenerate), VALUE_LENGTH (default 48), and EXCLUDE_PUNCTUATION
(default true). Values come from Secrets Manager GetRandomPassword, so the Lambda needs
`secretsmanager:GetRandomPassword`.
"""

import os
from typing import Any

import boto3

from secrets_rotation.application.rotate_secret import RotateSecret
from secrets_rotation.composition.runtime import configure_logging
from secrets_rotation.infrastructure.aws.secrets_manager import SecretsManagerRandomPassword, SecretsManagerStore
from secrets_rotation.infrastructure.random_value import RandomValueIssuer
from secrets_rotation.interfaces.lambda_entrypoint import handle_rotation_event

configure_logging()


def lambda_handler(event: Any, context: Any) -> None:
    keys = [key.strip() for key in os.environ.get("ROTATE_KEYS", "").split(",") if key.strip()]
    secrets = boto3.client("secretsmanager")
    generator = SecretsManagerRandomPassword(
        secrets,
        length=int(os.environ.get("VALUE_LENGTH", "48")),
        exclude_punctuation=os.environ.get("EXCLUDE_PUNCTUATION", "true").lower() == "true",
    )
    issuer = RandomValueIssuer(generator, keys)
    handle_rotation_event(event, RotateSecret(SecretsManagerStore(secrets), issuer))
