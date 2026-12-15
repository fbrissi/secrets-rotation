"""Composition root of the cloudflare_token rotator.

Environment: MINTER_SECRET_ID, the secret holding the minter token ({"token": "..."}); empty for a secret in roll
mode.
"""

import os
from typing import Any

import boto3

from secrets_rotation.application.rotate_secret import RotateSecret
from secrets_rotation.composition.runtime import configure_logging
from secrets_rotation.infrastructure.aws.secrets_manager import SecretsManagerStore
from secrets_rotation.infrastructure.cloudflare.api import CloudflareApi
from secrets_rotation.infrastructure.cloudflare.token_issuer import CloudflareTokenIssuer
from secrets_rotation.interfaces.lambda_entrypoint import handle_rotation_event

configure_logging()


def lambda_handler(event: Any, context: Any) -> None:
    store = SecretsManagerStore(boto3.client("secretsmanager"))
    issuer = CloudflareTokenIssuer(store, os.environ.get("MINTER_SECRET_ID", ""), CloudflareApi())
    handle_rotation_event(event, RotateSecret(store, issuer))
