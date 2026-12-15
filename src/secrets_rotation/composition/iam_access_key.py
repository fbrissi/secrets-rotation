"""Composition root of the iam_access_key rotator. It reads no environment configuration."""

from typing import Any

import boto3

from secrets_rotation.application.rotate_secret import RotateSecret
from secrets_rotation.composition.runtime import configure_logging
from secrets_rotation.infrastructure.aws.iam_access_key import IamAccessKeyIssuer
from secrets_rotation.infrastructure.aws.secrets_manager import SecretsManagerStore
from secrets_rotation.interfaces.lambda_entrypoint import handle_rotation_event

configure_logging()


def sts_client(access_key_id: str, secret_access_key: str) -> Any:
    return boto3.client("sts", aws_access_key_id=access_key_id, aws_secret_access_key=secret_access_key)


def lambda_handler(event: Any, context: Any) -> None:
    issuer = IamAccessKeyIssuer(boto3.client("iam"), sts_client)
    handle_rotation_event(event, RotateSecret(SecretsManagerStore(boto3.client("secretsmanager")), issuer))
