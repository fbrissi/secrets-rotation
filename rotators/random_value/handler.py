"""Rotates generated values (session keys, webhook secrets, app passwords) inside a JSON secret.

The keys to regenerate come from ROTATE_KEYS (comma-separated); other keys are kept. Values come from
Secrets Manager GetRandomPassword, so the Lambda needs `secretsmanager:GetRandomPassword`.
"""

import os

import boto3

from rotation import Rotator, RotationError, handle


class RandomValueRotator(Rotator):
    def __init__(self, secrets, keys, length=48, exclude_punctuation=True):
        super().__init__(secrets)
        if not keys:
            raise RotationError("ROTATE_KEYS is empty.")
        self.keys = keys
        self.length = length
        self.exclude_punctuation = exclude_punctuation

    def create(self, secret_id, current):
        pending = dict(current)
        for key in self.keys:
            pending[key] = self.secrets.get_random_password(
                PasswordLength=self.length,
                ExcludePunctuation=self.exclude_punctuation,
            )["RandomPassword"]
        return pending

    def test(self, secret_id, pending):
        missing = [key for key in self.keys if not pending.get(key)]
        if missing:
            raise RotationError(f"Pending value of {secret_id} misses {', '.join(missing)}.")


def lambda_handler(event, context):
    keys = [key.strip() for key in os.environ.get("ROTATE_KEYS", "").split(",") if key.strip()]
    rotator = RandomValueRotator(
        boto3.client("secretsmanager"),
        keys,
        length=int(os.environ.get("VALUE_LENGTH", "48")),
        exclude_punctuation=os.environ.get("EXCLUDE_PUNCTUATION", "true").lower() == "true",
    )
    handle(rotator, event)
