"""Rotates the access key of an IAM user kept in a JSON secret.

Secret shape: {"user": "<iam user name>", "access_key_id": "...", "secret_access_key": "..."}. Other keys (for
example an SES SMTP password derived elsewhere) are kept.

IAM allows two keys per user, so the user always keeps the current key and the new one: createSecret deletes any key
that is not the current one before creating the new key, and finishSecret deletes keys other than the new current
and the previous one. Consumers that cache the old key keep working until the next rotation.
"""

import time
from collections.abc import Callable
from typing import Any

from secrets_rotation.domain.errors import CredentialTestError, InvalidSecretValueError, UpstreamError
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.aws.errors import call

SERVICE = "IAM"
TEST_ATTEMPTS = 6
TEST_DELAY_SECONDS = 5

StsFactory = Callable[[str, str], Any]


def _required(value: SecretValue, key: str, secret_id: str) -> str:
    item = value.get(key)
    if not item:
        raise InvalidSecretValueError(f"Secret {secret_id} has no '{key}'.")
    return item


class IamAccessKeyIssuer:
    """CredentialIssuer over a boto3 `iam` client; `sts_factory(access_key_id, secret_access_key)` builds the STS
    client that proves the new key works."""

    def __init__(self, iam: Any, sts_factory: StsFactory, sleep: Callable[[float], None] = time.sleep) -> None:
        self._iam = iam
        self._sts_factory = sts_factory
        self._sleep = sleep

    def _key_ids(self, user: str) -> list[str]:
        response = call(SERVICE, "ListAccessKeys", self._iam.list_access_keys, UserName=user)
        try:
            return [key["AccessKeyId"] for key in response["AccessKeyMetadata"]]
        except (KeyError, TypeError):
            raise UpstreamError(f"{SERVICE} ListAccessKeys returned a malformed response.") from None

    def _delete(self, user: str, access_key_id: str) -> None:
        call(SERVICE, "DeleteAccessKey", self._iam.delete_access_key, UserName=user, AccessKeyId=access_key_id)

    def create(self, secret_id: str, current: SecretValue) -> SecretValue:
        user = _required(current, "user", secret_id)
        for key_id in self._key_ids(user):
            if key_id != current.get("access_key_id"):
                self._delete(user, key_id)
        response = call(SERVICE, "CreateAccessKey", self._iam.create_access_key, UserName=user)
        try:
            created = response["AccessKey"]
            new_values = {"access_key_id": created["AccessKeyId"], "secret_access_key": created["SecretAccessKey"]}
        except (KeyError, TypeError):
            raise UpstreamError(f"{SERVICE} CreateAccessKey returned a malformed response.") from None
        return current.with_values(new_values)

    def apply(self, secret_id: str, current: SecretValue, pending: SecretValue) -> None:
        """Creating the key already applied it."""

    def verify(self, secret_id: str, pending: SecretValue) -> None:
        user = _required(pending, "user", secret_id)
        access_key_id = _required(pending, "access_key_id", secret_id)
        secret_access_key = _required(pending, "secret_access_key", secret_id)
        # New IAM keys take a few seconds to propagate.
        attempt = 1
        while True:
            try:
                arn = self._sts_factory(access_key_id, secret_access_key).get_caller_identity()["Arn"]
                break
            except Exception:  # Propagation errors vary: retry, then fail without the upstream details.
                if attempt >= TEST_ATTEMPTS:
                    raise CredentialTestError(f"New key of {secret_id} did not authenticate.") from None
                attempt += 1
                self._sleep(TEST_DELAY_SECONDS)
        if not str(arn).endswith(f"/{user}"):
            raise CredentialTestError(f"New key of {secret_id} belongs to another identity.")

    def clean_up(self, secret_id: str, current: SecretValue, previous: SecretValue | None) -> None:
        user = _required(current, "user", secret_id)
        keep = {current.get("access_key_id"), previous.get("access_key_id") if previous else None}
        for key_id in self._key_ids(user):
            if key_id not in keep:
                self._delete(user, key_id)
