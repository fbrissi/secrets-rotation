"""Rotates the access key of an IAM user kept in a JSON secret.

Secret shape: {"user": "<iam user name>", "access_key_id": "...", "secret_access_key": "..."}.
Other keys (for example an SES SMTP password derived elsewhere) are kept.

IAM allows two keys per user, so the user always keeps the current key and the new one: createSecret deletes any key
that is not the current one before creating the new key, and finishSecret deletes keys other than the new current
and the previous one. Consumers that cache the old key keep working until the next rotation.
"""

import time

import boto3

from rotation import Rotator, RotationError, handle

TEST_ATTEMPTS = 6
TEST_DELAY_SECONDS = 5


class IamAccessKeyRotator(Rotator):
    def __init__(self, secrets, iam, sts_factory, sleep=time.sleep):
        super().__init__(secrets)
        self.iam = iam
        self.sts_factory = sts_factory
        self.sleep = sleep

    def _user(self, value, secret_id):
        user = value.get("user")
        if not user:
            raise RotationError(f"Secret {secret_id} has no 'user'.")
        return user

    def create(self, secret_id, current):
        user = self._user(current, secret_id)
        keys = self.iam.list_access_keys(UserName=user)["AccessKeyMetadata"]
        for key in keys:
            if key["AccessKeyId"] != current.get("access_key_id"):
                self.iam.delete_access_key(UserName=user, AccessKeyId=key["AccessKeyId"])
        created = self.iam.create_access_key(UserName=user)["AccessKey"]
        pending = dict(current)
        pending["access_key_id"] = created["AccessKeyId"]
        pending["secret_access_key"] = created["SecretAccessKey"]
        return pending

    def test(self, secret_id, pending):
        # New IAM keys take a few seconds to propagate.
        for attempt in range(TEST_ATTEMPTS):
            try:
                sts = self.sts_factory(pending["access_key_id"], pending["secret_access_key"])
                identity = sts.get_caller_identity()
                if not identity["Arn"].endswith(f"/{pending['user']}"):
                    raise RotationError(f"New key of {secret_id} belongs to another identity.")
                return
            except RotationError:
                raise
            except Exception:  # noqa: BLE001 - propagation errors vary; retry then fail.
                if attempt == TEST_ATTEMPTS - 1:
                    raise RotationError(f"New key of {secret_id} did not authenticate.") from None
                self.sleep(TEST_DELAY_SECONDS)

    def finish(self, secret_id, current, previous):
        user = self._user(current, secret_id)
        keep = {current.get("access_key_id"), (previous or {}).get("access_key_id")}
        for key in self.iam.list_access_keys(UserName=user)["AccessKeyMetadata"]:
            if key["AccessKeyId"] not in keep:
                self.iam.delete_access_key(UserName=user, AccessKeyId=key["AccessKeyId"])


def _sts(access_key_id, secret_access_key):
    return boto3.client("sts", aws_access_key_id=access_key_id, aws_secret_access_key=secret_access_key)


def lambda_handler(event, context):
    handle(IamAccessKeyRotator(boto3.client("secretsmanager"), boto3.client("iam"), _sts), event)
