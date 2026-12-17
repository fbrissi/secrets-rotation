"""Secrets Manager adapters: the SecretStore and the GetRandomPassword value generator."""

from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from secrets_rotation.domain.errors import SecretNotFoundError, UpstreamError
from secrets_rotation.domain.model import SecretMetadata, SecretValue, VersionStage
from secrets_rotation.infrastructure.aws.errors import call, error_code, upstream_error

SERVICE = "Secrets Manager"


class SecretsManagerStore:
    """SecretStore over a boto3 `secretsmanager` client."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def describe(self, secret_id: str) -> SecretMetadata:
        response = call(SERVICE, "DescribeSecret", self._client.describe_secret, SecretId=secret_id)
        return SecretMetadata(
            rotation_enabled=bool(response.get("RotationEnabled")),
            version_stages=response.get("VersionIdsToStages", {}),
            name=str(response.get("Name") or ""),
        )

    def get_value(self, secret_id: str, *, stage: str | None = None, version_id: str | None = None) -> SecretValue:
        kwargs = {"SecretId": secret_id}
        if version_id:
            kwargs["VersionId"] = version_id
        if stage:
            kwargs["VersionStage"] = str(stage)
        try:
            response = self._client.get_secret_value(**kwargs)
        except ClientError as error:
            if error_code(error) == "ResourceNotFoundException":
                raise SecretNotFoundError(f"Secret {secret_id} has no value for that version or stage.") from None
            raise upstream_error(SERVICE, "GetSecretValue", error) from None
        except BotoCoreError as error:
            raise UpstreamError(f"{SERVICE} GetSecretValue failed: {type(error).__name__}") from None
        return SecretValue.from_json(response.get("SecretString"), secret_id)

    def put_pending(self, secret_id: str, token: str, value: SecretValue) -> None:
        call(
            SERVICE,
            "PutSecretValue",
            self._client.put_secret_value,
            SecretId=secret_id,
            ClientRequestToken=token,
            SecretString=value.to_json(),
            VersionStages=[VersionStage.PENDING.value],
        )

    def put_current(self, secret_id: str, token: str, value: SecretValue) -> None:
        call(
            SERVICE,
            "PutSecretValue",
            self._client.put_secret_value,
            SecretId=secret_id,
            ClientRequestToken=token,
            SecretString=value.to_json(),
            VersionStages=[VersionStage.CURRENT.value],
        )

    def move_stage(self, secret_id: str, stage: str, to_version: str, from_version: str | None) -> None:
        kwargs = {"SecretId": secret_id, "VersionStage": str(stage), "MoveToVersionId": to_version}
        if from_version:
            kwargs["RemoveFromVersionId"] = from_version
        call(SERVICE, "UpdateSecretVersionStage", self._client.update_secret_version_stage, **kwargs)


class SecretsManagerRandomPassword:
    """ValueGenerator over Secrets Manager GetRandomPassword."""

    def __init__(self, client: Any, length: int = 48, exclude_punctuation: bool = True) -> None:
        self._client = client
        self._length = length
        self._exclude_punctuation = exclude_punctuation

    def generate(self) -> str:
        response = call(
            SERVICE,
            "GetRandomPassword",
            self._client.get_random_password,
            PasswordLength=self._length,
            ExcludePunctuation=self._exclude_punctuation,
        )
        value = response.get("RandomPassword")
        if not isinstance(value, str) or not value:
            raise UpstreamError(f"{SERVICE} GetRandomPassword returned no password.")
        return value
