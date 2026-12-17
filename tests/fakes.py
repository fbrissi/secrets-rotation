"""Test doubles shared by the test layers. Nothing here talks to AWS or Cloudflare."""

import io
import json
import urllib.error
from typing import Any

from botocore.exceptions import ClientError

from secrets_rotation.domain.errors import SecretNotFoundError
from secrets_rotation.domain.model import SecretMetadata, SecretValue, VersionStage

CURRENT = VersionStage.CURRENT.value
PENDING = VersionStage.PENDING.value
PREVIOUS = VersionStage.PREVIOUS.value
STEPS = ("createSecret", "setSecret", "testSecret", "finishSecret")


def client_error(operation: str, code: str, message: str = "upstream failure", status: int = 400) -> ClientError:
    return ClientError(
        {"Error": {"Code": code, "Message": message}, "ResponseMetadata": {"HTTPStatusCode": status}},
        operation,
    )


class _Versions:
    """Secrets with versions and stages, as Secrets Manager keeps them. A pending version may have no value yet."""

    def __init__(self) -> None:
        self.store: dict[str, dict[str, dict[str, Any]]] = {}
        # Secret id (an ARN in rotation events) to secret name, for DescribeSecret.
        self.names: dict[str, str] = {}

    def add(self, secret_id: str, value: Any, version: str = "v1") -> None:
        text = value if isinstance(value, str) else json.dumps(value)
        self.store.setdefault(secret_id, {})[version] = {"value": text, "stages": [CURRENT]}

    def start(self, secret_id: str, token: str) -> None:
        self.store[secret_id][token] = {"value": None, "stages": [PENDING]}

    def stages(self, secret_id: str) -> dict[str, list[str]]:
        return {version: list(data["stages"]) for version, data in self.store[secret_id].items()}

    def find(self, secret_id: str, version_id: str | None, stage: str | None) -> str | None:
        for version, data in self.store.get(secret_id, {}).items():
            if version_id and version != version_id:
                continue
            if stage and stage not in data["stages"]:
                continue
            return data["value"]
        return None

    def put(self, secret_id: str, token: str, text: str, stages: list[str]) -> None:
        versions = self.store.setdefault(secret_id, {})
        if CURRENT in stages:
            for data in versions.values():
                if PREVIOUS in data["stages"]:
                    data["stages"].remove(PREVIOUS)
                if CURRENT in data["stages"]:
                    data["stages"].remove(CURRENT)
                    data["stages"].append(PREVIOUS)
        versions[token] = {"value": text, "stages": list(stages)}

    def move(self, secret_id: str, stage: str, to_version: str, from_version: str | None) -> None:
        versions = self.store[secret_id]
        for data in versions.values():
            if PREVIOUS in data["stages"]:
                data["stages"].remove(PREVIOUS)
        if from_version:
            versions[from_version]["stages"].remove(stage)
            versions[from_version]["stages"].append(PREVIOUS)
        versions[to_version]["stages"] = [stage]

    def current(self, secret_id: str) -> dict[str, Any]:
        return json.loads(self.find(secret_id, None, CURRENT))


class InMemoryStore(_Versions):
    """The SecretStore port in memory, for application and issuer tests."""

    def __init__(self, rotation: bool = True) -> None:
        super().__init__()
        self.rotation = rotation
        self.calls: list[tuple[Any, ...]] = []

    def describe(self, secret_id: str) -> SecretMetadata:
        self.calls.append(("describe", secret_id))
        return SecretMetadata(self.rotation, self.stages(secret_id), self.names.get(secret_id, ""))

    def get_value(self, secret_id: str, *, stage: str | None = None, version_id: str | None = None) -> SecretValue:
        self.calls.append(("get_value", secret_id, stage, version_id))
        text = self.find(secret_id, version_id, stage)
        if text is None:
            raise SecretNotFoundError(f"Secret {secret_id} has no value for that version or stage.")
        return SecretValue.from_json(text, secret_id)

    def put_pending(self, secret_id: str, token: str, value: SecretValue) -> None:
        self.calls.append(("put_pending", secret_id, token))
        self.put(secret_id, token, value.to_json(), [PENDING])

    def move_stage(self, secret_id: str, stage: str, to_version: str, from_version: str | None) -> None:
        self.calls.append(("move_stage", secret_id, stage, to_version, from_version))
        self.move(secret_id, stage, to_version, from_version)

    def put_current(self, secret_id: str, token: str, value: SecretValue) -> None:
        self.calls.append(("put_current", secret_id, token))
        self.put(secret_id, token, value.to_json(), [CURRENT])


class FakeSecretsManager(_Versions):
    """A boto3 `secretsmanager` client in memory; `fail` maps an operation name to the ClientError it raises."""

    def __init__(self, rotation: bool = True, password: str = "generated") -> None:
        super().__init__()
        self.rotation = rotation
        self.password = password
        self.counter = 0
        self.fail: dict[str, Exception] = {}

    def _check(self, operation: str) -> None:
        if operation in self.fail:
            raise self.fail[operation]

    def describe_secret(self, SecretId: str) -> dict[str, Any]:
        self._check("DescribeSecret")
        return {
            "Name": self.names.get(SecretId, SecretId),
            "RotationEnabled": self.rotation,
            "VersionIdsToStages": self.stages(SecretId),
        }

    def get_secret_value(self, SecretId: str, VersionId: str | None = None, VersionStage: str | None = None) -> dict:
        self._check("GetSecretValue")
        text = self.find(SecretId, VersionId, VersionStage)
        if text is None:
            raise client_error("GetSecretValue", "ResourceNotFoundException", "Secrets Manager can't find it.")
        return {"SecretString": text}

    def put_secret_value(self, SecretId: str, ClientRequestToken: str, SecretString: str, VersionStages: list) -> None:
        self._check("PutSecretValue")
        self.put(SecretId, ClientRequestToken, SecretString, VersionStages)

    def update_secret_version_stage(
        self, SecretId: str, VersionStage: str, MoveToVersionId: str, RemoveFromVersionId: str | None = None
    ) -> None:
        self._check("UpdateSecretVersionStage")
        self.move(SecretId, VersionStage, MoveToVersionId, RemoveFromVersionId)

    def get_random_password(self, PasswordLength: int, ExcludePunctuation: bool) -> dict[str, str]:
        self._check("GetRandomPassword")
        self.counter += 1
        return {"RandomPassword": f"{self.password}-{self.counter}-{PasswordLength}"}


class FakeIam:
    """A boto3 `iam` client in memory."""

    def __init__(self, keys: list[str], secret: str = "secret") -> None:
        self.keys = list(keys)
        self.secret = secret
        self.created = 0
        self.fail: dict[str, Exception] = {}

    def _check(self, operation: str) -> None:
        if operation in self.fail:
            raise self.fail[operation]

    def list_access_keys(self, UserName: str) -> dict[str, Any]:
        self._check("ListAccessKeys")
        return {"AccessKeyMetadata": [{"AccessKeyId": key} for key in self.keys]}

    def delete_access_key(self, UserName: str, AccessKeyId: str) -> None:
        self._check("DeleteAccessKey")
        self.keys.remove(AccessKeyId)

    def create_access_key(self, UserName: str) -> dict[str, Any]:
        self._check("CreateAccessKey")
        self.created += 1
        key = f"AKIANEW{self.created}"
        self.keys.append(key)
        return {"AccessKey": {"AccessKeyId": key, "SecretAccessKey": f"{self.secret}-{self.created}"}}


class FakeSts:
    """A boto3 `sts` client: returns `arn`, or raises `error` for the first `failures` calls (all when None)."""

    def __init__(self, arn: str = "arn:aws:iam::123456789012:user/mailer", error: Exception | None = None) -> None:
        self.arn = arn
        self.error = error
        self.calls = 0

    def get_caller_identity(self) -> dict[str, str]:
        self.calls += 1
        if self.error is not None:
            raise self.error
        return {"Arn": self.arn}


class FakeResponse(io.BytesIO):
    pass


class FakeOpener:
    """A urllib opener: `routes` maps (method, path) to (status, body). Records the requests it gets."""

    def __init__(self, routes: dict[tuple[str, str], tuple[int, Any]] | None = None, error: Exception | None = None):
        self.routes = routes or {}
        self.error = error
        self.requests: list[Any] = []

    def __call__(self, request: Any, timeout: float) -> FakeResponse:
        self.requests.append((request, timeout))
        if self.error is not None:
            raise self.error
        path = request.full_url.removeprefix("https://api.cloudflare.com/client/v4")
        status, body = self.routes[(request.get_method(), path)]
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        if status >= 400:
            raise urllib.error.HTTPError(request.full_url, status, "Error", {}, io.BytesIO(raw))
        return FakeResponse(raw)
