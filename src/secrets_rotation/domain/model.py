"""Rotation steps, version stages, and the value objects of a rotation."""

import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from secrets_rotation.domain.errors import InvalidSecretValueError, MalformedEventError, UnknownStepError


class RotationStep(StrEnum):
    """The four steps Secrets Manager invokes, in order, with the same client request token."""

    CREATE = "createSecret"
    SET = "setSecret"
    TEST = "testSecret"
    FINISH = "finishSecret"

    @classmethod
    def parse(cls, value: object) -> "RotationStep":
        try:
            return cls(value)
        except ValueError:
            raise UnknownStepError(f"Unknown step {value}.") from None


class VersionStage(StrEnum):
    CURRENT = "AWSCURRENT"
    PENDING = "AWSPENDING"
    PREVIOUS = "AWSPREVIOUS"


def _required_text(name: str, value: object) -> str:
    if not isinstance(value, str) or not value:
        raise MalformedEventError(f"Rotation event has no {name}.")
    return value


@dataclass(frozen=True)
class RotationRequest:
    """One rotation step for one version (the client request token) of one secret."""

    secret_id: str
    token: str
    step: RotationStep

    def __post_init__(self) -> None:
        _required_text("SecretId", self.secret_id)
        _required_text("ClientRequestToken", self.token)
        if not isinstance(self.step, RotationStep):
            raise UnknownStepError(f"Unknown step {self.step}.")


@dataclass(frozen=True)
class SecretValue:
    """A secret value: a JSON object. Its repr shows the key names only, never the values."""

    _data: Mapping[str, Any] = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self._data, Mapping):
            raise InvalidSecretValueError("A secret value must be a JSON object.")
        object.__setattr__(self, "_data", dict(self._data))

    @classmethod
    def from_json(cls, text: object, secret_id: str) -> "SecretValue":
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError):
            raise InvalidSecretValueError(f"Secret {secret_id} is not a JSON object.") from None
        if not isinstance(parsed, dict):
            raise InvalidSecretValueError(f"Secret {secret_id} is not a JSON object.")
        return cls(parsed)

    def to_json(self) -> str:
        return json.dumps(self._data)

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __contains__(self, key: object) -> bool:
        return key in self._data

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def as_dict(self) -> dict[str, Any]:
        return dict(self._data)

    def with_values(self, values: Mapping[str, Any]) -> "SecretValue":
        """A copy with `values` set; keys a rotator does not own are kept."""
        return SecretValue({**self._data, **values})

    def __repr__(self) -> str:
        return f"SecretValue(keys={sorted(self._data)})"


@dataclass(frozen=True)
class SecretMetadata:
    """What DescribeSecret tells a rotation: whether rotation is on, the stages of each version, and the secret name
    (rotation events carry the ARN)."""

    rotation_enabled: bool
    version_stages: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    name: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "version_stages",
            {version: tuple(stages) for version, stages in self.version_stages.items()},
        )

    def stages_of(self, version_id: str) -> tuple[str, ...] | None:
        return self.version_stages.get(version_id)

    def current_version(self) -> str | None:
        return next(
            (version for version, stages in self.version_stages.items() if VersionStage.CURRENT in stages),
            None,
        )
