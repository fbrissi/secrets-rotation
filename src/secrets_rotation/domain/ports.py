"""Ports the application drives. Adapters in infrastructure implement them."""

from typing import Protocol

from secrets_rotation.domain.model import SecretMetadata, SecretValue


class SecretStore(Protocol):
    """Where secrets live (Secrets Manager)."""

    def describe(self, secret_id: str) -> SecretMetadata:
        """Rotation flag and version stages of a secret."""

    def get_value(self, secret_id: str, *, stage: str | None = None, version_id: str | None = None) -> SecretValue:
        """The value at a stage and/or version; raises SecretNotFoundError when there is none."""

    def put_pending(self, secret_id: str, token: str, value: SecretValue) -> None:
        """Store `value` as version `token` with the AWSPENDING stage."""

    def move_stage(self, secret_id: str, stage: str, to_version: str, from_version: str | None) -> None:
        """Move `stage` to `to_version`, removing it from `from_version` when given."""

    def put_current(self, secret_id: str, token: str, value: SecretValue) -> None:
        """Store `value` as version `token` of another secret, directly as AWSCURRENT (a secret kept in sync by a
        rotation, not rotated itself). Idempotent for the same token and value."""


class CredentialIssuer(Protocol):
    """What a rotator does to the external system that owns the credential."""

    def create(self, secret_id: str, current: SecretValue) -> SecretValue:
        """The pending value, built from the current one; keys the rotator does not own are kept."""

    def apply(self, secret_id: str, current: SecretValue, pending: SecretValue) -> None:
        """Apply the pending value to the service when creating it did not already."""

    def verify(self, secret_id: str, pending: SecretValue) -> None:
        """Prove the pending value works; raises a RotationError otherwise."""

    def clean_up(self, secret_id: str, current: SecretValue, previous: SecretValue | None) -> None:
        """Clean up after promotion: `current` is the new value, `previous` the value it replaced."""


class ValueGenerator(Protocol):
    """A source of new random values."""

    def generate(self) -> str:
        """A new random value."""
