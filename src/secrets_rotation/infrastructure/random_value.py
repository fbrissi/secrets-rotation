"""Rotates generated values (session keys, webhook secrets, app passwords) inside a JSON secret.

The keys to regenerate are configured; other keys are kept.
"""

from collections.abc import Sequence

from secrets_rotation.domain.errors import ConfigurationError, CredentialTestError
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.domain.ports import ValueGenerator


class RandomValueIssuer:
    """CredentialIssuer that regenerates `keys` with a ValueGenerator."""

    def __init__(self, generator: ValueGenerator, keys: Sequence[str]) -> None:
        if not keys:
            raise ConfigurationError("ROTATE_KEYS is empty.")
        self._generator = generator
        self._keys = tuple(keys)

    def create(self, secret_id: str, current: SecretValue) -> SecretValue:
        return current.with_values({key: self._generator.generate() for key in self._keys})

    def apply(self, secret_id: str, current: SecretValue, pending: SecretValue) -> None:
        """Generated values need no external change."""

    def verify(self, secret_id: str, pending: SecretValue) -> None:
        missing = [key for key in self._keys if not pending.get(key)]
        if missing:
            raise CredentialTestError(f"Pending value of {secret_id} misses {', '.join(missing)}.")

    def clean_up(self, secret_id: str, current: SecretValue, previous: SecretValue | None) -> None:
        """Nothing to clean up."""
