"""Domain errors. Messages carry secret ids, version ids, and key names only, never a secret value."""


class RotationError(Exception):
    """A rotation step that must fail: Secrets Manager retries it and keeps AWSCURRENT in place."""


class MalformedEventError(RotationError):
    """The rotation event misses SecretId, ClientRequestToken, or Step."""


class UnknownStepError(RotationError):
    """The rotation event names a step that is not one of the four Secrets Manager steps."""


class RotationDisabledError(RotationError):
    """Rotation is not enabled for the secret."""


class UnknownVersionError(RotationError):
    """The client request token is not a version of the secret."""


class VersionNotPendingError(RotationError):
    """The client request token is not the AWSPENDING version of the secret."""


class InvalidSecretValueError(RotationError):
    """A secret value is not a JSON object, or misses a key its rotator needs."""


class SecretNotFoundError(RotationError):
    """The secret, version, or stage has no value."""


class ConfigurationError(RotationError):
    """The rotator is not configured (for example an empty ROTATE_KEYS or a missing MINTER_SECRET_ID)."""


class CredentialTestError(RotationError):
    """The pending credential does not work."""


class UpstreamError(RotationError):
    """An AWS or third-party API call failed; keeps the upstream status, error code, and message only."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status
