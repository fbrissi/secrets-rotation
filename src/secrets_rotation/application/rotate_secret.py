"""The RotateSecret use case: the four Secrets Manager rotation steps over the domain ports.

Secrets Manager calls the rotation Lambda four times per rotation, with the same client request token: createSecret,
setSecret, testSecret, finishSecret. The new value is stored under AWSPENDING first and becomes AWSCURRENT only after
testSecret passes, so a failed rotation never replaces the value consumers read.
"""

import logging

from secrets_rotation.domain.errors import (
    RotationDisabledError,
    SecretNotFoundError,
    UnknownVersionError,
    VersionNotPendingError,
)
from secrets_rotation.domain.model import RotationRequest, RotationStep, SecretValue, VersionStage
from secrets_rotation.domain.ports import CredentialIssuer, SecretStore

logger = logging.getLogger(__name__)


class RotateSecret:
    def __init__(self, store: SecretStore, issuer: CredentialIssuer) -> None:
        self._store = store
        self._issuer = issuer

    def execute(self, request: RotationRequest) -> None:
        secret_id, token, step = request.secret_id, request.token, request.step

        metadata = self._store.describe(secret_id)
        if not metadata.rotation_enabled:
            raise RotationDisabledError(f"Rotation is not enabled for {secret_id}.")
        stages = metadata.stages_of(token)
        if stages is None:
            raise UnknownVersionError(f"Version {token} is not a version of {secret_id}.")
        if VersionStage.CURRENT in stages:
            logger.info("%s: version %s is already AWSCURRENT", step, token)
            return
        if VersionStage.PENDING not in stages:
            raise VersionNotPendingError(f"Version {token} of {secret_id} is not AWSPENDING.")

        logger.info("%s: %s version %s", step, secret_id, token)
        if step is RotationStep.CREATE:
            self._create(secret_id, token)
        elif step is RotationStep.SET:
            self._issuer.apply(secret_id, self._current(secret_id), self._pending(secret_id, token))
        elif step is RotationStep.TEST:
            self._issuer.verify(secret_id, self._pending(secret_id, token))
        else:
            self._finish(secret_id, token, metadata.current_version())

    def _current(self, secret_id: str) -> SecretValue:
        return self._store.get_value(secret_id, stage=VersionStage.CURRENT)

    def _pending(self, secret_id: str, token: str) -> SecretValue:
        return self._store.get_value(secret_id, stage=VersionStage.PENDING, version_id=token)

    def _create(self, secret_id: str, token: str) -> None:
        try:
            self._pending(secret_id, token)
        except SecretNotFoundError:
            pending = self._issuer.create(secret_id, self._current(secret_id))
            self._store.put_pending(secret_id, token, pending)

    def _finish(self, secret_id: str, token: str, current_version: str | None) -> None:
        previous = self._store.get_value(secret_id, version_id=current_version) if current_version else None
        self._store.move_stage(secret_id, VersionStage.CURRENT, token, current_version)
        self._issuer.clean_up(secret_id, self._current(secret_id), previous)
