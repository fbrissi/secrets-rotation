"""Shared AWS Secrets Manager rotation flow.

Secrets Manager calls the rotation Lambda four times per rotation, with the same ClientRequestToken:
createSecret, setSecret, testSecret, finishSecret. The new value is stored under AWSPENDING first and becomes
AWSCURRENT only after testSecret passes, so a failed rotation never replaces the value consumers read.

Each rotator implements a `Rotator` subclass; `handle` validates the event and dispatches the step.
"""

import json
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

CURRENT = "AWSCURRENT"
PENDING = "AWSPENDING"
PREVIOUS = "AWSPREVIOUS"
STEPS = ("createSecret", "setSecret", "testSecret", "finishSecret")


class RotationError(Exception):
    """A rotation step that must fail (Secrets Manager retries and keeps AWSCURRENT)."""


class Rotator:
    """Base rotator. Values are JSON objects; never log them."""

    def __init__(self, secrets):
        self.secrets = secrets

    # Steps a rotator implements. `current` and `pending` are the parsed JSON values.
    def create(self, secret_id, current):
        raise NotImplementedError

    def set(self, secret_id, current, pending):
        """Apply the pending value to the service when creating it did not already."""

    def test(self, secret_id, pending):
        """Prove the pending value works."""

    def finish(self, secret_id, current, previous):
        """Clean up after promotion; `current` is the new value, `previous` the value it replaced."""

    # Helpers.
    def value(self, secret_id, stage=None, version_id=None):
        kwargs = {"SecretId": secret_id}
        if version_id:
            kwargs["VersionId"] = version_id
        if stage:
            kwargs["VersionStage"] = stage
        response = self.secrets.get_secret_value(**kwargs)
        try:
            parsed = json.loads(response["SecretString"])
        except (KeyError, ValueError) as error:
            raise RotationError(f"Secret {secret_id} is not a JSON object.") from error
        if not isinstance(parsed, dict):
            raise RotationError(f"Secret {secret_id} is not a JSON object.")
        return parsed

    def maybe_value(self, secret_id, stage=None, version_id=None):
        try:
            return self.value(secret_id, stage=stage, version_id=version_id)
        except self.secrets.exceptions.ResourceNotFoundException:
            return None


def handle(rotator, event):
    secret_id = event["SecretId"]
    token = event["ClientRequestToken"]
    step = event["Step"]
    if step not in STEPS:
        raise RotationError(f"Unknown step {step}.")

    metadata = rotator.secrets.describe_secret(SecretId=secret_id)
    if not metadata.get("RotationEnabled"):
        raise RotationError(f"Rotation is not enabled for {secret_id}.")
    stages = metadata.get("VersionIdsToStages", {})
    if token not in stages:
        raise RotationError(f"Version {token} is not a version of {secret_id}.")
    if CURRENT in stages[token]:
        logger.info("%s: version %s is already AWSCURRENT", step, token)
        return
    if PENDING not in stages[token]:
        raise RotationError(f"Version {token} of {secret_id} is not AWSPENDING.")

    logger.info("%s: %s version %s", step, secret_id, token)
    if step == "createSecret":
        if rotator.maybe_value(secret_id, stage=PENDING, version_id=token) is not None:
            return
        current = rotator.value(secret_id, stage=CURRENT)
        pending = rotator.create(secret_id, current)
        rotator.secrets.put_secret_value(
            SecretId=secret_id,
            ClientRequestToken=token,
            SecretString=json.dumps(pending),
            VersionStages=[PENDING],
        )
    elif step == "setSecret":
        rotator.set(secret_id, rotator.value(secret_id, stage=CURRENT), rotator.value(secret_id, stage=PENDING, version_id=token))
    elif step == "testSecret":
        rotator.test(secret_id, rotator.value(secret_id, stage=PENDING, version_id=token))
    else:
        current_version = next((version for version, labels in stages.items() if CURRENT in labels), None)
        previous = rotator.value(secret_id, version_id=current_version) if current_version else None
        promote = {"SecretId": secret_id, "VersionStage": CURRENT, "MoveToVersionId": token}
        if current_version:
            promote["RemoveFromVersionId"] = current_version
        rotator.secrets.update_secret_version_stage(**promote)
        rotator.finish(secret_id, rotator.value(secret_id, stage=CURRENT), previous)
