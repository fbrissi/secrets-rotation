"""Lambda entrypoint: maps the Secrets Manager rotation event to the RotateSecret use case."""

from collections.abc import Mapping
from typing import Any

from secrets_rotation.application.rotate_secret import RotateSecret
from secrets_rotation.domain.errors import MalformedEventError
from secrets_rotation.domain.model import RotationRequest, RotationStep


def parse_event(event: Any) -> RotationRequest:
    if not isinstance(event, Mapping):
        raise MalformedEventError("Rotation event is not an object.")
    for key in ("SecretId", "ClientRequestToken", "Step"):
        if key not in event:
            raise MalformedEventError(f"Rotation event has no {key}.")
    return RotationRequest(
        secret_id=event["SecretId"],
        token=event["ClientRequestToken"],
        step=RotationStep.parse(event["Step"]),
    )


def handle_rotation_event(event: Any, use_case: RotateSecret) -> None:
    use_case.execute(parse_event(event))
