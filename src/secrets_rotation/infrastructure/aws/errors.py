"""Translation of boto3 failures into domain errors that keep only the error code and message."""

from collections.abc import Callable
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from secrets_rotation.domain.errors import UpstreamError


def error_code(error: ClientError) -> str:
    return str(error.response.get("Error", {}).get("Code", ""))


def upstream_error(service: str, operation: str, error: ClientError) -> UpstreamError:
    details = error.response.get("Error", {})
    status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return UpstreamError(
        f"{service} {operation} failed: {details.get('Code', 'Unknown')}: {details.get('Message', '')}",
        status=status,
    )


def call(service: str, operation: str, method: Callable[..., Any], **kwargs: Any) -> Any:
    """Call a boto3 client method; ClientError and BotoCoreError become UpstreamError.

    BotoCoreError messages (parameter validation among them) can echo request parameters, so only the error type is
    kept.
    """
    try:
        return method(**kwargs)
    except ClientError as error:
        raise upstream_error(service, operation, error) from None
    except BotoCoreError as error:
        raise UpstreamError(f"{service} {operation} failed: {type(error).__name__}") from None
