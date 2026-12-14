"""Minimal Cloudflare API client over urllib.request, with an injectable opener for tests."""

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

from secrets_rotation.domain.errors import UpstreamError

API = "https://api.cloudflare.com/client/v4"
TIMEOUT_SECONDS = 30

Opener = Callable[..., Any]


def _messages(payload: object) -> str:
    errors = payload.get("errors") if isinstance(payload, dict) else None
    if not isinstance(errors, list):
        return ""
    return "; ".join(str(item.get("message", "")) if isinstance(item, dict) else "" for item in errors)


class CloudflareApi:
    """Calls the Cloudflare v4 API and returns `result`.

    Failures raise UpstreamError with the HTTP status and the Cloudflare error messages only: request and response
    bodies can carry a token.
    """

    def __init__(self, opener: Opener = urllib.request.urlopen) -> None:
        self._opener = opener

    def __call__(self, method: str, path: str, token: str, body: object = None) -> Any:
        request = urllib.request.Request(  # noqa: S310 - the URL is the fixed https API base.
            f"{API}{path}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        )
        try:
            with self._opener(request, timeout=TIMEOUT_SECONDS) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            try:
                messages = _messages(json.loads(error.read()))
            except ValueError:
                messages = ""
            raise UpstreamError(
                f"Cloudflare {method} {path} failed with {error.code}: {messages or error.reason}",
                status=error.code,
            ) from None
        except OSError as error:
            reason = getattr(error, "reason", None) or type(error).__name__
            raise UpstreamError(f"Cloudflare {method} {path} failed: {reason}") from None
        try:
            payload = json.loads(raw or b"{}")
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            raise UpstreamError(f"Cloudflare {method} {path} returned a malformed response.")
        if not payload.get("success", False):
            raise UpstreamError(f"Cloudflare {method} {path} failed: {_messages(payload)}")
        return payload.get("result")
