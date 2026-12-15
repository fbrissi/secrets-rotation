import json
import urllib.error

import pytest

from secrets_rotation.domain.errors import UpstreamError
from secrets_rotation.infrastructure.cloudflare.api import API, TIMEOUT_SECONDS, CloudflareApi
from tests.fakes import FakeOpener

SENTINEL = "sentinel-cloudflare-token"


def test_builds_the_request_and_returns_the_result():
    opener = FakeOpener({("POST", "/user/tokens"): (200, {"success": True, "result": {"id": "t2"}})})
    assert CloudflareApi(opener)("POST", "/user/tokens", SENTINEL, {"name": "deploy"}) == {"id": "t2"}
    request, timeout = opener.requests[0]
    assert request.full_url == f"{API}/user/tokens"
    assert request.get_method() == "POST"
    assert request.get_header("Authorization") == f"Bearer {SENTINEL}"
    assert request.get_header("Content-type") == "application/json"
    assert json.loads(request.data) == {"name": "deploy"}
    assert timeout == TIMEOUT_SECONDS


def test_sends_no_body_without_one():
    opener = FakeOpener({("GET", "/user/tokens/verify"): (200, {"success": True, "result": {"status": "active"}})})
    assert CloudflareApi(opener)("GET", "/user/tokens/verify", "t") == {"status": "active"}
    assert opener.requests[0][0].data is None


def test_http_errors_keep_status_and_messages_only():
    body = {"success": False, "errors": [{"code": 1000, "message": "Invalid token"}, "odd"], "result": SENTINEL}
    opener = FakeOpener({("GET", "/user/tokens/x"): (403, body)})
    with pytest.raises(UpstreamError, match=r"Cloudflare GET /user/tokens/x failed with 403: Invalid token; ") as error:
        CloudflareApi(opener)("GET", "/user/tokens/x", SENTINEL)
    assert error.value.status == 403
    assert SENTINEL not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.parametrize("body", [f"<html>{SENTINEL}</html>".encode(), b"[1]", b"{}", {"errors": "nope"}])
def test_http_errors_without_messages_use_the_reason(body):
    opener = FakeOpener({("DELETE", "/user/tokens/x"): (404, body)})
    with pytest.raises(UpstreamError, match=r"failed with 404: Error$") as error:
        CloudflareApi(opener)("DELETE", "/user/tokens/x", "t")
    assert error.value.status == 404
    assert SENTINEL not in str(error.value)


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (urllib.error.URLError("Name or service not known"), "Name or service not known"),
        (TimeoutError(), "TimeoutError"),
    ],
)
def test_network_errors(error, reason):
    with pytest.raises(UpstreamError, match=f"Cloudflare GET /user/tokens failed: {reason}") as raised:
        CloudflareApi(FakeOpener(error=error))("GET", "/user/tokens", "t")
    assert raised.value.status is None


@pytest.mark.parametrize("body", [f"not json {SENTINEL}".encode(), json.dumps([SENTINEL]).encode()])
def test_malformed_success_responses(body):
    opener = FakeOpener({("GET", "/user/tokens"): (200, body)})
    with pytest.raises(UpstreamError, match="returned a malformed response") as error:
        CloudflareApi(opener)("GET", "/user/tokens", "t")
    assert SENTINEL not in str(error.value)


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"", "failed: $"),
        ({"success": False, "errors": [{"message": "quota"}], "result": SENTINEL}, "failed: quota$"),
    ],
)
def test_unsuccessful_responses(body, message):
    opener = FakeOpener({("GET", "/user/tokens"): (200, body)})
    with pytest.raises(UpstreamError, match=message) as error:
        CloudflareApi(opener)("GET", "/user/tokens", "t")
    assert SENTINEL not in str(error.value)
