"""Rotates a Cloudflare API token kept in a JSON secret.

Secret shape: {"token_id": "...", "token": "...", "account_id": "..."}; without "account_id" the token is a user
token. With "mode": "roll" the token rolls its own value in place (for the minter token, which only this Lambda uses);
otherwise a new token with the same policies and condition is created by the minter token, so consumers that still
hold the old value keep working until the next rotation, when the token from two rotations ago is deleted.

The minter token lives in the secret named by MINTER_SECRET_ID ({"token": "..."}) and needs the API Tokens write
permission of the same account (or user). Rotate it with "mode": "roll".
"""

import json
import os
import time
import urllib.error
import urllib.request

import boto3

from rotation import CURRENT, Rotator, RotationError, handle

API = "https://api.cloudflare.com/client/v4"


def cloudflare(method, path, token, body=None, opener=urllib.request.urlopen):
    request = urllib.request.Request(
        f"{API}{path}",
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with opener(request, timeout=30) as response:
            payload = json.loads(response.read() or b"{}")
    except urllib.error.HTTPError as error:
        # Error bodies never carry the token; keep only the Cloudflare error messages.
        try:
            errors = json.loads(error.read()).get("errors", [])
        except ValueError:
            errors = []
        messages = "; ".join(str(item.get("message", "")) for item in errors) or error.reason
        raise RotationError(f"Cloudflare {method} {path} failed with {error.code}: {messages}") from None
    if not payload.get("success", False):
        messages = "; ".join(str(item.get("message", "")) for item in payload.get("errors", []))
        raise RotationError(f"Cloudflare {method} {path} failed: {messages}")
    return payload.get("result")


def _base(value):
    account = value.get("account_id")
    return f"/accounts/{account}/tokens" if account else "/user/tokens"


def _clean_policies(policies):
    return [
        {
            "effect": policy["effect"],
            "resources": policy["resources"],
            "permission_groups": [{"id": group["id"]} for group in policy["permission_groups"]],
        }
        for policy in policies
    ]


class CloudflareTokenRotator(Rotator):
    def __init__(self, secrets, minter_secret_id, api=cloudflare, clock=time.time):
        super().__init__(secrets)
        self.minter_secret_id = minter_secret_id
        self.api = api
        self.clock = clock

    def _minter(self):
        if not self.minter_secret_id:
            raise RotationError("MINTER_SECRET_ID is not set.")
        token = self.value(self.minter_secret_id, stage=CURRENT).get("token")
        if not token:
            raise RotationError("Minter secret has no 'token'.")
        return token

    def create(self, secret_id, current):
        for key in ("token_id", "token"):
            if not current.get(key):
                raise RotationError(f"Secret {secret_id} has no '{key}'.")
        base = _base(current)
        pending = dict(current)
        if current.get("mode") == "roll":
            pending["token"] = self.api("PUT", f"{base}/{current['token_id']}/value", current["token"], {})
            return pending
        minter = self._minter()
        details = self.api("GET", f"{base}/{current['token_id']}", minter)
        name = details["name"].split(" (rotated ")[0]
        body = {
            "name": f"{name} (rotated {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self.clock()))})",
            "policies": _clean_policies(details["policies"]),
        }
        if details.get("condition"):
            body["condition"] = details["condition"]
        created = self.api("POST", base, minter, body)
        pending["token_id"] = created["id"]
        pending["token"] = created["value"]
        pending["previous_token_id"] = current["token_id"]
        return pending

    def test(self, secret_id, pending):
        result = self.api("GET", f"{_base(pending)}/verify", pending["token"])
        if (result or {}).get("status") != "active":
            raise RotationError(f"New token of {secret_id} is not active.")

    def finish(self, secret_id, current, previous):
        if current.get("mode") == "roll" or not previous:
            return
        stale = previous.get("previous_token_id")
        if stale and stale not in (current.get("token_id"), previous.get("token_id")):
            try:
                self.api("DELETE", f"{_base(current)}/{stale}", self._minter())
            except RotationError as error:
                # The rotation already succeeded; a token that is gone is fine, other errors are logged for follow-up.
                if "404" not in str(error):
                    raise


def lambda_handler(event, context):
    rotator = CloudflareTokenRotator(boto3.client("secretsmanager"), os.environ.get("MINTER_SECRET_ID", ""))
    handle(rotator, event)
