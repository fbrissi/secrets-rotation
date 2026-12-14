"""Rotates a Cloudflare API token kept in a JSON secret.

Secret shape: {"token_id": "...", "token": "...", "account_id": "..."}; without "account_id" the token is a user
token. With "mode": "roll" the token rolls its own value in place (for the minter token, which only this Lambda uses);
otherwise a new token with the same policies and condition is created by the minter token, so consumers that still
hold the old value keep working until the next rotation, when the token from two rotations ago is deleted.

The minter token lives in the secret named by the minter secret id ({"token": "..."}) and needs the API Tokens write
permission of the same account (or user). Rotate it with "mode": "roll".
"""

import time
from collections.abc import Callable
from typing import Any

from secrets_rotation.domain.errors import (
    ConfigurationError,
    CredentialTestError,
    InvalidSecretValueError,
    UpstreamError,
)
from secrets_rotation.domain.model import SecretValue, VersionStage
from secrets_rotation.domain.ports import SecretStore

ROLL = "roll"
NOT_FOUND = 404

CloudflareCall = Callable[..., Any]


def _base(value: SecretValue) -> str:
    account = value.get("account_id")
    return f"/accounts/{account}/tokens" if account else "/user/tokens"


def _clean_policies(policies: Any) -> list[dict[str, Any]]:
    return [
        {
            "effect": policy["effect"],
            "resources": policy["resources"],
            "permission_groups": [{"id": group["id"]} for group in policy["permission_groups"]],
        }
        for policy in policies
    ]


class CloudflareTokenIssuer:
    """CredentialIssuer over the Cloudflare API tokens endpoints; `api(method, path, token, body=None)` returns the
    API `result`."""

    def __init__(
        self,
        store: SecretStore,
        minter_secret_id: str,
        api: CloudflareCall,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._store = store
        self._minter_secret_id = minter_secret_id
        self._api = api
        self._clock = clock

    def _minter(self) -> str:
        if not self._minter_secret_id:
            raise ConfigurationError("MINTER_SECRET_ID is not set.")
        token = self._store.get_value(self._minter_secret_id, stage=VersionStage.CURRENT).get("token")
        if not token:
            raise InvalidSecretValueError("Minter secret has no 'token'.")
        return token

    def create(self, secret_id: str, current: SecretValue) -> SecretValue:
        for key in ("token_id", "token"):
            if not current.get(key):
                raise InvalidSecretValueError(f"Secret {secret_id} has no '{key}'.")
        base = _base(current)
        if current.get("mode") == ROLL:
            rolled = self._api("PUT", f"{base}/{current['token_id']}/value", current["token"], {})
            if not isinstance(rolled, str) or not rolled:
                raise UpstreamError(f"Cloudflare PUT {base}/{current['token_id']}/value returned no token value.")
            return current.with_values({"token": rolled})

        minter = self._minter()
        path = f"{base}/{current['token_id']}"
        details = self._api("GET", path, minter)
        try:
            name = details["name"].split(" (rotated ")[0]
            policies = _clean_policies(details["policies"])
        except (AttributeError, KeyError, TypeError):
            raise UpstreamError(f"Cloudflare GET {path} returned a malformed token.") from None
        body: dict[str, Any] = {
            "name": f"{name} (rotated {time.strftime('%Y-%m-%d %H:%M', time.gmtime(self._clock()))})",
            "policies": policies,
        }
        if details.get("condition"):
            body["condition"] = details["condition"]
        created = self._api("POST", base, minter, body)
        try:
            new_values = {"token_id": created["id"], "token": created["value"]}
        except (KeyError, TypeError):
            raise UpstreamError(f"Cloudflare POST {base} returned a malformed token.") from None
        return current.with_values({**new_values, "previous_token_id": current["token_id"]})

    def apply(self, secret_id: str, current: SecretValue, pending: SecretValue) -> None:
        """Creating or rolling the token already applied it."""

    def verify(self, secret_id: str, pending: SecretValue) -> None:
        token = pending.get("token")
        if not token:
            raise InvalidSecretValueError(f"Secret {secret_id} has no 'token'.")
        result = self._api("GET", f"{_base(pending)}/verify", token)
        if not isinstance(result, dict) or result.get("status") != "active":
            raise CredentialTestError(f"New token of {secret_id} is not active.")

    def clean_up(self, secret_id: str, current: SecretValue, previous: SecretValue | None) -> None:
        if current.get("mode") == ROLL or not previous:
            return
        stale = previous.get("previous_token_id")
        if stale and stale not in (current.get("token_id"), previous.get("token_id")):
            try:
                self._api("DELETE", f"{_base(current)}/{stale}", self._minter())
            except UpstreamError as error:
                # The rotation already succeeded; a token that is already gone is fine.
                if error.status != NOT_FOUND:
                    raise
