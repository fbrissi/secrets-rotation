"""SCRAM-SHA-256 (RFC 5802, RFC 7677) as PostgreSQL uses it: the client exchange and the stored password verifier.

The verifier lets the rotator set a password without the clear text ever reaching the server, its statement log, or
pgaudit: `ALTER ROLE ... PASSWORD 'SCRAM-SHA-256$...'` stores it as is.
"""

import base64
import hashlib
import hmac
import secrets

from secrets_rotation.domain.errors import UpstreamError

MECHANISM = "SCRAM-SHA-256"
ITERATIONS = 4096
SALT_BYTES = 16
NONCE_BYTES = 18


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _hmac(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def _salted_password(password: str, salt: bytes, iterations: int) -> bytes:
    # PostgreSQL applies SASLprep and falls back to the raw bytes when it fails; generated passwords are ASCII
    # letters and digits, which SASLprep leaves unchanged.
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def password_verifier(password: str, salt: bytes | None = None, iterations: int = ITERATIONS) -> str:
    """The `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>` verifier PostgreSQL stores in pg_authid."""
    salt = salt if salt is not None else secrets.token_bytes(SALT_BYTES)
    salted = _salted_password(password, salt, iterations)
    stored_key = hashlib.sha256(_hmac(salted, b"Client Key")).digest()
    server_key = _hmac(salted, b"Server Key")
    return f"{MECHANISM}${iterations}:{_b64(salt)}${_b64(stored_key)}:{_b64(server_key)}"


def _attributes(message: str) -> dict[str, str]:
    attributes = {}
    for part in message.split(","):
        key, separator, value = part.partition("=")
        if not separator or len(key) != 1:
            raise UpstreamError("SCRAM exchange failed: malformed server message.")
        attributes[key] = value
    return attributes


class ScramClient:
    """One client side of a SCRAM-SHA-256 exchange without channel binding."""

    def __init__(self, password: str, nonce: str | None = None, username: str = "") -> None:
        self._password = password
        self._nonce = nonce or _b64(secrets.token_bytes(NONCE_BYTES))
        # PostgreSQL takes the user name from the startup message and ignores the SCRAM one, so it stays empty.
        self._client_first_bare = f"n={username},r={self._nonce}"
        self._server_signature = b""

    def __repr__(self) -> str:
        return "ScramClient()"

    def first_message(self) -> bytes:
        return f"n,,{self._client_first_bare}".encode("ascii")

    def final_message(self, server_first: bytes) -> bytes:
        try:
            server_first_text = server_first.decode("ascii")
            attributes = _attributes(server_first_text)
            nonce = attributes["r"]
            salt = base64.b64decode(attributes["s"], validate=True)
            iterations = int(attributes["i"])
        except (UnicodeDecodeError, KeyError, ValueError):
            raise UpstreamError("SCRAM exchange failed: malformed server message.") from None
        if not nonce.startswith(self._nonce) or len(nonce) == len(self._nonce) or iterations < 1:
            raise UpstreamError("SCRAM exchange failed: invalid server nonce or iteration count.")

        salted = _salted_password(self._password, salt, iterations)
        client_key = _hmac(salted, b"Client Key")
        stored_key = hashlib.sha256(client_key).digest()
        without_proof = f"c=biws,r={nonce}"
        auth_message = f"{self._client_first_bare},{server_first_text},{without_proof}".encode("ascii")
        signature = _hmac(stored_key, auth_message)
        proof = bytes(a ^ b for a, b in zip(client_key, signature, strict=True))
        self._server_signature = _hmac(_hmac(salted, b"Server Key"), auth_message)
        return f"{without_proof},p={_b64(proof)}".encode("ascii")

    def verify_server(self, server_final: bytes) -> None:
        """The server proves it knows the verifier too; an impostor endpoint fails here."""
        try:
            attributes = _attributes(server_final.decode("ascii"))
            signature = base64.b64decode(attributes["v"], validate=True)
        except (UnicodeDecodeError, KeyError, ValueError):
            raise UpstreamError("SCRAM exchange failed: the server sent no valid signature.") from None
        if not self._server_signature or not hmac.compare_digest(signature, self._server_signature):
            raise UpstreamError("SCRAM exchange failed: the server signature does not match.")
