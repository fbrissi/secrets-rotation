"""An in-memory PostgreSQL server speaking enough of the frontend/backend protocol for the rotator's client.

It checks logins against SCRAM-SHA-256 verifiers the way PostgreSQL does, so a test that rotates and then logs in
proves the verifier the rotator sent is right. Nothing here opens a socket.
"""

import base64
import hashlib
import hmac
import re
import struct
from dataclasses import dataclass, field
from typing import Any

from secrets_rotation.infrastructure.postgres.scram import password_verifier

SSL_REQUEST = struct.pack("!II", 8, 80877103)


def _hmac(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha256).digest()


def message(kind: bytes, payload: bytes = b"") -> bytes:
    return kind + struct.pack("!I", len(payload) + 4) + payload


def auth(code: int, data: bytes = b"") -> bytes:
    return message(b"R", struct.pack("!I", code) + data)


def error(code: str, text: str = "failure") -> bytes:
    return message(b"E", b"SERROR\x00C" + code.encode() + b"\x00M" + text.encode() + b"\x00\x00")


def data_row(*values: str | None) -> bytes:
    payload = struct.pack("!H", len(values))
    for value in values:
        if value is None:
            payload += struct.pack("!i", -1)
        else:
            raw = value.encode()
            payload += struct.pack("!i", len(raw)) + raw
    return message(b"D", payload)


READY = message(b"Z", b"I")


@dataclass
class Role:
    login: bool = True
    verifier: str | None = None
    password: str | None = None  # clear text, only for md5 and cleartext logins


@dataclass
class FakePostgres:
    """Server state shared by every connection. `auth_method`: scram, md5, cleartext, trust, or a raw code."""

    roles: dict[str, Role] = field(default_factory=dict)
    auth_method: Any = "scram"
    tls: bool = True
    standard_conforming_strings: str = "on"
    tamper_server_signature: bool = False
    statements: list[str] = field(default_factory=list)
    logins: list[str] = field(default_factory=list)
    fail_logins: int = 0
    sockets: list["FakeSocket"] = field(default_factory=list)

    def add_role(self, name: str, password: str | None = None, login: bool = True) -> None:
        verifier = password_verifier(password) if password is not None else None
        self.roles[name] = Role(login=login, verifier=verifier, password=password)

    def socket(self, address: tuple[str, int], timeout: float) -> "FakeSocket":
        sock = FakeSocket(self, address)
        self.sockets.append(sock)
        return sock

    def query(self, user: str, sql: str) -> bytes:
        self.statements.append(sql)
        match = re.fullmatch(r"SELECT 1 FROM pg_catalog\.pg_roles WHERE rolname = '((?:[^']|'')*)'", sql)
        if match:
            name = match.group(1).replace("''", "'")
            rows = data_row("1") if name in self.roles else b""
            return message(b"T", b"") + rows + message(b"C", b"SELECT\x00") + READY
        match = re.fullmatch(r"ALTER ROLE \"((?:[^\"]|\"\")*)\" WITH LOGIN PASSWORD '([^']*)'", sql)
        if match:
            name = match.group(1).replace('""', '"')
            if name not in self.roles:
                return error("42704") + READY
            self.roles[name].verifier = match.group(2)
            self.roles[name].password = None
            self.roles[name].login = True
            return message(b"C", b"ALTER ROLE\x00") + READY
        if sql == "SELECT session_user":
            return message(b"T", b"") + data_row(user) + message(b"C", b"SELECT 1\x00") + READY
        if sql == "SELECT NULL":
            return data_row(None) + message(b"C", b"SELECT 1\x00") + READY
        if sql == "":
            return message(b"I") + READY
        return message(b"N", b"SNOTICE\x00\x00") + error("XX000", f"echo {sql}") + READY


class FakeSocket:
    """One client connection: `sendall` feeds the server, `recv` returns what it answered."""

    def __init__(self, server: FakePostgres, address: tuple[str, int]) -> None:
        self.server = server
        self.address = address
        self.inbound = b""
        self.outbound = b""
        self.state = "ssl"
        self.user = ""
        self.closed = False
        self.wrapped_for: str | None = None
        self.client_first_bare = ""
        self.server_first = ""
        self.fail_send = False

    def sendall(self, data: bytes) -> None:
        if self.fail_send:
            raise BrokenPipeError("closed")
        self.inbound += data
        self._process()

    def recv(self, size: int) -> bytes:
        data, self.outbound = self.outbound[:size], self.outbound[size:]
        return data

    def close(self) -> None:
        self.closed = True

    def _process(self) -> None:
        while True:
            if self.state in ("ssl", "startup"):
                if len(self.inbound) < 4:
                    return
                length = struct.unpack("!I", self.inbound[:4])[0]
                if len(self.inbound) < length:
                    return
                body, self.inbound = self.inbound[4:length], self.inbound[length:]
                if self.state == "ssl":
                    self.outbound += b"S" if self.server.tls else b"N"
                    self.state = "startup"
                else:
                    self._startup(body)
            else:
                if len(self.inbound) < 5:
                    return
                kind, length = self.inbound[:1], struct.unpack("!I", self.inbound[1:5])[0]
                if len(self.inbound) < length + 1:
                    return
                body, self.inbound = self.inbound[5 : length + 1], self.inbound[length + 1 :]
                self._typed(kind, body)

    def _startup(self, body: bytes) -> None:
        parts = body[4:].split(b"\x00")
        params = dict(zip(parts[0::2], parts[1::2], strict=False))
        self.user = params[b"user"].decode()
        self.server.logins.append(self.user)
        method = self.server.auth_method
        if method == "scram":
            self.outbound += auth(10, b"SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00")
            self.state = "sasl-initial"
        elif method == "scram-plus-only":
            self.outbound += auth(10, b"SCRAM-SHA-256-PLUS\x00\x00")
            self.state = "done"
        elif method == "md5":
            self.outbound += auth(5, b"salt")
            self.state = "md5"
        elif method == "cleartext":
            self.outbound += auth(3)
            self.state = "cleartext"
        elif method == "trust":
            self._ok()
        elif method == "short":
            self.outbound += message(b"R", b"\x00")
            self.state = "done"
        elif method == "early-continue":
            self.outbound += auth(11, b"r=x")
            self.state = "done"
        else:
            self.outbound += auth(int(method))
            self.state = "done"

    def _role(self) -> Role | None:
        if self.server.fail_logins > 0:
            self.server.fail_logins -= 1
            return None
        role = self.server.roles.get(self.user)
        return role if role is not None and role.login else None

    def _reject(self) -> None:
        self.outbound += error("28P01", f"password authentication failed for user {self.user}")
        self.state = "done"

    def _ok(self) -> None:
        self.outbound += auth(0)
        self.outbound += message(b"S", b"server_version\x0018.0\x00")
        self.outbound += message(
            b"S", b"standard_conforming_strings\x00" + self.server.standard_conforming_strings.encode() + b"\x00"
        )
        self.outbound += message(b"K", struct.pack("!II", 1, 2))
        self.outbound += message(b"v", b"")
        self.outbound += READY
        self.state = "ready"

    def _typed(self, kind: bytes, body: bytes) -> None:
        if kind == b"X":
            self.state = "closed"
        elif self.state == "sasl-initial":
            self._sasl_initial(body)
        elif self.state == "sasl-final":
            self._sasl_final(body)
        elif self.state in ("md5", "cleartext"):
            role = self._role()
            password = role.password if role else None
            if password is None:
                return self._reject()
            if self.state == "cleartext":
                expected = password
            else:
                inner = hashlib.md5((password + self.user).encode(), usedforsecurity=False).hexdigest()
                expected = "md5" + hashlib.md5(inner.encode() + b"salt", usedforsecurity=False).hexdigest()
            if body.rstrip(b"\x00").decode() != expected:
                return self._reject()
            self._ok()
        elif self.state == "ready" and kind == b"Q":
            self.outbound += self.server.query(self.user, body.rstrip(b"\x00").decode())

    def _sasl_initial(self, body: bytes) -> None:
        mechanism, rest = body.split(b"\x00", 1)
        assert mechanism == b"SCRAM-SHA-256"
        length = struct.unpack("!I", rest[:4])[0]
        first = rest[4 : 4 + length].decode()
        assert first.startswith("n,,")
        self.client_first_bare = first[3:]
        client_nonce = dict(item.split("=", 1) for item in self.client_first_bare.split(","))["r"]
        role = self._role()
        self.role = role
        if role is None or role.verifier is None:
            salt, iterations = base64.b64encode(b"unknown-user-salt").decode(), 4096
        else:
            iterations_salt = role.verifier.split("$")[1]
            iterations, salt = iterations_salt.split(":")
        self.server_first = f"r={client_nonce}server-nonce,s={salt},i={iterations}"
        self.outbound += auth(11, self.server_first.encode())
        self.state = "sasl-final"

    def _sasl_final(self, body: bytes) -> None:
        final = body.decode()
        without_proof, _, proof = final.rpartition(",p=")
        role = self.role
        if role is None or role.verifier is None:
            return self._reject()
        stored_key, server_key = (base64.b64decode(part) for part in role.verifier.split("$")[2].split(":"))
        auth_message = f"{self.client_first_bare},{self.server_first},{without_proof}".encode()
        signature = _hmac(stored_key, auth_message)
        client_key = bytes(a ^ b for a, b in zip(base64.b64decode(proof), signature, strict=True))
        if hashlib.sha256(client_key).digest() != stored_key:
            return self._reject()
        server_signature = _hmac(server_key, auth_message)
        if self.server.tamper_server_signature:
            server_signature = bytes(32)
        self.outbound += auth(12, b"v=" + base64.b64encode(server_signature))
        self._ok()


def plain_tls(sock: Any, host: str) -> Any:
    """A TLS wrapper that only records the server name: the fake server has no TLS."""
    sock.wrapped_for = host
    return sock
