"""A minimal PostgreSQL client over the standard library: TLS, SCRAM-SHA-256 or MD5 authentication, simple queries.

The rotator needs to log in and run a few statements, which the frontend/backend protocol 3.0 covers in a few hundred
lines. Writing it here keeps the package free of runtime dependencies (the Lambda runtime has no PostgreSQL driver).
Utility statements such as ALTER ROLE take no bind parameters in any driver, so values are quoted client side with
`quote_literal` / `quote_identifier`, which require `standard_conforming_strings` (checked at login).

Errors keep the SQLSTATE only: a server message can echo part of a statement, and a statement can carry a verifier.
"""

import hashlib
import socket
import ssl
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from secrets_rotation.domain.errors import ConfigurationError, UpstreamError
from secrets_rotation.infrastructure.postgres.scram import MECHANISM, ScramClient

PROTOCOL_VERSION = 196608  # 3.0
SSL_REQUEST_CODE = 80877103
SSL_MODES = ("require", "verify-full")
CONNECT_TIMEOUT_SECONDS = 10.0
APPLICATION_NAME = "secrets-rotation"

AUTH_OK = 0
AUTH_CLEARTEXT = 3
AUTH_MD5 = 5
AUTH_SASL = 10
AUTH_SASL_CONTINUE = 11
AUTH_SASL_FINAL = 12

# SQLSTATE classes worth a name in an error message; anything else is reported by code.
SQLSTATES = {
    "28P01": "invalid password",
    "28000": "invalid authorization",
    "3D000": "database does not exist",
    "42704": "undefined object",
    "42501": "insufficient privilege",
    "42601": "syntax error",
    "53300": "too many connections",
    "57P03": "server not accepting connections",
}

SocketFactory = Callable[[tuple[str, int], float], Any]
TlsWrapper = Callable[[Any, str], Any]


class PostgresError(UpstreamError):
    """A PostgreSQL ErrorResponse; carries the SQLSTATE, never the server message."""

    def __init__(self, message: str, sqlstate: str = "") -> None:
        super().__init__(message)
        self.sqlstate = sqlstate


def quote_identifier(name: str) -> str:
    if not name or "\x00" in name:
        raise ConfigurationError("A PostgreSQL identifier must be a non-empty string without NUL.")
    return '"' + name.replace('"', '""') + '"'


def quote_literal(value: str) -> str:
    if "\x00" in value:
        raise ConfigurationError("A PostgreSQL literal cannot contain NUL.")
    return "'" + value.replace("'", "''") + "'"


def tls_context(ssl_mode: str, root_cert: str = "") -> ssl.SSLContext:
    """`require` encrypts without verifying the server; `verify-full` checks the chain (system store or `root_cert`)
    and the host name."""
    if ssl_mode not in SSL_MODES:
        raise ConfigurationError(f"SSL mode {ssl_mode!r} is not one of {', '.join(SSL_MODES)}.")
    if ssl_mode == "verify-full":
        context = ssl.create_default_context(cafile=root_cert or None)
    else:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def tls_wrapper(ssl_mode: str, root_cert: str = "") -> TlsWrapper:
    context = tls_context(ssl_mode, root_cert)

    def wrap(sock: Any, host: str) -> Any:
        return context.wrap_socket(sock, server_hostname=host)

    return wrap


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    database: str
    user: str
    password: str = field(repr=False)


def _cstring(value: str) -> bytes:
    return value.encode("utf-8") + b"\x00"


def _message(kind: bytes, payload: bytes = b"") -> bytes:
    return kind + struct.pack("!I", len(payload) + 4) + payload


def _sqlstate(payload: bytes) -> str:
    for item in payload.split(b"\x00"):
        if item[:1] == b"C":
            return item[1:].decode("ascii", "replace")
    return ""


def _postgres_error(context: str, payload: bytes) -> PostgresError:
    code = _sqlstate(payload)
    name = SQLSTATES.get(code, "server error")
    return PostgresError(f"PostgreSQL {context} failed: {name} (SQLSTATE {code or 'unknown'}).", code)


class Connection:
    """One authenticated session. Use as a context manager; `query` runs one simple-protocol statement."""

    def __init__(self, sock: Any) -> None:
        self._sock = sock
        self._buffer = b""
        self.parameters: dict[str, str] = {}

    def __repr__(self) -> str:
        return "Connection()"

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def close(self) -> None:
        try:
            self._sock.sendall(_message(b"X"))
        except OSError:
            pass
        finally:
            self._sock.close()

    def _read_exact(self, size: int) -> bytes:
        while len(self._buffer) < size:
            try:
                chunk = self._sock.recv(65536)
            except OSError as error:
                raise UpstreamError(f"PostgreSQL connection failed: {type(error).__name__}.") from None
            if not chunk:
                raise UpstreamError("PostgreSQL closed the connection.")
            self._buffer += chunk
        data, self._buffer = self._buffer[:size], self._buffer[size:]
        return data

    def _read_message(self) -> tuple[bytes, bytes]:
        header = self._read_exact(5)
        kind, length = header[:1], struct.unpack("!I", header[1:])[0]
        if length < 4:
            raise UpstreamError("PostgreSQL sent a malformed message.")
        return kind, self._read_exact(length - 4)

    def _send(self, data: bytes) -> None:
        try:
            self._sock.sendall(data)
        except OSError as error:
            raise UpstreamError(f"PostgreSQL connection failed: {type(error).__name__}.") from None

    def authenticate(self, endpoint: Endpoint) -> None:
        payload = struct.pack("!I", PROTOCOL_VERSION)
        for key, value in (
            ("user", endpoint.user),
            ("database", endpoint.database),
            ("application_name", APPLICATION_NAME),
            ("client_encoding", "UTF8"),
        ):
            payload += _cstring(key) + _cstring(value)
        payload += b"\x00"
        self._send(struct.pack("!I", len(payload) + 4) + payload)

        scram: ScramClient | None = None
        while True:
            kind, body = self._read_message()
            if kind == b"E":
                raise _postgres_error("login", body)
            if kind == b"R":
                scram = self._auth_step(endpoint, body, scram)
            elif kind == b"S":
                key, value, *_ = body.split(b"\x00")
                self.parameters[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
            elif kind == b"Z":
                break
            # BackendKeyData (K), NoticeResponse (N) and NegotiateProtocolVersion (v) need no answer.
        if self.parameters.get("standard_conforming_strings") != "on":
            raise UpstreamError("PostgreSQL standard_conforming_strings is off; quoting would be unsafe.")

    def _auth_step(self, endpoint: Endpoint, body: bytes, scram: ScramClient | None) -> ScramClient | None:
        if len(body) < 4:
            raise UpstreamError("PostgreSQL sent a malformed authentication message.")
        code, data = struct.unpack("!I", body[:4])[0], body[4:]
        if code == AUTH_OK:
            return scram
        if code == AUTH_CLEARTEXT:
            self._send(_message(b"p", _cstring(endpoint.password)))
            return None
        if code == AUTH_MD5:
            inner = hashlib.md5((endpoint.password + endpoint.user).encode("utf-8"), usedforsecurity=False)
            outer = hashlib.md5(inner.hexdigest().encode("ascii") + data[:4], usedforsecurity=False)
            self._send(_message(b"p", _cstring("md5" + outer.hexdigest())))
            return None
        if code == AUTH_SASL:
            mechanisms = [item.decode("ascii", "replace") for item in data.split(b"\x00") if item]
            if MECHANISM not in mechanisms:
                raise UpstreamError("PostgreSQL offers no SCRAM-SHA-256 authentication.")
            scram = ScramClient(endpoint.password)
            first = scram.first_message()
            self._send(_message(b"p", _cstring(MECHANISM) + struct.pack("!I", len(first)) + first))
            return scram
        if code == AUTH_SASL_CONTINUE and scram is not None:
            self._send(_message(b"p", scram.final_message(data)))
            return scram
        if code == AUTH_SASL_FINAL and scram is not None:
            scram.verify_server(data)
            return scram
        raise UpstreamError(f"PostgreSQL asked for an unsupported authentication method ({code}).")

    def query(self, sql: str) -> list[tuple[str | None, ...]]:
        """Run one statement with the simple query protocol; returns the rows as text."""
        self._send(_message(b"Q", _cstring(sql)))
        rows: list[tuple[str | None, ...]] = []
        error: PostgresError | None = None
        while True:
            kind, body = self._read_message()
            if kind == b"D":
                rows.append(self._row(body))
            elif kind == b"E":
                error = _postgres_error("statement", body)
            elif kind == b"Z":
                break
            # RowDescription (T), CommandComplete (C), EmptyQueryResponse (I), notices and parameters: nothing to do.
        if error is not None:
            raise error
        return rows

    @staticmethod
    def _row(body: bytes) -> tuple[str | None, ...]:
        count = struct.unpack("!H", body[:2])[0]
        offset, values = 2, []
        for _ in range(count):
            size = struct.unpack("!i", body[offset : offset + 4])[0]
            offset += 4
            if size < 0:
                values.append(None)
            else:
                values.append(body[offset : offset + size].decode("utf-8"))
                offset += size
        return tuple(values)


def _start_tls(sock: Any, host: str, wrap: TlsWrapper) -> Any:
    try:
        sock.sendall(struct.pack("!II", 8, SSL_REQUEST_CODE))
        answer = sock.recv(1)
    except OSError as error:
        raise UpstreamError(f"PostgreSQL connection failed: {type(error).__name__}.") from None
    if answer != b"S":
        raise UpstreamError("PostgreSQL refused TLS; the rotator never connects without it.")
    try:
        return wrap(sock, host)
    except OSError as error:  # ssl.SSLError and certificate errors are OSError subclasses.
        raise UpstreamError(f"PostgreSQL TLS handshake failed: {type(error).__name__}.") from None


def connect(
    endpoint: Endpoint,
    wrap: TlsWrapper,
    socket_factory: SocketFactory = socket.create_connection,
    timeout: float = CONNECT_TIMEOUT_SECONDS,
) -> Connection:
    """Open a TLS session and authenticate; raises UpstreamError (PostgresError for server errors)."""
    try:
        sock = socket_factory((endpoint.host, endpoint.port), timeout)
    except OSError as error:
        raise UpstreamError(
            f"PostgreSQL connection to {endpoint.host}:{endpoint.port} failed: {type(error).__name__}."
        ) from None
    try:
        sock = _start_tls(sock, endpoint.host, wrap)
        connection = Connection(sock)
        connection.authenticate(endpoint)
    except BaseException:
        sock.close()
        raise
    return connection
