import ssl
import struct

import pytest

from secrets_rotation.domain.errors import ConfigurationError, UpstreamError
from secrets_rotation.infrastructure.postgres import wire
from secrets_rotation.infrastructure.postgres.wire import Endpoint, PostgresError, quote_identifier, quote_literal
from tests.postgres_fakes import FakePostgres, auth, message, plain_tls

PASSWORD = "pw-sentinel-wire"


def endpoint(user="app_a", password=PASSWORD, host="db.example.internal"):
    return Endpoint(host=host, port=5432, database="app", user=user, password=password)


@pytest.fixture
def server():
    server = FakePostgres()
    server.add_role("app_a", PASSWORD)
    return server


def connect(server, **kwargs):
    return wire.connect(endpoint(**kwargs), plain_tls, socket_factory=server.socket)


def test_scram_login_query_and_close(server):
    with connect(server) as connection:
        assert connection.parameters["server_version"] == "18.0"
        assert connection.query("SELECT session_user") == [("app_a",)]
        assert connection.query("SELECT NULL") == [(None,)]
        assert connection.query("") == []
    sock = server.sockets[0]
    assert sock.closed
    assert sock.state == "closed"
    assert sock.wrapped_for == "db.example.internal"
    assert repr(connection) == "Connection()"
    assert PASSWORD not in repr(endpoint())


@pytest.mark.parametrize("method", ["md5", "cleartext"])
def test_md5_and_cleartext_logins(server, method):
    server.auth_method = method
    with connect(server) as connection:
        assert connection.query("SELECT session_user") == [("app_a",)]


def test_trust_login(server):
    server.auth_method = "trust"
    with connect(server, password="ignored") as connection:
        assert connection.query("SELECT session_user") == [("app_a",)]


@pytest.mark.parametrize("method", ["scram", "md5", "cleartext"])
def test_wrong_password_is_an_auth_error(server, method):
    server.auth_method = method
    with pytest.raises(PostgresError, match="invalid password") as error:
        connect(server, password="wrong")
    assert error.value.sqlstate == "28P01"
    assert "app_a" not in str(error.value)
    assert server.sockets[0].closed


def test_unknown_role_fails_like_a_wrong_password(server):
    with pytest.raises(PostgresError, match="28P01"):
        connect(server, user="nobody")


def test_tampered_server_signature_fails(server):
    server.tamper_server_signature = True
    with pytest.raises(UpstreamError, match="signature does not match"):
        connect(server)


@pytest.mark.parametrize(
    ("method", "match"),
    [
        ("scram-plus-only", "no SCRAM-SHA-256"),
        ("short", "malformed authentication"),
        ("early-continue", "unsupported authentication method \\(11\\)"),
        (7, "unsupported authentication method \\(7\\)"),
    ],
)
def test_unsupported_authentication(server, method, match):
    server.auth_method = method
    with pytest.raises(UpstreamError, match=match):
        connect(server)


def test_tls_is_mandatory(server):
    server.tls = False
    with pytest.raises(UpstreamError, match="refused TLS"):
        connect(server)
    assert server.sockets[0].closed


def test_tls_handshake_failure(server):
    def failing(sock, host):
        raise ssl.SSLCertVerificationError("certificate verify failed")

    with pytest.raises(UpstreamError, match="TLS handshake failed: SSLCertVerificationError"):
        wire.connect(endpoint(), failing, socket_factory=server.socket)


def test_standard_conforming_strings_off_is_refused(server):
    server.standard_conforming_strings = "off"
    with pytest.raises(UpstreamError, match="standard_conforming_strings"):
        connect(server)


def test_connection_refused():
    def refuse(address, timeout):
        raise ConnectionRefusedError("refused")

    with pytest.raises(UpstreamError, match=r"db\.example\.internal:5432 failed: ConnectionRefusedError"):
        wire.connect(endpoint(), plain_tls, socket_factory=refuse)


def test_connection_drops_during_ssl_request(server):
    def factory(address, timeout):
        sock = server.socket(address, timeout)
        sock.fail_send = True
        return sock

    with pytest.raises(UpstreamError, match="BrokenPipeError"):
        wire.connect(endpoint(), plain_tls, socket_factory=factory)


def test_statement_error_keeps_only_the_sqlstate(server):
    with connect(server) as connection:
        with pytest.raises(PostgresError, match=r"server error \(SQLSTATE XX000\)") as error:
            connection.query(f"SELECT '{PASSWORD}'")
        assert PASSWORD not in str(error.value)
        assert error.value.sqlstate == "XX000"
        assert connection.query("SELECT session_user") == [("app_a",)]


def test_error_without_sqlstate():
    assert wire._postgres_error("login", b"SERROR\x00\x00").sqlstate == ""
    assert "unknown" in str(wire._postgres_error("login", b"SERROR\x00\x00"))


def test_closed_and_broken_connections(server):
    connection = connect(server)
    sock = server.sockets[0]
    sock.fail_send = True
    with pytest.raises(UpstreamError, match="BrokenPipeError"):
        connection.query("SELECT 1")
    connection.close()
    assert sock.closed

    connection = connect(server)
    server.sockets[1].recv = lambda size: b""
    with pytest.raises(UpstreamError, match="closed the connection"):
        connection.query("SELECT session_user")

    connection = connect(server)

    def reset(size):
        raise ConnectionResetError("reset")

    server.sockets[2].recv = reset
    with pytest.raises(UpstreamError, match="ConnectionResetError"):
        connection.query("SELECT session_user")


def test_malformed_message_length(server):
    connection = connect(server)
    server.sockets[0].sendall = lambda data: None
    server.sockets[0].outbound = b"Z" + struct.pack("!I", 2)
    with pytest.raises(UpstreamError, match="malformed message"):
        connection.query("SELECT 1")


def test_login_error_before_authentication(server):
    def factory(address, timeout):
        sock = server.socket(address, timeout)
        original = sock._startup

        def startup(body):
            original(body)
            sock.outbound = message(b"E", b"SFATAL\x00C3D000\x00Mdatabase does not exist\x00\x00")

        sock._startup = startup
        return sock

    with pytest.raises(PostgresError, match="database does not exist") as error:
        wire.connect(endpoint(), plain_tls, socket_factory=factory)
    assert error.value.sqlstate == "3D000"


def test_auth_ok_without_a_challenge(server):
    def factory(address, timeout):
        sock = server.socket(address, timeout)
        original = sock._ok

        def startup(body):
            sock.user = "app_a"
            original()
            sock.outbound = auth(0) + sock.outbound

        sock._startup = startup
        return sock

    with wire.connect(endpoint(), plain_tls, socket_factory=factory) as connection:
        assert connection.query("SELECT session_user") == [("app_a",)]


def test_quote_identifier_and_literal():
    assert quote_identifier('we"ird') == '"we""ird"'
    assert quote_literal("it's") == "'it''s'"
    for bad in ("", "a\x00b"):
        with pytest.raises(ConfigurationError):
            quote_identifier(bad)
    with pytest.raises(ConfigurationError):
        quote_literal("a\x00b")


def test_tls_context_modes(tmp_path):
    with pytest.raises(ConfigurationError, match="SSL mode 'disable'"):
        wire.tls_context("disable")
    require = wire.tls_context("require")
    assert (require.check_hostname, require.verify_mode) == (False, ssl.CERT_NONE)
    verify = wire.tls_context("verify-full")
    assert (verify.check_hostname, verify.verify_mode) == (True, ssl.CERT_REQUIRED)
    for context in (require, verify):
        assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    with pytest.raises(FileNotFoundError):
        wire.tls_context("verify-full", str(tmp_path / "missing.pem"))


def test_tls_wrapper_passes_the_host_name(monkeypatch):
    calls = []

    class Context:
        def wrap_socket(self, sock, server_hostname):
            calls.append((sock, server_hostname))
            return "wrapped"

    monkeypatch.setattr(wire, "tls_context", lambda mode, root_cert: Context())
    assert wire.tls_wrapper("require")("sock", "db.example.internal") == "wrapped"
    assert calls == [("sock", "db.example.internal")]
