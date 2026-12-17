import base64
import hashlib
import hmac

import pytest

from secrets_rotation.domain.errors import UpstreamError
from secrets_rotation.infrastructure.postgres.scram import ScramClient, password_verifier

# RFC 7677 section 3.
RFC_NONCE = "rOprNGfwEbeRWgbNEkqO"
RFC_SERVER_FIRST = b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096"
RFC_CLIENT_FINAL = (
    b"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
)
RFC_SERVER_FINAL = b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="


def rfc_client():
    return ScramClient("pencil", nonce=RFC_NONCE, username="user")


def test_rfc_7677_exchange():
    client = rfc_client()
    assert client.first_message() == b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
    assert client.final_message(RFC_SERVER_FIRST) == RFC_CLIENT_FINAL
    client.verify_server(RFC_SERVER_FINAL)


def test_postgres_sends_an_empty_user_name():
    client = ScramClient("pencil")
    first = client.first_message().decode()
    assert first.startswith("n,,n=,r=")
    assert len(first) > len("n,,n=,r=") + 20


def test_repr_hides_the_password():
    assert "pencil" not in repr(rfc_client())


@pytest.mark.parametrize(
    "server_first",
    [
        b"\xff",
        b"r=x",
        b"r=rOprNGfwEbeRWgbNEkqOx,s=!!,i=4096",
        b"r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=many",
        b"garbage",
    ],
)
def test_malformed_server_first(server_first):
    with pytest.raises(UpstreamError, match="malformed"):
        rfc_client().final_message(server_first)


@pytest.mark.parametrize(
    "server_first",
    [
        b"r=another-nonce,s=c2FsdA==,i=4096",
        b"r=rOprNGfwEbeRWgbNEkqO,s=c2FsdA==,i=4096",
        b"r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=0",
    ],
)
def test_server_nonce_and_iterations_are_checked(server_first):
    with pytest.raises(UpstreamError, match="nonce or iteration"):
        rfc_client().final_message(server_first)


@pytest.mark.parametrize("server_final", [b"\xff", b"e=invalid-proof", b"v=!!"])
def test_malformed_server_final(server_final):
    client = rfc_client()
    client.final_message(RFC_SERVER_FIRST)
    with pytest.raises(UpstreamError, match="no valid signature"):
        client.verify_server(server_final)


def test_wrong_server_signature():
    client = rfc_client()
    client.final_message(RFC_SERVER_FIRST)
    with pytest.raises(UpstreamError, match="does not match"):
        client.verify_server(b"v=" + base64.b64encode(bytes(32)))


def test_server_final_before_the_exchange():
    with pytest.raises(UpstreamError, match="does not match"):
        rfc_client().verify_server(RFC_SERVER_FINAL)


def test_verifier_matches_postgres_format():
    salt = base64.b64decode("W22ZaJ0SNY7soEsUEjb6gQ==")
    verifier = password_verifier("pencil", salt=salt)
    mechanism, iterations_salt, keys = verifier.split("$")
    assert mechanism == "SCRAM-SHA-256"
    assert iterations_salt == "4096:W22ZaJ0SNY7soEsUEjb6gQ=="
    stored_key, server_key = (base64.b64decode(key) for key in keys.split(":"))
    salted = hashlib.pbkdf2_hmac("sha256", b"pencil", salt, 4096)
    assert stored_key == hashlib.sha256(hmac.new(salted, b"Client Key", hashlib.sha256).digest()).digest()
    assert server_key == hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    # The RFC server signature follows from the verifier's ServerKey.
    auth_message = (
        b"n=user,r=rOprNGfwEbeRWgbNEkqO,"
        + RFC_SERVER_FIRST
        + b",c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
    )
    assert base64.b64encode(hmac.new(server_key, auth_message, hashlib.sha256).digest()) == RFC_SERVER_FINAL[2:]


def test_verifier_salts_differ():
    assert password_verifier("pencil") != password_verifier("pencil")
    assert "pencil" not in password_verifier("pencil")
