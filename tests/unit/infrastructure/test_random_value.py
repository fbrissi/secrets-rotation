import pytest

from secrets_rotation.domain.errors import ConfigurationError, CredentialTestError
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.random_value import RandomValueIssuer

SECRET = "example/app"


class Counter:
    def __init__(self):
        self.count = 0

    def generate(self):
        self.count += 1
        return f"generated-{self.count}"


def test_requires_keys():
    with pytest.raises(ConfigurationError, match="ROTATE_KEYS is empty"):
        RandomValueIssuer(Counter(), [])


def test_regenerates_only_the_listed_keys():
    issuer = RandomValueIssuer(Counter(), ["a", "b"])
    pending = issuer.create(SECRET, SecretValue({"a": "old", "keep": "same"}))
    assert pending.as_dict() == {"a": "generated-1", "keep": "same", "b": "generated-2"}
    assert issuer.apply(SECRET, pending, pending) is None
    issuer.verify(SECRET, pending)
    assert issuer.clean_up(SECRET, pending, None) is None


def test_verify_names_the_missing_keys():
    issuer = RandomValueIssuer(Counter(), ["a", "b", "c"])
    with pytest.raises(CredentialTestError, match="Pending value of example/app misses a, c"):
        issuer.verify(SECRET, SecretValue({"a": "", "b": "x"}))
