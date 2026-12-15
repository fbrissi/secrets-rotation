import boto3
import pytest
from botocore.stub import Stubber

from secrets_rotation.domain.errors import CredentialTestError, InvalidSecretValueError, UpstreamError
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.aws.iam_access_key import TEST_ATTEMPTS, TEST_DELAY_SECONDS, IamAccessKeyIssuer
from tests.fakes import FakeIam, FakeSts, client_error

SECRET = "example/secret"
SENTINEL = "sentinel-iam-secret-key"
CURRENT = SecretValue({"user": "mailer", "access_key_id": "AKIAOLD", "secret_access_key": SENTINEL, "smtp": "kept"})


def issuer(iam, sts=None, sleeps=None):
    sts = sts or FakeSts()
    sleeps = [] if sleeps is None else sleeps
    return IamAccessKeyIssuer(iam, lambda *_: sts, sleep=sleeps.append)


@pytest.fixture
def iam():
    client = boto3.client("iam", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing")
    with Stubber(client) as stubber:
        client.stubber = stubber
        yield client
        stubber.assert_no_pending_responses()


def test_create_deletes_other_keys_and_keeps_unowned_values(iam):
    metadata = {"UserName": "mailer", "Status": "Active", "CreateDate": "2026-01-01T00:00:00Z"}
    iam.stubber.add_response(
        "list_access_keys",
        {
            "AccessKeyMetadata": [
                {**metadata, "AccessKeyId": "AKIAOLD000000000"},
                {**metadata, "AccessKeyId": "AKIASTALE0000000"},
            ]
        },
        {"UserName": "mailer"},
    )
    iam.stubber.add_response("delete_access_key", {}, {"UserName": "mailer", "AccessKeyId": "AKIASTALE0000000"})
    iam.stubber.add_response(
        "create_access_key",
        {
            "AccessKey": {
                "UserName": "mailer",
                "AccessKeyId": "AKIANEW000000000",
                "Status": "Active",
                "SecretAccessKey": "new-secret",
            }
        },
        {"UserName": "mailer"},
    )
    pending = issuer(iam).create(SECRET, CURRENT.with_values({"access_key_id": "AKIAOLD000000000"}))
    assert pending.as_dict() == {
        "user": "mailer",
        "access_key_id": "AKIANEW000000000",
        "secret_access_key": "new-secret",
        "smtp": "kept",
    }


def test_create_without_a_current_key_deletes_every_key():
    fake = FakeIam(["AKIA1", "AKIA2"])
    issuer(fake).create(SECRET, SecretValue({"user": "mailer"}))
    assert fake.keys == ["AKIANEW1"]


def test_create_requires_a_user():
    with pytest.raises(InvalidSecretValueError, match="example/secret has no 'user'"):
        issuer(FakeIam([])).create(SECRET, SecretValue({"access_key_id": "AKIAOLD"}))


def test_create_upstream_error(iam):
    iam.stubber.add_client_error("list_access_keys", "NoSuchEntity", "The user cannot be found.", 404)
    with pytest.raises(UpstreamError, match="IAM ListAccessKeys failed: NoSuchEntity") as error:
        issuer(iam).create(SECRET, CURRENT)
    assert error.value.status == 404


class Malformed:
    def __init__(self, listed, created):
        self.listed = listed
        self.created = created

    def list_access_keys(self, UserName):
        return self.listed

    def create_access_key(self, UserName):
        return self.created


@pytest.mark.parametrize(
    ("listed", "created", "operation"),
    [
        ({}, None, "ListAccessKeys"),
        ({"AccessKeyMetadata": [None]}, None, "ListAccessKeys"),
        ({"AccessKeyMetadata": []}, {"AccessKey": {"AccessKeyId": "AKIANEW"}}, "CreateAccessKey"),
        ({"AccessKeyMetadata": []}, {"AccessKey": None}, "CreateAccessKey"),
    ],
)
def test_create_malformed_responses(listed, created, operation):
    with pytest.raises(UpstreamError, match=f"IAM {operation} returned a malformed response"):
        issuer(Malformed(listed, created)).create(SECRET, CURRENT)


def test_apply_is_a_no_op():
    fake = FakeIam(["AKIAOLD"])
    assert issuer(fake).apply(SECRET, CURRENT, CURRENT) is None
    assert fake.keys == ["AKIAOLD"]


def test_verify_passes_the_new_key_to_sts():
    seen = []
    sts = FakeSts()

    def factory(access_key_id, secret_access_key):
        seen.append((access_key_id, secret_access_key))
        return sts

    IamAccessKeyIssuer(FakeIam([]), factory, sleep=lambda _: None).verify(SECRET, CURRENT)
    assert seen == [("AKIAOLD", SENTINEL)]


def test_verify_accepts_users_with_a_path():
    issuer(FakeIam([]), FakeSts(arn="arn:aws:iam::123456789012:user/ses/mailer")).verify(SECRET, CURRENT)


def test_verify_refuses_another_identity():
    sts = FakeSts(arn="arn:aws:iam::123456789012:user/other")
    with pytest.raises(CredentialTestError, match="belongs to another identity"):
        issuer(FakeIam([]), sts).verify(SECRET, CURRENT)
    assert sts.calls == 1


def test_verify_retries_until_the_key_propagates():
    class Flaky(FakeSts):
        def get_caller_identity(self):
            self.calls += 1
            if self.calls < 3:
                raise client_error("GetCallerIdentity", "InvalidClientTokenId", "not yet")
            return {"Arn": self.arn}

    sleeps = []
    sts = Flaky()
    issuer(FakeIam([]), sts, sleeps).verify(SECRET, CURRENT)
    assert sts.calls == 3
    assert sleeps == [TEST_DELAY_SECONDS, TEST_DELAY_SECONDS]


def test_verify_fails_when_the_key_never_authenticates():
    sleeps = []
    sts = FakeSts(error=RuntimeError(f"InvalidClientTokenId {SENTINEL}"))
    with pytest.raises(CredentialTestError, match="did not authenticate") as error:
        issuer(FakeIam([]), sts, sleeps).verify(SECRET, CURRENT)
    assert sts.calls == TEST_ATTEMPTS
    assert len(sleeps) == TEST_ATTEMPTS - 1
    assert SENTINEL not in str(error.value)
    assert error.value.__suppress_context__


def test_verify_retries_a_response_without_arn():
    class NoArn(FakeSts):
        def get_caller_identity(self):
            self.calls += 1
            return {}

    sts = NoArn()
    with pytest.raises(CredentialTestError, match="did not authenticate"):
        issuer(FakeIam([]), sts).verify(SECRET, CURRENT)
    assert sts.calls == TEST_ATTEMPTS


@pytest.mark.parametrize("missing", ["user", "access_key_id", "secret_access_key"])
def test_verify_requires_the_key_fields(missing):
    sts = FakeSts()
    pending = SecretValue({key: value for key, value in CURRENT.as_dict().items() if key != missing})
    with pytest.raises(InvalidSecretValueError, match=f"has no '{missing}'"):
        issuer(FakeIam([]), sts).verify(SECRET, pending)
    assert sts.calls == 0


def test_clean_up_keeps_current_and_previous():
    fake = FakeIam(["AKIAOLD", "AKIANEW", "AKIASTALE"])
    current = CURRENT.with_values({"access_key_id": "AKIANEW"})
    issuer(fake).clean_up(SECRET, current, CURRENT)
    assert fake.keys == ["AKIAOLD", "AKIANEW"]


def test_clean_up_without_previous_keeps_only_current():
    fake = FakeIam(["AKIAOLD", "AKIANEW"])
    issuer(fake).clean_up(SECRET, CURRENT.with_values({"access_key_id": "AKIANEW"}), None)
    assert fake.keys == ["AKIANEW"]


def test_clean_up_upstream_error():
    fake = FakeIam(["AKIAOLD", "AKIASTALE"])
    fake.fail["DeleteAccessKey"] = client_error("DeleteAccessKey", "AccessDenied", "denied", 403)
    with pytest.raises(UpstreamError, match="IAM DeleteAccessKey failed: AccessDenied: denied"):
        issuer(fake).clean_up(SECRET, CURRENT, None)
