import json

import boto3
import pytest
from botocore.exceptions import EndpointConnectionError, ParamValidationError
from botocore.stub import Stubber

from secrets_rotation.domain.errors import InvalidSecretValueError, SecretNotFoundError, UpstreamError
from secrets_rotation.domain.model import SecretValue
from secrets_rotation.infrastructure.aws.secrets_manager import SecretsManagerRandomPassword, SecretsManagerStore

SECRET = "example/secret"
SENTINEL = "sentinel-secrets-manager-value"
V1 = "v1-token-000000000000000000000000"
V2 = "v2-token-000000000000000000000000"


@pytest.fixture
def client():
    client = boto3.client(
        "secretsmanager", region_name="us-east-1", aws_access_key_id="testing", aws_secret_access_key="testing"
    )
    with Stubber(client) as stubber:
        client.stubber = stubber
        yield client
        stubber.assert_no_pending_responses()


def test_describe(client):
    client.stubber.add_response(
        "describe_secret",
        {"RotationEnabled": True, "VersionIdsToStages": {V1: ["AWSCURRENT"], V2: ["AWSPENDING"]}},
        {"SecretId": SECRET},
    )
    metadata = SecretsManagerStore(client).describe(SECRET)
    assert metadata.rotation_enabled is True
    assert metadata.stages_of(V2) == ("AWSPENDING",)
    assert metadata.name == ""


def test_describe_returns_the_name(client):
    arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:example/secret-AbCdEf"
    client.stubber.add_response("describe_secret", {"Name": SECRET, "ARN": arn}, {"SecretId": arn})
    assert SecretsManagerStore(client).describe(arn).name == SECRET


def test_describe_without_rotation(client):
    client.stubber.add_response("describe_secret", {}, {"SecretId": SECRET})
    metadata = SecretsManagerStore(client).describe(SECRET)
    assert metadata.rotation_enabled is False
    assert metadata.version_stages == {}


def test_describe_upstream_error(client):
    client.stubber.add_client_error("describe_secret", "AccessDeniedException", "not allowed", 400)
    with pytest.raises(
        UpstreamError, match="Secrets Manager DescribeSecret failed: AccessDeniedException: not allowed"
    ):
        SecretsManagerStore(client).describe(SECRET)


def test_get_value_by_stage_and_version(client):
    client.stubber.add_response(
        "get_secret_value",
        {"SecretString": json.dumps({"key": SENTINEL})},
        {"SecretId": SECRET, "VersionId": V2, "VersionStage": "AWSPENDING"},
    )
    client.stubber.add_response("get_secret_value", {"SecretString": "{}"}, {"SecretId": SECRET})
    store = SecretsManagerStore(client)
    value = store.get_value(SECRET, stage="AWSPENDING", version_id=V2)
    assert value["key"] == SENTINEL
    assert store.get_value(SECRET).as_dict() == {}


def test_get_value_not_found(client):
    client.stubber.add_client_error("get_secret_value", "ResourceNotFoundException", "missing", 400)
    with pytest.raises(SecretNotFoundError, match="example/secret has no value"):
        SecretsManagerStore(client).get_value(SECRET, stage="AWSPENDING")


def test_get_value_upstream_error(client):
    client.stubber.add_client_error("get_secret_value", "DecryptionFailure", "kms said no", 400)
    with pytest.raises(UpstreamError, match="GetSecretValue failed: DecryptionFailure: kms said no") as error:
        SecretsManagerStore(client).get_value(SECRET, stage="AWSCURRENT")
    assert error.value.status == 400
    assert error.value.__suppress_context__


@pytest.mark.parametrize(
    "response", [{"SecretString": f"[{SENTINEL}"}, {"SecretString": "[1]"}, {"SecretBinary": b"x"}]
)
def test_get_value_not_a_json_object(client, response):
    client.stubber.add_response("get_secret_value", response, {"SecretId": SECRET, "VersionStage": "AWSCURRENT"})
    with pytest.raises(InvalidSecretValueError, match="is not a JSON object") as error:
        SecretsManagerStore(client).get_value(SECRET, stage="AWSCURRENT")
    assert SENTINEL not in str(error.value)


def test_put_pending(client):
    client.stubber.add_response(
        "put_secret_value",
        {},
        {
            "SecretId": SECRET,
            "ClientRequestToken": V2,
            "SecretString": json.dumps({"key": SENTINEL}),
            "VersionStages": ["AWSPENDING"],
        },
    )
    SecretsManagerStore(client).put_pending(SECRET, V2, SecretValue({"key": SENTINEL}))


def test_put_current(client):
    client.stubber.add_response(
        "put_secret_value",
        {},
        {
            "SecretId": SECRET,
            "ClientRequestToken": V2,
            "SecretString": json.dumps({"key": SENTINEL}),
            "VersionStages": ["AWSCURRENT"],
        },
    )
    SecretsManagerStore(client).put_current(SECRET, V2, SecretValue({"key": SENTINEL}))


def test_put_current_upstream_error_hides_the_value(client):
    client.stubber.add_client_error("put_secret_value", "AccessDeniedException", "denied", 400)
    with pytest.raises(UpstreamError) as error:
        SecretsManagerStore(client).put_current(SECRET, V2, SecretValue({"k": SENTINEL}))
    assert SENTINEL not in str(error.value)


def test_put_pending_upstream_error_hides_the_value(client):
    client.stubber.add_client_error("put_secret_value", "LimitExceededException", "too many versions", 400)
    with pytest.raises(UpstreamError) as error:
        SecretsManagerStore(client).put_pending(SECRET, V2, SecretValue({"k": SENTINEL}))
    assert SENTINEL not in str(error.value)


@pytest.mark.parametrize(
    ("from_version", "expected"),
    [(V1, {"RemoveFromVersionId": V1}), (None, {})],
)
def test_move_stage(client, from_version, expected):
    client.stubber.add_response(
        "update_secret_version_stage",
        {},
        {"SecretId": SECRET, "VersionStage": "AWSCURRENT", "MoveToVersionId": V2, **expected},
    )
    SecretsManagerStore(client).move_stage(SECRET, "AWSCURRENT", V2, from_version)


class RaisingClient:
    def __init__(self, error):
        self.error = error

    def __getattr__(self, name):
        def method(**kwargs):
            raise self.error

        return method


@pytest.mark.parametrize(
    "error",
    [EndpointConnectionError(endpoint_url="https://example.invalid"), ParamValidationError(report=SENTINEL)],
)
def test_botocore_errors_keep_only_the_type(error):
    store = SecretsManagerStore(RaisingClient(error))
    with pytest.raises(UpstreamError, match=type(error).__name__) as raised:
        store.get_value(SECRET, stage="AWSCURRENT")
    assert SENTINEL not in str(raised.value)
    with pytest.raises(UpstreamError, match=f"PutSecretValue failed: {type(error).__name__}") as raised:
        store.put_pending(SECRET, "v2", SecretValue({"k": SENTINEL}))
    assert SENTINEL not in str(raised.value)


def test_random_password(client):
    client.stubber.add_response(
        "get_random_password",
        {"RandomPassword": SENTINEL},
        {"PasswordLength": 32, "ExcludePunctuation": False},
    )
    assert SecretsManagerRandomPassword(client, length=32, exclude_punctuation=False).generate() == SENTINEL


def test_random_password_defaults(client):
    client.stubber.add_response(
        "get_random_password", {"RandomPassword": "x"}, {"PasswordLength": 48, "ExcludePunctuation": True}
    )
    assert SecretsManagerRandomPassword(client).generate() == "x"


def test_random_password_empty_response(client):
    client.stubber.add_response("get_random_password", {})
    with pytest.raises(UpstreamError, match="returned no password"):
        SecretsManagerRandomPassword(client).generate()


def test_random_password_upstream_error(client):
    client.stubber.add_client_error("get_random_password", "AccessDeniedException", "denied", 400)
    with pytest.raises(UpstreamError, match="GetRandomPassword failed: AccessDeniedException"):
        SecretsManagerRandomPassword(client).generate()
