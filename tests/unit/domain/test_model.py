import pytest

from secrets_rotation.domain.errors import (
    InvalidSecretValueError,
    MalformedEventError,
    RotationError,
    UnknownStepError,
    UpstreamError,
)
from secrets_rotation.domain.model import (
    RotationRequest,
    RotationStep,
    SecretMetadata,
    SecretValue,
    VersionStage,
)

SENTINEL = "sentinel-domain-value"


@pytest.mark.parametrize("step", ["createSecret", "setSecret", "testSecret", "finishSecret"])
def test_parses_the_four_steps(step):
    assert RotationStep.parse(step) == step


@pytest.mark.parametrize("step", ["rotate", "", None, 1])
def test_refuses_unknown_steps(step):
    with pytest.raises(UnknownStepError, match="Unknown step"):
        RotationStep.parse(step)


def test_version_stages():
    assert [stage.value for stage in VersionStage] == ["AWSCURRENT", "AWSPENDING", "AWSPREVIOUS"]


def test_request_validates_its_fields():
    request = RotationRequest("example/secret", "v2", RotationStep.CREATE)
    assert (request.secret_id, request.token, request.step) == ("example/secret", "v2", "createSecret")
    with pytest.raises(MalformedEventError, match="SecretId"):
        RotationRequest("", "v2", RotationStep.CREATE)
    with pytest.raises(MalformedEventError, match="ClientRequestToken"):
        RotationRequest("example/secret", None, RotationStep.CREATE)
    with pytest.raises(UnknownStepError):
        RotationRequest("example/secret", "v2", "createSecret")


def test_secret_value_parses_json_objects_only():
    value = SecretValue.from_json('{"a": 1, "b": "two"}', "example/secret")
    assert value.as_dict() == {"a": 1, "b": "two"}
    for text in ("not json", "[1, 2]", '"text"', None):
        with pytest.raises(InvalidSecretValueError, match="example/secret is not a JSON object"):
            SecretValue.from_json(text, "example/secret")
    with pytest.raises(InvalidSecretValueError):
        SecretValue(["a"])


def test_secret_value_error_never_echoes_the_value():
    with pytest.raises(InvalidSecretValueError) as error:
        SecretValue.from_json(f"[{SENTINEL!r}", "example/secret")
    assert SENTINEL not in str(error.value)
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__


def test_secret_value_accessors_and_copies():
    source = {"keep": "same", "key": SENTINEL}
    value = SecretValue(source)
    source["key"] = "changed"
    assert value["key"] == SENTINEL
    assert value.get("missing", "default") == "default"
    assert "keep" in value
    assert sorted(value) == ["keep", "key"]
    updated = value.with_values({"key": "new"})
    assert updated.as_dict() == {"keep": "same", "key": "new"}
    assert value["key"] == SENTINEL
    assert SecretValue.from_json(value.to_json(), "example/secret") == value
    copy = value.as_dict()
    copy["key"] = "x"
    assert value["key"] == SENTINEL


def test_secret_value_copy_adds_keys_the_original_does_not_have():
    value = SecretValue({"keep": "same"})
    updated = value.with_values({"added": "new"})
    assert updated.as_dict() == {"keep": "same", "added": "new"}
    assert "added" not in value


def test_secret_value_repr_hides_values():
    value = SecretValue({"token": SENTINEL})
    assert repr(value) == "SecretValue(keys=['token'])"
    assert SENTINEL not in str(value)


def test_metadata_finds_stages_and_the_current_version():
    metadata = SecretMetadata(True, {"v1": ["AWSCURRENT"], "v2": ["AWSPENDING"]})
    assert metadata.stages_of("v1") == ("AWSCURRENT",)
    assert metadata.stages_of("nope") is None
    assert metadata.current_version() == "v1"
    assert SecretMetadata(True, {"v2": ["AWSPENDING"]}).current_version() is None
    assert SecretMetadata(False).version_stages == {}


def test_errors_are_rotation_errors():
    error = UpstreamError("Cloudflare GET /x failed with 404: gone", status=404)
    assert isinstance(error, RotationError)
    assert error.status == 404
    assert UpstreamError("boom").status is None
