import logging

import pytest

from secrets_rotation.application.rotate_secret import RotateSecret
from secrets_rotation.domain.errors import (
    CredentialTestError,
    InvalidSecretValueError,
    RotationDisabledError,
    UnknownVersionError,
    UpstreamError,
    VersionNotPendingError,
)
from secrets_rotation.domain.model import RotationRequest, RotationStep, SecretValue
from tests.fakes import CURRENT, PENDING, PREVIOUS, STEPS, InMemoryStore

SECRET = "example/secret"


class RecordingIssuer:
    def __init__(self, fail_on: str | None = None):
        self.calls = []
        self.fail_on = fail_on

    def _record(self, name, *args):
        self.calls.append((name, *args))
        if name == self.fail_on:
            raise CredentialTestError(f"{name} failed")

    def create(self, secret_id, current):
        self._record("create", secret_id, current.as_dict())
        return current.with_values({"key": "new"})

    def apply(self, secret_id, current, pending):
        self._record("apply", secret_id, current.as_dict(), pending.as_dict())

    def verify(self, secret_id, pending):
        self._record("verify", secret_id, pending.as_dict())

    def clean_up(self, secret_id, current, previous):
        self._record("clean_up", secret_id, current.as_dict(), previous.as_dict() if previous else None)


def request(step, token="v2"):
    return RotationRequest(SECRET, token, RotationStep.parse(step))


@pytest.fixture
def store():
    store = InMemoryStore()
    store.add(SECRET, {"key": "old", "keep": "same"})
    store.start(SECRET, "v2")
    return store


def test_runs_the_four_steps(store):
    issuer = RecordingIssuer()
    use_case = RotateSecret(store, issuer)
    for step in STEPS:
        assert use_case.execute(request(step)) is None
    assert store.current(SECRET) == {"key": "new", "keep": "same"}
    assert store.stages(SECRET) == {"v1": [PREVIOUS], "v2": [CURRENT]}
    assert issuer.calls == [
        ("create", SECRET, {"key": "old", "keep": "same"}),
        ("apply", SECRET, {"key": "old", "keep": "same"}, {"key": "new", "keep": "same"}),
        ("verify", SECRET, {"key": "new", "keep": "same"}),
        ("clean_up", SECRET, {"key": "new", "keep": "same"}, {"key": "old", "keep": "same"}),
    ]


def test_refuses_disabled_rotation(store):
    store.rotation = False
    with pytest.raises(RotationDisabledError, match="Rotation is not enabled for example/secret"):
        RotateSecret(store, RecordingIssuer()).execute(request("createSecret"))


def test_refuses_unknown_versions(store):
    with pytest.raises(UnknownVersionError, match="Version nope is not a version of example/secret"):
        RotateSecret(store, RecordingIssuer()).execute(request("createSecret", token="nope"))


def test_refuses_versions_that_are_not_pending(store):
    store.store[SECRET]["v3"] = {"value": None, "stages": ["CUSTOM"]}
    with pytest.raises(VersionNotPendingError, match="Version v3 of example/secret is not AWSPENDING"):
        RotateSecret(store, RecordingIssuer()).execute(request("setSecret", token="v3"))


@pytest.mark.parametrize("step", STEPS)
def test_a_current_version_is_a_no_op(store, step, caplog):
    caplog.set_level(logging.INFO)
    issuer = RecordingIssuer()
    RotateSecret(store, issuer).execute(request(step, token="v1"))
    assert issuer.calls == []
    assert [call[0] for call in store.calls] == ["describe"]
    assert f"{step}: version v1 is already AWSCURRENT" in caplog.text


def test_create_is_idempotent(store):
    issuer = RecordingIssuer()
    use_case = RotateSecret(store, issuer)
    use_case.execute(request("createSecret"))
    first = store.store[SECRET]["v2"]["value"]
    use_case.execute(request("createSecret"))
    assert store.store[SECRET]["v2"]["value"] == first
    assert [call[0] for call in issuer.calls] == ["create"]


def test_create_does_not_overwrite_pending_on_a_read_failure(store):
    issuer = RecordingIssuer()

    read = store.get_value

    def fail(secret_id, *, stage=None, version_id=None):
        if stage == PENDING:
            raise UpstreamError("throttled")
        return read(secret_id, stage=stage, version_id=version_id)

    store.get_value = fail
    with pytest.raises(UpstreamError):
        RotateSecret(store, issuer).execute(request("createSecret"))
    assert issuer.calls == []
    assert ("put_pending", SECRET, "v2") not in store.calls


def test_create_reads_current_and_stores_pending(store):
    RotateSecret(store, RecordingIssuer()).execute(request("createSecret"))
    assert ("get_value", SECRET, PENDING, "v2") in store.calls
    assert ("get_value", SECRET, CURRENT, None) in store.calls
    assert ("put_pending", SECRET, "v2") in store.calls
    assert store.stages(SECRET)["v2"] == [PENDING]


def test_logs_ids_and_step(store, caplog):
    caplog.set_level(logging.INFO)
    RotateSecret(store, RecordingIssuer()).execute(request("createSecret"))
    assert "createSecret: example/secret version v2" in caplog.text


def test_finish_without_a_current_version(store):
    store.store[SECRET] = {"v2": {"value": SecretValue({"key": "new"}).to_json(), "stages": [PENDING]}}
    issuer = RecordingIssuer()
    RotateSecret(store, issuer).execute(request("finishSecret"))
    assert ("move_stage", SECRET, CURRENT, "v2", None) in store.calls
    assert issuer.calls == [("clean_up", SECRET, {"key": "new"}, None)]


@pytest.mark.parametrize(
    ("step", "fails"), [("createSecret", "create"), ("setSecret", "apply"), ("testSecret", "verify")]
)
def test_issuer_failures_keep_awscurrent(store, step, fails):
    use_case = RotateSecret(store, RecordingIssuer(fail_on=fails))
    if step != "createSecret":
        RotateSecret(store, RecordingIssuer()).execute(request("createSecret"))
    with pytest.raises(CredentialTestError):
        use_case.execute(request(step))
    assert store.current(SECRET) == {"key": "old", "keep": "same"}


def test_clean_up_failure_happens_after_promotion(store):
    for step in STEPS[:3]:
        RotateSecret(store, RecordingIssuer()).execute(request(step))
    with pytest.raises(CredentialTestError):
        RotateSecret(store, RecordingIssuer(fail_on="clean_up")).execute(request("finishSecret"))
    assert store.current(SECRET)["key"] == "new"


def test_steps_fail_when_the_pending_value_is_missing(store):
    with pytest.raises(Exception, match="has no value"):
        RotateSecret(store, RecordingIssuer()).execute(request("testSecret"))


def test_steps_fail_when_the_current_value_is_not_json(store):
    store.store[SECRET]["v1"]["value"] = "not json"
    with pytest.raises(InvalidSecretValueError):
        RotateSecret(store, RecordingIssuer()).execute(request("createSecret"))
