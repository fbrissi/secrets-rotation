import pytest

from secrets_rotation.domain.errors import MalformedEventError, UnknownStepError
from secrets_rotation.domain.model import RotationRequest, RotationStep
from secrets_rotation.interfaces.lambda_entrypoint import handle_rotation_event, parse_event

EVENT = {"SecretId": "example/secret", "ClientRequestToken": "v2", "Step": "testSecret"}


class RecordingUseCase:
    def __init__(self):
        self.requests = []

    def execute(self, request):
        self.requests.append(request)


def test_maps_the_event_to_a_request():
    assert parse_event(EVENT) == RotationRequest("example/secret", "v2", RotationStep.TEST)


def test_handle_calls_the_use_case_and_returns_nothing():
    use_case = RecordingUseCase()
    assert handle_rotation_event(EVENT, use_case) is None
    assert use_case.requests == [RotationRequest("example/secret", "v2", RotationStep.TEST)]


@pytest.mark.parametrize("key", ["SecretId", "ClientRequestToken", "Step"])
def test_refuses_missing_keys(key):
    event = {name: value for name, value in EVENT.items() if name != key}
    with pytest.raises(MalformedEventError, match=f"no {key}"):
        parse_event(event)


@pytest.mark.parametrize("event", [None, [], "createSecret"])
def test_refuses_non_objects(event):
    with pytest.raises(MalformedEventError, match="not an object"):
        parse_event(event)


@pytest.mark.parametrize(("key", "value"), [("SecretId", ""), ("ClientRequestToken", 1)])
def test_refuses_empty_ids(key, value):
    with pytest.raises(MalformedEventError, match=key):
        parse_event({**EVENT, key: value})


def test_refuses_unknown_steps_before_calling_the_use_case():
    use_case = RecordingUseCase()
    with pytest.raises(UnknownStepError, match="Unknown step rotate"):
        handle_rotation_event({**EVENT, "Step": "rotate"}, use_case)
    assert use_case.requests == []
