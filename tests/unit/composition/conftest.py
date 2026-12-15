from types import SimpleNamespace

import boto3
import pytest

from secrets_rotation.composition import cloudflare_token
from secrets_rotation.infrastructure.aws import iam_access_key
from secrets_rotation.infrastructure.cloudflare.api import CloudflareApi
from tests.fakes import FakeIam, FakeOpener, FakeSecretsManager, FakeSts


@pytest.fixture
def world(monkeypatch):
    """Fake AWS clients behind boto3.client, and a fake Cloudflare opener behind the cloudflare_token root."""
    world = SimpleNamespace(
        secrets=FakeSecretsManager(),
        iam=FakeIam([]),
        sts=FakeSts(),
        sts_credentials=[],
        opener=FakeOpener(),
        clients=[],
    )

    def client(service, **kwargs):
        world.clients.append(service)
        if service == "sts":
            world.sts_credentials.append((kwargs["aws_access_key_id"], kwargs["aws_secret_access_key"]))
            return world.sts
        return {"secretsmanager": world.secrets, "iam": world.iam}[service]

    monkeypatch.setattr(boto3, "client", client)
    monkeypatch.setattr(cloudflare_token, "CloudflareApi", lambda: CloudflareApi(opener=world.opener))
    monkeypatch.setattr(iam_access_key, "TEST_DELAY_SECONDS", 0)
    return world
