import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "rotators", "common"))

import importlib.util  # noqa: E402

from rotation import CURRENT, PENDING, PREVIOUS, RotationError, handle  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(f"{name}_handler", os.path.join(ROOT, "rotators", name, "handler.py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("boto3", type(sys)("boto3"))
    spec.loader.exec_module(module)
    return module


class NotFound(Exception):
    pass


class FakeSecrets:
    """In-memory Secrets Manager with versions and stages; `secret_id` is the secret being rotated."""

    class exceptions:
        ResourceNotFoundException = NotFound

    def __init__(self, secret_id, value, rotation=True):
        self.secret_id = secret_id
        self.rotation = rotation
        self.store = {}
        self.add(secret_id, value)
        self.counter = 0

    @property
    def versions(self):
        return self.store[self.secret_id]

    def add(self, secret_id, value):
        self.store[secret_id] = {"v1": {"value": json.dumps(value), "stages": [CURRENT]}}

    def start(self, token):
        self.versions[token] = {"value": None, "stages": [PENDING]}

    def describe_secret(self, SecretId):
        return {"RotationEnabled": self.rotation, "VersionIdsToStages": {k: list(v["stages"]) for k, v in self.store[SecretId].items()}}

    def get_secret_value(self, SecretId, VersionId=None, VersionStage=None):
        for version, data in self.store.get(SecretId, {}).items():
            if VersionId and version != VersionId:
                continue
            if VersionStage and VersionStage not in data["stages"]:
                continue
            if data["value"] is None:
                raise NotFound()
            return {"SecretString": data["value"], "VersionId": version}
        raise NotFound()

    def put_secret_value(self, SecretId, ClientRequestToken, SecretString, VersionStages):
        self.store[SecretId][ClientRequestToken] = {"value": SecretString, "stages": list(VersionStages)}

    def update_secret_version_stage(self, SecretId, VersionStage, MoveToVersionId, RemoveFromVersionId=None):
        versions = self.store[SecretId]
        for data in versions.values():
            if PREVIOUS in data["stages"]:
                data["stages"].remove(PREVIOUS)
        if RemoveFromVersionId:
            versions[RemoveFromVersionId]["stages"].remove(VersionStage)
            versions[RemoveFromVersionId]["stages"].append(PREVIOUS)
        versions[MoveToVersionId]["stages"] = [VersionStage]

    def get_random_password(self, PasswordLength, ExcludePunctuation):
        self.counter += 1
        return {"RandomPassword": f"generated-{self.counter}-{PasswordLength}"}

    def current(self):
        return json.loads(self.get_secret_value(self.secret_id, VersionStage=CURRENT)["SecretString"])


def rotate(rotator, secrets, token="v2"):
    secrets.start(token)
    for step in ("createSecret", "setSecret", "testSecret", "finishSecret"):
        handle(rotator, {"SecretId": secrets.secret_id, "ClientRequestToken": token, "Step": step})


class HandleTest(unittest.TestCase):
    def test_refuses_disabled_rotation_and_unknown_versions(self):
        random_value = load("random_value")
        secrets = FakeSecrets("app", {"key": "old"}, rotation=False)
        rotator = random_value.RandomValueRotator(secrets, ["key"])
        with self.assertRaises(RotationError):
            handle(rotator, {"SecretId": "app", "ClientRequestToken": "v1", "Step": "createSecret"})
        secrets.rotation = True
        with self.assertRaises(RotationError):
            handle(rotator, {"SecretId": "app", "ClientRequestToken": "nope", "Step": "createSecret"})

    def test_create_is_idempotent(self):
        random_value = load("random_value")
        secrets = FakeSecrets("app", {"key": "old"})
        rotator = random_value.RandomValueRotator(secrets, ["key"])
        secrets.start("v2")
        event = {"SecretId": "app", "ClientRequestToken": "v2", "Step": "createSecret"}
        handle(rotator, event)
        first = secrets.versions["v2"]["value"]
        handle(rotator, event)
        self.assertEqual(secrets.versions["v2"]["value"], first)


class RandomValueTest(unittest.TestCase):
    def test_rotates_only_listed_keys(self):
        random_value = load("random_value")
        secrets = FakeSecrets("app", {"key": "old", "keep": "same"})
        rotate(random_value.RandomValueRotator(secrets, ["key"]), secrets)
        current = secrets.current()
        self.assertTrue(current["key"].startswith("generated-"))
        self.assertEqual(current["keep"], "same")
        self.assertIn(PREVIOUS, secrets.versions["v1"]["stages"])


class FakeIam:
    def __init__(self, keys):
        self.keys = list(keys)
        self.created = 0

    def list_access_keys(self, UserName):
        return {"AccessKeyMetadata": [{"AccessKeyId": key} for key in self.keys]}

    def delete_access_key(self, UserName, AccessKeyId):
        self.keys.remove(AccessKeyId)

    def create_access_key(self, UserName):
        self.created += 1
        key = f"AKIANEW{self.created}"
        self.keys.append(key)
        return {"AccessKey": {"AccessKeyId": key, "SecretAccessKey": f"secret-{self.created}"}}


class IamAccessKeyTest(unittest.TestCase):
    def test_keeps_current_and_previous_key(self):
        iam_access_key = load("iam_access_key")
        secrets = FakeSecrets("smtp", {"user": "mailer", "access_key_id": "AKIAOLD", "secret_access_key": "x"})
        iam = FakeIam(["AKIAOLD", "AKIASTALE"])

        class Sts:
            def get_caller_identity(self):
                return {"Arn": "arn:aws:iam::123456789012:user/mailer"}

        rotator = iam_access_key.IamAccessKeyRotator(secrets, iam, lambda *_: Sts(), sleep=lambda _: None)
        rotate(rotator, secrets)
        self.assertEqual(secrets.current()["access_key_id"], "AKIANEW1")
        self.assertEqual(sorted(iam.keys), ["AKIANEW1", "AKIAOLD"])

    def test_fails_when_the_key_never_authenticates(self):
        iam_access_key = load("iam_access_key")
        secrets = FakeSecrets("smtp", {"user": "mailer", "access_key_id": "AKIAOLD", "secret_access_key": "x"})

        class Sts:
            def get_caller_identity(self):
                raise RuntimeError("InvalidClientTokenId")

        rotator = iam_access_key.IamAccessKeyRotator(secrets, FakeIam(["AKIAOLD"]), lambda *_: Sts(), sleep=lambda _: None)
        with self.assertRaises(RotationError):
            rotate(rotator, secrets)
        self.assertEqual(secrets.current()["access_key_id"], "AKIAOLD")


class FakeCloudflare:
    def __init__(self):
        self.calls = []
        self.next = 0

    def __call__(self, method, path, token, body=None):
        self.calls.append((method, path, token, body))
        if method == "GET" and path.endswith("/verify"):
            return {"status": "active"}
        if method == "GET":
            return {
                "name": "deploy (rotated 2026-01-01 00:00)",
                "policies": [{"id": "p", "effect": "allow", "resources": {"com.cloudflare.api.account.a": "*"}, "permission_groups": [{"id": "g", "name": "Workers"}]}],
            }
        if method == "POST":
            self.next += 1
            return {"id": f"new{self.next}", "value": f"value{self.next}"}
        if method == "PUT":
            return "rolled"
        return None


class CloudflareTokenTest(unittest.TestCase):
    def setUp(self):
        self.module = load("cloudflare_token")

    def test_creates_a_new_token_and_deletes_the_one_from_two_rotations_ago(self):
        secrets = FakeSecrets("deploy", {"account_id": "a", "token_id": "t1", "token": "old", "previous_token_id": "t0"})
        secrets.add("minter", {"token": "minter-token"})
        api = FakeCloudflare()
        rotator = self.module.CloudflareTokenRotator(secrets, "minter", api=api, clock=lambda: 0)
        rotate(rotator, secrets)
        current = secrets.current()
        self.assertEqual((current["token_id"], current["token"], current["previous_token_id"]), ("new1", "value1", "t1"))
        post = next(call for call in api.calls if call[0] == "POST")
        self.assertEqual(post[1], "/accounts/a/tokens")
        self.assertEqual(post[2], "minter-token")
        self.assertEqual(post[3]["policies"][0]["permission_groups"], [{"id": "g"}])
        self.assertTrue(post[3]["name"].startswith("deploy (rotated 1970-01-01"))
        self.assertIn(("DELETE", "/accounts/a/tokens/t0", "minter-token", None), api.calls)

    def test_roll_mode_rolls_in_place(self):
        secrets = FakeSecrets("minter", {"account_id": "a", "token_id": "m", "token": "old", "mode": "roll"})
        api = FakeCloudflare()
        rotate(self.module.CloudflareTokenRotator(secrets, "", api=api), secrets)
        self.assertEqual(secrets.current()["token"], "rolled")
        self.assertEqual(api.calls[0][:3], ("PUT", "/accounts/a/tokens/m/value", "old"))


if __name__ == "__main__":
    unittest.main()
