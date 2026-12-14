from tests.fakes import STEPS


def event(secret_id, step, token="v2"):
    return {"SecretId": secret_id, "ClientRequestToken": token, "Step": step}


def rotate(handler, secrets, secret_id, token="v2", steps=STEPS):
    secrets.start(secret_id, token)
    return [handler(event(secret_id, step, token), None) for step in steps]
