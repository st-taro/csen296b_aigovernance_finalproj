"""SESSION_SIGNING_KEY: sign-in tokens that every instance accepts (Vercel)."""
import base64
import json
import time

import pytest
from fastapi.testclient import TestClient

from app import config, db
from app.main import app


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(config, "SESSION_SIGNING_KEY", "k" * 64)
    with TestClient(app) as c:
        yield c


def login(c, user="alice", pw="alice123"):
    return c.post("/api/login", json={"username": user, "password": pw}).json()["token"]


def me(c, token):
    return c.get("/api/me", headers={"Authorization": f"Bearer {token}"}).status_code


def other_instance():
    """Another instance has never seen the session row."""
    db.x("DELETE FROM sessions")


def test_accepted_by_an_instance_that_did_not_issue_it(client):
    token = login(client)
    other_instance()
    assert me(client, token) == 200


def test_off_by_default(monkeypatch):
    monkeypatch.setattr(config, "SESSION_SIGNING_KEY", "")
    with TestClient(app) as c:
        token = login(c)
        assert not token.startswith("v1.")
        other_instance()
        assert me(c, token) == 401


def test_forged_or_changed_tokens_are_refused(client, monkeypatch):
    token = login(client)
    other_instance()
    _, body, mac = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body))
    forged = base64.urlsafe_b64encode(json.dumps({**claims, "u": "supervisor"}).encode()).decode()
    for bad in (f"v1.{forged}.{mac}", f"v1.{body}.", f"v1.{body}.{'0' * 64}", "v1..", "v1.", "v1.x.é"):
        assert db.session_user(bad) is None
    monkeypatch.setattr(config, "SESSION_SIGNING_KEY", "x" * 64)
    assert me(client, token) == 401


def test_expired_and_future_tokens_are_refused(client, monkeypatch):
    real = db.now
    for skew in (-(config.SESSION_TTL_MINUTES * 60 + 60), 3600):
        with monkeypatch.context() as m:
            m.setattr(db, "now", lambda: real() + db.timedelta(seconds=skew))
            token = db._signed_token("alice")
        assert me(client, token) == 401


def test_signed_out_token_is_not_adopted_again(client):
    token = login(client)
    client.post("/api/logout", headers={"Authorization": f"Bearer {token}"})
    assert me(client, token) == 401
    other_instance()
    assert me(client, token) == 401


def test_reset_sandbox_still_signs_everyone_out(client):
    alice, admin = login(client), login(client, "admin", "admin123")
    time.sleep(0.02)
    r = client.post("/api/admin/reset-sandbox", headers={"Authorization": f"Bearer {admin}"})
    assert r.status_code == 200
    assert me(client, alice) == 401 and me(client, admin) == 401
    time.sleep(0.02)
    assert me(client, login(client)) == 200


def test_short_key_stops_start_up(monkeypatch):
    monkeypatch.setattr(config, "SESSION_SIGNING_KEY", "short")
    with pytest.raises(ValueError):
        with TestClient(app):
            pass
