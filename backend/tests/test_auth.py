import os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["DB_NAME"] = os.getenv("TEST_DB_NAME", "lookalike_test")
import pytest
from fastapi.testclient import TestClient
import auth, db
from main import app

client = TestClient(app)
GOOD = {"username": "Asha_1", "password": "correct-horse"}


@pytest.fixture(autouse=True)
def clean():
    assert os.environ["DB_NAME"].endswith("_test")
    db.migrate()
    db.query("DELETE FROM sessions")
    db.query("DELETE FROM users")
    auth.attempts.clear()


def test_register_login_logout():
    assert client.post("/auth/register", json=GOOD).status_code == 201
    assert client.post("/auth/register", json=GOOD).status_code == 409
    assert "correct-horse" not in db.query("SELECT password_hash FROM users")[0]["password_hash"]
    token = client.post("/auth/login", json=GOOD).json()["token"]
    head = {"Authorization": "Bearer " + token}
    assert client.get("/auth/me", headers=head).json() == {"username": "asha_1"}
    assert client.post("/auth/logout", headers=head).status_code == 200
    assert client.get("/auth/me", headers=head).status_code == 401


def test_rejections():
    client.post("/auth/register", json=GOOD)
    assert client.post("/auth/login", json={**GOOD, "password": "wrong-password"}).status_code == 401
    assert client.post("/auth/register", json={**GOOD, "password": "short"}).status_code == 422
    assert client.get("/auth/me").status_code == 401


def test_rate_limit():
    codes = [client.post("/auth/login", json=GOOD).status_code for _ in range(11)]
    assert codes[-1] == 429
