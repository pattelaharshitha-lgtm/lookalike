import os, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
os.environ["DB_NAME"] = os.getenv("TEST_DB_NAME", "lookalike_test")  # never the real database
import dns.exception, dns.resolver, pytest
from fastapi.testclient import TestClient
import auth, db, intel
from main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def clean_db():
    assert os.environ["DB_NAME"].endswith("_test")
    db.migrate()
    for t in ("dns", "alerts", "candidate_domains", "target_domains", "url_scans", "reports", "sessions", "users"):
        db.query(f"DELETE FROM {t}")
    auth.attempts.clear()
    client.headers.update(login("tester"))


def login(name):
    body = {"username": name, "password": "test-password"}
    client.post("/auth/register", json=body)
    return {"Authorization": "Bearer " + client.post("/auth/login", json=body).json()["token"]}


def scan(url):
    return client.post("/scan-url", json={"url": url})


@pytest.mark.parametrize("url,level", [("https://example.com", "Low"), ("http://192.168.1.1/a", "Medium"),
                                       ("http://u:p@192.168.1.1/login", "High")])
def test_risk_levels(url, level):
    assert scan(url).json()["analysis"]["risk_level"] == level


@pytest.mark.parametrize("url", ["", "abc", "ftp://x.com", "http://a b.com", "http://x.com:99999"])
def test_invalid_url(url):
    r = scan(url)
    assert r.status_code in (400, 422) and isinstance(r.json()["detail"], str)


def test_history_alerts_and_privacy():
    scan("http://192.168.1.1/a?token=secret"); scan("http://192.168.1.1/a?token=secret")
    rows = client.get("/scans").json()["scans"]
    assert len(rows) == 1 and "secret" not in rows[0]["url"]
    alerts = client.get("/alerts").json()["alerts"]
    assert len(alerts) == 1
    assert client.patch(f"/alerts/{alerts[0]['alert_id']}/read").status_code == 200
    assert client.get("/alerts?unread=true").json()["alerts"] == []
    assert client.patch("/alerts/999999/read").status_code == 404
    client.delete("/scans")
    assert client.get("/scans").json()["scans"] == []


def test_domains_similarity_and_dns(monkeypatch):
    r = client.post("/search-domain", json={"domain": "www.google.com"}).json()
    assert r["saved"] and "g0ogle.com" in r["variations"] and "google.com" not in r["variations"]
    assert all(intel.is_valid_domain(v) for v in r["variations"])
    assert scan("https://g00gle.com").json()["analysis"]["risk_level"] == "Medium"
    assert client.post("/search-domain", json={"domain": "bad_domain"}).status_code == 400

    def missing(*a, **k):
        raise dns.resolver.NXDOMAIN
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", missing)
    assert client.get("/dns/g0ogle.com").json()["status"] == "not_found"

    def timeout(*a, **k):
        raise dns.exception.Timeout
    monkeypatch.setattr(dns.resolver.Resolver, "resolve", timeout)
    assert client.get("/dns/g0ogle.com").json()["status"] == "lookup_failed"


def test_reports():
    body = {"url": "examp1e.com/x", "impersonated_domain": "example.com", "reason": "Fake sign-in page"}
    first = client.post("/reports", json=body)
    assert first.status_code == 201
    assert client.post("/reports", json=body).json()["report_id"] == first.json()["report_id"]
    assert client.post("/reports", json={**body, "reason": "     "}).status_code == 400
    assert client.post("/reports", json={}).status_code == 422


def test_crt_failure_and_health(monkeypatch):
    def down(domain):
        raise OSError
    monkeypatch.setattr(intel, "certificates", down)
    assert client.get("/certificates/example.com").status_code == 502
    assert client.get("/health").json()["database"] == "connected"
    monkeypatch.setenv("DB_PORT", "1")
    assert client.post("/reports", json={"url": "a.com", "impersonated_domain": "b.com", "reason": "reason"}).status_code == 503
    assert scan("https://example.com").status_code == 503


def test_users_cannot_see_each_others_data():
    client.post("/search-domain", json={"domain": "paypal.com"})
    scan("http://192.168.1.1/a")
    alert = client.get("/alerts").json()["alerts"][0]["alert_id"]
    other = login("someone_else")
    assert client.get("/scans", headers=other).json()["scans"] == []
    assert client.get("/alerts", headers=other).json()["alerts"] == []
    assert client.patch(f"/alerts/{alert}/read", headers=other).status_code == 404
    client.delete("/scans", headers=other)
    assert len(client.get("/scans").json()["scans"]) == 1
    # another user's trusted domains do not affect my results
    r = client.post("/scan-url", json={"url": "https://paypa1.com"}, headers=other).json()
    assert r["analysis"]["risk_score"] == 0
    assert client.post("/search-domain", json={"domain": "paypal.com"}, headers=other).json()["saved"]


def test_login_required_and_downloads():
    client.headers.pop("Authorization")
    assert scan("https://example.com").status_code == 401
    assert client.get("/scans").status_code == 401
    assert client.get("/extension.zip").content[:2] == b"PK"
    assert client.get("/app/login.html").status_code == 200
