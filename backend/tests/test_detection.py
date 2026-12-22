import io, json, sys, http.client
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pytest
import intel
from analysis import analyze_url, normalize_url

TARGETS = ["google.com", "paypal.com", "sbi.co.in", "apple.com", "hdfc.com"]


def run(url):
    return analyze_url(normalize_url(url), TARGETS)


@pytest.mark.parametrize("url", [
    "https://paypa1.com", "https://paypal.co", "https://gooogle.com", "https://paypal-login.com",
    "https://secure-paypal.com.evil.ru/x", "https://google.com.evil.net",
    "https://xn--pypal-4ve.com", "https://xn--80ak6aa92e.com", "https://pаypal.com",
    "https://paypal.com@evil.com", "http://3232235777/", "http://0x7f.0.0.1/"])
def test_flagged(url):
    assert run(url)["risk_score"] >= 25


@pytest.mark.parametrize("url", [
    "https://google.com", "https://accounts.google.com/signin", "https://google.co.in",
    "https://paypal.com./", "https://onlinesbi.sbi.co.in", "https://ssi.co.in",
    "https://hdfd.com", "https://example.com/?next=http://other.com", "https://bücher.de"])
def test_not_flagged(url):
    assert run(url)["risk_level"] == "Low"


@pytest.mark.parametrize("url", ["http://..", "javascript://x.com", "http://[abc"])
def test_rejected(url):
    with pytest.raises(ValueError):
        normalize_url(url)


def fake(monkeypatch, body):
    monkeypatch.setattr(intel.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(body))


def test_certificates_sorted_deduplicated_with_status(monkeypatch):
    old = {"name_value": "a.com", "issuer_name": "I", "not_before": "2020-01-01T00:00:00",
           "not_after": "2020-04-01T00:00:00"}
    new = {**old, "name_value": "b.a.com", "not_before": "2026-01-01T00:00:00",
           "not_after": "2099-01-01T00:00:00"}
    fake(monkeypatch, json.dumps([old, old, new, {"name_value": "c"}, "junk"]).encode())
    rows = intel.certificates("a.com")
    assert [r["status"] for r in rows] == ["current", "expired", "unknown"]


@pytest.mark.parametrize("body", [b"<html>busy</html>", b'{"error": 1}'])
def test_certificates_bad_data(monkeypatch, body):
    fake(monkeypatch, body)
    with pytest.raises(ValueError):
        intel.certificates("a.com")


def test_certificates_cut_off(monkeypatch):
    def cut(*a, **k):
        raise http.client.IncompleteRead(b"")
    monkeypatch.setattr(intel.urllib.request, "urlopen", cut)
    with pytest.raises(OSError):
        intel.certificates("a.com")
