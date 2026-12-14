"""End-to-end tests for the API endpoints (network checks stubbed out)."""
import pytest
from fastapi.testclient import TestClient

from app import main


async def _no_signals(_email):
    return []


@pytest.fixture
def client(monkeypatch):
    # Keep tests offline: stub feed loading and the network-bound checks.
    async def _no_feeds():
        return None

    monkeypatch.setattr(main, "load_feeds", _no_feeds)
    monkeypatch.setattr(main, "NETWORK_CHECKS", [_no_signals])
    with TestClient(main.app) as c:
        yield c


EMAIL = {
    "sender": "alerts@paypa1.com",
    "subject": "URGENT: verify your account now",
    "body_text": "Your account will be suspended immediately. Verify now.",
    "urls": ["http://185.220.101.5/login"],
}


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_analyze_returns_verdict(client):
    r = client.post("/analyze", json=EMAIL)
    assert r.status_code == 200
    body = r.json()
    assert 0 <= body["score"] <= 100
    assert body["verdict"] in {"Safe", "Suspicious", "Dangerous"}
    assert body["signals"], "phishy email should produce signals"


def test_analyze_rejects_missing_fields(client):
    assert client.post("/analyze", json={"sender": "a@b.com"}).status_code == 422


def test_analyze_survives_failing_rule(client, monkeypatch):
    def boom(_email):
        raise RuntimeError("broken check")

    monkeypatch.setattr(main, "RULES", [boom, *main.RULES])
    r = client.post("/analyze", json=EMAIL)
    assert r.status_code == 200
    assert r.json()["signals"]
    assert r.json()["skipped_checks"] == ["boom"]


def test_analyze_survives_failing_network_check(client, monkeypatch):
    async def boom(_email):
        raise RuntimeError("network down")

    monkeypatch.setattr(main, "NETWORK_CHECKS", [boom, _no_signals])
    r = client.post("/analyze", json=EMAIL)
    assert r.status_code == 200
    assert r.json()["skipped_checks"] == ["boom"]


def test_client_signals_whitelisted_and_capped(client):
    payload = dict(EMAIL, client_signals=[
        {"code": "sender_name_impersonation", "message": "x", "weight": 999, "severity": "high"},
        {"code": "made_up_code", "message": "injected", "weight": 100, "severity": "high"},
    ])
    body = client.post("/analyze", json=payload).json()
    codes = {s["code"]: s for s in body["signals"]}
    assert "made_up_code" not in codes
    assert codes["sender_name_impersonation"]["weight"] == 40


def test_bec_without_links_is_not_safe(client):
    # No URLs, but a known contact's name from a new domain asking for a bank change.
    payload = {
        "sender": "jane.smith@outlook-mail.co",
        "subject": "Invoice update",
        "body_text": "Hi, please use our new bank details for this month's invoice. Keep this between us for now.",
        "urls": [],
        "client_signals": [{"code": "sender_name_impersonation",
                            "message": "Jane Smith usually emails you from jane@acme.com",
                            "weight": 40, "severity": "high"}],
    }
    body = client.post("/analyze", json=payload).json()
    assert body["verdict"] == "Dangerous", body


def test_duplicate_client_signals_count_once(client):
    benign = {"sender": "a@b.com", "subject": "Hi", "body_text": "See you at lunch.", "urls": []}
    one = dict(benign, client_signals=[
        {"code": "sender_name_impersonation", "message": "", "weight": 40, "severity": "high"}])
    many = dict(benign, client_signals=one["client_signals"] * 10)
    s1 = client.post("/analyze", json=one).json()["score"]
    s10 = client.post("/analyze", json=many).json()["score"]
    assert s1 == s10 == 40


def test_too_many_client_signals_rejected(client):
    sig = {"code": "sender_first_contact", "message": "", "weight": 10, "severity": "low"}
    assert client.post("/analyze", json=dict(EMAIL, client_signals=[sig] * 11)).status_code == 422


def test_client_message_is_replaced_by_server_text(client):
    payload = dict(EMAIL, client_signals=[{"code": "sender_first_contact",
                                           "message": "<script>x</script> Jane <jane@acme.com>",
                                           "weight": 10, "severity": "low"}])
    sig = next(s for s in client.post("/analyze", json=payload).json()["signals"]
               if s["code"] == "sender_first_contact")
    assert "jane" not in sig["message"].lower() and "<script>" not in sig["message"]
