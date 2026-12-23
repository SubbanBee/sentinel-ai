import pytest

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.routes import security_logs


app = FastAPI()
app.include_router(security_logs.router)
client = TestClient(app)


def test_get_security_logs_success(monkeypatch):
    sample_logs = [
        {
            "id": 1,
            "created_at": "2026-12-23T10:30:00",
            "source": "PROMPT",
            "classification": "SUSPICIOUS",
            "risk_score": 65,
            "decision": "REVIEW",
            "findings": [],
            "request_id": "test-123"
        }
    ]

    def mock_get_security_events(limit):
        assert limit == 100
        return sample_logs

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events
    )

    response = client.get("/api/security-logs")

    assert response.status_code == 200
    body = response.json()
    assert body["success"] is True
    assert body["data"]["logs"] == sample_logs
    assert body["error"] is None


def test_get_security_logs_empty(monkeypatch):
    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        lambda limit: []
    )

    response = client.get("/api/security-logs")

    assert response.status_code == 200
    assert response.json()["data"]["logs"] == []


def test_get_security_logs_custom_limit(monkeypatch):
    received = {}

    def mock_get_security_events(limit):
        received["limit"] = limit
        return []

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events
    )

    response = client.get("/api/security-logs?limit=25")

    assert response.status_code == 200
    assert received["limit"] == 25


def test_get_security_logs_invalid_limit():
    response = client.get("/api/security-logs?limit=0")
    assert response.status_code == 422


def test_get_security_logs_limit_above_maximum():
    response = client.get("/api/security-logs?limit=501")
    assert response.status_code == 422


def test_get_security_logs_database_error(monkeypatch):
    def mock_get_security_events(limit):
        raise RuntimeError("Database connection failed")

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events
    )

    response = client.get("/api/security-logs")

    assert response.status_code == 500
    body = response.json()
    assert body["success"] is False
    assert body["data"] is None
    assert body["error"]["code"] == "SECURITY_LOGS_RETRIEVAL_FAILED"
