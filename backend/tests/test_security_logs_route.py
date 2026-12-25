import pytest

from fastapi.testclient import TestClient

from backend.main import app
from backend.routes import security_logs


client = TestClient(app)


def test_get_security_logs_integration_actual_app(monkeypatch):
    sample_logs = [
        {
            "id": 1,
            "created_at": "2026-12-23T10:30:00",
            "source": "PROMPT",
            "classification": "SUSPICIOUS",
            "risk_score": 65,
            "decision": "REVIEW",
            "findings": [],
            "request_id": "test-123",
        }
    ]

    received = {}

    def mock_get_security_events(limit):
        received["limit"] = limit
        return sample_logs

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events,
    )

    response = client.get("/api/security-logs")

    assert response.status_code == 200
    assert received["limit"] == 100
    assert response.json() == {
        "success": True,
        "data": {"logs": sample_logs},
        "error": None,
    }


def test_get_security_logs_empty(monkeypatch):
    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        lambda limit: [],
    )

    response = client.get("/api/security-logs")

    assert response.status_code == 200
    assert response.json() == {
        "success": True,
        "data": {"logs": []},
        "error": None,
    }


def test_get_security_logs_custom_limit(monkeypatch):
    received = {}

    def mock_get_security_events(limit):
        received["limit"] = limit
        return []

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events,
    )

    response = client.get("/api/security-logs?limit=25")

    assert response.status_code == 200
    assert received["limit"] == 25


@pytest.mark.parametrize("limit", [1, 500])
def test_get_security_logs_limit_boundaries(monkeypatch, limit):
    received = {}

    def mock_get_security_events(limit):
        received["limit"] = limit
        return []

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events,
    )

    response = client.get(f"/api/security-logs?limit={limit}")

    assert response.status_code == 200
    assert received["limit"] == limit
    assert response.json()["success"] is True


@pytest.mark.parametrize("limit", [0, 501])
def test_get_security_logs_invalid_limit(limit):
    response = client.get(f"/api/security-logs?limit={limit}")

    assert response.status_code == 400
    assert response.json() == {
        "success": False,
        "data": None,
        "error": {
            "code": "INVALID_INPUT",
            "message": "Limit must be between 1 and 500.",
            "details": {},
        },
    }


def test_get_security_logs_database_error(monkeypatch):
    def mock_get_security_events(limit):
        raise RuntimeError("Database connection failed")

    monkeypatch.setattr(
        security_logs.db,
        "get_security_events",
        mock_get_security_events,
    )

    response = client.get("/api/security-logs")

    assert response.status_code == 500
    assert response.json() == {
        "success": False,
        "data": None,
        "error": {
            "code": "SECURITY_LOGS_RETRIEVAL_FAILED",
            "message": "Unable to retrieve security logs.",
            "details": {},
        },
    }
