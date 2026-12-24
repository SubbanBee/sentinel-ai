import pytest
from fastapi.testclient import TestClient

from backend.main import app


ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5174",
    "http://127.0.0.1:5174",
]


@pytest.fixture
def client():
    return TestClient(app)


@pytest.mark.parametrize("origin", ALLOWED_ORIGINS)
def test_cors_allows_configured_origins(client, origin):
    response = client.options(
        "/api/health",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    assert response.headers["access-control-allow-credentials"] == "true"


def test_cors_rejects_unconfigured_origin(client):
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://localhost:5175",
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers
