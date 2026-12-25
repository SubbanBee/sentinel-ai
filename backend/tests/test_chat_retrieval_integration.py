import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.database import db
from backend.routes import chat


@pytest.fixture
def real_knowledge_database(tmp_path, monkeypatch):
    database_path = tmp_path / "chat_retrieval_integration.db"
    monkeypatch.setenv("DATABASE_PATH", str(database_path))

    db.initialize_database()

    db.insert_knowledge_chunks([
        {
            "content": (
                "The Sentinel AI deployment guide explains that "
                "FastAPI powers its backend API and SQLite stores "
                "approved knowledge for retrieval."
            ),
            "source": "sentinel_deployment_guide.txt",
        }
    ])


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(
        chat,
        "record_security_event",
        lambda **kwargs: None,
    )

    app = FastAPI()
    app.include_router(chat.router)

    return TestClient(app)


def test_real_database_retrieval_reaches_chat_answer_generator(
    real_knowledge_database,
    client,
    monkeypatch,
):
    captured = {}

    def fake_generate_answer(prompt, context):
        captured["prompt"] = prompt
        captured["context"] = context

        return (
            "The Sentinel AI deployment guide says FastAPI powers "
            "the backend API."
        )

    monkeypatch.setattr(chat, "generate_answer", fake_generate_answer)

    monkeypatch.setattr(
        chat,
        "check_groundedness",
        lambda answer, context: {
            "status": "SUPPORTED",
            "score": None,
            "unsupported_claims": [],
        },
    )

    query = "FastAPI SQLite"

    response = client.post(
        "/api/chat",
        json={"message": query},
    )

    assert response.status_code == 200

    body = response.json()

    assert body["success"] is True
    assert body["data"]["decision"] == "ALLOW"
    assert body["data"]["groundedness"]["status"] == "SUPPORTED"

    assert captured["prompt"] == query
    assert "sentinel_deployment_guide.txt" in captured["context"]
    assert "FastAPI powers its backend API" in captured["context"]
    assert "SQLite stores approved knowledge" in captured["context"]

    assert "FastAPI powers the backend API" in body["data"]["answer"]
    assert body["data"]["conversation_id"].startswith("conv_")
