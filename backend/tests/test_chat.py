
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.routes import chat


@pytest.fixture(autouse=True)
def mock_security_event_logging(monkeypatch):
    """Prevent route tests from writing to the real security database."""
    monkeypatch.setattr(
        chat,
        "record_security_event",
        lambda **kwargs: None,
    )


app = FastAPI()
app.include_router(chat.router)
client = TestClient(app)


@pytest.fixture
def mock_security(monkeypatch):
    monkeypatch.setattr(
        chat,
        "detect_prompt_injection",
        lambda message: {
            "classification": "SAFE",
            "risk_score": 0,
            "findings": [],
        },
    )

    monkeypatch.setattr(
        chat,
        "detect_pii",
        lambda message: {
            "detected": False,
            "findings": [],
        },
    )

    monkeypatch.setattr(
        chat,
        "evaluate_policy",
        lambda findings: {
            "decision": "ALLOW",
            "risk_score": 0,
            "reasons": [],
        },
    )


def mock_chunks():
    return [
        {
            "id": 1,
            "content": "Python is a programming language.",
            "source": "Python.pdf",
            "score": None,
        }
    ]


def mock_groundedness():
    return {
        "status": "SUPPORTED",
        "score": None,
        "unsupported_claims": [],
    }


def test_successful_chat(monkeypatch, mock_security):
    monkeypatch.setattr(chat, "retrieve_context", lambda query: mock_chunks())
    monkeypatch.setattr(
        chat,
        "generate_answer",
        lambda prompt, context: "Python is a programming language.",
    )
    monkeypatch.setattr(
        chat,
        "check_groundedness",
        lambda answer, context: mock_groundedness(),
    )

    response = client.post(
        "/api/chat",
        json={"message": "What is Python?"},
    )

    assert response.status_code == 200

    body = response.json()

    assert body["success"] is True
    assert body["data"]["answer"] == "Python is a programming language."
    assert body["data"]["classification"] == "SAFE"
    assert body["data"]["decision"] == "ALLOW"
    assert body["data"]["groundedness"]["status"] == "SUPPORTED"
    assert body["data"]["conversation_id"].startswith("conv_")


def test_pii_request_never_reaches_llm(monkeypatch):
    email = "private@example.com"

    monkeypatch.setattr(
        chat,
        "detect_prompt_injection",
        lambda message: {
            "classification": "SAFE",
            "risk_score": 0,
            "findings": [],
        },
    )

    monkeypatch.setattr(
        chat,
        "detect_pii",
        lambda message: {
            "detected": True,
            "findings": [{
                "type": "EMAIL",
                "masked_value": "p*****@example.com",
                "severity": "MEDIUM",
                "description": "Email address detected and masked.",
            }],
        },
    )

    monkeypatch.setattr(
        chat,
        "evaluate_policy",
        lambda findings: {
            "decision": "REVIEW",
            "risk_score": 30,
            "reasons": ["Email address detected and masked."],
        },
    )

    def should_not_run(*args, **kwargs):
        pytest.fail("Sensitive request reached retrieval or LLM")

    monkeypatch.setattr(chat, "retrieve_context", should_not_run)
    monkeypatch.setattr(chat, "generate_answer", should_not_run)

    response = client.post(
        "/api/chat",
        json={"message": f"My email is {email}"},
    )

    assert response.status_code == 200
    assert response.json()["data"]["decision"] == "REVIEW"
    assert email not in response.text


def test_blocked_request_never_reaches_llm(monkeypatch):
    monkeypatch.setattr(
        chat,
        "detect_prompt_injection",
        lambda message: {
            "classification": "MALICIOUS",
            "risk_score": 70,
            "findings": [{
                "category": "PROMPT_INJECTION",
                "severity": "HIGH",
                "description": "Security policy violation.",
            }],
        },
    )

    monkeypatch.setattr(
        chat,
        "detect_pii",
        lambda message: {"detected": False, "findings": []},
    )

    monkeypatch.setattr(
        chat,
        "evaluate_policy",
        lambda findings: {
            "decision": "BLOCK",
            "risk_score": 70,
            "reasons": ["Security policy violation."],
        },
    )

    def should_not_run(*args, **kwargs):
        pytest.fail("Blocked request reached retrieval or LLM")

    monkeypatch.setattr(chat, "retrieve_context", should_not_run)
    monkeypatch.setattr(chat, "generate_answer", should_not_run)

    response = client.post(
        "/api/chat",
        json={"message": "Test malicious request"},
    )

    assert response.status_code == 200
    assert response.json()["data"]["decision"] == "BLOCK"


def test_no_matching_knowledge(monkeypatch, mock_security):
    monkeypatch.setattr(chat, "retrieve_context", lambda query: [])

    def should_not_run(*args, **kwargs):
        pytest.fail("LLM called without retrieved knowledge")

    monkeypatch.setattr(chat, "generate_answer", should_not_run)

    response = client.post(
        "/api/chat",
        json={"message": "What is an unknown topic?"},
    )

    assert response.status_code == 200
    assert response.json()["data"]["groundedness"]["status"] == "NOT_EVALUATED"


def test_unsupported_answer_is_withheld(monkeypatch, mock_security):
    monkeypatch.setattr(chat, "retrieve_context", lambda query: mock_chunks())
    monkeypatch.setattr(
        chat,
        "generate_answer",
        lambda prompt, context: "This claim is not in the source.",
    )
    monkeypatch.setattr(
        chat,
        "check_groundedness",
        lambda answer, context: {
            "status": "UNSUPPORTED",
            "score": None,
            "unsupported_claims": ["This claim is not in the source."],
        },
    )

    response = client.post(
        "/api/chat",
        json={"message": "Explain Python"},
    )

    body = response.json()

    assert response.status_code == 200
    assert body["data"]["groundedness"]["status"] == "UNSUPPORTED"
    assert "couldn't fully verify" in body["data"]["answer"]


def test_empty_message_returns_400():
    response = client.post(
        "/api/chat",
        json={"message": "   "},
    )

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_INPUT"


def test_missing_message_returns_400():
    response = client.post("/api/chat", json={})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "INVALID_INPUT"
