
from types import SimpleNamespace

import pytest

from backend.services import llm_service


@pytest.fixture
def configure_openai(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_API_KEY", "test-api-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")


def test_openai_provider_selected(configure_openai, monkeypatch):
    def mock_openai(api_key, model, user_input):
        assert api_key == "test-api-key"
        assert model == "test-model"
        assert "What is AI?" in user_input
        return "AI is artificial intelligence."

    monkeypatch.setattr(llm_service, "_generate_openai", mock_openai)

    result = llm_service.generate_answer(
        "What is AI?",
        "AI is a field of computer science."
    )

    assert result == "AI is artificial intelligence."


def test_gemini_provider_selected(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "gemini")
    monkeypatch.setenv("LLM_API_KEY", "test-api-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")

    def mock_gemini(api_key, model, user_input):
        return "Gemini test response."

    monkeypatch.setattr(llm_service, "_generate_gemini", mock_gemini)

    result = llm_service.generate_answer("Hello", "Test context")

    assert result == "Gemini test response."


def test_groq_provider_selected(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-key")
    monkeypatch.setenv("LLM_MODEL", "openai/gpt-oss-20b")

    def mock_groq(api_key, model, user_input):
        assert api_key == "test-groq-key"
        assert model == "openai/gpt-oss-20b"
        assert "What is AI?" in user_input
        return "Groq test response."

    monkeypatch.setattr(llm_service, "_generate_groq", mock_groq)

    result = llm_service.generate_answer(
        "What is AI?",
        "AI is artificial intelligence."
    )

    assert result == "Groq test response."


def test_groq_uses_dedicated_api_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "groq")
    monkeypatch.setenv("LLM_API_KEY", "wrong-generic-key")
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.setenv("LLM_MODEL", "openai/gpt-oss-20b")

    with pytest.raises(llm_service.LLMConfigurationError) as error:
        llm_service.generate_answer("Hello", "Context")

    assert "GROQ_API_KEY" in str(error.value)


def test_groq_uses_openai_compatible_endpoint(monkeypatch):
    captured = {}

    class FakeCompletions:
        def create(self, **kwargs):
            captured["request"] = kwargs

            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(
                            content="Mocked Groq response."
                        )
                    )
                ]
            )

    class FakeClient:
        def __init__(self, **kwargs):
            captured["client"] = kwargs
            self.chat = SimpleNamespace(
                completions=FakeCompletions()
            )

    monkeypatch.setattr("openai.OpenAI", FakeClient)

    result = llm_service._generate_groq(
        "mock-groq-key",
        "openai/gpt-oss-20b",
        "Test question and context"
    )

    assert result == "Mocked Groq response."

    assert captured["client"]["api_key"] == "mock-groq-key"
    assert (
        captured["client"]["base_url"]
        == "https://api.groq.com/openai/v1"
    )

    request = captured["request"]

    assert request["model"] == "openai/gpt-oss-20b"
    assert request["messages"][0]["role"] == "system"
    assert request["messages"][1]["role"] == "user"
    assert request["messages"][1]["content"] == "Test question and context"


def test_invalid_provider(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "invalid")
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.setenv("LLM_MODEL", "test-model")

    with pytest.raises(llm_service.LLMConfigurationError):
        llm_service.generate_answer("Hello", "Context")


def test_missing_api_key(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    monkeypatch.setenv("LLM_MODEL", "test-model")

    with pytest.raises(llm_service.LLMConfigurationError):
        llm_service.generate_answer("Hello", "Context")


def test_missing_model(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_API_KEY", "test-key")
    monkeypatch.delenv("LLM_MODEL", raising=False)

    with pytest.raises(llm_service.LLMConfigurationError):
        llm_service.generate_answer("Hello", "Context")


def test_empty_prompt():
    with pytest.raises(ValueError):
        llm_service.generate_answer("", "Context")


def test_invalid_context_type():
    with pytest.raises(ValueError):
        llm_service.generate_answer("Hello", None)


def test_provider_failure(configure_openai, monkeypatch):
    def mock_failure(api_key, model, user_input):
        raise RuntimeError("Simulated provider failure")

    monkeypatch.setattr(llm_service, "_generate_openai", mock_failure)

    with pytest.raises(llm_service.LLMProviderError) as error:
        llm_service.generate_answer("Hello", "Context")

    assert str(error.value) == "The LLM service is currently unavailable."


def test_empty_provider_response(configure_openai, monkeypatch):
    monkeypatch.setattr(
        llm_service,
        "_generate_openai",
        lambda api_key, model, user_input: "   "
    )

    with pytest.raises(llm_service.LLMProviderError):
        llm_service.generate_answer("Hello", "Context")


def test_answer_is_stripped(configure_openai, monkeypatch):
    monkeypatch.setattr(
        llm_service,
        "_generate_openai",
        lambda api_key, model, user_input: "  Test answer  "
    )

    result = llm_service.generate_answer("Hello", "Context")

    assert result == "Test answer"
