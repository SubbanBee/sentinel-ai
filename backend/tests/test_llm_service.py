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

    monkeypatch.setattr(
        llm_service, "_generate_openai", mock_openai
    )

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

    monkeypatch.setattr(
        llm_service, "_generate_gemini", mock_gemini
    )

    result = llm_service.generate_answer("Hello", "Test context")

    assert result == "Gemini test response."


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

    monkeypatch.setattr(
        llm_service, "_generate_openai", mock_failure
    )

    with pytest.raises(llm_service.LLMProviderError) as error:
        llm_service.generate_answer("Hello", "Context")

    assert str(error.value) == "The LLM service is currently unavailable."


def test_empty_provider_response(configure_openai, monkeypatch):
    monkeypatch.setattr(
        llm_service, "_generate_openai",
        lambda api_key, model, user_input: "   "
    )

    with pytest.raises(llm_service.LLMProviderError):
        llm_service.generate_answer("Hello", "Context")


def test_answer_is_stripped(configure_openai, monkeypatch):
    monkeypatch.setattr(
        llm_service, "_generate_openai",
        lambda api_key, model, user_input: "  Test answer  "
    )

    result = llm_service.generate_answer("Hello", "Context")

    assert result == "Test answer"