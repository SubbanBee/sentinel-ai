import pytest

from backend.security.groundedness import check_groundedness


def test_fully_supported_answer():
    result = check_groundedness(
        "Python is a programming language.",
        "Python is a programming language."
    )

    assert result["status"] == "SUPPORTED"
    assert result["score"] is None
    assert result["unsupported_claims"] == []


def test_unsupported_answer():
    result = check_groundedness(
        "Python is a database.",
        "Python is a programming language."
    )

    assert result["status"] == "UNSUPPORTED"
    assert result["score"] is None
    assert result["unsupported_claims"] == ["Python is a database."]


def test_partially_supported_answer():
    result = check_groundedness(
        "Python is a programming language. Python was created in 2020.",
        "Python is a programming language."
    )

    assert result["status"] == "PARTIALLY_SUPPORTED"
    assert result["score"] is None
    assert len(result["unsupported_claims"]) == 1


def test_multiple_statements():
    result = check_groundedness(
        "Python is popular. Java is also popular. Rust is new.",
        "Python is popular. Java is also popular."
    )

    assert result["status"] == "PARTIALLY_SUPPORTED"
    assert result["unsupported_claims"] == ["Rust is new."]


def test_numbered_claims():
    result = check_groundedness(
        "1. Python is popular.\n2. Java is popular.",
        "Python is popular. Java is popular."
    )

    assert result["status"] == "SUPPORTED"
    assert result["unsupported_claims"] == []


def test_bulleted_claims():
    result = check_groundedness(
        "- Python is popular.\n- Java is popular.",
        "Python is popular. Java is popular."
    )

    assert result["status"] == "SUPPORTED"
    assert result["unsupported_claims"] == []


def test_punctuation_is_preserved_in_claims():
    result = check_groundedness(
        "Python is popular! Java is useful?",
        "Python is popular!"
    )

    assert result["status"] == "PARTIALLY_SUPPORTED"
    assert result["unsupported_claims"] == ["Java is useful?"]


def test_partial_support_with_numbered_claims():
    result = check_groundedness(
        "1. Python is popular.\n2. Python was created in 2020.",
        "Python is popular."
    )

    assert result["status"] == "PARTIALLY_SUPPORTED"
    assert result["unsupported_claims"] == [
        "Python was created in 2020."
    ]


def test_empty_context():
    result = check_groundedness(
        "Python is a programming language.",
        ""
    )

    assert result == {
        "status": "NOT_EVALUATED",
        "score": None,
        "unsupported_claims": []
    }


def test_empty_answer():
    result = check_groundedness("", "Some context.")

    assert result["status"] == "NOT_EVALUATED"


def test_whitespace_context():
    result = check_groundedness("Some answer.", "   ")

    assert result["status"] == "NOT_EVALUATED"


def test_whitespace_answer():
    result = check_groundedness("   ", "Some context.")

    assert result["status"] == "NOT_EVALUATED"


def test_case_and_whitespace_normalization():
    result = check_groundedness(
        "PYTHON is a programming language.",
        "Python   is a programming language."
    )

    assert result["status"] == "SUPPORTED"


@pytest.mark.parametrize(
    "invalid_answer",
    [None, 123, 12.5, [], {}, True]
)
def test_invalid_answer_raises_type_error(invalid_answer):
    with pytest.raises(TypeError):
        check_groundedness(invalid_answer, "Some context.")


@pytest.mark.parametrize(
    "invalid_context",
    [None, 123, 12.5, [], {}, True]
)
def test_invalid_context_raises_type_error(invalid_context):
    with pytest.raises(TypeError):
        check_groundedness("Some answer.", invalid_context)
