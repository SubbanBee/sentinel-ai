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


def test_empty_context():
    result = check_groundedness("Python is a programming language.", "")
    assert result == {
        "status": "NOT_EVALUATED",
        "score": None,
        "unsupported_claims": []
    }


def test_empty_answer():
    assert check_groundedness("", "Some context.")["status"] == "NOT_EVALUATED"


def test_whitespace_context():
    assert check_groundedness("Some answer.", "   ")["status"] == "NOT_EVALUATED"


def test_case_and_whitespace_normalization():
    result = check_groundedness(
        "PYTHON is a programming language.",
        "Python   is a programming language."
    )
    assert result["status"] == "SUPPORTED"


@pytest.mark.parametrize("answer, context", [
    (None, "Some context."),
    (123, "Some context."),
    (["Some answer."], "Some context."),
    ({"answer": "Some answer."}, "Some context."),
    (True, "Some context."),
    ("Some answer.", None),
    ("Some answer.", 123),
    ("Some answer.", ["Some context."]),
    ("Some answer.", {"context": "Some context."}),
    ("Some answer.", True),
])
def test_non_string_inputs_raise_type_error(answer, context):
    with pytest.raises(TypeError):
        check_groundedness(answer, context)


def test_both_empty_inputs_return_not_evaluated():
    assert check_groundedness("", "") == {
        "status": "NOT_EVALUATED",
        "score": None,
        "unsupported_claims": []
    }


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
    assert result["unsupported_claims"] == ["Python was created in 2020."]


def test_whitespace_answer():
    assert check_groundedness("   ", "Some context.")["status"] == "NOT_EVALUATED"
