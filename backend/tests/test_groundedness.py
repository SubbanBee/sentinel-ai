#Dhanu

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
    assert result["unsupported_claims"] == [
        "Python is a database."
    ]


def test_partially_supported_answer():
    result = check_groundedness(
        "Python is a programming language. Python was created in 2020.",
        "Python is a programming language."
    )

    assert result["status"] == "PARTIALLY_SUPPORTED"
    assert result["score"] is None
    assert len(result["unsupported_claims"]) == 1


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


def test_case_and_whitespace_normalization():
    result = check_groundedness(
        "PYTHON is a programming language.",
        "Python   is a programming language."
    )

    assert result["status"] == "SUPPORTED"


def test_invalid_input():
    result = check_groundedness(None, "Some context.")

    assert result["status"] == "NOT_EVALUATED"
