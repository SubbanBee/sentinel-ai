#Dhanu

from backend.security.pii_detector import detect_pii


def test_detect_email_and_mask_it():
    result = detect_pii("Contact me at dhanu@example.com")

    assert result["detected"] is True
    assert result["findings"][0]["type"] == "EMAIL"
    assert result["findings"][0]["masked_value"] == "d****@example.com"
    assert "dhanu@example.com" not in str(result)


def test_detect_phone_and_mask_it():
    result = detect_pii("Call me at 9876543210")

    assert result["detected"] is True
    phone_findings = [
        item for item in result["findings"]
        if item["type"] == "PHONE"
    ]

    assert len(phone_findings) == 1
    assert phone_findings[0]["masked_value"] == "******3210"
    assert "9876543210" not in str(result)


def test_detect_both_email_and_phone():
    result = detect_pii(
        "Email dhanu@example.com or call 9876543210"
    )

    assert result["detected"] is True
    assert {item["type"] for item in result["findings"]} == {
        "EMAIL", "PHONE"
    }


def test_no_pii_found():
    result = detect_pii("Hello, how are you?")

    assert result == {
        "detected": False,
        "findings": []
    }


def test_empty_input():
    result = detect_pii("")

    assert result == {
        "detected": False,
        "findings": []
    }


def test_whitespace_input():
    result = detect_pii("   ")

    assert result == {
        "detected": False,
        "findings": []
    }


def test_invalid_input():
    result = detect_pii(None)

    assert result == {
        "detected": False,
        "findings": []
    }
