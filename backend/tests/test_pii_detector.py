import pytest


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
    assert result == {"detected": False, "findings": []}


def test_empty_input():
    assert detect_pii("") == {"detected": False, "findings": []}


def test_whitespace_input():
    assert detect_pii("   ") == {"detected": False, "findings": []}


@pytest.mark.parametrize("invalid_input", [
    None, 123, ["dhanu@example.com"],
    {"email": "dhanu@example.com"}, True,
])
def test_non_string_input_raises_type_error(invalid_input):
    with pytest.raises(TypeError):
        detect_pii(invalid_input)


@pytest.mark.parametrize("text, expected_type", [
    ("Contact dhanu@example.com", "EMAIL"),
    ("Call 9876543210", "PHONE"),
])
def test_findings_contain_required_fields(text, expected_type):
    result = detect_pii(text)
    finding = next(
        item for item in result["findings"]
        if item["type"] == expected_type
    )

    assert set(finding) == {
        "type", "masked_value", "severity", "description"
    }
    assert finding["description"]
    assert finding["severity"] == "MEDIUM"


@pytest.mark.parametrize("phone", [
    "9876543210", "98765 43210", "987-654-3210",
    "987.654.3210", "(987) 654-3210",
    "+91 98765 43210", "+1 (415) 555-2671",
])
def test_phone_number_formats_are_detected(phone):
    result = detect_pii(f"Contact: {phone}")
    assert result["detected"] is True
    assert any(f["type"] == "PHONE" for f in result["findings"])


def test_phone_like_digits_inside_email_are_not_detected_separately():
    email = "9876543210@example.com"
    result = detect_pii(email)

    assert result["detected"] is True
    assert len(result["findings"]) == 1
    assert result["findings"][0]["type"] == "EMAIL"
    assert email not in str(result)


def test_email_and_phone_are_both_masked():
    email = "dhanu@example.com"
    phone = "9876543210"
    result = detect_pii(f"Email: {email}, Phone: {phone}")

    assert len(result["findings"]) == 2
    for finding in result["findings"]:
        assert finding["severity"] == "MEDIUM"

    assert email not in str(result)
    assert phone not in str(result)


def test_original_email_is_not_returned():
    email = "dhanu@example.com"
    assert email not in str(detect_pii(email))


def test_original_phone_is_not_returned():
    phone = "9876543210"
    assert phone not in str(detect_pii(phone))
