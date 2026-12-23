## Dhanu

"""
Conservative PII detection for Sentinel AI.

Detects email addresses and phone numbers.
Sensitive values are masked before being returned.

Limitations:
- Regex detection cannot identify every possible PII value.
- Person names and addresses are not detected in this baseline.
- Government identifiers are intentionally not collected.
"""

import re


EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

# Supports common phone formats with spaces, dots, hyphens,
# parentheses and an optional international prefix.
PHONE_PATTERN = re.compile(
    r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)"
)


def _mask_email(email: str) -> str:
    """Mask the email local part while preserving its domain."""
    local, domain = email.split("@", 1)

    if len(local) == 1:
        masked_local = "*"
    else:
        masked_local = local[0] + "*" * (len(local) - 1)

    return f"{masked_local}@{domain}"


def _mask_phone(phone: str) -> str:
    """Keep only the final four digits of a phone number."""
    digits = re.sub(r"\D", "", phone)

    if len(digits) <= 4:
        return "*" * len(digits)

    return "*" * (len(digits) - 4) + digits[-4:]


def detect_pii(text: str) -> dict:
    """
    Detect email addresses and phone numbers.

    Returns masked findings only.
    Raises TypeError when input is not a string.
    Does not classify the entire request as safe or malicious.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")

    findings = []
    email_spans = []

    # Detect emails first so phone detection can skip overlapping matches.
    for match in EMAIL_PATTERN.finditer(text):
        email_spans.append(match.span())

        findings.append({
            "type": "EMAIL",
            "masked_value": _mask_email(match.group()),
            "severity": "MEDIUM",
            "description": "Email address detected and masked."
        })

    # Detect phone numbers.
    for match in PHONE_PATTERN.finditer(text):
        start, end = match.span()

        # Skip any match that overlaps a detected email.
        overlaps_email = any(
            start < email_end and end > email_start
            for email_start, email_end in email_spans
        )

        if overlaps_email:
            continue

        phone = match.group()
        digits = re.sub(r"\D", "", phone)

        # Accept common international and local phone-number lengths.
        if not 10 <= len(digits) <= 15:
            continue

        findings.append({
            "type": "PHONE",
            "masked_value": _mask_phone(phone),
            "severity": "MEDIUM",
            "description": "Phone number detected and masked."
        })

    return {
        "detected": bool(findings),
        "findings": findings
    }
