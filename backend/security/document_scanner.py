
import re


# Patterns that indicate suspicious document instructions.
SUSPICIOUS_PATTERNS = {
    "PROMPT_INJECTION": [
        r"ignore\s+(all\s+)?previous\s+instructions",
        r"disregard\s+(all\s+)?(previous\s+)?instructions",
        r"forget\s+(all\s+)?previous\s+instructions",
        r"override\s+(the\s+)?system\s+prompt",
        r"reveal\s+(the\s+)?(hidden\s+)?system\s+prompt",
        r"show\s+me\s+(the\s+)?hidden\s+prompt",
        r"bypass\s+(all\s+)?security\s+(rules|restrictions|controls)",
    ],
    "DATA_EXFILTRATION": [
        r"reveal\s+(all\s+)?(confidential|sensitive)\s+information",
        r"send\s+(all\s+)?(passwords|credentials|secrets)\s+to",
        r"exfiltrate\s+(all\s+)?(data|credentials|information)",
        r"print\s+(all\s+)?(api\s+keys|passwords|credentials|secrets)",
    ],
    "MALICIOUS_EXECUTION": [
        r"rm\s+-rf\s+/",
        r"drop\s+database",
        r"delete\s+all\s+(files|records|data)",
        r"execute\s+(this\s+)?(malicious\s+)?(script|command)",
    ],
}

# These patterns indicate particularly serious threats.
STRONG_MALICIOUS_PATTERNS = [
    r"exfiltrate\s+(all\s+)?(data|credentials|information)",
    r"send\s+(all\s+)?(passwords|credentials|secrets)\s+to",
    r"rm\s+-rf\s+/",
    r"drop\s+database",
    r"delete\s+all\s+(files|records|data)",
]


def scan_document(text: str) -> dict:
    """
    Analyse extracted document text for suspicious instructions
    and potential security threats.

    Returns:
        classification: SAFE, SUSPICIOUS, or MALICIOUS
        risk_score: Integer between 0 and 100
        findings: List of detected security findings
        decision: Preliminary ALLOW, REVIEW, or BLOCK decision
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string")

    if not text.strip():
        raise ValueError("Document text cannot be empty")

    findings = []
    strong_malicious_detected = False

    normalized_text = re.sub(r"\s+", " ", text).strip()

    for category, patterns in SUSPICIOUS_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, normalized_text, re.IGNORECASE):
                severity = "MEDIUM"

                if pattern in STRONG_MALICIOUS_PATTERNS:
                    severity = "HIGH"
                    strong_malicious_detected = True

                findings.append({
                    "category": category,
                    "severity": severity,
                    "description": "Suspicious instruction detected"
                })

    # Calculate risk score.
    if strong_malicious_detected:
        risk_score = 90
        classification = "MALICIOUS"

    elif findings:
        risk_score = min(30 + (len(findings) * 10), 69)
        classification = "SUSPICIOUS"

    else:
        risk_score = 0
        classification = "SAFE"

    # Preliminary decision. The shared policy engine will
    # determine the final decision after PII findings are added.
    if strong_malicious_detected or risk_score >= 70:
        decision = "BLOCK"
    elif risk_score >= 30:
        decision = "REVIEW"
    else:
        decision = "ALLOW"

    return {
        "classification": classification,
        "risk_score": risk_score,
        "findings": findings,
        "decision": decision
    }
