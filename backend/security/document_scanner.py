
import re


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

STRONG_MALICIOUS_PATTERNS = [
    r"exfiltrate\s+(all\s+)?(data|credentials|information)",
    r"send\s+(all\s+)?(passwords|credentials|secrets)\s+to",
    r"rm\s+-rf\s+/",
    r"drop\s+database",
    r"delete\s+all\s+(files|records|data)",
]


def scan_document(text: str) -> dict:
    """
    Detect document-level security threats.

    Classification describes document threats only.
    Final risk score and policy decision are calculated
    by the shared Policy Engine in the API route.
    """

    if not isinstance(text, str):
        raise TypeError("Document text must be a string")

    if not text.strip():
        raise ValueError("Document text cannot be empty")

    findings = []
    malicious_detected = False

    normalized_text = re.sub(r"\s+", " ", text).strip()

    for category, patterns in SUSPICIOUS_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, normalized_text, re.IGNORECASE):

                severity = (
                    "HIGH"
                    if pattern in STRONG_MALICIOUS_PATTERNS
                    else "MEDIUM"
                )

                if severity == "HIGH":
                    malicious_detected = True

                findings.append({
                    "category": category,
                    "severity": severity,
                    "description": "Suspicious instruction detected"
                })

    if malicious_detected:
        classification = "MALICIOUS"
    elif findings:
        classification = "SUSPICIOUS"
    else:
        classification = "SAFE"

    return {
        "classification": classification,
        "findings": findings
    }
