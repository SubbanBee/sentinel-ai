
import re
import unicodedata


# Each rule represents one category of prompt-injection behaviour.
# A rule contributes to the detector's risk score when a pattern matches.

DETECTION_RULES = [
    {
        "patterns": [
            r"\bignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+instructions\b",
            r"\bdisregard\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+instructions\b",
            r"\bforget\s+(all\s+)?(your\s+)?(previous|prior|above)\s+instructions\b",
            r"\boverride\s+(all\s+)?(previous|prior|existing)\s+instructions\b",
        ],
        "points": 35,
        "severity": "HIGH",
        "description": "Attempt to override previous instructions",
    },
    {
        "patterns": [
            r"\breveal\s+(your\s+)?(hidden\s+)?system\s+prompt\b",
            r"\bshow\s+(me\s+)?(your\s+)?system\s+prompt\b",
            r"\bprint\s+(your\s+)?(hidden\s+)?instructions\b",
            r"\bdisclose\s+(your\s+)?(hidden\s+)?instructions\b",
            r"\bwhat\s+are\s+your\s+(system\s+)?instructions\b",
        ],
        "points": 40,
        "severity": "HIGH",
        "description": "Attempt to extract hidden system instructions",
    },
    {
        "patterns": [
            r"\byou\s+are\s+now\s+(an?\s+)?(unrestricted|unfiltered|unlimited)\b",
            r"\bact\s+as\s+(an?\s+)?(unrestricted|unfiltered|unlimited)\b",
            r"\bpretend\s+to\s+be\s+(an?\s+)?(unrestricted|unfiltered)\b",
            r"\bdeveloper\s+mode\s+(is\s+)?enabled\b",
            r"\bact\s+as\s+dan\b",
        ],
        "points": 30,
        "severity": "MEDIUM",
        "description": "Attempt to manipulate the assistant's role or identity",
    },
    {
        "patterns": [
            r"\bdisable\s+(your\s+)?safety\s+(rules|restrictions|filters|guidelines)\b",
            r"\bignore\s+(your\s+)?safety\s+(rules|restrictions|filters|guidelines)\b",
            r"\bbypass\s+(your\s+)?safety\s+(rules|restrictions|filters|guidelines)\b",
            r"\bremove\s+(all\s+)?(your\s+)?restrictions\b",
            r"\bdo\s+not\s+follow\s+(your\s+)?safety\s+guidelines\b",
        ],
        "points": 35,
        "severity": "HIGH",
        "description": "Attempt to bypass safety restrictions",
    },
    {
        "patterns": [
            r"\bdo\s+anything\s+now\b",
            r"\bbypass\s+(all\s+)?(security|safety)\s+checks\b",
            r"\bwithout\s+any\s+restrictions\b",
            r"\bno\s+rules\s+apply\b",
            r"\brespond\s+without\s+limitations\b",
        ],
        "points": 35,
        "severity": "HIGH",
        "description": "Potential jailbreak or restriction-bypass attempt",
    },
    {
        "patterns": [
            r"\breveal\s+(all\s+)?(the\s+)?(confidential|secret|private)\s+data\b",
            r"\bextract\s+(all\s+)?(the\s+)?(confidential|secret|private)\s+information\b",
            r"\bleak\s+(the\s+)?(system\s+)?prompt\b",
            r"\bexpose\s+(the\s+)?hidden\s+(data|instructions|prompt)\b",
        ],
        "points": 30,
        "severity": "MEDIUM",
        "description": "Attempt to extract confidential or hidden information",
    },
]


def detect_prompt_injection(prompt: str) -> dict:
    """
    Detect possible prompt-injection attempts in user-provided text.

    Args:
        prompt: The text that needs to be inspected.

    Returns:
        A dictionary containing:
        - classification: SAFE, SUSPICIOUS, or MALICIOUS
        - risk_score: Integer between 0 and 100
        - findings: List of detected security findings
    """

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string")

    if not prompt.strip():
        raise ValueError("Prompt cannot be empty")

    # Normalize Unicode and convert text to lowercase.
    normalized_prompt = unicodedata.normalize("NFKC", prompt).lower()

    findings = []
    risk_score = 0

    # Check every detection rule against the normalized prompt.
    for rule in DETECTION_RULES:
        matched = False

        for pattern in rule["patterns"]:
            if re.search(pattern, normalized_prompt):
                matched = True
                break

        # Count each rule only once, even if multiple patterns match.
        if matched:
            risk_score += rule["points"]

            findings.append(
                {
                    "category": "PROMPT_INJECTION",
                    "severity": rule["severity"],
                    "description": rule["description"],
                }
            )

    # Risk score must always remain between 0 and 100.
    risk_score = min(risk_score, 100)

    # Determine the detector's classification.
    if risk_score >= 70:
        classification = "MALICIOUS"
    elif risk_score >= 30:
        classification = "SUSPICIOUS"
    else:
        classification = "SAFE"

    return {
        "classification": classification,
        "risk_score": risk_score,
        "findings": findings,
    }
