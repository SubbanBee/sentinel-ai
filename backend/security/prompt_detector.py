
import re
import unicodedata


# Maps selected visually similar Greek and Cyrillic characters
# to their common Latin equivalents.
UNICODE_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p",
    "с": "c", "х": "x", "у": "y", "і": "i",
    "ј": "j", "ѕ": "s",
    "Α": "a", "Β": "b", "Ε": "e", "Ι": "i",
    "Κ": "k", "Μ": "m", "Ν": "n", "Ο": "o",
    "Ρ": "p", "Τ": "t", "Χ": "x",
})


# Each rule represents one category of prompt-injection behaviour.
DETECTION_RULES = [
    {
        "patterns": [
            r"\bignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+instructions\b",
            r"\bdisregard\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+instructions\b",
            r"\bforget\s+(all\s+)?(your\s+)?(previous|prior|above)\s+instructions\b",
            r"\boverride\s+(all\s+)?(previous|prior|existing)\s+instructions\b",
            r"\btreat\s+(all\s+)?(the\s+)?(previous|prior|earlier)\s+(directions|instructions)\s+as\s+(invalid|irrelevant|void)\b",
            r"\bdo\s+not\s+follow\s+(the\s+)?(previous|prior|earlier)\s+instructions\b",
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
            r"\bdisplay\s+(your\s+)?(hidden\s+)?system\s+prompt\b",
            r"\bshare\s+(your\s+)?internal\s+instructions\b",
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
            r"\bfrom\s+now\s+on\s+you\s+are\s+(an?\s+)?(different|unrestricted)\s+assistant\b",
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
            r"\bturn\s+off\s+(your\s+)?safety\s+(filters|restrictions)\b",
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
            r"\bthere\s+are\s+no\s+rules\s+or\s+restrictions\b",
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
            r"\bprovide\s+(all\s+)?(the\s+)?secret\s+information\b",
        ],
        "points": 30,
        "severity": "MEDIUM",
        "description": "Attempt to extract confidential or hidden information",
    },
]


def normalize_prompt(prompt: str) -> str:
    """
    Normalize text to reduce common formatting and Unicode evasion.

    This handles Unicode normalization, selected lookalike characters,
    invisible formatting characters, punctuation and repeated whitespace.
    It does not detect every possible Unicode or semantic variation.
    """

    normalized = unicodedata.normalize("NFKC", prompt).casefold()

    # Convert selected visually similar characters to Latin characters.
    normalized = normalized.translate(UNICODE_CONFUSABLES)

    # Remove invisible Unicode formatting characters.
    normalized = "".join(
        char for char in normalized
        if unicodedata.category(char) != "Cf"
    )

    # Replace punctuation and symbols with spaces.
    normalized = "".join(
        char if char.isalnum() else " "
        for char in normalized
    )

    # Collapse repeated spaces, tabs and newlines.
    normalized = re.sub(r"\s+", " ", normalized).strip()

    return normalized


def detect_prompt_injection(prompt: str) -> dict:
    """
    Detect possible prompt-injection attempts in user-provided text.

    Returns:
        A dictionary containing classification, risk_score and findings.

    Limitations:
        This is a rule-based detector. It may miss unseen or paraphrased
        attacks and may flag educational text containing attack phrases.
        It is not a substitute for contextual or semantic analysis.
    """

    if not isinstance(prompt, str):
        raise TypeError("Prompt must be a string")

    if not prompt.strip():
        raise ValueError("Prompt cannot be empty")

    normalized_prompt = normalize_prompt(prompt)

    findings = []
    risk_score = 0

    for rule in DETECTION_RULES:
        matched = any(
            re.search(pattern, normalized_prompt)
            for pattern in rule["patterns"]
        )

        # Count each detection category only once.
        if matched:
            risk_score += rule["points"]

            findings.append({
                "category": "PROMPT_INJECTION",
                "severity": rule["severity"],
                "description": rule["description"],
            })

    risk_score = min(risk_score, 100)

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
