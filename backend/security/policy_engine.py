
SEVERITY_POINTS = {
    "CRITICAL": 50,
    "HIGH": 35,
    "MEDIUM": 30,
    "LOW": 10,
}


def evaluate_policy(findings: list[dict]) -> dict:
    if not isinstance(findings, list):
        raise TypeError("Findings must be a list")

    risk_score = 0
    reasons = []
    has_high_severity = False

    for finding in findings:
        if not isinstance(finding, dict):
            raise ValueError("Each finding must be a dictionary")

        severity = finding.get("severity", "").upper()

        if severity not in SEVERITY_POINTS:
            raise ValueError(f"Unsupported severity: {severity}")

        risk_score += SEVERITY_POINTS[severity]

        if severity == "HIGH":
            has_high_severity = True

        description = finding.get("description", "")
        reasons.append(
            description or f"{severity} severity finding detected"
        )

    # Preserve the existing risk-score calculation.
    risk_score = min(risk_score, 100)

    # Any HIGH finding immediately results in BLOCK.
    if has_high_severity:
        decision = "BLOCK"
    elif risk_score >= 70:
        decision = "BLOCK"
    elif risk_score >= 30:
        decision = "REVIEW"
    else:
        decision = "ALLOW"

    return {
        "decision": decision,
        "risk_score": risk_score,
        "reasons": reasons
    }
