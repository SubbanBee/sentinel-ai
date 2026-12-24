import logging
import re
import uuid

from backend.database import db


logger = logging.getLogger(__name__)

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}


def sanitize_findings(findings: list[dict]) -> list[dict]:
    """Keep only safe security metadata. Never store user content or PII."""

    sanitized = []

    for finding in findings:
        if not isinstance(finding, dict):
            continue

        safe_finding = {}

        for key in ("category", "type"):
            value = finding.get(key)

            if (
                isinstance(value, str)
                and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value)
            ):
                safe_finding[key] = value.upper()

        severity = finding.get("severity")

        if isinstance(severity, str):
            severity = severity.upper()

            if severity in ALLOWED_SEVERITIES:
                safe_finding["severity"] = severity

        if safe_finding:
            sanitized.append(safe_finding)

    return sanitized


def record_security_event(
    source: str,
    classification: str,
    risk_score: int,
    decision: str,
    findings: list[dict],
    request_id: str | None = None,
) -> None:
    """Save a sanitized event without interrupting the original request."""

    try:
        if request_id is None:
            request_id = str(uuid.uuid4())
        db.save_security_event({
            "source": source,
            "classification": classification,
            "risk_score": risk_score,
            "decision": decision,
            "findings": sanitize_findings(findings),
            "request_id": request_id,
        })

    except Exception:
        logger.exception(
            "Security event recording failed for source=%s",
            source,
        )
