from backend.security import event_logger


def test_sanitize_findings_keeps_only_safe_metadata():
    findings = [
        {
            "category": "PROMPT_INJECTION",
            "severity": "HIGH",
            "description": "Sensitive user-provided text",
        },
        {
            "type": "EMAIL",
            "masked_value": "a******@example.com",
            "severity": "MEDIUM",
        },
    ]

    result = event_logger.sanitize_findings(findings)

    assert result == [
        {
            "category": "PROMPT_INJECTION",
            "severity": "HIGH",
        },
        {
            "type": "EMAIL",
            "severity": "MEDIUM",
        },
    ]

    assert "Sensitive user-provided text" not in str(result)
    assert "example.com" not in str(result)


def test_record_security_event_saves_sanitized_data(monkeypatch):
    captured = {}

    def fake_save(event):
        captured.update(event)
        return 1

    monkeypatch.setattr(
        event_logger.db,
        "save_security_event",
        fake_save,
    )

    event_logger.record_security_event(
        source="PROMPT",
        classification="MALICIOUS",
        risk_score=70,
        decision="BLOCK",
        findings=[
            {
                "category": "PROMPT_INJECTION",
                "severity": "HIGH",
                "description": "Raw sensitive content",
            }
        ],
    )

    assert captured["source"] == "PROMPT"
    assert captured["classification"] == "MALICIOUS"
    assert captured["risk_score"] == 70
    assert captured["decision"] == "BLOCK"
    assert captured["request_id"] is None
    assert captured["findings"] == [
        {
            "category": "PROMPT_INJECTION",
            "severity": "HIGH",
        }
    ]

    assert "Raw sensitive content" not in str(captured)


def test_record_security_event_does_not_raise_on_database_error(
    monkeypatch,
):
    def fake_save(event):
        raise RuntimeError("Database unavailable")

    monkeypatch.setattr(
        event_logger.db,
        "save_security_event",
        fake_save,
    )

    event_logger.record_security_event(
        source="CHAT",
        classification="SAFE",
        risk_score=0,
        decision="ALLOW",
        findings=[],
    )
