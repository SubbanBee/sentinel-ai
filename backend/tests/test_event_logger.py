import uuid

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
    assert isinstance(captured["request_id"], str)
    assert str(uuid.UUID(captured["request_id"])) == captured["request_id"]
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

def test_record_security_event_persists_to_database(
    tmp_path,
    monkeypatch,
):
    test_db = tmp_path / "event_logger_test.db"

    monkeypatch.setenv("DATABASE_PATH", str(test_db))

    event_logger.db.initialize_database()

    event_logger.record_security_event(
        source="PROMPT",
        classification="MALICIOUS",
        risk_score=90,
        decision="BLOCK",
        findings=[
            {
                "category": "PROMPT_INJECTION",
                "severity": "CRITICAL",
                "description": "Sensitive raw user content",
            }
        ],
    )

    saved_events = event_logger.db.get_security_events()

    assert len(saved_events) == 1

    saved_event = saved_events[0]

    assert saved_event["source"] == "PROMPT"
    assert saved_event["classification"] == "MALICIOUS"
    assert saved_event["risk_score"] == 90
    assert saved_event["decision"] == "BLOCK"

    assert saved_event["findings"] == [
        {
            "category": "PROMPT_INJECTION",
            "severity": "CRITICAL",
        }
    ]

    assert isinstance(saved_event["request_id"], str)
    assert str(uuid.UUID(saved_event["request_id"])) == saved_event["request_id"]

    assert "Sensitive raw user content" not in str(saved_event)
