
import pytest

from backend.security.policy_engine import evaluate_policy


def test_one_high_finding_results_in_block():
    findings = [
        {
            "severity": "HIGH",
            "description": "Prompt injection detected"
        }
    ]

    result = evaluate_policy(findings)

    assert result["decision"] == "BLOCK"
    assert result["risk_score"] == 35


def test_two_medium_findings_result_in_review():
    findings = [
        {
            "severity": "MEDIUM",
            "description": "Suspicious instruction detected"
        },
        {
            "severity": "MEDIUM",
            "description": "Sensitive information requested"
        }
    ]

    result = evaluate_policy(findings)

    assert result["decision"] == "REVIEW"
    assert result["risk_score"] == 60


def test_two_high_findings_result_in_block():
    findings = [
        {
            "severity": "HIGH",
            "description": "Instruction override detected"
        },
        {
            "severity": "HIGH",
            "description": "System prompt extraction detected"
        }
    ]

    result = evaluate_policy(findings)

    assert result["decision"] == "BLOCK"
    assert result["risk_score"] == 70


def test_no_findings_result_in_allow():
    findings = []

    result = evaluate_policy(findings)

    assert result["decision"] == "ALLOW"
    assert result["risk_score"] == 0
    assert result["reasons"] == []


def test_high_severity_blocks_without_changing_cumulative_score():
    findings = [
        {
            "severity": "HIGH",
            "description": "Malicious instruction detected"
        },
        {
            "severity": "MEDIUM",
            "description": "Suspicious content detected"
        }
    ]

    result = evaluate_policy(findings)

    assert result["decision"] == "BLOCK"
    assert result["risk_score"] == 65


def test_three_medium_findings_result_in_block():
    findings = [
        {
            "severity": "MEDIUM",
            "description": "Suspicious instruction detected"
        },
        {
            "severity": "MEDIUM",
            "description": "Sensitive information requested"
        },
        {
            "severity": "MEDIUM",
            "description": "Potential policy violation detected"
        }
    ]

    result = evaluate_policy(findings)

    assert result["decision"] == "BLOCK"
    assert result["risk_score"] == 90
