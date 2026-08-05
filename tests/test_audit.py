"""
Tests for audit.py's data pipeline (findings construction, filtering,
output formatting) using the bundled mock dataset — no live API calls.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from audit import build_findings, fetch_tokens_mock, filter_by_min_risk  # noqa: E402
from risk_rules import RiskLevel  # noqa: E402


def test_mock_data_loads():
    data = fetch_tokens_mock()
    assert "users" in data
    assert len(data["users"]) > 0


def test_build_findings_produces_one_row_per_token():
    data = fetch_tokens_mock()
    findings = build_findings(data)

    expected_token_count = sum(
        len(user["tokens"]) for user in data["users"]
    )
    assert len(findings) == expected_token_count


def test_unregistered_reporting_tool_flagged_critical():
    """
    Sanity check against the planted scenario in sample_tokens.json:
    the 'Unknown Reporting Tool' grant includes admin.directory scope,
    which must surface as CRITICAL so it isn't missed in a review.
    """
    data = fetch_tokens_mock()
    findings = build_findings(data)

    match = [f for f in findings if f.app_name == "Unknown Reporting Tool"]
    assert len(match) == 1
    assert match[0].risk_level == "CRITICAL"


def test_min_risk_filter_excludes_lower_findings():
    data = fetch_tokens_mock()
    findings = build_findings(data)

    high_and_above = filter_by_min_risk(findings, RiskLevel.HIGH)
    assert all(
        RiskLevel[f.risk_level] >= RiskLevel.HIGH for f in high_and_above
    )
    assert len(high_and_above) < len(findings)


def test_former_contractor_grant_is_flagged():
    """
    Sanity check: a still-active grant tied to a former contractor
    account should be present in findings so it gets caught in review,
    even though the tool itself doesn't know the account is stale
    (that correlation would come from joining against an HR/IT feed).
    """
    data = fetch_tokens_mock()
    findings = build_findings(data)

    match = [f for f in findings if f.user == "former.contractor@example.com"]
    assert len(match) == 1
    assert match[0].risk_level == "CRITICAL"
