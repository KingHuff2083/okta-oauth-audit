"""
Unit tests for risk_rules.py.

Run with: pytest tests/
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from risk_rules import RiskLevel, score_scope, score_token  # noqa: E402


def test_drive_full_access_is_high_risk():
    rule = score_scope("https://www.googleapis.com/auth/drive")
    assert rule.level == RiskLevel.HIGH


def test_drive_file_scoped_access_is_low_risk():
    """
    Regression test: drive.file contains the substring 'drive', so a
    naive matcher would misclassify this LOW-risk scoped grant as
    HIGH-risk. This is the exact bug the longest-match logic in
    _best_match() exists to prevent.
    """
    rule = score_scope("https://www.googleapis.com/auth/drive.file")
    assert rule.level == RiskLevel.LOW


def test_admin_directory_is_critical():
    rule = score_scope(
        "https://www.googleapis.com/auth/admin.directory.user"
    )
    assert rule.level == RiskLevel.CRITICAL


def test_cloud_platform_is_critical():
    rule = score_scope("https://www.googleapis.com/auth/cloud-platform")
    assert rule.level == RiskLevel.CRITICAL


def test_unknown_scope_defaults_to_medium_not_low():
    """
    An unrecognized scope should never silently score as LOW — that
    would let a new/unusual scope slip through unreviewed. Defaulting
    to MEDIUM forces a human to look at it at least once.
    """
    rule = score_scope("https://www.googleapis.com/auth/some.new.scope.nobody.has.seen")
    assert rule.level == RiskLevel.MEDIUM


def test_token_risk_is_max_of_its_scopes():
    scopes = [
        "https://www.googleapis.com/auth/userinfo.email",  # LOW
        "https://www.googleapis.com/auth/drive",  # HIGH
    ]
    overall, matched = score_token(scopes)
    assert overall == RiskLevel.HIGH
    assert len(matched) == 2


def test_token_with_no_scopes_is_low_risk():
    overall, matched = score_token([])
    assert overall == RiskLevel.LOW
    assert matched == []


def test_risk_level_ordering_supports_comparison():
    """RiskLevel must be orderable for --min-risk filtering to work."""
    assert RiskLevel.CRITICAL > RiskLevel.HIGH
    assert RiskLevel.HIGH > RiskLevel.MEDIUM
    assert RiskLevel.MEDIUM > RiskLevel.LOW
