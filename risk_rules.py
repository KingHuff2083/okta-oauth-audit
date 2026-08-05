"""
risk_rules.py

Defines the risk-scoring policy used to evaluate OAuth scopes granted by
Google Workspace users to third-party applications.

The rules here are intentionally explicit and easy to audit/modify — this
file is the "policy as code" a security team would tune over time as new
apps and scopes come into use.
"""

from dataclasses import dataclass
from enum import IntEnum


class RiskLevel(IntEnum):
    """Ordered so RiskLevel values can be compared (CRITICAL > HIGH, etc.)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class ScopeRule:
    """A single rule: if `match` is found in a scope string, apply `level`."""

    match: str
    level: RiskLevel
    rationale: str


# Ordered roughly from most to least severe. When a token has multiple
# scopes, the token's overall risk is the MAX risk across all its scopes.
SCOPE_RULES: list[ScopeRule] = [
    ScopeRule(
        match="admin.directory",
        level=RiskLevel.CRITICAL,
        rationale="Grants access to manage users, groups, or org-wide "
        "directory data. Compromise of this token affects the whole domain.",
    ),
    ScopeRule(
        match="admin.reports",
        level=RiskLevel.HIGH,
        rationale="Grants access to org-wide audit logs, which may contain "
        "sensitive activity data across all users.",
    ),
    ScopeRule(
        match="drive" ,
        level=RiskLevel.HIGH,
        rationale="Broad Drive access (read/write to all files), not scoped "
        "to files created by the app itself.",
    ),
    ScopeRule(
        match="drive.file",
        level=RiskLevel.LOW,
        rationale="Scoped Drive access limited to files the app itself "
        "created or the user explicitly opened with it.",
    ),
    ScopeRule(
        match="gmail.send",
        level=RiskLevel.HIGH,
        rationale="Can send email as the user — high phishing/BEC risk if "
        "the token is compromised.",
    ),
    ScopeRule(
        match="gmail.readonly",
        level=RiskLevel.HIGH,
        rationale="Can read all of a user's email, including sensitive "
        "correspondence.",
    ),
    ScopeRule(
        match="gmail.modify",
        level=RiskLevel.HIGH,
        rationale="Can read, send, and delete email as the user.",
    ),
    ScopeRule(
        match="cloud-platform",
        level=RiskLevel.CRITICAL,
        rationale="Full access to Google Cloud resources under the "
        "associated project — extremely broad blast radius.",
    ),
    ScopeRule(
        match="calendar",
        level=RiskLevel.MEDIUM,
        rationale="Access to calendar events, which can reveal meeting "
        "attendees, schedules, and sometimes sensitive context.",
    ),
    ScopeRule(
        match="contacts",
        level=RiskLevel.MEDIUM,
        rationale="Access to the user's contact list.",
    ),
    ScopeRule(
        match="userinfo.email",
        level=RiskLevel.LOW,
        rationale="Read-only access to the user's email address — typical "
        "of 'Sign in with Google' style flows.",
    ),
    ScopeRule(
        match="userinfo.profile",
        level=RiskLevel.LOW,
        rationale="Read-only access to basic profile info (name, photo).",
    ),
]

DEFAULT_RULE = ScopeRule(
    match="*",
    level=RiskLevel.MEDIUM,
    rationale="Scope not in the known ruleset — flagged for manual review "
    "rather than silently assumed safe.",
)


def score_scope(scope: str) -> ScopeRule:
    """
    Return the matching rule for a single OAuth scope string.

    NOTE: rules are checked in list order and the FIRST match wins, so
    more specific rules (e.g. drive.file) must be listed before broader
    ones only when the broader one is a substring of the specific one.
    Here we instead check specific-before-broad by matching from the end
    of the scope string when possible; see `_best_match` for the real
    matching logic.
    """
    return _best_match(scope)


def _best_match(scope: str) -> ScopeRule:
    """
    Find the most specific rule for a scope.

    Substring matching alone is ambiguous: 'drive.file' contains 'drive',
    so a naive first-match scan would misclassify the low-risk
    drive.file scope as high-risk. We resolve this by preferring the
    LONGEST matching rule string, since a longer match is always more
    specific.
    """
    candidates = [rule for rule in SCOPE_RULES if rule.match in scope]
    if not candidates:
        return DEFAULT_RULE
    return max(candidates, key=lambda r: len(r.match))


def score_token(scopes: list[str]) -> tuple[RiskLevel, list[ScopeRule]]:
    """
    Score a full OAuth token (which may carry multiple scopes).

    Returns the overall risk level (max across all scopes) and the list
    of individual scope rules that were matched, for reporting.
    """
    if not scopes:
        return RiskLevel.LOW, []

    matched = [_best_match(scope) for scope in scopes]
    overall = max(rule.level for rule in matched)
    return overall, matched
