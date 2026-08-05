#!/usr/bin/env python3
"""
audit.py — Google Workspace OAuth grant / token-sprawl auditor.

Lists third-party OAuth tokens granted by users in a Google Workspace
domain (via the Admin SDK Directory API `tokens` resource), scores each
token's risk based on the scopes it was granted, and outputs a report
so a security team can review and revoke high-risk grants.

This addresses "OAuth token sprawl": over time, employees accumulate
third-party app access that nobody is tracking. Some of it is fine
("Sign in with Google" for a read-only profile). Some of it is a
forgotten integration with full Drive access, still live long after
anyone remembers granting it.

Usage:
    # Demo mode — no credentials needed, uses sample_data/sample_tokens.json
    python audit.py --mock --output report.csv

    # Live mode — requires a domain-wide-delegated service account
    export GOOGLE_APPLICATION_CREDENTIALS=/path/to/key.json
    python audit.py --admin-email admin@yourdomain.com --output report.csv

    # Only show HIGH and CRITICAL findings
    python audit.py --mock --min-risk HIGH
"""

from __future__ import annotations

import argparse
import csv
import json
import logging
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

from google_auth import CredentialError, build_credentials
from risk_rules import RiskLevel, score_token

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
)
logger = logging.getLogger(__name__)

DEFAULT_MOCK_PATH = Path(__file__).parent / "sample_data" / "sample_tokens.json"


@dataclass
class Finding:
    """One row of the report: a single third-party app grant for a user."""

    user: str
    app_name: str
    client_id: str
    scopes: str
    risk_level: str
    top_rationale: str


def fetch_tokens_mock(path: Path = DEFAULT_MOCK_PATH) -> dict:
    """Load sample token data for demo/testing purposes."""
    logger.info("Running in --mock mode, loading sample data from %s", path)
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def fetch_tokens_live(admin_email: str) -> dict:
    """
    Pull real OAuth tokens for every user in the domain via the Admin SDK.

    NOTE: this requires the `directory_v1` client (googleapiclient) and a
    domain-wide-delegated service account — see google_auth.py. Kept as
    a thin wrapper so it's easy to unit test everything else without
    live API access.
    """
    try:
        from googleapiclient.discovery import build
    except ImportError as exc:
        raise CredentialError(
            "google-api-python-client is required for live mode. "
            "Install with: pip install -r requirements.txt"
        ) from exc

    credentials = build_credentials(admin_email)
    service = build("admin", "directory_v1", credentials=credentials)

    users_result: dict = {"users": []}
    page_token = None
    while True:
        resp = (
            service.users()
            .list(customer="my_customer", maxResults=200, pageToken=page_token)
            .execute()
        )
        for user in resp.get("users", []):
            user_key = user["primaryEmail"]
            tokens_resp = service.tokens().list(userKey=user_key).execute()
            tokens = tokens_resp.get("items", [])
            if tokens:
                users_result["users"].append(
                    {"userKey": user_key, "tokens": tokens}
                )
        page_token = resp.get("nextPageToken")
        if not page_token:
            break

    return users_result


def build_findings(raw_data: dict) -> list[Finding]:
    """Turn raw token data into a flat, risk-scored list of findings."""
    findings: list[Finding] = []

    for user_entry in raw_data.get("users", []):
        user_key = user_entry["userKey"]
        for token in user_entry.get("tokens", []):
            scopes = token.get("scopes", [])
            overall_risk, matched_rules = score_token(scopes)

            # Surface the single most severe rationale for the summary
            # column; full scope list is preserved separately.
            top_rule = max(matched_rules, key=lambda r: r.level, default=None)
            top_rationale = top_rule.rationale if top_rule else "No scopes granted."

            findings.append(
                Finding(
                    user=user_key,
                    app_name=token.get("displayText", "(unnamed app)"),
                    client_id=token.get("clientId", "(unknown)"),
                    scopes="; ".join(scopes),
                    risk_level=str(overall_risk),
                    top_rationale=top_rationale,
                )
            )

    return findings


def filter_by_min_risk(
    findings: list[Finding], min_risk: RiskLevel
) -> list[Finding]:
    return [f for f in findings if RiskLevel[f.risk_level] >= min_risk]


def write_csv(findings: list[Finding], path: Path) -> None:
    fieldnames = [f.name for f in Finding.__dataclass_fields__.values()]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(asdict(finding))
    logger.info("Wrote %d findings to %s", len(findings), path)


def write_json(findings: list[Finding], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump([asdict(f) for f in findings], f, indent=2)
    logger.info("Wrote %d findings to %s", len(findings), path)


def print_summary(findings: list[Finding]) -> None:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.risk_level] = counts.get(f.risk_level, 0) + 1

    print("\n=== OAuth Grant Risk Summary ===")
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if level in counts:
            print(f"  {level:<9} {counts[level]}")
    print(f"  {'TOTAL':<9} {len(findings)}\n")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Audit Google Workspace OAuth grants for risky third-party access."
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use bundled sample data instead of calling the live Admin SDK.",
    )
    parser.add_argument(
        "--admin-email",
        help="Super admin email to impersonate for live Admin SDK calls "
        "(required unless --mock is set).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="Path to write the report to (.csv or .json). If omitted, "
        "only the summary is printed.",
    )
    parser.add_argument(
        "--min-risk",
        choices=[level.name for level in RiskLevel],
        default="LOW",
        help="Only include findings at or above this risk level (default: LOW, i.e. all).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not args.mock and not args.admin_email:
        logger.error(
            "Either --mock (demo data) or --admin-email (live mode) is required."
        )
        return 2

    try:
        raw_data = (
            fetch_tokens_mock() if args.mock else fetch_tokens_live(args.admin_email)
        )
    except CredentialError as exc:
        logger.error("Credential error: %s", exc)
        return 1
    except Exception:
        logger.exception("Failed to fetch OAuth token data")
        return 1

    findings = build_findings(raw_data)
    findings = filter_by_min_risk(findings, RiskLevel[args.min_risk])
    findings.sort(key=lambda f: RiskLevel[f.risk_level], reverse=True)

    print_summary(findings)

    if args.output:
        if args.output.suffix == ".json":
            write_json(findings, args.output)
        elif args.output.suffix == ".csv":
            write_csv(findings, args.output)
        else:
            logger.error("Output file must end in .csv or .json")
            return 2

    return 0


if __name__ == "__main__":
    sys.exit(main())
