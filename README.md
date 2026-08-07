# Google Workspace OAuth Grant Audit

Flags risky third-party OAuth grants ("token sprawl") across a Google
Workspace domain, so a security team can review and revoke access nobody
remembers giving out.

## Problem

Every time someone clicks "Sign in with Google" or "Connect to Google
Drive" on a third-party app, that app gets a standing OAuth token — no
password, no MFA prompt, just a live grant that keeps working until
someone explicitly revokes it. Over time this accumulates:

- Apps that were fine to grant broad access to at signup, and were never
  revisited
- Grants tied to accounts that have since left the company
- Scope creep — an app initially granted read-only access later asking
  for (and getting) full Drive or Gmail send access
- Unregistered or lookalike apps that slip past casual review

None of this shows up in a login audit log. It only shows up if someone
goes looking for it — which is what this tool automates.

## What it does

1. Pulls every third-party OAuth token granted by every user in the
   domain, via the Admin SDK Directory API's `tokens` resource.
2. Scores each token's risk based on the scopes it was granted (see
   `risk_rules.py` for the policy — e.g. `drive` = HIGH, `drive.file`
   = LOW, `admin.directory` = CRITICAL).
3. Outputs a sorted report (CSV or JSON) so the riskiest grants surface
   first.

## Quickstart (no credentials needed)

```bash
pip install -r requirements.txt   # optional — --mock mode has no dependencies
python audit.py --mock --output report.csv
```

This runs against the bundled sample dataset (`sample_data/sample_tokens.json`)
which includes a few intentionally-planted risky scenarios — an
unregistered app with directory-admin scope, and a still-active grant
tied to a former contractor's account — so you can see what a real
finding looks like without needing a live Workspace domain.

Sample output:

```
=== OAuth Grant Risk Summary ===
  CRITICAL  2
  HIGH      2
  LOW       2
  TOTAL     6
```

## Live mode

Requires a service account with domain-wide delegation, authorized in
Workspace Admin Console for the
`admin.directory.user.security.readonly` scope (read-only — this tool
audits, it never revokes).

```bash
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/service-account-key.json
python audit.py --admin-email admin@yourdomain.com --output report.csv
```

Only show findings a team would actually triage this week:

```bash
python audit.py --mock --min-risk HIGH
```

## What was verified

- `tests/test_risk_rules.py` — unit tests on the scoring policy itself,
  including a regression test for the specific bug this kind of
  substring-matching logic is prone to: `drive.file` contains the
  substring `drive`, so a naive matcher would misclassify a low-risk
  scoped grant as high-risk. The scorer resolves this by preferring the
  longest (most specific) matching rule.
- `tests/test_audit.py` — pipeline tests against the mock dataset,
  including sanity checks that the two planted risky scenarios are
  actually caught, not just present in the data.
- All 13 tests pass; run with `pytest tests/ -v`.
- Ran the CLI end-to-end against mock data and manually reviewed the
  CSV output before treating the tool as "done" — output above is a
  real run, not a mockup.

## Design notes

- **`--mock` mode has zero dependencies.** The risk-scoring logic (the
  part worth reviewing/testing most) doesn't require Google API
  libraries at all — only live mode does. This keeps the tool runnable
  and testable in restricted/offline environments (like CI).
- **Read-only by design.** This is a detection tool, not a remediation
  tool. Revoking tokens is a separate, higher-stakes action that
  should go through a reviewed process, not get bundled into a script
  that already runs unattended.
- **Unknown scopes default to MEDIUM, not LOW.** A scope the ruleset
  doesn't recognize gets flagged for manual review rather than silently
  passing — new scopes appear as Google ships new APIs, and silent
  pass-through would create a blind spot.

## What I'd do differently at scale

- **Join against an identity source of truth.** Right now a stale
  grant tied to a former employee just shows up as a normal finding.
  Joining `userKey` against Okta/HRIS deprovisioning status would let
  the tool flag "active OAuth grant + deprovisioned user" as its own,
  more urgent category.
- **Track state over time, not just point-in-time.** Running this as a
  one-off script tells you what's risky today. Running it on a
  schedule and diffing against the last run would surface *new* risky
  grants — the more actionable signal for an ops queue — instead of
  re-surfacing the same known findings every time.
- **Feed findings into a ticketing system, not just a file.** In
  production this would open/update a Jira ticket per finding (or per
  app) rather than producing a CSV a human has to manually triage,
  matching the "eliminate a recurring ticket category" framing this
  tool is meant to support.
- **Extend to Okta's own app catalog.** This tool only sees Google
  Workspace-side grants. A fuller picture would also pull Okta's
  application assignments and cross-reference the two, since some
  SaaS access is granted through Okta directly rather than via Google
  OAuth.
- **Add scope-diffing, not just point-in-time scoring.** Detecting
  when an already-approved app's requested scopes *increase* is a
  distinct, higher-signal event worth alerting on separately.

## Repo structure

```
okta-oauth-audit/
├── audit.py              # CLI entrypoint
├── risk_rules.py          # Scope risk-scoring policy
├── google_auth.py          # Service account auth for live mode
├── sample_data/
│   └── sample_tokens.json  # Mock data for --mock mode
├── tests/
│   ├── test_risk_rules.py
│   └── test_audit.py
└── requirements.txt
```
