"""
google_auth.py

Builds authenticated credentials for the Google Workspace Admin SDK using
a service account with domain-wide delegation.

Real-world setup (not needed for --mock mode):
  1. Create a service account in Google Cloud Console.
  2. Enable domain-wide delegation on the service account.
  3. In Google Workspace Admin Console > Security > API Controls >
     Domain-wide Delegation, authorize the service account's Client ID
     for the scope below.
  4. Set GOOGLE_APPLICATION_CREDENTIALS to the service account JSON key
     path, and pass --admin-email for a super admin to impersonate (the
     Admin SDK Tokens API requires domain admin privileges).
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)

# Read-only is sufficient — this tool audits, it never revokes tokens.
ADMIN_SDK_SCOPES = [
    "https://www.googleapis.com/auth/admin.directory.user.security.readonly",
]


class CredentialError(RuntimeError):
    """Raised when service account credentials can't be built."""


def build_credentials(admin_email: str):
    """
    Build delegated credentials for calling the Admin SDK.

    Imports google-auth lazily so the rest of this tool (and --mock mode)
    doesn't require the dependency to be installed just to run tests or
    demo the risk-scoring logic.
    """
    try:
        from google.oauth2 import service_account
    except ImportError as exc:
        raise CredentialError(
            "google-auth is required for live mode. Install with: "
            "pip install -r requirements.txt"
        ) from exc

    key_path = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    if not key_path:
        raise CredentialError(
            "GOOGLE_APPLICATION_CREDENTIALS is not set. Point it at your "
            "service account JSON key, or run with --mock to use sample "
            "data instead."
        )
    if not os.path.isfile(key_path):
        raise CredentialError(f"No credentials file found at: {key_path}")

    logger.info("Loading service account credentials from %s", key_path)
    credentials = service_account.Credentials.from_service_account_file(
        key_path, scopes=ADMIN_SDK_SCOPES
    )
    delegated = credentials.with_subject(admin_email)
    return delegated
