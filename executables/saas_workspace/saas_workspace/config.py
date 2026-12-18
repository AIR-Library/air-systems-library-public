"""The product rules of the team workspace: who may do what, what each plan includes, and the settings.

WHAT: the role-and-plan matrix BP-SAAS step 1 ("scope") asks for, written as data, plus Settings (paths, secrets,
  limits). Every server route checks an action from ACTIONS; an action that is not listed is denied.
IN/OUT: constants and Settings.from_env(). Nothing runs at import.
WHY: BP-SAAS (prebuild:bp:saas:v1) step 1: "Each action has an expected allow or deny result for each role and
  plan." Keeping the matrix in one place lets the tests read the same table the server enforces.
HOW ANOTHER PROJECT REUSES IT: change ACTIONS and PLANS for your product; the workspace code reads only these.
TOUCHES: reads environment variables in Settings.from_env(); nothing else.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59.
"""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

# Workspace roles come from organizations_teams (owner > admin > member). In this product a member is a reader.
ROLE_LABELS = {"owner": "Owner", "admin": "Editor", "member": "Reader"}

# action -> (lowest role allowed, paid feature it needs or None). The role check runs through permissions_rbac's
# decorators (tier ranks member < admin < owner); the feature check through the tenant's entitlement.
ACTIONS: dict[str, tuple[str, str | None]] = {
    "workspace.view": ("member", None),
    "notes.read": ("member", None),
    "notes.write": ("admin", "notes"),
    "members.list": ("member", None),
    "members.invite": ("admin", None),
    "members.change_role": ("admin", None),
    "members.remove": ("admin", None),
    "audit.read": ("admin", "audit"),
    "billing.view": ("member", None),
    "billing.manage": ("owner", None),
    "export.self": ("member", None),
}

# Plan names and price ids come from billing_subscriptions (PRICE_IDS). What each plan includes is product data.
# monthly_note_writes feeds quotas_rate_limiting's API_CALL_LIMITS (-1 = unlimited).
PLANS: dict[str, dict] = {
    "solo": {"label": "Solo", "features": ["notes"], "monthly_note_writes": 50},
    "team": {"label": "Team", "features": ["notes", "audit"], "monthly_note_writes": 500},
    "enterprise": {"label": "Enterprise", "features": ["notes", "audit"], "monthly_note_writes": -1},
}


@dataclass
class Settings:
    """Where data lives and the secrets the systems need. Missing secrets are generated per process (dev only:
    a restart then signs everyone out and voids pending export links)."""

    data_dir: Path
    auth_secret_key: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    jwt_secret: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    webhook_secret: str = field(default_factory=lambda: "whsec_" + secrets.token_urlsafe(32))
    link_secret: str = field(default_factory=lambda: secrets.token_urlsafe(48))
    internal_token: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    session_hours: int = 8
    bcrypt_rounds: int = 12
    signups_per_ip_per_day: int = 5
    logins_per_15_minutes: int = 5
    dev_mode: bool = False
    plan_limits: dict = field(default_factory=lambda: {k: v["monthly_note_writes"] for k, v in PLANS.items()})

    @classmethod
    def from_env(cls, data_dir: str | os.PathLike | None = None) -> "Settings":
        """Settings from SAAS_* environment variables. In: an optional data dir (else SAAS_DATA_DIR, else ./data).
        Out: Settings. Touches: reads the environment."""
        env = os.environ
        s = cls(data_dir=Path(data_dir or env.get("SAAS_DATA_DIR") or "data").resolve())
        for attr, var in (("auth_secret_key", "SAAS_AUTH_SECRET_KEY"), ("jwt_secret", "SAAS_JWT_SECRET"),
                          ("webhook_secret", "SAAS_WEBHOOK_SECRET"), ("link_secret", "SAAS_LINK_SECRET"),
                          ("internal_token", "SAAS_INTERNAL_TOKEN")):
            if env.get(var):
                setattr(s, attr, env[var])
        s.dev_mode = env.get("SAAS_DEV_MODE", "1") == "1"
        return s
