"""The product rules of the team workspace: who may do what, what each plan includes, and the settings.

WHAT: the role-and-plan matrix BP-SAAS step 1 ("scope") asks for, written as data, plus Settings (paths, secrets,
  limits). Every server route checks an action from ACTIONS; an action that is not listed is denied.
IN/OUT: constants, Settings.from_env() and Settings.resolve_secrets(). Nothing runs at import.
WHY: BP-SAAS (prebuild:bp:saas:v1) step 1: "Each action has an expected allow or deny result for each role and
  plan." Keeping the matrix in one place lets the tests read the same table the server enforces.
HOW ANOTHER PROJECT REUSES IT: change ACTIONS and PLANS for your product; the workspace code reads only these.
TOUCHES: reads environment variables in Settings.from_env(); resolve_secrets() reads and writes
  <data_dir>/secrets.json.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59. Secrets kept across restarts: 2026-12-18, Claude Code session
  87be2f80 (PR 24 review 4981189373).
"""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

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


# Each secret: (Settings attribute, environment variable, how a new one is made). auth_secret_key keys the stored
# email codes (auth_system), link_secret signs export links, webhook_secret signs payment events, internal_token
# guards /health/ready. jwt_secret is auth_system's token key (this app keeps its own server sessions instead).
SECRET_FIELDS: tuple[tuple[str, str, Callable[[], str]], ...] = (
    ("auth_secret_key", "SAAS_AUTH_SECRET_KEY", lambda: secrets.token_urlsafe(48)),
    ("jwt_secret", "SAAS_JWT_SECRET", lambda: secrets.token_urlsafe(48)),
    ("webhook_secret", "SAAS_WEBHOOK_SECRET", lambda: "whsec_" + secrets.token_urlsafe(32)),
    ("link_secret", "SAAS_LINK_SECRET", lambda: secrets.token_urlsafe(48)),
    ("internal_token", "SAAS_INTERNAL_TOKEN", lambda: secrets.token_urlsafe(24)),
)
SECRETS_FILE = "secrets.json"


def _read_secrets(path: Path) -> dict | None:
    """The secrets saved in the data folder, or None when the file does not exist yet. A file that is not a JSON
    object stops startup with a clear message instead of being replaced: new secrets would void every pending email
    code and export link. Touches: reads the file."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise RuntimeError(f"{path} is not a JSON object. Restore it from a backup, or delete it to make new "
                           "secrets (pending email codes and export links then stop working; sign-ins stay).")
    return data


def _write_secrets(path: Path, values: dict, first: bool) -> bool:
    """Save the secrets readable by the file's owner only (mode 600 on Linux and macOS; on Windows the data
    folder's own permissions apply). first: the file did not exist, so it is created only if it still does not
    (another process that got there first wins, and False is returned so the caller reads its values); otherwise
    a temporary file replaces it in one step. Out: True when written. Touches: the data folder."""
    data = (json.dumps(values, indent=2) + "\n").encode("utf-8")
    target = path if first else path.with_name(f"{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if first else os.O_TRUNC)
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError:
        return False
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if not first:
        os.replace(target, path)
    return True


@dataclass
class Settings:
    """Where data lives and the secrets the systems need.

    A secret left unset (None) is filled by resolve_secrets() from <data_dir>/secrets.json, made once and saved
    there, so a restart keeps pending email codes, export links and payment-event signing working. A secret given
    here or in its SAAS_* variable wins and is never written to the file."""

    data_dir: Path
    auth_secret_key: str | None = None
    jwt_secret: str | None = None
    webhook_secret: str | None = None
    link_secret: str | None = None
    internal_token: str | None = None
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
        for attr, var, _make in SECRET_FIELDS:
            if env.get(var):
                setattr(s, attr, env[var])
        s.dev_mode = env.get("SAAS_DEV_MODE", "1") == "1"
        return s

    def resolve_secrets(self) -> None:
        """Fill every secret that is still unset from <data_dir>/secrets.json, making and saving the ones the file
        lacks. In: nothing. Out: None; afterwards every secret is set. Raises RuntimeError for an unreadable file.

        Why: the secrets used to be made new in every process, so after a restart the emailed verification code no
        longer matched its stored HMAC and the account was stuck (PR 24 review 4981189373, major). Touches: the
        data folder (creates it and the file). 2026-12-18, Claude Code session 87be2f80."""
        unset = [(name, make) for name, _var, make in SECRET_FIELDS if not getattr(self, name)]
        if not unset:
            return
        path = Path(self.data_dir) / SECRETS_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        for _attempt in range(3):
            stored = _read_secrets(path)
            values = dict(stored or {})
            missing = {name: make() for name, make in unset
                       if not (isinstance(values.get(name), str) and values[name])}
            values.update(missing)
            if not missing or _write_secrets(path, values, first=stored is None):
                break
            # Another process created the file between our read and our write: read its values instead.
        else:
            raise RuntimeError(f"could not save {path}")
        for name, _make in unset:
            setattr(self, name, values[name])
