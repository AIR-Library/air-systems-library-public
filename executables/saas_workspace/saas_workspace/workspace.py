"""The team workspace: BP-SAAS's ten systems joined into one service that runs end to end.

WHAT: Workspace is the integration layer. Every customer action goes through the same order of checks, each done by
  one of the library's systems:
    1. who is signed in          auth_system (password sign-in) + a server session (this file)
    2. is this their workspace   organizations_teams (an active membership, else "not found")
    3. may their role do it      permissions_rbac (require_authenticated / require_admin / require_owner)
    4. does the plan include it  stripe_webhook_entitlements (the workspace's current entitlement)
    5. is it within the limit    quotas_rate_limiting (per-workspace monthly count and rate limits)
    6. is it a retry             idempotency_keys (one effect per Idempotency-Key, per workspace and user)
    7. record the decision       audit_logging (in the workspace's own audit file)
  Plans start in billing_subscriptions (against the payment simulator), payments arrive as signed events at
  receive_webhook, exports run through data_export_compliance, and readiness through health_checks.
IN: Settings (config.py). OUT: methods returning (HTTP status, JSON-able body); server.py maps routes to them.
WHY: the prebuild ladder (owner, 2026-12-18): full prebuilds combine into a full executable, runnable end to end.
  BP-SAAS (AIR record prebuild:bp:saas:v1) was an integration plan; this is the first executable built from it.
  Each blueprint step's check is a test in tests/test_e2e.py (see the README's table).
HOW ANOTHER PROJECT REUSES IT: keep this file and the systems; change config.ACTIONS / PLANS and the tenant's
  records (tenant.py). Swap payments_sim for a real provider and object_store for S3 when going live.
TOUCHES: SQLite files under settings.data_dir; process-wide state in three library modules (permissions_rbac's
  current user and database, health_checks' registry, billing_subscriptions' `stripe` name and
  quotas_rate_limiting's plan limits), so run ONE Workspace per process.
LIMITS: one lock serializes requests (correct, not fast); mail goes to an outbox (wire a mailer to go live); account
  deletion and two-factor sign-in are in the library but not wired here.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59 (owner: "Build BP-SAAS end to end as the first executable").
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path

from . import systems
from .config import ACTIONS, PLANS, ROLE_LABELS, Settings
from .payments_sim import SimulatedStripe
from .tenant import WORKSPACE_ID_RE, TenantCell

_ROLE_DECORATOR = {"member": "require_authenticated", "admin": "require_admin", "owner": "require_owner"}

APP_SQL = """
CREATE TABLE IF NOT EXISTS app_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_app_sessions_user ON app_sessions (user_id);
"""


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Workspace:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.data = Path(settings.data_dir)
        self.data.mkdir(parents=True, exist_ok=True)
        self.sys = systems.load_all()
        self._lock = threading.RLock()
        self.outbox: list[dict] = []          # mail the service would send (dev: shown on the console)
        self._cells: dict[str, TenantCell] = {}

        # 1. identity: auth_system on its own database, plus this app's server sessions
        self._auth_db = self._sqlite("auth.db")
        self.auth = self.sys["auth_system"].AuthSystem(
            self._auth_db, jwt_secret=settings.jwt_secret, bcrypt_rounds=settings.bcrypt_rounds,
            signup_rate_limit_max=settings.signups_per_ip_per_day, login_rate_limit_max=settings.logins_per_15_minutes,
            email_sender=self._mail_code, secret_key=settings.auth_secret_key)
        self._app_db = self._sqlite("app.db", autocommit=True)
        self._app_db.executescript(APP_SQL)

        # 2. membership: organizations_teams
        orgs = self.sys["organizations_teams"]
        self._orgs_mod = orgs
        self._orgs_db = self._sqlite("orgs.db")
        self.org_store = orgs.SqlStore(self._orgs_db)
        self.org_store.create_schema()
        self.orgs = orgs.OrganizationsTeams(self.org_store)

        # 3. permissions: permissions_rbac (module-level database, created once)
        self.rbac = self.sys["permissions_rbac"]
        self.rbac.init_db()

        # 6. retries: idempotency_keys
        idem = self.sys["idempotency_keys"]
        self._idem_db = self._sqlite("idempotency.db")
        self.idem = idem.IdempotencyService(idem.SqlStore(self._idem_db))

        # plans and payments: billing_subscriptions against the simulator; entitlements from signed events
        ent = self.sys["stripe_webhook_entitlements"]
        billing = self.sys["billing_subscriptions"]
        self.payments = SimulatedStripe(settings.webhook_secret, ent.sign_payload)
        billing.stripe = self.payments                       # the module's provider, swapped for the simulator
        self.billing = billing.BillingSystem(str(self.data / "billing.db"))
        # The library opens its billing database without check_same_thread; requests arrive on server threads
        # (serialized by self._lock), so reopen the same file allowing that.
        self.billing.db.conn.close()
        self.billing.db.conn = self._sqlite("billing.db")
        self.price_ids = dict(billing.PRICE_IDS)              # plan -> price id
        self.ent_store = ent.SqliteEntitlementStore(str(self.data / "entitlements.db"))
        self.entitlements = ent.EntitlementService(
            self.ent_store, settings.webhook_secret, {pid: plan for plan, pid in self.price_ids.items()},
            self.payments, user_exists=lambda wid: self.org_store.find_org(wid) is not None)

        # 5. limits: quotas_rate_limiting, per workspace (file database: the engine keeps one connection per thread)
        quotas = self.sys["quotas_rate_limiting"]
        self._quota_mod = quotas
        quotas.API_CALL_LIMITS.update(settings.plan_limits)
        self.quotas = quotas.QuotaEngine(db_path=str(self.data / "quotas.db"))

        # readiness: health_checks, one check per required store
        hc = self.sys["health_checks"]
        self._hc = hc
        hc.set_store(hc.InMemoryHealthCheckStore())
        for name, conn in (("auth", self._auth_db), ("sessions", self._app_db), ("organizations", self._orgs_db),
                           ("idempotency", self._idem_db), ("billing", self.billing.db.conn),
                           ("entitlements", self.ent_store.conn)):
            hc.register_check(name, "database", self._sql_check(conn), True, 2000)
        hc.register_check("quotas", "database", self._quota_check, True, 2000)
        hc.register_check("storage", "filesystem", self._storage_check, True, 2000)

    # ------------------------------------------------------------------------------------------------ helpers --
    def _sqlite(self, name: str, autocommit: bool = False) -> sqlite3.Connection:
        kw = {"isolation_level": None} if autocommit else {}
        return sqlite3.connect(self.data / name, check_same_thread=False, **kw)

    def _mail(self, to: str, subject: str, body: str) -> None:
        self.outbox.append({"to": to, "subject": subject, "body": body, "at": int(time.time())})
        if self.settings.dev_mode and not os.environ.get("SAAS_QUIET"):
            print(f"[dev mail] to {to}: {subject}\n{body}\n", flush=True)

    def _mail_code(self, email: str, code: str) -> None:
        self._mail(email, "Your verification code", f"Your code is {code}")

    @staticmethod
    def _sql_check(conn: sqlite3.Connection):
        def check():
            conn.execute("SELECT 1").fetchone()
            return {"status": "pass"}
        return check

    def _quota_check(self):
        self.quotas._get_conn().execute("SELECT 1").fetchone()
        return {"status": "pass"}

    def _storage_check(self):
        probe = self.data / ".ready-probe"
        probe.write_text("ok")
        probe.unlink()
        return {"status": "pass"}

    def close(self) -> None:
        """Close every database (tests and shutdown)."""
        with self._lock:
            for cell in self._cells.values():
                cell.close()
            self._cells.clear()
            for conn in (self._auth_db, self._app_db, self._orgs_db, self._idem_db, self.billing.db.conn,
                         self.ent_store.conn):
                try:
                    conn.close()
                except sqlite3.Error:
                    pass
            self.quotas.close()

    # ------------------------------------------------------------------------------------- 1. who signed in --
    def signup(self, email: str, password: str, name: str, ip: str):
        with self._lock:
            r = self.auth.signup(email, password, name, ip)
        if r.get("error"):
            status = 429 if r["error"] == "too_many_signups_from_ip" else 400
            return status, {"error": r["error"], "reason": r.get("reason")}
        return 201, {"status": "pending_verification", "email": r["email"]}

    def verify_email(self, email: str, code: str):
        with self._lock:
            r = self.auth.verify_email(email, code)
        if r.get("error"):
            return 400, {"error": r["error"]}
        return 200, {"status": "verified"}

    def login(self, email: str, password: str, ip: str):
        """Out: (status, body, raw session token or None). The token goes in an HttpOnly cookie, never in the body."""
        with self._lock:
            r = self.auth.login(email, password, "web", ip)
            if r.get("status") != "authenticated":
                error = r.get("error") or ("mfa_not_supported" if r.get("status") == "mfa_required" else "login_failed")
                return (429 if error == "too_many_failed_logins" else 401), {"error": error}, None
            user_id = int(r["user"]["id"])
            raw = secrets.token_urlsafe(32)
            now = int(time.time())
            self._app_db.execute("INSERT INTO app_sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                                 (_sha(raw), user_id, now, now + self.settings.session_hours * 3600))
        return 200, {"status": "signed_in", "user": {"id": user_id, "email": r["user"]["email"]}}, raw

    def resolve(self, raw: str | None) -> dict | None:
        """The signed-in user for a session token: present, not expired, not revoked, and the account still active."""
        if not raw or len(raw) > 200:
            return None
        with self._lock:
            row = self._app_db.execute("SELECT user_id FROM app_sessions WHERE token_hash = ? AND revoked_at IS NULL "
                                       "AND expires_at > ?", (_sha(raw), int(time.time()))).fetchone()
            if row is None:
                return None
            user = self._auth_db.execute("SELECT id, email, status FROM users WHERE id = ?", (row[0],)).fetchone()
        if user is None or user[2] != "verified":
            return None
        return {"id": int(user[0]), "email": user[1]}

    def logout(self, raw: str | None):
        if raw:
            with self._lock:
                self._app_db.execute("UPDATE app_sessions SET revoked_at = ? WHERE token_hash = ?",
                                     (int(time.time()), _sha(raw)))
        return 200, {"status": "signed_out"}

    def me(self, user: dict | None):
        if user is None:
            return 401, {"error": "sign_in_required"}
        with self._lock:
            rows = self._orgs_db.execute("SELECT org_id, role FROM memberships WHERE user_id = ? ORDER BY created_at",
                                         (str(user["id"]),)).fetchall()
            spaces = []
            for org_id, role in rows:
                org = self.org_store.find_org(org_id)
                if org:
                    spaces.append({"id": org.id, "name": org.name, "role": role, "role_label": ROLE_LABELS[role]})
        return 200, {"user": user, "workspaces": spaces}

    # --------------------------------------------------------------------------- 2-4. workspace, role, plan --
    def _org_user(self, user: dict):
        return self._orgs_mod.User(id=str(user["id"]), email=user["email"])

    def cell(self, workspace_id: str) -> TenantCell:
        with self._lock:
            if workspace_id not in self._cells:
                org = self.org_store.find_org(workspace_id)
                cell = TenantCell(workspace_id, self.data, self.sys, self.settings, self._mail,
                                  org.name if org else workspace_id)
                cell._members_of = lambda uid, wid=workspace_id: self._member_info(wid, uid)
                self._cells[workspace_id] = cell
            return self._cells[workspace_id]

    def _member_info(self, workspace_id: str, user_id: int):
        m = self.org_store.find_membership(workspace_id, str(user_id))
        if m is None:
            return None
        row = self._auth_db.execute("SELECT email FROM users WHERE id = ?", (int(user_id),)).fetchone()
        return (row[0] if row else ""), m.role

    def plan_of(self, workspace_id: str) -> str | None:
        """The workspace's paid plan now, or None (no plan, unpaid, past due, cancelled or expired)."""
        ent = self.entitlements.get_entitlement(workspace_id)
        return ent["plan"] if ent.get("entitled") and ent.get("plan") in PLANS else None

    def guard(self, user: dict | None, workspace_id: str, action: str):
        """Steps 1-4 for one action. Out: (None, membership, cell) when allowed, else ((status, body), None, None).
        A missing rule denies; a non-member gets "not found", never a hint that the workspace exists."""
        if user is None:
            return (401, {"error": "sign_in_required"}), None, None
        if not WORKSPACE_ID_RE.fullmatch(workspace_id or ""):
            return (404, {"error": "workspace_not_found"}), None, None
        rule = ACTIONS.get(action)
        if rule is None:
            return (403, {"error": "action_not_allowed"}), None, None
        min_role, feature = rule
        with self._lock:
            m = self.org_store.find_membership(workspace_id, str(user["id"]))
            if m is None:
                return (404, {"error": "workspace_not_found"}), None, None

            def check():
                return None
            check.__name__ = action
            decorated = getattr(self.rbac, _ROLE_DECORATOR[min_role])(check)
            self.rbac.set_current_user({"id": user["id"], "tier": m.role})
            try:
                denied = decorated()
            finally:
                self.rbac.set_current_user(None)
            if denied is not None:
                return (403, {"error": "forbidden", "needs_role": ROLE_LABELS[min_role]}), None, None
            if feature is not None:
                plan = self.plan_of(workspace_id)
                if plan is None or feature not in PLANS[plan]["features"]:
                    return (402, {"error": "plan_required", "feature": feature}), None, None
            return None, m, self.cell(workspace_id)

    # -------------------------------------------------------------------------------------------- workspaces --
    def create_workspace(self, user: dict | None, name: str):
        if user is None:
            return 401, {"error": "sign_in_required"}
        with self._lock:
            try:
                org = self.orgs.create_org(self._org_user(user), name)
            except self._orgs_mod.OrgError as e:
                return e.status, {"error": e.code.lower()}
            cell = self.cell(org.id)
            cell.record(user["id"], "workspace.created", "ok")
        return 201, {"id": org.id, "name": org.name, "role": "owner"}

    def view(self, user, workspace_id: str):
        denied, m, cell = self.guard(user, workspace_id, "workspace.view")
        if denied:
            return denied
        ent = self.entitlements.get_entitlement(workspace_id)
        plan = self.plan_of(workspace_id)
        return 200, {"id": workspace_id, "name": cell.name, "role": m.role, "role_label": ROLE_LABELS[m.role],
                     "plan": plan, "subscription_status": ent.get("status"),
                     "features": PLANS[plan]["features"] if plan else []}

    # ------------------------------------------------------------------------------------------------ notes --
    def list_notes(self, user, workspace_id: str):
        denied, _m, cell = self.guard(user, workspace_id, "notes.read")
        if denied:
            return denied
        return 200, {"notes": cell.list_notes()}

    def _idempotent(self, user, workspace_id, key, method, path, body, operation):
        """Steps 5-6: run operation once per (workspace, user, Idempotency-Key); a retry replays the first answer and
        spends no quota. Out: (status, body)."""
        scope = f"{workspace_id}:{user['id']}"
        with self._lock:
            r = self.idem.handle(scope, key, method, path, json.dumps(body, sort_keys=True), operation)
        return r["status"], json.loads(r["body"])

    def create_note(self, user, workspace_id: str, title: str, body: str, idem_key: str | None, ip: str):
        denied, _m, cell = self.guard(user, workspace_id, "notes.write")
        if denied:
            return denied
        if not isinstance(title, str) or not title.strip() or len(title) > 200 or not isinstance(body, str) \
                or len(body) > 20000:
            return 400, {"error": "invalid_note"}
        path = f"/api/workspaces/{workspace_id}/notes"

        def operation():
            plan = self.plan_of(workspace_id)
            q_user = self._quota_mod.User(user_id=workspace_id, tier=plan or "none", ip=ip)
            decision = self.quotas.check_request(q_user, endpoint=path)
            if not decision.allowed:
                cell.record(user["id"], "notes.create", f"refused:{decision.status_code}", "note")
                return {"status": decision.status_code,
                        "body": json.dumps({"error": "limit_reached", "detail": decision.body})}
            note = cell.add_note(user["id"], title.strip(), body)
            self.quotas.record_api_call(q_user, path, status_code=201)
            cell.record(user["id"], "notes.create", "ok", "note", note["id"])
            return {"status": 201, "body": json.dumps(note)}

        return self._idempotent(user, workspace_id, idem_key, "POST", path, {"title": title, "body": body}, operation)

    def update_note(self, user, workspace_id: str, note_id: int, title: str, body: str, idem_key: str | None):
        denied, _m, cell = self.guard(user, workspace_id, "notes.write")
        if denied:
            return denied
        path = f"/api/workspaces/{workspace_id}/notes/{int(note_id)}"

        def operation():
            note = cell.update_note(int(note_id), title, body)
            if note is None:
                return {"status": 404, "body": json.dumps({"error": "note_not_found"})}
            cell.record(user["id"], "notes.update", "ok", "note", note_id)
            return {"status": 200, "body": json.dumps(note)}

        return self._idempotent(user, workspace_id, idem_key, "PATCH", path, {"title": title, "body": body}, operation)

    # ---------------------------------------------------------------------------------------------- members --
    def list_members(self, user, workspace_id: str):
        denied, _m, _cell = self.guard(user, workspace_id, "members.list")
        if denied:
            return denied
        with self._lock:
            members = []
            for m in self.org_store.list_memberships(workspace_id):
                email, _role = self._member_info(workspace_id, int(m.user_id)) or ("", m.role)
                members.append({"user_id": int(m.user_id), "email": email, "role": m.role,
                                "role_label": ROLE_LABELS[m.role]})
        return 200, {"members": members}

    def invite(self, user, workspace_id: str, email: str, role: str):
        denied, _m, cell = self.guard(user, workspace_id, "members.invite")
        if denied:
            return denied
        with self._lock:
            try:
                token = self.orgs.invite(self._org_user(user), workspace_id, email, role)
            except self._orgs_mod.OrgError as e:
                return e.status, {"error": e.code.lower()}
            cell.record(user["id"], "members.invite", "ok", "invitation")
        self._mail(email, f"You are invited to {cell.name}",
                   f"Sign in and accept with this invitation code: {token}")
        return 201, {"invited": email, "role": role}

    def accept_invitation(self, user, token: str):
        if user is None:
            return 401, {"error": "sign_in_required"}
        with self._lock:
            try:
                m = self.orgs.accept_invitation(self._org_user(user), token)
            except self._orgs_mod.OrgError as e:
                return e.status, {"error": e.code.lower()}
            self.cell(m.org_id).record(user["id"], "members.joined", "ok", "membership")
        return 200, {"workspace_id": m.org_id, "role": m.role}

    def change_role(self, user, workspace_id: str, member_id: int, role: str):
        denied, _m, cell = self.guard(user, workspace_id, "members.change_role")
        if denied:
            return denied
        with self._lock:
            try:
                m = self.orgs.change_role(self._org_user(user), workspace_id, str(int(member_id)), role)
            except self._orgs_mod.OrgError as e:
                return e.status, {"error": e.code.lower()}
            cell.record(user["id"], "members.change_role", "ok", "membership", member_id)
        return 200, {"user_id": int(m.user_id), "role": m.role}

    def remove_member(self, user, workspace_id: str, member_id: int):
        denied, _m, cell = self.guard(user, workspace_id, "members.remove")
        if denied:
            return denied
        with self._lock:
            try:
                self.orgs.remove_member(self._org_user(user), workspace_id, str(int(member_id)))
            except self._orgs_mod.OrgError as e:
                return e.status, {"error": e.code.lower()}
            cell.record(user["id"], "members.remove", "ok", "membership", member_id)
        return 200, {"removed": int(member_id)}

    # ---------------------------------------------------------------------------------- plans and payments --
    def billing_view(self, user, workspace_id: str):
        denied, _m, _cell = self.guard(user, workspace_id, "billing.view")
        if denied:
            return denied
        ent = self.entitlements.get_entitlement(workspace_id)
        plans = [{"plan": k, "label": v["label"], "features": v["features"],
                  "monthly_note_writes": self.settings.plan_limits.get(k, v["monthly_note_writes"])}
                 for k, v in PLANS.items() if k in self.price_ids]
        usage = self.quotas.get_usage(workspace_id)
        return 200, {"plan": self.plan_of(workspace_id), "subscription_status": ent.get("status"),
                     "current_period_end": ent.get("current_period_end"), "plans": plans, "usage": usage}

    def start_plan(self, user, workspace_id: str, plan: str, idem_key: str | None):
        denied, _m, cell = self.guard(user, workspace_id, "billing.manage")
        if denied:
            return denied
        if plan not in self.price_ids or plan not in PLANS:
            return 400, {"error": "unknown_plan"}
        path = f"/api/workspaces/{workspace_id}/billing/start"

        def operation():
            customer = "cus_" + workspace_id
            self.payments.register_customer(customer, workspace_id)
            r = self.billing.create_subscription(customer, plan)
            if r.get("error"):
                cell.record(user["id"], "billing.start", "failed", "subscription")
                return {"status": 502, "body": json.dumps({"error": r["error"]})}
            self.receive_webhook(*self.payments.created_event(r["subscription_id"]))
            cell.record(user["id"], "billing.start", "pending_payment", "subscription", r["subscription_id"])
            return {"status": 201, "body": json.dumps({"subscription_id": r["subscription_id"], "plan": plan,
                                                       "status": "incomplete", "paid_features": False})}

        return self._idempotent(user, workspace_id, idem_key, "POST", path, {"plan": plan}, operation)

    def simulate_payment(self, user, workspace_id: str, subscription_id: str, outcome: str):
        """Dev only: act as the paying customer at the provider (pay, fail_renewal, cancel). The resulting signed
        event goes through the same webhook path as a real provider's."""
        if not self.settings.dev_mode:
            return 404, {"error": "not_found"}
        denied, _m, _cell = self.guard(user, workspace_id, "billing.manage")
        if denied:
            return denied
        sub = self.payments.retrieve_subscription(subscription_id or "")
        if not sub or sub.get("metadata", {}).get("user_id") != workspace_id:
            return 404, {"error": "subscription_not_found"}
        action = {"pay": self.payments.pay, "fail_renewal": self.payments.fail_renewal,
                  "cancel": self.payments.cancel}.get(outcome)
        if action is None:
            return 400, {"error": "unknown_outcome"}
        return self.receive_webhook(*action(subscription_id))

    def receive_webhook(self, payload: bytes, signature: str | None):
        """A payment event. Verified, deduplicated and ordered by stripe_webhook_entitlements; only a verified
        event can change access. Out: (status, body)."""
        with self._lock:
            r = self.entitlements.handle_webhook(payload, signature or "")
            status = int(r.get("status", 200))
            if status == 200 and r.get("result") == "applied":
                try:
                    obj = json.loads(payload)["data"]["object"]
                    wid = (obj.get("metadata") or {}).get("user_id") or ""
                    if WORKSPACE_ID_RE.fullmatch(wid) and self.org_store.find_org(wid):
                        self.cell(wid).record(None, "billing.entitlement_changed",
                                              f"{obj.get('status')}:{self.plan_of(wid) or 'no_paid_plan'}",
                                              "subscription", obj.get("id"))
                except (ValueError, KeyError, TypeError):
                    pass
        body = {k: v for k, v in r.items() if k != "status"}
        return status, body

    # ------------------------------------------------------------------------------------- audit and export --
    def audit(self, user, workspace_id: str):
        denied, _m, cell = self.guard(user, workspace_id, "audit.read")
        if denied:
            return denied
        with self._lock:
            return 200, {"events": cell.audit_events()}

    def export(self, user, workspace_id: str, fmt: str):
        denied, _m, cell = self.guard(user, workspace_id, "export.self")
        if denied:
            return denied
        if fmt not in ("json", "csv"):
            return 400, {"error": "unknown_format"}
        with self._lock:
            status = cell.request_export(user["id"], fmt)
        return 202 if status["status"] != "completed" else 200, {
            "export_id": status["export_id"], "status": status["status"], "download": status.get("file_url")}

    def download(self, user, workspace_id: str, key: str, expires: str, sig: str):
        """Out: (status, body bytes or error dict, content type)."""
        if user is None:
            return 401, {"error": "sign_in_required"}, None
        if not WORKSPACE_ID_RE.fullmatch(workspace_id or "") or \
                self.org_store.find_membership(workspace_id, str(user["id"])) is None:
            return 404, {"error": "not_found"}, None
        cell = self.cell(workspace_id)
        if cell.export_owner(key) != user["id"]:
            return 404, {"error": "not_found"}, None
        data = cell.objects.open_signed(key, expires, sig)
        if data is None:
            return 404, {"error": "link_invalid_or_expired"}, None
        ctype = "application/json" if key.endswith(".json") else "text/csv"
        return 200, data, ctype

    # ------------------------------------------------------------------------------------------------ health --
    def health(self, detailed: bool):
        """Public: only pass or fail. Detailed (internal token): each component's status, no connection details."""
        r = self._hc.readiness().get("body") or {}     # health_checks answers {http_status, content_type, body}
        overall = r.get("status", "fail")
        code = 503 if overall == "fail" else 200
        if not detailed:
            return code, {"status": overall}
        checks = {k: (v[0].get("status") if isinstance(v, list) and v else "fail")
                  for k, v in (r.get("checks") or {}).items()}
        return code, {"status": overall, "checks": checks}
