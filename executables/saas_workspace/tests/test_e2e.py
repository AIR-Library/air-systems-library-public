"""End-to-end tests: every BP-SAAS check, driven through the running HTTP server like a browser would.

WHAT: each test starts a fresh Workspace and server on a free port with its own data folder, then signs people up,
  makes workspaces, pays (simulated), writes notes, hits limits, retries, reads the audit trail, exports data and
  breaks a dependency. Test names carry the blueprint step they prove (prebuild:bp:saas:v1, steps 2-12).
RUN: from executables/saas_workspace/: python -m pytest tests -q
WHY: an executable is only "built" when it runs end to end (owner rule, 2026-11-10: "built" needs the same proof
  as "done"). These tests are that proof, in CI on every change.
TOUCHES: temporary folders and localhost ports only. 2026-12-18, Claude Code session 6ba3ce59.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["SAAS_QUIET"] = "1"

from saas_workspace.config import Settings  # noqa: E402
from saas_workspace.server import make_server  # noqa: E402
from saas_workspace.workspace import Workspace  # noqa: E402

PASSWORD = "correct horse battery staple 42"


class App:
    """A running workspace: the server in a thread plus the Workspace object (for its mail outbox)."""

    def __init__(self, tmp_path: Path, **overrides):
        settings = Settings(data_dir=tmp_path / "data", bcrypt_rounds=4, signups_per_ip_per_day=100,
                            logins_per_15_minutes=100, dev_mode=True,
                            plan_limits={"solo": 3, "team": 5, "enterprise": -1})
        for k, v in overrides.items():
            setattr(settings, k, v)
        self.ws = Workspace(settings)
        self.server = make_server(self.ws, "127.0.0.1", 0)
        self.base = "http://127.0.0.1:%d" % self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.ws.close()

    def client(self) -> "Client":
        return Client(self.base)

    def code_for(self, email: str) -> str:
        for mail in reversed(self.ws.outbox):
            m = re.search(r"Your code is (\S+)", mail["body"])
            if mail["to"] == email and m:
                return m.group(1)
        raise AssertionError(f"no code mailed to {email}")

    def invite_token_for(self, email: str) -> str:
        for mail in reversed(self.ws.outbox):
            m = re.search(r"invitation code: (\S+)", mail["body"])
            if mail["to"] == email and m:
                return m.group(1)
        raise AssertionError(f"no invitation mailed to {email}")

    def person(self, email: str) -> "Client":
        """Sign up, verify and sign in. Out: a signed-in client."""
        c = self.client()
        assert c.post("/api/signup", {"email": email, "password": PASSWORD, "name": email.split("@")[0]})[0] == 201
        assert c.post("/api/verify", {"email": email, "code": self.code_for(email)})[0] == 200
        assert c.post("/api/login", {"email": email, "password": PASSWORD})[0] == 200
        return c


class Client:
    def __init__(self, base: str):
        self.base = base
        self.cookie: str | None = None

    def call(self, method: str, path: str, body=None, headers=None, raw: bytes | None = None,
             content_type: str = "application/json"):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        if data is None and method in ("POST", "PATCH", "DELETE"):
            data = b"{}"
        req = urllib.request.Request(self.base + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", content_type)
        if self.cookie:
            req.add_header("Cookie", self.cookie)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status, payload, hdrs = resp.status, resp.read(), resp.headers
        except urllib.error.HTTPError as e:
            status, payload, hdrs = e.code, e.read(), e.headers
        set_cookie = hdrs.get("Set-Cookie")
        if set_cookie:
            value = set_cookie.split(";")[0]
            self.cookie = value if value != "sid=" else None
        ctype = hdrs.get("Content-Type") or ""
        if ctype.startswith("application/json"):
            return status, json.loads(payload or b"null")
        return status, payload

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body, **kw)


@pytest.fixture
def app(tmp_path):
    a = App(tmp_path)
    yield a
    a.close()


def new_space(client: Client, name: str) -> str:
    status, body = client.post("/api/workspaces", {"name": name})
    assert status == 201, body
    return body["id"]


def pay(app: App, owner: Client, wid: str, plan: str = "solo") -> str:
    status, body = owner.post(f"/api/workspaces/{wid}/billing/start", {"plan": plan},
                              headers={"Idempotency-Key": f"start-{wid}-{plan}"})
    assert status == 201, body
    sub = body["subscription_id"]
    status, body = owner.post(f"/api/workspaces/{wid}/billing/simulate", {"subscription_id": sub, "outcome": "pay"})
    assert status == 200 and body.get("result") == "applied", body
    return sub


def note(client: Client, wid: str, title: str, key: str, body: str = "text"):
    return client.post(f"/api/workspaces/{wid}/notes", {"title": title, "body": body}, headers={"Idempotency-Key": key})


def join(app: App, owner: Client, wid: str, email: str, role: str) -> Client:
    person = app.person(email)
    assert owner.post(f"/api/workspaces/{wid}/members/invite", {"email": email, "role": role})[0] == 201
    status, body = person.post("/api/invitations/accept", {"token": app.invite_token_for(email)})
    assert status == 200 and body["role"] == role, body
    return person


# ---------------------------------------------------------------------------------------------------------------
def test_step2_page_has_one_main_region_and_a_skip_link(app):
    status, page = app.client().get("/")
    assert status == 200
    html = page.decode("utf-8")
    assert html.count("<main") == 1 and 'id="main"' in html
    assert 'href="#main"' in html and "Skip to content" in html
    assert 'name="viewport"' in html


def test_step3_identity_sessions_expire_and_sign_out_ends_them(app):
    c = app.client()
    assert c.post("/api/signup", {"email": "ana@example.test", "password": PASSWORD, "name": "Ana"})[0] == 201
    status, body = c.post("/api/login", {"email": "ana@example.test", "password": PASSWORD})
    assert status == 401 and body["error"] == "unverified_email"
    assert c.post("/api/verify", {"email": "ana@example.test", "code": app.code_for("ana@example.test")})[0] == 200
    assert c.post("/api/login", {"email": "ana@example.test", "password": "wrong password 1234"})[0] == 401
    assert c.post("/api/login", {"email": "ana@example.test", "password": PASSWORD})[0] == 200
    status, me = c.get("/api/me")
    assert status == 200 and me["user"]["email"] == "ana@example.test"

    stolen = c.cookie
    assert c.post("/api/logout")[0] == 200
    replay = app.client()
    replay.cookie = stolen
    assert replay.get("/api/me")[0] == 401            # sign-out leaves the old session unusable
    forged = app.client()
    forged.cookie = "sid=" + "A" * 43
    assert forged.get("/api/me")[0] == 401            # an unknown session gets nothing
    assert app.client().get("/api/me")[0] == 401      # no session gets nothing

    # an expired session gets nothing
    c2 = app.client()
    assert c2.post("/api/login", {"email": "ana@example.test", "password": PASSWORD})[0] == 200
    app.ws._app_db.execute("UPDATE app_sessions SET expires_at = 0")
    assert c2.get("/api/me")[0] == 401


def test_step4_only_members_open_a_workspace(app):
    owner = app.person("owner@example.test")
    outsider = app.person("outsider@example.test")
    w1 = new_space(owner, "Harbor Studio")
    w2 = new_space(outsider, "Harbor Studio")          # same name, another tenant
    assert w1 != w2
    assert owner.get(f"/api/workspaces/{w1}")[0] == 200
    assert outsider.get(f"/api/workspaces/{w1}")[0] == 404       # nonmember: "not found"
    assert outsider.get(f"/api/workspaces/{w1}/notes")[0] == 404
    reader = join(app, owner, w1, "reader@example.test", "member")
    assert reader.get(f"/api/workspaces/{w1}/notes")[0] == 200
    members = owner.get(f"/api/workspaces/{w1}/members")[1]["members"]
    reader_id = next(m["user_id"] for m in members if m["email"] == "reader@example.test")
    assert owner.call("DELETE", f"/api/workspaces/{w1}/members/{reader_id}")[0] == 200
    assert reader.get(f"/api/workspaces/{w1}/notes")[0] == 404   # a removed member is out at once
    me = reader.get("/api/me")[1]
    assert me["workspaces"] == []


def test_step5_roles_decide_who_may_act_and_a_missing_rule_denies(app):
    owner = app.person("own5@example.test")
    w1 = new_space(owner, "Role Test")
    pay(app, owner, w1, "team")
    reader = join(app, owner, w1, "read5@example.test", "member")
    editor = join(app, owner, w1, "edit5@example.test", "admin")
    status, body = note(reader, w1, "Reader tries", "r-1")
    assert status == 403 and body["error"] == "forbidden"        # a reader cannot edit, even on a paid plan
    assert note(editor, w1, "Editor writes", "e-1")[0] == 201
    assert reader.post(f"/api/workspaces/{w1}/members/invite", {"email": "x@example.test", "role": "member"})[0] == 403
    assert editor.post(f"/api/workspaces/{w1}/billing/start", {"plan": "enterprise"},
                       headers={"Idempotency-Key": "e-bill"})[0] == 403  # billing is the owner's
    other_owner = app.person("other5@example.test")
    w2 = new_space(other_owner, "Elsewhere")
    assert other_owner.get(f"/api/workspaces/{w1}/members")[0] == 404  # another tenant's admin sees nothing
    user = app.ws.resolve(owner.cookie.split("=", 1)[1])
    denied, _m, _c = app.ws.guard(user, w1, "notes.delete")            # no rule for it
    assert denied[0] == 403 and denied[1]["error"] == "action_not_allowed"
    assert w2 != w1


def test_step6_audit_trail_is_tenant_scoped_and_holds_no_secrets(app):
    owner = app.person("own6@example.test")
    w1 = new_space(owner, "Audit One")
    pay(app, owner, w1, "team")
    editor = join(app, owner, w1, "edit6@example.test", "admin")
    reader = join(app, owner, w1, "read6@example.test", "member")
    assert note(editor, w1, "Audited", "a-1")[0] == 201
    status, body = editor.get(f"/api/workspaces/{w1}/audit")
    assert status == 200
    actions = {e["action"] for e in body["events"]}
    assert {"workspace.created", "billing.entitlement_changed", "members.invite", "members.joined",
            "notes.create"} <= actions
    text = json.dumps(body)
    assert "@" not in text and PASSWORD not in text and "sig=" not in text and "whsec_" not in text
    assert reader.get(f"/api/workspaces/{w1}/audit")[0] == 403
    other = app.person("other6@example.test")
    w2 = new_space(other, "Audit Two")
    pay(app, other, w2, "solo")
    assert other.get(f"/api/workspaces/{w1}/audit")[0] == 404
    status, body = other.get(f"/api/workspaces/{w2}/audit")
    assert status == 402 and body["feature"] == "audit"            # the solo plan has no audit view


def test_step7_records_and_exports_stay_inside_their_tenant(app):
    a = app.person("own7@example.test")
    b = app.person("other7@example.test")
    w1, w2 = new_space(a, "Seven"), new_space(b, "Seven")
    pay(app, a, w1, "team")
    pay(app, b, w2, "team")
    editor = join(app, a, w1, "edit7@example.test", "admin")
    assert note(a, w1, "Plan", "s7-a")[0] == 201
    assert note(editor, w1, "Editor plan", "s7-e")[0] == 201
    assert note(b, w2, "Plan", "s7-b")[0] == 201              # the same record name in the other tenant
    assert [n["title"] for n in a.get(f"/api/workspaces/{w1}/notes")[1]["notes"]] == ["Editor plan", "Plan"]
    assert [n["title"] for n in b.get(f"/api/workspaces/{w2}/notes")[1]["notes"]] == ["Plan"]

    status, body = editor.post(f"/api/workspaces/{w1}/export", {"format": "json"})
    assert status == 200 and body["status"] == "completed", body
    link = body["download"]
    status, data = editor.get(link)
    assert status == 200
    exported = data if isinstance(data, dict) else json.loads(data)     # the client already parses JSON
    assert set(exported) == {"profile", "workspace", "notes"}             # approved fields only
    assert [n["title"] for n in exported["notes"]] == ["Editor plan"]     # only the editor's own notes
    assert exported["profile"] == {"email": "edit7@example.test"}
    assert a.get(link)[0] == 404                 # another member of the same workspace cannot use the link
    assert b.get(link)[0] == 404                 # another tenant cannot
    assert editor.get(link.replace("sig=", "sig=0"))[0] == 404             # a tampered link fails
    status, body = editor.post(f"/api/workspaces/{w1}/export", {"format": "csv"})
    assert status == 200 and editor.get(body["download"])[0] == 200


def test_step8_retries_have_one_effect_per_tenant(app):
    a = app.person("own8@example.test")
    b = app.person("other8@example.test")
    w1, w2 = new_space(a, "Eight"), new_space(b, "Eight B")
    pay(app, a, w1, "team")
    pay(app, b, w2, "team")
    s1, n1 = note(a, w1, "Once", "label-1")
    s2, n2 = note(a, w1, "Once", "label-1")            # the same request again
    assert s1 == s2 == 201 and n1["id"] == n2["id"]
    status, body = note(a, w1, "Changed", "label-1")    # same key, different input
    assert status == 422
    assert a.post(f"/api/workspaces/{w1}/notes", {"title": "No key", "body": ""})[0] == 400
    sb, nb = note(b, w2, "Once", "label-1")             # another tenant reuses the label independently
    assert sb == 201
    assert len(a.get(f"/api/workspaces/{w1}/notes")[1]["notes"]) == 1

    results = []
    threads = [threading.Thread(target=lambda: results.append(note(a, w1, "Race", "race-1"))) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(r[0] == 201 for r in results)
    assert len({r[1]["id"] for r in results}) == 1      # concurrent duplicates: one effect
    titles = [n["title"] for n in a.get(f"/api/workspaces/{w1}/notes")[1]["notes"]]
    assert titles.count("Race") == 1


def test_step9_10_only_a_verified_payment_grants_the_plan(app):
    owner = app.person("own9@example.test")
    other = app.person("other9@example.test")
    w1, w2 = new_space(owner, "Nine"), new_space(other, "Nine B")
    status, body = note(owner, w1, "Before paying", "p-0")
    assert status == 402 and body["error"] == "plan_required"     # no plan: no paid feature
    assert owner.post(f"/api/workspaces/{w1}/billing/start", {"plan": "platinum"},
                      headers={"Idempotency-Key": "bad-plan"})[0] == 400  # unknown plan
    status, started = owner.post(f"/api/workspaces/{w1}/billing/start", {"plan": "solo"},
                                 headers={"Idempotency-Key": "start-9"})
    assert status == 201 and started["paid_features"] is False
    sub = started["subscription_id"]
    assert note(owner, w1, "Unconfirmed", "p-1")[0] == 402        # an unconfirmed purchase grants nothing

    payload, header = app.ws.payments.pay(sub)                   # the provider's signed "paid" event
    hook = app.client()
    tampered = payload.replace(b'"active"', b'"trialing"')
    assert hook.post("/webhooks/payments", raw=tampered, headers={"Stripe-Signature": header})[0] == 400
    assert hook.post("/webhooks/payments", raw=payload, headers={"Stripe-Signature": "t=1,v1=" + "0" * 64})[0] == 400
    assert note(owner, w1, "Still unpaid", "p-2")[0] == 402       # unverified events changed nothing
    status, body = hook.post("/webhooks/payments", raw=payload, headers={"Stripe-Signature": header})
    assert status == 200 and body["result"] == "applied"
    status, body = hook.post("/webhooks/payments", raw=payload, headers={"Stripe-Signature": header})
    assert status == 200 and body["result"] != "applied"         # a duplicate changes nothing
    assert note(owner, w1, "Paid", "p-3")[0] == 201
    assert owner.get(f"/api/workspaces/{w1}")[1]["plan"] == "solo"
    assert note(other, w2, "Not mine", "p-4")[0] == 402          # the payment grants only its own tenant

    old_active = app.ws.payments.event("customer.subscription.updated", sub, created=1)  # taken before cancelling
    status, body = owner.post(f"/api/workspaces/{w1}/billing/simulate", {"subscription_id": sub, "outcome": "cancel"})
    assert status == 200 and body["result"] == "applied"
    assert note(owner, w1, "After cancel", "p-5")[0] == 402       # a former subscriber has no paid features
    status, body = hook.post("/webhooks/payments", raw=old_active[0], headers={"Stripe-Signature": old_active[1]})
    assert status == 200 and body["result"] == "stale"            # a stale event cannot restore access
    assert note(owner, w1, "Still cancelled", "p-6")[0] == 402
    assert owner.get(f"/api/workspaces/{w1}")[1]["plan"] is None


def test_step9_failed_renewal_removes_paid_features(app):
    owner = app.person("own9b@example.test")
    w1 = new_space(owner, "Renewal")
    sub = pay(app, owner, w1, "solo")
    assert note(owner, w1, "Paid", "f-1")[0] == 201
    status, body = owner.post(f"/api/workspaces/{w1}/billing/simulate",
                              {"subscription_id": sub, "outcome": "fail_renewal"})
    assert status == 200 and body["result"] == "applied"
    assert note(owner, w1, "Past due", "f-2")[0] == 402


def test_step11_limits_count_once_and_stay_per_tenant(app):
    a = app.person("own11@example.test")
    b = app.person("other11@example.test")
    w1, w2 = new_space(a, "Eleven"), new_space(b, "Eleven B")
    pay(app, a, w1, "solo")                       # solo: 3 note writes a month in these tests
    pay(app, b, w2, "solo")
    assert note(a, w1, "One", "q-1")[0] == 201
    assert note(a, w1, "One", "q-1")[0] == 201     # a retry: no extra unit
    assert note(a, w1, "Two", "q-2")[0] == 201
    assert note(a, w1, "Three", "q-3")[0] == 201   # the last allowed request succeeds
    status, body = note(a, w1, "Four", "q-4")
    assert status == 429 and body["error"] == "limit_reached"   # the next is refused
    assert note(a, w1, "Three", "q-3")[0] == 201   # replaying an accepted request still answers, costs nothing
    usage = a.get(f"/api/workspaces/{w1}/billing")[1]["usage"]
    assert usage.get("call_count", usage.get("api_calls")) == 3, usage
    assert note(b, w2, "Theirs", "q-1")[0] == 201  # the other tenant's allowance is intact


def test_step12_health_shows_unready_without_leaking_details(app):
    c = app.client()
    status, body = c.get("/health")
    assert status == 200 and body == {"status": "pass"}
    assert c.get("/health/live")[0] == 200
    assert c.get("/health/ready")[0] == 404                       # details need the internal token
    status, body = c.get("/health/ready", headers={"X-Internal-Token": app.ws.settings.internal_token})
    assert status == 200 and body["checks"] and all(v == "pass" for v in body["checks"].values())
    assert str(app.ws.data) not in json.dumps(body)
    app.ws.ent_store.conn.close()                                  # a required dependency goes away
    status, body = c.get("/health")
    assert status == 503 and body == {"status": "fail"}            # unready, and nothing private in the answer
    status, body = c.get("/health/ready", headers={"X-Internal-Token": app.ws.settings.internal_token})
    assert status == 503 and body["checks"]["entitlements:database"] == "fail"


def test_cross_site_requests_are_refused(app):
    c = app.person("csrf@example.test")
    status, _ = c.call("POST", "/api/workspaces", raw=b"name=Evil", content_type="application/x-www-form-urlencoded")
    assert status == 415
    status, _ = c.post("/api/workspaces", {"name": "Evil"}, headers={"Origin": "https://evil.example"})
    assert status == 415
    assert c.get("/api/me")[1]["workspaces"] == []


def test_the_program_starts_and_answers(tmp_path):
    """`python -m saas_workspace` is the executable: start it, ask /health/live, stop it."""
    env = dict(os.environ, SAAS_DATA_DIR=str(tmp_path / "d"), SAAS_QUIET="1")
    proc = subprocess.Popen([sys.executable, "-m", "saas_workspace", "--port", "0"], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        seen = []
        for _ in range(20):                        # a package may print its own notice first
            line = proc.stdout.readline()
            seen.append(line)
            m = re.search(r"http://127\.0\.0\.1:(\d+)/", line)
            if m or not line:
                break
        assert m, seen
        deadline = time.time() + 20
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{m.group(1)}/health/live", timeout=5) as r:
                    assert json.loads(r.read()) == {"status": "pass"}
                    break
            except OSError:
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
    finally:
        proc.terminate()
        proc.wait(timeout=20)
