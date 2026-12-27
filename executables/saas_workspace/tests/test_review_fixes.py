"""Tests for the fixes to PR 24's review (CodeRabbit, 19 comments): one test per real finding, named for what it
proves; each docstring names the review comment it covers.

WHAT: restarts on the same data folder (secrets, the payment simulator, the page's payment controls), the
  authorization race, request framing and slow clients, crashes that used to drop the connection (non-ASCII
  signatures, malformed export keys, passwords over bcrypt's 72 bytes, lone surrogates), note edits, retries after a
  plan ends, the month a write is counted in, failed exports, concurrent readiness checks, the systems folder
  search and the compliance database URL. The page's own fixes (reused retry keys, dropping stale answers) run in a
  browser and are not covered here.
RUN: from executables/saas_workspace/: python -m pytest tests -q
TOUCHES: temporary folders and localhost ports only. 2026-12-18, Claude Code session 87be2f80.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import pytest

from test_e2e import PASSWORD, ROOT, App, join, new_space, note, pay

from saas_workspace import systems  # noqa: E402  (test_e2e put the package on sys.path)
from saas_workspace.config import SECRETS_FILE, Settings  # noqa: E402
from saas_workspace.payments_sim import SimulatedStripe  # noqa: E402
from saas_workspace.server import make_server  # noqa: E402
from saas_workspace.tenant import sqlite_url  # noqa: E402


@pytest.fixture
def app(tmp_path):
    a = App(tmp_path)
    yield a
    a.close()


def user_of(app: App, client) -> dict:
    return app.ws.resolve(client.cookie.split("=", 1)[1])


def serve(ws, **kw):
    """Another server on the same workspace (a free port), serving in a thread. Out: (server, port)."""
    server = make_server(ws, "127.0.0.1", 0, **kw)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def raw(port: int, data: bytes, close_write: bool = False) -> bytes:
    """Send bytes on a fresh connection and read until the server closes it. Out: everything it answered."""
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(data)
        if close_write:
            s.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            try:
                chunk = s.recv(65536)
            except (ConnectionResetError, ConnectionAbortedError):
                break
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


def status_and_error(answer: bytes):
    head, _, body = answer.partition(b"\r\n\r\n")
    return int(head.split(b" ")[1]), json.loads(body or b"{}").get("error")


# ---- restarts ------------------------------------------------------------------------------------------------
def test_a_restart_keeps_email_codes_sessions_and_unpaid_plans(tmp_path):
    """Reviews 4981189373 (secrets made new per process), 4981189549 (simulator in memory) and 4981189538 (the
    page's payment controls come with the workspace): a second Workspace on the same data folder accepts the code
    mailed before the restart, keeps sessions, and can still pay and then cancel the plan started before it."""
    a = App(tmp_path)
    try:
        c = a.client()
        assert c.post("/api/signup", {"email": "late@example.test", "password": PASSWORD, "name": "Late"})[0] == 201
        code = a.code_for("late@example.test")
        owner = a.person("own-r@example.test")
        w = new_space(owner, "Restart")
        status, started = owner.post(f"/api/workspaces/{w}/billing/start", {"plan": "solo"},
                                     headers={"Idempotency-Key": "r-start"})
        assert status == 201
        sub = started["subscription_id"]
        reader = join(a, owner, w, "read-r@example.test", "member")
        saved = owner.cookie, reader.cookie
    finally:
        a.close()
    b = App(tmp_path)
    try:
        assert b.client().post("/api/verify", {"email": "late@example.test", "code": code})[0] == 200
        owner, reader = b.client(), b.client()
        owner.cookie, reader.cookie = saved
        status, bill = owner.get(f"/api/workspaces/{w}/billing")
        assert status == 200 and bill["manage"] == {"subscription_id": sub, "simulator": True}, bill
        assert reader.get(f"/api/workspaces/{w}/billing")[1]["manage"] is None     # only the owner manages
        status, body = owner.post(f"/api/workspaces/{w}/billing/simulate", {"subscription_id": sub, "outcome": "pay"})
        assert status == 200 and body["result"] == "applied", body
        assert note(owner, w, "After restart", "r-1")[0] == 201
        status, body = owner.post(f"/api/workspaces/{w}/billing/simulate",
                                  {"subscription_id": sub, "outcome": "cancel"})
        assert status == 200 and body["result"] == "applied", body
        assert note(owner, w, "After cancel", "r-2")[0] == 402
    finally:
        b.close()


def test_secrets_are_kept_owner_only_and_given_secrets_stay_out_of_the_file(tmp_path):
    """Review 4981189373: unset secrets are made once and kept in the data folder; a secret given in settings (or
    its SAAS_* variable) wins and is never written; a damaged file stops startup instead of being replaced."""
    given = "g" * 48
    first = Settings(data_dir=tmp_path, auth_secret_key=given)
    first.resolve_secrets()
    path = tmp_path / SECRETS_FILE
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert first.auth_secret_key == given and "auth_secret_key" not in stored
    assert {"jwt_secret", "webhook_secret", "link_secret", "internal_token"} <= set(stored)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    second = Settings(data_dir=tmp_path)              # a restart without the given key: one is made and added
    second.resolve_secrets()
    assert (second.link_secret, second.webhook_secret) == (first.link_secret, first.webhook_secret)
    assert second.auth_secret_key and second.auth_secret_key != given
    third = Settings(data_dir=tmp_path)
    third.resolve_secrets()
    assert third.auth_secret_key == second.auth_secret_key
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(RuntimeError):
        Settings(data_dir=tmp_path).resolve_secrets()


def test_the_simulator_keeps_subscriptions_and_event_order_across_a_restart(tmp_path):
    """Review 4981189549: the simulator's subscriptions and its last event date are kept in its database, so after
    a restart in the same second the next event is still dated after the last one (else it would be stale)."""
    sign = lambda payload, secret, ts: "t=0,v1=0"  # noqa: E731
    clock = lambda: 1000  # noqa: E731
    db = tmp_path / "payments_sim.db"
    first = SimulatedStripe("whsec_test", sign, clock=clock, db_path=db)
    first.register_customer("cus_w", "a" * 32)
    sub = first.Subscription.create(customer="cus_w", items=[{"price": "price_solo"}])
    assert json.loads(first.created_event(sub["id"])[0])["created"] == 1000
    assert json.loads(first.pay(sub["id"])[0])["created"] == 1001
    first.close()
    second = SimulatedStripe("whsec_test", sign, clock=clock, db_path=db)
    kept = second.retrieve_subscription(sub["id"])
    assert kept["status"] == "active" and kept["metadata"]["user_id"] == "a" * 32
    event = json.loads(second.cancel(sub["id"])[0])
    assert event["created"] == 1002 and event["data"]["object"]["status"] == "canceled"
    second.close()


def test_each_payment_event_carries_the_state_its_own_call_made():
    """Review 4981189428: the status change and the signed snapshot happen under one lock, so concurrent pay and
    fail calls never sign each other's state (the thread switch interval is shortened to make overlaps likely)."""
    sim = SimulatedStripe("whsec_test", lambda payload, secret, ts: "t=0,v1=0")
    sub = sim.Subscription.create(customer="cus_x", items=[{"price": "price_solo"}])
    wrong = []

    def run(action, want):
        for _ in range(150):
            got = json.loads(action(sub["id"])[0])["data"]["object"]["status"]
            if got != want:
                wrong.append((want, got))

    before = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        threads = [threading.Thread(target=run, args=(sim.pay, "active")),
                   threading.Thread(target=run, args=(sim.fail_renewal, "past_due"))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    finally:
        sys.setswitchinterval(before)
        sim.close()
    assert wrong == []


# ---- authorization ---------------------------------------------------------------------------------------------
def test_a_member_removed_during_a_read_never_sees_what_came_after(app):
    """Review 4981189580 (CWE-367): the membership check and the read run under one lock, so a removal waits for a
    read that was already allowed, and that read cannot return a note written after the removal."""
    owner = app.person("own-t@example.test")
    w = new_space(owner, "Race")
    pay(app, owner, w, "team")
    reader = join(app, owner, w, "read-t@example.test", "member")
    owner_user, reader_user = user_of(app, owner), user_of(app, reader)
    cell = app.ws.cell(w)
    real_list = cell.list_notes
    inside, release = threading.Event(), threading.Event()

    def slow_list():
        inside.set()
        assert release.wait(10)
        return real_list()

    cell.list_notes = slow_list
    out = {}
    read = threading.Thread(target=lambda: out.setdefault("read", app.ws.list_notes(reader_user, w)))
    read.start()
    assert inside.wait(10)                          # the reader passed its checks and is reading

    def remove_then_write():
        out["remove"] = app.ws.remove_member(owner_user, w, reader_user["id"])
        out["note"] = app.ws.create_note(owner_user, w, "After removal", "secret", "t-1", "127.0.0.1")

    owner_acts = threading.Thread(target=remove_then_write)
    owner_acts.start()
    owner_acts.join(0.5)
    assert owner_acts.is_alive()                    # the removal waits for the read already allowed
    release.set()
    read.join(10)
    owner_acts.join(10)
    cell.list_notes = real_list
    status, body = out["read"]
    assert status == 200 and all(n["title"] != "After removal" for n in body["notes"])
    assert out["remove"][0] == 200 and out["note"][0] == 201
    assert app.ws.list_notes(reader_user, w)[0] == 404


# ---- the HTTP layer --------------------------------------------------------------------------------------------
def test_bad_request_framing_is_answered_not_dropped(app):
    """Review 4981189443: a non-numeric, repeated or chunked length gets 400; a body shorter than declared gets 400
    instead of running (it used to parse "{}" and sign out); an oversized payment event still gets 413."""
    port = app.server.server_address[1]
    head = b"POST /api/logout HTTP/1.0\r\nHost: x\r\nContent-Type: application/json\r\n"
    assert status_and_error(raw(port, head + b"Content-Length: abc\r\n\r\n{}")) == (400, "bad_content_length")
    assert status_and_error(raw(port, head + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\n{}")) == \
        (400, "bad_content_length")
    assert status_and_error(raw(port, head + b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n")) == \
        (400, "transfer_encoding_not_supported")
    assert status_and_error(raw(port, head + b"Content-Length: 10\r\n\r\n{}", close_write=True)) == \
        (400, "incomplete_body")
    assert status_and_error(raw(port, b"POST /webhooks/payments HTTP/1.0\r\nContent-Length: 70000\r\n\r\n")) == \
        (413, "too_large")
    assert status_and_error(raw(port, head + b"Content-Length: 2\r\n\r\n{}")) == (200, None)   # well framed


def test_a_slow_client_is_cut_off_and_connections_are_capped(app):
    """Review 4981189454 (CWE-400): the whole request must arrive within the read deadline, even when bytes keep
    trickling in; past the cap a connection gets 503 at once; slots free up when clients go."""
    server, port = serve(app.ws, read_seconds=1)
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=8)
        s.sendall(b"GET /health/live HTTP/1.0\r\n")
        stop = threading.Event()

        def trickle():
            while not stop.is_set():
                try:
                    s.sendall(b"X-Slow: 1\r\n")
                except OSError:
                    return
                time.sleep(0.2)

        threading.Thread(target=trickle, daemon=True).start()
        started = time.monotonic()
        try:
            answer = s.recv(1024)
        except (ConnectionResetError, ConnectionAbortedError):
            answer = b""
        except socket.timeout:
            answer = None
        took = time.monotonic() - started
        stop.set()
        s.close()
        assert answer == b"" and took < 5, (answer, took)
    finally:
        server.shutdown()
        server.server_close()

    server, port = serve(app.ws, read_seconds=10, max_connections=2)
    try:
        idle = [socket.create_connection(("127.0.0.1", port), timeout=5) for _ in range(2)]
        with socket.create_connection(("127.0.0.1", port), timeout=5) as third:
            assert third.recv(1024).startswith(b"HTTP/1.0 503")
        for s in idle:
            s.close()
        deadline = time.monotonic() + 10
        while True:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/health/live", timeout=5) as r:
                    assert r.status == 200
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.1)
    finally:
        server.shutdown()
        server.server_close()


def test_strange_export_links_get_404_instead_of_no_answer(app):
    """Reviews 4981189388 (a non-ASCII sig made compare_digest raise) and 4981189511 (a 36-hyphen export id made
    uuid.UUID raise): both used to end the request with no answer."""
    owner = app.person("own-x@example.test")
    w = new_space(owner, "Links")
    status, body = owner.post(f"/api/workspaces/{w}/export", {"format": "json"})
    assert status == 200, body
    q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(body["download"]).query).items()}
    accented = urllib.parse.urlencode(dict(q, sig="\u00e9"))
    assert owner.get(f"/exports/download?{accented}") == (404, {"error": "link_invalid_or_expired"})
    hyphens = urllib.parse.urlencode(dict(q, key="exports/" + "-" * 36 + ".json"))
    assert owner.get(f"/exports/download?{hyphens}") == (404, {"error": "not_found"})
    assert owner.get(body["download"])[0] == 200                     # the real link still works


def test_passwords_past_72_bytes_and_lone_surrogates_are_refused_cleanly(app):
    """Review 4981189568: bcrypt 5 raises past 72 bytes; 37 two-byte letters pass the 64-character rule. Sign-up
    now answers 400 and sign-in 401 (a wrong password's answer). Text that cannot be stored gets 400."""
    long_password = "\u00e9" * 37                    # 37 characters, 74 bytes
    c = app.client()
    status, body = c.post("/api/signup", {"email": "long@example.test", "password": long_password, "name": "L"})
    assert status == 400 and body == {"error": "password_rejected", "reason": "too_long"}
    app.person("pw@example.test")
    status, body = app.client().post("/api/login", {"email": "pw@example.test", "password": long_password})
    assert status == 401 and body == {"error": "invalid_credentials"}
    status, body = c.call("POST", "/api/signup", raw=b'{"email":"s@example.test","password":"\\ud800abcdefghijklmnop",'
                                                     b'"name":"S"}')
    assert status == 400 and body == {"error": "invalid_text"}


# ---- notes, plans and limits -----------------------------------------------------------------------------------
def test_a_retry_recovers_a_saved_note_after_the_plan_ends(app):
    """Review 4981189589: membership and role are checked first; a retry replays the saved answer even after the
    plan ended; a NEW write still needs the plan, and its refusal leaves the key free for after paying again."""
    owner = app.person("own-p@example.test")
    w = new_space(owner, "Lapse")
    sub = pay(app, owner, w, "solo")
    status, first = note(owner, w, "Kept", "k-1")
    assert status == 201
    status, body = owner.post(f"/api/workspaces/{w}/billing/simulate", {"subscription_id": sub, "outcome": "cancel"})
    assert status == 200 and body["result"] == "applied"
    status, again = note(owner, w, "Kept", "k-1")
    assert status == 201 and again["id"] == first["id"]
    assert note(owner, w, "New", "k-2")[0] == 402
    pay(app, owner, w, "team")
    assert note(owner, w, "New", "k-2")[0] == 201
    outsider = app.person("out-p@example.test")
    assert note(outsider, w, "Kept", "k-1")[0] == 404              # a replay still needs membership first


def test_a_note_write_counts_in_the_month_it_was_checked_against(app):
    """Review 4981189601: the quota check and the record read one frozen instant, so a write checked at
    23:59:59.999 on 31 January counts in January even when the clock reaches February before the record."""
    owner = app.person("own-m@example.test")
    w = new_space(owner, "Midnight")
    pay(app, owner, w, "solo")
    times = iter([datetime(2026, 1, 31, 23, 59, 59, 999000, tzinfo=timezone.utc)])
    app.ws.wall_clock = lambda: next(times, datetime(2026, 2, 1, tzinfo=timezone.utc))
    assert note(owner, w, "At midnight", "mid-1")[0] == 201
    assert app.ws.quotas.get_usage(w, month="2026-01")["call_count"] == 1
    assert app.ws.quotas.get_usage(w, month="2026-02")["call_count"] == 0


def test_edits_follow_the_note_rules_and_keep_fields_left_out(app):
    """Review 4981189608: an edit used to store an empty title. Given fields now follow the creation rules, a
    field left out keeps its value, and an edit with nothing in it is refused."""
    owner = app.person("own-e@example.test")
    w = new_space(owner, "Edits")
    pay(app, owner, w, "solo")
    status, made = note(owner, w, "Title", "e-0", body="Body")
    assert status == 201

    def edit(fields, key):
        return owner.call("PATCH", f"/api/workspaces/{w}/notes/{made['id']}", fields,
                          headers={"Idempotency-Key": key})

    status, body = edit({"body": "New body"}, "e-1")
    assert status == 200 and (body["title"], body["body"]) == ("Title", "New body")
    assert edit({}, "e-2") == (400, {"error": "invalid_note", "reason": "nothing_to_change"})
    for i, bad in enumerate(({"title": ""}, {"title": "   "}, {"title": "x" * 201}, {"title": 5},
                             {"body": "y" * 20001})):
        assert edit(bad, f"e-bad-{i}")[0] == 400, bad
    status, body = edit({"title": "  Renamed  "}, "e-3")
    assert status == 200 and (body["title"], body["body"]) == ("Renamed", "New body")


def test_a_failed_export_answers_500_without_a_link(app):
    """Review 4981189618: when storing the file fails, or a later step fails after a link was made, the template
    marks the export failed; the answer is now 500 with no download link (it was 202)."""
    owner = app.person("own-f@example.test")
    w = new_space(owner, "Exports")
    cell = app.ws.cell(w)

    def broken(*_a, **_kw):
        raise OSError("storage is down")

    cell.objects.put_object = broken
    status, body = owner.post(f"/api/workspaces/{w}/export", {"format": "json"})
    assert status == 500 and body["error"] == "export_failed" and "download" not in body, body
    del cell.objects.put_object                    # storage back; now the email step fails after the link is made
    cell.compliance.email_service = broken
    status, body = owner.post(f"/api/workspaces/{w}/export", {"format": "csv"})
    assert status == 500 and body["error"] == "export_failed" and "download" not in body, body


# ---- health, layout, storage -------------------------------------------------------------------------------------
def test_concurrent_readiness_checks_all_pass(app):
    """Review 4981189557: each storage check writes its own probe file, so concurrent checks never trip over one
    shared file (the service used to report 503 while healthy), and none is left behind."""
    errors = []

    def probe():
        for _ in range(25):
            try:
                app.ws._storage_check()
            except Exception as exc:  # noqa: BLE001
                errors.append(repr(exc))

    threads = [threading.Thread(target=probe) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert not list(app.ws.data.glob(".ready-probe*"))
    assert app.client().get("/health") == (200, {"status": "pass"})


def test_the_systems_folder_is_found_from_a_copied_layout(tmp_path):
    """Review 4981189473: a saas_workspace folder copied beside saas_templates used to look two folders too high
    and fail at startup. The nearest saas_templates/python above the package is used; SAAS_TEMPLATES_DIR wins."""
    library = tmp_path / "project" / "saas_templates" / "python"
    library.mkdir(parents=True)
    package = tmp_path / "project" / "saas_workspace" / "saas_workspace"
    package.mkdir(parents=True)
    assert systems.find_templates(package, env={}) == library.resolve()
    assert systems.find_templates(package, env={"SAAS_TEMPLATES_DIR": str(tmp_path)}) == tmp_path
    assert (systems.find_templates(ROOT / "saas_workspace", env={}) / "auth_system_python.py").is_file()


def test_the_compliance_database_url_keeps_the_whole_path():
    """Review 4981189494: a "?" in the data folder's path used to start the URL's query string, so every tenant
    shared one compliance file. The URL is now built from parts (no file is opened here)."""
    from sqlalchemy import create_engine, make_url

    path = Path("/srv/data?v=1/tenants/abc/compliance.db")
    assert sqlite_url(path).database == str(path)
    assert create_engine(sqlite_url(path)).url.database == str(path)
    assert make_url(f"sqlite:///{path.as_posix()}").database != path.as_posix()     # what parsing text did
