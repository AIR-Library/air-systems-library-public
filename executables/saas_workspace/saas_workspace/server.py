"""The HTTP server: one page for people (web/index.html) and a JSON API, on the Python standard library only.

WHAT: maps routes to Workspace methods. Sessions travel in an HttpOnly, SameSite=Strict cookie; every state-changing
  /api request must be JSON (a cross-site form cannot send one without a CORS preflight, which this server never
  grants) and, when the browser sends an Origin, come from this server's own origin. Bodies are capped at 64 KB.
IN: a Workspace, a host and port. OUT: a running ThreadingHTTPServer.
WHY: BP-SAAS's executable must run end to end where anyone can try it: `python -m saas_workspace` starts it.
HOW ANOTHER PROJECT REUSES IT: keep the route table; put a TLS proxy in front (and set SAAS_SECURE_COOKIE=1) to go
  live.
TOUCHES: the network (listens on the given port); everything else through Workspace.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59.
"""
from __future__ import annotations

import json
import os
import re
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .workspace import Workspace

MAX_BODY = 64 * 1024
COOKIE = "sid"
INDEX = Path(__file__).resolve().parent / "web" / "index.html"
W = r"([0-9a-f]{32})"


class Handler(BaseHTTPRequestHandler):
    ws: Workspace = None          # set by make_server
    server_version = "saas-workspace"
    sys_version = ""

    # ---- plumbing -------------------------------------------------------------------------------------------
    def log_message(self, fmt, *args):  # quiet unless asked
        if os.environ.get("SAAS_ACCESS_LOG") == "1":
            super().log_message(fmt, *args)

    def _ip(self) -> str:
        return self.client_address[0]

    def _session(self) -> str | None:
        jar = cookies.SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie") or "")
        except cookies.CookieError:
            return None
        return jar[COOKIE].value if COOKIE in jar else None

    def _user(self):
        return self.ws.resolve(self._session())

    def _send(self, status: int, body, ctype: str = "application/json", extra: dict | None = None):
        data = body if isinstance(body, (bytes, bytearray)) else json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype + ("; charset=utf-8" if ctype.startswith(("application/json", "text/")) else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                         "frame-ancestors 'none'; form-action 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _cookie(self, value: str, max_age: int) -> str:
        secure = "; Secure" if os.environ.get("SAAS_SECURE_COOKIE") == "1" else ""
        return f"{COOKIE}={value}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}{secure}"

    def _raw_body(self) -> bytes | None:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > MAX_BODY:
            return None
        return self.rfile.read(length) if length else b""

    def _json(self):
        """The request's JSON object, or None when it is not JSON, too big or not from this origin."""
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            return None
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers.get('Host')}" and origin != f"https://{self.headers.get('Host')}":
            return None
        raw = self._raw_body()
        if raw is None:
            return None
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    # ---- routes ---------------------------------------------------------------------------------------------
    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        path, query = url.path, urllib.parse.parse_qs(url.query)
        ws = self.ws
        if path in ("/", "/index.html"):
            return self._send(200, INDEX.read_bytes(), "text/html")
        if path == "/health/live":
            return self._send(200, {"status": "pass"})
        if path in ("/health", "/health/ready"):
            detailed = path == "/health/ready" and self.headers.get("X-Internal-Token") == ws.settings.internal_token
            if path == "/health/ready" and not detailed:
                return self._send(404, {"error": "not_found"})
            return self._send(*ws.health(detailed))
        if path == "/exports/download":
            one = lambda k: (query.get(k) or [""])[0]  # noqa: E731
            status, body, ctype = ws.download(self._user(), one("w"), one("key"), one("exp"), one("sig"))
            if ctype:
                return self._send(status, body, ctype, {"Content-Disposition": "attachment; filename=export." +
                                                        ("json" if ctype == "application/json" else "csv")})
            return self._send(status, body)
        user = self._user()
        if path == "/api/me":
            return self._send(*ws.me(user))
        m = re.fullmatch(rf"/api/workspaces/{W}(/notes|/members|/billing|/audit)?", path)
        if m:
            wid, sub = m.group(1), m.group(2)
            fn = {None: ws.view, "/notes": ws.list_notes, "/members": ws.list_members, "/billing": ws.billing_view,
                  "/audit": ws.audit}[sub]
            return self._send(*fn(user, wid))
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        ws = self.ws
        if path == "/webhooks/payments":
            raw = self._raw_body()
            if raw is None:
                return self._send(413, {"error": "too_large"})
            return self._send(*ws.receive_webhook(raw, self.headers.get("Stripe-Signature")))
        data = self._json()
        if data is None:
            return self._send(415, {"error": "json_from_this_site_required"})
        s = lambda k: data.get(k) if isinstance(data.get(k), str) else ""  # noqa: E731
        idem = self.headers.get("Idempotency-Key")
        if path == "/api/signup":
            return self._send(*ws.signup(s("email"), s("password"), s("name"), self._ip()))
        if path == "/api/verify":
            return self._send(*ws.verify_email(s("email"), s("code")))
        if path == "/api/login":
            status, body, token = ws.login(s("email"), s("password"), self._ip())
            extra = {"Set-Cookie": self._cookie(token, ws.settings.session_hours * 3600)} if token else None
            return self._send(status, body, extra=extra)
        if path == "/api/logout":
            status, body = ws.logout(self._session())
            return self._send(status, body, extra={"Set-Cookie": self._cookie("", 0)})
        user = self._user()
        if path == "/api/workspaces":
            return self._send(*ws.create_workspace(user, s("name")))
        if path == "/api/invitations/accept":
            return self._send(*ws.accept_invitation(user, s("token")))
        m = re.fullmatch(rf"/api/workspaces/{W}/(notes|members/invite|billing/start|billing/simulate|export)", path)
        if m:
            wid, what = m.groups()
            if what == "notes":
                return self._send(*ws.create_note(user, wid, s("title"), s("body"), idem, self._ip()))
            if what == "members/invite":
                return self._send(*ws.invite(user, wid, s("email"), s("role")))
            if what == "billing/start":
                return self._send(*ws.start_plan(user, wid, s("plan"), idem))
            if what == "billing/simulate":
                return self._send(*ws.simulate_payment(user, wid, s("subscription_id"), s("outcome")))
            return self._send(*ws.export(user, wid, s("format")))
        m = re.fullmatch(rf"/api/workspaces/{W}/members/([0-9]{{1,12}})/role", path)
        if m:
            return self._send(*ws.change_role(user, m.group(1), int(m.group(2)), s("role")))
        return self._send(404, {"error": "not_found"})

    def do_PATCH(self):
        path = urllib.parse.urlsplit(self.path).path
        data = self._json()
        if data is None:
            return self._send(415, {"error": "json_from_this_site_required"})
        m = re.fullmatch(rf"/api/workspaces/{W}/notes/([0-9]{{1,12}})", path)
        if not m:
            return self._send(404, {"error": "not_found"})
        title = data.get("title") if isinstance(data.get("title"), str) else ""
        body = data.get("body") if isinstance(data.get("body"), str) else ""
        return self._send(*self.ws.update_note(self._user(), m.group(1), int(m.group(2)), title, body,
                                               self.headers.get("Idempotency-Key")))

    def do_DELETE(self):
        path = urllib.parse.urlsplit(self.path).path
        if self._json() is None:
            return self._send(415, {"error": "json_from_this_site_required"})
        m = re.fullmatch(rf"/api/workspaces/{W}/members/([0-9]{{1,12}})", path)
        if not m:
            return self._send(404, {"error": "not_found"})
        return self._send(*self.ws.remove_member(self._user(), m.group(1), int(m.group(2))))


def make_server(ws: Workspace, host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    """A server bound to host:port (port 0 picks a free one), not yet serving. Out: the server."""
    handler = type("BoundHandler", (Handler,), {"ws": ws})
    server = ThreadingHTTPServer((host, port), handler)
    server.daemon_threads = True
    return server
