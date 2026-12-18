"""The HTTP server: one page for people (web/index.html) and a JSON API, on the Python standard library only.

WHAT: maps routes to Workspace methods. Sessions travel in an HttpOnly, SameSite=Strict cookie; every state-changing
  /api request must be JSON (a cross-site form cannot send one without a CORS preflight, which this server never
  grants) and, when the browser sends an Origin, come from this server's own origin. Bodies are capped at 64 KB and
  must arrive exactly as declared. Reading a request has one deadline (READ_SECONDS) and at most MAX_CONNECTIONS
  are served at once. A route that fails unexpectedly answers 500 instead of dropping the connection.
IN: a Workspace, a host and port. OUT: a running ThreadingHTTPServer.
WHY: BP-SAAS's executable must run end to end where anyone can try it: `python -m saas_workspace` starts it.
HOW ANOTHER PROJECT REUSES IT: keep the route table; put a TLS proxy in front (and set SAAS_SECURE_COOKIE=1) to go
  live. The proxy should also limit clients: the deadline and the connection cap bound what a slow client can hold,
  not how many clients may try.
TOUCHES: the network (listens on the given port); everything else through Workspace.
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59. Review fixes (PR 24: request framing 4981189443, read deadline
  and connection cap 4981189454, a resend route for email codes 4981189373, partial note edits 4981189608):
  2026-12-18, Claude Code session 87be2f80.
"""
from __future__ import annotations

import io
import json
import os
import re
import sys
import threading
import time
import traceback
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .workspace import Workspace

MAX_BODY = 64 * 1024
READ_SECONDS = 20.0         # the whole request (line, headers, body) must arrive within this
WRITE_SECONDS = 30.0        # each send of the answer may wait this long for the client
MAX_CONNECTIONS = 64        # connections served at once; past it a new one gets 503 at once
COOKIE = "sid"
INDEX = Path(__file__).resolve().parent / "web" / "index.html"
W = r"([0-9a-f]{32})"
_BUSY_BODY = b'{"error":"too_busy"}'
_BUSY = (b"HTTP/1.0 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 1\r\n"
         b"Content-Length: " + str(len(_BUSY_BODY)).encode("ascii") + b"\r\nConnection: close\r\n\r\n" + _BUSY_BODY)


class _Refused(Exception):
    """A request answered with an error before its route runs: bad framing, too big, not JSON from this site."""

    def __init__(self, status: int, error: str):
        super().__init__(error)
        self.status, self.error = status, error


class _DeadlineReader(io.RawIOBase):
    """The request's socket, read against one deadline for the whole request rather than one timeout per read, so
    a client that sends nothing, or a byte at a time, cannot hold a worker thread past it. Past the deadline it
    raises TimeoutError, on which BaseHTTPRequestHandler drops the connection (PR 24 review 4981189454)."""

    def __init__(self, sock, deadline: float):
        super().__init__()
        self._sock, self._deadline = sock, deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buf) -> int:
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("request read deadline passed")
        self._sock.settimeout(left)
        return self._sock.recv_into(buf)


class Handler(BaseHTTPRequestHandler):
    ws: Workspace = None          # set by make_server
    read_seconds = READ_SECONDS   # set by make_server
    server_version = "saas-workspace"
    sys_version = ""

    # ---- plumbing -------------------------------------------------------------------------------------------
    def setup(self):
        super().setup()
        self._responded = False
        self.rfile.close()        # the plain socket reader, replaced by one with a deadline for the whole request
        self.rfile = io.BufferedReader(_DeadlineReader(self.connection, time.monotonic() + self.read_seconds))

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
        self._responded = True
        self.connection.settimeout(WRITE_SECONDS)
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

    def _raw_body(self) -> bytes:
        """The body, exactly as declared. Raises _Refused: 400 for a Content-Length that is not one plain number,
        for a Transfer-Encoding (not supported here) or for a body that ends early; 413 past MAX_BODY.
        Why: a non-numeric length used to raise with no answer, and a body cut short could still parse as JSON and
        run (PR 24 review 4981189443)."""
        if self.headers.get("Transfer-Encoding") is not None:
            raise _Refused(400, "transfer_encoding_not_supported")
        declared = self.headers.get_all("Content-Length") or ["0"]
        if len(declared) != 1 or not re.fullmatch(r"[0-9]{1,10}", declared[0].strip()):
            raise _Refused(400, "bad_content_length")
        length = int(declared[0])
        if length > MAX_BODY:
            raise _Refused(413, "too_large")
        data = self.rfile.read(length) if length else b""
        if len(data) != length:
            raise _Refused(400, "incomplete_body")
        return data

    def _json(self) -> dict:
        """The request's JSON object. Raises _Refused: 415 when it is not JSON or not from this origin (before the
        body is read), _raw_body's framing errors, 400 for a body that is not a JSON object or holds text that
        cannot be stored (a lone surrogate such as "\\ud800", which SQLite and bcrypt refuse with an error)."""
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            raise _Refused(415, "json_from_this_site_required")
        origin = self.headers.get("Origin")
        if origin and origin != f"http://{self.headers.get('Host')}" and origin != f"https://{self.headers.get('Host')}":
            raise _Refused(415, "json_from_this_site_required")
        raw = self._raw_body()
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            raise _Refused(400, "invalid_json") from None
        if not isinstance(data, dict):
            raise _Refused(400, "invalid_json")
        try:
            json.dumps(data, ensure_ascii=False).encode("utf-8")
        except UnicodeEncodeError:
            raise _Refused(400, "invalid_text") from None
        return data

    def _route(self, route) -> None:
        """Run one route. A refused request gets its error. Any other error gets a 500 (its traceback goes to the
        console) instead of a connection closed with no answer, unless the answer had already begun."""
        try:
            route()
        except _Refused as r:
            self._send(r.status, {"error": r.error})
        except TimeoutError:
            raise                 # the request outlived its read deadline: the connection is dropped
        except Exception:
            sys.stderr.write(traceback.format_exc())
            if self._responded:
                self.close_connection = True
            else:
                self._send(500, {"error": "internal_error"})

    # ---- routes ---------------------------------------------------------------------------------------------
    def do_HEAD(self):
        self._route(self._get)

    def do_GET(self):
        self._route(self._get)

    def do_POST(self):
        self._route(self._post)

    def do_PATCH(self):
        self._route(self._patch)

    def do_DELETE(self):
        self._route(self._delete)

    def _get(self):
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

    def _post(self):
        path = urllib.parse.urlsplit(self.path).path
        ws = self.ws
        if path == "/webhooks/payments":
            return self._send(*ws.receive_webhook(self._raw_body(), self.headers.get("Stripe-Signature")))
        data = self._json()
        s = lambda k: data.get(k) if isinstance(data.get(k), str) else ""  # noqa: E731
        idem = self.headers.get("Idempotency-Key")
        if path == "/api/signup":
            return self._send(*ws.signup(s("email"), s("password"), s("name"), self._ip()))
        if path == "/api/verify":
            return self._send(*ws.verify_email(s("email"), s("code")))
        if path == "/api/verify/resend":
            return self._send(*ws.resend_code(s("email")))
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

    def _patch(self):
        path = urllib.parse.urlsplit(self.path).path
        data = self._json()
        m = re.fullmatch(rf"/api/workspaces/{W}/notes/([0-9]{{1,12}})", path)
        if not m:
            return self._send(404, {"error": "not_found"})
        # A field left out (or null) is None and keeps its stored value; any other value is checked as given.
        return self._send(*self.ws.update_note(self._user(), m.group(1), int(m.group(2)), data.get("title"),
                                               data.get("body"), self.headers.get("Idempotency-Key")))

    def _delete(self):
        path = urllib.parse.urlsplit(self.path).path
        self._json()
        m = re.fullmatch(rf"/api/workspaces/{W}/members/([0-9]{{1,12}})", path)
        if not m:
            return self._send(404, {"error": "not_found"})
        return self._send(*self.ws.remove_member(self._user(), m.group(1), int(m.group(2))))


class _Server(ThreadingHTTPServer):
    """A ThreadingHTTPServer that serves at most max_connections at once. Past the cap a new connection is answered
    503 and closed at once, without a thread, so slow clients cannot make the process start threads without limit
    (PR 24 review 4981189454). A public listener still belongs behind a proxy that limits clients."""

    daemon_threads = True

    def __init__(self, address, handler, max_connections: int):
        self._slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(_BUSY)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_server(ws: Workspace, host: str = "127.0.0.1", port: int = 8000, *, read_seconds: float = READ_SECONDS,
                max_connections: int = MAX_CONNECTIONS) -> ThreadingHTTPServer:
    """A server bound to host:port (port 0 picks a free one), not yet serving. In: the workspace, where to listen,
    the read deadline per request and the cap on connections served at once. Out: the server."""
    handler = type("BoundHandler", (Handler,), {"ws": ws, "read_seconds": read_seconds})
    return _Server((host, port), handler, max_connections)
