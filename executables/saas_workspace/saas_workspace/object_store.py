"""A local stand-in for the S3 client data_export_compliance writes exports to, with signed, expiring links.

WHAT: put_object / generate_presigned_url / delete_object, the three calls ComplianceManager makes, backed by one
  folder per workspace. A "presigned URL" is a link to this app's /exports/download route carrying an HMAC
  signature and an expiry, so only the link's holder can fetch the file, and only until it expires; the route also
  checks that the signed-in user is the one the export belongs to.
IN: a folder, a link secret, a clock. OUT: files on disk and signed links.
WHY: BP-SAAS keeps the exercise offline (no external calls); the export workflow itself is the library's.
HOW ANOTHER PROJECT REUSES IT: in production pass a real boto3 S3 client to ComplianceManager instead.
TOUCHES: the given folder (writes and deletes export files).
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59. Signature check on bytes and canonical export keys (PR 24
  review 4981189388): 2026-12-18, Claude Code session 87be2f80.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import time
import urllib.parse
from pathlib import Path
from typing import Callable

# An export's file key: exports/<export id as a canonical UUID>.<format> (tenant.export_owner reads the id).
EXPORT_KEY_RE = re.compile(r"exports/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(json|csv)")


class LocalObjectStore:
    def __init__(self, root: Path, workspace_id: str, link_secret: str, clock: Callable[[], float] | None = None):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.workspace_id = workspace_id
        self._secret = link_secret.encode("utf-8")
        self._clock = clock or time.time

    def _path(self, key: str) -> Path:
        if not EXPORT_KEY_RE.fullmatch(key or ""):
            raise ValueError("bad object key")
        return self.root / key.replace("/", "_")

    # ---- the S3 calls ComplianceManager makes --------------------------------------------------------------------
    def put_object(self, Bucket: str, Key: str, Body, **_kw) -> dict:  # noqa: N803 (boto3's names)
        data = Body.encode("utf-8") if isinstance(Body, str) else bytes(Body)
        self._path(Key).write_bytes(data)
        return {"ETag": hashlib.sha256(data).hexdigest()}

    def generate_presigned_url(self, ClientMethod: str, Params: dict, ExpiresIn: int = 3600, **_kw) -> str:  # noqa: N803
        key = Params["Key"]
        self._path(key)
        expires = int(self._clock()) + int(ExpiresIn)
        sig = self.sign(key, expires)
        query = urllib.parse.urlencode({"w": self.workspace_id, "key": key, "exp": expires, "sig": sig})
        return f"/exports/download?{query}"

    def delete_object(self, Bucket: str, Key: str, **_kw) -> dict:  # noqa: N803
        try:
            self._path(Key).unlink()
        except FileNotFoundError:
            pass
        return {}

    # ---- the download route --------------------------------------------------------------------------------------
    def sign(self, key: str, expires: int) -> str:
        msg = f"{self.workspace_id}|{key}|{expires}".encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def open_signed(self, key: str, expires: str, sig: str) -> bytes | None:
        """The file behind a signed link, or None when the signature is wrong, the link expired or the file is gone."""
        try:
            exp = int(expires)
            path = self._path(key)
        except (TypeError, ValueError):
            return None
        # Compared as bytes: hmac.compare_digest raises TypeError for a str with non-ASCII characters, and such a
        # sig used to end the request with no answer instead of a 404 (PR 24 review 4981189388).
        given = sig.encode("utf-8", "surrogatepass") if isinstance(sig, str) else b""
        if exp < self._clock() or not hmac.compare_digest(self.sign(key, exp).encode("ascii"), given):
            return None
        return path.read_bytes() if path.is_file() else None
