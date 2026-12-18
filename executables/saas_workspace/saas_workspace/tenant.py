"""One workspace's own storage: its notes, its audit trail and its data exports, in its own folder.

WHAT: TenantCell holds everything that belongs to one workspace (tenant), each in a separate database file under
  data/tenants/<workspace id>/: notes.db (the product's records), audit.db (audit_logging's AuditLogger),
  compliance.db (data_export_compliance's ComplianceManager) and exports/ (LocalObjectStore). No query can reach
  another workspace's rows, because they are in another file.
IN: the workspace id (32 hex characters, checked), the data folder, the loaded systems, settings, a mail outbox.
OUT: the cell's methods (notes, audit, export) and the systems' objects.
WHY: BP-SAAS steps 6 and 7: audit events and data stay inside their tenant ("Lists, edits, exports and background
  jobs stay separate"). The owner's rule for AIR users is the same shape: each user's data in its own database
  (owner, 2026-10-26: "user will have their isolated databases for their data").
HOW ANOTHER PROJECT REUSES IT: replace the notes table with the product's own records; keep one cell per tenant.
TOUCHES: files under data/tenants/<id>/ (SQLite, export files).
WHEN/WHO: 2026-12-18, Claude Code session 6ba3ce59. Review fixes (PR 24: compliance database URL, export keys,
  partial note edits): 2026-12-18, Claude Code session 87be2f80.
"""
from __future__ import annotations

import re
import sqlite3
import threading
import time
import uuid
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.engine import URL
from sqlalchemy.orm import sessionmaker

from .object_store import EXPORT_KEY_RE, LocalObjectStore

WORKSPACE_ID_RE = re.compile(r"[0-9a-f]{32}")


def sqlite_url(path: Path) -> URL:
    """A SQLAlchemy URL for a SQLite file, built from parts so the path is never parsed as URL text: in
    "sqlite:///<path>" a "?" in the data folder's path started the query string, and every tenant then shared one
    compliance file outside its own folder (PR 24 review 4981189494). 2026-12-18, Claude Code session 87be2f80."""
    return URL.create("sqlite", database=str(path))

NOTES_SQL = """
CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    author_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
"""


_UUID_TAG = 0xA5A5 << 112          # letters up front: an all-digit UUID hex is stored by SQLite as a number
_UUID_MASK = (1 << 112) - 1


def user_uuid(user_id: int) -> uuid.UUID:
    """data_export_compliance keys people by UUID; auth_system by an integer id. Reversible with user_of()."""
    return uuid.UUID(int=_UUID_TAG | int(user_id))


def user_of(person: uuid.UUID) -> int:
    return person.int & _UUID_MASK


class TenantCell:
    def __init__(self, workspace_id: str, data_dir: Path, systems: dict, settings, outbox, workspace_name: str):
        if not WORKSPACE_ID_RE.fullmatch(workspace_id or ""):
            raise ValueError("bad workspace id")
        self.id = workspace_id
        self.name = workspace_name
        self.dir = Path(data_dir) / "tenants" / workspace_id
        self.dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._outbox = outbox

        self.notes = sqlite3.connect(self.dir / "notes.db", check_same_thread=False, isolation_level=None)
        self.notes.row_factory = sqlite3.Row
        self.notes.executescript(NOTES_SQL)

        audit_mod = systems["audit_logging"]
        self.audit_log = audit_mod.AuditLogger(db_path=str(self.dir / "audit.db"))

        dec = systems["data_export_compliance"]
        self._dec = dec
        engine = create_engine(sqlite_url(self.dir / "compliance.db"), connect_args={"check_same_thread": False})
        dec.Base.metadata.create_all(engine)
        self._engine = engine
        self._db_session = sessionmaker(bind=engine)()
        self.objects = LocalObjectStore(self.dir / "exports", workspace_id, settings.link_secret)
        self.compliance = dec.ComplianceManager(
            db_session=self._db_session,
            s3_client=self.objects,
            email_service=self._send_mail,
            audit_logger=self._compliance_audit,
            export_user_data_func=self._export_user_data,
            cascade_delete_func=self._refuse_cascade,
            background_task_runner=lambda fn, *args: fn(*args),
        )
        self._members_of = None  # set by the workspace: user_id -> (email, role) or None

    def close(self) -> None:
        """Close every database this cell opened (tests and shutdown)."""
        self.notes.close()
        self.audit_log.conn.close()
        self._db_session.close()
        self._engine.dispose()

    # ---- audit: only tenant, actor reference, action, result and time (BP-SAAS step 6) --------------------------
    def record(self, actor_id, action: str, result: str, resource_type: str = "workspace", resource_id=None) -> None:
        # The event's subject is the workspace ('none': no person), so action, resource and result stay in the
        # log; audit_logging keeps the actor as a random reference beside it (erasable), never in the log row.
        who = {"actor_type": "user", "actor_id": str(actor_id)} if actor_id is not None else \
            {"actor_type": "service", "actor_id": None, "actor_service": "workspace"}
        self.audit_log.log_mutation(
            action=action, resource_type=resource_type, resource_id=str(resource_id or self.id),
            old_value=None, new_value={"result": result}, subject_user_id="none", **who)

    def audit_events(self, limit: int = 50) -> list[dict]:
        rows = self.audit_log.query_logs(limit=limit, caller={"is_admin": True})["logs"]
        keep = ("action", "resource_type", "resource_id", "new_value", "timestamp", "created_at", "actor_type")
        out = []
        for row in rows:
            out.append({k: row[k] for k in keep if k in row})
        return out

    def _compliance_audit(self, action=None, user_id=None, details=None) -> None:
        # The library passes export ids and signed links in details; the audit keeps only the action and result.
        actor = user_of(user_id) if isinstance(user_id, uuid.UUID) else user_id
        result = "failed" if action and action.endswith("failed") else "ok"
        self.record(actor, action or "export", result, resource_type="export")

    def _send_mail(self, to: str, subject: str, body: str) -> None:
        self._outbox(to, subject, body)

    @staticmethod
    def _refuse_cascade(_user_id) -> None:
        raise NotImplementedError("account deletion is not part of this executable")

    # ---- the product's records -----------------------------------------------------------------------------------
    def list_notes(self) -> list[dict]:
        with self._lock:
            rows = self.notes.execute("SELECT id, title, body, author_id, created_at, updated_at FROM notes "
                                      "ORDER BY id DESC LIMIT 200").fetchall()
        return [dict(r) for r in rows]

    def add_note(self, author_id: int, title: str, body: str) -> dict:
        now = int(time.time())
        with self._lock:
            cur = self.notes.execute("INSERT INTO notes (title, body, author_id, created_at, updated_at) "
                                     "VALUES (?, ?, ?, ?, ?)", (title, body, str(author_id), now, now))
            row = self.notes.execute("SELECT * FROM notes WHERE id = ?", (cur.lastrowid,)).fetchone()
        return dict(row)

    def update_note(self, note_id: int, title: str | None, body: str | None) -> dict | None:
        """Change a note. A field given as None keeps its stored value. Out: the note, or None if there is none."""
        with self._lock:
            cur = self.notes.execute("UPDATE notes SET title = COALESCE(?, title), body = COALESCE(?, body), "
                                     "updated_at = ? WHERE id = ?", (title, body, int(time.time()), note_id))
            if cur.rowcount != 1:
                return None
            return dict(self.notes.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone())

    # ---- data export (BP-SAAS step 7): approved fields only ------------------------------------------------------
    def _export_user_data(self, person: uuid.UUID) -> dict:
        user_id = user_of(person)
        member = self._members_of(user_id) if self._members_of else None
        if member is None:
            raise PermissionError("not a member of this workspace")
        email, role = member
        with self._lock:
            rows = self.notes.execute("SELECT id, title, body, created_at, updated_at FROM notes WHERE author_id = ? "
                                      "ORDER BY id", (str(user_id),)).fetchall()
        return {
            "profile": {"email": email},
            "workspace": {"id": self.id, "name": self.name, "role": role},
            "notes": [dict(r) for r in rows],
        }

    def request_export(self, user_id: int, fmt: str) -> dict:
        with self._lock:
            started = self.compliance.request_data_export(user_uuid(user_id), fmt)
            return self.compliance.get_export_status(uuid.UUID(started["export_id"]))

    def export_owner(self, key: str) -> int | None:
        """The user an export file belongs to, from its key (exports/<export id>.<format>), or None.
        Only a canonical UUID gets as far as the query: a 36-character run of hyphens used to reach uuid.UUID,
        which raised, and the request got no answer (PR 24 review 4981189511)."""
        m = EXPORT_KEY_RE.fullmatch(key or "")
        if not m:
            return None
        with self._lock:
            row = self._db_session.query(self._dec.ExportRequest).filter_by(id=uuid.UUID(m.group(1))).first()
        return user_of(row.user_id) if row else None
