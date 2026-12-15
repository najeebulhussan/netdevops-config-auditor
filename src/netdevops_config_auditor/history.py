"""Small private SQLite index. No connection strings, credentials, or configuration lines."""

import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

from .inventory import AuditError

ISSUES = ("drift", "violation", "error")
SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL, run_id TEXT NOT NULL,
  observed TEXT NOT NULL, mode TEXT NOT NULL, source TEXT NOT NULL,
  device TEXT NOT NULL, status TEXT NOT NULL, transition TEXT NOT NULL,
  since TEXT NOT NULL, fingerprint TEXT, added INTEGER, removed INTEGER, violations INTEGER
);
CREATE INDEX IF NOT EXISTS recent ON events(scope, device, id DESC);
CREATE INDEX IF NOT EXISTS by_device ON events(device, id DESC);
CREATE TABLE IF NOT EXISTS deliveries (
  scope TEXT NOT NULL, device TEXT NOT NULL, destination TEXT NOT NULL,
  fingerprint TEXT NOT NULL, sent INTEGER NOT NULL,
  PRIMARY KEY (scope, device, destination)
);
"""


def digest(*parts) -> str:
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def location(output: Path) -> Path:
    return output / ".nca" / "history.sqlite3"


def recent(output: Path, name: str | None, limit: int) -> list[dict]:
    path = location(output)
    if not path.is_file() or path.is_symlink():
        raise AuditError("No history in this output directory.")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """SELECT run_id, observed, source, mode, device, status, transition, since,
                added, removed, violations FROM events
                WHERE (? IS NULL OR device = ?) ORDER BY id DESC LIMIT ?""",
            (name, name, limit),
        )
        return [dict(row) for row in rows]


@contextmanager
def transaction(output: Path):
    path = location(output)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.parent.is_symlink():
        raise AuditError("History paths must not be symlinks.")
    if os.name == "posix" and path.parent.stat().st_mode & 0o077:
        raise AuditError("History directory must be private (chmod 700).")
    path.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=3)) as conn, conn:
        conn.executescript(SCHEMA)
        # One writer for the output root, including collection and alert decisions.
        conn.execute("BEGIN IMMEDIATE")
        yield Ledger(conn)


class Ledger:
    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.records = {}

    def observe(self, report: dict, row: dict, scope: str) -> None:
        name = row["name"]
        fingerprint = row.pop("_fingerprint")
        self.records[name] = scope, fingerprint
        past = self.conn.execute(
            """SELECT status, fingerprint, since FROM events
            WHERE scope=? AND device=? ORDER BY id DESC LIMIT 11""",
            (scope, name),
        ).fetchall()
        before = past[0][1] if past else None
        if fingerprint:
            transition = "new" if not before else "ongoing" if before == fingerprint else "changed"
        else:
            transition = "resolved" if before else "clear"
        since = past[0][2] if past and before == fingerprint else report["started_at"]
        row.update(
            transition=transition,
            since=since,
            trail=[r[0] for r in reversed(past)] + [row["status"]],
        )
        self.conn.execute(
            """INSERT INTO events(scope,run_id,observed,mode,source,device,status,transition,
               since,fingerprint,added,removed,violations) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                scope,
                report["run_id"],
                report["started_at"],
                report["mode"],
                report["source"],
                name,
                row["status"],
                transition,
                since,
                fingerprint,
                row["added"],
                row["removed"],
                len(row["violations"]),
            ),
        )

    def pending(self, row: dict, destination: str, hours: int) -> str | None:
        name = row["name"]
        scope, current = self.records[name]
        last = self.conn.execute(
            "SELECT fingerprint, sent FROM deliveries WHERE scope=? AND device=? AND destination=?",
            (scope, name, destination),
        ).fetchone()
        if current is None:
            return "resolved" if last else None
        if not last:
            return "new"
        if current != last[0]:
            return "changed"
        if row["transition"] == "new" or time.time() - last[1] >= 3600 * hours:
            return "reminder"
        return None

    def delivered(self, name: str, destination: str) -> None:
        scope, current = self.records[name]
        if current:
            self.conn.execute(
                "INSERT OR REPLACE INTO deliveries VALUES(?,?,?,?,?)",
                (scope, name, destination, current, int(time.time())),
            )
        else:
            self.conn.execute(
                "DELETE FROM deliveries WHERE scope=? AND device=? AND destination=?",
                (scope, name, destination),
            )


def runs(output: Path) -> list[dict]:
    """Return bounded, aggregate observations for the desktop history view."""
    path = location(output)
    if not path.is_file() or path.is_symlink() or path.parent.is_symlink():
        raise AuditError("No local history found. Run an audit or choose another directory.")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        query = """SELECT run_id, observed, mode, source, COUNT(*) devices,
            SUM(status IN ('error','drift','violation')) issues
            FROM events GROUP BY run_id ORDER BY MAX(id) DESC LIMIT 100"""
        return [
            dict(row)
            for row in conn.execute(query)
            if isinstance(row["run_id"], str)
            and row["run_id"].isascii()
            and row["run_id"].replace("-", "").isalnum()
        ]
