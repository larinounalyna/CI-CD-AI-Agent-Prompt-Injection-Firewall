"""SQLite audit log. All values are bound parameters, never built into SQL."""
import json
import sqlite3
from contextlib import closing

COLUMNS = ("timestamp", "repo", "pr_number", "source_type", "verdict", "risk_score",
           "triggered_rules", "explanation", "content", "sanitized_content")


class ScanStore:
    def __init__(self, path: str):
        self.path = path
        with closing(self._connect()) as db, db:
            db.execute(f"CREATE TABLE IF NOT EXISTS scans "
                       f"(id INTEGER PRIMARY KEY AUTOINCREMENT, {', '.join(COLUMNS)})")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)  # one connection per call: thread-safe
        db.row_factory = sqlite3.Row
        return db

    def save(self, record: dict) -> int:
        row = {**record, "triggered_rules": json.dumps(record["triggered_rules"])}
        with closing(self._connect()) as db, db:
            cursor = db.execute(
                f"INSERT INTO scans ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
                [row[c] for c in COLUMNS])
            return cursor.lastrowid

    def recent(self, limit: int) -> list[dict]:
        with closing(self._connect()) as db:
            rows = db.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [{**dict(r), "triggered_rules": json.loads(r["triggered_rules"])} for r in rows]
