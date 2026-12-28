"""Thread-safe SQLite storage for searches, parsed catalog entries, and downloads."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import threading
from typing import Any, Dict, List, Optional


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CatalogStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self.init_db()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def init_db(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS searches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    query TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    status TEXT NOT NULL,
                    result_count INTEGER NOT NULL DEFAULT 0,
                    error TEXT
                );

                CREATE TABLE IF NOT EXISTS catalog_entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    search_id INTEGER NOT NULL,
                    raw_trigger TEXT NOT NULL,
                    bot TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    author TEXT NOT NULL,
                    title TEXT NOT NULL,
                    format TEXT NOT NULL,
                    size_text TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL DEFAULT 0,
                    dedupe_key TEXT NOT NULL,
                    FOREIGN KEY (search_id) REFERENCES searches(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_catalog_search ON catalog_entries(search_id);
                CREATE INDEX IF NOT EXISTS idx_catalog_dedupe ON catalog_entries(dedupe_key);

                CREATE TABLE IF NOT EXISTS downloads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id INTEGER,
                    raw_trigger TEXT NOT NULL,
                    bot TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    title TEXT NOT NULL,
                    author TEXT NOT NULL,
                    format TEXT NOT NULL,
                    filename TEXT NOT NULL,
                    status TEXT NOT NULL,
                    progress_bytes INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    output_path TEXT,
                    error TEXT,
                    notice TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def create_search(self, query: str, channel: str, status: str = "running") -> int:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO searches (query, channel, created_at, status, result_count) "
                "VALUES (?, ?, ?, ?, 0)",
                (query, channel, _utc_now(), status),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def update_search_status(
        self,
        search_id: int,
        status: str,
        result_count: Optional[int] = None,
        error: Optional[str] = None,
    ) -> None:
        with self._lock:
            if result_count is not None:
                self._conn.execute(
                    "UPDATE searches SET status=?, result_count=?, error=? WHERE id=?",
                    (status, result_count, error, search_id),
                )
            else:
                self._conn.execute(
                    "UPDATE searches SET status=?, error=? WHERE id=?",
                    (status, error, search_id),
                )
            self._conn.commit()

    def save_search_entries(self, search_id: int, entries: List[dict]) -> List[dict]:
        with self._lock:
            self._conn.execute("DELETE FROM catalog_entries WHERE search_id=?", (search_id,))
            rows_to_insert = [
                (
                    search_id,
                    e["raw_trigger"],
                    e["bot"],
                    e["channel"],
                    e["filename"],
                    e["author"],
                    e["title"],
                    e["format"],
                    e.get("size_text", ""),
                    int(e.get("size_bytes", 0)),
                    e["dedupe_key"],
                )
                for e in entries
            ]
            self._conn.executemany(
                """
                INSERT INTO catalog_entries (
                    search_id, raw_trigger, bot, channel, filename, author,
                    title, format, size_text, size_bytes, dedupe_key
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            self._conn.execute(
                "UPDATE searches SET status='done', result_count=?, error=NULL WHERE id=?",
                (len(entries), search_id),
            )
            self._conn.commit()
            cur = self._conn.execute(
                "SELECT * FROM catalog_entries WHERE search_id=? ORDER BY id ASC",
                (search_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def list_searches(self, limit: int = 25) -> List[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM searches ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def delete_search(self, search_id: int) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM searches WHERE id=?", (search_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def get_search_entries(self, search_id: int) -> List[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM catalog_entries WHERE search_id=? ORDER BY id ASC",
                (search_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def create_download(self, item: Dict[str, Any]) -> dict:
        now = _utc_now()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO downloads (
                    entry_id, raw_trigger, bot, channel, title, author, format,
                    filename, status, progress_bytes, total_bytes, output_path,
                    error, notice, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, ?, NULL, NULL, NULL, ?, ?)
                """,
                (
                    item.get("entry_id"),
                    item["raw_trigger"],
                    item["bot"],
                    item["channel"],
                    item.get("title") or item["filename"],
                    item.get("author") or "Unknown",
                    item.get("format") or "OTHER",
                    item["filename"],
                    int(item.get("size_bytes") or 0),
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM downloads WHERE id=?", (int(cur.lastrowid),)
            ).fetchone()
            return dict(row)

    def update_download(self, download_id: int, **fields: Any) -> Optional[dict]:
        if not fields:
            return self.get_download(download_id)
        allowed = {
            "status",
            "progress_bytes",
            "total_bytes",
            "output_path",
            "error",
            "notice",
        }
        updates = {k: v for k, v in fields.items() if k in allowed}
        updates["updated_at"] = _utc_now()
        cols = ", ".join(f"{k}=?" for k in updates.keys())
        vals = list(updates.values()) + [download_id]
        with self._lock:
            self._conn.execute(f"UPDATE downloads SET {cols} WHERE id=?", vals)
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM downloads WHERE id=?", (download_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_download(self, download_id: int) -> Optional[dict]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM downloads WHERE id=?", (download_id,)
            ).fetchone()
            return dict(row) if row else None

    def list_downloads(self, limit: int = 100) -> List[dict]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM downloads ORDER BY id DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    def clear_finished_downloads(self) -> int:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM downloads WHERE status IN ('done', 'failed', 'cancelled')"
            )
            self._conn.commit()
            return cur.rowcount

    def mark_interrupted_downloads(self) -> int:
        """Mark stale active rows from a previous closed session as cancelled."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE downloads SET status='cancelled', error='Previous session closed', updated_at=? "
                "WHERE status IN ('queued', 'requesting', 'waiting_bot', 'downloading')",
                (_utc_now(),),
            )
            self._conn.commit()
            return cur.rowcount
