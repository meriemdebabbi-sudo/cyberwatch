"""SQLite store so the same article / CVE is not reported twice across runs."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .models import Item


class SeenStore:
    def __init__(self, path: str | Path):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path))
        self.db.execute("""CREATE TABLE IF NOT EXISTS seen (
            uid TEXT PRIMARY KEY, kind TEXT, title TEXT, url TEXT,
            first_seen TEXT, data TEXT)""")
        self.db.commit()

    def filter_new(self, items: list[Item]) -> list[Item]:
        if not items:
            return []
        uids = [i.uid for i in items]
        seen: set[str] = set()
        for chunk in range(0, len(uids), 500):
            part = uids[chunk:chunk + 500]
            q = f"SELECT uid FROM seen WHERE uid IN ({','.join('?' * len(part))})"
            seen.update(r[0] for r in self.db.execute(q, part))
        return [i for i in items if i.uid not in seen]

    def mark(self, items: list[Item]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self.db.executemany(
            "INSERT OR IGNORE INTO seen VALUES (?,?,?,?,?,?)",
            [(i.uid, i.kind, i.title, i.url, now, json.dumps(i.to_dict(), default=str)) for i in items],
        )
        self.db.commit()

    def prune(self, days: int = 90) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        self.db.execute("DELETE FROM seen WHERE first_seen < ?", (cutoff,))
        self.db.commit()

    def close(self) -> None:
        self.db.close()
