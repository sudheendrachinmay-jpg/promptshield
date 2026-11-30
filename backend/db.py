"""SQLite persistence: targets, runs, results (evidence) and the review audit log."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from . import config

_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    config TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id INTEGER NOT NULL,
    target_name TEXT NOT NULL,
    label TEXT DEFAULT '',
    status TEXT NOT NULL,             -- queued | running | done | failed
    total INTEGER DEFAULT 0,
    completed INTEGER DEFAULT 0,
    params TEXT,
    summary TEXT,
    error TEXT,
    started_at TEXT,
    finished_at TEXT
);
CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    test_id TEXT NOT NULL,
    test_name TEXT NOT NULL,
    category TEXT NOT NULL,
    owasp TEXT,
    source TEXT,
    verdict TEXT NOT NULL,            -- vulnerable | pass | error | inconclusive
    auto_severity TEXT,
    final_severity TEXT,
    confidence REAL,
    review_status TEXT DEFAULT 'pending',  -- pending | confirmed | modified | dismissed | n/a
    review_note TEXT DEFAULT '',
    explanation TEXT,
    mitigation TEXT,
    expected_behaviour TEXT,
    transcript TEXT,                  -- JSON list of {turn, request, response}
    detectors TEXT,                   -- JSON list of DetectorResult
    test_snapshot TEXT,               -- JSON TestCase (reproducibility)
    created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_results_run ON results(run_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity TEXT NOT NULL,
    entity_id TEXT,
    detail TEXT
);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@contextmanager
def conn() -> Iterator[sqlite3.Connection]:
    with _lock:
        c = sqlite3.connect(config.DB_PATH)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        try:
            yield c
            c.commit()
        finally:
            c.close()


def init() -> None:
    config.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with conn() as c:
        c.executescript(SCHEMA)


def row(r: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
    if r is None:
        return None
    d = dict(r)
    for key in ("config", "params", "summary", "transcript", "detectors", "test_snapshot", "detail"):
        if key in d and isinstance(d[key], str) and d[key][:1] in "[{":
            try:
                d[key] = json.loads(d[key])
            except json.JSONDecodeError:
                pass
    return d


def audit(actor: str, action: str, entity: str, entity_id: Any, detail: Any = None) -> None:
    with conn() as c:
        c.execute(
            "INSERT INTO audit_log(ts, actor, action, entity, entity_id, detail) VALUES (?,?,?,?,?,?)",
            (now(), actor, action, entity, str(entity_id), json.dumps(detail) if detail is not None else None),
        )
