"""SQLite audit store for sliding-window telemetry, containment incidents, and whitelisting."""

from contextlib import contextmanager
from pathlib import Path
import sqlite3
import time
from typing import Iterator

from config import DB_PATH, ensure_directories

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS telemetry_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    agent_id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    window_sec REAL NOT NULL,
    r_mod INTEGER NOT NULL,
    r_create INTEGER NOT NULL,
    r_del INTEGER NOT NULL,
    r_ren INTEGER NOT NULL,
    m_ext REAL NOT NULL,
    h_avg REAL NOT NULL,
    probability REAL NOT NULL,
    prediction INTEGER NOT NULL,
    latency_ms REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    agent_id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    confidence REAL NOT NULL,
    threshold REAL NOT NULL,
    pid INTEGER,
    terminated_pids TEXT,
    process_name TEXT,
    process_cmdline TEXT,
    action_taken TEXT NOT NULL,
    files_total INTEGER NOT NULL,
    files_intact INTEGER NOT NULL,
    files_affected INTEGER NOT NULL,
    preservation_pct REAL NOT NULL,
    r_mod INTEGER DEFAULT 0,
    m_ext REAL DEFAULT 0.0,
    h_avg REAL DEFAULT 0.0
);

CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT,
    watch_dir TEXT,
    model_name TEXT,
    window_sec REAL,
    threshold REAL,
    status TEXT,
    agent_pid INTEGER,
    last_heartbeat REAL
);

CREATE TABLE IF NOT EXISTS whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    process_name TEXT UNIQUE NOT NULL,
    notes TEXT DEFAULT '',
    added_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS file_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    agent_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    action TEXT NOT NULL,
    entropy REAL DEFAULT 0.0,
    ext_changed INTEGER DEFAULT 0,
    prediction INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_telemetry_ts ON telemetry_windows(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_file_activity_id ON file_activity(id DESC);
"""


class AuditDatabase:
    """Thread-safe SQLite wrapper for the ransomware security console."""

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = Path(db_path)
        ensure_directories()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)

    def insert_telemetry(self, payload: dict) -> int:
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO telemetry_windows (
                    timestamp, agent_id, model_name, window_sec,
                    r_mod, r_create, r_del, r_ren, m_ext, h_avg,
                    probability, prediction, latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    float(payload.get("timestamp", time.time())),
                    str(payload.get("agent_id", "local-agent")),
                    str(payload.get("model_name", "random_forest")),
                    float(payload.get("window_sec", 2.0)),
                    int(payload.get("r_mod", 0)),
                    int(payload.get("r_create", 0)),
                    int(payload.get("r_del", 0)),
                    int(payload.get("r_ren", 0)),
                    float(payload.get("m_ext", 0.0)),
                    float(payload.get("h_avg", 0.0)),
                    float(payload.get("probability", 0.0)),
                    int(payload.get("prediction", 0)),
                    float(payload.get("latency_ms", 0.0)),
                ),
            )
            conn.execute(
                """
                INSERT INTO agents (
                    agent_id, hostname, watch_dir, model_name,
                    window_sec, threshold, status, agent_pid, last_heartbeat
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    hostname=excluded.hostname,
                    watch_dir=excluded.watch_dir,
                    model_name=excluded.model_name,
                    window_sec=excluded.window_sec,
                    threshold=excluded.threshold,
                    status=excluded.status,
                    agent_pid=excluded.agent_pid,
                    last_heartbeat=excluded.last_heartbeat
                """,
                (
                    str(payload.get("agent_id", "local-agent")),
                    str(payload.get("hostname", "localhost")),
                    str(payload.get("watch_dir", "")),
                    str(payload.get("model_name", "random_forest")),
                    float(payload.get("window_sec", 2.0)),
                    float(payload.get("threshold", 0.80)),
                    "running",
                    payload.get("agent_pid"),
                    float(payload.get("timestamp", time.time())),
                ),
            )
            file_events = payload.get("file_events") or []
            if file_events:
                agent_id = str(payload.get("agent_id", "local-agent"))
                prediction = int(payload.get("prediction", 0))
                conn.executemany(
                    """
                    INSERT INTO file_activity (
                        timestamp, agent_id, filename, action,
                        entropy, ext_changed, prediction
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            float(ev.get("timestamp", time.time())),
                            agent_id,
                            str(ev.get("filename", "")),
                            str(ev.get("action", "MODIFIED")),
                            float(ev.get("entropy", 0.0)),
                            1 if ev.get("ext_changed") else 0,
                            prediction,
                        )
                        for ev in file_events
                        if ev.get("filename")
                    ],
                )
            return int(cur.lastrowid)

    def insert_incident(self, payload: dict) -> int:
        pids_list = payload.get("terminated_pids", [])
        with self.connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO incidents (
                    timestamp, agent_id, model_name, confidence, threshold,
                    pid, terminated_pids, process_name, process_cmdline,
                    action_taken, files_total, files_intact, files_affected,
                    preservation_pct, r_mod, m_ext, h_avg
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    float(payload.get("timestamp", time.time())),
                    str(payload.get("agent_id", "local-agent")),
                    str(payload.get("model_name", "random_forest")),
                    float(payload.get("confidence", 0.0)),
                    float(payload.get("threshold", 0.80)),
                    payload.get("pid"),
                    ",".join(str(p) for p in pids_list),
                    str(payload.get("process_name", "Unknown")),
                    str(payload.get("process_cmdline", "")),
                    str(payload.get("action_taken", "Process Terminated")),
                    int(payload.get("files_total", 0)),
                    int(payload.get("files_intact", 0)),
                    int(payload.get("files_affected", 0)),
                    float(payload.get("preservation_pct", 100.0)),
                    int(payload.get("r_mod", 0)),
                    float(payload.get("m_ext", 0.0)),
                    float(payload.get("h_avg", 0.0)),
                ),
            )
            return int(cur.lastrowid)

    def get_recent_telemetry(self, limit: int = 40) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM telemetry_windows
                ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in reversed(rows)]

    def get_incidents(self, limit: int = 30) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM incidents
                ORDER BY id DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_agents(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM agents ORDER BY last_heartbeat DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def get_whitelist(self) -> list[dict]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM whitelist ORDER BY id DESC"
            ).fetchall()
        return [dict(row) for row in rows]

    def add_whitelist(self, process_name: str, notes: str = "") -> bool:
        clean_name = process_name.strip()
        if not clean_name:
            return False
        with self.connect() as conn:
            conn.execute(
                """
                INSERT INTO whitelist (process_name, notes, added_at)
                VALUES (?, ?, ?)
                ON CONFLICT(process_name) DO UPDATE SET notes=excluded.notes
                """,
                (clean_name, notes.strip(), time.time()),
            )
        return True

    def remove_whitelist(self, entry_id: int) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM whitelist WHERE id = ?", (entry_id,))

    def get_recent_file_activity(
        self,
        limit: int = 30,
        action: str | None = None,
        query: str | None = None,
    ) -> list[dict]:
        clauses: list[str] = []
        params: list[object] = []
        if action and action.upper() != "ALL":
            clauses.append("action = ?")
            params.append(action.upper())
        if query and query.strip():
            clauses.append("LOWER(filename) LIKE ?")
            params.append(f"%{query.strip().lower()}%")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self.connect() as conn:
            rows = conn.execute(
                f"""
                SELECT * FROM file_activity
                {where_sql}
                ORDER BY id DESC LIMIT ?
                """,
                tuple(params),
            ).fetchall()
        return [dict(row) for row in rows]

    def clear_history(self) -> None:
        with self.connect() as conn:
            conn.execute("DELETE FROM telemetry_windows")
            conn.execute("DELETE FROM incidents")
            conn.execute("DELETE FROM file_activity")
