"""SQLite database connection, schema creation, and transaction utilities."""

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Iterator

from config import Config


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted consistently as ISO-8601 string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def get_connection(db_path: str) -> sqlite3.Connection:
    """Open a SQLite connection configured with row factory, foreign keys, and busy timeout."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=15.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 10000;")
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
    except sqlite3.OperationalError:
        pass
    return conn


@contextmanager
def write_transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Execute a block inside an immediate write lock transaction for queue consistency."""
    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.execute("COMMIT;")
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK;")
        raise


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('visitor', 'staff', 'admin')),
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    avg_service_minutes INTEGER NOT NULL DEFAULT 5 CHECK(avg_service_minutes >= 1),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active', 'paused', 'closed', 'inactive')),
    allow_duplicate_tokens INTEGER NOT NULL DEFAULT 0,
    max_queue_size INTEGER NOT NULL DEFAULT 200 CHECK(max_queue_size >= 1),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_number TEXT NOT NULL UNIQUE,
    sequence_num INTEGER NOT NULL,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    counter_id INTEGER REFERENCES counters(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'Waiting' CHECK(
        status IN ('Waiting', 'Called', 'Serving', 'Completed', 'Skipped', 'Cancelled')
    ),
    created_at TEXT NOT NULL,
    called_at TEXT,
    serving_started_at TEXT,
    completed_at TEXT,
    updated_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS counters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    staff_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open', 'closed')),
    current_token_id INTEGER REFERENCES tokens(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS queue_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id INTEGER REFERENCES tokens(id) ON DELETE SET NULL,
    service_id INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    counter_id INTEGER REFERENCES counters(id) ON DELETE SET NULL,
    actor_user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    event_type TEXT NOT NULL,
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crowd_settings (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    low_max INTEGER NOT NULL DEFAULT 5,
    moderate_max INTEGER NOT NULL DEFAULT 15,
    high_max INTEGER NOT NULL DEFAULT 30,
    updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crowd_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service_id INTEGER REFERENCES services(id) ON DELETE SET NULL,
    queue_waiting_count INTEGER NOT NULL DEFAULT 0,
    manual_crowd_count INTEGER NOT NULL DEFAULT 0,
    effective_count INTEGER NOT NULL DEFAULT 0,
    crowd_level TEXT NOT NULL CHECK(crowd_level IN ('Low', 'Moderate', 'High', 'Critical')),
    source TEXT NOT NULL DEFAULT 'queue_auto',
    sensor_status TEXT NOT NULL DEFAULT 'unavailable',
    notes TEXT NOT NULL DEFAULT '',
    recorded_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_id INTEGER REFERENCES tokens(id) ON DELETE SET NULL,
    service_id INTEGER REFERENCES services(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info' CHECK(level IN ('info', 'warning', 'success', 'danger')),
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id INTEGER,
    details TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tokens_service_status ON tokens(service_id, status, id);
CREATE INDEX IF NOT EXISTS idx_tokens_user_status ON tokens(user_id, status);
CREATE INDEX IF NOT EXISTS idx_queue_events_service ON queue_events(service_id, created_at);
CREATE INDEX IF NOT EXISTS idx_crowd_records_time ON crowd_records(recorded_at);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read, created_at);
"""


def init_db(db_path: str) -> None:
    """Initialize all database tables and default crowd threshold settings."""
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA_SQL)
        existing = conn.execute("SELECT id FROM crowd_settings WHERE id = 1").fetchone()
        if not existing:
            defaults = Config.DEFAULT_CROWD_THRESHOLDS
            conn.execute(
                """
                INSERT INTO crowd_settings (id, low_max, moderate_max, high_max, updated_by, updated_at)
                VALUES (1, ?, ?, ?, NULL, ?)
                """,
                (
                    defaults["low_max"],
                    defaults["moderate_max"],
                    defaults["high_max"],
                    utc_now_iso(),
                ),
            )
    finally:
        conn.close()
