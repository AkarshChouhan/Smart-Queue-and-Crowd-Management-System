"""Business logic for authentication, queues, tokens, crowd monitoring, notifications, and reports."""

from datetime import datetime
import math
import re
import sqlite3
from typing import Any, Optional
from werkzeug.security import check_password_hash, generate_password_hash

from database import utc_now_iso, write_transaction


EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SERVICE_CODE_REGEX = re.compile(r"^[A-Z0-9]{2,8}$")

VALID_ROLES = ("visitor", "staff", "admin")
VALID_SERVICE_STATUSES = ("active", "paused", "closed", "inactive")
ACTIVE_TOKEN_STATUSES = ("Waiting", "Called", "Serving")


class AppError(Exception):
    """Domain validation or authorization error displayed cleanly to users."""

    def __init__(self, message: str, category: str = "danger") -> None:
        super().__init__(message)
        self.message = message
        self.category = category


def clean_text(value: Any, max_len: int = 200) -> str:
    """Trim whitespace and limit string length safely."""
    if value is None:
        return ""
    return str(value).strip()[:max_len]


def validate_email(email: str) -> str:
    """Normalize and validate an email address."""
    normalized = clean_text(email, 120).lower()
    if not normalized or not EMAIL_REGEX.match(normalized):
        raise AppError("Please enter a valid email address.", "warning")
    return normalized


def parse_int(value: Any, field_name: str, minimum: int = 0, maximum: int = 10000) -> int:
    """Parse and range-check an integer field."""
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        raise AppError(f"{field_name} must be a valid whole number.", "warning")
    if parsed < minimum or parsed > maximum:
        raise AppError(f"{field_name} must be between {minimum} and {maximum}.", "warning")
    return parsed


def _parse_ts(ts_str: Optional[str]) -> Optional[datetime]:
    if not ts_str:
        return None
    try:
        return datetime.strptime(ts_str, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def safe_create_notification(
    conn: sqlite3.Connection,
    user_id: int,
    title: str,
    message: str,
    level: str = "info",
    token_id: Optional[int] = None,
    service_id: Optional[int] = None,
    simulate_failure: bool = False,
) -> bool:
    """Create an in-app notification without ever failing the parent queue transaction."""
    try:
        if simulate_failure:
            raise RuntimeError("Simulated notification subsystem failure")
        conn.execute("SAVEPOINT sp_notify;")
        conn.execute(
            """
            INSERT INTO notifications (user_id, token_id, service_id, title, message, level, is_read, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (user_id, token_id, service_id, clean_text(title, 120), clean_text(message, 400), level, utc_now_iso()),
        )
        conn.execute("RELEASE SAVEPOINT sp_notify;")
        return True
    except Exception:
        try:
            conn.execute("ROLLBACK TO SAVEPOINT sp_notify;")
            conn.execute("RELEASE SAVEPOINT sp_notify;")
        except Exception:
            pass
        return False


def log_admin_action(
    conn: sqlite3.Connection,
    admin_id: int,
    action: str,
    target_type: str,
    target_id: Optional[int] = None,
    details: str = "",
) -> None:
    """Record an administrative audit log entry."""
    conn.execute(
        """
        INSERT INTO admin_logs (admin_id, action, target_type, target_id, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (admin_id, clean_text(action, 80), clean_text(target_type, 50), target_id, clean_text(details, 500), utc_now_iso()),
    )


def log_queue_event(
    conn: sqlite3.Connection,
    service_id: int,
    event_type: str,
    details: str = "",
    token_id: Optional[int] = None,
    counter_id: Optional[int] = None,
    actor_user_id: Optional[int] = None,
) -> None:
    """Record a timestamped queue lifecycle event."""
    conn.execute(
        """
        INSERT INTO queue_events (token_id, service_id, counter_id, actor_user_id, event_type, details, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (token_id, service_id, counter_id, actor_user_id, event_type, clean_text(details, 400), utc_now_iso()),
    )


# ---------------------------------------------------------------------------
# Authentication & User Management
# ---------------------------------------------------------------------------

def register_visitor(conn: sqlite3.Connection, full_name: str, email: str, password: str) -> dict:
    """Register a new Visitor account with secure password hashing."""
    name = clean_text(full_name, 100)
    if len(name) < 2:
        raise AppError("Full name must be at least 2 characters.", "warning")
    valid_email = validate_email(email)
    if not password or len(password) < 6:
        raise AppError("Password must be at least 6 characters long.", "warning")

    with write_transaction(conn):
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (valid_email,)).fetchone()
        if existing:
            raise AppError("An account with this email already exists.", "warning")
        pw_hash = generate_password_hash(password)
        cur = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, 'visitor', 1, ?)
            """,
            (name, valid_email, pw_hash, utc_now_iso()),
        )
        user_id = cur.lastrowid
    row = conn.execute("SELECT id, full_name, email, role, is_active, created_at FROM users WHERE id = ?", (user_id,)).fetchone()
    return dict(row)


def authenticate_user(conn: sqlite3.Connection, email: str, password: str) -> dict:
    """Validate credentials and return the active user dictionary."""
    valid_email = clean_text(email, 120).lower()
    if not valid_email or not password:
        raise AppError("Email and password are required.", "warning")

    row = conn.execute("SELECT * FROM users WHERE email = ?", (valid_email,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        raise AppError("Invalid email or password.", "danger")
    if not row["is_active"]:
        raise AppError("Your account has been deactivated. Contact the administrator.", "danger")
    return dict(row)


def create_user_by_admin(
    conn: sqlite3.Connection,
    admin_id: int,
    full_name: str,
    email: str,
    password: str,
    role: str,
) -> dict:
    """Allow administrators to create Visitor, Staff, or Admin accounts."""
    name = clean_text(full_name, 100)
    if len(name) < 2:
        raise AppError("Full name must be at least 2 characters.", "warning")
    valid_email = validate_email(email)
    if not password or len(password) < 6:
        raise AppError("Password must be at least 6 characters long.", "warning")
    if role not in VALID_ROLES:
        raise AppError("Invalid user role selected.", "warning")

    with write_transaction(conn):
        if conn.execute("SELECT id FROM users WHERE email = ?", (valid_email,)).fetchone():
            raise AppError("Email is already registered.", "warning")
        cur = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (name, valid_email, generate_password_hash(password), role, utc_now_iso()),
        )
        new_id = cur.lastrowid
        log_admin_action(conn, admin_id, "create_user", "user", new_id, f"Created {role} user {valid_email}")

    row = conn.execute("SELECT id, full_name, email, role, is_active, created_at FROM users WHERE id = ?", (new_id,)).fetchone()
    return dict(row)


def update_user_by_admin(
    conn: sqlite3.Connection,
    admin_id: int,
    target_user_id: int,
    role: str,
    is_active: bool,
) -> None:
    """Update a user's role or active state, protecting against self-lockout."""
    if role not in VALID_ROLES:
        raise AppError("Invalid user role.", "warning")
    if target_user_id == admin_id and (not is_active or role != "admin"):
        raise AppError("You cannot deactivate your own admin account or remove your own admin role.", "warning")

    with write_transaction(conn):
        target = conn.execute("SELECT * FROM users WHERE id = ?", (target_user_id,)).fetchone()
        if not target:
            raise AppError("User not found.", "danger")
        conn.execute(
            "UPDATE users SET role = ?, is_active = ? WHERE id = ?",
            (role, 1 if is_active else 0, target_user_id),
        )
        if role != "staff":
            conn.execute("UPDATE counters SET staff_id = NULL WHERE staff_id = ?", (target_user_id,))
        log_admin_action(
            conn,
            admin_id,
            "update_user",
            "user",
            target_user_id,
            f"Updated {target['email']} -> role={role}, active={is_active}",
        )


# ---------------------------------------------------------------------------
# Crowd Monitoring & Thresholds
# ---------------------------------------------------------------------------

def get_crowd_settings(conn: sqlite3.Connection) -> dict:
    """Return configured crowd thresholds."""
    row = conn.execute("SELECT * FROM crowd_settings WHERE id = 1").fetchone()
    if row:
        return dict(row)
    return {"id": 1, "low_max": 5, "moderate_max": 15, "high_max": 30, "updated_at": utc_now_iso()}


def compute_crowd_level(count: int, settings: dict) -> str:
    """Categorize crowd count into Low, Moderate, High, or Critical."""
    if count <= settings["low_max"]:
        return "Low"
    if count <= settings["moderate_max"]:
        return "Moderate"
    if count <= settings["high_max"]:
        return "High"
    return "Critical"


def _record_crowd_in_tx(
    conn: sqlite3.Connection,
    service_id: Optional[int] = None,
    manual_count: Optional[int] = None,
    recorded_by: Optional[int] = None,
    source: str = "queue_auto",
    notes: str = "",
) -> dict:
    """Insert a crowd snapshot inside an existing transaction or standalone connection."""
    settings = get_crowd_settings(conn)
    if service_id is not None:
        waiting = conn.execute(
            "SELECT COUNT(*) AS c FROM tokens WHERE service_id = ? AND status = 'Waiting'",
            (service_id,),
        ).fetchone()["c"]
    else:
        waiting = conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status = 'Waiting'").fetchone()["c"]

    if manual_count is None:
        last_manual = conn.execute(
            """
            SELECT manual_crowd_count FROM crowd_records
            WHERE source IN ('manual', 'sensor_unavailable_manual')
            ORDER BY id DESC LIMIT 1
            """
        ).fetchone()
        manual_val = last_manual["manual_crowd_count"] if last_manual else 0
    else:
        manual_val = manual_count

    effective = max(waiting, manual_val) if source == "queue_auto" else manual_val
    if source == "queue_auto":
        # Combine waiting queue count with any manually logged physical crowd offset if manual >= waiting
        effective = max(waiting, manual_val) if manual_val > 0 else waiting
    level = compute_crowd_level(effective, settings)

    cur = conn.execute(
        """
        INSERT INTO crowd_records (
            service_id, queue_waiting_count, manual_crowd_count, effective_count,
            crowd_level, source, sensor_status, notes, recorded_by, recorded_at
        )
        VALUES (?, ?, ?, ?, ?, ?, 'unavailable', ?, ?, ?)
        """,
        (
            service_id,
            waiting,
            manual_val,
            effective,
            level,
            source,
            clean_text(notes, 300),
            recorded_by,
            utc_now_iso(),
        ),
    )
    row = conn.execute("SELECT * FROM crowd_records WHERE id = ?", (cur.lastrowid,)).fetchone()
    return dict(row)


def update_manual_crowd(
    conn: sqlite3.Connection,
    actor_user_id: int,
    manual_count: Any,
    service_id: Optional[int] = None,
    notes: str = "",
) -> dict:
    """Allow authorized staff or admin to record a manual physical crowd count."""
    count_val = parse_int(manual_count, "Manual crowd count", 0, 5000)
    with write_transaction(conn):
        if service_id is not None:
            svc = conn.execute("SELECT id FROM services WHERE id = ?", (service_id,)).fetchone()
            if not svc:
                raise AppError("Selected service does not exist.", "warning")
        record = _record_crowd_in_tx(
            conn,
            service_id=service_id,
            manual_count=count_val,
            recorded_by=actor_user_id,
            source="sensor_unavailable_manual",
            notes=notes or "Manual crowd entry (hardware sensor not connected)",
        )
        actor = conn.execute("SELECT role FROM users WHERE id = ?", (actor_user_id,)).fetchone()
        if actor and actor["role"] == "admin":
            log_admin_action(
                conn,
                actor_user_id,
                "update_crowd_manual",
                "crowd_record",
                record["id"],
                f"Manual crowd count={count_val}, level={record['crowd_level']}",
            )
    return record


def update_crowd_thresholds(
    conn: sqlite3.Connection,
    admin_id: int,
    low_max: Any,
    moderate_max: Any,
    high_max: Any,
) -> dict:
    """Configure Low, Moderate, High, and Critical crowd thresholds."""
    low_v = parse_int(low_max, "Low threshold", 0, 500)
    mod_v = parse_int(moderate_max, "Moderate threshold", 1, 1000)
    high_v = parse_int(high_max, "High threshold", 2, 5000)
    if not (low_v < mod_v < high_v):
        raise AppError("Thresholds must strictly increase: Low < Moderate < High.", "warning")

    with write_transaction(conn):
        conn.execute(
            """
            UPDATE crowd_settings
            SET low_max = ?, moderate_max = ?, high_max = ?, updated_by = ?, updated_at = ?
            WHERE id = 1
            """,
            (low_v, mod_v, high_v, admin_id, utc_now_iso()),
        )
        log_admin_action(
            conn,
            admin_id,
            "update_crowd_thresholds",
            "crowd_settings",
            1,
            f"Low<={low_v}, Moderate<={mod_v}, High<={high_v}, Critical>{high_v}",
        )
        _record_crowd_in_tx(
            conn,
            recorded_by=admin_id,
            source="queue_auto",
            notes="Recalculated after threshold update",
        )
    return get_crowd_settings(conn)


def get_current_crowd_overview(conn: sqlite3.Connection) -> dict:
    """Return latest crowd status, threshold details, and sensor availability notice."""
    settings = get_crowd_settings(conn)
    waiting_total = conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status = 'Waiting'").fetchone()["c"]
    active_total = conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status IN ('Waiting', 'Called', 'Serving')").fetchone()["c"]
    latest = conn.execute(
        """
        SELECT cr.*, u.full_name AS recorded_by_name, s.name AS service_name
        FROM crowd_records cr
        LEFT JOIN users u ON u.id = cr.recorded_by
        LEFT JOIN services s ON s.id = cr.service_id
        ORDER BY cr.id DESC LIMIT 1
        """
    ).fetchone()

    latest_manual = conn.execute(
        """
        SELECT manual_crowd_count, recorded_at FROM crowd_records
        WHERE source IN ('manual', 'sensor_unavailable_manual')
        ORDER BY id DESC LIMIT 1
        """
    ).fetchone()

    manual_count = latest_manual["manual_crowd_count"] if latest_manual else 0
    if latest and latest["source"] in ("manual", "sensor_unavailable_manual"):
        effective_count = max(waiting_total, latest["manual_crowd_count"])
    else:
        effective_count = max(waiting_total, manual_count)

    crowd_level = compute_crowd_level(effective_count, settings)
    alert_message = None
    if crowd_level == "Critical":
        alert_message = (
            f"CRITICAL CROWD ALERT: Effective headcount ({effective_count}) exceeds High threshold ({settings['high_max']}). "
            "Open additional counters or regulate entry immediately."
        )
    elif crowd_level == "High":
        alert_message = (
            f"HIGH CROWD WARNING: Effective headcount ({effective_count}) exceeds Moderate threshold ({settings['moderate_max']})."
        )

    return {
        "waiting_total": waiting_total,
        "active_total": active_total,
        "manual_count": manual_count,
        "effective_count": effective_count,
        "crowd_level": crowd_level,
        "is_alert": crowd_level in ("High", "Critical"),
        "alert_message": alert_message,
        "settings": settings,
        "sensor_connected": False,
        "sensor_status_label": "Hardware Sensor: Not Connected (Queue Data + Manual Entry Mode)",
        "last_recorded_at": latest["recorded_at"] if latest else utc_now_iso(),
        "last_recorded_by": latest["recorded_by_name"] if latest and latest["recorded_by_name"] else "System Auto",
        "last_source": latest["source"] if latest else "queue_auto",
    }


# ---------------------------------------------------------------------------
# Services & Counters Management (Admin)
# ---------------------------------------------------------------------------

def create_service(
    conn: sqlite3.Connection,
    admin_id: int,
    name: str,
    code: str,
    description: str,
    avg_service_minutes: Any,
    status: str = "active",
    allow_duplicate_tokens: bool = False,
    max_queue_size: Any = 200,
) -> dict:
    """Create a new queue service."""
    svc_name = clean_text(name, 100)
    svc_code = clean_text(code, 10).upper()
    if len(svc_name) < 2:
        raise AppError("Service name must be at least 2 characters.", "warning")
    if not SERVICE_CODE_REGEX.match(svc_code):
        raise AppError("Service code must be 2 to 8 uppercase letters/numbers (e.g., ADM, FIN).", "warning")
    if status not in VALID_SERVICE_STATUSES:
        raise AppError("Invalid service status.", "warning")
    avg_min = parse_int(avg_service_minutes, "Average service minutes", 1, 240)
    max_q = parse_int(max_queue_size, "Max queue size", 1, 2000)

    now = utc_now_iso()
    with write_transaction(conn):
        if conn.execute("SELECT id FROM services WHERE code = ?", (svc_code,)).fetchone():
            raise AppError(f"Service code '{svc_code}' already exists.", "warning")
        cur = conn.execute(
            """
            INSERT INTO services (
                name, code, description, avg_service_minutes, status,
                allow_duplicate_tokens, max_queue_size, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (svc_name, svc_code, clean_text(description, 300), avg_min, status, 1 if allow_duplicate_tokens else 0, max_q, now, now),
        )
        svc_id = cur.lastrowid
        log_admin_action(conn, admin_id, "create_service", "service", svc_id, f"Created service {svc_code} - {svc_name}")

    return dict(conn.execute("SELECT * FROM services WHERE id = ?", (svc_id,)).fetchone())


def update_service(
    conn: sqlite3.Connection,
    admin_id: int,
    service_id: int,
    name: str,
    description: str,
    avg_service_minutes: Any,
    status: str,
    allow_duplicate_tokens: bool,
    max_queue_size: Any,
) -> None:
    """Edit an existing service's configuration and status."""
    svc_name = clean_text(name, 100)
    if len(svc_name) < 2:
        raise AppError("Service name must be at least 2 characters.", "warning")
    if status not in VALID_SERVICE_STATUSES:
        raise AppError("Invalid service status.", "warning")
    avg_min = parse_int(avg_service_minutes, "Average service minutes", 1, 240)
    max_q = parse_int(max_queue_size, "Max queue size", 1, 2000)

    with write_transaction(conn):
        existing = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,)).fetchone()
        if not existing:
            raise AppError("Service not found.", "danger")
        conn.execute(
            """
            UPDATE services
            SET name = ?, description = ?, avg_service_minutes = ?, status = ?,
                allow_duplicate_tokens = ?, max_queue_size = ?, updated_at = ?
            WHERE id = ?
            """,
            (svc_name, clean_text(description, 300), avg_min, status, 1 if allow_duplicate_tokens else 0, max_q, utc_now_iso(), service_id),
        )
        if existing["status"] != status:
            log_queue_event(
                conn,
                service_id=service_id,
                event_type=f"queue_{status}",
                details=f"Admin changed queue status from {existing['status']} to {status}",
                actor_user_id=admin_id,
            )
            _notify_service_status_change(conn, service_id, svc_name, status)
        log_admin_action(conn, admin_id, "update_service", "service", service_id, f"Updated {existing['code']} (status={status})")


def create_counter(
    conn: sqlite3.Connection,
    admin_id: int,
    name: str,
    service_id: int,
    staff_id: Optional[int],
    status: str = "open",
) -> dict:
    """Create a service counter and optionally assign a staff member."""
    counter_name = clean_text(name, 80)
    if len(counter_name) < 2:
        raise AppError("Counter name must be at least 2 characters.", "warning")
    if status not in ("open", "closed"):
        raise AppError("Counter status must be open or closed.", "warning")

    with write_transaction(conn):
        if conn.execute("SELECT id FROM counters WHERE name = ?", (counter_name,)).fetchone():
            raise AppError(f"Counter '{counter_name}' already exists.", "warning")
        if not conn.execute("SELECT id FROM services WHERE id = ?", (service_id,)).fetchone():
            raise AppError("Selected service not found.", "warning")
        if staff_id is not None:
            staff = conn.execute("SELECT id, role, is_active FROM users WHERE id = ?", (staff_id,)).fetchone()
            if not staff or staff["role"] != "staff":
                raise AppError("Assigned operator must be a user with the Staff role.", "warning")
        cur = conn.execute(
            """
            INSERT INTO counters (name, service_id, staff_id, status, current_token_id, created_at)
            VALUES (?, ?, ?, ?, NULL, ?)
            """,
            (counter_name, service_id, staff_id, status, utc_now_iso()),
        )
        counter_id = cur.lastrowid
        log_admin_action(conn, admin_id, "create_counter", "counter", counter_id, f"Created {counter_name} for service_id={service_id}")
    return dict(conn.execute("SELECT * FROM counters WHERE id = ?", (counter_id,)).fetchone())


def update_counter(
    conn: sqlite3.Connection,
    admin_id: int,
    counter_id: int,
    name: str,
    service_id: int,
    staff_id: Optional[int],
    status: str,
) -> None:
    """Update a counter's name, assigned service, assigned staff, or open/closed state."""
    counter_name = clean_text(name, 80)
    if len(counter_name) < 2:
        raise AppError("Counter name must be at least 2 characters.", "warning")
    if status not in ("open", "closed"):
        raise AppError("Counter status must be open or closed.", "warning")

    with write_transaction(conn):
        existing = conn.execute("SELECT * FROM counters WHERE id = ?", (counter_id,)).fetchone()
        if not existing:
            raise AppError("Counter not found.", "danger")
        dup = conn.execute("SELECT id FROM counters WHERE name = ? AND id != ?", (counter_name, counter_id)).fetchone()
        if dup:
            raise AppError("Another counter already has that name.", "warning")
        if not conn.execute("SELECT id FROM services WHERE id = ?", (service_id,)).fetchone():
            raise AppError("Selected service not found.", "warning")
        if staff_id is not None:
            staff = conn.execute("SELECT id, role FROM users WHERE id = ?", (staff_id,)).fetchone()
            if not staff or staff["role"] != "staff":
                raise AppError("Assigned operator must have the Staff role.", "warning")
        conn.execute(
            "UPDATE counters SET name = ?, service_id = ?, staff_id = ?, status = ? WHERE id = ?",
            (counter_name, service_id, staff_id, status, counter_id),
        )
        log_admin_action(conn, admin_id, "update_counter", "counter", counter_id, f"Updated {counter_name} (status={status})")


# ---------------------------------------------------------------------------
# Visitor Queue & Token Operations
# ---------------------------------------------------------------------------

def get_service_queue_snapshot(conn: sqlite3.Connection, service_id: int) -> dict:
    """Compute waiting count, current serving token, open counters, and EWT for a service."""
    svc = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,)).fetchone()
    if not svc:
        return {}
    waiting_count = conn.execute(
        "SELECT COUNT(*) AS c FROM tokens WHERE service_id = ? AND status = 'Waiting'",
        (service_id,),
    ).fetchone()["c"]
    open_counters = conn.execute(
        "SELECT COUNT(*) AS c FROM counters WHERE service_id = ? AND status = 'open'",
        (service_id,),
    ).fetchone()["c"]
    current_tok = conn.execute(
        """
        SELECT t.token_number, t.status, c.name AS counter_name
        FROM tokens t
        LEFT JOIN counters c ON c.id = t.counter_id
        WHERE t.service_id = ? AND t.status IN ('Serving', 'Called')
        ORDER BY CASE WHEN t.status = 'Serving' THEN 0 ELSE 1 END, t.called_at DESC, t.id DESC
        LIMIT 1
        """,
        (service_id,),
    ).fetchone()
    effective_counters = max(1, open_counters)
    next_wait_minutes = max(1, math.ceil(((waiting_count + 1) * svc["avg_service_minutes"]) / effective_counters))
    return {
        "service": dict(svc),
        "waiting_count": waiting_count,
        "open_counters": open_counters,
        "current_serving_token": current_tok["token_number"] if current_tok else "None",
        "current_serving_status": current_tok["status"] if current_tok else None,
        "current_serving_counter": current_tok["counter_name"] if current_tok else None,
        "estimated_wait_minutes": next_wait_minutes,
    }


def enrich_token_row(conn: sqlite3.Connection, token_row: sqlite3.Row) -> dict:
    """Attach queue position, current serving token, and approximate waiting time to a token."""
    tok = dict(token_row)
    open_counters = conn.execute(
        "SELECT COUNT(*) AS c FROM counters WHERE service_id = ? AND status = 'open'",
        (tok["service_id"],),
    ).fetchone()["c"]
    effective_counters = max(1, open_counters)

    current_tok = conn.execute(
        """
        SELECT token_number FROM tokens
        WHERE service_id = ? AND status IN ('Serving', 'Called')
        ORDER BY CASE WHEN status = 'Serving' THEN 0 ELSE 1 END, called_at DESC, id DESC
        LIMIT 1
        """,
        (tok["service_id"],),
    ).fetchone()
    tok["current_serving_token"] = current_tok["token_number"] if current_tok else "None"

    if tok["status"] == "Waiting":
        ahead = conn.execute(
            """
            SELECT COUNT(*) AS c FROM tokens
            WHERE service_id = ? AND status = 'Waiting' AND id < ?
            """,
            (tok["service_id"], tok["id"]),
        ).fetchone()["c"]
        tok["queue_position"] = ahead + 1
        avg_min = tok.get("avg_service_minutes") or 5
        tok["estimated_wait_minutes"] = max(1, math.ceil(((ahead + 1) * avg_min) / effective_counters))
    elif tok["status"] in ("Called", "Serving"):
        tok["queue_position"] = 0
        tok["estimated_wait_minutes"] = 0
    else:
        tok["queue_position"] = None
        tok["estimated_wait_minutes"] = None
    return tok


def generate_token(
    conn: sqlite3.Connection,
    user_id: int,
    service_id: int,
    simulate_notification_failure: bool = False,
) -> dict:
    """Generate a unique digital token for a visitor in an open active queue."""
    with write_transaction(conn):
        service = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,)).fetchone()
        if not service:
            raise AppError("Selected service was not found.", "danger")
        if service["status"] == "paused":
            raise AppError(
                f"'{service['name']}' is currently paused by staff. New tokens cannot be generated until it resumes.",
                "warning",
            )
        if service["status"] in ("closed", "inactive"):
            raise AppError(
                f"'{service['name']}' is currently {service['status']}. Please choose an active service.",
                "danger",
            )

        if not service["allow_duplicate_tokens"]:
            dup = conn.execute(
                """
                SELECT token_number, status FROM tokens
                WHERE user_id = ? AND service_id = ? AND status IN ('Waiting', 'Called', 'Serving')
                ORDER BY id DESC LIMIT 1
                """,
                (user_id, service_id),
            ).fetchone()
            if dup:
                raise AppError(
                    f"Duplicate token prevented: you already hold active token {dup['token_number']} ({dup['status']}) for {service['name']}.",
                    "warning",
                )

        waiting_count = conn.execute(
            "SELECT COUNT(*) AS c FROM tokens WHERE service_id = ? AND status = 'Waiting'",
            (service_id,),
        ).fetchone()["c"]
        if waiting_count >= service["max_queue_size"]:
            raise AppError(f"Queue for '{service['name']}' is currently full ({service['max_queue_size']} waiting).", "warning")

        max_seq = conn.execute(
            "SELECT COALESCE(MAX(sequence_num), 0) AS m FROM tokens WHERE service_id = ?",
            (service_id,),
        ).fetchone()["m"]
        next_seq = max_seq + 1
        token_number = f"{service['code']}-{next_seq:03d}"
        now = utc_now_iso()

        cur = conn.execute(
            """
            INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, NULL, 'Waiting', ?, ?)
            """,
            (token_number, next_seq, service_id, user_id, now, now),
        )
        token_id = cur.lastrowid
        log_queue_event(
            conn,
            service_id=service_id,
            token_id=token_id,
            actor_user_id=user_id,
            event_type="token_created",
            details=f"Visitor generated token {token_number}",
        )
        _record_crowd_in_tx(conn, service_id=service_id, recorded_by=user_id, source="queue_auto", notes=f"Token {token_number} joined queue")
        safe_create_notification(
            conn,
            user_id=user_id,
            token_id=token_id,
            service_id=service_id,
            title=f"Token {token_number} Generated",
            message=f"You joined {service['name']}. Current queue position: #{waiting_count + 1}.",
            level="info",
            simulate_failure=simulate_notification_failure,
        )

    row = conn.execute(
        """
        SELECT t.*, s.name AS service_name, s.code AS service_code, s.status AS service_status,
               s.avg_service_minutes, c.name AS counter_name
        FROM tokens t
        JOIN services s ON s.id = t.service_id
        LEFT JOIN counters c ON c.id = t.counter_id
        WHERE t.id = ?
        """,
        (token_id,),
    ).fetchone()
    return enrich_token_row(conn, row)


def cancel_visitor_token(conn: sqlite3.Connection, user_id: int, token_id: int) -> str:
    """Allow a visitor to cancel their own Waiting or Called token."""
    with write_transaction(conn):
        tok = conn.execute("SELECT * FROM tokens WHERE id = ? AND user_id = ?", (token_id, user_id)).fetchone()
        if not tok:
            raise AppError("Token not found or access denied.", "danger")
        if tok["status"] not in ("Waiting", "Called"):
            raise AppError(f"Token {tok['token_number']} cannot be cancelled because it is {tok['status']}.", "warning")
        now = utc_now_iso()
        conn.execute(
            "UPDATE tokens SET status = 'Cancelled', updated_at = ?, completed_at = ? WHERE id = ?",
            (now, now, token_id),
        )
        if tok["counter_id"]:
            conn.execute(
                "UPDATE counters SET current_token_id = NULL WHERE id = ? AND current_token_id = ?",
                (tok["counter_id"], token_id),
            )
        log_queue_event(
            conn,
            service_id=tok["service_id"],
            token_id=token_id,
            counter_id=tok["counter_id"],
            actor_user_id=user_id,
            event_type="token_cancelled",
            details=f"Visitor cancelled token {tok['token_number']}",
        )
        _record_crowd_in_tx(conn, service_id=tok["service_id"], recorded_by=user_id, source="queue_auto", notes=f"Token {tok['token_number']} cancelled")
    return tok["token_number"]


# ---------------------------------------------------------------------------
# Staff Queue & Counter Operations
# ---------------------------------------------------------------------------

def _notify_approaching_tokens(conn: sqlite3.Connection, service_id: int, service_name: str) -> None:
    """Notify the next 2 waiting visitors that their turn is approaching."""
    upcoming = conn.execute(
        """
        SELECT id, user_id, token_number FROM tokens
        WHERE service_id = ? AND status = 'Waiting'
        ORDER BY id ASC LIMIT 2
        """,
        (service_id,),
    ).fetchall()
    for idx, row in enumerate(upcoming, start=1):
        safe_create_notification(
            conn,
            user_id=row["user_id"],
            token_id=row["id"],
            service_id=service_id,
            title=f"Token {row['token_number']} Approaching Turn",
            message=f"You are now #{idx} in line for {service_name}. Please move near the service counter.",
            level="warning" if idx == 1 else "info",
        )


def _notify_service_status_change(conn: sqlite3.Connection, service_id: int, service_name: str, new_status: str) -> None:
    """Notify visitors with active tokens when a queue is paused, resumed, or closed."""
    active_users = conn.execute(
        """
        SELECT DISTINCT user_id, id, token_number FROM tokens
        WHERE service_id = ? AND status IN ('Waiting', 'Called', 'Serving')
        """,
        (service_id,),
    ).fetchall()
    level = "warning" if new_status == "paused" else ("danger" if new_status in ("closed", "inactive") else "success")
    label = "resumed (Active)" if new_status == "active" else new_status.upper()
    for row in active_users:
        safe_create_notification(
            conn,
            user_id=row["user_id"],
            token_id=row["id"],
            service_id=service_id,
            title=f"Queue Status Update: {service_name}",
            message=f"The {service_name} queue is now {label}. Your token {row['token_number']} remains tracked.",
            level=level,
        )


def _assert_counter_access(conn: sqlite3.Connection, actor_user: dict, counter_id: int) -> sqlite3.Row:
    counter = conn.execute("SELECT * FROM counters WHERE id = ?", (counter_id,)).fetchone()
    if not counter:
        raise AppError("Counter not found.", "danger")
    if actor_user["role"] == "staff" and counter["staff_id"] != actor_user["id"]:
        raise AppError("You are not assigned to this counter.", "danger")
    return counter


def call_next_token(
    conn: sqlite3.Connection,
    actor_user: dict,
    counter_id: int,
    simulate_notification_failure: bool = False,
) -> dict:
    """Atomically call the next Waiting token for a counter, preventing double-assignment."""
    with write_transaction(conn):
        counter = _assert_counter_access(conn, actor_user, counter_id)
        if counter["status"] != "open":
            raise AppError(f"{counter['name']} is currently closed.", "warning")

        service = conn.execute("SELECT * FROM services WHERE id = ?", (counter["service_id"],)).fetchone()
        if service["status"] != "active":
            raise AppError(f"Cannot call next token while '{service['name']}' queue is {service['status']}.", "warning")

        if counter["current_token_id"]:
            active_tok = conn.execute(
                "SELECT token_number, status FROM tokens WHERE id = ?",
                (counter["current_token_id"],),
            ).fetchone()
            if active_tok and active_tok["status"] in ("Called", "Serving"):
                raise AppError(
                    f"{counter['name']} already has active token {active_tok['token_number']} ({active_tok['status']}). "
                    "Complete, skip, or cancel it before calling the next token.",
                    "warning",
                )

        next_tok = conn.execute(
            """
            SELECT * FROM tokens
            WHERE service_id = ? AND status = 'Waiting' AND counter_id IS NULL
            ORDER BY id ASC LIMIT 1
            """,
            (counter["service_id"],),
        ).fetchone()
        if not next_tok:
            raise AppError(f"No waiting tokens in '{service['name']}' queue.", "info")

        now = utc_now_iso()
        updated = conn.execute(
            """
            UPDATE tokens
            SET status = 'Called', counter_id = ?, called_at = ?, updated_at = ?
            WHERE id = ? AND status = 'Waiting' AND counter_id IS NULL
            """,
            (counter_id, now, now, next_tok["id"]),
        )
        if updated.rowcount != 1:
            raise AppError("Token was just claimed by another counter. Please try again.", "warning")

        conn.execute("UPDATE counters SET current_token_id = ? WHERE id = ?", (next_tok["id"], counter_id))
        log_queue_event(
            conn,
            service_id=counter["service_id"],
            token_id=next_tok["id"],
            counter_id=counter_id,
            actor_user_id=actor_user["id"],
            event_type="token_called",
            details=f"{next_tok['token_number']} called at {counter['name']}",
        )
        _record_crowd_in_tx(conn, service_id=counter["service_id"], recorded_by=actor_user["id"], source="queue_auto", notes=f"Called {next_tok['token_number']}")

        safe_create_notification(
            conn,
            user_id=next_tok["user_id"],
            token_id=next_tok["id"],
            service_id=counter["service_id"],
            title=f"Token {next_tok['token_number']} Called!",
            message=f"Please proceed to {counter['name']} ({service['name']}) immediately.",
            level="success",
            simulate_failure=simulate_notification_failure,
        )
        if not simulate_notification_failure:
            _notify_approaching_tokens(conn, counter["service_id"], service["name"])

    return dict(conn.execute("SELECT * FROM tokens WHERE id = ?", (next_tok["id"],)).fetchone())


def transition_token(
    conn: sqlite3.Connection,
    actor_user: dict,
    token_id: int,
    action: str,
    counter_id: Optional[int] = None,
) -> dict:
    """Perform serve, complete, skip, recall, or cancel action on a token."""
    allowed_actions = ("serve", "complete", "skip", "recall", "cancel")
    if action not in allowed_actions:
        raise AppError("Invalid token action.", "danger")

    with write_transaction(conn):
        tok = conn.execute("SELECT * FROM tokens WHERE id = ?", (token_id,)).fetchone()
        if not tok:
            raise AppError("Token not found.", "danger")

        service = conn.execute("SELECT * FROM services WHERE id = ?", (tok["service_id"],)).fetchone()
        effective_counter_id = counter_id or tok["counter_id"]
        if actor_user["role"] == "staff":
            if effective_counter_id:
                _assert_counter_access(conn, actor_user, effective_counter_id)
            else:
                assigned = conn.execute(
                    "SELECT id FROM counters WHERE service_id = ? AND staff_id = ? LIMIT 1",
                    (tok["service_id"], actor_user["id"]),
                ).fetchone()
                if not assigned:
                    raise AppError("You are not authorized to manage tokens for this service.", "danger")
                effective_counter_id = assigned["id"]

        now = utc_now_iso()

        if action == "serve":
            if tok["status"] != "Called":
                raise AppError("Only a Called token can be marked as Serving.", "warning")
            conn.execute(
                "UPDATE tokens SET status = 'Serving', serving_started_at = ?, updated_at = ? WHERE id = ?",
                (now, now, token_id),
            )
            log_queue_event(conn, tok["service_id"], "token_serving", f"{tok['token_number']} serving started", token_id, tok["counter_id"], actor_user["id"])
            safe_create_notification(
                conn, tok["user_id"], f"Serving Token {tok['token_number']}",
                f"Your token {tok['token_number']} is now being served.", "success", token_id, tok["service_id"]
            )

        elif action == "complete":
            if tok["status"] not in ("Called", "Serving"):
                raise AppError("Only a Called or Serving token can be marked Completed.", "warning")
            serving_start = tok["serving_started_at"] or tok["called_at"] or now
            conn.execute(
                """
                UPDATE tokens
                SET status = 'Completed', serving_started_at = ?, completed_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (serving_start, now, now, token_id),
            )
            if tok["counter_id"]:
                conn.execute("UPDATE counters SET current_token_id = NULL WHERE id = ? AND current_token_id = ?", (tok["counter_id"], token_id))
            log_queue_event(conn, tok["service_id"], "token_completed", f"{tok['token_number']} completed", token_id, tok["counter_id"], actor_user["id"])
            _record_crowd_in_tx(conn, service_id=tok["service_id"], recorded_by=actor_user["id"], source="queue_auto", notes=f"Completed {tok['token_number']}")
            safe_create_notification(
                conn, tok["user_id"], f"Token {tok['token_number']} Completed",
                f"Your service for {service['name']} has been completed. Thank you!", "success", token_id, tok["service_id"]
            )

        elif action == "skip":
            if tok["status"] not in ("Waiting", "Called", "Serving"):
                raise AppError(f"Cannot skip token in '{tok['status']}' status.", "warning")
            conn.execute(
                "UPDATE tokens SET status = 'Skipped', updated_at = ? WHERE id = ?",
                (now, token_id),
            )
            if tok["counter_id"]:
                conn.execute("UPDATE counters SET current_token_id = NULL WHERE id = ? AND current_token_id = ?", (tok["counter_id"], token_id))
            log_queue_event(conn, tok["service_id"], "token_skipped", f"{tok['token_number']} skipped", token_id, tok["counter_id"], actor_user["id"])
            _record_crowd_in_tx(conn, service_id=tok["service_id"], recorded_by=actor_user["id"], source="queue_auto", notes=f"Skipped {tok['token_number']}")
            safe_create_notification(
                conn, tok["user_id"], f"Token {tok['token_number']} Skipped",
                f"Your token {tok['token_number']} was skipped. Contact the counter staff if you need a recall.", "warning", token_id, tok["service_id"]
            )

        elif action == "recall":
            if tok["status"] not in ("Called", "Skipped"):
                raise AppError("Only Called or Skipped tokens can be recalled.", "warning")
            if not effective_counter_id:
                raise AppError("A counter is required to recall a token.", "warning")
            counter = conn.execute("SELECT * FROM counters WHERE id = ?", (effective_counter_id,)).fetchone()
            if not counter or counter["service_id"] != tok["service_id"]:
                raise AppError("Counter does not match the token's service.", "warning")
            # Prevent claiming if another counter currently holds this token as active
            other_holder = conn.execute(
                "SELECT id, name FROM counters WHERE current_token_id = ? AND id != ?",
                (token_id, effective_counter_id),
            ).fetchone()
            if other_holder:
                raise AppError(f"Token is already active at {other_holder['name']}.", "warning")
            if counter["current_token_id"] and counter["current_token_id"] != token_id:
                raise AppError(f"{counter['name']} already has an active token. Finish it before recalling.", "warning")

            conn.execute(
                "UPDATE tokens SET status = 'Called', counter_id = ?, called_at = ?, updated_at = ? WHERE id = ?",
                (effective_counter_id, now, now, token_id),
            )
            conn.execute("UPDATE counters SET current_token_id = ? WHERE id = ?", (token_id, effective_counter_id))
            log_queue_event(conn, tok["service_id"], "token_recalled", f"{tok['token_number']} recalled at {counter['name']}", token_id, effective_counter_id, actor_user["id"])
            safe_create_notification(
                conn, tok["user_id"], f"Token {tok['token_number']} Recalled",
                f"Your token {tok['token_number']} is being recalled at {counter['name']}.", "warning", token_id, tok["service_id"]
            )

        elif action == "cancel":
            if tok["status"] not in ("Waiting", "Called", "Serving"):
                raise AppError(f"Cannot cancel token in '{tok['status']}' status.", "warning")
            conn.execute(
                "UPDATE tokens SET status = 'Cancelled', completed_at = ?, updated_at = ? WHERE id = ?",
                (now, now, token_id),
            )
            if tok["counter_id"]:
                conn.execute("UPDATE counters SET current_token_id = NULL WHERE id = ? AND current_token_id = ?", (tok["counter_id"], token_id))
            log_queue_event(conn, tok["service_id"], "token_cancelled", f"{tok['token_number']} cancelled by {actor_user['role']}", token_id, tok["counter_id"], actor_user["id"])
            _record_crowd_in_tx(conn, service_id=tok["service_id"], recorded_by=actor_user["id"], source="queue_auto", notes=f"Cancelled {tok['token_number']}")
            safe_create_notification(
                conn, tok["user_id"], f"Token {tok['token_number']} Cancelled",
                f"Your token {tok['token_number']} for {service['name']} was cancelled.", "danger", token_id, tok["service_id"]
            )

    return dict(conn.execute("SELECT * FROM tokens WHERE id = ?", (token_id,)).fetchone())


def set_service_queue_state(conn: sqlite3.Connection, actor_user: dict, service_id: int, new_status: str) -> None:
    """Pause, resume, or close a service queue (with staff ownership check)."""
    if new_status not in VALID_SERVICE_STATUSES:
        raise AppError("Invalid queue status.", "danger")

    with write_transaction(conn):
        svc = conn.execute("SELECT * FROM services WHERE id = ?", (service_id,)).fetchone()
        if not svc:
            raise AppError("Service not found.", "danger")
        if actor_user["role"] == "staff":
            if new_status not in ("paused", "active"):
                raise AppError("Staff can only pause or resume queues.", "danger")
            assigned = conn.execute(
                "SELECT id FROM counters WHERE service_id = ? AND staff_id = ? LIMIT 1",
                (service_id, actor_user["id"]),
            ).fetchone()
            if not assigned:
                raise AppError("You are not assigned to any counter for this service.", "danger")

        conn.execute(
            "UPDATE services SET status = ?, updated_at = ? WHERE id = ?",
            (new_status, utc_now_iso(), service_id),
        )
        event_name = "queue_resumed" if new_status == "active" else f"queue_{new_status}"
        log_queue_event(
            conn,
            service_id=service_id,
            actor_user_id=actor_user["id"],
            event_type=event_name,
            details=f"{actor_user['full_name']} set {svc['name']} to {new_status}",
        )
        if actor_user["role"] == "admin":
            log_admin_action(conn, actor_user["id"], event_name, "service", service_id, f"Set {svc['code']} to {new_status}")
        _notify_service_status_change(conn, service_id, svc["name"], new_status)


# ---------------------------------------------------------------------------
# Reporting & Analytics
# ---------------------------------------------------------------------------

def get_reports_summary(conn: sqlite3.Connection, service_id: Optional[int] = None) -> dict:
    """Generate queue volume, average wait times, served counts, and crowd history."""
    params: tuple = ()
    where_clause = ""
    if service_id is not None:
        where_clause = "WHERE t.service_id = ?"
        params = (service_id,)

    tokens = conn.execute(
        f"""
        SELECT t.*, s.name AS service_name, s.code AS service_code
        FROM tokens t
        JOIN services s ON s.id = t.service_id
        {where_clause}
        ORDER BY t.id DESC
        """,
        params,
    ).fetchall()

    total_tokens = len(tokens)
    status_counts = {s: 0 for s in ("Waiting", "Called", "Serving", "Completed", "Skipped", "Cancelled")}
    wait_durations = []
    service_durations = []
    by_service: dict[int, dict] = {}

    services = conn.execute("SELECT * FROM services ORDER BY name ASC").fetchall()
    for svc in services:
        if service_id is not None and svc["id"] != service_id:
            continue
        by_service[svc["id"]] = {
            "id": svc["id"],
            "name": svc["name"],
            "code": svc["code"],
            "status": svc["status"],
            "total": 0,
            "waiting": 0,
            "completed": 0,
            "skipped": 0,
            "cancelled": 0,
            "avg_wait_min": 0.0,
            "_waits": [],
        }

    for tok in tokens:
        st = tok["status"]
        if st in status_counts:
            status_counts[st] += 1
        entry = by_service.get(tok["service_id"])
        if entry:
            entry["total"] += 1
            if st == "Waiting":
                entry["waiting"] += 1
            elif st == "Completed":
                entry["completed"] += 1
            elif st == "Skipped":
                entry["skipped"] += 1
            elif st == "Cancelled":
                entry["cancelled"] += 1

        created_dt = _parse_ts(tok["created_at"])
        called_dt = _parse_ts(tok["called_at"])
        serving_dt = _parse_ts(tok["serving_started_at"]) or called_dt
        completed_dt = _parse_ts(tok["completed_at"])

        if created_dt and called_dt and called_dt >= created_dt:
            wait_min = (called_dt - created_dt).total_seconds() / 60.0
            wait_durations.append(wait_min)
            if entry:
                entry["_waits"].append(wait_min)

        if serving_dt and completed_dt and completed_dt >= serving_dt:
            service_durations.append((completed_dt - serving_dt).total_seconds() / 60.0)

    service_breakdown = []
    for entry in by_service.values():
        waits = entry.pop("_waits")
        entry["avg_wait_min"] = round(sum(waits) / len(waits), 1) if waits else 0.0
        service_breakdown.append(entry)

    crowd_history = conn.execute(
        """
        SELECT cr.*, s.name AS service_name, u.full_name AS recorded_by_name
        FROM crowd_records cr
        LEFT JOIN services s ON s.id = cr.service_id
        LEFT JOIN users u ON u.id = cr.recorded_by
        ORDER BY cr.id DESC LIMIT 30
        """
    ).fetchall()

    return {
        "total_tokens": total_tokens,
        "status_counts": status_counts,
        "completed_count": status_counts["Completed"],
        "waiting_count": status_counts["Waiting"],
        "avg_wait_minutes": round(sum(wait_durations) / len(wait_durations), 1) if wait_durations else 0.0,
        "avg_service_minutes": round(sum(service_durations) / len(service_durations), 1) if service_durations else 0.0,
        "service_breakdown": service_breakdown,
        "crowd_history": [dict(r) for r in crowd_history],
    }
