"""Demo data seeding script for Smart Queue and Crowd Management System (SQCMS)."""

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from werkzeug.security import generate_password_hash

from config import Config
from database import get_connection, init_db, write_transaction


# Documented local demonstration credentials (not real user data)
DEMO_CREDENTIALS = [
    {
        "full_name": "AKARSH CHOUHAN",
        "email": "akarsh.admin@example.com",
        "password": "Admin@123",
        "role": "admin",
        "label": "Admin",
    },
    {
        "full_name": "AKSHAT LODHI",
        "email": "akshat.staff@example.com",
        "password": "Staff@123",
        "role": "staff",
        "label": "Staff 1",
    },
    {
        "full_name": "NYX",
        "email": "nyx.staff@example.com",
        "password": "Staff@123",
        "role": "staff",
        "label": "Staff 2",
    },
    {
        "full_name": "AKSHAT CARPENTER",
        "email": "akshat.visitor@example.com",
        "password": "Visitor@123",
        "role": "visitor",
        "label": "Visitor 1",
    },
    {
        "full_name": "YASH",
        "email": "yash.visitor@example.com",
        "password": "Visitor@123",
        "role": "visitor",
        "label": "Visitor 2",
    },
]


def _ts_offset(minutes_ago: int) -> str:
    dt = datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def ensure_demo_accounts(conn) -> None:
    """Idempotently ensure all five demo accounts exist without duplicating records."""
    with write_transaction(conn):
        for item in DEMO_CREDENTIALS:
            existing = conn.execute(
                "SELECT id FROM users WHERE email = ?",
                (item["email"],),
            ).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (
                        item["full_name"],
                        item["email"],
                        generate_password_hash(item["password"]),
                        item["role"],
                        _ts_offset(180),
                    ),
                )


def seed_database(db_path: str = Config.DATABASE_PATH, reset: bool = False) -> bool:
    """Seed realistic demo data. Returns True if seeding ran, False if already populated."""
    if reset:
        db_file = Path(db_path)
        for suffix in ("", "-wal", "-shm"):
            target = Path(f"{db_file}{suffix}")
            if target.exists():
                target.unlink()

    init_db(db_path)
    conn = get_connection(db_path)
    try:
        user_count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
        if user_count > 0 and not reset:
            ensure_demo_accounts(conn)
            return False

        with write_transaction(conn):
            user_ids: dict[str, int] = {}
            for item in DEMO_CREDENTIALS:
                cur = conn.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role, is_active, created_at)
                    VALUES (?, ?, ?, ?, 1, ?)
                    """,
                    (
                        item["full_name"],
                        item["email"],
                        generate_password_hash(item["password"]),
                        item["role"],
                        _ts_offset(180),
                    ),
                )
                user_ids[item["email"]] = cur.lastrowid

            admin_id = user_ids["akarsh.admin@example.com"]
            staff1_id = user_ids["akshat.staff@example.com"]
            staff2_id = user_ids["nyx.staff@example.com"]
            visitor1_id = user_ids["akshat.visitor@example.com"]
            visitor2_id = user_ids["yash.visitor@example.com"]

            services_data = [
                ("Student Admission & Verification", "ADM", "Document verification, enrollment, and ID card issuance.", 6, "active", 0, 150),
                ("Fee & Accounts Counter", "FIN", "Tuition fee receipts, scholarship queries, and no-dues clearance.", 5, "active", 0, 150),
                ("Academic Transcripts & Certificates", "DOC", "Bonafide certificates, transcripts, and migration requests.", 8, "active", 0, 100),
                ("Library Helpdesk", "LIB", "Book issue disputes, clearance, and digital library access.", 4, "paused", 0, 100),
            ]
            service_ids: dict[str, int] = {}
            for name, code, desc, avg_m, status, dup, max_q in services_data:
                cur = conn.execute(
                    """
                    INSERT INTO services (
                        name, code, description, avg_service_minutes, status,
                        allow_duplicate_tokens, max_queue_size, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (name, code, desc, avg_m, status, dup, max_q, _ts_offset(160), _ts_offset(30)),
                )
                service_ids[code] = cur.lastrowid

            counters_data = [
                ("Counter 1 - Admission Desk A", service_ids["ADM"], staff1_id, "open"),
                ("Counter 2 - Admission Desk B", service_ids["ADM"], staff2_id, "open"),
                ("Counter 3 - Fee & Accounts Desk", service_ids["FIN"], staff1_id, "open"),
                ("Counter 4 - Document Desk", service_ids["DOC"], staff2_id, "open"),
            ]
            counter_ids: dict[str, int] = {}
            for cname, sid, st_id, cstatus in counters_data:
                cur = conn.execute(
                    """
                    INSERT INTO counters (name, service_id, staff_id, status, current_token_id, created_at)
                    VALUES (?, ?, ?, ?, NULL, ?)
                    """,
                    (cname, sid, st_id, cstatus, _ts_offset(150)),
                )
                counter_ids[cname] = cur.lastrowid

            # Seed sample tokens across Completed, Serving, and Waiting states
            # 1. Completed tokens for historical reporting
            t1 = conn.execute(
                """
                INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, called_at, serving_started_at, completed_at, updated_at)
                VALUES ('ADM-001', 1, ?, ?, ?, 'Completed', ?, ?, ?, ?, ?)
                """,
                (service_ids["ADM"], visitor2_id, counter_ids["Counter 1 - Admission Desk A"], _ts_offset(95), _ts_offset(89), _ts_offset(88), _ts_offset(82), _ts_offset(82)),
            ).lastrowid
            t2 = conn.execute(
                """
                INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, called_at, serving_started_at, completed_at, updated_at)
                VALUES ('FIN-001', 1, ?, ?, ?, 'Completed', ?, ?, ?, ?, ?)
                """,
                (service_ids["FIN"], visitor1_id, counter_ids["Counter 3 - Fee & Accounts Desk"], _ts_offset(70), _ts_offset(66), _ts_offset(65), _ts_offset(60), _ts_offset(60)),
            ).lastrowid
            t3 = conn.execute(
                """
                INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, called_at, serving_started_at, completed_at, updated_at)
                VALUES ('DOC-001', 1, ?, ?, ?, 'Completed', ?, ?, ?, ?, ?)
                """,
                (service_ids["DOC"], visitor2_id, counter_ids["Counter 4 - Document Desk"], _ts_offset(55), _ts_offset(49), _ts_offset(48), _ts_offset(41), _ts_offset(41)),
            ).lastrowid

            # 2. Currently Serving token at Counter 1 (so Staff/Visitor see active service)
            t4 = conn.execute(
                """
                INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, called_at, serving_started_at, updated_at)
                VALUES ('ADM-002', 2, ?, ?, ?, 'Serving', ?, ?, ?, ?)
                """,
                (service_ids["ADM"], visitor2_id, counter_ids["Counter 1 - Admission Desk A"], _ts_offset(20), _ts_offset(12), _ts_offset(10), _ts_offset(10)),
            ).lastrowid
            conn.execute("UPDATE counters SET current_token_id = ? WHERE id = ?", (t4, counter_ids["Counter 1 - Admission Desk A"]))

            # 3. Waiting tokens in ADM and FIN
            t5 = conn.execute(
                """
                INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, updated_at)
                VALUES ('ADM-003', 3, ?, ?, NULL, 'Waiting', ?, ?)
                """,
                (service_ids["ADM"], visitor1_id, _ts_offset(8), _ts_offset(8)),
            ).lastrowid
            t6 = conn.execute(
                """
                INSERT INTO tokens (token_number, sequence_num, service_id, user_id, counter_id, status, created_at, updated_at)
                VALUES ('FIN-002', 2, ?, ?, NULL, 'Waiting', ?, ?)
                """,
                (service_ids["FIN"], visitor2_id, _ts_offset(5), _ts_offset(5)),
            ).lastrowid

            # Queue events
            events = [
                (t1, service_ids["ADM"], counter_ids["Counter 1 - Admission Desk A"], staff1_id, "token_completed", "ADM-001 served and completed", _ts_offset(82)),
                (t2, service_ids["FIN"], counter_ids["Counter 3 - Fee & Accounts Desk"], staff1_id, "token_completed", "FIN-001 served and completed", _ts_offset(60)),
                (t3, service_ids["DOC"], counter_ids["Counter 4 - Document Desk"], staff2_id, "token_completed", "DOC-001 served and completed", _ts_offset(41)),
                (t4, service_ids["ADM"], counter_ids["Counter 1 - Admission Desk A"], staff1_id, "token_serving", "ADM-002 currently serving at Counter 1", _ts_offset(10)),
                (t5, service_ids["ADM"], None, visitor1_id, "token_created", "ADM-003 joined Student Admission queue", _ts_offset(8)),
                (t6, service_ids["FIN"], None, visitor2_id, "token_created", "FIN-002 joined Fee & Accounts queue", _ts_offset(5)),
                (None, service_ids["LIB"], None, admin_id, "queue_paused", "Library Helpdesk paused for lunch break", _ts_offset(30)),
            ]
            conn.executemany(
                """
                INSERT INTO queue_events (token_id, service_id, counter_id, actor_user_id, event_type, details, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                events,
            )

            # Crowd threshold & history snapshots
            crowd_rows = [
                (None, 4, 4, 4, "Low", "queue_auto", "unavailable", "Morning opening baseline", admin_id, _ts_offset(120)),
                (None, 6, 8, 8, "Moderate", "sensor_unavailable_manual", "unavailable", "Manual lobby headcount check", staff1_id, _ts_offset(60)),
                (None, 2, 2, 2, "Low", "queue_auto", "unavailable", "Current active waiting count", staff1_id, _ts_offset(5)),
            ]
            conn.executemany(
                """
                INSERT INTO crowd_records (
                    service_id, queue_waiting_count, manual_crowd_count, effective_count,
                    crowd_level, source, sensor_status, notes, recorded_by, recorded_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                crowd_rows,
            )

            # Notifications
            conn.execute(
                """
                INSERT INTO notifications (user_id, token_id, service_id, title, message, level, is_read, created_at)
                VALUES (?, ?, ?, 'Token ADM-003 Approaching Turn', 'You are #1 in line for Student Admission & Verification.', 'warning', 0, ?)
                """,
                (visitor1_id, t5, service_ids["ADM"], _ts_offset(4)),
            )

            # Admin logs
            conn.execute(
                """
                INSERT INTO admin_logs (admin_id, action, target_type, target_id, details, created_at)
                VALUES (?, 'seed_demo_data', 'system', NULL, 'Initialized Medi-Caps University SQCMS demo services, counters, and users', ?)
                """,
                (admin_id, _ts_offset(150)),
            )
        return True
    finally:
        conn.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed demo data for SQCMS.")
    parser.add_argument("--reset", action="store_true", help="Reset the database and re-seed fresh demo records.")
    args = parser.parse_args()
    ran = seed_database(reset=args.reset)
    if ran:
        print("SQCMS demo database seeded successfully.")
    else:
        print("Database already contains users. Use --reset to wipe and re-seed.")
