"""Comprehensive test suite for Smart Queue and Crowd Management System (SQCMS)."""

from pathlib import Path
import re
import sys

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app import create_app
from config import TestConfig
from database import get_connection
from seed_demo import DEMO_CREDENTIALS, seed_database
from services_logic import (
    AppError,
    call_next_token,
    compute_crowd_level,
    generate_token,
    get_reports_summary,
    transition_token,
    update_crowd_thresholds,
    update_manual_crowd,
)


@pytest.fixture()
def app_instance(tmp_path):
    """Provide an isolated Flask app and seeded SQLite database per test."""
    db_file = tmp_path / "test_sqcms.db"
    cfg = {
        "TESTING": True,
        "SECRET_KEY": TestConfig.SECRET_KEY,
        "DATABASE_PATH": str(db_file),
        "CSRF_ENABLED": True,
        "AUTO_SEED": True,
    }
    flask_app = create_app(cfg)
    return flask_app


@pytest.fixture()
def client(app_instance):
    return app_instance.test_client()


def extract_csrf(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert match, "CSRF token input not found in HTML response"
    return match.group(1).decode("utf-8")


def login_as(client, email: str, password: str):
    get_resp = client.get("/login")
    assert get_resp.status_code == 200
    token = extract_csrf(get_resp.data)
    return client.post(
        "/login",
        data={"csrf_token": token, "email": email, "password": password},
        follow_redirects=False,
    )


# ---------------------------------------------------------------------------
# 1. Authentication & Role-Based Access Control
# ---------------------------------------------------------------------------

def test_demo_accounts_login_and_role_redirects(client):
    expected_redirects = {
        "akarsh.admin@example.com": ("Admin@123", "/admin/dashboard", b"AKARSH CHOUHAN"),
        "akshat.staff@example.com": ("Staff@123", "/staff/dashboard", b"AKSHAT LODHI"),
        "nyx.staff@example.com": ("Staff@123", "/staff/dashboard", b"NYX"),
        "akshat.visitor@example.com": ("Visitor@123", "/visitor/dashboard", b"AKSHAT CARPENTER"),
        "yash.visitor@example.com": ("Visitor@123", "/visitor/dashboard", b"YASH"),
    }
    for email, (password, expected_path, expected_name) in expected_redirects.items():
        resp = login_as(client, email, password)
        assert resp.status_code == 302
        assert resp.headers["Location"].endswith(expected_path)
        dash = client.get(expected_path)
        assert dash.status_code == 200
        assert expected_name in dash.data
        # Logout via CSRF-protected POST
        csrf = extract_csrf(dash.data)
        out = client.post("/logout", data={"csrf_token": csrf}, follow_redirects=False)
        assert out.status_code == 302
        assert out.headers["Location"].endswith("/login")


def test_seed_is_idempotent_and_preserves_user_ids(app_instance):
    db_path = app_instance.config["DATABASE_PATH"]
    conn = get_connection(db_path)
    try:
        before = conn.execute("SELECT id, full_name, email, role FROM users ORDER BY id").fetchall()
    finally:
        conn.close()

    # Running seed_database again without reset must not duplicate or change existing IDs
    ran = seed_database(db_path=db_path, reset=False)
    assert ran is False

    conn = get_connection(db_path)
    try:
        after = conn.execute("SELECT id, full_name, email, role FROM users ORDER BY id").fetchall()
        assert [dict(r) for r in before] == [dict(r) for r in after]
        assert len(after) == 5
    finally:
        conn.close()


def test_visitor_registration_and_invalid_login(client):
    reg_page = client.get("/register")
    csrf = extract_csrf(reg_page.data)
    resp = client.post(
        "/register",
        data={
            "csrf_token": csrf,
            "full_name": "Karan Mehta",
            "email": "karan@example.com",
            "password": "Password123",
            "confirm_password": "Password123",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert b"Visitor Dashboard" in resp.data

    # Log out and verify wrong password fails gracefully
    csrf_dash = extract_csrf(resp.data)
    client.post("/logout", data={"csrf_token": csrf_dash})
    bad_resp = login_as(client, "karan@example.com", "WrongPass999")
    assert bad_resp.status_code == 200
    assert b"Invalid email or password" in bad_resp.data


def test_role_based_access_protection(client):
    # Anonymous user redirected to login
    assert client.get("/visitor/dashboard").status_code == 302
    assert client.get("/staff/dashboard").status_code == 302
    assert client.get("/admin/dashboard").status_code == 302

    # Visitor blocked from Staff and Admin dashboards
    login_as(client, "akshat.visitor@example.com", "Visitor@123")
    assert client.get("/staff/dashboard").status_code == 403
    assert client.get("/admin/dashboard").status_code == 403
    assert client.get("/api/admin/status").status_code == 403

    # Staff blocked from Admin dashboard
    dash = client.get("/visitor/dashboard")
    client.post("/logout", data={"csrf_token": extract_csrf(dash.data)})
    login_as(client, "akshat.staff@example.com", "Staff@123")
    assert client.get("/admin/dashboard").status_code == 403
    assert client.get("/visitor/dashboard").status_code == 403


# ---------------------------------------------------------------------------
# 2. Token Generation, Duplicate Prevention, and Paused/Closed Queues
# ---------------------------------------------------------------------------

def test_token_generation_duplicate_prevention_and_paused_rejection(client, app_instance):
    login_as(client, "akshat.visitor@example.com", "Visitor@123")
    dash = client.get("/visitor/dashboard")
    csrf = extract_csrf(dash.data)

    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        fin_svc = conn.execute("SELECT id FROM services WHERE code = 'FIN'").fetchone()
        lib_svc = conn.execute("SELECT id FROM services WHERE code = 'LIB'").fetchone()
    finally:
        conn.close()

    # Generate token for active FIN service
    r1 = client.post(
        "/visitor/token/generate",
        data={"csrf_token": csrf, "service_id": fin_svc["id"]},
        follow_redirects=True,
    )
    assert r1.status_code == 200
    assert b"FIN-003" in r1.data

    # Duplicate active token for same user + service must be rejected
    r2 = client.post(
        "/visitor/token/generate",
        data={"csrf_token": csrf, "service_id": fin_svc["id"]},
        follow_redirects=True,
    )
    assert b"Duplicate token prevented" in r2.data

    # Paused service (LIB) must reject token generation with clear message
    r3 = client.post(
        "/visitor/token/generate",
        data={"csrf_token": csrf, "service_id": lib_svc["id"]},
        follow_redirects=True,
    )
    assert b"currently paused" in r3.data


# ---------------------------------------------------------------------------
# 3. Staff Operations: Call Next, Counter Exclusivity, Complete/Skip/Recall, Pause/Resume
# ---------------------------------------------------------------------------

def test_call_next_and_prevent_two_counters_claiming_same_token(app_instance):
    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        staff1 = dict(conn.execute("SELECT * FROM users WHERE email = 'akshat.staff@example.com'").fetchone())
        staff2 = dict(conn.execute("SELECT * FROM users WHERE email = 'nyx.staff@example.com'").fetchone())
        adm = conn.execute("SELECT id FROM services WHERE code = 'ADM'").fetchone()
        c1 = conn.execute("SELECT * FROM counters WHERE name LIKE 'Counter 1%'").fetchone()
        c2 = conn.execute("SELECT * FROM counters WHERE name LIKE 'Counter 2%'").fetchone()

        # Clear Counter 1's seeded active token so both Counter 1 and Counter 2 are free
        conn.execute("UPDATE tokens SET status = 'Completed' WHERE status = 'Serving'")
        conn.execute("UPDATE counters SET current_token_id = NULL WHERE id = ?", (c1["id"],))

        # Only ADM-003 is Waiting in ADM
        called = call_next_token(conn, staff1, c1["id"])
        assert called["token_number"] == "ADM-003"
        assert called["status"] == "Called"
        assert called["counter_id"] == c1["id"]

        # Counter 2 tries to call next — ADM-003 is already claimed, so no waiting tokens remain
        with pytest.raises(AppError, match="No waiting tokens"):
            call_next_token(conn, staff2, c2["id"])

        # Counter 2 also cannot recall a token actively held by Counter 1
        with pytest.raises(AppError, match="already active at"):
            transition_token(conn, staff2, called["id"], "recall", counter_id=c2["id"])

        # Staff 1 starts serving and completes ADM-003
        serving = transition_token(conn, staff1, called["id"], "serve", counter_id=c1["id"])
        assert serving["status"] == "Serving"
        completed = transition_token(conn, staff1, called["id"], "complete", counter_id=c1["id"])
        assert completed["status"] == "Completed"
        assert completed["completed_at"] is not None
    finally:
        conn.close()


def test_skip_recall_and_pause_resume_queue(client, app_instance):
    login_as(client, "akshat.staff@example.com", "Staff@123")
    dash = client.get("/staff/dashboard")
    csrf = extract_csrf(dash.data)

    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        fin_svc = conn.execute("SELECT id FROM services WHERE code = 'FIN'").fetchone()
        fin_tok = conn.execute("SELECT id, token_number FROM tokens WHERE service_id = ? AND status = 'Waiting' LIMIT 1", (fin_svc["id"],)).fetchone()
        fin_counter = conn.execute("SELECT id FROM counters WHERE service_id = ? LIMIT 1", (fin_svc["id"],)).fetchone()
    finally:
        conn.close()

    # Skip waiting token and then recall it to Counter 3
    r_skip = client.post(
        f"/staff/token/{fin_tok['id']}/skip",
        data={"csrf_token": csrf},
        follow_redirects=True,
    )
    assert b"Skipped" in r_skip.data

    r_recall = client.post(
        f"/staff/token/{fin_tok['id']}/recall",
        data={"csrf_token": csrf, "counter_id": fin_counter["id"]},
        follow_redirects=True,
    )
    assert b"Called" in r_recall.data

    # Pause and resume FIN queue
    r_pause = client.post(
        f"/staff/service/{fin_svc['id']}/set-status",
        data={"csrf_token": csrf, "status": "paused"},
        follow_redirects=True,
    )
    assert b"paused" in r_pause.data.lower()

    r_resume = client.post(
        f"/staff/service/{fin_svc['id']}/set-status",
        data={"csrf_token": csrf, "status": "active"},
        follow_redirects=True,
    )
    assert b"resumed" in r_resume.data.lower()


# ---------------------------------------------------------------------------
# 4. Notification Failure Isolation
# ---------------------------------------------------------------------------

def test_notification_failure_does_not_corrupt_queue(app_instance):
    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        visitor = conn.execute("SELECT id FROM users WHERE email = 'akshat.visitor@example.com'").fetchone()
        doc_svc = conn.execute("SELECT id FROM services WHERE code = 'DOC'").fetchone()
        tok = generate_token(conn, visitor["id"], doc_svc["id"], simulate_notification_failure=True)
        assert tok["token_number"] == "DOC-002"
        assert tok["status"] == "Waiting"
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 5. Crowd Level Calculation & Admin Reports
# ---------------------------------------------------------------------------

def test_crowd_level_calculation_thresholds_and_reports(app_instance, client):
    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        admin = conn.execute("SELECT id FROM users WHERE email = 'akarsh.admin@example.com'").fetchone()
        settings = update_crowd_thresholds(conn, admin["id"], low_max=3, moderate_max=8, high_max=15)
        assert compute_crowd_level(2, settings) == "Low"
        assert compute_crowd_level(6, settings) == "Moderate"
        assert compute_crowd_level(12, settings) == "High"
        assert compute_crowd_level(20, settings) == "Critical"

        rec = update_manual_crowd(conn, admin["id"], 18, notes="Test peak crowd")
        assert rec["crowd_level"] == "Critical"

        summary = get_reports_summary(conn)
        assert summary["total_tokens"] >= 6
        assert summary["completed_count"] >= 3
        assert len(summary["crowd_history"]) >= 4
    finally:
        conn.close()

    # Test Admin report page and CSV export
    login_as(client, "akarsh.admin@example.com", "Admin@123")
    rep = client.get("/admin/reports")
    assert rep.status_code == 200
    assert b"Service-Wise Queue Performance" in rep.data

    csv_resp = client.get("/admin/reports/export.csv")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["Content-Type"]
    assert b"Service Code,Service Name" in csv_resp.data


# ---------------------------------------------------------------------------
# 6. Full End-to-End Multi-Role Workflow
# ---------------------------------------------------------------------------

def test_full_end_to_end_workflow_visitor_staff_admin(client, app_instance):
    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        doc_svc = conn.execute("SELECT id FROM services WHERE code = 'DOC'").fetchone()
        doc_counter = conn.execute("SELECT id FROM counters WHERE service_id = ?", (doc_svc["id"],)).fetchone()
    finally:
        conn.close()

    # Step 1: Visitor generates DOC-002 token
    login_as(client, "akshat.visitor@example.com", "Visitor@123")
    v_dash = client.get("/visitor/dashboard")
    v_csrf = extract_csrf(v_dash.data)
    gen_resp = client.post(
        "/visitor/token/generate",
        data={"csrf_token": v_csrf, "service_id": doc_svc["id"]},
        follow_redirects=True,
    )
    assert b"DOC-002" in gen_resp.data
    client.post("/logout", data={"csrf_token": extract_csrf(gen_resp.data)})

    # Step 2: Staff 2 calls DOC-002 at Counter 4 and completes it
    login_as(client, "nyx.staff@example.com", "Staff@123")
    s_dash = client.get("/staff/dashboard")
    s_csrf = extract_csrf(s_dash.data)
    call_resp = client.post(
        f"/staff/counter/{doc_counter['id']}/call-next",
        data={"csrf_token": s_csrf},
        follow_redirects=True,
    )
    assert b"DOC-002" in call_resp.data

    conn = get_connection(app_instance.config["DATABASE_PATH"])
    try:
        doc_tok = conn.execute("SELECT id FROM tokens WHERE token_number = 'DOC-002'").fetchone()
    finally:
        conn.close()

    comp_resp = client.post(
        f"/staff/token/{doc_tok['id']}/complete",
        data={"csrf_token": extract_csrf(call_resp.data), "counter_id": doc_counter["id"]},
        follow_redirects=True,
    )
    assert b"Completed" in comp_resp.data
    client.post("/logout", data={"csrf_token": extract_csrf(comp_resp.data)})

    # Step 3: Visitor logs back in and sees DOC-002 Completed in history
    login_as(client, "akshat.visitor@example.com", "Visitor@123")
    v_after = client.get("/visitor/dashboard")
    assert b"DOC-002" in v_after.data
    assert b"Completed" in v_after.data
    client.post("/logout", data={"csrf_token": extract_csrf(v_after.data)})

    # Step 4: Admin logs in and sees updated Completed count & audit logs
    login_as(client, "akarsh.admin@example.com", "Admin@123")
    a_dash = client.get("/admin/dashboard")
    assert a_dash.status_code == 200
    assert b"DOC-002" in a_dash.data
