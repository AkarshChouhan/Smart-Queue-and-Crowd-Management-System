"""Flask web application for Smart Queue and Crowd Management System (SQCMS)."""

import csv
from functools import wraps
import io
import secrets
from typing import Callable

from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from config import Config
from database import get_connection, init_db
from seed_demo import DEMO_CREDENTIALS, seed_database
from services_logic import (
    AppError,
    authenticate_user,
    call_next_token,
    cancel_visitor_token,
    clean_text,
    create_counter,
    create_service,
    create_user_by_admin,
    enrich_token_row,
    generate_token,
    get_current_crowd_overview,
    get_reports_summary,
    get_service_queue_snapshot,
    parse_int,
    register_visitor,
    set_service_queue_state,
    transition_token,
    update_counter,
    update_crowd_thresholds,
    update_manual_crowd,
    update_service,
    update_user_by_admin,
)


ROLE_DASHBOARDS = {
    "visitor": "visitor_dashboard",
    "staff": "staff_dashboard",
    "admin": "admin_dashboard",
}


def create_app(test_config: dict | object | None = None) -> Flask:
    """Create and configure the Flask SQCMS application."""
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config is not None:
        if isinstance(test_config, dict):
            app.config.update(test_config)
        else:
            app.config.from_object(test_config)

    db_path = app.config["DATABASE_PATH"]
    init_db(db_path)
    if app.config.get("AUTO_SEED", True):
        seed_database(db_path=db_path, reset=False)

    # ------------------------------------------------------------------
    # Database connection lifecycle
    # ------------------------------------------------------------------
    def get_db():
        if "db" not in g:
            g.db = get_connection(app.config["DATABASE_PATH"])
        return g.db

    @app.teardown_appcontext
    def close_db(exception=None):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    # ------------------------------------------------------------------
    # Security, CSRF, and Session Helpers
    # ------------------------------------------------------------------
    def get_csrf_token() -> str:
        if "_csrf_token" not in session:
            session["_csrf_token"] = secrets.token_urlsafe(32)
        return session["_csrf_token"]

    def get_current_user():
        if hasattr(g, "current_user"):
            return g.current_user
        user_id = session.get("user_id")
        if not user_id:
            g.current_user = None
            return None
        row = get_db().execute(
            "SELECT id, full_name, email, role, is_active, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not row or not row["is_active"]:
            session.clear()
            g.current_user = None
            return None
        g.current_user = dict(row)
        return g.current_user

    @app.before_request
    def csrf_protect():
        if not app.config.get("CSRF_ENABLED", True):
            return
        if request.method in ("POST", "PUT", "PATCH", "DELETE"):
            expected = session.get("_csrf_token")
            submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not expected or not submitted or not secrets.compare_digest(str(expected), str(submitted)):
                if request.path.startswith("/api/"):
                    return jsonify({"error": "Invalid or missing CSRF token."}), 400
                flash("Your session form token expired. Please submit the form again.", "warning")
                return redirect(request.referrer or url_for("login"))

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        return response

    @app.context_processor
    def inject_globals():
        user = get_current_user()
        unread_count = 0
        if user:
            unread_count = get_db().execute(
                "SELECT COUNT(*) AS c FROM notifications WHERE user_id = ? AND is_read = 0",
                (user["id"],),
            ).fetchone()["c"]
        return {
            "csrf_token": get_csrf_token,
            "current_user": user,
            "unread_notifications_count": unread_count,
            "app_meta": {
                "project_name": app.config["PROJECT_NAME"],
                "short_name": app.config["PROJECT_SHORT_NAME"],
                "institution": app.config["INSTITUTION_NAME"],
                "team_members": app.config["TEAM_MEMBERS"],
                "poll_interval_ms": app.config["POLL_INTERVAL_MS"],
            },
        }

    def login_required(view: Callable) -> Callable:
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not get_current_user():
                flash("Please sign in to access that page.", "warning")
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def role_required(*roles: str) -> Callable:
        def decorator(view: Callable) -> Callable:
            @wraps(view)
            def wrapped(*args, **kwargs):
                user = get_current_user()
                if not user:
                    if request.path.startswith("/api/"):
                        return jsonify({"error": "Authentication required."}), 401
                    flash("Please sign in to continue.", "warning")
                    return redirect(url_for("login"))
                if user["role"] not in roles:
                    if request.path.startswith("/api/"):
                        return jsonify({"error": "Forbidden: insufficient role permissions."}), 403
                    flash("Access denied: you do not have permission to view that section.", "danger")
                    return redirect(url_for(ROLE_DASHBOARDS[user["role"]])), 403
                return view(*args, **kwargs)

            return wrapped

        return decorator

    # ------------------------------------------------------------------
    # Error Handlers
    # ------------------------------------------------------------------
    @app.errorhandler(404)
    def not_found(error):
        return render_template("error.html", code=404, title="Page Not Found", message="The requested page could not be found."), 404

    @app.errorhandler(403)
    def forbidden(error):
        return render_template("error.html", code=403, title="Access Denied", message="You are not authorized to access this resource."), 403

    @app.errorhandler(500)
    def server_error(error):
        return render_template("error.html", code=500, title="Server Error", message="An unexpected error occurred. Please try again."), 500

    # ------------------------------------------------------------------
    # Public & Authentication Routes
    # ------------------------------------------------------------------
    @app.route("/")
    def index():
        user = get_current_user()
        if user:
            return redirect(url_for(ROLE_DASHBOARDS[user["role"]]))
        conn = get_db()
        services = conn.execute("SELECT * FROM services WHERE status != 'inactive' ORDER BY id ASC").fetchall()
        snapshots = [get_service_queue_snapshot(conn, s["id"]) for s in services]
        crowd = get_current_crowd_overview(conn)
        return render_template("index.html", snapshots=snapshots, crowd=crowd)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        user = get_current_user()
        if user:
            return redirect(url_for(ROLE_DASHBOARDS[user["role"]]))

        demo_display = [
            cred for cred in DEMO_CREDENTIALS if cred["email"] in ("visitor@medicaps.edu", "staff@medicaps.edu", "admin@medicaps.edu")
        ]

        if request.method == "POST":
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            try:
                authed = authenticate_user(get_db(), email, password)
                session.clear()
                session["user_id"] = authed["id"]
                session["user_role"] = authed["role"]
                session["user_name"] = authed["full_name"]
                session["_csrf_token"] = secrets.token_urlsafe(32)
                session.permanent = True
                flash(f"Welcome back, {authed['full_name']}!", "success")
                return redirect(url_for(ROLE_DASHBOARDS[authed["role"]]))
            except AppError as exc:
                flash(exc.message, exc.category)

        return render_template("login.html", demo_accounts=demo_display)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        user = get_current_user()
        if user:
            return redirect(url_for(ROLE_DASHBOARDS[user["role"]]))

        if request.method == "POST":
            full_name = request.form.get("full_name", "")
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")
            if password != confirm_password:
                flash("Passwords do not match.", "warning")
                return render_template("register.html", full_name=full_name, email=email)
            try:
                created = register_visitor(get_db(), full_name, email, password)
                session.clear()
                session["user_id"] = created["id"]
                session["user_role"] = created["role"]
                session["user_name"] = created["full_name"]
                session["_csrf_token"] = secrets.token_urlsafe(32)
                session.permanent = True
                flash("Registration successful! Your Visitor account is ready.", "success")
                return redirect(url_for("visitor_dashboard"))
            except AppError as exc:
                flash(exc.message, exc.category)
                return render_template("register.html", full_name=full_name, email=email)

        return render_template("register.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        flash("You have been logged out safely.", "info")
        return redirect(url_for("login"))

    @app.route("/display")
    def public_display():
        conn = get_db()
        services = conn.execute("SELECT * FROM services WHERE status != 'inactive' ORDER BY id ASC").fetchall()
        snapshots = [get_service_queue_snapshot(conn, s["id"]) for s in services]
        crowd = get_current_crowd_overview(conn)
        active_calls = conn.execute(
            """
            SELECT t.token_number, t.status, s.name AS service_name, c.name AS counter_name
            FROM tokens t
            JOIN services s ON s.id = t.service_id
            LEFT JOIN counters c ON c.id = t.counter_id
            WHERE t.status IN ('Called', 'Serving')
            ORDER BY t.updated_at DESC
            """
        ).fetchall()
        return render_template("display.html", snapshots=snapshots, crowd=crowd, active_calls=[dict(r) for r in active_calls])

    @app.route("/api/display/status")
    def api_display_status():
        conn = get_db()
        services = conn.execute("SELECT * FROM services WHERE status != 'inactive' ORDER BY id ASC").fetchall()
        snapshots = [get_service_queue_snapshot(conn, s["id"]) for s in services]
        crowd = get_current_crowd_overview(conn)
        active_calls = conn.execute(
            """
            SELECT t.token_number, t.status, s.name AS service_name, c.name AS counter_name
            FROM tokens t
            JOIN services s ON s.id = t.service_id
            LEFT JOIN counters c ON c.id = t.counter_id
            WHERE t.status IN ('Called', 'Serving')
            ORDER BY t.updated_at DESC
            """
        ).fetchall()
        return jsonify({"snapshots": snapshots, "crowd": crowd, "active_calls": [dict(r) for r in active_calls]})

    @app.route("/guide")
    def user_guide():
        return render_template("guide.html")

    # ------------------------------------------------------------------
    # Visitor Dashboard & Queue Actions
    # ------------------------------------------------------------------
    def _build_visitor_context(conn, user_id: int) -> dict:
        services = conn.execute("SELECT * FROM services WHERE status != 'inactive' ORDER BY id ASC").fetchall()
        service_cards = [get_service_queue_snapshot(conn, s["id"]) for s in services]

        raw_tokens = conn.execute(
            """
            SELECT t.*, s.name AS service_name, s.code AS service_code, s.status AS service_status,
                   s.avg_service_minutes, c.name AS counter_name
            FROM tokens t
            JOIN services s ON s.id = t.service_id
            LEFT JOIN counters c ON c.id = t.counter_id
            WHERE t.user_id = ?
            ORDER BY t.id DESC
            """,
            (user_id,),
        ).fetchall()
        all_tokens = [enrich_token_row(conn, row) for row in raw_tokens]
        active_tokens = [t for t in all_tokens if t["status"] in ("Waiting", "Called", "Serving")]
        history_tokens = [t for t in all_tokens if t["status"] not in ("Waiting", "Called", "Serving")]
        active_service_ids = {t["service_id"] for t in active_tokens}

        notifications = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 12",
                (user_id,),
            ).fetchall()
        ]
        crowd = get_current_crowd_overview(conn)
        return {
            "service_cards": service_cards,
            "active_tokens": active_tokens,
            "history_tokens": history_tokens,
            "active_service_ids": active_service_ids,
            "notifications": notifications,
            "crowd": crowd,
        }

    @app.route("/visitor/dashboard")
    @role_required("visitor")
    def visitor_dashboard():
        ctx = _build_visitor_context(get_db(), get_current_user()["id"])
        return render_template("visitor_dashboard.html", **ctx)

    @app.route("/visitor/token/generate", methods=["POST"])
    @role_required("visitor")
    def visitor_generate_token():
        user = get_current_user()
        try:
            service_id = parse_int(request.form.get("service_id"), "Service", 1, 100000)
            token = generate_token(get_db(), user["id"], service_id)
            flash(
                f"Token {token['token_number']} generated! Position #{token['queue_position']} in {token['service_name']}.",
                "success",
            )
        except AppError as exc:
            flash(exc.message, exc.category)
        return redirect(url_for("visitor_dashboard"))

    @app.route("/visitor/token/<int:token_id>/cancel", methods=["POST"])
    @role_required("visitor")
    def visitor_cancel_token(token_id: int):
        user = get_current_user()
        try:
            tok_num = cancel_visitor_token(get_db(), user["id"], token_id)
            flash(f"Token {tok_num} has been cancelled.", "info")
        except AppError as exc:
            flash(exc.message, exc.category)
        return redirect(url_for("visitor_dashboard"))

    @app.route("/visitor/notifications/read", methods=["POST"])
    @role_required("visitor")
    def visitor_mark_notifications_read():
        user = get_current_user()
        conn = get_db()
        conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (user["id"],))
        flash("Notifications marked as read.", "info")
        return redirect(url_for("visitor_dashboard"))

    @app.route("/api/visitor/status")
    @role_required("visitor")
    def api_visitor_status():
        ctx = _build_visitor_context(get_db(), get_current_user()["id"])
        ctx["active_service_ids"] = list(ctx["active_service_ids"])
        return jsonify(ctx)

    # ------------------------------------------------------------------
    # Staff / Operator Dashboard & Counter Actions
    # ------------------------------------------------------------------
    def _build_staff_context(conn, user_id: int) -> dict:
        counters = conn.execute(
            """
            SELECT c.*, s.name AS service_name, s.code AS service_code, s.status AS service_status,
                   s.avg_service_minutes
            FROM counters c
            JOIN services s ON s.id = c.service_id
            WHERE c.staff_id = ?
            ORDER BY c.id ASC
            """,
            (user_id,),
        ).fetchall()

        counter_list = []
        assigned_service_ids = set()
        for c in counters:
            cd = dict(c)
            assigned_service_ids.add(cd["service_id"])
            cd["current_token"] = None
            if cd["current_token_id"]:
                tok = conn.execute(
                    """
                    SELECT t.*, u.full_name AS visitor_name
                    FROM tokens t
                    JOIN users u ON u.id = t.user_id
                    WHERE t.id = ?
                    """,
                    (cd["current_token_id"],),
                ).fetchone()
                if tok:
                    cd["current_token"] = dict(tok)
            cd["waiting_count"] = conn.execute(
                "SELECT COUNT(*) AS c FROM tokens WHERE service_id = ? AND status = 'Waiting'",
                (cd["service_id"],),
            ).fetchone()["c"]
            counter_list.append(cd)

        assigned_services = []
        waiting_tokens = []
        recent_tokens = []
        if assigned_service_ids:
            placeholders = ",".join("?" for _ in assigned_service_ids)
            sid_tuple = tuple(assigned_service_ids)
            svc_rows = conn.execute(
                f"SELECT * FROM services WHERE id IN ({placeholders}) ORDER BY id ASC",
                sid_tuple,
            ).fetchall()
            assigned_services = [get_service_queue_snapshot(conn, s["id"]) for s in svc_rows]

            waiting_tokens = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT t.*, s.name AS service_name, s.code AS service_code, u.full_name AS visitor_name
                    FROM tokens t
                    JOIN services s ON s.id = t.service_id
                    JOIN users u ON u.id = t.user_id
                    WHERE t.service_id IN ({placeholders}) AND t.status = 'Waiting'
                    ORDER BY t.id ASC
                    """,
                    sid_tuple,
                ).fetchall()
            ]
            recent_tokens = [
                dict(r)
                for r in conn.execute(
                    f"""
                    SELECT t.*, s.name AS service_name, c.name AS counter_name, u.full_name AS visitor_name
                    FROM tokens t
                    JOIN services s ON s.id = t.service_id
                    JOIN users u ON u.id = t.user_id
                    LEFT JOIN counters c ON c.id = t.counter_id
                    WHERE t.service_id IN ({placeholders}) AND t.status IN ('Skipped', 'Completed', 'Cancelled')
                    ORDER BY t.updated_at DESC, t.id DESC LIMIT 15
                    """,
                    sid_tuple,
                ).fetchall()
            ]

        crowd = get_current_crowd_overview(conn)
        return {
            "counters": counter_list,
            "assigned_services": assigned_services,
            "waiting_tokens": waiting_tokens,
            "recent_tokens": recent_tokens,
            "crowd": crowd,
        }

    @app.route("/staff/dashboard")
    @role_required("staff")
    def staff_dashboard():
        ctx = _build_staff_context(get_db(), get_current_user()["id"])
        return render_template("staff_dashboard.html", **ctx)

    @app.route("/staff/counter/<int:counter_id>/call-next", methods=["POST"])
    @role_required("staff")
    def staff_call_next(counter_id: int):
        user = get_current_user()
        try:
            tok = call_next_token(get_db(), user, counter_id)
            flash(f"Called token {tok['token_number']}!", "success")
        except AppError as exc:
            flash(exc.message, exc.category)
        return redirect(url_for("staff_dashboard"))

    @app.route("/staff/token/<int:token_id>/<action>", methods=["POST"])
    @role_required("staff")
    def staff_token_action(token_id: int, action: str):
        user = get_current_user()
        counter_id_raw = request.form.get("counter_id")
        counter_id = int(counter_id_raw) if counter_id_raw and counter_id_raw.isdigit() else None
        try:
            tok = transition_token(get_db(), user, token_id, action, counter_id=counter_id)
            flash(f"Token {tok['token_number']} updated to {tok['status']}.", "success")
        except AppError as exc:
            flash(exc.message, exc.category)
        return redirect(url_for("staff_dashboard"))

    @app.route("/staff/service/<int:service_id>/set-status", methods=["POST"])
    @role_required("staff")
    def staff_set_service_status(service_id: int):
        user = get_current_user()
        new_status = clean_text(request.form.get("status"), 20)
        try:
            set_service_queue_state(get_db(), user, service_id, new_status)
            label = "resumed (Active)" if new_status == "active" else new_status
            flash(f"Service queue status updated to {label}.", "info")
        except AppError as exc:
            flash(exc.message, exc.category)
        return redirect(url_for("staff_dashboard"))

    @app.route("/staff/crowd/update", methods=["POST"])
    @role_required("staff")
    def staff_update_crowd():
        user = get_current_user()
        manual_count = request.form.get("manual_count")
        service_id_raw = request.form.get("service_id")
        service_id = int(service_id_raw) if service_id_raw and service_id_raw.isdigit() else None
        notes = request.form.get("notes", "")
        try:
            rec = update_manual_crowd(get_db(), user["id"], manual_count, service_id=service_id, notes=notes)
            flash(f"Manual crowd count recorded: {rec['effective_count']} ({rec['crowd_level']}).", "success")
        except AppError as exc:
            flash(exc.message, exc.category)
        return redirect(url_for("staff_dashboard"))

    @app.route("/api/staff/status")
    @role_required("staff")
    def api_staff_status():
        ctx = _build_staff_context(get_db(), get_current_user()["id"])
        return jsonify(ctx)

    # ------------------------------------------------------------------
    # Administrator Dashboard, Management & Reporting
    # ------------------------------------------------------------------
    @app.route("/admin/dashboard")
    @role_required("admin")
    def admin_dashboard():
        conn = get_db()
        stats = {
            "total_users": conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"],
            "active_queues": conn.execute("SELECT COUNT(*) AS c FROM services WHERE status = 'active'").fetchone()["c"],
            "total_services": conn.execute("SELECT COUNT(*) AS c FROM services").fetchone()["c"],
            "waiting_tokens": conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status = 'Waiting'").fetchone()["c"],
            "completed_tokens": conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status = 'Completed'").fetchone()["c"],
            "open_counters": conn.execute("SELECT COUNT(*) AS c FROM counters WHERE status = 'open'").fetchone()["c"],
            "total_counters": conn.execute("SELECT COUNT(*) AS c FROM counters").fetchone()["c"],
        }
        services = conn.execute("SELECT * FROM services ORDER BY id ASC").fetchall()
        service_snapshots = [get_service_queue_snapshot(conn, s["id"]) for s in services]
        crowd = get_current_crowd_overview(conn)
        recent_logs = [
            dict(r)
            for r in conn.execute(
                """
                SELECT al.*, u.full_name AS admin_name
                FROM admin_logs al
                JOIN users u ON u.id = al.admin_id
                ORDER BY al.id DESC LIMIT 8
                """
            ).fetchall()
        ]
        recent_events = [
            dict(r)
            for r in conn.execute(
                """
                SELECT qe.*, s.name AS service_name, t.token_number
                FROM queue_events qe
                JOIN services s ON s.id = qe.service_id
                LEFT JOIN tokens t ON t.id = qe.token_id
                ORDER BY qe.id DESC LIMIT 8
                """
            ).fetchall()
        ]
        return render_template(
            "admin_dashboard.html",
            stats=stats,
            service_snapshots=service_snapshots,
            crowd=crowd,
            recent_logs=recent_logs,
            recent_events=recent_events,
        )

    @app.route("/admin/services", methods=["GET", "POST"])
    @role_required("admin")
    def admin_services():
        conn = get_db()
        admin = get_current_user()
        if request.method == "POST":
            action = request.form.get("action")
            try:
                if action == "create":
                    create_service(
                        conn,
                        admin["id"],
                        request.form.get("name", ""),
                        request.form.get("code", ""),
                        request.form.get("description", ""),
                        request.form.get("avg_service_minutes", 5),
                        request.form.get("status", "active"),
                        request.form.get("allow_duplicate_tokens") == "on",
                        request.form.get("max_queue_size", 200),
                    )
                    flash("New service created successfully.", "success")
                elif action == "update":
                    svc_id = parse_int(request.form.get("service_id"), "Service ID", 1, 100000)
                    update_service(
                        conn,
                        admin["id"],
                        svc_id,
                        request.form.get("name", ""),
                        request.form.get("description", ""),
                        request.form.get("avg_service_minutes", 5),
                        request.form.get("status", "active"),
                        request.form.get("allow_duplicate_tokens") == "on",
                        request.form.get("max_queue_size", 200),
                    )
                    flash("Service updated successfully.", "success")
                elif action == "quick_status":
                    svc_id = parse_int(request.form.get("service_id"), "Service ID", 1, 100000)
                    new_status = clean_text(request.form.get("status"), 20)
                    set_service_queue_state(conn, admin, svc_id, new_status)
                    flash(f"Queue status updated to {new_status}.", "info")
            except AppError as exc:
                flash(exc.message, exc.category)
            return redirect(url_for("admin_services"))

        services = [get_service_queue_snapshot(conn, s["id"]) for s in conn.execute("SELECT * FROM services ORDER BY id ASC").fetchall()]
        return render_template("admin_services.html", services=services)

    @app.route("/admin/counters", methods=["GET", "POST"])
    @role_required("admin")
    def admin_counters():
        conn = get_db()
        admin = get_current_user()
        if request.method == "POST":
            action = request.form.get("action")
            try:
                svc_id = parse_int(request.form.get("service_id"), "Service", 1, 100000)
                staff_raw = request.form.get("staff_id", "").strip()
                staff_id = int(staff_raw) if staff_raw.isdigit() else None
                if action == "create":
                    create_counter(
                        conn,
                        admin["id"],
                        request.form.get("name", ""),
                        svc_id,
                        staff_id,
                        request.form.get("status", "open"),
                    )
                    flash("Counter created successfully.", "success")
                elif action == "update":
                    counter_id = parse_int(request.form.get("counter_id"), "Counter", 1, 100000)
                    update_counter(
                        conn,
                        admin["id"],
                        counter_id,
                        request.form.get("name", ""),
                        svc_id,
                        staff_id,
                        request.form.get("status", "open"),
                    )
                    flash("Counter updated successfully.", "success")
            except AppError as exc:
                flash(exc.message, exc.category)
            return redirect(url_for("admin_counters"))

        counters = [
            dict(r)
            for r in conn.execute(
                """
                SELECT c.*, s.name AS service_name, s.code AS service_code,
                       u.full_name AS staff_name, t.token_number AS current_token_number
                FROM counters c
                JOIN services s ON s.id = c.service_id
                LEFT JOIN users u ON u.id = c.staff_id
                LEFT JOIN tokens t ON t.id = c.current_token_id
                ORDER BY c.id ASC
                """
            ).fetchall()
        ]
        services = [dict(r) for r in conn.execute("SELECT * FROM services ORDER BY name ASC").fetchall()]
        staff_users = [dict(r) for r in conn.execute("SELECT id, full_name, email FROM users WHERE role = 'staff' AND is_active = 1 ORDER BY full_name ASC").fetchall()]
        return render_template("admin_counters.html", counters=counters, services=services, staff_users=staff_users)

    @app.route("/admin/users", methods=["GET", "POST"])
    @role_required("admin")
    def admin_users():
        conn = get_db()
        admin = get_current_user()
        if request.method == "POST":
            action = request.form.get("action")
            try:
                if action == "create":
                    create_user_by_admin(
                        conn,
                        admin["id"],
                        request.form.get("full_name", ""),
                        request.form.get("email", ""),
                        request.form.get("password", ""),
                        request.form.get("role", "visitor"),
                    )
                    flash("User account created successfully.", "success")
                elif action == "update":
                    target_id = parse_int(request.form.get("user_id"), "User ID", 1, 100000)
                    role = clean_text(request.form.get("role"), 20)
                    is_active = request.form.get("is_active") == "1"
                    update_user_by_admin(conn, admin["id"], target_id, role, is_active)
                    flash("User account updated.", "success")
            except AppError as exc:
                flash(exc.message, exc.category)
            return redirect(url_for("admin_users"))

        users = [
            dict(r)
            for r in conn.execute(
                """
                SELECT u.id, u.full_name, u.email, u.role, u.is_active, u.created_at,
                       (SELECT COUNT(*) FROM tokens t WHERE t.user_id = u.id) AS token_count
                FROM users u
                ORDER BY u.id ASC
                """
            ).fetchall()
        ]
        return render_template("admin_users.html", users=users)

    @app.route("/admin/crowd", methods=["GET", "POST"])
    @role_required("admin")
    def admin_crowd():
        conn = get_db()
        admin = get_current_user()
        if request.method == "POST":
            action = request.form.get("action")
            try:
                if action == "thresholds":
                    update_crowd_thresholds(
                        conn,
                        admin["id"],
                        request.form.get("low_max"),
                        request.form.get("moderate_max"),
                        request.form.get("high_max"),
                    )
                    flash("Crowd thresholds updated successfully.", "success")
                elif action == "manual":
                    svc_raw = request.form.get("service_id", "").strip()
                    svc_id = int(svc_raw) if svc_raw.isdigit() else None
                    rec = update_manual_crowd(
                        conn,
                        admin["id"],
                        request.form.get("manual_count"),
                        service_id=svc_id,
                        notes=request.form.get("notes", ""),
                    )
                    flash(f"Manual crowd count logged: {rec['effective_count']} ({rec['crowd_level']}).", "success")
            except AppError as exc:
                flash(exc.message, exc.category)
            return redirect(url_for("admin_crowd"))

        crowd = get_current_crowd_overview(conn)
        history = [
            dict(r)
            for r in conn.execute(
                """
                SELECT cr.*, s.name AS service_name, u.full_name AS recorded_by_name
                FROM crowd_records cr
                LEFT JOIN services s ON s.id = cr.service_id
                LEFT JOIN users u ON u.id = cr.recorded_by
                ORDER BY cr.id DESC LIMIT 30
                """
            ).fetchall()
        ]
        services = [dict(r) for r in conn.execute("SELECT id, name FROM services ORDER BY name ASC").fetchall()]
        return render_template("admin_crowd.html", crowd=crowd, history=history, services=services)

    @app.route("/admin/reports")
    @role_required("admin")
    def admin_reports():
        conn = get_db()
        svc_raw = request.args.get("service_id", "").strip()
        service_id = int(svc_raw) if svc_raw.isdigit() else None
        summary = get_reports_summary(conn, service_id=service_id)
        services = [dict(r) for r in conn.execute("SELECT id, name, code FROM services ORDER BY name ASC").fetchall()]
        return render_template("admin_reports.html", summary=summary, services=services, selected_service_id=service_id)

    @app.route("/admin/reports/export.csv")
    @role_required("admin")
    def admin_reports_csv():
        conn = get_db()
        svc_raw = request.args.get("service_id", "").strip()
        service_id = int(svc_raw) if svc_raw.isdigit() else None
        summary = get_reports_summary(conn, service_id=service_id)

        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Smart Queue and Crowd Management System - Service Report"])
        writer.writerow(["Total Tokens", summary["total_tokens"], "Completed", summary["completed_count"], "Avg Wait (min)", summary["avg_wait_minutes"]])
        writer.writerow([])
        writer.writerow(["Service Code", "Service Name", "Queue Status", "Total Tokens", "Waiting", "Completed", "Skipped", "Cancelled", "Avg Wait (min)"])
        for row in summary["service_breakdown"]:
            writer.writerow([row["code"], row["name"], row["status"], row["total"], row["waiting"], row["completed"], row["skipped"], row["cancelled"], row["avg_wait_min"]])

        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=sqcms_report.csv"},
        )

    @app.route("/admin/logs")
    @role_required("admin")
    def admin_logs():
        conn = get_db()
        admin_logs_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT al.*, u.full_name AS admin_name, u.email AS admin_email
                FROM admin_logs al
                JOIN users u ON u.id = al.admin_id
                ORDER BY al.id DESC LIMIT 50
                """
            ).fetchall()
        ]
        queue_events_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT qe.*, s.name AS service_name, t.token_number, c.name AS counter_name, u.full_name AS actor_name
                FROM queue_events qe
                JOIN services s ON s.id = qe.service_id
                LEFT JOIN tokens t ON t.id = qe.token_id
                LEFT JOIN counters c ON c.id = qe.counter_id
                LEFT JOIN users u ON u.id = qe.actor_user_id
                ORDER BY qe.id DESC LIMIT 50
                """
            ).fetchall()
        ]
        return render_template("admin_logs.html", admin_logs=admin_logs_rows, queue_events=queue_events_rows)

    @app.route("/api/admin/status")
    @role_required("admin")
    def api_admin_status():
        conn = get_db()
        return jsonify(
            {
                "crowd": get_current_crowd_overview(conn),
                "waiting_tokens": conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status = 'Waiting'").fetchone()["c"],
                "completed_tokens": conn.execute("SELECT COUNT(*) AS c FROM tokens WHERE status = 'Completed'").fetchone()["c"],
            }
        )

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
