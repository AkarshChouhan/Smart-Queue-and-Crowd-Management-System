# Smart Queue and Crowd Management System (SQCMS)

**Institution:** Medi-Caps University, Indore  
**Team Members:**
1. Akarsh Chouhan
2. Akshat Lodhi

---

## 1. Project Introduction
The **Smart Queue and Crowd Management System (SQCMS)** is a full-stack web application built with Python, Flask, SQLite, HTML5, CSS3, JavaScript, and Bootstrap 5. It replaces manual, crowded physical waiting lines with organized digital token generation, live queue position tracking, multi-counter operator management, configurable crowd monitoring, in-app notifications, and administrative reporting.

---

## 2. Objectives
- Eliminate physical crowding and line-jumping through digital tokens.
- Provide visitors with transparent queue positions, current serving tokens, and approximate waiting time estimates.
- Equip counter staff with conflict-free token calling (`Call Next`), service completion, skipping, recalling, and queue pause/resume controls.
- Monitor crowd levels (`Low`, `Moderate`, `High`, `Critical`) using queue metrics and authorized manual headcounts.
- Deliver administrative control over services, counters, staff assignments, users, thresholds, audit logs, and downloadable CSV reports.

---

## 3. Key Features
- **Role-Based Authentication:** Separate dashboards and strict server-side authorization for **Visitor**, **Staff**, and **Administrator** roles using `werkzeug.security` password hashing, Flask sessions, and CSRF protection.
- **Visitor Dashboard:** Browse active/paused/closed services, generate unique digital tokens (e.g., `ADM-003`), automatic duplicate active token prevention, live position & approximate wait time display, token cancellation, history table, and automatic 5-second polling.
- **Staff / Operator Console:** Assigned counter view, atomic `Call Next Token` (prevents two counters from calling the same token simultaneously), `Start Serving`, `Mark Completed`, `Skip`, `Recall`, `Cancel`, queue `Pause/Resume`, and manual crowd count entry.
- **Administrator Dashboard:** KPI summary cards, CRUD management for services & counters, staff-to-counter assignments, user management, configurable crowd thresholds, CSV report export, and full audit/queue event logs.
- **Crowd Monitoring:** Calculates crowd status (`Low`, `Moderate`, `High`, `Critical`) from active queue volume and authorized manual counts with threshold alert banners and timestamped history. Clearly indicates when hardware sensors are not connected.
- **Public Live Display Board:** Dedicated `/display` route showing currently called/serving tokens and queue summaries for lobby screens.
- **Resilient Notifications:** In-app alerts for approaching turns and queue status changes, isolated with SQLite savepoints so notification errors never disrupt queue operations.

---

## 4. Technologies Used
- **Backend:** Python 3, Flask 3
- **Database:** SQLite 3 (with WAL mode & `BEGIN IMMEDIATE` atomic transactions)
- **Frontend:** HTML5, CSS3, JavaScript (Fetch API polling), Bootstrap 5 (CDN with built-in offline CSS fallbacks)
- **Security:** `werkzeug.security` password hashing, Flask session cookies (`HttpOnly`, `SameSite=Lax`), CSRF tokens, parameterized SQL queries
- **Testing:** `pytest`

---

## 5. System Requirements
- Windows 10 or Windows 11 (also runs on Linux/macOS)
- Python 3.10+ (tested on Python 3.15) or `uv`
- Modern web browser (Chrome, Edge, Firefox)
- No Docker, paid APIs, or external database server required

---

## 6. Installation & Running on Windows

### Option A: One-Click Launcher (`run.bat`)
1. Open the project folder `SMART_QUEUE_AND_CROWD_MANAGEMENT_SYSTEM`.
2. Double-click **`run.bat`**.
3. The script automatically sets up `.venv` (if needed), starts the server at `http://127.0.0.1:5000`, and opens the login page in your browser.

### Option B: Manual Command Prompt / PowerShell Setup
1. Open PowerShell in the project directory:
   ```powershell
   cd d:\SMART_QUEUE_AND_CROWD_MANAGEMENT_SYSTEM
   ```
2. Create and activate a virtual environment (if not already present):
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```
   *(If using `uv`: `uv venv .venv` and `uv pip install --python .venv\Scripts\python.exe -r requirements.txt`)*
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```
4. Start the application:
   ```powershell
   python app.py
   ```
5. Open your browser and visit: **`http://127.0.0.1:5000/login`**

---

## 7. Demo Login Credentials (Pre-Seeded Automatically)
The SQLite database (`instance/sqcms.db`) is automatically created and seeded on first run. These local demonstration credentials are also displayed directly on the login page:

| Role | Name | Email | Password |
| :--- | :--- | :--- | :--- |
| **Admin** | AKARSH CHOUHAN | `akarsh.admin@example.com` | `Admin@123` |
| **Staff 1** | AKSHAT LODHI | `akshat.staff@example.com` | `Staff@123` |
| **Staff 2** | NYX | `nyx.staff@example.com` | `Staff@123` |
| **Visitor 1** | AKSHAT CARPENTER | `akshat.visitor@example.com` | `Visitor@123` |
| **Visitor 2** | YASH | `yash.visitor@example.com` | `Visitor@123` |

### Resetting Demo Data
To wipe and re-seed fresh demo data at any time:
```powershell
.\.venv\Scripts\python.exe seed_demo.py --reset
```

---

## 8. How to Use Each Dashboard
- **Visitor (`/visitor/dashboard`):** View available services, click **Generate Token**, monitor your position (`#1`, `#2`, etc.) and approximate wait time, check notifications, or cancel a waiting token.
- **Staff (`/staff/dashboard`):** View assigned counters, click **Call Next Token**, click **Start Serving** and **Mark Completed** (or **Skip** / **Recall** / **Cancel**), **Pause/Resume** a service queue, and enter manual crowd headcounts.
- **Administrator (`/admin/dashboard`):** Monitor system-wide KPIs, manage services (`/admin/services`), counters & staff assignments (`/admin/counters`), users (`/admin/users`), crowd thresholds (`/admin/crowd`), export CSV reports (`/admin/reports`), and review audit logs (`/admin/logs`).
- **Public Lobby Screen (`/display`):** Open on any screen to view Now Serving tokens without logging in.

---

## 9. Database Schema Overview (`instance/sqcms.db`)
- `users` — Registered visitors, staff operators, and administrators (hashed passwords)
- `services` — Service queues (`ADM`, `FIN`, `DOC`, `LIB`), average service times, statuses, and duplicate rules
- `counters` — Physical/virtual service counters linked to services and assigned staff
- `tokens` — Digital tokens with timestamps (`created_at`, `called_at`, `serving_started_at`, `completed_at`)
- `queue_events` — Timestamped audit trail of every queue/token operation
- `crowd_settings` — Configurable `Low`, `Moderate`, `High`, and `Critical` thresholds
- `crowd_records` — Timestamped crowd snapshots from queue counts and manual entries
- `notifications` — In-app alerts for visitors
- `admin_logs` — Administrative audit trail

---

## 10. Running Automated Tests
Run the full `pytest` test suite:
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

---

## 11. Limitations & Future Scope
- **Crowd Sensors:** Physical IoT occupancy sensors or CCTV people-counting cameras are not attached; crowd monitoring operates reliably via queue data and authorized manual entry.
- **Future Enhancements:** SMS/Email/WhatsApp gateway integration for off-app alerts, WebSocket push updates alongside HTTP polling, QR-code token check-in kiosks, and PostgreSQL/MySQL deployment support for multi-campus scale.
