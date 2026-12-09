# Web Application Security Lab

Flask + SQLite security lab built to test common OWASP Top 10 vulnerabilities in a local sandbox, compare vulnerable vs. fixed code side by side, and verify the fixes with automated tests.

## Folder Layout

- `lab_portal.py` - Main portal (`http://127.0.0.1:5000`) hosting the Security Dashboard, report viewer, `/vulnerable/`, and `/secure/`.
- `lab_runner.py` - Runs the 7 OWASP checks inside temporary SQLite sandboxes and calculates the risk score (0-100).
- `vulnerable_app/` - Intentionally vulnerable Expense Portal (SQLi, XSS, IDOR, cookie tampering, path traversal, weak MD5 passwords, no CSRF/rate-limit/headers).
- `secure_app/` - Fixed version with parameterized queries, Jinja2 auto-escaping, CSP, server-side RBAC, salted password hashing, CSRF tokens, rate limiting, audit logs, and an Admin approve/reject queue.
- `tests/` - Pytest suites (`test_vulnerable_app.py`, `test_secure_app.py`, `test_portal.py`).
- `docs/` - Written deliverables for the module:
  - [docs/01_OWASP_Analysis.md](docs/01_OWASP_Analysis.md)
  - [docs/02_Vulnerability_Report.md](docs/02_Vulnerability_Report.md)
  - [docs/03_Remediation_Recommendations.md](docs/03_Remediation_Recommendations.md)
  - [docs/04_Demo_Walkthrough.md](docs/04_Demo_Walkthrough.md)

## Setup & Run

```powershell
uv sync
.venv\Scripts\python.exe -m pytest -v
.venv\Scripts\python.exe lab_portal.py
```

Open `http://127.0.0.1:5000` in a browser to use the Security Dashboard, test both apps, and view or download the reports.

### Demo Accounts

- **Hardened App (`/secure/`)**: `alice` / `AliceSecure#2026`, `bob` / `BobSecure#2026`, `admin` / `Admin@2026!` (or register any new user at `/secure/register`)
- **Vulnerable Sandbox (`/vulnerable/`)**: `alice` / `password123`, `bob` / `qwerty`, `admin` / `Admin@2026!`
