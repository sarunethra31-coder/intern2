# Lab Demo Walkthrough

This guide walks through setting up the project, running the automated tests, using the Security Dashboard, and verifying the Admin approval workflow.

---

## 1. Setup

From the project folder:
```powershell
uv sync
```

Run the full test suite:
```powershell
.venv\Scripts\python.exe -m pytest -v
```
All **22 tests** pass across:
- `tests/test_portal.py` (3 tests: portal routes, Security Dashboard & all 7 OWASP sandbox checks, risk score calculation)
- `tests/test_secure_app.py` (11 tests: all exploits blocked, multi-user registration/isolation, Admin approve/reject queue, audit logs)
- `tests/test_vulnerable_app.py` (8 tests: reproduces SQLi, XSS, IDOR, cookie escalation, path traversal, weak auth/headers)

---

## 2. Running the Security Dashboard

Start the portal:
```powershell
.venv\Scripts\python.exe lab_portal.py
```
Open `http://127.0.0.1:5000` in your browser.

1. At the top of the **Security Dashboard**, notice the status starts at **0 / 7 tested** and **Incomplete Assessment**.
2. Select **Vulnerable Sandbox (`/vulnerable/`)** as the target and click **Test All**.
   - All 7 checks (`SQL Injection`, `XSS`, `IDOR`, `Privilege Escalation & Path Traversal`, `CSRF`, `Authentication & Cryptographic Failures`, `Security Misconfiguration & Audit Logging`) show **VULNERABLE** in red.
   - The **Overall Security Risk Score** updates to **100 / 100 (Critical)**.
3. Switch the target to **Secured App (`/secure/`)**.
   - All 7 checks show **PROTECTED** in green and the Risk Score drops to **0 / 100 (Low)**.
4. You can also edit any payload (for example `alice' -- ` in SQL Injection or `<script>alert(1)</script>` in XSS) and click **Test** / **Retest** to verify custom inputs inside the isolated sandbox.

---

## 3. Manual Testing in the Browser (Multi-User & Admin Approval)

1. Go to `http://127.0.0.1:5000/secure/register` and create a new employee account (10+ char password with upper, lower, digit, and symbol).
2. Log in with your username or email and submit a new expense on `/secure/dashboard`. Its status starts as `pending`.
3. Click **Admin Login** in the top navigation bar (or open `http://127.0.0.1:5000/secure/login?admin_hint=1`) and sign in with `admin` / `Admin@2026!`.
4. Scroll to **Admin Expense Approval Queue (Pending)** and click **Approve** or **Reject**.
5. Log back into your employee account to confirm the expense status updated, and verify that employees cannot call `/admin/users` or `/admin/expenses/<id>/status` (`403 Forbidden`).

---

## 4. Command-Line Verification (Optional)

Quick `curl.exe` check against the Vulnerable Sandbox vs. Hardened App:
```powershell
# SQLi bypass works on /vulnerable/login (302 redirect)
curl.exe -i -X POST http://127.0.0.1:5000/vulnerable/login -d "username=admin' -- &password=x"

# SQLi bypass fails on /secure/login (200 with invalid credentials message + security headers)
curl.exe -i -X POST http://127.0.0.1:5000/secure/login -d "username=admin' -- &password=x"
```
