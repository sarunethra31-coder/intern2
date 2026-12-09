# OWASP Top 10 & Web Application Security Notes

## 1. How the Web App Works (HTTP, Cookies, Sessions, Auth)

### HTTP Request / Response Flow
Every page load or form submit follows the same cycle:
1. The browser sends an HTTP request (`GET` or `POST`), the URL path and query string (`/search?q=...`), headers (`Cookie`, `Content-Type`), and form/JSON data.
2. Flask matches the route and runs `before_request` hooks (in `secure_app`, `load_current_user()` checks the session cookie and loads the user row from SQLite).
3. The view validates inputs, checks permissions, queries SQLite, and builds HTML or JSON.
4. Flask sends back the HTTP status (`200`, `302`, `400`, `403`, `429`, `500`), response headers (`Content-Security-Policy`, `X-Frame-Options`, `Set-Cookie`), and body.

### Cookies, Sessions, Authentication, and Authorization
- **Cookies**: Small values saved by the browser and sent back on matching requests. Key flags:
  - `HttpOnly`: blocks `document.cookie` access from JavaScript so XSS cannot read the session cookie.
  - `SameSite=Lax`: blocks cross-site `POST` requests from attaching the session cookie, helping stop CSRF.
  - `Secure`: sends the cookie only over HTTPS (enabled via `COOKIE_SECURE=1` in production).
- **Sessions**: HTTP does not remember previous requests, so Flask signs a session cookie with `SECRET_KEY` storing `user_id` and `_csrf_token`. If `SECRET_KEY` is weak (like `"dev123"` in `vulnerable_app`), an attacker can forge cookies offline.
- **Authentication**: Checking who the user is (comparing the entered password against a salted hash using `check_password_hash`, with a rate limit after repeated failures).
- **Authorization**: Checking what that user is allowed to do on the server (e.g., `@admin_required` or verifying `row["user_id"] == g.current_user["id"]`). Client cookies like `role=admin` should never be trusted.

---

## 2. OWASP Top 10 (2021) Breakdown in This Project

| Category | What Went Wrong (`vulnerable_app`) | Fix Applied (`secure_app`) |
| :--- | :--- | :--- |
| **A01: Broken Access Control** | `/api/expenses/<id>` and `/api/users/<id>` have no ownership check (IDOR); `/admin/users` and approval trust a `role` cookie; `/receipts?file=` allows `../` traversal. | Server-side DB role lookup (`g.current_user`), `@admin_required`, ownership checks, regex filename allowlist + `Path.resolve().is_relative_to()`. |
| **A02: Cryptographic Failures** | Passwords use unsalted MD5 (`hashlib.md5`), `SECRET_KEY` is `"dev123"`, and `/api/users/<id>` returns `password_hash`, `ssn_last4`, and `api_token`. | Salted `generate_password_hash`, random/env `SECRET_KEY`, and sensitive columns excluded from API JSON. |
| **A03: Injection (SQLi & XSS)** | f-strings used in `/login` and `/search` SQL queries; templates render `query` and `notes` with `\|safe`. | Parameterized `?` SQL queries everywhere, escaped `LIKE` wildcards, Jinja2 auto-escaping without `\|safe`, and `Content-Security-Policy`. |
| **A04: Insecure Design** | No CSRF tokens on POST forms, search leaks other users' records, and negative/bad expense amounts are not handled cleanly. | Per-session CSRF tokens (`hmac.compare_digest`), user-scoped search, and positive amount / title validation. |
| **A05: Security Misconfiguration** | `DEBUG=True`, HTTP 500 returns full Python tracebacks, `HttpOnly=False`, and no CSP / `X-Frame-Options` / `nosniff` headers. | `DEBUG=False`, generic 500 JSON error, `HttpOnly=True`, `SameSite=Lax`, and security headers added in `after_request`. |
| **A06: Vulnerable Components** | Unpinned dependencies without lockfile tracking. | Dependencies (`flask`, `werkzeug`, `pytest`) tracked in `pyproject.toml` and `uv.lock`. |
| **A07: Authentication Failures** | Accepts 2-char passwords (`"12"`), unlimited failed login retries, and no session reset on login. | 10+ char password complexity check, `LoginRateLimiter` (HTTP 429 after 5 failed attempts), and `session.clear()` on login. |
| **A08: Integrity Failures** | Client cookie `role` treated as trusted state; state-changing forms unauthenticated against CSRF. | Authorization derived strictly from SQLite; CSRF token checked on all POST actions. |
| **A09: Logging & Monitoring Failures** | No log of failed logins, blocked access, or admin actions. | `record_audit_event()` writes to `security_audit_logs` table and `secure_app.audit` logger (`/admin/audit-logs`). |
| **A10: SSRF** | No outbound URL fetchers in this app (receipts are local files only). | Any future remote fetch feature should validate host allowlists and block internal/link-local IPs. |
