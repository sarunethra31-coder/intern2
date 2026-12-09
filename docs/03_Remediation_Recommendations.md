# Remediation Recommendations

## 1. Summary of Fixes Applied in `secure_app/`

| Priority | Finding | Fix Implemented | File |
| :---: | :--- | :--- | :--- |
| High | VULN-01 | Replaced f-string SQL with `?` placeholders and escaped `LIKE` wildcards (`escape_like_term`). | `secure_app/app.py` |
| High | VULN-03, VULN-04 | Removed client `role` cookie trust; load `g.current_user` from SQLite on every request, enforce `@admin_required` and ownership checks, and remove sensitive columns from API JSON. | `secure_app/app.py` |
| High | VULN-02 | Removed all `\|safe` filters from templates and added `Content-Security-Policy` in `after_request`. | `secure_app/templates/`, `secure_app/app.py` |
| High | VULN-05 | Added filename regex check + `Path.resolve().is_relative_to()` containment (`resolve_safe_receipt_path`) and owner check. | `secure_app/security.py`, `secure_app/app.py` |
| High | VULN-06 | Switched from MD5 to `werkzeug.security.generate_password_hash` / `check_password_hash` and `secrets.token_hex(32)` / `APP_SECRET_KEY`. | `secure_app/db.py`, `secure_app/app.py` |
| Medium | VULN-07 | Added `validate_password_strength`, `validate_username`, `LoginRateLimiter` (`429` after 5 failures), and `session.clear()` on login. | `secure_app/security.py`, `secure_app/app.py` |
| Medium | VULN-08 | Turned off `DEBUG`, added generic 500 JSON handler, per-session CSRF tokens (`hmac.compare_digest`), security headers, `HttpOnly`/`SameSite=Lax` cookies, and `security_audit_logs`. | `secure_app/security.py`, `secure_app/app.py` |

---

## 2. Before & After Code Changes

### SQL Injection -> Parameterized Queries
Before (`vulnerable_app/app.py`):
```python
query = (
    f"SELECT id, username, role, email FROM users "
    f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"
)
user = conn.execute(query).fetchone()
```
After (`secure_app/app.py`):
```python
user = conn.execute(
    "SELECT id, username, password_hash, role, email FROM users "
    "WHERE username = ? OR email = ?",
    (identifier, identifier),
).fetchone()
if user and check_password_hash(user["password_hash"], password):
    ...
```

### Broken Access Control & IDOR -> Server-Side Checks
Before (`vulnerable_app/app.py`):
```python
if request.cookies.get("role") != "admin":
    return jsonify({"error": "Forbidden: admin role required"}), 403
```
After (`secure_app/app.py`):
```python
if row["user_id"] != g.current_user["id"] and g.current_user["role"] != "admin":
    record_audit_event(
        app.config["DATABASE"],
        "IDOR_ATTEMPT_EXPENSE",
        g.current_user["username"],
        request.remote_addr,
        f"Attempted read on expense_id={expense_id}",
    )
    return jsonify({"error": "Forbidden"}), 403
```

### XSS -> Auto-Escaping & CSP
Before (`vulnerable_app/templates/search.html`):
```html
<p>Showing results for: <strong>{{ query | safe }}</strong></p>
```
After (`secure_app/templates/search.html` + `secure_app/app.py`):
```html
<p>Showing results for: <strong>{{ query }}</strong></p>
```
Combined with response header:
```text
Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'
```

### Path Traversal -> Canonical Path Containment
Before (`vulnerable_app/app.py`):
```python
target_path = os.path.join(app.config["RECEIPTS_DIR"], filename)
```
After (`secure_app/security.py`):
```python
SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")

def resolve_safe_receipt_path(receipts_dir: str, filename: str) -> Path | None:
    if not filename or not SAFE_FILENAME_RE.fullmatch(filename):
        return None
    base_dir = Path(receipts_dir).resolve()
    candidate = (base_dir / filename).resolve()
    if not candidate.is_relative_to(base_dir) or not candidate.is_file():
        return None
    return candidate
```

---

## 3. Notes for Production Deployment
- Run behind HTTPS and set `COOKIE_SECURE=1` so `SESSION_COOKIE_SECURE=True` is enabled.
- Set a persistent `APP_SECRET_KEY` environment variable rather than generating one per process.
- Move `LoginRateLimiter` storage to Redis if running multiple server workers.
- Keep `tests/test_secure_app.py` and `tests/test_portal.py` in CI to catch regressions automatically.
