import re
from pathlib import Path

import pytest

from secure_app.app import create_app
from secure_app.db import init_db


@pytest.fixture
def secure_client(tmp_path: Path):
    db_path = tmp_path / "secure_test.db"
    receipts_dir = tmp_path / "receipts"
    init_db(str(db_path), str(receipts_dir))

    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_path),
            "RECEIPTS_DIR": str(receipts_dir),
        }
    )
    with app.test_client() as client:
        yield client, db_path


def _login(client, username: str, password: str):
    return client.post(
        "/login",
        data={"username": username, "password": password},
        follow_redirects=False,
    )


def _extract_csrf(html_bytes: bytes) -> str:
    match = re.search(rb'name="csrf_token"\s+value="([^"]+)"', html_bytes)
    assert match is not None, "CSRF token input not found in HTML"
    return match.group(1).decode("utf-8")


def test_sqli_login_bypass_blocked(secure_client):
    client, _ = secure_client
    resp = _login(client, "admin' -- ", "wrong_password")
    assert resp.status_code == 200
    assert b"Invalid username or password." in resp.data


def test_sqli_union_search_blocked_and_scoped(secure_client):
    client, _ = secure_client
    _login(client, "alice", "AliceSecure#2026")

    payload = "zzz%' UNION SELECT id, username, 0, password_hash || ':' || api_token, role FROM users -- "
    resp = client.get("/search", query_string={"q": payload})
    assert resp.status_code == 200
    assert b"adm-live-secret-token-9981" not in resp.data
    assert b"Confidential board trip" not in resp.data


def test_reflected_and_stored_xss_escaped(secure_client):
    client, _ = secure_client
    _login(client, "alice", "AliceSecure#2026")

    reflected_payload = "<script>alert(1)</script>"
    search_resp = client.get("/search", query_string={"q": reflected_payload})
    assert search_resp.status_code == 200
    assert reflected_payload.encode() not in search_resp.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in search_resp.data

    dash = client.get("/dashboard")
    csrf = _extract_csrf(dash.data)

    stored_payload = "<img src=x onerror=alert('stored_xss')>"
    post_resp = client.post(
        "/expenses/new",
        data={
            "csrf_token": csrf,
            "title": "Office Supplies",
            "amount": "19.99",
            "notes": stored_payload,
            "receipt_file": "lunch_receipt.txt",
        },
        follow_redirects=True,
    )
    assert post_resp.status_code == 200
    assert stored_payload.encode() not in post_resp.data
    assert b"&lt;img src=x onerror=alert(&#39;stored_xss&#39;)&gt;" in post_resp.data


def test_idor_blocked_and_no_sensitive_fields_exposed(secure_client):
    client, _ = secure_client
    _login(client, "alice", "AliceSecure#2026")

    # Alice cannot read Bob's expense (ID 2)
    assert client.get("/api/expenses/2").status_code == 403
    # Alice cannot read Admin's profile (ID 1)
    assert client.get("/api/users/1").status_code == 403

    # Alice CAN read her own expense (ID 1) and profile (ID 2) without PII/secrets
    own_exp = client.get("/api/expenses/1")
    assert own_exp.status_code == 200
    assert own_exp.get_json()["title"] == "Team Lunch"

    own_user = client.get("/api/users/2")
    assert own_user.status_code == 200
    user_json = own_user.get_json()
    assert user_json["username"] == "alice"
    assert "password_hash" not in user_json
    assert "api_token" not in user_json
    assert "ssn_last4" not in user_json


def test_role_cookie_forgery_blocked_and_admin_enforced_server_side(secure_client):
    client, _ = secure_client
    _login(client, "alice", "AliceSecure#2026")

    client.set_cookie("role", "admin")
    assert client.get("/admin/users").status_code == 403

    # Real admin login succeeds
    dash = client.get("/dashboard")
    csrf = _extract_csrf(dash.data)
    client.post("/logout", data={"csrf_token": csrf})

    admin_login = _login(client, "admin", "Admin@2026!")
    assert admin_login.status_code == 302
    admin_users = client.get("/admin/users")
    assert admin_users.status_code == 200
    assert all("password_hash" not in u for u in admin_users.get_json())


def test_path_traversal_and_cross_user_receipt_blocked(secure_client):
    client, _ = secure_client
    _login(client, "alice", "AliceSecure#2026")

    # Traversal attempt rejected
    assert client.get("/receipts?file=../sandbox_secret.txt").status_code == 400
    # Bob's receipt rejected for Alice
    assert client.get("/receipts?file=flight_receipt.txt").status_code == 403
    # Alice's own receipt succeeds
    own_receipt = client.get("/receipts?file=lunch_receipt.txt")
    assert own_receipt.status_code == 200
    assert b"Receipt #101" in own_receipt.data


def test_csrf_protection_enforced(secure_client):
    client, _ = secure_client
    _login(client, "alice", "AliceSecure#2026")

    resp = client.post(
        "/expenses/new",
        data={"title": "Forged Expense", "amount": "99.00", "notes": "csrf"},
    )
    assert resp.status_code == 403


def test_security_headers_password_policy_rate_limiting_and_audit_logs(secure_client):
    client, _ = secure_client

    # Security headers and HttpOnly/SameSite session cookie
    resp = _login(client, "alice", "AliceSecure#2026")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert "default-src 'self'" in resp.headers.get("Content-Security-Policy", "")
    set_cookies = resp.headers.getlist("Set-Cookie")
    assert any("HttpOnly" in c and "SameSite=Lax" in c for c in set_cookies)

    # Weak password rejected on registration
    weak_reg = client.post(
        "/register",
        data={"username": "weakuser", "email": "weak@acmesec.local", "password": "12"},
    )
    assert weak_reg.status_code == 400

    # Rate limiting triggers HTTP 429 after 5 failed attempts
    for _ in range(5):
        fail = _login(client, "bob", "WrongPass!1")
        assert fail.status_code == 200
    blocked = _login(client, "bob", "WrongPass!1")
    assert blocked.status_code == 429

    # Admin can inspect audit trail containing login failure & rate limit events
    _login(client, "admin", "Admin@2026!")
    logs_resp = client.get("/admin/audit-logs")
    assert logs_resp.status_code == 200
    event_types = {entry["event_type"] for entry in logs_resp.get_json()}
    assert "LOGIN_FAILURE" in event_types
    assert "LOGIN_RATE_LIMITED" in event_types


def test_register_and_login_by_username_or_email(secure_client):
    client, _ = secure_client

    reg_resp = client.post(
        "/register",
        data={
            "username": "newuser",
            "email": "newuser@acmesec.local",
            "password": "NewUser#2026",
        },
        follow_redirects=True,
    )
    assert reg_resp.status_code == 200
    assert b"Account created!" in reg_resp.data

    # Login via email
    email_login = _login(client, "newuser@acmesec.local", "NewUser#2026")
    assert email_login.status_code == 302
    assert b"User: newuser" in client.get("/dashboard").data


def test_multi_user_registration_isolation_and_duplicate_prevention(tmp_path: Path):
    """Any visitor can register a unique account, passwords are salted/hashed, duplicates fail, and sessions stay isolated."""
    db_path = tmp_path / "multi_user.db"
    receipts_dir = tmp_path / "receipts"
    init_db(str(db_path), str(receipts_dir))
    app = create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_path),
            "RECEIPTS_DIR": str(receipts_dir),
        }
    )

    client_a = app.test_client()
    client_b = app.test_client()
    if True:
        # User A registers
        reg_a = client_a.post(
            "/register",
            data={
                "username": "user_alpha",
                "email": "alpha@example.com",
                "password": "AlphaPass#2026",
            },
            follow_redirects=False,
        )
        assert reg_a.status_code == 302

        # Duplicate username (including different case) and duplicate email are rejected
        dup_exact = client_b.post(
            "/register",
            data={
                "username": "user_alpha",
                "email": "other@example.com",
                "password": "AlphaPass#2026",
            },
        )
        assert dup_exact.status_code == 409

        dup_case = client_b.post(
            "/register",
            data={
                "username": "USER_ALPHA",
                "email": "other2@example.com",
                "password": "AlphaPass#2026",
            },
        )
        assert dup_case.status_code == 409

        # User B registers with unique username & email
        reg_b = client_b.post(
            "/register",
            data={
                "username": "user_beta",
                "email": "beta@example.com",
                "password": "BetaPass#2026",
            },
            follow_redirects=False,
        )
        assert reg_b.status_code == 302

        # Both users log in concurrently in separate sessions
        assert _login(client_a, "user_alpha", "AlphaPass#2026").status_code == 302
        assert _login(client_b, "user_beta", "BetaPass#2026").status_code == 302

        dash_a = client_a.get("/dashboard")
        assert b"User: user_alpha" in dash_a.data
        csrf_a = _extract_csrf(dash_a.data)

        client_a.post(
            "/expenses/new",
            data={
                "csrf_token": csrf_a,
                "title": "Alpha Laptop",
                "amount": "999.00",
                "notes": "Private alpha note",
            },
            follow_redirects=True,
        )

        # User B's dashboard and search remain strictly isolated from User A
        dash_b = client_b.get("/dashboard")
        assert b"User: user_beta" in dash_b.data
        assert b"Alpha Laptop" not in dash_b.data
        assert b"Alpha Laptop" not in client_b.get("/search", query_string={"q": "Alpha"}).data

        # Stored password in SQLite is salted/hashed (never plaintext)
        from secure_app.db import get_connection
        conn = get_connection(str(db_path))
        row_a = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?", ("user_alpha",)
        ).fetchone()
        conn.close()
        assert row_a is not None
        assert row_a["password_hash"] != "AlphaPass#2026"
        assert row_a["password_hash"].startswith(("scrypt:", "pbkdf2:"))


def test_admin_expense_approval_and_rejection_workflow(secure_client):
    """Admin can approve/reject pending expenses with CSRF protection; non-admins are blocked."""
    client, _ = secure_client

    # Alice creates a new pending expense
    _login(client, "alice", "AliceSecure#2026")
    alice_dash = client.get("/dashboard")
    alice_csrf = _extract_csrf(alice_dash.data)
    assert b"Admin Expense Approval Queue" not in alice_dash.data

    client.post(
        "/expenses/new",
        data={
            "csrf_token": alice_csrf,
            "title": "Conference Ticket",
            "amount": "350.00",
            "notes": "Security summit",
            "receipt_file": "general_receipt.txt",
        },
        follow_redirects=True,
    )

    # Employee alice cannot approve her own or Bob's pending expense (ID 2)
    denied = client.post(
        "/admin/expenses/2/status",
        data={"csrf_token": alice_csrf, "status": "approved"},
    )
    assert denied.status_code == 403

    # Log out Alice and log in as Admin
    client.post("/logout", data={"csrf_token": alice_csrf})
    _login(client, "admin", "Admin@2026!")

    admin_dash = client.get("/dashboard")
    assert admin_dash.status_code == 200
    assert b"Admin Expense Approval Queue" in admin_dash.data
    assert b"Conference Ticket" in admin_dash.data
    assert b"Executive Travel" in admin_dash.data
    admin_csrf = _extract_csrf(admin_dash.data)

    # Missing CSRF token rejected
    assert (
        client.post("/admin/expenses/2/status", data={"status": "approved"}).status_code
        == 403
    )

    # Invalid decision rejected
    assert (
        client.post(
            "/admin/expenses/2/status",
            data={"csrf_token": admin_csrf, "status": "invalid"},
        ).status_code
        == 400
    )

    # Admin approves Bob's expense (ID 2) and rejects Alice's new expense (ID 4)
    approve_resp = client.post(
        "/admin/expenses/2/status",
        data={"csrf_token": admin_csrf, "status": "approved"},
        follow_redirects=True,
    )
    assert approve_resp.status_code == 200

    reject_resp = client.post(
        "/admin/expenses/4/status",
        data={"csrf_token": admin_csrf, "status": "rejected"},
        follow_redirects=True,
    )
    assert reject_resp.status_code == 200

    # Verify updated statuses via API and audit log
    assert client.get("/api/expenses/2").get_json()["status"] == "approved"
    assert client.get("/api/expenses/4").get_json()["status"] == "rejected"
    audit_events = {e["event_type"] for e in client.get("/admin/audit-logs").get_json()}
    assert "EXPENSE_STATUS_UPDATED" in audit_events
    assert "ACCESS_DENIED_ADMIN" in audit_events


