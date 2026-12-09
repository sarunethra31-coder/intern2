import math
import os
import secrets
import sqlite3
from functools import wraps
from pathlib import Path

from flask import (
    Flask,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from secure_app.db import get_connection, init_db
from secure_app.security import (
    LoginRateLimiter,
    escape_like_term,
    get_or_create_csrf_token,
    record_audit_event,
    resolve_safe_receipt_path,
    validate_password_strength,
    validate_username,
    verify_csrf_token,
)

BASE_DIR = Path(__file__).resolve().parent


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates")

    secret_key = os.environ.get("APP_SECRET_KEY") or secrets.token_hex(32)

    app.config.update(
        SECRET_KEY=secret_key,
        DEBUG=False,
        DATABASE=str(BASE_DIR / "lab_secure.db"),
        RECEIPTS_DIR=str(BASE_DIR / "receipts"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    )

    if test_config:
        app.config.update(test_config)

    if not Path(app.config["DATABASE"]).exists():
        init_db(app.config["DATABASE"], app.config["RECEIPTS_DIR"])

    rate_limiter = LoginRateLimiter(max_attempts=5, window_seconds=300)

    @app.before_request
    def load_current_user():
        """Load authenticated user strictly from server-side DB, never from client cookies."""
        g.current_user = None
        user_id = session.get("user_id")
        if user_id is not None:
            conn = get_connection(app.config["DATABASE"])
            g.current_user = conn.execute(
                "SELECT id, username, role, email FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            conn.close()
            if g.current_user is None:
                session.clear()

    @app.after_request
    def apply_security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.context_processor
    def inject_csrf_token():
        return {"csrf_token": lambda: get_or_create_csrf_token(session)}

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.current_user is None:
                if request.path.startswith("/api/") or request.path.startswith("/admin/"):
                    return jsonify({"error": "Authentication required"}), 401
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.current_user is None:
                return jsonify({"error": "Authentication required"}), 401
            if g.current_user["role"] != "admin":
                record_audit_event(
                    app.config["DATABASE"],
                    "ACCESS_DENIED_ADMIN",
                    g.current_user["username"],
                    request.remote_addr,
                    f"Attempted access to {request.path}",
                )
                return jsonify({"error": "Forbidden: admin role required"}), 403
            return view(*args, **kwargs)

        return wrapped

    @app.route("/")
    def index():
        if g.current_user is not None:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        identifier = ""
        notice = None
        if request.args.get("registered") == "1":
            notice = "Account created! Please sign in with your username or email and password."
        elif request.args.get("admin_hint") == "1":
            notice = "Sign in as Admin (username: admin, password: Admin@2026!) to approve or reject pending expenses."
        if request.method == "POST":
            identifier = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            rate_key = f"{request.remote_addr or 'local'}:{identifier}"

            if rate_limiter.is_blocked(rate_key):
                record_audit_event(
                    app.config["DATABASE"],
                    "LOGIN_RATE_LIMITED",
                    identifier,
                    request.remote_addr,
                    "Too many failed login attempts",
                )
                return (
                    render_template(
                        "login.html",
                        error="Too many failed login attempts. Please try again later.",
                        username=identifier,
                    ),
                    429,
                )

            conn = get_connection(app.config["DATABASE"])
            user = conn.execute(
                "SELECT id, username, password_hash, role, email FROM users "
                "WHERE username = ? OR email = ?",
                (identifier, identifier),
            ).fetchone()
            conn.close()

            if user and check_password_hash(user["password_hash"], password):
                rate_limiter.reset(rate_key)
                # Regenerate session state on login to mitigate session fixation
                session.clear()
                session["user_id"] = user["id"]
                get_or_create_csrf_token(session)
                record_audit_event(
                    app.config["DATABASE"],
                    "LOGIN_SUCCESS",
                    user["username"],
                    request.remote_addr,
                    "User authenticated successfully",
                )
                return redirect(url_for("dashboard"))

            rate_limiter.record_failure(rate_key)
            record_audit_event(
                app.config["DATABASE"],
                "LOGIN_FAILURE",
                identifier,
                request.remote_addr,
                "Invalid credentials submitted",
            )
            error = "Invalid username or password."

        return render_template("login.html", error=error, notice=notice, username=identifier)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        error = None
        username = ""
        email = ""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            email = request.form.get("email", "").strip()

            if not username or not email or not password:
                error = "All fields are required."
            else:
                user_ok, user_err = validate_username(username)
                if not user_ok:
                    return (
                        render_template(
                            "register.html", error=user_err, username=username, email=email
                        ),
                        400,
                    )

                ok, policy_err = validate_password_strength(password)
                if not ok:
                    return (
                        render_template(
                            "register.html", error=policy_err, username=username, email=email
                        ),
                        400,
                    )

                conn = get_connection(app.config["DATABASE"])
                try:
                    existing = conn.execute(
                        "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
                        (username, email),
                    ).fetchone()
                    if existing:
                        return (
                            render_template(
                                "register.html",
                                error="That username or email is already registered.",
                                username=username,
                                email=email,
                            ),
                            409,
                        )
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, email, ssn_last4, api_token) "
                        "VALUES (?, ?, 'employee', ?, '0000', ?)",
                        (
                            username,
                            generate_password_hash(password),
                            email,
                            secrets.token_urlsafe(24),
                        ),
                    )
                    conn.commit()
                except sqlite3.IntegrityError:
                    return (
                        render_template(
                            "register.html",
                            error="That username or email is already registered.",
                            username=username,
                            email=email,
                        ),
                        409,
                    )
                finally:
                    conn.close()

                ip_key = request.remote_addr or "local"
                rate_limiter.reset(f"{ip_key}:{username}")
                rate_limiter.reset(f"{ip_key}:{email}")
                record_audit_event(
                    app.config["DATABASE"],
                    "USER_REGISTERED",
                    username,
                    request.remote_addr,
                    "New employee account created",
                )
                return redirect(url_for("login", registered="1"))

        return render_template("register.html", error=error, username=username, email=email)

    @app.route("/logout", methods=["POST"])
    @login_required
    def logout():
        if not verify_csrf_token(session, request.form.get("csrf_token")):
            return jsonify({"error": "Invalid CSRF token"}), 403
        username = g.current_user["username"]
        session.clear()
        record_audit_event(
            app.config["DATABASE"],
            "LOGOUT",
            username,
            request.remote_addr,
            "User logged out",
        )
        if request.form.get("admin_hint") == "1":
            return redirect(url_for("login", admin_hint="1"))
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        conn = get_connection(app.config["DATABASE"])
        expenses = conn.execute(
            "SELECT id, user_id, title, amount, notes, receipt_file, status "
            "FROM expenses WHERE user_id = ? ORDER BY id DESC",
            (g.current_user["id"],),
        ).fetchall()
        pending_expenses = []
        if g.current_user["role"] == "admin":
            pending_expenses = conn.execute(
                "SELECT e.id, u.username AS owner_username, e.title, e.amount, e.notes, e.receipt_file, e.status "
                "FROM expenses e JOIN users u ON e.user_id = u.id "
                "WHERE e.status = 'pending' ORDER BY e.id DESC"
            ).fetchall()
        conn.close()
        total_amount = sum(exp["amount"] for exp in expenses)
        return render_template(
            "dashboard.html",
            username=g.current_user["username"],
            role=g.current_user["role"],
            expenses=expenses,
            pending_expenses=pending_expenses,
            total_amount=total_amount,
            error=None,
        )

    @app.route("/expenses/new", methods=["POST"])
    @login_required
    def create_expense():
        if not verify_csrf_token(session, request.form.get("csrf_token")):
            record_audit_event(
                app.config["DATABASE"],
                "CSRF_FAILURE",
                g.current_user["username"],
                request.remote_addr,
                "Missing or invalid CSRF token on /expenses/new",
            )
            return jsonify({"error": "Invalid CSRF token"}), 403

        title = request.form.get("title", "").strip()
        notes = request.form.get("notes", "").strip()
        receipt_file = request.form.get("receipt_file", "general_receipt.txt").strip() or "general_receipt.txt"
        raw_amount = request.form.get("amount", "")

        def _render_dashboard_error(msg: str):
            conn = get_connection(app.config["DATABASE"])
            expenses = conn.execute(
                "SELECT id, user_id, title, amount, notes, receipt_file, status "
                "FROM expenses WHERE user_id = ? ORDER BY id DESC",
                (g.current_user["id"],),
            ).fetchall()
            conn.close()
            return (
                render_template(
                    "dashboard.html",
                    username=g.current_user["username"],
                    role=g.current_user["role"],
                    expenses=expenses,
                    pending_expenses=[],
                    total_amount=sum(exp["amount"] for exp in expenses),
                    error=msg,
                ),
                400,
            )

        try:
            amount = float(raw_amount)
            if not math.isfinite(amount) or amount <= 0:
                raise ValueError("Amount must be positive")
        except ValueError:
            return _render_dashboard_error("Amount must be a positive number.")

        if not title or len(title) > 120:
            return _render_dashboard_error("Title is required (max 120 characters).")

        allowed_employee_receipts = {"general_receipt.txt", "office_receipt.txt", "lunch_receipt.txt"}
        if g.current_user["role"] != "admin" and receipt_file not in allowed_employee_receipts:
            return _render_dashboard_error("Invalid receipt selection.")

        if resolve_safe_receipt_path(app.config["RECEIPTS_DIR"], receipt_file) is None:
            return _render_dashboard_error("Selected receipt file does not exist.")

        conn = get_connection(app.config["DATABASE"])
        conn.execute(
            "INSERT INTO expenses (user_id, title, amount, notes, receipt_file, status) "
            "VALUES (?, ?, ?, ?, ?, 'pending')",
            (g.current_user["id"], title, amount, notes, receipt_file),
        )
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))

    @app.route("/expenses/<int:expense_id>/delete", methods=["POST"])
    @login_required
    def delete_expense(expense_id: int):
        if not verify_csrf_token(session, request.form.get("csrf_token")):
            return jsonify({"error": "Invalid CSRF token"}), 403

        conn = get_connection(app.config["DATABASE"])
        row = conn.execute(
            "SELECT id, user_id FROM expenses WHERE id = ?",
            (expense_id,),
        ).fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "Not found"}), 404
        if row["user_id"] != g.current_user["id"] and g.current_user["role"] != "admin":
            conn.close()
            record_audit_event(
                app.config["DATABASE"],
                "IDOR_ATTEMPT_DELETE",
                g.current_user["username"],
                request.remote_addr,
                f"Attempted delete on expense_id={expense_id}",
            )
            return jsonify({"error": "Forbidden"}), 403

        conn.execute("DELETE FROM expenses WHERE id = ?", (expense_id,))
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))

    @app.route("/admin/expenses/<int:expense_id>/status", methods=["POST"])
    @admin_required
    def update_expense_status(expense_id: int):
        if not verify_csrf_token(session, request.form.get("csrf_token")):
            record_audit_event(
                app.config["DATABASE"],
                "CSRF_FAILURE",
                g.current_user["username"],
                request.remote_addr,
                f"Missing or invalid CSRF token on /admin/expenses/{expense_id}/status",
            )
            return jsonify({"error": "Invalid CSRF token"}), 403

        decision = request.form.get("status", "").strip().lower()
        if decision not in {"approved", "rejected"}:
            return jsonify({"error": "Invalid status decision"}), 400

        conn = get_connection(app.config["DATABASE"])
        row = conn.execute("SELECT id FROM expenses WHERE id = ?", (expense_id,)).fetchone()
        if not row:
            conn.close()
            return jsonify({"error": "Not found"}), 404

        conn.execute("UPDATE expenses SET status = ? WHERE id = ?", (decision, expense_id))
        conn.commit()
        conn.close()
        record_audit_event(
            app.config["DATABASE"],
            "EXPENSE_STATUS_UPDATED",
            g.current_user["username"],
            request.remote_addr,
            f"Expense id={expense_id} marked {decision}",
        )
        return redirect(url_for("dashboard"))

    @app.route("/search")
    @login_required
    def search():
        q = request.args.get("q", "").strip()
        conn = get_connection(app.config["DATABASE"])
        if q:
            escaped_q = f"%{escape_like_term(q)}%"
            if g.current_user["role"] == "admin":
                results = conn.execute(
                    "SELECT id, title, amount, notes, status FROM expenses "
                    "WHERE title LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\' ORDER BY id DESC",
                    (escaped_q, escaped_q),
                ).fetchall()
            else:
                results = conn.execute(
                    "SELECT id, title, amount, notes, status FROM expenses "
                    "WHERE user_id = ? AND (title LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\') ORDER BY id DESC",
                    (g.current_user["id"], escaped_q, escaped_q),
                ).fetchall()
        else:
            if g.current_user["role"] == "admin":
                results = conn.execute(
                    "SELECT id, title, amount, notes, status FROM expenses ORDER BY id DESC"
                ).fetchall()
            else:
                results = conn.execute(
                    "SELECT id, title, amount, notes, status FROM expenses WHERE user_id = ? ORDER BY id DESC",
                    (g.current_user["id"],),
                ).fetchall()
        conn.close()

        return render_template("search.html", query=q, results=results)

    @app.route("/api/expenses/<int:expense_id>")
    @login_required
    def api_get_expense(expense_id: int):
        conn = get_connection(app.config["DATABASE"])
        row = conn.execute(
            "SELECT id, user_id, title, amount, notes, receipt_file, status FROM expenses WHERE id = ?",
            (expense_id,),
        ).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Not found"}), 404

        if row["user_id"] != g.current_user["id"] and g.current_user["role"] != "admin":
            record_audit_event(
                app.config["DATABASE"],
                "IDOR_ATTEMPT_EXPENSE",
                g.current_user["username"],
                request.remote_addr,
                f"Attempted read on expense_id={expense_id}",
            )
            return jsonify({"error": "Forbidden"}), 403

        return jsonify(dict(row))

    @app.route("/api/users/<int:user_id>")
    @login_required
    def api_get_user(user_id: int):
        if user_id != g.current_user["id"] and g.current_user["role"] != "admin":
            record_audit_event(
                app.config["DATABASE"],
                "IDOR_ATTEMPT_USER",
                g.current_user["username"],
                request.remote_addr,
                f"Attempted read on user_id={user_id}",
            )
            return jsonify({"error": "Forbidden"}), 403

        conn = get_connection(app.config["DATABASE"])
        row = conn.execute(
            "SELECT id, username, role, email FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Not found"}), 404
        return jsonify(dict(row))

    @app.route("/admin/users")
    @admin_required
    def admin_users():
        conn = get_connection(app.config["DATABASE"])
        users = conn.execute(
            "SELECT id, username, role, email FROM users"
        ).fetchall()
        conn.close()
        return jsonify([dict(u) for u in users])

    @app.route("/admin/audit-logs")
    @admin_required
    def admin_audit_logs():
        conn = get_connection(app.config["DATABASE"])
        logs = conn.execute(
            "SELECT id, created_at, event_type, username, ip_address, detail "
            "FROM security_audit_logs ORDER BY id DESC LIMIT 100"
        ).fetchall()
        conn.close()
        return jsonify([dict(item) for item in logs])

    @app.route("/receipts")
    @login_required
    def download_receipt():
        filename = request.args.get("file", "")
        safe_path = resolve_safe_receipt_path(app.config["RECEIPTS_DIR"], filename)
        if safe_path is None:
            record_audit_event(
                app.config["DATABASE"],
                "INVALID_RECEIPT_ACCESS",
                g.current_user["username"],
                request.remote_addr,
                f"Rejected receipt request: {filename}",
            )
            return jsonify({"error": "Invalid or missing receipt"}), 400

        # Also enforce ownership/admin authorization on the receipt
        conn = get_connection(app.config["DATABASE"])
        owner_row = conn.execute(
            "SELECT id FROM expenses WHERE receipt_file = ? AND (user_id = ? OR ? = 'admin')",
            (safe_path.name, g.current_user["id"], g.current_user["role"]),
        ).fetchone()
        conn.close()
        if owner_row is None:
            record_audit_event(
                app.config["DATABASE"],
                "UNAUTHORIZED_RECEIPT_ACCESS",
                g.current_user["username"],
                request.remote_addr,
                f"Denied receipt access: {safe_path.name}",
            )
            return jsonify({"error": "Forbidden"}), 403

        content = safe_path.read_text(encoding="utf-8", errors="replace")
        return make_response(content, 200, {"Content-Type": "text/plain; charset=utf-8"})

    @app.errorhandler(500)
    def handle_internal_error(_exc):
        return jsonify({"error": "An internal error occurred."}), 500

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5002, debug=False)

