import os
import traceback
from pathlib import Path

from flask import (
    Flask,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from vulnerable_app.db import get_connection, init_db, md5_hash

BASE_DIR = Path(__file__).resolve().parent


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates")

    # VULNERABILITY (A02/A05): Hardcoded weak secret key, debug enabled, insecure cookie flags
    app.config.update(
        SECRET_KEY="dev123",
        DEBUG=True,
        DATABASE=str(BASE_DIR / "lab_vuln.db"),
        RECEIPTS_DIR=str(BASE_DIR / "receipts"),
        SESSION_COOKIE_HTTPONLY=False,
        SESSION_COOKIE_SAMESITE=None,
    )

    if test_config:
        app.config.update(test_config)

    if not Path(app.config["DATABASE"]).exists():
        init_db(app.config["DATABASE"], app.config["RECEIPTS_DIR"])

    @app.route("/")
    def index():
        if session.get("user_id"):
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        username = ""
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            pw_hash = md5_hash(password)

            # VULNERABILITY (A03 - SQL Injection): Unsanitized string interpolation in SQL query
            # VULNERABILITY (A07 - Auth Failure): No rate limiting / brute-force protection, no audit log
            conn = get_connection(app.config["DATABASE"])
            query = (
                f"SELECT id, username, role, email FROM users "
                f"WHERE username = '{username}' AND password_hash = '{pw_hash}'"
            )
            user = conn.execute(query).fetchone()
            conn.close()

            if user:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                resp = make_response(redirect(url_for("dashboard")))
                # VULNERABILITY (A01/A07): Trusting an unsigned client-side role cookie without HttpOnly
                resp.set_cookie("role", user["role"], httponly=False)
                return resp

            error = "Invalid username or password."

        return render_template("login.html", error=error, username=username)

    @app.route("/register", methods=["GET", "POST"])
    def register():
        error = None
        username = ""
        email = ""
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            email = request.form.get("email", "").strip()

            # VULNERABILITY (A07): No password strength policy
            # VULNERABILITY (A02): Unsalted MD5 password hashing
            if not username or not password or not email:
                error = "All fields are required."
            else:
                conn = get_connection(app.config["DATABASE"])
                try:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role, email, ssn_last4, api_token) "
                        "VALUES (?, ?, 'employee', ?, '0000', ?)",
                        (username, md5_hash(password), email, f"usr-token-{username}"),
                    )
                    conn.commit()
                    return redirect(url_for("login"))
                except Exception as exc:
                    # VULNERABILITY (A05): Exposing raw database error details
                    error = f"Registration failed: {exc}"
                finally:
                    conn.close()

        return render_template("register.html", error=error, username=username, email=email)

    @app.route("/logout")
    def logout():
        session.clear()
        resp = make_response(redirect(url_for("login")))
        resp.delete_cookie("role")
        return resp

    @app.route("/dashboard")
    def dashboard():
        if not session.get("user_id"):
            return redirect(url_for("login"))

        role = request.cookies.get("role", "employee")
        conn = get_connection(app.config["DATABASE"])
        expenses = conn.execute(
            "SELECT id, user_id, title, amount, notes, receipt_file, status "
            "FROM expenses WHERE user_id = ?",
            (session["user_id"],),
        ).fetchall()
        pending_expenses = []
        if role == "admin":
            pending_expenses = conn.execute(
                "SELECT e.id, u.username AS owner_username, e.title, e.amount, e.notes, e.receipt_file, e.status "
                "FROM expenses e JOIN users u ON e.user_id = u.id "
                "WHERE e.status = 'pending' ORDER BY e.id DESC"
            ).fetchall()
        conn.close()
        return render_template(
            "dashboard.html",
            username=session.get("username"),
            role=role,
            expenses=expenses,
            pending_expenses=pending_expenses,
        )

    @app.route("/admin/expenses/<int:expense_id>/status", methods=["POST"])
    def admin_update_expense_status(expense_id: int):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        # VULNERABILITY (A01/A05): Trusts client role cookie and lacks CSRF check
        if request.cookies.get("role") != "admin":
            return jsonify({"error": "Forbidden: admin role required"}), 403
        decision = request.form.get("status", "approved")
        conn = get_connection(app.config["DATABASE"])
        conn.execute("UPDATE expenses SET status = ? WHERE id = ?", (decision, expense_id))
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))

    @app.route("/expenses/new", methods=["POST"])
    def create_expense():
        if not session.get("user_id"):
            return redirect(url_for("login"))

        # VULNERABILITY (A05/CSRF): No CSRF token validation on state-changing endpoint
        # VULNERABILITY (A03 - Stored XSS): Unsanitized 'notes' stored and rendered with |safe
        title = request.form.get("title", "Untitled")
        amount = float(request.form.get("amount", 0) or 0)
        notes = request.form.get("notes", "")
        receipt_file = request.form.get("receipt_file", "lunch_receipt.txt")

        conn = get_connection(app.config["DATABASE"])
        conn.execute(
            "INSERT INTO expenses (user_id, title, amount, notes, receipt_file, status) "
            "VALUES (?, ?, ?, ?, ?, 'pending')",
            (session["user_id"], title, amount, notes, receipt_file),
        )
        conn.commit()
        conn.close()
        return redirect(url_for("dashboard"))

    @app.route("/search")
    def search():
        if not session.get("user_id"):
            return redirect(url_for("login"))

        q = request.args.get("q", "")
        results = []
        if q:
            # VULNERABILITY (A03 - SQL Injection): UNION/Boolean SQLi via string formatting
            conn = get_connection(app.config["DATABASE"])
            sql = (
                f"SELECT id, title, amount, notes, status FROM expenses "
                f"WHERE title LIKE '%{q}%' OR notes LIKE '%{q}%'"
            )
            results = conn.execute(sql).fetchall()
            conn.close()

        # VULNERABILITY (A03 - Reflected XSS): Template renders query 'q' with |safe
        return render_template("search.html", query=q, results=results)

    @app.route("/api/expenses/<int:expense_id>")
    def api_get_expense(expense_id: int):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required"}), 401

        # VULNERABILITY (A01 - IDOR): Fetches any expense by ID without checking ownership or admin role
        conn = get_connection(app.config["DATABASE"])
        row = conn.execute(
            "SELECT id, user_id, title, amount, notes, receipt_file, status FROM expenses WHERE id = ?",
            (expense_id,),
        ).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Not found"}), 404
        return jsonify(dict(row))

    @app.route("/api/users/<int:user_id>")
    def api_get_user(user_id: int):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required"}), 401

        # VULNERABILITY (A01 - IDOR + A02 Sensitive Data Exposure): Returns password_hash, ssn_last4, api_token
        conn = get_connection(app.config["DATABASE"])
        row = conn.execute(
            "SELECT id, username, password_hash, role, email, ssn_last4, api_token FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        conn.close()
        if not row:
            return jsonify({"error": "Not found"}), 404
        return jsonify(dict(row))

    @app.route("/admin/users")
    def admin_users():
        if not session.get("user_id"):
            return redirect(url_for("login"))

        # VULNERABILITY (A01 - Broken Access Control): Relies on client-controlled cookie instead of server-side role
        if request.cookies.get("role") != "admin":
            return jsonify({"error": "Forbidden: admin role required"}), 403

        conn = get_connection(app.config["DATABASE"])
        users = conn.execute(
            "SELECT id, username, role, email, ssn_last4, password_hash FROM users"
        ).fetchall()
        conn.close()
        return jsonify([dict(u) for u in users])

    @app.route("/receipts")
    def download_receipt():
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required"}), 401

        filename = request.args.get("file", "")
        if not filename:
            return jsonify({"error": "Missing file parameter"}), 400

        # VULNERABILITY (A01 - Path Traversal): Joins unsanitized user input directly to filesystem path
        target_path = os.path.join(app.config["RECEIPTS_DIR"], filename)
        if not os.path.isfile(target_path):
            return jsonify({"error": "Receipt not found"}), 404

        with open(target_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        return make_response(content, 200, {"Content-Type": "text/plain; charset=utf-8"})

    @app.errorhandler(Exception)
    def handle_exception(exc):
        # VULNERABILITY (A05): Exposes full stack trace in HTTP 500 response
        return (
            jsonify(
                {
                    "error": str(exc),
                    "traceback": traceback.format_exc(),
                }
            ),
            500,
        )

    return app


if __name__ == "__main__":
    application = create_app()
    application.run(host="127.0.0.1", port=5001, debug=True)

