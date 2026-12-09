import sqlite3
from pathlib import Path

from werkzeug.security import generate_password_hash


def get_connection(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str, receipts_dir: str | None = None) -> None:
    """Initialize hardened SQLite schema with salted password hashes and audit logging table."""
    db_file = Path(db_path)
    db_file.parent.mkdir(parents=True, exist_ok=True)

    conn = get_connection(db_path)
    cur = conn.cursor()

    cur.executescript(
        """
        DROP TABLE IF EXISTS security_audit_logs;
        DROP TABLE IF EXISTS expenses;
        DROP TABLE IF EXISTS users;

        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'employee',
            email TEXT UNIQUE NOT NULL COLLATE NOCASE,
            ssn_last4 TEXT NOT NULL,
            api_token TEXT NOT NULL
        );

        CREATE TABLE expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT NOT NULL,
            amount REAL NOT NULL,
            notes TEXT NOT NULL,
            receipt_file TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE security_audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            event_type TEXT NOT NULL,
            username TEXT,
            ip_address TEXT,
            detail TEXT NOT NULL
        );
        """
    )

    users = [
        (
            "admin",
            generate_password_hash("Admin@2026!"),
            "admin",
            "admin@acmesec.local",
            "9001",
            "adm-live-secret-token-9981",
        ),
        (
            "alice",
            generate_password_hash("AliceSecure#2026"),
            "employee",
            "alice@acmesec.local",
            "4412",
            "usr-token-alice-1122",
        ),
        (
            "bob",
            generate_password_hash("BobSecure#2026"),
            "employee",
            "bob@acmesec.local",
            "7783",
            "usr-token-bob-3344",
        ),
    ]
    cur.executemany(
        "INSERT INTO users (username, password_hash, role, email, ssn_last4, api_token) VALUES (?, ?, ?, ?, ?, ?)",
        users,
    )

    expenses = [
        (2, "Team Lunch", 45.00, "Client kickoff lunch", "lunch_receipt.txt", "approved"),
        (3, "Executive Travel", 1250.00, "Confidential board trip - VIP", "flight_receipt.txt", "pending"),
        (1, "Security Audit Tooling", 3400.00, "Internal pentest license", "audit_invoice.txt", "approved"),
    ]
    cur.executemany(
        "INSERT INTO expenses (user_id, title, amount, notes, receipt_file, status) VALUES (?, ?, ?, ?, ?, ?)",
        expenses,
    )

    conn.commit()
    conn.close()

    if receipts_dir:
        r_dir = Path(receipts_dir)
        r_dir.mkdir(parents=True, exist_ok=True)
        (r_dir / "lunch_receipt.txt").write_text("Receipt #101 - Team Lunch: $45.00\n", encoding="utf-8")
        (r_dir / "flight_receipt.txt").write_text("Receipt #102 - Flight: $1250.00\n", encoding="utf-8")
        (r_dir / "audit_invoice.txt").write_text("Receipt #103 - Audit Tooling: $3400.00\n", encoding="utf-8")
        (r_dir / "general_receipt.txt").write_text("Receipt #104 - General Expense Receipt\n", encoding="utf-8")
        (r_dir / "office_receipt.txt").write_text("Receipt #105 - Office Supplies Receipt\n", encoding="utf-8")

        secret_file = r_dir.parent / "sandbox_secret.txt"
        secret_file.write_text("INTERNAL_MASTER_KEY=acme-sandbox-secret-do-not-expose\n", encoding="utf-8")

