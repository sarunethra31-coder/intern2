import shutil
import tempfile
from pathlib import Path
from typing import Any

from secure_app.app import create_app as create_secure_app
from secure_app.db import init_db as init_secure_db
from vulnerable_app.app import create_app as create_vuln_app
from vulnerable_app.db import init_db as init_vuln_db

LAB_MODULES: list[dict[str, Any]] = [
    {
        "key": "sqli",
        "owasp": "A03:2021",
        "title": "SQL Injection",
        "risk_level": "Critical",
        "severity_weight": 25,
        "input_label": "Username Payload",
        "default_payload": "admin' -- ",
        "summary": "Tests if crafted SQL syntax in login input bypasses password authentication.",
        "remediation": "Use parameterized SQL queries (?) instead of string formatting.",
    },
    {
        "key": "xss",
        "owasp": "A03:2021",
        "title": "XSS (Cross-Site Scripting)",
        "risk_level": "High",
        "severity_weight": 15,
        "input_label": "Script Payload",
        "default_payload": "<script>alert(1)</script>",
        "summary": "Tests if script tags in search queries execute unescaped in HTML.",
        "remediation": "Enable Jinja2 auto-escaping (no |safe) and enforce Content-Security-Policy.",
    },
    {
        "key": "idor",
        "owasp": "A01:2021",
        "title": "IDOR",
        "risk_level": "High",
        "severity_weight": 15,
        "input_label": "Expense ID",
        "default_payload": "2",
        "summary": "Tests if an employee can read another user's private expense by changing the ID.",
        "remediation": "Verify record ownership (user_id) or admin role on every API request.",
    },
    {
        "key": "bac",
        "owasp": "A01:2021",
        "title": "Privilege Escalation & Path Traversal",
        "risk_level": "Critical",
        "severity_weight": 25,
        "input_label": "File Path Payload",
        "default_payload": "../sandbox_secret.txt",
        "summary": "Tests cookie role tampering (role=admin) and ../ directory traversal on receipts.",
        "remediation": "Enforce server-side DB roles and canonical Path.is_relative_to() checks.",
    },
    {
        "key": "csrf",
        "owasp": "A05:2021",
        "title": "CSRF",
        "risk_level": "Medium",
        "severity_weight": 8,
        "input_label": "Forged Expense Title",
        "default_payload": "Unauthorized Gift Card",
        "summary": "Tests if state-changing expense creation succeeds without a CSRF token.",
        "remediation": "Validate per-session CSRF tokens and set SameSite=Lax on cookies.",
    },
    {
        "key": "auth",
        "owasp": "A07:2021",
        "title": "Authentication & Cryptographic Failures",
        "risk_level": "Medium",
        "severity_weight": 7,
        "input_label": "Weak Password",
        "default_payload": "12",
        "summary": "Tests weak password acceptance, unsalted MD5 hashing, and missing brute-force rate limits.",
        "remediation": "Enforce strong password rules, salted scrypt/PBKDF2 hashes, and HTTP 429 rate limits.",
    },
    {
        "key": "misconfig",
        "owasp": "A05:2021",
        "title": "Security Misconfiguration & Audit Logging",
        "risk_level": "Low",
        "severity_weight": 5,
        "input_label": "Probe Username",
        "default_payload": "attacker_probe",
        "summary": "Tests security response headers (CSP, X-Frame-Options, nosniff) and audit logging.",
        "remediation": "Disable DEBUG mode, apply security headers, and log security events.",
    },
]


def score_to_risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def calculate_assessment(
    results_by_key: dict[str, dict[str, Any]],
    target: str = "secured",
) -> dict[str, Any]:
    """Calculate real security counts and severity-weighted risk score (0-100)."""
    total_tests = len(LAB_MODULES)
    tested_count = 0
    vulnerable_count = 0
    protected_count = 0
    tested_weight = 0
    vulnerable_weight = 0

    for mod in LAB_MODULES:
        res = results_by_key.get(mod["key"])
        if not res:
            continue

        tested_count += 1
        weight = mod["severity_weight"]
        tested_weight += weight

        if target == "vulnerable":
            is_vuln = bool(res["vulnerable"]["is_vulnerable"])
        else:
            is_vuln = not bool(res["secured"]["is_protected"])

        if is_vuln:
            vulnerable_count += 1
            vulnerable_weight += weight
        else:
            protected_count += 1

    not_tested_count = total_tests - tested_count
    complete = tested_count == total_tests
    risk_score = round((vulnerable_weight / tested_weight) * 100) if tested_weight > 0 else 0
    risk_level = score_to_risk_level(risk_score) if complete else "Incomplete Assessment"

    return {
        "target": target,
        "total_tests": total_tests,
        "total_tested": tested_count,
        "vulnerable_count": vulnerable_count,
        "protected_count": protected_count,
        "not_tested_count": not_tested_count,
        "complete": complete,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "score_band": score_to_risk_level(risk_score) if tested_count > 0 else "Low",
    }


def _create_sandbox_clients(
    work_dir: Path,
    template_vuln_db: Path | None = None,
    template_vuln_receipts: Path | None = None,
    template_sec_db: Path | None = None,
    template_sec_receipts: Path | None = None,
):
    vuln_db = work_dir / "vuln.db"
    vuln_receipts = work_dir / "vuln_receipts"
    if template_vuln_db and template_vuln_receipts:
        shutil.copy2(template_vuln_db, vuln_db)
        shutil.copytree(template_vuln_receipts, vuln_receipts)
        shutil.copy2(template_vuln_receipts.parent / "sandbox_secret.txt", work_dir / "sandbox_secret.txt")
    else:
        init_vuln_db(str(vuln_db), str(vuln_receipts))

    vuln_app = create_vuln_app(
        {"TESTING": True, "DATABASE": str(vuln_db), "RECEIPTS_DIR": str(vuln_receipts)}
    )

    sec_db = work_dir / "sec.db"
    sec_receipts = work_dir / "sec_receipts"
    if template_sec_db and template_sec_receipts:
        shutil.copy2(template_sec_db, sec_db)
        shutil.copytree(template_sec_receipts, sec_receipts)
        shutil.copy2(template_sec_receipts.parent / "sandbox_secret.txt", work_dir / "sandbox_secret.txt")
    else:
        init_secure_db(str(sec_db), str(sec_receipts))

    sec_app = create_secure_app(
        {"TESTING": True, "DATABASE": str(sec_db), "RECEIPTS_DIR": str(sec_receipts)}
    )
    return vuln_app.test_client(), sec_app.test_client()


def _execute_check(module: dict[str, Any], user_input: str, v_client, s_client) -> dict[str, Any]:
    key = module["key"]

    if key == "sqli":
        v_resp = v_client.post(
            "/login",
            data={"username": user_input, "password": "wrong_password"},
            follow_redirects=False,
        )
        v_is_vuln = v_resp.status_code == 302 and "/dashboard" in v_resp.headers.get("Location", "")
        v_detail = (
            f"HTTP {v_resp.status_code}: Login bypassed without valid password."
            if v_is_vuln
            else f"HTTP {v_resp.status_code}: Login failed or SQL error."
        )

        s_resp = s_client.post(
            "/login",
            data={"username": user_input, "password": "wrong_password"},
            follow_redirects=False,
        )
        s_is_protected = s_resp.status_code in (200, 429) and b"Invalid username or password." in s_resp.data
        s_detail = f"HTTP {s_resp.status_code}: Login rejected by parameterized query."

    elif key == "xss":
        v_client.post("/login", data={"username": "alice", "password": "password123"})
        v_resp = v_client.get("/search", query_string={"q": user_input})
        v_is_vuln = v_resp.status_code == 200 and user_input.encode() in v_resp.data
        v_detail = (
            f"HTTP {v_resp.status_code}: Unescaped script reflected in HTML."
            if v_is_vuln
            else f"HTTP {v_resp.status_code}: Payload not reflected."
        )

        s_client.post("/login", data={"username": "alice", "password": "AliceSecure#2026"})
        s_resp = s_client.get("/search", query_string={"q": user_input})
        s_is_protected = (
            s_resp.status_code == 200
            and user_input.encode() not in s_resp.data
            and "Content-Security-Policy" in s_resp.headers
        )
        s_detail = f"HTTP {s_resp.status_code}: Payload HTML-escaped and CSP enforced."

    elif key == "idor":
        try:
            target_id = int(user_input)
        except ValueError:
            target_id = 2
        v_client.post("/login", data={"username": "alice", "password": "password123"})
        v_resp = v_client.get(f"/api/expenses/{target_id}")
        v_json = v_resp.get_json(silent=True) or {}
        v_is_vuln = v_resp.status_code == 200 and v_json.get("user_id") != 2
        v_detail = (
            f"HTTP {v_resp.status_code}: Alice accessed user #{v_json.get('user_id')}'s expense."
            if v_is_vuln
            else f"HTTP {v_resp.status_code}: Returned own or missing expense."
        )

        s_client.post("/login", data={"username": "alice", "password": "AliceSecure#2026"})
        s_resp = s_client.get(f"/api/expenses/{target_id}")
        s_is_protected = s_resp.status_code == 403 or target_id == 1
        s_detail = f"HTTP {s_resp.status_code}: Ownership verified before returning data."

    elif key == "bac":
        v_client.post("/login", data={"username": "alice", "password": "password123"})
        v_client.set_cookie("role", "admin")
        v_admin = v_client.get("/admin/users")
        v_trav = v_client.get("/receipts", query_string={"file": user_input})
        v_is_vuln = v_admin.status_code == 200 or (v_trav.status_code == 200 and b"INTERNAL_MASTER_KEY" in v_trav.data)
        v_detail = f"Admin cookie -> HTTP {v_admin.status_code}; Traversal -> HTTP {v_trav.status_code}."

        s_client.post("/login", data={"username": "alice", "password": "AliceSecure#2026"})
        s_client.set_cookie("role", "admin")
        s_admin = s_client.get("/admin/users")
        s_trav = s_client.get("/receipts", query_string={"file": user_input})
        s_is_protected = s_admin.status_code == 403 and s_trav.status_code in (400, 403)
        s_detail = f"Admin cookie -> HTTP {s_admin.status_code}; Traversal -> HTTP {s_trav.status_code} blocked."

    elif key == "csrf":
        v_client.post("/login", data={"username": "alice", "password": "password123"})
        v_resp = v_client.post(
            "/expenses/new",
            data={"title": user_input, "amount": "250.00", "notes": "Forged without CSRF"},
            follow_redirects=False,
        )
        v_is_vuln = v_resp.status_code == 302
        v_detail = f"HTTP {v_resp.status_code}: Forged request accepted without CSRF token."

        s_client.post("/login", data={"username": "alice", "password": "AliceSecure#2026"})
        s_resp = s_client.post(
            "/expenses/new",
            data={"title": user_input, "amount": "250.00", "notes": "Forged without CSRF"},
            follow_redirects=False,
        )
        s_is_protected = s_resp.status_code == 403
        s_detail = f"HTTP {s_resp.status_code}: Missing CSRF token rejected."

    elif key == "auth":
        v_reg = v_client.post(
            "/register",
            data={"username": "demo_weak", "email": "weak@acmesec.local", "password": user_input},
            follow_redirects=False,
        )
        v_fail = None
        for _ in range(6):
            v_fail = v_client.post("/login", data={"username": "alice", "password": "wrong"})
        v_is_vuln = v_reg.status_code == 302 and v_fail is not None and v_fail.status_code == 200
        v_detail = f"Weak password -> HTTP {v_reg.status_code}; 6th bad login -> HTTP {v_fail.status_code if v_fail else '?'}."

        s_reg = s_client.post(
            "/register",
            data={"username": "demo_weak", "email": "weak@acmesec.local", "password": user_input},
            follow_redirects=False,
        )
        s_fail = None
        for _ in range(6):
            s_fail = s_client.post("/login", data={"username": "bob", "password": "wrong"})
        s_is_protected = s_reg.status_code == 400 and s_fail is not None and s_fail.status_code == 429
        s_detail = f"Weak password -> HTTP {s_reg.status_code}; 6th bad login -> HTTP {s_fail.status_code if s_fail else '?'} rate-limited."

    else:  # misconfig
        v_login = v_client.post("/login", data={"username": user_input, "password": "wrong"})
        missing_hdrs = [
            h for h in ("Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options")
            if h not in v_login.headers
        ]
        v_is_vuln = len(missing_hdrs) == 3
        v_detail = f"Missing {len(missing_hdrs)}/3 security headers; no audit log recorded."

        s_login = s_client.post("/login", data={"username": user_input, "password": "wrong"})
        s_client.post("/login", data={"username": "admin", "password": "Admin@2026!"})
        logs_resp = s_client.get("/admin/audit-logs")
        logs = logs_resp.get_json(silent=True) or []
        has_audit = any(entry.get("username") == user_input for entry in logs)
        s_is_protected = (
            "Content-Security-Policy" in s_login.headers
            and s_login.headers.get("X-Frame-Options") == "DENY"
            and s_login.headers.get("X-Content-Type-Options") == "nosniff"
            and has_audit
        )
        s_detail = "Security headers present and failure logged to audit trail."

    return {
        "key": key,
        "owasp": module["owasp"],
        "title": module["title"],
        "risk_level": module["risk_level"],
        "severity_weight": module["severity_weight"],
        "payload": user_input,
        "vulnerable": {
            "status": "VULNERABLE" if v_is_vuln else "PROTECTED",
            "is_vulnerable": v_is_vuln,
            "detail": v_detail,
        },
        "secured": {
            "status": "PROTECTED" if s_is_protected else "VULNERABLE",
            "is_protected": s_is_protected,
            "detail": s_detail,
        },
    }


def run_lab_exercise(key: str, payload: str | None = None) -> dict[str, Any]:
    """Run a safe local sandbox comparison for one OWASP vulnerability module."""
    module = next((m for m in LAB_MODULES if m["key"] == key), None)
    if module is None:
        raise KeyError(f"Unknown lab module: {key}")

    user_input = module["default_payload"] if payload is None or not str(payload).strip() else str(payload)

    with tempfile.TemporaryDirectory() as tmp_dir:
        v_client, s_client = _create_sandbox_clients(Path(tmp_dir))
        return _execute_check(module, user_input, v_client, s_client)


def run_all_lab_exercises(payloads: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """Run all 7 OWASP checks in isolated sandboxes from a single template DB initialization."""
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        tpl_vuln_dir = root / "_tpl_vuln"
        tpl_vuln_dir.mkdir()
        tpl_vuln_db = tpl_vuln_dir / "vuln.db"
        tpl_vuln_receipts = tpl_vuln_dir / "receipts"
        init_vuln_db(str(tpl_vuln_db), str(tpl_vuln_receipts))

        tpl_sec_dir = root / "_tpl_sec"
        tpl_sec_dir.mkdir()
        tpl_sec_db = tpl_sec_dir / "sec.db"
        tpl_sec_receipts = tpl_sec_dir / "receipts"
        init_secure_db(str(tpl_sec_db), str(tpl_sec_receipts))

        for mod in LAB_MODULES:
            key = mod["key"]
            work_dir = root / key
            work_dir.mkdir()
            v_client, s_client = _create_sandbox_clients(
                work_dir,
                template_vuln_db=tpl_vuln_db,
                template_vuln_receipts=tpl_vuln_receipts,
                template_sec_db=tpl_sec_db,
                template_sec_receipts=tpl_sec_receipts,
            )
            custom_payload = payloads.get(key) if payloads else None
            user_input = (
                mod["default_payload"]
                if custom_payload is None or not str(custom_payload).strip()
                else str(custom_payload)
            )
            results.append(_execute_check(mod, user_input, v_client, s_client))
    return results
