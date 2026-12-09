from werkzeug.test import Client

from lab_portal import build_wsgi_app


def test_unified_portal_routes():
    client = Client(build_wsgi_app())

    home = client.get("/")
    assert home.status_code == 200
    assert b"Web Application Security Lab" in home.data
    assert b"/secure/" in home.data
    assert b"/vulnerable/" in home.data

    vuln_login = client.get("/vulnerable/login")
    assert vuln_login.status_code == 200
    assert b'action="/vulnerable/login"' in vuln_login.data

    secure_login = client.get("/secure/login")
    assert secure_login.status_code == 200
    assert b'action="/secure/login"' in secure_login.data

    report = client.get("/reports/01_OWASP_Analysis.md")
    assert report.status_code == 200
    assert b"OWASP Top 10" in report.data

    combined = client.get("/submission-report")
    assert combined.status_code == 200
    assert b"Vulnerability Assessment Report" in combined.data

    download = client.get("/download/submission-report.md")
    assert download.status_code == 200
    assert b"Web_Application_Security_Submission.md" in download.headers.get("Content-Disposition", "").encode()

    traversal = client.get("/reports/..%2FREADME.md")
    assert traversal.status_code == 404


def test_security_testing_dashboard_and_lab_runner():
    client = Client(build_wsgi_app())

    home = client.get("/")
    assert home.status_code == 200
    assert b"OWASP Testing Dashboard" in home.data
    assert b"SQL Injection" in home.data
    assert b"Cross-Site Scripting" in home.data
    assert b"NOT TESTED" in home.data
    assert b"Incomplete Assessment" in home.data
    assert b"Test All" in home.data

    # Partial single test on vulnerable target stays Incomplete Assessment with 100 partial score
    sqli = client.post(
        "/api/lab/test/sqli",
        json={"payload": "alice' -- ", "target": "vulnerable"},
    )
    assert sqli.status_code == 200
    sqli_json = sqli.get_json()
    assert sqli_json["vulnerable"]["status"] == "VULNERABLE"
    assert sqli_json["secured"]["status"] == "PROTECTED"
    assert sqli_json["assessment"]["total_tested"] == 1
    assert sqli_json["assessment"]["vulnerable_count"] == 1
    assert sqli_json["assessment"]["not_tested_count"] == 6
    assert sqli_json["assessment"]["complete"] is False
    assert sqli_json["assessment"]["risk_level"] == "Incomplete Assessment"
    assert sqli_json["assessment"]["risk_score"] == 100

    # Retest button appears on rendered page once tested
    home_after_one = client.get("/")
    assert b"Retest" in home_after_one.data

    # Run all 7 OWASP sandbox checks on vulnerable target -> Critical (100)
    run_all_vuln = client.post("/api/lab/run-all", json={"target": "vulnerable"})
    assert run_all_vuln.status_code == 200
    vuln_data = run_all_vuln.get_json()
    results = vuln_data["results"]
    assert len(results) == 7
    assert all(r["vulnerable"]["status"] == "VULNERABLE" for r in results)
    assert all(r["secured"]["status"] == "PROTECTED" for r in results)
    assert vuln_data["assessment"]["complete"] is True
    assert vuln_data["assessment"]["total_tested"] == 7
    assert vuln_data["assessment"]["vulnerable_count"] == 7
    assert vuln_data["assessment"]["risk_score"] == 100
    assert vuln_data["assessment"]["risk_level"] == "Critical"

    # Switching to secured target recalculates real score to 0 / Low
    switched = client.post("/api/lab/target", json={"target": "secured"})
    assert switched.status_code == 200
    sec_assessment = switched.get_json()["assessment"]
    assert sec_assessment["complete"] is True
    assert sec_assessment["protected_count"] == 7
    assert sec_assessment["vulnerable_count"] == 0
    assert sec_assessment["risk_score"] == 0
    assert sec_assessment["risk_level"] == "Low"

    # Reset clears counts and restores Incomplete Assessment
    reset_resp = client.post("/api/lab/reset", json={"target": "secured"})
    assert reset_resp.status_code == 200
    reset_assess = reset_resp.get_json()["assessment"]
    assert reset_assess["total_tested"] == 0
    assert reset_assess["not_tested_count"] == 7
    assert reset_assess["risk_level"] == "Incomplete Assessment"
    assert reset_assess["risk_score"] == 0

    # No-JS form fallback works
    form_fallback = client.post("/lab/run/xss", data={"payload": "<script>alert(1)</script>"})
    assert form_fallback.status_code == 200
    assert b"VULNERABLE" in form_fallback.data
    assert b"PROTECTED" in form_fallback.data


def test_risk_score_severity_weighting():
    from lab_runner import calculate_assessment

    # Mark only Critical SQLi (25) + High XSS (15) as vulnerable out of 100 total weight -> 40 (Medium)
    mock_results = {
        "sqli": {"vulnerable": {"is_vulnerable": True}, "secured": {"is_protected": False}},
        "xss": {"vulnerable": {"is_vulnerable": True}, "secured": {"is_protected": False}},
        "idor": {"vulnerable": {"is_vulnerable": False}, "secured": {"is_protected": True}},
        "bac": {"vulnerable": {"is_vulnerable": False}, "secured": {"is_protected": True}},
        "csrf": {"vulnerable": {"is_vulnerable": False}, "secured": {"is_protected": True}},
        "auth": {"vulnerable": {"is_vulnerable": False}, "secured": {"is_protected": True}},
        "misconfig": {"vulnerable": {"is_vulnerable": False}, "secured": {"is_protected": True}},
    }
    assess = calculate_assessment(mock_results, target="secured")
    assert assess["complete"] is True
    assert assess["vulnerable_count"] == 2
    assert assess["protected_count"] == 5
    assert assess["risk_score"] == 40
    assert assess["risk_level"] == "Medium"

