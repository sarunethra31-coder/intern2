import html
import re
from pathlib import Path
from typing import Any

from flask import (
    Flask,
    abort,
    jsonify,
    make_response,
    render_template,
    render_template_string,
    request,
)
from werkzeug.middleware.dispatcher import DispatcherMiddleware
from werkzeug.serving import run_simple

from lab_runner import (
    LAB_MODULES,
    calculate_assessment,
    run_all_lab_exercises,
    run_lab_exercise,
)
from secure_app.app import create_app as create_secure_app
from vulnerable_app.app import create_app as create_vuln_app

BASE_DIR = Path(__file__).resolve().parent
DOCS_DIR = BASE_DIR / "docs"

REPORT_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{{ title }}</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; max-width: 940px; margin: 32px auto; padding: 0 20px; background: #f8fafc; color: #1e293b; line-height: 1.65; }
    .topbar { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; font-size: 14px; }
    .topbar a { color: #2563eb; text-decoration: none; font-weight: 600; margin-right: 16px; }
    .doc { background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; box-shadow: 0 1px 3px rgba(0,0,0,0.04); }
    h1, h2, h3 { color: #0f172a; margin-top: 24px; }
    h1 { border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }
    pre { background: #0f172a; color: #f8fafc; border-radius: 8px; padding: 14px 16px; overflow-x: auto; font-family: ui-monospace, Consolas, monospace; font-size: 13px; line-height: 1.5; }
    code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-family: ui-monospace, Consolas, monospace; font-size: 13px; }
    pre code { background: transparent; padding: 0; color: inherit; }
    table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 14px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }
    th { background: #f1f5f9; font-weight: 600; }
    hr { border: none; border-top: 2px solid #e2e8f0; margin: 36px 0; }
    @media print {
      body { background: #fff; margin: 0; }
      .topbar { display: none; }
      .doc { border: none; box-shadow: none; padding: 0; }
    }
  </style>
</head>
<body>
  <div class="topbar">
    <div>
      <a href="/">&larr; Security Dashboard</a>
      <a href="/submission-report">Combined Report</a>
      <a href="/download/submission-report.md">Download .md</a>
    </div>
    <span style="color:#64748b;">Tip: Use Ctrl+P / Print to save as PDF</span>
  </div>
  <div class="doc">
    {{ body_html | safe }}
  </div>
</body>
</html>
"""


def _format_inline_md(escaped_text: str) -> str:
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped_text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r'<a href="\2">\1</a>', text)
    return text


def render_markdown_to_html(md_text: str) -> str:
    """Safely render basic Markdown (headings, code fences, tables, lists) to HTML."""
    lines = md_text.splitlines()
    out: list[str] = []
    in_code = False
    in_list = False
    in_table = False

    def close_blocks():
        nonlocal in_list, in_table
        if in_list:
            out.append("</ul>")
            in_list = False
        if in_table:
            out.append("</tbody></table>")
            in_table = False

    for line in lines:
        if line.strip().startswith("```"):
            close_blocks()
            if not in_code:
                out.append("<pre><code>")
                in_code = True
            else:
                out.append("</code></pre>")
                in_code = False
            continue

        if in_code:
            out.append(html.escape(line))
            continue

        stripped = line.strip()
        if not stripped:
            close_blocks()
            continue

        if stripped == "---":
            close_blocks()
            out.append("<hr>")
            continue

        if stripped.startswith("|") and stripped.endswith("|"):
            if in_list:
                out.append("</ul>")
                in_list = False
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            if not in_table:
                out.append("<table><thead><tr>")
                for c in cells:
                    out.append(f"<th>{_format_inline_md(html.escape(c))}</th>")
                out.append("</tr></thead><tbody>")
                in_table = True
            else:
                out.append("<tr>")
                for c in cells:
                    out.append(f"<td>{_format_inline_md(html.escape(c))}</td>")
                out.append("</tr>")
            continue

        if in_table:
            out.append("</tbody></table>")
            in_table = False

        if stripped.startswith("#"):
            close_blocks()
            level = len(stripped) - len(stripped.lstrip("#"))
            level = max(1, min(level, 4))
            content = _format_inline_md(html.escape(stripped[level:].strip()))
            out.append(f"<h{level}>{content}</h{level}>")
            continue

        if stripped.startswith("- ") or re.match(r"^\d+\.\s+", stripped):
            if not in_list:
                out.append("<ul>")
                in_list = True
            item_text = re.sub(r"^(?:-\s+|\d+\.\s+)", "", stripped)
            out.append(f"<li>{_format_inline_md(html.escape(item_text))}</li>")
            continue

        close_blocks()
        out.append(f"<p>{_format_inline_md(html.escape(stripped))}</p>")

    close_blocks()
    if in_code:
        out.append("</code></pre>")
    return "\n".join(out)


def _combined_markdown() -> str:
    docs = sorted(DOCS_DIR.glob("*.md"))
    sections = [p.read_text(encoding="utf-8") for p in docs]
    return "\n\n---\n\n".join(sections)


def create_portal_app() -> Flask:
    portal = Flask(
        __name__,
        template_folder=str(BASE_DIR / "portal_templates"),
        static_folder=str(BASE_DIR / "portal_static"),
        static_url_path="/static",
    )

    state: dict[str, Any] = {
        "target": "secured",
        "results_by_key": {},
    }

    def _current_assessment() -> dict[str, Any]:
        return calculate_assessment(state["results_by_key"], state["target"])

    @portal.route("/")
    def home():
        docs = sorted(p.name for p in DOCS_DIR.glob("*.md"))
        return render_template(
            "lab_dashboard.html",
            modules=LAB_MODULES,
            docs=docs,
            results_by_key=state["results_by_key"],
            assessment=_current_assessment(),
        )

    @portal.route("/lab/run/<key>", methods=["POST"])
    def lab_run_form(key: str):
        payload = request.form.get("payload", "")
        try:
            res = run_lab_exercise(key, payload)
        except KeyError:
            abort(404)
        state["results_by_key"][key] = res
        docs = sorted(p.name for p in DOCS_DIR.glob("*.md"))
        return render_template(
            "lab_dashboard.html",
            modules=LAB_MODULES,
            docs=docs,
            results_by_key=state["results_by_key"],
            assessment=_current_assessment(),
        )

    @portal.route("/api/lab/test/<key>", methods=["POST"])
    def api_lab_test(key: str):
        data = request.get_json(silent=True) or {}
        payload = data.get("payload")
        target = data.get("target")
        if target in {"secured", "vulnerable"}:
            state["target"] = target
        try:
            res = run_lab_exercise(key, payload)
        except KeyError:
            return jsonify({"error": "Unknown lab module"}), 404
        state["results_by_key"][key] = res
        return jsonify({**res, "assessment": _current_assessment()})

    @portal.route("/api/lab/run-all", methods=["POST"])
    def api_lab_run_all():
        data = request.get_json(silent=True) or {}
        target = data.get("target")
        if target in {"secured", "vulnerable"}:
            state["target"] = target
        payloads = data.get("payloads") if isinstance(data.get("payloads"), dict) else None
        results = run_all_lab_exercises(payloads)
        for res in results:
            state["results_by_key"][res["key"]] = res
        return jsonify({"results": results, "assessment": _current_assessment()})

    @portal.route("/api/lab/reset", methods=["POST"])
    def api_lab_reset():
        data = request.get_json(silent=True) or {}
        target = data.get("target")
        if target in {"secured", "vulnerable"}:
            state["target"] = target
        state["results_by_key"] = {}
        return jsonify({"assessment": _current_assessment()})

    @portal.route("/api/lab/target", methods=["POST"])
    def api_lab_target():
        data = request.get_json(silent=True) or {}
        target = data.get("target")
        if target not in {"secured", "vulnerable"}:
            return jsonify({"error": "Invalid target"}), 400
        state["target"] = target
        return jsonify(
            {
                "assessment": _current_assessment(),
                "results_by_key": state["results_by_key"],
            }
        )

    @portal.route("/reports/<filename>")
    def view_report(filename: str):
        target = (DOCS_DIR / filename).resolve()
        if not target.is_relative_to(DOCS_DIR.resolve()) or not target.is_file():
            abort(404)
        body_html = render_markdown_to_html(target.read_text(encoding="utf-8"))
        return render_template_string(REPORT_HTML, title=filename, body_html=body_html)

    @portal.route("/submission-report")
    def submission_report():
        body_html = render_markdown_to_html(_combined_markdown())
        return render_template_string(
            REPORT_HTML,
            title="Web Application Security — Complete Submission Report",
            body_html=body_html,
        )

    @portal.route("/download/submission-report.md")
    def download_submission_markdown():
        resp = make_response(_combined_markdown(), 200)
        resp.headers["Content-Type"] = "text/markdown; charset=utf-8"
        resp.headers["Content-Disposition"] = 'attachment; filename="Web_Application_Security_Submission.md"'
        return resp

    return portal


def build_wsgi_app() -> DispatcherMiddleware:
    portal_app = create_portal_app()
    vuln_app = create_vuln_app({"SESSION_COOKIE_NAME": "vuln_session"})
    secure_app = create_secure_app({"SESSION_COOKIE_NAME": "secure_session"})
    return DispatcherMiddleware(
        portal_app,
        {
            "/vulnerable": vuln_app,
            "/secure": secure_app,
        },
    )


if __name__ == "__main__":
    run_simple("127.0.0.1", 5000, build_wsgi_app(), use_reloader=False, use_debugger=False)
