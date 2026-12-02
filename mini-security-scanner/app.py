"""
app.py
Mini Security Assessment Web App.

A small Flask application that accepts a target URL (authorized lab target
only, e.g. OWASP Juice Shop / DVWA) and runs basic vulnerability checks:
- Missing security headers
- Reflected SQL Injection (error-based)
- Reflected XSS

Results are shown with a risk level and remediation suggestions, and can be
exported as a Markdown or PDF report.
"""

import os
from flask import Flask, render_template, request, send_file, flash, redirect, url_for

from scanner import run_full_scan
from report_generator import generate_markdown_report, generate_pdf_report

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev-secret-key-change-me")

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

# In-memory store for the most recent scan result (simple demo app; a real
# app would use a database).
LAST_RESULT = {}


@app.route("/", methods=["GET", "POST"])
def index():
    global LAST_RESULT

    if request.method == "POST":
        target_url = request.form.get("target_url", "").strip()

        if not target_url:
            flash("Please enter a target URL.", "error")
            return redirect(url_for("index"))

        if not (target_url.startswith("http://") or target_url.startswith("https://")):
            target_url = "http://" + target_url

        result = run_full_scan(target_url)
        LAST_RESULT = result

        if not result["reachable"]:
            flash(f"Could not reach target: {result.get('error')}", "error")
            return render_template("index.html", result=None)

        return render_template("index.html", result=result)

    return render_template("index.html", result=None)


@app.route("/download/markdown")
def download_markdown():
    if not LAST_RESULT:
        flash("Run a scan first before downloading a report.", "error")
        return redirect(url_for("index"))
    path = generate_markdown_report(LAST_RESULT, REPORTS_DIR)
    return send_file(path, as_attachment=True)


@app.route("/download/pdf")
def download_pdf():
    if not LAST_RESULT:
        flash("Run a scan first before downloading a report.", "error")
        return redirect(url_for("index"))
    path = generate_pdf_report(LAST_RESULT, REPORTS_DIR)
    return send_file(path, as_attachment=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
