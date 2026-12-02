# Mini Security Assessment Web App

A small Flask web application that performs basic automated vulnerability
checks on a **target URL you are authorized to test** (e.g. OWASP Juice
Shop, DVWA, or your own lab application), and produces a clear report with
findings, risk level, and remediation suggestions.

> ⚠️ **Authorized use only.** Never point this tool at a website you do
> not own or do not have explicit written permission to test. Running
> active security scans against third-party systems without authorization
> is illegal in most jurisdictions.

## What it checks

1. **Missing / weak security headers** — `Content-Security-Policy`,
   `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`,
   `Referrer-Policy`, `Permissions-Policy`, plus information-disclosure
   headers (`Server`, `X-Powered-By`).
2. **Reflected SQL Injection** — injects common SQLi payloads into every
   query-string parameter and looks for database error signatures
   (MySQL, PostgreSQL, SQLite, MSSQL, Oracle, Hibernate, etc.) reflected
   in the response.
3. **Reflected XSS** — injects a unique marker payload into every
   query-string parameter and checks whether it's reflected back
   unescaped in the HTML response.

Each finding is tagged with a severity (High / Medium / Low), and the
overall target is given a **risk level** based on the combined findings.
Every finding includes a plain-English **fix suggestion**.

## Running it

```bash
pip install -r requirements.txt
python app.py
```

Then open the forwarded port (5000) in your browser, or
`http://localhost:5000` if running locally.

Enter a target URL **with a query parameter** so the SQLi/XSS checks have
something to inject into, for example:

```
http://localhost:3000/#/search?q=test
```

(Juice Shop route) or `http://localhost/dvwa/vulnerabilities/sqli/?id=1`
for DVWA.

## Generating a report

After a scan completes, click **Download Markdown Report** or
**Download PDF Report** on the results page. Reports are also saved to
the `reports/` folder.

## Project structure

```
mini-security-scanner/
├── app.py                 # Flask routes
├── scanner.py              # Header / SQLi / XSS check logic
├── report_generator.py     # Markdown + PDF report builder
├── templates/
│   ├── base.html
│   └── index.html
├── reports/                 # Generated reports land here
├── requirements.txt
└── README.md
```

## Disclaimer

This tool performs lightweight, non-destructive checks intended for
learning and authorized security assessments. It is **not** a substitute
for a full penetration test or a commercial vulnerability scanner, and a
clean scan result does not guarantee an application is secure.
