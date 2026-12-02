"""
scanner.py
Core security assessment logic for the Mini Security Assessment Web App.

IMPORTANT: Only run this against targets you own or are explicitly
authorized to test (e.g. OWASP Juice Shop, DVWA, or your own lab app).
Scanning third-party sites without permission is illegal in most
jurisdictions.
"""

import requests
from urllib.parse import urlparse, urljoin, parse_qs, urlencode, urlunparse
from datetime import datetime, timezone

requests.packages.urllib3.disable_warnings() if hasattr(requests, "packages") else None

TIMEOUT = 8

# ---------------------------------------------------------------------------
# Security header checks
# ---------------------------------------------------------------------------
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "Medium",
        "advice": "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' to force HTTPS and prevent downgrade/MITM attacks.",
    },
    "Content-Security-Policy": {
        "severity": "High",
        "advice": "Add a Content-Security-Policy header to restrict which scripts/styles/resources can load, mitigating XSS impact.",
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "advice": "Add 'X-Content-Type-Options: nosniff' to stop browsers from MIME-sniffing responses away from the declared content type.",
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "advice": "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' (or a frame-ancestors CSP directive) to prevent clickjacking.",
    },
    "Referrer-Policy": {
        "severity": "Low",
        "advice": "Add a 'Referrer-Policy' header (e.g. 'strict-origin-when-cross-origin') to limit referrer data leakage.",
    },
    "Permissions-Policy": {
        "severity": "Low",
        "advice": "Add a 'Permissions-Policy' header to explicitly disable unused browser features (camera, geolocation, etc.).",
    },
}


def check_headers(url):
    """Check response headers for common missing security headers."""
    findings = []
    try:
        resp = requests.get(url, timeout=TIMEOUT, verify=False, allow_redirects=True)
        headers = resp.headers
        for header, meta in SECURITY_HEADERS.items():
            if header not in headers:
                findings.append({
                    "check": "Missing Security Header",
                    "detail": f"'{header}' header is missing.",
                    "severity": meta["severity"],
                    "suggestion": meta["advice"],
                })
        server = headers.get("Server")
        if server:
            findings.append({
                "check": "Information Disclosure",
                "detail": f"'Server' header exposes: {server}",
                "severity": "Low",
                "suggestion": "Suppress or generalize the 'Server' header to avoid revealing software/version info to attackers.",
            })
        x_powered = headers.get("X-Powered-By")
        if x_powered:
            findings.append({
                "check": "Information Disclosure",
                "detail": f"'X-Powered-By' header exposes: {x_powered}",
                "severity": "Low",
                "suggestion": "Remove the 'X-Powered-By' header to avoid revealing the backend framework.",
            })
        return {"ok": True, "status_code": resp.status_code, "findings": findings}
    except requests.exceptions.RequestException as e:
        return {"ok": False, "error": str(e), "findings": []}


# ---------------------------------------------------------------------------
# SQL Injection test (error-based, non-destructive)
# ---------------------------------------------------------------------------
SQLI_PAYLOADS = ["'", "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1"]

SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "sqlite3.operationalerror",
    "pg_query():",
    "sql syntax.*mysql",
    "org.hibernate",
    "ora-01756",
    "microsoft odbc",
    "sqlstate",
]


def test_sqli(url):
    """Append SQLi payloads to each query-string parameter and look for
    SQL error signatures reflected in the response. Non-destructive."""
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        return {
            "ok": True,
            "tested": False,
            "findings": [],
            "note": "No query parameters found on the given URL, so parameter-based SQLi testing was skipped. "
                    "Try supplying a URL with query parameters (e.g. ?id=1), or test a login form manually.",
        }

    for param in params:
        for payload in SQLI_PAYLOADS:
            test_params = {k: v[0] for k, v in params.items()}
            test_params[param] = payload
            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))
            try:
                resp = requests.get(test_url, timeout=TIMEOUT, verify=False)
                body_lower = resp.text.lower()
                for sig in SQL_ERROR_SIGNATURES:
                    if sig in body_lower:
                        findings.append({
                            "check": "Possible SQL Injection",
                            "detail": f"Parameter '{param}' with payload {payload!r} triggered a database "
                                      f"error signature ('{sig}') in the response.",
                            "severity": "High",
                            "suggestion": "Use parameterized queries / prepared statements for all database "
                                          "access. Never concatenate user input into SQL strings. Validate "
                                          "and type-check all input server-side.",
                        })
                        break
            except requests.exceptions.RequestException:
                continue

    return {"ok": True, "tested": True, "findings": findings}


# ---------------------------------------------------------------------------
# Reflected XSS test (non-destructive)
# ---------------------------------------------------------------------------
XSS_MARKER = "sectestXSS123"
XSS_PAYLOADS = [
    f"<script>{XSS_MARKER}</script>",
    f"<img src=x onerror={XSS_MARKER}>",
    f"\"><svg onload={XSS_MARKER}>",
]


def test_xss(url):
    """Inject a unique marker payload into each query-string parameter and
    check whether it is reflected back unescaped in the HTML response."""
    findings = []
    parsed = urlparse(url)
    params = parse_qs(parsed.query)

    if not params:
        return {
            "ok": True,
            "tested": False,
            "findings": [],
            "note": "No query parameters found on the given URL, so parameter-based XSS testing was skipped. "
                    "Try supplying a URL with a query parameter (e.g. ?q=test), such as a search page.",
        }

    for param in params:
        for payload in XSS_PAYLOADS:
            test_params = {k: v[0] for k, v in params.items()}
            test_params[param] = payload
            new_query = urlencode(test_params)
            test_url = urlunparse(parsed._replace(query=new_query))
            try:
                resp = requests.get(test_url, timeout=TIMEOUT, verify=False)
                if payload in resp.text:
                    findings.append({
                        "check": "Possible Reflected XSS",
                        "detail": f"Parameter '{param}' reflected payload {payload!r} unescaped in the "
                                  f"response body.",
                        "severity": "High",
                        "suggestion": "HTML-encode all user input before rendering it in the page. Use "
                                      "auto-escaping templates and a strict Content-Security-Policy as "
                                      "defense-in-depth.",
                    })
                    break
            except requests.exceptions.RequestException:
                continue

    return {"ok": True, "tested": True, "findings": findings}


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------
SEVERITY_WEIGHT = {"High": 3, "Medium": 2, "Low": 1}


def calculate_risk_level(all_findings):
    if not all_findings:
        return "Low", 0
    score = sum(SEVERITY_WEIGHT.get(f["severity"], 1) for f in all_findings)
    if score >= 6 or any(f["severity"] == "High" for f in all_findings):
        return "High", score
    elif score >= 3:
        return "Medium", score
    return "Low", score


def run_full_scan(url):
    """Run header, SQLi, and XSS checks against the target URL and return
    a single consolidated results dict."""
    started = datetime.now(timezone.utc).isoformat()

    header_result = check_headers(url)
    sqli_result = test_sqli(url)
    xss_result = test_xss(url)

    all_findings = (
        header_result.get("findings", [])
        + sqli_result.get("findings", [])
        + xss_result.get("findings", [])
    )

    risk_level, score = calculate_risk_level(all_findings)

    return {
        "target_url": url,
        "scanned_at": started,
        "reachable": header_result.get("ok", False),
        "error": header_result.get("error"),
        "status_code": header_result.get("status_code"),
        "risk_level": risk_level,
        "risk_score": score,
        "findings": all_findings,
        "sqli_note": sqli_result.get("note"),
        "xss_note": xss_result.get("note"),
        "total_checks": {
            "headers_checked": len(SECURITY_HEADERS),
            "sqli_tested": sqli_result.get("tested", False),
            "xss_tested": xss_result.get("tested", False),
        },
    }
