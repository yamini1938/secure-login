# Week 3 - Web Application Exploitation Report
**Target App:** OWASP Juice Shop (localhost:3000)
**Tester:** [Your Name]
**Date:** 2026-12-02

---

## Vulnerability 1: SQL Injection (Authentication Bypass)

**Steps to Reproduce:**
1. Navigate to the Login page
2. In the Email field, enter: `' OR 1=1--`
3. Enter any value in Password field
4. Click Login

**Result:** Logged in as admin without valid credentials.

**Impact:** An attacker can bypass authentication entirely and gain admin access without knowing any password, exposing all user data and admin functionality.

**Fix:** Use parameterized queries / prepared statements instead of string-concatenated SQL. Never build queries by directly inserting user input.

---

## Vulnerability 2: Cross-Site Scripting (XSS)

**Steps to Reproduce:**
1. Go to the Search bar
2. Enter: `<img src=x onerror=alert('XSS')>`
3. Press Enter

**Result:** JavaScript alert box executed, confirming the search query is reflected into the page without sanitization.

**Impact:** An attacker could craft a malicious link containing this payload and send it to victims — on click, arbitrary JavaScript runs in their browser (session hijacking, credential theft, defacement).

**Fix:** Sanitize and encode all user input before rendering it in HTML (output encoding). Use a Content Security Policy (CSP) as defense-in-depth.

---

## Vulnerability 3: Broken Authentication / Sensitive Data Exposure (JWT)

**Steps to Reproduce:**
1. Log in as admin (via SQLi above)
2. Open DevTools → Application → Local Storage
3. Copy the `token` value
4. Decode it at jwt.io (or any base64 decoder)

**Result:** The decoded JWT payload exposes the user's email, role (`admin`), and even the **password hash**, in plain readable JSON.

**Impact:** Anyone who obtains this token (e.g. via XSS or network sniffing) can read sensitive account details, including a crackable password hash, without needing to break any encryption — the JWT is only signed, not encrypted.

**Fix:** Never store sensitive fields (like password hashes) inside JWT payloads. Keep tokens minimal (user ID, role) and encrypt sensitive claims if necessary. Use short expiry times and HttpOnly cookies instead of localStorage where possible.

---

## Summary
All 3 vulnerabilities were successfully identified and exploited on OWASP Juice Shop, demonstrating common OWASP Top 10 risks: Injection, XSS, and Broken Authentication.