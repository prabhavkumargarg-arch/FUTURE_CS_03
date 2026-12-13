# Methodology – Task 3: API Security Risk Analysis

**Intern:** Prabhav Kumar Garg | **CIN ID:** FIT/NOV26/CS10843 | **Date:** 9 December 2026

## Objective
Identify common API security risks (insecure endpoints, authentication/authorization weaknesses, data exposure, missing rate limiting) in an API, explain the risk and impact in business language, and recommend remediation — then prove the fixes actually work.

## Target
A purpose-built local lab API, **ShopNest API** (`01_Lab_API/shopnest_api.py`), modelling a small e-commerce backend (login, profile, orders, product search, admin users). Testing a self-built local lab instead of a third-party public API means every request is fully authorised, nothing but data I created myself is touched, and both a "before" and "after" state can be produced and proven safely.

The lab can run in two modes from the same code:
- **Vulnerable mode** (`python3 shopnest_api.py`, port 5000) – 9 deliberate weaknesses switched on.
- **Secure mode** (`SECURE_MODE=1 PORT=5001 python3 shopnest_api.py`) – every fix applied.

### A note on "Sample Public APIs"

The task brief also names "Sample Public APIs (test/demo)" as a tool. The sandboxed
environment this project was built in cannot reach public APIs directly — this was
verified, not assumed. See
[`03_Results/ENVIRONMENT_VERIFICATION.md`](../03_Results/ENVIRONMENT_VERIFICATION.md) for
the real, timestamped proof: a direct `curl` to `jsonplaceholder.typicode.com` is refused
by the sandbox's network proxy with "no rule or network setting allows this host."

Because of this, **Appendix A** of the report (a supplementary spot-check of two public
demo APIs, `jsonplaceholder.typicode.com` and `reqres.in`) is based on two screenshots that
**I asked the project owner to manually capture in their own browser's DevTools**, since I
could not reach those APIs myself. This is the one piece of evidence in this repository
that was not produced end-to-end by an automated script — everything else (the ShopNest lab
findings in Sections 1–7) was. To reproduce Appendix A, repeat these steps in your own
browser:
1. Open Chrome DevTools (F12) → Network tab.
2. Visit `https://jsonplaceholder.typicode.com/posts/1`, click the request, open Headers.
3. Visit `https://reqres.in/api/users/1`, click the request, open Headers.
4. Screenshot the Headers panel for each.

## Scope
Read-only and authorised write requests (GET/POST/PATCH) against the local lab only, using test accounts created for this exercise. No real users, no production systems, no public internet targets. All data (names, emails, card digits) is fictional.

## Tools
| Tool | Purpose |
|------|---------|
| Flask + PyJWT (Python) | The lab API itself |
| `requests` (Python) | Custom automated test suite (`02_Test_Scripts/api_security_tests.py`) |
| Postman collection | Manual equivalent of every test, for hands-on verification |
| ReportLab (PDF) | Final report |

## Method
1. **Design the lab** around the OWASP API Security Top 10 (2023), picking the risks most relevant to a typical e-commerce API: BOLA, broken authentication, excessive data exposure, mass assignment, broken function-level authorization, unrestricted resource consumption, injection, security misconfiguration, and improper inventory management.
2. **Write one automated test per risk** that sends a small number of real HTTP requests (1–40, depending on the check) and inspects the response to decide pass/fail — the same thing a tester would check by hand in Postman, just repeatable.
3. **Run the suite against the vulnerable instance** (port 5000) and record every request/response as evidence.
4. **Fix each weakness** in the same codebase, gated behind `SECURE_MODE`.
5. **Run the same suite against the secured instance** (port 5001) and confirm every check now passes.
6. **Document**: business-friendly explanation, impact and remediation for each finding (report), with before/after screenshots (`04_Evidence`).

## Findings at a glance
| ID | OWASP API Top 10 (2023) category | Before | After |
|----|-----------------------------------|--------|-------|
| F01 | API1: Broken Object Level Authorization | Vulnerable | Fixed |
| F02 | API2: Broken Authentication | Vulnerable | Fixed |
| F03 | API3: Broken Object Property Level Authorization | Vulnerable | Fixed |
| F04 | API3 (mass assignment) | Vulnerable | Fixed |
| F05 | API5: Broken Function Level Authorization | Vulnerable | Fixed |
| F06 | API4: Unrestricted Resource Consumption | Vulnerable | Fixed |
| F07 | API8: Security Misconfiguration (injection) | Vulnerable | Fixed |
| F08 | API8: Security Misconfiguration | Vulnerable | Fixed |
| F09 | API9: Improper Inventory Management | Vulnerable | Fixed |

## Ethics
- The lab runs only on `127.0.0.1` (localhost) and was never exposed publicly.
- All data is fictional; no real customer information was used or at risk.
- No destructive actions, denial-of-service attempts, or exploitation beyond confirming each listed risk.
- Reproducing this: run the lab and tests only on your own machine, never against systems you do not own or have written permission to test.
