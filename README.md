# FUTURE_CS_03 – API Security Risk Analysis

**Future Interns – Cyber Security Internship | Task 3**
**Intern:** Prabhav Kumar Garg | **CIN ID:** FIT/NOV26/CS10843

This project analyses a REST API for common security weaknesses, explains the business risk of each one in plain language, and gives remediation recommendations — then **proves the fixes work** by re-testing against a corrected version of the same API.

Instead of only testing a public demo API, I built my own small e-commerce API (**ShopNest API**), deliberately introduced 9 real-world weaknesses from the **OWASP API Security Top 10 (2023)**, confirmed each one with an automated test, fixed every weakness, and re-ran the identical tests to confirm.

## Results

| # | Finding | OWASP category | Risk | Before | After |
|---|---------|-----------------|------|--------|-------|
| F01 | Broken Object Level Authorization (BOLA/IDOR) | API1 | 🔴 High | VULNERABLE | ✅ FIXED |
| F02 | Broken Authentication | API2 | 🔴 High | VULNERABLE | ✅ FIXED |
| F03 | Excessive Data Exposure | API3 | 🔴 High | VULNERABLE | ✅ FIXED |
| F04 | Mass Assignment | API3 | 🔴 High | VULNERABLE | ✅ FIXED |
| F05 | Broken Function Level Authorization | API5 | 🔴 High | VULNERABLE | ✅ FIXED |
| F06 | Unrestricted Resource Consumption (no rate limiting) | API4 | 🟠 Medium | VULNERABLE | ✅ FIXED |
| F07 | Injection & Improper Input Validation | API8 | 🔴 High | VULNERABLE | ✅ FIXED |
| F08 | Security Misconfiguration (CORS, version disclosure) | API8 | 🟠 Medium | VULNERABLE | ✅ FIXED |
| F09 | Improper Inventory Management (zombie API version) | API9 | 🟠 Medium | VULNERABLE | ✅ FIXED |

**9 of 9 findings confirmed before the fix. 0 of 9 remained after the fix**, verified by rerunning the identical automated test suite.

**Key insight:** two findings compound each other — Mass Assignment (F04) let a customer set their own `role` field, and Broken Function Level Authorization (F05) meant that role was never re-checked server-side. Together they let an ordinary customer account fully take over the admin panel with a single API call.

## Repository structure

```
FUTURE_CS_03/
├── 01_Lab_API/           shopnest_api.py – the demo API (vulnerable + secure modes in one file)
├── 02_Test_Scripts/      api_security_tests.py – automated test suite
│                         ShopNest_API.postman_collection.json – same checks, runnable manually
├── 03_Results/           results_*.json / raw_http_*.md – full evidence of every test run
├── 04_Evidence/          Before/after terminal & request screenshots for all 9 findings
├── 06_Report/            API_Security_Risk_Analysis_Report.pdf – final report
└── 05_Documentation/     METHODOLOGY.md, LINKEDIN_POST.md
```

![Test suite output](04_Evidence/00_vulnerable_run.png)

## Try it yourself

```bash
# Terminal 1 - vulnerable build
cd 01_Lab_API && python3 shopnest_api.py            # http://127.0.0.1:5000

# Terminal 2 - secure build (all fixes applied)
cd 01_Lab_API && SECURE_MODE=1 PORT=5001 python3 shopnest_api.py   # http://127.0.0.1:5001

# Terminal 3 - run the automated tests against either build
cd 02_Test_Scripts
python3 api_security_tests.py --base http://127.0.0.1:5000 --label vulnerable --out ../03_Results
python3 api_security_tests.py --base http://127.0.0.1:5001 --label secure     --out ../03_Results
```

Requires Python 3.8+, Flask, PyJWT and requests (`pip install flask pyjwt requests`). The Postman collection runs the same 9 checks by hand against either port.

## Supplementary: public API spot-check

The ShopNest lab above is the primary analysis (it's the only way to prove a fix really works). The task brief also names "Sample Public APIs" as a tool, but the sandboxed environment this project was built in cannot reach public APIs directly — verified, not assumed; see [`03_Results/ENVIRONMENT_VERIFICATION.md`](03_Results/ENVIRONMENT_VERIFICATION.md) for the real, timestamped proxy-rejection log. Because of that, two public demo APIs commonly used for this exercise were **manually inspected by the project owner in their own Chrome DevTools** on 9 December 2026, at my request, rather than by an automated scan:

| API | Finding |
|---|---|
| `jsonplaceholder.typicode.com/posts/1` | `Access-Control-Allow-Credentials: true` |
| `reqres.in/api/users/1` | `Access-Control-Allow-Origin: *` (wildcard CORS) |

Both show permissive CORS, the same category of issue as ShopNest's own F08 finding — acceptable for these intentionally public, read-only demo APIs, but a real risk on a production API handling real user data. Full screenshots and discussion are in `04_Evidence/10_...png`, `11_...png` and **Appendix A** of the PDF report. **Note:** unlike every other finding in this repo, these two screenshots are not reproducible by re-running a script — reproducing them requires manually repeating the DevTools steps in `05_Documentation/METHODOLOGY.md`.

## Tools used

Flask + PyJWT (demo API) · Python `requests` (automated test suite) · Postman · Chrome DevTools (public API spot-check) · PDF (ReportLab report)

## Ethics

The target is a self-built local lab running only on `127.0.0.1` — never deployed publicly. All data (names, emails, partial card digits) is fictional. No real user, customer or production system was touched. No denial-of-service, brute-forcing or destructive action was performed; every test is a small, authorised request against a system I built and own.
