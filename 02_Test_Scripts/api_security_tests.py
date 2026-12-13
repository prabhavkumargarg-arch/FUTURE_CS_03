#!/usr/bin/env python3
"""
api_security_tests.py - API security test suite (Future Interns, Task 3)

Runs one clearly-labelled demonstration request per finding against the
ShopNest demo API (a local training lab you run yourself) and records every
HTTP request/response as evidence. This mirrors doing the same checks by
hand in Postman/curl - nothing here brute-forces credentials or scans for
secrets; each check sends one or two requests and inspects the response.

Usage:
    python3 api_security_tests.py --base http://127.0.0.1:5000 --label vulnerable --out ../03_Results
    python3 api_security_tests.py --base http://127.0.0.1:5001 --label secure     --out ../03_Results

Only ever run this against your own local lab instance.
"""
import argparse
import json
import time
from pathlib import Path

import requests

AARAV = ("aarav@shopnest.test", "Aarav@2026")


class Client:
    def __init__(self, base):
        self.base, self.s, self.log = base.rstrip("/"), requests.Session(), []

    def call(self, method, path, token=None, record=True, **kw):
        headers = kw.pop("headers", {})
        if token:
            headers["Authorization"] = f"Bearer {token}"
        r = self.s.request(method, self.base + path, headers=headers, timeout=10, **kw)
        if record:
            self.log.append(r)
        return r


def fmt_exchange(r, max_body=900):
    req = r.request
    lines = [f">>> {req.method} {req.url}"]
    for k, v in req.headers.items():
        if k in ("Authorization", "Origin", "Content-Type"):
            v = v if len(v) < 60 else v[:57] + "..."
            lines.append(f">>> {k}: {v}")
    if req.body:
        body = req.body.decode() if isinstance(req.body, bytes) else req.body
        lines.append(f">>> {body}")
    lines.append(f"<<< HTTP {r.status_code} {r.reason}")
    for k in ("Server", "X-Powered-By", "Access-Control-Allow-Origin", "Access-Control-Allow-Credentials",
              "Strict-Transport-Security", "X-Content-Type-Options"):
        if k in r.headers:
            lines.append(f"<<< {k}: {r.headers[k]}")
    body = r.text.strip()
    lines.append("<<< " + (body if len(body) <= max_body else body[:max_body] + " ...[truncated]"))
    return "\n".join(lines)


def login(c, email, password, record=True):
    r = c.call("POST", "/api/v1/auth/login", json={"email": email, "password": password}, record=record)
    return r.json().get("token") if r.status_code == 200 else None


# ---------------------------------------------------------------------------
# Tests - each returns (vulnerable: bool, evidence: list[str])
# One or two requests per test, like checking manually in Postman.
# ---------------------------------------------------------------------------
def t_f01_bola(c):
    tok = login(c, *AARAV)
    r = c.call("GET", "/api/v1/orders/1002", token=tok)   # order 1002 belongs to a different account
    vuln = r.status_code == 200 and r.json().get("user_id") != 1
    ev = ["Logged in as one customer and requested another customer's order ID directly.",
          f"Result: HTTP {r.status_code}" + (" - returned the other customer's address and card digits" if vuln else " - access denied")]
    return vuln, ev


def t_f02_auth(c):
    r1 = c.call("POST", "/api/v1/auth/login", json={"email": "no.such.user@shopnest.test", "password": "x"})
    r2 = c.call("POST", "/api/v1/auth/login", json={"email": AARAV[0], "password": "wrong-password"})
    enum = r1.status_code != r2.status_code or r1.json().get("error") != r2.json().get("error")
    tok = login(c, *AARAV, record=False)
    import jwt as _jwt
    claims = _jwt.decode(tok, options={"verify_signature": False}) if tok else {}
    no_exp = "exp" not in claims
    vuln = enum or no_exp
    ev = [f"Unknown email -> HTTP {r1.status_code} '{r1.json().get('error')}'",
          f"Wrong password -> HTTP {r2.status_code} '{r2.json().get('error')}'",
          f"Different responses let an attacker tell which emails are registered: {enum}",
          f"Issued token has an expiry claim: {not no_exp} (no expiry means a stolen token works forever)"]
    return vuln, ev


def t_f03_data_exposure(c):
    tok = login(c, *AARAV)
    r = c.call("GET", "/api/v1/users/me", token=tok)
    fields = set(r.json()) if r.status_code == 200 else set()
    sensitive = fields & {"password_hash", "api_key", "internal_notes", "role"}
    ev = [f"GET /api/v1/users/me returned fields: {sorted(fields)}",
          f"Sensitive fields present: {sorted(sensitive) if sensitive else 'none'}"]
    return bool(sensitive), ev


def t_f04_mass_assignment(c):
    tok = login(c, *AARAV)
    r = c.call("PATCH", "/api/v1/users/me", token=tok, json={"name": "Aarav Shah", "role": "admin"})
    check = c.call("GET", "/api/v1/admin/users", token=tok)
    vuln = check.status_code == 200
    ev = [f"PATCH /api/v1/users/me with {{'role': 'admin'}} in the body -> HTTP {r.status_code}",
          f"Follow-up GET /api/v1/admin/users with the same (customer) token -> HTTP {check.status_code}" +
          (" - the client-supplied role field was accepted and granted admin access" if vuln else " - still denied")]
    return vuln, ev


def t_f05_broken_authz(c):
    tok = login(c, *AARAV)   # an ordinary customer account
    r = c.call("GET", "/api/v1/admin/users", token=tok)
    vuln = r.status_code == 200
    ev = ["Called the admin-only endpoint /api/v1/admin/users while logged in as an ordinary customer.",
          f"Result: HTTP {r.status_code}" + (f" - returned {len(r.json().get('users', []))} user records" if vuln else " - access denied")]
    return vuln, ev


def t_f06_rate_limit(c):
    n = 40
    codes = [c.call("GET", "/api/v1/products", record=False).status_code for _ in range(n)]
    blocked = sum(1 for x in codes if x == 429)
    c.call("GET", "/api/v1/products")  # keep one recorded exchange
    vuln = blocked == 0
    ev = [f"Sent {n} quick GET /api/v1/products requests in a row (no delay between them).",
          f"Responses blocked with HTTP 429 (rate limited): {blocked} of {n}",
          "No request was throttled" if vuln else "Excess requests were throttled as expected"]
    if not vuln:
        time.sleep(61)  # let this test's own rate-limit window clear before later tests run
    return vuln, ev


def t_f07_input_validation(c):
    tok = login(c, *AARAV)
    r1 = c.call("POST", "/api/v1/orders", token=tok, json={"product_id": 1, "quantity": -5})
    r2 = c.call("GET", "/api/v1/products", params={"q": "mouse' OR '1'='1", "limit": "1000"})
    neg_ok = r1.status_code == 201
    sqli_ok = r2.status_code == 200 and r2.json().get("count", 0) > 0
    vuln = neg_ok or sqli_ok
    ev = [f"POST /api/v1/orders with quantity=-5 -> HTTP {r1.status_code}" + (" - order accepted with a negative quantity" if neg_ok else " - rejected"),
          f"GET /api/v1/products?q=mouse' OR '1'='1 -> HTTP {r2.status_code}, {r2.json().get('count', '?') if r2.status_code == 200 else '-'} items" +
          (" - the quote character changed query behaviour" if sqli_ok else " - treated as a plain search term")]
    return vuln, ev


def t_f08_misconfig(c):
    r = c.call("GET", "/api/v1/products", headers={"Origin": "https://attacker.example"})
    cors_reflect = r.headers.get("Access-Control-Allow-Origin") == "https://attacker.example"
    creds = r.headers.get("Access-Control-Allow-Credentials") == "true"
    server_hdr = r.headers.get("Server", "")
    verbose_srv = any(ch.isdigit() for ch in server_hdr) or "Werkzeug" in server_hdr
    rerr = c.call("GET", "/api/v1/products", params={"limit": "not-a-number"})
    leaks_trace = "trace" in rerr.text
    vuln = cors_reflect or verbose_srv or leaks_trace
    ev = [f"Sent Origin: https://attacker.example -> Access-Control-Allow-Origin: {r.headers.get('Access-Control-Allow-Origin', '(none)')}, credentials allowed: {creds}",
          f"Server header: '{server_hdr}' (reveals software/version: {verbose_srv})",
          f"Sent an invalid 'limit' value -> response includes a stack trace: {leaks_trace}"]
    return vuln, ev


def t_f09_inventory(c):
    r = c.call("GET", "/api/v0/users")
    vuln = r.status_code == 200
    ev = ["Requested the old, undocumented /api/v0/users endpoint.",
          f"Result: HTTP {r.status_code}" + (f" - still live and returns {len(r.json().get('users', []))} user records without any login" if vuln else " - correctly retired")]
    return vuln, ev


TESTS = [
    ("F01", "Broken Object Level Authorization (BOLA / IDOR)", t_f01_bola),
    ("F02", "Broken Authentication", t_f02_auth),
    ("F03", "Broken Object Property Level Authorization (excessive data exposure)", t_f03_data_exposure),
    ("F04", "Mass Assignment", t_f04_mass_assignment),
    ("F05", "Broken Function Level Authorization", t_f05_broken_authz),
    ("F06", "Unrestricted Resource Consumption (no rate limiting)", t_f06_rate_limit),
    ("F07", "Injection & Improper Input Validation", t_f07_input_validation),
    ("F08", "Security Misconfiguration", t_f08_misconfig),
    ("F09", "Improper Inventory Management (zombie API version)", t_f09_inventory),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", required=True)
    ap.add_argument("--label", required=True, help="e.g. vulnerable / secure")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    c = Client(args.base)
    results, raw_sections = [], []

    for code, name, fn in TESTS:
        c.log.clear()
        try:
            vuln, ev = fn(c)
        except Exception as e:
            vuln, ev = True, [f"Test raised an error (treated as a failure): {e}"]
        results.append({"id": code, "name": name, "vulnerable": vuln, "evidence": ev})
        status = "VULNERABLE" if vuln else "secure"
        print(f"[{args.label:>10}] {code} {name}: {status}")
        block = [f"### {code} - {name}", f"Status: **{status.upper()}**", ""]
        block += [f"- {e}" for e in ev]
        block.append("")
        for r in c.log:
            block += ["```", fmt_exchange(r), "```", ""]
        raw_sections.append("\n".join(block))

    (out / f"results_{args.label}.json").write_text(json.dumps(results, indent=2))
    (out / f"raw_http_{args.label}.md").write_text(
        f"# Raw HTTP evidence - {args.label} mode\n\n" + "\n---\n\n".join(raw_sections))
    n_vuln = sum(r["vulnerable"] for r in results)
    print(f"\n{args.label}: {n_vuln} of {len(results)} checks found a weakness")


if __name__ == "__main__":
    main()
