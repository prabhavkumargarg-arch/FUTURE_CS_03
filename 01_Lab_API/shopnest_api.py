#!/usr/bin/env python3
"""
ShopNest API - a deliberately vulnerable demo REST API for security training.
Future Interns - Cyber Security Internship - Task 3 (API Security Risk Analysis)

!! FOR LOCAL TESTING ONLY. Never deploy this on a public server. !!

Run the VULNERABLE version (default):
    python3 shopnest_api.py                 -> http://127.0.0.1:5000

Run the SECURED version (all fixes switched on):
    SECURE_MODE=1 PORT=5001 python3 shopnest_api.py

Every weakness is marked with  # VULN [Fxx]  and its fix with  # FIX [Fxx],
where Fxx is the finding number used in the report.
"""
import hashlib
import os
import secrets
import sqlite3
import time
import traceback
from collections import defaultdict, deque
from functools import wraps

import jwt
from flask import Flask, g, jsonify, request
from werkzeug.serving import WSGIRequestHandler

SECURE = os.environ.get("SECURE_MODE") == "1"
PORT = int(os.environ.get("PORT", "5000"))

app = Flask(__name__)

# F02 - token signing secret
if SECURE:
    JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_hex(32)   # FIX [F02] long random secret
else:
    JWT_SECRET = "secret123"                                             # VULN [F02] weak, guessable secret

DEPRECATED_V0_ENABLED = not SECURE                                       # VULN/FIX [F09]


# ----------------------------------------------------------------------------
# Demo data (all fictional)
# ----------------------------------------------------------------------------
def pw_hash(p):
    return hashlib.sha256(p.encode()).hexdigest()


def init_db():
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT, email TEXT, phone TEXT, address TEXT,
                       password_hash TEXT, role TEXT, api_key TEXT, internal_notes TEXT);
    CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL, cost_price REAL, is_hidden INTEGER);
    CREATE TABLE orders(id INTEGER PRIMARY KEY, user_id INTEGER, product_id INTEGER, quantity INTEGER,
                        total REAL, shipping_address TEXT, card_last4 TEXT);
    """)
    users = [
        (1, "Aarav Shah", "aarav@shopnest.test", "+91-90000-11111", "12 MG Road, Pune", pw_hash("Aarav@2026"), "customer", "sk_live_aarav_7f3k29", "VIP customer"),
        (2, "Diya Rao", "diya@shopnest.test", "+91-90000-22222", "45 Park Street, Kolkata", pw_hash("summer123"), "customer", "sk_live_diya_q81mzx", "Complained about refund"),
        (3, "Store Admin", "admin@shopnest.test", "+91-90000-99999", "ShopNest HQ, Bengaluru", pw_hash("Adm!n#Secure2026"), "admin", "sk_live_admin_00root", "Super-admin account"),
    ]
    db.executemany("INSERT INTO users VALUES (?,?,?,?,?,?,?,?,?)", users)
    db.executemany("INSERT INTO products VALUES (?,?,?,?,?)", [
        (1, "Wireless Mouse", 799, 310, 0), (2, "Mechanical Keyboard", 3499, 1650, 0),
        (3, "USB-C Hub", 1299, 480, 0), (4, "Laptop Stand", 1599, 520, 0),
        (5, "[INTERNAL] Unreleased Smartwatch", 8999, 4100, 1),
    ])
    db.executemany("INSERT INTO orders VALUES (?,?,?,?,?,?,?)", [
        (1001, 1, 2, 1, 3499, "12 MG Road, Pune", "4242"),
        (1002, 2, 1, 2, 1598, "45 Park Street, Kolkata", "1881"),
        (1003, 1, 3, 1, 1299, "12 MG Road, Pune", "4242"),
    ])
    db.commit()
    return db


DB = init_db()


# ----------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------
_hits = defaultdict(deque)


def rate_limited(key, limit, window=60):
    """Simple in-memory sliding-window limiter. Returns True if the call must be blocked."""
    now = time.time()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return True
    q.append(now)
    return False


_failed = defaultdict(int)


def public_user(u):
    """FIX [F03] - only return fields the client actually needs."""
    return {"id": u["id"], "name": u["name"], "email": u["email"]}


def make_token(user):
    payload = {"sub": str(user["id"]), "role": user["role"], "name": user["name"]}
    if SECURE:
        payload["exp"] = int(time.time()) + 15 * 60                     # FIX [F02] short expiry
    # VULN [F02] - no "exp" claim: a stolen token works forever
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def auth_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return jsonify(error="Missing bearer token"), 401
        try:
            opts = {"require": ["exp", "sub"]} if SECURE else {}
            claims = jwt.decode(header[7:], JWT_SECRET, algorithms=["HS256"], options=opts)
        except jwt.PyJWTError as e:
            return jsonify(error="Invalid token" if SECURE else f"Invalid token: {e}"), 401
        user = DB.execute("SELECT * FROM users WHERE id=?", (int(claims["sub"]),)).fetchone()
        if not user:
            return jsonify(error="Invalid token"), 401
        g.user = user
        # VULN [F05] - role is taken from the token claims, not from the database
        g.role = user["role"] if SECURE else claims.get("role", "customer")
        return fn(*a, **kw)
    return wrapper


# ----------------------------------------------------------------------------
# Global response hardening
# ----------------------------------------------------------------------------
ALLOWED_ORIGINS = {"https://shopnest.test"}


@app.after_request
def headers(resp):
    origin = request.headers.get("Origin")
    if SECURE:
        if origin in ALLOWED_ORIGINS:                                   # FIX [F08] CORS allow-list
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Vary"] = "Origin"
        resp.headers["X-Content-Type-Options"] = "nosniff"              # FIX [F08] security headers
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = "default-src 'none'"
        # Server header itself is handled by QuietHandler.version_string() below,
        # so it isn't also set here (that would send two Server lines).
    else:
        if origin:                                                      # VULN [F08] reflects ANY origin
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        resp.headers["Server"] = "ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)"  # VULN [F08] version leak
        resp.headers["X-Powered-By"] = "Flask"
    return resp


@app.errorhandler(Exception)
def on_error(e):
    if SECURE:
        app.logger.exception("unhandled error")
        return jsonify(error="Internal server error", request_id=secrets.token_hex(6)), 500  # FIX [F08]
    # VULN [F08] - full stack trace and internals returned to the client
    return jsonify(error=str(e), type=type(e).__name__, trace=traceback.format_exc()), 500


# ----------------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------------
@app.get("/api/v1/health")
def health():
    return jsonify(status="ok", mode="secure" if SECURE else "vulnerable")


@app.post("/api/v1/auth/login")
def login():
    ip = request.remote_addr
    if SECURE and rate_limited(f"login:{ip}", 5):                       # FIX [F02] rate limit
        return jsonify(error="Too many login attempts. Try again later."), 429
    data = request.get_json(silent=True) or {}
    email, password = str(data.get("email", "")), str(data.get("password", ""))
    user = DB.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if SECURE and _failed[email] >= 5:                                  # FIX [F02] account lockout
        return jsonify(error="Invalid email or password"), 401
    if not user:
        if SECURE:
            return jsonify(error="Invalid email or password"), 401      # FIX [F02] generic message
        return jsonify(error="No account found with this email"), 404   # VULN [F02] user enumeration
    if user["password_hash"] != pw_hash(password):
        _failed[email] += 1
        if SECURE:
            return jsonify(error="Invalid email or password"), 401
        return jsonify(error="Incorrect password"), 401                 # VULN [F02] no limit, no lockout
    _failed[email] = 0
    return jsonify(token=make_token(user), user=public_user(user))


@app.get("/api/v1/users/me")
@auth_required
def me():
    if SECURE:
        return jsonify(public_user(g.user))
    return jsonify(dict(g.user))            # VULN [F03] returns password_hash, api_key, internal notes


@app.patch("/api/v1/users/me")
@auth_required
def update_me():
    data = request.get_json(silent=True) or {}
    if SECURE:
        allowed = {"name", "phone", "address"}                          # FIX [F04] field allow-list
        data = {k: v for k, v in data.items() if k in allowed}
        if "name" in data and not (1 <= len(str(data["name"])) <= 60):
            return jsonify(error="name must be 1-60 characters"), 400
    else:
        allowed = {"name", "phone", "address", "email", "role", "api_key"}  # VULN [F04] mass assignment
        data = {k: v for k, v in data.items() if k in allowed}
    for k, v in data.items():
        DB.execute(f"UPDATE users SET {k}=? WHERE id=?", (str(v), g.user["id"]))
    DB.commit()
    user = DB.execute("SELECT * FROM users WHERE id=?", (g.user["id"],)).fetchone()
    return jsonify(public_user(user) if SECURE else dict(user))


@app.get("/api/v1/orders/<int:order_id>")
@auth_required
def get_order(order_id):
    if SECURE:                                                          # FIX [F01] ownership check
        row = DB.execute("SELECT * FROM orders WHERE id=? AND user_id=?", (order_id, g.user["id"])).fetchone()
    else:
        row = DB.execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone()  # VULN [F01] BOLA/IDOR
    if not row:
        return jsonify(error="Order not found"), 404
    return jsonify(dict(row))


@app.post("/api/v1/orders")
@auth_required
def create_order():
    data = request.get_json(silent=True) or {}
    qty, pid = data.get("quantity"), data.get("product_id")
    if SECURE:                                                          # FIX [F07] input validation
        if not isinstance(qty, int) or isinstance(qty, bool) or not 1 <= qty <= 10:
            return jsonify(error="quantity must be a whole number between 1 and 10"), 400
        if not isinstance(pid, int):
            return jsonify(error="product_id must be an integer"), 400
    prod = DB.execute("SELECT * FROM products WHERE id=?", (pid,)).fetchone()
    if not prod:
        return jsonify(error="Product not found"), 404
    total = prod["price"] * float(qty)                                  # VULN [F07] negative qty accepted
    cur = DB.execute("INSERT INTO orders(user_id,product_id,quantity,total,shipping_address,card_last4) VALUES (?,?,?,?,?,?)",
                     (g.user["id"], pid, qty, total, g.user["address"], "0000"))
    DB.commit()
    return jsonify(order_id=cur.lastrowid, product=prod["name"], quantity=qty, total=total), 201


@app.get("/api/v1/products")
def products():
    if SECURE and rate_limited(f"products:{request.remote_addr}", 30):  # FIX [F06] rate limit
        return jsonify(error="Rate limit exceeded"), 429
    q = request.args.get("q", "")
    limit_raw = request.args.get("limit", "10")
    if SECURE:
        if not limit_raw.isdigit():
            return jsonify(error="limit must be a positive integer"), 400
        limit = min(int(limit_raw), 50)                                 # FIX [F06] cap page size
        if len(q) > 50:
            return jsonify(error="q too long"), 400
        rows = DB.execute("SELECT id,name,price FROM products WHERE is_hidden=0 AND name LIKE ? LIMIT ?",
                          (f"%{q}%", limit)).fetchall()                 # FIX [F07] parameterised query
    else:
        limit = int(limit_raw)                                          # VULN [F06] unbounded; crashes on text
        sql = f"SELECT * FROM products WHERE is_hidden=0 AND name LIKE '%{q}%' LIMIT {limit}"  # VULN [F07] SQLi
        rows = DB.execute(sql).fetchall()
    return jsonify(count=len(rows), items=[dict(r) for r in rows])


@app.get("/api/v1/admin/users")
@auth_required
def admin_users():
    if SECURE and g.role != "admin":                                    # FIX [F05] function-level authz
        return jsonify(error="Forbidden"), 403
    # VULN [F05] - in vulnerable mode the role comes from the (forgeable) token, and
    #              ordinary customers are never blocked here at all
    rows = DB.execute("SELECT * FROM users").fetchall()
    return jsonify(users=[public_user(r) if SECURE else dict(r) for r in rows])


@app.get("/api/v0/users")
def legacy_users():
    if not DEPRECATED_V0_ENABLED:                                       # FIX [F09] retired
        return jsonify(error="API v0 has been retired. Use /api/v1."), 410
    rows = DB.execute("SELECT id,name,email,phone,address FROM users").fetchall()  # VULN [F09] no auth
    return jsonify(users=[dict(r) for r in rows])


class QuietHandler(WSGIRequestHandler):
    """FIX [F08] - the dev server adds its own low-level Server header
    (e.g. 'Werkzeug/x.y Python/x.y') that Flask's after_request cannot
    override; replace it so the version/framework is not disclosed."""
    def version_string(self):
        return "ShopNest" if SECURE else super().version_string()


if __name__ == "__main__":
    print(f"ShopNest API running in {'SECURE' if SECURE else 'VULNERABLE'} mode on http://127.0.0.1:{PORT}")
    app.run(host="127.0.0.1", port=PORT, debug=False, request_handler=QuietHandler)
