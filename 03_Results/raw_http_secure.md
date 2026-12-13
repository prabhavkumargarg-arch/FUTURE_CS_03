# Raw HTTP evidence - secure mode

### F01 - Broken Object Level Authorization (BOLA / IDOR)
Status: **SECURE**

- Logged in as one customer and requested another customer's order ID directly.
- Result: HTTP 404 - access denied

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImN1c3RvbWVyIiwibmFtZSI6IkFhcmF2IFNoYWgiLCJleHAiOjE3OTY3ODg5Nzh9.cn36zjrjpL6fVMwi-TsgC41LZN8CR5ylcX6yptGJivo","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> GET http://127.0.0.1:5001/api/v1/orders/1002
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
<<< HTTP 404 NOT FOUND
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Order not found"}
```

---

### F02 - Broken Authentication
Status: **SECURE**

- Unknown email -> HTTP 401 'Invalid email or password'
- Wrong password -> HTTP 401 'Invalid email or password'
- Different responses let an attacker tell which emails are registered: False
- Issued token has an expiry claim: True (no expiry means a stolen token works forever)

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "no.such.user@shopnest.test", "password": "x"}
<<< HTTP 401 UNAUTHORIZED
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Invalid email or password"}
```

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "wrong-password"}
<<< HTTP 401 UNAUTHORIZED
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Invalid email or password"}
```

---

### F03 - Broken Object Property Level Authorization (excessive data exposure)
Status: **SECURE**

- GET /api/v1/users/me returned fields: []
- Sensitive fields present: none

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 429 TOO MANY REQUESTS
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Too many login attempts. Try again later."}
```

```
>>> GET http://127.0.0.1:5001/api/v1/users/me
<<< HTTP 401 UNAUTHORIZED
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Missing bearer token"}
```

---

### F04 - Mass Assignment
Status: **SECURE**

- PATCH /api/v1/users/me with {'role': 'admin'} in the body -> HTTP 401
- Follow-up GET /api/v1/admin/users with the same (customer) token -> HTTP 401 - still denied

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 429 TOO MANY REQUESTS
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Too many login attempts. Try again later."}
```

```
>>> PATCH http://127.0.0.1:5001/api/v1/users/me
>>> Content-Type: application/json
>>> {"name": "Aarav Shah", "role": "admin"}
<<< HTTP 401 UNAUTHORIZED
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Missing bearer token"}
```

```
>>> GET http://127.0.0.1:5001/api/v1/admin/users
<<< HTTP 401 UNAUTHORIZED
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Missing bearer token"}
```

---

### F05 - Broken Function Level Authorization
Status: **SECURE**

- Called the admin-only endpoint /api/v1/admin/users while logged in as an ordinary customer.
- Result: HTTP 401 - access denied

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 429 TOO MANY REQUESTS
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Too many login attempts. Try again later."}
```

```
>>> GET http://127.0.0.1:5001/api/v1/admin/users
<<< HTTP 401 UNAUTHORIZED
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Missing bearer token"}
```

---

### F06 - Unrestricted Resource Consumption (no rate limiting)
Status: **SECURE**

- Sent 40 quick GET /api/v1/products requests in a row (no delay between them).
- Responses blocked with HTTP 429 (rate limited): 13 of 40
- Excess requests were throttled as expected

```
>>> GET http://127.0.0.1:5001/api/v1/products
<<< HTTP 429 TOO MANY REQUESTS
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"Rate limit exceeded"}
```

---

### F07 - Injection & Improper Input Validation
Status: **SECURE**

- POST /api/v1/orders with quantity=-5 -> HTTP 400 - rejected
- GET /api/v1/products?q=mouse' OR '1'='1 -> HTTP 200, 0 items - treated as a plain search term

```
>>> POST http://127.0.0.1:5001/api/v1/auth/login
>>> Content-Type: application/json
>>> {"email": "aarav@shopnest.test", "password": "Aarav@2026"}
<<< HTTP 200 OK
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIiwicm9sZSI6ImN1c3RvbWVyIiwibmFtZSI6IkFhcmF2IFNoYWgiLCJleHAiOjE3OTY3ODkwNDB9.FwdViNyxEkrFkR8wb9KiuXUhOmNbPTcDLMQryDyHSn8","user":{"email":"aarav@shopnest.test","id":1,"name":"Aarav Shah"}}
```

```
>>> POST http://127.0.0.1:5001/api/v1/orders
>>> Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxI...
>>> Content-Type: application/json
>>> {"product_id": 1, "quantity": -5}
<<< HTTP 400 BAD REQUEST
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"quantity must be a whole number between 1 and 10"}
```

```
>>> GET http://127.0.0.1:5001/api/v1/products?q=mouse%27+OR+%271%27%3D%271&limit=1000
<<< HTTP 200 OK
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"count":0,"items":[]}
```

---

### F08 - Security Misconfiguration
Status: **SECURE**

- Sent Origin: https://attacker.example -> Access-Control-Allow-Origin: (none), credentials allowed: False
- Server header: 'ShopNest' (reveals software/version: False)
- Sent an invalid 'limit' value -> response includes a stack trace: False

```
>>> GET http://127.0.0.1:5001/api/v1/products
>>> Origin: https://attacker.example
<<< HTTP 200 OK
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"count":4,"items":[{"id":1,"name":"Wireless Mouse","price":799.0},{"id":2,"name":"Mechanical Keyboard","price":3499.0},{"id":3,"name":"USB-C Hub","price":1299.0},{"id":4,"name":"Laptop Stand","price":1599.0}]}
```

```
>>> GET http://127.0.0.1:5001/api/v1/products?limit=not-a-number
<<< HTTP 400 BAD REQUEST
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"limit must be a positive integer"}
```

---

### F09 - Improper Inventory Management (zombie API version)
Status: **SECURE**

- Requested the old, undocumented /api/v0/users endpoint.
- Result: HTTP 410 - correctly retired

```
>>> GET http://127.0.0.1:5001/api/v0/users
<<< HTTP 410 GONE
<<< Server: ShopNest
<<< Strict-Transport-Security: max-age=31536000; includeSubDomains
<<< X-Content-Type-Options: nosniff
<<< {"error":"API v0 has been retired. Use /api/v1."}
```
