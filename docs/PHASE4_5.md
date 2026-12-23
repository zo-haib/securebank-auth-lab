# Phase 4: Cookies / Phase 5: Stateful vs Stateless

## 1. Cookie, session, JWT
These are not three alternatives. They answer different questions.

| | What it is | Question it answers | Lives where |
|---|---|---|---|
| Cookie | A small name=value the browser stores and sends back | How does the credential travel? | Browser |
| Session | A server-side record, found by a random ID | Where is the login state? | Redis |
| JWT | A signed set of claims | What format is the credential? | Wherever the client keeps it |

A session ID usually travels in a cookie. A JWT can travel in a cookie (our refresh token) or a header (our access token).
A JWT is **signed, not encrypted**: anyone holding it can read the payload, so never put secrets in it.

## 2. HTTP examples
### Session
```http
POST /auth/login HTTP/1.1
Host: localhost:8000
Content-Type: application/json

{"email":"z@example.com","password":"Secret123"}
```
```http
HTTP/1.1 200 OK
Set-Cookie: session_id=dive2CFy...; HttpOnly; Max-Age=43200; Path=/; SameSite=lax
```
```http
GET /users/me HTTP/1.1
Host: localhost:8000
Cookie: session_id=dive2CFy...
```

### JWT
```http
POST /jwt/auth/login HTTP/1.1
Content-Type: application/json

{"email":"z@example.com","password":"Secret123"}
```
```http
HTTP/1.1 200 OK
Set-Cookie: refresh_token=eyJ...; HttpOnly; Max-Age=604800; Path=/jwt/auth; SameSite=strict
Cache-Control: no-store

{"access_token":"eyJ...","token_type":"bearer","expires_in":900}
```
```http
GET /jwt/me HTTP/1.1
Authorization: Bearer eyJ...
```
```http
POST /jwt/auth/refresh HTTP/1.1
Cookie: refresh_token=eyJ...
```
The response has a new access token **and a new refresh cookie** (rotation).

### CSRF-protected request
```http
POST /users/me/transfer?to=bob&amount=5 HTTP/1.1
Cookie: session_id=dive2CFy...
X-CSRF-Token: <from GET /auth/csrf>
```
Without the token: `403 {"detail":"Missing or invalid CSRF token"}`.

## 3. Cookie expiration
- `Max-Age` (seconds) or `Expires` (a date) makes a persistent cookie. `Max-Age` wins if both are set.
- With neither, it is a "session cookie", dropped when the browser closes (tab restore can bring it back). This is unrelated to server sessions.
- Deleting means sending the same name and path with `Max-Age=0`.
- Expiry only tells an honest browser to forget. A copied cookie ignores it, so the **server must enforce expiry**.

| Credential | Browser limit | Server limit |
|---|---|---|
| Session | 12 h | 30 min idle (sliding Redis TTL), 12 h absolute |
| Refresh token | 7 days | `exp` claim + Redis family TTL; rotation does not extend it |
| Access token | not a cookie | `exp` claim, 15 min |

## 4. HttpOnly, Secure, SameSite
- **HttpOnly**: `document.cookie` can't read it. This stops XSS from *stealing* the cookie, but injected script can still *send requests* as you.
- **Secure**: sent only over HTTPS (browsers make exceptions for localhost). Set `COOKIE_SECURE=true` in production.
- **SameSite**: `Strict` never sends cross-site. `Lax` also sends on top-level GET navigation (clicking a link). `None` always sends and requires `Secure`.
- **Path** limits which URLs get the cookie. It is not a security boundary. In production also consider the `__Host-` name prefix (needs Secure, Path=/, no Domain).

"Site" is not "origin": `localhost:8000` and `localhost:9000` are **different origins but the same site**, so SameSite does not separate them. The same applies to `bank.com` and `evil-subdomain.bank.com`.

## 5. Watch the browser send cookies
1. `uv run uvicorn app.main:app --port 8000`, open http://localhost:8000/docs, register, then `POST /auth/login`.
2. In the DevTools console run `fetch('/users/me').then(r => r.json()).then(console.log)`. You never mention a cookie.
3. Network tab: the request has a `Cookie:` header. `document.cookie` does not show it (HttpOnly).

## 6. CSRF
The browser attaches cookies based on the **destination**, not on who started the request. So another page can make your browser act as you. It can't read the response, but the money has already moved.

Try it: `python3 -m http.server 9000 -d demo`, open http://localhost:9000/evil.html, click. The cookie is sent (same site) and the server answers 403. To see the attack succeed, temporarily remove both the `check_origin` middleware and the `require_csrf_token` dependency.

| Layer | Here |
|---|---|
| SameSite | Lax (session), Strict (refresh) |
| Origin allowlist | every unsafe method |
| CSRF token (HMAC of session ID) | the transfer endpoint. Put it on every state-changing session route you add |
| GET never changes state | Lax still sends cookies on link clicks |

`/jwt/me` needs no CSRF token: browsers never add `Authorization` headers by themselves. `/jwt/auth/refresh` uses a cookie, so it relies on Strict + the Origin check.
None of this survives XSS on your own origin; escape output and use a Content-Security-Policy.

## 7. Stateful vs stateless
| | Redis session | JWT access token |
|---|---|---|
| Authenticate | hash ID, look up Redis, load user | verify signature and `exp` |
| Redis down | 503, nobody gets in | `/jwt/me` works; login and refresh 503 |
| Logout | delete the record, instant | revoke refresh family; access token lives up to 15 min |
| Expiry | sliding idle + absolute | fixed `exp`, then refresh |
| Disable a user / change role | next request | when the access token expires |
| Multiple instances | shared Redis | shared signing secret |

This JWT design is a **hybrid**: stateless on ordinary requests, stateful at login and refresh. A Redis outage longer than 15 minutes still logs JWT users out in practice.
Instant JWT revocation needs a denylist checked on every request, which makes it stateful again.

**Refresh reuse detection:** if an old refresh token shows up again, someone has a copy, so the whole login is revoked. Side effect: two tabs refreshing at once look the same, so a frontend should run only one refresh at a time.

### Run two instances
```bash
docker compose up -d
uv run uvicorn app.main:app --port 8001   # terminal 1
uv run uvicorn app.main:app --port 8002   # terminal 2
curl -c jar -H 'Content-Type: application/json' -d '{"email":"z@example.com","password":"Secret123"}' localhost:8001/auth/login
curl -b jar localhost:8002/users/me        # works: shared Redis
docker compose stop redis
curl -i -b jar localhost:8002/users/me     # 503
docker compose start redis
```
In production a load balancer sits in front, so no sticky sessions are needed. Redis should be replicated with failover; if it loses its data, everyone logs in again.

## 8. When to use which
- **Sessions**: browser apps with their own backend, banking, admin panels, anywhere instant logout matters. A good default.
- **JWT access tokens**: many services verifying identity independently, service-to-service calls, third-party APIs, where a short revocation delay is acceptable. Across services prefer asymmetric signing (RS256/EdDSA) so verifiers can't mint tokens.
- **Both**: common. Cookie session between browser and gateway, short JWTs between internal services.

For SecureBank, use sessions for the customer web app.
