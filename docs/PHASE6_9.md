# Phases 6-9: Authorization, API keys, OAuth 2.0, OpenID Connect

## Setup
```bash
uv sync
uv run alembic upgrade head        # works on an empty or Phase 1-5 database
uv run uvicorn app.main:app --port 8000
uv run python -m app.cli you@example.com   # after registering: your first admin
```
If Alembic says "Can't locate revision" (you had local migrations), run `uv run alembic stamp --purge base` first.

---
# Phase 6: Authorization and RBAC
| Term | Question | Example |
|---|---|---|
| Authentication | Who are you? | valid session, else **401** |
| Authorization | May you do this? | else **403** |
| RBAC | May your *role* do this? | only admins list users |
| BOLA | Did we check *this object* is yours? | Alice requests Bob's account ID |

RBAC alone does not stop BOLA: Alice and Bob are both customers, so both pass the role check.
```python
db.get(Account, account_id)                                       # vulnerable
db.query(Account).filter_by(id=account_id, owner_id=user.id)      # safe
```
| Endpoint | Role | Object rule |
|---|---|---|
| `GET /users/me` | any signed in | yourself |
| `GET /accounts`, `/accounts/{id}`, `/{id}/transactions` | customer | own only |
| `POST /accounts/{id}/transfer` | customer | own source, both active, enough funds, CSRF |
| `GET /staff/customers/{id}` | employee | customers only, masked account numbers |
| `GET /staff/transactions`, `POST .../{id}/review` | employee | |
| `/admin/*` | admin | cannot modify admins |

Someone else's account and a missing account both return 403, so IDs can't be probed.
Roles are read from the database on each request, so changes apply immediately.
Transfers lock both rows in ID order and use integer cents. A real bank would also need idempotency keys (a retried request pays twice here) and an audit log.

---
# Phase 7: API keys
An API key identifies an **application**, not a person.

As admin (session cookie + `X-CSRF-Token`):
```http
POST /admin/api-keys
{"name":"partner","scopes":["transactions:summary"],"expires_in_days":30,"rate_limit_per_minute":60}

201 {"id":1,"api_key":"sb_...","warning":"Shown once. Store it now."}
```
The partner's server:
```http
GET /external/v1/transactions/summary
X-API-Key: sb_...

200 {"count":10,"total_cents":1000}
```
```bash
SECUREBANK_API_KEY=sb_... uv run python demo/partner_backend.py
```
Bad, expired or revoked key: 401. Missing scope: 403. Over limit: 429 with `Retry-After`. Revoke with `DELETE /admin/api-keys/{id}`.

Limits of this design: scopes are not tied to particular customers, so `accounts:read` can query any account number (it returns status only). The fixed window allows a burst of up to twice the limit at a minute boundary.

**Never put a private API key in frontend JavaScript.** The browser downloads your code, so anyone can read the key in the source or the Network tab. Minifying, obfuscating and build-time environment variables don't help: the value still ends up in the browser. Call your own backend, which holds the key and applies its own user authorization.

---
# Phase 8: OAuth 2.0 (delegated authorization)
| Term | Here |
|---|---|
| Resource Owner | you, who own the calendar |
| Client | SecureBank |
| Authorization Server | Google's sign-in and token endpoints |
| Resource Server | Google Calendar API |
| Authorization Code | one-time, short-lived value returned to the redirect URI |
| Access Token | what SecureBank presents to the Calendar API |
| Scope | the permission requested: `calendar.events.readonly` |
| Redirect URI | the pre-registered address Google sends you back to |

```mermaid
sequenceDiagram
    participant B as Browser (you)
    participant S as SecureBank (client)
    participant A as Google auth server
    participant R as Google API
    B->>S: GET /google/calendar/connect
    S->>S: make state, PKCE verifier, nonce (Redis, 10 min)
    S-->>B: 303 to Google (state, code_challenge, scope) + state cookie
    B->>A: sign in and consent
    A-->>B: redirect to redirect_uri?code&state
    B->>S: GET callback with code, state, cookies
    S->>S: state matches cookie and Redis, single use
    S->>A: POST code + code_verifier + client_secret
    A-->>S: access_token (plus id_token for openid)
    S->>R: GET events with Bearer access_token
    R-->>S: calendar data
```
- **state** stops an attacker from completing *their* flow in *your* browser.
- **PKCE** sends a hash first and the secret verifier later, so a stolen code is useless.
- **Code, not Implicit:** tokens come from a back-channel call, never in the URL.

We request no refresh token. The access token sits in Redis until it expires, then you reconnect. If you add refresh tokens, encrypt them at rest.

---
# Phase 9: OpenID Connect (authentication)
| | OAuth 2.0 | OIDC |
|---|---|---|
| Purpose | let an app call an API for you | tell an app who signed in |
| Scope | e.g. `calendar.events.readonly` | `openid email profile` |
| Result | access token | ID token as well |

| | Access token | ID token |
|---|---|---|
| Audience | the API | **your app** |
| Format | opaque to you | signed JWT |
| Use | call APIs | establish login, then discard |

**Why OAuth alone isn't identity:** an access token says "the bearer may do X". It doesn't say who is present, or that it was issued to your app. If you accept any working token as a login, a malicious app can replay the token a user gave *it* and sign in to yours.

**What Google sends back.** First to the browser: `?code=...&state=...`. Then to our server:
```json
{"access_token":"ya29...","expires_in":3599,"scope":"openid ...","token_type":"Bearer","id_token":"eyJ..."}
```
Decoded ID token payload (illustrative):
```json
{"iss":"https://accounts.google.com","aud":"<client id>","sub":"1098...","email":"you@gmail.com",
 "email_verified":true,"nonce":"...","iat":1798000000,"exp":1798003600}
```
`verify_id_token` checks the RS256 signature against Google's published keys, `iss`, `aud`, `exp`, `nonce` and `azp`. The app then requires `email_verified`.

**Account association** uses `sub`, not email. An existing password account is never linked automatically, because registration doesn't verify emails: someone could pre-register your address. Sign in with the password, then visit `/auth/google/link`.

After verification SecureBank creates its **own** session. Google's tokens are not your app's session.

---
# Google credentials
1. In Google Cloud Console create a project and configure the OAuth consent screen (Google Auth Platform). Add yourself as a test user.
2. Enable the Google Calendar API.
3. Create an OAuth client of type **Web application** with these redirect URIs:
   - `http://localhost:8000/auth/google/callback`
   - `http://localhost:8000/google/calendar/callback`
4. In `.env` set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `BASE_URL=http://localhost:8000`, and `COOKIE_SECURE=false` for local HTTP.
5. Visit http://localhost:8000/auth/google/login (use `localhost`, not `127.0.0.1`), then `/google/calendar/connect`, then `/google/calendar/events`.

Keep `SameSite=Lax` on the session cookie, or it won't be sent when Google redirects back.
