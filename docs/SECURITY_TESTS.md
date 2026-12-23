# Phase 10: Security testing

## Expected results
| # | Attack | Expected | Security outcome |
|---|---|---|---|
| 1 | Wrong password | 401, no cookie | Same reply as an unknown email |
| 2 | No credentials | 401 | Nothing runs for anonymous users |
| 3 | Expired, forged, unsigned or wrong-type JWT | 401 | Only valid access tokens work |
| 4 | Revoked refresh token | 401 | A copy is useless after logout |
| 5 | Customer calls `/admin/*` | 403 | Role enforced on the server |
| 6 | Another customer's account (read, history, transfer) | 403 | BOLA blocked, no money moves |
| 7 | Missing or made-up API key | 401 | Unknown applications rejected |
| 8 | Expired session (idle or absolute) | 401 | An old cookie can't be reused |
| 9 | Customer or employee changes roles | 403 | No privilege escalation |
| 9 | Admin grants `admin` over HTTP | 422 | Value not accepted |
| 9 | `"role":"admin"` in registration | 201, role is `customer` | Extra field ignored |
| 10 | CSRF: no, wrong or another session's token, foreign Origin | 403 | Forged request refused |

Pytest covers every row. Postman covers a representative request for each of the ten areas (forged JWTs, absolute session timeout, admin role grant and another session's CSRF token are Pytest only).

## Pytest
```bash
uv run pytest -q
uv run pytest -v tests/test_phase10_security.py
```
Uses SQLite and fakeredis, so no services are needed.

## Postman (local test database only)
`demo/seed.py` creates accounts, including an admin, with a public password. Never run it against real data.
```bash
docker compose up -d
uv run alembic upgrade head
PYTHONPATH=. uv run python demo/seed.py
SESSION_TTL_SECONDS=20 COOKIE_SECURE=false uv run uvicorn app.main:app --port 8000
```
Import both files from `postman/`, select the **SecureBank local** environment, set `jwt_secret` to the server's `JWT_SECRET` (local only, don't export or commit it), then run the collection **in order**. Folder 08 waits about 22 s for the session to expire. To run one folder alone, run `00 Setup` first.

Command line:
```bash
npx newman@6 run postman/SecureBank.postman_collection.json \
  -e postman/local.postman_environment.json --env-var jwt_secret="$JWT_SECRET"
```

## Read results critically
A `401` can be right for the wrong reason. A token-signing script once failed and "expired token is rejected" still passed. The control request (a valid token must return 200) exposed it. Pair rejection tests with a success case.

## Known gaps (these tests passing does not cover them)
- **No login rate limiting.** Passwords can be guessed repeatedly. Fix this first.
- Registration returns 409 for an existing email, which reveals who has an account.
- A JWT access token stays valid up to 15 minutes after logout.
- Transfers have no idempotency key.
- Not tested here: TLS, security headers, dependency vulnerabilities, a real Google sign-in.
