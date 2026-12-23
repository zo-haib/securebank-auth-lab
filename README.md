# SecureBank
A practice banking app (fake money) that demonstrates web authentication and authorization. FastAPI, PostgreSQL, Redis, and a single-page HTML frontend with no build step.

## Run it
Needs Python 3.13+, [uv](https://docs.astral.sh/uv/) and Docker.
```bash
cp .env.example .env      # first time only, then set the values below
docker compose up -d      # PostgreSQL and Redis
uv sync
uv run alembic upgrade head
uv run uvicorn app.main:app --port 8000
```
Open http://localhost:8000 (API docs: `/docs`).

| `.env` setting | Notes |
|---|---|
| `DATABASE_URL`, `REDIS_URL` | match `docker-compose.yml` |
| `JWT_SECRET`, `CSRF_SECRET` | required, 32+ characters: `python -c "import secrets; print(secrets.token_urlsafe(48))"` |
| `COOKIE_SECURE` | `false` on local HTTP, `true` behind HTTPS |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `BASE_URL` | optional, see `docs/PHASE6_9.md` |

## First steps
1. **Sign up** in the app. Register a second user to be your admin.
2. `uv run python -m app.cli admin@example.com` makes that user an admin.
3. As admin, **Open account** for each customer ($1,000 of fake money).
4. As a customer, send money to another account number.
5. As admin, **Make employee** on a user to try the Staff screen.

## What each role sees
| Role | Screen | Can do |
|---|---|---|
| Customer | Accounts | own balances and transactions, transfers |
| Employee | Staff | view a customer (masked numbers), review transactions |
| Admin | Admin | stats, manage users, open accounts, API keys |

The browser hides links for convenience only. The server enforces every permission.

## How the frontend talks to the backend
- Served by FastAPI from `app/static/index.html`, same origin as the API.
- Login sets an HttpOnly session cookie. JavaScript never reads it.
- It fetches `/auth/csrf` and sends `X-CSRF-Token` on changes.
- All server text is escaped before it is shown.
- The JWT, API key client and Calendar features are API only.

## Project layout
```
app/
  main.py          routes, Origin check, Redis-down handling, static files
  config.py        settings from .env
  authz.py         role and ownership checks
  csrf.py          CSRF token and Origin allowlist
  dependencies.py  database and current user
  security.py      password hashing
  routers/         auth, jwt_auth, users, accounts, staff, admin, external, google
  services/        sessions, JWT, API keys, Google OAuth/OIDC
  models/ schemas/ database tables and request shapes
  static/          the web interface
alembic/  tests/  postman/  demo/  docs/
```

## Main API
| Area | Endpoints |
|---|---|
| Sessions | `POST /auth/register`, `/auth/login`, `/auth/logout`, `GET /auth/csrf`, `/users/me` |
| JWT | `POST /jwt/auth/login`, `/refresh`, `/logout`, `GET /jwt/me` |
| Banking | `GET /accounts`, `/accounts/{id}/transactions`, `POST /accounts/{id}/transfer` |
| Staff / Admin | `/staff/*`, `/admin/*` |
| Machine access | `/external/v1/*` with `X-API-Key` |
| Google | `/auth/google/login`, `/google/calendar/connect` |

## Tests
```bash
uv run pytest -q
```
Postman instructions and expected results: `docs/SECURITY_TESTS.md`.

## Not production ready
No login rate limiting, transfer idempotency keys or audit log. Registration does not verify email. The hero picture and video load from external hosts; if they fail, a built-in drawing is shown.
