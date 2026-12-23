"""Phase 10: one test per attack. A pass means the attack was refused."""
import time

import jwt
import pytest

from app.config import settings
from app.database import SessionLocal
from app.models import Account, User, UserRole
from app.services import session_service
from tests.test_phase6_9 import PASSWORD, make, sign_in


def login(client, email, password=PASSWORD, path="/auth/login"):
    return client.post(path, json={"email": email, "password": password})


def test_01_wrong_password_looks_like_unknown_user(client):
    make("alice")
    for path in ("/auth/login", "/jwt/auth/login"):
        wrong = login(client, "alice@example.com", "Wrong12345", path)
        unknown = login(client, "ghost@example.com", "Wrong12345", path)
        assert wrong.status_code == unknown.status_code == 401
        assert wrong.json() == unknown.json()  # no account enumeration here
        assert "set-cookie" not in wrong.headers


@pytest.mark.parametrize("url", ["/users/me", "/accounts", "/admin/users",
                                 "/staff/transactions", "/jwt/me"])
def test_02_no_credentials(client, url):
    assert client.get(url).status_code == 401


@pytest.mark.parametrize("change", [
    {"exp": -60},                  # expired
    {"key": "attacker-key-" * 4},  # forged signature
    {"alg": "none"},               # unsigned
    {"type": "refresh"},           # wrong token type
])
def test_03_bad_jwt(client, change):
    now = int(time.time())
    claims = {"sub": "1", "role": "admin", "type": change.get("type", "access"),
              "exp": now + change.get("exp", 300)}
    alg = change.get("alg", "HS256")
    key = None if alg == "none" else change.get("key", settings.jwt_secret)
    token = jwt.encode(claims, key, algorithm=alg)
    r = client.get("/jwt/me", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 401


def test_04_revoked_refresh_token(client):
    make("alice")
    login(client, "alice@example.com", path="/jwt/auth/login")
    stolen = client.cookies["refresh_token"]
    assert client.post("/jwt/auth/logout").status_code == 204
    client.cookies.clear()
    r = client.post("/jwt/auth/refresh", headers={"Cookie": f"refresh_token={stolen}"})
    assert r.status_code == 401


@pytest.mark.parametrize("url", ["/admin/users", "/admin/stats", "/admin/api-keys"])
def test_05_customer_on_admin_endpoint(client, url):
    make("alice")
    sign_in(client, "alice")
    assert client.get(url).status_code == 403


def test_06_other_customers_account(client):
    _, a_id, a_no = make("alice", balance=100)
    _, b_id, _ = make("bobby", balance=100)
    headers = sign_in(client, "alice")
    assert client.get(f"/accounts/{b_id}").status_code == 403
    assert client.get(f"/accounts/{b_id}/transactions").status_code == 403
    r = client.post(f"/accounts/{b_id}/transfer", headers=headers,
                    json={"to_number": a_no, "amount_cents": 100})
    assert r.status_code == 403
    with SessionLocal() as db:  # and no money moved
        assert db.get(Account, b_id).balance_cents == 100


def test_07_invalid_api_key(client):
    url = "/external/v1/transactions/summary"
    for headers in ({}, {"X-API-Key": ""}, {"X-API-Key": "sb_made_up"}):
        assert client.get(url, headers=headers).status_code == 401


@pytest.mark.parametrize("how", ["idle", "absolute"])
def test_08_expired_session(client, clean_state, monkeypatch, how):
    make("alice")
    sign_in(client, "alice")
    old = client.cookies["session_id"]
    if how == "idle":
        clean_state.pexpire(session_service._key(old), 20)
        time.sleep(0.1)  # let Redis really expire it
    else:
        monkeypatch.setattr(settings, "session_absolute_ttl_seconds", -1)
    client.cookies.clear()
    r = client.get("/users/me", headers={"Cookie": f"session_id={old}"})
    assert r.status_code == 401


def test_09_unauthorized_role_changes(client):
    victim, _, _ = make("alice")
    make("emma", UserRole.employee)
    make("adam", UserRole.admin)
    for name in ("alice", "emma"):
        headers = sign_in(client, name)
        r = client.patch(f"/admin/users/{victim}", json={"role": "employee"}, headers=headers)
        assert r.status_code == 403
    headers = sign_in(client, "adam")
    r = client.patch(f"/admin/users/{victim}", json={"role": "admin"}, headers=headers)
    assert r.status_code == 422
    r = client.post("/auth/register", json={  # mass assignment attempt
        "email": "m@example.com", "username": "mallory", "password": PASSWORD, "role": "admin"})
    assert r.status_code == 201
    with SessionLocal() as db:
        assert db.get(User, victim).role == UserRole.customer
        assert db.query(User).filter_by(username="mallory").one().role == UserRole.customer


@pytest.mark.parametrize("attack", ["missing", "wrong", "other_session", "foreign_origin"])
def test_10_csrf(client, attack):
    _, a_id, _ = make("alice", balance=100)
    _, _, b_no = make("bobby", balance=0)
    other = sign_in(client, "bobby")
    good = sign_in(client, "alice")
    headers = {"missing": {}, "wrong": {"X-CSRF-Token": "x"}, "other_session": other,
               "foreign_origin": {**good, "Origin": "https://evil.example"}}[attack]
    body = {"to_number": b_no, "amount_cents": 1}
    assert client.post(f"/accounts/{a_id}/transfer", json=body,
                       headers=headers).status_code == 403
    assert client.post(f"/accounts/{a_id}/transfer", json=body,
                       headers=good).status_code == 201  # control: the real user can
