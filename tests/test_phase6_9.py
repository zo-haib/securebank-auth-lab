import time
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app.config import settings
from app.database import SessionLocal
from app.models import Account, ApiKey, User, UserRole
from app.security import hash_password
from app.services import google_oauth

PASSWORD = "Secret123"


def make(name, role=UserRole.customer, balance=None):
    with SessionLocal() as db:
        user = User(email=f"{name}@example.com", username=name, role=role,
                    password_hash=hash_password(PASSWORD))
        db.add(user)
        db.flush()
        account = None
        if balance is not None:
            account = Account(owner_id=user.id, number=f"SB{user.id:012}", balance_cents=balance)
            db.add(account)
        db.commit()
        return user.id, account and account.id, account and account.number


def sign_in(client, name):
    client.cookies.clear()
    assert client.post("/auth/login", json={"email": f"{name}@example.com",
                                            "password": PASSWORD}).status_code == 200
    return {"X-CSRF-Token": client.get("/auth/csrf").json()["csrf_token"]}


def test_401_403_and_bola(client):
    _, a_id, a_no = make("alice", balance=1000)
    _, b_id, b_no = make("bobby", balance=500)
    body = {"to_number": b_no, "amount_cents": 300}
    assert client.get(f"/accounts/{a_id}").status_code == 401
    assert client.post(f"/accounts/{a_id}/transfer", json=body).status_code == 401

    h = sign_in(client, "alice")
    for url in (f"/accounts/{b_id}", f"/accounts/{b_id}/transactions", "/accounts/999",
                "/staff/transactions", "/admin/users"):
        assert client.get(url).status_code == 403, url
    steal = {"to_number": a_no, "amount_cents": 1}
    assert client.post(f"/accounts/{b_id}/transfer", json=steal, headers=h).status_code == 403
    assert client.post(f"/accounts/{a_id}/transfer", json=body).status_code == 403  # no CSRF
    r = client.post(f"/accounts/{a_id}/transfer", json=body, headers=h)
    assert r.status_code == 201 and r.json()["balance_cents"] == 700
    for bad, code in ((-5, 422), (0, 422), (10_000, 409)):
        assert client.post(f"/accounts/{a_id}/transfer", headers=h,
                           json={"to_number": b_no, "amount_cents": bad}).status_code == code


def test_staff_and_admin_boundaries(client):
    customer, _, _ = make("alice", balance=1000)
    employee, _, _ = make("emma", UserRole.employee)
    admin, _, _ = make("adam", UserRole.admin)

    sign_in(client, "emma")
    assert client.get(f"/staff/customers/{customer}").status_code == 200
    assert client.get(f"/staff/customers/{admin}").status_code == 403
    assert client.get("/admin/users").status_code == 403
    assert client.get("/accounts").status_code == 403

    h = sign_in(client, "adam")
    assert client.get("/staff/transactions").status_code == 403
    assert client.patch(f"/admin/users/{admin}", json={"is_active": False},
                        headers=h).status_code == 403
    assert client.patch(f"/admin/users/{employee}", json={"is_active": False},
                        headers=h).status_code == 200


def test_api_keys(client):
    make("adam", UserRole.admin)
    h = sign_in(client, "adam")
    created = client.post("/admin/api-keys", headers=h, json={
        "name": "partner", "scopes": ["transactions:summary"],
        "rate_limit_per_minute": 3}).json()
    key = {"X-API-Key": created["api_key"]}
    with SessionLocal() as db:
        assert created["api_key"] not in db.get(ApiKey, created["id"]).key_hash
    url = "/external/v1/transactions/summary"
    client.cookies.clear()
    assert client.get(url).status_code == 401
    assert client.get(url, headers={"X-API-Key": "nope"}).status_code == 401
    assert client.get(url, headers=key).status_code == 200
    assert client.get("/external/v1/accounts/x/status", headers=key).status_code == 403
    codes = [client.get(url, headers=key).status_code for _ in range(3)]
    assert codes[-1] == 429
    h = sign_in(client, "adam")
    assert client.delete(f"/admin/api-keys/{created['id']}", headers=h).status_code == 204
    assert client.get(url, headers=key).status_code == 401


# ---- Google: the network is simulated, the token verification is real ----
PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def google(monkeypatch):
    monkeypatch.setattr(settings, "google_client_id", "my-client")
    monkeypatch.setattr(settings, "google_client_secret", "my-secret")
    monkeypatch.setattr(google_oauth._jwks, "get_signing_key_from_jwt",
                        lambda t: type("K", (), {"key": PRIVATE.public_key()}))
    claims = {}
    monkeypatch.setattr(google_oauth, "exchange_code", lambda code, flow: {
        "id_token": jwt.encode({
            "iss": "https://accounts.google.com", "aud": "my-client", "sub": "g-1",
            "email": "newbie@gmail.com", "email_verified": True, "nonce": flow["nonce"],
            "iat": int(time.time()), "exp": int(time.time()) + 600, **claims},
            PRIVATE, algorithm="RS256")})
    return claims


def google_flow(client, path="/auth/google/login"):
    r = client.get(path, follow_redirects=False)
    query = parse_qs(urlparse(r.headers["location"]).query)
    assert query["code_challenge_method"] == ["S256"] and query["response_type"] == ["code"]
    url = f"/auth/google/callback?code=abc&state={query['state'][0]}"
    return url, client.get(url, follow_redirects=False)


def test_google_sign_in_and_state_is_single_use(client, google):
    url, r = google_flow(client)
    assert r.status_code == 303
    assert client.get("/users/me").json()["email"] == "newbie@gmail.com"
    assert client.get(url).status_code == 400


@pytest.mark.parametrize("bad", [
    {"aud": "other-app"}, {"iss": "https://evil.example"}, {"exp": 1}, {"nonce": "x"}])
def test_bad_id_tokens_rejected(client, google, bad):
    google.update(bad)
    assert google_flow(client)[1].status_code == 401


def test_forged_signature_and_state(client, google, monkeypatch):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    monkeypatch.setattr(google_oauth._jwks, "get_signing_key_from_jwt",
                        lambda t: type("K", (), {"key": other.public_key()}))
    assert google_flow(client)[1].status_code == 401
    assert client.get("/auth/google/callback?code=a&state=forged").status_code == 400


def test_no_silent_linking_by_email(client, google):
    make("alice")
    google["email"] = "alice@example.com"
    assert google_flow(client)[1].status_code == 409
    sign_in(client, "alice")
    assert google_flow(client, "/auth/google/link")[1].status_code == 303
    client.cookies.clear()
    assert google_flow(client)[1].status_code == 303
    assert client.get("/users/me").json()["username"] == "alice"
