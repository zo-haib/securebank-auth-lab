import pytest
import redis

from app.services import jwt_service, session_service
from tests.test_sessions import login


def jwt_login(client, body):
    return client.post("/jwt/auth/login",
                       json={"email": body["email"], "password": body["password"]})


def bearer(response):
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_refresh_cookie_attributes(client, registered):
    cookie = jwt_login(client, registered).headers["set-cookie"].lower()
    for part in ("httponly", "samesite=strict", "path=/jwt/auth", "max-age=604800"):
        assert part in cookie


def test_rotation_and_reuse_detection(client, registered):
    jwt_login(client, registered)
    old = client.cookies["refresh_token"]
    assert client.post("/jwt/auth/refresh").status_code == 200
    new = client.cookies["refresh_token"]
    assert new != old
    for token in (old, new):  # replaying the old one kills the new one too
        client.cookies.clear()
        r = client.post("/jwt/auth/refresh", headers={"Cookie": f"refresh_token={token}"})
        assert r.status_code == 401


def test_jwt_logout_leaves_access_token_valid(client, registered):
    r = jwt_login(client, registered)
    stolen = client.cookies["refresh_token"]
    assert client.post("/jwt/auth/logout").status_code == 204
    assert client.post("/jwt/auth/refresh",
                       headers={"Cookie": f"refresh_token={stolen}"}).status_code == 401
    assert client.get("/jwt/me", headers=bearer(r)).status_code == 200


def test_expired_and_wrong_type_tokens(client, registered, monkeypatch):
    jwt_login(client, registered)
    refresh = client.cookies["refresh_token"]
    assert client.get("/jwt/me",
                      headers={"Authorization": f"Bearer {refresh}"}).status_code == 401
    monkeypatch.setattr(jwt_service.settings, "access_ttl_seconds", -10)
    r = jwt_login(client, registered)
    assert client.get("/jwt/me", headers=bearer(r)).status_code == 401


def test_redis_down(client, registered, monkeypatch):
    access = bearer(jwt_login(client, registered))
    login(client, registered)
    server = redis.Redis(port=1, socket_connect_timeout=0.2)  # nothing listens here
    monkeypatch.setattr(session_service, "redis_client", server)
    monkeypatch.setattr(jwt_service, "redis_client", server)
    assert client.get("/users/me").status_code == 503
    assert client.get("/jwt/me", headers=access).status_code == 200
    assert client.post("/jwt/auth/refresh").status_code == 503
    assert jwt_login(client, registered).status_code == 503
    assert client.post("/auth/logout").status_code == 503


@pytest.mark.parametrize("headers,expected", [
    ({}, 403),
    ({"X-CSRF-Token": "wrong"}, 403),
    ("valid", 200),
    ("evil-origin", 403),
])
def test_csrf(client, registered, headers, expected):
    login(client, registered)
    token = {"X-CSRF-Token": client.get("/auth/csrf").json()["csrf_token"]}
    if headers == "valid":
        headers = token
    elif headers == "evil-origin":
        headers = {**token, "Origin": "http://localhost:9000"}
    r = client.post("/users/me/transfer?to=bob&amount=5", headers=headers)
    assert r.status_code == expected
