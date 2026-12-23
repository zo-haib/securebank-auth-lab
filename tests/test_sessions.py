import time

from app.config import settings


def login(client, body):
    return client.post(
        "/auth/login", json={"email": body["email"], "password": body["password"]}
    )


def test_me_without_cookie_is_401(client):
    r = client.get("/users/me")
    assert r.status_code == 401
    assert r.json()["detail"] == "Not authenticated"


def test_login_sets_httponly_cookie_and_stores_session(client, registered, clean_state):
    r = login(client, registered)
    assert r.status_code == 200
    set_cookie = r.headers["set-cookie"].lower()
    assert "httponly" in set_cookie
    assert "samesite=lax" in set_cookie
    assert settings.session_cookie_name in client.cookies
    assert len(clean_state.keys("session:*")) == 1


def test_me_with_session(client, registered):
    login(client, registered)
    r = client.get("/users/me")
    assert r.status_code == 200
    assert r.json()["email"] == "zohaib@example.com"
    assert "password" not in r.text


def test_wrong_password_sets_no_cookie(client, registered):
    r = client.post(
        "/auth/login", json={"email": registered["email"], "password": "WrongPass1"}
    )
    assert r.status_code == 401
    assert "set-cookie" not in r.headers


def test_logout_kills_session_even_if_cookie_is_replayed(client, registered, clean_state):
    login(client, registered)
    stolen = client.cookies[settings.session_cookie_name]

    assert client.post("/auth/logout").status_code == 204
    assert clean_state.keys("session:*") == []

    client.cookies.set(settings.session_cookie_name, stolen)  # attacker replays it
    r = client.get("/users/me")
    assert r.status_code == 401
    assert r.json()["detail"] == "Session expired or invalid"


def test_logout_is_idempotent(client):
    assert client.post("/auth/logout").status_code == 204


def test_each_login_gets_new_session_id(client, registered):
    login(client, registered)
    first = client.cookies[settings.session_cookie_name]
    login(client, registered)
    assert client.cookies[settings.session_cookie_name] != first


def test_idle_expiry(client, registered, clean_state):
    login(client, registered)
    key = clean_state.keys("session:*")[0]
    clean_state.expire(key, 1)
    time.sleep(1.5)
    assert client.get("/users/me").status_code == 401


def test_activity_refreshes_ttl(client, registered, clean_state):
    login(client, registered)
    key = clean_state.keys("session:*")[0]
    clean_state.expire(key, 5)
    client.get("/users/me")
    assert clean_state.ttl(key) > 5


def test_absolute_lifetime_cap(client, registered, monkeypatch):
    login(client, registered)
    real = time.time
    monkeypatch.setattr(
        time, "time", lambda: real() + settings.session_absolute_ttl_seconds + 10
    )
    assert client.get("/users/me").status_code == 401
