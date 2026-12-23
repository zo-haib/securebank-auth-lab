import os
import tempfile

# Must be set before the app is imported: tests use a throwaway SQLite file.
_db = os.path.join(tempfile.mkdtemp(), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_db}"

os.environ["JWT_SECRET"] = "test-jwt-secret-" + "x" * 32
os.environ["CSRF_SECRET"] = "test-csrf-secret-" + "y" * 32

import fakeredis  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.database import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.services import apikey_service, google_oauth, jwt_service, session_service
from app.routers import google  # noqa: E402
import app.models as _models  # noqa: E402,F401


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    fake = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(session_service, "redis_client", fake)
    monkeypatch.setattr(jwt_service, "redis_client", fake)
    for module in (apikey_service, google_oauth, google):
        monkeypatch.setattr(module, "redis_client", fake)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    yield fake


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def registered(client):
    body = {"email": "zohaib@example.com", "username": "zohaib", "password": "Secret123"}
    assert client.post("/auth/register", json=body).status_code == 201
    return body
