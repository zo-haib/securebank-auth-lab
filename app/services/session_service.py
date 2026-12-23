import hashlib
import json
import secrets
import time

from app.config import settings
from app.redis_client import redis_client


def _key(session_id: str) -> str:
    # Store a hash of the ID, not the ID itself. If someone reads Redis,
    # they still can't forge a cookie from what they find.
    return "session:" + hashlib.sha256(session_id.encode()).hexdigest()


def create_session(user_id: int) -> str:
    session_id = secrets.token_urlsafe(32)  # 256 bits of randomness
    data = {"user_id": user_id, "created_at": int(time.time())}
    redis_client.setex(_key(session_id), settings.session_ttl_seconds, json.dumps(data))
    return session_id


def get_session(session_id: str) -> dict | None:
    key = _key(session_id)
    raw = redis_client.get(key)
    if raw is None:
        return None  # never existed, expired, or logged out

    data = json.loads(raw)

    if time.time() - data["created_at"] > settings.session_absolute_ttl_seconds:
        redis_client.delete(key)
        return None

    # Sliding expiration: activity pushes the idle timeout forward.
    redis_client.expire(key, settings.session_ttl_seconds)
    return data


def delete_session(session_id: str) -> None:
    redis_client.delete(_key(session_id))
