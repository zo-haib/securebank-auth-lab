import hashlib
import secrets
import time
from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException
from fastapi.security import APIKeyHeader
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.dependencies import get_db
from app.models.bank import ApiKey
from app.redis_client import redis_client

header = APIKeyHeader(name="X-API-Key", auto_error=False)


def _hash(key: str) -> str:
    # SHA-256 is right here: the key is 256 random bits, so it can't be guessed.
    # Passwords are guessable, which is why they need slow Argon2.
    return hashlib.sha256(key.encode()).hexdigest()


def create(db: Session, name, scopes, days, rate, admin_id) -> tuple[str, ApiKey]:
    key = "sb_" + secrets.token_urlsafe(32)
    row = ApiKey(name=name, prefix=key[:11], key_hash=_hash(key), scopes=" ".join(scopes),
                 rate_limit_per_minute=rate, created_by=admin_id,
                 expires_at=datetime.now(timezone.utc) + timedelta(days=days))
    db.add(row)
    db.commit()
    return key, row


def require_scope(scope: str):
    def check(key: str | None = Depends(header), db: Session = Depends(get_db)) -> ApiKey:
        row = db.scalar(select(ApiKey).where(ApiKey.key_hash == _hash(key))) if key else None
        expires = row and row.expires_at
        if expires and expires.tzinfo is None:  # SQLite drops the timezone
            expires = expires.replace(tzinfo=timezone.utc)
        if row is None or row.revoked_at or expires <= datetime.now(timezone.utc):
            raise HTTPException(401, detail="Invalid API key")

        now = int(time.time())  # fixed one-minute window, shared by all instances
        counter = f"ratelimit:{row.id}:{now // 60}"
        count, _ = redis_client.pipeline().incr(counter).expire(counter, 120).execute()
        if count > row.rate_limit_per_minute:
            raise HTTPException(429, detail="Rate limit exceeded",
                                headers={"Retry-After": str(60 - now % 60)})
        if scope not in row.scopes.split():
            raise HTTPException(403, detail="Key lacks the required scope")
        return row
    return check
