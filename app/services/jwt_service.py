"""Stateless access tokens + rotating refresh tokens."""
import time
import uuid

import jwt

from app.config import settings
from app.redis_client import redis_client

ALG = "HS256"


class TokenError(Exception):
    pass


def _encode(claims: dict) -> str:
    return jwt.encode(claims, settings.jwt_secret, algorithm=ALG)


def decode(token: str, expected_type: str) -> dict:
    """Checks signature and expiry. Never touches Redis or the database."""
    try:
        claims = jwt.decode(
            token, settings.jwt_secret, algorithms=[ALG],  # never trust the token's "alg"
            options={"require": ["exp", "sub", "type"]},
        )
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc))
    if claims["type"] != expected_type:  # a refresh token is not an access token
        raise TokenError("wrong token type")
    return claims


def create_access_token(user_id: int, role: str) -> str:
    now = int(time.time())
    return _encode({"sub": str(user_id), "role": role, "type": "access",
                    "iat": now, "exp": now + settings.access_ttl_seconds})


def _refresh_token(user_id: str, family: str, jti: str, exp: int) -> str:
    return _encode({"sub": user_id, "fam": family, "jti": jti,
                    "type": "refresh", "exp": exp})


def create_refresh_token(user_id: int) -> str:
    family, jti = uuid.uuid4().hex, uuid.uuid4().hex  # one family per login
    ttl = settings.refresh_ttl_seconds
    redis_client.set(f"refresh:{family}", jti, ex=ttl)
    return _refresh_token(str(user_id), family, jti, int(time.time()) + ttl)


def rotate_refresh_token(claims: dict) -> str:
    """Each refresh token works once. Reusing an old one revokes the whole login."""
    key = f"refresh:{claims['fam']}"
    new_jti = uuid.uuid4().hex
    ttl = max(1, claims["exp"] - int(time.time()))  # rotation never extends the login
    # One atomic command: replace only if the family exists, and return the old value.
    old = redis_client.set(key, new_jti, ex=ttl, xx=True, get=True)
    if old != claims["jti"]:
        redis_client.delete(key)
        raise TokenError("refresh token revoked or reused")
    return _refresh_token(claims["sub"], claims["fam"], new_jti, claims["exp"])


def revoke_family(family: str) -> None:
    redis_client.delete(f"refresh:{family}")
