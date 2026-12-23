"""Authorization Code Flow + PKCE, shared by Calendar (OAuth) and Sign-In (OIDC)."""
import base64
import hashlib
import json
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import HTTPException, Request
from fastapi.responses import RedirectResponse

from app.config import settings
from app.redis_client import redis_client

AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
TOKEN_URL = "https://oauth2.googleapis.com/token"
REVOKE_URL = "https://oauth2.googleapis.com/revoke"
ISSUERS = ["https://accounts.google.com", "accounts.google.com"]
STATE_COOKIE = "oauth_state"
_jwks = jwt.PyJWKClient("https://www.googleapis.com/oauth2/v3/certs")


def start(purpose: str, scope: str, redirect_path: str, user_id: int | None = None):
    if not (settings.google_client_id and settings.google_client_secret):
        raise HTTPException(503, detail="Google credentials are not configured")
    state, verifier, nonce = (secrets.token_urlsafe(32), secrets.token_urlsafe(64),
                              secrets.token_urlsafe(32))
    redirect_uri = settings.base_url + redirect_path
    redis_client.set(f"oauth:{state}", json.dumps(
        {"purpose": purpose, "verifier": verifier, "nonce": nonce,
         "user_id": user_id, "redirect_uri": redirect_uri}), ex=600)
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    response = RedirectResponse(AUTH_URL + "?" + urlencode({
        "client_id": settings.google_client_id, "redirect_uri": redirect_uri,
        "response_type": "code", "scope": scope, "state": state, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256"}), status_code=303)
    # Ties the flow to THIS browser. Lax, because Google redirects back cross-site.
    response.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True,
                        secure=settings.cookie_secure, samesite="lax", path="/")
    return response


def consume_state(request: Request, state: str, purposes: set[str]) -> dict:
    cookie = request.cookies.get(STATE_COOKIE, "")
    if not state or not secrets.compare_digest(state.encode(), cookie.encode()):
        raise HTTPException(400, detail="Invalid OAuth state")
    raw = redis_client.getdel(f"oauth:{state}")  # single use
    flow = json.loads(raw) if raw else None
    if flow is None or flow["purpose"] not in purposes:
        raise HTTPException(400, detail="Invalid OAuth state")
    return flow


def exchange_code(code: str, flow: dict) -> dict:
    """Server to server: the client secret never reaches the browser."""
    try:
        r = httpx.post(TOKEN_URL, timeout=10, data={
            "grant_type": "authorization_code", "code": code,
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "redirect_uri": flow["redirect_uri"], "code_verifier": flow["verifier"]})
    except httpx.HTTPError:
        raise HTTPException(502, detail="Could not reach Google")
    if r.status_code != 200:
        raise HTTPException(400, detail="Code exchange failed")
    return r.json()


def verify_id_token(token: str, nonce: str) -> dict:
    try:
        key = _jwks.get_signing_key_from_jwt(token).key  # Google's public key
        claims = jwt.decode(
            token, key, algorithms=["RS256"],           # signature
            audience=settings.google_client_id,         # issued for OUR app
            issuer=ISSUERS,                             # issued by Google
            leeway=30,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(401, detail="Invalid ID token")
    if claims.get("nonce") != nonce:                    # belongs to THIS login
        raise HTTPException(401, detail="Invalid ID token")
    if claims.get("azp", settings.google_client_id) != settings.google_client_id:
        raise HTTPException(401, detail="Invalid ID token")
    return claims
