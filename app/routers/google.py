import re
import secrets

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.csrf import require_csrf_token
from app.dependencies import get_current_user, get_db
from app.models.user import User
from app.redis_client import redis_client
from app.routers.auth import _cookie_options
from app.services import google_oauth, session_service

router = APIRouter(tags=["google"])
CALENDAR_SCOPE = "https://www.googleapis.com/auth/calendar.events.readonly"
SIGNIN_PATH = "/auth/google/callback"
CALENDAR_PATH = "/google/calendar/callback"


# ---------------- Phase 8: OAuth 2.0 (delegated access, NOT login) ----------------
@router.get("/google/calendar/connect")
def connect(user: User = Depends(get_current_user)):
    return google_oauth.start("calendar", CALENDAR_SCOPE, CALENDAR_PATH, user.id)


@router.get(CALENDAR_PATH)
def calendar_callback(request: Request, state: str = "", code: str = "", error: str = "",
                      user: User = Depends(get_current_user)):
    flow = google_oauth.consume_state(request, state, {"calendar"})
    if error or not code:
        raise HTTPException(400, detail="Google authorization was not granted")
    if flow["user_id"] != user.id:
        raise HTTPException(403, detail="Flow was started by another user")
    tokens = google_oauth.exchange_code(code, flow)
    if CALENDAR_SCOPE not in tokens.get("scope", "").split():
        raise HTTPException(400, detail="Calendar permission was not granted")
    # Short-lived access token only, kept server-side until it expires.
    redis_client.set(f"gcal:{user.id}", tokens["access_token"], ex=tokens["expires_in"])
    return {"connected": True, "expires_in": tokens["expires_in"]}


@router.get("/google/calendar/events")
def events(user: User = Depends(get_current_user)):
    token = redis_client.get(f"gcal:{user.id}")
    if token is None:
        raise HTTPException(409, detail="Calendar not connected")
    r = httpx.get("https://www.googleapis.com/calendar/v3/calendars/primary/events",
                  params={"maxResults": 5}, timeout=10,
                  headers={"Authorization": f"Bearer {token}"})
    if r.status_code != 200:
        raise HTTPException(502, detail="Google Calendar request failed")
    return [{"summary": e.get("summary"), "start": e.get("start")}
            for e in r.json().get("items", [])]


@router.post("/google/calendar/disconnect", status_code=204,
             dependencies=[Depends(require_csrf_token)])
def disconnect(user: User = Depends(get_current_user)):
    token = redis_client.getdel(f"gcal:{user.id}")
    if token:
        try:
            httpx.post(google_oauth.REVOKE_URL, data={"token": token}, timeout=10)
        except httpx.HTTPError:
            pass  # our copy is gone; Google's expires on its own within the hour


# ---------------- Phase 9: OpenID Connect (login) ----------------
@router.get("/auth/google/login")
def google_login():
    return google_oauth.start("login", "openid email profile", SIGNIN_PATH)


@router.get("/auth/google/link")
def google_link(user: User = Depends(get_current_user)):
    """Signed-in users attach Google to their existing account."""
    return google_oauth.start("link", "openid email profile", SIGNIN_PATH, user.id)


def _new_google_user(db: Session, sub: str, email: str) -> User:
    if db.scalar(select(User).where(User.email == email)):
        # Never auto-link by email: our registration doesn't verify emails, so
        # whoever created that account may not own the address.
        raise HTTPException(409, detail="Sign in with your password, then visit /auth/google/link")
    base = re.sub(r"[^a-zA-Z0-9_]", "", email.split("@")[0])[:40] or "user"
    user = User(email=email, username=f"{base}_{secrets.token_hex(3)}",
                password_hash=None, google_sub=sub)
    db.add(user)
    return user


@router.get(SIGNIN_PATH)
def google_callback(request: Request, state: str = "", code: str = "", error: str = "",
                    db: Session = Depends(get_db)):
    flow = google_oauth.consume_state(request, state, {"login", "link"})
    if error or not code:
        raise HTTPException(400, detail="Google sign-in was cancelled")
    tokens = google_oauth.exchange_code(code, flow)
    claims = google_oauth.verify_id_token(tokens.get("id_token", ""), flow["nonce"])
    if claims.get("email_verified") is not True or not claims.get("email"):
        raise HTTPException(403, detail="Google email is not verified")

    sub = claims["sub"]  # the stable identity. Emails can change or be reassigned.
    user = db.scalar(select(User).where(User.google_sub == sub))
    if flow["purpose"] == "link":
        current = get_current_user(request, db)
        if current.id != flow["user_id"] or (user and user.id != current.id) \
                or current.google_sub not in (None, sub):
            raise HTTPException(409, detail="Cannot link this Google account")
        current.google_sub, user = sub, current
    elif user is None:
        user = _new_google_user(db, sub, claims["email"].lower())
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, detail="Account already exists, try again")
    if not user.is_active:
        raise HTTPException(403, detail="Account is disabled")

    old = request.cookies.get(settings.session_cookie_name)
    if old:
        session_service.delete_session(old)
    response = RedirectResponse("/#dashboard", status_code=303)
    response.set_cookie(settings.session_cookie_name, session_service.create_session(user.id),
                        max_age=settings.session_absolute_ttl_seconds, **_cookie_options())
    response.delete_cookie(google_oauth.STATE_COOKIE, path="/")
    return response
