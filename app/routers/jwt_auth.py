import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from redis import RedisError
from sqlalchemy.orm import Session

from app.config import settings
from app.dependencies import get_db
from app.models.user import User
from app.schemas.user import UserLogin
from app.services import auth_service, jwt_service

router = APIRouter(prefix="/jwt", tags=["jwt"])
bearer = HTTPBearer(auto_error=False)

COOKIE = "refresh_token"
COOKIE_OPTIONS = {
    "httponly": True,             # JavaScript can't read it
    "secure": settings.cookie_secure,
    "samesite": "strict",         # not sent on cross-site requests
    "path": "/jwt/auth",          # sent only to refresh/logout, not the whole API
}


def _respond(response: Response, user: User, refresh: str, max_age: int) -> dict:
    response.set_cookie(COOKIE, refresh, max_age=max_age, **COOKIE_OPTIONS)
    response.headers["Cache-Control"] = "no-store"
    return {"access_token": jwt_service.create_access_token(user.id, user.role.value),
            "token_type": "bearer", "expires_in": settings.access_ttl_seconds}


@router.post("/auth/login")
def login(data: UserLogin, response: Response, db: Session = Depends(get_db)):
    try:
        user = auth_service.authenticate_user(db, data.email, data.password)
    except auth_service.InactiveUserError:
        raise HTTPException(403, detail="Account is disabled")
    if user is None:
        raise HTTPException(401, detail="Invalid email or password")
    refresh = jwt_service.create_refresh_token(user.id)
    return _respond(response, user, refresh, settings.refresh_ttl_seconds)


@router.post("/auth/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        claims = jwt_service.decode(request.cookies.get(COOKIE, ""), "refresh")
        user = db.get(User, int(claims["sub"]))
        if user is None or not user.is_active:
            jwt_service.revoke_family(claims["fam"])
            raise jwt_service.TokenError("user disabled")
        new_refresh = jwt_service.rotate_refresh_token(claims)
    except jwt_service.TokenError:
        raise HTTPException(401, detail="Invalid refresh token")
    claims = jwt_service.decode(new_refresh, "refresh")
    remaining = claims["exp"] - int(time.time())
    return _respond(response, user, new_refresh, max(1, remaining))


@router.post("/auth/logout", status_code=204)
def logout(request: Request, response: Response):
    response.delete_cookie(COOKIE, **COOKIE_OPTIONS)
    try:
        claims = jwt_service.decode(request.cookies.get(COOKIE, ""), "refresh")
        jwt_service.revoke_family(claims["fam"])
    except jwt_service.TokenError:
        pass  # nothing valid to revoke
    except RedisError:
        response.status_code = 503  # cookie cleared, but a stolen copy isn't revoked


@router.get("/me")
def me(creds: HTTPAuthorizationCredentials | None = Depends(bearer)):
    """Stateless: everything comes from the signed token. No Redis, no database."""
    try:
        claims = jwt_service.decode(creds.credentials if creds else "", "access")
    except jwt_service.TokenError:
        raise HTTPException(401, detail="Invalid or expired access token",
                            headers={"WWW-Authenticate": "Bearer"})
    return {"id": int(claims["sub"]), "role": claims["role"], "exp": claims["exp"]}
