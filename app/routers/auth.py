from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from redis import RedisError
from sqlalchemy.orm import Session

from app.config import settings
from app.csrf import csrf_token_for
from app.dependencies import get_current_user, get_db
from app.models.user import User
from app.schemas.user import UserCreate, UserLogin, UserPublic
from app.services import auth_service, session_service

router = APIRouter(prefix="/auth", tags=["auth"])


def _cookie_options() -> dict:
    return {
        "httponly": True,
        "secure": settings.cookie_secure,
        "samesite": settings.cookie_samesite,
        "path": "/",
    }


@router.post("/register", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def register(data: UserCreate, db: Session = Depends(get_db)):
    try:
        return auth_service.register_user(db, data)
    except auth_service.UserAlreadyExistsError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, detail=str(exc))


@router.post("/login", response_model=UserPublic)
def login(data: UserLogin, response: Response, db: Session = Depends(get_db)):
    try:
        user = auth_service.authenticate_user(db, data.email, data.password)
    except auth_service.InactiveUserError:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    if user is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password"
        )

    # A brand-new ID on every login (prevents session fixation).
    session_id = session_service.create_session(user.id)
    response.set_cookie(
        key=settings.session_cookie_name,
        value=session_id,
        max_age=settings.session_absolute_ttl_seconds,
        **_cookie_options(),
    )
    return user


@router.get("/csrf")
def csrf(request: Request, user: User = Depends(get_current_user)):
    return {"csrf_token": csrf_token_for(request.cookies[settings.session_cookie_name])}


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response):
    response.delete_cookie(settings.session_cookie_name, **_cookie_options())
    session_id = request.cookies.get(settings.session_cookie_name)
    if session_id:
        try:
            session_service.delete_session(session_id)  # the real logout
        except RedisError:
            response.status_code = 503  # session still alive on the server