from collections.abc import Generator

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.config import settings
from app.database import SessionLocal
from app.models.user import User
from app.services import session_service


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_user(request: Request, db: Session = Depends(get_db)) -> User:
    session_id = request.cookies.get(settings.session_cookie_name)
    if not session_id:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")

    data = session_service.get_session(session_id)
    if data is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, detail="Session expired or invalid"
        )

    user = db.get(User, data["user_id"])
    if user is None or not user.is_active:
        session_service.delete_session(session_id)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED, detail="Session expired or invalid"
        )
    return user
