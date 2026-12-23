import hashlib
import hmac

from fastapi import Depends, HTTPException, Request

from app.config import settings
from app.dependencies import get_current_user

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def csrf_token_for(session_id: str) -> str:
    # Tied to this session. Any instance can recompute it, so nothing to store.
    return hmac.new(settings.csrf_secret.encode(), session_id.encode(),
                    hashlib.sha256).hexdigest()


def require_csrf_token(request: Request, _=Depends(get_current_user)) -> None:  # 401 before 403
    session_id = request.cookies.get(settings.session_cookie_name, "")
    sent = request.headers.get("x-csrf-token", "")
    if not hmac.compare_digest(sent.encode(), csrf_token_for(session_id).encode()):
        raise HTTPException(403, detail="Missing or invalid CSRF token")


def origin_allowed(request: Request) -> bool:
    """Browsers attach Origin to cross-origin POSTs and page scripts can't forge it.
    Non-browser clients omit it, and they carry no victim's cookies."""
    origin = request.headers.get("origin")
    return request.method in SAFE_METHODS or origin is None or origin in settings.allowed_origins
