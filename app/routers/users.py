from fastapi import APIRouter, Depends

from app.csrf import require_csrf_token
from app.dependencies import get_current_user
from app.models.user import User
from app.schemas.user import UserPublic

router = APIRouter(prefix="/users", tags=["users"])


@router.get("/me", response_model=UserPublic)
def read_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/me/transfer", dependencies=[Depends(require_csrf_token)])
def transfer(to: str, amount: int, current_user: User = Depends(get_current_user)):
    """Pretend money transfer: the classic CSRF target. Moves nothing."""
    return {"from": current_user.username, "to": to, "amount": amount}
