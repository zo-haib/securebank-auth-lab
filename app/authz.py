"""Reusable authorization. 401 = who are you? 403 = I know you, and the answer is no."""
from fastapi import Depends, HTTPException
from sqlalchemy.orm import Session

from app.dependencies import get_current_user, get_db
from app.models.bank import Account
from app.models.user import User, UserRole


def require_roles(*allowed: UserRole):
    def check(user: User = Depends(get_current_user)) -> User:  # raises 401 first
        if user.role not in allowed:
            raise HTTPException(403, detail="Not permitted")
        return user
    return check


customer_only = require_roles(UserRole.customer)
employee_only = require_roles(UserRole.employee)
admin_only = require_roles(UserRole.admin)


def owned_account(account_id: int, user: User = Depends(customer_only),
                  db: Session = Depends(get_db)) -> Account:
    """Object-level check (anti-BOLA). Ownership is part of the query."""
    account = db.query(Account).filter_by(id=account_id, owner_id=user.id).first()
    if account is None:
        # Same answer for "someone else's" and "doesn't exist": no ID probing.
        raise HTTPException(403, detail="Not permitted")
    return account
