import secrets
from datetime import datetime, timezone
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.authz import admin_only
from app.csrf import require_csrf_token
from app.dependencies import get_db
from app.models.bank import Account, ApiKey, Transaction
from app.models.user import User, UserRole
from app.schemas.user import UserCreate, UserPublic
from app.services import apikey_service, auth_service

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(admin_only)])
csrf = [Depends(require_csrf_token)]


@router.get("/users", response_model=list[UserPublic])
def users(db: Session = Depends(get_db)):
    return db.scalars(select(User).order_by(User.id).limit(200)).all()


class UserUpdate(BaseModel):
    is_active: bool | None = None
    role: Literal["customer", "employee"] | None = None  # no minting admins over HTTP


@router.patch("/users/{user_id}", response_model=UserPublic, dependencies=csrf)
def update_user(user_id: int, data: UserUpdate, db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(404, detail="No such user")
    if user.role == UserRole.admin:  # includes yourself
        raise HTTPException(403, detail="Admins can't be changed here")
    if data.is_active is not None:
        user.is_active = data.is_active
    if data.role is not None:
        user.role = UserRole(data.role)
    db.commit()
    return user


@router.post("/employees", response_model=UserPublic, status_code=201, dependencies=csrf)
def create_employee(data: UserCreate, db: Session = Depends(get_db)):
    try:
        user = auth_service.register_user(db, data, role=UserRole.employee)
    except auth_service.UserAlreadyExistsError as exc:
        raise HTTPException(409, detail=str(exc))
    return user


class NewAccount(BaseModel):
    owner_id: int
    opening_balance_cents: int = Field(0, ge=0)


@router.post("/accounts", status_code=201, dependencies=csrf)
def open_account(data: NewAccount, db: Session = Depends(get_db)):
    owner = db.get(User, data.owner_id)
    if owner is None or owner.role != UserRole.customer:
        raise HTTPException(422, detail="Owner must be a customer")
    account = Account(owner_id=owner.id, balance_cents=data.opening_balance_cents,
                      number="SB" + str(secrets.randbelow(10**12)).zfill(12))
    db.add(account)
    db.commit()
    return {"id": account.id, "number": account.number}


@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    return {name: db.scalar(select(func.count()).select_from(model))
            for name, model in (("users", User), ("accounts", Account),
                                ("transactions", Transaction))}


class NewKey(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[Literal["accounts:read", "transactions:summary"]] = Field(min_length=1)
    expires_in_days: int = Field(90, ge=1, le=365)
    rate_limit_per_minute: int = Field(60, ge=1, le=10_000)


@router.post("/api-keys", status_code=201, dependencies=csrf)
def create_key(data: NewKey, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    key, row = apikey_service.create(
        db, data.name, data.scopes, data.expires_in_days,
        data.rate_limit_per_minute, user.id)
    return {"id": row.id, "api_key": key, "warning": "Shown once. Store it now."}


@router.get("/api-keys")
def list_keys(db: Session = Depends(get_db)):
    return [{"id": k.id, "name": k.name, "prefix": k.prefix, "scopes": k.scopes.split(),
             "expires_at": k.expires_at, "revoked_at": k.revoked_at}
            for k in db.scalars(select(ApiKey).order_by(ApiKey.id))]


@router.delete("/api-keys/{key_id}", status_code=204, dependencies=csrf)
def revoke_key(key_id: int, db: Session = Depends(get_db)):
    row = db.get(ApiKey, key_id)
    if row is None:
        raise HTTPException(404, detail="No such key")
    row.revoked_at = row.revoked_at or datetime.now(timezone.utc)
    db.commit()
