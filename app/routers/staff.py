from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.authz import employee_only
from app.csrf import require_csrf_token
from app.dependencies import get_db
from app.models.bank import Account, Transaction
from app.models.user import User, UserRole

router = APIRouter(prefix="/staff", tags=["staff"], dependencies=[Depends(employee_only)])


@router.get("/customers/{user_id}")
def customer(user_id: int, db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if user is None or user.role != UserRole.customer:  # object-level: customers only
        raise HTTPException(403, detail="Not permitted")
    accounts = db.scalars(select(Account).where(Account.owner_id == user.id))
    return {"id": user.id, "username": user.username, "email": user.email,  # allow-list
            "accounts": [{"id": a.id, "number": "****" + a.number[-4:], "status": a.status}
                         for a in accounts]}


@router.get("/transactions")
def transactions(db: Session = Depends(get_db)):
    rows = db.scalars(select(Transaction).order_by(Transaction.id.desc()).limit(100))
    return [{"id": t.id, "from": t.from_account_id, "to": t.to_account_id,
             "amount_cents": t.amount_cents, "reviewed_by": t.reviewed_by} for t in rows]


@router.post("/transactions/{tx_id}/review", dependencies=[Depends(require_csrf_token)])
def review(tx_id: int, user: User = Depends(employee_only), db: Session = Depends(get_db)):
    tx = db.get(Transaction, tx_id)
    if tx is None:
        raise HTTPException(404, detail="No such transaction")
    if tx.reviewed_by is not None:
        raise HTTPException(409, detail="Already reviewed")
    tx.reviewed_by = user.id
    db.commit()
    return {"id": tx.id, "reviewed_by": user.id}
