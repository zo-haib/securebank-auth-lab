from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.dependencies import get_db
from app.models.bank import Account, Transaction
from app.services.apikey_service import require_scope

router = APIRouter(prefix="/external/v1", tags=["machine-to-machine"])


@router.get("/accounts/{number}/status", dependencies=[Depends(require_scope("accounts:read"))])
def account_status(number: str, db: Session = Depends(get_db)):
    account = db.scalar(select(Account).where(Account.number == number))
    if account is None:
        raise HTTPException(404, detail="No such account")
    return {"number": number, "status": account.status}  # no balance, no owner


@router.get("/transactions/summary",
            dependencies=[Depends(require_scope("transactions:summary"))])
def summary(db: Session = Depends(get_db)):
    count, total = db.execute(select(
        func.count(), func.coalesce(func.sum(Transaction.amount_cents), 0))).one()
    return {"count": count, "total_cents": int(total)}
