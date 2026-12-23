from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.authz import customer_only, owned_account
from app.csrf import require_csrf_token
from app.dependencies import get_db
from app.models.bank import Account, Transaction
from app.models.user import User

router = APIRouter(prefix="/accounts", tags=["accounts"])


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    number: str
    balance_cents: int
    status: str


class Transfer(BaseModel):
    to_number: str
    amount_cents: int = Field(gt=0, le=100_000_000, strict=True)


@router.get("", response_model=list[AccountOut])
def my_accounts(user: User = Depends(customer_only), db: Session = Depends(get_db)):
    return db.scalars(select(Account).where(Account.owner_id == user.id)).all()


@router.get("/{account_id}", response_model=AccountOut)
def one_account(account: Account = Depends(owned_account)):
    return account


@router.get("/{account_id}/transactions")
def history(account: Account = Depends(owned_account), db: Session = Depends(get_db)):
    rows = db.scalars(select(Transaction).where(or_(
        Transaction.from_account_id == account.id,
        Transaction.to_account_id == account.id)).order_by(Transaction.id.desc()).limit(100))
    return [{"id": t.id, "amount_cents": t.amount_cents, "created_at": t.created_at,
             "direction": "out" if t.from_account_id == account.id else "in"} for t in rows]


@router.post("/{account_id}/transfer", status_code=201,
             dependencies=[Depends(require_csrf_token)])
def transfer(data: Transfer, source: Account = Depends(owned_account),
             db: Session = Depends(get_db)):
    target_id = db.scalar(select(Account.id).where(Account.number == data.to_number))
    if target_id is None or target_id == source.id:
        raise HTTPException(422, detail="Invalid destination")
    # Lock both rows, always in id order (no deadlocks), and re-read fresh balances.
    locked = {a.id: a for a in db.scalars(
        select(Account).where(Account.id.in_([source.id, target_id]))
        .order_by(Account.id).with_for_update()
        .execution_options(populate_existing=True))}
    src, dst = locked[source.id], locked[target_id]
    if src.status != "active" or dst.status != "active":
        raise HTTPException(403, detail="Account not eligible")
    if src.balance_cents < data.amount_cents:
        raise HTTPException(409, detail="Insufficient funds")
    src.balance_cents -= data.amount_cents
    dst.balance_cents += data.amount_cents
    tx = Transaction(from_account_id=src.id, to_account_id=dst.id,
                     amount_cents=data.amount_cents)
    db.add(tx)
    db.commit()  # both balances and the record, or nothing
    return {"transaction_id": tx.id, "balance_cents": src.balance_cents}
