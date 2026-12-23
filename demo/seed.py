"""LOCAL TESTING ONLY: creates users with a known password for Postman."""
from sqlalchemy import select

from app.database import SessionLocal
from app.models import Account, User, UserRole
from app.security import hash_password

with SessionLocal() as db:
    for n, (name, role) in enumerate([("alice", UserRole.customer), ("bobby", UserRole.customer),
                                      ("adam", UserRole.admin)], start=1):
        if db.scalar(select(User).where(User.email == f"{name}@example.com")):
            continue
        user = User(email=f"{name}@example.com", username=name, role=role,
                    password_hash=hash_password("Secret123"))
        db.add(user)
        db.flush()
        if role == UserRole.customer:
            db.add(Account(owner_id=user.id, number=f"SBTEST{n:06}", balance_cents=10_000))
    db.commit()
print("Seeded alice, bobby, adam (password Secret123)")
