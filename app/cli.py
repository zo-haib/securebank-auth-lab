"""First admin: register normally, then run  uv run python -m app.cli you@example.com"""
import sys

from sqlalchemy import select

from app.database import SessionLocal
from app.models.user import User, UserRole

with SessionLocal() as db:
    user = db.scalar(select(User).where(User.email == sys.argv[1].lower()))
    if user is None:
        raise SystemExit("No such user")
    user.role = UserRole.admin
    db.commit()
    print(f"{user.email} is now an admin")
