from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models.user import User, UserRole
from app.schemas.user import UserCreate
from app.security import burn_time, hash_password, needs_rehash, verify_password


class UserAlreadyExistsError(Exception):
    def __init__(self, field: str):
        self.field = field
        super().__init__(f"{field} already registered")


class InactiveUserError(Exception):
    pass


def register_user(db: Session, data: UserCreate, role: UserRole = UserRole.customer) -> User:
    email = data.email.lower()

    if db.scalar(select(User).where(User.email == email)):
        raise UserAlreadyExistsError("email")
    if db.scalar(select(User).where(User.username == data.username)):
        raise UserAlreadyExistsError("username")

    user = User(
        email=email,
        username=data.username,
        password_hash=hash_password(data.password),
        role=role,
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        # Two requests passed the checks above at the same moment;
        # the unique constraints in Postgres caught the loser.
        db.rollback()
        raise UserAlreadyExistsError("email or username")
    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.email == email.lower()))

    if user is None or user.password_hash is None:
        burn_time()
        return None

    if not verify_password(password, user.password_hash):
        return None

    if not user.is_active:
        raise InactiveUserError()

    # If we later raise the Argon2 cost settings, old hashes get upgraded
    # the next time each user logs in.
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
        db.commit()

    return user