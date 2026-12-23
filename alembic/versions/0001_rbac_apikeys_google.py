"""Works on an empty database or on an existing Phase 1-5 `users` table."""
import sqlalchemy as sa
from alembic import op

from app.database import Base
import app.models  # noqa: F401

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if inspector.has_table("users"):
        if bind.dialect.name == "postgresql":
            op.execute("ALTER TYPE userrole ADD VALUE IF NOT EXISTS 'employee'")
        if "google_sub" not in {c["name"] for c in inspector.get_columns("users")}:
            op.add_column("users", sa.Column("google_sub", sa.String(255)))
            op.create_index("ix_users_google_sub", "users", ["google_sub"], unique=True)
            op.alter_column("users", "password_hash", nullable=True,
                            existing_type=sa.String(255))
    Base.metadata.create_all(bind)  # creates only the missing tables
