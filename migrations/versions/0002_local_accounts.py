from alembic import op
import sqlalchemy as sa

revision = "0002_local_accounts"
down_revision = "0001_foundation"


def upgrade():
    op.create_table(
        "local_accounts",
        sa.Column("username", sa.String(80), primary_key=True),
        sa.Column("email", sa.String(254), nullable=False, unique=True),
        sa.Column("tenant", sa.String(80), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("enrollment_hash", sa.Text),
        sa.Column("deadline", sa.BigInteger, nullable=False),
        sa.Column("password_hash", sa.Text),
        sa.Column("totp_secret", sa.Text),
        sa.CheckConstraint("role in ('Admin','Analyst','Auditor')"),
        sa.CheckConstraint("state in ('pending','enrolled','disabled')"),
        sa.CheckConstraint("state != 'enrolled' or (enrollment_hash is null and password_hash is not null and totp_secret is not null)"),
    )


def downgrade():
    op.drop_table("local_accounts")
