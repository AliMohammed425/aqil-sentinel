"""Identity state only. Keep historical MFA values confidential on upgrade."""

import sqlalchemy as sa
from alembic import op

revision = "0003_identity"
down_revision = "0002_local_accounts"
fields = [
    sa.Column("expires", sa.BigInteger),
    sa.Column("assets", sa.Text, nullable=False, server_default="[]"),
    sa.Column("kind", sa.String(16), nullable=False, server_default="local"),
    sa.Column("last_step", sa.BigInteger, nullable=False, server_default="-1"),
    sa.Column("recovery", sa.String(64)),
]


def constraints(federated):
    db = op.get_bind()
    old = sa.inspect(db).get_check_constraints("local_accounts")
    local = "(enrollment_hash is null and password_hash is not null and totp_secret is not null)"
    rule = "state != 'enrolled' or " + local
    if federated:
        rule = (
            "kind in ('local','emergency','sso') and ((kind='sso' and password_hash is null "
            "and totp_secret is null and enrollment_hash is null) or (kind!='sso' and ("
            + rule
            + ")))"
        )
    with op.batch_alter_table(
        "local_accounts", recreate="always" if db.dialect.name == "sqlite" else "auto"
    ) as batch:
        if db.dialect.name == "sqlite":
            if federated:
                batch.create_check_constraint(
                    "valid_role", "role in ('Admin','Analyst','Auditor')"
                )
                batch.create_check_constraint(
                    "valid_state", "state in ('pending','enrolled','disabled')"
                )
            else:
                batch.drop_constraint("identity_credentials", type_="check")
        else:
            name = next(c["name"] for c in old if "password_hash" in c["sqltext"])
            batch.drop_constraint(name, type_="check")
        batch.create_check_constraint(
            "identity_credentials" if federated else "local_credentials", rule
        )


def upgrade():
    for column in fields:
        op.add_column("local_accounts", column)
    constraints(True)
    db = op.get_bind()
    for name, secret in db.execute(
        sa.text(
            "select username,totp_secret from local_accounts where totp_secret is not null"
        )
    ).all():
        from backend.security import seal

        db.execute(
            sa.text("update local_accounts set totp_secret=:s where username=:n"),
            {"s": seal(name, secret), "n": name},
        )
    op.create_table(
        "identity_sessions",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column(
            "username",
            sa.String(80),
            sa.ForeignKey("local_accounts.username"),
            nullable=False,
        ),
        sa.Column("expires", sa.BigInteger, nullable=False),
        sa.Column("method", sa.String(16), nullable=False),
    )
    op.create_table(
        "identity_limits",
        sa.Column("id", sa.String(64), primary_key=True),
        sa.Column("until_ts", sa.BigInteger, nullable=False),
        sa.Column("hits", sa.Integer, nullable=False),
    )
    op.create_table(
        "identity_audit",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("event", sa.Text, nullable=False),
        sa.Column("mac", sa.String(64), nullable=False),
    )


def downgrade():
    if op.get_bind().scalar(
        sa.text(
            "select count(*) from local_accounts where totp_secret is not null or kind!='local'"
        )
    ):
        raise RuntimeError("Refusing to restore plaintext MFA storage")
    for table in ("identity_audit", "identity_limits", "identity_sessions"):
        op.drop_table(table)
    constraints(False)
    for column in reversed(fields):
        op.drop_column("local_accounts", column.name)
