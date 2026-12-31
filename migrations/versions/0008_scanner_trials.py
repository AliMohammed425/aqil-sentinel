"""Isolate offline scanner trials from authoritative assessment history."""

import sqlalchemy as sa
from alembic import op

revision = "0008_scanner_trials"
down_revision = "0007_inventory_reads"


def upgrade():
    op.create_table(
        "scanner_trials",
        sa.Column("tenant", sa.Text, primary_key=True),
        sa.Column("actor", sa.Text, primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("parent", sa.String(36)),
        sa.Column("started", sa.BigInteger, nullable=False),
        sa.Column("report", sa.Text, nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.CheckConstraint("tenant='local' AND length(sha256)=64"),
        sa.ForeignKeyConstraint(
            ["tenant", "actor", "parent"],
            ["scanner_trials.tenant", "scanner_trials.actor", "scanner_trials.id"],
        ),
    )
    op.create_index(
        "recent_trials", "scanner_trials", ["tenant", "actor", "started", "id"]
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE scanner_trials ENABLE ROW LEVEL SECURITY")
        op.execute("""CREATE POLICY trials_local ON scanner_trials
        USING (current_user='aqil_web_local' AND tenant='local')
        WITH CHECK (current_user='aqil_web_local' AND tenant='local')""")
        op.execute("""CREATE TRIGGER protect_trials BEFORE UPDATE OR DELETE OR TRUNCATE
             ON scanner_trials FOR EACH STATEMENT EXECUTE FUNCTION reject_history_change()""")


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM scanner_trials)")):
        raise RuntimeError("Refusing to discard scanner trial history")
    op.drop_table("scanner_trials")
