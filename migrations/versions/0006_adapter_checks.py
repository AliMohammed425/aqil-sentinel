"""Keep synthetic adapter checks independent of authoritative inventory."""

import sqlalchemy as sa
from alembic import op

revision = "0006_adapter_checks"
down_revision = "0005_gateway"


def upgrade():
    op.create_table(
        "adapter_checks",
        sa.Column("tenant", sa.Text, primary_key=True),
        sa.Column("actor", sa.Text, primary_key=True),
        sa.Column("job_id", sa.String(36), primary_key=True),
        sa.Column("adapter", sa.Text, nullable=False),
        sa.Column("scenario", sa.Text, nullable=False),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("error_code", sa.Text),
        sa.Column("item_count", sa.Integer),
        sa.Column("started_at", sa.BigInteger, nullable=False),
        sa.Column("finished_at", sa.BigInteger, nullable=False),
        sa.CheckConstraint("tenant='local' AND adapter='synthetic'"),
        sa.CheckConstraint("scenario IN ('complete','empty','interrupted')"),
        sa.CheckConstraint("finished_at>=started_at"),
        sa.CheckConstraint("""(status='succeeded' AND item_count IS NOT NULL AND item_count>=0 AND error_code IS NULL)
            OR (status='failed' AND item_count IS NULL AND error_code IS NOT NULL)"""),
    )
    op.create_index(
        "adapter_checks_recent", "adapter_checks", ["tenant", "actor", "finished_at"]
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE adapter_checks ENABLE ROW LEVEL SECURITY")
        op.execute("""CREATE POLICY adapter_local ON adapter_checks
            USING (current_user='aqil_web_local' AND tenant='local')
            WITH CHECK (current_user='aqil_web_local' AND tenant='local')""")
        op.execute("""CREATE TRIGGER protect_checks BEFORE UPDATE OR DELETE OR TRUNCATE
             ON adapter_checks FOR EACH STATEMENT EXECUTE FUNCTION reject_history_change()""")


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM adapter_checks)")):
        raise RuntimeError("Refusing to discard adapter check history")
    op.drop_table("adapter_checks")
