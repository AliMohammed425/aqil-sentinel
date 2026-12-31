"""Append-only signed offline factory history."""

import sqlalchemy as sa
from alembic import op

revision = "0010_factory"
down_revision = "0009_exercises"


def upgrade():
    op.create_table(
        "factory_events",
        sa.Column("tenant", sa.Text, primary_key=True),
        sa.Column("exercise", sa.String(36), primary_key=True),
        sa.Column("sequence", sa.Integer, primary_key=True),
        sa.Column("stage", sa.Text, nullable=False),
        sa.Column("record", sa.Text, nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.UniqueConstraint("tenant", "exercise", "stage"),
        sa.CheckConstraint(
            "tenant='local' AND sequence BETWEEN 1 AND 7 AND length(signature)=128"
        ),
        sa.CheckConstraint(
            "stage IN ('prepare','validate','release','deployment','runtime','rollback','revoke')"
        ),
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE factory_events ENABLE ROW LEVEL SECURITY")
        op.execute("""CREATE POLICY factory_local ON factory_events
        USING (current_user='aqil_web_local' AND tenant='local')
        WITH CHECK (current_user='aqil_web_local' AND tenant='local')""")
        op.execute("""CREATE TRIGGER protect_factory BEFORE UPDATE OR DELETE OR TRUNCATE
        ON factory_events FOR EACH STATEMENT EXECUTE FUNCTION reject_history_change()""")


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM factory_events)")):
        raise RuntimeError("Refusing to discard factory history")
    op.drop_table("factory_events")
