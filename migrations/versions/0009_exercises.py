"""Append-only local review exercises. Never grants operational authority."""

import sqlalchemy as sa
from alembic import op

revision = "0009_exercises"
down_revision = "0008_scanner_trials"


def upgrade():
    op.create_table(
        "review_exercises",
        sa.Column("tenant", sa.Text, primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("stage", sa.Text, primary_key=True),
        sa.Column("actor", sa.Text, nullable=False),
        sa.Column("created", sa.BigInteger, nullable=False),
        sa.Column("record", sa.Text, nullable=False),
        sa.Column("mac", sa.String(64), nullable=False),
        sa.CheckConstraint("tenant='local' AND stage IN ('request','decision')"),
    )
    op.create_index(
        "review_recent", "review_exercises", ["tenant", "stage", "created", "id"]
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE review_exercises ENABLE ROW LEVEL SECURITY")
        op.execute("""CREATE POLICY exercise_local ON review_exercises
        USING (current_user='aqil_web_local' AND tenant='local')
        WITH CHECK (current_user='aqil_web_local' AND tenant='local')""")
        op.execute("""CREATE TRIGGER protect_exercises BEFORE UPDATE OR DELETE OR TRUNCATE
        ON review_exercises FOR EACH STATEMENT EXECUTE FUNCTION reject_history_change()""")


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM review_exercises)")):
        raise RuntimeError("Refusing to discard lifecycle review history")
    op.drop_table("review_exercises")
