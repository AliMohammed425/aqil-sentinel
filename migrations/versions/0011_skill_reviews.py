"""Immutable synthetic skill review history."""

import sqlalchemy as sa
from alembic import op

revision = "0011_skill_reviews"
down_revision = "0010_factory"


def upgrade():
    op.create_table(
        "skill_reviews",
        sa.Column("tenant", sa.Text, primary_key=True),
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("stage", sa.Text, primary_key=True),
        sa.Column("actor", sa.Text, nullable=False),
        sa.Column("created", sa.BigInteger, nullable=False),
        sa.Column("record", sa.Text, nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.CheckConstraint(
            "tenant='local' AND stage IN ('trial','check') AND length(signature)=128"
        ),
    )
    op.create_index(
        "skill_history", "skill_reviews", ["tenant", "stage", "created", "id"]
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TABLE skill_reviews ENABLE ROW LEVEL SECURITY")
        op.execute("""CREATE POLICY skills_local ON skill_reviews
        USING (current_user='aqil_web_local' AND tenant='local')
        WITH CHECK (current_user='aqil_web_local' AND tenant='local')""")
        op.execute("""CREATE TRIGGER protect_skills BEFORE UPDATE OR DELETE OR TRUNCATE
        ON skill_reviews FOR EACH STATEMENT EXECUTE FUNCTION reject_history_change()""")


def downgrade():
    if op.get_bind().scalar(sa.text("SELECT EXISTS(SELECT 1 FROM skill_reviews)")):
        raise RuntimeError("Refusing to discard skill reviews")
    op.drop_table("skill_reviews")
