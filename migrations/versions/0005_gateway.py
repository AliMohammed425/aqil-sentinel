"""Local gateway registry and short-lived, session-bound read grants."""

import sqlalchemy as sa
from alembic import op

revision = "0005_gateway"
down_revision = "0004_inventory"


def upgrade():
    op.create_table(
        "mcp_servers",
        sa.Column("tenant", sa.Text, primary_key=True),
        sa.Column("name", sa.Text, primary_key=True),
        sa.Column("profile", sa.Text, nullable=False),
        sa.Column("pin", sa.String(64), nullable=False),
        sa.Column("roles", sa.Text, nullable=False),
        sa.Column("timeout_s", sa.Integer, nullable=False),
        sa.Column("rpm", sa.Integer, nullable=False),
        sa.Column("enabled", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.CheckConstraint(
            "tenant='local' AND timeout_s BETWEEN 1 AND 15 AND rpm BETWEEN 1 AND 60"
        ),
        sa.UniqueConstraint("tenant", "profile"),
    )
    op.create_table(
        "mcp_grants",
        sa.Column("digest", sa.String(64), primary_key=True),
        sa.Column(
            "session_digest",
            sa.String(64),
            sa.ForeignKey("identity_sessions.digest", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("artifact", sa.String(36), nullable=False),
        sa.Column("tool", sa.Text, nullable=False),
        sa.Column("expires", sa.BigInteger, nullable=False),
    )
    op.create_index("mcp_session", "mcp_grants", ["session_digest"])
    db = op.get_bind()
    if db.dialect.name != "postgresql":
        return
    # Keep the web role off inventory tables. Only fixed projections can leave
    # the database, and only for a live grant and its specific artifact.
    schema = db.dialect.identifier_preparer.quote(
        db.scalar(sa.text("SELECT current_schema()"))
    )
    op.execute(f"""CREATE FUNCTION mcp_read(token_hash text) RETURNS jsonb
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,{schema},pg_temp AS $$
        SELECT CASE g.tool
          WHEN 'inventory.get' THEN jsonb_build_object('artifact_id',a.id,'kind',a.kind,'version_id',a.version_id,'discovered_at',a.discovered_at)
          WHEN 'evidence.list' THEN (SELECT jsonb_agg(e) FROM (
             SELECT id,sha256,captured_at FROM evidence WHERE tenant_id=a.tenant_id AND artifact_id=a.id
             ORDER BY captured_at DESC,id LIMIT 25) e)
          WHEN 'cat.list' THEN (SELECT jsonb_agg(c) FROM (
             SELECT DISTINCT r.id,r.outcome,r.finished_at,r.evidence_id FROM scan_results r
             JOIN scan_jobs j ON j.tenant_id=r.tenant_id AND j.id=r.job_id
             WHERE r.tenant_id=a.tenant_id AND r.artifact_id=a.id AND lower(j.scanner)='cis-cat'
             ORDER BY r.finished_at DESC,r.id LIMIT 25) c)
          WHEN 'cve.list' THEN (SELECT jsonb_agg(v) FROM (
             SELECT f.finding_ref,r.id AS result_id,r.finished_at FROM findings f
             JOIN scan_results r ON r.tenant_id=f.tenant_id AND r.id=f.result_id
             WHERE r.tenant_id=a.tenant_id AND r.artifact_id=a.id AND f.category='cve'
             AND f.finding_ref ~ '^CVE-[0-9]{{4}}-[0-9]{{4,12}}$'
             ORDER BY r.finished_at DESC,f.id LIMIT 25) v)
        END FROM mcp_grants g
        JOIN identity_sessions s ON s.digest=g.session_digest
        JOIN local_accounts u ON u.username=s.username
        JOIN artifacts a ON a.tenant_id=u.tenant AND a.id=g.artifact::uuid
        WHERE g.digest=token_hash AND u.tenant='local' AND u.state='enrolled'
        AND u.kind IN ('local','sso') AND u.kind=s.method
        AND u.role IN ('Admin','Analyst','Auditor') AND u.assets::jsonb @> jsonb_build_array(g.artifact)
        AND least(g.expires,s.expires,u.expires)>extract(epoch FROM now())
        $$""")
    op.execute("REVOKE ALL ON FUNCTION mcp_read(text) FROM PUBLIC")


def downgrade():
    db = op.get_bind()
    if db.scalar(sa.text("SELECT COUNT(*) FROM mcp_grants")):
        raise RuntimeError("Revoke MCP sessions before downgrade")
    if db.scalar(sa.text("SELECT COUNT(*) FROM mcp_servers")):
        raise RuntimeError("Archive and remove registry entries before downgrade")
    if db.dialect.name == "postgresql":
        op.execute("DROP FUNCTION mcp_read(text)")
    op.drop_table("mcp_grants")
    op.drop_table("mcp_servers")
