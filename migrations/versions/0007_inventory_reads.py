"""Read-only inventory projections. No table access for the web login."""

import sqlalchemy as sa
from alembic import op

revision = "0007_inventory_reads"
down_revision = "0006_adapter_checks"

# Fixed SQL only. Neither a table name nor an expression comes from a request.
HISTORY = {
    "versions": """
        SELECT v.id AS artifact_id, v.version_id, v.version_label, v.created_at,
               v.provider, v.native_id, v.location, v.kind
        FROM visible v JOIN selected s ON s.family_id=v.family_id
        ORDER BY v.created_at DESC,v.id""",
    "lineage": """
        SELECT CASE WHEN l.child_id=s.id THEN 'parent' ELSE 'child' END AS relation,
               v.id AS artifact_id, v.version_label, v.native_id, v.provider, v.created_at
        FROM selected s JOIN artifact_lineage l ON l.tenant_id=s.tenant_id
          AND s.id IN (l.parent_id,l.child_id)
        JOIN visible v ON v.id=CASE WHEN l.child_id=s.id THEN l.parent_id ELSE l.child_id END
        ORDER BY v.created_at DESC,v.id""",
    "observations": """
        SELECT o.observed_at,o.provider_updated_at,o.recorded_at
        FROM selected s JOIN artifact_observations o ON o.tenant_id=s.tenant_id AND o.artifact_id=s.id
        ORDER BY o.observed_at DESC,o.id""",
    "scans": """
        SELECT j.id AS job_id,j.scanner,j.scanner_version,j.checkpoint,j.started_at,
               j.feed_updated_at,r.id AS result_id,r.outcome,r.finished_at,r.evidence_id
        FROM selected s JOIN scan_jobs j ON j.tenant_id=s.tenant_id AND j.artifact_id=s.id
        LEFT JOIN scan_results r ON r.tenant_id=j.tenant_id AND r.job_id=j.id AND r.artifact_id=s.id
        ORDER BY j.started_at DESC,j.id""",
    "findings": """
        SELECT f.category,f.finding_ref,f.applicability,f.benchmark,f.benchmark_version,
               f.profile,r.id AS result_id,r.finished_at,r.outcome
        FROM selected s JOIN scan_results r ON r.tenant_id=s.tenant_id AND r.artifact_id=s.id
        JOIN findings f ON f.tenant_id=r.tenant_id AND f.result_id=r.id
        ORDER BY r.finished_at DESC,f.id""",
    "sboms": """
        SELECT b.id AS sbom_id,b.format,b.generator,b.generator_version,b.evidence_id,b.recorded_at
        FROM selected s JOIN sboms b ON b.tenant_id=s.tenant_id AND b.artifact_id=s.id
        ORDER BY b.recorded_at DESC,b.id""",
    "software": """
        SELECT c.name,c.version,c.sbom_id,b.recorded_at
        FROM selected s JOIN sboms b ON b.tenant_id=s.tenant_id AND b.artifact_id=s.id
        JOIN software_components c ON c.tenant_id=b.tenant_id AND c.sbom_id=b.id
        ORDER BY b.recorded_at DESC,c.name,c.id""",
    "evidence": """
        SELECT e.id AS evidence_id,e.kind,e.sha256,e.captured_at
        FROM selected s JOIN evidence e ON e.tenant_id=s.tenant_id AND e.artifact_id=s.id
        ORDER BY e.captured_at DESC,e.id""",
    "approvals": """
        SELECT a.id AS approval_id,a.purpose,a.decision,a.plan_id,a.recorded_at
        FROM selected s JOIN approval_records a ON a.tenant_id=s.tenant_id AND a.artifact_id=s.id
        ORDER BY a.recorded_at DESC,a.id""",
    "builds": """
        SELECT b.id AS build_id,b.outcome,b.recorded_at,b.approval_id,v.id AS candidate_id
        FROM selected s JOIN build_records b ON b.tenant_id=s.tenant_id AND b.artifact_id=s.id
        LEFT JOIN visible v ON v.id=b.candidate_id
        ORDER BY b.recorded_at DESC,b.id""",
    "releases": """
        SELECT r.id AS release_id,r.recorded_at,r.approval_id
        FROM selected s JOIN release_records r ON r.tenant_id=s.tenant_id AND r.artifact_id=s.id
        ORDER BY r.recorded_at DESC,r.id""",
    "deployments": """
        SELECT d.id AS deployment_id,d.recorded_at,d.release_id,d.approval_id
        FROM selected s JOIN deployment_records d ON d.tenant_id=s.tenant_id AND d.artifact_id=s.id
        ORDER BY d.recorded_at DESC,d.id""",
}


def upgrade():
    db = op.get_bind()
    if db.dialect.name == "sqlite":
        return
    schema = db.dialect.identifier_preparer.quote(
        db.scalar(sa.text("SELECT current_schema()"))
    )
    branches = "\n".join(
        f"WHEN '{name}' THEN (SELECT jsonb_agg(t) FROM ({query} LIMIT 51 OFFSET p_offset) t)"
        for name, query in HISTORY.items()
    )
    op.execute(f"""
    CREATE FUNCTION inventory_read(p_session text, p_id uuid, p_section text, p_offset integer)
    RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path=pg_catalog,{schema},pg_temp AS $$
    WITH principal AS (
        SELECT u.tenant, u.assets::jsonb AS assets FROM identity_sessions i
        JOIN local_accounts u ON u.username=i.username
        WHERE i.digest=p_session AND i.expires>extract(epoch FROM now())
          AND u.tenant='local' AND u.state='enrolled' AND u.kind IN ('local','sso')
          AND u.kind=i.method AND u.role IN ('Admin','Analyst','Auditor')
          AND (u.expires IS NULL OR u.expires>extract(epoch FROM now()))
    ), visible AS (
        SELECT a.tenant_id,a.id,a.native_id,a.kind,a.location,a.content_digest,a.discovered_at,
               p.provider,p.account_ref,v.id AS version_id,v.version_label,v.os_name,
               v.created_at,v.source_ref,f.id AS family_id,f.name AS family,f.owner_ref,
               f.technology,f.intended_use
        FROM principal u JOIN artifacts a ON a.tenant_id=u.tenant
          AND u.assets @> jsonb_build_array(a.id::text)
        JOIN provider_accounts p ON p.tenant_id=a.tenant_id AND p.id=a.account_id
        JOIN image_versions v ON v.tenant_id=a.tenant_id AND v.id=a.version_id
        JOIN image_families f ON f.tenant_id=v.tenant_id AND f.id=v.family_id
    ), selected AS (SELECT * FROM visible WHERE id=p_id)
    SELECT CASE
        WHEN NOT EXISTS (SELECT FROM principal) THEN NULL
        WHEN p_id IS NULL THEN jsonb_build_object('items',COALESCE((
            SELECT jsonb_agg(t) FROM (
              SELECT id,family_id,family,version_label,kind,provider,location,native_id,discovered_at
              FROM visible ORDER BY family,created_at DESC,id LIMIT 51 OFFSET p_offset
            ) t),'[]'::jsonb))
        WHEN NOT EXISTS (SELECT FROM selected) THEN NULL
        ELSE (SELECT (to_jsonb(s)-'tenant_id') || jsonb_build_object(
            'last_updated_at',(SELECT max(provider_updated_at) FROM artifact_observations
                WHERE tenant_id=s.tenant_id AND artifact_id=s.id),
            'last_attempt_at',(SELECT max(started_at) FROM scan_jobs
                WHERE tenant_id=s.tenant_id AND artifact_id=s.id),
            'last_completed_at',(SELECT max(finished_at) FROM scan_results
                WHERE tenant_id=s.tenant_id AND artifact_id=s.id AND outcome='completed'),
            'last_build_at',(SELECT max(recorded_at) FROM build_records
                WHERE tenant_id=s.tenant_id AND artifact_id=s.id),
            'items',COALESCE(CASE p_section {branches} END,'[]'::jsonb)
        ) FROM selected s)
    END
    $$""")
    op.execute(
        "REVOKE ALL ON FUNCTION inventory_read(text,uuid,text,integer) FROM PUBLIC"
    )


def downgrade():
    if op.get_bind().dialect.name != "sqlite":
        op.execute("DROP FUNCTION inventory_read(text,uuid,text,integer)")
