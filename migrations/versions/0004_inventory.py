"""Phase 3 storage only. No integrations or workflow execution."""

import sqlalchemy as sa
from alembic import op

revision = "0004_inventory"
down_revision = "0003_identity"

# Each record has a tenant-scoped key and server receipt time. External event
# times are separate so a late import cannot change the original chronology.
TABLES = {
    "provider_accounts": """
        provider text NOT NULL CHECK (btrim(provider)<>'' AND provider=lower(provider)),
        account_ref text NOT NULL CHECK (btrim(account_ref)<>''),
        UNIQUE (tenant_id,provider,account_ref)""",
    "provider_connections": """
        account_id uuid NOT NULL,
        credential_ref text NOT NULL CHECK (btrim(credential_ref)<>''),
        FOREIGN KEY (tenant_id,account_id) REFERENCES provider_accounts""",
    "image_families": """
        name text NOT NULL, owner_ref text NOT NULL, technology text NOT NULL,
        intended_use text NOT NULL, UNIQUE (tenant_id,name)""",
    "image_versions": """
        family_id uuid NOT NULL, version_label text NOT NULL, os_name text NOT NULL,
        source_ref text NOT NULL, created_at timestamptz NOT NULL,
        UNIQUE (tenant_id,family_id,version_label),
        FOREIGN KEY (tenant_id,family_id) REFERENCES image_families""",
    "artifacts": """
        version_id uuid NOT NULL, account_id uuid NOT NULL,
        kind text NOT NULL CHECK (kind IN ('vm','oci')),
        location text NOT NULL CHECK (btrim(location)<>''),
        native_id text NOT NULL CHECK (btrim(native_id)<>''),
        content_digest text, discovered_at timestamptz NOT NULL,
        UNIQUE (tenant_id,account_id,location,native_id),
        FOREIGN KEY (tenant_id,version_id) REFERENCES image_versions,
        FOREIGN KEY (tenant_id,account_id) REFERENCES provider_accounts""",
    "artifact_observations": """
        artifact_id uuid NOT NULL, observed_at timestamptz NOT NULL,
        provider_updated_at timestamptz, FOREIGN KEY (tenant_id,artifact_id) REFERENCES artifacts""",
    "artifact_lineage": """
        parent_id uuid NOT NULL, child_id uuid NOT NULL, CHECK (parent_id<>child_id),
        UNIQUE (tenant_id,parent_id,child_id),
        FOREIGN KEY (tenant_id,parent_id) REFERENCES artifacts,
        FOREIGN KEY (tenant_id,child_id) REFERENCES artifacts""",
    "evidence": """
        artifact_id uuid NOT NULL, kind text NOT NULL, object_ref text NOT NULL,
        sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
        source_ref text NOT NULL, captured_at timestamptz NOT NULL,
        CHECK (btrim(object_ref)<>''), UNIQUE (tenant_id,id,artifact_id),
        FOREIGN KEY (tenant_id,artifact_id) REFERENCES artifacts""",
    "sboms": """
        artifact_id uuid NOT NULL, evidence_id uuid NOT NULL, format text NOT NULL,
        generator text NOT NULL, generator_version text NOT NULL,
        UNIQUE (tenant_id,id,artifact_id),
        FOREIGN KEY (tenant_id,evidence_id,artifact_id) REFERENCES evidence(tenant_id,id,artifact_id)""",
    "software_components": """
        sbom_id uuid NOT NULL, name text NOT NULL, version text NOT NULL,
        package_url text, FOREIGN KEY (tenant_id,sbom_id) REFERENCES sboms""",
    "scan_jobs": """
        artifact_id uuid NOT NULL, scanner text NOT NULL, scanner_version text NOT NULL,
        checkpoint text NOT NULL, feed_updated_at timestamptz,
        started_at timestamptz NOT NULL, idempotency_key text NOT NULL CHECK(btrim(idempotency_key)<>''),
        UNIQUE (tenant_id,idempotency_key), UNIQUE (tenant_id,id,artifact_id),
        FOREIGN KEY (tenant_id,artifact_id) REFERENCES artifacts""",
    "scan_results": """
        artifact_id uuid NOT NULL, job_id uuid NOT NULL, evidence_id uuid,
        outcome text NOT NULL CHECK (outcome IN ('completed','failed','cancelled','partial')),
        finished_at timestamptz NOT NULL, coverage jsonb NOT NULL, failure_reason text,
        CHECK (outcome<>'completed' OR evidence_id IS NOT NULL),
        CHECK (outcome<>'failed' OR failure_reason IS NOT NULL),
        UNIQUE (tenant_id,job_id), UNIQUE (tenant_id,id,artifact_id),
        FOREIGN KEY (tenant_id,job_id,artifact_id) REFERENCES scan_jobs(tenant_id,id,artifact_id),
        FOREIGN KEY (tenant_id,evidence_id,artifact_id) REFERENCES evidence(tenant_id,id,artifact_id)""",
    "findings": """
        result_id uuid NOT NULL, category text NOT NULL CHECK(category IN ('cis','cve')),
        finding_ref text NOT NULL, raw_finding jsonb NOT NULL,
        applicability text, benchmark text, profile text, benchmark_version text,
        CHECK(category<>'cis' OR (benchmark IS NOT NULL AND profile IS NOT NULL AND benchmark_version IS NOT NULL)),
        FOREIGN KEY (tenant_id,result_id) REFERENCES scan_results""",
    "plans": """
        artifact_id uuid NOT NULL, evidence_id uuid NOT NULL,
        parameters_sha256 text NOT NULL CHECK(parameters_sha256 ~ '^[0-9a-f]{64}$'),
        UNIQUE (tenant_id,id,artifact_id),
        FOREIGN KEY (tenant_id,evidence_id,artifact_id) REFERENCES evidence(tenant_id,id,artifact_id)""",
    "approval_records": """
        artifact_id uuid NOT NULL, plan_id uuid NOT NULL, actor_ref text NOT NULL,
        purpose text NOT NULL CHECK(purpose IN ('rebuild','release','deployment')),
        decision text NOT NULL CHECK(decision IN ('approved','rejected','revoked')),
        UNIQUE (tenant_id,id,artifact_id,purpose,decision),
        FOREIGN KEY (tenant_id,plan_id,artifact_id) REFERENCES plans(tenant_id,id,artifact_id)""",
    "build_records": """
        artifact_id uuid NOT NULL, candidate_id uuid,
        job_key text NOT NULL, UNIQUE(tenant_id,job_key),
        outcome text NOT NULL CHECK(outcome IN ('completed','failed','cancelled')),
        CHECK(outcome<>'completed' OR candidate_id IS NOT NULL),
        FOREIGN KEY (tenant_id,artifact_id,candidate_id)
            REFERENCES artifact_lineage(tenant_id,parent_id,child_id)""",
    "release_records": """
        artifact_id uuid NOT NULL, published_ref text NOT NULL,
        UNIQUE(tenant_id,id,artifact_id)""",
    "deployment_records": """
        artifact_id uuid NOT NULL, release_id uuid NOT NULL, target_ref text NOT NULL,
        FOREIGN KEY (tenant_id,release_id,artifact_id) REFERENCES release_records(tenant_id,id,artifact_id)""",
    "audit_events": """
        actor_ref text NOT NULL, action text NOT NULL, outcome text NOT NULL,
        request_id uuid NOT NULL, artifact_id uuid, evidence_id uuid,
        CHECK(evidence_id IS NULL OR artifact_id IS NOT NULL),
        FOREIGN KEY (tenant_id,artifact_id) REFERENCES artifacts,
        FOREIGN KEY (tenant_id,evidence_id,artifact_id) REFERENCES evidence(tenant_id,id,artifact_id)""",
}

for table, purpose in (
    ("build_records", "rebuild"),
    ("release_records", "release"),
    ("deployment_records", "deployment"),
):
    TABLES[table] += f""",
        approval_id uuid NOT NULL,
        purpose text NOT NULL DEFAULT '{purpose}' CHECK(purpose='{purpose}'),
        decision text NOT NULL DEFAULT 'approved' CHECK(decision='approved'),
        FOREIGN KEY (tenant_id,approval_id,artifact_id,purpose,decision)
            REFERENCES approval_records(tenant_id,id,artifact_id,purpose,decision)"""


def upgrade():
    if op.get_bind().dialect.name == "sqlite":
        return  # Existing identity-only test fixture. No SQLite inventory.
    op.execute("""CREATE TABLE tenants (
        tenant_id text PRIMARY KEY CHECK(tenant_id ~ '^[a-z][a-z0-9_]{0,31}$'),
        recorded_at timestamptz NOT NULL DEFAULT clock_timestamp())""")
    op.execute("INSERT INTO tenants (tenant_id) VALUES ('local')")
    op.create_foreign_key(
        "account_tenant", "local_accounts", "tenants", ["tenant"], ["tenant_id"]
    )
    op.execute("""CREATE FUNCTION reject_history_change() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'append-only history'
        USING ERRCODE = '23514'; END $$""")
    for table, fields in TABLES.items():
        op.execute(f"""CREATE TABLE {table} (
            tenant_id text NOT NULL REFERENCES tenants,
            id uuid NOT NULL DEFAULT gen_random_uuid(),
            recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
            PRIMARY KEY(tenant_id,id), {fields})""")
        op.execute(f"""CREATE TRIGGER protect_history BEFORE UPDATE OR DELETE OR TRUNCATE
            ON {table} FOR EACH STATEMENT EXECUTE FUNCTION reject_history_change()""")
    for table in ("tenants", *TABLES):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"""CREATE POLICY tenant_scope ON {table}
            USING (current_user = 'aqil_inventory_' || tenant_id)
            WITH CHECK (current_user = 'aqil_inventory_' || tenant_id)""")
    op.execute("ALTER TABLE local_accounts ENABLE ROW LEVEL SECURITY")
    op.execute("""CREATE POLICY local_identity ON local_accounts
        USING (current_user = 'aqil_web_local' AND tenant='local')
        WITH CHECK (current_user = 'aqil_web_local' AND tenant='local')""")
    op.execute("""CREATE FUNCTION check_lineage() RETURNS trigger
        LANGUAGE plpgsql AS $$ BEGIN
        PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id, 3));
        IF EXISTS (
            WITH RECURSIVE ancestors(id) AS (
                SELECT NEW.parent_id UNION
                SELECT a.parent_id FROM artifact_lineage a JOIN ancestors p ON a.child_id=p.id
                WHERE a.tenant_id=NEW.tenant_id
            ) SELECT FROM ancestors WHERE id=NEW.child_id
        ) THEN RAISE EXCEPTION 'cyclic lineage' USING ERRCODE='23514'; END IF;
        RETURN NEW; END $$""")
    op.execute("""CREATE TRIGGER lineage_cycle BEFORE INSERT ON artifact_lineage
        FOR EACH ROW EXECUTE FUNCTION check_lineage()""")
    for table, column in (
        ("image_versions", "family_id"),
        ("artifacts", "version_id"),
        ("artifact_lineage", "child_id"),
        ("scan_jobs", "artifact_id"),
        ("findings", "result_id"),
        ("audit_events", "artifact_id"),
        ("evidence", "artifact_id"),
        ("software_components", "sbom_id"),
    ):
        op.execute(f"CREATE INDEX ON {table}(tenant_id,{column},recorded_at DESC)")


def downgrade():
    db = op.get_bind()
    if db.dialect.name == "sqlite":
        return
    if db.scalar(
        sa.text("SELECT EXISTS(SELECT FROM tenants WHERE tenant_id<>'local')")
    ):
        raise RuntimeError("Refusing to discard tenant data")
    for table in reversed(TABLES):
        if db.scalar(sa.text(f"SELECT EXISTS(SELECT FROM {table})")):
            raise RuntimeError("Refusing to discard inventory history")
        op.drop_table(table)
    op.execute("DROP FUNCTION check_lineage()")
    op.execute("DROP FUNCTION reject_history_change()")
    op.execute("DROP POLICY local_identity ON local_accounts")
    op.execute("ALTER TABLE local_accounts DISABLE ROW LEVEL SECURITY")
    op.drop_constraint("account_tenant", "local_accounts", type_="foreignkey")
    op.drop_table("tenants")
