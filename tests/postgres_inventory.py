"""Exercise migration, isolation and dump/restore only in disposable PostgreSQL."""

import os
import secrets
import subprocess
import time
from uuid import uuid4

import psycopg
import pytest
from alembic import command
from alembic.config import Config
from postgres_identity import docker
from psycopg import errors

from backend.migrate import provision


def seed(db):
    def insert(table, **fields):
        names = ",".join(fields)
        values = ",".join(["%s"] * len(fields))
        return db.execute(
            f"INSERT INTO {table} (tenant_id,{names}) VALUES ('local',{values}) RETURNING id",
            tuple(fields.values()),
        ).fetchone()[0]

    db.execute("insert into tenants(tenant_id) values ('other')")
    account = insert("provider_accounts", provider="example", account_ref="test")
    family = insert(
        "image_families",
        name="demo",
        owner_ref="analyst",
        technology="linux",
        intended_use="test",
    )
    version = insert(
        "image_versions",
        family_id=family,
        version_label="v1",
        os_name="test",
        source_ref="fixture",
        created_at="2026-01-01 UTC",
    )
    common = {
        "version_id": version,
        "account_id": account,
        "kind": "vm",
        "location": "test",
        "discovered_at": "2026-01-02 UTC",
    }
    source = insert("artifacts", native_id="vm1", **common)
    child = insert("artifacts", native_id="vm2", **common)
    with pytest.raises(errors.UniqueViolation), db.transaction():
        insert("artifacts", native_id="vm1", **common)
    insert("artifact_lineage", parent_id=source, child_id=child)
    with pytest.raises(errors.CheckViolation), db.transaction():
        insert("artifact_lineage", parent_id=child, child_id=source)
    with pytest.raises(errors.ForeignKeyViolation), db.transaction():
        db.execute(
            "insert into artifact_lineage(tenant_id,parent_id,child_id) values('other',%s,%s)",
            (source, child),
        )
    evidence = insert(
        "evidence",
        artifact_id=source,
        kind="report",
        object_ref="fixture/1",
        sha256="a" * 64,
        source_ref="fixture",
        captured_at="2026-01-03 UTC",
    )
    plan = insert(
        "plans", artifact_id=source, evidence_id=evidence, parameters_sha256="b" * 64
    )
    approval = insert(
        "approval_records",
        artifact_id=source,
        plan_id=plan,
        actor_ref="synthetic",
        purpose="release",
        decision="approved",
    )
    with pytest.raises(errors.ForeignKeyViolation), db.transaction():
        insert(
            "release_records",
            artifact_id=child,
            approval_id=approval,
            published_ref="fixture",
        )
    insert(
        "release_records",
        artifact_id=source,
        approval_id=approval,
        published_ref="fixture",
    )
    for i, outcome in enumerate(["failed", "completed", "completed"]):
        kwargs = {
            "artifact_id": source,
            "scanner": "CIS-CAT" if i == 1 else "synthetic",
            "scanner_version": "1",
            "checkpoint": "baseline",
            "started_at": "2026-01-03 UTC",
            "idempotency_key": f"job{i}",
        }
        job = insert("scan_jobs", **kwargs)
        with pytest.raises(errors.UniqueViolation), db.transaction():
            insert("scan_jobs", **kwargs)
        result = insert(
            "scan_results",
            artifact_id=source,
            job_id=job,
            finished_at="2026-01-04 UTC",
            outcome=outcome,
            coverage="{}",
            failure_reason="fixture" if not i else None,
            evidence_id=evidence if i else None,
        )
        if i == 2:
            insert(
                "findings",
                result_id=result,
                category="cve",
                finding_ref="CVE-0000-0000",
                raw_finding='{"private":"redact-me"}',
            )
    insert(
        "audit_events",
        actor_ref="synthetic",
        action="test",
        request_id=uuid4(),
        outcome="ok",
        artifact_id=source,
    )
    for statement in (
        "delete from audit_events",
        "update artifacts set native_id='new'",
        "truncate scan_results cascade",
    ):
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(statement)
    for role in ("aqil_inventory_local", "aqil_inventory_other"):
        db.execute(f"CREATE ROLE {role} NOLOGIN")
        db.execute(f"GRANT SELECT, INSERT ON artifacts TO {role}")
    return source


def check(db, source):
    assert db.execute(
        "select count(*) from scan_results where outcome='failed'"
    ).fetchone() == (1,)
    assert db.execute(
        "select count(*) from scan_results where outcome='completed'"
    ).fetchone() == (2,)
    assert db.execute("select artifact_id from audit_events").fetchone() == (source,)
    assert db.execute("select parent_id from artifact_lineage").fetchone() == (source,)
    with db.transaction():
        db.execute("set local role aqil_inventory_local")
        assert db.execute("select count(*) from artifacts").fetchone() == (2,)
        db.execute("set local role aqil_inventory_other")
        assert db.execute("select count(*) from artifacts").fetchone() == (0,)
        with pytest.raises(errors.InsufficientPrivilege), db.transaction():
            db.execute("""insert into artifacts(tenant_id,account_id,version_id,kind,location,native_id,discovered_at)
                          values('local',gen_random_uuid(),gen_random_uuid(),'vm','test','test',now())""")
        with pytest.raises(errors.InsufficientPrivilege), db.transaction():
            db.execute("SELECT * FROM adapter_checks")
        db.execute("RESET ROLE")


def exercise(cid, uri, password):
    url = uri.replace("postgresql://", "postgresql+psycopg://")
    os.environ.update(DATABASE_URL=url, IDENTITY_KEY=secrets.token_hex(32))
    cfg = Config("alembic.ini")
    command.upgrade(cfg, "0003_identity")
    with psycopg.connect(uri) as db:
        db.execute("""INSERT INTO local_accounts (username,email,tenant,role,state,deadline)
                      VALUES ('viewer','test@example.invalid','local','Auditor','pending',0)""")
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "0003_identity")
    command.upgrade(cfg, "head")
    web_password = secrets.token_hex(32)
    provision(url, web_password)
    provision(url, web_password)
    with psycopg.connect(uri) as db:
        source = seed(db)
    with pytest.raises(RuntimeError, match="Refusing to discard"):
        command.downgrade(cfg, "0003_identity")
    with psycopg.connect(uri) as db:
        check(db, source)
    with psycopg.connect(
        uri.replace("postgres:" + password, "aqil_web_local:" + web_password)
    ) as web:
        assert web.execute("select username from local_accounts").fetchone() == (
            "viewer",
        )
        with pytest.raises(errors.InsufficientPrivilege), web.transaction():
            web.execute("select * from artifacts")
        with pytest.raises(errors.InsufficientPrivilege), web.transaction():
            web.execute("delete from identity_audit")
    from test_identity import account, client, engine

    web_url = url.replace("postgres:" + password, "aqil_web_local:" + web_password)
    os.environ.update(DATABASE_URL=web_url, AUTH_MODE="local")
    from backend import main
    from fastapi.testclient import TestClient

    main.URL = web_url
    api = TestClient(main.app)
    assert api.get("/api/v1/ready").status_code == 200
    with psycopg.connect(uri, autocommit=True) as owner:
        owner.execute("GRANT UPDATE ON adapter_checks TO aqil_web_local")
        assert api.get("/api/v1/ready").status_code == 503
        owner.execute("REVOKE UPDATE ON adapter_checks FROM aqil_web_local")
        owner.execute("ALTER TABLE adapter_checks DISABLE ROW LEVEL SECURITY")
        assert api.get("/api/v1/ready").status_code == 503
        owner.execute("ALTER TABLE adapter_checks ENABLE ROW LEVEL SECURITY")
        assert api.get("/api/v1/ready").status_code == 200
        owner.execute("GRANT SELECT ON artifacts TO aqil_web_local")
        assert api.get("/api/v1/ready").status_code == 503
        owner.execute("REVOKE SELECT ON artifacts FROM aqil_web_local")
        owner.execute("ALTER TABLE evidence DISABLE ROW LEVEL SECURITY")
        assert api.get("/api/v1/ready").status_code == 503
        owner.execute("ALTER TABLE evidence ENABLE ROW LEVEL SECURITY")
        assert api.get("/api/v1/ready").status_code == 200
    credentials, _ = account(engine(web_url))
    user = client()
    assert user.post("login", json=credentials).status_code == 200
    assert user.get("users").status_code == 200
    import json

    with psycopg.connect(uri) as db:
        db.execute(
            "UPDATE local_accounts SET assets=%s WHERE username='person'",
            (json.dumps([str(source)]),),
        )
    for name in ("inventory.get", "cat.list", "cve.list", "evidence.list"):
        grant = user.post(
            "https://localhost/api/v1/mcp/grants",
            json={"artifact": str(source), "tool": name},
        )
        assert grant.status_code == 201, grant.status_code
        headers = {
            "Authorization": "Bearer " + grant.json()["token"],
            "MCP-Protocol-Version": "2025-11-25",
        }
        message = {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": name, "arguments": {}},
        }
        reply = user.post("https://localhost/api/v1/mcp", headers=headers, json=message)
        assert reply.status_code == 200, reply.status_code
        result = reply.json()["result"]
        assert not result["isError"]
        if name == "cat.list":
            assert json.loads(result["content"][0]["text"])[0]["outcome"] == "completed"
        if name == "cve.list":
            assert "CVE-0000-0000" in result["content"][0]["text"]
            assert "redact-me" not in result["content"][0]["text"]
        if name == "inventory.get":
            assert json.loads(result["content"][0]["text"])["artifact_id"] == str(
                source
            )
        if name == "evidence.list":
            assert "object_ref" not in result["content"][0]["text"]
    os.environ["DATABASE_URL"] = url
    with pytest.raises(RuntimeError, match="Revoke MCP sessions"):
        command.downgrade(cfg, "0004_inventory")
    os.environ["DATABASE_URL"] = web_url
    private = user.post("https://localhost/api/v1/adapters/private/checks", json={})
    assert private.status_code == 200 and private.json()["synthetic"]
    assert len(private.json()["services"]) == 6
    assert all(item["passed"] for item in private.json()["services"])
    assert not private.json()["inventory_refreshed"]
    cloud = user.post("https://localhost/api/v1/adapters/cloud/checks", json={})
    assert cloud.status_code == 200 and cloud.json()["synthetic"]
    assert len(cloud.json()["services"]) == 8
    assert all(row["passed"] for row in cloud.json()["services"])
    assert not cloud.json()["inventory_refreshed"]
    checks = "https://localhost/api/v1/adapters/checks"
    params = {"job_id": str(uuid4()), "scenario": "interrupted"}
    response = user.post(checks, json=params)
    assert response.status_code == 200
    assert (
        response.json()["status"] == "failed" and response.json()["item_count"] is None
    )
    assert user.post(checks, json=params).json() == response.json()
    with psycopg.connect(uri) as db:
        assert db.execute("SELECT count(*) FROM adapter_checks").fetchone() == (1,)
        assert db.execute("SELECT count(*) FROM artifacts").fetchone() == (2,)
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute("DELETE FROM adapter_checks")
    print("PASS restricted role, immutable mock failure and inventory separation")
    os.environ["DATABASE_URL"] = url
    with pytest.raises(RuntimeError, match="Refusing to discard adapter check history"):
        command.downgrade(cfg, "0005_gateway")
    os.environ["DATABASE_URL"] = web_url
    assert user.post("logout").status_code == 200
    assert (
        user.post(
            "https://localhost/api/v1/mcp", headers=headers, json=message
        ).status_code
        == 401
    )
    print("PASS scoped MCP tools, evidence redaction and logout revocation")
    print(
        "PASS migration, empty rollback, reconnect, immutability, tenant and artifact isolation, service grants"
    )
    docker(
        "exec",
        cid,
        "pg_dump",
        "-U",
        "postgres",
        "-Fc",
        "-f",
        "/tmp/test.dump",
        "inventory",
    )
    docker("exec", cid, "createdb", "-U", "postgres", "restored")
    docker(
        "exec",
        cid,
        "pg_restore",
        "--exit-on-error",
        "-U",
        "postgres",
        "-d",
        "restored",
        "/tmp/test.dump",
    )
    with psycopg.connect(uri.replace("/inventory", "/restored")) as db:
        check(db, source)
        assert db.execute("SELECT status FROM adapter_checks").fetchone() == ("failed",)
    print("PASS restored assessment history, lineage, audit and tenant isolation")


def main():
    password = secrets.token_hex(32)
    cid = docker(
        "run",
        "--rm",
        "-d",
        "-e",
        "POSTGRES_PASSWORD",
        "-e",
        "POSTGRES_DB=inventory",
        "-p",
        "127.0.0.1::5432",
        "--tmpfs",
        "/var/lib/postgresql/data",
        "postgres:17",
        env={**os.environ, "POSTGRES_PASSWORD": password},
    )
    try:
        port = docker("port", cid, "5432/tcp").split(":")[-1]
        for _ in range(60):
            try:
                docker(
                    "exec",
                    cid,
                    "pg_isready",
                    "-h",
                    "127.0.0.1",
                    "-U",
                    "postgres",
                    "-d",
                    "inventory",
                )
                break
            except subprocess.CalledProcessError:
                time.sleep(0.5)
        else:
            raise RuntimeError("Disposable database unavailable")
        exercise(
            cid,
            f"postgresql://postgres:{password}@127.0.0.1:{port}/inventory",
            password,
        )
    finally:
        docker("stop", cid)


if __name__ == "__main__":
    main()
