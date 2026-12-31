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


def browse(user):
    """Serve the static export through the authenticated in-process ASGI client."""
    from playwright.sync_api import expect, sync_playwright

    def serve(route):
        if route.request.method == "POST":
            assert route.request.url == "https://localhost/api/v1/review/analysis"
            response = user.post(route.request.url, json=route.request.post_data_json)
            route.fulfill(
                status=response.status_code,
                body=response.content,
                content_type="application/json",
            )
            return
        assert route.request.method == "GET"
        assert route.request.url.startswith("https://localhost/")
        response = user.get(route.request.url)
        route.fulfill(
            status=response.status_code,
            body=response.content,
            content_type=response.headers.get(
                "content-type", "application/octet-stream"
            ),
        )

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.route("**/*", serve)
        page.goto("https://localhost/")
        page.get_by_role("button", name="Image Inventory").click(timeout=6000)
        page.get_by_role("button", name="vm1").click(timeout=6000)
        page.get_by_label("History").select_option("lineage", timeout=6000)
        page.get_by_role("button", name="vm2").click(timeout=6000)
        expect(page.get_by_role("heading", name="vm2 ·")).to_be_visible()
        page.get_by_role("button", name="AI Analyst", exact=True).click(timeout=6000)
        expect(page.get_by_role("heading", name="AI Skills Library")).to_be_visible()
        page.get_by_text("Browse 17 versioned methods").click()
        expect(page.get_by_text("image-rebuilding · 1.0.0 · pending")).to_be_visible()
        page.get_by_text("image-rebuilding · 1.0.0 · pending").click()
        sample = page.get_by_role(
            "region", name="image-rebuilding synthetic comparison"
        )
        selector = sample.get_by_role("combobox")
        expect(sample.get_by_text("missing", exact=True)).to_be_visible()
        selector.select_option("conflicting")
        expect(sample.get_by_text("conflict", exact=True)).to_be_visible()
        selector.select_option("matching")
        expect(sample.get_by_text("matched", exact=True)).to_have_count(3)
        with page.expect_download() as exported:
            sample.get_by_role("button", name="Download synthetic example").click()
        assert (
            exported.value.suggested_filename
            == "image-rebuilding-matching-synthetic.json"
        )
        print("PASS synthetic skill examples and download")
        page.get_by_role("button", name="Review assigned evidence").click(timeout=6000)
        expect(
            page.get_by_text("Human review required · review vendor guidance")
        ).to_be_visible()
        browser.close()
    print("PASS Chromium inventory and child navigation")


def review_adapter(user, uri, source):
    import json
    import socket
    import tempfile
    from concurrent.futures import ThreadPoolExecutor
    from pathlib import Path

    from test_review import PROFILE

    from backend.assessment import fingerprint

    def scope(ids):
        with psycopg.connect(uri) as owner:
            owner.execute(
                "UPDATE local_accounts SET assets=%s WHERE username='person'",
                (json.dumps(ids),),
            )

    with (
        tempfile.TemporaryDirectory() as folder,
        pytest.MonkeyPatch.context() as patch,
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server,
    ):
        path = folder + "/test.sock"
        config = Path(folder) / "models.json"
        config.write_text(json.dumps({"profiles": [PROFILE]}))
        patch.setenv("AQIL_MODELS", str(config))
        patch.setenv("AQIL_MODEL_SOCKET", path)
        patch.setenv("AQIL_LOCAL_MODEL", "enabled")
        server.bind(path)
        server.listen()
        server.settimeout(5)

        def respond(revoke):
            for index, action in enumerate(
                (
                    "review manual evidence",
                    "review vendor guidance",
                    "review coverage",
                    "review vendor guidance",
                ),
                1,
            ):
                conn, _ = server.accept()
                with conn:
                    packet = json.loads(conn.makefile("rb").readline())
                    facts = packet["input"]["facts"]
                    assert fingerprint(facts) == packet["input"]["citation"]
                    if index == 4:
                        assert set(facts) == {
                            "coverage_missing",
                            "vendor_review",
                            "reports",
                            "finding_count",
                        }
                        assert all(
                            type(value) in (bool, int) for value in facts.values()
                        )
                        assert str(source) not in json.dumps(packet)
                    if index == revoke:
                        scope([])
                    conn.sendall(
                        json.dumps(
                            {"action": action, "citations": [fingerprint(facts)]}
                        ).encode()
                        + b"\n"
                    )
                    if index == revoke:
                        break

        with ThreadPoolExecutor(max_workers=1) as pool:
            for revoke in (None, 3, 4):
                task = pool.submit(respond, revoke)
                response = user.post(
                    "https://localhost/api/v1/review/analysis",
                    json={"artifact": str(source), "model": PROFILE["name"]},
                )
                task.result(timeout=10)
                if revoke:
                    assert (
                        response.status_code == 404
                        and "evidence_sha256" not in response.text
                    )
                    scope([str(source)])
                else:
                    assert response.status_code == 200
                    item = response.json()
                    assert item["proposal"]["citations"] == [fingerprint(item["facts"])]
                    assert item["evidence_sha256"] == fingerprint(item["evidence"])
                    assert all(
                        s["citation"] == fingerprint(item["evidence"][s["tool"]])
                        for s in item["steps"]
                    )
    print(
        "PASS local adapter redaction, validated citations and revocation before and after inference"
    )


def browser_factory(user, base):
    from playwright.sync_api import expect, sync_playwright

    def serve(route):
        req = route.request
        assert req.url.startswith("https://localhost/")
        if req.method == "POST":
            assert req.url in (base + "/decision", base + "/factory")
            response = user.post(req.url, json=req.post_data_json)
        else:
            assert req.method == "GET"
            response = user.get(req.url)
        route.fulfill(
            status=response.status_code,
            body=response.content,
            content_type=response.headers.get(
                "content-type", "application/octet-stream"
            ),
        )

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        page.set_default_timeout(8000)
        page.route("**/*", serve)
        page.goto("https://localhost/")

        def click(label):
            page.get_by_role("button", name=label, exact=True).click()

        click("Approvals")
        click("Approve exercise")
        expect(page.get_by_text("Offline rehearsal · Prepare fixture")).to_be_visible()
        click("Image Factory")
        click("Prepare fixture")
        expect(page.get_by_text("Download OCI fixture")).to_be_visible()
        click("Validation")
        click("Run candidate checks")
        expect(page.get_by_text("Offline rehearsal · Release review")).to_be_visible()
        click("Deployment")
        expect(page.get_by_text("Offline rehearsal · Release review")).to_be_visible()
        expect(
            page.get_by_role("button", name="Approve release rehearsal")
        ).to_have_count(0)
        for tab, heading in [
            ("Compliance Frameworks", "Fixture control coverage"),
            ("Evidence Library", "Evidence digest index"),
            ("Monitoring", "Observation schedule"),
            ("AI Governance", "Open exercise risks"),
            ("Integration Review", "Rehearsal checkpoints"),
            ("Pilot Readiness", "Production blocked"),
        ]:
            click(tab)
            expect(
                page.get_by_role("heading", name=heading, exact=True).first
            ).to_be_visible()
        print("PASS Chromium assurance views and blocked production")
        browser.close()
    print(
        "PASS Chromium approval, OCI fixture, validation and independent release boundary"
    )


def browser_skill_trials(author, reviewer):
    from playwright.sync_api import expect, sync_playwright

    def serve(route):
        req = route.request
        assert req.url.startswith("https://localhost/")
        if req.method == "POST":
            assert req.url.startswith("https://localhost/api/v1/review/trials")
            response = viewer.post(req.url, json=req.post_data_json)
        else:
            assert req.method == "GET"
            response = viewer.get(req.url)
        route.fulfill(
            status=response.status_code,
            body=response.content,
            content_type=response.headers.get(
                "content-type", "application/octet-stream"
            ),
        )

    with sync_playwright() as p:
        browser = p.chromium.launch()
        for viewer in [author, reviewer]:
            page = browser.new_page()
            page.set_default_timeout(9000)
            page.route("**/*", serve)
            page.goto("https://localhost/")
            page.get_by_role("button", name="AI Analyst", exact=True).click()
            section = page.get_by_role("region", name="Synthetic review history")
            if viewer is author:
                section.get_by_label("Method to simulate").select_option(
                    "image-rebuilding"
                )
                section.get_by_label("immutable parent").select_option("matching")
                section.get_by_label("reviewed recipe").select_option("conflicting")
                section.get_by_role("button", name="Save synthetic comparison").click()
                expect(
                    section.get_by_text("Comparison saved", exact=False)
                ).to_be_visible()
                expect(
                    section.get_by_text(
                        "reviewed recipe · review discrepancy", exact=False
                    )
                ).to_be_visible()
                expect(
                    section.get_by_role("button", name="Record reproduced result")
                ).to_have_count(0)
            else:
                section.get_by_text("Awaiting review", exact=False).click()
                section.get_by_role("button", name="Record reproduced result").click()
                expect(
                    section.get_by_text("Review recorded", exact=False)
                ).to_be_visible()
                expect(section.get_by_text("Checked by", exact=False)).to_be_visible()
            page.close()
        browser.close()
    print("PASS Chromium mixed evidence, follow-up and separate reviewer")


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
    docker("restart", cid)
    port = wait_for_database(cid)
    uri = f"postgresql://postgres:{password}@127.0.0.1:{port}/inventory"
    url = uri.replace("postgresql://", "postgresql+psycopg://")
    os.environ["DATABASE_URL"] = url
    with psycopg.connect(uri) as db:
        check(db, source)
        child = str(db.execute("select child_id from artifact_lineage").fetchone()[0])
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
    from fastapi.testclient import TestClient

    from backend import main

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

    inventory = "https://localhost/api/v1/inventory"
    detail = f"{inventory}/{source}"
    assert api.get(inventory).status_code == 401
    assert user.get(inventory).json()["items"] == []
    assert user.get(detail).status_code == 404

    with psycopg.connect(uri) as db:
        db.execute(
            "UPDATE local_accounts SET assets=%s WHERE username='person'",
            (json.dumps([str(source)]),),
        )
    analysis = "https://localhost/api/v1/review/analysis"
    assert user.post(analysis, json={"artifact": child}).status_code == 404
    with psycopg.connect(uri) as db:
        initial = db.execute("SELECT count(*) FROM mcp_grants").fetchone()
    from backend.skills import reference

    catalog = user.get("https://localhost/api/v1/review/skills").json()["skills"]
    active = reference(catalog[0])
    for denied in (
        reference(catalog[1]),
        active | {"id": "unknown"},
        active | {"version": "9.0.0"},
        active | {"sha256": "0" * 64},
    ):
        assert (
            user.post(
                analysis, json={"artifact": str(source), "skill": denied}
            ).status_code
            == 403
        )
    answer = user.post(analysis, json={"artifact": str(source), "skill": active})
    assert answer.status_code == 200, answer.status_code
    assert "redact-me" not in answer.text and "object_ref" not in answer.text
    assert answer.json()["facts"]["finding_count"] == 1
    assert answer.json()["skill"] == active
    assert answer.json()["tool_versions"] == catalog[0]["tools"]
    from backend.assessment import fingerprint

    assert answer.json()["source_digests"] == {
        k: fingerprint(v) for k, v in answer.json()["evidence"].items()
    }
    with psycopg.connect(uri) as owner:
        history = owner.execute(
            "SELECT event::jsonb->>'action', event::jsonb->>'target' FROM identity_audit WHERE event::jsonb->>'actor'='person'"
        ).fetchall()
        assert ("skill.review", active["sha256"]) in history
        assert history.count(("skill.denied", "403")) >= 4
        assert all(
            ("review.read." + tool, str(source)) in history
            for tool in answer.json()["tools"]
        )
    print("PASS versioned skill selection, rejection audit and scoped tool records")
    review_adapter(user, uri, source)
    assert len(answer.json()["tools"]) == 4 and not answer.json()["operations_enabled"]
    with psycopg.connect(uri) as db:
        assert db.execute("SELECT count(*) FROM mcp_grants").fetchone() == initial
    print(
        "PASS assigned evidence analysis, scope isolation and ephemeral grant cleanup"
    )
    listing = user.get(inventory)
    assert listing.status_code == 200, listing.status_code
    assert [r["id"] for r in listing.json()["items"]] == [str(source)]
    assert user.get(inventory + "?offset=1").json()["items"] == []
    assert user.get(inventory + "/" + child).status_code == 404
    assert user.get(detail + "?section=invalid").status_code == 422
    from typing import get_args

    from backend.inventory import Section

    history = {}
    for section in get_args(Section):
        response = user.get(detail, params={"section": section})
        assert response.status_code == 200, section
        for hidden in (child, "vm2", "raw_finding", "object_ref", "credential_ref"):
            assert hidden not in response.text
        history[section] = response.json()["items"]
    assert len(history["versions"]) == 1
    assert history["lineage"] == []
    assert sorted(row["outcome"] for row in history["scans"]) == [
        "completed",
        "completed",
        "failed",
    ]
    with psycopg.connect(uri, autocommit=True) as db:
        db.execute(
            "UPDATE local_accounts SET assets=%s WHERE username='person'",
            (json.dumps([str(source), child]),),
        )
        assert len(user.get(detail).json()["items"]) == 2
        if os.getenv("AQIL_TEST_INVENTORY_BROWSER") == "1":
            browse(user)
        assert (
            user.get(detail + "?section=lineage").json()["items"][0]["artifact_id"]
            == child
        )
        assert user.get(inventory + "/" + child + "?section=lineage").json()["items"][
            0
        ]["artifact_id"] == str(source)
        db.execute(
            "UPDATE local_accounts SET assets=%s WHERE username='person'",
            (json.dumps([str(source)]),),
        )
    assert user.get(detail + "?section=lineage").json()["items"] == []
    print("PASS restart, inventory scope and history")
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
    trials = "https://localhost/api/v1/scanner-trials"
    result = user.post(
        trials,
        json={"tools": ["Syft"], "checkpoint": "baseline", "scenario": "partial"},
    )
    assert result.status_code == 201
    original_trial = result.json()
    assert user.get(trials).json()["items"][0]["status"] == "coverage gap"
    with (
        psycopg.connect(
            uri.replace("postgres:" + password, "aqil_web_local:" + web_password)
        ) as web,
        pytest.raises(errors.InsufficientPrivilege),
        web.transaction(),
    ):
        web.execute("UPDATE scanner_trials SET report=report")
    os.environ["DATABASE_URL"] = url
    with pytest.raises(RuntimeError, match="Refusing to discard scanner trial history"):
        command.downgrade(cfg, "0007_inventory_reads")
    os.environ["DATABASE_URL"] = web_url
    with (
        psycopg.connect(uri) as db,
        pytest.raises(errors.CheckViolation),
        db.transaction(),
    ):
        db.execute("DELETE FROM scanner_trials")
    exercises = "https://localhost/api/v1/exercises"
    exercise = user.post(
        exercises,
        json={
            "kind": "vm",
            "provider": "Azure",
            "engine": "OpenSCAP",
            "product": "PostgreSQL",
            "scenario": "unknown",
        },
    )
    assert exercise.status_code == 201
    original_request = exercise.json()["request"]
    assert user.get(exercises).json()["items"][0]["request"] == original_request
    os.environ["DATABASE_URL"] = url
    with pytest.raises(
        RuntimeError, match="Refusing to discard lifecycle review history"
    ):
        command.downgrade(cfg, "0008_scanner_trials")
    os.environ["DATABASE_URL"] = web_url
    with (
        psycopg.connect(uri) as db,
        pytest.raises(errors.CheckViolation),
        db.transaction(),
    ):
        db.execute("DELETE FROM review_exercises")
    from test_exercises import OPTIONS, login
    from test_factory import advance

    author = login(engine(web_url), "factorywriter", "Analyst")
    req = author.post(exercises, json=OPTIONS).json()
    base = exercises + "/" + req["request"]["id"]
    if os.getenv("AQIL_TEST_INVENTORY_BROWSER") == "1":
        browser_factory(user, base)
    else:
        accepted = user.post(
            base + "/decision",
            json={"decision": "approve", "binding": req["report"]["binding"]},
        ).json()
        prepared = advance(user, base, accepted["factory"], "prepare")
        advance(user, base, prepared, "validate")
    original_events = user.get(base + "/export").json()["payload"]["exercise"][
        "factory"
    ]["events"]
    assert len(original_events) == 2
    os.environ["DATABASE_URL"] = url
    with pytest.raises(RuntimeError, match="Refusing to discard factory history"):
        command.downgrade(cfg, "0009_exercises")
    os.environ["DATABASE_URL"] = web_url
    with (
        psycopg.connect(uri) as db,
        pytest.raises(errors.CheckViolation),
        db.transaction(),
    ):
        db.execute("DELETE FROM factory_events")
    with (
        psycopg.connect(
            uri.replace("postgres:" + password, "aqil_web_local:" + web_password)
        ) as web,
        pytest.raises(errors.InsufficientPrivilege),
        web.transaction(),
    ):
        web.execute("UPDATE factory_events SET signature=signature")
    print("PASS signed factory event permissions and rollback protection")
    trials = "https://localhost/api/v1/review/trials"
    if os.getenv("AQIL_TEST_INVENTORY_BROWSER") == "1":
        browser_skill_trials(author, user)
    else:
        from backend.skills import catalog, reference

        response = author.post(
            trials,
            json={
                "skill": reference(catalog()[1]),
                "conditions": ["matching", "missing", "conflicting"],
            },
        )
        assert response.status_code == 201
    with psycopg.connect(uri) as db:
        original_trials = db.execute(
            "SELECT record,signature FROM skill_reviews ORDER BY stage"
        ).fetchall()
        assert original_trials
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute("DELETE FROM skill_reviews")
    with (
        psycopg.connect(
            uri.replace("postgres:" + password, "aqil_web_local:" + web_password)
        ) as web,
        pytest.raises(errors.InsufficientPrivilege),
        web.transaction(),
    ):
        web.execute("UPDATE skill_reviews SET signature=signature")
    os.environ["DATABASE_URL"] = url
    with pytest.raises(RuntimeError, match="Refusing to discard skill reviews"):
        command.downgrade(cfg, "0010_factory")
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
        restored = db.execute(
            "SELECT record FROM review_exercises WHERE id=%s AND stage='request'",
            (original_request["id"],),
        ).fetchone()[0]
        events = db.execute(
            "SELECT record,signature FROM factory_events ORDER BY sequence"
        ).fetchall()
        assert [
            {"record": json.loads(raw), "signature": sig} for raw, sig in events
        ] == original_events
        print("PASS exact factory history and signatures recovered")
        assert (
            db.execute(
                "SELECT record,signature FROM skill_reviews ORDER BY stage"
            ).fetchall()
            == original_trials
        )
        print(
            "PASS skill review mutation denial, downgrade protection and exact recovery"
        )
        assert json.loads(restored) == original_request
        print(
            "PASS restricted lifecycle exercise retention, downgrade refusal and exact recovery"
        )
        report = db.execute("SELECT report FROM scanner_trials").fetchone()[0]
        assert json.loads(report) == original_trial
        print("PASS restored original offline trial and raw fixture output")
    print("PASS restored assessment history, lineage, audit and tenant isolation")


def wait_for_database(cid):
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
    return port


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
        "postgres:17",
        env={**os.environ, "POSTGRES_PASSWORD": password},
    )
    try:
        port = wait_for_database(cid)
        exercise(
            cid,
            f"postgresql://postgres:{password}@127.0.0.1:{port}/inventory",
            password,
        )
    finally:
        docker("stop", cid)


if __name__ == "__main__":
    main()
