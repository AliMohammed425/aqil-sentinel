import json
import tarfile
from hashlib import sha256
from io import BytesIO

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from test_exercises import OPTIONS, URL, login

from backend import factory, recipes
from backend.security import key
from backend.verify_exercise import verify

pytest_plugins = ["test_identity"]


def approved(author, builder, **options):
    item = author.post(URL, json=OPTIONS | options).json()
    base = URL + "/" + item["request"]["id"]
    response = builder.post(
        base + "/decision",
        json={"binding": item["report"]["binding"], "decision": "approve"},
    )
    assert response.status_code == 200
    return base, response.json()["factory"]


def advance(client, base, state, stage, decision="record", expected=200):
    response = client.post(
        base + "/factory",
        json={"binding": state["binding"], "stage": stage, "decision": decision},
    )
    assert response.status_code == expected, (stage, response.status_code)
    if expected == 200:
        return response.json()["factory"]


def test_rehearsal(db, monkeypatch):
    author = login(db, "author", "Analyst")
    builder = login(db, "builder", "Admin")
    release = login(db, "publisher", "Admin")
    deploy = login(db, "operator", "Admin")
    auditor = login(db, "observer", "Auditor")
    base, start = approved(author, builder, test_case="runtime drift")
    advance(author, base, start, "prepare", expected=403)
    advance(auditor, base, start, "prepare", expected=403)
    advance(builder, base, start, "release", "approve", 403)
    prepared = advance(builder, base, start, "prepare")
    advance(builder, base, start, "prepare", expected=409)
    artifact = auditor.get(base + "/candidate")
    assert artifact.status_code == 200
    assert sha256(artifact.content).hexdigest() == prepared["candidate"]["file_sha256"]
    with tarfile.open(fileobj=BytesIO(artifact.content)) as outer:
        index = json.load(outer.extractfile("index.json"))

        def read(desc):
            digest = desc["digest"].split(":")[1]
            data = outer.extractfile("blobs/sha256/" + digest).read()
            assert sha256(data).hexdigest() == digest and len(data) == desc["size"]
            return data

        manifest = json.loads(read(index["manifests"][0]))
        config = json.loads(read(manifest["config"]))
        assert config["config"]["User"] == "65532:65532"
        with tarfile.open(fileobj=BytesIO(read(manifest["layers"][0]))) as layer:
            assert layer.getnames() == ["exercise.json"]
            assert (
                json.load(layer.extractfile("exercise.json"))
                == prepared["candidate"]["provenance"]
            )
    ready = advance(builder, base, prepared, "validate")
    assert ready["state"] == "release"
    monkeypatch.delenv("AQIL_EXERCISE_RELEASE", raising=False)
    advance(release, base, ready, "release", "approve", 403)
    monkeypatch.setenv("AQIL_EXERCISE_RELEASE", "builder")
    advance(builder, base, ready, "release", "approve", 403)
    monkeypatch.setenv("AQIL_EXERCISE_RELEASE", "publisher")
    released = advance(release, base, ready, "release", "approve")
    monkeypatch.setenv("AQIL_EXERCISE_DEPLOYMENT", "publisher")
    advance(release, base, released, "deployment", "approve", 403)
    monkeypatch.setenv("AQIL_EXERCISE_DEPLOYMENT", "operator")
    monkeypatch.delenv("AQIL_EXERCISE_RELEASE")
    advance(deploy, base, released, "deployment", "approve", 403)
    monkeypatch.setenv("AQIL_EXERCISE_RELEASE", "publisher")
    deployed = advance(deploy, base, released, "deployment", "approve")
    assert deployed["deployed"] is False and not deployed["published"]
    drift = advance(deploy, base, deployed, "runtime")
    assert drift["runtime"]["failed"] == ["drift"]
    end = advance(deploy, base, drift, "rollback")
    assert end["state"] == "rollback recorded" and len(end["events"]) == 6
    bundle = auditor.get(base + "/export").content
    pub = (
        Ed25519PrivateKey.from_private_bytes(key("offline-exercise-export-v1"))
        .public_key()
        .public_bytes_raw()
        .hex()
    )
    assert verify(bundle, pub, artifact.content)
    report = json.loads(bundle)["payload"]["exercise"]["report"]
    assert report["candidate"]["candidate"] == prepared["candidate"]["candidate"]
    assert report["checkpoints"]["candidate"] == []
    assert report["checkpoints"]["runtime"] == ["drift"]
    assert report["assurance"]["monitoring"]["drift"] == "detected"
    with pytest.raises(ValueError):
        verify(bundle, pub, artifact.content + b"x")
    assert auditor.get(base + "/candidate").content == artifact.content


def test_failure_modes(db, monkeypatch):
    author = login(db, "author", "Analyst")
    builder = login(db, "builder", "Admin")
    for case in [
        "version mismatch",
        "hardening failure",
        "stale feed",
        "new finding",
        "secret finding",
        "functional failure",
    ]:
        base, start = approved(author, builder, test_case=case)
        prepared = advance(builder, base, start, "prepare")
        end = advance(builder, base, prepared, "validate")
        assert end["state"] == "quarantined" and end["validation"]["failed"]
        assert not end["actions"]
        advance(builder, base, end, "release", "approve", 403)
    base, start = approved(author, builder)
    other, second = approved(author, builder)
    advance(builder, other, start, "prepare", expected=409)
    revoked = advance(builder, base, start, "revoke")
    advance(builder, base, revoked, "prepare", expected=403)
    monkeypatch.setattr(factory, "time", type("Expired", (), {"time": lambda: 10**10}))
    advance(builder, other, second, "prepare", expected=409)


def test_providers(db, monkeypatch):
    author = login(db, "author", "Analyst")
    builder = login(db, "builder", "Admin")
    publisher = login(db, "publisher", "Admin")
    monkeypatch.setenv("AQIL_EXERCISE_RELEASE", "publisher")
    for provider, fmt in recipes.VM_FORMATS.items():
        base, start = approved(author, builder, kind="vm", provider=provider)
        prepared = advance(builder, base, start, "prepare")
        plan = author.get(base + "/candidate").json()
        assert (
            plan["recipe"]["format"] == fmt and plan["recipe"]["platform"] == provider
        )
        ready = advance(builder, base, prepared, "validate")
        rejected = advance(publisher, base, ready, "release", "reject")
        assert rejected["state"] == "rejected" and not rejected["actions"]
        advance(publisher, base, rejected, "release", "approve", 403)


@pytest.mark.parametrize("product", recipes.PRODUCT_CHECKS)
def test_missing_observations(product):
    spec = recipes.recipe(OPTIONS | {"test_case": "reference", "product": product})
    target = {k: spec[k] for k in ("product", "edition", "version")}
    assert recipes.hardening(spec, target, {})["unverified"]
    assert not recipes.hardening(spec, target | {"edition": "unknown"}, {})[
        "compatible"
    ]


def test_clean_runtime_and_corrupt_history(db, monkeypatch):
    from sqlalchemy import text

    author = login(db, "author", "Analyst")
    builder = login(db, "builder", "Admin")
    publisher = login(db, "publisher", "Admin")
    deployer = login(db, "deployer", "Admin")
    monkeypatch.setenv("AQIL_EXERCISE_RELEASE", "publisher")
    monkeypatch.setenv("AQIL_EXERCISE_DEPLOYMENT", "deployer")
    base, state = approved(author, builder)
    state = advance(builder, base, state, "prepare")
    state = advance(builder, base, state, "validate")
    state = advance(publisher, base, state, "release", "approve")
    state = advance(deployer, base, state, "deployment", "approve")
    state = advance(deployer, base, state, "runtime")
    assert state["state"] == "rehearsal complete" and not state["actions"]
    assert state["runtime"]["failed"] == []
    from backend.assurance import project

    item = author.get(base + "/export").json()["payload"]["exercise"]
    a = item["report"]["assurance"]
    assert a["pilot"]["local_checks_complete"] and not a["pilot"]["production"]
    later = project(item, a["monitoring"]["next_review"])
    assert later["monitoring"]["due"] and not later["integration"]["runtime"]
    assert later["oversight"]["exception"]["state"] == "expired"
    if db.dialect.name == "sqlite":
        # The disposable SQLite fixture allows tampering to exercise signature verification.
        with db.begin() as conn:
            conn.execute(
                text("UPDATE factory_events SET signature=:bad WHERE sequence=1"),
                {"bad": "0" * 128},
            )
        assert author.get(base + "/export").status_code == 503
        assert author.get(base + "/candidate").status_code == 503


def test_runtime_advisory(db, monkeypatch):
    author = login(db, "author", "Analyst")
    builder = login(db, "builder", "Admin")
    publisher = login(db, "publisher", "Admin")
    deployer = login(db, "deployer", "Admin")
    monkeypatch.setenv("AQIL_EXERCISE_RELEASE", "publisher")
    monkeypatch.setenv("AQIL_EXERCISE_DEPLOYMENT", "deployer")
    base, state = approved(author, builder, test_case="runtime advisory")
    state = advance(builder, base, state, "prepare")
    state = advance(builder, base, state, "validate")
    state = advance(publisher, base, state, "release", "approve")
    state = advance(deployer, base, state, "deployment", "approve")
    state = advance(deployer, base, state, "runtime")
    assert state["state"] == "rollback required"
    a = author.get(base + "/export").json()["payload"]["exercise"]["report"][
        "assurance"
    ]
    assert a["monitoring"]["matches"] == [
        {
            "advisory": "DEMO-RUNTIME",
            "image": state["candidate"]["candidate"],
            "instances": ["demo-runtime"],
        }
    ]
    assert not a["integration"]["runtime"] and a["oversight"]["risks"]


@pytest.mark.parametrize("kind,excluded", [("vm", "container"), ("container", "guest")])
def test_assurance_scope(db, kind, excluded):
    from backend.assessment import fingerprint

    user = login(db, "author", "Analyst")
    item = user.post(
        URL, json=OPTIONS | {"kind": kind, "scenario": "missing evidence"}
    ).json()
    a = item["report"]["assurance"]
    assert not a["integration"]["baseline"]
    assert [c["id"] for c in a["controls"] if not c["applicable"]] == [excluded]
    assert a["frameworks"]["fixture-security-v1"]["applicable"] == 5
    assert a["frameworks"]["fixture-oversight-v1"]["percent"] < 100
    assert a["monitoring"]["drift"] == "unknown"
    assert a["oversight"]["exception"]["enforced"] is False
    assert {
        "section": "inventory",
        "sha256": fingerprint(item["report"]["evidence"]["sbom"]),
    } in a["manifest"]


def test_signed_inconsistent_coverage(db):
    from backend.assessment import canonical

    author = login(db, "author", "Analyst")
    item = author.post(URL, json=OPTIONS).json()
    bundle = author.get(URL + "/" + item["request"]["id"] + "/export").json()
    coverage = bundle["payload"]["exercise"]["report"]["assurance"]["frameworks"]
    coverage["fixture-security-v1"]["percent"] = 100
    signer = Ed25519PrivateKey.from_private_bytes(key("offline-exercise-export-v1"))
    bundle["signature"] = signer.sign(canonical(bundle["payload"])).hex()
    with pytest.raises(ValueError, match="Invalid assurance projection"):
        verify(canonical(bundle), signer.public_key().public_bytes_raw().hex())
