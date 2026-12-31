import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from test_identity import account, client

from backend.assessment import (
    advisory,
    canonical,
    exception_state,
    fingerprint,
    readiness,
    recommendation,
    route,
)
from backend.lifecycle import (
    CHECKS,
    PRODUCTS,
    PROVIDERS,
    assess,
    evaluate,
    factory,
    rollout,
)
from backend.security import key
from backend.verify_exercise import verify

pytest_plugins = ["test_identity"]
URL = "https://localhost/api/v1/exercises"
OPTIONS = {
    "kind": "container",
    "product": "PostgreSQL",
    "provider": "AWS",
    "engine": "OpenSCAP",
    "scenario": "reference",
}


def login(db, name, role):
    user = client()
    credentials, _ = account(db, name, role)
    assert user.post("login", json=credentials).status_code == 200
    return user


def test_review(db):
    assert client().get(URL).status_code == 401
    author = login(db, "writer", "Analyst")
    admin = login(db, "reviewer", "Admin")
    auditor = login(db, "observer", "Auditor")
    assert auditor.post(URL, json=OPTIONS).status_code == 403
    assert author.post(URL, json=OPTIONS | {"target": "external"}).status_code == 422
    item = author.post(URL, json=OPTIONS).json()
    base = URL + "/" + item["request"]["id"]
    decision = base + "/decision"
    approval = {"decision": "approve", "binding": item["report"]["binding"]}
    assert author.post(decision, json=approval).status_code == 403
    assert auditor.post(decision, json=approval).status_code == 403
    assert (
        admin.post(decision, json=approval | {"binding": "0" * 64}).status_code == 409
    )
    reviewed = admin.post(decision, json=approval)
    assert reviewed.status_code == 200
    assert reviewed.json()["report"]["candidate"]["built"] is False
    assert reviewed.json()["report"]["release"] == "blocked"
    assert admin.post(decision, json=approval).status_code == 409
    export = auditor.get(base + "/export").json()
    trusted = Ed25519PrivateKey.from_private_bytes(
        key("offline-exercise-export-v1")
    ).public_key()
    assert trusted.public_bytes_raw().hex() == export["public_key"]
    assert verify(canonical(export), trusted.public_bytes_raw().hex())
    with pytest.raises(ValueError):
        verify(canonical(export), "00" * 32)
    with pytest.raises(InvalidSignature):
        verify(canonical(export | {"payload": {}}), trusted.public_bytes_raw().hex())
    trusted.verify(bytes.fromhex(export["signature"]), canonical(export["payload"]))
    with pytest.raises(InvalidSignature):
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(export["public_key"])).verify(
            bytes.fromhex(export["signature"]), b"changed"
        )
    other = login(db, "different", "Analyst")
    assert other.get(base + "/export").status_code == 404
    assert other.get(URL).json()["items"] == []
    mine = admin.post(URL, json=OPTIONS).json()
    assert (
        admin.post(
            URL + "/" + mine["request"]["id"] + "/decision", json=approval
        ).status_code
        == 403
    )
    problem = author.post(URL, json=OPTIONS | {"scenario": "conflict"}).json()
    path = URL + "/" + problem["request"]["id"] + "/decision"
    approval["binding"] = problem["report"]["binding"]
    assert admin.post(path, json=approval).status_code == 409
    assert (
        admin.post(path, json=approval | {"decision": "reject"}).json()["state"]
        == "reject"
    )


def grant(purpose, subject, reviewer="independent"):
    return {
        "purpose": purpose,
        "reviewer": reviewer,
        "decision": "approve",
        "expires": 10,
        "subject": fingerprint(subject),
    }


@pytest.mark.parametrize("provider", PROVIDERS)
def test_vm(provider):
    plan = assess(OPTIONS | {"provider": provider, "kind": "vm"})["plan"]
    source = plan["source"]
    approval = grant("rebuild", plan)
    manifest = factory(source, plan, approval, "owner", 1)
    assert manifest["manifest"]["recipe"].startswith(provider)
    assert manifest["manifest"]["parent"] == source["digest"] != manifest["candidate"]
    assert factory(source, plan, approval, "owner", 10) is None
    assert (
        factory(
            source,
            plan | {"parameters": {**OPTIONS, "scenario": "unknown"}},
            approval,
            "owner",
            1,
        )
        is None
    )
    assert factory(source, plan, approval | {"decision": "reject"}, "owner", 1) is None


@pytest.mark.parametrize("product", PRODUCTS)
def test_profiles(product):
    for engine in ("CIS-CAT", "OpenSCAP"):
        options = OPTIONS | {"engine": engine, "product": product}
        for scenario, ratio in (
            ("reference", 100),
            ("wrong version", 0),
            ("missing evidence", 0),
        ):
            item = evaluate(options | {"scenario": scenario}, "owner", None, 5)
            assert item["readiness"]["percent"] == ratio
            assert item["candidate"] is None
            assert item["release"] == "blocked"
            assert item["pilot"]["production"] is False


def test_advisory():
    for scenario, status in (
        ("conflict", "conflict"),
        ("unknown", "unknown"),
        ("no fix", "affected"),
    ):
        item = evaluate(OPTIONS | {"scenario": scenario}, "owner", None, 1)
        assert item["advisory"]["status"] == status
        assert item["advisory"]["vendor_fix"] is None
        assert item["monitoring"]["review"][0]["instances"] == ["demo-instance"]
    assert (
        advisory(
            "x",
            [
                {
                    "package": "x",
                    "status": "affected",
                    "fix": "example",
                    "vendor_confirmed": True,
                }
            ],
        )["vendor_fix"]
        == "example"
    )


def test_model():
    models = {
        "external": {"kind": "cloud", "secret_ref": "vault://demo", "evaluated": True}
    }
    assert route(models, "external", egress=True) is None
    assert route(models, "external", False, False) is None
    assert route(models, "missing", False, True) is None
    assert route(models, "external", False, True) == "external"
    proposal = {"action": "review coverage", "citations": ["missing"]}
    for value in (
        proposal,
        proposal | {"action": "execute"},
        proposal | {"command": "invalid"},
    ):
        with pytest.raises(ValueError):
            recommendation(value, {})


def test_rollout_and_expiry():
    candidate = {"signature_verified": True, "id": "fixture"}
    checks = dict.fromkeys(CHECKS["candidate"], True)
    release = grant("release", candidate)
    deploy = grant("deployment", candidate, "deployer")
    assert (
        rollout(candidate, checks, release, deploy, "owner", 1)
        == "eligible for independent review"
    )
    for check in checks:
        assert (
            rollout(candidate, checks | {check: False}, release, deploy, "owner", 1)
            == "blocked"
        )
    assert (
        rollout(
            candidate, checks, release, deploy | {"reviewer": "independent"}, "owner", 1
        )
        == "blocked"
    )
    assert (
        rollout(candidate | {"id": "different"}, checks, release, deploy, "owner", 1)
        == "blocked"
    )
    exception = {"reason": "test", "owner": "owner", "approved": True, "expires": 5}
    assert exception_state(exception, 4) == "active"
    assert exception_state(exception, 5) == "expired"
    assert readiness([], {})["percent"] is None


def test_monitoring_and_comparison():
    from backend.assessment import compare, monitoring, triage

    before = {
        "digest": "one",
        "profile": "demo",
        "ids": ["a", "b"],
        "complete": True,
        "fresh": True,
    }
    after = before | {"digest": "two", "parent": "one", "ids": ["b", "c"]}
    assert compare(before, after) == {
        "state": "compared",
        "added": ["c"],
        "persisting": ["b"],
        "absent_on_rescan": ["a"],
    }
    for change in ({"fresh": False}, {"ids": None}, {"complete": False}):
        assert compare(before, after | change) == {"state": "incomplete"}
    assert compare(before, after | {"parent": "other"}) == {"state": "incompatible"}
    assert monitoring({"image": "x"}, {"image": "y"}, 10, 60, 70) == {
        "due": True,
        "drift": "detected",
        "changed": ["image"],
    }
    assert monitoring({"image": "x"}, None, 10, 60, 11)["drift"] == "unknown"
    assert (
        triage({"status": "affected", "review_required": True, "kev": True})
        == "urgent vendor review"
    )


def test_expired_review(db, monkeypatch):
    from types import SimpleNamespace

    from backend import exercises

    requester = login(db, "maker", "Analyst")
    reviewer = login(db, "adminreview", "Admin")
    item = requester.post(URL, json=OPTIONS).json()
    monkeypatch.setattr(
        exercises,
        "time",
        SimpleNamespace(time=lambda: item["request"]["payload"]["expires"]),
    )
    path = URL + "/" + item["request"]["id"] + "/decision"
    assert (
        reviewer.post(
            path, json={"decision": "approve", "binding": item["report"]["binding"]}
        ).status_code
        == 409
    )
    assert requester.get(URL).json()["items"][0]["state"] == "expired"
