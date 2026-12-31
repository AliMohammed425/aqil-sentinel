import hashlib
import json

import pytest
from sqlalchemy import text
from test_identity import account, client

pytest_plugins = ["test_identity"]
URL = "https://localhost/api/v1/scanner-trials"
BODY = {
    "tools": ["Trivy", "Grype", "Syft", "OSV-Scanner"],
    "checkpoint": "baseline",
    "scenario": "complete",
}


def login(db, name="tester", role="Analyst"):
    user = client()
    credentials, _ = account(db, name, role)
    assert user.post("login", json=credentials).status_code == 200
    return user


def test_trials(db):
    assert client().get(URL).status_code == 401
    user = login(db)
    for invalid in (
        {"tools": []},
        {"tools": ["unknown"]},
        {"tools": ["Syft", "Syft"]},
        {"target": "example.invalid"},
        {"scenario": "live"},
    ):
        assert user.post(URL, json=BODY | invalid).status_code == 422
    run = user.post(URL, json=BODY)
    assert run.status_code == 201
    trial = run.json()
    assert trial["status"] == "fixture complete" and trial["synthetic"]
    assert trial["parent"] is None
    for result in trial["results"]:
        assert hashlib.sha256(result["raw"].encode()).hexdigest() == result["sha256"]
        assert json.loads(result["raw"])["synthetic"]
    url = URL + "/" + trial["id"] + "/repeat"
    retry = user.post(url).json()
    assert retry["parent"] == trial["id"] != retry["id"]
    assert retry["image"] == trial["image"] and retry["selection"] == BODY
    assert user.get(URL).json()["items"] == [retry, trial]
    assert user.get(URL + "?offset=1").json()["items"] == [trial]
    other = login(db, "other", "Admin")
    assert other.get(URL).json()["items"] == []
    assert other.post(url).status_code == 404
    auditor = login(db, "viewer9", "Auditor")
    assert auditor.post(URL, json=BODY).status_code == 403
    assert auditor.post(url).status_code == 403
    with db.begin() as conn:
        assert conn.scalar(text("SELECT count(*) FROM scanner_trials")) == 2
        if conn.dialect.name == "sqlite":
            conn.execute(text("UPDATE scanner_trials SET report='{}'"))
    if db.dialect.name == "sqlite":
        assert user.get(URL).status_code == 503


@pytest.mark.parametrize(
    "scenario,tools,gaps",
    [
        ("stale", BODY["tools"], 3),
        ("interrupted", BODY["tools"], 4),
        ("missing-manifest", BODY["tools"], 1),
        ("partial", BODY["tools"], 4),
        ("complete", ["Clair"], 1),
    ],
)
def test_gaps(db, scenario, tools, gaps):
    user = login(db)
    trial = user.post(URL, json=BODY | {"scenario": scenario, "tools": tools}).json()
    assert trial["status"] == "coverage gap"
    assert sum(bool(r["error"]) for r in trial["results"]) == gaps
    for r in trial["results"]:
        if r["error"]:
            assert json.loads(r["raw"])["records"] is None
