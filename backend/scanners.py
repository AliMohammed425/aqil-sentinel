"""Offline coverage exercises only. No target, executable or network input."""

import json
import time
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import Field, field_validator
from sqlalchemy import text

from backend import identity
from backend.access import PERMISSIONS, Role
from backend.security import audit

router = APIRouter(prefix="/api/v1/scanner-trials", tags=["Synthetic scanner trials"])
Tool = Literal["Trivy", "Grype", "OSV-Scanner", "Syft", "Clair"]
PROFILES = {
    "Trivy": "image packages",
    "Grype": "SBOM packages",
    "OSV-Scanner": "dependency manifest",
    "Syft": "component inventory",
    "Clair": "optional image index",
}
IMAGE = "sha256:" + sha256(b"aqil-synthetic-image-v1").hexdigest()


class Selection(identity.Body):
    tools: list[Tool] = Field(min_length=1, max_length=5)
    checkpoint: Literal["baseline", "candidate", "post-deployment"]
    scenario: Literal["complete", "interrupted", "stale", "missing-manifest", "partial"]

    @field_validator("tools")
    @classmethod
    def distinct(cls, tools):
        if len(set(tools)) != len(tools):
            raise ValueError("Duplicate selection")
        return tools


def simulate(tool, scenario):
    feed = None if tool in ("Syft", "Clair") else "fixture-feed-v1"
    error = None
    if tool == "Clair":
        error = "optional adapter unavailable"
    elif scenario == "interrupted":
        error = "fixture interrupted"
    elif scenario == "stale" and feed:
        error = "stale fixture feed"
    elif scenario == "missing-manifest" and tool == "OSV-Scanner":
        error = "dependency manifest absent"
    elif scenario == "partial":
        error = "partial fixture coverage"
    raw = json.dumps(
        {
            "synthetic": True,
            "tool": tool,
            "coverage": PROFILES[tool],
            "records": None if error else ["example-component@1.0"],
            "error": error,
        },
        sort_keys=True,
    )
    return {
        "tool": tool,
        "version": "fixture-v1",
        "feed": feed,
        "freshness": "not applicable"
        if not feed
        else "stale"
        if scenario == "stale"
        else "simulated current",
        "coverage": PROFILES[tool],
        "error": error,
        "raw": raw,
        "sha256": sha256(raw.encode()).hexdigest(),
    }


def scope(db, request, permission):
    user = identity.current(db, request)
    if (
        user.kind == "emergency"
        or user.tenant != "local"
        or permission not in PERMISSIONS[Role(user.role)]
    ):
        raise HTTPException(403)
    return {"actor": user.username, "tenant": user.tenant}


def unpack(row):
    if not row:
        raise HTTPException(404, "Trial unavailable")
    if sha256(row.report.encode()).hexdigest() != row.sha256:
        raise HTTPException(503, "Trial integrity check failed")
    return json.loads(row.report)


def lookup(db, owner, trial):
    return unpack(
        db.execute(
            text(
                "SELECT report,sha256 FROM scanner_trials WHERE tenant=:tenant AND actor=:actor AND id=:id"
            ),
            owner | {"id": str(trial)},
        ).first()
    )


def record(db, owner, selection, parent=None):
    started = time.time_ns()
    results = [simulate(tool, selection.scenario) for tool in selection.tools]
    trial = {
        "id": str(uuid4()),
        "parent": parent,
        "operator": owner["actor"],
        "synthetic": True,
        "image": IMAGE,
        "started": started // 1000000,
        "selection": selection.model_dump(),
        "results": results,
        "finished": time.time_ns() // 1000000,
        "status": "coverage gap"
        if any(r["error"] for r in results)
        else "fixture complete",
    }
    report = json.dumps(trial, sort_keys=True)
    db.execute(
        text("""INSERT INTO scanner_trials(tenant,actor,id,parent,started,report,sha256)
    VALUES (:tenant,:actor,:id,:parent,:started,:report,:sha256)"""),
        owner
        | {
            "id": trial["id"],
            "parent": parent,
            "started": started,
            "report": report,
            "sha256": sha256(report.encode()).hexdigest(),
        },
    )
    audit(db, owner["actor"], "trial.repeat" if parent else "trial.create", trial["id"])
    return trial


@router.get("")
def history(
    request: Request, store: identity.Store, offset: int = Query(0, ge=0, le=2147483647)
):
    with store.begin() as db:
        owner = scope(db, request, "report.view")
        rows = db.execute(
            text("""SELECT report,sha256 FROM scanner_trials WHERE tenant=:tenant AND actor=:actor
          ORDER BY started DESC,id DESC LIMIT 21 OFFSET :offset"""),
            owner | {"offset": offset},
        ).all()
        return {
            "profiles": PROFILES,
            "items": [unpack(row) for row in rows[:20]],
            "more": len(rows) > 20,
        }


@router.post("", status_code=201)
def run(selection: Selection, request: Request, store: identity.Store):
    with store.begin() as db:
        return record(db, scope(db, request, "scan.run"), selection)


@router.post("/{trial}/repeat", status_code=201)
def repeat(trial: UUID, request: Request, store: identity.Store):
    with store.begin() as db:
        owner = scope(db, request, "scan.repeat")
        previous = lookup(db, owner, trial)
        if previous["image"] != IMAGE:
            raise HTTPException(409, "Fixture changed")
        return record(
            db, owner, Selection.model_validate(previous["selection"]), str(trial)
        )
