"""Signed local comparisons only. No skill execution, tools or operational approvals."""

import json
import time
from typing import Literal
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from . import exercises, identity, skill_examples, skills
from .assessment import canonical, fingerprint
from .security import audit, key

router = APIRouter(prefix="/api/v1/review/trials", tags=["Synthetic skill reviews"])


class Trial(identity.Body):
    skill: skills.Reference
    conditions: list[Literal["matching", "missing", "conflicting"]] = Field(
        min_length=2, max_length=3
    )


class Check(identity.Body):
    binding: str = Field(pattern="^[a-f0-9]{64}$")
    verdict: Literal["reproduced", "needs_revision"]


def signer():
    return Ed25519PrivateKey.from_private_bytes(key("synthetic-skill-review-v1"))


def compare(body):
    entries = skills.catalog()
    skill_examples.examples(entries)
    ref = body.skill.model_dump()
    entry = next(
        (
            s
            for s in entries
            if skills.reference(s) == ref
            and s["review_state"] == "pending"
            and not s["tools"]
        ),
        None,
    )
    if not entry:
        raise HTTPException(409, "Unknown synthetic method revision")
    required = entry["required_evidence"]
    if len(body.conditions) != len(required):
        raise HTTPException(422, "Supply one condition per requirement")
    observations = {}
    for requirement, case, condition in zip(
        required, skill_examples.CASES[entry["id"]], body.conditions, strict=True
    ):
        if condition != "missing":
            observations[requirement] = case[1 if condition == "matching" else 2]
    checks = skill_examples.compare(entry, observations)
    recommendations = []
    for item in checks:
        if item["state"] != "matched":
            recommendations.append(
                {
                    "action": "collect evidence"
                    if item["state"] == "missing"
                    else "review discrepancy",
                    "requirement": item["requirement"],
                    "citation": fingerprint(item),
                }
            )
    return {
        "input": body.model_dump(),
        "fixture": skill_examples.PIN,
        "checks": checks,
        "recommendations": recommendations,
        "synthetic": True,
        "operations_enabled": False,
    }


def append(db, user, identifier, stage, payload):
    record = {
        "actor": user.username,
        "tenant": user.tenant,
        "id": identifier,
        "stage": stage,
        "created": int(time.time()),
        "payload": payload,
    }
    signature = signer().sign(canonical(record)).hex()
    db.execute(
        text("""INSERT INTO skill_reviews (tenant,id,stage,actor,created,record,signature)
    VALUES (:tenant,:id,:stage,:actor,:created,:record,:signature)"""),
        {**record, "record": canonical(record).decode(), "signature": signature},
    )
    audit(db, user.username, "skill." + stage, identifier)
    return {"record": record, "signature": signature}


def verify(row, public):
    try:
        doc = json.loads(row.record)
        public.verify(bytes.fromhex(row.signature), canonical(doc))
        if any(
            doc[k] != row._mapping[k]
            for k in ("tenant", "id", "actor", "stage", "created")
        ):
            raise ValueError
        return {"record": doc, "signature": row.signature}
    except (InvalidSignature, KeyError, ValueError, TypeError, RecursionError):
        raise HTTPException(503, "Invalid review history") from None


def detail(db, user, identifier):
    public = signer().public_key()
    rows = db.execute(
        text("SELECT * FROM skill_reviews WHERE tenant=:tenant AND id=:id"),
        {"tenant": user.tenant, "id": identifier},
    )
    events = {r.stage: verify(r, public) for r in rows}
    trial = events.get("trial")
    if not trial or (
        user.role == "Analyst" and user.username != trial["record"]["actor"]
    ):
        raise HTTPException(404)
    check = events.get("check")
    binding = fingerprint(trial)
    if check and (
        check["record"]["payload"]["binding"] != binding
        or check["record"]["actor"] == trial["record"]["actor"]
    ):
        raise HTTPException(503, "Invalid review binding")
    return {
        "trial": trial,
        "binding": binding,
        "check": check,
        "can_check": user.role == "Admin"
        and not check
        and user.username != trial["record"]["actor"],
    }


@router.get("")
def history(
    request: Request, store: identity.Store, offset: int = Query(0, ge=0, le=2147483647)
):
    with store.begin() as db:
        user = exercises.principal(db, request, "report.view")
        ids = (
            db.execute(
                text("""SELECT id FROM skill_reviews WHERE tenant=:tenant AND stage='trial'
        AND (actor=:actor OR :shared=1) ORDER BY created DESC,id DESC LIMIT 11 OFFSET :offset"""),
                {
                    "tenant": user.tenant,
                    "actor": user.username,
                    "shared": int(user.role in ("Admin", "Auditor")),
                    "offset": offset,
                },
            )
            .scalars()
            .all()
        )
        return {"items": [detail(db, user, i) for i in ids[:10]], "more": len(ids) > 10}


@router.post("", status_code=201)
def submit(body: Trial, request: Request, store: identity.Store):
    with store.begin() as db:
        user = exercises.principal(db, request, "ai.analyze")
        if not identity.rate(db, "skill-trial:" + user.username, 30, 60):
            raise HTTPException(429)
        identifier = str(uuid4())
        append(db, user, identifier, "trial", compare(body))
        return detail(db, user, identifier)


@router.post("/{identifier}/check")
def check(identifier: UUID, body: Check, request: Request, store: identity.Store):
    try:
        with store.begin() as db:
            user = exercises.principal(db, request, "ai.analyze")
            if user.role != "Admin":
                raise HTTPException(403)
            item = detail(db, user, str(identifier))
            if not item["can_check"]:
                raise HTTPException(403)
            if body.binding != item["binding"]:
                raise HTTPException(409, "Stale review")
            payload = item["trial"]["record"]["payload"]
            if (
                body.verdict == "reproduced"
                and compare(Trial.model_validate(payload["input"])) != payload
            ):
                raise HTTPException(409, "Comparison changed")
            append(db, user, str(identifier), "check", body.model_dump())
            return detail(db, user, str(identifier))
    except IntegrityError:
        raise HTTPException(409, "Already reviewed") from None


@router.get("/{identifier}/export")
def export(identifier: UUID, request: Request, store: identity.Store):
    with store.begin() as db:
        user = exercises.principal(db, request, "report.export")
        item = detail(db, user, str(identifier))
        item.pop("can_check")
        audit(db, user.username, "skill.export", str(identifier))
        payload = {
            "format": "synthetic-skill-review-v1",
            "exported_at": int(time.time()),
            **item,
        }
        return JSONResponse(
            {"payload": payload, "signature": signer().sign(canonical(payload)).hex()},
            headers={
                "Cache-Control": "no-store",
                "Content-Disposition": f'attachment; filename="synthetic-review-{identifier}.json"',
            },
        )
