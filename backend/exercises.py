"""Authenticated local exercises. No production plans, tools or operational grants."""

import hmac
import json
import time
from typing import Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from . import identity
from .access import PERMISSIONS, Role
from .assessment import canonical
from .lifecycle import assess, evaluate
from .security import audit, key

router = APIRouter(prefix="/api/v1/exercises", tags=["Offline lifecycle exercises"])


class Exercise(identity.Body):
    scenario: Literal[
        "reference",
        "missing evidence",
        "wrong version",
        "unknown",
        "conflict",
        "no fix",
    ]
    engine: Literal["CIS-CAT", "OpenSCAP"]
    product: Literal["MySQL", "Oracle", "SQL Server", "PostgreSQL", "Application"]
    kind: Literal["container", "vm"]
    provider: Literal["AWS", "Azure", "GCP", "OCI"]


class Decision(identity.Body):
    decision: Literal["approve", "reject"]
    binding: str = Field(pattern="^[0-9a-f]{64}$")


def principal(db, request, action):
    user = identity.current(db, request)
    if (
        user.kind == "emergency"
        or user.tenant != "local"
        or action not in PERMISSIONS[Role(user.role)]
    ):
        raise HTTPException(403)
    return user


def mac(record):
    return hmac.digest(key("exercise-record-v1"), canonical(record), "sha256").hex()


def append(db, user, exercise, stage, payload):
    record = {
        "tenant": user.tenant,
        "id": exercise,
        "stage": stage,
        "actor": user.username,
        "created": int(time.time()),
        "payload": payload,
    }
    db.execute(
        text("""INSERT INTO review_exercises(tenant,id,stage,actor,created,record,mac)
      VALUES (:tenant,:id,:stage,:actor,:created,:record,:mac)"""),
        record | {"record": canonical(record).decode(), "mac": mac(record)},
    )
    audit(db, user.username, "exercise." + stage, exercise)


def read(db, user, exercise, stage):
    row = db.execute(
        text(
            """SELECT * FROM review_exercises WHERE tenant=:tenant AND id=:id AND stage=:stage"""
        ),
        {"tenant": user.tenant, "id": exercise, "stage": stage},
    ).first()
    if not row:
        if stage == "request":
            raise HTTPException(404)
        return None
    item = json.loads(row.record)
    if not hmac.compare_digest(row.mac, mac(item)) or any(
        item[k] != getattr(row, k)
        for k in ("tenant", "id", "stage", "actor", "created")
    ):
        raise HTTPException(503, "Exercise integrity check failed")
    if stage == "request" and user.role == "Analyst" and item["actor"] != user.username:
        raise HTTPException(404)
    return item


def detail(db, user, exercise):
    entry = read(db, user, exercise, "request")
    review = read(db, user, exercise, "decision")
    grant = review["payload"] if review else None
    now = int(time.time())
    payload = entry["payload"]
    report = evaluate(payload["options"], entry["actor"], grant, now)
    if report["binding"] != payload["binding"] or payload["snapshot"] != assess(
        payload["options"]
    ):
        # Retain historical evidence for review even when policy has changed.
        report = payload["snapshot"] | {
            "synthetic": True,
            "candidate": None,
            "release": "blocked",
            "checkpoints": {"baseline": ["policy changed"]},
        }
        return {
            "request": entry,
            "review": review,
            "state": "superseded",
            "report": report,
        }
    state = grant["decision"] if grant else "pending"
    if state != "reject" and now >= payload["expires"]:
        state = "expired"
    return {"request": entry, "review": review, "state": state, "report": report}


@router.get("")
def history(
    request: Request, store: identity.Store, offset: int = Query(0, ge=0, le=2147483647)
):
    with store.begin() as db:
        user = principal(db, request, "report.view")
        ids = (
            db.execute(
                text("""SELECT id FROM review_exercises WHERE tenant=:tenant AND stage='request'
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
def create(body: Exercise, request: Request, store: identity.Store):
    with store.begin() as db:
        user = principal(db, request, "rebuild.request")
        exercise = str(uuid4())
        options = body.model_dump()
        snapshot = assess(options)
        append(
            db,
            user,
            exercise,
            "request",
            {
                "options": options,
                "binding": snapshot["binding"],
                "snapshot": snapshot,
                "expires": int(time.time()) + 3600,
            },
        )
        return detail(db, user, exercise)


@router.post("/{exercise}/decision")
def decide(exercise: UUID, body: Decision, request: Request, store: identity.Store):
    identifier = str(exercise)
    try:
        with store.begin() as db:
            user = principal(db, request, "rebuild.approve")
            item = detail(db, user, identifier)
            entry = item["request"]
            if entry["actor"] == user.username:
                raise HTTPException(403)
            if item["state"] != "pending" or body.binding != item["report"]["binding"]:
                raise HTTPException(409)
            if body.decision == "approve" and item["report"]["checkpoints"]["baseline"]:
                raise HTTPException(409, "Resolve baseline evidence gaps")
            if int(time.time()) >= entry["payload"]["expires"]:
                raise HTTPException(409, "Exercise expired")
            append(
                db,
                user,
                identifier,
                "decision",
                {
                    "decision": body.decision,
                    "reviewer": user.username,
                    "purpose": "rebuild",
                    "subject": body.binding,
                    "expires": entry["payload"]["expires"],
                },
            )
            return detail(db, user, identifier)
    except IntegrityError:
        raise HTTPException(409, "Already reviewed") from None


@router.get("/{exercise}/export")
def export(exercise: UUID, request: Request, store: identity.Store):
    with store.begin() as db:
        user = principal(db, request, "report.export")
        item = detail(db, user, str(exercise))
        audit(db, user.username, "exercise.export", str(exercise))
        signer = Ed25519PrivateKey.from_private_bytes(key("offline-exercise-export-v1"))
        payload = {
            "format": "aqil-offline-v1",
            "exercise": item,
            "exported_at": int(time.time()),
        }
        return JSONResponse(
            {
                "payload": payload,
                "public_key": signer.public_key().public_bytes_raw().hex(),
                "signature": signer.sign(canonical(payload)).hex(),
            },
            headers={
                "Content-Disposition": f'attachment; filename="exercise-{exercise}.json"',
                "Cache-Control": "no-store",
            },
        )
