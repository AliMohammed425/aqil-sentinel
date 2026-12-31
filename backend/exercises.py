"""Authenticated local exercises. No production plans, tools or operational grants."""

import hmac
import json
import time
from hashlib import sha256
from typing import Literal
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import Field
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from . import assurance, factory, identity, recipes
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
    test_case: Literal[
        "reference",
        "hardening failure",
        "version mismatch",
        "stale feed",
        "new finding",
        "secret finding",
        "functional failure",
        "runtime drift",
        "runtime advisory",
    ] = "reference"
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


def review_state(db, user, exercise):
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


def detail(db, user, exercise):
    item = review_state(db, user, exercise)
    status = factory.progress(db, item, user)
    item["factory"] = status
    # Keep exported projections consistent with the immutable rehearsal history.
    report = item["report"]
    if status["candidate"]:
        report["candidate"] = status["candidate"] | {"built": False}
    if status["validation"]:
        report["comparison"] = status["validation"]["comparison"]
        report["checkpoints"]["candidate"] = status["validation"]["failed"]
    if status["runtime"]:
        report["checkpoints"]["runtime"] = status["runtime"]["failed"]
    report["assurance"] = assurance.project(item, int(time.time()))
    projection = report["assurance"]
    watch = projection["monitoring"]
    report["monitoring"] = watch | {"review": watch["matches"]}
    report["governance"] = {
        "exception": projection["oversight"]["exception"]["state"],
        "model_oversight": "offline only",
        "open_risks": projection["oversight"]["risks"],
    }
    return item


@router.post("/{exercise}/factory")
def record_stage(
    exercise: UUID, body: factory.Transition, request: Request, store: identity.Store
):
    try:
        with store.begin() as db:
            user = principal(db, request, "rebuild.execute")
            item = review_state(db, user, str(exercise))
            factory.advance(db, item, user, body)
            return detail(db, user, str(exercise))
    except IntegrityError:
        raise HTTPException(409, "Exercise already advanced") from None


@router.get("/{exercise}/candidate", response_class=Response)
def candidate_file(exercise: UUID, request: Request, store: identity.Store):
    with store.begin() as db:
        user = principal(db, request, "report.export")
        status = detail(db, user, str(exercise))["factory"]
        candidate = status["candidate"]
        if not candidate:
            raise HTTPException(404)
        raw, identifier = recipes.artifact(candidate["provenance"])
        if (
            identifier != candidate["candidate"]
            or sha256(raw).hexdigest() != candidate["file_sha256"]
        ):
            raise HTTPException(503, "Candidate integrity check failed")
        container = candidate["provenance"]["recipe"]["kind"] == "container"
        suffix = "oci.tar" if container else "vm-plan.json"
        audit(db, user.username, "factory.download", str(exercise))
        return Response(
            raw,
            media_type="application/x-tar" if container else "application/json",
            headers={
                "Content-Disposition": f'attachment; filename="fixture-{exercise}.{suffix}"'
            },
        )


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
        item["factory"].pop("actions")
        item["factory"]["public_key"] = (
            factory.signer().public_key().public_bytes_raw().hex()
        )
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
