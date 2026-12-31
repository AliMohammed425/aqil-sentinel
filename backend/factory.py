"""Offline exercise transitions. No credentials, guest access or remote actions."""

import json
import os
import time
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException
from pydantic import Field
from sqlalchemy import text

from . import identity, recipes
from .assessment import canonical, fingerprint
from .security import audit, key


class Transition(identity.Body):
    stage: Literal[
        "prepare", "validate", "release", "deployment", "runtime", "rollback", "revoke"
    ]
    binding: str = Field(pattern="^[0-9a-f]{64}$")
    decision: Literal["record", "approve", "reject"]


def signer():
    return Ed25519PrivateKey.from_private_bytes(key("offline-factory-history-v1"))


def head(item):
    return fingerprint({"request": item["request"], "review": item["review"]})


def events(db, item):
    request = item["request"]
    rows = db.execute(
        text("""SELECT sequence,stage,record,signature FROM factory_events
        WHERE tenant=:tenant AND exercise=:id ORDER BY sequence"""),
        {"tenant": request["tenant"], "id": request["id"]},
    )
    history = []
    previous = head(item)
    public = signer().public_key()
    for row in rows:
        try:
            record = json.loads(row.record)
            public.verify(bytes.fromhex(row.signature), canonical(record))
            if (
                record["previous"] != previous
                or record["stage"] != row.stage
                or record["exercise"] != request["id"]
                or record["tenant"] != request["tenant"]
                or record["sequence"] != len(history) + 1
                or row.sequence != record["sequence"]
            ):
                raise ValueError
        except (InvalidSignature, ValueError, TypeError, KeyError):
            raise HTTPException(503, "Factory history could not be verified") from None
        history.append({"record": record, "signature": row.signature})
        previous = fingerprint(history[-1])
    return history, previous


def active_admin(db, name, now):
    return bool(
        db.scalar(
            text("""SELECT 1 FROM local_accounts WHERE username=:name AND tenant='local'
        AND state='enrolled' AND role='Admin' AND kind IN ('local','sso') AND (expires IS NULL OR expires>:now)"""),
            {"name": name, "now": now},
        )
    )


def assigned(stage):
    return os.getenv("AQIL_EXERCISE_" + stage.upper(), "").strip()


def progress(db, item, user):
    history, previous = events(db, item)
    by_stage = {h["record"]["stage"]: h["record"] for h in history}
    request = item["request"]
    review = item["review"]
    report = item["report"]
    now = int(time.time())
    candidate = by_stage.get("prepare", {}).get("result")
    validation = by_stage.get("validate", {}).get("result")
    runtime = by_stage.get("runtime", {}).get("result")
    builder = review["actor"] if review else None
    forbidden = {request["actor"], builder}
    release = by_stage.get("release")
    deployment = by_stage.get("deployment")
    if "revoke" in by_stage:
        state = "revoked"
    elif "rollback" in by_stage:
        state = "rollback recorded"
    elif runtime:
        state = "rollback required" if runtime["failed"] else "rehearsal complete"
    elif any(r["decision"] == "reject" for r in by_stage.values()):
        state = "rejected"
    elif validation and validation["failed"]:
        state = "quarantined"
    elif item["state"] != "approve":
        state = item["state"]
    elif not report.get("plan", {}).get("recipe"):
        state = "legacy plan"
    elif (
        report["checkpoints"]["baseline"]
        or not report["candidate"]
        or builder == request["actor"]
        or review["payload"]["reviewer"] != builder
        or not active_admin(db, builder, now)
    ):
        state = "approval invalid"
    elif not candidate:
        state = "prepare"
    elif not validation:
        state = "validate"
    elif validation["candidate"] != candidate["candidate"] or any(
        validation["checks"].get(k) is not True
        for k in (
            "cis",
            "cve",
            "sbom",
            "secrets",
            "functional",
            "comparison",
            "integrity",
        )
    ):
        state = "quarantined"
    elif not release:
        state = "release"
    elif release["actor"] != assigned("release") or not active_admin(
        db, release["actor"], now
    ):
        state = "release grant withdrawn"
    elif not deployment:
        state = "deployment"
    elif deployment["actor"] != assigned("deployment") or not active_admin(
        db, deployment["actor"], now
    ):
        state = "deployment grant withdrawn"
    else:
        state = "runtime"
    if release:
        forbidden.add(release["actor"])
    actions = []
    if user.role == "Admin":
        if state in ("prepare", "validate") and user.username == builder:
            actions.append(state)
        if (
            state in ("release", "deployment")
            and user.username == assigned(state)
            and user.username not in forbidden
        ):
            actions.append(state)
        if (
            state in ("runtime", "rollback required")
            and user.username == assigned("deployment") == deployment["actor"]
        ):
            actions.append("runtime" if state == "runtime" else "rollback")
        if (
            state in ("prepare", "validate", "release", "deployment")
            and user.username == builder
        ):
            actions.append("revoke")
    return {
        "state": state,
        "actions": actions,
        "binding": previous,
        "events": history,
        "candidate": candidate,
        "validation": validation,
        "runtime": runtime,
        "synthetic": True,
        "published": False,
        "deployed": False,
    }


def result_for(stage, item, progress):
    candidate = progress["candidate"]
    if stage == "prepare":
        return recipes.prepare(item)
    if stage == "validate":
        return recipes.validate(candidate)
    if stage == "revoke":
        return {"revoked": True}
    provenance = candidate["provenance"]
    result = {
        "candidate": candidate["candidate"],
        "target": provenance["recipe"]["target"],
        "rollback_target": provenance["parent"],
        "validation": fingerprint(progress["validation"]),
    }
    if stage == "runtime":
        checks = dict.fromkeys(
            ("cis", "cve", "identity", "network", "inventory", "drift"), True
        )
        checks["drift"] = provenance["recipe"]["test_case"] != "runtime drift"
        checks["cve"] = provenance["recipe"]["test_case"] != "runtime advisory"
        result.update(
            checkpoint=3,
            checks=checks,
            failed=[name for name, passed in checks.items() if not passed],
        )
    return result


def advance(db, item, user, body):
    status = progress(db, item, user)
    if status["binding"] != body.binding:
        raise HTTPException(409, "History changed")
    if body.stage not in status["actions"]:
        raise HTTPException(403, "Transition unavailable")
    if (body.stage in ("release", "deployment")) != (
        body.decision in ("approve", "reject")
    ):
        raise HTTPException(422, "Invalid decision for stage")
    request = item["request"]
    result = result_for(body.stage, item, status)
    now = int(time.time())
    if body.stage != "rollback" and now >= request["payload"]["expires"]:
        raise HTTPException(409, "Exercise expired")
    record = {
        "tenant": user.tenant,
        "actor": user.username,
        "exercise": request["id"],
        "sequence": len(status["events"]) + 1,
        "stage": body.stage,
        "decision": body.decision,
        "created": now,
        "expires": request["payload"]["expires"],
        "previous": body.binding,
        "plan": request["payload"]["binding"],
        "result": result,
        "synthetic": True,
    }
    raw = canonical(record)
    db.execute(
        text("""INSERT INTO factory_events(tenant,exercise,sequence,stage,record,signature)
        VALUES(:tenant,:exercise,:sequence,:stage,:record,:signature)"""),
        record | {"record": raw.decode(), "signature": signer().sign(raw).hex()},
    )
    audit(
        db, user.username, "factory." + body.stage + "." + body.decision, request["id"]
    )
