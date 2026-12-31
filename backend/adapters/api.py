"""Admin-only synthetic checks. No real connection, credential or worker input."""

from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import text

from backend import identity as iam
from backend.access import PERMISSIONS, Role
from backend.security import audit

from .contracts import Denied, DiscoveryFailed, Operation
from .synthetic import SPEC, Scenario, check

router = APIRouter(prefix="/api/v1/adapters", tags=["Synthetic adapter checks"])


class CheckRequest(iam.Body):
    job_id: UUID
    scenario: Scenario


def principal(db, request):
    user = iam.current(db, request)
    if (
        user.kind == "emergency"
        or user.tenant != "local"
        or "connections.manage" not in PERMISSIONS[Role(user.role)]
    ):
        raise HTTPException(403)
    return {"tenant": user.tenant, "actor": user.username}


def public(row):
    return {
        key: row[key]
        for key in (
            "job_id",
            "adapter",
            "scenario",
            "status",
            "error_code",
            "item_count",
            "started_at",
            "finished_at",
        )
    } | {"synthetic": True, "inventory_refreshed": False}


def lookup(db, params):
    return (
        db.execute(
            text(
                """SELECT * FROM adapter_checks WHERE tenant=:tenant AND actor=:actor AND job_id=:job_id"""
            ),
            params,
        )
        .mappings()
        .first()
    )


@router.get("")
def overview(request: Request, store: iam.Store):
    with store.begin() as db:
        who = principal(db, request)
        jobs = db.execute(
            text("""SELECT * FROM adapter_checks WHERE tenant=:tenant AND actor=:actor
            ORDER BY finished_at DESC,job_id DESC LIMIT 20"""),
            who,
        ).mappings()
        return {
            "adapter": SPEC.provider,
            "revision": SPEC.revision,
            "synthetic": True,
            "kinds": sorted(SPEC.kinds),
            "live_connections": False,
            "capabilities": {op.value: op in SPEC.operations for op in Operation},
            "jobs": [public(row) for row in jobs],
        }


@router.get("/checks/{job_id}")
def get_check(job_id: UUID, request: Request, store: iam.Store):
    with store.begin() as db:
        row = lookup(db, principal(db, request) | {"job_id": str(job_id)})
        if not row:
            raise HTTPException(404)
        return public(row)


@router.post("/checks")
def run_check(body: CheckRequest, request: Request, store: iam.Store):
    with store.begin() as db:
        params = principal(db, request) | {
            "job_id": str(body.job_id),
            "scenario": body.scenario,
        }
        # Serialize duplicate submissions before running the synthetic fixture.
        if db.dialect.name == "postgresql":
            db.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:job_id,5))"),
                params,
            )
        previous = lookup(db, params)
        if previous:
            if previous["scenario"] != body.scenario:
                raise HTTPException(409, "Job ID already used for another scenario")
            return public(previous)
        if not iam.rate(db, "adapter-check:" + params["actor"], 30, 60):
            raise HTTPException(429)
        started = iam.now()
        try:
            count = check(body.job_id, body.scenario)
            status, error = "succeeded", None
        except (DiscoveryFailed, Denied) as exc:
            count = None
            status, error = (
                "failed",
                "denied" if isinstance(exc, Denied) else "discovery_failed",
            )
        result = db.execute(
            text("""INSERT INTO adapter_checks
            (tenant,actor,job_id,adapter,scenario,status,error_code,item_count,started_at,finished_at)
            VALUES (:tenant,:actor,:job_id,'synthetic',:scenario,:status,:error,:count,:start,:end)
            ON CONFLICT (tenant,actor,job_id) DO NOTHING"""),
            params
            | {
                "status": status,
                "error": error,
                "count": count,
                "start": started,
                "end": max(started, iam.now()),
            },
        )
        if result.rowcount:
            audit(db, params["actor"], "adapter.synthetic." + status, params["job_id"])
        saved = lookup(db, params)
        if saved["scenario"] != body.scenario:
            raise HTTPException(409)
        return public(saved)
