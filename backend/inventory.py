"""Session-scoped image inventory. No remote reads or inventory mutations."""

import json
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from backend import identity
from backend.security import audit, digest

router = APIRouter(prefix="/api/v1/inventory", tags=["Image inventory"])
Offset = Annotated[int, Query(ge=0, le=2147483647)]
Section = Literal[
    "versions",
    "lineage",
    "observations",
    "scans",
    "findings",
    "sboms",
    "software",
    "evidence",
    "approvals",
    "builds",
    "releases",
    "deployments",
]


def read(request, store, offset, artifact_id=None, section="list"):
    target = str(artifact_id) if artifact_id else ""
    try:
        with store.begin() as db:
            user = identity.current(db, request)
            if user.kind == "emergency" or user.role not in (
                "Admin",
                "Analyst",
                "Auditor",
            ):
                raise HTTPException(403)
            if db.dialect.name != "postgresql":
                raise HTTPException(503, "PostgreSQL inventory required")
            data = None
            if not target or target in json.loads(user.assets):
                data = db.scalar(
                    text(
                        "SELECT public.inventory_read(:session, CAST(:id AS uuid), :section, :offset)"
                    ),
                    {
                        "session": digest(request.cookies[identity.COOKIE]),
                        "id": artifact_id,
                        "section": section,
                        "offset": offset,
                    },
                )
            audit(
                db,
                user.username,
                "inventory." + (section if data is not None else "denied"),
                target,
            )
    except SQLAlchemyError:
        raise HTTPException(503, "Inventory unavailable") from None
    if data is None:
        raise HTTPException(404, "Artifact unavailable")
    rows = data.pop("items")
    result = {
        "items": rows[:50],
        "next_offset": offset + 50 if len(rows) > 50 else None,
    }
    if artifact_id:
        result.update(artifact=data, section=section)
    return result


@router.get("")
def images(request: Request, store: identity.Store, offset: Offset = 0):
    """List assigned artifacts, ordered by family and version creation time."""
    return read(request, store, offset)


@router.get("/{artifact_id}")
def detail(
    artifact_id: UUID,
    request: Request,
    store: identity.Store,
    section: Section = "versions",
    offset: Offset = 0,
):
    """Read one artifact and one page of scoped history."""
    return read(request, store, offset, artifact_id, section)
