"""Phase 4 registry, status-only outbound calls and scoped inbound reads."""

import asyncio
import json
import os
import secrets
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response
from pydantic import Field, StrictBool
from sqlalchemy import text

from backend import identity as iam
from backend import mcp_transport as transport
from backend.access import Role
from backend.security import audit, digest

router = APIRouter(prefix="/api/v1/mcp")
Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,47}$")]
Tool = Literal["inventory.get", "cat.list", "cve.list", "evidence.list"]


class Registration(iam.Body):
    name: Name
    profile: Name
    roles: list[Role] = Field(min_length=1, max_length=3)
    timeout_s: int = Field(default=5, ge=1, le=15, strict=True)
    rpm: int = Field(default=10, ge=1, le=60, strict=True)


class NoArguments(iam.Body):
    pass


class Toggle(iam.Body):
    enabled: StrictBool


class Grant(iam.Body):
    artifact: UUID
    tool: Tool


def actor(db, request, admin=False):
    row = iam.current(db, request)
    if row.kind == "emergency" or (admin and row.role != "Admin"):
        raise HTTPException(403)
    return row


def targets():
    try:
        return transport.profiles()
    except (TypeError, ValueError, RecursionError):
        raise HTTPException(503, "Invalid MCP policy") from None


def profile(name, target):
    return {
        "profile": name,
        "transport": "https" if target else "stdio",
        "scope": target.scope if target else "local",
        "endpoint": ("https://" + target.host + target.path)
        if target
        else "Bundled diagnostic",
        "credential_ref": target.credential_ref if target else None,
        "tools": ["status"],
        "data_class": "public-status",
    }


@router.get("/servers")
def servers(request: Request, store: iam.Store):
    with store.begin() as db:
        user = actor(db, request, True)
        catalog = targets()
        rows = []
        for r in db.execute(
            text("SELECT * FROM mcp_servers WHERE tenant=:t ORDER BY name"),
            {"t": user.tenant},
        ):
            rows.append(
                {
                    "name": r.name,
                    "profile": r.profile,
                    "enabled": r.enabled,
                    "roles": json.loads(r.roles),
                    "timeout_s": r.timeout_s,
                    "rpm": r.rpm,
                    "approved": r.profile in catalog
                    and transport.pin(catalog[r.profile]) == r.pin,
                }
            )
        audit(db, user.username, "mcp.registry.read")
        return {
            "profiles": [profile(k, v) for k, v in catalog.items()],
            "servers": rows,
        }


@router.post("/servers", status_code=201)
def register(body: Registration, request: Request, store: iam.Store):
    with store.begin() as db:
        user = actor(db, request, True)
        catalog = targets()
        if body.profile not in catalog:
            audit(db, user.username, "mcp.profile.denied", body.name)
        else:
            result = db.execute(
                text("""INSERT INTO mcp_servers(tenant,name,profile,pin,roles,timeout_s,rpm,enabled)
                VALUES (:t,:name,:profile,:pin,:roles,:timeout_s,:rpm,false) ON CONFLICT DO NOTHING"""),
                {
                    **body.model_dump(),
                    "t": user.tenant,
                    "roles": json.dumps(body.roles),
                    "pin": transport.pin(catalog[body.profile]),
                },
            )
            if not result.rowcount:
                raise HTTPException(409)
            audit(db, user.username, "mcp.register", body.name)
            return {"enabled": False}
    raise HTTPException(403)


def server(db, user, name):
    row = db.execute(
        text("SELECT * FROM mcp_servers WHERE tenant=:t AND name=:n"),
        {"t": user.tenant, "n": name},
    ).first()
    if not row:
        raise HTTPException(404)
    return row


def resolve(row):
    catalog = targets()
    if row.profile not in catalog or row.pin != transport.pin(catalog[row.profile]):
        raise HTTPException(403)
    return catalog[row.profile]


@router.put("/servers/{name}")
def toggle(name: Name, body: Toggle, request: Request, store: iam.Store):
    with store.begin() as db:
        user = actor(db, request, True)
        row = server(db, user, name)
        if body.enabled:
            resolve(row)
        db.execute(
            text(
                "UPDATE mcp_servers SET enabled=:value WHERE tenant=:t AND name=:name"
            ),
            {"value": body.enabled, "t": user.tenant, "name": name},
        )
        audit(db, user.username, "mcp.enable" if body.enabled else "mcp.disable", name)
        return {"enabled": body.enabled}


@router.delete("/servers/{name}")
def remove(name: Name, request: Request, store: iam.Store):
    with store.begin() as db:
        user = actor(db, request, True)
        result = db.execute(
            text("DELETE FROM mcp_servers WHERE tenant=:t AND name=:n AND NOT enabled"),
            {"t": user.tenant, "n": name},
        )
        if not result.rowcount:
            raise HTTPException(409)
        audit(db, user.username, "mcp.remove", name)
        return {"removed": True}


@router.post("/servers/{name}/{operation}")
def outbound(
    name: Name,
    operation: str,
    request: Request,
    store: iam.Store,
    body: NoArguments | None = None,
):
    with store.begin() as db:
        user = actor(db, request)
        audit(db, user.username, "mcp.attempt", name)
    try:
        with store.begin() as db:
            row = server(db, user, name)
            if (
                not row.enabled
                or user.role not in json.loads(row.roles)
                or operation not in ("discover", "status")
            ):
                raise HTTPException(403)
            target = resolve(row)
            if not iam.rate(db, "mcp-server:" + name, row.rpm, 60):
                raise HTTPException(429)
        result = asyncio.run(
            transport.run(target, operation == "status", row.timeout_s)
        )
        with store.begin() as db:
            fresh = actor(db, request)
            current = server(db, fresh, name)
            if fresh.role != user.role or current != row:
                raise HTTPException(403)
            audit(db, user.username, "mcp." + operation, name)
        return result
    except Exception as exc:
        with store.begin() as db:
            audit(
                db,
                user.username,
                "mcp.denied" if isinstance(exc, HTTPException) else "mcp.failed",
                name,
            )
        if isinstance(exc, HTTPException):
            raise
        raise HTTPException(502, "MCP transport or validation failed") from None


@router.post("/grants", status_code=201)
def grant(body: Grant, request: Request, store: iam.Store):
    with store.begin() as db:
        user = actor(db, request)
        artifact = str(body.artifact)
        if artifact not in json.loads(user.assets):
            audit(db, user.username, "mcp.grant.denied", body.tool)
        else:
            if not iam.rate(db, "mcp-grant:" + user.username, 10, 60):
                raise HTTPException(429)
            token = secrets.token_urlsafe(32)
            expiry = min(
                iam.now() + 300, user.session_end, user.expires or user.session_end
            )
            db.execute(
                text("DELETE FROM mcp_grants WHERE expires<=:now"), {"now": iam.now()}
            )
            db.execute(
                text(
                    "INSERT INTO mcp_grants(digest,session_digest,artifact,tool,expires) VALUES(:d,:s,:a,:tool,:e)"
                ),
                {
                    "d": digest("aqil-mcp:" + token),
                    "s": digest(request.cookies[iam.COOKIE]),
                    "a": artifact,
                    "tool": body.tool,
                    "e": expiry,
                },
            )
            audit(db, user.username, "mcp.grant." + body.tool, artifact)
            return {"token": token, "expires": expiry}
    raise HTTPException(403)


def authenticate(db, request):
    header = request.headers.get("authorization", "")
    if not header.startswith("Bearer ") or len(header) != 50:
        raise HTTPException(401)
    hashed = digest("aqil-mcp:" + header[7:])
    row = db.execute(
        text("""SELECT u.*,g.tool,g.artifact,s.method FROM mcp_grants g
        JOIN identity_sessions s ON s.digest=g.session_digest
        JOIN local_accounts u ON u.username=s.username
        WHERE g.digest=:d AND s.expires>:now AND g.expires>:now"""),
        {"d": hashed, "now": iam.now()},
    ).first()
    if (
        not iam.valid(row)
        or row.tenant != "local"
        or row.kind not in ("local", "sso")
        or row.method != row.kind
        or iam.mode() not in (row.method, "hybrid")
    ):
        raise HTTPException(401)
    if row.method == "sso":
        from backend.federation import config

        config()
    if row.artifact not in json.loads(row.assets) or row.role not in (
        "Admin",
        "Analyst",
        "Auditor",
    ):
        raise HTTPException(403)
    return row, hashed


def dispatch(db, row, hashed, method, params):
    if method == "initialize":
        if params.get("protocolVersion") != transport.VERSION:
            raise HTTPException(400)
        return {
            "protocolVersion": transport.VERSION,
            "serverInfo": {"name": "aqil-sentinel", "version": "0.10.0-dev"},
            "capabilities": {"tools": {}},
        }
    if method in ("notifications/initialized", "ping", "tools/list") and params:
        raise HTTPException(400)
    if method in ("notifications/initialized", "ping"):
        return {}
    if method == "tools/list":
        return {
            "tools": [
                {
                    "name": row.tool,
                    "description": "Read a scoped artifact summary. Missing data is not a successful assessment.",
                    "inputSchema": transport.TOOL["inputSchema"],
                    "annotations": {"readOnlyHint": True},
                }
            ]
        }
    if (
        method != "tools/call"
        or params.get("name") != row.tool
        or params.get("arguments", {}) != {}
        or set(params) - {"name", "arguments"}
    ):
        raise HTTPException(403)
    if db.dialect.name != "postgresql":
        raise HTTPException(503)
    data = db.scalar(text("SELECT mcp_read(:token)"), {"token": hashed})
    return {
        "isError": data is None,
        "content": [
            {
                "type": "text",
                "text": json.dumps(data) if data is not None else "No matching records",
            }
        ],
    }


@router.post("")
async def inbound(request: Request):
    origin = request.headers.get("origin")
    if any(len(request.headers.getlist(key)) > 1 for key in (
        "origin", "authorization", "content-type", "mcp-protocol-version"
    )):
        raise HTTPException(400)
    if origin is not None and origin != str(request.base_url).rstrip("/"):
        raise HTTPException(403)
    if request.headers.get("content-type", "").split(";")[0] != "application/json":
        raise HTTPException(415)
    raw = bytearray()
    async for chunk in request.stream():
        raw.extend(chunk)
        if len(raw) > 16384:
            raise HTTPException(413)
    try:
        doc = transport.parse(raw)
    except (ValueError, RecursionError):
        raise HTTPException(400) from None
    if (
        type(doc) is not dict
        or set(doc) - {"jsonrpc", "method", "id", "params"}
        or doc.get("jsonrpc") != "2.0"
        or type(doc.get("method")) is not str
        or type(doc.get("params", {})) is not dict
    ):
        raise HTTPException(400)
    method = doc["method"]
    if (
        method != "initialize"
        and request.headers.get("mcp-protocol-version") != transport.VERSION
    ):
        raise HTTPException(400)
    notify = method == "notifications/initialized"
    if (notify and "id" in doc) or (
        not notify and type(doc.get("id")) not in (str, int)
    ):
        raise HTTPException(400)
    from starlette.concurrency import run_in_threadpool

    return await run_in_threadpool(handle_rpc, request, doc, method, notify)


def handle_rpc(request, doc, method, notify):
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise HTTPException(503)
    store = iam.engine(url)
    with store.begin() as db:
        row, hashed = authenticate(db, request)
        if not iam.rate(db, "mcp-in:" + row.username, 60, 60):
            raise HTTPException(429)
        try:
            result = dispatch(db, row, hashed, method, doc.get("params", {}))
        except HTTPException as exc:
            audit(db, row.username, "mcp.inbound.denied", row.tool)
            denied = exc.status_code
        else:
            audit(db, row.username, "mcp.inbound." + method, row.tool)
            if notify:
                return Response(status_code=202)
            return {"jsonrpc": "2.0", "id": doc["id"], "result": result}
    raise HTTPException(denied)
