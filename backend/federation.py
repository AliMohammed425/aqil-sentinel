"""Inbound assertion and SCIM bridge for one explicitly configured tenant gateway."""

import base64
import hmac
import json
import os

import jwt
from fastapi import HTTPException, Request, Response
from pydantic import Field, StrictBool
from sqlalchemy import text

from backend.access import Role, mapped_role
from backend.identity import (
    Body,
    Store,
    issue,
    mode,
    now,
    rate,
    revoke,
    router,
    throttle,
)
from backend.security import audit, digest


class Exchange(Body):
    assertion: str = Field(max_length=16384)


def config():
    issuer = os.getenv("GATEWAY_ISSUER", "")
    audience = os.getenv("GATEWAY_AUDIENCE", "")
    if (
        mode() not in ("hybrid", "sso")
        or not issuer.startswith("https://")
        or not audience
    ):
        raise HTTPException(503)
    try:
        public = base64.b64decode(os.environ["GATEWAY_PUBLIC_KEY"], validate=True)
        mapping = {
            k: Role(v) for k, v in json.loads(os.environ["GATEWAY_GROUPS"]).items()
        }
        if not public.startswith(b"-----BEGIN PUBLIC KEY-----") or not mapping:
            raise ValueError()
        return issuer, audience, public, mapping
    except (KeyError, ValueError, AttributeError, TypeError):
        raise HTTPException(503) from None


def subject(issuer, sub):
    if not isinstance(sub, str) or not sub.strip() or len(sub) > 256:
        raise HTTPException(401)
    return "sso." + digest(json.dumps([issuer, sub]))


def sync(db, name, role, active, jit=False):
    db.execute(
        text("""insert into local_accounts
        (username,email,tenant,role,state,deadline,kind)
        values (:n,:e,'local',:r,:s,0,'sso') on conflict(username) do nothing"""),
        {
            "n": name,
            "e": name + "@gateway.invalid",
            "r": role.value if role else "Auditor",
            "s": "enrolled" if active and role else "disabled",
        },
    )
    lock = " for update" if db.dialect.name == "postgresql" else ""
    row = db.execute(
        text("select * from local_accounts where username=:n and kind='sso'" + lock),
        {"n": name},
    ).one()
    if jit and row.state != "enrolled":
        raise HTTPException(403)
    if not active or not role or row.role != role or row.state != "enrolled":
        revoke(db, name)
        db.execute(
            text(
                """update local_accounts set role=:r,state=:s,assets='[]' where username=:n"""
            ),
            {
                "n": name,
                "r": role.value if role else row.role,
                "s": "enrolled" if active and role else "disabled",
            },
        )
    return db.execute(
        text("select * from local_accounts where username=:n"), {"n": name}
    ).one()


@router.post("/exchange")
def exchange(body: Exchange, request: Request, response: Response, store: Store):
    issuer, audience, public, mapping = config()
    throttle(store, request, digest(body.assertion))
    try:
        claims = jwt.decode(
            body.assertion,
            public,
            algorithms=["RS256"],
            issuer=issuer,
            audience=audience,
            options={
                "strict_aud": True,
                "require": ["iat", "exp", "jti", "sub", "amr", "groups"],
            },
        )
        if (
            type(claims["exp"]) is not int
            or type(claims["iat"]) is not int
            or claims["exp"] - claims["iat"] > 300
            or claims["exp"] <= now()
            or not isinstance(claims["amr"], list)
            or "mfa" not in claims["amr"]
            or not isinstance(claims["groups"], list)
            or not claims["jti"]
            or not all(isinstance(g, str) for g in claims["groups"])
        ):
            raise ValueError()
        role = mapped_role(frozenset(claims["groups"]), mapping)
        name = subject(issuer, claims["sub"])
    except (jwt.PyJWTError, ValueError, TypeError, OverflowError):
        raise HTTPException(401) from None
    with store.begin() as db:
        if not rate(db, "jti:" + issuer + ":" + claims["jti"], 1, 301):
            raise HTTPException(401)
        if role:
            row = sync(db, name, role, True, jit=True)
            return issue(db, response, row, "sso", claims["exp"])
        revoke(db, name)
        audit(db, name, "sso.unmapped")
    raise HTTPException(403)


class Provision(Body):
    userName: str
    active: StrictBool
    groups: list[dict[str, str]] = Field(default_factory=list, max_length=100)
    schemas: list[str]
    externalId: str | None = None


def service(request):
    issuer, _, _, mapping = config()
    token = os.getenv("SCIM_TOKEN", "")
    if len(token) < 32 or not hmac.compare_digest(
        request.headers.get("authorization", "").encode(), ("Bearer " + token).encode()
    ):
        raise HTTPException(401)
    return issuer, mapping


@router.post("/scim/v2/Users", status_code=201)
@router.put("/scim/v2/Users/{identifier}")
def provision(body: Provision, request: Request, store: Store, identifier: str = ""):
    issuer, mapping = service(request)
    name = subject(issuer, body.externalId or body.userName)
    if (
        identifier and identifier != name
    ) or "urn:ietf:params:scim:schemas:core:2.0:User" not in body.schemas:
        raise HTTPException(400)
    role = mapped_role(
        frozenset(group.get("value", "") for group in body.groups), mapping
    )
    with store.begin() as db:
        row = sync(db, name, role, body.active)
        revoke(db, name)
        audit(db, "scim", "sync." + row.state, name)
        return {
            "id": name,
            "userName": body.userName,
            "active": row.state == "enrolled",
            "schemas": body.schemas,
        }


@router.delete("/scim/v2/Users/{identifier}", status_code=204)
def deactivate(identifier: str, request: Request, store: Store):
    service(request)
    with store.begin() as db:
        result = db.execute(
            text("""update local_accounts set state='disabled' where username=:n
            and kind='sso' and tenant='local'"""),
            {"n": identifier},
        )
        if not result.rowcount:
            raise HTTPException(404)
        revoke(db, identifier)
        audit(db, "scim", "deactivate", identifier)
