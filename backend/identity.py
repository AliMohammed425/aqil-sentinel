"""Loopback development identity API. No operational privileges are exposed."""

import hmac
import json
import os
import secrets
import time
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Literal

import pyotp
from argon2.exceptions import VerificationError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from backend.access import Account, Role, Session, allowed
from backend.enroll import HASH
from backend.security import audit, cipher, digest, key

router = APIRouter(prefix="/api/v1/identity")
COOKIE = "__Host-aqil"
DUMMY = HASH.hash(secrets.token_urlsafe(32))
Name = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{2,47}$")]
Asset = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:-]{1,100}$")]


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid", str_max_length=256)


class Login(Body):
    username: Name
    password: str
    code: str


class NewUser(Body):
    username: Name
    email: str = Field(
        pattern=r"^[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$", max_length=254
    )
    role: Role
    assets: list[Asset] = Field(default_factory=list, max_length=100)
    expires: int | None = Field(default=None, gt=0, le=253402300799)
    emergency: bool = False


class Change(Body):
    action: Literal["disable", "revoke", "reset", "scope"]
    assets: list[Asset] = Field(default_factory=list, max_length=100)


def now():
    return int(time.time())


def mode():
    return os.getenv("AUTH_MODE", "local")


@lru_cache(maxsize=4)
def engine(url):
    return create_engine(url, hide_parameters=True, pool_pre_ping=True)


def database(request: Request):
    if request.method != "GET" and not request.url.path.startswith(
        "/api/v1/identity/scim/"
    ):
        origin = request.headers.get("origin")
        if request.headers.get("x-aqil") != "1" or (
            origin and origin != str(request.base_url).rstrip("/")
        ):
            raise HTTPException(403)
    url = os.getenv("DATABASE_URL")
    if not url or mode() not in ("local", "hybrid", "sso"):
        raise HTTPException(503)
    key("check")
    return engine(url)


Store = Annotated[Engine, Depends(database)]


def rate(db, bucket, limit, seconds=300):
    db.execute(text("delete from identity_limits where until_ts<=:t"), {"t": now()})
    hits = db.scalar(
        text("""insert into identity_limits (id,until_ts,hits)
        values (:id,:until,1) on conflict(id) do update set hits=identity_limits.hits+1
        returning hits"""),
        {"id": digest(bucket), "until": now() + seconds},
    )
    return hits <= limit


def throttle(store, request, name):
    with store.begin() as db:
        ok = rate(db, "ip:" + request.client.host, 50) and rate(db, "user:" + name, 6)
        if not ok:
            audit(db, name, "rate_limited")
    if not ok:
        raise HTTPException(429)


def valid(row):
    return (
        row and row.state == "enrolled" and (row.expires is None or row.expires > now())
    )


def issue(db, response, row, method, until):
    token = secrets.token_urlsafe(32)
    end = min(until, row.expires or until)
    if end <= now():
        raise HTTPException(401)
    db.execute(text("delete from identity_sessions where expires<=:t"), {"t": now()})
    db.execute(
        text("insert into identity_sessions values (:d,:n,:e,:m)"),
        {"d": digest(token), "n": row.username, "e": end, "m": method},
    )
    response.set_cookie(
        COOKIE,
        token,
        max_age=end - now(),
        secure=True,
        httponly=True,
        samesite="strict",
        path="/",
    )
    audit(db, row.username, "login." + row.kind)
    if row.kind == "emergency":
        import logging

        logging.getLogger("aqil").warning("Emergency identity login: %s", row.username)
    return {"username": row.username, "role": row.role, "expires": end}


@router.post("/login")
def login(body: Login, request: Request, response: Response, store: Store):
    name = body.username
    throttle(store, request, name)
    with store.begin() as db:
        row = db.execute(
            text("select * from local_accounts where username=:n"), {"n": name}
        ).first()
        active = (
            valid(row)
            and row.tenant == "local"
            and row.kind in ("local", "emergency")
            and mode() in ("local", "hybrid")
        )
        try:
            ok = HASH.verify(row.password_hash if active else DUMMY, body.password)
        except VerificationError:
            ok = False
        if active and ok:
            secret = cipher(name).decrypt(row.totp_secret.encode()).decode()
            step = now() // 30
            recovery = hmac.compare_digest(row.recovery or "", digest(body.code))
            otp = body.code.isascii() and pyotp.TOTP(secret).verify(
                body.code, for_time=step * 30
            )
            if otp or recovery:
                condition = "recovery=:r" if recovery else "last_step<:step"
                update = "recovery=NULL" if recovery else "last_step=:step"
                changed = db.execute(
                    text(f"""update local_accounts set {update}
                    where username=:n and state='enrolled' and password_hash=:p
                    and {condition}"""),
                    {
                        "n": name,
                        "p": row.password_hash,
                        "r": row.recovery,
                        "step": step,
                    },
                )
                if changed.rowcount:
                    if recovery:
                        revoke(db, name)
                        audit(db, name, "recovery.used")
                    return issue(
                        db,
                        response,
                        row,
                        "local",
                        now() + (300 if row.kind == "emergency" else 1800),
                    )
        audit(db, name, "login.denied")
    raise HTTPException(401, "Authentication failed")


def revoke(db, name):
    db.execute(text("delete from identity_sessions where username=:n"), {"n": name})


def current(db, request):
    token = request.cookies.get(COOKIE, "")
    row = db.execute(
        text("""select a.*,s.method,s.expires as session_end
        from identity_sessions s join local_accounts a on a.username=s.username
        where s.digest=:d and s.expires>:t"""),
        {"d": digest(token), "t": now()},
    ).first()
    if (
        not valid(row)
        or mode() not in (row.method, "hybrid")
        or row.method not in ("local", "sso")
    ):
        raise HTTPException(401)
    if row.method == "sso":
        from backend.federation import config

        config()
    if (
        row.tenant != "local"
        or row.kind not in ("local", "emergency", "sso")
        or (row.method == "sso") != (row.kind == "sso")
    ):
        raise HTTPException(401)
    return row


def admin(db, request, target=None):
    row = current(db, request)
    account = Account(
        row.username,
        row.tenant,
        Role(row.role),
        frozenset(json.loads(row.assets)),
        True,
    )
    session = Session(
        row.username,
        row.tenant,
        row.method,
        datetime.fromtimestamp(row.session_end, UTC),
        True,
        False,
    )
    if not allowed(
        account,
        session,
        mode=mode(),
        now=datetime.now(UTC),
        action="identity.manage" if target else "identity.read",
        tenant=row.tenant,
        target_user=target,
    ):
        raise HTTPException(403)
    return row


@router.get("/me")
def me(request: Request, store: Store):
    with store.begin() as db:
        row = current(db, request)
        return {
            "username": row.username,
            "tenant": row.tenant,
            "role": row.role,
            "assets": json.loads(row.assets),
            "expires": row.session_end,
            "method": row.method,
            "kind": row.kind,
        }


@router.post("/logout")
def logout(request: Request, response: Response, store: Store):
    with store.begin() as db:
        name = db.scalar(
            text("delete from identity_sessions where digest=:d returning username"),
            {"d": digest(request.cookies.get(COOKIE, ""))},
        )
        if name:
            audit(db, name, "logout")
    response.delete_cookie(COOKIE, secure=True, httponly=True, samesite="strict")
    return {"ok": True}


@router.get("/users")
def users(request: Request, store: Store):
    with store.begin() as db:
        actor = admin(db, request)
        audit(db, actor.username, "users.list")
        return [
            dict(r)
            for r in db.execute(
                text("""select username,email,role,state,kind,expires,assets
            from local_accounts where tenant=:tenant order by username"""),
                {"tenant": actor.tenant},
            ).mappings()
        ]


@router.post("/users", status_code=201)
def create(body: NewUser, request: Request, store: Store):
    with store.begin() as db:
        actor = admin(db, request, body.username)
        if (
            actor.kind == "emergency"
            or mode() == "sso"
            or (body.expires and body.expires <= now())
        ):
            raise HTTPException(403)
        if body.emergency and (
            body.role != Role.ADMIN
            or not body.expires
            or body.expires > now() + 3600
            or body.assets
        ):
            raise HTTPException(400)
        token = secrets.token_urlsafe(32)
        try:
            db.execute(
                text("""insert into local_accounts
                (username,email,tenant,role,state,enrollment_hash,deadline,expires,assets,kind)
                values (:username,:email,:tenant,:role,'pending',:h,:d,:expires,:assets,:kind)"""),
                {
                    "username": body.username,
                    "email": body.email,
                    "tenant": actor.tenant,
                    "role": body.role.value,
                    "h": HASH.hash(token),
                    "d": now() + 86400,
                    "expires": body.expires,
                    "assets": json.dumps(body.assets),
                    "kind": "emergency" if body.emergency else "local",
                },
            )
        except IntegrityError:
            raise HTTPException(409) from None
        audit(
            db,
            actor.username,
            "emergency.create" if body.emergency else "create",
            body.username,
        )
        return {"enrollment_token": token}


@router.post("/users/{name}")
def change(name: str, body: Change, request: Request, store: Store):
    with store.begin() as db:
        actor = admin(db, request, name)
        params = {"n": name, "t": actor.tenant}
        lock = " for update" if db.dialect.name == "postgresql" else ""
        row = db.execute(
            text("select * from local_accounts where username=:n and tenant=:t" + lock),
            params,
        ).first()
        if not row:
            raise HTTPException(404)
        result = {"ok": True}
        if actor.kind == "emergency" and (
            body.action not in ("disable", "revoke") or row.role == "Admin"
        ):
            raise HTTPException(403)
        if row.kind == "sso" and body.action == "reset":
            raise HTTPException(403)
        if body.action == "disable":
            db.execute(
                text("update local_accounts set state='disabled' where username=:n"),
                params,
            )
        if body.action == "scope":
            if row.kind == "emergency":
                raise HTTPException(403)
            db.execute(
                text("update local_accounts set assets=:a where username=:n"),
                {"n": name, "a": json.dumps(body.assets)},
            )
        if body.action == "reset":
            if row.kind != "local" or row.state == "disabled" or mode() == "sso":
                raise HTTPException(403)
            token = secrets.token_urlsafe(32)
            db.execute(
                text("""update local_accounts set state='pending',password_hash=NULL,
                totp_secret=NULL,recovery=NULL,enrollment_hash=:h,deadline=:d,last_step=-1
                where username=:n and state!='disabled'"""),
                {"n": name, "h": HASH.hash(token), "d": now() + 86400},
            )
            result["enrollment_token"] = token
        revoke(db, name)
        audit(db, actor.username, body.action, name)
        return result


@router.get("/audit")
def events(request: Request, store: Store):
    with store.begin() as db:
        actor = admin(db, request)
        audit(db, actor.username, "audit.read")
        records = []
        for event, mac in db.execute(
            text("select event,mac from identity_audit order by id desc limit 100")
        ):
            if not hmac.compare_digest(
                mac, hmac.digest(key("audit"), event.encode(), "sha256").hex()
            ):
                raise HTTPException(503, "Audit integrity error")
            records.append(json.loads(event))
        return records


class StartEnrollment(Body):
    username: Name
    token: str


class CompleteEnrollment(Body):
    username: Name
    challenge: str = Field(max_length=1024)
    password: str = Field(min_length=15)
    code: str = Field(pattern=r"^[0-9]{6}$")


@router.post("/enroll/start")
def start_enrollment(body: StartEnrollment, request: Request, store: Store):
    from backend.enroll import verify
    from backend.security import seal

    throttle(store, request, "enrollment:" + body.username)
    try:
        token_hash = verify(store, body.username, body.token)
    except ValueError:
        raise HTTPException(401, "Invalid or expired enrollment") from None
    secret = pyotp.random_base32()
    challenge = seal("enroll:" + body.username, json.dumps([token_hash, secret]))
    return {"secret": secret, "challenge": challenge}


@router.post("/enroll/finish")
def complete_enrollment(body: CompleteEnrollment, request: Request, store: Store):
    from cryptography.fernet import InvalidToken

    from backend.enroll import finish

    throttle(store, request, "enrollment:" + body.username)
    if mode() not in ("local", "hybrid"):
        raise HTTPException(403)
    try:
        data = cipher("enroll:" + body.username).decrypt(
            body.challenge.encode(), ttl=600
        )
        token_hash, secret = json.loads(data)
        recovery = finish(
            store, body.username, token_hash, body.password, secret, body.code
        )
    except (ValueError, InvalidToken):
        raise HTTPException(401, "Enrollment failed") from None
    return {"recovery": recovery}
