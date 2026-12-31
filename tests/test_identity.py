import base64
import json
import os
import secrets
import time

import jwt
import pyotp
import pytest
from alembic import command
from alembic.config import Config
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient
from sqlalchemy import text

from backend.enroll import HASH, finish, verify
from backend.identity import engine
from backend.main import app

BASE = "/api/v1/identity"


def client():
    return TestClient(
        app, base_url="https://localhost" + BASE + "/", headers={"X-AQIL": "1"}
    )


@pytest.fixture
def db(tmp_path, monkeypatch):
    url = os.environ.get("AQIL_TEST_DATABASE") or "sqlite:///" + str(
        tmp_path / "auth.db"
    )
    if url.startswith("postgresql"):
        from sqlalchemy.engine import make_url

        assert make_url(url).database.startswith("aqil_test_")
        schema = "test_" + secrets.token_hex(8)
        with engine(url).begin() as conn:
            conn.execute(text("create schema " + schema))
        url = (
            make_url(url)
            .update_query_dict({"options": "-csearch_path=" + schema})
            .render_as_string(hide_password=False)
        )
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("IDENTITY_KEY", secrets.token_hex(32))
    monkeypatch.setenv("AUTH_MODE", "local")
    store = engine(url)
    command.upgrade(Config("alembic.ini"), "head")
    yield store
    store.dispose()


def account(db, name="person", role="Admin"):
    password = secrets.token_urlsafe(24)
    secret = pyotp.random_base32()
    token = secrets.token_urlsafe(24)
    with db.begin() as conn:
        conn.execute(
            text("""insert into local_accounts
            (username,email,role,tenant,state,enrollment_hash,deadline)
            values (:n,:e,:r,'local','pending',:h,:d)"""),
            {
                "n": name,
                "e": name + "@example.invalid",
                "r": role,
                "h": HASH.hash(token),
                "d": int(time.time()) + 300,
            },
        )
    recovery = finish(
        db, name, verify(db, name, token), password, secret, pyotp.TOTP(secret).now()
    )
    with db.begin() as conn:
        conn.execute(
            text("update local_accounts set last_step=-1 where username=:n"),
            {"n": name},
        )
        assert (
            conn.scalar(
                text("select totp_secret from local_accounts where username=:n"),
                {"n": name},
            )
            != secret
        )
    # Leave time for password verification before the current TOTP step ends.
    remaining = 30 - time.time() % 30
    if remaining < 2:
        time.sleep(remaining + 0.05)
    return {
        "username": name,
        "password": password,
        "code": pyotp.TOTP(secret).now(),
    }, recovery


def test_auth(db, monkeypatch):
    c = client()
    data, recovery = account(db)
    assert c.get("me").status_code == 401
    assert c.post("login", json=data | {"password": "wrong"}).status_code == 401
    assert c.post("login", json=data | {"code": "wrong"}).status_code == 401
    result = c.post("login", json=data)
    assert result.status_code == 200, result.text
    for value in ["Secure", "HttpOnly", "SameSite=strict", "Path=/"]:
        assert value in result.headers["set-cookie"]
    assert c.post("login", json=data).status_code == 401
    assert c.get("me").json()["username"] == "person"
    other = client()
    assert other.post("login", json=data | {"code": recovery}).status_code == 200
    assert c.get("me").status_code == 401
    assert c.post("login", json=data | {"code": recovery}).status_code == 401
    assert c.post("login", json=data).status_code == 429
    monkeypatch.setenv("AUTH_MODE", "sso")
    assert other.get("me").status_code == 401
    monkeypatch.setenv("AUTH_MODE", "local")
    assert other.post("logout").status_code == 200
    assert other.get("me").status_code == 401


def test_users(db):
    admin, analyst = client(), client()
    for c, name, role in [
        (admin, "manager", "Admin"),
        (analyst, "operator", "Analyst"),
    ]:
        assert c.post("login", json=account(db, name, role)[0]).status_code == 200
    assert analyst.get("users").status_code == 403
    assert analyst.get("audit").status_code == 403
    assert analyst.post("users/manager", json={"action": "disable"}).status_code == 403
    assert admin.post("users/manager", json={"action": "scope"}).status_code == 403
    data = {
        "username": "viewer",
        "email": "viewer@example.invalid",
        "role": "Auditor",
        "assets": ["a"],
    }
    assert analyst.post("users", json=data).status_code == 403
    result = admin.post("users", json=data)
    assert result.status_code == 201, result.text
    assert verify(db, "viewer", result.json()["enrollment_token"])
    assert admin.post("users", json=data).status_code == 409
    assert len(admin.get("users").json()) == 3
    assert admin.post("users/operator", json={"action": "disable"}).status_code == 200
    assert analyst.get("me").status_code == 401
    assert admin.get("audit").status_code == 200
    with db.begin() as conn:
        conn.execute(text("update identity_audit set event='{}'"))
    assert admin.get("audit").status_code == 503


def test_expiry(db):
    c = client()
    assert c.post("login", json=account(db)[0]).status_code == 200
    with db.begin() as conn:
        conn.execute(text("update identity_sessions set expires=0"))
    assert c.get("me").status_code == 401


def test_csrf_and_validation(db):
    c = client()
    assert (
        c.post("logout", headers={"Origin": "https://other.invalid"}).status_code == 403
    )
    assert c.post("logout", headers={"X-AQIL": ""}).status_code == 403
    result = c.post("login", json={"password": "do-not-echo"})
    assert result.status_code == 422 and "do-not-echo" not in result.text


def test_federation(db, monkeypatch):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public = private.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    issuer = "https://issuer.invalid"
    bearer = secrets.token_urlsafe(32)
    for name, value in {
        "AUTH_MODE": "hybrid",
        "GATEWAY_ISSUER": issuer,
        "GATEWAY_AUDIENCE": "aqil",
        "GATEWAY_PUBLIC_KEY": base64.b64encode(public).decode(),
        "GATEWAY_GROUPS": json.dumps({"review": "Auditor"}),
        "SCIM_TOKEN": bearer,
    }.items():
        monkeypatch.setenv(name, value)
    c = client()

    def exchange(**kwargs):
        claims = {
            "sub": "remote",
            "iss": issuer,
            "aud": "aqil",
            "iat": int(time.time()),
            "exp": int(time.time()) + 240,
            "jti": secrets.token_hex(12),
            "groups": ["review"],
            "amr": ["mfa"],
        }
        return c.post(
            "exchange",
            json={"assertion": jwt.encode(claims | kwargs, private, algorithm="RS256")},
        )

    for args in [
        {"iss": "https://other.invalid"},
        {"aud": "other"},
        {"amr": []},
        {"exp": 1},
    ]:
        assert exchange(**args).status_code == 401
    bad = jwt.encode(
        {"sub": "remote"},
        rsa.generate_private_key(public_exponent=65537, key_size=2048),
        algorithm="RS256",
    )
    assert c.post("exchange", json={"assertion": bad}).status_code == 401
    assert exchange(groups=["admin"]).status_code == 403
    assert exchange(jti="unique").status_code == 200
    assert exchange(jti="unique").status_code == 401
    assert c.get("me").json()["role"] == "Auditor"
    assert c.get("users").status_code == 403
    data = {
        "userName": "remote",
        "groups": [{"value": "review"}],
        "active": False,
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
    }
    assert c.post("scim/v2/Users", json=data).status_code == 401
    service = client()
    service.headers["Authorization"] = "Bearer " + bearer
    assert service.get("users").status_code == 401
    assert service.post("scim/v2/Users", json=data).status_code == 201
    assert c.get("me").status_code == 401
    assert exchange().status_code == 403


def test_revoke_scope_and_expiration(db):
    admin, target = client(), client()
    admin.post("login", json=account(db, "manager")[0])
    data, recovery = account(db, "target", "Auditor")
    target.post("login", json=data)
    assert (
        admin.post(
            "users/target", json={"action": "scope", "assets": ["one"]}
        ).status_code
        == 200
    )
    assert target.get("me").status_code == 401
    assert target.post("login", json=data | {"code": recovery}).status_code == 200
    assert target.get("me").json()["assets"] == ["one"]
    assert admin.post("users/target", json={"action": "revoke"}).status_code == 200
    assert target.get("me").status_code == 401
    with db.begin() as conn:
        conn.execute(
            text("update local_accounts set expires=1 where username='manager'")
        )
    assert admin.get("users").status_code == 401


def test_emergency_and_mandatory_sso(db, monkeypatch):
    c = client()
    data, _ = account(db)
    monkeypatch.setenv("AUTH_MODE", "sso")
    assert c.post("login", json=data).status_code == 401
    monkeypatch.setenv("AUTH_MODE", "local")
    assert c.post("login", json=data).status_code == 200
    info = {
        "username": "emergency",
        "email": "emergency@example.invalid",
        "role": "Admin",
        "emergency": True,
    }
    assert c.post("users", json=info).status_code == 400
    assert (
        c.post("users", json=info | {"expires": int(time.time()) + 900}).status_code
        == 201
    )
    with db.begin() as conn:
        conn.execute(
            text("update local_accounts set kind='emergency' where username='person'")
        )
    assert c.post("users", json=info).status_code == 403
    assert c.post("users/emergency", json={"action": "disable"}).status_code == 403


def test_enrollment_api(db):
    c = client()
    assert c.post("login", json=account(db)[0]).status_code == 200
    create = c.post(
        "users",
        json={
            "username": "reader",
            "role": "Auditor",
            "email": "reader@example.invalid",
        },
    )
    start = {"username": "reader", "token": create.json()["enrollment_token"]}
    assert c.post("enroll/start", json=start | {"token": "wrong"}).status_code == 401
    setup = c.post("enroll/start", json=start).json()
    data = {
        "username": "reader",
        "challenge": setup["challenge"],
        "password": secrets.token_urlsafe(24),
        "code": pyotp.TOTP(setup["secret"]).now(),
    }
    assert (
        c.post("enroll/finish", json=data | {"username": "another"}).status_code == 401
    )
    assert c.post("enroll/finish", json=data | {"challenge": "bad"}).status_code == 401
    assert c.post("enroll/finish", json=data).status_code == 200
    assert c.post("enroll/finish", json=data).status_code == 401
