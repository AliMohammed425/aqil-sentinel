import secrets
import time

import pyotp
import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, text

from backend.enroll import HASH, USERS, finish, provision, verify


def test_local_enrollment(tmp_path, monkeypatch):
    monkeypatch.setenv("IDENTITY_KEY", secrets.token_hex(32))
    url = "sqlite:///" + str(tmp_path / "local.db")
    monkeypatch.setenv("DATABASE_URL", url)
    command.upgrade(Config("alembic.ini"), "head")
    engine = create_engine(url)
    tokens = {name: secrets.token_urlsafe(24) for name in USERS}
    hashes = {name: HASH.hash(token) for name, token in tokens.items()}
    deadline = int(time.time()) + 3600
    provision(engine, hashes, deadline)
    with pytest.raises(ValueError, match="empty account table"):
        provision(engine, hashes, deadline)
    name = "aqil-operator"
    with pytest.raises(ValueError):
        verify(engine, name, tokens["aqil-admin"])
    digest = verify(engine, name, tokens[name])
    key = pyotp.random_base32()
    password = secrets.token_urlsafe(24)
    with pytest.raises(ValueError):
        finish(engine, name, digest, password, key, "invalid")
    finish(engine, name, digest, password, key, pyotp.TOTP(key).now())
    with pytest.raises(ValueError):
        finish(engine, name, digest, password, key, pyotp.TOTP(key).now())
    with engine.begin() as db:
        row = db.execute(
            text("SELECT * FROM local_accounts WHERE state='enrolled'")
        ).one()
        assert row.role == "Analyst" and row.enrollment_hash is None
        assert HASH.verify(row.password_hash, password)
        db.execute(text("UPDATE local_accounts SET deadline=0"))
    with pytest.raises(ValueError):
        verify(engine, "aqil-admin", tokens["aqil-admin"])


def test_bootstrap_denies_existing_unrelated_user(tmp_path, monkeypatch):
    url = "sqlite:///" + str(tmp_path / "existing.db")
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("IDENTITY_KEY", secrets.token_hex(32))
    monkeypatch.setenv("AUTH_MODE", "local")
    command.upgrade(Config("alembic.ini"), "head")
    engine = create_engine(url)
    with engine.begin() as db:
        db.execute(text("""INSERT INTO local_accounts
            (username,email,tenant,role,state,deadline)
            VALUES ('existing','existing@example.invalid','local','Auditor','disabled',0)"""))
    hashes = {name: HASH.hash(secrets.token_urlsafe(24)) for name in USERS}
    with pytest.raises(ValueError, match="empty account table"):
        provision(engine, hashes, int(time.time()) + 3600)
    with engine.connect() as db:
        assert db.scalars(text("SELECT username FROM local_accounts")).all() == ["existing"]
