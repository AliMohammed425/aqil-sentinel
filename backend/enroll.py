"""Local development only. Run from an operator-controlled terminal."""

import getpass
import json
import os
import secrets
import sys
import time

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from sqlalchemy import create_engine, text

from backend.security import audit, seal
from backend.security import digest as fingerprint

USERS = {"aqil-admin": "Admin", "aqil-auditor": "Auditor", "aqil-operator": "Analyst"}
HASH = PasswordHasher()


def provision(engine, hashes, deadline):
    if os.getenv("AUTH_MODE", "local") not in ("local", "hybrid"):
        raise ValueError("Local enrollment disabled")
    if set(hashes) != set(USERS) or not all(
        h.startswith("$argon2id$") for h in hashes.values()
    ):
        raise ValueError("Invalid bootstrap input")
    with engine.begin() as db:
        if db.dialect.name == "postgresql":
            db.execute(text("LOCK TABLE local_accounts IN SHARE ROW EXCLUSIVE MODE"))
        if db.scalar(text("SELECT 1 FROM local_accounts LIMIT 1")):
            raise ValueError("Bootstrap requires an empty account table")
        for name, role in USERS.items():
            db.execute(
                text("""INSERT INTO local_accounts
                (username,email,tenant,role,state,enrollment_hash,deadline)
                VALUES (:name,:email,'local',:role,'pending',:digest,:deadline)"""),
                {
                    "name": name,
                    "email": name + "@example.invalid",
                    "role": role,
                    "digest": hashes[name],
                    "deadline": deadline,
                },
            )
            audit(db, "bootstrap", "create", name)


def verify(engine, name, token):
    if os.getenv("AUTH_MODE", "local") not in ("local", "hybrid"):
        raise ValueError("Local enrollment disabled")
    with engine.connect() as db:
        digest = db.scalar(
            text("""SELECT enrollment_hash FROM local_accounts
            WHERE username=:name AND state='pending' AND deadline>:now and (expires is null or expires>:now)"""),
            {"name": name, "now": int(time.time())},
        )
    if digest:
        try:
            HASH.verify(digest, token)
            return digest
        except VerifyMismatchError:
            pass
    raise ValueError("Invalid or expired enrollment")


def finish(engine, name, digest, password, secret, code):
    if not 15 <= len(password) <= 256 or not pyotp.TOTP(secret).verify(code):
        raise ValueError("Check password length and authenticator code")
    try:
        HASH.verify(digest, password)
    except VerifyMismatchError:
        pass
    else:
        raise ValueError("Choose a new password")
    recovery = secrets.token_urlsafe(32)
    password_hash = HASH.hash(password)
    with engine.begin() as db:
        result = db.execute(
            text("""UPDATE local_accounts SET state='enrolled',
            enrollment_hash=NULL, password_hash=:password, totp_secret=:secret, recovery=:recovery, last_step=:step
            WHERE username=:name AND state='pending' AND enrollment_hash=:digest
            AND deadline>:now and (expires is null or expires>:now)"""),
            {
                "name": name,
                "digest": digest,
                "password": password_hash,
                "secret": seal(name, secret),
                "recovery": fingerprint(recovery),
                "step": int(time.time()) // 30,
                "now": int(time.time()),
            },
        )
        if result.rowcount != 1:
            raise ValueError("Enrollment unavailable")
        audit(db, name, "enrolled")
    return recovery


if __name__ == "__main__":
    engine = create_engine(os.environ["DATABASE_URL"], hide_parameters=True)
    if sys.argv[1:] == ["bootstrap"]:
        provision(engine, **json.load(sys.stdin))
    elif len(sys.argv) == 2 and sys.stdin.isatty():
        name = sys.argv[1]
        digest = verify(engine, name, getpass.getpass("One-time password: "))
        password = getpass.getpass("New password (15–256 characters): ")
        if password != getpass.getpass("Confirm password: "):
            sys.exit("Passwords differ")
        secret = pyotp.random_base32()
        print("Enter this time-based setup key in your authenticator:", secret)
        recovery = finish(
            engine,
            name,
            digest,
            password,
            secret,
            getpass.getpass("Authenticator code: "),
        )
        print("Save this one-time recovery token privately:", recovery)
    else:
        sys.exit("Supply a local username in an interactive terminal")
