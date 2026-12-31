import hashlib
import hmac
import json
import os
import secrets
import time
from base64 import urlsafe_b64encode

from cryptography.fernet import Fernet
from sqlalchemy import text


def key(label):
    raw = bytes.fromhex(os.environ["IDENTITY_KEY"])
    if len(raw) != 32:
        raise ValueError("Invalid identity key length")
    return hmac.digest(raw, label.encode(), "sha256")


def cipher(name):
    return Fernet(urlsafe_b64encode(key("totp:" + name)))


def seal(name, secret):
    return cipher(name).encrypt(secret.encode()).decode()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(db, actor, action, target=""):
    event = json.dumps(
        {
            "at": int(time.time()),
            "actor": actor,
            "action": action,
            "target": target,
            "nonce": secrets.token_hex(8),
        },
        sort_keys=True,
    )
    mac = hmac.digest(key("audit"), event.encode(), "sha256").hex()
    db.execute(
        text("insert into identity_audit (event,mac) values (:event,:mac)"),
        {"event": event, "mac": mac},
    )
