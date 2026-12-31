"""Offline verification of a synthetic comparison using a separately pinned public key."""

import argparse
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException

from .assessment import canonical, fingerprint
from .mcp_transport import parse
from .skill_reviews import Check, Trial, compare, signer


def verify(raw, trusted_key):
    if len(raw) > 131072:
        raise ValueError("Oversized report")
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_key))

    def signed(envelope, field):
        if set(envelope) != {field, "signature"}:
            raise ValueError("Unexpected fields")
        public.verify(bytes.fromhex(envelope["signature"]), canonical(envelope[field]))
        return envelope[field]

    data = signed(parse(raw), "payload")
    trial = signed(data["trial"], "record")
    if (
        data["format"] != "synthetic-skill-review-v1"
        or trial["stage"] != "trial"
        or trial["tenant"] != "local"
        or fingerprint(data["trial"]) != data["binding"]
        or compare(Trial.model_validate(trial["payload"]["input"])) != trial["payload"]
    ):
        raise ValueError("Invalid synthetic comparison")
    if data["check"] is None:
        return "pending"
    record = signed(data["check"], "record")
    check = Check.model_validate(record["payload"])
    if (
        check.binding != data["binding"]
        or record["stage"] != "check"
        or record["actor"] == trial["actor"]
        or record["tenant"] != trial["tenant"]
        or record["id"] != trial["id"]
    ):
        raise ValueError("Invalid reviewer binding")
    return check.verdict


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("public-key")
    audit = actions.add_parser("verify")
    audit.add_argument("file", type=Path)
    audit.add_argument("--trusted-key", required=True)
    args = parser.parse_args()
    if args.action == "public-key":
        print(signer().public_key().public_bytes_raw().hex())
        return
    try:
        with args.file.open("rb") as stream:
            verdict = verify(stream.read(131073), args.trusted_key)
    except (
        InvalidSignature,
        HTTPException,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RecursionError,
    ):
        parser.exit(
            1,
            "Skill review verification failed. Check the file, pinned key and matching software revision.\n",
        )
    print("Verified synthetic comparison. Review status", verdict)


if __name__ == "__main__":
    main()
