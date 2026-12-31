"""Offline exercise verification using a separately pinned public key."""

import argparse
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .assessment import canonical, fingerprint


def unique(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("Duplicate fields")
    return dict(pairs)


def verify(raw, public_key):
    if len(raw) > 1048576:
        raise ValueError("Exercise too large")
    bundle = json.loads(raw, object_pairs_hook=unique)
    if (
        set(bundle) != {"public_key", "signature", "payload"}
        or bundle["public_key"] != public_key
    ):
        raise ValueError("Unexpected signing identity or wrapper")
    payload = bundle["payload"]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key)).verify(
        bytes.fromhex(bundle["signature"]), canonical(payload)
    )
    item = payload["exercise"]
    report = item["report"]
    plan = report["plan"]
    if (
        payload["format"] != "aqil-offline-v1"
        or report["synthetic"] is not True
        or fingerprint(plan) != report["binding"]
        or report["binding"] != item["request"]["payload"]["binding"]
        or plan["proposal"]["citations"] != [fingerprint(report["evidence"])]
    ):
        raise ValueError("Invalid exercise binding")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest="action")
    actions.add_parser("public-key")
    check = actions.add_parser("verify")
    check.add_argument("file", type=Path)
    check.add_argument("--trusted-key", required=True)
    args = parser.parse_args()
    if args.action == "public-key":
        from .security import key

        print(
            Ed25519PrivateKey.from_private_bytes(key("offline-exercise-export-v1"))
            .public_key()
            .public_bytes_raw()
            .hex()
        )
        return
    try:
        with args.file.open("rb") as stream:
            verify(stream.read(1048577), args.trusted_key)
    except (
        InvalidSignature,
        ValueError,
        TypeError,
        KeyError,
        OSError,
        RecursionError,
        OverflowError,
    ):
        parser.exit(1, "Exercise verification failed.\n")
    print("Verified synthetic exercise signature, plan binding and evidence reference.")


if __name__ == "__main__":
    main()
