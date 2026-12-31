"""Offline exercise verification using a separately pinned public key."""

import argparse
import json
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .assessment import canonical, fingerprint
from .assurance import project


def unique(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("Duplicate fields")
    return dict(pairs)


def verify(raw, public_key, candidate_file=None):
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
    if "factory" in item:
        history = item["factory"]
        event_key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(history["public_key"])
        )
        previous = fingerprint({"request": item["request"], "review": item["review"]})
        prepared = None
        for index, envelope in enumerate(history["events"], 1):
            record = envelope["record"]
            event_key.verify(bytes.fromhex(envelope["signature"]), canonical(record))
            if (
                record["previous"] != previous
                or record["sequence"] != index
                or record["exercise"] != item["request"]["id"]
                or record["plan"] != report["binding"]
                or record["synthetic"] is not True
            ):
                raise ValueError("Invalid factory chain")
            if record["stage"] == "prepare":
                prepared = record["result"]
                provenance = prepared["provenance"]
                if (
                    provenance["plan"] != report["binding"]
                    or provenance["recipe"] != plan["recipe"]
                    or provenance["approval"] != fingerprint(item["review"])
                    or provenance["parent"] != plan["source"]["digest"]
                ):
                    raise ValueError("Invalid provenance")
            previous = fingerprint(envelope)
        if previous != history["binding"] or prepared != history["candidate"]:
            raise ValueError("Invalid factory projection")
    if "assurance" in report and report["assurance"] != project(
        item, report["assurance"]["as_of"]
    ):
        raise ValueError("Invalid assurance projection")
    if candidate_file is not None:
        candidate = item.get("factory", {}).get("candidate")
        if (
            not candidate
            or sha256(candidate_file).hexdigest() != candidate["file_sha256"]
            or len(candidate_file) != candidate["size"]
        ):
            raise ValueError("Candidate mismatch")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest="action")
    actions.add_parser("public-key")
    check = actions.add_parser("verify")
    check.add_argument("file", type=Path)
    check.add_argument("--trusted-key", required=True)
    check.add_argument("--candidate", type=Path)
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
        candidate = None
        if args.candidate:
            with args.candidate.open("rb") as data:
                candidate = data.read(1048577)
        with args.file.open("rb") as stream:
            verify(stream.read(1048577), args.trusted_key, candidate)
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
