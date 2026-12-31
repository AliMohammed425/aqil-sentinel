"""Local-only model adapter with a pinned Unix socket and bounded responses."""

import json
import os
import re
import socket
import time
from typing import Literal

from fastapi import HTTPException
from pydantic import Field, model_validator

from .assessment import canonical, fingerprint, recommendation, route
from .identity import Body, Name
from .intelligence import Label, installed


class Profile(Body):
    name: Name
    version: Label
    kind: Literal["local", "cloud"]
    purpose: Literal["evidence-review"]
    secret_ref: str | None = Field(
        None, pattern=r"^vault://[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)*$"
    )
    enabled: bool = Field(False, strict=True)
    timeout_s: int = Field(3, ge=1, le=10, strict=True)
    max_tokens: int = Field(128, ge=32, le=512, strict=True)
    evaluation: Label | None = None
    risk_review: Label | None = None


class Registry(Body):
    profiles: list[Profile] = Field(max_length=16)

    @model_validator(mode="after")
    def valid(self):
        if len({p.name for p in self.profiles}) != len(self.profiles) or any(
            p.name == "rules" or (p.kind == "cloud" and not p.secret_ref)
            for p in self.profiles
        ):
            raise ValueError("Invalid model")
        return self


def registry():
    settings, stamp = installed("AQIL_MODELS", Registry, 65536)
    return {p.name: p for p in settings.profiles} if settings else {}, stamp


def permitted(p):
    return bool(
        p.enabled
        and p.evaluation
        and p.risk_review
        and route({p.name: {"kind": p.kind, "evaluated": True}}, p.name)
        and os.getenv("AQIL_LOCAL_MODEL") == "enabled"
    )


def unique(pairs):
    if len(pairs) != len(dict(pairs)):
        raise ValueError("Duplicate output")
    return dict(pairs)


def invoke(profile, packet):
    if not permitted(profile):
        raise HTTPException(403, "Local model unavailable")
    # The server operator provisions this socket. No user-selected transport or URL.
    path = os.environ.get("AQIL_MODEL_SOCKET", "")
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+[.]sock", path) or ".." in path.split("/"):
        raise HTTPException(503, "Model socket unavailable")
    deadline = time.monotonic() + profile.timeout_s
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(profile.timeout_s)
            connection.connect(path)
            connection.sendall(
                canonical(
                    {
                        "model": profile.name,
                        "version": profile.version,
                        "max_tokens": profile.max_tokens,
                        "task": "evidence-review",
                        "input": packet,
                    }
                )
                + b"\n"
            )
            result = bytearray()
            while b"\n" not in result:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError
                connection.settimeout(remaining)
                part = connection.recv(4096)
                if not part or len(result) + len(part) > 8192:
                    raise ValueError
                result.extend(part)
            return json.loads(result, object_pairs_hook=unique)
    except (OSError, ValueError, RecursionError):
        raise HTTPException(502, "Local model response unavailable") from None


def suggest(facts, action, profile=None):
    citation = fingerprint(facts)
    proposal = {"action": action, "citations": [citation]}
    if profile:
        candidate = invoke(profile, {"facts": facts, "citation": citation})
        if candidate != proposal:
            raise HTTPException(502, "Unverified model output")
    return recommendation(proposal, {citation: facts})


def evaluate(profile):
    cases = [
        ({"manual_gaps": 1}, "review manual evidence"),
        ({"vendor_review": True}, "review vendor guidance"),
        ({"coverage_missing": True}, "review coverage"),
    ]
    for facts, expected in cases:
        suggest(facts, expected, profile)
    return len(cases)
