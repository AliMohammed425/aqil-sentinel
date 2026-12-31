"""Defensive review of installed advisory snapshots. No remote lookups."""

import os
from datetime import UTC, datetime
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import AwareDatetime, Field, model_validator

from .assessment import advisory, triage
from .identity import Body

Cve = Annotated[str, Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")]
Label = Annotated[
    str,
    Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_./+@~:-]*$"),
]


class Vendor(Body):
    source: Label
    package: Label
    status: Literal[
        "affected", "mitigated", "patched", "verified not affected", "unknown"
    ]
    fix: Label | None = None
    backport: bool = Field(False, strict=True)
    mitigation: str | None = None
    no_fix: bool = Field(False, strict=True)

    @model_validator(mode="after")
    def consistent(self):
        if self.no_fix and (self.fix or self.status != "affected"):
            raise ValueError("Inconsistent fix availability")
        if self.fix and self.status != "affected":
            raise ValueError("Unexpected fix")
        if self.backport and self.status not in ("patched", "verified not affected"):
            raise ValueError("Unverified backport")
        return self


class Entry(Body):
    id: Cve
    source: Label
    description: str = Field(min_length=1)
    cvss: float | None = Field(None, ge=0, le=10, strict=True)
    vector: str | None = Field(
        None, pattern=r"^CVSS:(3[.]0|3[.]1|4[.]0)/[A-Z0-9:/.-]+$"
    )
    kev: bool | None = Field(None, strict=True)
    epss: float | None = Field(None, ge=0, le=1, strict=True)
    epss_at: AwareDatetime | None = None
    vendors: list[Vendor] = Field(max_length=100)

    @model_validator(mode="after")
    def metrics(self):
        if (self.epss is None) != (self.epss_at is None) or (self.cvss is None) != (
            self.vector is None
        ):
            raise ValueError("Incomplete metrics")
        return self


class Feed(Body):
    generated: AwareDatetime
    expires: AwareDatetime
    entries: list[Entry] = Field(max_length=20000)

    @model_validator(mode="after")
    def valid(self):
        if (
            self.generated >= self.expires
            or len({r.id for r in self.entries}) != len(self.entries)
            or any(r.epss_at and r.epss_at > self.generated for r in self.entries)
        ):
            raise ValueError("Invalid advisory snapshot")
        return self


class Inquiry(Body):
    cve: Cve
    package: Label
    exposure: Literal["unknown", "internal", "public"] = "unknown"
    criticality: Literal["unknown", "normal", "high"] = "unknown"


def installed(name, schema, limit):
    path = os.environ.get(name)
    if not path:
        return None, None
    try:
        file = Path(path)
        if not file.is_absolute() or not file.is_file():
            raise ValueError
        with file.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError
        return schema.model_validate_json(raw), sha256(raw).hexdigest()
    except (OSError, ValueError, RecursionError):
        raise HTTPException(503, "Invalid local review configuration") from None


def severity(score):
    if score is None:
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low" if score else "none"


def lookup(query):
    feed, checksum = installed("AQIL_ADVISORIES", Feed, 8 * 1024 * 1024)
    now = datetime.now(UTC)
    state = (
        "unconfigured"
        if not feed
        else "current"
        if feed.generated <= now < feed.expires
        else "stale"
    )
    entry = (
        next((item for item in feed.entries if item.id == query.cve), None)
        if feed
        else None
    )
    vendors = (
        [v.model_dump() for v in entry.vendors if v.package == query.package]
        if entry
        else []
    )
    records = (
        [v | {"vendor_confirmed": True} for v in vendors] if state == "current" else []
    )
    decision = advisory(query.package, records)
    no_fix = any(record["no_fix"] for record in records)
    if no_fix and decision["vendor_fix"]:
        decision.update(status="conflict", vendor_fix=None, review_required=True)
    availability = "unknown"
    if decision["status"] == "affected":
        if decision["vendor_fix"]:
            availability = "vendor fix reported"
        elif no_fix:
            availability = "vendor reports no fix"
    elif decision["status"] in ("patched", "verified not affected"):
        availability = "not required"
    score = entry.cvss if entry else None
    level = severity(score)
    urgent = bool(
        entry
        and entry.kev
        and query.exposure == "public"
        and decision["review_required"]
    )
    priority = (
        "immediate"
        if urgent
        else "investigate"
        if decision["status"] in ("unknown", "conflict")
        else "retain evidence"
        if not decision["review_required"]
        else "escalated"
        if query.criticality == "high" or level in ("critical", "high") or entry.kev
        else "review"
    )
    return {
        "query": query.model_dump(),
        "snapshot": state,
        "sha256": checksum,
        "generated": feed.generated.isoformat() if feed else None,
        "expires": feed.expires.isoformat() if feed else None,
        "matched": bool(entry),
        "patch_availability": availability,
        "severity": level,
        "priority": priority,
        "vendors": vendors,
        "metrics": entry.model_dump(mode="json", exclude={"vendors"})
        if entry
        else None,
        "next_step": triage(decision | {"kev": entry.kev if entry else None}),
        **decision,
    }
