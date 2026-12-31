"""Offline evidence evaluation. Inputs are normalized records, never executable instructions."""

import json
from hashlib import sha256
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


def canonical(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def fingerprint(value):
    return sha256(canonical(value)).hexdigest()


def benchmark(profile, target, results, manual):
    """Require exact product, version, edition and profile on every observation."""
    rows = []
    for rule, kind in profile["rules"].items():
        item = results.get(rule, {})
        state = "missing"
        if profile["target"] != target or item.get("profile") != profile["id"]:
            state = "unsupported" if item else "missing"
        elif kind == "manual":
            evidence = manual.get(rule)
            if (
                evidence
                and evidence.get("reviewed") is True
                and evidence.get("target") == target
                and evidence.get("profile") == profile["id"]
                and evidence.get("digest") == fingerprint(evidence.get("record"))
                and evidence.get("record")
            ):
                state = "pass" if evidence.get("accepted") is True else "fail"
            else:
                state = "manual review"
        elif item.get("engine") in ("CIS-CAT", "OpenSCAP") and item.get("status") in (
            "pass",
            "fail",
        ):
            state = item["status"]
        else:
            state = "unknown"
        rows.append({"rule": rule, "kind": kind, "status": state})
    return rows


def advisory(package, records):
    matches = [r for r in records if r.get("package") == package]
    statuses = {r.get("status") for r in matches}
    status = "unknown"
    if len(statuses) > 1:
        status = "conflict"
    elif len(statuses) == 1 and next(iter(statuses)) in (
        "affected",
        "patched",
        "verified not affected",
        "mitigated",
    ):
        status = next(iter(statuses))
    fixes = sorted(
        {
            r["fix"]
            for r in matches
            if r.get("fix") and r.get("vendor_confirmed") is True
        }
    )
    if len(fixes) > 1:
        status = "conflict"
    return {
        "status": status,
        "vendor_fix": fixes[0] if status == "affected" and len(fixes) == 1 else None,
        "review_required": status not in ("patched", "verified not affected"),
    }


def route(models, requested, local_only=True, egress=False):
    """Return an eligible configuration only. No invocation or fallback."""
    model = models.get(requested)
    if not model or model.get("evaluated") is not True:
        return None
    if model.get("kind") == "local":
        return requested
    if (
        model.get("kind") == "cloud"
        and not local_only
        and egress is True
        and str(model.get("secret_ref", "")).startswith("vault://")
        and len(model["secret_ref"]) > 8
    ):
        return requested
    return None


class Recommendation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal[
        "review vendor guidance", "review manual evidence", "review coverage"
    ]
    citations: list[str] = Field(min_length=1, max_length=10)


def recommendation(proposal, evidence):
    item = Recommendation.model_validate(proposal)
    if not all(
        ref in evidence and fingerprint(evidence[ref]) == ref for ref in item.citations
    ):
        raise ValueError("Unverified citation")
    return item.model_dump()


def readiness(controls, evidence):
    applicable = [
        control for control in controls if control.get("applicable") is not False
    ]
    satisfied = [
        c["id"]
        for c in applicable
        if c.get("applicable") is True
        and c.get("required")
        and all(evidence.get(r) == "pass" for r in c["required"])
    ]
    return {
        "applicable": len(applicable),
        "supported": satisfied,
        "percent": round(100 * len(satisfied) / len(applicable), 1)
        if applicable
        else None,
    }


def correlate(advisory_id, package, images, instances):
    return [
        {
            "advisory": advisory_id,
            "image": image,
            "instances": sorted(i for i, d in instances.items() if d == image),
        }
        for image, packages in images.items()
        if package in packages
    ]


def exception_state(record, now):
    if (
        not record.get("owner")
        or not record.get("reason")
        or record.get("approved") is not True
    ):
        return "invalid"
    return "active" if record.get("expires", 0) > now else "expired"


def compare(before, after):
    """Only a complete, compatible rescan supports a removal claim."""
    if (
        not before
        or not after
        or any(
            record.get("complete") is not True
            or record.get("fresh") is not True
            or not isinstance(record.get("ids"), list)
            for record in (before, after)
        )
    ):
        return {"state": "incomplete"}
    if (
        not before.get("profile")
        or before["profile"] != after.get("profile")
        or not before.get("digest")
        or before["digest"] != after.get("parent")
        or not after.get("digest")
        or before["digest"] == after["digest"]
    ):
        return {"state": "incompatible"}
    old, new = set(before["ids"]), set(after["ids"])
    return {
        "state": "compared",
        "added": sorted(new - old),
        "persisting": sorted(old & new),
        "absent_on_rescan": sorted(old - new),
    }


def monitoring(expected, observed, last_check, interval, now):
    """Evaluate a schedule without dispatching a scan."""
    overdue = not (0 < interval and 0 < last_check <= now < last_check + interval)
    if not observed or not expected:
        return {"due": overdue, "drift": "unknown", "changed": []}
    changed = sorted(
        k
        for k in expected.keys() | observed.keys()
        if k not in expected
        or k not in observed
        or canonical(expected[k]) != canonical(observed[k])
    )
    return {
        "due": overdue,
        "drift": "detected" if changed else "unchanged",
        "changed": changed,
    }


def triage(finding):
    if finding["status"] in ("unknown", "conflict"):
        return "resolve conflicting or missing evidence"
    if not finding["review_required"]:
        return "retain vendor evidence"
    if finding.get("kev") is True:
        return "urgent vendor review"
    if not finding.get("vendor_fix"):
        return "review mitigations and residual risk"
    return "review vendor fix"
