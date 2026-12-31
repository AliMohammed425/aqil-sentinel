"""Phase 13 methodology catalog. Data never selects a callable or grants access."""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    TypeAdapter,
    ValidationError,
)

from .assessment import Recommendation, fingerprint
from .identity import Body, Name
from .mcp_transport import parse

TOOLS = ("inventory.get", "cat.list", "cve.list", "evidence.list")
READS = tuple(t + "@1" for t in TOOLS)
BASE = "assigned-evidence"
VERSION = "1.0.0"


class Reference(Body):
    id: Name
    version: str = Field(pattern=r"^[0-9]+\.[0-9]+\.[0-9]+$")
    sha256: str = Field(pattern="^[a-f0-9]{64}$")


class Inputs(Body):
    artifact: UUID
    model: Name = "rules"


# ID, responsible team, risk, required evidence, fixed review methodology.
METHODS = (
    (
        BASE,
        "Security",
        "low",
        "inventory, CIS-CAT result, CVE findings, evidence digests",
        "Match the latest assessment to retained evidence. Flag gaps and request vendor review for findings.",
    ),
    (
        "container-hardening",
        "Platform",
        "high",
        "OCI digest, layer inventory, runtime policy",
        "Compare user, capabilities and write access with the approved container profile.",
    ),
    (
        "vm-hardening",
        "Platform",
        "high",
        "VM version, OS inventory, guest assessment",
        "Match the guest edition and benchmark before identifying configuration gaps.",
    ),
    (
        "cve-assessment",
        "Security",
        "medium",
        "package versions, vendor records, scan freshness",
        "Correlate findings with vendor affected ranges and backports. Separate unknown applicability.",
    ),
    (
        "cve-remediation",
        "Security",
        "high",
        "verified findings, vendor fixes, compatibility tests",
        "Compare vendor remedies with installed versions and list unresolved dependencies.",
    ),
    (
        "cis-hardening",
        "Security",
        "high",
        "benchmark version, profile, manual evidence",
        "Separate failed, manual and unsupported controls before proposing changes.",
    ),
    (
        "network-security",
        "Network",
        "high",
        "approved flows, rule inventory",
        "Compare documented ingress and egress with approved flows.",
    ),
    (
        "ipsec-validation",
        "Network",
        "medium",
        "tunnel policy, negotiated settings, status evidence",
        "Compare observed tunnel parameters and availability with approved policy.",
    ),
    (
        "dependency-security",
        "Application",
        "medium",
        "SBOM, lockfile, vendor advisories",
        "Reconcile direct and transitive versions with the installed inventory.",
    ),
    (
        "database-hardening",
        "Database",
        "high",
        "engine edition, configuration, restore evidence",
        "Review privileges and transport settings against the matching engine profile.",
    ),
    (
        "kubernetes-security",
        "Platform",
        "high",
        "workload manifests, role bindings, admission policy",
        "Identify privilege and isolation deviations from the namespace policy.",
    ),
    (
        "pam-security",
        "Identity",
        "high",
        "role grants, session audit, expiry evidence",
        "Review privilege duration and independent authorization for elevated sessions.",
    ),
    (
        "multi-cloud-security",
        "Cloud",
        "high",
        "provider identity, capability inventory, scope",
        "Review each provider separately and flag unsupported capabilities.",
    ),
    (
        "image-rebuilding",
        "Release",
        "high",
        "immutable parent, reviewed recipe, approval binding",
        "Identify missing rebuild prerequisites and preserve parent lineage.",
    ),
    (
        "functional-validation",
        "QA",
        "medium",
        "candidate digest, test plan, independent results",
        "Match test results to the exact candidate and flag missing required tests.",
    ),
    (
        "compliance-assessment",
        "GRC",
        "medium",
        "framework edition, applicability, evidence map",
        "Review applicable controls and list unsupported evidence without certification claims.",
    ),
    (
        "audit-reporting",
        "Audit",
        "low",
        "audit history, signatures, timestamps",
        "Reconcile evidence references and report missing provenance.",
    ),
)
# Trust anchor for packaged methodology and tool contracts, independent of requests.
PIN = "367bd45bf9b59d4c7cadae4268b1f20fa09240dd23993083f64413fab91f1ed5"


def catalog():
    entries = []
    inputs = Inputs.model_json_schema()
    outputs = Recommendation.model_json_schema()
    for name, owner, risk, required, method in METHODS:
        existing = name == BASE
        row = {
            "id": name,
            "version": VERSION,
            "owner": owner,
            "risk": risk,
            "required_evidence": required.split(", "),
            "methodology": method,
            "input_schema": inputs,
            "output_schema": outputs,
            "tools": list(READS) if existing else [],
            "review_state": "existing read-only policy" if existing else "pending",
            "test_cases": [
                "missing evidence",
                "unsupported citation",
                "unauthorized tool",
            ]
            if existing
            else [
                "deny unapproved invocation",
                "verify required evidence before activation",
            ],
            "test_state": "regression suite"
            if existing
            else "method validation pending",
        }
        entries.append(row | {"sha256": fingerprint(row)})
    contracts = {key: schema.json_schema() for key, schema in SCHEMAS.items()}
    if fingerprint([entries, contracts]) != PIN:
        raise HTTPException(503, "Skill integrity failure")
    return entries


def resolve(ref):
    # Legacy requests always use the original pinned read-only workflow.
    entry = catalog()[0]
    if (
        entry["id"] != BASE
        or entry["tools"] != list(READS)
        or (ref is not None and ref.model_dump() != reference(entry))
    ):
        raise HTTPException(403, "Skill or revision unavailable")
    return entry


def reference(entry):
    return {k: entry[k] for k in ("id", "version", "sha256")}


class Row(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Inventory(Row):
    artifact_id: UUID
    kind: Literal["vm", "oci"]
    version_id: UUID
    discovered_at: AwareDatetime


class Scan(Row):
    id: UUID
    outcome: Literal["completed", "failed", "cancelled", "partial"]
    finished_at: AwareDatetime
    evidence_id: UUID | None


class Finding(Row):
    result_id: UUID
    finding_ref: str = Field(pattern=r"^CVE-[0-9]{4}-[0-9]{4,12}$")
    finished_at: AwareDatetime


class Evidence(Row):
    id: UUID
    sha256: str = Field(pattern="^[a-f0-9]{64}$")
    captured_at: AwareDatetime


SCHEMAS = {
    "inventory.get": TypeAdapter(Inventory),
    "cat.list": TypeAdapter(Annotated[list[Scan], Field(max_length=25)]),
    "cve.list": TypeAdapter(Annotated[list[Finding], Field(max_length=25)]),
    "evidence.list": TypeAdapter(Annotated[list[Evidence], Field(max_length=25)]),
}


def read(tool, result, artifact):
    try:
        if set(result) != {"isError", "content"} or len(result["content"]) != 1:
            raise ValueError
        message = result["content"][0]
        raw = message["text"]
        if (
            set(message) != {"type", "text"}
            or message["type"] != "text"
            or not isinstance(raw, str)
            or len(raw) > 65536
        ):
            raise ValueError
        schema = SCHEMAS[tool]
        if result["isError"] is True and raw == "No matching records":
            if tool == "inventory.get":
                raise HTTPException(404, "Artifact unavailable")
            return None
        if result["isError"] is not False:
            raise ValueError
        data = parse(raw.encode())
        schema.validate_json(raw, strict=True)
        if tool == "inventory.get" and data["artifact_id"] != artifact:
            raise ValueError
        return data
    except (
        KeyError,
        IndexError,
        TypeError,
        ValueError,
        ValidationError,
        RecursionError,
    ):
        raise HTTPException(502, "Rejected evidence response") from None
