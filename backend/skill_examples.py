"""Closed synthetic examples for catalog review. No tool or model dispatch."""

from fastapi import HTTPException

from .assessment import fingerprint
from .skills import reference

# One synthetic expectation per declared evidence requirement, in catalog order.
# Each row is (observation, expected, conflicting example).
CASES = {
    "container-hardening": (
        ("manifest", "image-A", "image-B"),
        ("all layers inventoried", True, False),
        ("runtime user", "non-root", "root"),
    ),
    "vm-hardening": (
        ("guest version", "guest-A", "guest-B"),
        ("OS edition", "demo-1", "demo-2"),
        ("assessment edition", "demo-1", "demo-2"),
    ),
    "cve-assessment": (
        ("installed build", "pkg-A", "pkg-B"),
        ("vendor backport for installed build", "verified", "unknown"),
        ("feed current", True, False),
    ),
    "cve-remediation": (
        ("applicability", "affected", "unknown"),
        ("vendor fix documented", True, False),
        ("compatibility result", "passed", "failed"),
    ),
    "cis-hardening": (
        ("benchmark edition", "fixture-1", "fixture-2"),
        ("applicable profile", "demo-L1", "demo-L2"),
        ("manual review", "recorded", "unsupported"),
    ),
    "network-security": (
        ("approved flow set", "policy-A", "policy-B"),
        ("observed flow set", "policy-A", "policy-C"),
    ),
    "ipsec-validation": (
        ("approved profile", "profile-A", "profile-B"),
        ("observed profile", "profile-A", "profile-C"),
        ("tunnel status", "up", "down"),
    ),
    "dependency-security": (
        (
            "installed components",
            ["direct-A", "indirect-B"],
            ["direct-A", "indirect-C"],
        ),
        ("locked components", ["direct-A", "indirect-B"], ["direct-A"]),
        ("vendor coverage", "complete", "partial"),
    ),
    "database-hardening": (
        ("engine edition", "demo-1", "demo-2"),
        ("required transport protection", True, False),
        ("restore test", "passed", "failed"),
    ),
    "kubernetes-security": (
        ("workload privilege", "restricted", "privileged"),
        ("role scope", "namespace", "cluster"),
        ("admission mode", "enforce", "audit"),
    ),
    "pam-security": (
        ("independent authorization", True, False),
        ("session recorded", True, False),
        ("privilege window", "current", "expired"),
    ),
    "multi-cloud-security": (
        ("provider", "fixture-A", "fixture-B"),
        ("inventory read capability", "supported", "unknown"),
        ("account scope", "assigned", "unassigned"),
    ),
    "image-rebuilding": (
        ("parent reference", "source-A", "source-B"),
        ("reviewed recipe", "recipe-A", "recipe-B"),
        ("bound recipe", "recipe-A", "recipe-C"),
    ),
    "functional-validation": (
        ("candidate reference", "candidate-A", "candidate-B"),
        ("required cases", ["boot", "service"], ["boot"]),
        ("passed cases on candidate", ["boot", "service"], ["service"]),
    ),
    "compliance-assessment": (
        ("framework edition", "demo-1", "demo-2"),
        ("scope review", "complete", "pending"),
        ("applicable controls with evidence", ["A", "B"], ["A"]),
    ),
    "audit-reporting": (
        ("history sequence", [1, 2, 3], [1, 3]),
        ("signature verification", "verified", "failed"),
        ("timestamp order", "ordered", "reversed"),
    ),
}


def compare(entry, observations):
    checks = []
    for requirement, (field, expected, _) in zip(
        entry["required_evidence"], CASES[entry["id"]], strict=True
    ):
        present = requirement in observations
        actual = observations.get(requirement)
        state = (
            "missing"
            if not present
            else "matched"
            if fingerprint(actual) == fingerprint(expected)
            else "conflict"
        )
        checks.append(
            {
                "requirement": requirement,
                "field": field,
                "expected": expected,
                "observed": actual,
                "state": state,
            }
        )
    if set(observations) - set(entry["required_evidence"]):
        raise ValueError("Undeclared evidence")
    return checks


def examples(entries):
    pending = {s["id"]: s for s in entries if s["review_state"] == "pending"}
    if pending.keys() != CASES.keys() or fingerprint(CASES) != PIN:
        raise HTTPException(503, "Example integrity failure")
    reports = {}
    for name, entry in pending.items():
        fixtures = CASES[name]
        required = entry["required_evidence"]
        if len(required) != len(fixtures) or entry["tools"]:
            raise HTTPException(503, "Example scope mismatch")
        base = {r: f[1] for r, f in zip(required, fixtures, strict=True)}
        missing = dict(base)
        del missing[required[-1]]
        scenarios = {}
        for scenario, data in (
            ("matching", base),
            ("missing", missing),
            ("conflicting", base | {required[-1]: fixtures[-1][2]}),
        ):
            record = {
                "skill": reference(entry),
                "synthetic": True,
                "scenario": scenario,
                "checks": compare(entry, data),
            }
            scenarios[scenario] = record | {"sha256": fingerprint(record)}
        reports[name] = scenarios
    return reports


PIN = "7040d8ba6509e4875e8b128181773d804816783b1ce567c0508c94f7997bd043"
