"""Read-only assurance projections for synthetic exercises."""

from .assessment import correlate, exception_state, fingerprint, monitoring, readiness

# Local illustrative controls only. Never infer compliance with external standards.
REGISTRY = {
    "fixture-security-v1": [
        "baseline",
        "inventory",
        "container",
        "guest",
        "validation",
        "runtime",
    ],
    "fixture-oversight-v1": ["baseline", "citations", "evaluation"],
}
PILOT = {
    "Infrastructure": "Validate approved pilot scope and providers",
    "Security": "Verify licensed scans and independent security testing",
    "GRC": "Review framework rights, applicability and residual risks",
    "Operations": "Rehearse site restore, rollback and support escalation",
    "Sponsor": "Record independent production acceptance",
}


def project(item, now):
    report, history = item["report"], item["factory"]
    request = item["request"]
    evidence = report["evidence"]
    parent = evidence["source"]["digest"]
    candidate = history["candidate"]
    child = candidate["candidate"] if candidate else None
    validation, runtime = history["validation"], history["runtime"]
    records = [e["record"] for e in history["events"]]
    index = {r["stage"]: r for r in records}
    model = report["model"]
    cited = report["plan"]["proposal"]["citations"] == [fingerprint(evidence)]
    current = item["state"] != "superseded"
    kind = request["payload"]["options"]["kind"]
    checks = {
        "baseline": report["checkpoints"]["baseline"] == [],
        "inventory": bool(evidence["sbom"]),
        "container": bool(validation and validation["checks"]["cis"]),
        "guest": bool(validation and validation["checks"]["cis"]),
        "validation": bool(validation and validation["failed"] == []),
        "runtime": bool(runtime and runtime["failed"] == []),
        "citations": cited
        and model["cloud_allowed"] is False
        and model["invoked"] is False,
        "evaluation": False,
    }
    scope = {"container": kind == "container", "guest": kind == "vm"}
    controls = [
        {"id": k, "applicable": scope.get(k, True), "required": [k]} for k in checks
    ]
    results = {k: "pass" if current and v else "unverified" for k, v in checks.items()}
    frameworks = {
        name: readiness([c for c in controls if c["id"] in ids], results)
        for name, ids in REGISTRY.items()
    }
    observations = {
        "benchmark": evidence["observations"],
        "manual": evidence["manual"],
        "advisories": evidence["vendor_records"],
        "inventory": evidence["sbom"],
        "lineage": {"parent": parent, "candidate": child},
        "decision": item["review"],
        "history": history["events"],
    }
    if candidate:
        observations["candidate_inventory"] = candidate["provenance"]["sbom"]
    if validation:
        observations["rescan"] = validation
    if runtime:
        observations["runtime"] = runtime
    manifest = [
        {"section": k, "sha256": fingerprint(v)}
        for k, v in observations.items()
        if v is not None
    ]
    observed_at = index.get("runtime", {}).get("created", 0)
    observed = {"drift": runtime["checks"]["drift"]} if runtime else None
    schedule = monitoring({"drift": True}, observed, observed_at, 86400, now)
    schedule["next_review"] = observed_at + 86400 if observed_at else None
    advisory = report["advisory"]
    matches = (
        correlate(
            advisory["id"],
            advisory["package"],
            {parent: evidence["sbom"]},
            {"demo-instance": parent},
        )
        if advisory["review_required"]
        else []
    )
    if validation:
        for finding in validation["comparison"].get("added", []):
            matches.append({"advisory": finding, "image": child, "instances": []})
    if runtime and runtime["checks"]["cve"] is False:
        matches.extend(
            correlate(
                "DEMO-RUNTIME",
                advisory["package"],
                {child: candidate["provenance"]["sbom"]["components"]},
                {"demo-runtime": child},
            )
        )
    alerts = ["Review " + m["advisory"] for m in matches]
    if schedule["due"]:
        alerts.append("Runtime observation due")
    if schedule["drift"] == "detected":
        alerts.append("Runtime drift observed")
    if validation and validation["failed"]:
        alerts.append("Candidate quarantined")
    exception = {
        "owner": request["actor"],
        "reason": "Synthetic expiry test only",
        "approved": True,
        "expires": request["payload"]["expires"],
    }
    exception["state"] = exception_state(exception, now)
    del exception["approved"]
    exception["enforced"] = False
    if exception["state"] == "expired":
        alerts.append("Fixture exception expired")
    risks = [("Security", reason) for reason in alerts] + [
        ("GRC", k + " evidence missing or failed")
        for k, v in results.items()
        if v != "pass" and scope.get(k, True)
    ]
    gates = {
        "baseline": checks["baseline"] and current,
        "candidate": checks["validation"] and current,
        "release": index.get("release", {}).get("decision") == "approve",
        "deployment": index.get("deployment", {}).get("decision") == "approve",
        "runtime": checks["runtime"] and not schedule["due"] and current,
    }
    return {
        "as_of": now,
        "frameworks": frameworks,
        "controls": controls,
        "results": results,
        "manifest": manifest,
        "lineage": observations["lineage"],
        "monitoring": schedule | {"matches": matches, "alerts": alerts},
        "oversight": {
            "citations_verified": cited,
            "model_invoked": model["invoked"],
            "evaluation": "pending",
            "exception": exception,
            "risks": [
                {
                    "id": fingerprint([request["id"], owner, reason]),
                    "owner_role": owner,
                    "reason": reason,
                }
                for owner, reason in risks
            ],
        },
        "integration": gates,
        "pilot": {
            "production": False,
            "local_checks_complete": all(gates.values()),
            "required": PILOT,
        },
    }
