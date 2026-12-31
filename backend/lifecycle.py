"""Evaluate a synthetic lifecycle without invoking a model, builder or provider."""

from .assessment import (
    advisory,
    benchmark,
    compare,
    correlate,
    exception_state,
    fingerprint,
    monitoring,
    readiness,
    recommendation,
    route,
    triage,
)
from .recipes import recipe

PROVIDERS = ("AWS", "Azure", "GCP", "OCI")
PRODUCTS = ("MySQL", "Oracle", "SQL Server", "PostgreSQL", "Application")
CHECKS = {
    "baseline": ("cis", "cve", "sbom"),
    "candidate": ("cis", "cve", "sbom", "secrets", "functional", "comparison"),
    "runtime": ("cis", "cve", "identity", "network", "inventory", "drift"),
}


def failed(stage, checks):
    return [key for key in CHECKS[stage] if checks.get(key) is not True]


def grant_valid(grant, purpose, subject, requester, now):
    return bool(
        grant
        and grant.get("purpose") == purpose
        and grant.get("subject") == fingerprint(subject)
        and grant.get("decision") == "approve"
        and grant.get("reviewer")
        and grant["reviewer"] != requester
        and grant.get("expires", 0) > now
    )


def factory(source, plan, grant, requester, now):
    if plan["source"] != source or not grant_valid(
        grant, "rebuild", plan, requester, now
    ):
        return None
    if source["kind"] == "vm" and source["provider"] in PROVIDERS:
        recipe = source["provider"] + " isolated VM fixture"
    elif source["kind"] == "container":
        recipe = "BuildKit fixture"
    else:
        return None
    manifest = {
        "parent": source["digest"],
        "recipe": recipe,
        "plan": fingerprint(plan),
        "distroless": source.get("compatible") is True
        and source["kind"] == "container",
    }
    return {"manifest": manifest, "candidate": fingerprint(manifest), "built": False}


def rollout(candidate, checks, release, deployment, requester, now):
    if (
        not candidate
        or failed("candidate", checks)
        or candidate.get("signature_verified") is not True
    ):
        return "blocked"
    if not grant_valid(release, "release", candidate, requester, now):
        return "blocked"
    if (
        not grant_valid(deployment, "deployment", candidate, requester, now)
        or release["reviewer"] == deployment["reviewer"]
    ):
        return "blocked"
    return "eligible for independent review"


def assess(options):
    case = options["scenario"]
    target = {"product": options["product"], "edition": "fixture", "version": "demo-1"}
    source = {
        "kind": options["kind"],
        "provider": options["provider"] if options["kind"] == "vm" else "local",
        "digest": fingerprint(
            [
                target,
                options["kind"],
                options["provider"] if options["kind"] == "vm" else "local",
            ]
        ),
    }
    profile = {
        "target": target,
        "id": "synthetic-L1-v1",
        "rules": {"demo-1": "automated", "demo-2": "manual"},
    }
    original = {
        k: {"profile": profile["id"], "status": "pass", "engine": options["engine"]}
        for k in profile["rules"]
    }
    manual = {
        "demo-2": {
            "record": "fixture review",
            "reviewed": True,
            "accepted": True,
            "digest": fingerprint("fixture review"),
            "target": target,
            "profile": profile["id"],
        }
    }
    if case == "missing evidence":
        manual = {}
    actual = target | {"version": "demo-2"} if case == "wrong version" else target
    rows = benchmark(profile, actual, original, manual)
    package = "fixture-package@demo"
    statuses = {
        "conflict": ["affected", "patched"],
        "unknown": [],
        "no fix": ["affected"],
    }.get(case, ["verified not affected"])
    records = [{"package": package, "status": s} for s in statuses]
    finding = advisory(package, records) | {
        "id": "DEMO-ADVISORY",
        "cvss": None,
        "kev": None,
        "epss": None,
        "package": package,
    }
    finding["review_queue"] = triage(finding)
    evidence = {
        "source": source,
        "target": actual,
        "profile": profile,
        "observations": original,
        "manual": manual,
        "vendor_records": records,
        "sbom": [package],
    }
    ref = fingerprint(evidence)
    action = (
        "review vendor guidance"
        if finding["review_required"]
        else "review manual evidence"
        if any(r["status"] != "pass" for r in rows)
        else "review coverage"
    )
    proposal = recommendation({"action": action, "citations": [ref]}, {ref: evidence})
    plan = {
        "source": source,
        "proposal": proposal,
        "parameters": options,
        "policy": "offline-v1",
    }
    if "test_case" in options:
        plan["recipe"] = recipe(options)
    models = {
        "demo-local": {"kind": "local", "evaluated": True},
        "demo-cloud": {
            "kind": "cloud",
            "evaluated": True,
            "secret_ref": "vault://fixture",
        },
    }
    return {
        "plan": plan,
        "binding": fingerprint(plan),
        "evidence": evidence,
        "checks": rows,
        "advisory": finding,
        "model": {
            "route": route(models, "demo-local"),
            "cloud_allowed": bool(route(models, "demo-cloud")),
            "invoked": False,
        },
    }


def evaluate(options, requester, grant, now):
    report = assess(options)
    plan = report["plan"]
    source = plan["source"]
    candidate = factory(source, plan, grant, requester, now)
    rules = {r["rule"]: r["status"] for r in report["checks"]}
    controls = [{"id": "demo-control", "applicable": True, "required": list(rules)}]
    baseline = {
        "cis": all(s == "pass" for s in rules.values()),
        "cve": not report["advisory"]["review_required"],
        "sbom": True,
    }
    # Missing candidate and runtime observations never inherit baseline results.
    gaps = {
        stage: failed(stage, baseline if stage == "baseline" else {})
        for stage in CHECKS
    }
    alerts = (
        correlate(
            "DEMO-ADVISORY",
            report["advisory"]["package"],
            {source["digest"]: report["evidence"]["sbom"]},
            {"demo-instance": source["digest"]},
        )
        if report["advisory"]["review_required"]
        else []
    )
    report.update(
        {
            "synthetic": True,
            "candidate": candidate,
            "checkpoints": gaps,
            "release": rollout(candidate, {}, None, None, requester, now),
            "deployment": "disabled",
            "rollback_target": source["digest"],
            "framework": "Demo controls only",
            "readiness": readiness(controls, rules),
            "monitoring": {
                "review": alerts,
                **monitoring({"image": source["digest"]}, None, 0, 86400, now),
            },
            "comparison": compare(
                {
                    "digest": source["digest"],
                    "profile": report["evidence"]["profile"]["id"],
                    "ids": [r for r in rules if rules[r] != "pass"],
                    "complete": baseline["cis"],
                    "fresh": True,
                },
                None,
            ),
            "governance": {
                "exception": exception_state(
                    {
                        "owner": "demo",
                        "reason": "fixture",
                        "approved": True,
                        "expires": 0,
                    },
                    now,
                ),
                "model_oversight": "offline only",
                "open_risks": [
                    {"owner": "fixture reviewer", "reason": reason}
                    for reason in gaps["baseline"]
                    + ["live model evaluation outstanding"]
                ],
            },
            "pilot": {
                "production": False,
                "blockers": [
                    "real provider validation",
                    "licensed assessments",
                    "independent acceptance",
                    "recovery rehearsal",
                ],
            },
        }
    )
    return report
