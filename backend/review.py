"""Scoped evidence review. Tool names and routing are fixed by the server."""

import json
from types import SimpleNamespace

from fastapi import APIRouter, HTTPException, Request
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from . import exercises, gateway, identity, skill_examples, skills
from .assessment import fingerprint
from .intelligence import Inquiry, lookup
from .model_policy import evaluate, permitted, registry, suggest
from .security import audit, digest

router = APIRouter(prefix="/api/v1/review", tags=["Evidence review"])
TOOLS = skills.TOOLS


class Analysis(skills.Inputs):
    skill: skills.Reference | None = None


@router.get("/skills")
def library(request: Request, store: identity.Store):
    with store.begin() as db:
        exercises.principal(db, request, "ai.analyze")
        entries = skills.catalog()
        return {
            "skills": entries,
            "examples": skill_examples.examples(entries),
            "operations_enabled": False,
        }


def limited(db, user, operation):
    if not identity.rate(db, "review:" + operation + ":" + user.username, 12, 60):
        raise HTTPException(429)


@router.post("/advisories")
def intelligence(body: Inquiry, request: Request, store: identity.Store):
    with store.begin() as db:
        user = exercises.principal(db, request, "report.view")
        limited(db, user, "lookup")
        audit(db, user.username, "review.advisory", body.cve)
    return lookup(body)


@router.get("/models")
def models(request: Request, store: identity.Store):
    with store.begin() as db:
        user = exercises.principal(db, request, "ai.analyze")
        settings, stamp = registry()
        admin = user.role == "Admin"
        rows = []
        for p in settings.values():
            if admin or permitted(p):
                item = {
                    "name": p.name,
                    "version": p.version,
                    "kind": p.kind,
                    "available": permitted(p),
                }
                if admin:
                    item.update(
                        timeout_s=p.timeout_s,
                        max_tokens=p.max_tokens,
                        credential_configured=bool(p.secret_ref),
                        evaluation=p.evaluation,
                        risk_review=p.risk_review,
                    )
                rows.append(item)
        return {
            "local_only": True,
            "fallback": False,
            "profiles": rows,
            "revision": stamp if admin else None,
        }


def select(name):
    profiles, stamp = registry()
    profile = profiles.get(name)
    if not profile or not permitted(profile):
        raise HTTPException(403, "Model unavailable")
    return profile, stamp


@router.post("/models/{name}/evaluate")
def evaluate_model(name: identity.Name, request: Request, store: identity.Store):
    with store.begin() as db:
        user = exercises.principal(db, request, "models.configure")
        limited(db, user, "evaluate")
        audit(db, user.username, "model.evaluate.request", name)
    try:
        profile, stamp = select(name)
        count = evaluate(profile)
    except HTTPException:
        with store.begin() as db:
            audit(db, user.username, "model.evaluate.denied", name)
        raise
    with store.begin() as db:
        user = exercises.principal(db, request, "models.configure")
        audit(db, user.username, "model.evaluate.complete", name)
    return {
        "name": name,
        "revision": stamp,
        "checks": count,
        "version": profile.version,
    }


def scoped(db, request, artifact):
    user = exercises.principal(db, request, "ai.analyze")
    if artifact not in json.loads(user.assets):
        raise HTTPException(404, "Artifact unavailable")
    if db.dialect.name != "postgresql":
        raise HTTPException(503, "PostgreSQL required")
    return user


def collect(db, user, request, artifact):
    evidence = {}
    for tool in TOOLS:
        grant = gateway.issue(db, user, request, artifact, tool)
        hashed = digest("aqil-mcp:" + grant["token"])
        result = gateway.dispatch(
            db,
            SimpleNamespace(tool=tool),
            hashed,
            "tools/call",
            {"name": tool, "arguments": {}},
        )
        db.execute(
            text("DELETE FROM mcp_grants WHERE digest=:token"), {"token": hashed}
        )
        data = skills.read(tool, result, artifact)
        audit(db, user.username, "review.read." + tool, artifact)
        evidence[tool] = data
    return evidence


def summarize(records):
    scans = records["cat.list"] or []
    cves = records["cve.list"] or []
    refs = {r["id"] for r in records["evidence.list"] or []}
    gaps = []
    if not scans:
        gaps.append("No CIS-CAT assessment returned")
    elif scans[0]["outcome"] != "completed" or scans[0]["evidence_id"] not in refs:
        gaps.append("Latest CIS-CAT completion or supporting evidence unverified")
    if not cves:
        gaps.append("No CVE records returned. Coverage unknown")
    if not refs:
        gaps.append("Evidence unavailable")
    if any(len(records[t] or []) >= 25 for t in TOOLS[1:]):
        gaps.append("History may be truncated")
    return gaps


@router.post("/analysis")
def analyze(body: Analysis, request: Request, store: identity.Store):
    artifact = str(body.artifact)
    user = None
    try:
        with store.begin() as db:
            user = scoped(db, request, artifact)
            limited(db, user, "analysis")
            skill = skills.resolve(body.skill)
            ref = skills.reference(skill)
            if list(skill["tools"]) != [tool + "@1" for tool in TOOLS]:
                raise HTTPException(403, "Tool policy changed")
            records = collect(db, user, request, artifact)
            audit(db, user.username, "analysis.request", body.model)
            audit(db, user.username, "skill.review", ref["sha256"])
    except HTTPException as exc:
        if user is not None:
            with store.begin() as db:
                audit(db, user.username, "skill.denied", str(exc.status_code))
        raise
    except SQLAlchemyError:
        raise HTTPException(503, "Scoped evidence unavailable") from None
    gaps = summarize(records)
    cves = records["cve.list"] or []
    # Only aggregate observations cross the local socket. Never send raw reports,
    # URLs, identities, grant tokens, package strings, or artifact identifiers.
    facts = {
        "vendor_review": bool(cves),
        "coverage_missing": bool(gaps),
        "reports": len(records["cat.list"] or []),
        "finding_count": len(cves),
    }
    action = "review vendor guidance" if cves else "review coverage"
    try:
        profile, stamp = (None, None) if body.model == "rules" else select(body.model)
        if profile:
            evaluate(profile)
            # Evaluation may outlast an assignment. Check again before sharing aggregates.
            with store.begin() as db:
                if scoped(db, request, artifact).username != user.username:
                    raise HTTPException(403)
                if select(body.model)[1] != stamp:
                    raise HTTPException(409, "Model policy changed")
        proposal = suggest(facts, action, profile)
        if proposal != {"action": action, "citations": [fingerprint(facts)]}:
            raise HTTPException(502, "Unsupported recommendation")
    except HTTPException:
        with store.begin() as db:
            audit(db, user.username, "analysis.denied", body.model)
        raise
    steps = []
    if cves:
        steps.append(
            {
                "action": "review vendor guidance",
                "tool": "cve.list",
                "citation": fingerprint(cves),
            }
        )
    if gaps:
        steps.append(
            {
                "action": "review coverage",
                "tool": "cat.list",
                "citation": fingerprint(records["cat.list"]),
            }
        )
    with store.begin() as db:
        current = scoped(db, request, artifact)
        if skills.resolve(body.skill) != skill:
            raise HTTPException(409, "Skill changed")
        if current.username != user.username:
            raise HTTPException(403)
        if profile and select(body.model)[1] != stamp:
            raise HTTPException(409, "Model policy changed")
        audit(
            db,
            current.username,
            "analysis.completed",
            fingerprint(
                {
                    "skill": ref,
                    "artifact": artifact,
                    "model": body.model,
                    "records": records,
                    "proposal": proposal,
                }
            ),
        )
    return {
        "artifact": artifact,
        "skill": ref,
        "tool_versions": skill["tools"],
        "source_digests": {name: fingerprint(value) for name, value in records.items()},
        "model": body.model,
        "version": profile.version if profile else "rules-v1",
        "policy": stamp,
        "steps": steps,
        "facts": facts,
        "proposal": proposal,
        "gaps": gaps,
        "tools": list(TOOLS),
        "evidence": records,
        "evidence_sha256": fingerprint(records),
        "human_review_required": True,
        "operations_enabled": False,
    }
