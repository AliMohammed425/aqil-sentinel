"""Phase 2 policy for trusted server-side identity and resource records.

This module never authenticates client input or enables an operational route.
Session and account state must be loaded afresh for each decision.
"""
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum


class Role(StrEnum):
    ADMIN = "Admin"
    ANALYST = "Analyst"
    AUDITOR = "Auditor"


REPORTS = frozenset({"report.view", "report.export"})
INVESTIGATION = REPORTS | {"scan.run", "scan.repeat", "ai.analyze", "rebuild.request"}
ADMINISTRATION = frozenset({"identity.read", "identity.manage", "sso.configure", "models.configure",
                            "scanners.configure", "connections.manage"})
GRANTS = frozenset({"release.approve", "deployment.approve"})
PERMISSIONS = {
    Role.AUDITOR: REPORTS,
    Role.ANALYST: INVESTIGATION,
    Role.ADMIN: INVESTIGATION | ADMINISTRATION | {"rebuild.approve", "rebuild.execute"},
}


@dataclass(frozen=True)
class Account:
    subject: str
    tenant: str
    role: Role
    assets: frozenset[str]
    enabled: bool
    expires: datetime | None = None
    requires_sso: bool = False
    grants: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Session:
    subject: str
    tenant: str
    method: str
    expires: datetime
    mfa_verified: bool
    revoked: bool


def mapped_role(groups: frozenset[str], mapping: dict[str, Role]) -> Role | None:
    """Map verified provider groups using one tenant's approved mapping."""
    roles = {mapping[group] for group in groups if group in mapping}
    if len(roles) != 1:
        return None
    role = roles.pop()
    return role if isinstance(role, Role) else None


def allowed(account: Account, session: Session, *, mode: str, now: datetime,
            action: str, tenant: str, asset: str | None = None,
            target_user: str | None = None, requester: str | None = None) -> bool:
    """Check IAM eligibility only. Workflow approvals remain separate."""
    if not (tenant.strip() and tenant == account.tenant == session.tenant
            and account.subject.strip() and account.subject == session.subject
            and isinstance(account.role, Role) and account.enabled is True
            and session.mfa_verified is True and session.revoked is False):
        return False
    if now.tzinfo is None or session.expires.tzinfo is None or session.expires <= now:
        return False
    if account.expires is not None and (
            account.expires.tzinfo is None or account.expires <= now):
        return False
    if session.method == "local":
        if mode not in ("local", "hybrid") or account.requires_sso is not False:
            return False
    elif session.method != "sso" or mode not in ("sso", "hybrid"):
        return False

    if action in ADMINISTRATION:
        if account.role != Role.ADMIN or asset is not None:
            return False
        if action == "identity.manage":
            return bool(target_user and target_user.strip() and target_user != account.subject)
        return target_user is None

    if not asset or not asset.strip() or asset not in account.assets:
        return False
    if action in GRANTS:
        return bool(account.role == Role.ADMIN and action in account.grants
                    and requester and requester.strip() and requester != account.subject)
    return action in PERMISSIONS[account.role]
