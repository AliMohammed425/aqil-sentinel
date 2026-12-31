from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from backend.access import Account, Role, Session, allowed, mapped_role


NOW = datetime(2026, 12, 30, tzinfo=UTC)
USER = Account("alice", "north", Role.ADMIN, frozenset({"image1"}), True)
SESSION = Session("alice", "north", "local", NOW + timedelta(minutes=1), True, False)


def check(action="report.view", user=USER, session=SESSION, **kwargs):
    params = dict(now=NOW, tenant="north", asset="image1", mode="hybrid")
    return allowed(user, session, action=action, **(params | kwargs))


@pytest.mark.parametrize("role", list(Role))
def test_matrix(role):
    user = replace(USER, role=role)
    for action in ("report.view", "report.export"):
        assert check(action, user)
    for action in ("scan.run", "scan.repeat", "ai.analyze", "rebuild.request"):
        assert check(action, user) == (role != Role.AUDITOR)
    for action in ("rebuild.approve", "rebuild.execute"):
        assert check(action, user) == (role == Role.ADMIN)
    for action in ("sso.configure", "models.configure", "scanners.configure", "connections.manage"):
        assert check(action, user, asset=None) == (role == Role.ADMIN)
    assert check("identity.manage", user, asset=None, target_user="bob") == (role == Role.ADMIN)
    assert not check("identity.manage", user, asset=None, target_user="alice")
    for action in ("evidence.edit", "unknown", "release.approve", "deployment.approve"):
        assert not check(action, user, requester="bob")


def test_independent_grants():
    for grant, other in (("release.approve", "deployment.approve"),
                         ("deployment.approve", "release.approve")):
        user = replace(USER, grants=frozenset({grant}))
        assert check(grant, user, requester="bob")
        assert not check(other, user, requester="bob")
        assert not check(grant, user, requester="alice")
        assert not check(grant, user)
        assert not check(grant, replace(user, role=Role.ANALYST), requester="bob")


def test_scope_and_session():
    assert check()
    for changes in (dict(subject="bob"), dict(tenant="south"), dict(revoked=True),
                    dict(mfa_verified=False), dict(expires=NOW), dict(method="unknown")):
        assert not check(session=replace(SESSION, **changes))
    assert not check(tenant="south")
    assert not check(asset="image2")
    assert not check(asset=None)
    assert not check(user=replace(USER, enabled=False))
    assert not check(user=replace(USER, expires=NOW))
    assert not check(mode="unknown")


def test_sso_policy():
    mandatory = replace(USER, requires_sso=True)
    assert not check(user=mandatory)
    assert not check(mode="sso")
    sso = replace(SESSION, method="sso")
    assert check(user=mandatory, session=sso, mode="sso")
    assert not check(session=sso, mode="local")
    assert not check(session=sso, user=replace(USER, enabled=False))


def test_group_mapping():
    mapping = {"review": Role.AUDITOR, "ops": Role.ANALYST}
    assert mapped_role(frozenset({"review"}), mapping) == Role.AUDITOR
    assert mapped_role(frozenset({"Admin"}), mapping) is None
    assert mapped_role(frozenset(mapping), mapping) is None
