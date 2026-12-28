"""EPM for Windows, slice 4: add an application to a policy group and assign the revision.

Pins: the payload builder refuses what the API cannot create or would over-match; the write
is refused before any request unless the tenant names a policy and the computer group is on
its assignable list; the two writes happen in order with the revision handed on; a failure
after the first write says the application WAS added; the audit entry is written for both
outcomes; the route refuses an unconfirmed request.

Uses a real SQLite database and a mocked httpx. Runs under pytest, or standalone:
    python tests/test_pov_epmw_policy.py
"""
import asyncio
import json
import os
import sys
import uuid
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-epmw-policy")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)
from web_dashboard.services import bt_tenant_service as t  # noqa: E402
from web_dashboard.services import epmw_service as svc  # noqa: E402
from web_dashboard.services import pov_epmw_agent, pov_epmw_policy as pol  # noqa: E402
from tests.test_epmw import _Mock  # noqa: E402

POLICY, AGROUP, CGROUP, OTHER = (str(uuid.uuid4()) for _ in range(4))
REV = str(uuid.uuid4())
APP = {"type": "exe", "description": "putty", "file_name": "putty.exe"}


def _env(db, **opts):
    options = {"policy_id": POLICY, "assignable_groups": CGROUP, **opts}
    made = t.create(db, kind="epmw", name=f"acme-{uuid.uuid4().hex[:8]}",
                    base_url="acme-services.pm.beyondtrustcloud.com", client_id="cid",
                    secret="api-secret", options=options)
    return SimpleNamespace(id="e1", name="poc", epmw_tenant_id=made["id"])


def test_the_payload_refuses_what_the_api_cannot_create_or_would_over_match():
    for bad, word in (({"type": "dll", "file_name": "a"}, "cannot be created"),
                      ({"type": "exe"}, "no matcher"),
                      ({"type": "exe", "file_name": "x" * 300}, "256")):
        try:
            svc.application_payload(bad)
        except svc.EpmwError as exc:
            assert word in str(exc)
        else:
            raise AssertionError("expected a refusal")
    out = svc.application_payload({**APP, "sha256": "ab" * 32, "publisher": " Putty "})
    assert out["Type"] == "exe" and out["FileName"]["Value"] == "putty.exe"
    assert out["FileHashSHA256"]["Value"] == "ab" * 32 and out["Publisher"]["Value"] == "Putty"
    assert out["FileName"]["MatchType"] == "Exact" and out["FileName"]["Disabled"] is False


def test_the_plan_refuses_without_a_policy_an_allow_list_or_an_allowed_group():
    db = d.SessionLocal()
    cases = ((_env(db, policy_id=""), AGROUP, CGROUP, "policy ID"),
             (_env(db, assignable_groups=""), AGROUP, CGROUP, "writing is off"),
             (_env(db), AGROUP, OTHER, "not on this tenant's assignable list"),
             (_env(db), "../etc", CGROUP, "chosen from the lists"),
             (_env(db), AGROUP, CGROUP.upper() + "x", "chosen from the lists"))
    for env, ag, cg, word in cases:
        try:
            pol.plan(db, env, application_group_id=ag, computer_group_id=cg, application=APP)
        except pov_epmw_agent.PovEpmwError as exc:
            assert word in str(exc), (word, str(exc))
        else:
            raise AssertionError(f"expected a refusal: {word}")
    try:
        pol.plan(db, _env(db), application_group_id=AGROUP, computer_group_id=CGROUP,
                 application={"type": "exe"})
    except pov_epmw_agent.PovEpmwError as exc:
        assert "no matcher" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    ok = pol.plan(db, _env(db), application_group_id=AGROUP, computer_group_id=CGROUP.upper(),
                  application=APP)
    assert ok.policy_id == POLICY and ok.computer_group_id == CGROUP
    db.close()


def _handler(calls, *, assign_status=200, revision=REV):
    import httpx

    def handler(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        body = json.loads(req.content) if req.content else None
        calls.append((req.method, req.url.path, body))
        if req.url.path.endswith("/Applications"):
            return httpx.Response(201, json={"revisionId": revision, "created": [{"id": "a1"}]})
        if req.url.path.endswith("/AssignPolicyRevision"):
            return httpx.Response(assign_status, json=REV if assign_status == 200 else {})
        return httpx.Response(404)
    return handler


def test_the_two_writes_run_in_order_and_hand_the_revision_on():
    db = d.SessionLocal()
    p = pol.plan(db, _env(db), application_group_id=AGROUP, computer_group_id=CGROUP,
                 application=APP)
    calls = []
    with _Mock(svc, _handler(calls)):
        out = asyncio.run(pol.execute(p))
    assert out == {"revision_id": REV, "added": True, "assigned": True, "error": ""}
    (m1, p1, b1), (m2, p2, b2) = calls
    assert m1 == m2 == "POST"
    assert p1.endswith(f"/PolicyEditor/v3/Policy/{POLICY}/Windows/ApplicationGroups/Applications")
    edit = b1["ApplicationGroups"]["Edit"][0]
    assert edit["Id"] == AGROUP and edit["Applications"]["Add"][0]["FileName"]["Value"] == "putty.exe"
    assert p2.endswith(f"/v3/Groups/{CGROUP}/AssignPolicyRevision")
    assert b2 == {"policyRevisionId": REV}
    db.close()


def test_a_failure_after_the_first_write_says_the_application_was_added():
    db = d.SessionLocal()
    p = pol.plan(db, _env(db), application_group_id=AGROUP, computer_group_id=CGROUP,
                 application=APP)
    calls = []
    with _Mock(svc, _handler(calls, assign_status=423)):
        out = asyncio.run(pol.execute(p))
    assert out["added"] is True and out["assigned"] is False
    assert "was added" in out["error"] and "prior revision" in out["error"]
    calls2 = []
    with _Mock(svc, _handler(calls2, revision="")):
        none = asyncio.run(pol.execute(p))
    assert none["added"] is True and "no revision id" in none["error"] and len(calls2) == 1
    import httpx

    def refuse(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        return httpx.Response(403, json={})
    with _Mock(svc, refuse):
        first = asyncio.run(pol.execute(p))
    assert first["added"] is False and first["error"]
    db.close()


def test_the_audit_entry_is_written_for_success_and_for_an_incomplete_write():
    from web_dashboard.services import job_service
    seen = []
    saved = job_service.log_audit
    job_service.log_audit = lambda db, actor, action, **kw: seen.append((actor, action, kw))
    try:
        env = SimpleNamespace(name="poc")
        p = pol.Plan(target=None, policy_id=POLICY, application_group_id=AGROUP,
                     computer_group_id=CGROUP, application=APP, tenant_name="acme")
        pol.audit(None, env, p, {"revision_id": REV, "added": True, "assigned": True,
                                 "error": ""}, actor="me")
        pol.audit(None, env, p, {"revision_id": REV, "added": True, "assigned": False,
                                 "error": "x"}, actor="me")
    finally:
        job_service.log_audit = saved
    assert [a[1] for a in seen] == ["pov_epmw_application_added",
                                    "pov_epmw_application_write_incomplete"]
    assert seen[0][2]["details"]["policy_id"] == POLICY and seen[0][2]["target_vm"] == "poc"


def test_the_route_refuses_an_unconfirmed_request_and_audits_after_executing():
    from fastapi import HTTPException
    from web_dashboard.api import pov_epmw
    body = pov_epmw.ApplicationRequest(application_group_id=AGROUP, computer_group_id=CGROUP,
                                       type="exe", file_name="putty.exe", confirm=False)
    try:
        asyncio.run(pov_epmw.add_epmw_application("e1", body, db=None, current_user=None))
    except HTTPException as exc:
        assert exc.status_code == 400 and "confirm" in exc.detail
    else:
        raise AssertionError("expected a refusal")
    body.confirm = True
    order = []
    env = SimpleNamespace(name="poc")
    p = SimpleNamespace()

    async def fake_execute(plan):
        order.append("execute")
        return {"revision_id": REV, "added": True, "assigned": True, "error": ""}
    saved = (pov_epmw._plan, pol.execute, pol.audit)
    pov_epmw._plan = lambda db, eid, payload: (env, p)
    pol.execute = fake_execute
    pol.audit = lambda db, e, plan, result, actor="": order.append("audit")
    try:
        out = asyncio.run(pov_epmw.add_epmw_application(
            "e1", body, db=None, current_user=SimpleNamespace(username="me")))
        assert out == {"revision_id": REV, "added": True, "assigned": True}
        assert order == ["execute", "audit"]

        async def failing(plan):
            return {"revision_id": "", "added": False, "assigned": False, "error": "no"}
        pol.execute = failing
        try:
            asyncio.run(pov_epmw.add_epmw_application(
                "e1", body, db=None, current_user=SimpleNamespace(username="me")))
        except HTTPException as exc:
            assert exc.status_code == 502 and exc.detail == "no"
        else:
            raise AssertionError("expected a 502")
    finally:
        pov_epmw._plan, pol.execute, pol.audit = saved


def test_the_policy_targets_route_offers_only_assignable_groups():
    from web_dashboard.api import pov_epmw
    db = d.SessionLocal()
    env = _env(db)
    tenant = pov_epmw_agent.tenant_for_env(db, env)
    saved = (pov_epmw._target, pov_epmw._tenant, svc.list_application_groups,
             svc.list_computer_groups)

    async def ags(target, policy_id):
        return [{"id": AGROUP, "name": "Allowed apps"}]

    async def cgs(target):
        return [{"id": CGROUP, "name": "Lab"}, {"id": OTHER, "name": "Production"}]
    pov_epmw._target = lambda db_, eid: object()
    pov_epmw._tenant = lambda db_, eid: tenant
    svc.list_application_groups, svc.list_computer_groups = ags, cgs
    try:
        out = asyncio.run(pov_epmw.epmw_policy_targets("e1", db=None, current_user=None))
        assert out["enabled"] is True
        assert [g["id"] for g in out["computer_groups"]] == [CGROUP]
        off = pov_epmw_agent.tenant_for_env(db, _env(db, assignable_groups=""))
        pov_epmw._tenant = lambda db_, eid: off
        assert asyncio.run(pov_epmw.epmw_policy_targets("e1", db=None, current_user=None)) == \
            {"enabled": False, "application_groups": [], "computer_groups": []}
    finally:
        (pov_epmw._target, pov_epmw._tenant, svc.list_application_groups,
         svc.list_computer_groups) = saved
    db.close()


def test_the_lists_read_defensively():
    import httpx

    def handler(req):
        if req.url.path.endswith("/oauth/connect/token"):
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if "ApplicationGroups" in req.url.path:
            return httpx.Response(200, json=[{"Id": AGROUP, "Name": "A"}, {"name": "no id"}, 3])
        return httpx.Response(200, text="not json")
    target = svc.target_from_tenant(SimpleNamespace(
        name="a", base_url="https://x.example", client_id="c", secret="s"))
    with _Mock(svc, handler):
        assert asyncio.run(svc.list_application_groups(target, POLICY)) == \
            [{"id": AGROUP, "name": "A"}]
        assert asyncio.run(svc.list_computer_groups(target)) == []


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print("FAIL", name, "-", repr(exc))
    sys.exit(1 if failed else 0)
