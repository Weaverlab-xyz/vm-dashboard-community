"""Creating what the Password Safe API allows on a bare POV tenant, and the read fix.

Pinned here:

  * **Password policies are read from ``PasswordRules``**, falling back to the old path only
    on a 404, so a real collection no longer reads as "no API".
  * **plan() writes nothing** and flags only the missing/short items.
  * **apply() is per-item**: one failure does not stop the others, and a second run reports
    ``exists`` rather than minting duplicates.
  * A directory without its domain/workgroup/account is **skipped**, not guessed at.

No network: ``ps_api_service`` is faked at the module boundary.

Runs under pytest, or standalone:
    python tests/test_pov_ps_bootstrap.py
"""
import asyncio
import os
import sys
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-ps-bootstrap")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import (bt_tenant_service, pov_env_service,  # noqa: E402
                                    pov_functional_account, pov_ps_bootstrap as b,
                                    ps_api_service)


def _env(db):
    t = bt_tenant_service.create(
        db, kind="password_safe", name=f"ps-{uuid.uuid4().hex[:8]}",
        base_url="acme.ps.beyondtrustcloud.com", client_id="cid", secret="shh",
        options={"api_account_name": "psapi", "workgroup": "POV"}, created_by="t")
    env = d.PovEnvironment(platform="skytap", name=f"poc-{uuid.uuid4().hex[:8]}",
                           platform_environment_id="sky-1",
                           status=pov_env_service.STATUS_ACTIVE, ps_tenant_id=t["id"])
    db.add(env)
    db.commit()
    return env


def _inv(**over):
    base = {"reachable": True, "detail": ""}
    for key, n in {"workgroups": 1, "access_policies": 2, "password_policies": 2,
                   "functional_accounts": 2, "directories": 1, "managed_systems": 5,
                   "user_groups": 2, "smart_rules": 1}.items():
        base[key] = {"state": ps_api_service.PROBE_OK,
                     "rows": [{"ID": i} for i in range(n)], "detail": ""}
    base.update(over)
    return base


def _empty():
    return {"state": ps_api_service.PROBE_OK, "rows": [], "detail": ""}


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_plan_flags_only_gaps_and_writes_nothing():
    db = d.SessionLocal()
    env = _env(db)
    orig = (ps_api_service.read_config_inventory, ps_api_service.ensure_user_group)
    calls = []

    async def _read(tenant=None):
        return _inv(directories=_empty())

    async def _boom(*a, **k):
        calls.append(a)

    ps_api_service.read_config_inventory = _read
    ps_api_service.ensure_user_group = _boom
    try:
        out = _run(b.plan(db, env))
    finally:
        ps_api_service.read_config_inventory, ps_api_service.ensure_user_group = orig
    needed = {i["key"]: i["needed"] for i in out["items"]}
    assert needed == {"functional_accounts": False, "user_groups": False,
                      "directories": True}
    assert calls == []


def test_apply_continues_past_a_failure_and_skips_incomplete_directory():
    db = d.SessionLocal()
    env = _env(db)
    orig = (ps_api_service.ensure_user_group, pov_functional_account.ensure)

    async def _group(name, desc, tenant=None):
        if name == "Bad":
            raise ps_api_service.PSApiError("POST UserGroups failed (403)")
        return {"id": 1, "name": name, "created": name == "New"}

    async def _fa(db_, env_, fam, api=None):
        return {"account_name": "root", "created": False}

    ps_api_service.ensure_user_group = _group
    pov_functional_account.ensure = _fa
    try:
        out = _run(b.apply(db, env, ["user_groups", "functional_accounts", "directories"],
                           {"groups": ["Bad", "New", "Old"]}))
    finally:
        ps_api_service.ensure_user_group, pov_functional_account.ensure = orig
    got = {r["key"]: r["status"] for r in out["results"]}
    assert got["user_groups:Bad"] == "failed"
    assert got["user_groups:New"] == "created"
    assert got["user_groups:Old"] == "exists"
    assert got["functional_accounts:linux"] == "exists"
    assert got["directories"] == "skipped"


def test_password_policies_fall_back_only_on_404():
    seen = []

    async def _probe(client, path, **kw):
        seen.append(path)
        if path == "PasswordRules":
            return {"state": ps_api_service.PROBE_UNAVAILABLE, "rows": [], "detail": ""}
        return {"state": ps_api_service.PROBE_OK, "rows": [{"ID": 1}], "detail": ""}

    class _C:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

    async def _noop(*a, **k):
        return None

    orig = (ps_api_service._probe, ps_api_service._list_client,
            ps_api_service._sign_in, ps_api_service._sign_out)
    ps_api_service._probe = _probe
    ps_api_service._list_client = lambda tenant=None: _C()
    ps_api_service._sign_in = _noop
    ps_api_service._sign_out = _noop
    try:
        out = _run(ps_api_service.read_config_inventory())
    finally:
        (ps_api_service._probe, ps_api_service._list_client,
         ps_api_service._sign_in, ps_api_service._sign_out) = orig
    assert "PasswordRules" in seen and "PasswordPolicies" in seen
    assert out["password_policies"]["state"] == ps_api_service.PROBE_OK


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
