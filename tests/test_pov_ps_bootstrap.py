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


# -- service helpers, against the fake client ---------------------------------------

class _Resp:
    def __init__(self, code, body):
        self.status_code = code
        self._body = body
        self.text = str(body)

    def json(self):
        return self._body


class FakeClient:
    """Minimal stand-in for the signed-in httpx client. Not shared with
    test_ps_api_credentials, whose import stubs the settings module globally."""

    def __init__(self, *, flat=None, pages=None, status=None):
        self.flat, self.pages, self.status = flat or {}, pages or {}, status or {}
        self.posts = []
        self.headers = {}

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, path, params=None):
        if path in self.flat:
            return _Resp(200, self.flat[path])
        return _Resp(200, (self.pages.get(path) or [[]])[0])

    async def post(self, path, json=None, **kw):
        self.posts.append((path, json))
        if path == "Auth/Connect/Token":
            return _Resp(200, {"access_token": "tok"})
        return _Resp(self.status.get(path, 200), {})


async def _noop(*a, **k):
    return None


def _install(client):
    ps_api_service._list_client = lambda *a, **k: client
    ps_api_service._sign_in = _noop
    ps_api_service._sign_out = _noop
    return client


def test_ensure_user_group_finds_before_creating():
    client = _install(FakeClient(pages={"UserGroups": [[{"GroupID": 3, "Name": "Ops"}]]}))
    out = _run(ps_api_service.ensure_user_group("ops"))
    assert out == {"id": 3, "name": "ops", "created": False}
    assert [p for p, _ in client.posts if p == "UserGroups"] == []


def test_ensure_user_group_creates_and_refuses():
    client = _install(FakeClient(pages={"UserGroups": [[]]}))
    out = _run(ps_api_service.ensure_user_group("Fresh"))
    assert out["created"] is True
    assert [j["GroupName"] for p, j in client.posts if p == "UserGroups"] == ["Fresh"]
    _install(FakeClient(pages={"UserGroups": [[]]}, status={"UserGroups": 403}))
    for name in ("Fresh", ""):
        try:
            _run(ps_api_service.ensure_user_group(name))
        except ps_api_service.PSApiError:
            pass
        else:
            raise AssertionError("expected PSApiError")


def test_ensure_directory_exists_creates_and_refuses():
    wg = {"Workgroups": [{"Name": "POV", "ID": 5}],
          "Platforms": [{"Name": "Active Directory", "PlatformID": 25}]}
    client = _install(FakeClient(flat={**wg, "Directories": [{"DomainName": "a.test",
                                                              "DirectoryID": 9}]}))
    out = _run(ps_api_service.ensure_directory(
        workgroup="POV", domain="A.test", functional_account_id=1))
    assert out["created"] is False and out["id"] == 9
    client = _install(FakeClient(flat={**wg, "Directories": []}))
    out = _run(ps_api_service.ensure_directory(
        workgroup="POV", domain="b.test", functional_account_id=1, port=636, use_ssl=True))
    assert out["created"] is True
    (path, body), = [(p, j) for p, j in client.posts if p.endswith("/Directories")]
    assert path == "Workgroups/5/Directories" and body["Port"] == 636 and body["UseSSL"]
    # Both required by the API; without PlatformID the tenant answers "Platform not found: 0".
    assert body["PlatformID"] == 25 and body["NetBiosName"] == "B"
    _install(FakeClient(flat={**wg, "Directories": []},
                        status={"Workgroups/5/Directories": 400}))
    for domain in ("c.test", ""):
        try:
            _run(ps_api_service.ensure_directory(
                workgroup="POV", domain=domain, functional_account_id=1))
        except ps_api_service.PSApiError:
            pass
        else:
            raise AssertionError("expected PSApiError")


def test_apply_directory_and_functional_account_outcomes():
    db = d.SessionLocal()
    env = _env(db)
    orig = (ps_api_service.ensure_directory, pov_functional_account.ensure)
    state = {"fail": False}

    async def _dir(**kw):
        if state["fail"]:
            raise ps_api_service.PSApiError("POST failed (400)")
        return {"id": 1, "domain": kw["domain"], "created": True}

    async def _fa(db_, env_, fam, api=None):
        if fam == "linux":
            raise pov_functional_account.FunctionalAccountError("guests disagree")
        raise RuntimeError("boom")

    ps_api_service.ensure_directory = _dir
    pov_functional_account.ensure = _fa
    opts = {"domain": "a.test", "workgroup": "POV", "functional_account_id": 4}
    try:
        ok = _run(b.apply(db, env, ["directories", "functional_accounts"], opts))
        state["fail"] = True
        bad = _run(b.apply(db, env, ["directories"], opts))
    finally:
        ps_api_service.ensure_directory, pov_functional_account.ensure = orig
    got = {r["key"]: r["status"] for r in ok["results"]}
    assert got["directories"] == "created"
    assert got["functional_accounts:linux"] == "failed"
    assert got["functional_accounts:windows"] == "failed"
    assert bad["results"][0]["status"] == "failed"


def test_apply_creates_the_ad_functional_account_from_a_typed_login():
    db = d.SessionLocal()
    env = _env(db)
    orig = (ps_api_service.get_platform_id,
            ps_api_service.create_functional_account_on_platform,
            ps_api_service.ensure_directory)
    seen = {}

    async def _pid(name, tenant=None):
        seen["platform"] = name
        return 12

    async def _fa(**kw):
        seen["fa"] = kw
        return 77

    async def _dir(**kw):
        seen["dir"] = kw
        return {"id": 1, "domain": kw["domain"], "created": True}

    ps_api_service.get_platform_id = _pid
    ps_api_service.create_functional_account_on_platform = _fa
    ps_api_service.ensure_directory = _dir
    opts = {"domain": "a.test", "workgroup": "POV",
            "ad_username": "svc@a.test", "ad_password": "s3cret"}
    try:
        out = _run(b.apply(db, env, ["directories"], opts))
        partial = _run(b.apply(db, env, ["directories"], {**opts, "ad_password": ""}))
    finally:
        (ps_api_service.get_platform_id,
         ps_api_service.create_functional_account_on_platform,
         ps_api_service.ensure_directory) = orig
    got = {r["key"]: r["status"] for r in out["results"]}
    assert got == {"functional_accounts:ad": "created", "directories": "created"}
    assert seen["platform"] == b.AD_PLATFORM
    assert seen["fa"]["account_name"] == "svc@a.test"
    assert seen["dir"]["functional_account_id"] == 77
    # The password reaches Password Safe and nothing the operator sees.
    assert "s3cret" not in repr(out)
    assert partial["results"][0]["status"] == "skipped"


def test_plan_refuses_an_unreachable_tenant():
    db = d.SessionLocal()
    env = _env(db)
    orig = ps_api_service.read_config_inventory

    async def _read(tenant=None):
        return {"reachable": False, "detail": "could not sign in"}

    ps_api_service.read_config_inventory = _read
    try:
        _run(b.plan(db, env))
    except b.PsConfigError as exc:
        assert "sign in" in str(exc)
    else:
        raise AssertionError("expected PsConfigError")
    finally:
        ps_api_service.read_config_inventory = orig


# -- the routes ---------------------------------------------------------------------

def _api(db, env):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_dashboard.api import pov as pov_api
    from web_dashboard.api import pov_wiring  # noqa: F401  (registers the routes)
    from web_dashboard.api.auth import get_current_user

    class _Op:
        username = "tester"
        is_admin = True
        is_effective_admin = True
        effective_permissions_dict = {}
        accessor_env_id = None
        pov_env_ids_list = []

    app = FastAPI()
    app.include_router(pov_api.router)
    app.dependency_overrides[get_current_user] = lambda: _Op()
    app.dependency_overrides[d.get_db] = lambda: db
    return TestClient(app, raise_server_exceptions=False)


def test_routes_plan_apply_and_refusals():
    db = d.SessionLocal()
    env = _env(db)
    client = _api(db, env)
    orig = (ps_api_service.read_config_inventory, ps_api_service.ensure_user_group)

    async def _read(tenant=None):
        return _inv(user_groups=_empty())

    async def _group(name, desc, tenant=None):
        return {"id": 1, "name": name, "created": True}

    ps_api_service.read_config_inventory = _read
    ps_api_service.ensure_user_group = _group
    try:
        base = f"/api/pov/managed/{env.id}/ps-config"
        assert client.post("/api/pov/managed/nope/ps-config/plan").status_code == 404
        assert client.post("/api/pov/managed/nope/ps-config/bootstrap",
                           json={"keys": ["user_groups"]}).status_code == 404
        plan = client.post(f"{base}/plan")
        assert plan.status_code == 200, plan.text
        assert {i["key"]: i["needed"] for i in plan.json()["items"]}["user_groups"]
        assert client.post(f"{base}/bootstrap", json={"keys": []}).status_code == 422
        res = client.post(f"{base}/bootstrap",
                          json={"keys": ["user_groups"], "options": {"groups": ["X"]}})
        assert res.status_code == 200, res.text
        assert res.json()["results"][0]["status"] == "created"
        env.ps_tenant_id = None
        db.commit()
        assert client.post(f"{base}/plan").status_code == 409
        assert client.post(f"{base}/bootstrap",
                           json={"keys": ["user_groups"]}).status_code == 409
    finally:
        ps_api_service.read_config_inventory, ps_api_service.ensure_user_group = orig


def test_a_created_or_existing_directory_is_marked_and_a_failure_is_not():
    db = d.SessionLocal()
    env = _env(db)
    orig = ps_api_service.ensure_directory
    state = {"fail": True}

    async def _dir(**kw):
        if state["fail"]:
            raise ps_api_service.PSApiError("POST failed (400)")
        return {"id": 1, "domain": kw["domain"], "created": True}

    ps_api_service.ensure_directory = _dir
    opts = {"domain": "a.test", "workgroup": "POV", "functional_account_id": 4}
    try:
        _run(b.apply(db, env, ["directories"], opts))
        assert b.describe(env)["ps_setup"]["directories"] is False
        state["fail"] = False
        _run(b.apply(db, env, ["directories"], opts))
    finally:
        ps_api_service.ensure_directory = orig
    got = b.describe(env)
    assert got["ps_setup"]["directories"] is True
    assert got["ps_setup_domain"] == "a.test"
    b.forget(db, env, "directories")
    assert b.describe(env)["ps_setup"]["directories"] is False
    db.close()


def test_only_the_optional_steps_can_be_told_not_needed_and_it_undoes():
    db = d.SessionLocal()
    env = _env(db)
    b.set_needed(db, env, "domain", False)
    assert b.optouts(env) == ["domain"]
    assert b.describe(env)["setup_optout"] == ["domain"]
    b.set_needed(db, env, "domain", False)
    assert b.optouts(env) == ["domain"], "repeating it must not duplicate"
    b.set_needed(db, env, "domain", True)
    assert b.optouts(env) == []
    try:
        b.set_needed(db, env, "wireup", False)
    except Exception as e:  # noqa: BLE001
        assert "optional" in str(e).lower() or "wireup" in str(e)
    else:
        raise AssertionError("a required step must not be skippable")
    db.close()


def test_the_needed_route_toggles_and_refuses_a_required_step():
    db = d.SessionLocal()
    env = _env(db)
    client = _api(db, env)
    url = f"/api/pov/managed/{env.id}/setup"
    res = client.post(f"{url}/domain_accounts/needed", json={"needed": False})
    assert res.status_code == 200, res.text
    assert "domain_accounts" in res.json()["environment"]["setup_optout"]
    res = client.post(f"{url}/domain_accounts/needed", json={"needed": True})
    assert res.json()["environment"]["setup_optout"] == []
    assert client.post(f"{url}/wireup/needed", json={"needed": False}).status_code == 422
    assert client.post("/api/pov/managed/nope/setup/domain/needed",
                       json={"needed": False}).status_code == 404
    db.close()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
