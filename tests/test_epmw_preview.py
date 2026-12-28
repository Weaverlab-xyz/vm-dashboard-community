"""EPM for Windows is a demo-profile preview feature, and every reader of that fact must agree.

Pins: the flag is off by default and demo-only; the router mounts behind it and is admin-only;
the install-wide settings reach EPM-W only through ``epmw_demo`` (never ``epmw_service``, and
never a POV module); a missing setting is refused by name; the secret is hygiene-listed; the
router exposes no write verb.

Runs under pytest, or standalone:
    python tests/test_epmw_preview.py
"""
import asyncio
import glob
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-epmw-preview")


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_flag_is_off_by_default_and_declared():
    assert re.search(r"^\s+epmw_enabled: bool = False", _read("web_dashboard", "config.py"), re.M)
    assert '"epmw_enabled": (' in _read("web_dashboard", "api", "setup.py")


def test_flag_is_demo_only():
    ff = _read("web_dashboard", "services", "feature_flags.py")
    assert '"epmw_enabled"' in ff.split("_DEMO_ONLY = (", 1)[1].split("\n)", 1)[0]


def test_router_is_mounted_behind_the_flag():
    main = _read("web_dashboard", "main.py")
    assert re.search(r'epmw_api\.router,\s*dependencies=\[_feature_gate\("epmw_enabled"\)\]', main)
    assert re.search(r'@app\.get\("/epmw".*?\n\s+dependencies=\[_feature_gate\("epmw_enabled"\)\]',
                     main, re.S)


def test_secret_is_hygiene_listed():
    from web_dashboard.services import secret_hygiene
    assert "epmw_client_secret" in secret_hygiene.SECRET_KEYS


def test_router_is_admin_only_and_has_no_delete():
    src = _read("web_dashboard", "api", "epmw.py")
    routes = re.findall(r"@router\.(get|post|put|patch|delete)\(", src)
    assert routes == ["get", "post", "get", "get", "get", "post", "post"]
    assert src.count("Depends(require_admin)") == len(routes)
    assert "delete" not in routes


def test_only_epmw_demo_reads_install_settings():
    assert "config_service" not in _read("web_dashboard", "services", "epmw_service.py")
    for path in glob.glob(os.path.join(_ROOT, "web_dashboard", "**", "*.py"), recursive=True):
        name = os.path.basename(path)
        if name in ("epmw_demo.py", "epmw.py") or "pov" not in name:
            continue
        assert "epmw_demo" not in open(path, encoding="utf-8").read(), name


def test_target_refuses_by_name(monkeypatch=None):
    from web_dashboard.services import epmw_demo, epmw_service
    orig = epmw_demo._cfg
    try:
        epmw_demo._cfg = lambda k: {"epmw_base_url": "", "epmw_client_id": "i",
                                    "epmw_client_secret": "s"}.get(k, "")
        try:
            epmw_demo.target()
            raise AssertionError("expected a refusal")
        except epmw_service.EpmwError as exc:
            assert "url" in str(exc).lower()
        d = epmw_demo.describe()
        assert d["configured"] is False and d["problem"] and "s" != d["base"]
    finally:
        epmw_demo._cfg = orig


def test_routes_with_a_mocked_service():
    from fastapi import HTTPException
    from web_dashboard.api import epmw as api
    from web_dashboard.services import epmw_demo, epmw_service

    saved = (epmw_demo.target, epmw_service.about, epmw_service.list_computers,
             epmw_service.list_policies, epmw_service.search_events)
    tgt = type("T", (), {"base": "https://x"})()

    async def about(t):
        return {"version": "26.1"}

    async def comps(t):
        return [{"id": "c"}]

    async def pols(t):
        return [{"id": "p"}]

    async def ev(t, hours):
        return {"events": [], "hours_seen": hours}

    try:
        epmw_demo.target = lambda: tgt
        epmw_service.about, epmw_service.list_computers = about, comps
        epmw_service.list_policies, epmw_service.search_events = pols, ev
        assert asyncio.run(api.test_connection(None))["version"] == "26.1"
        ov = asyncio.run(api.overview(None))
        assert ov["computers"] == [{"id": "c"}] and ov["policies"] == [{"id": "p"}]
        assert asyncio.run(api.events(hours=9999, current_user=None))["hours"] == \
            epmw_service.MAX_EVENT_HOURS
        assert asyncio.run(api.events(hours=0, current_user=None))["hours"] == 1

        def boom():
            raise epmw_service.EpmwError("not configured")
        epmw_demo.target = boom
        try:
            asyncio.run(api.overview(None))
            raise AssertionError("expected 409")
        except HTTPException as exc:
            assert exc.status_code == 409

        epmw_demo.target = lambda: tgt

        async def bad(t):
            raise epmw_service.EpmwError("down")
        epmw_service.about = bad
        try:
            asyncio.run(api.test_connection(None))
            raise AssertionError("expected 502")
        except HTTPException as exc:
            assert exc.status_code == 502
    finally:
        (epmw_demo.target, epmw_service.about, epmw_service.list_computers,
         epmw_service.list_policies, epmw_service.search_events) = saved


def test_persona_card_and_docs_exist():
    p = _read("web_dashboard", "services", "personas.py")
    for card in ("itops-epmw-endpoint-estate", "itops-epmw-install-agent",
                 "security-epmw-allow-an-application"):
        assert card in p
    assert '"/epmw#install"' in p.replace("target=", "") or 'target="/epmw#install"' in p
    assert 'target="/epmw#apply"' in p and 'requires_flags=("epmw_enabled",)' in p
    assert os.path.isfile(os.path.join(_ROOT, "docs", "preview", "epmw.md"))
    assert "epmw_enabled" in _read("docs", "preview", "epmw.md")


def test_demo_tenant_feeds_the_pov_code_and_enrollment():
    from web_dashboard.services import epmw_demo, epmw_service, pov_epmw_policy
    vals = {"epmw_base_url": "https://acme-services.pm.beyondtrustcloud.com",
            "epmw_client_id": "i", "epmw_client_secret": "s", "epmw_tenant_id": "T",
            "epmw_installation_id": "I", "epmw_group_id": "G", "epmw_install_key": "KEY",
            "epmw_policy_id": "11111111-1111-1111-1111-111111111111",
            "epmw_assignable_groups": "22222222-2222-2222-2222-222222222222"}
    orig = epmw_demo._cfg
    app_group = "33333333-3333-3333-3333-333333333333"
    try:
        epmw_demo._cfg = lambda k: vals.get(k, "")
        args, key = epmw_demo.enrollment()
        assert key == "KEY" and "TENANTID=T" in args and "INSTALLATIONKEY=KEY" in args
        d = epmw_demo.describe()
        assert d["configured"] and d["install_ready"] and d["write_ready"]
        assert "KEY" not in repr(d)
        p = pov_epmw_policy.plan_for_tenant(
            epmw_demo.tenant(), application_group_id=app_group,
            computer_group_id="22222222-2222-2222-2222-222222222222",
            application={"type": "exe", "file_name": "a.exe"})
        assert p.policy_id == vals["epmw_policy_id"]
        try:
            pov_epmw_policy.plan_for_tenant(
                epmw_demo.tenant(), application_group_id=app_group,
                computer_group_id="44444444-4444-4444-4444-444444444444",
                application={"type": "exe", "file_name": "a.exe"})
            raise AssertionError("a group off the allow-list must be refused")
        except pov_epmw_policy.PovEpmwError:
            pass
        vals["epmw_install_key"] = ""
        assert epmw_demo.describe()["install_ready"] is False
        try:
            epmw_demo.enrollment()
            raise AssertionError("expected a refusal")
        except epmw_service.EpmwError as exc:
            assert "installation key" in str(exc)
    finally:
        epmw_demo._cfg = orig


def test_install_key_is_secret_and_not_on_the_public_run_request():
    from web_dashboard.services import secret_hygiene
    assert "epmw_install_key" in secret_hygiene.SECRET_KEYS
    assert "epmw_enrollment_var" not in _read("web_dashboard", "api", "config_mgmt.py")
    assert "epmw_enrollment_var" in _read("web_dashboard", "api", "epmw.py")
    bundle = _read("web_dashboard", "services", "agent_ansible_bundle.py")
    assert "epmw_demo.enrollment()" in bundle and 'feature_flags.enabled("epmw_enabled"' in bundle


def test_write_routes_with_mocks():
    from fastapi import HTTPException
    from web_dashboard.api import epmw as api
    from web_dashboard.api import config_mgmt
    from web_dashboard.services import epmw_demo, epmw_service, job_service

    vals = {"epmw_base_url": "https://acme-services.pm.beyondtrustcloud.com",
            "epmw_client_id": "i", "epmw_client_secret": "s", "epmw_tenant_id": "T",
            "epmw_installation_id": "I", "epmw_group_id": "G", "epmw_install_key": "KEY",
            "epmw_policy_id": "11111111-1111-1111-1111-111111111111",
            "epmw_assignable_groups": "22222222-2222-2222-2222-222222222222"}
    saved = (epmw_demo._cfg, config_mgmt._run_agent_ansible, job_service.log_audit,
             epmw_service.list_application_groups, epmw_service.list_computer_groups,
             epmw_service.add_application, epmw_service.assign_revision)
    audits, seen = [], []

    async def run(req, db, user):
        seen.append(req)
        return {"job_id": "j1", "status": "queued"}

    async def agroups(t, pid):
        return [{"id": "a", "name": "A"}]

    async def cgroups(t):
        return [{"id": "22222222-2222-2222-2222-222222222222", "name": "ok"},
                {"id": "99999999-9999-9999-9999-999999999999", "name": "no"}]

    async def add(t, pid, gid, app):
        return {"revision_id": "r1"}

    async def assign(t, gid, rev):
        return None

    def expect(code, fn):
        try:
            asyncio.run(fn())
        except HTTPException as exc:
            assert exc.status_code == code, (code, exc.status_code, exc.detail)
        else:
            raise AssertionError(f"expected {code}")

    try:
        epmw_demo._cfg = lambda k: vals.get(k, "")
        config_mgmt._run_agent_ansible = run
        job_service.log_audit = lambda *a, **k: audits.append((a, k))
        epmw_service.list_application_groups, epmw_service.list_computer_groups = agroups, cgroups
        epmw_service.add_application, epmw_service.assign_revision = add, assign
        pt = asyncio.run(api.policy_targets(None))
        assert pt["enabled"] and [g["id"] for g in pt["computer_groups"]] == \
            ["22222222-2222-2222-2222-222222222222"]
        good = dict(application_group_id="33333333-3333-3333-3333-333333333333",
                    computer_group_id="22222222-2222-2222-2222-222222222222",
                    type="exe", file_name="a.exe")
        expect(400, lambda: api.add_application(api.ApplicationRequest(**good), None, None))
        out = asyncio.run(api.add_application(
            api.ApplicationRequest(**good, confirm=True), None, None))
        assert out["assigned"], out
        assert audits and audits[-1][0][2] == "epmw_application_added", audits
        bad = dict(good, computer_group_id="44444444-4444-4444-4444-444444444444")
        expect(409, lambda: api.add_application(
            api.ApplicationRequest(**bad, confirm=True), None, None))

        req = dict(agent_id="ag", connection_id="c", target_id="v", target="10.0.0.5",
                   asset="agent.msi")
        expect(400, lambda: api.install_agent(
            api.InstallRequest(**dict(req, asset="agent.exe")), None, None))
        r = asyncio.run(api.install_agent(api.InstallRequest(**req), None, None))
        assert r["job_id"] == "j1" and seen[-1].epmw_enrollment_var == "installer_arguments"
        assert "KEY" not in repr(seen[-1].model_dump()) and audits[-1][0][2] == \
            "epmw_agent_install_queued"
        vals["epmw_install_key"] = ""
        expect(409, lambda: api.install_agent(api.InstallRequest(**req), None, None))
        vals["epmw_policy_id"] = ""
        assert asyncio.run(api.policy_targets(None))["enabled"] is False
    finally:
        (epmw_demo._cfg, config_mgmt._run_agent_ansible, job_service.log_audit,
         epmw_service.list_application_groups, epmw_service.list_computer_groups,
         epmw_service.add_application, epmw_service.assign_revision) = saved


if __name__ == "__main__":
    fails = 0
    for n, f in sorted(globals().items()):
        if n.startswith("test_") and callable(f):
            try:
                f()
                print("ok  ", n)
            except Exception as e:  # noqa: BLE001
                fails += 1
                print("FAIL", n, "-", repr(e)[:300])
    sys.exit(1 if fails else 0)
