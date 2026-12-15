"""A domain for a cloud POV: a small domain controller of its own, promoted on demand.

Pinned here:

  * **Names**: a default domain per POV that is valid, distinct and has a NetBIOS name Windows
    accepts; a bad name and a POV with no controller are refused; a built domain cannot be renamed.
  * **The build runs in order** (promote, the POV's accounts, joins, the Password Safe directory,
    the accounts hand-over), the controller is never a member, Linux is ignored, and **secrets
    travel as config-key NAMES only**.
  * **Every stage is recorded when it finishes**: a second run does nothing, a failed promotion
    records nothing, a member that fails to join does not stop the others, and a directory that
    fails after its functional account was minted reuses that account on retry.
  * **Teardown** removes the directory then its functional account, and says so when it cannot.
  * **The controller keeps out of the local-account paths** (functional account, vendor account,
    Password Safe onboarding) while staying in the control node's address list.
  * The built-in plays exist, are registered and keep their secrets out of the log.
  * The ``domain-controller`` role is Windows-only and at most one per template.

Real SQLite; the agent and Password Safe are faked. No network.

Runs under pytest, or standalone:
    python tests/test_pov_domain.py
"""
import asyncio
import contextlib
import os
import sys
import tempfile
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="pov-domain-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-domain")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

import yaml  # noqa: E402

from web_dashboard.services import (agent_ansible_bundle, pov_ad_accounts as ad,  # noqa: E402
                                    pov_cell_roles, pov_cloud_template_service, pov_domain as dom,
                                    pov_env_service, pov_vendor_credentials,
                                    pov_windows_functional, pov_wireup, ps_api_service)

DOMAIN = "corp.example.com"
PS = {"api": {"base": "ps.example"}, "label": "ps", "workgroup_id": "7"}


def _name(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _env(db):
    env = d.PovEnvironment(platform="aws", name=_name("poc"),
                           platform_environment_id=_name("povenv"),
                           status=pov_env_service.STATUS_ACTIVE, ps_tenant_id="t-ps")
    db.add(env)
    db.commit()
    return env


def _vm(db, env, name, *, os_family="windows", ip="10.8.0.10", role=None, system="55"):
    row = d.PovEnvironmentVM(environment_id=env.id, platform_vm_id=_name("vm"), name=name,
                             os_family=os_family, private_ip=ip, cell_role=role,
                             ps_managed_system_id=system)
    db.add(row)
    db.commit()
    return row


def _domain(db):
    """A DC, two member servers and a Linux box that must be ignored."""
    env = _env(db)
    dc = _vm(db, env, "dc01", ip="10.8.0.1", role=pov_cell_roles.DOMAIN_CONTROLLER, system="61")
    web = _vm(db, env, "web01", ip="10.8.0.2", system="62")
    app = _vm(db, env, "app01", ip="10.8.0.3", system="63")
    _vm(db, env, "lin01", os_family="linux", ip="10.8.0.4", system="64")
    return env, dc, web, app


# ── names ────────────────────────────────────────────────────────────────────

def test_the_default_domain_is_valid_distinct_and_has_a_netbios_name():
    db = d.SessionLocal()
    a, b = _env(db), _env(db)
    for env in (a, b):
        name = dom.default_domain(env)
        assert ad._DOMAIN_RE.match(name), name
        assert name.endswith(".lab") and not name.endswith(".local")
        nb = dom.netbios_name(name)
        assert nb == nb.upper() and 1 <= len(nb) <= 15
    assert dom.default_domain(a) != dom.default_domain(b)
    assert len(dom.netbios_name("averyveryverylonglabelname.example")) == 15
    db.close()


def test_configure_needs_a_controller_a_good_name_and_never_renames_a_built_domain():
    db = d.SessionLocal()
    bare = _env(db)
    _vm(db, bare, "web01")
    try:
        dom.configure(db, bare)
        raise AssertionError("a POV with no controller was configured")
    except dom.DomainBuildError as exc:
        assert "domain-controller role" in str(exc)

    env, dc, *_ = _domain(db)
    try:
        dom.configure(db, env, domain="not a domain")
        raise AssertionError("a bad name was accepted")
    except dom.DomainBuildError as exc:
        assert "DNS name" in str(exc)
    cfg = dom.configure(db, env)
    assert cfg == {"domain": dom.default_domain(env), "netbios": dom.netbios_name(cfg["domain"]),
                   "dc": dc.platform_vm_id}
    assert dom.configure(db, env, domain=DOMAIN)["domain"] == DOMAIN, "free until it is built"
    dom._mark(db, env, promoted=True)
    try:
        dom.configure(db, env, domain="other.example.com")
        raise AssertionError("a built domain was renamed")
    except dom.DomainBuildError as exc:
        assert "cannot be renamed" in str(exc)
    assert dom.configure(db, env, domain=DOMAIN)["domain"] == DOMAIN, "same name is fine"
    info = dom.describe(env)["domain_build"]
    assert info["promoted"] and info["domain"] == DOMAIN and info["joined"] == 0
    db.close()


def test_the_safe_mode_password_is_stable_complex_and_forgotten():
    db = d.SessionLocal()
    env = _env(db)
    p = dom.safemode_password(env)
    assert dom.safemode_password(env) == p
    assert any(c.islower() for c in p) and any(c.isupper() for c in p) and any(c.isdigit() for c in p)
    asyncio.run(dom.cleanup(db, env, ps=None))
    assert dom.safemode_password(env) != p
    asyncio.run(dom.cleanup(db, env, ps=None))
    db.close()


# ── the build ────────────────────────────────────────────────────────────────

class _Job:
    def __init__(self, status, error=""):
        self.status, self.error_message, self.id = status, error, "job-x"


class _Fake:
    """Fakes the agent, jobs and Password Safe. ``statuses`` maps an asset to the status its
    jobs end in; ``fail_for`` maps ``(asset, vm name)`` to a failure."""

    def __init__(self, statuses=None, fail_for=None, fail_directory=0):
        self.statuses, self.fail_for = statuses or {}, fail_for or {}
        self.fail_directory = fail_directory
        self.queued, self.jobs = [], {}
        self.fa_created, self.directories, self.deleted_dirs, self.deleted_fas = [], [], [], []
        self.ad_run = []

    def install(self):
        self._orig = (ad.pov_windows_functional.preflight, ad.job_service.create_job,
                      ad.job_service.get_job, ps_api_service.get_platform_id,
                      ps_api_service.create_functional_account_on_platform,
                      ps_api_service.ensure_directory, ps_api_service.delete_directory,
                      ps_api_service.delete_functional_account, ad.run)

        class _Agent:
            id = "agent-1"

        ad.pov_windows_functional.preflight = lambda db, env, vm: _Agent()

        def create(db, **kw):
            meta = kw["metadata"]
            self.queued.append(meta)
            job = _Job("queued")
            job.id = f"job-{len(self.jobs)}"
            status = self.fail_for.get((meta["asset"], meta["target_label"]),
                                       self.statuses.get(meta["asset"], "completed"))
            self.jobs[job.id] = _Job(status, "winrm refused")
            return job

        ad.job_service.create_job = create
        ad.job_service.get_job = lambda db, job_id: self.jobs[job_id]

        async def platform(name, tenant=None):
            return 11

        async def fa(**kw):
            self.fa_created.append(kw)
            return 500 + len(self.fa_created)

        async def directory(**kw):
            if self.fail_directory:
                self.fail_directory -= 1
                raise ps_api_service.PSApiError("POST Directories refused")
            self.directories.append(kw)
            return {"id": 9, "domain": kw["domain"], "created": True}

        async def delete_dir(directory_id, tenant=None):
            self.deleted_dirs.append(directory_id)

        async def delete_fa(account_id, tenant=None):
            self.deleted_fas.append(account_id)

        async def run(db, env, **kw):
            self.ad_run.append(kw)
            return {"vaulted": 2, "links": 3, "problems": []}

        ps_api_service.get_platform_id = platform
        ps_api_service.create_functional_account_on_platform = fa
        ps_api_service.ensure_directory = directory
        ps_api_service.delete_directory = delete_dir
        ps_api_service.delete_functional_account = delete_fa
        ad.run = run
        return self

    def restore(self):
        (ad.pov_windows_functional.preflight, ad.job_service.create_job,
         ad.job_service.get_job, ps_api_service.get_platform_id,
         ps_api_service.create_functional_account_on_platform, ps_api_service.ensure_directory,
         ps_api_service.delete_directory, ps_api_service.delete_functional_account,
         ad.run) = self._orig


def _build(db, env, fake, **kw):
    lines = []
    try:
        out = asyncio.run(dom.build(db, env, ps=PS, log=lines.append, poll_s=0, **kw))
    finally:
        fake.restore()
    return out, lines


def _forget(env):
    ad.forget_passwords(env)
    asyncio.run(dom.cleanup(d.SessionLocal(), env, ps=None))


def test_a_full_build_promotes_then_makes_accounts_then_joins_then_registers_the_directory():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    fake = _Fake().install()
    out, lines = _build(db, env, fake, domain=DOMAIN)
    assert out["problems"] == [] and out["domain"] == DOMAIN
    assets = [(m["asset"], m["target_label"]) for m in fake.queued]
    assert assets[0] == (dom.ASSET_PROMOTE, "dc01")
    assert assets[1] == (ad.ASSET_ACCOUNTS, "dc01"), "povdomadmin must exist before any join"
    joins = sorted(t for a, t in assets if a == dom.ASSET_JOIN)
    assert joins == ["app01", "web01"], "the controller is never a member and Linux is ignored"

    promote = fake.queued[0]
    assert promote["extra_vars"] == {"pov_dc_domain": DOMAIN, "pov_dc_netbios": "CORP"}
    assert set(promote["secret_vars"]) == {"pov_dc_safemode_password"}
    assert dom.safemode_password(env) not in repr(promote), "a NAME travels, never the value"
    join = next(m for m in fake.queued if m["asset"] == dom.ASSET_JOIN)
    assert join["extra_vars"]["pov_dom_dns"] == "10.8.0.1"
    assert join["extra_vars"]["pov_dom_user"] == f"{ad.ADMIN}@{DOMAIN}"
    assert set(join["secret_vars"]) == {"pov_dom_password"}
    assert ad.password(env, ad.ADMIN) not in repr(join)

    (fa,) = fake.fa_created
    assert fa["account_name"] == f"{ad.ADMIN}@{DOMAIN}" and fa["platform_id"] == 11
    assert fa["password"] == ad.password(env, ad.ADMIN) and fa["tenant"] == PS["api"]
    (directory,) = fake.directories
    assert directory["domain"] == DOMAIN and directory["workgroup"] == "7"
    assert directory["functional_account_id"] == 501

    # Then the accounts hand-over, with the controller and domain pre-filled.
    assert ad.config(env)["domain"] == DOMAIN and ad.config(env)["dc"] == dc.platform_vm_id
    assert len(fake.ad_run) == 1
    st = dom.state(env)
    assert st["promoted"] and sorted(st["joined"]) == sorted([web.platform_vm_id, app.platform_vm_id])
    assert st["directory"] == {"fa_id": 501, "id": 9}
    assert any("Promoting dc01" in line for line in lines)
    _forget(env)
    db.close()


def test_listed_accounts_survive_the_handover():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    ad.configure(db, env, domain=DOMAIN, dc_vm=dc.platform_vm_id,
                 entries=[{"account": "jsmith", "systems": ["web01"], "local_admin": True}])
    fake = _Fake().install()
    _build(db, env, fake, domain=DOMAIN)
    assert ad.config(env)["entries"] == [{"account": "jsmith", "systems": ["web01"],
                                          "local_admin": True}]
    _forget(env)
    db.close()


def test_a_second_build_does_nothing_new():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    first = _Fake().install()
    _build(db, env, first, domain=DOMAIN)
    second = _Fake().install()
    out, _ = _build(db, env, second)
    assert second.queued == [] and second.fa_created == [] and second.directories == []
    assert out["problems"] == [] and len(second.ad_run) == 1, "the hand-over is idempotent itself"
    _forget(env)
    db.close()


def test_a_failed_promotion_stops_the_build_and_records_nothing():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    fake = _Fake(statuses={dom.ASSET_PROMOTE: "failed"}).install()
    try:
        _build(db, env, fake, domain=DOMAIN)
        raise AssertionError("a failed promotion was not raised")
    except dom.DomainBuildError as exc:
        assert "domain was not created" in str(exc) and "winrm refused" in str(exc)
    assert not dom.state(env).get("promoted")
    assert [m["asset"] for m in fake.queued] == [dom.ASSET_PROMOTE]
    retry = _Fake().install()
    out, _ = _build(db, env, retry)
    assert out["problems"] == [] and dom.state(env)["promoted"]
    _forget(env)
    db.close()


def test_a_member_that_fails_to_join_is_a_problem_and_the_others_carry_on():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    fake = _Fake(fail_for={(dom.ASSET_JOIN, "web01"): "failed"}).install()
    out, _ = _build(db, env, fake, domain=DOMAIN)
    assert len(out["problems"]) == 1 and "web01" in out["problems"][0]
    assert dom.state(env)["joined"] == [app.platform_vm_id], "only the one that joined is recorded"
    assert fake.directories, "the directory is still registered"
    retry = _Fake().install()
    out2, _ = _build(db, env, retry)
    assert [m["target_label"] for m in retry.queued if m["asset"] == dom.ASSET_JOIN] == ["web01"]
    assert out2["problems"] == []
    _forget(env)
    db.close()


def test_a_directory_failure_keeps_the_minted_account_and_a_retry_reuses_it():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    fake = _Fake(fail_directory=1).install()
    try:
        _build(db, env, fake, domain=DOMAIN)
        raise AssertionError("a refused directory was swallowed")
    except dom.DomainBuildError as exc:
        assert "could not be added to Password Safe" in str(exc)
    assert dom.state(env)["directory"] == {"fa_id": 501}, "recorded the moment it existed"
    retry = _Fake().install()
    out, _ = _build(db, env, retry)
    assert retry.fa_created == [], "no second functional account"
    assert retry.directories[0]["functional_account_id"] == 501
    assert out["problems"] == [] and dom.state(env)["directory"]["id"] == 9
    _forget(env)
    db.close()


def test_the_hand_over_failing_is_a_problem_not_a_crash():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    fake = _Fake().install()

    async def boom(db_, env_, **kw):
        raise ad.AdAccountError("Password Safe has no directory for it")

    ad.run = boom
    out, _ = _build(db, env, fake, domain=DOMAIN)
    assert out["problems"] == ["Domain accounts: Password Safe has no directory for it"]
    _forget(env)
    db.close()


def test_a_pov_with_no_tenant_is_refused_by_name():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    try:
        asyncio.run(dom.build(db, env, ps={}))
        raise AssertionError("a build ran with no tenant")
    except dom.DomainBuildError as exc:
        assert "Password Safe tenant" in str(exc)
    db.close()


# ── teardown ─────────────────────────────────────────────────────────────────

def test_cleanup_removes_the_directory_then_its_account_and_clears_the_records():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    fake = _Fake().install()
    _build(db, env, fake, domain=DOMAIN)
    fake2 = _Fake().install()
    try:
        line = asyncio.run(dom.cleanup(db, env, ps=PS))
    finally:
        fake2.restore()
    assert fake2.deleted_dirs == [9] and fake2.deleted_fas == [501]
    assert "Removed" in line
    assert dom.config(env) == {} and dom.state(env) == {}
    db.close()


def test_cleanup_says_so_when_it_cannot_reach_password_safe_or_the_delete_is_refused():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    _build(db, env, _Fake().install(), domain=DOMAIN)
    line = asyncio.run(dom.cleanup(db, env, ps=None))
    assert "by hand" in line and dom.state(env) == {}

    env2, *_ = _domain(db)
    _build(db, env2, _Fake().install(), domain=DOMAIN)
    fake = _Fake().install()

    async def refused(directory_id, tenant=None):
        raise ps_api_service.PSApiError("still holds accounts")

    ps_api_service.delete_directory = refused
    try:
        line2 = asyncio.run(dom.cleanup(db, env2, ps=PS))
    finally:
        fake.restore()
    assert "directory" in line2 and "by hand" in line2
    assert fake.deleted_fas == [], "the account is kept while the directory still references it"
    db.close()


# ── the controller keeps out of the local-account paths ──────────────────────

def test_the_controller_is_not_prepared_for_local_accounts_but_stays_in_the_grant():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    in_grant = {r.name for r in pov_windows_functional.windows_guests(db, env)}
    assert "dc01" in in_grant, "the control node must still be able to reach it"
    assert "dc01" in {r.name for r in pov_vendor_credentials.guests(db, env)}
    assert {r.name for r in pov_windows_functional.prepare_guests(db, env)} == {"web01", "app01"}
    assert {r.name for r in pov_vendor_credentials.prepare_guests(db, env)} == \
        {"web01", "app01", "lin01"}
    assert pov_windows_functional.is_domain_controller(dc)
    assert not pov_windows_functional.is_domain_controller(web)
    db.close()


def test_onboarding_skips_the_controller_with_a_named_reason():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    dc.ps_managed_system_id = None
    db.commit()
    line = asyncio.run(pov_wireup.onboard_vm(db, env, dc, ps={}))
    assert "skipped" in line and "domain controller" in line and "povdomadmin" in line
    assert "FAILED" not in line
    db.close()


# ── the plays ────────────────────────────────────────────────────────────────

def test_the_plays_exist_are_registered_and_keep_secrets_out_of_the_log():
    for name, secrets in (("pov-dc-promote", ("safe_mode_password",)),
                          ("pov-domain-join", ("domain_admin_password",))):
        assert name in agent_ansible_bundle.BUILTIN_PLAYBOOKS
        text = agent_ansible_bundle.builtin_playbook(f"builtin:{name}")
        play = yaml.safe_load(text)[0]
        assert play["hosts"] == "all" and play["vars"]["ansible_connection"] == "winrm"
        by_module = {}
        for task in play["tasks"]:
            for key in task:
                by_module[key] = task
        for module in ("microsoft.ad.domain", "microsoft.ad.membership"):
            if module in by_module:
                task = by_module[module]
                assert task.get("no_log") is True, f"{name}: {module} must not log its args"
                assert any(s in task[module] for s in secrets)
        assert "ansible.builtin.assert" in by_module, f"{name} must validate its inputs"


def test_the_promote_play_can_only_create_a_domain():
    text = agent_ansible_bundle.builtin_playbook("builtin:pov-dc-promote")
    assert "state: domain_controller" not in text and "microsoft.ad.domain_controller" not in text
    assert "Set-DnsServerForwarder" in text and "Get-ADDomain" in text
    assert "pov_dc_safemode_password" in text


# ── the role ─────────────────────────────────────────────────────────────────

def test_the_domain_controller_role_is_windows_only_and_one_per_template():
    assert pov_cell_roles.normalize("Domain-Controller") == "domain-controller"
    pov_cell_roles.check_os("domain-controller", "windows")
    try:
        pov_cell_roles.check_os("domain-controller", "linux")
        raise AssertionError("a Linux guest was made a domain controller")
    except pov_cell_roles.CellRoleError as exc:
        assert "Windows" in str(exc)
    base = {"image_id": "ami-1", "instance_type": "t3.medium", "os_family": "windows",
            "cell_role": "domain-controller"}
    clean = pov_cloud_template_service._validate_vms([{"name": "dc01", **base}])
    assert clean[0]["cell_role"] == "domain-controller"
    try:
        pov_cloud_template_service._validate_vms([{"name": "dc01", **base}, {"name": "dc02", **base}])
        raise AssertionError("two controllers were accepted")
    except pov_cloud_template_service.CloudTemplateError as exc:
        assert "domain controller" in str(exc)


def test_the_template_editor_offers_every_role():
    """The editor's dropdown is a literal list; a role missing from it cannot be chosen."""
    with open(os.path.join(_ROOT, "web_dashboard", "templates", "pov", "templates.html"),
              encoding="utf-8") as fh:
        html = fh.read()
    for role in pov_cell_roles.VALID_CELL_ROLES:
        assert f'<option value="{role}">' in html, f"the template editor does not offer {role}"


def test_the_job_is_registered_and_the_route_exists():
    from web_dashboard import jobs_worker
    from web_dashboard.api import pov_wiring
    assert "pov_env_domain" in jobs_worker.HANDLED_TYPES
    assert any(getattr(r, "path", "").endswith("/managed/{env_id}/domain/build")
               for r in pov_wiring.router.routes)


# ── the Password Safe delete ─────────────────────────────────────────────────

class _Resp:
    def __init__(self, status, text=""):
        self.status_code, self.text = status, text


class _Client:
    def __init__(self, resp):
        self._resp, self.calls = resp, []

    async def delete(self, path):
        self.calls.append(path)
        return self._resp


def _with_client(client):
    orig = (ps_api_service._client, ps_api_service._sign_in, ps_api_service._sign_out)

    @contextlib.asynccontextmanager
    async def fake_client(tenant=None):
        yield client

    async def noop(*a, **k):
        return None

    ps_api_service._client = fake_client
    ps_api_service._sign_in = ps_api_service._sign_out = noop

    def restore():
        (ps_api_service._client, ps_api_service._sign_in, ps_api_service._sign_out) = orig
    return restore


def test_delete_directory_accepts_gone_and_refuses_the_rest_in_the_tenants_words():
    for status in (200, 204, 404):
        client = _Client(_Resp(status))
        restore = _with_client(client)
        try:
            asyncio.run(ps_api_service.delete_directory(9))
        finally:
            restore()
        assert client.calls == ["Directories/9"]
    restore = _with_client(_Client(_Resp(409, "still holds accounts")))
    try:
        try:
            asyncio.run(ps_api_service.delete_directory(9))
            raise AssertionError("a 409 was accepted")
        except ps_api_service.PSApiError as exc:
            assert "still holds accounts" in str(exc)
    finally:
        restore()


if __name__ == "__main__":
    _failed = 0
    for _name_, _fn in sorted(globals().items()):
        if _name_.startswith("test_") and callable(_fn):
            try:
                _fn()
                print(f"ok    {_name_}")
            except Exception as _exc:  # noqa: BLE001
                _failed += 1
                print(f"FAIL  {_name_}: {_exc!r}")
    sys.exit(1 if _failed else 0)
