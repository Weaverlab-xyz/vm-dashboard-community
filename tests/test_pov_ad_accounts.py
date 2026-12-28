"""Domain accounts vaulted in Password Safe and linked to a POV's Windows servers.

Pinned here:

  * **What a person types is validated**: account names, the domain, only Windows guests of this
    POV, no duplicates, no local admin on the domain controller.
  * **The POV's own accounts** (a vendor linked to member servers, a Domain Admin linked to the
    controller) and **listed accounts** (linked only where named) come out of one plan.
  * **A run is idempotent**: ids are recorded the moment they exist, a second run does nothing.
  * **A skip or a failure names itself** and the rest carry on.
  * **Teardown** deletes the Password Safe accounts and forgets the passwords.
  * **The job** carries secret NAMES only; the built-in plays exist, are registered and are narrow.
  * The three Password Safe REST helpers.

Uses a real SQLite database and fakes the agent and Password Safe calls. No network.

Runs under pytest, or standalone:
    python tests/test_pov_ad_accounts.py
"""
import asyncio
import contextlib
import os
import sys
import tempfile
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="pov-ad-accounts-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-ad-accounts")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import (agent_ansible_bundle, pov_ad_accounts as ad,  # noqa: E402
                                    pov_env_service, ps_api_service)


def _name(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _env(db, ps_tenant="t-ps"):
    env = d.PovEnvironment(platform="skytap", name=_name("poc"),
                           platform_environment_id="sky-1",
                           status=pov_env_service.STATUS_ACTIVE, ps_tenant_id=ps_tenant)
    db.add(env)
    db.commit()
    return env


def _vm(db, env, name, *, os_family="windows", ip="10.8.0.10", system="55"):
    row = d.PovEnvironmentVM(environment_id=env.id, platform_vm_id=_name("vm"), name=name,
                             os_family=os_family, private_ip=ip,
                             ps_managed_system_id=system)
    db.add(row)
    db.commit()
    return row


def _domain(db):
    """An env with a DC and two member servers, and a Linux box that must be ignored."""
    env = _env(db)
    dc = _vm(db, env, "dc01", ip="10.8.0.1", system="61")
    web = _vm(db, env, "web01", ip="10.8.0.2", system="62")
    app = _vm(db, env, "app01", ip="10.8.0.3", system="63")
    _vm(db, env, "lin01", os_family="linux", ip="10.8.0.4", system="64")
    return env, dc, web, app


PS = {"api": {"base": "ps.example"}, "label": "ps"}
DOMAIN = "corp.example.com"


def _entry(account, systems, admin=False):
    return {"account": account, "systems": systems, "local_admin": admin}


# ── what a person types ──────────────────────────────────────────────────────

def test_parse_entries_reads_account_systems_and_the_admin_flag():
    got = ad.parse_entries("# a comment\n\njsmith | web01, app01 | admin\nCORP\\bob | web01\n")
    assert got == [_entry("jsmith", ["web01", "app01"], True), _entry("CORP\\bob", ["web01"])]
    assert ad.format_entries(got).splitlines()[0] == "jsmith | web01, app01 | admin"


def test_parse_entries_refuses_a_malformed_line_by_number():
    for bad in ("jsmith", "a | b | c | d", "jsmith | web01 | root"):
        try:
            ad.parse_entries("ok | web01\n" + bad)
            raise AssertionError(f"{bad!r} was accepted")
        except ad.AdAccountError as exc:
            assert "Line 2" in str(exc)


def test_sam_name_strips_the_domain_either_way():
    assert ad.sam_name("CORP\\jsmith") == "jsmith"
    assert ad.sam_name("jsmith@corp.example.com") == "jsmith"
    assert ad.sam_name(" jsmith ") == "jsmith"


def test_validate_accepts_a_good_configuration_and_normalises_it():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    cfg = ad.validate(db, env, domain=" Corp.Example.com ", dc_vm=dc.platform_vm_id,
                      entries=[_entry("CORP\\jsmith", ["WEB01", "app01"], True)])
    assert cfg["domain"] == DOMAIN and cfg["dc"] == dc.platform_vm_id
    assert cfg["entries"] == [_entry("jsmith", ["web01", "app01"], True)]
    db.close()


def _refused(db, env, dc, expect, **over):
    args = {"domain": DOMAIN, "dc_vm": dc.platform_vm_id, "entries": []}
    args.update(over)
    try:
        ad.validate(db, env, **args)
        raise AssertionError(f"accepted: {over}")
    except ad.AdAccountError as exc:
        assert expect in str(exc), str(exc)


def test_validate_refuses_each_bad_input_with_a_reason():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    _refused(db, env, dc, "DNS name", domain="not a domain")
    _refused(db, env, dc, "DNS name", domain="localhost")
    _refused(db, env, dc, "domain controller", dc_vm="nope")
    linux = db.query(d.PovEnvironmentVM).filter_by(environment_id=env.id, name="lin01").one()
    _refused(db, env, dc, "domain controller", dc_vm=linux.platform_vm_id)
    _refused(db, env, dc, "not an account name", entries=[_entry("bad name;rm", ["web01"])])
    _refused(db, env, dc, "own accounts", entries=[_entry("PovAdVendor", ["web01"])])
    _refused(db, env, dc, "own accounts", entries=[_entry("povdomadmin", ["web01"])])
    _refused(db, env, dc, "twice", entries=[_entry("bob", ["web01"]), _entry("BOB", ["app01"])])
    _refused(db, env, dc, "between 1", entries=[_entry("bob", [])])
    _refused(db, env, dc, "lin01 is not a Windows server", entries=[_entry("bob", ["lin01"])])
    _refused(db, env, dc, "domain administrator", entries=[_entry("bob", ["dc01"], True)])
    _refused(db, env, dc, "At most", entries=[_entry(f"u{i}", ["web01"]) for i in range(21)])
    db.close()


def test_configure_stores_it_and_describe_reads_it_back():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    assert ad.describe(env)["ad_accounts"]["configured"] is False
    ad.configure(db, env, domain=DOMAIN, dc_vm=dc.platform_vm_id,
                 entries=[_entry("jsmith", ["web01"])])
    info = ad.describe(env)["ad_accounts"]
    assert info["configured"] and info["domain"] == DOMAIN and info["dc_vm"] == dc.platform_vm_id
    assert info["entries_text"] == "jsmith | web01"
    db.close()


# ── passwords ────────────────────────────────────────────────────────────────

def test_passwords_are_stable_distinct_and_forgotten():
    db = d.SessionLocal()
    env = _env(db)
    v, a = ad.password(env, ad.VENDOR), ad.password(env, ad.ADMIN)
    assert v != a and ad.password(env, ad.VENDOR) == v
    assert any(c.islower() for c in v) and any(c.isupper() for c in v)
    assert any(c.isdigit() for c in v)
    ad.forget_passwords(env)
    assert ad.password(env, ad.VENDOR) != v
    ad.forget_passwords(env)
    db.close()


# ── the plan ─────────────────────────────────────────────────────────────────

def test_the_plan_links_vendor_to_members_admin_to_the_dc_and_listed_where_named():
    db = d.SessionLocal()
    env, dc, web, app = _domain(db)
    ad.configure(db, env, domain=DOMAIN, dc_vm=dc.platform_vm_id,
                 entries=[_entry("jsmith", ["web01"], True), _entry("ops", ["app01", "dc01"])])
    got_dc, links, admins = ad._plan(db, env, ad.config(env))
    assert got_dc.name == "dc01"
    names = {k: sorted(v.name for v in vs) for k, vs in links.items()}
    assert names[ad.ADMIN] == ["dc01"]
    assert names[ad.VENDOR] == ["app01", "web01"], "Linux and the controller are never members"
    assert names["jsmith"] == ["web01"] and names["ops"] == ["app01", "dc01"]
    assert admins[web.platform_vm_id] == [ad.VENDOR, "jsmith"]
    assert admins[app.platform_vm_id] == [ad.VENDOR], "'ops' did not ask for local admin"
    assert dc.platform_vm_id not in admins
    db.close()


# ── the run ──────────────────────────────────────────────────────────────────

class _Job:
    def __init__(self, status, error=""):
        self.status, self.error_message, self.id = status, error, "job-x"


class _Fake:
    """Fakes the agent, jobs and Password Safe. ``statuses`` maps an asset to the status its
    jobs end in; ``fail_link`` names a system id whose link fails."""

    def __init__(self, statuses=None, directory=None, fail_link=None, fail_create=None):
        self.statuses = statuses or {}
        self.directory = {"id": 3, "domain": DOMAIN, "managed_system_id": 900} \
            if directory is None else directory
        self.fail_link, self.fail_create = fail_link, fail_create
        self.queued, self.jobs, self.created, self.linked, self.deleted = [], {}, [], [], []
        self._next = 1000

    def install(self):
        self._orig = (ad.pov_windows_functional.preflight, ad.job_service.create_job,
                      ad.job_service.get_job, ps_api_service.get_directory,
                      ps_api_service.create_directory_account,
                      ps_api_service.link_account_to_system,
                      ps_api_service.delete_managed_account)

        class _Agent:
            id = "agent-1"

        ad.pov_windows_functional.preflight = lambda db, env, vm: _Agent()

        def create(db, **kw):
            meta = kw["metadata"]
            self.queued.append(meta)
            job = _Job("queued")
            job.id = f"job-{len(self.jobs)}"
            self.jobs[job.id] = _Job(self.statuses.get(meta["asset"], "completed"),
                                     "winrm refused")
            return job

        ad.job_service.create_job = create
        ad.job_service.get_job = lambda db, job_id: self.jobs[job_id]

        async def get_directory(domain, tenant=None):
            return self.directory

        async def create_account(system_id, name, tenant=None):
            if self.fail_create == name:
                raise RuntimeError("no such directory account")
            self._next += 1
            self.created.append((system_id, name, tenant))
            return self._next

        async def link(account_id, system_id, tenant=None):
            if self.fail_link == system_id:
                raise RuntimeError("link refused")
            self.linked.append((account_id, system_id))
            return "linked"

        async def delete(account_id, tenant=None):
            self.deleted.append(account_id)

        ps_api_service.get_directory = get_directory
        ps_api_service.create_directory_account = create_account
        ps_api_service.link_account_to_system = link
        ps_api_service.delete_managed_account = delete
        return self

    def restore(self):
        (ad.pov_windows_functional.preflight, ad.job_service.create_job,
         ad.job_service.get_job, ps_api_service.get_directory,
         ps_api_service.create_directory_account, ps_api_service.link_account_to_system,
         ps_api_service.delete_managed_account) = self._orig


def _run(db, env, fake, **kw):
    lines = []
    try:
        out = asyncio.run(ad.run(db, env, ps=PS, log=lines.append, poll_s=0, **kw))
    finally:
        fake.restore()
    return out, lines


def _configured(db, entries=None):
    env, dc, web, app = _domain(db)
    ad.configure(db, env, domain=DOMAIN, dc_vm=dc.platform_vm_id, entries=entries or [])
    return env, dc, web, app


def test_a_full_run_creates_vaults_and_links_everything():
    db = d.SessionLocal()
    env, dc, web, app = _configured(
        db, [_entry("jsmith", ["web01"], True)])
    fake = _Fake().install()
    out, lines = _run(db, env, fake)
    assert out["problems"] == []
    assert out["vaulted"] == 3 and out["links"] == 4     # povdomadmin:1, povadvendor:2, jsmith:1
    assert {c[1] for c in fake.created} == {ad.VENDOR, ad.ADMIN, "jsmith"}
    assert all(c[0] == 900 and c[2] == PS["api"] for c in fake.created), \
        "accounts go on the directory's managed system, with the POV's own tenant"
    linked_systems = sorted(s for _, s in fake.linked)
    assert linked_systems == [61, 62, 62, 63]
    assets = [m["asset"] for m in fake.queued]
    assert assets.count(ad.ASSET_ACCOUNTS) == 1 and assets.count(ad.ASSET_LOCAL_ADMIN) == 2
    accounts_job = next(m for m in fake.queued if m["asset"] == ad.ASSET_ACCOUNTS)
    assert accounts_job["target_label"] == "dc01"
    assert set(accounts_job["secret_vars"]) == {"pov_ad_vendor_password",
                                                "pov_ad_admin_password"}
    assert ad.password(env, ad.VENDOR) not in repr(accounts_job)
    assert ad.password(env, ad.ADMIN) not in repr(accounts_job)
    web_job = next(m for m in fake.queued if m["target_label"] == "web01"
                   and m["asset"] == ad.ASSET_LOCAL_ADMIN)
    assert web_job["extra_vars"]["pov_ad_members"] == ["jsmith", ad.VENDOR]
    assert web_job["extra_vars"]["pov_ad_domain"] == DOMAIN
    assert any("vaulted in Password Safe" in line for line in lines)
    ad.forget_passwords(env)
    db.close()


def test_a_second_run_does_nothing():
    db = d.SessionLocal()
    env, dc, web, app = _configured(db)
    first = _Fake().install()
    _run(db, env, first)
    second = _Fake().install()
    out, _ = _run(db, env, second)
    assert second.queued == [] and second.created == [] and second.linked == []
    assert out["problems"] == [] and out["vaulted"] == 2
    ad.forget_passwords(env)
    db.close()


def test_a_run_refuses_without_a_directory_and_names_the_remedy():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake(directory={}).install()
    try:
        asyncio.run(ad.run(db, env, ps=PS, poll_s=0))
        raise AssertionError("ran with no directory")
    except ad.AdAccountError as exc:
        assert DOMAIN in str(exc) and "directory step" in str(exc)
    finally:
        fake.restore()
    assert fake.queued == [], "nothing is queued against a tenant that cannot hold the result"
    db.close()


def test_a_directory_with_no_managed_system_id_is_refused():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake(directory={"id": 1, "domain": DOMAIN, "managed_system_id": 0}).install()
    try:
        asyncio.run(ad.run(db, env, ps=PS, poll_s=0))
        raise AssertionError("ran with no managed system id")
    except ad.AdAccountError as exc:
        assert "managed system id" in str(exc)
    finally:
        fake.restore()
    db.close()


def test_a_run_needs_a_saved_configuration_and_a_tenant():
    db = d.SessionLocal()
    env, *_ = _domain(db)
    for kwargs, expect in (({"ps": PS}, "Save the domain"),):
        try:
            asyncio.run(ad.run(db, env, **kwargs))
            raise AssertionError("ran unconfigured")
        except ad.AdAccountError as exc:
            assert expect in str(exc)
    ad.configure(db, env, domain=DOMAIN, dc_vm=[v for v in db.query(d.PovEnvironmentVM)
                 .filter_by(environment_id=env.id, name="dc01")][0].platform_vm_id, entries=[])
    try:
        asyncio.run(ad.run(db, env, ps={}))
        raise AssertionError("ran with no tenant")
    except ad.AdAccountError as exc:
        assert "no Password Safe tenant" in str(exc)
    db.close()


def test_a_failed_domain_account_play_stops_the_run_and_names_the_dc():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake(statuses={ad.ASSET_ACCOUNTS: "failed"}).install()
    try:
        asyncio.run(ad.run(db, env, ps=PS, poll_s=0))
        raise AssertionError("went on after the DC play failed")
    except ad.AdAccountError as exc:
        assert "not created" in str(exc) and "dc01" in str(exc) and "winrm refused" in str(exc)
    finally:
        fake.restore()
    assert fake.created == [], "nothing is vaulted for an account that was never made"
    ad.forget_passwords(env)
    db.close()


def test_a_failed_local_admin_play_is_a_problem_and_the_vaulting_carries_on():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake(statuses={ad.ASSET_LOCAL_ADMIN: "failed"}).install()
    out, _ = _run(db, env, fake)
    assert any("web01" in p and "winrm refused" in p for p in out["problems"])
    assert out["vaulted"] == 2 and out["links"] == 3
    ad.forget_passwords(env)
    db.close()


def test_a_link_failure_and_an_unonboarded_server_are_named_problems():
    db = d.SessionLocal()
    env, dc, web, app = _configured(db)
    app.ps_managed_system_id = None
    db.commit()
    fake = _Fake(fail_link=62).install()
    out, _ = _run(db, env, fake)
    text = " | ".join(out["problems"])
    assert "povadvendor not linked to web01" in text and "link refused" in text
    assert "not linked to app01" in text and "not a Password Safe managed system" in text
    assert out["links"] == 1, "only povdomadmin on the controller was linked"
    ad.forget_passwords(env)
    db.close()


def test_a_failed_vault_is_a_problem_and_records_no_id():
    db = d.SessionLocal()
    env, *_ = _configured(db, [_entry("ghost", ["web01"])])
    fake = _Fake(fail_create="ghost").install()
    out, _ = _run(db, env, fake)
    assert any("ghost" in p and "could not be vaulted" in p for p in out["problems"])
    assert ad.ps_account_id(env, "ghost") == 0 and out["vaulted"] == 2
    ad.forget_passwords(env)
    db.close()


def test_a_preflight_refusal_on_a_member_is_a_problem_not_a_raise():
    db = d.SessionLocal()
    env, dc, web, app = _configured(db)
    fake = _Fake().install()
    real = ad.pov_windows_functional.preflight

    def picky(db, env, vm):
        if vm.name == "web01":
            raise ad.pov_windows_functional.FunctionalPrepError("no grant for web01")
        return real(db, env, vm)

    ad.pov_windows_functional.preflight = picky
    out, _ = _run(db, env, fake)
    assert any("no grant for web01" in p for p in out["problems"])
    ad.forget_passwords(env)
    db.close()


def test_a_run_that_never_finishes_times_out_naming_the_job():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake(statuses={ad.ASSET_ACCOUNTS: "running"}).install()
    try:
        asyncio.run(ad.run(db, env, ps=PS, poll_s=0, timeout_s=0))
        raise AssertionError("did not time out")
    except ad.AdAccountError as exc:
        assert "still waiting" in str(exc)
    finally:
        fake.restore()
    ad.forget_passwords(env)
    db.close()


# ── teardown ─────────────────────────────────────────────────────────────────

def test_cleanup_deletes_the_accounts_and_forgets_everything():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake().install()
    _run(db, env, fake)
    ids = sorted(int(v["id"]) for v in ad._ps_map(env).values())
    fake2 = _Fake().install()
    try:
        line = asyncio.run(ad.cleanup(db, env, ps=PS))
    finally:
        fake2.restore()
    assert sorted(fake2.deleted) == ids and "Removed 2" in line
    assert ad.vaulted_count(env) == 0 and ad.link_count(env) == 0
    db.close()


def test_cleanup_never_raises_and_says_so_when_there_is_no_tenant_or_a_delete_fails():
    db = d.SessionLocal()
    env, *_ = _configured(db)
    fake = _Fake().install()
    _run(db, env, fake)
    assert "no tenant" in asyncio.run(ad.cleanup(db, env, ps=None))
    env2, *_ = _configured(db)
    fake = _Fake().install()
    _run(db, env2, fake)
    fake2 = _Fake().install()

    async def boom(account_id, tenant=None):
        raise RuntimeError("boom")

    ps_api_service.delete_managed_account = boom
    try:
        line = asyncio.run(ad.cleanup(db, env2, ps=PS))
    finally:
        fake2.restore()
    assert "could not be" in line
    db.close()


# ── the job ──────────────────────────────────────────────────────────────────

def test_the_job_reports_a_summary_and_fails_on_a_problem():
    from web_dashboard.services import job_service, pov_wireup
    db = d.SessionLocal()
    env, *_ = _configured(db)
    results, logs = [], []
    orig = (job_service.set_failed, job_service.set_completed, job_service.append_job_log,
            pov_wireup.ps_context, ad.run)

    async def ctx(db, env, **kw):
        return PS

    async def fake_run(db, env, **kw):
        return fake_run.out

    pov_wireup.ps_context, ad.run = ctx, fake_run
    job_service.set_failed = lambda db, jid, msg, result=None: results.append(("failed", msg))
    job_service.set_completed = lambda db, jid, result=None: results.append(("ok", result))
    job_service.append_job_log = lambda db, jid, line: logs.append(line)
    try:
        fake_run.out = {"vaulted": 2, "links": 3, "problems": []}
        asyncio.run(ad.run_job("j1", {"environment_id": env.id}))
        fake_run.out = {"vaulted": 1, "links": 0, "problems": ["web01: it broke"]}
        asyncio.run(ad.run_job("j2", {"environment_id": env.id}))
        asyncio.run(ad.run_job("j3", {"environment_id": "missing"}))
    finally:
        (job_service.set_failed, job_service.set_completed, job_service.append_job_log,
         pov_wireup.ps_context, ad.run) = orig
    assert results[0][0] == "ok" and "2 account(s)" in results[0][1]["summary"]
    assert results[1][0] == "failed" and "web01: it broke" in results[1][1]
    assert results[2][0] == "failed" and "gone" in results[2][1]
    assert any(line.startswith("PROBLEM:") for line in logs)
    db.close()


def test_the_builtin_plays_exist_register_and_stay_narrow():
    for asset in (ad.ASSET_ACCOUNTS, ad.ASSET_LOCAL_ADMIN):
        assert asset.split(":", 1)[1] in agent_ansible_bundle.BUILTIN_PLAYBOOKS
        assert agent_ansible_bundle.builtin_playbook(asset)
    accounts = agent_ansible_bundle.builtin_playbook(ad.ASSET_ACCOUNTS)
    assert accounts.count("no_log: true") == 2 and "Domain Admins" in accounts
    assert "state: absent" not in accounts, "the play never removes an account"
    local = agent_ansible_bundle.builtin_playbook(ad.ASSET_LOCAL_ADMIN)
    assert "state: present" in local and "state: absent" not in local
    assert "^[A-Za-z0-9._-]{1,64}$" in local, "names are validated before they are used"


def test_the_pages_wiring_is_present():
    def read(*parts):
        with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
            return fh.read()
    worker = read("web_dashboard", "jobs_worker.py")
    assert worker.count("pov_env_ad_accounts") >= 4
    wiring = read("web_dashboard", "api", "pov_wiring.py")
    assert '"/managed/{env_id}/ad-accounts"' in wiring
    assert '"/managed/{env_id}/ad-accounts/run"' in wiring
    assert "pov_ad_accounts.describe" in read("web_dashboard", "api", "pov.py")
    assert "pov_ad_accounts.cleanup" in read("web_dashboard", "services", "pov_wireup.py")


# ── the Password Safe REST calls ─────────────────────────────────────────────

class _Resp:
    def __init__(self, status, body=None, text=""):
        self.status_code, self._body, self.text = status, body, text

    def json(self):
        return self._body


class _Client:
    def __init__(self, post=None):
        self._post, self.calls = post, []

    async def post(self, path, json=None):
        self.calls.append((path, json))
        return self._post


def _with_client(client, directories=None):
    orig = (ps_api_service._client, ps_api_service._list_client, ps_api_service._sign_in,
            ps_api_service._sign_out, ps_api_service._get_all)

    @contextlib.asynccontextmanager
    async def fake_client(tenant=None):
        yield client

    async def noop(*a, **k):
        return None

    async def get_all(c, path, **k):
        assert path == "Directories"
        return directories or []

    ps_api_service._client = ps_api_service._list_client = fake_client
    ps_api_service._sign_in = ps_api_service._sign_out = noop
    ps_api_service._get_all = get_all

    def restore():
        (ps_api_service._client, ps_api_service._list_client, ps_api_service._sign_in,
         ps_api_service._sign_out, ps_api_service._get_all) = orig
    return restore


def test_get_directory_matches_the_domain_and_reads_its_managed_system():
    rows = [{"DomainName": "other.example", "DirectoryID": 1, "ManagedSystemID": 5},
            {"DomainName": "CORP.example.com", "DirectoryID": 2, "ManagedSystemID": 77}]
    restore = _with_client(_Client(), rows)
    try:
        got = asyncio.run(ps_api_service.get_directory(DOMAIN))
        none = asyncio.run(ps_api_service.get_directory("missing.example"))
        try:
            asyncio.run(ps_api_service.get_directory(" "))
            raise AssertionError("a blank domain was accepted")
        except ps_api_service.PSApiError:
            pass
    finally:
        restore()
    assert got["managed_system_id"] == 77 and got["id"] == "2" and none == {}


def test_get_directory_tolerates_a_row_without_a_managed_system():
    restore = _with_client(_Client(), [{"DomainName": DOMAIN, "DirectoryID": 2}])
    try:
        got = asyncio.run(ps_api_service.get_directory(DOMAIN))
    finally:
        restore()
    assert got["managed_system_id"] == 0


def test_create_directory_account_posts_without_a_password_and_returns_the_id():
    client = _Client(post=_Resp(201, {"ManagedAccountID": 412}))
    restore = _with_client(client)
    try:
        got = asyncio.run(ps_api_service.create_directory_account(900, "jsmith"))
    finally:
        restore()
    path, body = client.calls[0]
    assert got == 412 and path == "ManagedSystems/900/ManagedAccounts"
    assert body["AccountName"] == "jsmith" and body["AutoManagementFlag"] is False
    assert "Password" not in body


def test_create_directory_account_refuses_a_blank_name_an_error_and_a_blank_id():
    restore = _with_client(_Client(post=_Resp(400, None, "bad directory")))
    try:
        for args, expect in (((900, " "), "needs a name"), ((900, "bob"), "bad directory")):
            try:
                asyncio.run(ps_api_service.create_directory_account(*args))
                raise AssertionError("accepted")
            except ps_api_service.PSApiError as exc:
                assert expect in str(exc)
    finally:
        restore()
    restore = _with_client(_Client(post=_Resp(200, {})))
    try:
        try:
            asyncio.run(ps_api_service.create_directory_account(900, "bob"))
            raise AssertionError("a blank id was accepted")
        except ps_api_service.PSApiError as exc:
            assert "no id" in str(exc)
    finally:
        restore()


def test_link_account_to_system_reports_linked_already_and_refusals():
    for resp, expect in ((_Resp(204), "linked"), (_Resp(409, None, "Already linked"), "already")):
        client = _Client(post=resp)
        restore = _with_client(client)
        try:
            got = asyncio.run(ps_api_service.link_account_to_system(412, 62))
        finally:
            restore()
        assert got == expect and client.calls[0][0] == "ManagedAccounts/412/ManagedSystems/62"
    restore = _with_client(_Client(post=_Resp(403, None, "forbidden")))
    try:
        try:
            asyncio.run(ps_api_service.link_account_to_system(412, 62))
            raise AssertionError("a 403 was accepted")
        except ps_api_service.PSApiError as exc:
            assert "forbidden" in str(exc)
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
