"""The vendor account on each POV guest, vaulted in Password Safe.

Pinned here:

  * **Password Safe is the only vault.** The account is added beside the guest's admin on its
    existing managed system, and its Password Safe id is recorded the moment it exists.
  * **A skip names its reason**, never a silent success.
  * **A blank id is never stored** (a retry would create a second account).
  * **Teardown** deletes the vendor accounts, then forgets the password and the records.
  * **The built-in plays** exist, are registered, never log the password, and the Linux one
    does not need passlib on the control node.
  * The control node's grant covers the guests the account is created on.

Uses a real SQLite database and fakes the Password Safe calls. No network.

Runs under pytest, or standalone:
    python tests/test_pov_vendor_credentials.py
"""
import asyncio
import os
import sys
import tempfile
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="pov-vendor-cred-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-vendor-credentials")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import (agent_ansible_bundle, pov_env_service,  # noqa: E402
                                    pov_vendor_credentials as vc, ps_api_service)


def _name(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _env(db, ps_tenant="t-ps"):
    env = d.PovEnvironment(platform="skytap", name=_name("poc"),
                           platform_environment_id="sky-1",
                           status=pov_env_service.STATUS_ACTIVE, ps_tenant_id=ps_tenant)
    db.add(env)
    db.commit()
    return env


def _vm(db, env, name, *, os_family="linux", ip="10.9.0.10", system="55"):
    row = d.PovEnvironmentVM(environment_id=env.id, platform_vm_id=_name("vm"), name=name,
                             os_family=os_family, private_ip=ip,
                             ps_managed_system_id=system)
    db.add(row)
    db.commit()
    return row


class _FakePS:
    def __init__(self, new_id=501, raises=None):
        self.new_id, self.raises = new_id, raises
        self.created, self.deleted = [], []

    def install(self):
        self._orig = (ps_api_service.create_managed_account,
                      ps_api_service.delete_managed_account)

        async def create(system_id, name, password, tenant=None):
            if self.raises:
                raise RuntimeError(self.raises)
            self.created.append((system_id, name, password, tenant))
            return self.new_id

        async def delete(account_id, tenant=None):
            self.deleted.append((account_id, tenant))
            if self.raises == "delete":
                raise RuntimeError("boom")

        ps_api_service.create_managed_account = create
        ps_api_service.delete_managed_account = delete
        return self

    def restore(self):
        (ps_api_service.create_managed_account,
         ps_api_service.delete_managed_account) = self._orig


PS = {"api": {"base": "ps.example"}, "label": "ps"}


def test_vaulting_adds_the_account_to_the_guests_existing_system_and_records_the_id():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    vc.mark_ready(db, env, vm)
    fake = _FakePS(new_id=501).install()
    try:
        line = asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
    finally:
        fake.restore()
    system_id, name, password, tenant = fake.created[0]
    assert system_id == 55 and name == vc.ACCOUNT and password
    assert tenant == PS["api"], "the POV's own tenant, never the install's singleton"
    assert vc.ps_account_id(env, vm) == 501 and vc.vaulted_count(env) == 1
    assert "vaulted" in line and "FAILED" not in line and "skipped" not in line
    db.close()


def test_vaulting_is_idempotent():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    vc.mark_ready(db, env, vm)
    fake = _FakePS().install()
    try:
        asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
        again = asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
    finally:
        fake.restore()
    assert len(fake.created) == 1 and "already" in again
    db.close()


def test_a_guest_that_never_got_the_account_is_skipped_with_the_reason():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    fake = _FakePS().install()
    try:
        line = asyncio.run(vc.vault_vm(db, env, vm, ps=PS,
                                       problems={"web01": "the run failed: no route"}))
    finally:
        fake.restore()
    assert fake.created == []
    assert "skipped" in line and "no route" in line
    assert vc.vaulted_count(env) == 0
    db.close()


def test_a_guest_that_is_not_a_managed_system_is_skipped_not_failed():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01", system=None)
    vc.mark_ready(db, env, vm)
    fake = _FakePS().install()
    try:
        line = asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
    finally:
        fake.restore()
    assert fake.created == [] and "skipped" in line and "FAILED" not in line
    db.close()


def test_a_failed_vault_is_reported_and_records_nothing():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    vc.mark_ready(db, env, vm)
    fake = _FakePS(raises="400 bad platform").install()
    try:
        line = asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
    finally:
        fake.restore()
    assert "FAILED" in line and "bad platform" in line
    assert vc.ps_account_id(env, vm) == 0 and vc.vaulted_count(env) == 0
    db.close()


def test_cleanup_deletes_the_accounts_and_forgets_everything():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    vc.mark_ready(db, env, vm)
    fake = _FakePS(new_id=777).install()
    try:
        asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
        line = asyncio.run(vc.cleanup(db, env, ps=PS))
    finally:
        fake.restore()
    assert fake.deleted == [(777, PS["api"])]
    assert "Removed 1" in line
    assert vc.vaulted_count(env) == 0 and not vc.ready(env, vm)
    db.close()


def test_cleanup_never_raises_when_a_delete_fails():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    vc.mark_ready(db, env, vm)
    fake = _FakePS(new_id=9).install()
    try:
        asyncio.run(vc.vault_vm(db, env, vm, ps=PS))
        fake.raises = "delete"
        line = asyncio.run(vc.cleanup(db, env, ps=PS))
    finally:
        fake.restore()
    assert "could not be" in line
    db.close()


def test_the_password_is_stable_per_pov_and_meets_complexity():
    db = d.SessionLocal()
    env = _env(db)
    first = vc.password(env)
    assert vc.password(env) == first
    assert any(c.islower() for c in first) and any(c.isupper() for c in first)
    assert any(c.isdigit() for c in first)
    other = _env(db)
    assert vc.password(other) != first
    vc.forget_password(env)
    vc.forget_password(other)
    db.close()


def test_targets_cover_each_family_and_only_with_a_password_safe_tenant():
    db = d.SessionLocal()
    env = _env(db)
    _vm(db, env, "web01", os_family="linux", ip="10.9.0.1")
    _vm(db, env, "dc01", os_family="windows", ip="10.9.0.2")
    _vm(db, env, "mystery", os_family="", ip="10.9.0.3")
    assert vc.targets(db, env, "linux") == ["10.9.0.1"]
    assert vc.targets(db, env, "windows") == ["10.9.0.2"]
    bare = _env(db, ps_tenant="")
    _vm(db, bare, "web01", os_family="linux", ip="10.9.1.1")
    assert vc.targets(db, bare, "linux") == [], "no PS tenant must widen no policy"
    db.close()


def test_the_job_names_the_secret_and_never_carries_it():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    captured = {}
    orig = (vc.pov_windows_functional.preflight, vc.job_service.create_job)

    class _Agent:
        id = "agent-1"

    vc.pov_windows_functional.preflight = lambda db, env, vm: _Agent()

    def fake_create(db, **kw):
        captured.update(kw)

        class _J:
            id = "job-1"
        return _J()

    vc.job_service.create_job = fake_create
    try:
        vc.queue_prepare(db, env, vm)
    finally:
        vc.pov_windows_functional.preflight, vc.job_service.create_job = orig
    meta = captured["metadata"]
    assert meta["asset"] == vc.ASSET_LINUX and meta["transport"] == "ssh"
    assert meta["target_port"] == vc.SSH_PORT
    assert meta["secret_vars"] == {vc.PASSWORD_VAR: vc.password_config_key(env.id)}
    assert vc.password(env) not in repr(meta)
    vc.forget_password(env)
    db.close()


def test_the_builtin_plays_exist_register_and_never_log_the_password():
    for asset in (vc.ASSET_WINDOWS, vc.ASSET_LINUX):
        assert asset.split(":", 1)[1] in agent_ansible_bundle.BUILTIN_PLAYBOOKS
        body = agent_ansible_bundle.builtin_playbook(asset)
        assert body and vc.USER_VAR in body and vc.PASSWORD_VAR in body
        assert "no_log: true" in body
    linux = agent_ansible_bundle.builtin_playbook(vc.ASSET_LINUX)
    assert "password_hash" not in linux, "that filter needs passlib on the control node"
    assert "chpasswd" in linux and "visudo" in linux
    windows = agent_ansible_bundle.builtin_playbook(vc.ASSET_WINDOWS)
    assert "Administrators" in windows


def test_the_wireup_creates_no_pra_vault_account_for_the_admin():
    src = open(os.path.join(_ROOT, "web_dashboard", "services", "pov_wireup.py"),
               encoding="utf-8").read()
    body = src.split("async def wire_vm", 1)[1].split("\ndef ps_system_name", 1)[0]
    assert "vault_account_name=" not in body and "admin_password=" not in body


# ── the guest run, polled to completion ──────────────────────────────────────

class _Job:
    def __init__(self, status, error=""):
        self.status, self.error_message, self.id = status, error, "job-x"


def _patch_runs(statuses):
    """Fake the agent preflight, job creation and job reads. ``statuses`` is consumed one
    job at a time; returns a restore function."""
    jobs, queue = {}, list(statuses)

    class _Agent:
        id = "agent-1"

    orig = (vc.pov_windows_functional.preflight, vc.job_service.create_job,
            vc.job_service.get_job)
    vc.pov_windows_functional.preflight = lambda db, env, vm: _Agent()

    def create(db, **kw):
        job = _Job("queued")
        job.id = f"job-{len(jobs)}"
        jobs[job.id] = queue.pop(0)
        return job

    vc.job_service.create_job = create
    vc.job_service.get_job = lambda db, job_id: jobs[job_id]

    def restore():
        (vc.pov_windows_functional.preflight, vc.job_service.create_job,
         vc.job_service.get_job) = orig
    return restore


def test_ensure_prepared_marks_a_finished_guest_ready_and_names_a_failed_one():
    db = d.SessionLocal()
    env = _env(db)
    good = _vm(db, env, "web01", ip="10.9.2.1")
    bad = _vm(db, env, "dc01", os_family="windows", ip="10.9.2.2")
    # Guests are queued in name order: dc01 first, then web01.
    restore = _patch_runs([_Job("failed", "winrm refused"), _Job("completed")])
    lines = []
    try:
        problems = asyncio.run(vc.ensure_prepared(db, env, log=lines.append, poll_s=0))
    finally:
        restore()
    assert vc.ready(env, good) and not vc.ready(env, bad)
    assert "winrm refused" in problems["dc01"] and "web01" not in problems
    assert any("is ready" in line for line in lines)
    vc.forget_password(env)
    db.close()


def test_ensure_prepared_skips_a_guest_that_is_already_ready():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01", ip="10.9.3.1")
    vc.mark_ready(db, env, vm)
    restore = _patch_runs([])
    try:
        assert asyncio.run(vc.ensure_prepared(db, env, poll_s=0)) == {}
    finally:
        restore()
    db.close()


def test_a_refused_preflight_is_a_named_problem_not_a_raise():
    db = d.SessionLocal()
    env = _env(db)
    _vm(db, env, "web01", ip="10.9.4.1")
    orig = vc.pov_windows_functional.preflight

    def refuse(db, env, vm):
        raise vc.pov_windows_functional.FunctionalPrepError("no control node")

    vc.pov_windows_functional.preflight = refuse
    try:
        problems = asyncio.run(vc.ensure_prepared(db, env, poll_s=0))
    finally:
        vc.pov_windows_functional.preflight = orig
    assert "no control node" in problems["web01"]
    db.close()


def test_a_run_that_never_finishes_times_out_with_the_job_named():
    db = d.SessionLocal()
    env = _env(db)
    _vm(db, env, "web01", ip="10.9.5.1")
    restore = _patch_runs([_Job("running")])
    try:
        problems = asyncio.run(vc.ensure_prepared(db, env, poll_s=0, timeout_s=0))
    finally:
        restore()
    assert "still waiting" in problems["web01"]
    vc.forget_password(env)
    db.close()


def test_the_windows_job_uses_winrm_and_the_windows_play():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "dc01", os_family="windows", ip="10.9.6.1")
    captured = {}
    orig = (vc.pov_windows_functional.preflight, vc.job_service.create_job)

    class _Agent:
        id = "a"

    vc.pov_windows_functional.preflight = lambda db, env, vm: _Agent()

    def fake_create(db, **kw):
        captured.update(kw)

        class _J:
            id = "j"
        return _J()

    vc.job_service.create_job = fake_create
    try:
        vc.queue_prepare(db, env, vm)
    finally:
        vc.pov_windows_functional.preflight, vc.job_service.create_job = orig
    meta = captured["metadata"]
    assert meta["asset"] == vc.ASSET_WINDOWS and meta["transport"] == "winrm"
    assert meta["target_port"] == vc.WINRM_PORT
    vc.forget_password(env)
    db.close()


def test_a_refused_preflight_surfaces_as_a_vendor_credential_error():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01", ip="10.9.7.1")
    orig = vc.pov_windows_functional.preflight

    def refuse(db, env, vm):
        raise vc.pov_windows_functional.FunctionalPrepError("rebuild the control node")

    vc.pov_windows_functional.preflight = refuse
    try:
        try:
            vc.queue_prepare(db, env, vm)
            raise AssertionError("a refused preflight queued a job")
        except vc.VendorCredentialError as exc:
            assert "rebuild the control node" in str(exc)
    finally:
        vc.pov_windows_functional.preflight = orig
    db.close()


# ── the Password Safe REST calls ─────────────────────────────────────────────

class _Resp:
    def __init__(self, status, body=None, text=""):
        self.status_code, self._body, self.text = status, body, text

    def json(self):
        return self._body


class _Client:
    def __init__(self, post=None, delete=None):
        self._post, self._delete, self.calls = post, delete, []

    async def post(self, path, json=None):
        self.calls.append(("POST", path, json))
        return self._post

    async def delete(self, path):
        self.calls.append(("DELETE", path))
        return self._delete


def _with_client(client):
    """Point ps_api_service at a fake client; returns a restore function."""
    import contextlib
    orig = (ps_api_service._client, ps_api_service._sign_in, ps_api_service._sign_out)

    @contextlib.asynccontextmanager
    async def fake_client(tenant=None):
        yield client

    async def noop(*a, **k):
        return None

    ps_api_service._client, ps_api_service._sign_in = fake_client, noop
    ps_api_service._sign_out = noop

    def restore():
        (ps_api_service._client, ps_api_service._sign_in,
         ps_api_service._sign_out) = orig
    return restore


def test_create_managed_account_posts_to_the_system_and_returns_the_id():
    client = _Client(post=_Resp(201, {"ManagedAccountID": 912}))
    restore = _with_client(client)
    try:
        got = asyncio.run(ps_api_service.create_managed_account(55, "povvendor", "pw!"))
    finally:
        restore()
    assert got == 912
    verb, path, body = client.calls[0]
    assert path == "ManagedSystems/55/ManagedAccounts"
    assert body["AccountName"] == "povvendor" and body["AutoManagementFlag"] is True


def test_create_managed_account_surfaces_the_tenants_own_refusal():
    restore = _with_client(_Client(post=_Resp(400, None, "platform mismatch")))
    try:
        try:
            asyncio.run(ps_api_service.create_managed_account(55, "povvendor", "pw!"))
            raise AssertionError("a 400 was accepted")
        except ps_api_service.PSApiError as exc:
            assert "platform mismatch" in str(exc)
    finally:
        restore()


def test_create_managed_account_refuses_a_response_with_no_id():
    restore = _with_client(_Client(post=_Resp(200, {})))
    try:
        try:
            asyncio.run(ps_api_service.create_managed_account(55, "povvendor", "pw!"))
            raise AssertionError("a blank id was accepted")
        except ps_api_service.PSApiError as exc:
            assert "no id" in str(exc)
    finally:
        restore()


def test_create_managed_account_needs_a_name_and_a_password():
    for name, pw in (("", "pw"), ("povvendor", "")):
        try:
            asyncio.run(ps_api_service.create_managed_account(55, name, pw))
            raise AssertionError("an empty account was accepted")
        except ps_api_service.PSApiError:
            pass


def test_delete_managed_account_treats_404_as_gone_and_refuses_other_errors():
    restore = _with_client(_Client(delete=_Resp(404)))
    try:
        asyncio.run(ps_api_service.delete_managed_account(912))
    finally:
        restore()
    restore = _with_client(_Client(delete=_Resp(204)))
    try:
        asyncio.run(ps_api_service.delete_managed_account(912))
    finally:
        restore()
    restore = _with_client(_Client(delete=_Resp(409, None, "in use")))
    try:
        try:
            asyncio.run(ps_api_service.delete_managed_account(912))
            raise AssertionError("a 409 was accepted")
        except ps_api_service.PSApiError as exc:
            assert "in use" in str(exc)
    finally:
        restore()


def test_a_cleanup_with_no_tenant_still_forgets_the_records():
    db = d.SessionLocal()
    env = _env(db)
    vm = _vm(db, env, "web01")
    vc.mark_ready(db, env, vm)
    vc._record_ps_account(db, env, vm, 4)
    line = asyncio.run(vc.cleanup(db, env, ps=None))
    assert "could not be removed" in line and vc.vaulted_count(env) == 0
    db.close()


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
