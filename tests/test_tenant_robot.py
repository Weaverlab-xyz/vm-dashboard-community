"""The tenant robot: a one-shot container the dashboard launches to onboard a customer tenant.

Pinned here (design: services/tenant_robot_service.py, runners/ui-robot/robot/tenant.py):

  * **Every refusal says nothing was queued**, cheapest and most likely wrong first, and a
    request that would be refused never creates a job row.
  * **No credential is ever in job metadata**; the logins and the token ride the container's
    SECURE environment, not its plain one.
  * **The result token is single-use**: spent by the first call even when that call fails, bound
    to the job and to the name and URLs frozen at queue time, refused for a job that is not
    running, and revoked when the run ends. The robot cannot choose what is registered.
  * **Both tenants or neither**, and the reply never contains a credential.
  * **The container is launched, scrubbed of secrets in its log, and deleted** on success and on
    failure alike (the runner's own finally; the service's job is to report).
  * The image and its Dockerfile stay in step with the UI robot's, and the route is on the
    published agent router with no auth but the token.

Runs under pytest, or standalone:
    python tests/test_tenant_robot.py
"""
import ast
import asyncio
import json
import os
import re
import sys
import tempfile
import uuid
from datetime import timedelta

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="tenant-robot-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-tenant-robot")

try:
    import cryptography  # noqa: F401
    import fastapi  # noqa: F401
    import sqlalchemy  # noqa: F401
except ModuleNotFoundError as exc:  # pragma: no cover -- app deps missing
    try:
        import pytest
        pytest.skip(f"app dependencies unavailable: {exc}", allow_module_level=True)
    except ModuleNotFoundError:
        print(f"SKIP: {exc}")
        sys.exit(0)

# First-party imports UNGUARDED: a broken module must fail this file, not skip it.
from web_dashboard.database import (AuditLog, BeyondTrustTenant, Base, EphemeralState,  # noqa: E402
                                    Job, SessionLocal, engine, get_db)
from web_dashboard.services import (agent_service, bt_tenant_service,  # noqa: E402
                                    config_service, job_service, pov_ui_robot)
from web_dashboard.services import tenant_robot_service as trs  # noqa: E402

Base.metadata.create_all(bind=engine)

AUD = "https://agents.tr.test"
SECRET_USER, SECRET_PW, SECRET_TOTP = "robot@example.com", "Rb-Pw!2026-xyz", "AAAABBBBCCCCDDDD"


def _name(prefix="poc"):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _configure(*, rg="rg-test", account=True, audience=AUD, ips=""):
    # azure_resource_group has a non-blank code default, so a blank one is only reachable here.
    from web_dashboard.config import settings
    settings.azure_resource_group = rg
    config_service.set("azure_resource_group", rg)
    config_service.set(agent_service.AUDIENCE_CONFIG, audience)
    config_service.set("pov_ui_robot_egress_ips", ips)
    if account:
        pov_ui_robot.set_credentials({"robot_user": SECRET_USER, "robot_password": SECRET_PW,
                                      "robot_totp_secret": SECRET_TOTP})
    else:
        pov_ui_robot.clear_credentials()


def _db():
    return SessionLocal()


def _refusal(fn):
    try:
        fn()
    except trs.TenantRobotError as exc:
        return str(exc)
    raise AssertionError("expected a refusal")


def _queue(db, name=None, **kw):
    return trs.queue(db, name=name or _name(), ps_url="ps.example.com",
                     pra_url="pra.example.com", created_by="t", **kw)


def _finish_all(db):
    for j in db.query(Job).filter(Job.job_type == trs.JOB_TYPE,
                                  Job.status.in_(job_service.ACTIVE_STATUSES)).all():
        job_service.set_completed(db, j.id, {})


# ── the preflight ────────────────────────────────────────────────────────────

def test_every_refusal_says_nothing_was_queued_and_creates_no_job():
    _configure()
    db = _db()
    before = db.query(Job).filter(Job.job_type == trs.JOB_TYPE).count()
    bad = [
        dict(name="Bad Name!", ps_url="ps.example.com", pra_url="pra.example.com"),
        dict(name=_name(), ps_url="", pra_url="pra.example.com"),
        dict(name=_name(), ps_url="ps.example.com", pra_url=""),
    ]
    for kw in bad:
        msg = _refusal(lambda kw=kw: trs.queue(db, created_by="t", **kw))
        assert msg.endswith("Nothing was queued."), msg
    assert db.query(Job).filter(Job.job_type == trs.JOB_TYPE).count() == before
    db.close()


def test_the_name_must_be_a_label_and_must_not_be_taken():
    _configure()
    db = _db()
    taken = _name()
    bt_tenant_service.create(db, kind="pra", name=taken, base_url="pra.example.com",
                             client_id="c", secret="s", created_by="t")
    msg = _refusal(lambda: _queue(db, taken))
    assert "already registered" in msg and bt_tenant_service.LABELS["pra"] in msg and msg.endswith("Nothing was queued.")
    db.close()


def test_the_shared_robot_account_and_the_runner_are_checked():
    db = _db()
    _configure(account=False)
    msg = _refusal(lambda: _queue(db))
    assert "robot_user" in msg and "POV UI robot account" in msg
    _configure(rg="")
    assert "resource group" in _refusal(lambda: _queue(db))
    _configure(audience="")
    assert "agent URL" in _refusal(lambda: _queue(db))
    _configure()
    db.close()


def test_the_addresses_to_admit_are_addresses_and_few():
    _configure(ips="20.15.143.181, 128.203.166.10")
    assert trs.configured_ips() == ["20.15.143.181", "128.203.166.10"]
    for bad in ("10.0.0.0/8", "example.com", "::1", ",".join(f"10.0.0.{i}" for i in range(1, 12))):
        _configure(ips=bad)
        assert _refusal(trs.configured_ips).endswith("Nothing was queued."), bad
    _configure(ips="")
    assert trs.configured_ips() == []


def test_describe_reports_whether_the_button_works_and_why_not():
    db = _db()
    _configure()
    assert trs.describe(db) == {"available": True, "block": ""}
    _configure(rg="")
    state = trs.describe(db)
    assert state["available"] is False and "resource group" in state["block"]
    assert "Nothing was queued" not in state["block"]
    _configure()
    db.close()


# ── queueing ─────────────────────────────────────────────────────────────────

def test_a_queued_job_holds_names_and_urls_and_no_credential():
    _configure()
    db = _db()
    _finish_all(db)
    job = _queue(db, _name())
    blob = json.dumps(job.metadata_dict)
    assert job.job_type == "tenant_robot" and job.status == "pending"
    assert SECRET_USER not in blob and SECRET_PW not in blob and SECRET_TOTP not in blob
    assert set(job.metadata_dict) == {"description", "tenant_name", "ps_url", "pra_url"}
    assert job.metadata_dict["ps_url"] == "https://ps.example.com"
    _finish_all(db)
    db.close()


def test_one_run_at_a_time_whatever_the_name():
    _configure()
    db = _db()
    _finish_all(db)
    _queue(db, _name())
    msg = _refusal(lambda: _queue(db, _name()))
    assert "already running" in msg and msg.endswith("Nothing was queued.")
    _finish_all(db)
    db.close()


# ── the single-use token ─────────────────────────────────────────────────────

def _running_job(db, name):
    job = _queue(db, name)
    job_service.set_running(db, job.id)
    return job


def _token(db, job, name):
    return trs.issue_token(db, job_id=job.id, name=name, ps_url="https://ps.example.com",
                           pra_url="https://pra.example.com")


def test_the_token_is_stored_only_as_a_hash_and_is_single_use():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    keys = [r.key for r in db.query(EphemeralState).filter(
        EphemeralState.key.like("vmcli:tenant_robot:token:%")).all()]
    assert keys and not any(token in k for k in keys)
    bound = trs.redeem_token(db, token)
    assert bound["name"] == name and bound["job_id"] == job.id
    try:
        trs.redeem_token(db, token)
    except trs.TokenRefused:
        pass
    else:
        raise AssertionError("a token worked twice")
    _finish_all(db)
    db.close()


def test_a_token_is_refused_when_expired_unknown_or_its_job_is_not_running():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    key = trs._TOKEN_KEY.format(digest=trs._digest(token))
    row = db.query(EphemeralState).filter(EphemeralState.key == key).one()
    row.expires_at = row.expires_at - trs.TOKEN_TTL - timedelta(minutes=1)
    db.commit()
    for bad in (token, "not-a-token", ""):
        try:
            trs.redeem_token(db, bad)
        except trs.TokenRefused:
            continue
        raise AssertionError(f"accepted {bad!r}")
    # A live token for a job that has finished is spent by the refusal and still refused.
    job_service.set_completed(db, job.id, {})
    token2 = _token(db, job, name)
    try:
        trs.redeem_token(db, token2)
    except trs.TokenRefused as exc:
        assert "not running" in str(exc)
    else:
        raise AssertionError("a finished job's token worked")
    db.close()


# ── registering what the robot made ──────────────────────────────────────────

def _creds(prefix):
    return {"client_id": f"{prefix}-id", "client_secret": f"{prefix}-Sekrit-Value-123"}


def _stub_verify(ok=True, detail="checked"):
    from web_dashboard.services import bt_tenant_verify

    async def fake(tenant):
        return ok, detail
    orig = bt_tenant_verify.verify
    bt_tenant_verify.verify = fake
    return lambda: setattr(bt_tenant_verify, "verify", orig)


def test_both_tenants_are_registered_from_the_binding_and_nothing_secret_is_returned():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    undo = _stub_verify(True, "checked")
    try:
        sentence = asyncio.run(trs.register_result(
            db, token=token, pra=_creds("pra"), ps=_creds("ps")))
    finally:
        undo()
    assert name in sentence and "Sekrit" not in sentence and token not in sentence
    rows = {r.kind: r for r in db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == name)}
    assert set(rows) == {"pra", "password_safe"}
    assert rows["pra"].base_url == "https://pra.example.com"
    assert rows["password_safe"].options_dict["api_account_name"] == name
    assert rows["pra"].client_id == "pra-id" and rows["pra"].secret_enc
    assert "Sekrit" not in (rows["pra"].secret_enc or "")          # encrypted, not stored raw
    _finish_all(db)
    db.close()


def test_a_failed_verify_does_not_undo_the_registration():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    undo = _stub_verify(False, "token refused")
    try:
        sentence = asyncio.run(trs.register_result(
            db, token=token, pra=_creds("pra"), ps=_creds("ps")))
    finally:
        undo()
    assert "not yet verified" in sentence and "token refused" in sentence
    assert db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == name).count() == 2
    _finish_all(db)
    db.close()


def test_both_or_neither_and_a_failed_call_still_spends_the_token():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    # A Password Safe tenant of that name appears between the click and the post.
    bt_tenant_service.create(db, kind="password_safe", name=name, base_url="x.example.com",
                             client_id="c", secret="s", created_by="t")
    undo = _stub_verify()
    try:
        try:
            asyncio.run(trs.register_result(db, token=token, pra=_creds("pra"), ps=_creds("ps")))
        except bt_tenant_service.BTTenantError:
            pass
        else:
            raise AssertionError("registered over an existing tenant")
        kinds = [r.kind for r in db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == name)]
        assert kinds == ["password_safe"], kinds          # the PRA row was rolled back
        try:
            asyncio.run(trs.register_result(db, token=token, pra=_creds("pra"), ps=_creds("ps")))
        except trs.TokenRefused:
            pass
        else:
            raise AssertionError("a failed call did not spend the token")
    finally:
        undo()
    _finish_all(db)
    db.close()


def test_a_result_without_both_credentials_is_refused():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    try:
        asyncio.run(trs.register_result(db, token=token, pra=_creds("pra"), ps={"client_id": "x"}))
    except trs.TenantRobotError as exc:
        assert "Password Safe" in str(exc)
    else:
        raise AssertionError("accepted half a result")
    assert db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == name).count() == 0
    _finish_all(db)
    db.close()


# ── the job ──────────────────────────────────────────────────────────────────

class _FakeAzure:
    """Stands in for azure_service: records what the runner is given, returns a canned result."""
    def __init__(self, exit_code=0, output="PRA API account x is ready\n", register=None):
        self.exit_code, self.output, self.register = exit_code, output, register
        self.calls, self.swept = [], []

    async def sweep_tenant_robot_groups(self, rg, older_than_min=30):
        self.swept.append(rg)
        return 0

    async def run_aci_tenant_robot_task(self, **kw):
        self.calls.append(kw)
        if self.register:
            await self.register(kw)
        return self.exit_code, self.output


def _run_job(db, name, fake):
    from web_dashboard.services import azure_service
    saved = {k: getattr(azure_service, k) for k in ("run_aci_tenant_robot_task",
                                                    "sweep_tenant_robot_groups")}
    azure_service.run_aci_tenant_robot_task = fake.run_aci_tenant_robot_task
    azure_service.sweep_tenant_robot_groups = fake.sweep_tenant_robot_groups
    try:
        job = _queue(db, name)
        asyncio.run(trs.run(db, job_id=job.id, meta=job.metadata_dict))
    finally:
        for k, v in saved.items():
            setattr(azure_service, k, v)
    db.expire_all()
    return db.query(Job).filter(Job.id == job.id).one()


def test_secrets_ride_the_secure_environment_and_the_container_is_given_only_what_it_needs():
    _configure(ips="20.15.143.181")
    db = _db()
    _finish_all(db)
    name = _name()
    seen = {}

    async def register(kw):
        seen.update(kw)
        token = kw["secure_env"]["RESULT_TOKEN"]
        undo = _stub_verify()
        try:
            await trs.register_result(SessionLocal(), token=token, pra=_creds("pra"),
                                      ps=_creds("ps"))
        finally:
            undo()

    fake = _FakeAzure(register=register)
    job = _run_job(db, name, fake)
    assert job.status == "completed", job.error_message
    kw = fake.calls[0]
    assert set(kw["secure_env"]) == {"PRA_USER", "PRA_PASSWORD", "PRA_TOTP_SECRET", "RESULT_TOKEN"}
    assert not any(SECRET_PW in v or SECRET_USER in v or SECRET_TOTP in v or
                   kw["secure_env"]["RESULT_TOKEN"] in v for v in kw["plain_env"].values())
    assert kw["plain_env"]["ADMIT_IPS"] == "20.15.143.181"
    assert kw["plain_env"]["RESULT_URL"] == AUD + trs.RESULT_ROUTE
    assert kw["plain_env"]["TENANT_NAME"] == name
    assert kw["image"] == "chrweav/tenant-robot:latest" and kw["rg"] == "rg-test"
    assert fake.swept == ["rg-test"], "orphans are swept before a new container starts"
    # The token is revoked when the run ends, redeemed or not.
    assert db.query(EphemeralState).filter(
        EphemeralState.key.like("vmcli:tenant_robot:token:%")).count() == 0
    assert json.dumps(job.metadata_dict).find(SECRET_PW) < 0
    db.close()


def test_a_robot_that_fails_fails_the_job_with_its_last_lines_and_no_secret():
    _configure(ips="20.15.143.181")
    db = _db()
    _finish_all(db)
    leaked = f"Stopped at https://x/login\nbad value {SECRET_PW} and {SECRET_TOTP}\nSelector 'api_add' has not been recorded yet."
    job = _run_job(db, _name(), _FakeAzure(exit_code=1, output=leaked))
    assert job.status == "failed"
    assert "exited with code 1" in job.error_message and "api_add" in job.error_message
    assert SECRET_PW not in job.error_message and SECRET_TOTP not in job.error_message
    logs = " ".join(line for _seq, line in job_service.get_job_logs(db, job.id)) \
        if job_service.get_job_logs(db, job.id) and len(job_service.get_job_logs(db, job.id)[0]) == 2 \
        else str(job_service.get_job_logs(db, job.id))
    assert SECRET_PW not in logs and SECRET_TOTP not in logs
    assert db.query(EphemeralState).filter(
        EphemeralState.key.like("vmcli:tenant_robot:token:%")).count() == 0
    db.close()


def test_a_robot_that_exits_zero_without_registering_is_a_failure_not_a_success():
    _configure(ips="20.15.143.181")
    db = _db()
    _finish_all(db)
    job = _run_job(db, _name(), _FakeAzure(exit_code=0))
    assert job.status == "failed" and "result was not accepted" in job.error_message
    db.close()


# ── the ACI runner ───────────────────────────────────────────────────────────

class _Obj:
    def __init__(self, **kw):
        self.__dict__.update(kw)


class _FakeAci:
    """Just enough of the ACI client for one create / poll / logs / delete cycle."""
    def __init__(self, create_raises=False, state="Succeeded", exit_code=0):
        self.deleted, self.created, self.create_raises = [], [], create_raises
        cur = _Obj(exit_code=exit_code)
        self.group = _Obj(instance_view=_Obj(state=state),
                          containers=[_Obj(name="robot", instance_view=_Obj(current_state=cur))])
        outer = self

        class _Groups:
            def begin_create_or_update(self, rg, name, params):
                outer.created.append((rg, name, params))
                if outer.create_raises:
                    raise RuntimeError("image pull failed")
                return _Obj(result=lambda: None)

            def get(self, rg, name):
                return outer.group

            def begin_delete(self, rg, name):
                outer.deleted.append(name)
                return _Obj(result=lambda: None)

        class _Containers:
            def list_logs(self, rg, name, container):
                return _Obj(content="PRA API account x is ready\n")

        self.container_groups, self.containers = _Groups(), _Containers()


def _with_fake_aci(fake, fn):
    from web_dashboard.services import azure_aci_runners as runners, azure_service as az
    names = ("_get_aci", "Container", "ResourceRequirements", "ResourceRequests",
             "EnvironmentVariable", "ContainerGroup", "OperatingSystemTypes")
    saved = {n: getattr(az, n, None) for n in names}
    az._get_aci = lambda cred, sub: fake
    az.Container = lambda **kw: _Obj(**kw)
    az.ResourceRequirements = lambda **kw: _Obj(**kw)
    az.ResourceRequests = lambda **kw: _Obj(**kw)
    az.EnvironmentVariable = lambda **kw: _Obj(name=kw["name"], value=kw.get("value"),
                                              secure_value=kw.get("secure_value"))
    az.ContainerGroup = lambda **kw: _Obj(**kw)
    az.OperatingSystemTypes = _Obj(LINUX="Linux")
    try:
        return fn(runners)
    finally:
        for n, v in saved.items():
            setattr(az, n, v)


def test_the_runner_puts_secrets_in_secure_values_tags_the_group_and_deletes_it():
    fake = _FakeAci()
    code, out = _with_fake_aci(fake, lambda r: r._run_aci_tenant_robot_sync(
        None, "sub", "rg-x", "centralus", "chrweav/tenant-robot:latest",
        {"PRA_PASSWORD": "s3cret-value"}, {"TENANT_NAME": "poc-1"}, "abcdef1234567890"))
    assert code == 0 and "is ready" in out
    rg, name, params = fake.created[0]
    assert name == "tenant-robot-abcdef12" and params.tags["Purpose"] == "tenant-robot"
    assert params.restart_policy == "Never" and not getattr(params, "subnet_ids", None)
    env = {e.name: e for e in params.containers[0].environment_variables}
    assert env["PRA_PASSWORD"].secure_value == "s3cret-value" and env["PRA_PASSWORD"].value is None
    assert env["TENANT_NAME"].value == "poc-1" and env["TENANT_NAME"].secure_value is None
    assert getattr(params.containers[0], "command", None) is None, "the image's own entrypoint runs"
    assert fake.deleted == [name]


def test_a_container_that_cannot_start_is_still_deleted_and_a_nonzero_exit_is_reported():
    fake = _FakeAci(create_raises=True)
    try:
        _with_fake_aci(fake, lambda r: r._run_aci_tenant_robot_sync(
            None, "sub", "rg-x", "centralus", "img", {}, {}, "deadbeef00000000"))
    except RuntimeError:
        pass
    else:
        raise AssertionError("a failed create was swallowed")
    assert fake.deleted == ["tenant-robot-deadbeef"], "a failed group must not be left behind"
    failed = _FakeAci(state="Failed", exit_code=3)
    code, _ = _with_fake_aci(failed, lambda r: r._run_aci_tenant_robot_sync(
        None, "sub", "rg-x", "centralus", "img", {}, {}, "cafebabe00000000"))
    assert code == 3 and failed.deleted


# ── the files ────────────────────────────────────────────────────────────────

def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_tenant_image_keeps_the_ui_robots_base_and_hardening():
    ui, tenant = _read("runners", "ui-robot", "Dockerfile"), _read("runners", "ui-robot", "Dockerfile.tenant")
    for pattern in (r"^FROM .+$", r"^ENV PIP_BREAK_SYSTEM_PACKAGES=1$",
                    r"^RUN apt-get update[\s\S]+?rm -rf /root/.cache$",
                    r"^RUN pip install --no-cache-dir -r requirements.txt$",
                    r"^RUN python -m pip uninstall -y pip$", r"^USER 10001$"):
        a, b = (re.search(pattern, t, re.M) for t in (ui, tenant))
        assert a and b and a.group(0) == b.group(0), f"Dockerfile.tenant has drifted on {pattern!r}"
    assert 'ENTRYPOINT ["python", "-m", "robot.tenant"]' in tenant
    # Only what the job needs: no storage client, no installer flow, no CLI.
    copied = re.findall(r"^COPY (.+)$", tenant, re.M)
    assert not any("storage_client" in c or "__main__" in c for c in copied), copied


def test_the_image_is_published_and_signed():
    wf = _read(".github", "workflows", "publish-images.yml")
    block = re.search(r"- image: chrweav/tenant-robot\n(?:\s+.+\n){0,4}", wf)
    assert block and "Dockerfile.tenant" in block.group(0) and "sign: true" in block.group(0)


def test_the_robot_never_prints_a_credential_and_posts_once():
    src = _read("runners", "ui-robot", "robot", "tenant.py")
    tree = ast.parse(src)
    prints = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
              and getattr(n.func, "id", "") == "print"]
    text = "\n".join(ast.get_source_segment(src, p) or "" for p in prints)
    for banned in ("PRA_PASSWORD", "PRA_TOTP", "RESULT_TOKEN", "client_secret", "token"):
        assert banned not in text, f"tenant.py prints {banned}"
    assert src.count("requests.post(") == 1


def test_the_feature_list_matches_the_eleven_the_hand_built_group_has():
    tree = ast.parse(_read("runners", "ui-robot", "robot", "flows.py"))
    feats = next(ast.literal_eval(n.value) for n in tree.body
                 if isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "TENANT_GROUP_FEATURES")
    assert len(feats) == 11 and len(set(feats)) == 11


# ── the route ────────────────────────────────────────────────────────────────

def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_dashboard.api import agent as agent_api
    app = FastAPI()
    app.include_router(agent_api.router)

    def _get_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = _get_db
    return TestClient(app)


def test_the_route_is_unsigned_no_store_audited_and_echoes_nothing():
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    client = _client()
    undo = _stub_verify()
    try:
        ok = client.post("/api/agent/tenant-robot/result",
                         json={"token": token, "pra": _creds("pra"), "ps": _creds("ps")})
        again = client.post("/api/agent/tenant-robot/result",
                            json={"token": token, "pra": _creds("pra"), "ps": _creds("ps")})
    finally:
        undo()
    assert ok.status_code == 200 and ok.headers.get("cache-control") == "no-store"
    assert name in ok.json()["detail"] and "Sekrit" not in ok.text and token not in ok.text
    assert again.status_code == 403 and token not in again.text and "Sekrit" not in again.text
    rows = db.query(AuditLog).filter(AuditLog.action.like("agent.tenant_robot%")).all()
    blob = " ".join(f"{r.action} {r.details}" for r in rows)
    assert "agent.tenant_robot_result" in blob and "agent.tenant_robot_refused" in blob
    assert token not in blob and "Sekrit" not in blob
    _finish_all(db)
    db.close()


def test_the_body_cannot_choose_the_name_or_the_urls():
    from web_dashboard.api import agent as agent_api
    fields = set(agent_api.TenantRobotResultRequest.model_fields)
    assert fields == {"token", "pra", "ps"}, fields
    _configure()
    db = _db()
    _finish_all(db)
    name = _name()
    job = _running_job(db, name)
    token = _token(db, job, name)
    undo = _stub_verify()
    try:
        r = _client().post("/api/agent/tenant-robot/result", json={
            "token": token, "name": "evil-name", "base_url": "https://evil.example",
            "pra": _creds("pra"), "ps": _creds("ps")})
    finally:
        undo()
    assert r.status_code == 200
    assert db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == "evil-name").count() == 0
    assert db.query(BeyondTrustTenant).filter(BeyondTrustTenant.name == name).count() == 2
    _finish_all(db)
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
            import traceback
            traceback.print_exc()
            print(f"FAIL {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
