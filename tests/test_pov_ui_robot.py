"""The POV's UI robot: what the dashboard refuses, what may not cross the wire, and the
agent's side of the same contract.

Pinned here (design: docs/profiles/pov/design/ui-robot.md):

  * **The envelope carries two scalars.** No image, no URL, no credential, no environment id.
  * **The logins are write-only and leave only through the sealed bundle**, derived from the
    job row. They are never in job metadata.
  * **The robot gets its own HostConfig constant**, with nothing in it from the job, and the
    SVID volume it mounts is named by policy, never by the job.
  * **Every refusal says nothing was queued.**

Uses a real SQLite database for the dashboard half; the agent half imports agent.py and
stubs the Docker Engine. No network, no FastAPI.

Runs under pytest, or standalone:
    python tests/test_pov_ui_robot.py
"""
import json
import os
import pathlib
import sys
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-ui-robot")

from web_dashboard import database as d  # noqa: E402
from web_dashboard.database import User  # noqa: E402
from web_dashboard.utils.clock import utcnow  # noqa: E402
from datetime import timedelta  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import (agent_service, agent_ui_robot_meta,  # noqa: E402
                                    bt_tenant_service, pov_broker, pov_env_service,
                                    pov_ui_robot)
from _agent_src import load_agent, agent_source  # noqa: E402

agent = load_agent("agent_ui_robot_t")


def _name(prefix):
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def _agent(db, *, version="2.18.0", reported=("agent_discover", "agent_ui_robot")):
    import datetime
    row, _code = agent_service.create_agent(db, name=_name("brk"), created_by="t")
    row.public_key = "fake-key"
    row.agent_version = version
    row.reported_job_types = json.dumps(list(reported))
    row.last_seen_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    db.commit()
    return row


def _tenant(db, kind):
    return bt_tenant_service.create(
        db, kind=kind, name=_name(kind.replace("_", "-")),
        base_url=f"{kind[:3]}.example.com/BeyondTrust/api/x",
        client_id="cid", secret="sekrit", created_by="t",
        options={"jump_group_name": "POV", "jumpoint_name": "gw"} if kind == "pra" else {})


def _env(db, **kw):
    env = d.PovEnvironment(platform="skytap", name=_name("poc"),
                           platform_environment_id="sky-1",
                           status=pov_env_service.STATUS_ACTIVE, **kw)
    db.add(env)
    db.commit()
    return env


def _ready(db):
    """A POV with everything the installer task needs, so a test can take one thing away."""
    row = _agent(db)
    ps, pra = _tenant(db, "password_safe"), _tenant(db, "pra")
    env = _env(db, broker_agent_id=row.id, ps_tenant_id=ps["id"], pra_tenant_id=pra["id"])
    pov_ui_robot.set_credentials({"robot_user": "svc-robot", "robot_password": "ps-pw-123456",
                                  "robot_totp_secret": "AAAABBBBCCCCDDDD"})
    from web_dashboard.services import config_service
    config_service.set("pov_ui_robot_dashboard_url", "https://pov.example.com/")
    return env, row


def _refusal(fn):
    try:
        fn()
    except pov_ui_robot.UiRobotError as exc:
        return str(exc)
    raise AssertionError("expected a refusal")


# ── what may cross the wire ──────────────────────────────────────────────────

def test_the_envelope_carries_two_scalars_and_no_string_of_substance():
    payload = agent_ui_robot_meta.envelope_payload(
        {"task": "installer", "timeout_s": 900, "image": "evil/image", "command": "rm -rf /",
         "environment_id": "env-1", "ps_password": "hunter2"})
    assert set(payload) == set(agent_ui_robot_meta.UI_ROBOT_META_KEYS)
    assert payload["task"] in agent_ui_robot_meta.VALID_TASKS
    assert isinstance(payload["timeout_s"], int)


def test_the_description_stays_off_the_envelope():
    meta = agent_ui_robot_meta.ui_robot_meta({"task": "installer"}, description="free text")
    assert meta["description"] == "free text"
    assert "description" not in agent_ui_robot_meta.envelope_payload(meta)


def test_an_unknown_task_falls_back_to_the_smaller_one_and_is_refused_at_queue_time():
    assert agent_ui_robot_meta.normalize({"task": "wipe"})["task"] == "installer"
    assert agent_ui_robot_meta.check({"task": "wipe"})


def test_the_timeout_is_clamped():
    assert agent_ui_robot_meta.normalize({"timeout_s": 1})["timeout_s"] == 60
    assert agent_ui_robot_meta.normalize({"timeout_s": 10 ** 9})["timeout_s"] == 3600


# ── the preflight ────────────────────────────────────────────────────────────

def test_a_ready_pov_queues_a_job_with_no_credential_in_it():
    db = d.SessionLocal()
    env, row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="tester")
    assert job.job_type == "agent_ui_robot"
    blob = repr(job.metadata_dict)
    for secret in ("ps-pw-123456", "AAAABBBBCCCCDDDD", "svc-robot"):
        assert secret not in blob
    assert job.metadata_dict["environment_id"] == env.id
    assert job.metadata_dict["task"] == "installer"
    db.close()


def test_an_old_agent_is_refused_with_the_rebuild_remedy():
    db = d.SessionLocal()
    env, row = _ready(db)
    row.agent_version = "2.17.0"
    db.commit()
    text = _refusal(lambda: pov_ui_robot.preflight(db, env, "installer"))
    assert "Rebuild control node" in text and "Nothing was queued." in text
    db.close()


def test_a_policy_that_predates_the_grant_is_refused():
    db = d.SessionLocal()
    env, row = _ready(db)
    row.reported_job_types = json.dumps(["agent_discover"])
    db.commit()
    text = _refusal(lambda: pov_ui_robot.preflight(db, env, "installer"))
    assert "predates" in text and "Nothing was queued." in text
    db.close()


def test_a_pov_with_no_control_node_is_refused():
    db = d.SessionLocal()
    env = _env(db)
    text = _refusal(lambda: pov_ui_robot.preflight(db, env, "installer"))
    assert "Nothing was queued." in text
    db.close()


def test_missing_logins_are_named_and_never_echoed():
    db = d.SessionLocal()
    env, _row = _ready(db)
    pov_ui_robot.set_credentials({"robot_password": ""})
    text = _refusal(lambda: pov_ui_robot.preflight(db, env, "installer"))
    assert "robot_password" in text and "Nothing was queued." in text
    assert "ps-pw-123456" not in text
    db.close()


def test_the_integration_needs_no_password_safe_credential_from_anyone():
    """The robot makes its own Password Safe credentials, so a tenant with no API client id and
    secret is not a reason to refuse, and nothing is asked of the presenter."""
    db = d.SessionLocal()
    env, _row = _ready(db)
    ps = bt_tenant_service.resolve(db, "password_safe", env.ps_tenant_id)
    bt_tenant_service.update(db, ps.id, client_id="", updated_by="t")
    assert pov_ui_robot.preflight(db, env, "integration")
    db.close()


def test_an_unknown_task_is_refused():
    db = d.SessionLocal()
    env, _row = _ready(db)
    assert "Nothing was queued." in _refusal(lambda: pov_ui_robot.preflight(db, env, ""))
    assert _refusal(lambda: pov_ui_robot.preflight(db, env, "wipe"))
    db.close()


# ── the logins ───────────────────────────────────────────────────────────────

def test_stored_logins_are_reported_as_flags_never_values():
    db = d.SessionLocal()
    env, _row = _ready(db)
    state = pov_ui_robot.credential_state()
    assert state["robot_user"] is True and state["robot_totp_secret"] is True
    assert all(isinstance(v, bool) for v in state.values())
    db.close()


def test_an_unknown_credential_field_is_refused_not_dropped():
    db = d.SessionLocal()
    env, _row = _ready(db)
    assert "bogus" in _refusal(lambda: pov_ui_robot.set_credentials({"bogus": "x"}))
    db.close()


def test_the_shared_account_lives_in_the_settings_keys_and_a_reference_resolves():
    """One account for every POV, kept under the Settings panel's keys. A secret reference in
    any of them is resolved when the bundle is built (config_service.get does that), so the
    bundle holds the real value and the panel never has to."""
    from web_dashboard.services import config_service
    db = d.SessionLocal()
    env, _row = _ready(db)
    pov_ui_robot.set_credentials({"robot_user": "svc-robot"})
    assert config_service.get("pov_ui_robot_user") == "svc-robot"
    assert config_service.get("pov/ui_robot/robot_user") == ""
    config_service.set("pov_ui_robot_password", "aws_sm://dashboard/robot_password")
    real = config_service._resolve_external
    try:
        config_service._resolve_external = lambda raw, workgroup=None: "from-the-vault"
        assert pov_ui_robot._get("robot_password") == "from-the-vault"
    finally:
        config_service._resolve_external = real
    pov_ui_robot.set_credentials({"robot_password": "ps-pw-123456"})
    db.close()


def test_an_account_stored_by_the_pov_page_is_still_read():
    """Before the Settings panel the POV page wrote pov/ui_robot/<field>. An install that
    stored its account then must keep working until it is saved again in Settings."""
    from web_dashboard.services import config_service
    config_service.delete("pov_ui_robot_totp_secret")
    config_service.set("pov/ui_robot/robot_totp_secret", "LEGACYTOTP234567")
    try:
        assert pov_ui_robot._get("robot_totp_secret") == "LEGACYTOTP234567"
        assert pov_ui_robot.credential_state()["robot_totp_secret"] is True
        pov_ui_robot.set_credentials({"robot_totp_secret": "NEWTOTP234567"})
        assert config_service.get("pov/ui_robot/robot_totp_secret") == ""
        assert pov_ui_robot._get("robot_totp_secret") == "NEWTOTP234567"
    finally:
        pov_ui_robot.set_credentials({"robot_totp_secret": ""})
        config_service.delete("pov/ui_robot/robot_totp_secret")


def test_the_settings_panel_is_wired_everywhere_it_has_to_be():
    """The panel needs the model, the registry entry, the config-only entry (no toggle), the
    secret list (so GET never returns a value and the Secrets page can move them to a vault),
    config fields, the integrations row and the include. Missing any one fails silently."""
    from web_dashboard.api import setup as setup_api
    from web_dashboard.config import Settings
    from web_dashboard.services import secret_hygiene
    fields = ("pov_ui_robot_user", "pov_ui_robot_password", "pov_ui_robot_totp_secret")
    assert setup_api._FEATURE_MODELS["pov_ui_robot"] is setup_api.PovUiRobotFeatureConfig
    assert "pov_ui_robot" in setup_api._CONFIG_ONLY_FEATURES
    for f in fields:
        assert f in Settings.model_fields, f
        assert f in secret_hygiene.SECRET_KEYS, f
        assert f in setup_api.PovUiRobotFeatureConfig.model_fields, f
    root = pathlib.Path(_ROOT) / "web_dashboard" / "templates"
    assert (root / "settings" / "panels" / "pov_ui_robot.html").is_file()
    assert 'settings/panels/pov_ui_robot.html' in (root / "settings.html").read_text(encoding="utf-8")
    assert "key: 'pov_ui_robot'" in (root / "settings" / "script" / "integrations.js").read_text(encoding="utf-8")
    panel = (root / "settings" / "panels" / "pov_ui_robot.html").read_text(encoding="utf-8")
    for f in fields:
        assert f"panelCfg.{f}" in panel, f


def test_the_pov_page_has_no_robot_form():
    """The account is one setting for every POV, so the POV page only points at Settings."""
    root = pathlib.Path(_ROOT) / "web_dashboard"
    page = (root / "templates" / "pov" / "detail.html").read_text(encoding="utf-8")
    script = (root / "static" / "js" / "pov_detail.js").read_text(encoding="utf-8")
    for gone in ("robotDraft", "saveRobotLogins", "robotFields", "robotOpen"):
        assert gone not in page and gone not in script, gone
    assert 'href="/settings"' in page


def test_teardown_leaves_the_shared_account_alone():
    """The robot account belongs to every POV, so one POV's teardown must not delete it."""
    from web_dashboard.services import pov_resource_broker
    db = d.SessionLocal()
    env, _row = _ready(db)
    pov_resource_broker.teardown(db, env)
    assert pov_ui_robot.credential_state()["robot_password"] is True
    db.close()


def test_the_installer_bundle_signs_in_through_pathfinder_and_carries_no_ps_login():
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    bundle, scrub = pov_ui_robot.bundle_for_job(db, job, "https://dash.example.com/")
    assert bundle["PRA_PASSWORD"] == "ps-pw-123456"
    assert not any(k.startswith("PS_") and k not in ("PS_URL", "PS_GROUP") for k in bundle)
    assert bundle["DASHBOARD_URL"] == "https://pov.example.com"  # the Settings value
    assert bundle["POV_ENV_ID"] == env.id
    from urllib.parse import urlsplit
    assert urlsplit(bundle["PS_URL"]).hostname == "pas.example.com"
    assert urlsplit(bundle["PS_URL"]).scheme == "https"
    assert "/BeyondTrust" not in bundle["PS_URL"]
    assert "ps-pw-123456" in scrub and "AAAABBBBCCCCDDDD" in scrub
    db.close()


def test_the_integration_bundle_uses_the_shared_account_and_names_the_group():
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="integration", created_by="t")
    bundle, scrub = pov_ui_robot.bundle_for_job(db, job, "https://dash.example.com")
    assert bundle["PRA_USER"] == "svc-robot" and bundle["PRA_PASSWORD"] == "ps-pw-123456"
    # No Password Safe credential rides along: the robot makes its own. It is told which group
    # authorizes the Application User, which is named after the tenant.
    assert "PS_CLIENT_ID" not in bundle and "PS_CLIENT_SECRET" not in bundle
    ps = bt_tenant_service.resolve(db, "password_safe", env.ps_tenant_id)
    assert bundle["PS_GROUP"] == ps.name
    assert "sekrit" not in scrub and "ps-pw-123456" in scrub
    db.close()


def test_the_bundle_is_derived_from_the_job_row_alone():
    """A job naming no POV, or a gone one, gets nothing, so a stolen agent identity cannot
    ask for another POV's logins."""
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    meta = dict(job.metadata_dict)
    meta["environment_id"] = ""
    job.metadata_dict = meta
    assert _refusal(lambda: pov_ui_robot.bundle_for_job(db, job, "https://x"))
    db.close()


def test_the_seal_ref_matches_the_agent_build():
    src = agent_source()
    assert f'UI_ROBOT_SEAL_REF = "{pov_ui_robot.SEAL_REF}"' in src


# ── the broker's policy and bootstrap ────────────────────────────────────────

def test_the_policy_grants_the_robot_only_when_asked():
    plain = pov_broker.render_policy(["10.0.0.5"])
    assert "agent_ui_robot" not in plain and "ui_robot:" not in plain
    robot = pov_broker.render_policy(["10.0.0.5"], ui_robot=True)
    assert "  - agent_ui_robot" in robot
    assert f"  image: {pov_broker.UI_ROBOT_IMAGE}" in robot
    assert f"  svid_volume: {pov_broker.GUEST_JWT_VOLUME}" in robot
    assert robot.isascii()


def test_the_helper_mints_a_second_svid_for_the_token_endpoint():
    spire = {"server_address": "spire.example.com", "server_port": 8081,
             "trust_domain": "example.org", "join_token": "abcdef12-3456-7890",
             "bootstrap_pem": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"}
    block = pov_broker._render_spire_block(spire, "https://dash.example.com")
    assert 'jwt_audience="https://dash.example.com/api/agent/attest"' in block
    assert 'jwt_audience="https://dash.example.com/api/oauth/token"' in block
    assert 'jwt_svid_file_name="oauth.jwt"' in block


def test_the_robot_is_a_signed_published_image_and_a_granted_type():
    wf = pathlib.Path(_ROOT, ".github", "workflows", "publish-images.yml").read_text(
        encoding="utf-8")
    entry = wf.split("image: chrweav/ui-robot", 1)[1].split("- image:", 1)[0]
    assert "context: runners/ui-robot" in entry and "sign: true" in entry
    assert "agent_ui_robot" in agent_service.AGENT_JOB_TYPES
    assert "agent_ui_robot" not in pov_broker.BROKER_JOB_TYPES


# ── the agent's side ─────────────────────────────────────────────────────────

class _Policy:
    ui_robot_enabled = True
    ui_robot_image_name = "chrweav/ui-robot:test"
    ui_robot_svid_volume = "dashboard_agent_spiffe_jwt"
    ui_robot_network = "bridge"
    ui_robot_max_runtime_minutes = 30
    ansible_enabled = False
    ansible_network = "bridge"
    ansible_max_runtime_minutes = 20

    def ui_robot_image(self):
        return self.ui_robot_image_name


class _Engine:
    def __init__(self):
        self.created = None
        self.archived = None

    def __call__(self, method, path, body=None, timeout=60.0, raw=False):
        if path == "/containers/create":
            self.created = body
            return 201, {"Id": "c0ffee"}
        if path.endswith("/start"):
            return 204, {}
        if path.endswith("/wait"):
            return 200, {"StatusCode": 0}
        return 200, {}


def _run_robot(task="installer", bundle=None, mode="enforce"):
    engine = _Engine()
    originals = (agent._engine, agent._archive_put, agent._stream_logs, agent.MODE)
    agent._engine = engine
    agent._archive_put = lambda c, dest, files, owner=None: setattr(
        engine, "archived", (dest, dict(files), owner))
    agent._stream_logs = lambda *a, **k: None
    agent.MODE = mode
    fetched = []

    class _Dash:
        def ui_robot_bundle(self, job_id):
            fetched.append(job_id)
            return bundle if bundle is not None else {"ROBOT_TASK": task, "PS_PASSWORD": "x"}

    try:
        result = agent.run_ui_robot({"task": task, "timeout_s": 600}, _Policy(),
                                    lambda _m: None, lambda: False, "job-1", _Dash())
    finally:
        agent._engine, agent._archive_put, agent._stream_logs, agent.MODE = originals
    return engine, result, fetched


def test_the_robot_hostconfig_is_a_constant_a_browser_can_run_in():
    host = agent._UI_ROBOT_HOSTCONFIG
    assert host["Privileged"] is False and host["Binds"] == []
    assert host["CapDrop"] == ["ALL"] and host["ReadonlyRootfs"] is True
    assert "no-new-privileges:true" in host["SecurityOpt"]
    assert host["ShmSize"] >= 512 * 1024 * 1024, "Chromium crashes on a 64 MB /dev/shm"
    assert host["Memory"] > agent._ANSIBLE_MEMORY


def test_the_robot_spec_comes_from_policy_and_constants():
    engine, result, fetched = _run_robot()
    spec = engine.created
    assert spec["Image"] == "chrweav/ui-robot:test"
    host = spec["HostConfig"]
    assert host["NetworkMode"] == "bridge" and host["Privileged"] is False
    svid = [m for m in host["Mounts"] if m.get("Source")]
    assert svid == [{"Type": "volume", "Source": "dashboard_agent_spiffe_jwt",
                     "Target": "/run/spiffe/jwt", "ReadOnly": True}]
    assert spec["User"] == f"{agent._UI_ROBOT_UID}:{agent._UI_ROBOT_UID}"
    assert fetched == ["job-1"] and result == {"task": "installer", "ok": True}


def test_the_logins_are_a_file_not_the_environment():
    engine, _result, _f = _run_robot(bundle={"ROBOT_TASK": "installer", "PS_PASSWORD": "pw-zzz"})
    env = " ".join(engine.created["Env"])
    assert "pw-zzz" not in env and "PS_PASSWORD" not in env
    dest, files, owner = engine.archived
    assert dest == "/opt/job" and owner == (agent._UI_ROBOT_UID, agent._UI_ROBOT_UID)
    assert b"pw-zzz" in files["opt/job/bundle.json"]
    assert "ROBOT_BUNDLE_FILE=/opt/job/bundle.json" in engine.created["Env"]


def test_audit_mode_fetches_nothing_and_starts_nothing():
    engine, result, fetched = _run_robot(mode="audit")
    assert engine.created is None and fetched == [] and result["audit"] is True


def test_a_bundle_for_another_task_is_refused():
    try:
        _run_robot(task="installer", bundle={"ROBOT_TASK": "integration"})
    except agent.PolicyRefusal:
        return
    raise AssertionError("a bundle for a different task must be refused")


def test_an_unknown_task_never_reaches_the_dashboard():
    try:
        _run_robot(task="wipe")
    except agent.PolicyRefusal:
        return
    raise AssertionError("expected a refusal")


def test_the_policy_block_is_parsed_and_a_bad_volume_name_is_fatal():
    class P:
        pass
    pol = P()
    agent.parse_ui_robot(pol, {"enabled": True, "image": "i:1", "svid_volume": "vol_1"})
    assert pol.ui_robot_enabled and pol.ui_robot_svid_volume == "vol_1"
    for bad in ("/etc:/x", "a b", "../x", "v;rm"):
        try:
            agent.parse_ui_robot(P(), {"enabled": True, "image": "i", "svid_volume": bad})
        except agent.AgentFatal:
            continue
        raise AssertionError(f"{bad!r} must not be accepted as a volume name")


def test_the_robot_has_its_own_slot_and_never_runs_serially():
    original = getattr(agent.POLICY, "job_types", None) if agent.POLICY else None
    slots = agent.JobSlots(1, robot=True)
    assert slots.serial is False
    assert agent.JobSlots(1, robot=False).serial is True
    assert slots._kind("agent_ui_robot") == "robot"
    assert slots._kind("agent_discover") == "other"
    assert original is None or original == agent.POLICY.job_types


def test_the_robot_image_is_refused_when_policy_does_not_enable_it():
    pol = agent.Policy.__new__(agent.Policy)
    pol.ui_robot_enabled, pol.ui_robot_image_name = False, ""
    try:
        agent.Policy.ui_robot_image(pol)
    except agent.PolicyRefusal as exc:
        assert "Rebuild control node" in str(exc)
        return
    raise AssertionError("expected a refusal")


# ── what the setup ladder reads ──────────────────────────────────────────────

def test_describe_reports_flags_and_the_preflights_own_refusal():
    db = d.SessionLocal()
    env, _row = _ready(db)
    out = pov_ui_robot.describe(db, env)
    assert out["ui_robot_wanted"] is True and out["ui_robot_job_id"] == ""
    assert out["ui_robot_installer_block"] == ""
    assert out["ui_robot_integration_block"] == ""
    assert "Nothing was queued" not in out["ui_robot_integration_block"]
    assert all(isinstance(v, bool) for v in out["ui_robot_stored"].values())
    for secret in ("ps-pw-123456", "AAAABBBBCCCCDDDD", "svc-ps"):
        assert secret not in repr(out)
    db.close()


def test_describe_agrees_with_what_queue_would_do():
    db = d.SessionLocal()
    env, _row = _ready(db)
    assert pov_ui_robot.describe(db, env)["ui_robot_installer_block"] == ""
    pov_ui_robot.queue(db, env, task="installer", created_by="t")
    out = pov_ui_robot.describe(db, env)
    assert out["ui_robot_job_id"]
    pov_ui_robot.clear_credentials()
    assert "robot_user" in pov_ui_robot.describe(db, env)["ui_robot_installer_block"]
    db.close()


def test_a_second_robot_task_is_refused_while_one_is_active():
    db = d.SessionLocal()
    env, _row = _ready(db)
    first = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    msg = _refusal(lambda: pov_ui_robot.queue(db, env, task="installer", created_by="t"))
    assert "already running" in msg and msg.endswith("Nothing was queued.")
    assert pov_ui_robot.active_job(db, env).id == first.id
    first.status = "completed"
    db.commit()
    assert pov_ui_robot.active_job(db, env) is None
    db.close()



def test_describe_names_the_running_task_and_the_list_reads_jobs_once():
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    out = pov_ui_robot.describe(db, env)
    assert out["ui_robot_job_id"] == job.id and out["ui_robot_task"] == "installer"
    batch = pov_ui_robot.active_jobs(db)
    assert batch[env.id].id == job.id
    # The list passes its batched entry; the answer is the same as describing alone.
    assert pov_ui_robot.describe(db, env, running=batch.get(env.id)) == out
    assert pov_ui_robot.describe(db, env, running=None)["ui_robot_job_id"] == ""
    job.status = "completed"
    db.commit()
    db.close()


def test_a_held_queue_claim_refuses_a_second_request_and_a_stale_one_is_taken():
    from datetime import timedelta
    from web_dashboard.utils.clock import utcnow
    db = d.SessionLocal()
    env, _row = _ready(db)
    key = pov_ui_robot._CLAIM.format(env_id=env.id)
    # Another worker is mid-queue: this request must not also queue.
    db.add(d.EphemeralState(key=key, value="", expires_at=utcnow() + timedelta(seconds=30)))
    db.commit()
    msg = _refusal(lambda: pov_ui_robot.queue(db, env, task="installer", created_by="t"))
    assert "already running" in msg and pov_ui_robot.active_job(db, env) is None
    # A claim left by a dead process expires rather than blocking the POV for good.
    db.query(d.EphemeralState).filter(d.EphemeralState.key == key).update(
        {d.EphemeralState.expires_at: utcnow() - timedelta(seconds=1)})
    db.commit()
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    # And a successful queue gives the claim back.
    assert db.query(d.EphemeralState).filter(d.EphemeralState.key == key).first() is None
    job.status = "completed"
    db.commit()
    db.close()


def test_the_installer_calls_the_configured_dashboard_url_not_the_agent_host():
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    bundle, _scrub = pov_ui_robot.bundle_for_job(db, job, "https://agents.example.com")
    assert bundle["DASHBOARD_URL"] == "https://pov.example.com"
    db.close()


def test_the_installer_is_refused_without_a_dashboard_url_and_integration_is_not():
    from web_dashboard.services import config_service
    db = d.SessionLocal()
    env, _row = _ready(db)
    config_service.set("pov_ui_robot_dashboard_url", "")
    try:
        msg = _refusal(lambda: pov_ui_robot.queue(db, env, task="installer", created_by="t"))
        assert "Dashboard URL for the robot" in msg and msg.endswith("Nothing was queued.")
        pov_ui_robot.queue(db, env, task="integration", created_by="t")  # never calls the dashboard
    finally:
        config_service.set("pov_ui_robot_dashboard_url", "https://pov.example.com/")
        db.close()


def test_the_installer_bundle_carries_a_per_job_dashboard_client_that_authenticates():
    from web_dashboard.services import service_accounts
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    bundle, scrub = pov_ui_robot.bundle_for_job(db, job, "https://agents.example.com")
    cid, secret = bundle["DASHBOARD_CLIENT_ID"], bundle["DASHBOARD_CLIENT_SECRET"]
    client = service_accounts.authenticate_client(db, cid, secret)
    assert client is not None, "the minted secret must work at the token endpoint"
    assert client.secret_expires_at - utcnow() <= pov_ui_robot.ROBOT_SECRET_LIFETIME
    assert secret in scrub
    user = db.query(User).filter(User.id == client.user_id).first()
    assert user.is_service_account and not user.is_admin
    assert user.permissions_dict == pov_ui_robot.ROBOT_PERMISSIONS
    db.close()


def test_the_integration_bundle_gets_no_dashboard_client():
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="integration", created_by="t")
    bundle, _scrub = pov_ui_robot.bundle_for_job(db, job, "https://agents.example.com")
    assert "DASHBOARD_CLIENT_ID" not in bundle and "DASHBOARD_CLIENT_SECRET" not in bundle
    db.close()


def test_the_robot_account_is_re_pinned_and_expired_clients_are_revoked():
    from web_dashboard.database import OAuthClient
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    first, _s = pov_ui_robot.mint_job_client(db, job, env)
    user = db.query(User).filter(User.username == pov_ui_robot.robot_account_name(env)).first()
    user.permissions_dict = {"vms": ["read", "write"]}          # a hand edit that widens it
    row = db.query(OAuthClient).filter(OAuthClient.client_id == first).first()
    row.secret_expires_at = utcnow() - timedelta(minutes=1)    # that job's secret has lapsed
    db.commit()
    second, _s = pov_ui_robot.mint_job_client(db, job, env)
    db.expire_all()
    assert first != second
    assert db.query(OAuthClient).filter(OAuthClient.client_id == first).first().is_active is False
    assert db.query(OAuthClient).filter(OAuthClient.client_id == second).first().is_active is True
    user = db.query(User).filter(User.username == pov_ui_robot.robot_account_name(env)).first()
    assert user.permissions_dict == pov_ui_robot.ROBOT_PERMISSIONS
    db.close()


def test_the_robot_prefers_the_client_secret_over_the_agents_svid():
    src = (pathlib.Path(__file__).resolve().parent.parent / "runners" / "ui-robot" / "robot"
           / "__main__.py").read_text(encoding="utf-8")
    fn = src[src.index("def _dashboard"):src.index("def run_installer")]
    assert fn.index("DASHBOARD_CLIENT_SECRET") < fn.index("from_spiffe_svid"), (
        "the agent always sets DASHBOARD_SPIFFE_JWT_FILE, so the secret must be checked first")


def test_the_robot_account_reaches_only_its_own_pov():
    from web_dashboard.api import pov_gates
    from web_dashboard.api.auth import pov_env_scope
    db = d.SessionLocal()
    env, _row = _ready(db)
    other = _env(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="t")
    cid, _secret = pov_ui_robot.mint_job_client(db, job, env)
    user = db.query(User).filter(User.username == pov_ui_robot.robot_account_name(env)).first()
    assert pov_gates.may_on_env(user, db, env.id, "write") is True
    assert pov_gates.may_on_env(user, db, other.id, "write") is False
    assert pov_gates.may_on_env(user, db, env.id, "delete") is False
    assert pov_env_scope(user, db) == {env.id}        # every other POV is a 404
    db.close()


def test_the_minted_secret_stages_the_key_on_its_own_pov_over_http_and_not_on_another():
    """End to end through the real token endpoint and route gates: the POV is owned by a human
    (or nobody), never by the service account, so access has to come from its picker."""
    import base64
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_dashboard.api import oauth as oauth_api, pov as pov_api
    oauth_api._client_ip = lambda request: "10.9.9.9"
    app = FastAPI()
    app.include_router(oauth_api.router)
    app.include_router(pov_api.router)
    c = TestClient(app)
    db = d.SessionLocal()
    env, _row = _ready(db)
    other = _env(db)
    job = pov_ui_robot.queue(db, env, task="installer", created_by="a-human")
    b, _scrub = pov_ui_robot.bundle_for_job(db, job, "https://agents.example.com")
    basic = base64.b64encode(
        f"{b['DASHBOARD_CLIENT_ID']}:{b['DASHBOARD_CLIENT_SECRET']}".encode()).decode()
    tok = c.post("/api/oauth/token", data={"grant_type": "client_credentials"},
                 headers={"Authorization": "Basic " + basic})
    assert tok.status_code == 200, tok.text
    hdr = {"Authorization": "Bearer " + tok.json()["access_token"]}
    body = {"asset": "x.exe", "installer_key": "k", "install": False}
    assert c.post(f"/api/pov/managed/{env.id}/resource-broker", json=body,
                  headers=hdr).status_code == 202
    assert c.post(f"/api/pov/managed/{other.id}/resource-broker", json=body,
                  headers=hdr).status_code in (403, 404)
    db.close()


def test_the_brokers_task_is_known_and_reads_only():
    assert "brokers" in agent_ui_robot_meta.VALID_TASKS
    assert agent_ui_robot_meta.check({"task": "brokers"}) == ""
    db = d.SessionLocal()
    env, _row = _ready(db)
    job = pov_ui_robot.queue(db, env, task="brokers", created_by="t")
    assert job.metadata_dict["task"] == "brokers"
    bundle, scrub = pov_ui_robot.bundle_for_job(db, job, "https://agents.example.com")
    assert bundle["ROBOT_TASK"] == "brokers"
    assert bundle["PRA_USER"] == "svc-robot" and bundle["PRA_PASSWORD"] == "ps-pw-123456"
    # Read-only: no dashboard client to upload with, and no group to grant anything to.
    assert "DASHBOARD_CLIENT_ID" not in bundle and "DASHBOARD_CLIENT_SECRET" not in bundle
    assert "PS_GROUP" not in bundle
    assert "ps-pw-123456" in scrub
    db.close()


def test_the_agent_runs_the_brokers_task_and_still_refuses_an_unknown_one():
    engine, result, _fetched = _run_robot(task="brokers", bundle={"ROBOT_TASK": "brokers"})
    assert result == {"task": "brokers", "ok": True}
    try:
        _run_robot(task="wipe", bundle={"ROBOT_TASK": "wipe"})
    except agent.PolicyRefusal:
        return
    raise AssertionError("an unknown task must be refused")


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e!r}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
