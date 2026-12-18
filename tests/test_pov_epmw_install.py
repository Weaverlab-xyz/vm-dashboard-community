"""EPM for Windows, slice 3: install the agent on a Windows guest, enrolled in the CUSTOMER's
instance.

Pins the properties whose absence is silent: the installation key is a second encrypted
column that never leaves the service; the msiexec arguments are built at bundle assembly and
the job row names only the variable; a POV can only enroll into its own tenant; an install
refuses what it cannot do with the remedy.

Uses a real SQLite database, no network. Runs under pytest, or standalone:
    python tests/test_pov_epmw_install.py
"""
import json
import os
import sys
import uuid
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-epmw-install")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)
from web_dashboard.services import bt_tenant_service as t  # noqa: E402
from web_dashboard.services import epmw_service, pov_epmw_agent  # noqa: E402

KEY = "INSTALL-KEY-do-not-log"
OPTS = {"tenant_id": "ten-1", "installation_id": "inst-2", "group_id": "grp-3"}


def _mk(db, **kw):
    kw.setdefault("name", f"acme-{uuid.uuid4().hex[:8]}")
    kw.setdefault("base_url", "acme-services.pm.beyondtrustcloud.com")
    kw.setdefault("client_id", "cid")
    kw.setdefault("secret", "api-secret")
    kw.setdefault("install_key", KEY)
    kw.setdefault("options", dict(OPTS))
    return t.create(db, kind="epmw", **kw)


def _resolved(db, **kw):
    return t.resolve(db, "epmw", _mk(db, **kw)["id"])


def test_the_key_is_encrypted_at_rest_and_never_serialised():
    db = d.SessionLocal()
    made = _mk(db)
    assert made["has_install_key"] is True
    assert KEY not in json.dumps(made) and "install_key" not in made
    row = db.query(d.BeyondTrustTenant).filter_by(id=made["id"]).one()
    assert row.install_key_enc and KEY not in row.install_key_enc
    tenant = t.resolve(db, "epmw", made["id"])
    assert tenant.install_key == KEY and KEY not in repr(tenant)
    db.close()


def test_a_blank_key_keeps_the_stored_one_and_a_new_one_replaces_it():
    db = d.SessionLocal()
    made = _mk(db)
    t.update(db, made["id"], install_key="", options=dict(OPTS))
    assert t.resolve(db, "epmw", made["id"]).install_key == KEY
    t.update(db, made["id"], install_key="NEW-KEY")
    assert t.resolve(db, "epmw", made["id"]).install_key == "NEW-KEY"
    db.close()


def test_a_tenant_with_no_key_has_none_and_an_unreadable_one_reads_as_none():
    db = d.SessionLocal()
    made = _mk(db, install_key="")
    assert made["has_install_key"] is False
    assert t.resolve(db, "epmw", made["id"]).install_key == ""
    row = db.query(d.BeyondTrustTenant).filter_by(id=made["id"]).one()
    row.install_key_enc = "plain-text-not-fernet"          # decrypt_value would return this
    db.commit()
    assert t.resolve(db, "epmw", made["id"]).install_key == ""
    db.close()


def test_the_enrollment_arguments_come_from_the_tenant_and_name_what_is_missing():
    db = d.SessionLocal()
    args, key = epmw_service.enrollment_arguments(_resolved(db))
    assert key == KEY
    for part in ("TENANTID=ten-1", "INSTALLATIONID=inst-2", "GROUPID=grp-3",
                 "SERVICEURI=https://acme-services.pm.beyondtrustcloud.com",
                 f"INSTALLATIONKEY={KEY}", "/qn"):
        assert part in args, part
    custom, _ = epmw_service.enrollment_arguments(
        _resolved(db, options={**OPTS, "service_uri": "https://svc.example"}))
    assert "SERVICEURI=https://svc.example" in custom
    for bad, word in ((_resolved(db, options={}), "TENANTID"),
                      (_resolved(db, install_key=""), "installation key")):
        try:
            epmw_service.enrollment_arguments(bad)
        except epmw_service.EpmwError as exc:
            assert word in str(exc)
        else:
            raise AssertionError("expected a refusal")
    db.close()


def test_the_pov_can_only_enroll_into_its_own_tenant():
    from web_dashboard.services import pov_env_service
    db = d.SessionLocal()
    for env, word in ((SimpleNamespace(epmw_tenant_id=""), "no EPM for Windows tenant"),):
        try:
            pov_epmw_agent.tenant_for_env(db, env)
        except pov_epmw_agent.PovEpmwError as exc:
            assert word in str(exc) and "fall back" in str(exc)
        else:
            raise AssertionError("expected a refusal")
    ten = _mk(db)
    got = pov_epmw_agent.enrollment_for_env(db, SimpleNamespace(epmw_tenant_id=ten["id"]))
    assert got[1] == KEY
    try:
        pov_epmw_agent.tenant_for_env(db, SimpleNamespace(epmw_tenant_id="gone"))
    except pov_epmw_agent.PovEpmwError as exc:
        assert "could not be used" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    # By id: a vanished POV is a refusal too.
    orig = pov_env_service.get
    pov_env_service.get = lambda db_, i: None
    try:
        pov_epmw_agent.tenant_for_env(db, "e-gone")
    except pov_epmw_agent.PovEpmwError as exc:
        assert "no longer exists" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    finally:
        pov_env_service.get = orig
    db.close()


def test_the_job_names_the_variable_never_the_arguments_or_the_key():
    from web_dashboard.services import job_service, pov_guest_step, storage_service
    db = d.SessionLocal()
    ten = _mk(db)
    env = SimpleNamespace(id="e1", name="poc", workgroup="", epmw_tenant_id=ten["id"])
    vm = SimpleNamespace(name="win01", guest_os="windows", private_ip="10.0.0.5",
                         platform_vm_id="vm-1")
    seen = {}

    def fake_create(db_, **kw):
        seen.update(kw)
        return SimpleNamespace(id="job-1")
    saved = (pov_guest_step.preflight, job_service.create_job, storage_service.active_backend)
    pov_guest_step.preflight = lambda *a, **k: (SimpleNamespace(id="agent-1"), vm)
    job_service.create_job = fake_create
    storage_service.active_backend = lambda: "local"
    try:
        job = pov_epmw_agent.queue(db, env, vm_name="win01", asset="epm-agent.msi",
                                   created_by="me")
    finally:
        pov_guest_step.preflight, job_service.create_job, storage_service.active_backend = saved
    assert job.id == "job-1" and seen["job_type"] == "agent_ansible"
    meta = seen["metadata"]
    assert meta["epmw_enrollment_var"] == "installer_arguments"
    assert meta["transport"] == "winrm" and meta["pov_environment_id"] == "e1"
    blob = json.dumps(meta)
    for secret in (KEY, "TENANTID", "INSTALLATIONKEY", "ten-1"):
        assert secret not in blob, secret
    db.close()


def test_the_preflight_refuses_a_non_msi_and_a_linux_guest_with_the_remedy():
    from web_dashboard.services import pov_guest_step
    db = d.SessionLocal()
    ten = _mk(db)
    env = SimpleNamespace(id="e1", name="poc", workgroup="", epmw_tenant_id=ten["id"])
    try:
        pov_epmw_agent.preflight(db, env, vm_name="win01", asset="agent.exe")
    except pov_epmw_agent.PovEpmwError as exc:
        assert ".msi" in str(exc) and "Storage" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    saved = pov_guest_step.preflight
    linux = SimpleNamespace(name="web01", guest_os="linux")
    pov_guest_step.preflight = lambda *a, **k: (object(), linux)
    try:
        pov_epmw_agent.preflight(db, env, vm_name="web01", asset="agent.msi")
    except pov_epmw_agent.PovEpmwError as exc:
        assert "not a Windows guest" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    finally:
        pov_guest_step.preflight = saved

    def refuse(*a, **k):
        raise pov_guest_step.GuestStepError("not opened up")
    pov_guest_step.preflight = refuse
    try:
        pov_epmw_agent.preflight(db, env, vm_name="win01", asset="agent.msi")
    except pov_epmw_agent.PovEpmwError as exc:
        assert "not opened up" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    finally:
        pov_guest_step.preflight = saved
    # No tenant is refused before the installer is even looked at.
    try:
        pov_epmw_agent.preflight(db, SimpleNamespace(epmw_tenant_id=""), vm_name="x",
                                 asset="agent.msi")
    except pov_epmw_agent.PovEpmwError as exc:
        assert "no EPM for Windows tenant" in str(exc)
    else:
        raise AssertionError("expected a refusal")
    db.close()


def test_the_bundle_binds_the_arguments_and_scrubs_the_key_and_refuses_without_a_pov():
    from web_dashboard.services import agent_ansible_bundle as aab, pov_epmw_agent as pea
    assert aab._epmw_enrollment(None, {"epmw_enrollment_var": ""}) is None
    # No POV: the demo preview's install, refused while the flag is off, built from the
    # install's own settings while it is on.
    for meta, word in (({"epmw_enrollment_var": "installer_arguments"}, "preview"),
                       ({"epmw_enrollment_var": "ansible_user", "pov_environment_id": "e"},
                        "reserved")):
        try:
            aab._epmw_enrollment(None, meta)
        except aab.BundleError as exc:
            assert word in str(exc)
        else:
            raise AssertionError("expected a refusal")
    from web_dashboard.services import epmw_demo, feature_flags
    saved_flag, saved_demo = feature_flags.enabled, epmw_demo.enrollment
    feature_flags.enabled = lambda flag, default=False: True
    epmw_demo.enrollment = lambda: ("TENANTID=D /qn", "DK")
    try:
        assert aab._epmw_enrollment(None, {"epmw_enrollment_var": "installer_arguments"}) == \
            ("installer_arguments", "TENANTID=D /qn", "DK")
    finally:
        feature_flags.enabled, epmw_demo.enrollment = saved_flag, saved_demo
    saved = pea.enrollment_for_env
    pea.enrollment_for_env = lambda db, e: ("TENANTID=1 /qn", "K")
    try:
        assert aab._epmw_enrollment(None, {"epmw_enrollment_var": "installer_arguments",
                                           "pov_environment_id": "e1"}) == \
            ("installer_arguments", "TENANTID=1 /qn", "K")

        def boom(db, e):
            raise pea.PovEpmwError("missing the key")
        pea.enrollment_for_env = boom
        try:
            aab._epmw_enrollment(None, {"epmw_enrollment_var": "v", "pov_environment_id": "e"})
        except aab.BundleError as exc:
            assert "missing the key" in str(exc)
        else:
            raise AssertionError("expected a refusal")
    finally:
        pea.enrollment_for_env = saved
    src = open(os.path.join(_ROOT, "web_dashboard", "services", "agent_ansible_bundle.py"),
               encoding="utf-8").read()
    assert "scrub.extend([arguments, install_key])" in src


def test_every_task_using_the_installer_arguments_is_no_log_when_the_run_says_so():
    """The key rides in the arguments, so a task that reads them must censor itself when the
    run binds installer_no_log. Walks both generated winpkg plays, not a string match."""
    import yaml
    from web_dashboard.services import ansible_local_service as als
    plays = [als.generate_playbook_yaml("agent.msi"),
             als.generate_remote_fetch_playbook_yaml("agent.msi")]

    def tasks(items):
        # Leaf tasks only: a block's own dict contains its children and would match them.
        for t in items or []:
            nested = [k for k in ("block", "rescue", "always") if k in t]
            for key in nested:
                yield from tasks(t[key])
            if not nested:
                yield t
    for text in plays:
        seen = 0
        for play in yaml.safe_load(text):
            for task in tasks(play.get("tasks")):
                if als.WINPKG_ARGS_VAR in json.dumps(task):
                    seen += 1
                    assert als.WINPKG_NO_LOG_VAR in str(task.get("no_log")), task
        assert seen == 1, "expected exactly one task reading the arguments"


def test_the_epmw_bundle_sets_the_no_log_var_and_a_plain_run_does_not():
    src = open(os.path.join(_ROOT, "web_dashboard", "services", "agent_ansible_bundle.py"),
               encoding="utf-8").read()
    assert "package_vars[ansible_local_service.WINPKG_NO_LOG_VAR] = True" in \
        src.split("enrollment = _epmw_enrollment(db, meta)")[1].split("scrub.extend")[0]
    # Only the enrollment branch sets it: other installs keep their errors visible.
    assert src.count("WINPKG_NO_LOG_VAR") == 1


def test_the_meta_key_is_registered_and_the_route_and_tab_are_wired():
    from web_dashboard.services import agent_ansible_meta as m
    assert "epmw_enrollment_var" in m.RUN_META_KEYS
    api = open(os.path.join(_ROOT, "web_dashboard", "api", "pov_epmw.py"), encoding="utf-8").read()
    assert "/managed/{env_id}/epmw/install" in api
    html = open(os.path.join(_ROOT, "web_dashboard", "templates", "pov", "detail.html"),
                encoding="utf-8").read()
    assert "/epmw/install" in html and "fetch('/api" not in html.split("function povEpmwPanel")[1]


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
