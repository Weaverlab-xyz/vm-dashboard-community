"""Big service modules are being split into sibling modules; these pin that a move changes nothing.

Code leaves azure_service.py and aws_service.py for the modules listed in _SPLITS below (more to
follow, one section at a time). A move is only safe if three things stay true, and none of them
is obvious from reading a diff:

  1. EVERY OLD NAME STILL RESOLVES. Callers use `azure_service.vm_run_command`, tests read private
     names (`az._RUN_CMD_MARKER`). The original module re-exports every moved name, and each is the
     very same object, not a copy.
  2. EITHER MODULE CAN BE IMPORTED FIRST. The two reference each other (the moved code reaches the
     shared helpers through the original; the original re-exports from it), and the one thing
     that makes that safe is where each side binds the other. Checked in fresh processes,
     because an import-order bug does not show in a process that already imported both.
  3. THE MOVED CODE NEVER BINDS A SHARED NAME AT IMPORT TIME. The tests patch helpers on the
     original (`az._get_compute = fake`). Code that did `from .azure_service import _get_compute`
     would keep the real one and the patch would silently stop reaching it, with every test still
     green until the one that depended on the patch. So the moved code looks shared names up as
     `_az.NAME` at CALL time, and this checks that no function in it uses a global that is not
     its own, a builtin or an import. Behaviour tests then prove a patch on the original really
     does reach moved code.

To add a module to a split, add its name under its service in _SPLITS; to start splitting another
service, add the service. Not a replacement for the tests that exercise the moved code itself
(test_azure_run_command.py and friends, which run unchanged).

Runs under pytest, or standalone:  python tests/test_service_split.py
"""
import ast
import builtins
import os
import subprocess
import sys
import symtable
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_SERVICES = os.path.join(_ROOT, "web_dashboard", "services")
_PKG = "web_dashboard.services"
# service -> the modules split out of it
_SPLITS = {
    "azure_service": ("azure_run_command", "azure_image_promote", "azure_managed_nodes",
                      "azure_ot_zoning", "azure_aci_runners"),
    "aws_service": ("aws_image_promote", "aws_ecs_runners", "aws_jumpoint", "aws_container_nodes",
                    "aws_vpc", "aws_images", "aws_ssm", "aws_security_groups"),
    "cloud_database_service": ("clouddb_tf_inputs", "clouddb_views", "clouddb_entitle", "clouddb_fa_sql",
                               "clouddb_ps_onboarding", "clouddb_provision", "clouddb_teardown"),
    "gcp_service": ("gcp_image_promote", "gcp_cloud_run_runners", "gcp_cloudsql", "gcp_cloud_run_jobs",
                    "gcp_portainer", "gcp_rancher", "gcp_jumpoint", "gcp_cos_compose"),
    "k8s_service": ("k8s_eso", "k8s_sa_tokens", "k8s_tunnels", "k8s_impersonation",
                    "k8s_runner_ops", "k8s_kubeconfigs", "k8s_entitle_agent", "k8s_provision"),
}


def _path(name):
    return os.path.join(_SERVICES, name + ".py")


def _pairs():
    """(service, moved module) for every split module."""
    return [(stem, mod) for stem, mods in _SPLITS.items() for mod in mods]


def _top_level_names(tree):
    names = []
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(n.name)
        elif isinstance(n, ast.Assign):
            names += [t.id for t in n.targets if isinstance(t, ast.Name)]
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            names.append(n.target.id)
    return names


def _defined_here(tree):
    """Names the module binds at top level: definitions, assignments and imports."""
    names = set(_top_level_names(tree))
    for n in tree.body:
        if isinstance(n, ast.Import):
            names |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom):
            names |= {a.asname or a.name for a in n.names}
    return names


def _global_refs(table):
    """Names a symbol table (and every scope under it) reads as globals."""
    refs = set()
    if table.get_type() == "module":
        refs |= {s.get_name() for s in table.get_symbols()
                 if s.is_referenced() and not (s.is_assigned() or s.is_imported())}
    else:
        refs |= {s.get_name() for s in table.get_symbols()
                 if s.is_global() and s.is_referenced()}
    for child in table.get_children():
        refs |= _global_refs(child)
    return refs


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# -- 1. every old name still resolves, as the same object --------------------------------

def test_every_moved_name_is_re_exported_as_the_same_object():
    import importlib
    problems = []
    for stem, mod_name in _pairs():
        orig = importlib.import_module(f"{_PKG}.{stem}")
        mod = importlib.import_module(f"{_PKG}.{mod_name}")
        names = _top_level_names(ast.parse(_read(_path(mod_name))))
        assert names, f"{mod_name} defines nothing: is it listed by mistake?"
        for n in names:
            if not hasattr(orig, n):
                problems.append(f"{stem} has lost {n} (moved to {mod_name})")
            elif getattr(orig, n) is not getattr(mod, n):
                problems.append(f"{stem}.{n} is a different object from {mod_name}.{n}")
    assert not problems, "\n  ".join([""] + problems)


def test_the_split_actually_took_code_out_of_the_original():
    """A re-export that left the original definition behind would pass the test above while
    leaving two copies, one of which nothing calls."""
    dup = []
    for stem, mods in _SPLITS.items():
        in_service = set(_top_level_names(ast.parse(_read(_path(stem)))))
        for mod_name in mods:
            dup += [f"{mod_name}.{n}" for n in _top_level_names(ast.parse(_read(_path(mod_name))))
                    if n in in_service]
    assert not dup, f"defined in the original module AND in the module it moved to: {dup}"


# -- 2. either module can be imported first ----------------------------------------------

def _import_first(stem, first):
    code = (
        "import importlib, sys\n"
        f"importlib.import_module('{_PKG}.{first}')\n"
        f"import {_PKG}.{stem} as a\n"
        + "".join(f"import {_PKG}.{m} as m{i}\nassert m{i}._az is a, '{m}: _az is not {stem}'\n"
                  for i, m in enumerate(_SPLITS[stem]))
        + "print('IMPORT-OK')\n")
    env = dict(os.environ, PYTHONPATH=_ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env=env, cwd=_ROOT, timeout=300)
    return r.returncode == 0 and "IMPORT-OK" in r.stdout, (r.stdout + r.stderr)[-600:]


def test_each_original_service_can_be_imported_first():
    bad = {}
    for stem, mods in _SPLITS.items():
        if mods:
            ok, out = _import_first(stem, stem)
            if not ok:
                bad[stem] = out
    assert not bad, f"importing the original before its split modules fails: {bad}"


def test_each_moved_module_can_be_imported_first():
    bad = {}
    for stem, mod_name in _pairs():
        ok, out = _import_first(stem, mod_name)
        if not ok:
            bad[mod_name] = out
    assert not bad, f"importing a moved module before its original fails: {bad}"


# -- 3. the moved code never binds a shared name at import time ---------------------------

def _static_problems(mod_name, source, stem, *, need_az=True):
    """What is wrong with one moved module, read without importing it. `stem` is what its
    imports of the original end with (`azure_service`, or the agent package's name)."""
    problems = []
    tree = ast.parse(source)
    for n in tree.body:
        if isinstance(n, ast.ImportFrom) and (n.module or "").endswith(stem) \
                and any(a.name != stem for a in n.names):
            problems.append(f"{mod_name}: binds {[a.name for a in n.names]} from {stem} "
                            f"at import time; use _az.NAME at call time")
        if isinstance(n, ast.ImportFrom) and n.level and any(a.name == "__init__" for a in n.names):
            # Loads the package's __init__.py a SECOND time, as its own module with its own
            # globals: patches on the package would never reach what this module calls.
            problems.append(f"{mod_name}: `from . import __init__` loads a second copy of the "
                            f"package; bind the package itself as _az")
    for n in tree.body:
        # `_get_compute = _az._get_compute` at module level binds the REAL helper at import
        # time, exactly like `from .azure_service import _get_compute`, and the use sites
        # would look innocent (a global this module "defines").
        if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and any(
                isinstance(x, ast.Name) and x.id == "_az" for x in ast.walk(n.value)):
            problems.append(f"{mod_name}: line {n.lineno} aliases something from _az at "
                            f"import time; look it up as _az.NAME where it is used")
    # `__conditional_annotations__` is an implicit global Python 3.14's symbol table reports for a
    # module that has annotated module-level assignments; it is the interpreter's, not a shared name.
    # The module attributes (`__file__` …) are the new module's own, not shared names either.
    allowed = _defined_here(tree) | set(dir(builtins)) | {"__conditional_annotations__", "__file__", "__name__",
                                                       "__doc__", "__package__", "__spec__", "__loader__"}
    stray = sorted(_global_refs(symtable.symtable(source, mod_name, "exec")) - allowed)
    if stray:
        problems.append(f"{mod_name}: uses globals it neither defines nor imports: {stray} "
                        f"(a shared name must be written _az.NAME)")
    if need_az and "_az" not in _defined_here(tree):
        problems.append(f"{mod_name}: never binds _az")
    return problems


def test_moved_code_reaches_shared_names_only_through__az():
    problems = []
    for stem, mod_name in _pairs():
        problems += _static_problems(mod_name, _read(_path(mod_name)), stem)
    assert not problems, "\n  ".join([""] + problems)


def test_a_patch_on_azure_service_reaches_the_moved_promote_code():
    """The reason for the late binding, shown rather than argued. _create_image_from_blob_sync
    now lives in azure_image_promote, but a test swapping `_get_compute` and
    `_IMAGE_CREATE_TIMEOUT_S` on azure_service must still reach it, and the error it raises
    must be azure_service's own AzureError, so `except az.AzureError` in callers still catches it."""
    from web_dashboard.services import azure_service as az
    from web_dashboard.services import azure_image_promote as ip

    calls = []

    class _Poller:
        def done(self):
            return False

        def wait(self, seconds):
            pass

    class _Images:
        def begin_create_or_update(self, rg, name, params):
            calls.append((rg, name))
            return _Poller()

    fake_compute = types.SimpleNamespace(images=_Images())
    saved = (az._get_compute, az._IMAGE_CREATE_TIMEOUT_S)
    az._get_compute = lambda cred, sub: fake_compute
    az._IMAGE_CREATE_TIMEOUT_S = -1                  # the deadline is already behind us
    try:
        try:
            ip._create_image_from_blob_sync(None, "sub", "rg", "eastus", "img",
                                            "https://acct.blob.core.windows.net/c/x.vhd",
                                            "linux", "V2", "", None)
        except az.AzureError as exc:
            assert "did not finish creating" in str(exc), exc
        else:
            raise AssertionError("the patched timeout was not read: no AzureError raised")
    finally:
        az._get_compute, az._IMAGE_CREATE_TIMEOUT_S = saved
    assert calls == [("rg", "img")], \
        f"the patched _get_compute was not the one the moved code called: {calls}"


def test_a_patch_on_azure_service_reaches_the_moved_aci_code():
    """The same proof for azure_aci_runners: its client comes from `_get_aci`, looked up on
    azure_service at call time, and its failures are azure_service's own AzureError."""
    from web_dashboard.services import azure_service as az
    from web_dashboard.services import azure_aci_runners as ar

    calls = []

    class _Poller:
        def __init__(self, boom):
            self.boom = boom

        def result(self):
            if self.boom:
                raise RuntimeError("boom")

    class _Groups:
        def __init__(self, boom):
            self.boom = boom

        def begin_delete(self, rg, name):
            calls.append((rg, name))
            return _Poller(self.boom)

    saved = az._get_aci
    try:
        az._get_aci = lambda cred, sub: types.SimpleNamespace(container_groups=_Groups(False))
        ar._stop_aci_container_group_sync(None, "sub", "rg", "grp")
        assert calls == [("rg", "grp")], \
            f"the patched _get_aci was not the one the moved code called: {calls}"

        az._get_aci = lambda cred, sub: types.SimpleNamespace(container_groups=_Groups(True))
        try:
            ar._stop_aci_container_group_sync(None, "sub", "rg", "grp")
        except az.AzureError as exc:
            assert "Failed to stop ACI container grp: boom" in str(exc), exc
        else:
            raise AssertionError("a failing delete did not raise azure_service.AzureError")
    finally:
        az._get_aci = saved


def test_a_patch_on_cloud_database_service_reaches_the_moved_tf_input_code():
    """clouddb_tf_inputs reads settings through `_cfg` on cloud_database_service at call time, so a
    test that swaps `_cfg` there still changes what the moved `_atlas_tier` returns, and the
    re-export is the same object."""
    from web_dashboard.services import cloud_database_service as cds
    from web_dashboard.services import clouddb_tf_inputs as ti

    saved = cds._cfg
    cds._cfg = lambda key, *a, **k: "m10" if key == "atlas_default_tier" else ""
    try:
        assert ti._atlas_tier(None) == "M10"
        assert ti._atlas_tier("m30") == "M30"
    finally:
        cds._cfg = saved
    assert cds._atlas_tier is ti._atlas_tier


def test_a_patch_on_cloud_database_service_reaches_the_moved_view_code():
    """clouddb_views reads `_PS_ONBOARDING_ENGINES` on cloud_database_service at call time, so a
    test that swaps it there changes what the moved `_ps_ineligible_reason` answers."""
    from web_dashboard.services import cloud_database_service as cds
    from web_dashboard.services import clouddb_views as vw

    row = types.SimpleNamespace(source="provisioned", cloud="aws", engine="postgres",
                                provider="rds")
    saved = cds._PS_ONBOARDING_ENGINES
    cds._PS_ONBOARDING_ENGINES = {"aws": ("mysql",)}
    try:
        assert "mysql only" in (vw._ps_ineligible_reason(row) or "")
    finally:
        cds._PS_ONBOARDING_ENGINES = saved
    assert vw._ps_ineligible_reason(row) is None
    assert cds._serialize is vw._serialize


def test_a_patch_on_cloud_database_service_reaches_the_moved_entitle_code():
    """`_provision_job_for` is patched by tests and called from clouddb_entitle, so it stayed in
    cloud_database_service and the moved code reaches it as `_az._provision_job_for`: a swap there
    must still take effect."""
    import asyncio
    from web_dashboard.services import cloud_database_service as cds
    from web_dashboard.services import clouddb_entitle as en
    from web_dashboard.services import entitle_db_proxy_service as proxy

    seen = []

    async def _no_forwarder(db, row):
        seen.append("forwarder")

    saved = (cds._provision_job_for, proxy.teardown_db_forwarder)
    cds._provision_job_for = lambda db, db_id: seen.append(db_id)
    proxy.teardown_db_forwarder = _no_forwarder
    try:
        row = types.SimpleNamespace(id="db-7", entitle_integration_id=None)
        asyncio.run(en._deregister_entitle_core(None, row=row))
    finally:
        cds._provision_job_for, proxy.teardown_db_forwarder = saved
    assert seen == ["db-7", "forwarder"]
    assert cds._deregister_entitle_core is en._deregister_entitle_core


def test_a_patch_on_cloud_database_service_reaches_the_moved_fa_sql_code():
    """clouddb_fa_sql reads settings through `_cfg` on cloud_database_service at call time, so a
    swap there changes what the moved `_fa_secret_version_configured` returns."""
    from web_dashboard.services import cloud_database_service as cds
    from web_dashboard.services import clouddb_fa_sql as fa

    saved = cds._cfg
    cds._cfg = lambda key, *a, **k: "v7" if key == "clouddb_ps_gcp_fa_secret_version" else ""
    try:
        assert fa._fa_secret_version_configured() == "v7"
    finally:
        cds._cfg = saved
    assert cds._fa_secret_version_configured is fa._fa_secret_version_configured


def test_a_patch_on_cloud_database_service_reaches_the_moved_ps_onboarding_code():
    """`_stash_on_job` stays in cloud_database_service on purpose (a test replaces it and the moved
    onboarding calls it), so clouddb_ps_onboarding reaches it as `_az._stash_on_job` at call time:
    a swap there is what `_record_ps_db_registration` writes through."""
    import types
    from web_dashboard.services import cloud_database_service as cds
    from web_dashboard.services import clouddb_ps_onboarding as ps

    seen = []
    saved = cds._stash_on_job
    cds._stash_on_job = lambda db, job_id, update: seen.append((job_id, dict(update)))
    try:
        row = types.SimpleNamespace(id="db-9", ps_managed_system_id=None, ps_managed_account_id=None)
        ps._record_ps_db_registration(None, row, "job-9", {},
                                      {"managed_system_id": 11, "managed_account_id": 22})
    finally:
        cds._stash_on_job = saved
    assert seen and seen[0][0] == "job-9", seen
    assert seen[0][1]["ps_db_system_id"] == 11 and row.ps_managed_system_id == "11", (seen, row)
    assert cds._record_ps_db_registration is ps._record_ps_db_registration
    assert cds._onboard_ps_managed_systems is ps._onboard_ps_managed_systems


def test_a_patch_on_k8s_service_reaches_the_moved_eso_code():
    """k8s_eso reads settings through `_cfg` on k8s_service at call time, so a swap there changes
    what the moved `_eso_bt_api_url` derives."""
    from web_dashboard.services import k8s_service as ks
    from web_dashboard.services import k8s_eso as eso

    saved = ks._cfg
    ks._cfg = lambda key, *a, **k: "https://ps.example/" if key == "pscli_api_url" else ""
    try:
        assert eso._eso_bt_api_url() == "https://ps.example/BeyondTrust/api/public/v3/"
    finally:
        ks._cfg = saved
    assert ks._eso_bt_api_url is eso._eso_bt_api_url
    assert ks.setup_secret_delivery is eso.setup_secret_delivery


def test_a_patch_on_k8s_service_reaches_the_moved_sa_token_code():
    """k8s_sa_tokens reaches `_write_kubeconfig`, `_run_sync` and `_to_thread` on k8s_service at
    call time, and `_resolve_pra_sa_token` stays behind so a patch on `_mint_pra_sa_token`
    (what tests replace) is what it calls."""
    import asyncio
    from web_dashboard.services import k8s_service as ks
    from web_dashboard.services import k8s_sa_tokens as sat

    saved = ks._mint_pra_sa_token
    ks._mint_pra_sa_token = lambda kubeconfig, target_cloud="": _async_value("tok-" + target_cloud)
    try:
        row = type("R", (), {"cloud": "aws", "ps_token_account_id": None})()
        tok, how = asyncio.run(ks._resolve_pra_sa_token(None, row, "kc"))
    finally:
        ks._mint_pra_sa_token = saved
    assert (tok, how) == ("tok-aws", "minted"), (tok, how)
    assert ks._mint_pra_sa_token is sat._mint_pra_sa_token
    assert ks._mint_entitle_sa_token is sat._mint_entitle_sa_token


async def _async_value(v):
    return v


def test_a_patch_on_k8s_service_reaches_the_moved_tunnel_code():
    """k8s_tunnels reads settings through `_cfg` on k8s_service at call time, and
    `_resolve_pra_sa_token` stays behind so the patch tests apply to it is the one the
    moved tunnel registration calls (`_az._resolve_pra_sa_token`)."""
    from web_dashboard.services import k8s_service as ks
    from web_dashboard.services import k8s_tunnels as tun

    saved = ks._cfg
    ks._cfg = lambda key, *a, **k: ""
    try:
        assert tun._pra_configured() is False
        ks._cfg = lambda key, *a, **k: "x" if key in ("bt_api_host", "bt_client_id", "bt_jumpoint_name") else ""
        assert tun._pra_configured() is True
    finally:
        ks._cfg = saved
    assert ks.register_pra_tunnel is tun.register_pra_tunnel
    assert ks.run_tunnel is tun.run_tunnel
    assert ks._resolve_pra_sa_token.__module__ == ks.__name__


def test_a_patch_on_aws_service_reaches_the_moved_promote_code():
    """aws_image_promote reaches its EC2 client through `_get_ec2` on aws_service at call time,
    and its failures are aws_service's own AWSError (so `except aws_service.AWSError` in
    callers still catches them)."""
    from web_dashboard.services import aws_service as aw
    from web_dashboard.services import aws_image_promote as ip

    calls = []

    class _Ec2:
        def export_image(self, **kw):
            calls.append(kw["ImageId"])
            return {"ExportImageTaskId": "export-1"}

        def describe_export_image_tasks(self, **kw):
            return {"ExportImageTasks": [{"Status": "failed", "StatusMessage": "nope"}]}

    saved = aw._get_ec2
    aw._get_ec2 = lambda region: _Ec2()
    try:
        try:
            ip._export_image_to_vhd_sync("us-east-1", "ami-123", "bucket", "pfx", "vmimport",
                                         "", 1, 5, None)
        except aw.AWSError as exc:
            assert "Export task export-1 failed: nope" in str(exc), exc
        else:
            raise AssertionError("a failed export did not raise aws_service.AWSError")
    finally:
        aw._get_ec2 = saved
    assert calls == ["ami-123"], \
        f"the patched _get_ec2 was not the one the moved code called: {calls}"


def test_a_patch_on_aws_service_reaches_the_moved_ecs_runner_code():
    """The same proof for aws_ecs_runners: `_to_thread` is looked up on aws_service at call time,
    and a botocore error is translated into aws_service's own AWSError via `_az.BotoCoreError`,
    the very class aws_service imported (an except clause that bound its own copy would not match)."""
    import asyncio
    from web_dashboard.services import aws_service as aw
    from web_dashboard.services import aws_ecs_runners as er

    seen = []

    async def _boom(fn, *args, **kwargs):
        seen.append(fn)
        raise aw.BotoCoreError()

    saved = aw._to_thread
    aw._to_thread = _boom
    try:
        try:
            asyncio.run(er.run_ecs_ansible_task(
                region="us-east-1", cluster="c", task_family="f", image="i", cpu="256",
                memory="512", subnet_id="s", security_group_ids=[], execution_role_arn="r",
                target_ip="10.0.0.5", ansible_user="u", playbook_b64="", ssh_key_b64="",
                job_id="j"))
        except aw.AWSError as exc:
            assert "Failed to run ECS Ansible task" in str(exc), exc
        else:
            raise AssertionError("a BotoCoreError was not translated into aws_service.AWSError")
    finally:
        aw._to_thread = saved
    assert seen == [er._run_ecs_ansible_sync], \
        f"the patched _to_thread was not the one the moved code called: {seen}"


def test_a_patch_on_gcp_service_reaches_the_moved_promote_code():
    """gcp_image_promote takes its credentials and project from `_gcp_creds` and `_cfg` on
    gcp_service at call time (the helpers tests patch), so a swap there must reach it."""
    from google.cloud import storage as gcs
    from web_dashboard.services import gcp_service as gp
    from web_dashboard.services import gcp_image_promote as ip

    seen = {}

    class _Blob:
        def delete(self):
            seen["deleted"] = True

    class _Bucket:
        def __init__(self, name):
            seen["bucket"] = name

        def blob(self, name):
            seen["object"] = name
            return _Blob()

    class _Client:
        def __init__(self, credentials=None, project=None):
            seen["credentials"], seen["project"] = credentials, project

        def bucket(self, name):
            return _Bucket(name)

    saved = (gp._gcp_creds, gp._cfg, gcs.Client)
    gp._gcp_creds = lambda: "patched-creds"
    gp._cfg = lambda key, *a, **k: "patched-project"
    gcs.Client = _Client
    try:
        ip._delete_gcs_object_sync("stage-bucket", "stage/object.tar.gz")
    finally:
        gp._gcp_creds, gp._cfg, gcs.Client = saved
    assert seen == {"credentials": "patched-creds", "project": "patched-project",
                    "bucket": "stage-bucket", "object": "stage/object.tar.gz", "deleted": True}, \
        f"the patched helpers on gcp_service did not reach the moved code: {seen}"


def test_a_patch_on_gcp_service_reaches_the_moved_cloud_run_runner_code():
    """The same proof for gcp_cloud_run_runners: `_to_thread` is looked up on gcp_service at call
    time, and a failure comes back as gcp_service's own GCPError."""
    import asyncio
    from web_dashboard.services import gcp_service as gp
    from web_dashboard.services import gcp_cloud_run_runners as cr

    seen = []

    async def _boom(fn, *args, **kwargs):
        seen.append(fn)
        raise RuntimeError("boom")

    saved = gp._to_thread
    gp._to_thread = _boom
    try:
        try:
            asyncio.run(cr.run_cloud_run_k8s_task(
                project_id="p", region="us-central1", image="i", command="kubectl get ns",
                kubeconfig_b64="", job_id="j"))
        except gp.GCPError as exc:
            assert "Failed to run Cloud Run k8s task: boom" in str(exc), exc
        else:
            raise AssertionError("a failure was not translated into gcp_service.GCPError")
    finally:
        gp._to_thread = saved
    assert seen == [cr._run_cloud_run_k8s_sync], \
        f"the patched _to_thread was not the one the moved code called: {seen}"


# -- the remote agent: a package, split the same way ----------------------------------------
#
# The agent (runners/agent/dashboard_agent) is split out of its own __init__.py, so the
# "original" is the package itself and a moved module binds it as `import dashboard_agent as
# _az`, never `from . import __init__` (a second copy, with its own globals, that no patch
# reaches). Importing a submodule always runs the package first, so "either first" here means
# the package must not need the submodule finished, and the submodule must see the package
# whole by the time anything calls it. A moved module that reads nothing from the package
# does not bind `_az` at all. The agent runs in its own image with nothing but the stdlib, so
# these checks run it in fresh processes with only runners/agent on the path.

_AGENT_DIR = os.path.join(_ROOT, "runners", "agent")
_AGENT_PKG = "dashboard_agent"
_AGENT_SPLITS = ("probes", "storage", "hypervisor_sync", "hypervisor_actions", "ansible_k8s", "local_secrets",
                 "handlers", "policy", "control", "client")


def _agent_path(name):
    return os.path.join(_AGENT_DIR, _AGENT_PKG, name + ".py")


def _run_agent(code, tmp):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "AGENT_STATE_DIR": tmp,
           "PYTHONPATH": _AGENT_DIR}
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env=env, cwd=tmp, timeout=300)
    return r.returncode == 0 and "AGENT-OK" in r.stdout, (r.stdout + r.stderr)[-800:]


def test_agent_moved_names_are_the_packages_own_objects():
    import tempfile
    names = {m: _top_level_names(ast.parse(_read(_agent_path(m)))) for m in _AGENT_SPLITS}
    assert all(names.values()), f"an agent split module defines nothing: {names}"
    for first in (_AGENT_PKG,) + tuple(f"{_AGENT_PKG}.{m}" for m in _AGENT_SPLITS):
        code = ("import importlib\n"
                f"importlib.import_module({first!r})\n"
                f"import {_AGENT_PKG} as a\n"
                f"names = {names!r}\n"
                "bad = []\n"
                "for m, ns in names.items():\n"
                f"    mod = importlib.import_module({_AGENT_PKG!r} + '.' + m)\n"
                "    if hasattr(mod, '_az') and mod._az is not a:\n"
                "        bad.append(m + ': _az is not the package')\n"
                "    bad += [f'{m}.{n}' for n in ns if getattr(a, n, None) is not getattr(mod, n)]\n"
                "assert not bad, bad\n"
                "print('AGENT-OK')\n")
        with tempfile.TemporaryDirectory() as tmp:
            ok, out = _run_agent(code, tmp)
        assert ok, f"importing {first} first: {out}"


def test_agent_split_took_code_out_of_the_package():
    in_pkg = set(_top_level_names(ast.parse(_read(_agent_path("__init__")))))
    dup = [f"{m}.{n}" for m in _AGENT_SPLITS
           for n in _top_level_names(ast.parse(_read(_agent_path(m)))) if n in in_pkg]
    assert not dup, f"defined in dashboard_agent/__init__.py AND in the module it moved to: {dup}"


def test_agent_moved_code_reaches_package_names_only_through__az():
    problems = []
    for m in _AGENT_SPLITS:
        source = _read(_agent_path(m))
        tree = ast.parse(source)
        binds = [n for n in tree.body if isinstance(n, ast.Import)
                 and any((a.asname or a.name) == "_az" for a in n.names)]
        if binds and not all(a.name == _AGENT_PKG for n in binds for a in n.names):
            problems.append(f"{m}: _az must be `import {_AGENT_PKG} as _az`")
        problems += _static_problems(m, source, _AGENT_PKG, need_az=False)
    assert not problems, "\n  ".join([""] + problems)


def test_a_patch_on_the_agent_package_reaches_the_moved_storage_code():
    """The `_az` proof for the agent, in a fresh process. `SHARES_FILE` stays in the package
    (tests set it), and the moved `FileShares.load` reads it as `_az.SHARES_FILE` at call
    time, so setting it on the package changes what the moved code reads. Its errors are the
    package's own `AgentFatal` and `PolicyRefusal`, so `except dashboard_agent.AgentFatal`
    in the supervisor still catches them."""
    import tempfile
    code = ("import os\n"
            f"import {_AGENT_PKG} as a, {_AGENT_PKG}.storage as st\n"
            "assert st._az is a\n"
            "good = os.path.join(os.getcwd(), 'shares.yaml')\n"
            "open(good, 'w').write('shares:\\n  - name: lab\\n    path: /srv/lab\\n')\n"
            "a.SHARES_FILE = good\n"
            "shares = a.FileShares.load()\n"
            "assert shares.names() == ['lab'], shares.names()\n"
            "try:\n"
            "    shares.get('other')\n"
            "except a.PolicyRefusal as exc:\n"
            "    assert 'unknown share' in str(exc), exc\n"
            "else:\n"
            "    raise AssertionError('an unknown share was not refused')\n"
            "bad = os.path.join(os.getcwd(), 'bad.yaml')\n"
            "open(bad, 'w').write('- just\\n- a list\\n')\n"
            "a.SHARES_FILE = bad\n"
            "try:\n"
            "    a.FileShares.load()\n"
            "except a.AgentFatal as exc:\n"
            "    assert 'mapping' in str(exc), exc\n"
            "else:\n"
            "    raise AssertionError('the patched SHARES_FILE was not the one read')\n"
            "print('AGENT-OK')\n")
    with tempfile.TemporaryDirectory() as tmp:
        ok, out = _run_agent(code, tmp)
    assert ok, out


def test_a_patch_on_the_agent_package_reaches_the_moved_policy_code():
    """The same proof for `policy`, on the three package names its code reads at call time
    that tests set: `_resolve_all` (an `fqdn:` target and a discovery hostname resolve
    through it), `MODE` (audit probes nothing) and the probe itself. The agent's own tests
    set these only for the Ansible and Kubernetes paths, so without this a copy of any of
    them taken in `policy.py` would pass every behavioural test."""
    import tempfile
    code = ("import os\n"
            f"import {_AGENT_PKG} as a, {_AGENT_PKG}.policy as po\n"
            "assert po._az is a\n"
            "path = os.path.join(os.getcwd(), 'policy.yaml')\n"
            "open(path, 'w').write('targets:\\n  - fqdn: pve.lab.invalid\\n    ports: [8006]\\n')\n"
            "a._resolve_all = lambda host: ['192.0.2.10'] if host == 'pve.lab.invalid' else []\n"
            "pol = a.Policy.load(path)\n"
            "assert pol.allows('192.0.2.10', 8006), 'the fqdn did not resolve through the package'\n"
            "probed = []\n"
            "def probe(host, port, timeout):\n"
            "    probed.append((host, port))\n"
            "    return {'product': 'proxmox', 'host': host, 'port': port, 'confidence': 'confirmed'}\n"
            "a.probe_hypervisor = probe\n"
            "job = {'hostnames': ['pve.lab.invalid'], 'scan_kind': 'proxmox'}\n"
            "a.MODE = 'audit'\n"
            "out = a.run_discovery(job, pol, lambda m: None, lambda: False)\n"
            "assert out['scanned'] == 1 and not probed and not out['findings'], (out, probed)\n"
            "a.MODE = 'normal'\n"
            "out = a.run_discovery(job, pol, lambda m: None, lambda: False)\n"
            "assert probed == [('192.0.2.10', 8006)], probed\n"
            "assert [f['product'] for f in out['findings']] == ['proxmox'], out\n"
            "try:\n"
            "    a.Policy.load(os.path.join(os.getcwd(), 'missing.yaml'))\n"
            "except a.AgentFatal as exc:\n"
            "    assert 'Cannot read the policy file' in str(exc), exc\n"
            "else:\n"
            "    raise AssertionError('a missing policy file was not fatal')\n"
            "print('AGENT-OK')\n")
    with tempfile.TemporaryDirectory() as tmp:
        ok, out = _run_agent(code, tmp)
    assert ok, out


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print(f"FAIL {fn.__name__}: {exc!r}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
