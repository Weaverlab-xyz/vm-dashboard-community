"""azure_service.py is being split into sibling modules; these pin that a move changes nothing.

Code leaves azure_service.py for the modules listed in _SPLIT below (more to
follow, one section at a time). A move is only safe if three things stay true, and none of them
is obvious from reading a diff:

  1. EVERY OLD NAME STILL RESOLVES. Callers use `azure_service.vm_run_command`, tests read private
     names (`az._RUN_CMD_MARKER`). azure_service re-exports every moved name, and each is the very
     same object, not a copy.
  2. EITHER MODULE CAN BE IMPORTED FIRST. The two reference each other (the moved code reaches the
     shared helpers through azure_service; azure_service re-exports from it), and the one thing
     that makes that safe is where each side binds the other. Checked in fresh processes,
     because an import-order bug does not show in a process that already imported both.
  3. THE MOVED CODE NEVER BINDS A SHARED NAME AT IMPORT TIME. The tests patch helpers on
     azure_service (`az._get_compute = fake`). Code that did `from .azure_service import
     _get_compute` would keep the real one and the patch would silently stop reaching it, with
     every test still green until the one that depended on the patch. So the moved code looks
     shared names up as `_az.NAME` at CALL time, and this checks that no function in it uses a
     global that is not its own, a builtin or an import. A behaviour test then proves a patch on
     azure_service really does reach moved code.

To add a module to the split, add its name to _SPLIT. Not a replacement for the tests that
exercise the moved code itself (test_azure_run_command.py and friends, which run unchanged).

Runs under pytest, or standalone:  python tests/test_azure_service_split.py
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
_SPLIT = ("azure_run_command", "azure_image_promote", "azure_managed_nodes", "azure_ot_zoning",
          "azure_aci_runners")
_PKG = "web_dashboard.services"


def _path(name):
    return os.path.join(_SERVICES, name + ".py")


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


# -- 1. every old name still resolves, as the same object --------------------------------

def test_every_moved_name_is_re_exported_as_the_same_object():
    from web_dashboard.services import azure_service as az
    problems = []
    for mod_name in _SPLIT:
        mod = __import__(f"{_PKG}.{mod_name}", fromlist=["x"])
        with open(_path(mod_name), encoding="utf-8") as fh:
            names = _top_level_names(ast.parse(fh.read()))
        assert names, f"{mod_name} defines nothing: is it listed by mistake?"
        for n in names:
            if not hasattr(az, n):
                problems.append(f"azure_service has lost {n} (moved to {mod_name})")
            elif getattr(az, n) is not getattr(mod, n):
                problems.append(f"azure_service.{n} is a different object from {mod_name}.{n}")
    assert not problems, "\n  ".join([""] + problems)


def test_the_split_actually_took_code_out_of_azure_service():
    """A re-export that left the original definition behind would pass the test above while
    leaving two copies, one of which nothing calls."""
    with open(_path("azure_service"), encoding="utf-8") as fh:
        in_service = set(_top_level_names(ast.parse(fh.read())))
    dup = []
    for mod_name in _SPLIT:
        with open(_path(mod_name), encoding="utf-8") as fh:
            dup += [f"{mod_name}.{n}" for n in _top_level_names(ast.parse(fh.read()))
                    if n in in_service]
    assert not dup, f"defined in azure_service.py AND in the module it moved to: {dup}"


# -- 2. either module can be imported first ----------------------------------------------

def _import_first(first):
    code = (
        "import importlib, sys\n"
        f"importlib.import_module('{_PKG}.{first}')\n"
        f"import {_PKG}.azure_service as a\n"
        + "".join(f"import {_PKG}.{m} as m{i}\nassert m{i}._az is a, '{m}: _az is not azure_service'\n"
                  for i, m in enumerate(_SPLIT))
        + "print('IMPORT-OK')\n")
    env = dict(os.environ, PYTHONPATH=_ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       env=env, cwd=_ROOT, timeout=300)
    return r.returncode == 0 and "IMPORT-OK" in r.stdout, (r.stdout + r.stderr)[-600:]


def test_azure_service_can_be_imported_first():
    ok, out = _import_first("azure_service")
    assert ok, out


def test_each_moved_module_can_be_imported_first():
    bad = {}
    for m in _SPLIT:
        ok, out = _import_first(m)
        if not ok:
            bad[m] = out
    assert not bad, f"importing the moved module before azure_service fails: {bad}"


# -- 3. the moved code never binds a shared name at import time ---------------------------

def test_moved_code_reaches_shared_names_only_through__az():
    problems = []
    for mod_name in _SPLIT:
        with open(_path(mod_name), encoding="utf-8") as fh:
            source = fh.read()
        tree = ast.parse(source)
        for n in tree.body:
            if isinstance(n, ast.ImportFrom) and n.module and n.module.endswith("azure_service") \
                    and any(a.name != "azure_service" for a in n.names):
                problems.append(f"{mod_name}: binds {[a.name for a in n.names]} from azure_service "
                                f"at import time; use _az.NAME at call time")
        for n in tree.body:
            # `_get_compute = _az._get_compute` at module level binds the REAL helper at import
            # time, exactly like `from .azure_service import _get_compute`, and the use sites
            # would look innocent (a global this module "defines").
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and any(
                    isinstance(x, ast.Name) and x.id == "_az" for x in ast.walk(n.value)):
                problems.append(f"{mod_name}: line {n.lineno} aliases something from _az at "
                                f"import time; look it up as _az.NAME where it is used")
        allowed = _defined_here(tree) | set(dir(builtins))
        stray = sorted(_global_refs(symtable.symtable(source, mod_name, "exec")) - allowed)
        if stray:
            problems.append(f"{mod_name}: uses globals it neither defines nor imports: {stray} "
                            f"(a shared name must be written _az.NAME)")
        if "_az" not in _defined_here(tree):
            problems.append(f"{mod_name}: never binds _az")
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
