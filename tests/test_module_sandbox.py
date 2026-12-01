"""tests/_sandbox.py puts a test file's fakes back, and touches nothing else.

The sandbox is what lets ``pytest tests/`` run many files in one process (see its module
docstring). It is only safe if it undoes what a file added and leaves alone what a file did
not: a real library imported along the way must stay imported, or a C extension would be
re-initialised mid-session. These pin both halves, and the one case that bit: a Rust
extension's submodules look exactly like hand-built fakes (no ``__spec__``) and deleting them
broke ``cryptography`` for every later file.

Needs no pytest and no application import. Run: python tests/test_module_sandbox.py
"""
import os
import sys
import types

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
import _sandbox  # noqa: E402

_PREFIX = "sandbox_probe_"


def _clean():
    for k in [k for k in sys.modules if k.startswith(_PREFIX)]:
        del sys.modules[k]
    for k in [k for k in os.environ if k.startswith("SANDBOX_PROBE_")]:
        del os.environ[k]


def test_a_new_fake_is_removed_and_a_replaced_module_comes_back():
    _clean()
    real = types.ModuleType(_PREFIX + "real")
    sys.modules[_PREFIX + "real"] = real
    snap = _sandbox.snapshot()
    sys.modules[_PREFIX + "real"] = types.ModuleType(_PREFIX + "real")     # replaced
    sys.modules[_PREFIX + "fake"] = types.ModuleType(_PREFIX + "fake")     # new, no spec
    sys.modules[_PREFIX + "blocked"] = None                                # import blocker
    _sandbox.restore(snap)
    assert sys.modules[_PREFIX + "real"] is real, "a replaced module was not put back"
    assert _PREFIX + "fake" not in sys.modules, "a hand-built fake leaked"
    assert _PREFIX + "blocked" not in sys.modules, "an import blocker leaked"
    _clean()


def test_a_removed_module_is_re_added():
    _clean()
    keep = types.ModuleType(_PREFIX + "keep")
    sys.modules[_PREFIX + "keep"] = keep
    snap = _sandbox.snapshot()
    del sys.modules[_PREFIX + "keep"]
    _sandbox.restore(snap)
    assert sys.modules.get(_PREFIX + "keep") is keep
    _clean()


def test_a_new_real_third_party_module_is_left_alone():
    """Something with a spec that lives outside the repo (json.tool stands in for numpy):
    importing it during a file is not that file's fake, and must stay imported."""
    sys.modules.pop("json.tool", None)
    snap = _sandbox.snapshot()
    import json.tool  # noqa: F401
    assert "json.tool" in sys.modules
    _sandbox.restore(snap)
    assert "json.tool" in sys.modules, "a real library was un-imported"


def test_a_compiled_extensions_spec_less_submodules_are_not_mistaken_for_fakes():
    """The case that broke cryptography: pyo3 submodules have no __spec__, like a fake, but
    sit under a binary. Deleting them made every later `import cryptography` fail."""
    _clean()
    ext = types.ModuleType(_PREFIX + "ext")
    ext.__file__ = os.path.join(_HERE, "_probe_ext.pyd")                    # a binary parent
    sys.modules[_PREFIX + "ext"] = ext
    snap = _sandbox.snapshot()
    child = types.ModuleType(_PREFIX + "ext.openssl")                       # no __spec__
    grand = types.ModuleType(_PREFIX + "ext.openssl.ciphers")
    sys.modules[_PREFIX + "ext.openssl"] = child
    sys.modules[_PREFIX + "ext.openssl.ciphers"] = grand
    sys.modules[_PREFIX + "pure_pkg"] = types.ModuleType(_PREFIX + "pure_pkg")
    sys.modules[_PREFIX + "pure_pkg.fake"] = types.ModuleType(_PREFIX + "pure_pkg.fake")
    _sandbox.restore(snap)
    assert sys.modules.get(_PREFIX + "ext.openssl") is child, "an extension submodule was deleted"
    assert sys.modules.get(_PREFIX + "ext.openssl.ciphers") is grand
    assert _PREFIX + "pure_pkg.fake" not in sys.modules, "a fake under a pure package leaked"
    assert _PREFIX + "pure_pkg" not in sys.modules
    _clean()


def test_a_real_file_with_a_stripped_spec_is_not_mistaken_for_a_fake():
    """The case that actually broke cryptography: ciphers.algorithms and ciphers.modes are
    ordinary source files whose __spec__ is None. Deleting them and re-importing gave
    Python new AES/CBC classes while the Rust side kept the old, so every later Fernet call
    raised 'cipher AES in CBC mode is not supported'. A __file__ outside the repo is real;
    one inside it is ours (and is dropped, like any app module)."""
    _clean()
    snap = _sandbox.snapshot()
    third = types.ModuleType(_PREFIX + "third_party_mod")
    third.__file__ = os.path.join(os.path.dirname(_sandbox._ROOT), "elsewhere", "lib", "mod.py")
    mine = types.ModuleType(_PREFIX + "mine")
    mine.__file__ = os.path.join(_sandbox._ROOT, "web_dashboard", "mine.py")
    sys.modules[_PREFIX + "third_party_mod"] = third
    sys.modules[_PREFIX + "mine"] = mine
    _sandbox.restore(snap)
    assert sys.modules.get(_PREFIX + "third_party_mod") is third, \
        "a real file-backed module was deleted just because its spec is None"
    assert _PREFIX + "mine" not in sys.modules, "an app module with a stripped spec leaked"
    _clean()


def test_our_own_modules_imported_against_fakes_are_dropped():
    """A web_dashboard module imported while a stub was installed holds that stub; the next
    file must import its own."""
    _clean()
    snap = _sandbox.snapshot()
    mod = types.ModuleType(_PREFIX + "ours")
    mod.__spec__ = types.SimpleNamespace(name=mod.__name__)                 # has a spec
    mod.__file__ = os.path.join(_sandbox._ROOT, "web_dashboard", "x.py")    # lives in the repo
    sys.modules[_PREFIX + "ours"] = mod
    _sandbox.restore(snap)
    assert _PREFIX + "ours" not in sys.modules, "an app module imported under fakes leaked"
    _clean()


def test_a_virtualenv_inside_the_repo_is_not_treated_as_ours():
    assert not _sandbox._ours(types.SimpleNamespace(
        __file__=os.path.join(_sandbox._ROOT, ".venv", "Lib", "site-packages", "x", "y.py")))
    assert _sandbox._ours(types.SimpleNamespace(
        __file__=os.path.join(_sandbox._ROOT, "web_dashboard", "x.py")))
    assert not _sandbox._ours(types.SimpleNamespace())


def test_the_environment_is_restored_set_changed_and_deleted():
    _clean()
    os.environ["SANDBOX_PROBE_KEPT"] = "a"
    os.environ["SANDBOX_PROBE_GONE"] = "b"
    snap = _sandbox.snapshot()
    os.environ["SANDBOX_PROBE_KEPT"] = "changed"
    os.environ["SANDBOX_PROBE_NEW"] = "c"
    del os.environ["SANDBOX_PROBE_GONE"]
    _sandbox.restore(snap)
    assert os.environ.get("SANDBOX_PROBE_KEPT") == "a"
    assert "SANDBOX_PROBE_NEW" not in os.environ
    assert os.environ.get("SANDBOX_PROBE_GONE") == "b"
    _clean()


def test_the_log_record_factory_and_root_handlers_are_restored():
    """install_log_correlation() sets the process-global LogRecord factory, and each file's
    own re-imported logging_context has its own contextvar, so without this only the last
    file's factory would see a correlation id (test_logging_context failed 3 tests in a
    shared session). basicConfig is likewise a silent no-op after any file added a handler."""
    import logging
    original_factory = logging.getLogRecordFactory()
    original_handlers = list(logging.root.handlers)
    original_level = logging.root.level
    snap = _sandbox.snapshot()
    marker = logging.NullHandler()
    logging.setLogRecordFactory(lambda *a, **k: original_factory(*a, **k))
    logging.root.addHandler(marker)
    logging.root.setLevel(logging.ERROR if original_level != logging.ERROR else logging.WARNING)
    delta = _sandbox.diff(snap)
    assert delta["logging"] is not None, "a changed logging state was not recorded"
    _sandbox.restore(snap)
    assert logging.getLogRecordFactory() is original_factory, "the record factory leaked"
    assert logging.root.handlers == original_handlers and marker not in logging.root.handlers
    assert logging.root.level == original_level
    inner = _sandbox.snapshot()
    _sandbox.apply(delta)
    assert logging.getLogRecordFactory() is not original_factory and marker in logging.root.handlers
    _sandbox.restore(inner)
    assert logging.getLogRecordFactory() is original_factory
    assert _sandbox.diff(_sandbox.snapshot())["logging"] is None


def test_apply_reinstalls_what_diff_recorded_and_restore_removes_it_again():
    _clean()
    snap = _sandbox.snapshot()
    sys.modules[_PREFIX + "applied"] = types.ModuleType(_PREFIX + "applied")
    os.environ["SANDBOX_PROBE_APPLIED"] = "1"
    delta = _sandbox.diff(snap)
    _sandbox.restore(snap)
    assert _PREFIX + "applied" not in sys.modules and "SANDBOX_PROBE_APPLIED" not in os.environ
    inner = _sandbox.snapshot()
    _sandbox.apply(delta)
    assert _PREFIX + "applied" in sys.modules and os.environ["SANDBOX_PROBE_APPLIED"] == "1"
    _sandbox.restore(inner)
    assert _PREFIX + "applied" not in sys.modules and "SANDBOX_PROBE_APPLIED" not in os.environ
    _clean()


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
