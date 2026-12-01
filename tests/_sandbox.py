"""Per-test-file isolation of process state, for running the suite in ONE pytest session.

Why this exists. Most test files build their own world at import time: they put fakes in
``sys.modules`` (a stub ``azure``, a stub ``web_dashboard.services`` package, a stub
``web_dashboard.database``), import the app module under test against them, and set
``DATABASE_URL`` / ``JWT_SECRET_KEY`` in ``os.environ``. None of that is undone, because
each file has always run in its own process (``scripts/ci/run_tests.sh``). In ONE pytest
session pytest imports every file up front, so the fakes pile up and the last writer wins:
155 files write ``sys.modules`` (527 sites), and run together they fail at collection with
``cannot import name 'terraform_pra_service' from 'web_dashboard.services' (unknown
location)``, an earlier file's stub package standing where the real one should be.

What this does. ``snapshot()`` / ``diff()`` / ``restore()`` capture what a file changed and
put the process back, and ``apply()`` re-installs one file's changes for the duration of its
own tests. ``tests/conftest.py`` wires them to pytest: collecting a file records its delta
and then undoes it, and a module-scoped fixture re-applies it while that file's tests run.
So every file sees exactly the world it built, and no other file's.

What is tracked, and what deliberately is not:

  * a key whose value was REPLACED (a fake over a real module, or over another fake);
  * a key set to ``None`` (``sys.modules[x] = None`` blocks an import);
  * a NEW key that is a hand-built fake (no ``__spec__``: ``types.ModuleType(name)``);
  * a NEW key that is our own code (a file under the repository, outside site-packages):
    ``web_dashboard.*``, the tests' helper modules, and the test modules themselves, because
    one imported against fakes holds those fakes and must not be seen by the next file.

A NEW real third-party module (numpy, sqlalchemy, pydantic_core) is left alone. Dropping and
re-importing a C extension in a live process is the one thing here that is not safe, and a
real library cannot carry one test file's fakes anyway.

``os.environ`` is tracked the same way (set, changed, deleted), because the app reads its
database URL and signing key at import time and a file's own ``setdefault`` would otherwise
be a no-op for every file after the first.

The global ``logging`` state is tracked too: the LogRecord factory and the root logger's
handlers and level (see ``_logging_state``).

Not covered, on purpose: ``sys.path``, the working directory, and anything a file starts
(threads, servers, event loops, executors). That last one is a known gap: files that start
the app's lifespan under ``TestClient`` can block in a long single session (see the notes in
``tests/conftest.py``). Not a test file (no ``test_`` prefix);
``tests/test_module_sandbox.py`` exercises it without pytest.
"""
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ours(mod):
    """True for a module that lives in this repository (not in a virtualenv inside it)."""
    path = getattr(mod, "__file__", None)
    if not path:
        return False
    path = os.path.abspath(path)
    return path.startswith(_ROOT + os.sep) and "site-packages" not in path


_EXTENSION_SUFFIXES = (".pyd", ".so", ".dll", ".dylib")


def _extension_submodule(name):
    """True when ``name`` sits under a compiled extension module.

    A Rust (pyo3) extension registers its submodules in ``sys.modules`` as plain module
    objects with no ``__spec__`` (``cryptography.hazmat.bindings._rust.openssl`` and the
    like), which is exactly what a hand-built fake looks like. Deleting one breaks every
    later import of the library (``cipher AES in CBC mode is not supported``), so they are
    told apart by their ancestor: the nearest one that has a ``__file__`` is a binary."""
    parts = name.split(".")
    for i in range(len(parts) - 1, 0, -1):
        parent = sys.modules.get(".".join(parts[:i]))
        path = getattr(parent, "__file__", None)
        if path:
            return str(path).lower().endswith(_EXTENSION_SUFFIXES)
    return False


def _tracked(name, mod, snap_modules):
    if name in snap_modules:
        return snap_modules[name] is not mod          # replaced
    if mod is None:
        return True                                   # an import blocker
    if getattr(mod, "__spec__", None) is None:
        if getattr(mod, "__file__", None):
            # A real source file whose spec was stripped. cryptography does this to
            # ciphers.algorithms and ciphers.modes, and deleting them made the Rust side
            # keep the OLD AES/CBC classes while Python re-imported new ones: "cipher AES in
            # CBC mode is not supported". A file on disk is not a fake; only ours is tracked.
            return _ours(mod)
        return not _extension_submodule(name)         # a hand-built fake
    return _ours(mod)


def _logging_state():
    """The process-global logging pieces a test file sets up and never tears down: the
    LogRecord factory (``install_log_correlation()`` wraps it, and each file's re-imported
    ``logging_context`` has its OWN contextvar, so only the last factory installed would
    ever see this file's correlation id), and the root logger's handlers and level
    (``logging.basicConfig`` is a silent no-op once any file has installed a handler)."""
    import logging
    return {"factory": logging.getLogRecordFactory(),
            "handlers": list(logging.root.handlers), "level": logging.root.level}


def _set_logging_state(state):
    import logging
    logging.setLogRecordFactory(state["factory"])
    logging.root.handlers[:] = state["handlers"]
    logging.root.setLevel(state["level"])


def snapshot():
    """Capture ``sys.modules``, ``os.environ`` and the global logging state as they are now."""
    return {"modules": dict(sys.modules), "env": dict(os.environ), "logging": _logging_state()}


def diff(snap):
    """What changed since ``snap``: the tracked module entries added or replaced, the keys
    that vanished, the environment variables set or removed, and the logging state if it
    changed (else None)."""
    modules = {k: v for k, v in list(sys.modules.items()) if _tracked(k, v, snap["modules"])}
    removed = [k for k in snap["modules"] if k not in sys.modules]
    env_set = {k: v for k, v in os.environ.items() if snap["env"].get(k) != v}
    env_del = [k for k in snap["env"] if k not in os.environ]
    now = _logging_state()
    return {"modules": modules, "removed": removed, "env_set": env_set, "env_del": env_del,
            "logging": None if now == snap["logging"] else now}


def restore(snap):
    """Undo every tracked change since ``snap``. Untracked additions (real third-party
    imports) stay, so a re-import of a C extension never happens."""
    for k, v in list(sys.modules.items()):
        if _tracked(k, v, snap["modules"]):
            if k in snap["modules"]:
                sys.modules[k] = snap["modules"][k]
            else:
                del sys.modules[k]
    for k in snap["modules"]:
        if k not in sys.modules:
            sys.modules[k] = snap["modules"][k]
    for k in list(os.environ):
        if k not in snap["env"]:
            del os.environ[k]
    for k, v in snap["env"].items():
        if os.environ.get(k) != v:
            os.environ[k] = v
    _set_logging_state(snap["logging"])


def apply(delta):
    """Re-install a delta recorded by ``diff()``."""
    for k in delta["removed"]:
        sys.modules.pop(k, None)
    sys.modules.update(delta["modules"])
    for k in delta["env_del"]:
        os.environ.pop(k, None)
    os.environ.update(delta["env_set"])
    if delta.get("logging"):
        _set_logging_state(delta["logging"])
