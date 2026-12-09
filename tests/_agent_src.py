"""The remote agent, for tests: one place that knows where it lives and how to load it.

The agent is the ``dashboard_agent`` package in ``runners/agent/``, plus ``agent.py`` beside it,
which only starts the package (see docs/design/module-splits.md). A test that opened one file
by its path would keep passing on that file while the code it watches moved to a sibling.
That matters most for the AST gates in test_agent_runner_contract: the dependency allowlist,
the header names, and "the agent never writes a reply key to disk". So every test reaches
the agent through here, and a change to the agent's layout changes this file only.

* :func:`load_agent` returns a FRESH copy of the agent module. The agent reads its settings
  (``DASHBOARD_URL``, ``AGENT_STATE_DIR``, ...) from the environment when it is imported, so a
  test sets its variables, or passes ``env=``, and then loads. Every ``dashboard_agent``
  module is imported afresh together, so no module keeps settings from an earlier load.
  One copy per process: each test file runs as its own process (scripts/ci/run_tests.sh),
  and a second copy would replace the first one's modules under it.
* :func:`agent_source` is the agent's text, every file of it.
* :func:`agent_tree` is its syntax tree: the top level of every file, as one module, for
  ``ast.walk``, a function by name or a module-level literal.
* :func:`agent_files` lists the files: the package's, then ``agent.py``.

Not a test file (no ``test_`` prefix): imported by tests, run by none.
"""
import ast
import importlib
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(_ROOT, "runners", "agent")
PACKAGE = "dashboard_agent"
_PACKAGE_DIR = os.path.join(AGENT_DIR, PACKAGE)
_STARTER = os.path.join(AGENT_DIR, "agent.py")

_loaded = []


def agent_files():
    """Every source file of the agent: the package's (``__init__.py`` first), then the
    ``agent.py`` that starts it. Found by listing, so a new module is covered on arrival."""
    names = sorted(n for n in os.listdir(_PACKAGE_DIR) if n.endswith(".py"))
    names.sort(key=lambda n: n != "__init__.py")
    return [os.path.join(_PACKAGE_DIR, n) for n in names] + [_STARTER]


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def agent_source():
    """The text of every agent file, one after another."""
    return "\n".join(_read(p) for p in agent_files())


def agent_tree():
    """The agent's syntax tree: the top-level statements of every file, as one module."""
    body = []
    for path in agent_files():
        body.extend(ast.parse(_read(path), filename=path).body)
    return ast.Module(body=body, type_ignores=[])


def load_agent(name="agent", *, env=None):
    """A fresh copy of the agent package, also registered in ``sys.modules`` as ``name``.

    ``env`` is set in ``os.environ`` first, for the settings the agent reads at import.
    Raises :class:`RuntimeError` on a second call in the same process.
    """
    if _loaded:
        raise RuntimeError(
            f"the agent is already loaded in this process (as {_loaded[0]!r}); "
            "a test file gets one copy, see tests/_agent_src.py")
    for key, value in (env or {}).items():
        os.environ[key] = value
    if AGENT_DIR not in sys.path:
        sys.path.insert(0, AGENT_DIR)
    for mod_name in [m for m in sys.modules if m == PACKAGE or m.startswith(PACKAGE + ".")]:
        del sys.modules[mod_name]
    mod = importlib.import_module(PACKAGE)
    sys.modules[name] = mod
    _loaded.append(name)
    return mod
