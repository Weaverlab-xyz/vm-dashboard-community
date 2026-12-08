"""The remote agent, for tests: one place that knows where it lives and how to load it.

``runners/agent/agent.py`` is one file today. docs/design/module-splits.md plans to make it a
package before splitting it. A test that opened the file by its path would then break, or
worse, keep passing on the one file left while the code it watches moved to a sibling.
That matters most for the AST gates in test_agent_runner_contract: the dependency allowlist,
the header names, and "the agent never writes a reply key to disk". So every test reaches
the agent through here, and making it a package changes this file, not 32 tests.

* :func:`load_agent` returns a FRESH copy of the agent module. The agent reads its settings
  (``DASHBOARD_URL``, ``AGENT_STATE_DIR``, ...) from the environment when it is imported, so a
  test sets its variables, or passes ``env=``, and then loads. One copy per process: each
  test file runs as its own process (scripts/ci/run_tests.sh), and a second copy would
  break the package plan, where the agent's modules are fresh together or not at all.
* :func:`agent_source` is the agent's text, every file of it.
* :func:`agent_tree` is its syntax tree: the top level of every file, as one module, for
  ``ast.walk``, a function by name or a module-level literal.
* :func:`agent_files` lists the files.

Not a test file (no ``test_`` prefix): imported by tests, run by none.
"""
import ast
import importlib.util
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT_DIR = os.path.join(_ROOT, "runners", "agent")
_ENTRY = os.path.join(AGENT_DIR, "agent.py")

_loaded = []


def agent_files():
    """Every source file of the agent, entry point first."""
    return [_ENTRY]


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
    """A fresh copy of the agent module, registered in ``sys.modules`` as ``name``.

    ``env`` is set in ``os.environ`` first, for the settings the agent reads at import.
    Raises :class:`RuntimeError` on a second call in the same process.
    """
    if _loaded:
        raise RuntimeError(
            f"the agent is already loaded in this process (as {_loaded[0]!r}); "
            "a test file gets one copy, see tests/_agent_src.py")
    for key, value in (env or {}).items():
        os.environ[key] = value
    spec = importlib.util.spec_from_file_location(name, _ENTRY)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    _loaded.append(name)
    return mod
