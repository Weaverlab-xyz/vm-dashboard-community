"""pytest wiring for tests/_sandbox.py: one test file's fakes never reach another's.

Only pytest loads this file. CI's ``scripts/ci/run_tests.sh`` runs each file as its own
process (``python tests/test_x.py``), where a conftest is never read, so this changes
nothing there; it is what makes ``pytest tests/`` (one session, many files) workable.

  * Collection. pytest imports a test file to collect it, and the file's import-time
    fakes and environment variables land in the shared process. The hook below records what
    the import changed, then undoes it, so the NEXT file imports against a clean process.
  * Execution. A module-scoped fixture re-applies that file's recorded changes for the
    duration of its tests and removes them afterwards, so lazy imports inside a test body
    see the same world the file built at import time.

See tests/_sandbox.py for what is and is not tracked.

Known limit, measured, not fixed: the whole suite is NOT safe in one session. A file that
patches an attribute of a real library at import (asyncio, time, httpx), starts threads or
executors, or edits sys.path affects every file in the session, and all files are imported
before any runs. Run in four sessions of ~165 files, two completed and two hung in an
app-lifespan TestClient start (`TestClient.__enter__` waiting on startup with the event loop
idle). Use it for a handful of related files; scripts/ci/run_tests.sh stays the authority.
CONTRIBUTING.md ("Running several files in one pytest session") has the numbers.
"""
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _sandbox  # noqa: E402

# One database per test file, as scripts/ci/run_tests.sh gives each file its own empty
# SQLite: without it every file's own `os.environ.setdefault("DATABASE_URL", ...)` would be
# a no-op after the first, and files that seed a fixed username would collide ("UNIQUE
# constraint failed: users.username"). A caller that sets DATABASE_URL (the postgres job
# does) keeps it, and the files then share it, exactly as run_tests.sh runs them serially.
_CALLER_SET_DB = "DATABASE_URL" in os.environ
_DB_DIR = []


def _database_url_for(collector):
    if not _DB_DIR:
        _DB_DIR.append(tempfile.mkdtemp(prefix="dashboard-pytest-"))
    path = os.path.join(_DB_DIR[0], collector.path.stem + ".db")
    return "sqlite:///" + path.replace("\\", "/")


@pytest.hookimpl(wrapper=True)
def pytest_make_collect_report(collector):
    if not isinstance(collector, pytest.Module):
        return (yield)
    snap = _sandbox.snapshot()
    if not _CALLER_SET_DB:
        os.environ["DATABASE_URL"] = _database_url_for(collector)   # recorded in the delta
    try:
        return (yield)
    finally:
        collector._sandbox_delta = _sandbox.diff(snap)
        _sandbox.restore(snap)


@pytest.fixture(autouse=True, scope="module")
def _isolated_process_state(request):
    snap = _sandbox.snapshot()
    delta = getattr(request.node, "_sandbox_delta", None)
    if delta:
        _sandbox.apply(delta)
    try:
        yield
    finally:
        _sandbox.restore(snap)
