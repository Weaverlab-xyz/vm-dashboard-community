"""The Cloud SQL control-plane calls, driven through a fake sqladmin session.

These live in ``services/gcp_cloudsql.py`` and are re-exported by ``gcp_service``.
Every test patches the shared helpers ON ``gcp_service`` (``_authed_session``,
``_to_thread``), as callers' tests do, so a patch that stopped reaching the moved code
would show up here as a real HTTP attempt or a wrong answer.

Covered here:

  * the orphan sweep: not found, someone else's instance, a mid-create wait, a
    rejected delete and a failed delete operation;
  * the wait for RUNNABLE: adopted, not ours, terminal state, timeout;
  * users.insert / users.delete / users.list, including the "already exists" reset;
  * executeSql's positive confirmation (HTTP 200 with a failed status, no results
    envelope, a disabled Data API, a 403);
  * the regional Secret Manager write and its never-raising delete;
  * the async wrappers, through a patched ``_to_thread``.

Runs under pytest, or standalone:  python tests/test_gcp_cloudsql.py
"""
import asyncio
import os
import sys
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

# gcp_service imports google.api_core.exceptions lazily inside helpers, but keep the
# stub so this file runs with no google libraries installed.
sys.modules.setdefault("google", types.ModuleType("google"))
_gac = types.ModuleType("google.api_core")
_gace = types.ModuleType("google.api_core.exceptions")
_gace.NotFound = type("NotFound", (Exception,), {})
sys.modules.setdefault("google.api_core", _gac)
sys.modules.setdefault("google.api_core.exceptions", _gace)

from web_dashboard.services import gcp_cloudsql, gcp_service  # noqa: E402

_BASE = "https://sqladmin.googleapis.com/sql/v1beta4/projects/p"


class _Resp:
    def __init__(self, status=200, body=None, text=""):
        self.status_code = status
        self.ok = status < 400
        self._body = body if body is not None else {}
        self.text = text

    def json(self):
        return self._body

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError(f"HTTP {self.status_code}")


class _Session:
    """Answers each (method, url) from a list of scripted responses, in order, and
    records every call as (method, url, kwargs)."""

    def __init__(self, script):
        self.script = {k: list(v) for k, v in script.items()}
        self.calls = []

    def _answer(self, method, url, **kw):
        self.calls.append((method, url, kw))
        queue = self.script.get((method, url))
        assert queue, f"unexpected {method} {url}"
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def get(self, url, **kw):
        return self._answer("GET", url, **kw)

    def post(self, url, **kw):
        return self._answer("POST", url, **kw)

    def put(self, url, **kw):
        return self._answer("PUT", url, **kw)

    def patch(self, url, **kw):
        return self._answer("PATCH", url, **kw)

    def delete(self, url, **kw):
        return self._answer("DELETE", url, **kw)


class _Clock:
    """Stands in for the moved module's ``time``: sleeping advances the clock."""

    def __init__(self):
        self.now = 0.0
        self.sleeps = 0

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.sleeps += 1
        self.now += s


def _with(session, fn, *args, **kwargs):
    """Run ``fn`` with ``session`` patched on gcp_service and a fake clock."""
    saved_session, saved_time = gcp_service._authed_session, gcp_cloudsql.time
    clock = _Clock()
    gcp_service._authed_session = lambda: session
    gcp_cloudsql.time = clock
    try:
        return fn(*args, **kwargs), clock
    finally:
        gcp_service._authed_session, gcp_cloudsql.time = saved_session, saved_time


def _raises(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except gcp_service.GCPError as e:
        return str(e)
    raise AssertionError("expected GCPError")


def _labeled(state, clouddb_id="db-1"):
    return {"state": state, "settings": {"userLabels": {"clouddb-id": clouddb_id}}}


_INST = f"{_BASE}/instances/i"


# ── Orphan sweep ─────────────────────────────────────────────────────────────────

def test_sweep_reports_not_found_when_the_instance_is_gone():
    s = _Session({("GET", _INST): [_Resp(404)]})
    out, _ = _with(s, gcp_service._sweep_orphan_sql_instance_sync, "p", "i", "db-1")
    assert out == "not-found"


def test_sweep_leaves_an_instance_labeled_for_another_row():
    s = _Session({("GET", _INST): [_Resp(body=_labeled("RUNNABLE", "other"))]})
    out, _ = _with(s, gcp_service._sweep_orphan_sql_instance_sync, "p", "i", "db-1")
    assert out == "skipped-unlabeled"
    assert [c[0] for c in s.calls] == ["GET"]


def test_sweep_waits_for_a_create_in_flight_then_deletes_and_polls_the_operation():
    op = f"{_BASE}/operations/op-9"
    s = _Session({
        ("GET", _INST): [_Resp(body=_labeled("PENDING_CREATE")), _Resp(body=_labeled("PENDING_CREATE")),
                         _Resp(body=_labeled("RUNNABLE"))],
        ("DELETE", _INST): [_Resp(body={"name": "op-9"})],
        ("GET", op): [_Resp(body={"status": "RUNNING"}), _Resp(body={"status": "DONE"})],
    })
    out, clock = _with(s, gcp_service._sweep_orphan_sql_instance_sync, "p", "i", "db-1")
    assert out == "deleted"
    assert clock.sleeps == 3  # two state polls, one operation poll


def test_sweep_raises_when_the_delete_is_rejected():
    s = _Session({("GET", _INST): [_Resp(body=_labeled("RUNNABLE"))],
                  ("DELETE", _INST): [_Resp(403, text="denied")]})
    msg = _raises(_with, s, gcp_service._sweep_orphan_sql_instance_sync, "p", "i", "db-1")
    assert "HTTP 403" in msg


def test_sweep_raises_on_an_operation_error():
    s = _Session({("GET", _INST): [_Resp(body=_labeled("RUNNABLE"))],
                  ("DELETE", _INST): [_Resp(body={"name": "op-1"})],
                  ("GET", f"{_BASE}/operations/op-1"): [
                      _Resp(body={"status": "DONE", "error": {"errors": [{"code": "X"}]}})]})
    msg = _raises(_with, s, gcp_service._sweep_orphan_sql_instance_sync, "p", "i", "db-1")
    assert "operation error" in msg


# ── Wait for RUNNABLE ────────────────────────────────────────────────────────────

def test_wait_returns_the_body_once_runnable():
    s = _Session({("GET", _INST): [_Resp(body=_labeled("PENDING_CREATE")),
                                   _Resp(body=_labeled("RUNNABLE"))]})
    out, clock = _with(s, gcp_service._wait_sql_instance_runnable_sync, "p", "i", "db-1")
    assert out["state"] == "RUNNABLE" and clock.sleeps == 1


def test_wait_never_adopts_an_instance_that_is_not_ours_or_is_gone():
    s = _Session({("GET", _INST): [_Resp(body=_labeled("RUNNABLE", "other"))]})
    assert _with(s, gcp_service._wait_sql_instance_runnable_sync, "p", "i", "db-1")[0] is None
    s = _Session({("GET", _INST): [_Resp(404)]})
    assert _with(s, gcp_service._wait_sql_instance_runnable_sync, "p", "i", "db-1")[0] is None


def test_wait_gives_up_on_a_terminal_state_and_on_timeout():
    s = _Session({("GET", _INST): [_Resp(body=_labeled("FAILED"))]})
    assert _with(s, gcp_service._wait_sql_instance_runnable_sync, "p", "i", "db-1")[0] is None
    s = _Session({("GET", _INST): [_Resp(body=_labeled("PENDING_CREATE"))]})
    out, clock = _with(s, gcp_service._wait_sql_instance_runnable_sync, "p", "i", "db-1",
                       ready_timeout_s=30)
    assert out is None and clock.sleeps == 3


# ── Operations ───────────────────────────────────────────────────────────────────

def test_an_operation_that_never_finishes_raises():
    s = _Session({("GET", f"{_BASE}/operations/op-2"): [_Resp(body={"status": "RUNNING"})]})
    msg = _raises(_with, s, gcp_service._sql_wait_operation, s, "p", "op-2",
                  timeout_s=12, what="patch i")
    assert "did not finish within 12s" in msg
    assert gcp_service._sql_wait_operation(s, "p", "", timeout_s=1, what="x") is None


# ── Users ────────────────────────────────────────────────────────────────────────

_USERS = f"{_BASE}/instances/i/users"
_OP = f"{_BASE}/operations/op-u"


def test_create_user_sends_an_iam_principal_without_a_password():
    s = _Session({("POST", _USERS): [_Resp(body={"name": "op-u"})],
                  ("GET", _OP): [_Resp(body={"status": "DONE"})]})
    _with(s, gcp_service._create_cloudsql_user_sync, "p", "i", "sa@p.iam",
          iam_service_account=True, host="%")
    body = s.calls[0][2]["json"]
    assert body == {"name": "sa@p.iam", "host": "%", "type": "CLOUD_IAM_SERVICE_ACCOUNT"}


def test_an_existing_password_user_is_reset_to_this_runs_password():
    s = _Session({("POST", _USERS): [_Resp(409)],
                  ("PUT", _USERS): [_Resp(body={"name": "op-u"})],
                  ("GET", _OP): [_Resp(body={"status": "DONE"})]})
    _with(s, gcp_service._create_cloudsql_user_sync, "p", "i", "fa", password="pw", host="%")
    put = [c for c in s.calls if c[0] == "PUT"][0]
    assert put[2]["params"] == {"name": "fa", "host": "%"}
    assert put[2]["json"]["password"] == "pw"


def test_an_existing_iam_user_is_left_alone():
    s = _Session({("POST", _USERS): [_Resp(400, text="User already exists")]})
    _with(s, gcp_service._create_cloudsql_user_sync, "p", "i", "sa", iam_service_account=True)
    assert [c[0] for c in s.calls] == ["POST"]


def test_create_user_raises_when_the_reset_or_the_insert_fails():
    s = _Session({("POST", _USERS): [_Resp(409)], ("PUT", _USERS): [_Resp(500)]})
    assert "resetting its password failed" in _raises(
        _with, s, gcp_service._create_cloudsql_user_sync, "p", "i", "fa", password="pw")
    s = _Session({("POST", _USERS): [_Resp(500, text="boom")]})
    assert "create user 'fa'" in _raises(
        _with, s, gcp_service._create_cloudsql_user_sync, "p", "i", "fa", password="pw")


def test_delete_user_is_idempotent_and_raises_on_a_real_failure():
    s = _Session({("DELETE", _USERS): [_Resp(404)]})
    assert _with(s, gcp_service._delete_cloudsql_user_sync, "p", "i", "fa")[0] is False
    s = _Session({("DELETE", _USERS): [_Resp(body={"name": "op-u"})],
                  ("GET", _OP): [_Resp(body={"status": "DONE"})]})
    assert _with(s, gcp_service._delete_cloudsql_user_sync, "p", "i", "fa", host="%")[0] is True
    assert s.calls[0][2]["params"] == {"name": "fa", "host": "%"}
    s = _Session({("DELETE", _USERS): [_Resp(500)]})
    assert "delete user 'fa'" in _raises(
        _with, s, gcp_service._delete_cloudsql_user_sync, "p", "i", "fa")


def test_list_users_reads_items_and_treats_a_missing_instance_as_empty():
    s = _Session({("GET", _USERS): [_Resp(body={"items": [{"name": "a"}]})]})
    assert _with(s, gcp_service._list_cloudsql_users_sync, "p", "i")[0] == [{"name": "a"}]
    s = _Session({("GET", _USERS): [_Resp(404)]})
    assert _with(s, gcp_service._list_cloudsql_users_sync, "p", "i")[0] == []


# ── executeSql ───────────────────────────────────────────────────────────────────

_EXEC = f"{_BASE}/instances/i/executeSql"


def _exec(resp, **kw):
    s = _Session({("POST", _EXEC): [resp]})
    return s, lambda: _with(s, gcp_service._execute_cloudsql_sql_sync, "p", "i", "db", "SELECT 1",
                            **kw)[0]


def test_execute_returns_rows_and_sends_the_caller_identity():
    s, run = _exec(_Resp(body={"results": [{"rows": []}]}), auto_iam_authn=False, user="fa",
                   password_secret_version="projects/p/locations/r/secrets/x/versions/latest")
    assert run() == [{"rows": []}]
    body = s.calls[0][2]["json"]
    assert body["user"] == "fa" and "autoIamAuthn" not in body
    assert body["passwordSecretVersion"].endswith("/versions/latest")


def test_execute_needs_positive_confirmation_not_just_http_200():
    _, run = _exec(_Resp(body={"status": {"code": 3, "message": "syntax"}, "results": []}))
    assert "the statement failed" in _raises(run)
    _, run = _exec(_Resp(body={}))
    assert "no results envelope" in _raises(run)


def test_execute_names_the_fix_for_a_disabled_data_api_and_a_403():
    _, run = _exec(_Resp(400, text="executeSql is disabled for this instance"))
    assert "--data-api-access=ALLOW_DATA_API" in _raises(run)
    _, run = _exec(_Resp(403, text="forbidden"))
    assert "roles/cloudsql.instanceUser" in _raises(run)
    _, run = _exec(_Resp(500, text="boom"))
    assert "HTTP 500" in _raises(run)


# ── Regional Secret Manager ──────────────────────────────────────────────────────

_SM = "https://secretmanager.r1.rep.googleapis.com/v1/projects/p/locations/r1/secrets"


def test_write_regional_secret_tolerates_an_existing_secret_and_returns_the_version():
    s = _Session({("POST", f"{_SM}?secretId=fa-pw"): [_Resp(409)],
                  ("POST", f"{_SM}/fa-pw:addVersion"): [_Resp()]})
    out, _ = _with(s, gcp_service._write_regional_secret_sync, "p", "r1", "fa-pw", "s3cret")
    assert out == "projects/p/locations/r1/secrets/fa-pw/versions/latest"
    assert s.calls[1][2]["json"] == {"payload": {"data": "czNjcmV0"}}


def test_write_regional_secret_raises_without_echoing_the_credential():
    s = _Session({("POST", f"{_SM}?secretId=fa-pw"): [_Resp(403, text="nope")]})
    assert "could not create" in _raises(
        _with, s, gcp_service._write_regional_secret_sync, "p", "r1", "fa-pw", "s3cret")
    s = _Session({("POST", f"{_SM}?secretId=fa-pw"): [_Resp()],
                  ("POST", f"{_SM}/fa-pw:addVersion"): [_Resp(500, text="s3cret")]})
    msg = _raises(_with, s, gcp_service._write_regional_secret_sync, "p", "r1", "fa-pw", "s3cret")
    assert "could not add a version" in msg and "s3cret" not in msg


def test_delete_regional_secret_never_raises():
    for resp, gone in ((_Resp(), True), (_Resp(404), True), (_Resp(500), False)):
        s = _Session({("DELETE", f"{_SM}/fa-pw"): [resp]})
        assert _with(s, gcp_service._delete_regional_secret_sync, "p", "r1", "fa-pw")[0] is gone
    s = _Session({})  # any request is unexpected, so it raises inside the helper
    assert _with(s, gcp_service._delete_regional_secret_sync, "p", "r1", "fa-pw")[0] is False


# ── The async wrappers go through gcp_service._to_thread ─────────────────────────

def test_async_wrappers_use_the_patched_to_thread():
    seen = []

    async def inline(fn, /, *args, **kwargs):
        seen.append(fn.__name__)
        return fn(*args, **kwargs)

    s = _Session({("GET", _INST): [_Resp(404)], ("GET", _USERS): [_Resp(404)],
                  ("DELETE", _USERS): [_Resp(404)], ("DELETE", f"{_SM}/x"): [_Resp(404)]})
    saved = gcp_service._to_thread
    gcp_service._to_thread = inline
    try:
        async def go():
            return [
                await gcp_service.sweep_orphan_sql_instance("p", "i", "db-1"),
                await gcp_service.wait_sql_instance_runnable("p", "i", "db-1"),
                await gcp_service.list_cloudsql_users("p", "i"),
                await gcp_service.delete_cloudsql_user("p", "i", "fa"),
                await gcp_service.delete_regional_secret("p", "r1", "x"),
            ]
        out, _ = _with(s, asyncio.run, go())
    finally:
        gcp_service._to_thread = saved
    assert out == ["not-found", None, [], False, True]
    assert seen == ["_sweep_orphan_sql_instance_sync", "_wait_sql_instance_runnable_sync",
                    "_list_cloudsql_users_sync", "_delete_cloudsql_user_sync",
                    "_delete_regional_secret_sync"]


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
