"""Replacing the dashboard's agent signing key without enrolling anything again.

The real agent client against the real API, as in test_agent_pq_signatures.py. What must
hold: an agent is always answered with a key it trusts, whatever answer was lost and whichever
release it runs; it takes a new key only from the holder of the old one; and the old key goes
only when an operator says so, knowing who is left.

    python tests/test_agent_key_rotation.py
"""
import json
import os
import sys
import tempfile
import types
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.join(_ROOT, "tests"))
_TMP = tempfile.mkdtemp(prefix="agent-rotation-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_TMP, 'test.db')}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-agent-rotation-tests")

try:
    import cryptography  # noqa: F401
    import fastapi  # noqa: F401
    import requests  # noqa: F401
    import sqlalchemy  # noqa: F401
except ModuleNotFoundError as exc:  # pragma: no cover — app deps missing
    try:
        import pytest
        pytest.skip(f"dependencies unavailable: {exc}", allow_module_level=True)
    except ModuleNotFoundError:
        print(f"SKIP: {exc}")
        sys.exit(0)

from fastapi import FastAPI  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from _agent_src import load_agent  # noqa: E402
from web_dashboard.api import agent as agent_api  # noqa: E402
from web_dashboard.database import (  # noqa: E402
    AppConfig, AuditLog, Base, RemoteAgent, SessionLocal, engine, get_db)
from web_dashboard.services import (  # noqa: E402
    agent_service, agent_signing, config_service, job_service, secret_hygiene)

agent = load_agent(env={"AGENT_STATE_DIR": os.path.join(_TMP, "state"),
                        "DASHBOARD_URL": "https://agents.test"})

Base.metadata.create_all(bind=engine)
AUDIENCE = "https://agents.test"
config_service.set(agent_api._AUDIENCE_CONFIG, AUDIENCE)
agent.POLICY = types.SimpleNamespace(job_types=set(), ansible_max_concurrent=1,
                                     digest="a" * 64)


def _app() -> TestClient:
    app = FastAPI()
    app.include_router(agent_api.router)
    app.include_router(agent_api.admin_router)

    def _db():
        with SessionLocal() as db:
            yield db
    app.dependency_overrides[get_db] = _db
    return TestClient(app)


API = _app()


class Wire:
    """Stands in for ``requests.Session``. ``lose`` drops the ANSWER to one path (the
    dashboard has acted); ``alter`` edits an answer's JSON; ``drop`` removes a header."""

    def __init__(self):
        self.lose = self.alter = self.drop = None
        self.paths = []

    def request(self, method, url, data=None, headers=None, **_kw):
        path = url[len(AUDIENCE):]
        self.paths.append(path)
        headers = {k: v for k, v in headers.items() if k != self.drop}
        resp = API.request(method, path, content=data, headers=headers)
        if self.lose == path:
            raise agent.requests.ConnectionError("answer lost")
        if self.alter and resp.status_code == 200:
            body = self.alter(path, resp.json())
            return types.SimpleNamespace(
                status_code=200, content=b"", text="", json=lambda: body,
                raise_for_status=lambda: None)
        return resp


def _setting(on: bool) -> None:
    config_service.set(agent_service.PQ_SIGNATURES, "1" if on else "0")


def _client(wire=None):
    client = agent.Dashboard(AUDIENCE)
    client.wire = wire or Wire()
    client._http = lambda: client.wire
    return client


def _enrolled(on=True):
    """A freshly enrolled agent, before its first poll. Its identity is on disk."""
    _setting(on)
    with SessionLocal() as db:
        _row, code = agent_service.create_agent(db, name=f"pq-{uuid.uuid4().hex[:8]}")
    client = _client()
    client.identity = client.enroll(code)
    return client


def _poll(client):
    """One turn of the main loop: exchange keys if asked to, then lease."""
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    return client.lease()


def _restart(client):
    again = _client(client.wire)
    again.identity = agent.Identity.load()
    assert again.identity.agent_id == client.identity.agent_id
    return again


def _row(client) -> RemoteAgent:
    with SessionLocal() as db:
        return db.get(RemoteAgent, client.identity.agent_id)


def _queue(client) -> None:
    with SessionLocal() as db:
        job_service.create_job(db, job_type="agent_discover", created_by="t",
                               metadata={"scan_kind": "proxmox"},
                               agent_id=client.identity.agent_id)


def _raises(kind, fn, *args):
    try:
        fn(*args)
    except kind as exc:
        return str(exc)
    raise AssertionError(f"{kind.__name__} was not raised")


def _rotate():
    with SessionLocal() as db:
        agent_service.start_key_rotation(db)


def _finish(force=False):
    with SessionLocal() as db:
        return agent_service.finish_key_rotation(db, force=force)


def _state(client):
    return agent_service.key_state(_row(client), agent_service.key_sets())


def _runs_a_job(client) -> bool:
    """A job reaches the agent and its envelope verifies there."""
    _queue(client)
    job = client.lease() or client.lease()
    return bool(job) and job["job_type"] == "agent_discover"


def _old_agent(client):
    """The same identity on agent 2.20: it does not say which key it holds or take another."""
    real = client._request

    def request(method, path, body=None, **kw):
        body = {k: v for k, v in (body or {}).items() if k != "dashboard_key"}
        return real(method, path, body, **kw)
    client._request = request
    lease = client.lease

    def old_lease():
        job = lease()
        client._key_offered = None
        return job
    client.lease = old_lease
    return client


def _only_this_test():
    """Agents of earlier tests would be the ones left behind; any rotation is finished."""
    with SessionLocal() as db:
        db.query(RemoteAgent).update({RemoteAgent.is_active: False})
        db.commit()
    if len(agent_service.key_sets()) > 1:
        _finish(force=True)


def _case(on):
    _only_this_test()
    client = _enrolled(on)
    _poll(client)
    _poll(client)
    return client


# ── the rotation ──────────────────────────────────────────────────────────────

def test_an_agent_moves_by_itself_and_the_old_key_can_then_go():
    for on in (False, True):
        client = _case(on)
        old = client.identity.dashboard_public
        _rotate()
        assert _runs_a_job(client), "a job signed for the key it still has"
        assert _state(client) == "waiting"
        assert "still trust the old key" in _raises(agent_service.AgentError, _finish)
        _poll(client)
        new = agent_service.key_sets()[1]
        assert client.identity.dashboard_public == new.public != old
        assert bool(client.identity.dashboard_public_pq) is on
        assert _state(client) == "current" and _runs_a_job(client)
        assert _finish() == 0
        assert [k.public for k in agent_service.key_sets()] == [new.public]
        again = _restart(client)
        assert _runs_a_job(again)
        again.wire.paths.clear()
        _poll(again)
        assert "/api/agent/signing-keys" not in again.wire.paths, "asked with nothing to do"


def test_a_lost_answer_leaves_the_agent_on_the_key_it_has():
    client = _case(True)
    _rotate()
    client.lease()
    client.wire.lose = "/api/agent/signing-keys"
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    assert _state(client) == "waiting", "counted as moved on an answer that never arrived"
    assert _runs_a_job(client)
    client.wire.lose = None
    _poll(client)
    assert _state(client) == "current" and _runs_a_job(client)


def test_a_key_it_could_not_save_is_not_used():
    client = _case(True)
    old = client.identity.dashboard_public
    _rotate()
    client.lease()

    def full(_identity):
        raise OSError("disk full")
    client._keep = full
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    del client._keep
    assert client.identity.dashboard_public == old == _restart(client).identity.dashboard_public
    assert _runs_a_job(client)


def test_only_the_holder_of_the_old_key_can_hand_over_a_new_one():
    client = _case(True)
    old = client.identity.dashboard_public
    _rotate()
    client.lease()
    thief, thief_public = agent_signing.generate_keypair()
    next_keys = agent_service.key_sets()[1]

    def swapped(body):
        return {**body, "statement": {**body["statement"], "dashboard_signing_key": thief_public}}

    def resigned(body, ed=thief):
        said = swapped(body)["statement"]
        return {**body, "statement": said, "signature": agent_signing.sign_envelope(ed, said)}

    def by_the_new_key(body):
        raw = agent_signing.serialize(body["statement"])
        return {**body, "signature": agent_signing.sign_envelope(next_keys.ed25519,
                                                                 body["statement"]),
                "signature_pq": agent_signing.sign_bytes_pq(next_keys.pq, raw)}

    def ed25519_was_broken(body):
        """Everything but the old ML-DSA-65 key."""
        return resigned(body, agent_service.key_sets()[0].ed25519)
    for forge in (swapped, resigned, by_the_new_key, ed25519_was_broken):
        client.wire.alter = lambda _p, body, f=forge: f(body)
        client.identity.pq_next_try = 0
        client.sync_signing_keys()
        assert client.identity.dashboard_public == old, forge.__name__
    client.wire.alter = None
    _poll(client)
    assert client.identity.dashboard_public == next_keys.public


def test_the_hint_alone_does_nothing():
    client = _case(False)
    old = client.identity.dashboard_public
    client._key_offered = "f" * 64
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    assert client.identity.dashboard_public == old and _runs_a_job(client)


def test_an_older_agent_keeps_working_until_the_old_key_is_destroyed():
    client = _old_agent(_case(True))
    _rotate()
    _poll(client)
    assert _runs_a_job(client) and _state(client) == "waiting"
    # It can still start and stop using ML-DSA-65, within the key set it has.
    for on in (False, True):
        _setting(on)
        client.identity.pq_next_try = 0
        client.lease()
        client.sync_signing_keys()
        assert bool(client.identity.dashboard_public_pq) is on
        assert _runs_a_job(client)
    assert _finish(force=True) == 1
    assert _state(client) == "lost"
    _queue(client)
    _raises(agent.PolicyRefusal, client.lease)


def test_an_agent_enrolled_during_a_rotation_gets_the_new_key():
    _case(False)
    _rotate()
    client = _enrolled(False)
    assert client.identity.dashboard_public == agent_service.key_sets()[1].public
    assert _state(client) == "current" and _runs_a_job(client)


def test_an_agent_enrolled_before_this_release_is_waiting_then_lost():
    client = _case(False)
    with SessionLocal() as db:
        db.get(RemoteAgent, client.identity.agent_id).dashboard_key_id = None
        db.commit()
    assert _state(client) == "current"
    _rotate()
    assert _state(client) == "waiting"
    _finish(force=True)
    assert _state(client) == "lost"


def test_replacing_it_twice_or_finishing_twice_is_refused():
    client = _case(False)
    _rotate()
    want = agent_service.key_sets()[1]
    assert "already" in _raises(agent_service.AgentError, _rotate)
    _poll(client)
    _poll(client)
    _finish()
    assert "No rotation" in _raises(agent_service.AgentError, _finish)
    assert agent_service.key_sets()[0].public == want.public
    assert config_service.get_fresh(agent_service._SIGNING_KEY_CONFIG) == want.ed25519, (
        "an older release would look here")


def test_a_key_that_cannot_be_read_stops_work_and_is_not_replaced_in_silence():
    client = _case(False)
    with SessionLocal() as db:
        row = db.query(AppConfig).filter(
            AppConfig.key == agent_service._SIGNING_KEY_CONFIG).one()
        row.value = broken = "gAAAAA" + "x" * 94
        db.commit()
    _queue(client)
    assert client.lease() is None
    with SessionLocal() as db:
        _new, code = agent_service.create_agent(db, name=f"n-{uuid.uuid4().hex[:8]}")
        status = agent_service.key_rotation_status(db)
        assert "JWT_SECRET_KEY" in status["unreadable"]
        assert db.query(AppConfig).filter(
            AppConfig.key == agent_service._SIGNING_KEY_CONFIG).one().value == broken
    other = _client()
    try:
        other.enroll(code)
        raise AssertionError("enrolled with no key to trust")
    except (agent.AgentFatal, agent.requests.RequestException):
        pass
    _rotate()
    assert _state(client) == "lost" and len(agent_service.key_sets()) == 1
    other.identity = other.enroll(code)     # the code was not spent
    assert _runs_a_job(other)


# ── the operator's side ───────────────────────────────────────────────────────

def test_the_routes_need_write_say_who_is_left_and_never_show_a_key():
    client = _case(True)
    user = types.SimpleNamespace(username="op", is_admin=True)
    request = types.SimpleNamespace(client=types.SimpleNamespace(host="t"), headers={})
    with SessionLocal() as db:
        started = agent_api.rotate_signing_key(request, user, db)
        assert started["rotating"] and [a["state"] for a in started["behind"]] == ["waiting"]
        refused = _raises(Exception, agent_api.finish_signing_key_rotation,
                          agent_api.FinishRotationRequest(), request, user, db)
        assert "still trust" in refused or "409" in refused
        ended = agent_api.finish_signing_key_rotation(
            agent_api.FinishRotationRequest(force=True), request, user, db)
        assert not ended["rotating"] and [a["state"] for a in ended["behind"]] == ["lost"]
        logged = [a.details for a in db.query(AuditLog).filter(
            AuditLog.action.like("agent.signing_key%"))]
    assert len(logged) == 2
    keys = agent_service.key_sets()[0]
    shown = json.dumps([started, ended, [str(d) for d in logged]])
    assert keys.ed25519 not in shown and keys.pq not in shown
    for name in (agent_service._NEXT_KEY_CONFIG, agent_service._NEXT_KEY_PQ_CONFIG):
        assert name in secret_hygiene.SECRET_KEYS
    assert client.identity.agent_id == ended["behind"][0]["id"]
    for path in ("", "/rotate", "/finish"):
        method = API.get if not path else API.post
        assert method(f"/api/agents/signing-key{path}").status_code in (401, 403, 404)


if __name__ == "__main__":
    import traceback
    failed = 0
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for fn in tests:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as exc:  # noqa: BLE001
            failed += 1
            traceback.print_exc()
            print(f"FAIL {fn.__name__}: {exc}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
