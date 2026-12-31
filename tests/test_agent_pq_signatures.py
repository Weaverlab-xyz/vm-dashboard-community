"""ML-DSA-65 beside Ed25519 on agent traffic (docs/design/post-quantum.md, phase 4).

The real agent client (runners/agent) against the real API and ORM, joined by a shim in
place of the network that can lose or alter an answer. What must hold: once an agent has
bound a key, neither side accepts one signature; and no lost answer, restart, or change of
the setting leaves the two disagreeing, because that is an agent that has to be re-enrolled.

    python tests/test_agent_pq_signatures.py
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
_TMP = tempfile.mkdtemp(prefix="agent-pq-test-")
os.environ["DATABASE_URL"] = f"sqlite:///{os.path.join(_TMP, 'test.db')}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-agent-pq-tests")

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


def _bound():
    client = _enrolled()
    _poll(client)
    _poll(client)
    assert client.identity.dashboard_public_pq and _row(client).public_key_pq
    return client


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


# ── the two copies agree ──────────────────────────────────────────────────────

def test_the_agent_and_dashboard_copies_agree():
    for name in ("HEADER_SIGNATURE_PQ", "PQ_CONTEXT", "KEYS_KIND"):
        assert getattr(agent, name) == getattr(agent_signing, name), name
    seed, public = agent._new_keypair_pq()
    signer = agent.Identity("a", "", "", AUDIENCE, private_pq=seed)
    assert agent_signing.public_key_pq_b64(seed) == public
    assert agent_signing.verify_bytes_pq(public, signer.sign_pq(b"x"), b"x")
    assert not agent_signing.verify_bytes_pq(public, signer.sign_pq(b"x"), b"y")
    other = agent_signing.generate_keypair_pq()[1]
    assert not agent_signing.verify_bytes_pq(other, signer.sign_pq(b"x"), b"x")
    for bad in ("", "not base64", "AAAA", None):
        assert not agent_signing.verify_bytes_pq(public, bad, b"x")
        assert not agent_signing.verify_bytes_pq(bad, signer.sign_pq(b"x"), b"x")


# ── switching on ──────────────────────────────────────────────────────────────

def test_an_enrolled_agent_binds_at_its_next_poll_and_both_sides_then_require_both():
    client = _enrolled()
    assert _row(client).public_key_pq is None
    _poll(client)                       # learns that the dashboard wants it
    _queue(client)
    assert _poll(client)["job_type"] == "agent_discover"
    assert _row(client).public_key_pq == agent._public_pq(client.identity.private_pq)

    # The dashboard: Ed25519 alone, from the right key, is no longer this agent.
    client.wire.drop = agent.HEADER_SIGNATURE_PQ
    assert "rejected" in _raises(agent.AgentFatal, client.lease)
    client.wire.drop = None

    # The agent: an envelope whose second signature is missing or wrong is refused.
    for value in ("", agent_signing.sign_bytes_pq(agent_signing.generate_keypair_pq()[0],
                                                  b"anything")):
        _queue(client)
        client.wire.alter = lambda _p, body, v=value: {**body, "signature_pq": v}
        text = _raises(agent.PolicyRefusal, client.lease)
        assert ("enrolment code" in text) == (value == ""), text
        client.wire.alter = None


def test_a_restart_keeps_the_keys_and_the_private_one_never_leaves():
    client = _bound()
    path = os.path.join(_TMP, "state", "identity.json")
    assert os.stat(path).st_mode & 0o777 == 0o600
    with open(path, encoding="utf-8") as fh:
        assert json.load(fh)["private_key_pq"] == client.identity.private_pq
    again = _restart(client)
    again.wire.paths.clear()
    assert _poll(again) is None and _poll(again) is None
    assert "/api/agent/signing-keys" not in again.wire.paths, "asked again with nothing to do"
    with SessionLocal() as db:
        assert db.query(AuditLog).filter(AuditLog.action == "agent.pq_key_bound",
                                         AuditLog.details.contains(
                                             agent.AGENT_VERSION)).count() >= 1


def test_an_identity_file_from_before_this_release_still_loads():
    client = _enrolled(on=False)
    path = os.path.join(_TMP, "state", "identity.json")
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    data = {k: v for k, v in data.items() if not k.endswith("_pq")}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    client = _restart(client)
    assert client.identity.private_pq == "" and _poll(client) is None


def test_a_lost_answer_at_any_point_heals_itself():
    keys = "/api/agent/signing-keys"
    for then_restart in (False, True):
        client = _enrolled()
        _poll(client)
        client.wire.lose = keys
        client.identity.pq_next_try = 0
        client.sync_signing_keys()                  # bound over there, unknown here
        assert _row(client).public_key_pq and not client.identity.dashboard_public_pq
        client.wire.lose = None
        client = _restart(client) if then_restart else client
        _queue(client)
        assert _poll(client), "a job was refused after a lost answer"
        _poll(client)
        assert client.identity.dashboard_public_pq

        _setting(False)
        _poll(client)
        client.wire.lose = keys
        client.identity.pq_next_try = 0
        client.sync_signing_keys()                  # released over there, still required here
        assert not _row(client).public_key_pq and client.identity.dashboard_public_pq
        client.wire.lose = None
        client = _restart(client) if then_restart else client
        _queue(client)
        assert client.lease(), "the dashboard stopped signing for an agent that needs it"
        _poll(client)
        assert not client.identity.dashboard_public_pq and not client.identity.private_pq


def test_switched_off_before_the_answer_arrived_leaves_no_key_behind():
    client = _enrolled()
    _poll(client)
    client.wire.lose = "/api/agent/signing-keys"
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    client.wire.lose = None
    _setting(False)
    _poll(client)
    _poll(client)
    assert not _row(client).public_key_pq and not client.identity.private_pq


def test_switching_off_returns_an_agent_to_ed25519():
    client = _bound()
    _setting(False)
    _poll(client)
    _poll(client)
    assert _row(client).public_key_pq is None and not client.identity.dashboard_public_pq
    client.wire.drop = agent.HEADER_SIGNATURE_PQ
    _queue(client)
    # What a dashboard from before this release answers: no second signature, no hint.
    client.wire.alter = lambda _p, body: {k: v for k, v in body.items()
                                          if k not in ("signature_pq", "pq_signatures")}
    assert client.lease()["job_type"] == "agent_discover"
    client.wire.alter = None


def test_an_older_dashboard_is_never_asked():
    client = _enrolled()
    client.wire.alter = lambda _p, body: {k: v for k, v in body.items()
                                          if k != "pq_signatures"}
    _poll(client)
    _poll(client)
    assert "/api/agent/signing-keys" not in client.wire.paths


def test_an_older_agent_is_unaffected_by_the_setting():
    client = _enrolled()
    client.sync_signing_keys = lambda: None         # 2.19 has no such call
    _queue(client)
    client.wire.alter = lambda _p, body: {k: v for k, v in body.items() if k != "signature_pq"}
    assert client.lease() and _row(client).public_key_pq is None


# ── an attacker who has broken Ed25519 ────────────────────────────────────────

def _forged_answers(client, *, dashboard_key, seed):
    """What someone holding the dashboard's Ed25519 key can put in place of its answer."""
    ed25519 = agent_service.envelope_signing_key()

    def alter(path, body):
        if "statement" not in body:
            return body
        said = {**body["statement"], "dashboard_key": dashboard_key}
        said["agent_key"] = said["agent_key"] if dashboard_key else ""
        return {"statement": said, "signature": agent_signing.sign_envelope(ed25519, said),
                "signature_pq": agent_signing.sign_bytes_pq(
                    seed, agent_signing.serialize(said)) if seed else ""}
    return alter


def test_a_forged_ed25519_signature_cannot_remove_or_replace_the_key():
    client = _bound()
    held = client.identity.dashboard_public_pq
    seed, public = agent_signing.generate_keypair_pq()
    for want, forged in ((False, ("", "")), (False, ("", seed)), (False, (public, seed))):
        client._pq_offered = want                   # the unsigned hint, forged as well
        client.wire.alter = _forged_answers(client, dashboard_key=forged[0], seed=forged[1])
        client.identity.pq_next_try = 0
        client.sync_signing_keys()
        assert client.identity.dashboard_public_pq == held, forged[0][:8]
    client.wire.alter = None


def test_an_old_answer_cannot_be_replayed():
    """The dashboard once told this agent, properly signed, to stop. Later it is told to
    start again; the old answer must not undo that."""
    client = _bound()
    _setting(False)
    client.lease()
    seen = {}
    client.wire.alter = lambda p, body: seen.update(body) or body if "statement" in body else body
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    assert seen["statement"]["dashboard_key"] == "" and seen["signature_pq"]
    client.wire.alter = None
    _setting(True)
    _poll(client)
    _poll(client)
    held = client.identity.dashboard_public_pq
    client.wire.alter = lambda p, body: dict(seen) if "statement" in body else body
    client._pq_offered = False
    client.identity.pq_next_try = 0
    client.sync_signing_keys()
    assert held and client.identity.dashboard_public_pq == held


def test_a_key_nobody_proved_they_hold_is_not_bound():
    client = _enrolled()
    _poll(client)
    client.identity.private_pq = agent._new_keypair_pq()[0]
    other = agent._new_keypair_pq()[1]
    for body in ({"public_key_pq": other, "challenge": "c" * 32},
                 {"public_key_pq": agent._public_pq(client.identity.private_pq),
                  "challenge": "short"},
                 {"public_key_pq": "", "challenge": "c" * 32}):
        assert client._request("POST", "/api/agent/signing-keys", body).status_code == 400
    assert _row(client).public_key_pq is None


# ── the keys' life ────────────────────────────────────────────────────────────

def test_every_way_of_replacing_or_ending_an_identity_clears_the_key():
    from web_dashboard.services import agent_host_service
    for end in (agent_service.reissue_enroll_code, agent_service.revoke_agent,
                agent_host_service.park_identity):
        client = _bound()
        with SessionLocal() as db:
            end(db, db.get(RemoteAgent, client.identity.agent_id))
        assert _row(client).public_key_pq is None, end.__name__
    # And enrolling again with the new code starts clean, then binds a new one.
    client = _bound()
    with SessionLocal() as db:
        code = agent_service.reissue_enroll_code(
            db, db.get(RemoteAgent, client.identity.agent_id))
    before = client.identity.private_pq
    client.identity = client.enroll(code)
    _poll(client)
    _poll(client)
    assert client.identity.private_pq not in ("", before) and _row(client).public_key_pq


def test_a_spire_identity_binds_without_touching_the_disk():
    client = _enrolled()
    path = os.path.join(_TMP, "state", "identity.json")
    os.unlink(path)
    agent.SPIFFE_JWT_FILE = "/run/svid.jwt"
    try:
        _poll(client)
        _poll(client)
        assert client.identity.dashboard_public_pq and not os.path.exists(path)
    finally:
        agent.SPIFFE_JWT_FILE = ""


def test_two_workers_minting_at_once_agree_and_a_lost_key_is_not_replaced():
    """An agent that pinned the key a second mint overwrote would refuse every job."""
    name = agent_service._SIGNING_KEY_PQ_CONFIG
    with SessionLocal() as db:
        db.query(AppConfig).filter(AppConfig.key == name).delete()
        db.commit()
    config_service.invalidate()
    first, real = agent_signing.generate_keypair_pq(), agent_signing.generate_keypair_pq

    def slower():
        config_service.set_if_absent(name, first[0])       # the other worker gets there first
        return real()
    agent_signing.generate_keypair_pq = slower
    try:
        assert agent_service.envelope_signing_key_pq(mint=True) == first[0]
    finally:
        agent_signing.generate_keypair_pq = real
    with SessionLocal() as db:
        row = db.query(AppConfig).filter(AppConfig.key == name).one()
        good, row.value = row.value, "gAAAAA" + "A" * 134      # encrypted under a lost key
        db.commit()
        config_service.invalidate()
        assert "cannot be read" in _raises(
            agent_service.AgentError,
            lambda: agent_service.envelope_signing_key_pq(mint=True))
        row.value = good
        db.commit()
    config_service.invalidate()


def test_the_dashboards_private_keys_are_never_shown_or_moved():
    from web_dashboard.scripts.config_migrate import classify
    for name in (agent_service._SIGNING_KEY_CONFIG, agent_service._SIGNING_KEY_PQ_CONFIG):
        assert name in secret_hygiene.SECRET_KEYS and name in classify._INSTANCE_LOCAL
    agent_service.envelope_signing_key()
    shown = config_service.get_all_public()
    assert shown[agent_service._SIGNING_KEY_CONFIG] == config_service.MASK


def test_the_second_signature_fits_the_header_limits_in_front_of_the_dashboard():
    """nginx allows 8 KiB for one header line by default, and it is the smallest here."""
    client = _bound()
    line = agent.HEADER_SIGNATURE_PQ + ": " + client.identity.sign_pq(b"x")
    assert len(line) < 8192 * 0.6, len(line)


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
