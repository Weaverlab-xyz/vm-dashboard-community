"""Entitle's audit-log webhook (E8): the receiver, the store, the matching and the report.

Pinned properties:
  * the secret is compared in constant time, a blank secret matches NOTHING, and a wrong one
    is a 404 indistinguishable from an unknown route
  * a body that is not JSON, or is too large, is refused; a redelivery is a no-op
  * an event is matched to a POV by EXACT string equality with an Entitle request id, so an
    id merely contained in a longer string is not claimed
  * the evidence report says whether the feed was on, never implying "nothing" when the
    dashboard simply was not listening
  * the module assumes no payload field and never calls out

Runs under pytest, or standalone:  python tests/test_entitle_audit_feed.py
"""
import json
import os
import sys
import tempfile
import uuid

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="entitle-audit-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-entitle-audit")

from web_dashboard.database import (PovAccessor, PovEnvironment, SessionLocal,  # noqa: E402
                                    init_db)
from web_dashboard.services import entitle_audit_feed as feed  # noqa: E402
from web_dashboard.services import pov_evidence  # noqa: E402

_CONF: dict = {}


class _Cfg:
    get = staticmethod(lambda k, d="": _CONF.get(k, d))
    set = staticmethod(lambda k, v: _CONF.__setitem__(k, v))


def _setup():
    from web_dashboard.services import config_service
    _CONF.clear()
    config_service.get = _Cfg.get
    config_service.set = _Cfg.set
    init_db()
    db = SessionLocal()
    from web_dashboard.database import EntitleAuditEvent
    db.query(EntitleAuditEvent).delete()
    db.commit()
    return db


def test_blank_secret_matches_nothing_and_a_wrong_one_is_refused():
    _setup()
    assert not feed.configured() and not feed.secret_matches("") and not feed.secret_matches("x")
    path = feed.rotate()
    secret = path.rsplit("/", 1)[1]
    assert len(secret) >= 40 and feed.secret_matches(secret)
    assert not feed.secret_matches(secret + "x") and not feed.secret_matches("")
    old = secret
    feed.rotate()
    assert not feed.secret_matches(old), "rotating must kill the old URL at once"
    feed.disable()
    assert not feed.secret_matches(old) and feed.path() == ""


def test_ingest_refuses_bad_bodies_and_ignores_redelivery():
    db = _setup()
    for raw, status in ((b"not json", 400), (b'"a string"', 400), (b"{" * 3, 400),
                        (b"x" * (feed.MAX_BODY + 1), 413)):
        try:
            feed.ingest(db, raw)
        except feed.FeedError as exc:
            assert exc.status == status, (raw[:10], exc.status)
            continue
        raise AssertionError(raw[:10])
    body = json.dumps({"id": "e1", "action": "grant", "request": "req-1"}).encode()
    assert feed.ingest(db, body) == {"stored": True, "duplicate": False}
    assert feed.ingest(db, body) == {"stored": False, "duplicate": True}
    assert feed.status(db)["events"] == 1


def test_matching_is_by_exact_string_not_substring():
    db = _setup()
    feed.ingest(db, json.dumps({"a": {"request": "req-42"}}).encode())
    feed.ingest(db, json.dumps([{"note": "see req-42-extra for details"}]).encode())
    feed.ingest(db, json.dumps({"request": "req-7"}).encode())
    got = feed.events_for_requests(db, ["req-42"])
    assert len(got) == 1 and got[0]["event"] == {"a": {"request": "req-42"}}
    assert feed.events_for_requests(db, []) == []
    assert feed.events_for_requests(db, [""]) == []


def test_the_evidence_report_says_whether_the_feed_was_on():
    db = _setup()
    env_id = str(uuid.uuid4())
    db.add(PovEnvironment(id=env_id, platform="skytap", name="acme", status="destroyed",
                          created_by="se@example", ps_tenant_id="t"))
    db.add(PovAccessor(environment_id=env_id, username="povguest_ent", source="entitle",
                       entitle_request_id="req-42", created_by="entitle"))
    db.commit()
    env = db.get(PovEnvironment, env_id)

    off = pov_evidence.build(db, env)["entitle"]
    assert off["request_ids"] == ["req-42"] and off["events"] == []
    assert off["feed_on"] is False
    md = pov_evidence.to_markdown(pov_evidence.build(db, env))
    assert "was not receiving Entitle's audit feed" in md and "not the same as nothing" in md

    feed.rotate()
    feed.ingest(db, json.dumps({"request": "req-42", "action": "granted"}).encode())
    on = pov_evidence.build(db, env)
    assert on["entitle"]["feed_on"] is True and len(on["entitle"]["events"]) == 1
    assert "granted" in pov_evidence.to_markdown(on)
    assert "entitle" in pov_evidence.to_csv(on).splitlines()[-1]


def test_a_pov_with_no_entitle_logins_says_so():
    db = _setup()
    env_id = str(uuid.uuid4())
    db.add(PovEnvironment(id=env_id, platform="skytap", name="manual-only", status="destroyed",
                          created_by="se@example", ps_tenant_id="t"))
    db.add(PovAccessor(environment_id=env_id, username="povguest_m", source="manual",
                       created_by="se@example"))
    db.commit()
    md = pov_evidence.to_markdown(pov_evidence.build(db, db.get(PovEnvironment, env_id)))
    assert "No login in this evaluation was issued through Entitle." in md


def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_dashboard.api import entitle_audit_webhook as hook
    app = FastAPI()
    app.include_router(hook.router)
    return TestClient(app)


def test_the_receiver_route_answers_404_for_a_wrong_secret_and_stores_for_the_right_one():
    db = _setup()
    c = _client()
    # Feed off: nothing matches, including an empty-looking segment.
    assert c.post("/api/webhooks/entitle-audit/anything", json={"a": 1}).status_code == 404
    secret = feed.rotate().rsplit("/", 1)[1]
    r = c.post("/api/webhooks/entitle-audit/" + secret + "x", json={"a": 1})
    assert r.status_code == 404 and r.json() == {"detail": "Not Found"}
    ok = c.post("/api/webhooks/entitle-audit/" + secret, json={"request": "req-1"})
    assert ok.status_code == 200 and ok.json()["stored"] is True
    again = c.post("/api/webhooks/entitle-audit/" + secret, json={"request": "req-1"})
    assert again.json()["duplicate"] is True
    assert c.post("/api/webhooks/entitle-audit/" + secret, content=b"nope").status_code == 400
    big = c.post("/api/webhooks/entitle-audit/" + secret, content=b"{" + b"x" * 70000)
    assert big.status_code == 413
    assert feed.status(db)["events"] == 1


def test_the_admin_routes_require_an_administrator():
    from web_dashboard.api import entitle_audit_webhook as hook
    c = _client()
    for method, path in (("get", "/api/entitle/audit-feed"),
                         ("post", "/api/entitle/audit-feed/secret"),
                         ("delete", "/api/entitle/audit-feed")):
        assert getattr(c, method)(path).status_code in (401, 403), path
    assert hook.router is not None


def test_the_module_assumes_no_field_and_never_calls_out():
    src = open(feed.__file__, encoding="utf-8").read()
    for banned in ("httpx", "requests.", "urllib.request", "subprocess", 'body["', "body.get("):
        assert banned not in src, banned


if __name__ == "__main__":
    for f in [v for k, v in sorted(globals().items()) if k.startswith("test_")]:
        f()
        print("ok", f.__name__)
