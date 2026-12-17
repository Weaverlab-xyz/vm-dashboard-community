"""Approving a change from the customer's ticket system.

Properties pinned:
  * a correctly signed call from an endpoint that WAS SENT the change releases it, and the
    approver of record names the ticket
  * a bad signature, a stale timestamp, an unsigned-format endpoint, an endpoint that does
    not list the event, and a change never sent to the endpoint are all refused (the last
    as a 404, so a signed caller learns nothing about changes that are not its own)
  * the requester cannot approve their own change, by username or by email
  * a rejection changes nothing; a repeat approval is idempotent and keeps the first approver
  * the route has no user-token dependency (the signature is the credential)

Runs under pytest, or standalone:
    python tests/test_change_approval_ticket.py
"""
import json
import os
import sys
import tempfile
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="approve-ticket-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-approve-ticket")

from web_dashboard.database import NotificationDelivery, SessionLocal, User, init_db  # noqa: E402
from web_dashboard.services import (change_approval_ticket, change_window_service,  # noqa: E402
                                    job_service, notification_service,
                                    notify_transports)

CA = change_approval_ticket
SECRET = "s3cret-for-the-ticket-system"
_st = {}


def _setup():
    if _st:
        return
    init_db()
    db = SessionLocal()
    db.add(User(username="alice", email="alice@corp.example", auth_provider="local"))
    db.commit()
    ep = notification_service.create_endpoint(
        db, name="servicenow", url="https://snow.example/hook", secret=SECRET,
        event_types="job.awaiting_approval")
    nolist = notification_service.create_endpoint(
        db, name="no-list", url="https://x.example/h", secret="other-secret-value")
    slack = notification_service.create_endpoint(
        db, name="slack", url="https://hooks.slack.example/x", fmt="slack",
        secret="slack-secret", event_types="job.awaiting_approval")
    _st.update(ep=ep.id, nolist=nolist.id, slack=slack.id)
    db.close()


def _job(db, *, sent_to=None, requester="alice", required=True):
    job = job_service.create_job(db, "vm_stop", requester, vm_path="vm1",
                                 workgroup="wg", approval_required=required)
    for ep_id in (sent_to if sent_to is not None else [_st["ep"]]):
        db.add(NotificationDelivery(
            event_type=CA.EVENT, severity="warning", resource_id=f"job:{job.id}",
            endpoint_id=ep_id, channel="custom", subject="s", body="b", payload="{}",
            status="sent", dedupe_key=f"t-{job.id}-{ep_id}"))
    db.commit()
    return job


def _call(db, job, body, *, secret=SECRET, ts=None, sig=None):
    raw = json.dumps(body).encode()
    ts = str(int(time.time())) if ts is None else ts
    sig = notify_transports.sign(secret, ts, raw) if sig is None else sig
    return CA.apply(db, job.id, raw, ts, sig)


def _refused(fn, status):
    try:
        fn()
    except CA.CallbackError as exc:
        assert exc.status == status, (exc.status, exc.reason)
        return
    raise AssertionError(f"expected a {status} refusal")


def test_a_signed_call_from_the_sent_endpoint_releases_the_change():
    _setup()
    db = SessionLocal()
    job = _job(db)
    out = _call(db, job, {"ticket": "CHG001", "approver": "bob"})
    assert out["approved"] and out["approved_by"] == "bob via CHG001"
    db.refresh(job)
    assert job.approved_at and job.metadata_dict["approval_ticket"] == "CHG001"
    db.close()


def test_bad_signature_and_stale_timestamp_are_refused():
    _setup()
    db = SessionLocal()
    job = _job(db)
    body = {"ticket": "C", "approver": "bob"}
    _refused(lambda: _call(db, job, body, secret="wrong"), 401)
    _refused(lambda: _call(db, job, body, ts=str(int(time.time()) - 3600)), 401)
    _refused(lambda: _call(db, job, body, ts="not-a-number"), 401)
    db.refresh(job)
    assert not job.approved_at
    db.close()


def test_only_a_custom_endpoint_that_lists_the_event_can_sign():
    _setup()
    db = SessionLocal()
    job = _job(db, sent_to=[_st["nolist"], _st["slack"]])
    body = {"ticket": "C", "approver": "bob"}
    _refused(lambda: _call(db, job, body, secret="other-secret-value"), 401)
    _refused(lambda: _call(db, job, body, secret="slack-secret"), 401)
    db.close()


def test_a_change_never_sent_to_the_endpoint_is_a_404():
    _setup()
    db = SessionLocal()
    job = _job(db, sent_to=[])
    _refused(lambda: _call(db, job, {"ticket": "C", "approver": "bob"}), 404)
    db.close()


def test_the_requester_cannot_approve_by_username_or_email():
    _setup()
    db = SessionLocal()
    job = _job(db)
    _refused(lambda: _call(db, job, {"ticket": "C", "approver": "Alice"}), 403)
    _refused(lambda: _call(db, job, {"ticket": "C", "approver": "alice@corp.example"}), 403)
    db.refresh(job)
    assert not job.approved_at
    db.close()


def test_self_approval_allowed_when_an_admin_allows_it():
    _setup()
    db = SessionLocal()
    job = _job(db)
    old = change_window_service.allow_self_approval
    change_window_service.allow_self_approval = lambda: True
    try:
        assert _call(db, job, {"ticket": "C", "approver": "alice"})["approved"]
    finally:
        change_window_service.allow_self_approval = old
    db.close()


def test_rejection_changes_nothing_and_repeat_approval_is_idempotent():
    _setup()
    db = SessionLocal()
    job = _job(db)
    out = _call(db, job, {"ticket": "C", "approver": "bob", "status": "rejected"})
    assert out["approved"] is False
    db.refresh(job)
    assert not job.approved_at
    _call(db, job, {"ticket": "C1", "approver": "bob"})
    again = _call(db, job, {"ticket": "C2", "approver": "carol"})
    assert again["already"] is True and again["approved_by"] == "bob via C1"
    db.close()


def test_a_change_that_needs_no_approval_is_refused():
    _setup()
    db = SessionLocal()
    job = _job(db, required=False)
    _refused(lambda: _call(db, job, {"ticket": "C", "approver": "bob"}), 400)
    db.close()


def test_missing_fields_are_a_400():
    _setup()
    db = SessionLocal()
    job = _job(db)
    _refused(lambda: _call(db, job, {"approver": "bob"}), 400)
    _refused(lambda: _call(db, job, {"ticket": "C"}), 400)
    db.close()


class _Req:
    """The slice of a Starlette request the route reads."""
    def __init__(self, raw, ts, sig, ip="203.0.113.9"):
        self._raw = raw
        self.headers = {"x-dashboard-timestamp": ts, "x-dashboard-signature": sig}
        self.client = type("C", (), {"host": ip})()

    async def body(self):
        return self._raw


def _route(db, job, body, *, sig=None, ip="203.0.113.9"):
    import asyncio
    from web_dashboard.api import change_windows
    raw = json.dumps(body).encode()
    ts = str(int(time.time()))
    sig = notify_transports.sign(SECRET, ts, raw) if sig is None else sig
    return asyncio.run(change_windows.approve_change_from_ticket(
        job.id, _Req(raw, ts, sig, ip), db))


def test_repeated_failures_throttle_the_route_and_a_valid_call_is_not_counted():
    _setup()
    db = SessionLocal()
    good = {"ticket": "CHG1", "approver": "bob", "status": "approved"}
    job = _job(db)
    for _ in range(9):          # under the default cap of 10 failures
        assert _route(db, job, good, sig="sha256=bad").status_code == 401
    # a valid call still works and does not spend budget
    assert isinstance(_route(db, job, good), dict)
    assert _route(db, job, good, sig="sha256=bad").status_code == 401   # the 10th failure
    r = _route(db, job, good)                                           # now over the cap
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) >= 1
    assert b"signature" not in r.body.lower()
    # another change from another address is untouched
    other = _job(db)
    assert isinstance(_route(db, other, good, ip="198.51.100.7"), dict)
    db.close()


def test_the_route_has_no_user_token_dependency():
    with open(os.path.join(_ROOT, "web_dashboard", "api", "change_windows.py"),
              encoding="utf-8") as fh:
        src = fh.read()
    start = src.index('@router.post("/approvals/{job_id}/ticket")')
    block = src[start:src.index("def _by_name", start)]
    assert "get_current_user" not in block and "_APPROVE" not in block
    assert "change_approval_ticket.apply" in block


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e!r}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
