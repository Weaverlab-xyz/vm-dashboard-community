"""SIEM forwarding of audit entries, and the change-approval event.

Properties pinned:
  * nothing is forwarded until a prefix is configured AND an endpoint lists ``audit.event``
    itself (a Slack channel inheriting the global list must never receive the audit stream)
  * a forwarded entry carries ``seq`` and both hashes, so the receiver can recheck the chain
  * the notification layer's own audit entries are never forwarded (no feedback loop)
  * ``job.awaiting_approval``, declared and on by default, is now actually emitted when a
    job that needs approval is created, and only then

Runs under pytest, or standalone:
    python tests/test_audit_forward_and_approval_event.py
"""
import json
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="audit-fwd-test-"), "test.db")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_TMPDB}")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-audit-fwd")

from web_dashboard.database import (NotificationDelivery, SessionLocal,  # noqa: E402
                                    init_db)
from web_dashboard.services import job_service, notification_service, notify_policy  # noqa: E402

_CONF = {"notifications_enabled": "true", "notify_audit_forward_prefixes": "pov_"}


def _patch():
    notify_policy._flag = lambda key, default: str(
        _CONF.get(key, default)).lower() in ("1", "true", "yes", "on")
    notify_policy._str = lambda key, default="": str(_CONF.get(key, default) or default)


_patch()
_state = {}


def _setup():
    if _state:
        return
    init_db()
    db = SessionLocal()
    siem = notification_service.create_endpoint(
        db, name="siem", url="https://siem.example/hook", event_types="audit.event")
    chat = notification_service.create_endpoint(
        db, name="chat", url="https://chat.example/hook")
    _state.update(siem=siem.id, chat=chat.id)
    db.close()


def _rows(db, event_type):
    return db.query(NotificationDelivery).filter(
        NotificationDelivery.event_type == event_type).all()


def test_matching_audit_entry_goes_only_to_the_endpoint_that_named_it():
    _setup()
    db = SessionLocal()
    job_service.log_audit(db, "se@example", "pov_signoff", target_vm="acme",
                          details={"environment_id": "e1"})
    rows = _rows(db, "audit.event")
    assert [r.endpoint_id for r in rows] == [_state["siem"]], rows
    payload = json.loads(rows[0].payload)
    f = payload["fields"]
    assert f["action"] == "pov_signoff" and f["actor"] == "se@example"
    assert f["seq"] and len(f["entry_hash"]) == 64 and len(f["prev_hash"]) == 64
    db.close()


def test_a_non_matching_action_is_not_forwarded():
    _setup()
    db = SessionLocal()
    before = len(_rows(db, "audit.event"))
    job_service.log_audit(db, "x", "vm_start", target_vm="vm1")
    assert len(_rows(db, "audit.event")) == before
    db.close()


def test_nothing_is_forwarded_with_no_prefixes():
    _setup()
    db = SessionLocal()
    before = len(_rows(db, "audit.event"))
    old = _CONF["notify_audit_forward_prefixes"]
    _CONF["notify_audit_forward_prefixes"] = ""
    try:
        job_service.log_audit(db, "x", "pov_signoff", target_vm="t2")
    finally:
        _CONF["notify_audit_forward_prefixes"] = old
    assert len(_rows(db, "audit.event")) == before
    db.close()


def test_the_notification_layers_own_entries_are_never_forwarded():
    assert notify_policy.audit_action_forwarded("notification_storm") is False
    _CONF["notify_audit_forward_prefixes"] = "*"
    try:
        assert notify_policy.audit_action_forwarded("notification_storm") is False
        assert notify_policy.audit_action_forwarded("anything_else") is True
    finally:
        _CONF["notify_audit_forward_prefixes"] = "pov_"


def test_approval_event_fires_for_a_gated_job_and_only_then():
    _setup()
    db = SessionLocal()
    plain = job_service.create_job(db, "vm_start", "alice", vm_path="vm1", workgroup="wg")
    gated = job_service.create_job(db, "vm_stop", "alice", vm_path="vm2", workgroup="wg",
                                   approval_required=True)
    ids = {r.resource_id for r in _rows(db, "job.awaiting_approval")}
    assert f"job:{gated.id}" in ids and f"job:{plain.id}" not in ids, ids
    db.close()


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
