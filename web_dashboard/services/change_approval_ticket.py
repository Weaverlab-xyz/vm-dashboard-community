"""Approving a change from the customer's ticket, instead of in the dashboard.

``job.awaiting_approval`` posts a change to a ticket queue (see docs/admin/notifications.md).
This is the way back: the ticket system calls ``POST /api/change-windows/approvals/{id}/ticket``
when its own approval workflow completes, and the change is released.

The design question is what may release a change without a dashboard login, and the answer
is deliberately narrow:

  * **The credential is the notification endpoint's signing secret** — the one the dashboard
    already uses to sign what it sends that endpoint. No new setting, no new scope, nothing
    to configure twice. The endpoint must be ``custom`` format (the only one that signs),
    carry a secret, and list ``job.awaiting_approval`` by name.
  * **Only a change that was sent to that endpoint.** A signature proves the caller holds
    the secret, not that it ought to approve THIS change. A delivery row for this job and
    this endpoint, actually sent, is the proof the ticket system was asked.
  * **The requester cannot approve their own change**, here exactly as in the dashboard,
    unless an administrator has allowed self-approval. The approver's name comes from the
    ticket system and is as trustworthy as its signature, so it is compared both to the
    requester's username and to their email address.
  * **Signed with a timestamp** (``X-Dashboard-Timestamp``, ``X-Dashboard-Signature``, the
    same scheme the dashboard signs with) and refused outside a five-minute window. A replay
    inside it re-approves an already-approved change, which is idempotent.
  * **A rejection never changes the change.** It is audited and nothing more: the job keeps
    waiting, because "the ticket was rejected" is not "release nothing for ever" and a
    rejected-then-reopened ticket must still be able to approve it.

The approver of record is written as ``<approver> via <ticket>`` and the ticket number is
also kept on the job, so the dashboard's record points back at the ticket that authorised it.
"""
from __future__ import annotations

import hmac
import json
import time
from typing import Optional

from sqlalchemy.orm import Session

from ..database import NotificationDelivery, NotificationEndpoint, User
from ..utils.clock import utcnow
from . import (change_window_service, job_service, notification_service, notify_policy,
               notify_transports)

EVENT = "job.awaiting_approval"
MAX_SKEW_SECONDS = 300
_TICKET_MAX = 64
_APPROVER_MAX = 100


# Every message a caller can see, by reason. The route answers from this table and never
# from an exception's text, so nothing about the server's own state can reach a response.
REASONS = {
    "signature": (401, "signature not accepted"),
    "not_json": (400, "body must be JSON"),
    "not_object": (400, "body must be a JSON object"),
    "ticket": (400, "ticket is required (at most 64 characters)"),
    "approver": (400, "approver is required: the change must name who approved it"),
    "not_found": (404, "no such change for this endpoint"),
    "no_approval_needed": (400, "this change does not require approval"),
    "not_approvable": (409, "this change can no longer be approved"),
    "self_approval": (403, "the requester cannot approve their own change"),
}


class CallbackError(Exception):
    """A refusal, identified by a key into :data:`REASONS`."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason

    @property
    def status(self) -> int:
        return REASONS[self.reason][0]

    @property
    def message(self) -> str:
        return REASONS[self.reason][1]


def _candidate_endpoints(db: Session) -> list:
    out = []
    for ep in notification_service.list_endpoints(db, enabled_only=True):
        if ep.fmt != "custom":
            continue
        if EVENT not in notify_policy.parse_event_types(ep.event_types or ""):
            continue
        if notification_service.endpoint_secret(ep):
            out.append(ep)
    return out


def authenticate(db: Session, raw: bytes, timestamp: str, signature: str,
                 *, now: Optional[float] = None) -> NotificationEndpoint:
    """The endpoint whose secret signed this request, or a refusal.

    One generic 401 for every cause: which part failed is not the caller's to learn.
    """
    refuse = CallbackError("signature")
    try:
        sent_at = int(timestamp)
    except (TypeError, ValueError):
        raise refuse from None
    if abs((now if now is not None else time.time()) - sent_at) > MAX_SKEW_SECONDS:
        raise refuse
    given = (signature or "").strip()
    for ep in _candidate_endpoints(db):
        expected = notify_transports.sign(notification_service.endpoint_secret(ep),
                                          timestamp, raw)
        if hmac.compare_digest(expected, given):
            return ep
    raise refuse


def _requester_names(db: Session, job) -> set:
    names = {(job.created_by or "").strip().lower()}
    user = (db.query(User).filter(User.username == job.created_by).first()
            if job.created_by else None)
    if user is not None and user.email:
        names.add(user.email.strip().lower())
    names.discard("")
    return names


def _parse(raw: bytes) -> dict:
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise CallbackError("not_json") from None
    if not isinstance(body, dict):
        raise CallbackError("not_object")
    ticket = str(body.get("ticket") or "").strip()
    approver = str(body.get("approver") or "").strip()
    status = str(body.get("status") or "approved").strip().lower()
    if not ticket or len(ticket) > _TICKET_MAX:
        raise CallbackError("ticket")
    if not approver:
        raise CallbackError("approver")
    return {"ticket": ticket, "approver": approver[:_APPROVER_MAX], "status": status}


def apply(db: Session, job_id: str, raw: bytes, timestamp: str, signature: str) -> dict:
    """Verify the call and, if it is an approval, release the change."""
    ep = authenticate(db, raw, timestamp, signature)
    body = _parse(raw)

    job = job_service.get_job(db, job_id)
    sent = (db.query(NotificationDelivery.id)
              .filter(NotificationDelivery.endpoint_id == ep.id,
                      NotificationDelivery.event_type == EVENT,
                      NotificationDelivery.resource_id == f"job:{job_id}",
                      NotificationDelivery.status == "sent").first())
    # The same answer whether the job does not exist or was never sent to this endpoint:
    # a signed caller learns nothing about changes that are not its own.
    if job is None or sent is None:
        raise CallbackError("not_found")

    if body["status"] != "approved":
        job_service.log_audit(db, f"ticket:{ep.name}", "change_ticket_not_approved",
                              details={"job_id": job.id, "ticket": body["ticket"],
                                       "approver": body["approver"],
                                       "status": body["status"][:40]})
        return {"job_id": job.id, "recorded": True, "approved": False}

    if not job.approval_required:
        raise CallbackError("no_approval_needed")
    if job.approved_at:
        return {"job_id": job.id, "approved": True, "already": True,
                "approved_by": job.approved_by}
    if job.status not in ("queued", "pending"):
        raise CallbackError("not_approvable")
    if (body["approver"].lower() in _requester_names(db, job)
            and not change_window_service.allow_self_approval()):
        job_service.log_audit(db, f"ticket:{ep.name}", "change_ticket_self_approval_refused",
                              details={"job_id": job.id, "ticket": body["ticket"],
                                       "approver": body["approver"]})
        raise CallbackError("self_approval")

    job.approved_at = utcnow()
    job.approved_by = f"{body['approver']} via {body['ticket']}"[:100]
    meta = job.metadata_dict
    meta["approval_ticket"] = body["ticket"]
    job.metadata_dict = meta
    db.commit()
    job_service.log_audit(db, f"ticket:{ep.name}", "change_approved",
                          details={"job_id": job.id, "job_type": job.job_type,
                                   "requested_by": job.created_by, "via": "ticket",
                                   "ticket": body["ticket"], "approver": body["approver"],
                                   "endpoint": ep.name})
    return {"job_id": job.id, "approved": True, "already": False,
            "approved_by": job.approved_by}
