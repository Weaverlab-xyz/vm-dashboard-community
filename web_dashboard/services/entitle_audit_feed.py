"""Entitle's audit-log webhook, received and kept (plan item E8).

Entitle can post its audit log (tenant changes, access granted and revoked) to a URL. This is
the receiving end, and the reason is the POV closeout: an Entitle-issued login records only the
Entitle request id (``PovAccessor.entitle_request_id``), so the evidence report could say that
access existed but never what Entitle itself recorded. With the feed on, the report can quote
Entitle's own events for those request ids.

**The credential is a secret in the URL path.** Entitle's webhook form takes a name and a URL
and the pages it was built from mention no signature, so there is no signed body to verify.
The path carries 256 bits from ``secrets.token_urlsafe``, is compared in constant time, and a
wrong one answers 404 exactly as an unknown route does, so a prober learns nothing. Treat the
URL like a password: anyone who has it can post events.

**What it does not do:** it assumes nothing about the payload. The body must be JSON and at
most :data:`MAX_BODY` bytes, and is stored as received. Matching to a POV is by exact string
equality between an Entitle request id and any string value anywhere in an event, so a request
id that merely appears inside a longer string is not claimed.

**Entitle disables a webhook after repeated delivery failures**, so a dashboard outage ends the
feed without anyone being told. :func:`status` reports when it last delivered, so a silent
feed is visible here.
"""
import hashlib
import hmac
import json
import logging
import secrets
from datetime import timedelta
from typing import Iterable, Optional

from sqlalchemy.orm import Session

from ..database import EntitleAuditEvent
from ..utils.clock import utcnow

logger = logging.getLogger(__name__)

MAX_BODY = 64 * 1024
RETENTION_DAYS = 90
SECRET_KEY = "entitle_audit_webhook_secret"
PATH_PREFIX = "/api/webhooks/entitle-audit/"


class FeedError(Exception):
    """A rejected delivery. ``status`` is the HTTP code; the message is fixed text."""

    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(message)


def _secret() -> str:
    from . import config_service
    return str(config_service.get(SECRET_KEY) or "")


def configured() -> bool:
    return bool(_secret())


def rotate() -> str:
    """Mint a new secret (the old URL stops working at once) and return the new path."""
    from . import config_service
    value = secrets.token_urlsafe(32)
    config_service.set(SECRET_KEY, value)
    return PATH_PREFIX + value


def disable() -> None:
    from . import config_service
    config_service.set(SECRET_KEY, "")


def path() -> str:
    value = _secret()
    return PATH_PREFIX + value if value else ""


def secret_matches(candidate: str) -> bool:
    """Constant-time, and False when the feed is off (a blank secret matches nothing)."""
    value = _secret()
    return bool(value) and hmac.compare_digest(value.encode(), (candidate or "").encode())


def ingest(db: Session, raw: bytes, ip: str = "") -> dict:
    """Store one delivery. Raises :class:`FeedError` for a body that is not acceptable."""
    if len(raw) > MAX_BODY:
        raise FeedError(413, "Body too large.")
    try:
        body = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise FeedError(400, "Body is not JSON.") from None
    if not isinstance(body, (dict, list)):
        raise FeedError(400, "Body must be a JSON object or array.")
    digest = hashlib.sha256(raw).hexdigest()
    if db.query(EntitleAuditEvent.id).filter(EntitleAuditEvent.digest == digest).first():
        return {"stored": False, "duplicate": True}
    db.add(EntitleAuditEvent(digest=digest, source_ip=(ip or "")[:64],
                             payload=json.dumps(body, sort_keys=True)))
    db.query(EntitleAuditEvent).filter(
        EntitleAuditEvent.received_at < utcnow() - timedelta(days=RETENTION_DAYS)
    ).delete(synchronize_session=False)
    db.commit()
    return {"stored": True, "duplicate": False}


def status(db: Session) -> dict:
    last = db.query(EntitleAuditEvent.received_at).order_by(
        EntitleAuditEvent.received_at.desc()).first()
    return {"enabled": configured(),
            "events": db.query(EntitleAuditEvent).count(),
            "last_received_at": last[0].isoformat() if last and last[0] else "",
            "retention_days": RETENTION_DAYS}


def _has_string(node, wanted: set) -> bool:
    """Whether any string anywhere in ``node`` equals one of ``wanted`` exactly."""
    if isinstance(node, str):
        return node in wanted
    if isinstance(node, dict):
        return any(_has_string(v, wanted) for v in node.values())
    if isinstance(node, list):
        return any(_has_string(v, wanted) for v in node)
    return False


def events_for_requests(db: Session, request_ids: Iterable[str], limit: int = 500) -> list:
    """Stored events that mention one of ``request_ids``, oldest first.

    A LIKE narrows the table, then the JSON is parsed and the ids compared exactly.
    """
    ids = {str(i) for i in request_ids if i}
    if not ids:
        return []
    from sqlalchemy import or_
    rows = (db.query(EntitleAuditEvent)
              .filter(or_(*[EntitleAuditEvent.payload.like(f"%{i}%") for i in ids]))
              .order_by(EntitleAuditEvent.received_at.asc()).limit(limit * 4).all())
    out = []
    for r in rows:
        try:
            body = json.loads(r.payload)
        except ValueError:
            continue
        if _has_string(body, ids):
            out.append({"received_at": r.received_at.isoformat() if r.received_at else "",
                        "event": body})
        if len(out) >= limit:
            break
    return out


def matched_request_id(event: dict, ids: Optional[set]) -> str:
    """Which of ``ids`` an event mentions, for labelling a row; "" if none."""
    for i in sorted(ids or ()):
        if _has_string(event, {i}):
            return i
    return ""
