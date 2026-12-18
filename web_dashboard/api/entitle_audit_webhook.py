"""Entitle's audit-log webhook, and the admin controls for it.

  POST   /api/webhooks/entitle-audit/{secret}   — Entitle posts here. No dashboard login.
  GET    /api/entitle/audit-feed                — admin: is it on, when did it last deliver
  POST   /api/entitle/audit-feed/secret         — admin: turn on / rotate; returns the URL path
  DELETE /api/entitle/audit-feed                — admin: turn off

The receiver is the only route of its kind besides the ticket approval callback, and is
guarded the same way: failures are throttled per source address (``login_guard``, DB-backed so
it holds across both gunicorn workers) before anything else is read, and a wrong secret
answers 404 like an unknown route. See :mod:`entitle_audit_feed` for what it stores and why.
"""
import logging

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import entitle_audit_feed as feed
from ..services import job_service, login_guard, public_url
from .auth import _client_ip, require_admin

logger = logging.getLogger(__name__)
router = APIRouter(tags=["entitle"])

_THROTTLE_KEY = "entitle-audit"


@router.post("/api/webhooks/entitle-audit/{secret}")
async def receive(secret: str, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    try:
        login_guard.check(db, username=_THROTTLE_KEY, ip=ip, ip_only=True)
    except login_guard.LoginThrottled as exc:
        return JSONResponse({"detail": "Too many failed attempts. Try again shortly."},
                            status_code=429, headers={"Retry-After": str(exc.retry_after)})
    if not feed.secret_matches(secret):
        login_guard.record_failure(db, username=_THROTTLE_KEY, ip=ip)
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    # Refuse an oversized body before reading it all, when the client says how big it is.
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > feed.MAX_BODY:
        return JSONResponse({"detail": "Body too large."}, status_code=413)
    raw = await request.body()
    try:
        out = feed.ingest(db, raw, ip)
    except feed.FeedError as exc:
        return JSONResponse({"detail": exc.message}, status_code=exc.status)
    return {"ok": True, **out}


def _view(db: Session, request: Request) -> dict:
    p = feed.path()
    return {**feed.status(db), "path": p,
            "url": public_url.ui_join(p, request) if p else ""}


@router.get("/api/entitle/audit-feed")
def get_feed(request: Request, db: Session = Depends(get_db),
             user: User = Depends(require_admin)):
    return _view(db, request)


@router.post("/api/entitle/audit-feed/secret")
def rotate_feed(request: Request, db: Session = Depends(get_db),
                user: User = Depends(require_admin)):
    feed.rotate()
    job_service.log_audit(db, user.username, "entitle_audit_feed_rotated", details={})
    return _view(db, request)


@router.delete("/api/entitle/audit-feed")
def disable_feed(request: Request, db: Session = Depends(get_db),
                 user: User = Depends(require_admin)):
    feed.disable()
    job_service.log_audit(db, user.username, "entitle_audit_feed_disabled", details={})
    return _view(db, request)
