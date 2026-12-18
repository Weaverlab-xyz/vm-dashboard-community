"""Outbound notification API — manage webhook endpoints and read the delivery log.

Admin-only throughout, for two reasons: a webhook endpoint is a place dashboard data
gets sent, and the delivery log holds the rendered body of every alert, which names
resources the reader might not otherwise be able to see.

Endpoint URLs and HMAC secrets are **never returned**. A Slack or Teams webhook URL is
itself a bearer credential — whoever holds it can post to the channel — so responses
carry a scheme+host hint and a ``has_secret`` boolean instead.
"""
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import (job_service, notification_service, notify_auth, notify_policy,
                        notify_transports)
from .auth import require_admin, require_explicit_permission

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/notifications", tags=["notifications"])

MAX_ENDPOINTS = 20


class EndpointCreate(BaseModel):
    name: str = Field(default="", max_length=100)
    url: str = ""
    fmt: str = "custom"
    secret: str = ""
    event_types: str = ""
    enabled: bool = True
    # Entra ID bearer auth: see services/notify_auth. The client secret is write-only.
    auth_mode: str = "none"
    auth_tenant_id: str = ""
    auth_client_id: str = ""
    auth_client_secret: str = ""
    auth_scope: str = ""
    auth_token_url: str = ""
    auth_audience: str = ""


class EndpointPatch(BaseModel):
    """Every field optional: a toggle-only PATCH must not blank the URL or secret.

    Same contract ``api/setup.patch_feature_config`` gives the feature panels — only
    keys the caller actually sent are applied.
    """
    name: Optional[str] = None
    url: Optional[str] = None
    fmt: Optional[str] = None
    secret: Optional[str] = None
    event_types: Optional[str] = None
    enabled: Optional[bool] = None
    auth_mode: Optional[str] = None
    auth_tenant_id: Optional[str] = None
    auth_client_id: Optional[str] = None
    auth_client_secret: Optional[str] = None
    auth_scope: Optional[str] = None
    auth_token_url: Optional[str] = None
    auth_audience: Optional[str] = None


def _validate_auth(mode: str, tenant_id: str, client_id: str, scope: str,
                   *, has_secret: bool, token_url: str = "", audience: str = "") -> None:
    """Refuse an Entra setup that cannot possibly work, at save time rather than as a
    401 in the delivery log. ``none`` needs nothing."""
    if (mode or "none") not in notify_auth.AUTH_MODES:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown auth mode {mode!r}. Expected one of: "
                   f"{', '.join(notify_auth.AUTH_MODES)}.")
    if (mode or "none") == "none":
        return
    problem = notify_auth.validate(tenant_id=tenant_id, client_id=client_id, scope=scope,
                                   mode=mode, token_url=token_url, audience=audience)
    if not problem and mode == "oauth2":
        # Where the token URL points, not only how it is spelled. Checked again at every
        # fetch; this is the early, friendly refusal rather than the guard.
        problem = notify_auth.check_token_url(token_url)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    if not has_secret:
        raise HTTPException(status_code=400,
                            detail="A client secret is required for token authentication.")


def _validate(url: str, fmt: str) -> None:
    if not (url or "").strip():
        raise HTTPException(status_code=400, detail="A webhook URL is required.")
    if not url.strip().lower().startswith(("http://", "https://")):
        raise HTTPException(status_code=400,
                            detail="The webhook URL must start with http:// or https://")
    if fmt not in notify_transports.FORMATS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown format {fmt!r}. Expected one of: "
                   f"{', '.join(notify_transports.FORMATS)}.")
    # Where it points, not only how it is spelled: see services/outbound_url. Checked
    # again at every send, so this is the early, friendly refusal rather than the guard.
    from ..services import notify_policy, outbound_url
    try:
        outbound_url.check_webhook_url(url, allow_private=notify_policy.allow_private_targets())
    except outbound_url.OutboundURLRefused as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _without_body(error: str) -> str:
    """``HTTP 403: <body>`` -> ``HTTP 403``; Slack's rejection keeps only its first line."""
    head, sep, _rest = (error or "").partition(": ")
    if head.startswith("HTTP ") or head.startswith("Slack rejected") or head.startswith("rate limited"):
        return head + (" (response body visible to administrators)" if sep else "")
    return error


def _public(ep, user) -> dict:
    """``endpoint_public`` with ``last_error`` trimmed to its status line for non-admins
    (the stored error carries the remote's reply body; see ``test_endpoint``)."""
    out = notification_service.endpoint_public(ep)
    if out.get("last_error") and not getattr(user, "is_effective_admin", False):
        out["last_error"] = _without_body(out["last_error"])
    return out


# ── Endpoints ────────────────────────────────────────────────────────────────

@router.get("/endpoints")
def list_endpoints(db: Session = Depends(get_db),
                         current_user: User = Depends(require_explicit_permission("notifications", "read"))):
    return {"endpoints": [_public(e, current_user)
                          for e in notification_service.list_endpoints(db)],
            "formats": list(notify_transports.FORMATS),
            "auth_modes": list(notify_auth.AUTH_MODES),
            "default_auth_scope": notify_auth.DEFAULT_SCOPE,
            "known_events": sorted(notify_policy.EVENT_SEVERITY)}


@router.post("/endpoints")
def create_endpoint(payload: EndpointCreate,
                          db: Session = Depends(get_db),
                          current_user: User = Depends(require_explicit_permission("notifications", "write"))):
    _validate(payload.url, payload.fmt)
    _validate_auth(payload.auth_mode, payload.auth_tenant_id, payload.auth_client_id,
                   payload.auth_scope, has_secret=bool(payload.auth_client_secret.strip()),
                   token_url=payload.auth_token_url, audience=payload.auth_audience)
    if len(notification_service.list_endpoints(db)) >= MAX_ENDPOINTS:
        raise HTTPException(status_code=400,
                            detail=f"At most {MAX_ENDPOINTS} endpoints are supported.")
    ep = notification_service.create_endpoint(
        db, name=payload.name or payload.fmt, url=payload.url, fmt=payload.fmt,
        secret=payload.secret, event_types=payload.event_types,
        enabled=payload.enabled, actor=current_user.username,
        auth_mode=payload.auth_mode, auth_tenant_id=payload.auth_tenant_id,
        auth_client_id=payload.auth_client_id,
        auth_client_secret=payload.auth_client_secret, auth_scope=payload.auth_scope,
        auth_token_url=payload.auth_token_url, auth_audience=payload.auth_audience)
    # Worth a hash-chain entry: an admin has just told the dashboard to start sending
    # its data somewhere. The URL is not recorded — only that one was set.
    _audit(db, current_user, "notification_endpoint_created",
           {"endpoint_id": ep.id, "name": ep.name, "fmt": ep.fmt})
    return _public(ep, current_user)


@router.patch("/endpoints/{endpoint_id}")
def patch_endpoint(endpoint_id: str, payload: EndpointPatch,
                         db: Session = Depends(get_db),
                         current_user: User = Depends(require_explicit_permission("notifications", "write"))):
    fields = payload.model_dump(exclude_unset=True)
    if "url" in fields and fields["url"]:
        _validate(fields["url"], fields.get("fmt") or "custom")
    if "fmt" in fields and fields["fmt"] not in notify_transports.FORMATS:
        raise HTTPException(status_code=400, detail=f"Unknown format {fields['fmt']!r}.")
    if any(k.startswith("auth_") for k in fields):
        current = notification_service.get_endpoint(db, endpoint_id)
        if current is None:
            raise HTTPException(status_code=404, detail="No such notification endpoint.")
        # Validate the endpoint as it WILL be, not just the keys that were sent: a PATCH
        # that only flips auth_mode to entra must still be refused if nothing else is set.
        mode = fields.get("auth_mode", current.auth_mode or "none")
        # Changing the mode discards the stored fields and secret (see update_endpoint),
        # so a changed mode is validated from what was sent, not from what is stored.
        same = mode == (current.auth_mode or "none")
        stored = (lambda v: (v or "") if same else "")
        _validate_auth(
            mode,
            fields.get("auth_tenant_id", stored(current.auth_tenant_id)),
            fields.get("auth_client_id", stored(current.auth_client_id)),
            fields.get("auth_scope", stored(current.auth_scope)),
            has_secret=bool((fields.get("auth_client_secret") or "").strip()
                            or (same and current.auth_client_secret)),
            token_url=fields.get("auth_token_url", stored(current.auth_token_url)),
            audience=fields.get("auth_audience", stored(current.auth_audience)))
    ep = notification_service.update_endpoint(db, endpoint_id, **fields)
    if ep is None:
        raise HTTPException(status_code=404, detail="No such notification endpoint.")
    _audit(db, current_user, "notification_endpoint_updated",
           {"endpoint_id": ep.id, "name": ep.name, "fields": sorted(fields)})
    return _public(ep, current_user)


@router.delete("/endpoints/{endpoint_id}")
def delete_endpoint(endpoint_id: str,
                          db: Session = Depends(get_db),
                          current_user: User = Depends(require_explicit_permission("notifications", "write"))):
    if not notification_service.delete_endpoint(db, endpoint_id):
        raise HTTPException(status_code=404, detail="No such notification endpoint.")
    _audit(db, current_user, "notification_endpoint_deleted", {"endpoint_id": endpoint_id})
    return {"deleted": endpoint_id}


@router.post("/endpoints/{endpoint_id}/test")
async def test_endpoint(endpoint_id: str,
                        db: Session = Depends(get_db),
                        current_user: User = Depends(require_explicit_permission("notifications", "write"))):
    """Send one real message now and return the verbatim outcome.

    Runs inline rather than through the worker's drain loop, and ignores dry-run: the
    entire value of the button is the immediate ``CERTIFICATE_VERIFY_FAILED`` /
    ``invalid_payload`` / ``HTTP 403`` text. It reads the *stored* configuration, so
    what it tests is what a real notification would use — the same contract
    ``POST /api/setup/oidc/test`` has.
    """
    result = await notification_service.test_send(db, endpoint_id,
                                                  actor=current_user.username)
    if result.get("error") == "no such endpoint":
        raise HTTPException(status_code=404, detail="No such notification endpoint.")
    # The remote's reply body is for administrators only. A delegated holder of
    # notifications:write chooses the URL, so echoing what came back would let them read
    # internal responses through the dashboard. The status line still says what failed.
    if result.get("error") and not getattr(current_user, "is_effective_admin", False):
        result = {**result, "error": _without_body(result["error"])}
    _audit(db, current_user, "notification_test_sent",
           {"endpoint_id": endpoint_id, "ok": result.get("ok")})
    return result


# ── Delivery log ─────────────────────────────────────────────────────────────

@router.get("/deliveries")
def list_deliveries(page: int = Query(1, ge=1),
                          page_size: int = Query(20, ge=1, le=200),
                          status: str = "", channel: str = "",
                          event_type: str = "", resource_id: str = "",
                          db: Session = Depends(get_db),
                          # ADMIN, not `notifications:read`, and deliberately the only
                          # route here that is. `delivery_public` returns the rendered
                          # `body`, plus `resource_name`, `resource_id` and `workgroup` --
                          # so this log names resources the reader may have no other way
                          # to see, which makes it a cross-workgroup read dressed up as a
                          # notification setting. Configuring an endpoint is a setting;
                          # reading the history of what was sent through it is not.
                          current_user: User = Depends(require_admin)):
    rows, total = notification_service.list_deliveries(
        db, page=page, page_size=page_size, status=status, channel=channel,
        event_type=event_type, resource_id=resource_id)
    return {"deliveries": [notification_service.delivery_public(r) for r in rows],
            "total": total, "page": page, "page_size": page_size}


@router.get("/summary")
def delivery_summary(hours: int = Query(24, ge=1, le=720),
                           db: Session = Depends(get_db),
                           current_user: User = Depends(require_explicit_permission("notifications", "read"))):
    out = notification_service.summary(db, hours=hours)
    out["enabled"] = notify_policy.enabled()
    out["dry_run"] = notify_policy.dry_run()
    out["endpoints"] = len(notification_service.list_endpoints(db, enabled_only=True))
    # Blank means deep links are omitted from every message — worth surfacing, because
    # the symptom (alerts with no link) looks like a bug rather than a setting.
    out["base_url_set"] = bool(notify_policy.base_url())
    return out


def _audit(db: Session, user: User, action: str, details: dict) -> None:
    """Best-effort. Deliberately NOT called per delivery — a hash-chain append takes an
    advisory lock, and an entry per notification would bury the entries that matter."""
    try:
        job_service.log_audit(db, user.username, action, details=details)
    except Exception:
        logger.warning("could not audit %s", action, exc_info=True)
