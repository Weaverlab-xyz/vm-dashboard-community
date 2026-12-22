"""
GCP privileged access API router (preview): project admin and service accounts, read-only.

GET /api/gcp-privileged-access — who holds a privileged role on the dashboard's GCP project,
                                 which admin service accounts can be acted as and by whom,
                                 and Privileged Access Manager entitlements

Gated behind ``gcp_privileged_access_enabled`` at router-include time (``main.py``).

**Administrators only**, as the AWS section: who can become an administrator of the project
describes the whole project. Nothing behind this route changes a binding, an account or an
entitlement. Design: ``docs/design/identity-and-platform-gaps.md`` §3.6.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException

from .auth import require_admin
from ..database import User
from ..services import gcp_service, cache_service, entitle_privileged
from ..services.gcp_service import GCPError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/gcp-privileged-access", tags=["gcp-privileged-access"])

# IAM changes with the project, not with this dashboard; one read is a handful of calls.
_TTL = 120


@router.get("", summary="GCP project admin, admin service accounts, and PAM entitlements")
async def read(_: User = Depends(require_admin)) -> dict:
    try:
        body, cached_at = await cache_service.get_or_refresh(
            "gcp_privileged_access", _TTL, gcp_service.read_privileged_access)
    except GCPError as exc:
        logger.warning("GCP privileged access read failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    # Entitle may have granted some of this admin; ask it, as the Entra section does. Its
    # own failure is reported in the body and never fails the read.
    async def fetch_entitle():
        return await entitle_privileged.live("gcp")
    entitle, _at = await cache_service.get_or_refresh("entitle_live:gcp", _TTL, fetch_entitle)
    body = entitle_privileged.annotate_gcp(body, entitle)
    return {**body, "cached_at": cached_at}
