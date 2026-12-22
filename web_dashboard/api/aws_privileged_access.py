"""
AWS privileged access API router (preview): admin roles and users, read-only.

GET /api/aws-privileged-access — admin-equivalent IAM roles with who their trust policies
                                 let assume them, and IAM users holding admin

Gated behind ``aws_privileged_access_enabled`` at router-include time (``main.py``).

**Administrators only**, as ``/api/identity-center``: who can become an administrator of
the account describes the whole account. Nothing behind this route changes a role, a
policy or a user. Design: ``docs/design/identity-and-platform-gaps.md`` §3.6 (AWS).
"""
import logging

from fastapi import APIRouter, Depends, HTTPException

from .auth import require_admin
from ..database import User
from ..services import aws_service, cache_service, entitle_privileged
from ..services.aws_service import AWSError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/aws-privileged-access", tags=["aws-privileged-access"])

# IAM changes with the account, not with this dashboard; one read is a handful of pages.
_TTL = 120


@router.get("", summary="AWS admin-equivalent roles, their trust policies, and admin users")
async def read(_: User = Depends(require_admin)) -> dict:
    try:
        body, cached_at = await cache_service.get_or_refresh(
            "aws_privileged_access", _TTL, aws_service.read_privileged_access)
    except AWSError as exc:
        logger.warning("AWS privileged access read failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    # Entitle may have granted some of this admin; ask it, as the Entra section does. Its
    # own failure is reported in the body and never fails the read.
    async def fetch_entitle():
        return await entitle_privileged.live("aws")
    entitle, _at = await cache_service.get_or_refresh("entitle_live:aws", _TTL, fetch_entitle)
    body = entitle_privileged.annotate_aws(body, entitle)
    return {**body, "cached_at": cached_at}
