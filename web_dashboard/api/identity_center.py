"""
AWS IAM Identity Center API router (preview): who can sign in to which account, read-only.

GET /api/identity-center — instances, permission sets, account assignments, users and groups

Gated behind ``identity_center_enabled`` at router-include time (``main.py``).

**Administrators only, and no new RBAC scope**, as ``/api/pipeline-trust``: Identity Center
describes the whole organisation, and there is no workgroup on an assignment to narrow it by.
Nothing behind this route creates or changes an assignment. Design:
``docs/design/identity-and-platform-gaps.md`` §3.5.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException

from .auth import require_admin
from ..database import User
from ..services import aws_service, cache_service
from ..services.aws_service import AWSError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/identity-center", tags=["identity-center"])

# Assignments change with the organisation, not with what this dashboard deployed; the read
# is one call per permission set and account pair, so it is cached a little longer than the
# credential listings.
_TTL = 120


@router.get("", summary="IAM Identity Center permission sets, assignments, users and groups")
async def read(_: User = Depends(require_admin)) -> dict:
    try:
        body, cached_at = await cache_service.get_or_refresh(
            "identity_center", _TTL, aws_service.read_identity_center)
    except AWSError as exc:
        logger.warning("IAM Identity Center read failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    return {**body, "cached_at": cached_at}
