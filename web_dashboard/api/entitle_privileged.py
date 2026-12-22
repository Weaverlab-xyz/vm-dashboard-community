"""
Entitle requestable access API router (preview): what can be requested through Entitle on
AWS, Azure and GCP, read-only.

GET /api/entitle-privileged — Entitle's cloud integrations, their roles with the workflow
                              that approves each, how many of each are held now, and the
                              policies that grant cloud roles automatically

Gated behind ``entitle_privileged_enabled`` at router-include time (``main.py``).

**Administrators only**, as the other Privileged access sections. Nothing behind this route
makes a request, changes a policy or revokes a grant. A failed Entitle read is a state in
the body, never an empty catalogue.
"""
import logging

from fastapi import APIRouter, Depends

from .auth import require_admin
from ..database import User
from ..services import cache_service, entitle_privileged

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/entitle-privileged", tags=["entitle-privileged"])

# The catalogue changes with Entitle, not with this dashboard; one read is a page or two
# per integration.
_TTL = 300


@router.get("", summary="Privileged access requestable through Entitle on AWS, Azure and GCP")
async def read(_: User = Depends(require_admin)) -> dict:
    body, cached_at = await cache_service.get_or_refresh(
        "entitle_privileged", _TTL, entitle_privileged.read)
    return {**body, "cached_at": cached_at}
