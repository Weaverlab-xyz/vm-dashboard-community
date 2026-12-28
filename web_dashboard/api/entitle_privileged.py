"""
Entitle requestable access API router (preview): what can be requested through Entitle on
AWS, Azure and GCP, read-only.

GET /api/entitle-privileged       — Entitle's cloud integrations, their roles with the
                                    workflow that approves each, how many of each are held
                                    now, and the policies that grant cloud roles automatically
GET /api/entitle-privileged/reach — how many people each group those policies grant a
                                    privileged role to reaches, counted in the registered
                                    Entra ID, Okta and Google Workspace directories
                                    (read-only)

Gated behind ``entitle_privileged_enabled`` at router-include time (``main.py``).

**Administrators only**, as the other Privileged access sections. Nothing behind this route
makes a request, changes a policy or revokes a grant. A failed Entitle read is a state in
the body, never an empty catalogue.
"""
import logging

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .auth import require_admin
from ..database import User, get_db
from ..services import cache_service, directory_service, entitle_privileged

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


@router.get("/reach", summary="How many people each group Entitle's policies grant admin to reaches")
async def reach(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> dict:
    body, _at = await cache_service.get_or_refresh(
        "entitle_privileged", _TTL, entitle_privileged.read)
    order = entitle_privileged.REACH_PROVIDERS
    rows = sorted((r for r in directory_service.list_directories(db) if r.provider in order),
                  key=lambda r: order.index(r.provider))

    async def fetch():
        return await entitle_privileged.reach(body, rows, directory_service.idp_call)
    out, cached_at = await cache_service.get_or_refresh("entitle_reach", _TTL, fetch)
    return {**out, "cached_at": cached_at}
