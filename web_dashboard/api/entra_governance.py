"""
Entra ID privileged access API router (preview): PIM and Conditional Access, read-only.

GET /api/entra-governance                 — the registered Entra directories
GET /api/entra-governance/{directory_id}  — one directory's active and eligible role
                                            assignments and Conditional Access policies

Gated behind ``entra_governance_enabled`` at router-include time (``main.py``).

**Administrators only.** Who holds a privileged role, and which accounts a Conditional
Access policy leaves out, describe the whole tenant, so this is not the directories
page's workgroup-scoped ``directories:read``. Nothing behind this route changes a role or
a policy: every Graph call is a GET. Design: ``docs/design/identity-and-platform-gaps.md``
§3.6.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from .auth import require_admin
from ..database import User, get_db
from ..services import cache_service, directory_service, entra_entitle
from ..services.directory_service import DirectoryError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/entra-governance", tags=["entra-governance"])

# Role assignments and policies change with the tenant, not with this dashboard; one read
# is a few Graph pages plus a name lookup per policy member, so it is cached a little.
_TTL = 120


def _entra_rows(db: Session) -> list:
    return [r for r in directory_service.list_directories(db) if r.provider == "entra_id"]


@router.get("", summary="Registered Entra ID directories")
def directories(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> dict:
    return {"directories": [{"id": r.id, "name": r.name, "tenant_id": r.tenant_id or "",
                             "auth_mode": r.auth_mode or ""} for r in _entra_rows(db)]}


@router.get("/{directory_id}",
            summary="One Entra directory's role assignments and Conditional Access policies")
async def read(directory_id: str, db: Session = Depends(get_db),
               _: User = Depends(require_admin)) -> dict:
    row = next((r for r in _entra_rows(db) if r.id == directory_id), None)
    if row is None:
        raise HTTPException(status_code=404, detail="not a registered Entra ID directory")

    async def fetch():
        return await directory_service.idp_call(row, "governance")
    try:
        body, cached_at = await cache_service.get_or_refresh(
            f"entra_governance:{row.id}", _TTL, fetch)
    except DirectoryError as exc:
        logger.warning("Entra privileged access read failed for %s: %s", row.id, exc)
        raise HTTPException(status_code=502, detail=str(exc))

    # Entitle assigns Entra roles directly, so ask it which of these it granted. Its own
    # failure is reported in the body and never fails the read.
    integration = getattr(row, "entitle_integration_id", None) or ""

    async def fetch_entitle():
        return await entra_entitle.read(integration,
                                        getattr(row, "entitle_integration_name", None) or "")
    entitle, _at = await cache_service.get_or_refresh(
        f"entra_entitle:{row.id}:{integration}", _TTL, fetch_entitle)
    body = entra_entitle.annotate(body, entitle)
    return {**body, "directory": {"id": row.id, "name": row.name,
                                  "tenant_id": row.tenant_id or ""},
            "cached_at": cached_at}
