"""EPM for Windows API router (preview): the demo instance's own EPM-W, read-only.

GET  /api/epmw/status    whether the connection is configured, and what is missing
POST /api/epmw/test      one real call: token + ``GET /v3/About``
GET  /api/epmw/overview  the instance version, its computers and its policies
GET  /api/epmw/events    recent endpoint events (``?hours=`` 1..168)

Gated behind ``epmw_enabled`` at router-include time (``main.py``), and **administrators
only** with no new RBAC scope: adding one to the permission catalog silently revokes it from
every explicitly-permissioned user until backfilled, and this is a preview whose consumer is
the person configuring it. Read-only: no write verb is reachable from here. A POV reaches
EPM-W through its own tenant (``api/pov_epmw``), never through these settings.
"""
from fastapi import APIRouter, Depends, HTTPException

from ..database import User
from ..services import epmw_demo, epmw_service
from ..services.epmw_service import EpmwError
from .auth import require_admin

router = APIRouter(prefix="/api/epmw", tags=["epmw"])


def _target():
    try:
        return epmw_demo.target()
    except EpmwError as exc:
        # 409: the install is not configured, which an operator fixes in Settings.
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/status")
def status(current_user: User = Depends(require_admin)):
    return epmw_demo.describe()


@router.post("/test")
async def test_connection(current_user: User = Depends(require_admin)):
    target = _target()
    try:
        info = await epmw_service.about(target)
    except EpmwError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    version = info.get("version") or info.get("Version") or ""
    return {"ok": True, "base": target.base, "version": version if isinstance(version, str) else ""}


@router.get("/overview")
async def overview(current_user: User = Depends(require_admin)):
    target = _target()
    try:
        info = await epmw_service.about(target)
        computers = await epmw_service.list_computers(target)
        policies = await epmw_service.list_policies(target)
    except EpmwError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    version = info.get("version") or info.get("Version") or ""
    return {"version": version if isinstance(version, str) else "",
            "computers": computers, "policies": policies, "limit": epmw_service.LIST_LIMIT}


@router.get("/events")
async def events(hours: int = 24, current_user: User = Depends(require_admin)):
    target = _target()
    hours = max(1, min(hours, epmw_service.MAX_EVENT_HOURS))
    try:
        found = await epmw_service.search_events(target, hours=hours)
    except EpmwError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {**found, "hours": hours}
