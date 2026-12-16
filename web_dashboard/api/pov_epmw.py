"""A POV's EPM for Windows tab: the CUSTOMER's instance, read-only.

GET /api/pov/managed/{env_id}/epmw/overview   the instance version, its computers and its policies

Registered on ``api/pov.py``'s router, like ``pov_epml``, so the router-level gates apply
and a POV the caller cannot see is a 404.

**It reads the POV's own tenant and nothing else.** The ``epmw`` tenant on the POV row (an
instance URL + an API account's client id and secret) is resolved here and handed to
``epmw_service`` as an explicit ``Target``. There is no install-wide EPM-W setting to fall
back to, so a POV with no tenant is a 409 that names the remedy.

Slice 2 of ``docs/design/epm-windows.md``: no write verb exists here. Installing the agent
and editing application groups are later slices, each with its own gate.
"""
from fastapi import Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import bt_tenant_service, epmw_service, pov_env_service
from ..services.epmw_service import EpmwError
from .auth import get_current_user
from .pov import router


def _target(db: Session, env_id: str):
    """The POV's ``Target``, or the HTTP refusal that names what is missing. Sync: it
    touches the database, so the caller runs it in the threadpool."""
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    if not env.epmw_tenant_id:
        raise HTTPException(
            status_code=409,
            detail="This POV has no EPM for Windows tenant. Choose one on the Setup tab "
                   "(and register it first under BeyondTrust tenants).")
    try:
        tenant = bt_tenant_service.resolve(db, "epmw", env.epmw_tenant_id)
        return epmw_service.target_from_tenant(tenant)
    except (bt_tenant_service.BTTenantError, EpmwError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/managed/{env_id}/epmw/overview")
async def epmw_overview(env_id: str, db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    target = await run_in_threadpool(_target, db, env_id)
    try:
        info = await epmw_service.about(target)
        computers = await epmw_service.list_computers(target)
        policies = await epmw_service.list_policies(target)
    except EpmwError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    version = info.get("version") or info.get("Version") or ""
    return {"version": version if isinstance(version, str) else "",
            "computers": computers, "policies": policies,
            "limit": epmw_service.LIST_LIMIT}
