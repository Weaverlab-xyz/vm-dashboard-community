"""A POV's Endpoint tab: the CUSTOMER's EPM for Linux site, read-only.

GET /api/pov/managed/{env_id}/epml/packages   the agent packages that site has built

Registered on ``api/pov.py``'s router, like ``pov_insights``, so the router-level gates
cover it: the ``pov:read`` floor and the per-POV instance gate (404 for a POV this user
was not granted).

**It reads the POV's own tenant and nothing else.** The tenant on the POV row (site id +
Personal Access Token) is resolved here and handed to ``epml_service`` as an explicit
``Target``; there is no fall-back to the install's own ``epml_*`` settings. A POV with no
EPM-L tenant is a 409 that says so.

Read-only on purpose. It never triggers a build (``POST /epml/clientpkg``) and never mints
an installation token: a token activates any host against the customer's site, so it is
minted per run server-side and never shown in a browser. That is the next slice. The
pre-signed download ``link`` on each package is dropped from the response for the same
reason: a 30-minute bearer URL to the customer's agent has no business in a page.
"""
from fastapi import Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import bt_tenant_service, epml_service, pov_env_service
from ..services.epml_service import EpmlError
from .auth import get_current_user
from .pov import router

# What the tab shows of a package. A whitelist, so a field the gateway adds later (or a
# URL under another name) is not forwarded by accident.
_PACKAGE_FIELDS = ("file", "version", "release", "arch", "created")


def _target(db: Session, env_id: str):
    """The POV's ``Target``, or the HTTP refusal that names what is missing. Sync: it
    touches the database, so the caller runs it in the threadpool."""
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    if not env.epml_tenant_id:
        raise HTTPException(
            status_code=409,
            detail="This POV has no EPM for Linux tenant. Choose one on the Setup tab "
                   "(and register it first under BeyondTrust tenants).")
    try:
        tenant = bt_tenant_service.resolve(db, "epml", env.epml_tenant_id)
        return epml_service.target_from_tenant(tenant)
    except (bt_tenant_service.BTTenantError, EpmlError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _public(package: dict) -> dict:
    return {k: package[k] for k in _PACKAGE_FIELDS if k in package}


@router.get("/managed/{env_id}/epml/packages")
async def list_epml_packages(env_id: str, db: Session = Depends(get_db),
                             current_user: User = Depends(get_current_user)):
    target = await run_in_threadpool(_target, db, env_id)
    try:
        packages = await epml_service.list_packages(target)
    except EpmlError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    building = None
    try:
        # Best effort: a status failure must not hide a package list that loaded.
        status = await epml_service.get_build_status(target)
        if isinstance(status, dict) and isinstance(status.get("building"), bool):
            building = status["building"]
    except EpmlError:
        pass
    return {"packages": [_public(p) for p in packages], "building": building}
