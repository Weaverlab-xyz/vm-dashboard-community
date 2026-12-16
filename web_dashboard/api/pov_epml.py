"""A POV's Endpoint tab: the CUSTOMER's EPM for Linux site, read-only.

GET /api/pov/managed/{env_id}/epml/packages   the agent packages that site has built

Registered on ``api/pov.py``'s router, like ``pov_insights``, so the router-level gates
cover it: the ``pov:read`` floor and the per-POV instance gate (404 for a POV this user
was not granted).

**It reads the POV's own tenant and nothing else.** The tenant on the POV row (site id +
Personal Access Token) is resolved here and handed to ``epml_service`` as an explicit
``Target``; there is no fall-back to the install's own ``epml_*`` settings. A POV with no
EPM-L tenant is a 409 that says so.

The packages route is read-only on purpose. It never triggers a build
(``POST /epml/clientpkg``) and never returns a token. The pre-signed download ``link`` on
each package is dropped from the response: a 30-minute bearer URL to the customer's agent has
no business in a page.

POST /api/pov/managed/{env_id}/epml/activate   queue an activation (optionally an install first) on one guest

The only write. It returns a job id and nothing else: a token activates any host against the
customer's site, so it is minted per run on the server, inside the control-node agent's
bundle fetch (``services/pov_epml_agent``), and is never in a request, a response, the job
row or a browser. The same holds for the pre-signed package URLs an install run uses.
"""
from fastapi import Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import bt_tenant_service, epml_service, pov_env_service, pov_epml_agent
from ..services.epml_service import EpmlError
from .auth import get_current_user
from .pov import _POV_WRITE_OWN, router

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


class ActivateRequest(BaseModel):
    """The guest to activate. A name, not an address: the guest-step list is keyed on it."""
    vm_name: str
    # Fetch the agent package from the customer's site and install it first, when the guest
    # does not have it. Off by default: activation alone never downloads anything.
    install: bool = False


@router.post("/managed/{env_id}/epml/activate", status_code=202,
             dependencies=_POV_WRITE_OWN)
def activate_epml_agent(env_id: str, payload: ActivateRequest,
                        db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    """Queue one EPM for Linux activation on a guest, against this POV's own site."""
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    ok, why = pov_env_service.may_act_on(env)
    if not ok:
        raise HTTPException(status_code=409, detail=why)
    try:
        job = pov_epml_agent.queue(
            db, env, vm_name=payload.vm_name, install=payload.install,
            created_by=getattr(current_user, "username", None))
    except pov_epml_agent.PovEpmlError as exc:
        # 409 with the remedy passed through: choose a tenant, open the guest, press Rebuild
        # control node, install the package.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"job_id": job.id}
