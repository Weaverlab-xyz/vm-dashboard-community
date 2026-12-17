"""A POV's EPM for Windows tab: the CUSTOMER's instance, read-only.

GET  /api/pov/managed/{env_id}/epmw/overview   the instance version, its computers and its policies
POST /api/pov/managed/{env_id}/epmw/install    queue the agent install on one Windows guest
GET  /api/pov/managed/{env_id}/epmw/policy-targets   the application groups and the computer
                                                     groups the tenant may assign
GET  /api/pov/managed/{env_id}/epmw/events          recent endpoint events (read-only)
POST /api/pov/managed/{env_id}/epmw/applications     add an application to a policy group and
                                                     assign the revision (one confirmed action)

Registered on ``api/pov.py``'s router, like ``pov_epml``, so the router-level gates apply
and a POV the caller cannot see is a 404.

**It reads the POV's own tenant and nothing else.** The ``epmw`` tenant on the POV row (an
instance URL + an API account's client id and secret) is resolved here and handed to
``epmw_service`` as an explicit ``Target``. There is no install-wide EPM-W setting to fall
back to, so a POV with no tenant is a 409 that names the remedy.

Slices 2 and 3 of ``docs/design/epm-windows.md``. The overview is read-only. The install
queues a job and writes nothing to the instance itself; the enrollment arguments, with the
long-lived installation key, are built at bundle assembly and are never in a request, a
response or the job row (``services/pov_epmw_agent``). Editing application groups is a later
slice with its own gate.
"""
from pydantic import BaseModel
from fastapi import Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import (bt_tenant_service, epmw_service, pov_env_service, pov_epmw_agent,
                        pov_epmw_policy)
from ..services.epmw_service import EpmwError
from .auth import get_current_user
from .pov import _POV_WRITE_OWN, router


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


class InstallRequest(BaseModel):
    """The guest and the installer. Names, not an address and not a path: the guest-step
    list is keyed on the name, and the installer is an asset already in Storage."""
    vm_name: str
    asset: str


@router.post("/managed/{env_id}/epmw/install", status_code=202,
             dependencies=_POV_WRITE_OWN)
def install_epmw_agent(env_id: str, payload: InstallRequest,
                       db: Session = Depends(get_db),
                       current_user: User = Depends(get_current_user)):
    """Queue one EPM for Windows agent install on a guest, enrolled in this POV's instance."""
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    ok, why = pov_env_service.may_act_on(env)
    if not ok:
        raise HTTPException(status_code=409, detail=why)
    try:
        job = pov_epmw_agent.queue(
            db, env, vm_name=payload.vm_name, asset=payload.asset,
            created_by=getattr(current_user, "username", None))
    except pov_epmw_agent.PovEpmwError as exc:
        # 409 with the remedy passed through: choose a tenant, fill in its enrollment
        # values, upload the MSI, open the guest, press Rebuild control node.
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"job_id": job.id}


@router.get("/managed/{env_id}/epmw/policy-targets")
async def epmw_policy_targets(env_id: str, db: Session = Depends(get_db),
                              current_user: User = Depends(get_current_user)):
    """What the policy-edit form can choose from. Read-only.

    ``enabled`` is false until the tenant names a policy and at least one assignable computer
    group, and the computer groups returned are only the assignable ones, so the form cannot
    offer a group the write would refuse.
    """
    target = await run_in_threadpool(_target, db, env_id)
    tenant = await run_in_threadpool(_tenant, db, env_id)
    policy_id = str(tenant.option("policy_id") or "").strip()
    allowed = pov_epmw_policy.assignable_groups(tenant)
    if not policy_id or not allowed:
        return {"enabled": False, "application_groups": [], "computer_groups": []}
    try:
        app_groups = await epmw_service.list_application_groups(target, policy_id)
        groups = await epmw_service.list_computer_groups(target)
    except EpmwError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"enabled": True, "application_groups": app_groups,
            "computer_groups": [g for g in groups if g["id"].lower() in allowed]}


@router.get("/managed/{env_id}/epmw/events")
async def epmw_events(env_id: str, hours: int = 24, db: Session = Depends(get_db),
                      current_user: User = Depends(get_current_user)):
    """What this customer's endpoints did recently (elevations, blocks), read from their own
    instance. ``hours`` is clamped to 1..168. Read-only."""
    target = await run_in_threadpool(_target, db, env_id)
    hours = max(1, min(hours, epmw_service.MAX_EVENT_HOURS))
    try:
        found = await epmw_service.search_events(target, hours=hours)
    except EpmwError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {**found, "hours": hours}


class ApplicationRequest(BaseModel):
    """The one action. ``confirm`` must be true: the form shows the policy, the application
    group and the computer group first, and the API refuses a request that skipped that."""
    application_group_id: str
    computer_group_id: str
    type: str
    description: str = ""
    file_name: str = ""
    sha256: str = ""
    publisher: str = ""
    product_name: str = ""
    command_line: str = ""
    confirm: bool = False


def _tenant(db: Session, env_id: str):
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    try:
        return pov_epmw_agent.tenant_for_env(db, env)
    except pov_epmw_agent.PovEpmwError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _plan(db: Session, env_id: str, payload: "ApplicationRequest"):
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    ok, why = pov_env_service.may_act_on(env)
    if not ok:
        raise HTTPException(status_code=409, detail=why)
    app = payload.model_dump(exclude={"application_group_id", "computer_group_id", "confirm"})
    try:
        return env, pov_epmw_policy.plan(
            db, env, application_group_id=payload.application_group_id,
            computer_group_id=payload.computer_group_id, application=app)
    except pov_epmw_agent.PovEpmwError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/managed/{env_id}/epmw/applications", dependencies=_POV_WRITE_OWN)
async def add_epmw_application(env_id: str, payload: ApplicationRequest,
                               db: Session = Depends(get_db),
                               current_user: User = Depends(get_current_user)):
    """Add one application to the tenant's policy and assign the new revision to one allowed
    computer group. The audit entry is written last, for success and failure alike."""
    if not payload.confirm:
        raise HTTPException(
            status_code=400,
            detail="confirm the policy, application group and computer group first: this "
                   "changes what the customer's endpoints are allowed to run.")
    env, p = await run_in_threadpool(_plan, db, env_id, payload)
    result = await pov_epmw_policy.execute(p)
    actor = getattr(current_user, "username", "") or ""
    await run_in_threadpool(pov_epmw_policy.audit, db, env, p, result, actor=actor)
    if result["error"]:
        # 502, not 409: the request was valid and the instance refused it. The message says
        # whether the application WAS added, which decides what the operator does next.
        raise HTTPException(status_code=502, detail=result["error"])
    return {"revision_id": result["revision_id"], "added": True, "assigned": True}
