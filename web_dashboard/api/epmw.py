"""EPM for Windows API router (preview): the demo instance's own EPM-W.

GET  /api/epmw/status    whether the connection, the install and the write are configured
POST /api/epmw/test      one real call: token + ``GET /v3/About``
GET  /api/epmw/overview  the instance version, its computers and its policies
GET  /api/epmw/events    recent endpoint events (``?hours=`` 1..168)
GET  /api/epmw/policy-targets   the application groups and the assignable computer groups
POST /api/epmw/applications     add an application to the policy and assign the revision
POST /api/epmw/install          queue the agent install on one synced Windows VM

Gated behind ``epmw_enabled`` at router-include time (``main.py``), and **administrators
only** with no new RBAC scope: adding one to the permission catalog silently revokes it from
every explicitly-permissioned user until backfilled, and this is a preview whose consumer is
the person configuring it. A POV reaches EPM-W through its own tenant (``api/pov_epmw``),
never through these settings.

The two writes are the POV's, reused: the policy write is ``pov_epmw_policy`` run against this
install's settings (so the same allow-list, confirm and audit rules), and the install queues
a Config-Management agent run whose enrollment arguments are built at bundle assembly from the
settings, never in a request, a response or the job row.
"""
from fastapi import APIRouter, Depends, HTTPException
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import epmw_demo, epmw_service, job_service, pov_epmw_agent, pov_epmw_policy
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


@router.get("/policy-targets")
async def policy_targets(current_user: User = Depends(require_admin)):
    """What the policy form can choose from. ``enabled`` is false until the settings name a
    policy and at least one assignable computer group; the computer groups returned are only
    the assignable ones, so the form cannot offer a group the write would refuse."""
    target = _target()
    tenant = epmw_demo.tenant()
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


class ApplicationRequest(BaseModel):
    """The one action. ``confirm`` must be true: the form shows the policy, the application
    group and the computer group first."""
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


@router.post("/applications")
async def add_application(payload: ApplicationRequest, db: Session = Depends(get_db),
                          current_user: User = Depends(require_admin)):
    """Add one application to the configured policy and assign the new revision to one
    allowed computer group. The audit entry is written last, success or failure."""
    if not payload.confirm:
        raise HTTPException(
            status_code=400,
            detail="confirm the policy, application group and computer group first: this "
                   "changes what the instance's endpoints are allowed to run.")
    app = payload.model_dump(exclude={"application_group_id", "computer_group_id", "confirm"})
    try:
        p = pov_epmw_policy.plan_for_tenant(
            epmw_demo.tenant(), application_group_id=payload.application_group_id,
            computer_group_id=payload.computer_group_id, application=app)
    except pov_epmw_agent.PovEpmwError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    result = await pov_epmw_policy.execute(p)
    actor = getattr(current_user, "username", "") or ""
    await run_in_threadpool(pov_epmw_policy.audit, db, None, p, result, actor=actor)
    if result["error"]:
        # 502: the request was valid and the instance refused it. The message says whether the
        # application WAS added, which decides what the operator does next.
        raise HTTPException(status_code=502, detail=result["error"])
    return {"revision_id": result["revision_id"], "added": True, "assigned": True}


class InstallRequest(BaseModel):
    """The Windows VM and the installer: the fields the Config-Management agent run takes to
    find a synced guest, minus everything that could carry a credential or an enrollment
    value. The installer is an .msi already in Storage."""
    asset: str
    agent_id: str
    connection_id: str
    target_id: str
    target: str = ""
    ansible_user: str = ""
    port: int = 0
    asset_backend: str = ""


def _install_request(payload: InstallRequest):
    from .config_mgmt import RunRequest

    class _EpmwRun(RunRequest):
        # Only this route can set it: the public RunRequest has no such field, so a generic
        # Config-Management run can never ask for the install key.
        epmw_enrollment_var: str = ""

    return _EpmwRun(asset=payload.asset, agent_id=payload.agent_id,
                    connection_id=payload.connection_id, target_id=payload.target_id,
                    target=payload.target, ansible_user=payload.ansible_user,
                    port=payload.port, transport="winrm",
                    asset_backend=payload.asset_backend,
                    epmw_enrollment_var=pov_epmw_agent.ARGS_VAR)


@router.post("/install", status_code=202)
async def install_agent(payload: InstallRequest, db: Session = Depends(get_db),
                        current_user: User = Depends(require_admin)):
    """Queue one EPM for Windows agent install on a synced Windows VM, enrolled in the
    configured instance. Nothing secret is written to the job: it names only the play
    variable the arguments will be bound to."""
    if not payload.asset.strip().lower().endswith(".msi"):
        raise HTTPException(
            status_code=400,
            detail="name the EPM for Windows agent installer: an .msi uploaded on the Storage "
                   "page. The EPM API cannot hand it out, so download it from the console.")
    try:
        epmw_service.enrollment_arguments(epmw_demo.tenant())
    except EpmwError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    from .config_mgmt import _run_agent_ansible
    out = await _run_agent_ansible(_install_request(payload), db, current_user)
    await run_in_threadpool(
        job_service.log_audit, db, getattr(current_user, "username", "") or "",
        "epmw_agent_install_queued",
        details={"job_id": out.get("job_id"), "asset": payload.asset,
                 "target": payload.target or payload.target_id})
    return out
