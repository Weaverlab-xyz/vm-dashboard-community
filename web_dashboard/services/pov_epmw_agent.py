"""Installing the EPM for Windows agent on a POV guest, enrolled in the CUSTOMER's instance.

Slice 3 of ``docs/design/epm-windows.md``. The EPM-W tab (``api/pov_epmw``) reads the
customer's instance; this puts an agent on a Windows guest and enrolls it there.

Decisions, each removing a way to get this wrong:

**The installation key is long-lived and is never stored on the job.** Unlike EPM-L's
per-run token it does not expire in hours and there is no API to mint one, so it is held on
the tenant (a second encrypted column) and everything downstream treats it like a password.
The job row names only the play variable the arguments are bound to
(``epmw_enrollment_var``); ``agent_ansible_bundle`` builds the ``msiexec`` property string
from THIS POV's tenant at the moment the control-node agent fetches the sealed bundle, and
both the string and the key are in the scrub set. Nothing is in the job metadata, the job
output, the browser or a log line.

**A POV can only enroll into its own tenant.** There is no install-wide EPM-W setting to
fall back to, so :func:`tenant_for_env` returns the POV's tenant or raises.

**The MSI is the SE's.** The EPM API cannot hand out the installer, so it is uploaded to
Storage like any installer and named here; ``pov_guest_step`` already runs a ``.msi`` over
WinRM with ``win_package`` and a download link, and this module only adds the enrollment
arguments. One MSI (D1): the installed service pulls down its own client and adapter.

**No new agent verb, no image rebuild, no new grant mechanism**: ``agent_ansible``, and the
guest must be on the POV's guest-step list like any other.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ..database import Job, PovEnvironment
from . import (agent_ansible_meta, ansible_local_service, bt_tenant_service, epmw_service,
               job_service, pov_guest_step, storage_service)

logger = logging.getLogger(__name__)


class PovEpmwError(Exception):
    """A refusal carrying the remedy, not just the cause."""


# The play variable the MSI arguments are bound to: the generated `win_package` play reads
# `installer_arguments`, so this module reuses it rather than adding a second variable.
ARGS_VAR = ansible_local_service.WINPKG_ARGS_VAR


def tenant_for_env(db: Session, env: PovEnvironment | str):
    """This POV's resolved EPM-W tenant, or a :class:`PovEpmwError` naming what is missing.

    Takes the row or its id, because the bundle assembler reads only an id off job metadata.
    """
    if isinstance(env, str):
        from . import pov_env_service
        found = pov_env_service.get(db, env)
        if found is None:
            raise PovEpmwError(f"POV environment {env!r} no longer exists.")
        env = found
    if not env.epmw_tenant_id:
        raise PovEpmwError(
            "this POV has no EPM for Windows tenant, so there is no instance to enroll an "
            "agent in. Choose one on the Setup tab, and register it first under BeyondTrust "
            "tenants. This dashboard has no EPM-W settings of its own to fall back to.")
    try:
        return bt_tenant_service.resolve(db, "epmw", env.epmw_tenant_id)
    except bt_tenant_service.BTTenantError as exc:
        raise PovEpmwError(
            f"this POV's EPM for Windows tenant could not be used: {exc}") from None


def enrollment_for_env(db: Session, env: PovEnvironment | str) -> tuple[str, str]:
    """``(msiexec arguments, installation key)`` for this POV's tenant, or a refusal."""
    tenant = tenant_for_env(db, env)
    try:
        return epmw_service.enrollment_arguments(tenant)
    except epmw_service.EpmwError as exc:
        raise PovEpmwError(str(exc)) from None


def preflight(db: Session, env: PovEnvironment, *, vm_name: str, asset: str):
    """``(agent, vm)`` for a runnable install, or a refusal naming the remedy.

    The tenant and its enrollment values first (one Setup choice and one form), then the
    installer's type, then the guest plumbing, so a refusal never names a later problem an
    operator cannot see yet.
    """
    enrollment_for_env(db, env)
    staged = str(asset or "").strip()
    if not staged.lower().endswith(".msi"):
        raise PovEpmwError(
            "name the EPM for Windows agent installer: an .msi uploaded on the Storage page. "
            "The EPM API cannot hand it out, so download it from the customer's console "
            "first.")
    try:
        agent, vm = pov_guest_step.preflight(db, env, vm_name=vm_name, asset=staged)
    except pov_guest_step.GuestStepError as exc:
        raise PovEpmwError(str(exc)) from None
    if vm.guest_os != "windows":
        raise PovEpmwError(
            f"{vm.name} is not a Windows guest, and this installs EPM for Windows. EPM for "
            f"Linux is a separate product with its own agent.")
    return agent, vm


def queue(db: Session, env: PovEnvironment, *, vm_name: str, asset: str,
          created_by: str = "") -> Job:
    """Queue one install on this POV's control-node agent.

    Nothing secret is written: the metadata carries the guest, the installer and the NAME
    of the variable the arguments will be bound to. They do not exist yet.
    """
    agent, vm = preflight(db, env, vm_name=vm_name, asset=asset)
    meta = agent_ansible_meta.run_meta(
        object(),
        description=f"Install EPM for Windows on {vm.name} for POV {env.name}",
        asset_backend=storage_service.active_backend(),
        run_kind="vm",
        transport="winrm",
        target_host=vm.private_ip,
        target_port=pov_guest_step.WINRM_PORT,
        target_label=vm.name or vm.platform_vm_id,
        asset=asset.strip(),
        # A var NAME, never the arguments or the key. `agent_ansible_bundle` sees this beside
        # `pov_environment_id` and builds them from THIS POV's tenant, refusing rather than
        # falling back.
        epmw_enrollment_var=ARGS_VAR,
        pov_environment_id=env.id,
        pov_vm_id=vm.platform_vm_id)
    job = job_service.create_job(
        db, job_type="agent_ansible", created_by=created_by,
        workgroup=env.workgroup, agent_id=agent.id, metadata=meta)
    logger.info("POV %s: queued EPM-W install on %s (job %s)", env.id, vm.name, job.id)
    return job
