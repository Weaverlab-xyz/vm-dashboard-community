"""Activating the EPM for Linux agent on a POV guest, against the CUSTOMER's site.

The Endpoint tab (``api/pov_epml``) lists the packages the customer's EPM-L site has built.
This is the other half: take a Linux guest that already carries the agent package and
register it with that site.

Three decisions, each of which removes a way to get this wrong:

**The token is minted per run and is never stored.** An installation token lives for hours
(30 minutes to a day) and activates *any* host against the site it came from. So nothing
here keeps one: the job row names only the play variable it will be bound to, and
``agent_ansible_bundle`` mints the value at the moment the control-node agent fetches the
sealed bundle. It never reaches the database, the job output (it is in the scrub set) or a
browser. Contrast ``pov_entitle_agent``, which has to store its token because Entitle
returns one only at creation.

**A POV run can only mint from its own tenant.** ``ansible_credentials.resolve`` falls back
to the install's own EPM-L settings when it is given no target, and for a POV that fall-back
is the dangerous direction: it would register a customer's host against *our* demo site and
report success. So :func:`target_for_env` either returns the POV's tenant or raises; there is
no path through this module that reads the install's ``epml_*`` settings.

**No new agent verb, no image rebuild, no new grant mechanism.** Delivery is
``agent_ansible`` on the POV's control node, the guest is chosen and opened up through
``pov_guest_step`` (its opt-in list is what the broker's policy grants), and the play is a
built-in one that needs no storage backend. This module only adds the tenant and the token.

**Installing is opt-in, and the URL is treated like the token.** By default the play
registers a package that is already on the guest and refuses, with what to do, when it is not.
With ``install`` it also fetches the package from the customer's site. The package list
carries a pre-signed download URL (good for about thirty minutes), so it is handled the way
the token is: the job row names only the variable it is bound to, the URLs are fetched from
THIS POV's tenant when the agent fetches the bundle, and each one is in the scrub set. The
play, not the dashboard, picks the file that matches the guest's package manager and
architecture, because only the guest knows them.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ..database import Job, PovEnvironment
from . import (agent_ansible_meta, bt_tenant_service, epml_service, job_service,
               pov_guest_step)

logger = logging.getLogger(__name__)


class PovEpmlError(Exception):
    """A refusal carrying the remedy, not just the cause."""


# The built-in play (``services/builtin_playbooks/pov-epml-activate.yml``) and the variable
# it reads the token from. The NAME travels in the job row; the value is minted at bundle
# assembly, for the shortest life the API allows (``ansible_credentials.POV_TOKEN_MINUTES``). Kept in step with the play by ``tests/test_pov_epml_activation.py``.
ASSET = "builtin:pov-epml-activate"
TOKEN_VAR = "epml_installation_token"
# The play variable the candidate packages are bound to when the run installs one.
PACKAGE_VAR = "epml_packages"

# The package kinds the play can install. Anything else the site builds is not offered, so a
# new artefact type is never handed to a package manager.
INSTALLABLE_SUFFIXES = (".rpm", ".deb")

def target_for_env(db: Session, env: PovEnvironment | str):
    """This POV's customer-site ``Target``, or a :class:`PovEpmlError` naming what is missing.

    Takes the row or its id, because the caller that has only an id (the bundle assembler,
    which reads it off job metadata) should not have to load the row first.
    """
    if isinstance(env, str):
        from . import pov_env_service
        found = pov_env_service.get(db, env)
        if found is None:
            raise PovEpmlError(f"POV environment {env!r} no longer exists.")
        env = found
    if not env.epml_tenant_id:
        raise PovEpmlError(
            "this POV has no EPM for Linux tenant, so there is no customer site to mint an "
            "installation token from. Choose one on the Setup tab, and register it first "
            "under BeyondTrust tenants. This dashboard's own EPM-L settings are never used "
            "for a POV.")
    try:
        tenant = bt_tenant_service.resolve(db, "epml", env.epml_tenant_id)
        return epml_service.target_from_tenant(tenant)
    except (bt_tenant_service.BTTenantError, epml_service.EpmlError) as exc:
        raise PovEpmlError(
            f"this POV's EPM for Linux tenant could not be used: {exc}") from None


async def package_candidates(target) -> list[dict]:
    """The installable packages on the customer's site: ``file``, ``arch`` and ``link``.

    The ``link`` is a pre-signed URL, so the caller must scrub it and must never persist it.
    Raises :class:`PovEpmlError` rather than returning an empty list, because "install the
    agent" with nothing to install is a refusal an operator can act on (build one on the
    customer's site), not a play that fails halfway.
    """
    try:
        packages = await epml_service.list_packages(target)
    except epml_service.EpmlError as exc:
        raise PovEpmlError(
            f"could not list the packages on this POV's EPM for Linux site: {exc}") from None
    out = [{"file": str(p.get("file") or ""), "arch": str(p.get("arch") or ""),
            "link": str(p.get("link") or "")}
           for p in packages
           if str(p.get("file") or "").lower().endswith(INSTALLABLE_SUFFIXES)
           and p.get("link")]
    if not out:
        raise PovEpmlError(
            "this POV's EPM for Linux site has no installable (.rpm or .deb) agent packages "
            "built yet. Build one on the customer's site, then try again; the Endpoint tab "
            "lists what it has.")
    return out


def preflight(db: Session, env: PovEnvironment, *, vm_name: str):
    """``(agent, vm)`` for a runnable activation, or a refusal naming the remedy.

    Cheapest-and-most-likely-wrong first: the tenant (one Setup choice) before the guest
    plumbing, and Linux before the login, so a refusal never names a later problem an
    operator cannot see yet.
    """
    target_for_env(db, env)
    try:
        agent, vm = pov_guest_step.preflight(db, env, vm_name=vm_name, asset=ASSET)
    except pov_guest_step.GuestStepError as exc:
        raise PovEpmlError(str(exc)) from None
    if vm.guest_os != "linux":
        raise PovEpmlError(
            f"{vm.name} is not a Linux guest, and this activates EPM for Linux. EPM for "
            f"Windows is a separate product with its own agent.")
    return agent, vm


def queue(db: Session, env: PovEnvironment, *, vm_name: str, install: bool = False,
          created_by: str = "") -> Job:
    """Queue one activation on this POV's control-node agent, installing first if asked.

    Nothing secret is written: the metadata carries the guest, the play, and the variable
    the token will be bound to. The token does not exist yet.
    """
    agent, vm = preflight(db, env, vm_name=vm_name)

    meta = agent_ansible_meta.run_meta(
        object(),
        description=(f"{'Install and activate' if install else 'Activate'} EPM for Linux on "
                     f"{vm.name} for POV {env.name}"),
        # Built-in play: nothing to fetch from storage.
        asset_backend="",
        run_kind="vm",
        transport="ssh",
        target_host=vm.private_ip,
        target_port=pov_guest_step.SSH_PORT,
        target_label=vm.name or vm.platform_vm_id,
        asset=ASSET,
        # A var NAME, never a token. `agent_ansible_bundle` sees this beside
        # `pov_environment_id` and mints from THIS POV's tenant, refusing rather than
        # falling back to the install's own.
        epml_token_var=TOKEN_VAR,
        # Likewise a NAME. The candidates, with their pre-signed URLs, are fetched at bundle
        # assembly; nothing about them is stored.
        epml_package_var=PACKAGE_VAR if install else "",
        pov_environment_id=env.id,
        pov_vm_id=vm.platform_vm_id)

    job = job_service.create_job(
        db, job_type="agent_ansible", created_by=created_by,
        workgroup=env.workgroup, agent_id=agent.id, metadata=meta)
    logger.info("POV %s: queued EPM-L activation on %s (job %s)", env.id, vm.name, job.id)
    return job
