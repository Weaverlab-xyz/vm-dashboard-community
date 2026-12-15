"""The vendor account on each POV guest, vaulted in Password Safe.

A POV's third-party vendor should reach a guest through PRA without ever seeing a password,
and without being handed the guest's administrator. So the wire-up gives each guest a
dedicated local account (:data:`ACCOUNT`, local admin on Windows, sudo on Linux) and makes
**Password Safe the only vault** for it:

1. **Create it on the guest.** A built-in play per OS (``builtin:pov-vendor-account-windows``
   over WinRM, ``builtin:pov-vendor-account-linux`` over SSH) runs from the POV's control-node
   agent. One password per POV, generated once and stored encrypted at
   :func:`password_config_key`; only the var NAME reaches the job row.
2. **Vault it.** :func:`vault_vm` adds it as a second managed account on the guest's existing
   Password Safe managed system, auto-managed, so the system's functional account rotates it.
3. ``pov_pra_ps_link`` then matches PRA's Password Safe accounts on this account's name and
   grants ONLY these to the vendor policy (inject, never checkout) and to each jump item.

What was done is recorded on the POV row's metadata keyed by platform VM id, so no schema
change is needed and teardown can read it. The Password Safe account id is written the moment
it exists: a blank id is how a retry creates a second account.

Nothing here replaces the admin account the wire-up already onboards. That one stays
presenter-only: it is never granted to the vendor policy.
"""
from __future__ import annotations

import asyncio
import logging
import time

from sqlalchemy.orm import Session

from ..database import Job, PovEnvironment, PovEnvironmentVM
from . import (agent_ansible_meta, config_service, job_service, pov_credentials,
               pov_windows_functional, ps_api_service)

logger = logging.getLogger(__name__)


class VendorCredentialError(Exception):
    """A guest could not be given the vendor account. The message names the remedy."""


# The local account's name. Also what ``pov_pra_ps_link`` matches PRA's Password Safe account
# on, so there is exactly one definition. Lowercase, short, not a reserved name.
ACCOUNT = "povvendor"

ASSET_WINDOWS = "builtin:pov-vendor-account-windows"
ASSET_LINUX = "builtin:pov-vendor-account-linux"

USER_VAR = "pov_vendor_user"
PASSWORD_VAR = "pov_vendor_password"

WINRM_PORT = 5985
SSH_PORT = 22

_PASSWORD_FMT = "pov/{env_id}/vendor_account_password"

# On the POV row's metadata, keyed by platform VM id.
_META_READY = "vendor_account_ready"        # list of VM ids: the account exists on the guest
_META_PS = "vendor_ps_accounts"             # {VM id: Password Safe managed account id}

POLL_S = 10
TIMEOUT_S = 15 * 60

FAMILIES = ("linux", "windows")


# ── whether this applies, and to which guests ────────────────────────────────

def wanted(env: PovEnvironment) -> bool:
    """A vendor account is only worth making where Password Safe will vault it."""
    return bool(env.ps_tenant_id)


def guests(db: Session, env: PovEnvironment) -> list:
    """Every reachable guest of a known OS, by name."""
    return [r for r in (db.query(PovEnvironmentVM)
                          .filter(PovEnvironmentVM.environment_id == env.id)
                          .order_by(PovEnvironmentVM.name).all())
            if r.guest_os in FAMILIES and (r.private_ip or "").strip()
            and (r.platform_vm_id or "")]


def prepare_guests(db: Session, env: PovEnvironment) -> list:
    """The guests that get the local vendor account: every one but the domain controller,
    whose local accounts promotion deletes. The directory vendor account, ``povadvendor``,
    is the domain's, made by ``services/pov_ad_accounts``. :func:`guests` still lists the
    controller, because it is also the control node's address grant."""
    return [r for r in guests(db, env) if (r.cell_role or "") != "domain-controller"]


def targets(db: Session, env: PovEnvironment, family: str) -> list[str]:
    """Addresses of this POV's guests of ``family``, for the control node's grant.

    Empty when :func:`wanted` is false, so a POV with no Password Safe tenant widens no
    policy. Bounded to this POV and to the one family.
    """
    if not wanted(env):
        return []
    return sorted({r.private_ip.strip() for r in guests(db, env) if r.guest_os == family})


# ── the password ─────────────────────────────────────────────────────────────

def password_config_key(env_id: str) -> str:
    return _PASSWORD_FMT.format(env_id=env_id)


def password(env: PovEnvironment) -> str:
    """This POV's vendor account password, generated once and remembered.

    ``pov_credentials.generate_password`` and not ``pov_share.generate_password``: the
    latter has no symbols and can miss a required class, so it fails Windows' complexity
    policy.
    """
    key = password_config_key(env.id)
    existing = config_service.get_opt(key)
    if existing:
        return existing
    value = pov_credentials.generate_password()
    config_service.set(key, value)
    return value


def forget_password(env: PovEnvironment) -> None:
    try:
        config_service.delete(password_config_key(env.id))
    except Exception:  # noqa: BLE001 - never fail a teardown over housekeeping
        logger.warning("POV %s: could not clear the vendor account password", env.id,
                       exc_info=True)


# ── what was done, per guest ─────────────────────────────────────────────────

def ready(env: PovEnvironment, vm: PovEnvironmentVM) -> bool:
    raw = (env.metadata_dict or {}).get(_META_READY) or []
    return str(vm.platform_vm_id) in [str(v) for v in raw]


def mark_ready(db: Session, env: PovEnvironment, vm: PovEnvironmentVM) -> None:
    meta = env.metadata_dict
    ids = {str(v) for v in (meta.get(_META_READY) or [])}
    ids.add(str(vm.platform_vm_id))
    meta[_META_READY] = sorted(ids)
    env.metadata_dict = meta
    db.commit()


def ps_account_id(env: PovEnvironment, vm: PovEnvironmentVM) -> int:
    """The vendor account's Password Safe id for this guest, or 0."""
    raw = ((env.metadata_dict or {}).get(_META_PS) or {})
    try:
        return int(raw.get(str(vm.platform_vm_id)) or 0)
    except (TypeError, ValueError, AttributeError):
        return 0


def _record_ps_account(db: Session, env: PovEnvironment, vm: PovEnvironmentVM,
                       account_id: int) -> None:
    meta = env.metadata_dict
    mapping = dict(meta.get(_META_PS) or {})
    mapping[str(vm.platform_vm_id)] = int(account_id)
    meta[_META_PS] = mapping
    env.metadata_dict = meta
    db.commit()


def vaulted_count(env: PovEnvironment) -> int:
    """How many guests have a vendor account in Password Safe. What the setup ladder judges
    the step by: an artifact count, never a job status."""
    raw = ((env.metadata_dict or {}).get(_META_PS) or {})
    return len(raw) if isinstance(raw, dict) else 0


def clear_records(db: Session, env: PovEnvironment) -> None:
    meta = env.metadata_dict
    for key in (_META_READY, _META_PS):
        meta.pop(key, None)
    env.metadata_dict = meta
    db.commit()


# ── creating it on the guest ─────────────────────────────────────────────────

def _asset_for(family: str) -> str:
    return ASSET_WINDOWS if family == "windows" else ASSET_LINUX


def queue_prepare(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *,
                  created_by: str = "") -> Job:
    """Queue the built-in play on one guest. Returns the job."""
    try:
        # The same control-node checks the Windows functional account makes: an agent that
        # can run Config Management, a login for the guest, and an address the agent's
        # policy was actually granted.
        agent = pov_windows_functional.preflight(db, env, vm)
    except pov_windows_functional.FunctionalPrepError as exc:
        raise VendorCredentialError(str(exc)) from None
    password(env)   # generated before the job exists, so the bundle fetch can resolve it
    windows = vm.guest_os == "windows"
    meta = agent_ansible_meta.run_meta(
        object(),
        description=f"Create the vendor account on {vm.name} for POV {env.name}",
        asset_backend="",
        run_kind="vm",
        transport="winrm" if windows else "ssh",
        target_host=vm.private_ip,
        target_port=WINRM_PORT if windows else SSH_PORT,
        target_label=vm.name or vm.platform_vm_id,
        asset=_asset_for(vm.guest_os),
        extra_vars={USER_VAR: ACCOUNT},
        # The var NAME and a config key, never the password.
        secret_vars={PASSWORD_VAR: password_config_key(env.id)},
        pov_environment_id=env.id,
        pov_vm_id=vm.platform_vm_id)
    job = job_service.create_job(
        db, job_type="agent_ansible", created_by=created_by,
        workgroup=env.workgroup, agent_id=agent.id, metadata=meta)
    logger.info("POV %s: queued the vendor account on %s (job %s)", env.id, vm.name, job.id)
    return job


async def ensure_prepared(db: Session, env: PovEnvironment, *, log=None,
                          created_by: str = "", poll_s: float = POLL_S,
                          timeout_s: float = TIMEOUT_S) -> dict:
    """Give every guest the account. Returns ``{vm name: problem}``.

    Queues one run per guest, then waits for all of them by reading their job rows. A guest
    that fails is a problem RETURNED, never raised: the rest carry on.
    """
    def _log(line: str) -> None:
        if log:
            log(line)

    problems, jobs = {}, {}
    for vm in prepare_guests(db, env):
        if ready(env, vm):
            continue
        try:
            jobs[vm.id] = (vm, queue_prepare(db, env, vm, created_by=created_by).id)
        except VendorCredentialError as exc:
            problems[vm.name] = str(exc)
            _log(f"{vm.name}: could not create the {ACCOUNT} account: {exc}")
    if jobs:
        _log(f"Creating the local {ACCOUNT} account on {len(jobs)} guest(s); Password Safe "
             f"vaults it and PRA injects it for the vendor.")

    deadline = time.monotonic() + timeout_s
    while jobs:
        db.expire_all()
        for row_id, (vm, job_id) in list(jobs.items()):
            job = job_service.get_job(db, job_id)
            status = job.status if job is not None else "gone"
            if status in job_service.ACTIVE_STATUSES:
                continue
            del jobs[row_id]
            if status == "completed":
                mark_ready(db, env, vm)
                _log(f"{vm.name}: {ACCOUNT} is ready.")
            else:
                reason = ((job.error_message if job is not None else "") or status)
                problems[vm.name] = f"the run that creates {ACCOUNT} {status}: {reason}"
                _log(f"{vm.name}: could not create {ACCOUNT} (job {job_id}, {status}).")
        if not jobs:
            break
        if time.monotonic() >= deadline:
            for vm, job_id in jobs.values():
                problems[vm.name] = (f"the run that creates {ACCOUNT} (job {job_id}) was "
                                     f"still waiting after {int(timeout_s // 60)} minutes. "
                                     f"Wire the POV again once it finishes.")
            break
        await asyncio.sleep(poll_s)
    return problems


# ── vaulting it ──────────────────────────────────────────────────────────────

async def vault_vm(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *, ps: dict,
                   problems: dict | None = None) -> str:
    """Add the vendor account to this guest's Password Safe managed system. A log line.

    Skipped with a NAMED reason, never silently: a guest that never got the account, or was
    never onboarded, has nothing to vault, and "skipped" is not "failed" in the wire-up's
    own gate, so the line is what an operator reads.
    """
    if ps_account_id(env, vm):
        return f"{vm.name}: {ACCOUNT} already in Password Safe."
    if not vm.ps_managed_system_id:
        return (f"{vm.name}: skipped the vendor account — this guest is not a Password Safe "
                f"managed system.")
    if not ready(env, vm):
        why = (problems or {}).get(vm.name) or f"{ACCOUNT} was not created on it"
        return f"{vm.name}: skipped the vendor account — {why}"
    try:
        account_id = await ps_api_service.create_managed_account(
            int(vm.ps_managed_system_id), ACCOUNT, password(env), tenant=ps.get("api"))
    except Exception as exc:  # noqa: BLE001
        logger.warning("POV %s: vaulting %s for %s failed", env.id, ACCOUNT, vm.name,
                       exc_info=True)
        return f"{vm.name}: vendor account FAILED to vault in Password Safe — {exc}"
    # Recorded before anything else can fail: the id is the only way to delete it.
    _record_ps_account(db, env, vm, account_id)
    return f"{vm.name}: vendor account {ACCOUNT} vaulted in Password Safe (account {account_id})."


async def cleanup(db: Session, env: PovEnvironment, *, ps: dict | None) -> str:
    """Delete the vendor accounts this POV vaulted, then forget the password. Never raises.

    Best-effort and BEFORE the managed systems come off (deleting a system removes its
    accounts anyway; this just covers the ones that outlive a failed off-board).
    """
    raw = ((env.metadata_dict or {}).get(_META_PS) or {})
    ids = [int(v) for v in raw.values()] if isinstance(raw, dict) else []
    line = ""
    if ids and ps:
        failed = 0
        for account_id in ids:
            try:
                await ps_api_service.delete_managed_account(account_id, tenant=ps.get("api"))
            except Exception:  # noqa: BLE001
                logger.warning("POV %s: deleting vendor account %s failed", env.id,
                               account_id, exc_info=True)
                failed += 1
        line = (f"Removed {len(ids) - failed} vendor account(s) from Password Safe"
                + (f"; {failed} could not be and are left for the managed system's removal."
                   if failed else "."))
    elif ids:
        line = (f"{len(ids)} vendor account(s) could not be removed from Password Safe "
                f"(no tenant resolved); they go with their managed systems.")
    clear_records(db, env)
    forget_password(env)
    return line
