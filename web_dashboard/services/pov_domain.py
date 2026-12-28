"""A domain for a cloud POV: a small domain controller of its own, promoted on demand.

A Skytap template ships a finished domain. A cloud POV is standalone VMs, so on one the
domain has to be BUILT, and this builds it on the guest the template marked with the
``domain-controller`` cell role (``pov_cell_roles``):

1. **Promote** that guest to the first controller of a new forest, with DNS
   (``builtin:pov-dc-promote``). The safe-mode password is generated and kept encrypted per POV.
2. **Make the POV's domain accounts** on it (``pov_ad_accounts.ensure_accounts``): the Domain
   Admin ``povdomadmin`` is the next step's bind login.
3. **Join every other Windows guest** (``builtin:pov-domain-join``): its DNS goes to the
   controller first, then it joins and reboots.
4. **Register the domain's directory in Password Safe**, with ``povdomadmin`` as its functional
   account. The directory is the one thing ``pov_ad_accounts`` asks for before it can vault.
5. **Hand over to ``pov_ad_accounts``**, which vaults and links the accounts.

It is a button on the POV, never part of Wire up: promotion reboots the guest and the whole
build takes several minutes, and a controller that failed to promote must not fail a Wire up
that is otherwise fine. A POV of the Skytap kind brings its own domain and does not use this.

Every stage records its marker the moment it finishes, so a second run does only what is
missing, and the Password Safe ids are recorded as soon as they exist (they are the only way
to delete them). Teardown removes the directory and its functional account; the controller
goes with the POV, so nothing is undone in AD.

The controller keeps no local accounts (promotion deletes them), so it is never prepared with
the functional or vendor account and never onboarded as a local-account system. See
``pov_windows_functional.is_domain_controller``.
"""
from __future__ import annotations

import logging
import re

from sqlalchemy.orm import Session

from ..database import PovEnvironment, PovEnvironmentVM
from . import (config_service, job_service, pov_ad_accounts, pov_credentials,
               pov_ps_bootstrap, ps_api_service)

logger = logging.getLogger(__name__)


class DomainBuildError(Exception):
    """The build cannot run. The message names the remedy."""


ROLE = "domain-controller"          # pov_cell_roles.DOMAIN_CONTROLLER, spelled once more
                                    # here only so this module imports without the cell module

ASSET_PROMOTE = "builtin:pov-dc-promote"
ASSET_JOIN = "builtin:pov-domain-join"

_SAFEMODE_FMT = "pov/{env_id}/dc_safemode_password"

# On the POV row's metadata, so there is no schema change.
_META_CONFIG = "domain_build"            # {"domain", "netbios", "dc": platform VM id}
_META_STATE = "domain_build_state"       # {"promoted": bool, "joined": [VM id],
                                         #  "directory": {"id": N, "fa_id": N}}

POLL_S = pov_ad_accounts.POLL_S
# A promotion is a forest creation plus a reboot plus Active Directory coming up; the play
# itself waits up to ten minutes for the last of those, so this is generous on purpose.
PROMOTE_TIMEOUT_S = 40 * 60
JOIN_TIMEOUT_S = 25 * 60

_NETBIOS_MAX = 15


# ── names ────────────────────────────────────────────────────────────────────

def default_domain(env: PovEnvironment) -> str:
    """A per-POV domain name: ``pov<8 characters of the POV id>.lab``.

    Two POVs never share a domain name, so a Password Safe tenant shared between them holds
    two directories rather than a clash. ``.lab`` is not ``.local``, which mDNS owns.
    """
    slug = re.sub(r"[^a-z0-9]", "", (env.id or "").lower().replace("povenv", ""))[:8]
    return f"pov{slug or 'lab'}.lab"


def netbios_name(domain: str) -> str:
    """The first label, upper case, cut to NetBIOS's fifteen characters."""
    return domain.split(".", 1)[0].upper()[:_NETBIOS_MAX]


def controller(db: Session, env: PovEnvironment) -> PovEnvironmentVM | None:
    """The guest playing the domain controller, if there is one that can be reached."""
    for vm in pov_ad_accounts.windows_guests(db, env):
        if (vm.cell_role or "") == ROLE:
            return vm
    return None


def members(db: Session, env: PovEnvironment, dc: PovEnvironmentVM) -> list:
    """Every other Windows guest: the ones that join."""
    return [g for g in pov_ad_accounts.windows_guests(db, env) if g is not dc]


# ── what is saved ────────────────────────────────────────────────────────────

def config(env: PovEnvironment) -> dict:
    raw = (env.metadata_dict or {}).get(_META_CONFIG)
    return raw if isinstance(raw, dict) else {}


def state(env: PovEnvironment) -> dict:
    raw = (env.metadata_dict or {}).get(_META_STATE)
    return raw if isinstance(raw, dict) else {}


def _set_meta(db: Session, env: PovEnvironment, key: str, value) -> None:
    meta = env.metadata_dict
    meta[key] = value
    env.metadata_dict = meta
    db.commit()


def _mark(db: Session, env: PovEnvironment, **changes) -> None:
    """Merge ``changes`` into the stage record and commit at once."""
    current = dict(state(env))
    current.update(changes)
    _set_meta(db, env, _META_STATE, current)


def configure(db: Session, env: PovEnvironment, *, domain: str = "") -> dict:
    """Fix the domain and its controller. Once promoted, the name cannot change: the forest
    already has it. Returns the saved configuration."""
    dc = controller(db, env)
    if dc is None:
        raise DomainBuildError(
            "This POV has no domain controller. Mark one Windows VM in its template with the "
            "domain-controller role, then create the POV again.")
    saved = config(env)
    wanted = str(domain or "").strip().lower() or saved.get("domain") or default_domain(env)
    if not pov_ad_accounts._DOMAIN_RE.match(wanted):
        raise DomainBuildError(
            "Type the domain's DNS name, such as pov1a2b3c4d.lab, or leave it blank for the "
            "default.")
    if state(env).get("promoted") and saved.get("domain") and wanted != saved["domain"]:
        raise DomainBuildError(
            f"The domain {saved['domain']} is already built on {dc.name}; it cannot be renamed. "
            f"Destroy the POV to start over.")
    cfg = {"domain": wanted, "netbios": netbios_name(wanted), "dc": str(dc.platform_vm_id)}
    _set_meta(db, env, _META_CONFIG, cfg)
    return cfg


def safemode_key(env_id: str) -> str:
    return _SAFEMODE_FMT.format(env_id=env_id)


def safemode_password(env: PovEnvironment) -> str:
    """The Directory Services Restore Mode password, one per POV. Generated with
    ``pov_credentials.generate_password`` so it passes the domain's complexity policy."""
    existing = config_service.get_opt(safemode_key(env.id))
    if existing:
        return existing
    value = pov_credentials.generate_password()
    config_service.set(safemode_key(env.id), value)
    return value


def describe(env: PovEnvironment) -> dict:
    cfg, st = config(env), state(env)
    return {"domain_build": {
        "domain": cfg.get("domain", ""), "default_domain": default_domain(env),
        "promoted": bool(st.get("promoted")),
        "joined": len(st.get("joined") or []),
        "directory": bool((st.get("directory") or {}).get("id")),
    }}


# ── the build ────────────────────────────────────────────────────────────────

async def _promote(db, env, dc, cfg, *, created_by, poll_s, log) -> None:
    safemode_password(env)
    try:
        job = pov_ad_accounts.queue_play(
            db, env, dc, asset=ASSET_PROMOTE,
            description=f"Promote {dc.name} to the domain controller of {cfg['domain']}",
            extra_vars={"pov_dc_domain": cfg["domain"], "pov_dc_netbios": cfg["netbios"]},
            secret_vars={"pov_dc_safemode_password": safemode_key(env.id)},
            created_by=created_by)
    except pov_ad_accounts.AdAccountError as exc:
        raise DomainBuildError(f"Could not start on {dc.name}: {exc}") from None
    log(f"Promoting {dc.name} to the first domain controller of {cfg['domain']}. It reboots; "
        f"this takes several minutes.")
    res = await pov_ad_accounts.wait_for(db, {"dc": (dc, job.id)}, poll_s=poll_s,
                                         timeout_s=PROMOTE_TIMEOUT_S, log=log)
    if "dc" in res:
        raise DomainBuildError(f"The domain was not created. {res['dc']}")
    _mark(db, env, promoted=True)


async def _join(db, env, dc, cfg, *, created_by, poll_s, log) -> list[str]:
    """Join each member not yet joined. Returns the problems; a member that fails does not
    stop the others."""
    problems: list[str] = []
    done = [str(v) for v in (state(env).get("joined") or [])]
    jobs = {}
    for vm in members(db, env, dc):
        if str(vm.platform_vm_id) in done:
            continue
        try:
            job = pov_ad_accounts.queue_play(
                db, env, vm, asset=ASSET_JOIN,
                description=f"Join {vm.name} to {cfg['domain']}",
                extra_vars={"pov_dom_domain": cfg["domain"], "pov_dom_dns": dc.private_ip,
                            "pov_dom_user": f"{pov_ad_accounts.ADMIN}@{cfg['domain']}"},
                secret_vars={"pov_dom_password": pov_ad_accounts.password_config_key(
                    env.id, pov_ad_accounts.ADMIN)},
                created_by=created_by)
        except pov_ad_accounts.AdAccountError as exc:
            problems.append(f"{vm.name}: not joined — {exc}")
            continue
        jobs[str(vm.platform_vm_id)] = (vm, job.id)
    if jobs:
        log(f"Joining {len(jobs)} server(s) to {cfg['domain']}; each reboots.")
        res = await pov_ad_accounts.wait_for(db, jobs, poll_s=poll_s,
                                             timeout_s=JOIN_TIMEOUT_S, log=log)
        finished = res.pop("_done", [])
        if finished:
            _mark(db, env, joined=sorted(set(done) | set(finished)))
        problems.extend(res.values())
    return problems


async def _register_directory(db, env, cfg, *, ps, log) -> None:
    """Password Safe's directory for this domain, bound as ``povdomadmin``.

    The functional account and the directory are recorded the moment each exists. A retry
    finds the directory by its domain name (``ensure_directory`` looks before it creates)
    and reuses the recorded functional account rather than minting a second.
    """
    tenant = ps.get("api")
    workgroup = ps.get("workgroup_id")
    if not workgroup:
        raise DomainBuildError("The Password Safe tenant names no workgroup to add the directory to.")
    saved = dict(state(env).get("directory") or {})
    fa_id = saved.get("fa_id")
    try:
        if not fa_id:
            platform = await ps_api_service.get_platform_id(pov_ps_bootstrap.AD_PLATFORM, tenant)
            fa_id = await ps_api_service.create_functional_account_on_platform(
                platform_id=int(platform),
                account_name=f"{pov_ad_accounts.ADMIN}@{cfg['domain']}",
                display_name=f"pov-{env.name}-ad",
                password=pov_ad_accounts.password(env, pov_ad_accounts.ADMIN),
                description=f"Created by the VM dashboard for POV {env.name}'s own domain.",
                tenant=tenant)
            saved["fa_id"] = int(fa_id)
            _mark(db, env, directory=saved)
        out = await ps_api_service.ensure_directory(
            workgroup=str(workgroup), domain=cfg["domain"], functional_account_id=int(fa_id),
            tenant=tenant)
    except (ps_api_service.PSApiError, ValueError) as exc:
        raise DomainBuildError(
            f"The directory for {cfg['domain']} could not be added to Password Safe: {exc}") from None
    saved["id"] = out.get("id")
    _mark(db, env, directory=saved)
    # The Setup tab and the readiness list read this one, so the directory is checked off in
    # both the moment it exists. Recorded after the ids above, which are the ones teardown needs.
    pov_ps_bootstrap.record(db, env, "directories", domain=cfg["domain"])
    log(f"Password Safe directory for {cfg['domain']} "
        f"{'created' if out.get('created') else 'already there'}.")


async def build(db: Session, env: PovEnvironment, *, ps: dict, domain: str = "", log=None,
                created_by: str = "", poll_s: float = POLL_S) -> dict:
    """Promote, join, register, then vault. Returns ``{"domain", "problems": [...]}``; raises
    :class:`DomainBuildError` only when a stage the rest depend on did not finish."""
    def _log(line: str) -> None:
        if log:
            log(line)

    if not ps:
        raise DomainBuildError("This POV names no Password Safe tenant.")
    cfg = configure(db, env, domain=domain)
    dc = controller(db, env)
    if dc is None:  # configure() just found one; this is the type checker's guard
        raise DomainBuildError("This POV has no domain controller.")
    problems: list[str] = []

    if not state(env).get("promoted"):
        await _promote(db, env, dc, cfg, created_by=created_by, poll_s=poll_s, log=_log)
    else:
        _log(f"{dc.name} is already the controller of {cfg['domain']}.")

    try:
        await pov_ad_accounts.ensure_accounts(db, env, dc, cfg["domain"], created_by=created_by,
                                              poll_s=poll_s, log=_log)
    except pov_ad_accounts.AdAccountError as exc:
        raise DomainBuildError(str(exc)) from None

    problems.extend(await _join(db, env, dc, cfg, created_by=created_by, poll_s=poll_s, log=_log))

    if not (state(env).get("directory") or {}).get("id"):
        await _register_directory(db, env, cfg, ps=ps, log=_log)

    # The accounts panel is pre-filled, keeping any accounts a person already listed.
    entries = (pov_ad_accounts.config(env).get("entries")) or []
    try:
        pov_ad_accounts.configure(db, env, domain=cfg["domain"], dc_vm=cfg["dc"], entries=entries)
        result = await pov_ad_accounts.run(db, env, ps=ps, log=_log, created_by=created_by,
                                           poll_s=poll_s)
        problems.extend(result["problems"])
    except pov_ad_accounts.AdAccountError as exc:
        problems.append(f"Domain accounts: {exc}")
    return {"domain": cfg["domain"], "problems": problems}


async def run_job(job_id: str, meta: dict) -> None:
    """The ``pov_env_domain`` job."""
    from ..database import SessionLocal
    from . import pov_env_service, pov_wireup

    db = SessionLocal()
    try:
        env = pov_env_service.get(db, meta.get("environment_id", ""))
        if env is None:
            job_service.set_failed(db, job_id, "the POV environment row is gone")
            return

        def _log(line: str) -> None:
            job_service.append_job_log(db, job_id, line)

        try:
            ps = await pov_wireup.ps_context(db, env)
            result = await build(db, env, ps=ps, domain=str(meta.get("domain") or ""), log=_log,
                                 created_by=str(meta.get("created_by") or ""))
        except (DomainBuildError, pov_wireup.WireupError) as exc:
            job_service.set_failed(db, job_id, str(exc))
            return
        for problem in result["problems"]:
            _log(f"PROBLEM: {problem}")
        summary = f"Domain {result['domain']} is built."
        if result["problems"]:
            job_service.set_failed(
                db, job_id, f"{summary} {len(result['problems'])} step(s) did not finish: "
                            + " | ".join(result["problems"][:3]))
        else:
            _log(summary)
            job_service.set_completed(db, job_id, {"summary": summary})
    finally:
        db.close()


async def cleanup(db: Session, env: PovEnvironment, *, ps: dict | None) -> str:
    """Remove the directory and its functional account from Password Safe, forget the
    safe-mode password and clear the records. Never raises. Runs AFTER
    ``pov_ad_accounts.cleanup``: Password Safe refuses to delete a directory that still holds
    accounts."""
    saved = dict(state(env).get("directory") or {})
    line = ""
    if saved.get("id") or saved.get("fa_id"):
        if not ps:
            line = ("The domain's Password Safe directory could not be removed (no tenant "
                    "resolved); delete it and its functional account by hand.")
        else:
            tenant, left = ps.get("api"), []
            if saved.get("id"):
                try:
                    await ps_api_service.delete_directory(int(saved["id"]), tenant=tenant)
                except Exception:  # noqa: BLE001
                    logger.warning("POV %s: deleting directory %s failed", env.id, saved["id"],
                                   exc_info=True)
                    left.append("directory")
            if saved.get("fa_id") and "directory" not in left:
                try:
                    await ps_api_service.delete_functional_account(int(saved["fa_id"]),
                                                                    tenant=tenant)
                except Exception:  # noqa: BLE001
                    logger.warning("POV %s: deleting functional account %s failed", env.id,
                                   saved["fa_id"], exc_info=True)
                    left.append("functional account")
            elif saved.get("fa_id"):
                left.append("functional account")
            line = ("Removed the domain's directory and functional account from Password Safe."
                    if not left else
                    f"Could not remove the domain's {' and '.join(left)} from Password Safe; "
                    f"delete it by hand.")
    meta = env.metadata_dict
    for key in (_META_CONFIG, _META_STATE):
        meta.pop(key, None)
    env.metadata_dict = meta
    db.commit()
    pov_ps_bootstrap.forget(db, env, "directories")
    try:
        config_service.delete(safemode_key(env.id))
    except Exception:  # noqa: BLE001 - never fail a teardown over housekeeping
        logger.warning("POV %s: could not clear the safe-mode password", env.id, exc_info=True)
    return line
