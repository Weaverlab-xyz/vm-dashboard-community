"""Active Directory accounts vaulted in Password Safe and linked to a POV's Windows servers.

A POV with a domain controller usually wants its servers reached with DOMAIN accounts, not each
box's local ones. This puts two kinds of account into Password Safe's directory and links them to
the POV's Windows guests:

* **The POV's own accounts.** :data:`VENDOR` (an ordinary domain user, linked to every member
  server and made a local administrator on each) and :data:`ADMIN` (a Domain Admin, linked to the
  domain controller only). The dashboard CREATES both on the DC with a built-in play, with one
  generated password each, stored encrypted per POV.
* **Accounts a person names.** An entry such as ``jsmith | web01, app01 | admin`` vaults an
  account that ALREADY exists in the domain and links it to just those guests. The dashboard
  never creates, resets or deletes one of these in AD, and adds it to a server's local
  Administrators only when the entry says ``admin`` (never on the domain controller, where that
  would make it a domain administrator).

The domain, the controller and the entries are typed once on the POV and kept on its metadata
(no schema change). Running it is a button, not part of Wire up: it needs the domain's directory
set up in Password Safe first, which is its own step with its own credentials.

Everything done is recorded by name and id, so a second run only does what is missing, and
teardown deletes the Password Safe accounts. The domain controller is destroyed with the POV, so
nothing is cleaned up in AD.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time

from sqlalchemy.orm import Session

from ..database import Job, PovEnvironment, PovEnvironmentVM
from . import (agent_ansible_meta, config_service, job_service, pov_credentials,
               pov_windows_functional, ps_api_service)

logger = logging.getLogger(__name__)


class AdAccountError(Exception):
    """The request cannot run. The message names the remedy."""


VENDOR = "povadvendor"
ADMIN = "povdomadmin"

ASSET_ACCOUNTS = "builtin:pov-ad-accounts"
ASSET_LOCAL_ADMIN = "builtin:pov-ad-local-admin"

WINRM_PORT = 5985

MAX_ENTRIES = 20
MAX_SYSTEMS = 20

# What an account or a DNS name may be made of. Strict on purpose: these end up as play inputs.
_ACCOUNT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$")

_PASSWORD_FMT = "pov/{env_id}/ad_{who}_password"

# On the POV row's metadata.
_META_CONFIG = "ad_accounts_config"       # {"domain", "dc", "entries": [...]}
_META_ACCOUNTS_READY = "ad_accounts_ready"  # the DC play has run
_META_LOCAL_ADMIN = "ad_local_admin_ready"  # {VM id: [account, ...]} already made local admin
_META_PS = "ad_ps_accounts"               # {account (lower): {"id": N, "linked": [VM id, ...]}}

POLL_S = 10
TIMEOUT_S = 15 * 60


# ── what a person typed ──────────────────────────────────────────────────────

def sam_name(raw: str) -> str:
    """``DOM\\jsmith``, ``jsmith@dom`` and ``jsmith`` are all ``jsmith``."""
    who = str(raw or "").strip()
    who = who.rsplit("\\", 1)[-1]
    who = who.split("@", 1)[0]
    return who.strip()


def parse_entries(text: str) -> list[dict]:
    """``account | system, system | admin`` per line. Blank lines and ``#`` comments skipped."""
    entries = []
    for number, line in enumerate(str(text or "").splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 2 or len(parts) > 3:
            raise AdAccountError(
                f"Line {number}: write it as  account | system, system | admin  "
                f"(the last part is optional).")
        flag = parts[2].casefold() if len(parts) == 3 else ""
        if flag not in ("", "admin", "local-admin", "local_admin"):
            raise AdAccountError(f"Line {number}: the last part can only be 'admin'.")
        entries.append({"account": parts[0],
                        "systems": [s.strip() for s in parts[1].split(",") if s.strip()],
                        "local_admin": bool(flag)})
    return entries


def format_entries(entries: list[dict]) -> str:
    return "\n".join(
        f"{e['account']} | {', '.join(e['systems'])}" + (" | admin" if e.get("local_admin") else "")
        for e in entries)


def windows_guests(db: Session, env: PovEnvironment) -> list:
    return [r for r in (db.query(PovEnvironmentVM)
                          .filter(PovEnvironmentVM.environment_id == env.id)
                          .order_by(PovEnvironmentVM.name).all())
            if r.guest_os == "windows" and (r.private_ip or "").strip()
            and (r.platform_vm_id or "")]


def validate(db: Session, env: PovEnvironment, *, domain: str, dc_vm: str,
             entries: list[dict]) -> dict:
    """The cleaned configuration, or an :class:`AdAccountError` saying what to change."""
    domain = str(domain or "").strip().lower()
    if not _DOMAIN_RE.match(domain):
        raise AdAccountError("Type the domain's DNS name, such as corp.example.com.")
    guests = {g.name.casefold(): g for g in windows_guests(db, env)}
    dc = next((g for g in guests.values() if str(g.platform_vm_id) == str(dc_vm or "")), None)
    if dc is None:
        raise AdAccountError("Choose the domain controller from this POV's Windows servers.")
    if len(entries) > MAX_ENTRIES:
        raise AdAccountError(f"At most {MAX_ENTRIES} accounts; this has {len(entries)}.")
    clean, seen = [], set()
    for e in entries:
        account = sam_name(e.get("account"))
        if not _ACCOUNT_RE.match(account):
            raise AdAccountError(
                f"{e.get('account')!r} is not an account name: letters, digits, dot, dash "
                f"and underscore only.")
        if account.casefold() in (VENDOR, ADMIN):
            raise AdAccountError(f"{account} is one of this POV's own accounts; it is made "
                                 f"for you and cannot be listed.")
        if account.casefold() in seen:
            raise AdAccountError(f"{account} is listed twice.")
        seen.add(account.casefold())
        names = list(dict.fromkeys(str(s).strip() for s in (e.get("systems") or []) if str(s).strip()))
        if not names or len(names) > MAX_SYSTEMS:
            raise AdAccountError(f"{account}: name between 1 and {MAX_SYSTEMS} systems.")
        unknown = [n for n in names if n.casefold() not in guests]
        if unknown:
            raise AdAccountError(
                f"{account}: {', '.join(unknown)} is not a Windows server of this POV "
                f"(they are {', '.join(sorted(g.name for g in guests.values())) or 'none yet'}).")
        local_admin = bool(e.get("local_admin"))
        if local_admin and any(guests[n.casefold()] is dc for n in names):
            raise AdAccountError(
                f"{account}: local admin on the domain controller would make it a domain "
                f"administrator. Drop 'admin' or drop {dc.name}.")
        clean.append({"account": account,
                      "systems": [guests[n.casefold()].name for n in names],
                      "local_admin": local_admin})
    return {"domain": domain, "dc": str(dc.platform_vm_id), "entries": clean}


def configure(db: Session, env: PovEnvironment, *, domain: str, dc_vm: str,
              entries: list[dict]) -> dict:
    cfg = validate(db, env, domain=domain, dc_vm=dc_vm, entries=entries)
    meta = env.metadata_dict
    meta[_META_CONFIG] = cfg
    env.metadata_dict = meta
    db.commit()
    return cfg


def config(env: PovEnvironment) -> dict:
    raw = (env.metadata_dict or {}).get(_META_CONFIG)
    return raw if isinstance(raw, dict) else {}


# ── passwords ────────────────────────────────────────────────────────────────

def password_config_key(env_id: str, who: str) -> str:
    return _PASSWORD_FMT.format(env_id=env_id, who="vendor" if who == VENDOR else "admin")


def password(env: PovEnvironment, who: str) -> str:
    """One generated password per POV account. ``pov_credentials.generate_password`` and not
    ``pov_share``'s, which can miss a class and fail the domain's complexity policy."""
    key = password_config_key(env.id, who)
    existing = config_service.get_opt(key)
    if existing:
        return existing
    value = pov_credentials.generate_password()
    config_service.set(key, value)
    return value


def forget_passwords(env: PovEnvironment) -> None:
    for who in (VENDOR, ADMIN):
        try:
            config_service.delete(password_config_key(env.id, who))
        except Exception:  # noqa: BLE001 - never fail a teardown over housekeeping
            logger.warning("POV %s: could not clear the %s password", env.id, who, exc_info=True)


# ── what was done ────────────────────────────────────────────────────────────

def _ps_map(env: PovEnvironment) -> dict:
    raw = (env.metadata_dict or {}).get(_META_PS)
    return raw if isinstance(raw, dict) else {}


def ps_account_id(env: PovEnvironment, account: str) -> int:
    try:
        return int((_ps_map(env).get(account.casefold()) or {}).get("id") or 0)
    except (TypeError, ValueError, AttributeError):
        return 0


def linked(env: PovEnvironment, account: str) -> list[str]:
    return [str(v) for v in ((_ps_map(env).get(account.casefold()) or {}).get("linked") or [])]


def vaulted_count(env: PovEnvironment) -> int:
    return len(_ps_map(env))


def exposed(env: PovEnvironment) -> dict[str, list[str]]:
    """``{account (lower case): [platform VM ids]}`` the vendor may be offered through PRA.

    The POV's vendor account and the accounts a person listed, each only where Password Safe
    linked it. NEVER :data:`ADMIN`: the Domain Admin stays presenter-only, like a guest's own
    admin account.
    """
    names = [VENDOR] + [e["account"] for e in (config(env).get("entries") or [])]
    out = {}
    for name in names:
        ids = linked(env, name)
        if ids:
            out[name.casefold()] = ids
    return out


def exposed_count(env: PovEnvironment) -> int:
    """How many (account, server) pairs :func:`exposed` offers."""
    return sum(len(v) for v in exposed(env).values())


def link_count(env: PovEnvironment) -> int:
    return sum(len((v or {}).get("linked") or []) for v in _ps_map(env).values())


def _record_account(db: Session, env: PovEnvironment, account: str, account_id: int) -> None:
    meta = env.metadata_dict
    mapping = dict(meta.get(_META_PS) or {})
    mapping[account.casefold()] = {"id": int(account_id), "linked": []}
    meta[_META_PS] = mapping
    env.metadata_dict = meta
    db.commit()


def _record_link(db: Session, env: PovEnvironment, account: str, vm: PovEnvironmentVM) -> None:
    meta = env.metadata_dict
    mapping = dict(meta.get(_META_PS) or {})
    row = dict(mapping.get(account.casefold()) or {})
    ids = {str(v) for v in (row.get("linked") or [])}
    ids.add(str(vm.platform_vm_id))
    row["linked"] = sorted(ids)
    mapping[account.casefold()] = row
    meta[_META_PS] = mapping
    env.metadata_dict = meta
    db.commit()


def _set_meta(db: Session, env: PovEnvironment, key: str, value) -> None:
    meta = env.metadata_dict
    meta[key] = value
    env.metadata_dict = meta
    db.commit()


def clear_records(db: Session, env: PovEnvironment) -> None:
    meta = env.metadata_dict
    for key in (_META_ACCOUNTS_READY, _META_LOCAL_ADMIN, _META_PS):
        meta.pop(key, None)
    env.metadata_dict = meta
    db.commit()


def describe(env: PovEnvironment) -> dict:
    cfg = config(env)
    return {"ad_accounts": {
        "domain": cfg.get("domain", ""), "dc_vm": cfg.get("dc", ""),
        "entries_text": format_entries(cfg.get("entries") or []),
        "configured": bool(cfg), "vaulted": vaulted_count(env), "links": link_count(env)}}


# ── running plays on guests ──────────────────────────────────────────────────

def _queue(db: Session, env: PovEnvironment, vm: PovEnvironmentVM, *, asset: str,
           description: str, extra_vars: dict, secret_vars: dict, created_by: str) -> Job:
    try:
        agent = pov_windows_functional.preflight(db, env, vm)
    except pov_windows_functional.FunctionalPrepError as exc:
        raise AdAccountError(str(exc)) from None
    meta = agent_ansible_meta.run_meta(
        object(), description=description, asset_backend="", run_kind="vm",
        transport="winrm", target_host=vm.private_ip, target_port=WINRM_PORT,
        target_label=vm.name or vm.platform_vm_id, asset=asset, extra_vars=extra_vars,
        secret_vars=secret_vars, pov_environment_id=env.id, pov_vm_id=vm.platform_vm_id)
    return job_service.create_job(db, job_type="agent_ansible", created_by=created_by,
                                  workgroup=env.workgroup, agent_id=agent.id, metadata=meta)


async def _wait(db: Session, jobs: dict, *, poll_s: float, timeout_s: float, log) -> dict:
    """``{key: (vm, job id)}`` in, ``{key: problem}`` out; the finished ones are removed from
    ``jobs`` as ``"ok"`` entries in the returned dict's complement."""
    problems, done = {}, []
    deadline = time.monotonic() + timeout_s
    while jobs:
        db.expire_all()
        for key, (vm, job_id) in list(jobs.items()):
            job = job_service.get_job(db, job_id)
            status = job.status if job is not None else "gone"
            if status in job_service.ACTIVE_STATUSES:
                continue
            del jobs[key]
            if status == "completed":
                done.append(key)
                log(f"{vm.name}: done.")
            else:
                reason = (job.error_message if job is not None else "") or status
                problems[key] = f"{vm.name}: the run {status}: {reason}"
        if not jobs:
            break
        if time.monotonic() >= deadline:
            for key, (vm, job_id) in jobs.items():
                problems[key] = (f"{vm.name}: the run (job {job_id}) was still waiting after "
                                 f"{int(timeout_s // 60)} minutes. Run it again once it finishes.")
            break
        await asyncio.sleep(poll_s)
    problems["_done"] = done
    return problems


# Public names for the two helpers the domain build (``services/pov_domain``) runs its own
# plays through, so it does not reach for an underscore.
queue_play = _queue
wait_for = _wait


# ── the run ──────────────────────────────────────────────────────────────────

def _plan(db: Session, env: PovEnvironment, cfg: dict) -> tuple:
    """(dc, {account: [vm, ...]}, {vm id: [accounts to make local admin]}), from the saved
    configuration."""
    guests = {str(g.platform_vm_id): g for g in windows_guests(db, env)}
    by_name = {g.name.casefold(): g for g in guests.values()}
    dc = guests.get(str(cfg.get("dc")))
    if dc is None:
        raise AdAccountError("The domain controller saved on this POV is no longer one of "
                             "its Windows servers. Choose it again.")
    members = [g for g in guests.values() if g is not dc]
    links = {ADMIN: [dc], VENDOR: members}
    admins = {str(g.platform_vm_id): [VENDOR] for g in members}
    for e in cfg.get("entries") or []:
        vms = [by_name[n.casefold()] for n in e["systems"] if n.casefold() in by_name]
        links[e["account"]] = vms
        if e.get("local_admin"):
            for g in vms:
                if g is not dc:
                    admins.setdefault(str(g.platform_vm_id), []).append(e["account"])
    return dc, links, admins


async def ensure_accounts(db: Session, env: PovEnvironment, dc: PovEnvironmentVM, domain: str, *,
                          created_by: str = "", poll_s: float = POLL_S,
                          timeout_s: float = TIMEOUT_S, log=None) -> None:
    """Make :data:`VENDOR` and :data:`ADMIN` in the domain, from its controller. Once: the
    marker is set the moment the play finishes. Raises :class:`AdAccountError` when it cannot.

    Its own function because the domain build (``services/pov_domain``) needs :data:`ADMIN`
    BEFORE Password Safe has the directory, since the admin is the directory's bind account,
    while :func:`run` needs the directory before it does anything else.
    """
    def _log(line: str) -> None:
        if log:
            log(line)

    if (env.metadata_dict or {}).get(_META_ACCOUNTS_READY):
        return
    password(env, VENDOR), password(env, ADMIN)
    try:
        job = _queue(
            db, env, dc, asset=ASSET_ACCOUNTS,
            description=f"Create the POV domain accounts for POV {env.name}",
            extra_vars={"pov_ad_vendor_user": VENDOR, "pov_ad_admin_user": ADMIN},
            secret_vars={"pov_ad_vendor_password": password_config_key(env.id, VENDOR),
                         "pov_ad_admin_password": password_config_key(env.id, ADMIN)},
            created_by=created_by)
    except AdAccountError as exc:
        raise AdAccountError(f"Could not start on {dc.name}: {exc}") from None
    _log(f"Creating {VENDOR} and {ADMIN} in {domain} from {dc.name}.")
    res = await _wait(db, {"dc": (dc, job.id)}, poll_s=poll_s, timeout_s=timeout_s, log=_log)
    if "dc" in res:
        raise AdAccountError(f"The domain accounts were not created. {res['dc']}")
    _set_meta(db, env, _META_ACCOUNTS_READY, True)


async def run(db: Session, env: PovEnvironment, *, ps: dict, log=None, created_by: str = "",
              poll_s: float = POLL_S, timeout_s: float = TIMEOUT_S) -> dict:
    """Create the POV's accounts in AD, vault every account in Password Safe and link each to
    its servers. Returns ``{"vaulted", "links", "problems": [...]}``; refuses with an
    :class:`AdAccountError` only when nothing can start. A step that cannot finish is a problem
    named in the result, and the rest carry on."""
    def _log(line: str) -> None:
        if log:
            log(line)

    cfg = config(env)
    if not cfg:
        raise AdAccountError("Save the domain, the domain controller and the accounts first.")
    if not ps:
        raise AdAccountError("This POV names no Password Safe tenant.")
    dc, links, admins = _plan(db, env, cfg)
    tenant = ps.get("api")
    problems: list[str] = []

    directory = await ps_api_service.get_directory(cfg["domain"], tenant=tenant)
    if not directory:
        raise AdAccountError(
            f"Password Safe has no directory for {cfg['domain']}. Add it first with the "
            f"directory step under Set up missing items on this page, then run this again.")
    if not directory.get("managed_system_id"):
        raise AdAccountError(
            f"The directory for {cfg['domain']} came back without a managed system id, so "
            f"accounts cannot be added to it. Check the directory in Password Safe.")

    # 1. The POV's own accounts, made in AD from the controller.
    await ensure_accounts(db, env, dc, cfg["domain"], created_by=created_by, poll_s=poll_s,
                          timeout_s=timeout_s, log=_log)

    # 2. Local administrators on the member servers, only what is not already done.
    done = dict((env.metadata_dict or {}).get(_META_LOCAL_ADMIN) or {})
    jobs, by_key = {}, {}
    for vm_id, names in admins.items():
        names = sorted(set(names), key=str.casefold)
        if sorted(done.get(vm_id) or [], key=str.casefold) == names:
            continue
        vm = next(g for g in windows_guests(db, env) if str(g.platform_vm_id) == vm_id)
        try:
            job = _queue(
                db, env, vm, asset=ASSET_LOCAL_ADMIN,
                description=f"Make domain accounts local administrators on {vm.name}",
                extra_vars={"pov_ad_domain": cfg["domain"], "pov_ad_members": names},
                secret_vars={}, created_by=created_by)
        except AdAccountError as exc:
            problems.append(f"{vm.name}: local administrators not set — {exc}")
            continue
        jobs[vm_id] = (vm, job.id)
        by_key[vm_id] = names
    if jobs:
        _log(f"Making domain accounts local administrators on {len(jobs)} server(s).")
        res = await _wait(db, jobs, poll_s=poll_s, timeout_s=timeout_s, log=_log)
        finished = res.pop("_done", [])
        for vm_id in finished:
            done[vm_id] = by_key[vm_id]
        _set_meta(db, env, _META_LOCAL_ADMIN, done)
        problems.extend(res.values())

    # 3. Vault and link. A server that is not a Password Safe managed system is skipped by name.
    for account, vms in links.items():
        if not vms:
            continue
        account_id = ps_account_id(env, account)
        if not account_id:
            try:
                account_id = await ps_api_service.create_directory_account(
                    int(directory["managed_system_id"]), account, tenant=tenant)
            except Exception as exc:  # noqa: BLE001
                logger.warning("POV %s: vaulting %s failed", env.id, account, exc_info=True)
                problems.append(f"{account}: could not be vaulted in Password Safe — {exc}")
                continue
            # Recorded the moment it exists: the id is the only way to delete it.
            _record_account(db, env, account, account_id)
            _log(f"{account}: vaulted in Password Safe (account {account_id}).")
        for vm in vms:
            if str(vm.platform_vm_id) in linked(env, account):
                continue
            if not vm.ps_managed_system_id:
                problems.append(f"{account} not linked to {vm.name}: it is not a Password Safe "
                                f"managed system (Wire up onboards it).")
                continue
            try:
                await ps_api_service.link_account_to_system(
                    account_id, int(vm.ps_managed_system_id), tenant=tenant)
            except Exception as exc:  # noqa: BLE001
                logger.warning("POV %s: linking %s to %s failed", env.id, account, vm.name,
                               exc_info=True)
                problems.append(f"{account} not linked to {vm.name} — {exc}")
                continue
            _record_link(db, env, account, vm)
            _log(f"{account}: linked to {vm.name}.")
    return {"vaulted": vaulted_count(env), "links": link_count(env), "problems": problems}


async def run_job(job_id: str, meta: dict) -> None:
    """The ``pov_env_ad_accounts`` job. The control-node grant is the Windows one the vendor
    account already requests for every guest of a POV that has a Password Safe tenant."""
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
            result = await run(db, env, ps=ps, log=_log,
                               created_by=str(meta.get("created_by") or ""))
        except (AdAccountError, pov_wireup.WireupError) as exc:
            job_service.set_failed(db, job_id, str(exc))
            return
        for problem in result["problems"]:
            _log(f"PROBLEM: {problem}")
        summary = (f"{result['vaulted']} account(s) vaulted in Password Safe, "
                   f"{result['links']} link(s) to servers.")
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
    """Delete the accounts this POV vaulted and forget the passwords. Never raises. AD itself is
    left alone: the controller goes with the POV."""
    ids = [int((v or {}).get("id") or 0) for v in _ps_map(env).values()]
    ids = [i for i in ids if i]
    line = ""
    if ids and ps:
        failed = 0
        for account_id in ids:
            try:
                await ps_api_service.delete_managed_account(account_id, tenant=ps.get("api"))
            except Exception:  # noqa: BLE001
                logger.warning("POV %s: deleting domain account %s failed", env.id, account_id,
                               exc_info=True)
                failed += 1
        line = (f"Removed {len(ids) - failed} domain account(s) from Password Safe"
                + (f"; {failed} could not be and are left in the directory." if failed else "."))
    elif ids:
        line = (f"{len(ids)} domain account(s) could not be removed from Password Safe "
                f"(no tenant resolved).")
    clear_records(db, env)
    forget_passwords(env)
    return line
