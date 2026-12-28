"""Creating what the Password Safe API lets us create, for a POV tenant that is still bare.

Companion to :mod:`pov_ps_config` (the read). That module reports a fresh tenant's gaps;
this one closes the ones the public API allows, and says plainly which it cannot:

    creatable here        user groups (step 11), functional accounts (step 7),
                          the AD directory managed system (step 8)
    console only          resource zone/broker, access + password policies, discovery
                          credentials and scans, directory queries, account Smart Rules

**Every write sits behind an explicit button** and is find-before-create, so a second press
reports ``exists`` for everything and mints nothing. :func:`plan` writes nothing at all.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ..database import PovEnvironment
from ..utils.clock import utcnow
from . import pov_functional_account, pov_ps_config, ps_api_service
from .pov_ps_config import PsConfigError

logger = logging.getLogger(__name__)

# Runbook step 11 names no fixed groups, so these are defaults the operator can edit.
DEFAULT_GROUPS = ("POV Requestors", "POV Approvers")

# The built-in platform an AD functional account is created on.
AD_PLATFORM = "Active Directory"

# What this dashboard has set up in the tenant for THIS POV, on the POV row's metadata as
# ``{key: iso-time}``. The Setup tab reads it with no network call (a probe is a live read, and
# the Setup ladder makes none), and ``describe`` below is what it serialises. A mark never
# overrules the tenant: the readiness list still probes, and a step is only claimed done here
# when every item it covers came back ``created`` or ``exists``.
META_KEY = "ps_bootstrap"
MARK_KEYS = ("functional_accounts", "user_groups", "directories")

# Setup steps a POV can be told it does not need. The Setup tab and the readiness list both
# read it, so a POV with no domain loses the domain rows from BOTH.
OPTOUT_KEY = "setup_optout"
OPTIONAL_STEPS = ("domain", "domain_accounts")


def marks(env: PovEnvironment) -> dict:
    raw = (env.metadata_dict or {}).get(META_KEY)
    return dict(raw) if isinstance(raw, dict) else {}


def record(db: Session, env: PovEnvironment, key: str, **extra) -> None:
    """Remember that ``key`` was set up (or found already there) for this POV."""
    if key not in MARK_KEYS:
        raise ValueError(f"{key!r} is not a Password Safe setup item")
    meta = env.metadata_dict
    current = dict(meta.get(META_KEY) or {})
    current[key] = {"at": utcnow().isoformat() + "Z", **extra}
    meta[META_KEY] = current
    env.metadata_dict = meta
    db.commit()


def forget(db: Session, env: PovEnvironment, key: str) -> None:
    meta = env.metadata_dict
    current = dict(meta.get(META_KEY) or {})
    if current.pop(key, None) is not None:
        meta[META_KEY] = current
        env.metadata_dict = meta
        db.commit()


def optouts(env: PovEnvironment) -> list:
    raw = (env.metadata_dict or {}).get(OPTOUT_KEY)
    return [k for k in raw if k in OPTIONAL_STEPS] if isinstance(raw, list) else []


def set_needed(db: Session, env: PovEnvironment, key: str, needed: bool) -> list:
    """Tell the POV it does (``needed``) or does not need an optional Setup step."""
    if key not in OPTIONAL_STEPS:
        raise PsConfigError(f"{key!r} is not an optional step; the optional ones are "
                            f"{', '.join(OPTIONAL_STEPS)}.")
    current = [k for k in optouts(env) if k != key]
    if not needed:
        current.append(key)
    meta = env.metadata_dict
    meta[OPTOUT_KEY] = current
    env.metadata_dict = meta
    db.commit()
    return current


def describe(env: PovEnvironment) -> dict:
    """The Setup ladder's inputs from here, no network: which tenant items this dashboard
    set up, and which optional steps the POV said it does not need."""
    done = marks(env)
    setup = {k: bool(done.get(k)) for k in MARK_KEYS}
    # The wire-up mints the same accounts on its own (`pov_wireup.ps_context`), so an id on the
    # row counts as much as a button press: the step must not stay open after a wire-up that
    # already did its work.
    setup["functional_accounts"] = setup["functional_accounts"] or any(
        pov_functional_account.recorded_id(env, fam) for fam in pov_functional_account.FAMILIES)
    return {"ps_setup": setup,
            "ps_setup_domain": str((done.get("directories") or {}).get("domain") or ""),
            "setup_optout": optouts(env)}


MANUAL = (
    ("Resource zone / broker", "no write endpoint; Configure Zones in the console"),
    ("Access policies", "read-only in the API; create in the console"),
    ("Password policies", "read-only in the API; create in the console"),
    ("Discovery credentials and scan", "no endpoint; Discovery Management"),
    ("Directory queries", "no endpoint; Role Based Access"),
    ("Account Smart Rules", "only the FilterAssetAttribute shape can be created"),
)


async def plan(db: Session, env: PovEnvironment) -> dict:
    """What a bootstrap would create right now. Reads only."""
    status = await pov_ps_config.read(db, env)
    if not status.get("reachable"):
        raise PsConfigError(status.get("detail") or "the tenant could not be reached")
    by_key = {i["key"]: i for i in status["items"]}

    def gap(key):
        item = by_key.get(key) or {}
        return item.get("state") in ("missing", "short")

    return {
        "tenant": status["tenant"],
        "items": [
            {"key": "functional_accounts", "label": "Functional accounts (one per guest OS)",
             "needed": gap("functional_accounts"), "inputs": []},
            {"key": "user_groups", "label": "User groups",
             "needed": gap("user_groups"), "inputs": ["groups"],
             "defaults": {"groups": list(DEFAULT_GROUPS)}},
            {"key": "directories", "label": "AD directory managed system",
             "needed": gap("directories"),
             "inputs": ["domain", "workgroup", "ad_username", "ad_password"]},
        ],
        "manual": [{"step": s, "detail": d} for s, d in MANUAL],
    }


def _mark_functional(db: Session, env: PovEnvironment, results: list) -> None:
    """Record the functional accounts as set up once every family this POV HAS guests of
    came back ``created`` or ``exists``. A family with no guests has nothing to set up and
    its attempt is expected to fail, so it neither blocks the mark nor earns one."""
    by_fam = {r["key"].split(":", 1)[1]: r["status"] for r in results
              if r["key"].startswith("functional_accounts:") and r["key"].count(":") == 1}
    needed = [fam for fam in pov_functional_account.FAMILIES
              if pov_functional_account.guests_of(db, env, fam)]
    if needed and all(by_fam.get(fam) in ("created", "exists") for fam in needed):
        record(db, env, "functional_accounts", families=needed)


async def apply(db: Session, env: PovEnvironment, keys, options: dict = None) -> dict:
    """Create the selected items. One failure never stops the others.

    Returns ``{"tenant", "results": [{"key", "status", "detail"}]}`` where status is
    ``created`` / ``exists`` / ``failed`` / ``skipped``. Details are this codebase's own
    words, never a stringified exception that could quote a response body.
    """
    opts = options or {}
    tenant = pov_ps_config._tenant(db, env)
    api = pov_ps_config._creds(tenant)
    wanted = set(keys or [])
    results = []

    def add(key, status, detail=""):
        results.append({"key": key, "status": status, "detail": detail})

    if "functional_accounts" in wanted:
        for fam in pov_functional_account.FAMILIES:
            try:
                out = await pov_functional_account.ensure(db, env, fam, api=api)
                add(f"functional_accounts:{fam}",
                    "created" if out.get("created") else "exists",
                    f"{fam} account {out.get('account_name', '')}")
            except pov_functional_account.FunctionalAccountError as exc:
                add(f"functional_accounts:{fam}", "failed", str(exc))
            except Exception:  # noqa: BLE001
                logger.warning("POV %s: bootstrap %s FA failed", env.id, fam, exc_info=True)
                add(f"functional_accounts:{fam}", "failed", "see the dashboard log")

        _mark_functional(db, env, results)

    if "user_groups" in wanted:
        names = [str(n).strip() for n in (opts.get("groups") or DEFAULT_GROUPS)
                 if str(n).strip()]
        for name in names:
            try:
                out = await ps_api_service.ensure_user_group(
                    name, f"Created by the VM dashboard for POV {env.name}.", api)
                add(f"user_groups:{name}", "created" if out["created"] else "exists")
            except ps_api_service.PSApiError as exc:
                add(f"user_groups:{name}", "failed", str(exc)[:300])
            except Exception:  # noqa: BLE001
                logger.warning("POV %s: bootstrap group %r failed", env.id, name,
                               exc_info=True)
                add(f"user_groups:{name}", "failed", "see the dashboard log")
        group_rows = [r for r in results if r["key"].startswith("user_groups:")]
        if group_rows and all(r["status"] in ("created", "exists") for r in group_rows):
            record(db, env, "user_groups", count=len(group_rows))

    if "directories" in wanted:
        domain = str(opts.get("domain") or "").strip()
        workgroup = str(opts.get("workgroup") or "").strip()
        fa_id = opts.get("functional_account_id")
        username = str(opts.get("ad_username") or "").strip()
        password = str(opts.get("ad_password") or "")
        if not (domain and workgroup and (fa_id or (username and password))):
            add("directories", "skipped",
                "name the domain, its workgroup and either an AD username and password "
                "or an existing functional account id")
        else:
            try:
                if not fa_id:
                    # Create (or reuse) the AD functional account from the typed login.
                    # Same unique tuple as every other functional account, so a retry
                    # resolves to the one already there instead of minting a second.
                    pid = await ps_api_service.get_platform_id(AD_PLATFORM, api)
                    fa_id = await ps_api_service.create_functional_account_on_platform(
                        platform_id=int(pid), account_name=username,
                        display_name=f"pov-{env.name}-ad", password=password,
                        description=(f"Created by the VM dashboard for POV {env.name} "
                                     f"to manage its Active Directory."),
                        tenant=api)
                    add("functional_accounts:ad", "created", username)
                out = await ps_api_service.ensure_directory(
                    workgroup=workgroup, domain=domain, functional_account_id=int(fa_id),
                    port=int(opts.get("port") or 389),
                    use_ssl=bool(opts.get("use_ssl")), tenant=api)
                add("directories", "created" if out["created"] else "exists", domain)
                record(db, env, "directories", domain=domain)
            except (ps_api_service.PSApiError, ValueError) as exc:
                add("directories", "failed", str(exc)[:300])
            except Exception:  # noqa: BLE001
                logger.warning("POV %s: bootstrap directory failed", env.id, exc_info=True)
                add("directories", "failed", "see the dashboard log")

    for r in results:
        logger.info("POV %s: Password Safe bootstrap %s -> %s", env.id, r["key"], r["status"])
    return {"tenant": tenant.name, "results": results}
