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
from . import pov_functional_account, pov_ps_config, ps_api_service
from .pov_ps_config import PsConfigError

logger = logging.getLogger(__name__)

# Runbook step 11 names no fixed groups, so these are defaults the operator can edit.
DEFAULT_GROUPS = ("POV Requestors", "POV Approvers")

# The built-in platform an AD functional account is created on.
AD_PLATFORM = "Active Directory"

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
            except (ps_api_service.PSApiError, ValueError) as exc:
                add("directories", "failed", str(exc)[:300])
            except Exception:  # noqa: BLE001
                logger.warning("POV %s: bootstrap directory failed", env.id, exc_info=True)
                add("directories", "failed", "see the dashboard log")

    for r in results:
        logger.info("POV %s: Password Safe bootstrap %s -> %s", env.id, r["key"], r["status"])
    return {"tenant": tenant.name, "results": results}
