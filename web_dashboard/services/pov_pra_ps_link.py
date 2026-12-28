"""PRA <-> Password Safe for one POV: is the integration live, and are this POV's
credentials usable from its jump items?

The wire-up puts each guest into **both** products independently -- a PRA jump item, and a
Password Safe managed system with an admin account plus the VENDOR account
(``pov_vendor_credentials``) -- and never connects the two. Connecting them is PRA's
**Password Safe integration**, which the Configuration API cannot create (see
``pra_ps_vault_api``). So this does the two things that ARE possible:

  * :func:`check` -- ask PRA which Password Safe accounts it can see, and match the VENDOR
    account to this POV's managed systems by name (``pov_wireup.ps_system_name``). Zero
    matches with vendor accounts vaulted is the signal that the integration is not
    configured yet, and the step then shows the checklist instead of a button that would do
    nothing.
  * Domain accounts (``pov_ad_accounts``) count too: the POV's vendor domain user and any
    account a person listed, matched by name and offered on each server it is linked to. The
    Domain Admin is never one of them.
  * :func:`link` -- for each matched vendor account, grant it to the POV's vendor Group
    Policy (inject only) and associate it with that guest's jump item, so a session started
    from the jump item is offered the Password Safe credential. The guest's admin account is
    never linked: it stays presenter-only.

Both are live calls behind a button. The results are stored as COUNTS on the row so the
setup ladder can read them without a network call -- the same rule ``pov_gateway.describe``
follows -- and judged by the count, never by whether a call returned.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from ..database import PovEnvironment, PovEnvironmentVM
from . import pov_ad_accounts, pov_gateway, pov_vendor_credentials, pra_ps_vault_api
from .pov_wireup import ps_system_name
from .pra_tenant_api import PRATenantError
from ..utils.clock import utcnow

logger = logging.getLogger(__name__)

# What the PRA admin does in /login, because the API has no endpoint for it. Shown when a
# check finds nothing, and in the docs.
CHECKLIST = (
    "Press Create integration. The robot makes its own Password Safe credentials and two PRA "
    "connections (Shadow Access and Direct User Access), gives the Password Safe group the "
    "Requestor role on All Managed Accounts, and runs a Vault discovery that imports the "
    "local accounts it finds. Or have a PRA admin do it by hand, below (the API cannot, and a vendor account "
    "cannot).",
    "By hand: in /login > Vault > Connections > Add, name it, and set Password Safe Host to "
    "this POV's Password Safe tenant host. Choose Enable Shadow Access, then Authentication "
    "mode: Application User, with the Client ID and Client Secret of a Password Safe "
    "Application User. Leave Disabled unticked. Save.",
    "By hand: in Password Safe, open the Application User's group > Smart Groups, give it "
    "All Managed Accounts, and on that row set Password Safe Roles: Requestor, with the "
    "Default Auto-Approve Access Policy. Without this the connection is enabled and PRA "
    "lists no accounts.",
    "By hand: in PRA, Vault > Discovery, run a job and import its Local Accounts (not the "
    "Managed Systems; the wire-up already made the jump items). Then press Check again.",
)


class LinkError(Exception):
    """A refusal carrying the remedy."""


def _onboarded(db: Session, env: PovEnvironment) -> list[PovEnvironmentVM]:
    """Guests whose VENDOR account is vaulted in Password Safe -- the only accounts this
    module links. The guest's admin is onboarded too but stays presenter-only."""
    return [vm for vm in (db.query(PovEnvironmentVM)
                            .filter(PovEnvironmentVM.environment_id == env.id,
                                    PovEnvironmentVM.ps_managed_system_id.isnot(None)).all())
            if pov_vendor_credentials.ps_account_id(env, vm)]


def _is_vendor_account(acct: dict) -> bool:
    """Whether a Password Safe account PRA lists is the vendor account.

    By its username, with a domain or ``.\\`` prefix ignored; falling back to the account
    name when PRA returns no username. Never matched on the system alone: that would pick
    up the guest's admin, which must not reach a vendor.
    """
    who = str(acct.get("username") or acct.get("name") or "")
    return who.rsplit("\\", 1)[-1].strip().casefold() == pov_vendor_credentials.ACCOUNT


def _sam(acct: dict) -> str:
    who = str(acct.get("username") or acct.get("name") or "")
    return pov_ad_accounts.sam_name(who).casefold()


async def _match(db: Session, env: PovEnvironment):
    """(tenant, [(vm, account), ...], onboarded_count, every PS account PRA lists, the
    system names this POV's guests are expected under)."""
    if not env.pra_tenant_id:
        raise LinkError("this POV is not wired into a PRA tenant.")
    vms = _onboarded(db, env)
    domain = pov_ad_accounts.exposed(env)
    if not vms and not domain:
        raise LinkError("no guest of this POV has its vendor account vaulted in Password "
                        "Safe yet. Run the wire-up with a Password Safe tenant first.")
    try:
        tenant = pov_gateway.pra_tenant(db, env)
    except pov_gateway.GatewayInstallError as exc:
        raise LinkError(str(exc)) from None
    by_name = {ps_system_name(env, vm).casefold(): vm for vm in vms}
    pairs = []
    seen = await pra_ps_vault_api.list_ps_accounts(tenant)
    for acct in seen:
        vm = by_name.get(acct["system"].casefold())
        if vm is not None and _is_vendor_account(acct):
            pairs.append((vm, acct))
    onboarded = len(vms)
    if domain:
        # A domain account is listed under its directory, not under a guest, so it is matched
        # on its name alone, and never when PRA lists it on one of this POV's own guests (that
        # would be a local account that happens to share the name).
        guests = {str(v.platform_vm_id): v for v in
                  db.query(PovEnvironmentVM).filter(PovEnvironmentVM.environment_id == env.id)}
        own_systems = {ps_system_name(env, v).casefold() for v in guests.values()}
        onboarded += pov_ad_accounts.exposed_count(env)
        for acct in seen:
            if acct["system"].casefold() in own_systems:
                continue
            ids = domain.get(_sam(acct))
            for vm_id in ids or []:
                if vm_id in guests:
                    pairs.append((guests[vm_id], acct))
    expected = sorted(ps_system_name(env, vm) for vm in vms)
    return tenant, pairs, onboarded, seen, expected


def _record(db: Session, env: PovEnvironment, *, matched: int,
            linked: int | None = None) -> None:
    env.pra_ps_matched_count = matched
    if linked is not None:
        env.pra_ps_linked_count = linked
    env.pra_ps_checked_at = utcnow()
    db.commit()


def _diagnostic(seen: list, expected: list) -> list:
    """Lines telling "PRA has no Password Safe accounts" from "PRA has some, under other
    names". The first is a sync or visibility problem; the second is a naming one."""
    cap = 15
    names = sorted({a["system"] for a in seen if a.get("system")}, key=str.casefold)
    lines = [f"Password Safe accounts PRA lists in total: {len(seen)}.",
             "Looking for these system names: " + (", ".join(expected) or "none") + ".",
             f"On each, only the vendor account {pov_vendor_credentials.ACCOUNT!r} counts; "
             f"the guest's admin account is never linked."]
    if seen:
        shown = ", ".join(names[:cap]) + (f" and {len(names) - cap} more"
                                          if len(names) > cap else "")
        lines.append("PRA lists these system names: " + (shown or "none (blank)") + ".")
    else:
        lines.append("PRA lists none, so look at the connection's sync and the Application "
                     "User's access in Password Safe, not at names.")
    return lines


async def check(db: Session, env: PovEnvironment) -> dict:
    """Which of this POV's Password Safe accounts PRA can see. Stores the count."""
    try:
        _tenant, pairs, onboarded, seen, expected = await _match(db, env)
    except PRATenantError as exc:
        raise LinkError(str(exc)) from None
    _record(db, env, matched=len(pairs))
    out = {"matched": len(pairs), "onboarded": onboarded,
           "accounts": [{"vm": vm.name, "account": a["name"], "system": a["system"]}
                        for vm, a in pairs]}
    out["seen"] = len(seen)
    if not pairs:
        out["diagnostic"] = _diagnostic(seen, expected)
        out["detail"] = ("PRA sees none of this POV's Password Safe accounts, so the "
                         "Password Safe connection is not configured in PRA or has not synced."
                         if not seen else
                         f"PRA has {len(seen)} Password Safe account(s), but none on this "
                         f"POV's systems. See what it lists against what is expected.")
        out["checklist"] = list(CHECKLIST)
    else:
        out["detail"] = f"PRA sees {len(pairs)} of {onboarded} onboarded account(s)."
    return out


async def link(db: Session, env: PovEnvironment) -> dict:
    """Grant each matched account to the vendor policy and its guest's jump item.

    Idempotent: an account already granted, or already associated, is left alone. Refuses
    when PRA sees nothing, rather than reporting a link of zero as done.
    """
    try:
        tenant, pairs, onboarded, _seen, _expected = await _match(db, env)
        if not pairs:
            _record(db, env, matched=0)
            raise LinkError(
                "PRA sees none of this POV's Password Safe accounts, so there is nothing "
                "to link. Add the Password Safe connection in PRA /login > Vault > "
                "Connections, then press Check.")

        granted_already = set()
        if env.pra_vendor_policy_id:
            granted_already = await pra_ps_vault_api.policy_account_ids(
                tenant, env.pra_vendor_policy_id)

        lines, linked = [], 0
        for vm, acct in pairs:
            jump_type = pra_ps_vault_api.JUMP_TYPE_FOR_OS.get(vm.guest_os or "")
            result = "no jump item"
            if vm.pra_jump_id and jump_type:
                result = await pra_ps_vault_api.associate_with_jump_item(
                    tenant, acct["id"], int(vm.pra_jump_id), jump_type)
            if env.pra_vendor_policy_id and acct["id"] not in granted_already:
                await pra_ps_vault_api.grant_to_policy(
                    tenant, env.pra_vendor_policy_id, acct["id"])
                granted_already.add(acct["id"])   # one domain account spans several guests
            if result in ("added", "already"):
                linked += 1
            lines.append(f"{vm.name}: {acct['name']} — {result}")
    except PRATenantError as exc:
        raise LinkError(str(exc)) from None

    _record(db, env, matched=len(pairs), linked=linked)
    if not env.pra_vendor_policy_id:
        lines.append("No vendor group yet, so no Group Policy grant was made. Create the "
                     "vendor group and press Link again to grant it.")
    logger.info("POV %s: linked %d of %d Password Safe account(s) in PRA", env.id, linked,
                len(pairs))
    return {"matched": len(pairs), "linked": linked, "onboarded": onboarded,
            "lines": lines}


def describe(env: PovEnvironment) -> dict:
    """The stored result for one row. No network calls."""
    return {
        "pra_ps_matched_count": int(env.pra_ps_matched_count or 0),
        "pra_ps_linked_count": int(env.pra_ps_linked_count or 0),
        "pra_ps_checked": env.pra_ps_checked_at is not None,
        "pra_ps_checked_at": (env.pra_ps_checked_at.isoformat()
                              if env.pra_ps_checked_at else ""),
    }
