"""Adding an application to a policy group on the CUSTOMER's EPM for Windows instance.

Slice 4 of ``docs/design/epm-windows.md``, and the first write this dashboard makes to a
customer's own endpoints, so it is built around what could go wrong:

**One confirmed action, two writes.** An edit produces a new policy revision and a computer
group stays on its prior one until the latest is assigned (D4). So "add an application" is
the Policy Editor edit followed by ``AssignPolicyRevision``, and the caller must NAME the
policy (from the tenant), the application group and the computer group and confirm them.
There is no separate assign button.

**The computer group is on an allow-list.** The tenant lists the group ids it may assign
(``assignable_groups``); anything else is refused before a request is made, so a wrong id
cannot move a customer's real endpoints onto a policy revision. An empty list refuses
everything: writing is opt-in, per tenant.

**The policy is the tenant's.** ``policy_id`` is a tenant option, not a request field, and
the API account is expected to be scoped to that one policy (D6). Both group ids and the
policy id must be uuids, because they are put in a URL path.

**The audit entry is written last, whatever happened,** and records both steps. A failure
after the first write is reported as exactly that (the application WAS added, nothing was
assigned) rather than as a generic failure, because the next action is different.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..database import PovEnvironment
from . import epmw_service, job_service, pov_epmw_agent
from .pov_epmw_agent import PovEpmwError

logger = logging.getLogger(__name__)

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{12}$")


@dataclass(frozen=True)
class Plan:
    """Everything validated before any request is made."""
    target: object
    policy_id: str
    application_group_id: str
    computer_group_id: str
    application: dict
    tenant_name: str


def assignable_groups(tenant) -> list[str]:
    """The computer group ids this tenant may assign, from its comma-separated option."""
    raw = str(tenant.option("assignable_groups") or "")
    return [g.strip().lower() for g in re.split(r"[,\s]+", raw) if g.strip()]


def plan(db: Session, env: PovEnvironment, *, application_group_id: str,
         computer_group_id: str, application: dict) -> Plan:
    """Validate the whole action, or raise :class:`PovEpmwError` naming the remedy."""
    return plan_for_tenant(pov_epmw_agent.tenant_for_env(db, env),
                           application_group_id=application_group_id,
                           computer_group_id=computer_group_id, application=application)


def plan_for_tenant(tenant, *, application_group_id: str, computer_group_id: str,
                    application: dict) -> Plan:
    """The same validation for any tenant-shaped object: a POV's registry tenant, or this
    install's own settings (the demo-profile preview)."""
    policy_id = str(tenant.option("policy_id") or "").strip()
    if not _UUID.match(policy_id):
        raise PovEpmwError(
            "this EPM for Windows tenant has no policy ID, so there is no policy to add an "
            "application to. Edit the tenant under BeyondTrust tenants and set the one "
            "policy its API account is scoped to.")
    for label, value in (("application group", application_group_id),
                         ("computer group", computer_group_id)):
        if not _UUID.match(str(value or "").strip()):
            raise PovEpmwError(f"the {label} must be chosen from the lists on this tab.")
    allowed = assignable_groups(tenant)
    if not allowed:
        raise PovEpmwError(
            "this tenant lists no computer groups it may assign a policy revision to, so "
            "writing is off. Add the group ids it may assign to the tenant's assignable "
            "groups to turn it on.")
    if computer_group_id.strip().lower() not in allowed:
        raise PovEpmwError(
            "that computer group is not on this tenant's assignable list. Choose one that "
            "is, or add it to the tenant's assignable groups first.")
    try:
        epmw_service.application_payload(application)          # refuse before any request
        target = epmw_service.target_from_tenant(tenant)
    except epmw_service.EpmwError as exc:
        raise PovEpmwError(str(exc)) from None
    return Plan(target=target, policy_id=policy_id.lower(),
                application_group_id=application_group_id.strip().lower(),
                computer_group_id=computer_group_id.strip().lower(),
                application=dict(application), tenant_name=tenant.name)


async def execute(p: Plan) -> dict:
    """The two writes. Returns ``{"revision_id", "added", "assigned", "error"}``.

    Never raises for an API refusal: the caller audits whatever happened and then decides
    how to answer, so the outcome is a value, not an exception that skips the audit.
    """
    out = {"revision_id": "", "added": False, "assigned": False, "error": ""}
    try:
        added = await epmw_service.add_application(
            p.target, p.policy_id, p.application_group_id, p.application)
    except epmw_service.EpmwError as exc:
        out["error"] = str(exc)
        return out
    out["added"] = True
    out["revision_id"] = added["revision_id"]
    if not added["revision_id"]:
        out["error"] = ("the application was added, but the instance returned no revision "
                        "id, so nothing was assigned.")
        return out
    try:
        await epmw_service.assign_revision(p.target, p.computer_group_id, added["revision_id"])
    except epmw_service.EpmwError as exc:
        out["error"] = (f"the application was added (revision {added['revision_id']}) but "
                        f"assigning it failed, so the computer group stays on its prior "
                        f"revision: {exc}")
        return out
    out["assigned"] = True
    return out


def audit(db: Session, env: PovEnvironment | None, p: Plan, result: dict, *, actor: str) -> None:
    """Append the audit entry. Called last, for success and failure alike.

    Records ids and the matcher TYPES, never a credential (there is none in play here); the
    application's own text is the operator's and is what an auditor wants to read.
    """
    job_service.log_audit(
        db, actor, ("pov_" if env is not None else "") + (
            "epmw_application_added" if result["assigned"]
            else "epmw_application_write_incomplete"),
        target_vm=env.name if env is not None else "EPM for Windows (this install)",
        details={"tenant": p.tenant_name, "policy_id": p.policy_id,
                 "application_group_id": p.application_group_id,
                 "computer_group_id": p.computer_group_id,
                 "application": p.application, "revision_id": result["revision_id"],
                 "added": result["added"], "assigned": result["assigned"],
                 "error": result["error"]})
