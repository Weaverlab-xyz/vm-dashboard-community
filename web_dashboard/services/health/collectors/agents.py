"""Remote agents: is each one online, and new enough for what is bound to it?

``agent_service.status_of`` is derived from the last poll, never stored, so this reads
the same answer the Agents page shows. The version check is about the work: an agent
that on-prem directories or hypervisor connections are bound to is only useful if it can
run that work, and an old build fails such jobs with messages that read like dashboard
bugs.

The identity check is a recommendation, never a failure: an agent that enrolled with a
code keeps a long-lived Ed25519 signing key in ``identity.json`` (``auth_mode`` NULL or
"ed25519"), one attested by SPIRE holds its key only in memory ("spiffe"). Both are
supported, so both are OK; :func:`identity_note` adds the fleet count above the list.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path

from .. import core
from ....utils.clock import utcnow

# The anchor is the "### Remote agents" heading. Linked only once the page is in this
# build's docs/, so the note never points at a 404.
DOCS_HREF = "/docs/platform/workload-identity#remote-agents"
_DOCS_PAGE = Path(__file__).resolve().parents[4] / "docs" / "access" / "workload-identity.md"


def identity_mode(agent) -> str:
    """"spiffe" for a SPIRE-attested agent, else "ed25519" (NULL is the enrolment default)."""
    return "spiffe" if (getattr(agent, "auth_mode", None) or "").lower() == "spiffe" else "ed25519"


def identity_check(agent) -> dict:
    mode = identity_mode(agent)
    if mode == "spiffe":
        detail = "SPIRE-attested: its signing key lives only in the agent's memory."
    else:
        detail = ("Long-lived signing key on disk (identity.json). SPIRE attestation is "
                  "recommended; see Migrate to SPIRE on the Agents page.")
    # Always OK: a key on disk is supported, so it must not turn the page amber or red.
    # ``mode`` rides along in the stored check so identity_note can count it.
    return dict(core.check("identity", "Identity", core.OK, detail), mode=mode)


def sealing_check(can_seal: bool, required: bool, version: str) -> dict:
    """Whether credentials reach the agent under a post-quantum seal. Amber only when the
    policy requires it: then this agent's credential requests are being refused."""
    if can_seal:
        return core.check("sealing", "Credential sealing", core.OK,
                          "Dashboard-held credentials are sealed to it with ML-KEM-768 and X25519.")
    if required:
        return core.check("sealing", "Credential sealing", core.WARN,
                          f"Post-quantum sealing is required, and version {version} cannot do "
                          "it, so jobs that need a dashboard-held credential are refused. "
                          "Update the agent to 2.19 or later.")
    return core.check("sealing", "Credential sealing", core.OK,
                      "Dashboard-held credentials are sealed to it with X25519 only. Update "
                      "the agent to 2.19 or later for post-quantum sealing.")


def signature_check(bound: bool, wanted: bool) -> dict:
    """Whether the agent and the dashboard also sign with ML-DSA-65. Never amber: an agent
    without it works as before."""
    if bound:
        detail = "Requests and jobs are signed with Ed25519 and ML-DSA-65; both are required."
        if not wanted:
            detail += " The setting is off: the agent gives the second key up at its next poll."
    elif wanted:
        detail = ("Signed with Ed25519 only. An agent on 2.20 or later adds ML-DSA-65 the next "
                  "time it polls with no job running.")
    else:
        detail = "Signed with Ed25519."
    return core.check("signatures", "Signatures", core.OK, detail)


def signing_key_check(state: str) -> dict:
    """Which of the dashboard's signing keys the agent trusts. ``state`` is
    agent_service.key_state, or "" when the dashboard cannot read its own."""
    if state == "lost":
        return core.check("signing_key", "Dashboard key", core.FAIL,
                          "Trusts a dashboard signing key that was replaced, so it refuses "
                          "every job. Issue it a new enrolment code, or restart it if it "
                          "attests through SPIRE.")
    if not state:
        return core.check("signing_key", "Dashboard key", core.FAIL,
                          "The dashboard cannot read its own signing key, so no agent gets "
                          "work. See the Agents page, Identity tab.")
    return core.check("signing_key", "Dashboard key", core.OK,
                      "Still trusts the key being replaced." if state == "waiting"
                      else "Trusts the dashboard's signing key.")


def identity_note(items: list) -> dict | None:
    """The fleet line: how many agents still keep a signing key on disk.

    ``items`` are the stored rows as the snapshot serialises them. Revoked agents are
    never collected, so they are not counted.
    """
    modes = [c.get("mode") for it in items for c in it.get("checks") or []
             if c.get("key") == "identity"]
    if not modes:
        return None
    on_disk, attested = modes.count("ed25519"), modes.count("spiffe")
    if on_disk:
        text = (f"{on_disk} of {len(modes)} agent(s) still keep a long-lived signing key "
                f"on disk; {attested} are SPIRE-attested. Attestation is recommended, not "
                f"required, so this does not change any status.")
    else:
        text = f"All {attested} agent(s) are SPIRE-attested: no signing key on disk."
    note = {"text": text, "href": "", "link": ""}
    if _DOCS_PAGE.is_file():
        note.update(href=DOCS_HREF, link="Workload identity for remote agents")
    return note


def agent_checks(agent, *, state: str, directories: int, can_directory: bool,
                 hint: str, now: datetime, pq_sealing: bool = False,
                 require_pq: bool = False, want_pq_signatures: bool = False,
                 key_state: str = "current") -> list:
    """Checks for one agent. Pure: the caller resolves status and version answers."""
    checks = []
    if state == "online":
        checks.append(core.check("online", "Online", core.OK,
                                 f"Polled {core.ago(agent.last_seen_at, now)}."))
    elif state == "offline":
        checks.append(core.check("online", "Online", core.FAIL,
                                 f"Last seen {core.ago(agent.last_seen_at, now)}. Anything "
                                 f"bound to this agent cannot be reached."))
    else:
        checks.append(core.check("online", "Online", core.UNKNOWN,
                                 "Enrolment has not finished."))
    version = agent.agent_version or "unknown"
    if directories and not can_directory:
        checks.append(core.check("version", "Version", core.WARN,
                                 f"{directories} directory(ies) use this agent, and version "
                                 f"{version} cannot reach them. {hint}"))
    else:
        checks.append(core.check("version", "Version", core.OK, f"Version {version}."))
    checks.append(identity_check(agent))
    checks.append(sealing_check(pq_sealing, require_pq, version))
    checks.append(signature_check(bool(getattr(agent, "public_key_pq", None)),
                                  want_pq_signatures))
    if state != "enrolling":
        checks.append(signing_key_check(key_state))
    return checks


async def collect(db) -> list:
    from ... import agent_service, config_service
    from ....database import ManagedDirectory, RemoteAgent
    now = utcnow()
    require_pq = config_service.get_bool("dashboard_secrets_require_pq")
    want_pq_signatures = config_service.get_bool(agent_service.PQ_SIGNATURES)
    try:
        keys = agent_service.key_sets(db)
    except agent_service.KeyUnreadable:
        keys = []
    bound: dict = {}
    for (agent_id,) in (db.query(ManagedDirectory.agent_id)
                        .filter(ManagedDirectory.agent_id.isnot(None),
                                ManagedDirectory.status != "deleted").all()):
        bound[agent_id] = bound.get(agent_id, 0) + 1
    items = []
    for agent in db.query(RemoteAgent).filter(RemoteAgent.is_active.is_(True)).all():
        state = agent_service.status_of(agent, now=now)
        items.append(core.Item(
            object_id=agent.id, name=agent.name, kind="Remote agent",
            href="/agents",
            checks=agent_checks(agent, state=state, directories=bound.get(agent.id, 0),
                                can_directory=agent_service.supports_directory(agent),
                                hint=agent_service.directory_upgrade_hint(agent),
                                now=now, pq_sealing=agent_service.supports_pq_sealing(agent),
                                require_pq=require_pq,
                                want_pq_signatures=want_pq_signatures,
                                key_state=(agent_service.key_state(agent, keys)
                                           if keys else ""))))
    return items
