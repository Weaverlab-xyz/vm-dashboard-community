"""Remote on-prem agent: enrolment, authentication, and the job lease.

The dashboard reaches every other target by dialling out to it. That works for cloud
APIs and it works for a LAN the dashboard container happens to sit on, but it cannot
work for a private network the dashboard is not in — which is why
``ansible_cloud_run_service`` raises "only this host has a route to the cluster" when
its Docker socket is missing. An agent inverts the direction: it lives inside that
network, dials out, and asks for work.

Three properties hold this together, and each is enforced here rather than by
convention:

1. **An agent is its own principal.** It is never resolved to a ``User``, so it never
   passes through ``require_permission`` — whose "empty permissions means unrestricted"
   backward-compat rule (api/auth.py) would silently grant a bare machine account
   everything. Authorization is the closed :data:`AGENT_JOB_TYPES` allow-list plus an
   ownership check on every job row.

2. **The lease cannot race the local runner.** ``jobs_worker._claim_one`` claims
   ``status='pending'``; :func:`lease_one` claims ``status='queued' AND agent_id=:id``.
   ``job_service.create_job`` forces ``queued`` whenever ``agent_id`` is set, and
   :data:`AGENT_JOB_TYPES` is disjoint from ``HANDLED_TYPES`` — two independent guards,
   both pinned by ``tests/test_agent_lease_invariants.py``.

3. **The lease IS the job row.** ``status='running'`` + ``agent_id`` + ``updated_at``.
   There is no separate lease table because ``job_service.reconcile_stale_jobs``
   already fails ``running`` jobs whose heartbeat went stale — that is lease expiry,
   already written and already called at worker startup.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets
from datetime import datetime, timedelta
from typing import NamedTuple, Optional

from sqlalchemy import func
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..database import AgentNonce, AppConfig, Job, RemoteAgent, SessionLocal
from . import agent_guard, agent_signing, config_service, job_service
from ..utils.clock import utcnow

logger = logging.getLogger(__name__)

# Enrolment codes are prefixed so they are recognisable in a paste and impossible to
# confuse with a PAT. Note `"agte_x".startswith("agt_")` is False — position 3 is "e",
# not "_" — which a test pins, because renaming this to `agt_e` would silently make an
# enrolment code look like something else.
ENROLL_CODE_PREFIX = "agte_"
ENROLL_TTL_MINUTES = 15

# The config key holding the pinned signing audience. Owned here rather than in
# ``api/agent.py`` because two modules now read it — the router that pins it and
# ``pov_broker``, which has to tell an agent inside a customer's network which URL to
# dial. A second literal in a second file is how one of them keeps reading the old key
# after a rename, and the symptom is an agent that never enrols.
AUDIENCE_CONFIG = "agent_base_url"

# Job types a remote agent may execute. MUST stay disjoint from
# jobs_worker.HANDLED_TYPES; the static test enforces it. These run on a network the
# local worker cannot reach, so a type in both would be raced between two executors.
AGENT_JOB_TYPES = ("agent_discover", "agent_hypervisor", "agent_ansible",
                   "agent_gateway", "agent_storage", "agent_k8s", "agent_ui_robot")

# An agent is "online" if it polled within this many seconds. Three times the default
# poll interval, so one dropped request does not flap the badge.
ONLINE_WINDOW_SECONDS = 90

# Handed to the agent at enrolment so cadence is server-controlled and can be tuned
# without redeploying every container.
DEFAULT_POLL_INTERVAL_S = 5
DEFAULT_HEARTBEAT_INTERVAL_S = 60

# Server-side caps on what an agent may push back. These bound a compromised or buggy
# agent's ability to fill the database, which is the one denial-of-service it has.
MAX_LOG_LINES_PER_REQUEST = 500
MAX_LOG_LINE_CHARS = 8192
MAX_LOG_LINES_PER_JOB = 20000
MAX_RESULT_BYTES = 256 * 1024

# Config key holding the dashboard's own Ed25519 signing key (encrypted at rest by
# config_service). Distinct from jwt_secret_key: this one signs job envelopes, and
# mixing the two would mean a leak of either forged both sessions and work.
_SIGNING_KEY_CONFIG = "agent_envelope_signing_key"
_SIGNING_KEY_PQ_CONFIG = "agent_envelope_signing_key_pq"
# The set that replaces them, while a rotation is in progress.
_NEXT_KEY_CONFIG = "agent_envelope_signing_key_next"
_NEXT_KEY_PQ_CONFIG = "agent_envelope_signing_key_next_pq"

# The setting that has agents bind an ML-DSA-65 key, and give it up again when it goes off.
PQ_SIGNATURES = "agent_pq_signatures_enabled"


class AgentError(Exception):
    """Refusal with an operator-readable reason."""


# ── Hashing / codes ───────────────────────────────────────────────────────────

def hash_code(raw: str) -> str:
    """SHA-256 hex, same shape and storage discipline as ``api/tokens.hash_pat``."""
    return hashlib.sha256(raw.encode()).hexdigest()


def new_enroll_code() -> str:
    return ENROLL_CODE_PREFIX + secrets.token_hex(32)


# ── Dashboard signing key ─────────────────────────────────────────────────────

#
# One key set (Ed25519, and ML-DSA-65 once wanted), or two while it is being rotated. Both
# of the two work: each agent is answered with the one it trusts, and moves to the next on a
# statement signed by the one it has. ``finish_key_rotation`` then destroys the old set.

class KeySet(NamedTuple):
    slot: str           # "current" | "next"
    ed25519: str        # private halves
    pq: str             # "" until ML-DSA-65 is first wanted

    @property
    def public(self) -> str:
        return agent_signing.public_key_b64(agent_signing.load_private_key(self.ed25519))

    @property
    def id(self) -> str:
        return agent_signing.key_id(self.public)


_KEY_SLOTS = {"current": (_SIGNING_KEY_CONFIG, _SIGNING_KEY_PQ_CONFIG),
              "next": (_NEXT_KEY_CONFIG, _NEXT_KEY_PQ_CONFIG)}


class KeyUnreadable(AgentError):
    """A signing key is stored, and the key that encrypts the database does not open it."""


def key_sets(db: Optional[Session] = None) -> list:
    """``[current]``, or ``[current, next]`` during a rotation. The last is the wanted one.

    Straight from the database, never the cache: a worker that has not heard of a rotation
    yet would sign with a key the agent in front of it no longer trusts. The first key is
    minted here, by INSERT, so two workers cannot each hand out their own. Pass ``db`` where
    there is one: a poll must not need a second connection to be answered.
    """
    if db is None:
        with SessionLocal() as own:
            return key_sets(own)
    names = [n for pair in _KEY_SLOTS.values() for n in pair]
    raw = {k: v for k, v in db.query(AppConfig.key, AppConfig.value)
           .filter(AppConfig.key.in_(names), AppConfig.workgroup.is_(None)) if v}
    if _SIGNING_KEY_CONFIG not in raw:
        if config_service.set_if_absent(_SIGNING_KEY_CONFIG, agent_signing.generate_keypair()[0]):
            logger.info("agent: minted the dashboard envelope signing key")
        return key_sets(db)
    plain = {k: config_service.decrypt_value(v) for k, v in raw.items()}
    lost = sorted(k for k, v in plain.items() if not v)
    if lost:
        raise KeyUnreadable(
            f"The dashboard's agent signing key cannot be read ({', '.join(lost)}): "
            "JWT_SECRET_KEY or CONFIG_ENCRYPTION_KEY is not the one that stored it. Restore "
            "that key, or replace the signing key on the Agents page, Identity tab.")
    return [KeySet(slot, plain[ed], plain.get(pq, "")) for slot, (ed, pq) in _KEY_SLOTS.items()
            if ed in plain]


def _with_pq(keys: KeySet, db: Optional[Session] = None) -> KeySet:
    """``keys`` with its ML-DSA-65 half, minted if this is the first time it is wanted."""
    if keys.pq:
        return keys
    name = _KEY_SLOTS[keys.slot][1]
    if config_service.set_if_absent(name, agent_signing.generate_keypair_pq()[0]):
        logger.info("agent: minted the dashboard's post-quantum envelope signing key")
    return next(k for k in key_sets(db) if k.slot == keys.slot)


def envelope_signing_key() -> str:
    """The Ed25519 private key a new agent would be told to trust."""
    return key_sets()[-1].ed25519


def envelope_public_key() -> str:
    """The public half agents pin at enrolment."""
    return key_sets()[-1].public


def envelope_signing_key_pq(*, mint: bool = False) -> str:
    """The wanted set's ML-DSA-65 seed, or "" when there is none and ``mint`` is off."""
    keys = key_sets()[-1]
    return (_with_pq(keys) if mint else keys).pq


def hand_out_key(db: Session, agent: RemoteAgent) -> str:
    """The public key a just enrolled or attested agent must pin, noted on its row."""
    keys = key_sets(db)[-1]
    agent.dashboard_key_id = keys.id
    db.commit()
    return keys.public


def _trusted_by(db: Session, agent: RemoteAgent, reported: str = "") -> KeySet:
    """The key set ``agent`` verifies with. What it says itself wins over the row, which is
    only as new as its last report. One that is gone leaves nothing it would accept."""
    sets, held = key_sets(db), reported or agent.dashboard_key_id
    return next((k for k in sets if k.id == held), sets[0])


def _sign(keys: KeySet, payload: dict) -> dict:
    return {"signature": agent_signing.sign_envelope(keys.ed25519, payload),
            "signature_pq": (agent_signing.sign_bytes_pq(
                keys.pq, agent_signing.serialize(payload)) if keys.pq else "")}


def sign_for_agent(db: Session, agent: RemoteAgent, payload: dict, *, reported: str = "") -> dict:
    """``{signature, signature_pq}`` over what ``agent`` is about to act on.

    The second is there whenever the dashboard has the key, bound row or not: an agent whose
    last key exchange lost its answer may already require it, and any other ignores it."""
    return _sign(_trusted_by(db, agent, reported), payload)


def exchange_signing_keys(db: Session, agent: RemoteAgent, *, public_key_pq: str,
                          challenge: str, audience: str, holds: str = "") -> dict:
    """Bring an agent to the keys the dashboard wants: bind its ML-DSA-65 key and hand it
    the dashboard's, or end their use when the setting is off; and during a rotation, give
    it the next key set. The caller has checked that the request was signed by
    ``public_key_pq``, when there is one.

    Trust carries over from the keys the two already hold, so what this protects is
    everything after it: it must happen before such a key can be broken, not after.

    ``holds`` is the id of the key the agent trusts. An agent before 2.21 sends none and
    cannot change its Ed25519 half, so its answer stays within the set it has. Which set an
    agent uses is noted when it next reports, not here: this answer may never arrive.
    """
    # The setting straight from the database: this worker's copy can be seconds old, and an
    # agent that hears "on" from one worker and "off" from the next would go back and forth.
    config_service.invalidate()
    signer = _trusted_by(db, agent, holds)
    target = key_sets(db)[-1] if holds else signer
    dashboard_key = ""
    if public_key_pq and config_service.get_bool(PQ_SIGNATURES):
        try:
            agent_signing.load_public_key_pq(public_key_pq)
        except agent_signing.SignatureError as exc:
            raise AgentError(f"Invalid public key: {exc}")
        target = _with_pq(target, db)
        dashboard_key = agent_signing.public_key_pq_b64(target.pq)
        if target.slot == signer.slot:
            signer = target
    changed = (agent.public_key_pq or "") != (public_key_pq if dashboard_key else "")
    if changed:
        agent.public_key_pq = public_key_pq if dashboard_key else None
        db.commit()
    statement = agent_signing.key_statement(
        agent_id=agent.id, audience=audience, challenge=challenge,
        agent_key=public_key_pq if dashboard_key else "", dashboard_key=dashboard_key)
    if holds:
        statement["dashboard_signing_key"] = target.public
    return {"changed": changed, "statement": statement, **_sign(signer, statement)}


# ── Rotating it (operator side) ───────────────────────────────────────────────

def _live_agents(db: Session) -> list:
    return [a for a in db.query(RemoteAgent).filter(RemoteAgent.is_active.is_(True))
            .order_by(RemoteAgent.name).all() if a.public_key]


def key_state(agent: RemoteAgent, sets: list) -> str:
    """``current`` (trusts the wanted key), ``waiting`` (trusts the one being replaced) or
    ``lost`` (trusts one that is gone, so it refuses every job)."""
    held = agent.dashboard_key_id or sets[0].id
    if held == sets[-1].id:
        return "current"
    return "waiting" if any(held == k.id for k in sets) else "lost"


def _key_hint(agent: RemoteAgent, state: str) -> str:
    spire = agent.auth_mode == "spiffe"
    if state == "lost":
        return ("Refuses every job. " + ("Restart it." if spire else
                                         "Issue it a new enrolment code."))
    if _version_at_least(agent, MIN_KEY_ROTATION_VERSION):
        return ("Moves at its next poll with no job running."
                if status_of(agent) == "online" else "Offline. Moves when it is back.")
    if spire:
        return "Moves when it next attests: restart it, or wait for its daily one."
    return "Update it to 2.21 or later, or issue it a new enrolment code."


def key_rotation_status(db: Session) -> dict:
    """For the Agents page. Names keys by the start of their id, never the key."""
    try:
        sets = key_sets(db)
    except KeyUnreadable as exc:
        return {"rotating": False, "unreadable": str(exc), "key": "", "next_key": "",
                "agents": len(_live_agents(db)), "behind": []}
    agents = _live_agents(db)
    behind = [{"id": a.id, "name": a.name, "state": state, "hint": _key_hint(a, state)}
              for a in agents if (state := key_state(a, sets)) != "current"]
    return {"rotating": len(sets) > 1, "unreadable": "", "key": sets[0].id[:12],
            "next_key": sets[1].id[:12] if len(sets) > 1 else "",
            "agents": len(agents), "behind": behind}


def start_key_rotation(db: Session) -> None:
    """Mint the next key set. From here agents move to it as they poll, and the old one goes
    on working for those that have not."""
    try:
        sets = key_sets(db)
    except KeyUnreadable:
        _replace_unreadable_keys(db)
        return
    if len(sets) > 1:
        raise AgentError("A rotation is already in progress.")
    # NULL means "the only key there has been", which stops being true now.
    db.query(RemoteAgent).filter(RemoteAgent.dashboard_key_id.is_(None),
                                 RemoteAgent.public_key.isnot(None)).update(
        {RemoteAgent.dashboard_key_id: sets[0].id}, synchronize_session=False)
    db.commit()
    # The Ed25519 half last: it is what makes the set exist, so it is never seen half made.
    config_service.set_if_absent(_NEXT_KEY_PQ_CONFIG, agent_signing.generate_keypair_pq()[0])
    if not config_service.set_if_absent(_NEXT_KEY_CONFIG, agent_signing.generate_keypair()[0]):
        raise AgentError("A rotation is already in progress.")


def _replace_unreadable_keys(db: Session) -> None:
    """Nothing can be signed with the stored keys, so no agent can be moved off them."""
    db.query(RemoteAgent).filter(RemoteAgent.public_key.isnot(None)).update(
        {RemoteAgent.dashboard_key_id: "unreadable"}, synchronize_session=False)
    db.query(AppConfig).filter(
        AppConfig.key.in_([n for pair in _KEY_SLOTS.values() for n in pair])).delete(
        synchronize_session=False)
    db.commit()
    config_service.invalidate()
    key_sets()


def finish_key_rotation(db: Session, *, force: bool = False) -> int:
    """Destroy the old key set. Returns how many agents still trusted it, and so refuse
    every job from now on; refuses to leave any behind unless ``force``."""
    sets = key_sets(db)
    if len(sets) < 2:
        raise AgentError("No rotation is in progress.")
    left = [a.name for a in _live_agents(db) if key_state(a, sets) == "waiting"]
    if left and not force:
        raise AgentError(f"{len(left)} agent(s) still trust the old key: "
                         f"{', '.join(left[:5])}{'…' if len(left) > 5 else ''}.")
    # One transaction, and the current slot is where an older release looks too. Only the
    # caller whose DELETE finds the row goes on, so finishing twice cannot empty it.
    rows = {r.key: r.value for r in db.query(AppConfig).filter(
        AppConfig.key.in_(_KEY_SLOTS["next"]), AppConfig.workgroup.is_(None)).all()}
    db.expunge_all()
    for (old, new) in zip(*_KEY_SLOTS.values()):
        gone = db.query(AppConfig).filter(AppConfig.key == new).delete(synchronize_session=False)
        if not gone:
            db.rollback()
            raise AgentError("No rotation is in progress.")
        db.query(AppConfig).filter(AppConfig.key == old).delete(synchronize_session=False)
        db.add(AppConfig(key=old, value=rows[new]))
    db.commit()
    config_service.invalidate()
    return len(left)


# ── Registration (operator side) ──────────────────────────────────────────────

def create_agent(db: Session, *, name: str, site: str = "", description: str = "",
                 created_by: str = "") -> tuple[RemoteAgent, str]:
    """Register an agent and return it with its one-time enrolment code.

    The code is returned exactly once, like a PAT — only its hash is stored.
    """
    name = (name or "").strip()
    if not name:
        raise AgentError("Agent name is required.")
    if len(name) > 64:
        raise AgentError("Agent name must be 64 characters or fewer.")
    if db.query(RemoteAgent).filter(RemoteAgent.name == name).first():
        raise AgentError(f"An agent named '{name}' already exists.")

    code = new_enroll_code()
    agent = RemoteAgent(
        name=name,
        site=(site or "").strip(),
        description=(description or "").strip(),
        enroll_code_hash=hash_code(code),
        enroll_expires_at=utcnow() + timedelta(minutes=ENROLL_TTL_MINUTES),
        created_by=created_by,
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)
    return agent, code


def reissue_enroll_code(db: Session, agent: RemoteAgent) -> str:
    """A fresh enrolment code for a reinstall, keeping the row and its history.

    Clears the public key too: the agent is being replaced, and leaving the old key
    valid would mean the retired container could still lease work.

    Also the ROLLBACK from SPIRE: the SPIFFE binding is cleared with the key, so the row
    is back to plain Ed25519 enrolment and an SVID for the old identity attests nothing.
    """
    _forget_spire(agent)
    code = new_enroll_code()
    agent.enroll_code_hash = hash_code(code)
    agent.enroll_expires_at = utcnow() + timedelta(minutes=ENROLL_TTL_MINUTES)
    agent.public_key = None
    agent.public_key_pq = None
    agent.enrolled_at = None
    agent.spiffe_id = None
    agent.auth_mode = None
    db.commit()
    return code


# ── SPIRE attestation ─────────────────────────────────────────────────────────
# docs/design/agent-and-human-identity.md, "Agent → dashboard". The agent presents a
# JWT-SVID (audience-bound to this dashboard's attest route) plus a public key it just
# generated IN MEMORY, and a signature by that key over the SVID. The SVID says who;
# the signature proves the presenter holds the key being bound; spiffe_assertion makes
# the SVID single-use, so a copy lifted from a TLS-inspecting proxy's log after the
# agent used it binds nothing. Every request after this is the ordinary signed path.

ATTEST_PROOF_CONTEXT = b"vm-dashboard/agent-attest/v1\n"


def attest_proof_message(svid: str) -> bytes:
    """What the attesting agent signs with its new key."""
    return ATTEST_PROOF_CONTEXT + (svid or "").encode()


def bind_spiffe_id(db: Session, agent: RemoteAgent, spiffe_id: str) -> RemoteAgent:
    """Bind (or, with "", unbind) the SPIFFE ID this agent will attest as.

    Binding does not touch the current key: an Ed25519 agent keeps working until it
    first attests, and only then is its old key replaced. Unbinding an agent that is
    running on an attested key cuts that key off too — otherwise an identity nobody
    vouches for any more would keep leasing work until the container restarted.
    """
    from . import spiffe_assertion
    spiffe_id = (spiffe_id or "").strip()
    if agent.spiffe_id and spiffe_id != agent.spiffe_id:
        # The old identity's registration goes with the binding.
        _forget_spire(agent)
    if not spiffe_id:
        if agent.auth_mode == "spiffe":
            agent.public_key = None
            agent.public_key_pq = None
            agent.auth_mode = None
        agent.spiffe_id = None
        db.commit()
        return agent
    if not spiffe_assertion.valid_spiffe_id(spiffe_id):
        raise AgentError("Not a SPIFFE ID — expected spiffe://<trust-domain>/<path>.")
    other = (db.query(RemoteAgent)
             .filter(RemoteAgent.spiffe_id == spiffe_id, RemoteAgent.id != agent.id).first())
    if other:
        raise AgentError(f"{spiffe_id} is already bound to agent {other.name!r}.")
    agent.spiffe_id = spiffe_id
    db.commit()
    return agent


def attest(db: Session, *, svid: str, public_key: str, proof: str, audiences,
           agent_version: str = "", policy_hash: str = "", ip: str = "") -> RemoteAgent:
    """Bind an in-memory key to the agent a valid, unused JWT-SVID identifies.

    Throttled and failure-recorded exactly like enrolment, which is the other route
    that authenticates with something other than a signature. Every refusal is one
    message to the caller; the reason goes to the log.
    """
    agent_guard.check_enroll(db, ip=ip)
    try:
        return _attest(db, svid=svid, public_key=public_key, proof=proof,
                       audiences=audiences, agent_version=agent_version,
                       policy_hash=policy_hash, ip=ip)
    except AgentError:
        agent_guard.record_enroll_failure(db, ip=ip)
        raise


def _attest(db: Session, *, svid: str, public_key: str, proof: str, audiences,
            agent_version: str, policy_hash: str, ip: str) -> RemoteAgent:
    from . import spiffe_assertion
    refused = AgentError("Attestation refused.")
    try:
        claims = spiffe_assertion.verify(db, svid or "", audiences)
    except spiffe_assertion.AssertionError_ as exc:
        logger.warning("agent attest refused: %s", exc)
        raise refused
    sub = str(claims["sub"])
    agent = db.query(RemoteAgent).filter(RemoteAgent.spiffe_id == sub).first()
    if agent is None:
        logger.warning("agent attest refused: no agent is bound to %s", sub)
        raise refused
    if not agent.is_active:
        logger.warning("agent attest refused: agent %s (%s) is revoked", agent.name, sub)
        raise refused
    try:
        agent_signing.load_public_key(public_key)
    except agent_signing.SignatureError as exc:
        raise AgentError(f"Invalid public key: {exc}")
    if not agent_signing.verify_bytes(public_key, proof or "", attest_proof_message(svid)):
        logger.warning("agent attest refused: proof of possession failed for %s", sub)
        raise refused
    # Last, so a refused attempt never burns the SVID for a retry that would succeed.
    try:
        spiffe_assertion.consume(db, svid, claims["exp"])
    except spiffe_assertion.AssertionError_ as exc:
        logger.warning("agent attest refused for %s: %s", sub, exc)
        raise refused

    from . import agent_assurance_service
    # Before the key is replaced: remembers the old one (a copy still signing with it is
    # a clone) and compares the policy hash with the one on record.
    agent_assurance_service.note_attest(db, agent, new_key=public_key,
                                        policy_hash=policy_hash, ip=ip)
    now = utcnow()
    agent.public_key = public_key          # replaces any Ed25519 key: one key per agent
    agent.public_key_pq = None             # the old identity's; the new one binds its own
    agent.auth_mode = "spiffe"
    agent.agent_version = (agent_version or "")[:32]
    agent.policy_hash = (policy_hash or "")[:64] or agent.policy_hash
    agent.enrolled_at = agent.enrolled_at or now
    agent.last_seen_at = now
    agent.last_seen_ip = (ip or "")[:45]
    # An outstanding enrolment code would be a second way in for an identity that is
    # now vouched for by SPIRE. Burn it.
    agent.enroll_code_hash = None
    agent.enroll_expires_at = None
    db.commit()
    db.refresh(agent)
    agent_assurance_service.check_version(db, agent)
    return agent


def _forget_spire(agent: RemoteAgent) -> list:
    """Remove the SPIRE registration the dashboard made for ``agent``, best-effort.

    What could not be removed is kept on the instance as ``spire_left_behind`` for the
    route to report; the revoke or unbind itself has already happened either way."""
    problems = []
    if agent.spiffe_id:
        try:
            from . import dashboard_spire
            problems = dashboard_spire.forget_agent(agent.id, agent.spiffe_id)
        except Exception as exc:  # noqa: BLE001 - must never fail the revoke
            logger.warning("SPIRE cleanup for agent %s failed: %s", agent.id, exc)
            # Fixed text: this list is returned to the caller, and an exception's own
            # text is not something to hand back. The detail is in the log line above.
            problems = ["SPIRE cleanup failed; see the dashboard log and remove the "
                        "registration by hand."]
    agent.spire_left_behind = problems
    return problems


def revoke_agent(db: Session, agent: RemoteAgent) -> int:
    """Deactivate an agent and fail every job it currently holds.

    Failing the in-flight jobs is the point. Deactivating alone would leave rows
    ``running`` until ``reconcile_stale_jobs`` noticed ten minutes later, and an
    operator who just hit Revoke should not have to wonder whether something is still
    executing out there.
    """
    agent.is_active = False
    agent.public_key = None
    agent.public_key_pq = None
    agent.enroll_code_hash = None
    db.commit()
    # And SPIRE stops issuing SVIDs for it. The binding stays on the row, as the record of
    # what it was; nothing can attest to a revoked row anyway.
    _forget_spire(agent)

    held = db.query(Job).filter(Job.agent_id == agent.id,
                                Job.status.in_(("queued", "running"))).all()
    for job in held:
        if job.status == "running":
            job_service.set_failed(db, job.id, "Agent was revoked while it held this job.")
        else:
            job_service.set_cancelled(db, job.id)
    return len(held)


def delete_agent(db: Session, agent: RemoteAgent) -> int:
    """Permanently remove a revoked agent's row. Returns how many jobs were orphaned.

    Callers must have revoked it first — the API enforces that, not this function, so a
    test can still exercise the deletion path directly.

    The `Job.agent_id` foreign key is ``ondelete="SET NULL"``, but SQLite does not
    enforce foreign keys unless `PRAGMA foreign_keys=ON` is set per connection, and
    nothing here sets it. So the null-out is done explicitly rather than relied upon:
    otherwise the jobs would keep pointing at an id that no longer exists, and the next
    lease query joining on it would quietly return nothing on SQLite while working on
    PostgreSQL — the worst kind of difference between dev and prod.

    `config_mgmt_routes` is deleted explicitly for exactly the same reason, and it fails
    worse: a surviving route would keep resolving every Config-Management run in its
    range to an agent id that no longer exists, so those runs would be refused rather
    than falling back to the agent that discovered the VM.
    """
    from . import config_mgmt_route_service as cmr

    orphaned = (
        db.query(Job)
        .filter(Job.agent_id == agent.id)
        .update({Job.agent_id: None}, synchronize_session=False)
    )
    cmr.delete_for_agent(db, agent.id)
    # A cluster naming it as its Kubernetes executor goes back to the remote worker.
    from . import k8s_executor_service
    k8s_executor_service.clear_for_agent(db, agent.id)
    db.delete(agent)
    db.commit()
    return orphaned


def status_of(agent: RemoteAgent, *, now: Optional[datetime] = None) -> str:
    """Derived, never stored — a stored status is how a row still reads 'online' three
    weeks after the container died."""
    if not agent.is_active:
        return "revoked"
    if not agent.public_key:
        return "enrolling"
    if not agent.last_seen_at:
        return "offline"
    now = now or utcnow()
    fresh = (now - agent.last_seen_at).total_seconds() <= ONLINE_WINDOW_SECONDS
    return "online" if fresh else "offline"


# ── Enrolment (agent side) ────────────────────────────────────────────────────

def enroll(db: Session, *, code: str, public_key: str, agent_version: str = "",
           policy_hash: str = "", ip: str = "") -> RemoteAgent:
    """Redeem a one-time enrolment code, throttled on the way in.

    This is the only unauthenticated route in the agent API, and on the agent overlay it
    is the only unauthenticated route reachable from a hostile network at all, so the
    guard wraps it here rather than at the endpoint — every caller gets it, including a
    future one that forgets.

    Only failures are recorded, so enrolling a fleet back to back never trips the cap.
    """
    agent_guard.check_enroll(db, ip=ip)
    try:
        return _redeem(db, code=code, public_key=public_key,
                       agent_version=agent_version, policy_hash=policy_hash, ip=ip)
    except AgentError:
        # Recorded for every refusal, whether the code was unknown, expired, revoked or
        # malformed. Distinguishing them here would leak which part the caller got right,
        # exactly as the endpoint's single 401 shape avoids doing.
        agent_guard.record_enroll_failure(db, ip=ip)
        raise


def _redeem(db: Session, *, code: str, public_key: str, agent_version: str = "",
            policy_hash: str = "", ip: str = "") -> RemoteAgent:
    """Bind the agent's public key to the row named by a valid enrolment code.

    Looked up by hash, then confirmed with a constant-time compare. The lookup is
    already an indexed equality on a hash so it leaks nothing by itself; the compare is
    belt-and-braces against a future refactor that reaches for a different query shape.
    """
    code = (code or "").strip()
    if not code.startswith(ENROLL_CODE_PREFIX):
        raise AgentError("Invalid enrolment code.")

    code_hash = hash_code(code)
    agent = db.query(RemoteAgent).filter(RemoteAgent.enroll_code_hash == code_hash).first()
    if not agent or not hmac.compare_digest(agent.enroll_code_hash or "", code_hash):
        raise AgentError("Invalid enrolment code.")
    if not agent.is_active:
        raise AgentError("This agent has been revoked.")
    if agent.enroll_expires_at and agent.enroll_expires_at < utcnow():
        raise AgentError("Enrolment code has expired. Issue a new one from the Agents page.")

    # Reject a malformed key here rather than storing it and failing every later poll
    # with an unexplained 401. Translated to AgentError so the endpoint answers 400
    # like every other bad-input case, instead of leaking a 500.
    try:
        agent_signing.load_public_key(public_key)
    except agent_signing.SignatureError as exc:
        raise AgentError(f"Invalid public key: {exc}")

    agent.public_key = public_key
    agent.public_key_pq = None
    agent.policy_hash = (policy_hash or "")[:64]
    agent.agent_version = (agent_version or "")[:32]
    agent.enrolled_at = utcnow()
    agent.last_seen_at = utcnow()
    agent.last_seen_ip = (ip or "")[:45]
    # Single-use: consumed on success, so a captured code cannot enroll a second,
    # attacker-controlled container against the same row.
    agent.enroll_code_hash = None
    agent.enroll_expires_at = None
    db.commit()
    db.refresh(agent)
    return agent


# ── Request authentication ────────────────────────────────────────────────────

def authenticate(db: Session, *, agent_id: str, timestamp: str, nonce: str,
                 signature: str, audience: str, method: str, path: str,
                 body: bytes, ip: str = "", signature_pq: str = "") -> RemoteAgent:
    """Verify a signed agent request. Raises :class:`AgentError` on any failure.

    Order matters: signature first, nonce second. Recording a nonce before knowing the
    signature is valid would let an unauthenticated caller who can guess an agent id
    burn that agent's nonces and lock it out of its own queue.
    """
    agent = db.query(RemoteAgent).filter(RemoteAgent.id == agent_id).first()
    if not agent or not agent.is_active or not agent.public_key:
        raise AgentError("Unknown or inactive agent.")

    def _verifies(key, key_pq=""):
        return agent_signing.verify_request(
            key, agent_id=agent_id, timestamp=timestamp, nonce=nonce,
            signature=signature, audience=audience, method=method, path=path, body=body,
            public_pq_b64=key_pq, signature_pq=signature_pq)

    # An agent that has bound a post-quantum key must use it.
    if not _verifies(agent.public_key, agent.public_key_pq or ""):
        # Signed by the key the last attestation replaced: a second copy is still running.
        # Refused all the same; the check only decides whether a person is told.
        from . import agent_assurance_service
        agent_assurance_service.caught_previous_key(db, agent, _verifies)
        raise AgentError("Signature verification failed.")

    # Between the signature and the nonce, deliberately. After the signature so an
    # unauthenticated caller who guesses an agent id cannot spend that agent's budget —
    # the same argument the nonce ordering above makes. Before the nonce insert so a
    # throttled flood stops growing `agent_nonces` at the cap instead of past it.
    # Raises AgentThrottled, which is NOT an AgentError: it must reach the client as 429,
    # not as the 401 that tells an agent it was revoked.
    agent_guard.check_request(db, agent_id, slots=ansible_slots(agent))

    if not _consume_nonce(db, agent_id, nonce):
        raise AgentError("Replayed request.")

    agent.last_seen_at = utcnow()
    if ip:
        agent.last_seen_ip = ip[:45]
    db.commit()
    return agent


def _consume_nonce(db: Session, agent_id: str, nonce: str) -> bool:
    """Record a nonce, returning False if it was already used.

    The unique constraint IS the check — an INSERT that raises IntegrityError is a
    replay. Doing it as a SELECT-then-INSERT would leave a window in which two
    concurrent copies of the same captured request both pass.
    """
    if not nonce or len(nonce) > 64:
        return False
    try:
        db.add(AgentNonce(agent_id=agent_id, nonce=nonce, seen_at=utcnow()))
        db.commit()
        return True
    except IntegrityError:
        db.rollback()
        return False


def sweep_nonces(db: Session, *, older_than_seconds: int = 0) -> int:
    """Drop nonces older than the signature window — they can no longer be replayed
    because the timestamp check would reject them anyway, so keeping them is pure
    storage. Called opportunistically from the lease path."""
    cutoff = utcnow() - timedelta(
        seconds=older_than_seconds or (agent_signing.SIGNATURE_WINDOW_SECONDS * 4))
    deleted = db.query(AgentNonce).filter(AgentNonce.seen_at < cutoff).delete(
        synchronize_session=False)
    db.commit()
    return deleted


# ── The lease ─────────────────────────────────────────────────────────────────

def lease_one(db: Session, agent: RemoteAgent, *,
              want_job_types=None) -> Optional[dict]:
    """Atomically lease this agent's oldest queued job, or return None.

    A near-copy of ``jobs_worker._claim_one`` with the filter changed from
    ``status='pending'`` to ``status='queued' AND agent_id=:id``. The
    ``UPDATE … WHERE`` **rowcount is the lock**: only the caller whose UPDATE matched
    the row owns it, so two copies of an agent — or an agent racing its own retry —
    never both execute one job. Portable across SQLite and PostgreSQL; no
    ``SKIP LOCKED``.

    Returns a plain dict, not the ORM row, so the caller can build a response without
    detached-instance surprises.

    The time-and-approval clauses come from ``job_service.claimable_now``, shared with
    ``_claim_one``. They are NOT optional here and they are not a copy: a config-
    management run against an on-prem target is agent-executed, so this is the claim
    query a change window most often has to hold back. This function also predates
    ``retry_after`` and never honoured it, which meant an agent-bound job that failed
    transiently was re-leased instantly instead of waiting out its backoff; routing
    through the shared predicate fixes that too.
    """
    # Paused from the Agents page: still heartbeats (authenticate bumped last_seen_at),
    # and jobs it already holds finish, but it is handed nothing new.
    if getattr(agent, "paused", None):
        return None
    allowed = allowed_job_types(agent)
    # Kubernetes work carries a cluster-admin kubeconfig: leasable only by an agent the
    # dashboard owns (k8s_executor_service), whatever its grant says.
    if "agent_k8s" in allowed:
        from . import k8s_executor_service
        if not k8s_executor_service.qualifies(db, agent):
            allowed = tuple(t for t in allowed if t != "agent_k8s")
    # Upgrade and restart: gated when they are queued (agent_lifecycle_service.host_gate),
    # and claimable only by a SPIRE-attested agent, whose successor can finish the job.
    if (getattr(agent, "auth_mode", None) or "ed25519") == "spiffe":
        from .agent_lifecycle_service import CONTROL_JOB_TYPES
        allowed = allowed + CONTROL_JOB_TYPES
    # An agent running several jobs at once asks only for what it has a free slot for.
    # Intersected with the grant, so the request can narrow the claim and never widen it.
    if want_job_types is not None:
        wanted = {str(t) for t in want_job_types}
        allowed = tuple(t for t in allowed if t in wanted)
    if not allowed:
        return None

    while True:
        job = (
            db.query(Job)
            .filter(Job.status == "queued", Job.agent_id == agent.id,
                    Job.job_type.in_(allowed),
                    *job_service.claimable_now())
            .order_by(func.coalesce(Job.scheduled_for, Job.created_at).asc())
            .first()
        )
        if job is None:
            return None
        now = utcnow()
        claimed = (
            db.query(Job)
            .filter(Job.id == job.id, Job.status == "queued", Job.agent_id == agent.id)
            .update({Job.status: "running", Job.started_at: now, Job.updated_at: now},
                    synchronize_session=False)
        )
        db.commit()
        if claimed == 1:
            fresh = db.query(Job).filter(Job.id == job.id).first()
            return {"id": fresh.id, "job_type": fresh.job_type,
                    "meta": fresh.metadata_dict or {}}
        # Lost the race — try the next candidate.


def allowed_job_types(agent: RemoteAgent) -> tuple:
    """The intersection of what agents may run and what THIS agent may run.

    Intersected, never replaced: a per-agent list can only ever narrow
    :data:`AGENT_JOB_TYPES`, so granting an agent a type the dashboard does not support
    is not expressible.
    """
    per_agent = agent.allowed_job_types_list
    if not per_agent:
        return AGENT_JOB_TYPES
    return tuple(t for t in AGENT_JOB_TYPES if t in per_agent)


# The agent build that first understood `dashboard_secret` in its connections.yaml and
# could open a sealed credential. Below this, that key is an unknown key the agent ignores.
MIN_DASHBOARD_SECRET_VERSION = (2, 1)

# The agent build that first carried the `agent_ansible` handler and the streaming sibling
# runner. Below this the job type is not in HANDLERS at all.
MIN_ANSIBLE_VERSION = (2, 3)

# The agent build that first carried the `agent_gateway` handler — the POV Gateway. Below
# this the job type is not in HANDLERS at all, so the agent refuses it by name.
MIN_GATEWAY_VERSION = (2, 4)

# The agent build that first carried the `agent_ui_robot` handler and its own job slot.
MIN_UI_ROBOT_VERSION = (2, 18)

# The first agent that seals with ML-KEM (agent_sealing v2).
MIN_PQ_SEAL_VERSION = (2, 19)
# The first agent that takes a new dashboard signing key without enrolling again.
MIN_KEY_ROTATION_VERSION = (2, 21)

# The agent build that first carried the `agent_storage` handler and the shares.yaml
# reader — the remote filesystem / UNC storage backend. Below this the job type is not in
# HANDLERS at all, so the agent refuses it by name.
MIN_STORAGE_VERSION = (2, 5)

# The agent build that first understood `dashboard_secret: true` on a shares.yaml entry.
# Below this the key is ignored, and the agent offers whatever password is left in
# shares.yaml — or none — to the file server.
MIN_SHARE_SECRET_VERSION = (2, 7)

# The agent build that first understood directories: the `directory` discovery scan (an
# anonymous LDAP rootDSE read) and the `directory` Config-Management run kind. Below this
# the scan kind is unknown and a directory run is refused by its closed run-kind map.
MIN_DIRECTORY_VERSION = (2, 8)

# The agent build that first understood the bundle's `windows_ssh` field (a Windows server
# over OpenSSH, which is how dashboard-deployed cloud Windows servers are configured) and
# ran several Config-Management jobs at once (`ansible.max_concurrent`). A Linux cloud VM
# needs nothing new and runs on any agent with the Ansible handler.
MIN_CLOUD_WINDOWS_VERSION = (2, 9)

# The agent build Kubernetes work on a dashboard-owned agent needs. 2.12 first carried the
# `agent_k8s` handler, the `k8s:` policy block and the `k8s` run kind; 2.13 refuses to run
# them until its updater has verified the image's cosign signature (`k8s.verify`), and
# reports that check on every lease (k8s_executor_service.signature_refusal).
MIN_K8S_VERSION = (2, 13)

# The agent's own ceiling on `ansible.max_concurrent` (ANSIBLE_MAX_CONCURRENT_CEILING in
# runners/agent/dashboard_agent/__init__.py). A report above it is clamped: the value sizes a throttle, and an
# agent claiming a thousand slots must not buy itself a thousand times the request budget.
MAX_REPORTED_ANSIBLE_SLOTS = 8


def _version_at_least(agent: RemoteAgent, minimum: tuple) -> bool:
    """Whether this agent's self-reported version is at least ``minimum``.

    One parser for every version gate, because two would drift on the "never reported one"
    case — which must read as *too old*, not as *unknown so allow it*.
    """
    # The agent reports this string, so no regex: take the first two dot-separated fields
    # and read the leading digits of each ("2.13.1", "2.13-rc1" and " 2.13" all read 2.13).
    parts = str(agent.agent_version or "").strip()[:32].split(".")
    if len(parts) < 2:
        # Never reported one, so it has never leased under a build that reports one.
        return False
    major, minor = (_leading_int(parts[0]), _leading_int(parts[1]))
    if major is None or minor is None:
        return False
    return (major, minor) >= minimum


def _leading_int(text: str):
    """The integer a string starts with, or None. ``"13-rc1"`` -> 13, ``"x"`` -> None."""
    digits = ""
    for ch in text:
        if not ch.isdigit() or not ch.isascii():
            break
        digits += ch
    return int(digits) if digits else None


def supports_k8s(agent: RemoteAgent) -> bool:
    """Whether this agent can run Kubernetes work (``agent_k8s`` and ``k8s`` plays)."""
    return _version_at_least(agent, MIN_K8S_VERSION)


def k8s_upgrade_hint(agent: RemoteAgent) -> str:
    return (f"Agent '{agent.name}' reports version {agent.agent_version or 'unknown'}; "
            f"Kubernetes work needs agent {MIN_K8S_VERSION[0]}.{MIN_K8S_VERSION[1]} or "
            f"later. Upgrade it from the Agents page, then restart its host so the "
            f"`k8s:` policy block is written. Nothing was queued.")


def supports_ansible(agent: RemoteAgent) -> bool:
    """Whether this agent can execute a Config-Management run.

    Read at ENQUEUE time for the same reason :func:`supports_dashboard_secret` is. The
    failure mode here is louder than that one — an older agent has no ``agent_ansible``
    entry in its closed ``HANDLERS`` dict, so it refuses the job by name rather than
    running something wrong — but the refusal would land in a job's Live Output, where an
    operator reads it as a policy problem and goes to edit ``policy.yaml``. Refusing at
    enqueue is where the remedy is legible, and it leaves no job row behind.
    """
    return _version_at_least(agent, MIN_ANSIBLE_VERSION)


def ansible_upgrade_hint(agent: RemoteAgent) -> str:
    """The refusal an operator sees when the bound agent is too old to run Ansible.

    Names the Ansible runner images outright rather than saying "the sibling image". On an
    agent host that phrase reads as ``chrweav/hypervisor-runner`` — the other thing here the
    docs call a sibling, and the one an operator setting up brokering has already pulled —
    so the advice was followed to no effect. The two features share the Docker socket and
    nothing else; the Ansible path never looks at ``sibling.enabled``.

    Spells out the policy.yaml half for the same reason :func:`dashboard_secret_upgrade_hint`
    does: this fires before a job row exists, so there is no Live Output to read next.
    """
    return (f"Agent '{agent.name}' reports version "
            f"{agent.agent_version or 'unknown'} and Config Management needs at least "
            f"{'.'.join(str(p) for p in MIN_ANSIBLE_VERSION)}. Pull "
            f"chrweav/dashboard-agent:latest on that host and restart the container — "
            f"re-enrolment is not needed, the agent keeps its identity. That host also "
            f"needs `agent_ansible` in its policy.yaml `job_types`, an `ansible:` block "
            f"with its own `targets:` list, and the runner image for the kind of run "
            f"pulled — chrweav/ansible-winrm for VMs, chrweav/ansible-cloud for databases, "
            f"not the hypervisor sibling; see docs/platform/spiffe/remote-agents.md. Nothing was queued.")


def supports_pq_sealing(agent: RemoteAgent) -> bool:
    """Whether this agent asks for credentials under a post-quantum seal (agent_sealing v2)."""
    return _version_at_least(agent, MIN_PQ_SEAL_VERSION)


def supports_directory(agent: RemoteAgent) -> bool:
    """Whether this agent can discover directories and run playbooks against them."""
    return _version_at_least(agent, MIN_DIRECTORY_VERSION)


def supports_cloud_windows(agent: RemoteAgent) -> bool:
    """Whether this agent can configure a Windows server over OpenSSH."""
    return _version_at_least(agent, MIN_CLOUD_WINDOWS_VERSION)


def cloud_windows_upgrade_hint(agent: RemoteAgent) -> str:
    return (f"Agent '{agent.name}' reports version {agent.agent_version or 'unknown'} and "
            f"a Windows server over OpenSSH needs at least "
            f"{'.'.join(str(p) for p in MIN_CLOUD_WINDOWS_VERSION)}. Pull "
            f"chrweav/dashboard-agent:latest on that host and restart the container, or "
            f"take this server's range off the route so it runs on the remote worker. "
            f"Nothing was queued.")


def directory_upgrade_hint(agent: RemoteAgent) -> str:
    return (f"Agent '{agent.name}' reports version {agent.agent_version or 'unknown'} and "
            f"directories need at least {'.'.join(str(p) for p in MIN_DIRECTORY_VERSION)}. "
            f"Pull chrweav/dashboard-agent:latest on that host and restart the container — "
            f"re-enrolment is not needed. Nothing was queued.")


def supports_gateway(agent: RemoteAgent) -> bool:
    """Whether this agent can start a BeyondTrust Gateway beside itself.

    Read at ENQUEUE time, like every other version gate here. The refusal an older agent
    produces is honest — ``agent_gateway`` is simply absent from its closed ``HANDLERS``
    dict — but it lands in a job's Live Output, where "unknown job type" reads as a
    dashboard bug rather than as "this container is a build behind".
    """
    return _version_at_least(agent, MIN_GATEWAY_VERSION)


def gateway_upgrade_hint(agent: RemoteAgent) -> str:
    """The refusal an operator sees when a POV's broker is too old to run a Gateway.

    Two halves, because on a POV both are almost always true at once: the image has to be
    newer, AND the broker's ``policy.yaml`` has to grant the new job type. On a POV that
    second half is not a file the operator edits — the dashboard generates it — so the
    remedy is the Broker button, not an editor. Saying so here is the difference between
    a one-click fix and an SSH session into a customer's environment.
    """
    return (f"The control node agent '{agent.name}' reports version "
            f"{agent.agent_version or 'unknown'} and installing a Gateway needs at least "
            f"{'.'.join(str(p) for p in MIN_GATEWAY_VERSION)}. Its policy.yaml also has "
            f"to grant `agent_gateway` and carry a `gateway:` block naming the image. On "
            f"a POV both are fixed the same way: press **Rebuild control node** on the POV to re-issue "
            f"the enrolment and rewrite the policy, having first pulled a newer "
            f"chrweav/dashboard-agent onto the control node. Nothing was queued.")


def supports_ui_robot(agent: RemoteAgent) -> bool:
    """Whether this agent can start the browser robot beside itself. Read at ENQUEUE time."""
    return _version_at_least(agent, MIN_UI_ROBOT_VERSION)


def ui_robot_upgrade_hint(agent: RemoteAgent) -> str:
    """The refusal for a control node too old to run the robot. Same two halves as
    :func:`gateway_upgrade_hint`: a newer image, and a policy.yaml that grants the type and
    names the robot image, which on a POV is regenerated by Rebuild control node."""
    return (f"The control node agent '{agent.name}' reports version "
            f"{agent.agent_version or 'unknown'} and the UI robot needs at least "
            f"{'.'.join(str(p) for p in MIN_UI_ROBOT_VERSION)}. Its policy.yaml also has "
            f"to grant `agent_ui_robot` and carry a `ui_robot:` block naming the image. "
            f"Pull a newer chrweav/dashboard-agent onto the control node, then press "
            f"**Rebuild control node** on the POV. Nothing was queued.")


def supports_storage(agent: RemoteAgent) -> bool:
    """Whether this agent can broker a remote filesystem / UNC share.

    Read at ENQUEUE time, like every other version gate here — and it matters more than
    most, because the storage backend is called from the request path. A job that will be
    refused on the far side still costs the operator a full round trip of waiting before
    the listing errors, and the error would land in Live Output rather than on the page
    that asked.
    """
    return _version_at_least(agent, MIN_STORAGE_VERSION)


def storage_upgrade_hint(agent: RemoteAgent) -> str:
    """The refusal an operator sees when the agent behind a share is too old.

    Names both halves, because a fresh install needs both and the second is invisible from
    the dashboard: a newer image, AND the operator's own policy.yaml granting the job type
    and the share. The dashboard cannot write that file — that is the point of it.
    """
    return (f"Agent '{agent.name}' reports version {agent.agent_version or 'unknown'} and "
            f"brokering a file share needs at least "
            f"{'.'.join(str(p) for p in MIN_STORAGE_VERSION)}. Pull a newer "
            f"chrweav/dashboard-agent onto that host, then add `agent_storage` to "
            f"`job_types:` in its policy.yaml and a `storage:` block granting the share by "
            f"name, and restart it. Nothing was queued.")


def supports_share_secret(agent: RemoteAgent) -> bool:
    """Whether this agent can fetch the SMB password the dashboard holds for its share.

    Read at ENQUEUE time, and only when the dashboard actually holds one, for the reason
    ``supports_dashboard_secret`` gives: an older agent does not fail on the key, it sends
    the leftover or empty shares.yaml password, which the file server reads as a wrong one —
    and repeated, that locks the service account out.
    """
    return _version_at_least(agent, MIN_SHARE_SECRET_VERSION)


def share_secret_upgrade_hint(agent: RemoteAgent, share: str) -> str:
    return (f"The dashboard holds the SMB password for share '{share}', but agent "
            f"'{agent.name}' reports version {agent.agent_version or 'unknown'} and needs at "
            f"least {'.'.join(str(p) for p in MIN_SHARE_SECRET_VERSION)} to fetch it. Pull "
            f"chrweav/dashboard-agent:latest on that host and restart the container, or clear "
            f"the password on /storage to keep using the one in shares.yaml. Nothing was "
            f"queued.")


def supports_dashboard_secret(agent: RemoteAgent) -> bool:
    """Whether this agent can fetch a credential the dashboard holds for it.

    Read at ENQUEUE time, because the failure it prevents is quiet and expensive. An older
    agent does not error on `dashboard_secret: true` — it does not know the key, so it
    falls through its precedence chain to a local password that the operator has just
    deleted, sends an **empty** one, and gets back the hypervisor's own "wrong username or
    password". That reads as a credential problem rather than a version problem, and on the
    30-minute sync schedule it retries until the service account locks out.

    Honest about its own limits: ``agent_version`` arrives on the lease body and is stored
    exactly as reported (see :func:`record_self_report`), so this is a compatibility guard
    for an honest fleet, not a security boundary — and nothing downstream trusts it. It
    fails *safe*: a refused enqueue, never a job that completes green. A `reported_features`
    column alongside `reported_job_types` would be the precise channel if this ever needs
    to gate something that matters.
    """
    return _version_at_least(agent, MIN_DASHBOARD_SECRET_VERSION)


def dashboard_secret_upgrade_hint(agent: RemoteAgent, conn_name: str) -> str:
    """The refusal an operator sees, with the remedy in it.

    A failed job renders ``error_message`` and nothing else, and this refusal happens
    before a job row exists at all — so whatever it does not say is not recoverable from.
    """
    return (f"Connection '{conn_name}' takes its credential from the dashboard, but agent "
            f"'{agent.name}' reports version "
            f"{agent.agent_version or 'unknown'} and needs at least "
            f"{'.'.join(str(p) for p in MIN_DASHBOARD_SECRET_VERSION)}. Pull "
            f"chrweav/dashboard-agent:latest on that host and restart the container — "
            f"re-enrolment is not needed, the agent keeps its identity. Nothing was "
            f"queued.")


def set_allowed_job_types(db: Session, agent: RemoteAgent, types) -> RemoteAgent:
    """Grant this agent a subset of :data:`AGENT_JOB_TYPES`.

    Intersected at WRITE time as well as at read time. Both, deliberately: the read-time
    intersection is what keeps a stale row safe after a type is retired from the product,
    and the write-time one keeps the stored value honest so the UI is not showing a grant
    that silently does nothing.

    An **empty** list stores NULL, which means "the default set" — not "nothing". That
    sentinel predates this writer and changing it would silently re-authorize every
    existing agent, so "grant nothing" is deliberately not expressible here: to stop an
    agent, revoke it.
    """
    wanted = [t for t in AGENT_JOB_TYPES if t in set(types or ())]
    agent.allowed_job_types = json.dumps(wanted) if wanted else None
    db.commit()
    db.refresh(agent)
    return agent


def record_self_report(db: Session, agent: RemoteAgent, *,
                       agent_version: str = "", job_types=None,
                       ansible_slots: int = 0, control=None, policy_hash: str = "",
                       reattest_hours=None, dashboard_key: str = "") -> None:
    """Store what the agent reported about itself on this lease.

    ``agent_version`` was previously written only at enrolment, so an operator who
    pulled a new image and restarted the container kept the stale value forever — and
    an upgrade gate that reads it would then refuse an agent that had in fact upgraded.

    Advisory data, not a capability: nothing here grants the agent anything, so it is
    stored as reported. Only written when it actually changed, to keep an idle fleet's
    poll from being a write per agent every five seconds.
    """
    changed = False
    version = (agent_version or "").strip()[:32]
    version_moved = bool(version and version != (agent.agent_version or ""))
    if version_moved:
        agent.agent_version = version
        changed = True

    # Agent 2.21+: which dashboard key it trusts. Believed, because lying about it only
    # gets the agent envelopes it will refuse.
    if (len(dashboard_key) == 64 and dashboard_key.isalnum()
            and dashboard_key != agent.dashboard_key_id):
        agent.dashboard_key_id = dashboard_key
        changed = True

    if job_types is not None:
        reported = sorted({str(t).strip()[:64] for t in job_types if str(t).strip()})
        encoded = json.dumps(reported) if reported else None
        if encoded != agent.reported_job_types:
            agent.reported_job_types = encoded
            changed = True

    # 0 is "not reported" (an agent before 2.9), which leaves the stored value alone.
    try:
        slots = int(ansible_slots or 0)
    except (TypeError, ValueError):
        slots = 0
    if slots > 0:
        slots = min(slots, MAX_REPORTED_ANSIBLE_SLOTS)
        if slots != (agent.reported_ansible_slots or 0):
            agent.reported_ansible_slots = slots
            changed = True

    # Agent 2.10+: whether its policy.yaml opts into upgrades and an updater is beside it.
    # Absent (older agents) leaves both alone, which is NULL: "not reported".
    if isinstance(control, dict):
        for column, key in (("control_upgrades", "upgrades_enabled"),
                            ("control_updater", "updater_present")):
            value = bool(control.get(key))
            if getattr(agent, column) is not value:
                setattr(agent, column, value)
                changed = True
        # Agent 2.13+: the updater's check of the Kubernetes image's signature.
        if "k8s_signature" in control:
            sig = str(control.get("k8s_signature") or "")[:240]
            if sig != (agent.control_k8s_signature or ""):
                agent.control_k8s_signature = sig
                changed = True

    # Agent 2.11+: how often it re-attests (0 = never). Absent leaves it alone.
    if reattest_hours is not None:
        try:
            hours = max(0, min(int(reattest_hours), 24 * 30))
        except (TypeError, ValueError):
            hours = None
        if hours is not None and hours != agent.reported_reattest_hours:
            agent.reported_reattest_hours = hours
            changed = True

    if changed:
        db.commit()

    from . import agent_assurance_service
    if policy_hash:
        agent_assurance_service.check_policy(db, agent, policy_hash)
    if version_moved:
        agent_assurance_service.check_version(db, agent)


def ansible_slots(agent: RemoteAgent) -> int:
    """How many Config-Management runs this agent says it runs at once; 1 if it never
    said, which is every agent before 2.9."""
    return max(1, min(int(agent.reported_ansible_slots or 1), MAX_REPORTED_ANSIBLE_SLOTS))


# A cancelled job is still the agent's until it winds down. Cooperative cancel works
# by the agent LEARNING about the cancel on its next heartbeat, so refusing these
# endpoints the moment the status flips would make cancel unreachable: the agent would
# keep working, never be told, and only discover it when its completion was rejected.
WINDING_DOWN = ("running", "cancelled")


def owned_job(db: Session, agent: RemoteAgent, job_id: str,
              *, statuses: tuple = WINDING_DOWN) -> Job:
    """Fetch a job this agent currently holds, or refuse.

    Every per-job endpoint goes through here. The ``agent_id`` equality is what stops
    one agent from reading or completing another's job — the highest-severity bug this
    API could have, and the reason it lives in one function rather than being repeated
    at each call site.
    """
    job = db.query(Job).filter(Job.id == job_id).first()
    if not job or job.agent_id != agent.id:
        # Deliberately identical to the not-found case: an agent must not be able to
        # probe for the existence of jobs belonging to another agent.
        raise AgentError("Job not found for this agent.")
    if job.status not in statuses:
        raise AgentError(f"Job is not leased by this agent (status '{job.status}').")
    return job


# ── Reporting back ────────────────────────────────────────────────────────────

def append_logs(db: Session, job: Job, lines: list) -> int:
    """Persist agent log lines as Live Output, capped and sanitised.

    Output originates from an untrusted target on the far side of the agent and is
    rendered in the dashboard UI, so control characters are stripped here — the one
    place every agent-produced line passes through.
    """
    from ..database import JobLog
    if not lines:
        return 0
    existing = db.query(JobLog).filter(JobLog.job_id == job.id).count()
    budget = max(0, MAX_LOG_LINES_PER_JOB - existing)
    accepted = [_sanitize_line(line)
                for line in lines[:min(MAX_LOG_LINES_PER_REQUEST, budget)]]
    # One transaction for the batch, not one per line (job_service.append_job_logs).
    job_service.append_job_logs(db, job.id, accepted)
    return len(accepted)


def _sanitize_line(line) -> str:
    """Strip C0/C1 control characters (except tab) and truncate.

    ANSI escapes from a compromised vCenter or apiserver would otherwise be replayed
    into an operator's browser and terminal.
    """
    text = str(line if line is not None else "")
    cleaned = "".join(
        ch for ch in text
        if ch == "\t" or (ord(ch) >= 32 and not (0x7F <= ord(ch) <= 0x9F))
    )
    if len(cleaned) > MAX_LOG_LINE_CHARS:
        cleaned = cleaned[:MAX_LOG_LINE_CHARS] + " …[truncated]"
    return cleaned


def complete_job(db: Session, agent: RemoteAgent, job: Job, *, status: str,
                 result: Optional[dict] = None, error: str = "") -> str:
    """Finish a leased job. Returns the terminal status actually applied.

    A job the operator already cancelled stays cancelled. The agent is expected to
    report `failed` when it winds down after seeing the cancel flag, and rewriting the
    row would replace the operator's deliberate action with a failure they did not
    cause — the /jobs page would show a red error for something that worked as asked.
    """
    if job.status == "cancelled":
        return "cancelled"
    if status == "completed":
        payload = result or {}
        encoded = json.dumps(payload)
        if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
            job_service.set_failed(
                db, job.id,
                f"Agent result exceeded {MAX_RESULT_BYTES // 1024} KB and was rejected.")
            return "failed"
        job_service.set_completed(db, job.id, payload)
        _record_config_drift(db, job)
        return "completed"

    job_service.set_failed(db, job.id, (error or "The agent reported a failure.")[:2000])
    return "failed"


def _record_config_drift(db: Session, job: Job) -> None:
    """Record a successful agent Config-Management apply, for the drift signals.

    The dashboard-local runner does this inline in ``ansible_local_run_service``, where the
    playbook bytes are in hand. An agent run has no such moment — the bytes were sealed and
    sent minutes ago — so the bundle route stamped the content hash onto the job row and this
    reads it back.

    Hooked on the SUCCESS path only, which is what makes hooking ``complete_job`` sufficient
    here: ``reconcile_stale_jobs`` writes ``failed`` inline without passing through this
    function, so a hook that had to fire on failure too would be skipped on every reap.

    Best-effort, like the local path's: a drift-tracking hiccup must never turn a run that
    genuinely succeeded into a failure.
    """
    if job.job_type != "agent_ansible":
        return
    meta = job.metadata_dict or {}
    target = str(meta.get("target_host") or "")
    asset = str(meta.get("asset") or "")
    content_hash = str(meta.get("content_hash") or "")
    if not (target and asset and content_hash):
        return
    try:
        from . import config_drift
        config_drift.record_apply(
            db, target=target, playbook_ref=asset, content_hash=content_hash,
            inputs_hash=config_drift.inputs_hash(meta.get("extra_vars") or {}),
            job_id=job.id)
    except Exception:  # noqa: BLE001
        logger.warning("agent: config-drift record failed for job %s", job.id,
                       exc_info=True)


def audit(db: Session, agent: RemoteAgent, action: str, *, details: Optional[dict] = None,
          ip: str = "") -> None:
    """Record an agent action on the tamper-evident chain.

    Actor is ``agent:{name}`` so agent activity is distinguishable from a human's at a
    glance and cannot be confused with a user account of the same name.
    """
    try:
        job_service.log_audit(db, f"agent:{agent.name}", action,
                              ip_address=ip or None, details=details or {})
    except Exception:  # noqa: BLE001 — an audit hiccup must not fail the agent's work
        logger.warning("agent: could not write audit entry for %s", action, exc_info=True)
