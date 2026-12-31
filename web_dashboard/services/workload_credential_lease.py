"""Durable, cross-process store for provider-issued credential leases.

``workload_credentials_service`` mints credentials (or, per cloud, HashiCorp Vault's AWS or
Azure secrets engine through ``vault_service``: see :func:`issuer_for`); this module decides *whether we are
allowed to mint again* and *what to hand out when the answer is no*. Deliberately the same
shape as ``cost_cache`` — read that module's docstring first, because the two share three
invariants and diverge in two ways that matter.

**A failure never overwrites a success.** The payload column is written only when a
generate succeeded; a failure writes the error and cooldown columns and leaves the working
credential exactly where it was. For a cost figure the consequence of getting this wrong is
a blank tile. Here it is worse: a cleared credential is indistinguishable from a deployment
that was never on the dynamic tier at all, so the dashboard would silently look
mis-configured rather than broken.

**The state is shared and durable.** ``gunicorn -w 2`` plus ``jobs_worker`` is three
processes. A process-local dict would give each one its own lease — and unlike a cached
number, a lease is *billable*. Workload Credentials charges per issuance, so three
processes minting independently is three times the invoice for one credential, and every
image rebuild would discard them and re-mint.

**A failing configuration is left alone.** ``cooldown_until`` stops a bad dynamic-secret
name turning every page load into another billable failed attempt. It binds the periodic
refresher too, which is the path that actually runs unattended — nothing overrides the
backoff, and an operator who fixes the cause lifts it explicitly via
:func:`clear_backoff` from the settings save.

Two divergences from ``cost_cache``:

*There is a process-local memo in front of the row.* ``aws_service._aws_kwargs`` is called
for **every** boto3 client, and the home page fans out to ~22 endpoints against
``pool_size=5 + max_overflow=5``; a database read per client would be the pool-exhaustion
failure all over again. The memo is a read-through cache with a short TTL, exactly like
``config_service``'s 5-second one — the row remains the authority, so this is not the
process-local-state hazard that the table exists to avoid.

*An expired lease is not servable.* ``cost_cache`` can serve a stale payload because a
month-old figure is still a figure. A credential past ``expires_at`` is refused by the
cloud, so there is no "stale but usable" state here.

One rule inherited wholesale, and the easiest to get wrong: **sessions never span the
network call.** Claim in one short transaction, close it, generate with no session held,
then open a second session to record. The advisory lock makes the claim atomic and is
released by the claim's own commit — it is never held across the provider call.
"""
from __future__ import annotations

import contextvars
import json
import logging
import os
import socket
import sys
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import text

logger = logging.getLogger(__name__)

CLOUDS = ("aws", "azure")
PURPOSE_PROVISION = "provision"
PURPOSE_READONLY = "readonly"
PURPOSES = (PURPOSE_PROVISION, PURPOSE_READONLY)

# Distinct from cost_cache's namespace so the two features cannot block each other.
_LOCK_ID = 20260820
_CLOUD_LOCK_KEYS = {"aws": 1, "azure": 2}

# How long a claim is honoured before another process may take over. Generous relative to
# a generate (which is one HTTP round trip) so a slow provider does not cause two
# processes to mint concurrently — the outcome that costs money.
_CLAIM_SECONDS = 60

# Never hand out a credential this close to expiry: a call that starts inside the window
# can still be in flight when the credential dies, and the resulting AccessDenied looks
# like a permissions bug rather than an expiry.
_EXPIRY_SAFETY_SECONDS = 60

# Process-local read-through memo. Short enough that another process's refresh is picked
# up promptly; long enough that a page fan-out is one database read, not twenty.
_MEMO_TTL_SECONDS = 20.0

# Backoff after a failed generate. Deliberately coarse: the realistic causes are a wrong
# secret name or a revoked token, and neither is fixed by retrying quickly.
_FAIL_BASE_SECONDS = 60
_COOLDOWN_MAX_SECONDS = 900

# How long a process that lost the claim race waits for the winner before giving up.
_WAIT_TOTAL_SECONDS = 8.0
_WAIT_POLL_SECONDS = 0.25

# Entra takes a few seconds to accept a password it has just been given, and refuses the
# sign-in with AADSTS7000215 ("invalid client secret") until it does. A job that signs in
# half a second after the mint fails on a credential that is perfectly good, so an Azure
# mint is probed before it is handed out: these are the pauses between sign-in attempts.
# Their sum stays well inside _CLAIM_SECONDS, or a second process would take the claim
# over and mint again.
_AZURE_PROBE_DELAYS = (1, 2, 3, 5, 5, 5, 5)
_AZURE_NOT_YET_ACCEPTED = "AADSTS7000215"

# The shortest TTL Workload Credentials allows on an Azure dynamic secret.
_AZURE_MIN_TTL_SECONDS = 3600

_memo: dict = {}
_memo_lock = threading.Lock()

# Which purpose the current task needs. Empty means "decide from configuration".
#
# A context variable rather than a parameter because `aws_service._aws_kwargs` receives
# only a region — it is called from ~50 sites and has no idea whether the caller is about
# to describe an instance or terminate one. Threading an operation label through all of
# them is the refactor this design exists to avoid; the job boundary is a seam the code
# already understands.
#
# contextvars are snapshotted per Task at create_task time, so this must be entered
# INSIDE the job's own task — see jobs_worker._run_job, which enters `correlation` there
# for exactly the same reason. The blocking SDK calls a job makes run on cloud_executor's
# pool threads, and that executor submits under contextvars.copy_context() so the
# credential lookup made inside the thread inherits this marker. That copy is
# load-bearing: a bare pool.submit starts the thread on a FRESH context, the marker set
# here is invisible there, and every deploy is silently served the everyday lease — the
# live ec2_deploy failure of 2026-08-25 (iam:PassRole: explicit deny in a session
# policy). asyncio.to_thread would copy it too, but the services are pinned off it.
_purpose_ctx = contextvars.ContextVar("wlc_purpose", default="")


@contextmanager
def provisioning():
    """Mark the current task as needing write privilege.

    Everything outside such a block gets the everyday lease, which carries no IAM. That
    is the point of the split: `iam:PassRole` and `iam:CreateRole` exist only while a job
    is actually running, so a credential lifted from the lease row at an arbitrary moment
    cannot escalate.
    """
    token = _purpose_ctx.set(PURPOSE_PROVISION)
    try:
        yield
    finally:
        _purpose_ctx.reset(token)


class LeaseUnavailable(Exception):
    """The cloud is on the dynamic tier but no usable credential could be produced.

    Raised rather than returning None so the caller cannot silently fall back to a static
    credential the operator may have deliberately retired. Callers surface it; they do not
    swallow it.
    """


# ── Config ────────────────────────────────────────────────────────────────────

def _cfg(key: str, default: str = "") -> str:
    # The import is inside the try on purpose: these two helpers gate the entire feature,
    # and they are consulted from _aws_kwargs, which runs for every boto3 client. If
    # config_service were ever unimportable (a startup import cycle, say) an escaping
    # ImportError would surface from every AWS call in the app. Degrading to the default
    # means "not on the dynamic tier", which is the correct fail-safe.
    try:
        from . import config_service
        return config_service.get(key) or default
    except Exception:  # noqa: BLE001
        return default


def _cfg_bool(key: str) -> bool:
    try:
        from . import config_service
        return config_service.get_bool(key, default=False)
    except Exception:  # noqa: BLE001
        return False


ISSUER_WLC = "wlc"
ISSUER_VAULT = "vault"


def issuer_for(cloud: str) -> str:
    """Who issues ``cloud``'s leases: ``wlc``, ``vault``, or "" for neither.

    Workload Credentials: its integration flag and the per-cloud flag, two gates so that
    enabling the feature to browse secrets cannot silently reroute a cloud's credentials.
    Vault: its preview flag and ``vault_<cloud>_dynamic_enabled``, the same two gates.
    Workload Credentials wins when both are on, so ticking Vault cannot take over a cloud
    that already works; the Vault panel refuses that combination when it is saved.
    """
    if cloud not in CLOUDS:
        return ""
    if _cfg_bool("workload_credentials_enabled") and _cfg_bool(f"wlc_{cloud}_enabled"):
        return ISSUER_WLC
    try:
        from . import vault_service
        if vault_service.dynamic_enabled(cloud):
            return ISSUER_VAULT
    except Exception as exc:  # noqa: BLE001 -- same fail-safe as _cfg: off, never an error
        logger.debug("WC lease: Vault issuer check for %s unavailable: %s", cloud, exc)
    return ""


def dynamic_enabled(cloud: str) -> bool:
    """Whether `cloud` should take its credentials from a lease rather than a stored key."""
    return bool(issuer_for(cloud))


def dynamic_name_for(cloud: str, purpose: str) -> str:
    """The configured dynamic-secret name (a Vault role, on Vault), or "" when none is set.

    A blank readonly name falls back to the provisioning secret rather than failing: the
    read-only split is an optional refinement, and an operator who has not created the
    second secret should still get a working dashboard.
    """
    if issuer_for(cloud) == ISSUER_VAULT:
        from . import vault_service
        return vault_service.dynamic_role(cloud, purpose)
    if purpose == PURPOSE_READONLY:
        return (_cfg(f"wlc_{cloud}_readonly_secret_name")
                or _cfg(f"wlc_{cloud}_secret_name"))
    return _cfg(f"wlc_{cloud}_secret_name")


def everyday_from_federation(cloud: str) -> bool:
    """Whether ``cloud``'s everyday credential is the dashboard's SPIFFE identity rather
    than a lease (``wlc_<cloud>_everyday_source = federation``). AWS and Azure.

    The everyday calls then use what the SPIFFE identity is federated to (the AWS role in
    ``aws_federation_role_arn``, the Azure app in ``azure_client_id``), and Workload
    Credentials is asked only inside a job, when privilege is needed. There is no everyday
    lease at all: no row, no warm mint, and no live privileged credential between jobs.
    On Azure this also avoids the second target app registration a lease split needs.
    """
    if cloud not in CLOUDS:
        return False
    return (_cfg(f"wlc_{cloud}_everyday_source") or "").strip().lower() == "federation"


def has_distinct_readonly(cloud: str) -> bool:
    """Whether `cloud` has a read-only dynamic secret (or Vault role) of its own."""
    if issuer_for(cloud) == ISSUER_VAULT:
        from . import vault_service
        return vault_service.has_readonly_role(cloud)
    return bool(_cfg(f"wlc_{cloud}_readonly_secret_name"))


def purposes_for(cloud: str) -> tuple:
    """The purposes that warrant a lease of their own for `cloud`.

    ``readonly`` appears only when its own dynamic secret is configured. Without one, a
    caller asking for it is served the provisioning lease instead — one lease, one
    issuance.

    This is not a micro-optimisation. Minting a second lease from the *same* dynamic
    secret under a different purpose label bills twice for one credential, and nothing
    reads the copy. Iterating a static list of purposes here is exactly that bug, and it
    is invisible: two rows appear, both refresh forever, and the only symptom is the
    invoice.
    """
    if not dynamic_enabled(cloud) or not dynamic_name_for(cloud, PURPOSE_PROVISION):
        return ()
    if everyday_from_federation(cloud):
        # The everyday purpose is federated, so a readonly secret, if named, is unused.
        return (PURPOSE_PROVISION,)
    if has_distinct_readonly(cloud):
        return (PURPOSE_PROVISION, PURPOSE_READONLY)
    return (PURPOSE_PROVISION,)


def default_purpose(cloud: str) -> str:
    """The purpose to use when a caller did not name one.

    ``provision`` inside a job (set by :func:`provisioning`), the everyday lease
    otherwise. Before a second dynamic secret exists there is only one lease, so
    everything resolves to ``provision`` and behaviour is exactly as it was — an operator
    opts into the split by creating that secret, not by upgrading.
    """
    explicit = _purpose_ctx.get()
    if explicit:
        return explicit
    if has_distinct_readonly(cloud) or everyday_from_federation(cloud):
        return PURPOSE_READONLY
    return PURPOSE_PROVISION


def warm_purposes_for(cloud: str) -> tuple:
    """The purposes the startup warmer and the periodic pass may pre-mint.

    Deliberately NOT :func:`purposes_for`. Pre-minting ``provision`` would leave a
    credential carrying `iam:PassRole` and `iam:CreateRole` in the row at all times,
    which is the exact thing the split removes — warming it would defeat the feature
    while looking like an optimisation.

    So once a second secret exists, only the everyday lease is warmed; ``provision`` is
    minted when a job starts and then allowed to expire. A job pays one HTTP round trip
    at its start, which against a multi-minute deploy is nothing.

    Note what this does NOT do: it does not revoke ``provision`` when the job ends. AWS
    refuses early revocation, so the credential lives to its TTL regardless; dropping the
    row early would only hide it from us, at the cost of a fresh billable issuance per
    job rather than per TTL window. Eager release is available as further hardening if
    the row at rest matters more than the issuance count.
    """
    if everyday_from_federation(cloud):
        # The everyday credential is federated, and provision is never pre-minted.
        return ()
    configured = purposes_for(cloud)
    if PURPOSE_READONLY in configured:
        return (PURPOSE_READONLY,)
    return configured


def _effective_purpose(cloud: str, purpose: str) -> str:
    """Collapse ``readonly`` onto ``provision`` when there is no distinct secret for it.

    Applied before any row lookup, so the collapsed pair share one row rather than
    silently duplicating one.
    """
    if (purpose == PURPOSE_READONLY and not has_distinct_readonly(cloud)
            and not everyday_from_federation(cloud)):
        return PURPOSE_PROVISION
    return purpose


def folder_for(cloud: str) -> str:
    return "" if issuer_for(cloud) == ISSUER_VAULT else _cfg(f"wlc_{cloud}_folder")


def source_for(cloud: str) -> str:
    """Which credential posture `cloud` is actually on: dynamic | static | unconfigured.

    Surfaced in the UI because "did the flip take effect?" is otherwise unanswerable, and
    because a broken lease and a deployment legitimately on the static tier are
    indistinguishable from the outside.
    """
    if dynamic_enabled(cloud):
        return "dynamic"
    if cloud == "aws":
        static = _cfg("aws_access_key_id") and _cfg("aws_secret_access_key")
    elif cloud == "azure":
        static = _cfg("azure_client_id") and _cfg("azure_client_secret")
    else:
        static = _cfg(f"{cloud}_access_key_id")
    return "static" if static else "unconfigured"


# ── Row helpers ───────────────────────────────────────────────────────────────

def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _owner() -> str:
    return f"{socket.gethostname()[:40]}:{os.getpid()}"


def _row(db, cloud: str, purpose: str):
    from ..database import WorkloadCredentialLease
    return db.query(WorkloadCredentialLease).filter(
        WorkloadCredentialLease.cloud == cloud,
        WorkloadCredentialLease.purpose == purpose).first()


def _snap(row) -> Optional[dict]:
    """A detached copy of the decision-relevant columns.

    ``SessionLocal`` has ``expire_on_commit=True``, so touching an ORM attribute after the
    commit raises ``DetachedInstanceError``. Everything below reads this instead.
    """
    if row is None:
        return None
    return {"cloud": row.cloud, "purpose": row.purpose, "payload": row.payload,
            "lease_id": row.lease_id, "issued_at": row.issued_at,
            "expires_at": row.expires_at, "last_error": row.last_error,
            "last_attempt_at": row.last_attempt_at,
            "consecutive_failures": row.consecutive_failures or 0,
            "cooldown_until": row.cooldown_until,
            "claim_until": row.claim_until, "claim_owner": row.claim_owner}


def _ensure_row(db, cloud: str, purpose: str):
    from ..database import WorkloadCredentialLease
    row = _row(db, cloud, purpose)
    if row is None:
        row = WorkloadCredentialLease(cloud=cloud, purpose=purpose,
                                      consecutive_failures=0)
        db.add(row)
        db.flush()
    return row


def _usable(snap, now: datetime) -> bool:
    """Whether this row holds a credential that will still work for a moment longer."""
    if not snap or not snap["payload"] or not snap["expires_at"]:
        return False
    return now < snap["expires_at"] - timedelta(seconds=_EXPIRY_SAFETY_SECONDS)


def _values_of(snap) -> Optional[dict]:
    """Decrypt and parse a row's payload; None when it is absent or unreadable.

    An unreadable payload (a rotated JWT root key, most likely) is treated as absent
    rather than fatal — the next refresh mints a replacement, which is exactly the
    recovery a credential store can offer and a config store cannot.
    """
    if not snap or not snap["payload"]:
        return None
    from . import config_service
    try:
        return json.loads(config_service.decrypt_value(snap["payload"]))
    except Exception:  # noqa: BLE001
        logger.warning("WC lease %s/%s payload is unreadable; treating as absent",
                       snap["cloud"], snap["purpose"])
        return None


def _cooldown_seconds(failures: int) -> int:
    return min(_COOLDOWN_MAX_SECONDS, _FAIL_BASE_SECONDS * max(1, 2 ** (failures - 1)))


def _in_backoff(snap, now: datetime) -> bool:
    """Whether a row is inside its failure backoff.

    A named helper rather than the same comparison written twice, because two call sites
    have to agree on it: :func:`_claim`, which refuses the claim, and :func:`refresh`,
    which must not even reach the claim. They disagreed once — ``force`` skipped the check
    in the first and there was no check in the second — and the effect was that the
    periodic refresher sat outside the backoff completely, re-attempting a failing mint on
    every sweep for as long as the lease stayed broken.
    """
    return bool(snap and snap["cooldown_until"] and now < snap["cooldown_until"])


def _try_lock(db, cloud: str) -> bool:
    """Try the per-cloud claim lock. Never blocks.

    Transaction-scoped, released by the commit at the end of :func:`_claim` — which happens
    before any network call. SQLite has no advisory locks and serializes writers anyway, so
    single-process dev installs fall back to the claim-expiry check alone.
    """
    from ..database import _is_sqlite
    if _is_sqlite:
        return True
    return bool(db.execute(text("SELECT pg_try_advisory_xact_lock(:c, :k)"),
                           {"c": _LOCK_ID, "k": _CLOUD_LOCK_KEYS.get(cloud, 9)}).scalar())


# ── Claim / record ────────────────────────────────────────────────────────────

def _claim(cloud: str, purpose: str, *, force: bool) -> tuple:
    """Decide whether this process may mint, and stake the claim if so.

    Returns ``(claimed, snap)``. One short transaction that ends before any provider call.
    """
    from ..database import SessionLocal
    now = _utcnow()
    db = SessionLocal()
    try:
        if not _try_lock(db, cloud):
            return False, _snap(_row(db, cloud, purpose))
        row = _ensure_row(db, cloud, purpose)
        snap = _snap(row)

        if _usable(snap, now) and not force:
            return False, snap
        # Backoff is deliberately NOT part of what `force` overrides. `force` means
        # "replace this lease even though it still works" — the renewal case, which needs
        # to get past the check above and nothing else. Letting it skip the cooldown too
        # put the periodic refresher outside the backoff entirely: once a lease went
        # unusable, every sweep attempted another generate, forever, at the sweep interval
        # rather than at 60s, 120s, 240s ... _COOLDOWN_MAX_SECONDS. Harmless for an auth
        # failure, which is never billed. Not harmless for the failure this cooldown was
        # written for: a generate that succeeds at the provider and then fails locally
        # (an unparseable response, a rotated root key) is charged for on every attempt.
        # Nothing overrides it — `clear_backoff` exists for the one case that should,
        # which is an operator changing the configuration.
        if _in_backoff(snap, now):
            return False, snap
        if snap["claim_until"] and now < snap["claim_until"]:
            # Someone else is minting and has not expired yet.
            return False, snap

        row.claim_until = now + timedelta(seconds=_CLAIM_SECONDS)
        row.claim_owner = _owner()
        row.updated_at = now
        db.commit()
        return True, snap
    finally:
        db.close()


def _record_success(cloud: str, purpose: str, result: dict) -> dict:
    """Store a freshly minted credential and clear the failure state.

    Returns the stored snapshot. The previous lease id is returned to the caller so it can
    be released *after* the new one is committed — releasing first would leave a window
    with no working credential.
    """
    from ..database import SessionLocal
    from . import config_service
    now = _utcnow()
    db = SessionLocal()
    try:
        row = _ensure_row(db, cloud, purpose)
        previous = row.lease_id
        row.payload = config_service.encrypt_value(json.dumps(result["values"]))
        row.lease_id = result["lease_id"] or None
        row.issued_at = now
        row.expires_at = result["expires_at"]
        row.last_error = None
        row.consecutive_failures = 0
        row.cooldown_until = None
        row.claim_until = None
        row.claim_owner = None
        row.updated_at = now
        db.commit()
        return {"previous_lease_id": previous, "expires_at": result["expires_at"]}
    finally:
        db.close()


def _record_failure(cloud: str, purpose: str, error: str) -> None:
    """Record a failed generate. Never touches ``payload`` or ``expires_at``."""
    from ..database import SessionLocal
    now = _utcnow()
    db = SessionLocal()
    try:
        row = _ensure_row(db, cloud, purpose)
        row.consecutive_failures = (row.consecutive_failures or 0) + 1
        row.last_error = (error or "")[:2000]
        row.last_attempt_at = now
        row.cooldown_until = now + timedelta(
            seconds=_cooldown_seconds(row.consecutive_failures))
        row.claim_until = None
        row.claim_owner = None
        row.updated_at = now
        db.commit()
    finally:
        db.close()


# ── Memo ──────────────────────────────────────────────────────────────────────

def _memo_get(cloud: str, purpose: str, now: datetime) -> Optional[dict]:
    with _memo_lock:
        hit = _memo.get((cloud, purpose))
    if not hit:
        return None
    values, expires_at, read_at = hit
    if time.monotonic() - read_at > _MEMO_TTL_SECONDS:
        return None
    if not expires_at or now >= expires_at - timedelta(seconds=_EXPIRY_SAFETY_SECONDS):
        return None
    return values


def _memo_put(cloud: str, purpose: str, values: dict, expires_at) -> None:
    with _memo_lock:
        _memo[(cloud, purpose)] = (values, expires_at, time.monotonic())


def invalidate(cloud: str = "", purpose: str = "") -> None:
    """Drop memoised credentials. Call after a config change that could reroute a cloud.

    Process-local by nature — a sibling worker keeps its memo for up to the TTL. That is
    acceptable precisely because the memo is bounded; the row is the authority.
    """
    with _memo_lock:
        for key in [k for k in _memo
                    if (not cloud or k[0] == cloud) and (not purpose or k[1] == purpose)]:
            _memo.pop(key, None)
    if not cloud or cloud == "aws":
        with _refreshable_lock:
            for key in [k for k in _refreshable if not purpose or k == purpose]:
                _refreshable.pop(key, None)


def clear_backoff(cloud: str = "", purpose: str = "") -> int:
    """Drop the failure backoff on matching rows so the next pass retries immediately.

    The durable counterpart to :func:`invalidate`, and it exists because the backoff is
    otherwise absolute — nothing overrides ``cooldown_until``, by design (see
    :func:`_claim`). Without this, an operator who fixes the very thing that was failing —
    a revoked PAT, a mistyped secret name — would keep watching the broken state for up to
    ``_COOLDOWN_MAX_SECONDS`` afterwards, with nothing on screen to explain the wait.
    Called from the settings save, which is the one moment "the configuration changed" is
    known rather than guessed.

    Never touches ``payload``: the same asymmetry as :func:`_record_failure`, from the
    other side. A working credential must survive a config save, and clearing failure
    state is not a reason to discard one.

    Returns the number of rows cleared, for the log line.
    """
    from ..database import SessionLocal, WorkloadCredentialLease
    db = SessionLocal()
    try:
        q = db.query(WorkloadCredentialLease).filter(
            WorkloadCredentialLease.cooldown_until.isnot(None))
        if cloud:
            q = q.filter(WorkloadCredentialLease.cloud == cloud)
        if purpose:
            q = q.filter(WorkloadCredentialLease.purpose == purpose)
        rows = q.all()
        now = _utcnow()
        for row in rows:
            row.cooldown_until = None
            row.consecutive_failures = 0
            row.updated_at = now
        db.commit()
        return len(rows)
    finally:
        db.close()


# ── Public API ────────────────────────────────────────────────────────────────

def credentials(cloud: str, purpose: str = "", *,
                min_remaining_pct: int = 0) -> Optional[dict]:
    """The credential values for `cloud`, or None when it is not on the dynamic tier.

    None means "use the static credential" and is the normal answer for most deployments.
    :class:`LeaseUnavailable` means "this cloud *is* on the dynamic tier and I could not
    produce a credential" — a genuinely different condition, and the caller must not
    conflate them by falling back.

    Synchronous, and on the hot path for every boto3 client, so the common case is a
    process-local memo hit with no database access at all.

    ``min_remaining_pct`` is for a caller that cannot refresh: a subprocess handed the
    credential as environment variables. The lease is served only if at least that share
    of its lifetime is still ahead of it; otherwise a fresh one is minted. The memo is
    skipped, because it does not know when the lease was issued.
    """
    if not dynamic_enabled(cloud):
        return None

    purpose = _effective_purpose(cloud, purpose or default_purpose(cloud))
    if purpose == PURPOSE_READONLY and everyday_from_federation(cloud):
        # Not a lease: the caller falls through to the SPIFFE identity, and must not
        # fall back to this tier (azure_service fails closed rather than doing so).
        return None
    now = _utcnow()
    hit = _memo_get(cloud, purpose, now)
    if hit is not None:
        return hit

    name = dynamic_name_for(cloud, purpose)
    if not name:
        if issuer_for(cloud) == ISSUER_VAULT:
            raise LeaseUnavailable(
                f"{cloud} is set to use HashiCorp Vault but no role is configured "
                f"(vault_{cloud}_role)")
        raise LeaseUnavailable(
            f"{cloud} is set to use Workload Credentials but no dynamic secret name is "
            f"configured (wlc_{cloud}_secret_name)")

    if min_remaining_pct:
        return _serve_fresh(cloud, purpose, name, min_remaining_pct)
    values = _serve_or_mint(cloud, purpose, name, force=False)
    return values


def _fresh_enough(snap, now: datetime, pct: int) -> bool:
    """Whether at least ``pct`` percent of the lease's lifetime is still ahead of it."""
    if not _usable(snap, now) or not snap["issued_at"]:
        return False
    lifetime = (snap["expires_at"] - snap["issued_at"]).total_seconds()
    return (snap["expires_at"] - now).total_seconds() >= lifetime * pct / 100.0


def _serve_fresh(cloud: str, purpose: str, name: str, pct: int) -> dict:
    """Serve the stored lease if it has ``pct`` percent of its life left, else mint.

    A mint that cannot happen (backoff, or another process holds the claim) still serves
    a usable lease rather than failing the job; see :func:`_serve_or_mint`.
    """
    now = _utcnow()
    snap = _stored_snap(cloud, purpose)
    if _fresh_enough(snap, now, pct):
        values = _values_of(snap)
        if values is not None:
            _memo_put(cloud, purpose, values, snap["expires_at"])
            return values
    return _serve_or_mint(cloud, purpose, name, force=True)


def _stored_snap(cloud: str, purpose: str):
    from ..database import SessionLocal
    db = SessionLocal()
    try:
        return _snap(_row(db, cloud, purpose))
    finally:
        db.close()


def subprocess_min_remaining_pct() -> int:
    """``wlc_subprocess_min_remaining_pct``, clamped to 1..95.

    Terraform and Packer read their credential once, at start, and a deploy can outlast
    a short lease. Requiring most of the lifetime up front is what lets the provisioning
    lease be short. 95 is the ceiling because 100 would mint on every subprocess.
    """
    try:
        pct = int(_cfg("wlc_subprocess_min_remaining_pct", "80") or 80)
    except (TypeError, ValueError):
        pct = 80
    return max(1, min(95, pct))


def refresh(cloud: str, purpose: str = PURPOSE_PROVISION, *, force: bool = False) -> bool:
    """Proactively mint if the lease is due. Returns True when a new one was issued.

    Driven from the startup warmer and the worker's periodic sweep, which is what keeps the
    synchronous mint inside :func:`credentials` rare.

    ``force`` skips the "is it due yet?" test, not the backoff. A cloud in cooldown is
    left alone by every caller here — see :func:`_claim`. An operator who has just fixed
    the configuration gets an immediate retry from :func:`clear_backoff`, not from a flag.
    """
    if not dynamic_enabled(cloud):
        return False
    purpose = _effective_purpose(cloud, purpose)
    name = dynamic_name_for(cloud, purpose)
    if not name:
        return False

    from ..database import SessionLocal
    now = _utcnow()
    db = SessionLocal()
    try:
        snap = _snap(_row(db, cloud, purpose))
    finally:
        db.close()

    # In backoff: do nothing, and say nothing. _claim refuses anyway, but reaching it
    # means falling out through LeaseUnavailable and logging a warning — which is how a
    # single broken credential produced one identical WARNING per sweep, indefinitely,
    # on both the app and the worker.
    if _in_backoff(snap, now):
        logger.debug("WC lease %s/%s is in backoff until %s; not attempting a mint",
                     cloud, purpose, snap["cooldown_until"])
        return False

    if not force and snap and _usable(snap, now):
        from . import workload_credentials_service as wlc
        margin = int(_cfg("wlc_refresh_margin_pct", "50") or 50)
        if not wlc.refresh_due(snap["expires_at"], snap["issued_at"], margin, now=now):
            return False

    try:
        _serve_or_mint(cloud, purpose, name, force=True)
        return True
    except LeaseUnavailable as exc:
        logger.warning("WC lease refresh for %s/%s failed: %s", cloud, purpose, exc)
        return False


def _issue(cloud: str, name: str, folder: str) -> dict:
    """One billable issue from whichever issuer ``cloud`` is on."""
    if issuer_for(cloud) == ISSUER_VAULT:
        from . import vault_service
        return vault_service.issue(cloud, name)
    from . import workload_credentials_service as wlc
    return wlc.generate(name, folder=folder)


def _revoke(lease_id: str) -> None:
    """Release a lease at the issuer that issued it, which the id's prefix says; not the
    cloud's current issuer, which may have changed since."""
    from . import vault_service
    if lease_id.startswith(vault_service.LEASE_PREFIX):
        vault_service.revoke_lease(lease_id)
        return
    from . import workload_credentials_service as wlc
    wlc.revoke_lease(lease_id)


def _serve_or_mint(cloud: str, purpose: str, name: str, *, force: bool) -> dict:
    """The claim / mint / record cycle. Raises LeaseUnavailable when it cannot produce one."""
    claimed, snap = _claim(cloud, purpose, force=force)

    if not claimed:
        now = _utcnow()
        values = _values_of(snap) if _usable(snap, now) else None
        if values is not None:
            _memo_put(cloud, purpose, values, snap["expires_at"])
            return values
        # Another process holds the claim: wait briefly rather than minting a second
        # credential for the same purpose, which would bill twice.
        if snap and snap["claim_until"] and now < snap["claim_until"]:
            values, expires_at = _wait_for_winner(cloud, purpose)
            if values is not None:
                _memo_put(cloud, purpose, values, expires_at)
                return values
        raise LeaseUnavailable(_unavailable_reason(cloud, purpose, snap))

    folder = folder_for(cloud)
    try:
        result = _issue(cloud, name, folder)
    except Exception as exc:  # noqa: BLE001 — every failure gets recorded and re-raised
        _record_failure(cloud, purpose, str(exc))
        what = (f"Vault role {name}" if issuer_for(cloud) == ISSUER_VAULT
                else f"dynamic secret {folder + '/' if folder else ''}{name}")
        raise LeaseUnavailable(
            f"could not mint a {cloud} credential from {what}: {exc}") from exc

    if cloud == "azure":
        if issuer_for(cloud) != ISSUER_VAULT:
            result = _with_azure_expiry(result, _utcnow())
        _await_azure_secret(result["values"])
    stored = _record_success(cloud, purpose, result)
    _memo_put(cloud, purpose, result["values"], result["expires_at"])

    # Release the credential we just replaced, now that the new one is committed. AWS
    # refuses this and that is expected; Azure accepts it, and skipping it would let
    # passwords accumulate on the target app registration until it hits its cap.
    if stored["previous_lease_id"]:
        try:
            _revoke(stored["previous_lease_id"])
        except Exception as exc:  # noqa: BLE001 — cleanup, not correctness
            logger.warning("WC: could not release the previous %s/%s lease: %s",
                           cloud, purpose, exc)

    return result["values"]


def _with_azure_expiry(result: dict, now: datetime) -> dict:
    """A newly minted Azure lease with an expiry it can be cached under.

    With no expiry, or one already past, the row is never usable: every lookup mints
    another password, releases the one before it, and signs in with one Entra has only
    just been given. A lease minted a moment ago cannot have run out, so hold it for the
    shortest lifetime the service issues.
    """
    expires_at = result.get("expires_at")
    if expires_at and now < expires_at - timedelta(seconds=_EXPIRY_SAFETY_SECONDS):
        return result
    logger.warning("WC: the new Azure lease came back %s; assuming %ss",
                   "already expired" if expires_at else "with no readable expiry",
                   _AZURE_MIN_TTL_SECONDS)
    return {**result, "expires_at": now + timedelta(seconds=_AZURE_MIN_TTL_SECONDS)}


def _azure_sign_in_error(tenant_id: str, client_id: str, client_secret: str) -> str:
    """Try a client-credential sign-in. ``""`` on success, else Entra's error description.

    The token is discarded unread: the only question is whether the password is accepted.
    """
    import httpx
    resp = httpx.post(
        f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token",
        data={"grant_type": "client_credentials", "client_id": client_id,
              "client_secret": client_secret,
              "scope": "https://management.azure.com/.default"},
        timeout=10.0)
    if resp.status_code == 200:
        return ""
    try:
        return str(resp.json().get("error_description") or f"HTTP {resp.status_code}")
    except ValueError:
        return f"HTTP {resp.status_code}"


def _await_azure_secret(values: dict) -> None:
    """Hold a freshly minted Azure password until Entra accepts it, within a bound.

    Never raises. The credential has been issued and billed, so it is recorded whatever
    happens here: only "not accepted yet" is worth waiting out, and any other refusal (or
    no route to Entra) belongs to the caller that really uses it, which reports it better.
    Nothing from ``values`` is logged.
    """
    tenant_id = values.get("tenant_id")
    client_id = values.get("client_id")
    client_secret = values.get("client_secret")
    if not (tenant_id and client_id and client_secret):
        return
    for delay in (0,) + _AZURE_PROBE_DELAYS:
        if delay:
            time.sleep(delay)
        try:
            error = _azure_sign_in_error(tenant_id, client_id, client_secret)
        except Exception as exc:  # noqa: BLE001 — a probe, not a gate
            logger.warning("WC: could not check the new Azure credential with Entra: %s",
                           type(exc).__name__)
            return
        if _AZURE_NOT_YET_ACCEPTED not in error:
            return
    logger.warning("WC: Entra had not accepted the new Azure credential after %ss; "
                   "handing it out anyway", sum(_AZURE_PROBE_DELAYS))


def _wait_for_winner(cloud: str, purpose: str) -> tuple:
    """Poll briefly for the process holding the claim to publish its credential."""
    from ..database import SessionLocal
    total = _WAIT_TOTAL_SECONDS
    if cloud == "azure":
        total += sum(_AZURE_PROBE_DELAYS)  # the winner may be waiting on Entra
    deadline = time.monotonic() + total
    while time.monotonic() < deadline:
        time.sleep(_WAIT_POLL_SECONDS)
        db = SessionLocal()
        try:
            snap = _snap(_row(db, cloud, purpose))
        finally:
            db.close()
        if _usable(snap, _utcnow()):
            values = _values_of(snap)
            if values is not None:
                return values, snap["expires_at"]
        if snap and not snap["claim_until"]:
            break  # the winner finished (successfully or not); stop waiting
    return None, None


def _unavailable_reason(cloud: str, purpose: str, snap) -> str:
    if snap and snap["last_error"]:
        return (f"no usable {cloud} credential for {purpose}; last attempt failed: "
                f"{snap['last_error']}")
    return f"no usable {cloud} credential for {purpose} and none could be minted"


def aws_subprocess_env(purpose: str = ""):
    """``AWS_*`` env vars for a subprocess, or None when AWS is not on the dynamic tier.

    One helper for terraform (both the provider and the S3 state backend) and Packer,
    rather than the mapping written out three times. The session token is the reason: it
    is the field every one of those sites currently lacks, and a copy that forgets it
    fails with ``InvalidClientTokenId`` in a way that looks like a bad key.

    With ``wlc_subprocess_credential_process`` on (the default) the subprocess gets a
    profile whose ``credential_process`` calls back into this module instead of fixed
    keys, so a run longer than the lease renews its own credential. See
    :func:`aws_process_env`.
    """
    values = credentials("aws", purpose,
                         min_remaining_pct=subprocess_min_remaining_pct())
    if not values:
        return None
    if credential_process_enabled():
        return aws_process_env(purpose)
    return {
        "AWS_ACCESS_KEY_ID":     values["access_key_id"],
        "AWS_SECRET_ACCESS_KEY": values["secret_access_key"],
        "AWS_SESSION_TOKEN":     values["session_token"],
    }


# ── credential_process: subprocesses that renew their own credential ─────────
#
# Terraform's AWS provider, its S3 state backend and Packer's Amazon plugin all accept an
# AWS profile whose `credential_process` prints a credential with an `Expiration`. The SDK
# caches it and runs the command again before that time, so a forty-minute Packer build
# keeps working on a thirty-minute lease. Fixed environment variables cannot do that,
# which is what used to make the provisioning lease's TTL the floor for the longest run.
#
# The command is this module, run as a script by the same interpreter, so it reads the
# same lease row with the same database and key the subprocess inherited. The profile
# file holds only the command, never a credential.

PROCESS_MIN_REMAINING_PCT = 50       # what the callback serves: at least half a lease
_PROCESS_EARLY_SECONDS = 300         # tell the SDK to renew this long before expiry
_PROCESS_SCRIPT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "wlc_credential_process.py")


def credential_process_enabled() -> bool:
    """``wlc_subprocess_credential_process``; on unless explicitly turned off."""
    raw = str(_cfg("wlc_subprocess_credential_process", "true") or "true").strip().lower()
    return raw not in ("0", "false", "no", "off")


def _profile_name(purpose: str) -> str:
    return f"vmdash-wlc-{purpose}"


def _process_config(purpose: str) -> str:
    """The AWS config file text for one purpose. Holds a command, not a credential."""
    import shlex
    cmd = " ".join(shlex.quote(p) for p in (
        sys.executable, _PROCESS_SCRIPT, "--cloud", "aws", "--purpose", purpose))
    return f"[profile {_profile_name(purpose)}]\ncredential_process = {cmd}\n"


def _write_process_config(purpose: str) -> str:
    """Write the profile file for ``purpose`` atomically and return its path."""
    import tempfile
    folder = os.path.join(tempfile.gettempdir(), "vmdash-wlc")
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, f"aws-{purpose}.config")
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(_process_config(purpose))
    os.replace(tmp, path)
    return path


def aws_process_env(purpose: str = "") -> dict:
    """Env for a subprocess that fetches its AWS credential through ``credential_process``.

    The purpose is resolved HERE, in the job's context, and written into the command: the
    callback runs in a fresh process that cannot see this task's provisioning marker.

    The key variables are set to empty rather than left out. Environment credentials beat
    a profile in every AWS SDK, so a static key in the container's own environment would
    otherwise win; the SDKs treat an empty value as unset.
    """
    resolved = _effective_purpose("aws", purpose or default_purpose("aws"))
    return {
        "AWS_CONFIG_FILE": _write_process_config(resolved),
        "AWS_PROFILE": _profile_name(resolved),
        "AWS_SDK_LOAD_CONFIG": "1",
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_ACCESS_KEY_ID": "",
        "AWS_SECRET_ACCESS_KEY": "",
        "AWS_SESSION_TOKEN": "",
    }


def credential_process_output(cloud: str, purpose: str) -> dict:
    """What ``credential_process`` prints: the lease, and when the SDK should ask again.

    Serves a lease with at least half its life left, minting otherwise, and reports an
    ``Expiration`` a little before the real one so the SDK renews before a call can land
    on a dead credential. Raises :class:`LeaseUnavailable` when nothing can be served.
    """
    if cloud != "aws":
        raise LeaseUnavailable(f"credential_process is AWS-only, not {cloud!r}")
    values, expires_at = _fresh_lease(cloud, purpose)
    now = _utcnow()
    early = min(_PROCESS_EARLY_SECONDS, max(0.0, (expires_at - now).total_seconds() * 0.2))
    report = expires_at - timedelta(seconds=early)
    return {"Version": 1,
            "AccessKeyId": values["access_key_id"],
            "SecretAccessKey": values["secret_access_key"],
            "SessionToken": values["session_token"],
            "Expiration": report.strftime("%Y-%m-%dT%H:%M:%SZ")}


def _fresh_lease(cloud: str, purpose: str) -> tuple:
    """``(values, expires_at)`` for a lease with at least half its life left.

    What both renewing paths serve: the ``credential_process`` callback and the
    refreshable credentials behind every in-process boto3 client. Minting otherwise.
    """
    values = credentials(cloud, purpose, min_remaining_pct=PROCESS_MIN_REMAINING_PCT)
    if not values:
        raise LeaseUnavailable(f"{cloud} is not on the Workload Credentials tier")
    expires_at = _memo_expiry(cloud, _effective_purpose(cloud, purpose), values)
    if expires_at is None:
        raise LeaseUnavailable(f"the served {cloud} lease has no expiry")
    return values, expires_at


# ── Refreshable credentials: in-process clients that renew their own ─────────
#
# The boto3 counterpart of credential_process. A client built with fixed keys keeps them
# for its whole life, and a job that creates one and then sits in a waiter for ten
# minutes can outlive a short lease. botocore's RefreshableCredentials calls back here
# before expiry instead, from whichever thread is making the call; it has its own lock,
# so one object per purpose serves every pool thread.

# botocore's defaults are 15 and 10 minutes, which would put a 15-minute lease inside
# the refresh window for its whole life and re-read the lease on every API call.
_ADVISORY_REFRESH_SECONDS = 300
_MANDATORY_REFRESH_SECONDS = 120

_refreshable: dict = {}
_refreshable_lock = threading.Lock()


def _refresh_metadata(cloud: str, purpose: str) -> dict:
    """What botocore's refresh callback must return, from a fresh-enough lease."""
    values, expires_at = _fresh_lease(cloud, purpose)
    return {"access_key": values["access_key_id"],
            "secret_key": values["secret_access_key"],
            "token": values["session_token"],
            "expiry_time": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ")}


def aws_refreshable_credentials(purpose: str = ""):
    """Shared ``RefreshableCredentials`` for the AWS lease of ``purpose``.

    The purpose is resolved HERE, in the caller's context, and bound into the refresh
    callback: a later refresh may run on a thread that never saw the job's provisioning
    marker, and must not quietly switch a deploy onto the everyday lease.
    """
    from botocore.credentials import RefreshableCredentials
    resolved = _effective_purpose("aws", purpose or default_purpose("aws"))
    with _refreshable_lock:
        creds = _refreshable.get(resolved)
        if creds is not None:
            return creds

    def refresh():
        return _refresh_metadata("aws", resolved)

    creds = RefreshableCredentials.create_from_metadata(
        metadata=refresh(), refresh_using=refresh, method="vmdash-wlc")
    creds._advisory_refresh_timeout = _ADVISORY_REFRESH_SECONDS
    creds._mandatory_refresh_timeout = _MANDATORY_REFRESH_SECONDS
    with _refreshable_lock:
        return _refreshable.setdefault(resolved, creds)


def _memo_expiry(cloud: str, purpose: str, values: dict):
    """The expiry the memo holds for exactly these values, or None."""
    with _memo_lock:
        hit = _memo.get((cloud, purpose))
    if not hit or hit[0] != values:
        return None
    return hit[1]


def azure_credentials(purpose: str = "", *, min_remaining_pct: int = 0):
    """The Azure service-principal quad, or None when Azure is not on the dynamic tier.

    Workload Credentials (or Vault) mints a password onto an app registration. It has no idea which
    **subscription** the dashboard targets, so unlike the AWS lease — which is
    self-contained — this one is incomplete on its own and the subscription still comes
    from configuration. Miss that and you get a client that authenticates successfully
    and then acts on nothing, which is a confusing way to fail.
    """
    values = credentials("azure", purpose, min_remaining_pct=min_remaining_pct)
    if not values:
        return None
    subscription_id = _cfg("azure_subscription_id")
    if not subscription_id:
        who = ("HashiCorp Vault" if issuer_for("azure") == ISSUER_VAULT
               else "Workload Credentials")
        raise LeaseUnavailable(
            f"Azure is set to use {who}, but azure_subscription_id is not "
            "configured — a minted credential has no subscription to act on")
    return {
        "client_id":       values["client_id"],
        "client_secret":   values["client_secret"],
        "tenant_id":       values["tenant_id"],
        "subscription_id": subscription_id,
    }


def azure_subprocess_env(purpose: str = ""):
    """``ARM_*`` env vars for a subprocess, or None when Azure is not on the dynamic tier.

    One helper for the terraform provider, the azurerm state backend and Packer, for the
    same reason as :func:`aws_subprocess_env`: three hand-written copies of the mapping
    are three chances to omit one of the four variables.
    """
    quad = azure_credentials(purpose, min_remaining_pct=subprocess_min_remaining_pct())
    if not quad:
        return None
    return {
        "ARM_CLIENT_ID":       quad["client_id"],
        "ARM_CLIENT_SECRET":   quad["client_secret"],
        "ARM_TENANT_ID":       quad["tenant_id"],
        "ARM_SUBSCRIPTION_ID": quad["subscription_id"],
    }


def status(cloud: str, purpose: str = PURPOSE_PROVISION) -> dict:
    """Non-secret lease state for the UI and health surfaces. Never returns the payload."""
    from ..database import SessionLocal
    now = _utcnow()
    db = SessionLocal()
    try:
        snap = _snap(_row(db, cloud, purpose))
    finally:
        db.close()
    return {
        "cloud": cloud,
        "purpose": purpose,
        "source": source_for(cloud),
        "issuer": issuer_for(cloud),
        "has_credential": bool(snap and snap["payload"]),
        "usable": _usable(snap, now),
        "expires_at": snap["expires_at"].isoformat() + "Z" if snap and snap["expires_at"] else None,
        "issued_at": snap["issued_at"].isoformat() + "Z" if snap and snap["issued_at"] else None,
        "last_error": snap["last_error"] if snap else None,
        "consecutive_failures": snap["consecutive_failures"] if snap else 0,
        "cooldown_until": snap["cooldown_until"].isoformat() + "Z" if snap and snap["cooldown_until"] else None,
        "secret_name": dynamic_name_for(cloud, purpose),
    }
