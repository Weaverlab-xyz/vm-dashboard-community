"""
FastAPI application entry point for the VM CLI Web Dashboard.
"""
import asyncio
import logging
import os
import random
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware
from fastapi.responses import HTMLResponse, JSONResponse  # noqa: F401
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from .config import settings
from .logging_context import (
    LOG_FORMAT, install_log_correlation, new_request_id,
    reset_client_ip, reset_correlation_id, set_client_ip, set_correlation_id,
)
from .database import SessionLocal, User, create_admin_user, init_db
from .services import branding
from .services import cache_service
from .services import config_service, feature_flags
from .services import personas
from .services import static_assets
from .services import ui_theme
from .services import public_url

# ── Logging ───────────────────────────────────────────────────────────────────

os.makedirs(settings.log_dir, exist_ok=True)

# Install the correlation-id LogRecord factory before basicConfig so every record
# carries `cid` for the %(cid)s field in LOG_FORMAT (see logging_context).
install_log_correlation()
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format=LOG_FORMAT,
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(settings.log_dir, "api.log"), encoding="utf-8"),
    ],
)
logger = logging.getLogger(__name__)


# ── Application lifecycle ─────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Startup / shutdown logic."""
    logger.info("Infrastructure Management Dashboard starting up...")
    settings.require_jwt_secret_key()
    init_db()
    logger.info("Database initialised.")

    # Reconcile jobs orphaned by a prior restart (their in-process background task
    # died with the worker) so they don't linger as zombie 'running' rows and leave
    # their cluster/DB resource row stuck on 'provisioning'. Non-fatal.
    try:
        from .database import SessionLocal
        from .services import job_service
        _rdb = SessionLocal()
        try:
            n = job_service.reconcile_stale_jobs(_rdb)
            if n:
                logger.warning("Reconciled %d stale job(s) orphaned by a prior restart.", n)
        finally:
            _rdb.close()
    except Exception as exc:
        logger.warning("Stale-job reconcile failed (non-fatal): %s", exc)

    _bootstrap_first_run_admin()

    # A fresh instance: make sure the one-time setup token exists and say where it is,
    # before anyone can reach the wizard. Non-fatal -- /complete reports it if missing.
    try:
        if not config_service.is_setup_complete():
            from .services import setup_token
            setup_token.ensure()
    except Exception as exc:
        logger.warning("Could not prepare the setup token (non-fatal): %s", exc)

    # Event-loop lag sampler for /api/metrics: one sleep per second, nothing else. It sits
    # first so it is running before any warmer can block the loop.
    from .services import runtime_metrics
    warmers = [
        asyncio.create_task(runtime_metrics.loop_lag_monitor(), name="loop_lag_monitor"),
        asyncio.create_task(_warm_aws_amis(),               name="warm_aws_amis"),
        asyncio.create_task(_warm_aws_network_opts(),       name="warm_aws_network_opts"),
        asyncio.create_task(_warm_aws_instances(),          name="warm_aws_instances"),
    ]
    azure_configured = bool(
        config_service.get("azure_client_id") or settings.azure_client_id
    )
    if azure_configured:
        warmers += [
            asyncio.create_task(_warm_azure_images(),       name="warm_azure_images"),
            asyncio.create_task(_warm_azure_network_opts(), name="warm_azure_network_opts"),
        ]
    # Portainer warmer — always launched; each pass no-ops cleanly while the
    # feature is disabled or unconfigured, so enabling Portainer in Settings
    # starts the sweeps without an app restart.
    warmers.append(
        asyncio.create_task(_warm_portainer_containers(), name="warm_portainer_containers")
    )

    # Cloud-identity JIT sweeper (Phase 4a) — reconciles entitle_activations
    # against Entitle's view. Loop always launched; sweeper no-ops cleanly
    # when the master gate / sweep flag is off, so a runtime flag flip
    # activates the next pass without an app restart.
    warmers.append(
        asyncio.create_task(_ci_sweeper_loop(), name="ci_sweeper_loop")
    )

    # Auto-delete timer sweeper. Loop always launched; it no-ops while the feature is
    # off, so flipping it on in Settings activates the next pass without an app restart.
    warmers.append(
        asyncio.create_task(_hypervisor_sync_loop(), name="hypervisor_sync_loop")
    )
    warmers.append(
        asyncio.create_task(_expiry_sweeper_loop(), name="expiry_sweeper_loop")
    )
    # Suspend schedules. Same "always launched, no-ops while off" contract as the two
    # above, so enabling it in Settings activates the next pass without a restart.
    warmers.append(
        asyncio.create_task(_suspend_sweeper_loop(), name="suspend_sweeper_loop")
    )
    # Spend caps. Same contract again; its own loop because it answers to its own flag.
    warmers.append(
        asyncio.create_task(_spend_sweeper_loop(), name="spend_sweeper_loop")
    )
    # Change windows. Unlike the three above this one answers to NO flag — it is what
    # stops a job whose window closed from running late, and that guard is not optional.
    # It no-ops (and writes no job row) while nothing is scheduled.
    warmers.append(
        asyncio.create_task(_schedule_sweeper_loop(), name="schedule_sweeper_loop")
    )
    # POV reconcile — always launched; no-ops while POV environments are off or masked,
    # so turning the feature on activates the next pass without a restart.
    warmers.append(
        asyncio.create_task(_pov_reconcile_loop(), name="pov_reconcile_loop")
    )
    # SPIRE lab key refresh — always launched; a no-op while no lab is available.
    warmers.append(
        asyncio.create_task(_spire_refresh_loop(), name="spire_refresh_loop")
    )
    warmers.append(
        asyncio.create_task(_spiffe_token_loop(), name="spiffe_token_loop")
    )
    # Cost-summary warmer — always launched; no-ops (no billable calls) while the
    # cost feature is off, so flipping the flag in Settings warms the next pass.
    warmers.append(
        asyncio.create_task(_warm_cost_summary(), name="warm_cost_summary")
    )
    # Dashboard tile snapshot — SECONDARY collector. dash-worker is the primary; this one
    # only takes over where there is no worker at all. See _warm_dashboard_stats.
    warmers.append(
        asyncio.create_task(_warm_dashboard_stats(), name="warm_dashboard_stats")
    )

    # Ephemeral-secret GC — reap any managed-account ephemeral cloud secrets a prior
    # run leaked (a crash between create and its finally-cleanup). No-op unless the
    # feature is enabled; runs off-thread so blocking cloud calls don't stall startup.
    async def _ephemeral_gc_startup():
        try:
            from .services import config_service as cs
            if not cs.get_bool("ansible_cloud_ephemeral_secrets_enabled"):
                return
            from .services import ephemeral_gc
            await asyncio.to_thread(ephemeral_gc.sweep)
        except Exception:
            logger.warning("startup ephemeral GC sweep failed (non-fatal)", exc_info=True)
    warmers.append(
        asyncio.create_task(_ephemeral_gc_startup(), name="ephemeral_gc_startup")
    )

    # The same shape, for a Password Safe credential a remote agent's job was holding when
    # the process died. The job runner sweeps on its own timer; this covers the deployment
    # where the app restarts and the runner does not, and it costs one query when no agent
    # connection uses Password Safe at all.
    async def _agent_credential_release_startup():
        try:
            from .services import agent_ps_credential_service
            db = SessionLocal()
            try:
                await asyncio.to_thread(agent_ps_credential_service.sweep, db)
            finally:
                db.close()
        except Exception:
            logger.warning("startup agent credential release failed (non-fatal)",
                           exc_info=True)
    warmers.append(
        asyncio.create_task(_agent_credential_release_startup(),
                            name="agent_credential_release_startup")
    )

    # Mint any Workload Credentials lease this deployment needs before the first request
    # arrives. A cold start would otherwise put an HTTP round trip on whichever request
    # first touches a cloud, and the worker's periodic pass is up to a minute away. Costs
    # one config lookup when no cloud is on the dynamic tier, which is the common case.
    async def _warm_wlc_leases():
        try:
            from .services import workload_credential_lease as leases
            for cloud in leases.CLOUDS:
                if not leases.dynamic_enabled(cloud):
                    continue
                for purpose in leases.warm_purposes_for(cloud):
                    await asyncio.to_thread(leases.refresh, cloud, purpose)
        except Exception:
            logger.warning("startup credential lease warm failed (non-fatal)",
                           exc_info=True)
    warmers.append(
        asyncio.create_task(_warm_wlc_leases(), name="warm_wlc_leases")
    )

    # The dashboard's SPIRE server, for processes that cannot reach it themselves: the
    # worker on a managed container runtime is a separate deployment, and the admin socket
    # is a volume of the app's pod only. A thread, not a task — see services/spire_relay.
    # None when this process has no local path to a server either; idle (one config read
    # every 30s) while no SPIRE feature is on.
    spire_relay_server = None
    try:
        from .services import spire_relay
        spire_relay_server = spire_relay.start()
    except Exception as exc:  # noqa: BLE001 -- an optional feature must not stop startup
        logger.warning("SPIRE relay did not start (non-fatal): %s", exc)

    yield

    if spire_relay_server is not None:
        spire_relay_server.stop()
    for task in warmers:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
    # Shut down the thread-pool executor without blocking — avoids the
    # "executor did not finish joining threads within 300s" RuntimeWarning
    # that occurs when pwsh subprocesses are still running at reload/shutdown.
    loop = asyncio.get_running_loop()
    executor = getattr(loop, "_default_executor", None)
    if executor is not None:
        executor.shutdown(wait=False, cancel_futures=True)

    logger.info("Infrastructure Management Dashboard shutting down.")


def _bootstrap_first_run_admin() -> None:
    """Create the first admin account from FIRST_RUN_ADMIN_* env vars if the
    users table is empty. No-op when a password isn't supplied or users
    already exist — keeps prod clusters untouched."""
    if not settings.first_run_admin_password:
        return
    db = SessionLocal()
    try:
        if db.query(User).first() is not None:
            return
    finally:
        db.close()
    try:
        create_admin_user(
            settings.first_run_admin_username,
            settings.first_run_admin_password,
        )
        logger.info(
            "First-run admin '%s' created from FIRST_RUN_ADMIN_* env vars.",
            settings.first_run_admin_username,
        )
    except Exception as exc:
        logger.error("First-run admin bootstrap failed: %s", exc)


# ── The sweeper loop primitive ───────────────────────────────────────────────

async def _sweeper_loop(name: str, work, interval_fn, *, fallback: int) -> None:
    """One enqueue pass per interval, forever, with the pass OFF the event loop.

    Six loops below share this shape, and the sharing is not cosmetic. Each pass opens a
    session and calls a SYNCHRONOUS ``enqueue_*`` function, and those are not merely
    queries: ``spend_sweeper`` and ``suspend_sweeper`` take ``pg_advisory_xact_lock``
    first, which BLOCKS until the lock is granted, then run two SELECTs and an INSERT.
    Awaited directly on the event loop that stalls every HTTP request this worker is
    serving — so ``asyncio.to_thread`` lives HERE, where a loop cannot forget it.

    It was forgotten twice. ``_spend_sweeper_loop`` and ``_suspend_sweeper_loop`` were both
    written against ``_expiry_sweeper_loop``'s docstring, both said so, and both hand-rolled
    the mechanics without the ``to_thread`` that docstring's own body has. Nothing raised;
    the app just served requests slower on the tick, and only once the feature was switched
    on. ``tests/test_sweeper_loop_parity.py`` now pins it.

    ``interval_fn`` is read live every pass, so a Settings change lands on the next one
    without an app restart. It may therefore also fail — a config backend can be briefly
    unreachable — so a raise degrades to ``fallback`` rather than ending the loop. Same for
    the pass itself: each of these is launched once at startup and never restarted, so an
    escaping exception would disable that feature until the process is bounced.
    """
    while True:
        try:
            db = SessionLocal()
            try:
                await asyncio.to_thread(work, db)
            finally:
                db.close()
        except asyncio.CancelledError:
            raise
        except Exception as exc:                       # noqa: BLE001
            logger.warning("%s failed: %s", name, exc)
        try:
            interval = int(interval_fn())
        except Exception:                              # noqa: BLE001
            interval = fallback
        await asyncio.sleep(interval)


# ── Cloud-identity JIT sweeper loop (Phase 4a) ───────────────────────────────

async def _ci_sweeper_loop() -> None:
    """Background reconciliation of entitle_activations against Entitle's view.

    Sleep cadence comes from cloud_identity_sweep_interval_minutes (default
    60). Sweeper short-circuits when the master gate or sweep-enabled flag
    is off; loop is launched unconditionally so a runtime flag flip
    activates the next pass without an app restart.
    """
    def work(db):
        from .services import cloud_identity_sweeper_service as ci_sweeper
        ci_sweeper.sweep_once(db)

    def interval():
        from .services import cloud_identity_sweeper_service as ci_sweeper
        return ci_sweeper.sweep_interval_seconds()

    await _sweeper_loop("cloud-identity sweeper iteration", work, interval,
                        fallback=60 * 60)


async def _spend_sweeper_loop() -> None:
    """Enqueue one spend-cap sweep per interval.

    Its own loop for the same reason the suspend one is: a different flag governs it, and
    an operator may want a cost ceiling without a business-hours window or the reverse.
    Only enqueues; ``jobs_worker._claim_one``'s rowcount decides who runs the pass.
    """
    def work(db):
        from .services import spend_sweeper
        spend_sweeper.enqueue_sweep_if_due(db)

    def interval():
        from .services import spend_sweeper
        return spend_sweeper.interval_seconds()

    await _sweeper_loop("spend sweep enqueue", work, interval, fallback=600)


# ── Auto-delete timer sweeper loop ───────────────────────────────────────────

async def _suspend_sweeper_loop() -> None:
    """Enqueue one suspend-schedule sweep per interval.

    Same shape and the same reasoning as :func:`_expiry_sweeper_loop`: this ONLY enqueues,
    and ``jobs_worker._claim_one``'s rowcount decides which of the two app workers and
    three worker replicas actually runs the pass. Its own loop rather than a branch inside
    the auto-delete one because that is gated on ``resource_expiry_enabled``, and a power
    window must work without the destructive timer.
    """
    def work(db):
        from .services import suspend_sweeper
        suspend_sweeper.enqueue_sweep_if_due(db)

    # Re-read live, so a Settings change lands on the next pass without a restart.
    def interval():
        from .services import suspend_sweeper
        return suspend_sweeper.interval_seconds()

    await _sweeper_loop("suspend sweep enqueue", work, interval, fallback=600)


# ── Change-window / scheduler sweeper loop ───────────────────────────────────

async def _schedule_sweeper_loop() -> None:
    """Enqueue one change-window sweep per interval.

    Same shape and the same reasoning as :func:`_expiry_sweeper_loop`: this ONLY
    enqueues, and ``jobs_worker._claim_one``'s rowcount decides which of the two app
    workers and three worker replicas actually runs the pass.

    Unlike the other five this one is NOT gated on a feature flag, and that is
    deliberate. It is the backstop that stops a job whose change window closed from
    running hours late, so an install where it was switched off would be one where
    booking a change is actively more dangerous than running it by hand. The cost of
    leaving it on is two indexed queries per pass — ``schedule_sweeper.has_work``
    returns False and writes no job row at all on an install that has never scheduled
    anything.
    """
    def work(db):
        from .services import schedule_sweeper
        schedule_sweeper.enqueue_sweep_if_due(db)

    # Re-read live, so a Settings change lands on the next pass without a restart.
    def interval():
        from .services import schedule_sweeper
        return schedule_sweeper.interval_seconds()

    await _sweeper_loop("schedule sweep enqueue", work, interval, fallback=300)


async def _expiry_sweeper_loop() -> None:
    """Enqueue one auto-delete (resource expiry) sweep per interval.

    This loop ONLY enqueues — it must never call ``sweep_once`` itself. The app runs
    under ``gunicorn -w 2``, so every task started here runs twice; letting
    ``jobs_worker._claim_one``'s ``UPDATE ... WHERE status='pending'`` rowcount decide the
    winner is what makes a pass single-flight across both app workers AND the three
    worker replicas, on SQLite as well as PostgreSQL. It also puts the destructive half of
    the feature in the worker process, where every other long/destructive operation runs,
    and gives each pass a job row on /jobs with Live Output and cancel.

    Cadence is read live each iteration so a Settings change takes effect on the next
    pass without an app restart (same contract as _ci_sweeper_loop).
    """
    def work(db):
        from .services import expiry_reaper
        expiry_reaper.enqueue_sweep_if_due(db)

    def interval():
        from .services import expiry_policy
        return expiry_policy.sweep_interval_seconds()

    await _sweeper_loop("auto-delete sweep enqueue", work, interval, fallback=30 * 60)


# ── SPIRE lab key refresh loop ───────────────────────────────────────────────

async def _spire_refresh_loop() -> None:
    """Enqueue a key refresh for any Workload Lab SPIRE lab whose pinned trust material
    (the CA the dashboard pins for its OIDC provider, and on vm/docker labs the provider's
    serving certificate) is older than ca_ttl/3 -- see
    ``spire_lab_service.enqueue_refresh_if_due``.

    Same shape as the sweepers above: this ONLY enqueues, off the event loop via
    ``_sweeper_loop``, and the per-lab active + recency guards keep it to one refresh per
    lab across both app workers. A no-op when there are no labs.
    """
    def work(db):
        from .services import dashboard_spire, spire_lab_service
        spire_lab_service.enqueue_refresh_if_due(db)
        # The dashboard's own SPIRE trust domain (agent attestation, the dashboard's own
        # identity). A no-op unless one of them is on, at most once a day, never raises.
        dashboard_spire.sync_if_due(db)

    def interval():
        from .services import spire_lab_service
        return spire_lab_service.REFRESH_LOOP_INTERVAL

    await _sweeper_loop("spire lab key refresh", work, interval, fallback=60 * 60)


async def _spiffe_token_loop() -> None:
    """Keep the dashboard's own JWT-SVID files fresh (``dashboard_identity.refresh``).

    Its own loop rather than a step in ``_spire_refresh_loop``, because the cadence is
    different by two orders of magnitude: tokens live fifteen minutes and are re-minted at
    half that, while lab keys are checked hourly. A no-op unless
    ``dashboard_spiffe_identity_enabled``; an flock inside keeps the two app workers from
    minting twice; never raises. docs/design/dashboard-workload-identity.md.
    """
    def work(db):
        from .services import dashboard_identity
        dashboard_identity.refresh()

    await _sweeper_loop("dashboard SPIFFE tokens", work, lambda: 60, fallback=60)


# ── POV reconcile loop ───────────────────────────────────────────────────────

async def _pov_reconcile_loop() -> None:
    """Enqueue one POV reconcile per interval.

    Same shape and the same reasoning as _expiry_sweeper_loop: this ONLY enqueues, and
    winning ``jobs_worker._claim_one``'s row is what makes a pass single-flight across both
    app workers and every worker replica.

    Deliberately NOT folded into the expiry sweep, which already walks the same rows.
    ``expiry_reaper.enqueue_sweep_if_due`` returns None while ``resource_expiry_enabled``
    is off, and a fresh POV instance starts with it off (docs/profiles/pov/README.md) — so a POV's
    runstate would stop being refreshed because an unrelated feature had not been turned on.

    Always launched, and a no-op when POV environments are off or masked by the profile, so
    turning the feature on activates the next pass with no restart.
    """
    from .services import pov_reconcile

    def work(db):
        pov_reconcile.enqueue_if_due(db)

    await _sweeper_loop("POV reconcile enqueue", work, pov_reconcile.interval_seconds,
                        fallback=pov_reconcile.DEFAULT_INTERVAL_S)


# ── Hypervisor inventory sync loop ───────────────────────────────────────────

async def _hypervisor_sync_loop() -> None:
    """Enqueue one inventory_sync per due agent-bound hypervisor connection.

    Same shape and the same reasoning as _expiry_sweeper_loop: this ONLY enqueues.
    Under ``gunicorn -w 2`` every task here runs twice, and letting
    ``agent_service.lease_one``'s ``UPDATE ... WHERE status='queued' AND agent_id=:id``
    rowcount decide the winner is what makes a pass single-flight across both workers.
    It is emphatically not a jobs_worker handler — ``agent_hypervisor`` must stay
    disjoint from HANDLED_TYPES or the local worker would race the agent for the row.

    Always launched, and a no-op when remote agents are off or no connection is bound to
    one, so flipping the flag in Settings activates the next pass with no restart.
    """
    def work(db):
        from .services import hypervisor_sync_service
        queued = hypervisor_sync_service.enqueue_due_syncs(db)
        if queued:
            logger.info("queued %d hypervisor inventory sync(s)", queued)

    # Floored at 60s: this one polls a config key rather than a service's own accessor,
    # so a hand-typed 0 would otherwise spin.
    def interval():
        return max(60, int(config_service.get("hypervisor_sync_poll_seconds") or 300))

    await _sweeper_loop("hypervisor sync enqueue", work, interval, fallback=300)


# ── Background cache warmers ──────────────────────────────────────────────────

# Every warmer below sources its fetcher AND its cache key from the api module that
# serves the same key. That is deliberate and load-bearing: a warmer holding its own
# copy of either one drifts silently. Both failure modes have happened here —
# a second copy of the AWS instance fetch dropped `region`/`workgroup`/`key_name`
# and blanked the list for every non-admin on each pass, and the network-options
# warmers wrote key_global() keys the key_param() readers never look at. Warm what
# the reader reads, by calling the reader's own code.
#
# tests/test_cache_warmer_parity.py pins warmer↔reader agreement.

async def _warm_loop(name: str, fetcher, key_fn, ttl: int) -> None:
    """Fetch → cache → sleep(ttl * 0.8) → repeat forever."""
    interval = int(ttl * 0.8)
    while True:
        try:
            data = await fetcher()
            await cache_service.set(key_fn(), data, ttl)
            logger.debug("cache warmed key=%s", key_fn())
        except Exception as exc:
            logger.warning("cache warmer %s failed: %s", name, exc)
        await asyncio.sleep(interval)


async def _warm_scoped_loop(name: str, scope_fn, fetcher, key_fn, ttl: int) -> None:
    """Like _warm_loop, for caches keyed per region/location.

    Resolves the scope ONCE per pass and hands the same value to both the fetcher
    and the key builder, so the key can never describe a different region than the
    data stored under it. Re-resolving each pass is the point: the scope comes from
    config_service, so a Setup-wizard region change is picked up without a restart.
    """
    interval = int(ttl * 0.8)
    while True:
        try:
            scope = scope_fn()
            data = await fetcher(scope)
            key = key_fn(scope)
            await cache_service.set(key, data, ttl)
            logger.debug("cache warmed key=%s", key)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("cache warmer %s failed: %s", name, exc)
        await asyncio.sleep(interval)


async def _warm_cost_summary() -> None:
    """Pre-populate the cost tile + /costs page (account summary and the
    dashboard-managed breakdown). Skips the (billable, rate-limited) cloud calls while
    cost_explorer_enabled is off, so a runtime flag flip activates it on the next pass —
    and the endpoints self-populate on first load regardless.

    Calls exactly what /api/costs/{summary,breakdown} call. There is no cache key here
    and no second fetch path, so there is nothing for a warmer to drift onto — the
    failure mode the comment block above exists to prevent, closed structurally rather
    than by sharing a constant.

    Still runs in every gunicorn worker, as every warmer does, and that is now harmless:
    the first process to claim a cloud queries it and the others read its result out of
    the table. Before the durable cache this loop was 2 workers x 2 views = 4 Cost
    Management POSTs against one subscription at every container start."""
    from .services import cost_cache
    # De-burst the first pass. Both workers start within milliseconds of each other, and
    # while the claim lock makes a simultaneous start correct, it makes three of the four
    # callers wait out the cold-start poll for no reason.
    await asyncio.sleep(random.uniform(0, 10))
    while True:
        try:
            # Through feature_flags.enabled, not config_service: on a POV instance
            # cost_explorer_enabled is masked off, and this loop would otherwise keep
            # polling the demo tenant's Cost Management from the instance doing
            # customer work.
            if feature_flags.enabled("cost_explorer_enabled", settings.cost_explorer_enabled):
                await cost_cache.warm()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("cache warmer cost_summary failed: %s", exc)
        await asyncio.sleep(cost_cache.warm_interval_seconds())


async def _warm_dashboard_stats() -> None:
    """Secondary collector for the dashboard tile snapshot.

    ``dash-worker`` is the PRIMARY: it runs the same loop as a peer of the job runner. This
    one exists for the installs that have no worker at all — a bare ``uvicorn``, a SQLite
    dev box, a ``docker-compose`` without the ``worker`` service — and it must be a no-op
    whenever the worker is doing its job.

    Two mechanisms, and the second is what makes the first safe:

      * the SAME advisory lock, lease and per-provider pacing as the worker, so a
        simultaneous pass is CORRECT rather than merely unlikely. That property is what
        tests/test_dashboard_stat_cache proves with two module loads standing in for two
        processes.
      * a DEFERENCE WINDOW: this loop only claims a tile older than
        ``dashboard_stats_stale_after_seconds`` — older than the worker would ever let one
        get. With a worker present every pass here claims nothing and costs one SELECT.
        Without one, it takes over within a single window.

    Deliberately NOT gated on a worker-liveness probe. The worker does publish a heartbeat
    (worker_policy / api.worker), and that is the right thing to show an operator — but a
    liveness signal that flaps would flap the collector, and the lock already makes
    concurrency correct rather than merely unlikely.

    Runs in BOTH gunicorn workers, as every warmer here does, and that is harmless for the
    same reason _warm_cost_summary is: whichever process wins the claim does the work and
    the other reads the row.
    """
    from .services import dashboard_collect, dashboard_stat_cache
    # De-burst: both gunicorn workers start within milliseconds of each other.
    await asyncio.sleep(random.uniform(0, 10))
    while True:
        try:
            await dashboard_collect.collect_once(
                min_age_s=dashboard_stat_cache.stale_after_seconds())
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("dashboard stats fallback collector failed: %s", exc)
        await asyncio.sleep(dashboard_stat_cache.collect_interval_seconds())


async def _warm_aws_amis() -> None:
    from .api import aws as aws_api
    # Scoped, not flat: an AMI id only resolves in its own region, so this key now
    # carries the region (aws_api.amis_cache_key) exactly like network-options does.
    await _warm_scoped_loop(
        "aws_amis",
        scope_fn=aws_api._aws_region,
        fetcher=aws_api._fetch_amis,
        key_fn=aws_api.amis_cache_key,
        ttl=cache_service.TTL[aws_api.CACHE_KEY_AMIS],
    )


async def _warm_aws_network_opts() -> None:
    from .api import aws as aws_api
    from .services import aws_service
    await _warm_scoped_loop(
        "aws_network_opts",
        scope_fn=aws_api._aws_region,
        fetcher=aws_service.get_network_options,
        key_fn=aws_api.network_opts_cache_key,
        ttl=cache_service.TTL[aws_api.CACHE_KEY_NETWORK_OPTS],
    )


async def _warm_aws_instances() -> None:
    from .api import aws as aws_api
    from .database import SessionLocal

    async def _fetch():
        db = SessionLocal()
        try:
            return await aws_api._fetch_instances(db)
        finally:
            db.close()

    await _warm_loop(
        "aws_instances",
        fetcher=_fetch,
        key_fn=aws_api.instances_cache_key,
        ttl=cache_service.TTL[aws_api.CACHE_KEY_INSTANCES],
    )


async def _warm_azure_images() -> None:
    from .api import azure as azure_api
    # Scoped, not flat: under azure_region_configs each region resolves its own
    # gallery, so the key has to name the location the images came from.
    await _warm_scoped_loop(
        "azure_images",
        scope_fn=azure_api._loc,
        fetcher=azure_api._fetch_private_images,
        key_fn=azure_api.images_cache_key,
        ttl=cache_service.TTL[azure_api.CACHE_KEY_IMAGES],
    )


async def _warm_azure_network_opts() -> None:
    from .api import azure as azure_api
    await _warm_scoped_loop(
        "azure_network_opts",
        scope_fn=azure_api._loc,
        fetcher=azure_api._fetch_network_options,
        key_fn=azure_api.network_opts_cache_key,
        ttl=cache_service.TTL[azure_api.CACHE_KEY_NETWORK_OPTS],
    )


async def _warm_portainer_containers() -> None:
    """Periodically refresh Portainer container state into the DB cache."""
    from .database import SessionLocal
    from .services import container_inventory_service

    interval = 60  # seconds — matches portainer_service in-memory cache TTL
    while True:
        # Gate each pass on the live flag + a configured URL so the loop stays
        # quiet until Portainer is set up, and honors Settings changes live.
        enabled = feature_flags.enabled("portainer_enabled", settings.portainer_enabled)
        configured = bool(config_service.get("portainer_url") or settings.portainer_url)
        if enabled and configured:
            db = SessionLocal()
            try:
                await container_inventory_service.populate_all(db)
            except Exception as exc:
                logger.warning("container warmer failed: %s", exc)
            finally:
                db.close()
        await asyncio.sleep(interval)


# ── Rate limiter ──────────────────────────────────────────────────────────────
#
# READ THIS BEFORE ASSUMING ANYTHING IS RATE LIMITED. `default_limits` only takes
# effect through `SlowAPIMiddleware`, which is deliberately NOT added: a blanket
# 60/minute per address would break the UI, which fires many API calls per page load.
# There are also no `@limiter.limit` decorators. So this limiter is currently inert and
# `settings.rate_limit_per_minute` does nothing — the object exists for the exception
# handler wiring below and for endpoints that opt in later.
#
# Brute-force protection on the one endpoint that actually needs it lives in
# `services/login_guard.py` instead, keyed on the USERNAME rather than the address —
# `get_remote_address` reads a value derived from X-Forwarded-For, which the default
# `trusted_proxy_hosts="*"` lets any client spoof and rotate per request.
limiter = Limiter(key_func=get_remote_address, default_limits=[f"{settings.rate_limit_per_minute}/minute"])


# ── App factory ───────────────────────────────────────────────────────────────

app = FastAPI(
    title=settings.api_title,
    version=settings.api_version,
    description=(
        "Self-hosted control plane for multi-cloud and on-prem infrastructure. "
        "Provision and manage cloud VMs, managed databases, containers and "
        "Kubernetes clusters across AWS, Azure, GCP and OCI — plus VMware, "
        "Hyper-V, Proxmox and Nutanix on-prem — with image build-and-promote, "
        "Ansible configuration management, pluggable secrets and storage "
        "backends, and layered privileged access through PRA, Password Safe "
        "and Entitle."
    ),
    lifespan=lifespan,
    # /docs is the repo documentation browser (api/docs_pages.py), so the API
    # explorer lives at /swagger. Both are served by custom routes below:
    # the schema itself requires authentication, which the built-ins can't do.
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Trust X-Forwarded-Proto/X-Forwarded-For from a reverse proxy, so request.url.scheme
# reflects "https" when the dashboard is reached through one.
#
# Pinned to loopback by default rather than "*". A wildcard lets any client that can
# reach the socket declare its own source address, and get_remote_address believes it —
# which is exactly the value the login throttle's per-address cap keys off. Set
# TRUSTED_PROXY_HOSTS to the proxy's literal IP when you put one in front; it must be a
# literal, because uvicorn 0.27 compares strings and understands neither hostnames nor
# CIDR.
@app.middleware("http")
async def capture_client_ip(request: Request, call_next):
    """Put the requesting address where the audit log can find it.

    ``log_audit`` is called from ~75 places, most of them services with no ``Request``
    in scope, so the address travels in a contextvar rather than through every
    signature — the same shape as the correlation id below.

    **Registered BEFORE ProxyHeadersMiddleware on purpose.** Starlette makes the
    most-recently-added middleware outermost, so adding this first puts it INSIDE the
    proxy layer, and ``request.client.host`` here is the value ProxyHeaders resolved —
    honouring X-Forwarded-For only from a peer in ``trusted_proxy_hosts`` (loopback by
    default). The middlewares added after it, like the forwarded-header auditor, sit
    outside and deliberately see the raw peer instead. Move this below that line and the
    audit log starts recording the proxy's own address for every request.
    """
    token = set_client_ip(request.client.host if request.client else "")
    try:
        return await call_next(request)
    finally:
        reset_client_ip(token)


app.add_middleware(ProxyHeadersMiddleware, trusted_hosts=settings.trusted_proxy_hosts)

_forwarded_auditor = public_url.ForwardedHeaderAuditor(settings.trusted_proxy_hosts)


@app.middleware("http")
async def warn_untrusted_forwarded_headers(request: Request, call_next):
    """Say something when a proxy header arrives from a peer we do not trust.

    The decision lives in ``public_url.ForwardedHeaderAuditor`` so it is testable
    without importing this module; all that happens here is plumbing.

    Runs OUTSIDE ProxyHeadersMiddleware. Starlette builds the stack so the
    most-recently-added middleware is outermost, and ProxyHeaders was added above, so
    ``request.client`` here is still the real transport peer rather than a rewritten
    one — which is the whole point, since the peer is what the operator has to name.
    """
    warning = _forwarded_auditor.check(
        request.client.host if request.client else "",
        "x-forwarded-proto" in request.headers or "x-forwarded-for" in request.headers,
    )
    if warning:
        logger.warning("%s", warning)
    return await call_next(request)


# ── Setup guard middleware ────────────────────────────────────────────────────
# Until the setup wizard has been completed, redirect all browser traffic to
# /setup.  API and static paths are exempt so the wizard itself can load.

from starlette.responses import RedirectResponse as _Redirect  # noqa: E402

_SETUP_BYPASS_PREFIXES = ("/setup", "/api/setup", "/static", "/api/health", "/api/features",
                          # The wizard's Focus step reads the persona catalog while setup is
                          # still incomplete; without the bypass it gets a 302 to itself.
                          "/api/persona",
                          "/api/secrets", "/api/storage")

# Machine callers that must never be handed a 302 to an HTML wizard. A remote agent
# polls this API in a loop with follow_redirects off; a redirect would arrive as an
# opaque non-JSON response it can only treat as a hard error. 503 + Retry-After says
# "not yet, come back" in the one vocabulary an HTTP client already understands.
# /api/entitle/rest is here for the same reason: Entitle calls it as a machine
# client and would read a 302-to-HTML as an integration failure rather than as
# "this dashboard has not finished its first-run setup".
# Matched with startswith, so "/api/agent" deliberately covers the operator half on
# /api/agents too — that half is XHR from the console, which reads a 302-to-HTML no
# better than the agent does. Do not "tighten" this to "/api/agent/".
_SETUP_503_PREFIXES = ("/api/agent", "/api/entitle/rest",
                       # Entitle's ephemeral adapter for POV accessors, here for exactly
                       # the same reason as its standing sibling: a machine client reads a
                       # redirect to an HTML wizard as an integration failure.
                       "/api/pov/accessor/rest",
                       # The OAuth token endpoint and its metadata: every caller is a
                       # workload, and an OAuth client library reads a 302 as a hard error.
                       "/api/oauth", "/.well-known/oauth-authorization-server",
                       # A cloud's STS fetching this dashboard's SPIFFE discovery document.
                       "/spiffe/")

@app.middleware("http")
async def setup_guard(request: Request, call_next):
    path = request.url.path
    if any(path.startswith(p) for p in _SETUP_BYPASS_PREFIXES):
        return await call_next(request)
    if not config_service.is_setup_complete():
        if any(path.startswith(p) for p in _SETUP_503_PREFIXES):
            return JSONResponse(
                {"detail": "Dashboard setup is not complete."},
                status_code=503, headers={"Retry-After": "60"},
            )
        return _Redirect("/setup", status_code=302)
    return await call_next(request)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "PUT", "PATCH"],
    allow_headers=["*"],
)


@app.middleware("http")
async def request_correlation(request: Request, call_next):
    """Tag every request's log lines with a short correlation id (honouring an
    inbound X-Request-ID), and echo it back as the X-Request-ID response header
    so a client/proxy can tie its record to the dashboard's."""
    rid = request.headers.get("x-request-id") or new_request_id()
    token = set_correlation_id(rid)
    try:
        response = await call_next(request)
    finally:
        reset_correlation_id(token)
    response.headers["X-Request-ID"] = rid
    return response


# Sent on every response that has not set its own (the uploaded-logo route sets a stricter
# one). What the CSP can and cannot do here, so nobody leans on it for the wrong thing:
#   * script-src needs 'unsafe-inline' (about 24,000 lines of inline <script>) and
#     'unsafe-eval' (Alpine evaluates every x-data/@click expression with new Function).
#     So it does NOT stop an injected script; escaping does -- see jobs/detail.html.
#   * It DOES stop: this page being framed (clickjacking), plugins, a <base> or <form>
#     pointing somewhere else, and fetch/XHR/WebSocket to any origin but this one, which
#     is what an injected script would use to send a stolen token away.
# cdn.jsdelivr.net serves Swagger UI and Mermaid (pinned, CONTRIBUTING.md); images may be
# any https: URL because operators upload and link logos.
CONTENT_SECURITY_POLICY = "; ".join((
    "default-src 'self'",
    "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net",
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
    "img-src 'self' data: blob: https:",
    "font-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
))
_SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
}


@app.middleware("http")
async def security_headers(request: Request, call_next):
    """The headers in _SECURITY_HEADERS, plus HSTS when the request arrived over HTTPS.

    HSTS only on HTTPS, judged after ProxyHeadersMiddleware has applied a trusted proxy's
    X-Forwarded-Proto: sent over plain HTTP it is ignored by browsers anyway, and an
    instance reached by IP over HTTP must stay reachable.
    """
    response = await call_next(request)
    for name, value in _SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)
    if request.url.scheme == "https":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response


# ── Static files & templates ──────────────────────────────────────────────────

_base_dir = os.path.dirname(__file__)
_static_dir = os.path.join(_base_dir, "static")
_templates_dir = os.path.join(_base_dir, "templates")


class _VersionedStaticFiles(StaticFiles):
    """``StaticFiles`` that states its caching instead of leaving it to the browser.

    Starlette sends `etag` and `last-modified` and no `Cache-Control`, which is not
    "don't cache" -- it is "decide for yourself". Chrome decided, and a fixed `app.js`
    took hours to reach browsers that already had the broken one (the whole story is in
    services/static_assets.py).

    Which answer a request gets depends on whether its URL can ever change meaning --
    a year for one pinned to a content digest, revalidate for one that is not. That
    policy is `static_assets.cache_control`, kept next to the function that builds the
    URLs it is about and reachable by a test that does not import this app. All this
    class does is the plumbing.

    The header goes on AFTER `super()`, which is also what puts it on a 304:
    `NotModifiedResponse` copies `cache-control` from the FileResponse it is built from,
    and there is none there to copy at that point.
    """

    def file_response(self, full_path, stat_result, scope, status_code: int = 200):
        response = super().file_response(full_path, stat_result, scope, status_code)
        response.headers["Cache-Control"] = static_assets.cache_control(
            scope.get("query_string", b""))
        return response


if os.path.isdir(_static_dir):
    app.mount("/static", _VersionedStaticFiles(directory=_static_dir), name="static")


def _feature_flags() -> dict:
    """Raw ``*_enabled`` flags, for the context processor below and for the two callers
    that need to *read* a flag rather than render one (``/connections`` gates on them).

    Lives in services/feature_flags so the job worker can read the same map without
    importing this module (and with it the whole FastAPI app).
    """
    return feature_flags.flags()


def _profile_context(request: Request) -> dict:
    """Brand + chrome tokens for every template render, on every route.

    Deliberately a context processor rather than ``env.globals``: ``install_profile`` is a
    DB-backed value the setup wizard writes (api/setup.py), so a global -- read once at
    import time, like ``app_env`` below -- would show the old brand until a restart.

    The feature flags ride along for the same reason. They used to be spread per route,
    and three routes forgot -- /users, /groups and /workgroups rendered a nav with fifteen
    links missing, silently, because Jinja resolves an undefined name to falsey and every
    ``{% if <flag> %}`` failed closed (#664). A page's own chrome should not depend on
    every future route author remembering to pass it.

    NOTE on precedence: Starlette applies processors with ``context.update(...)`` AFTER
    the route's own context, so anything returned here OVERWRITES what a route passed.
    That is why no route may hand a flag name to TemplateResponse -- it would be silently
    discarded. tests/test_install_profile pins that, since the failure is invisible.

    Both reads go through config_service, whose cache is the whole table on a 5s TTL, so
    this is a handful of dict lookups per page rather than a query per flag.
    """
    profile = feature_flags.install_profile()
    # The persona rides along for the same reason the flags do: the nav is rendered on
    # every page by _nav_links.html, and its pinned order has to be in hand at render time
    # rather than fetched. A per-page /api/persona call from base.html would be a request
    # on every navigation for a value the server already has.
    #
    # It is deliberately ONLY the pins and the label. A persona may reorder the nav; it may
    # not decide which links exist -- that stays with the feature flags above, and
    # _nav_links.html never learns a persona key. See services/personas.py.
    persona_key, persona_source = personas.resolve(request)
    persona = personas.get(persona_key)
    return {
        "install_profile": profile,
        # Whether this instance has a focus axis at all -- false on a POV instance, where
        # there is no role whose material could lead. The templates that render a PICKER
        # ({% if persona_focus %}) read this; everything that renders the RESULT of a focus
        # needs no gate, because personas.resolve already answers neutral there.
        #
        # Server-side rather than the dashboard's own `isPov` getter, because a picker
        # gated in Alpine paints first and vanishes on the next tick. The name avoids the
        # three below deliberately: those are the active focus, this is whether one exists.
        "persona_focus": personas.applies(),
        # branding.overrides() is the operator's Appearance settings, already
        # validated; it is empty on an instance that never set any, which is what
        # keeps this call identical to what it was before branding existed.
        "theme": ui_theme.theme_for(profile, settings.app_env, **branding.overrides()),
        # The admin's chosen display zone. Stored times stay UTC; base.html hands this to
        # app.js, whose formatTimestamp() is the one place that renders it.
        "display_timezone": branding.display_timezone(),
        "persona": persona_key,
        "persona_label": persona.label if persona else "",
        "persona_source": persona_source,
        "persona_nav_pins": ",".join(persona.nav_pins) if persona else "",
        **_feature_flags(),
    }


templates = Jinja2Templates(
    directory=_templates_dir,
    context_processors=[_profile_context],
)
# Kept: read by call sites outside the theme, and theme_for() takes it as an argument
# rather than reading settings itself so it stays a pure function.
templates.env.globals["app_env"] = settings.app_env
# `{{ static_url('js/app.js') }}` -- the ONLY way a template may reference a static
# asset, enforced by tests/test_static_assets.py. A global rather than a context
# processor because it is a pure function of the files on disk, with no request or DB
# in it, and because login.html renders outside the normal chrome and would be exactly
# the page a per-route context forgot (see the note on _profile_context above).
templates.env.globals["static_url"] = static_assets.url
# The POV types an SE picks a POV's use cases from (Password Safe, PRA, Total PASM, ...).
# One list, read by the create form and the Setup tab, so the two cannot drift.
from .services import pov_use_case_scope as _pov_use_case_scope  # noqa: E402
templates.env.globals["pov_use_case_presets"] = [
    {**p, "products": list(p["products"])} for p in _pov_use_case_scope.PRESETS]


# ── Register API routers ──────────────────────────────────────────────────────
#
# Core routers are always included.
#
# Optional integration routers (VMware, Portainer, Ansible, Entitle) are also
# always registered but protected by a runtime dependency that checks the
# feature flag in config_service.  This means enabling a flag through the
# Settings → Integrations panel takes effect immediately — no restart needed.

from fastapi import Depends  # noqa: E402
from .api import auth, jobs, websocket, aws, azure, gcp, oci, packer, mfa, tokens, oauth, users, groups, setup, secrets, storage, images, regions as regions_api  # noqa: E402
from .api import cloud_databases  # noqa: E402
from .api import directories as directories_api  # noqa: E402
from .api import cert_lab as cert_lab_api  # noqa: E402
from .api import spire_lab as spire_lab_api  # noqa: E402
from .api import spiffe_oidc as spiffe_oidc_api  # noqa: E402
from .api import workload_k8s as workload_k8s_api  # noqa: E402
from .api import workload_cloud as workload_cloud_api  # noqa: E402
from .api import cloud_functions as cloud_functions_api  # noqa: E402
from .api import credential_gateway as credential_gateway_api  # noqa: E402
from .api import entitle_rest as entitle_rest_api  # noqa: E402
from .api import pra as pra_api  # noqa: E402
from .api import audit as audit_api
from .api import spend as spend_api  # noqa: E402
from .api import preflight as preflight_api  # noqa: E402
from .api import budgets as budgets_api  # noqa: E402
from .api import suspend as suspend_api  # noqa: E402
from .api import change_windows as change_windows_api  # noqa: E402
from .api import schedules as schedules_api  # noqa: E402
from .api import docs_pages  # noqa: E402
from .api import workgroups as workgroups_api  # noqa: E402
from .api import roles as roles_api  # noqa: E402
from .api import workgroup_overrides as workgroup_overrides_api  # noqa: E402
from .api import cloud_identity as cloud_identity_api  # noqa: E402
from .api import entitle_bundles as entitle_bundles_api  # noqa: E402
from .api import entitle_audit_webhook as entitle_audit_webhook_api  # noqa: E402
from .api import gateways as gateways_api  # noqa: E402
from .api import agent_hosts as agent_hosts_api  # noqa: E402
from .api import expiry as expiry_api  # noqa: E402
from .api import notifications as notifications_api  # noqa: E402
from .api import feedback as feedback_api  # noqa: E402
from .api import agent as agent_api  # noqa: E402
from .api import worker as worker_api  # noqa: E402
from .api import health_checks as health_checks_api  # noqa: E402
from .api.mcp_server import MOUNT_PATH as MCP_MOUNT_PATH, get_mcp_asgi_app  # noqa: E402


def _feature_gate(flag: str):
    """FastAPI dependency: 404 if the named feature flag is unavailable.

    Resolution goes through ``feature_flags.enabled`` rather than ``config_service``
    directly, because that is also what builds the nav links and the Settings toggles.
    Two readers of the same flag drift, and the drift is user-visible in both directions:
    a nav link to a router that 404s, or a router serving a page with no way to reach it.
    It is also where the install-profile mask lives, so a demo-only integration is
    unreachable on a POV instance without every router having to know that.
    """
    def _check():
        if not feature_flags.enabled(flag):
            if feature_flags.profile_masks(flag):
                raise HTTPException(
                    status_code=404,
                    detail=f"This integration is not available on "
                           f"{feature_flags.profile_noun()}.",
                )
            raise HTTPException(
                status_code=404,
                detail=f"This integration is not enabled. "
                       f"Enable it in Settings → Integrations.",
            )
    return Depends(_check)


def _profile_page_gate(name: str):
    """FastAPI dependency: 404 if this instance's profile does not own the named page.

    The sibling of :func:`_feature_gate` for pages that are not feature flags. The four
    cloud consoles and the image registry are gated on credential presence rather than on
    a toggle, so there is no flag for ``_DEMO_ONLY`` to mask and they kept rendering on a
    POV instance -- pages that instance has no use for. Credential presence is no longer
    even a proxy for the answer: a POV may hold one cloud's credentials for its lab
    platform, and may now hold another's for object storage (``_POV_STORAGE_SPEC`` in
    api/setup.py), while still having no business showing a console.

    It exists as a gate rather than only a hidden nav link for the reason commit 28cfc67
    gave: dropping the link leaves the page reachable by URL and by anything that
    remembered it. Resolution goes through ``feature_flags.profile_page_allowed``, which
    is also what ``_feature_flags()`` ships to the nav, so the two cannot drift.
    """
    def _check():
        if not feature_flags.profile_page_allowed(name):
            raise HTTPException(
                status_code=404,
                detail=f"This page is not available on "
                       f"{feature_flags.profile_noun()}.",
            )
    return Depends(_check)


app.include_router(setup.router)
app.include_router(secrets.router)
app.include_router(cloud_identity_api.router)
app.include_router(entitle_bundles_api.router)
app.include_router(entitle_audit_webhook_api.router)
app.include_router(storage.router)
# The cloud consoles' API layer, gated by the SAME page group as their pages.
#
# It was not, and that was the hole under PR #676: `/aws` 404s on a POV instance while
# `POST /api/aws/deploy` kept serving. Nothing could reach it while a POV held no cloud
# credentials — but a POV instance may now hold one cloud's, for its lab platform, and an
# ad-hoc deploy made here would resolve the GLOBAL BeyondTrust tenant singletons and
# onboard a customer's VM into the demo tenant. That is the exact outcome
# `services/feature_flags` draws the demo/pov line to prevent.
#
# `packer` and `images` are in for the same reason: they build and promote machine images
# into those same clouds. A POV builds its VMs from the image CATALOG through the POV
# template, which reads the table directly and needs none of these routes. The images a
# POV boots are built by /api/pov/images (api/pov_images): two standard recipes over the
# same Packer engine, gated with the rest of the POV feature rather than by opening these.
#
# The POV's own read-only view of its selected cloud is /pov/cloud — a POV-owned page, so
# it stays available while these do not.
app.include_router(images.router,
                   dependencies=[_profile_page_gate("cloud_pages")])
app.include_router(auth.router)
app.include_router(regions_api.router)
app.include_router(pra_api.router)
app.include_router(mfa.router)
app.include_router(tokens.router)
# OAuth 2.0 client_credentials for service accounts (workload identities). No feature
# gate: with no service account and no client it issues nothing, and it is the only
# way a workload gets a short-lived token instead of a PAT.
app.include_router(oauth.router)
app.include_router(oauth.wellknown_router)
# The dashboard's own SPIFFE issuer: public discovery + keys, 404 unless switched on.
# docs/design/dashboard-workload-identity.md.
app.include_router(spiffe_oidc_api.router)
app.include_router(spiffe_oidc_api.admin_router)
app.include_router(users.router)
app.include_router(groups.router)
# Access roles. No _feature_gate: identity administration exists on every install, and
# every route on it is require_admin — see the module docstring for why there is no
# grantable `roles` scope.
app.include_router(roles_api.router)
app.include_router(workgroups_api.router)
app.include_router(workgroup_overrides_api.router)
app.include_router(jobs.router)
app.include_router(audit_api.router)
app.include_router(health_checks_api.router)
app.include_router(spend_api.router)
app.include_router(preflight_api.router)
app.include_router(budgets_api.router)
app.include_router(suspend_api.router)
# Change windows + the approval gate. Ungated by any feature flag: the scheduler
# columns ship on every install, so the surface that explains and manages a booked
# change must be reachable wherever one can be booked.
app.include_router(change_windows_api.router)
app.include_router(schedules_api.router)
app.include_router(docs_pages.router)
# Remote on-prem agents, in two halves on two prefixes.
#
# `agent_api.router` (/api/agent) is the machine protocol — Ed25519 signatures, no user
# identity — and the only router that accepts requests from outside the dashboard's own
# trust domain, so it must be off unless asked for. It is also the only prefix the
# remote-agent gateway publishes to the network the agents live on.
#
# `agent_api.admin_router` (/api/agents, plural) is the operator console half. Same
# feature gate, different prefix, and the prefix is the point: it is what keeps
# "mint an enrolment code" and "revoke an agent" off the internet-facing vhost. See
# api/agent.py's module docstring and tests/test_agent_vhost_surface.py.
app.include_router(agent_api.router,
                   dependencies=[_feature_gate("remote_agents_enabled")])
app.include_router(agent_api.admin_router,
                   dependencies=[_feature_gate("remote_agents_enabled")])
# Agents the dashboard deploys into a cloud (api/agent_hosts.py). Operator routes, on
# their own prefix so the agent vhost's `/api/agent/` matcher can never publish them.
app.include_router(agent_hosts_api.router,
                   dependencies=[_feature_gate("remote_agents_enabled")])

# ── API explorer (/swagger) + authenticated schema ────────────────────────────
# FastAPI's built-ins are disabled above. The schema is the sensitive part — it
# enumerates every endpoint — so /openapi.json requires a bearer token. The HTML
# shells are public loaders that authenticate client-side like every other page
# (this app keeps its token in localStorage, so a browser navigation carries no
# Authorization header; Swagger UI attaches it via requestInterceptor).

from .api.auth import get_current_user as _docs_current_user  # noqa: E402


@app.get("/openapi.json", include_in_schema=False)
async def openapi_schema(current_user=Depends(_docs_current_user)):
    """The OpenAPI schema. Authenticated: it lists the full API surface."""
    return app.openapi()


def _custom_openapi():
    """Schema with the password grant removed.

    ``get_current_user`` depends on ``OAuth2PasswordBearer`` purely to extract the
    Authorization header, but declaring it that way makes Swagger's Authorize
    button collect a **username and password** — which is exactly the credential
    flow we don't want exercised from a docs page. Runtime behaviour is untouched;
    only the documented scheme changes, to plain bearer. The explorer attaches the
    session token itself (see templates/swagger.html), so nothing is lost.
    """
    if app.openapi_schema:
        return app.openapi_schema
    from fastapi.openapi.utils import get_openapi
    schema = get_openapi(
        title=app.title, version=app.version,
        description=app.description, routes=app.routes,
    )
    schemes = schema.setdefault("components", {}).setdefault("securitySchemes", {})
    for name, defn in list(schemes.items()):
        if defn.get("type") == "oauth2" and "password" in (defn.get("flows") or {}):
            schemes[name] = {
                "type": "http",
                "scheme": "bearer",
                "description": (
                    "Session token (from SSO or local login) or a vmcli_ personal "
                    "access token. The API explorer attaches your session token "
                    "automatically."
                ),
            }
    app.openapi_schema = schema
    return schema


app.openapi = _custom_openapi


@app.get("/swagger", include_in_schema=False)
async def swagger_ui(request: Request):
    """API explorer. Authenticates client-side, then loads the schema with the
    stored bearer token attached."""
    return templates.TemplateResponse(request, "swagger.html", {"request": request})

app.include_router(websocket.router)
app.include_router(aws.router,
                   dependencies=[_profile_page_gate("cloud_pages")])
app.include_router(cloud_databases.router)
app.include_router(directories_api.router,
                   dependencies=[_feature_gate("directories_enabled")])
# Preview feature: the flag is owned by the Settings → Preview features card, and
# the router 404s entirely while it is off (the handlers also self-gate with 403,
# so a stale route can't leak either).
app.include_router(cloud_functions_api.router,
                   dependencies=[_feature_gate("cloud_functions_enabled")])
app.include_router(credential_gateway_api.router,
                   dependencies=[_feature_gate("credential_gateway_enabled")])
app.include_router(cert_lab_api.router,
                   dependencies=[_feature_gate("cert_lab_enabled")])
app.include_router(spire_lab_api.router,
                   dependencies=[_feature_gate("spire_lab_enabled")])
# The Workload Lab's Kubernetes tab. Gated on `k8s_management_enabled` here and on
# `password_safe_enabled` inside every endpoint (`_require_enabled`), because it needs a
# cluster to act on AND a vault to broker with — and `_feature_gate` takes one flag.
# Deliberately not a third preview flag: Settings owns two toggles for this page, one per
# lab, and this is a capability of the page rather than a lab of its own.
app.include_router(workload_k8s_api.router,
                   dependencies=[_feature_gate("k8s_management_enabled")])
# The Workload Lab's Cloud tab. Gated on the Workload Credentials integration's OWN flag —
# not a new one, because Settings owns two toggles for this page and this is a capability of
# an existing integration rather than a fourth lab. Its endpoints additionally require the
# site id and token that integration needs (`_require_enabled`).
app.include_router(workload_cloud_api.router,
                   dependencies=[_feature_gate("workload_credentials_enabled")])
# The one Entitle adapter the dashboard hosts itself, because here the dashboard IS
# the target system. Gated by entitle_user_jit_enabled, and additionally closed
# (503) whenever entitle_rest_secret is unset — see the router's _require_secret.
app.include_router(entitle_rest_api.router,
                   dependencies=[_feature_gate("entitle_user_jit_enabled")])
app.include_router(azure.router,
                   dependencies=[_profile_page_gate("cloud_pages")])
app.include_router(gcp.router,
                   dependencies=[_profile_page_gate("cloud_pages")])
app.include_router(oci.router,
                   dependencies=[_profile_page_gate("cloud_pages")])
app.include_router(packer.router,
                   dependencies=[_profile_page_gate("cloud_pages")])

# MCP server — mounted as a sub-ASGI app so SSE streams pass through unmodified
app.mount(MCP_MOUNT_PATH, get_mcp_asgi_app())

try:
    from .api import vms  # noqa: E402
    app.include_router(vms.router, dependencies=[_feature_gate("vmware_enabled")])
except ImportError as exc:
    logger.warning("API router 'vms' not loaded: %s", exc)

try:
    # Containers router exposes Portainer (gated per-call by the page UI when
    # portainer_enabled is false) plus ECS/ACI/Cloud Run endpoints that are
    # independent of Portainer — so don't gate the whole router on portainer.
    from .api import containers  # noqa: E402
    app.include_router(containers.router)
except ImportError as exc:
    logger.warning("API router 'containers' not loaded: %s", exc)

try:
    from .api import config_mgmt  # noqa: E402
    app.include_router(config_mgmt.router, dependencies=[_feature_gate("ansible_enabled")])
except ImportError as exc:
    logger.warning("API router 'config_mgmt' not loaded: %s", exc)


# Hypervisor connections. NOT behind any single hypervisor's feature gate: the page
# manages connections for all five kinds, and gating it on one of them would hide the
# others' connections whenever that one is off.
try:
    from .api import connections as connections_api  # noqa: E402
    app.include_router(connections_api.router)
except ImportError as exc:
    logger.warning("API router 'connections' not loaded: %s", exc)

try:
    from .api import proxmox  # noqa: E402
    app.include_router(proxmox.router, dependencies=[_feature_gate("proxmox_enabled")])
except ImportError as exc:
    logger.warning("API router 'proxmox' not loaded: %s", exc)

try:
    from .api import vsphere  # noqa: E402
    app.include_router(vsphere.router, dependencies=[_feature_gate("vsphere_enabled")])
except ImportError as exc:
    logger.warning("API router 'vsphere' not loaded: %s", exc)

try:
    from .api import hyperv  # noqa: E402
    app.include_router(hyperv.router, dependencies=[_feature_gate("hyperv_enabled")])
except ImportError as exc:
    logger.warning("API router 'hyperv' not loaded: %s", exc)

try:
    from .api import nutanix  # noqa: E402
    app.include_router(nutanix.router, dependencies=[_feature_gate("nutanix_enabled")])
except ImportError as exc:
    logger.warning("API router 'nutanix' not loaded: %s", exc)

try:
    from .api import xcpng  # noqa: E402
    app.include_router(xcpng.router, dependencies=[_feature_gate("xcpng_enabled")])
except ImportError as exc:
    logger.warning("API router 'xcpng' not loaded: %s", exc)

try:
    from .api import epml  # noqa: E402
    app.include_router(epml.router, dependencies=[_feature_gate("epml_enabled")])
except ImportError as exc:
    logger.warning("API router 'epml' not loaded: %s", exc)

# Gateway hosts are a BeyondTrust PRA concept, so the routes follow the PRA flag — with
# it off there is nothing for a gateway to register with and the Gateways tab stays
# hidden. Deliberately NOT password_safe_enabled: a PRA-only deployment still needs
# gateways, and a Password Safe-only one has no use for them.
app.include_router(gateways_api.router,
                   dependencies=[_feature_gate("pra_enabled")])

try:
    # OT demo endpoints (protocol tunnels + the OT demo cell). Every route exists to
    # provision PRA jump items, so the whole router follows the PRA flag.
    #
    # And the cloud_pages profile gate as well, because pra_enabled is profile-NEUTRAL
    # (a POV instance needs PRA) and so masks nothing there. Every route here deploys
    # into, or wires against, the GLOBAL bt_* tenant and the shared Gateway host -- on a
    # POV instance that is a customer's tenant reached by a path that never asked which
    # one. The router's only callers are the /aws, /azure and /gcp OT tabs, which this
    # same gate already 404s there, so nothing that works today loses a caller.
    from .api import ot as ot_api  # noqa: E402
    app.include_router(ot_api.router,
                       dependencies=[_feature_gate("pra_enabled"),
                                     _profile_page_gate("cloud_pages")])
except ImportError as exc:
    logger.warning("API router 'ot' not loaded: %s", exc)

try:
    # The network demo cell (a VyOS router/firewall). A PREVIEW flag of its own rather
    # than the OT cell's bare pra_enabled: the bake has never been run against a live
    # VyOS image, so this ships off and an operator turns it on knowingly.
    #
    # Gated on netcell_enabled ALONE, deliberately. PRA is required for a cell to be
    # reachable, but that is enforced at deploy time by
    # netcell_service.pra_preflight_problem(), which refuses with the remedy in the
    # message. A router gate cannot say anything -- it 404s -- so making PRA a second
    # gate here would turn a fixable misconfiguration into a missing page.
    from .api import netcell as netcell_api  # noqa: E402
    app.include_router(netcell_api.router, dependencies=[_feature_gate("netcell_enabled")])
except ImportError as exc:
    logger.warning("API router 'netcell' not loaded: %s", exc)

try:
    # The agent demo cell. Its own PREVIEW flag rather than mcp_server_enabled: the MCP
    # server is a shipped feature an operator may well want on by itself, and the cell is
    # the unproven thing. agentcell_service.mcp_problem() refuses the deploy with a remedy
    # when MCP is off, which a router gate could not say.
    from .api import agentcell as agentcell_api  # noqa: E402
    app.include_router(agentcell_api.router,
                       dependencies=[_feature_gate("agentcell_enabled")])
except ImportError as exc:
    logger.warning("API router 'agentcell' not loaded: %s", exc)

try:
    # Identity Security Insights (preview): read-only, administrators only. Its own flag --
    # nothing else depends on it, and off means no route exists.
    from .api import insights as insights_api  # noqa: E402
    app.include_router(insights_api.router,
                       dependencies=[_feature_gate("insights_enabled")])
except ImportError as exc:
    logger.warning("API router 'insights' not loaded: %s", exc)

try:
    # EPM for Windows (preview): read-only, administrators only. Its own flag -- off means no
    # route exists. A POV reaches EPM-W through its own tenant (api/pov_epmw), not this.
    from .api import epmw as epmw_api  # noqa: E402
    app.include_router(epmw_api.router,
                       dependencies=[_feature_gate("epmw_enabled")])
except ImportError as exc:
    logger.warning("API router 'epmw' not loaded: %s", exc)

try:
    # CI/CD workload identity (preview): which pipelines each cloud trusts. Read-only,
    # administrators only. Its own flag -- off means no route exists.
    from .api import pipeline_trust as pipeline_trust_api  # noqa: E402
    app.include_router(pipeline_trust_api.router,
                       dependencies=[_feature_gate("pipeline_trust_enabled")])
except ImportError as exc:
    logger.warning("API router 'pipeline_trust' not loaded: %s", exc)

try:
    # AWS IAM Identity Center (preview): permission sets, assignments, users and groups.
    # Read-only, administrators only. Its own flag -- off means no route exists.
    from .api import identity_center as identity_center_api  # noqa: E402
    app.include_router(identity_center_api.router,
                       dependencies=[_feature_gate("identity_center_enabled")])
except ImportError as exc:
    logger.warning("API router 'identity_center' not loaded: %s", exc)

try:
    # Entra ID privileged access (preview): PIM role assignments and Conditional Access
    # policies of each registered Entra directory. Read-only, administrators only.
    from .api import entra_governance as entra_governance_api  # noqa: E402
    app.include_router(entra_governance_api.router,
                       dependencies=[_feature_gate("entra_governance_enabled")])
except ImportError as exc:
    logger.warning("API router 'entra_governance' not loaded: %s", exc)

try:
    # AWS privileged access (preview): admin-equivalent IAM roles, their trust policies,
    # and IAM users holding admin. Read-only, administrators only.
    from .api import aws_privileged_access as aws_privileged_access_api  # noqa: E402
    app.include_router(aws_privileged_access_api.router,
                       dependencies=[_feature_gate("aws_privileged_access_enabled")])
except ImportError as exc:
    logger.warning("API router 'aws_privileged_access' not loaded: %s", exc)

try:
    # GCP privileged access (preview): admin on the project, admin service accounts and who
    # can act as them, PAM entitlements. Read-only, administrators only.
    from .api import gcp_privileged_access as gcp_privileged_access_api  # noqa: E402
    app.include_router(gcp_privileged_access_api.router,
                       dependencies=[_feature_gate("gcp_privileged_access_enabled")])
except ImportError as exc:
    logger.warning("API router 'gcp_privileged_access' not loaded: %s", exc)

try:
    # Entitle requestable access (preview): what can be requested through Entitle on AWS,
    # Azure and GCP, and what its policies grant. Read-only, administrators only.
    from .api import entitle_privileged as entitle_privileged_api  # noqa: E402
    app.include_router(entitle_privileged_api.router,
                       dependencies=[_feature_gate("entitle_privileged_enabled")])
except ImportError as exc:
    logger.warning("API router 'entitle_privileged' not loaded: %s", exc)

try:
    # Insights on Privileged access (preview): Insights' paths to each section's rows, and
    # its AI explanation of one on request. Read-only but for that explanation.
    from .api import insights_privileged as insights_privileged_api  # noqa: E402
    app.include_router(insights_privileged_api.router,
                       dependencies=[_feature_gate("insights_privileged_enabled")])
except ImportError as exc:
    logger.warning("API router 'insights_privileged' not loaded: %s", exc)

try:
    # The Demo hub's API. The estate profile's page group, as /demo is -- on a POV
    # instance it 404s naming the profile. Every route on it is `demo:read`.
    from .api import demo as demo_api  # noqa: E402
    app.include_router(demo_api.router,
                       dependencies=[_profile_page_gate("demo_pages")])
except ImportError as exc:
    logger.warning("API router 'demo' not loaded: %s", exc)

try:
    # The persona Workspace's API. Estate-only, like the hub -- a POV instance has no
    # persona axis (services/personas.applies) and so no workspace to show. No scope of
    # its own: a workspace is curation, and each panel in it is filtered by the reader
    # that owns its data (see api/workspace).
    from .api import workspace as workspace_api  # noqa: E402
    app.include_router(workspace_api.router,
                       dependencies=[_profile_page_gate("workspace_pages")])
except ImportError as exc:
    logger.warning("API router 'workspace' not loaded: %s", exc)

try:
    # Custom demo cells: blueprints a Cell Builder authors and the cells launched from
    # them. Same page group as the hub. No feature flag of its own: every member is
    # provisioned through its own cloud's path, which keeps that path's own gates.
    from .api import custom_cell as custom_cell_api  # noqa: E402
    app.include_router(custom_cell_api.router,
                       dependencies=[_profile_page_gate("demo_pages")])
except ImportError as exc:
    logger.warning("API router 'custom_cell' not loaded: %s", exc)

try:
    # POV environments on a lab platform. Gated on pov_environments_enabled, which
    # feature_flags._POV_ONLY masks off entirely on a demo instance — so on the demo
    # dashboard these routes 404 naming the profile rather than half-working.
    from .api import pov as pov_api  # noqa: E402
    app.include_router(pov_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # The BeyondTrust tenant registry. Same gate, and that is the point rather than
    # tidiness: on a demo instance the global singletons ARE the tenant, so a second
    # place to configure one would restore the ambiguity install_profile removed.
    from .api import bt_tenants as bt_tenants_api  # noqa: E402
    app.include_router(bt_tenants_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # The template builder and the blueprint registry. Same prefix and the same gate:
    # authoring the templates a POV is built from is part of the POV feature, not a
    # separate Skytap admin surface — see services/lab_platforms on why the feature is not
    # named after its first platform.
    from .api import pov_templates as pov_templates_api  # noqa: E402
    app.include_router(pov_templates_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # The POV image builder: the standard images a cloud template boots. Same gate and
    # the same scope as the templates themselves. Deliberately NOT /api/packer or
    # /api/images, which stay behind cloud_pages below — see the router's docstring.
    from .api import pov_images as pov_images_api  # noqa: E402
    app.include_router(pov_images_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # The POV's read-only view of its cloud provider. Same gate, and its own router
    # rather than more of api/pov: it answers about the CLOUD rather than about a POV,
    # including environments no POV row remembers, which is a different question from
    # every other route under that prefix.
    from .api import pov_cloud as pov_cloud_api  # noqa: E402
    app.include_router(pov_cloud_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # POV accessors: a prospect's ephemeral login into one POV.
    #
    # Three mounts and not one, because the auth models are three different things and
    # collapsing them would hide that. The SE routes and the accessor's own /self route
    # carry a session; the REST adapter carries Entitle's shared secret and no session at
    # all. All three keep the POV gate — an accessor is a POV artifact, so on a demo
    # instance they 404 like the rest of the feature.
    from .api import pov_accessor as pov_accessor_api  # noqa: E402
    from .api import pov_accessor_rest as pov_accessor_rest_api  # noqa: E402
    app.include_router(pov_accessor_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    app.include_router(pov_accessor_api.self_router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # Additionally closed (503) whenever pov_accessor_rest_secret is unset — see the
    # router's _require_secret. Never open because it is unconfigured.
    app.include_router(pov_accessor_rest_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
    # PRA Vendor Onboarding: a third party's login into ONE POV's lab, in the customer's
    # own appliance. The same gate — a vendor group is a POV artifact — and the router's
    # own docstring explains why every refusal inside it is a 409 rather than a 404.
    from .api import pov_vendor as pov_vendor_api  # noqa: E402
    app.include_router(pov_vendor_api.router,
                       dependencies=[_feature_gate("pov_environments_enabled")])
except ImportError as exc:
    logger.warning("API router 'pov' not loaded: %s", exc)

try:
    # Virtual desktop management (Azure pools + PRA brokering). Gated on vdesktops_enabled.
    from .api import desktops  # noqa: E402
    app.include_router(desktops.router, dependencies=[_feature_gate("vdesktops_enabled")])
except ImportError as exc:
    logger.warning("API router 'desktops' not loaded: %s", exc)

try:
    # Kubernetes management (provision + register clusters). Gated on k8s_management_enabled.
    from .api import k8s as k8s_api  # noqa: E402
    app.include_router(k8s_api.router, dependencies=[_feature_gate("k8s_management_enabled")])
except ImportError as exc:
    logger.warning("API router 'k8s' not loaded: %s", exc)

try:
    # Cross-cloud cost (MTD spend tile). Gated on cost_explorer_enabled.
    from .api import costs  # noqa: E402
    app.include_router(costs.router, dependencies=[_feature_gate("cost_explorer_enabled")])
except ImportError as exc:
    logger.warning("API router 'costs' not loaded: %s", exc)

try:
    # Cross-provider deployment inventory. Always-on (like jobs); RBAC-filtered.
    from .api import inventory  # noqa: E402
    app.include_router(inventory.router)
except ImportError as exc:
    logger.warning("API router 'inventory' not loaded: %s", exc)

try:
    # Writing Password Safe attributes, and re-running the Smart Rules they feed.
    # Always registered, gated inside: every route calls `_require_ready()`, which
    # answers 404 while `password_safe_enabled` is off. Registering conditionally would
    # need a restart to pick the flag up, which the setup wizard does not do.
    from .api import ps_attributes  # noqa: E402
    app.include_router(ps_attributes.router)
except ImportError as exc:
    logger.warning("API router 'ps_attributes' not loaded: %s", exc)

try:
    # The dashboard home page's one aggregate read. Always-on and NOT feature-gated: it
    # answers for whichever tiles this install has, and a tile with nothing collected
    # reports unavailable rather than 404ing the whole page.
    from .api import dashboard as dashboard_api  # noqa: E402
    app.include_router(dashboard_api.router)
except ImportError as exc:
    logger.warning("API router 'dashboard' not loaded: %s", exc)

# Auto-delete timer (extend/pin + sweeper surface). Not feature-gated at the router:
# GET /status has to answer "disabled" so the pages can hide the column, and the
# mutations refuse on their own when the feature is off.
app.include_router(expiry_api.router)

# Outbound notifications. Not feature-gated at the router either: an admin has to be
# able to add and test an endpoint *before* switching the feature on, and every route
# here is admin-only and harmless while it is off.
app.include_router(notifications_api.router)
# UNGATED, deliberately. An administrator has to read /api/feedback/context to
# configure the destination before the feature can be switched on, and a router
# behind _feature_gate answers 404 -- which the UI reads as 'no data' rather than
# 'not set up'. Each route refuses on its own terms, with a sentence, when the flag
# is off or no repository is set.
app.include_router(feedback_api.router)

# Job-worker concurrency readout. Read-only and admin-only; not feature-gated because the
# worker has no off switch — it is the process that runs every queued job.
app.include_router(worker_api.router)


# ── HTML pages ────────────────────────────────────────────────────────────────

@app.get("/setup", response_class=HTMLResponse, include_in_schema=False)
async def setup_page(request: Request):
    """First-run setup wizard. Accessible without authentication."""
    return templates.TemplateResponse(request, "setup.html", {"request": request})


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def root(request: Request):
    """Serve the dashboard."""
    return templates.TemplateResponse(request, "dashboard.html", {"request": request})


@app.get("/login", response_class=HTMLResponse, include_in_schema=False)
async def login_page(request: Request):
    # Surface each SSO button only when its provider is configured, so a default
    # install doesn't show a button that 501s. Generic OIDC is the default path; the
    # legacy Sign in with Microsoft button needs its own Entra client id and tenant,
    # the same check /api/auth/oauth/azure/login makes before redirecting.
    try:
        from .services import oidc_service
        oidc_enabled, oidc_label = oidc_service.is_configured(), oidc_service.provider_label()
    except Exception:
        oidc_enabled, oidc_label = False, "SSO"
    try:
        client_id, _, tenant_id = auth._oauth_cfg()
        entra_oauth_enabled = bool(client_id and tenant_id)
    except Exception:
        entra_oauth_enabled = False
    return templates.TemplateResponse(
        request, "login.html",
        {"request": request, "oidc_enabled": oidc_enabled, "oidc_label": oidc_label,
         "entra_oauth_enabled": entra_oauth_enabled},
    )


@app.get("/vms", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("vmware_enabled")])
async def vms_page(request: Request):
    # Always agent-bound, and structurally so: `workstation` is in
    # hypervisor_connection_service.AGENT_ONLY_KINDS because the dashboard has no
    # transport to vmrest under any configuration. Deliberately NOT taken from
    # _hypervisor_page_host, which returns via_agent=False in its except branch — that
    # would ungrey every button on an install whose connection failed to resolve.
    return templates.TemplateResponse(
        request, "vms/list.html",
        {"request": request, "via_agent": True})


def _hypervisor_page_host(kind: str) -> dict:
    """The endpoint a hypervisor page is actually talking to, for its header.

    These pages have no connection picker, so they use the default connection — and
    they used to display the singleton `*_host` config key instead, which on a
    multi-connection install is simply the wrong host. Resolve the same connection the
    API will use, and name it, so the header stops disagreeing with the data below it.

    Best-effort: an unconfigured or unreachable-to-resolve kind renders a blank host
    rather than 500ing a page whose real content loads over the API anyway.
    """
    from .database import HypervisorConnection, SessionLocal
    from .services import hypervisor_connection_service as hcs
    try:
        with SessionLocal() as db:
            conn = hcs.resolve(db, kind)
        # An agent-bound connection has no host here by design — the agent holds it —
        # so show the agent-side name rather than an empty span.
        # last_sync_at drives the "showing the last synced inventory" banner. It lives
        # on the connection rather than in the VM response so the list endpoints keep a
        # single shape — see hypervisor_view_service.synced_rows.
        row = db.query(HypervisorConnection).filter(
            HypervisorConnection.id == conn.id).first() if conn.id else None
        synced_at = row.last_sync_at.isoformat() if (row and row.last_sync_at) else ""
        return {"host": conn.host or conn.agent_connection_name or "",
                "connection_name": conn.name,
                "via_agent": conn.via_agent,
                "synced_at": synced_at}
    except Exception:  # noqa: BLE001
        return {"host": "", "connection_name": "", "via_agent": False, "synced_at": ""}


@app.get("/connections", response_class=HTMLResponse, include_in_schema=False)
async def connections_page(request: Request):
    """Hypervisor connections — the Connections TAB of the Remote Agents page.

    It stopped being a page of its own: a connection is nearly always a connection through
    an agent, so the two are filled in together. This route stayed, rendering the same
    template opened on that tab, and it is not a leftover alias — it keeps a DIFFERENT gate
    from /agents. Reachable whenever ANY hypervisor integration is on (it is the one place
    their credentials live, for all five kinds at once) and 404 otherwise, which is the
    guard the persona use cases read — see services/personas and tests/test_personas.py.
    An install with a directly dialled vCenter and no agent at all has no Agents tab and
    still arrives here.

    Not a redirect, for two reasons: the query string matters (the discovery hand-off on a
    job page sends ?add=1&kind=…&host=… straight into the add form), and the any-of guard
    has to stay on an HTML page route for the persona test to be able to read it.
    """
    # Read, not rendered: the template gets its flags from _profile_context. This local
    # exists only for the gate below, which is why it is not passed to TemplateResponse.
    flags = _feature_flags()
    if not any(flags.get(f"{k}_enabled") for k in
               ("proxmox", "vsphere", "hyperv", "nutanix", "xcpng", "vmware")):
        raise HTTPException(status_code=404, detail="No hypervisor integration is enabled")
    return templates.TemplateResponse(
        request, "agents/index.html", {"request": request, "initial_tab": "connections"})


@app.get("/proxmox", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("proxmox_enabled")])
async def proxmox_page(request: Request):
    conn = _hypervisor_page_host("proxmox")
    return templates.TemplateResponse(
        request, "proxmox/index.html",
        {"request": request, "connection_name": conn["connection_name"],
         "via_agent": conn["via_agent"], "synced_at": conn["synced_at"]})


@app.get("/vsphere", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("vsphere_enabled")])
async def vsphere_page(request: Request):
    conn = _hypervisor_page_host("vsphere")
    return templates.TemplateResponse(
        request, "vsphere/index.html",
        {"request": request, "connection_name": conn["connection_name"],
         "via_agent": conn["via_agent"], "synced_at": conn["synced_at"]})


@app.get("/hyperv", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("hyperv_enabled")])
async def hyperv_page(request: Request):
    conn = _hypervisor_page_host("hyperv")
    return templates.TemplateResponse(
        request, "hyperv/index.html",
        {"request": request, "hyperv_host": conn["host"],
         "connection_name": conn["connection_name"], "via_agent": conn["via_agent"],
         "synced_at": conn["synced_at"]},
    )


@app.get("/nutanix", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("nutanix_enabled")])
async def nutanix_page(request: Request):
    conn = _hypervisor_page_host("nutanix")
    return templates.TemplateResponse(
        request, "nutanix/index.html",
        {"request": request, "nutanix_host": conn["host"],
         "connection_name": conn["connection_name"], "via_agent": conn["via_agent"],
         "synced_at": conn["synced_at"]},
    )


@app.get("/xcpng", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("xcpng_enabled")])
async def xcpng_page(request: Request):
    conn = _hypervisor_page_host("xcpng")
    return templates.TemplateResponse(
        request, "xcpng/index.html",
        {"request": request, "xcpng_host": conn["host"],
         "connection_name": conn["connection_name"], "via_agent": conn["via_agent"],
         "synced_at": conn["synced_at"]},
    )


@app.get("/config-mgmt", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("ansible_enabled")])
async def config_mgmt_page(request: Request):
    return templates.TemplateResponse(request, "config-mgmt/index.html", {"request": request})


@app.get("/containers", response_class=HTMLResponse, include_in_schema=False)
async def containers_page(request: Request):
    # Deliberately NOT feature-gated: this page surfaces On-Premises (Portainer), AWS
    # ECS, Azure ACI and GCP Cloud Run, and each tab self-gates on its own configuration.
    # portainer_enabled reaches the template via _profile_context like every other flag.
    return templates.TemplateResponse(
        request, "containers/index.html",
        {"request": request},
    )


@app.get("/jobs", response_class=HTMLResponse, include_in_schema=False)
async def jobs_page(request: Request):
    return templates.TemplateResponse(request, "jobs/list.html", {"request": request})


@app.get("/schedules", response_class=HTMLResponse, include_in_schema=False)
async def schedules_page(request: Request):
    """Recurring change schedules. Like /jobs and /audit, the shell renders for anyone
    who reaches the URL and the API it reads scopes what they actually see — a page that
    404s for the wrong user is an existence oracle, and one that renders empty is not."""
    return templates.TemplateResponse(request, "schedules/index.html", {"request": request})


@app.get("/notifications", response_class=HTMLResponse, include_in_schema=False)
async def notifications_page(request: Request):
    """Notification endpoints, for whoever holds the `notifications` scope. The only other
    screen for them is the admin-only Settings drawer. Same shape as /schedules: the shell
    renders for anyone and /api/notifications enforces the scope."""
    return templates.TemplateResponse(request, "notifications/index.html", {"request": request})


@app.get("/feedback", response_class=HTMLResponse, include_in_schema=False)
async def feedback_page(request: Request):
    """What you have sent, and what became of it -- the second half of the loop.

    Ungated, like /jobs: the shell renders for anyone and /api/feedback/mine returns only
    the caller's own rows, because everybody may send feedback and so everybody may see
    their own. The all-submissions view on the same page is drawn only for an
    administrator and is enforced by /api/feedback/all, not by this route.
    """
    return templates.TemplateResponse(request, "feedback/index.html", {"request": request})


@app.get("/health", response_class=HTMLResponse, include_in_schema=False)
async def health_page(request: Request):
    """Health across the estate. Admin-only, enforced by the API the page reads, the same
    shape as /audit."""
    return templates.TemplateResponse(request, "health/index.html", {"request": request})


@app.get("/audit", response_class=HTMLResponse, include_in_schema=False)
async def audit_page(request: Request):
    """The audit trail. Admin-only, enforced by the API the page reads — the shell
    renders for anyone who guesses the URL and then shows them nothing, which is the
    same shape every other admin page here has."""
    return templates.TemplateResponse(request, "audit/index.html", {"request": request})


@app.get("/inventory", response_class=HTMLResponse, include_in_schema=False)
async def inventory_page(request: Request):
    """Cross-provider deployment inventory (read-only aggregation of DB records)."""
    return templates.TemplateResponse(request, "inventory/list.html", {"request": request})


@app.get("/costs", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("cost_explorer_enabled")])
async def costs_page(request: Request):
    """Cloud cost page: account-total summary + dashboard-managed spend breakdown.
    Nav-, page- and router-gated on cost_explorer_enabled; /api/costs/* is
    additionally admin-only."""
    return templates.TemplateResponse(request, "costs/index.html", {"request": request})


@app.get("/jobs/{job_id}", response_class=HTMLResponse, include_in_schema=False)
async def job_detail_page(request: Request, job_id: str):
    return templates.TemplateResponse(request, "jobs/detail.html", {"request": request, "job_id": job_id})


def _windows_access_ctx() -> dict:
    """Initial state of a deploy form's Windows RDP checkbox (services/windows_server_hook)."""
    return {
        "windows_ssh_enabled": config_service.get_bool("windows_ssh_enabled", True),
        "windows_rdp_default": config_service.get_bool("windows_rdp_default", False),
        # The deploy form's initial Entra choice on AWS/GCP (windows_arc_service).
        "windows_arc_entra_default": config_service.get_bool("windows_arc_entra_default", False),
    }


@app.get("/aws", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("cloud_pages")])
async def aws_page(request: Request):
    return templates.TemplateResponse(request, "aws/index.html", {"request": request,
                                                         **_windows_access_ctx()})


@app.get("/azure", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("cloud_pages")])
async def azure_page(request: Request):
    location = config_service.get("azure_location") or settings.azure_location
    return templates.TemplateResponse(request, "azure/index.html", {
        "request": request, "default_location": location,
        # Initial state of the Windows deploy form's Entra ID checkboxes.
        "entra_join_default": config_service.get_bool("azure_windows_entra_join", False),
        "entra_intune_default": config_service.get_bool("azure_windows_entra_intune_enroll", False),
        **_windows_access_ctx(),
    })


@app.get("/gcp", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("cloud_pages")])
async def gcp_page(request: Request):
    return templates.TemplateResponse(request, "gcp/index.html", {"request": request,
                                                         **_windows_access_ctx()})


@app.get("/oci", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("cloud_pages")])
async def oci_page(request: Request):
    return templates.TemplateResponse(request, "oci/index.html", {"request": request})


@app.get("/epmw", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("epmw_enabled")])
async def epmw_page(request: Request):
    """EPM for Windows (preview): the configured instance's computers, policies and recent
    events, read-only. Administrator-only, enforced by the API the page reads."""
    return templates.TemplateResponse(request, "epmw/index.html", {"request": request})


@app.get("/insights", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("insights_enabled")])
async def insights_page(request: Request):
    """Identity Security Insights (preview): identities, recommendations, detections and
    paths to privilege, read-only. Administrator-only, enforced by the API the page reads --
    the same shape as /health. Four tabs and an AI explanation; see the template."""
    return templates.TemplateResponse(request, "insights/index.html", {"request": request})


@app.get("/pipeline-trust", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pipeline_trust_enabled")])
async def pipeline_trust_page(request: Request):
    """CI/CD workload identity (preview): the pipeline trusts each cloud holds and how broad
    each is, read-only. Administrator-only, enforced by the API the page reads."""
    return templates.TemplateResponse(request, "pipeline_trust/index.html", {"request": request})


@app.get("/identity-center", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("identity_center_enabled")])
async def identity_center_page(request: Request):
    """AWS IAM Identity Center (preview): who can sign in to which account, read-only.
    Administrator-only, enforced by the API the page reads."""
    return templates.TemplateResponse(request, "identity_center/index.html", {"request": request})


@app.get("/privileged-access", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("privileged_access_enabled")])
async def privileged_access_page(request: Request):
    """Privileged access (preview): Entra ID roles and Conditional Access, AWS admin roles
    and users, GCP project admin and service accounts, and what can be requested through
    Entitle, read-only. Each section has its own flag; the page is served when any is on
    (the derived privileged_access_enabled). Administrator-only, enforced by the APIs the
    page reads."""
    return templates.TemplateResponse(request, "privileged_access/index.html", {"request": request})


# The Entra page became the Entra section of /privileged-access. Bookmarks and the docs of
# the release that shipped it still point here, so it redirects under its own gate.
@app.get("/entra-governance", include_in_schema=False,
         dependencies=[_feature_gate("entra_governance_enabled")])
async def entra_governance_page():
    return _Redirect("/privileged-access", status_code=301)


@app.get("/identities", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("cloud_identity_discovery_enabled")])
async def identities_page(request: Request):
    """Cloud credential discovery: long-lived keys per cloud, read-only. Administrator-only,
    enforced by the /api/{aws,azure,gcp}/identities routes the page reads, the same shape as
    /health and /insights. No action exists on the page or behind it."""
    return templates.TemplateResponse(request, "identities/index.html", {"request": request})


@app.get("/workload-lab", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("workload_lab_enabled")])
async def workload_lab_page(request: Request):
    """Workload Lab: the labs for identities that belong to machines, as one page.

    Five tabs. Four give a machine a credential:

      * **Certificates** -- a private CA for the Password Safe "Certificate" plugin;
      * **SPIRE** -- a trust domain for the "SPIFFE SVID" plugin, where the workload attests
        itself and nothing is held at rest;
      * **Kubernetes** -- a bound ServiceAccount token vaulted in Password Safe, which is the
        answer for the managed clusters SPIFFE cannot reach;
      * **Cloud** -- a short-lived AWS or Azure credential minted by Workload Credentials.

    And the fifth is the consumer that holds one:

      * **Agent** -- a worker attested by the SPIRE tab's trust domain and authorized by a
        token that expires, which can be made answerable for the Cloud tab's lease or
        request the Kubernetes tab's token. It is what turns the four above from
        demonstrations of a mechanism into a principal somebody can watch be stopped.

    Gated on the DERIVED workload_lab_enabled -- any LAB being on -- while each tab is
    gated inside the template on the flags its own mechanism needs. The routers stay separate
    and keep their own gates, so a tab can never render against a router that 404s. Note the
    asymmetry that follows: the page can be reachable with the Kubernetes or Cloud tab
    hidden, because neither has a preview flag of its own -- "do not change the settings
    menu" holds, so they ride the flags of the integrations they drive.
    """
    return templates.TemplateResponse(request, "workload_lab/index.html", {"request": request})


# The two labs had a nav section and a page each before they were consolidated. Bookmarks,
# Inventory rows written before the change and any link in a runbook still point here, so
# these redirect to the tab rather than 404. Each keeps its OWN gate: /spire-lab must not
# resolve on an instance that only enabled the Certificate Lab.
@app.get("/cert-lab", include_in_schema=False,
         dependencies=[_feature_gate("cert_lab_enabled")])
async def cert_lab_page():
    return _Redirect("/workload-lab#certificates", status_code=301)


@app.get("/spire-lab", include_in_schema=False,
         dependencies=[_feature_gate("spire_lab_enabled")])
async def spire_lab_page():
    return _Redirect("/workload-lab#spire", status_code=301)


@app.get("/settings", response_class=HTMLResponse, include_in_schema=False)
async def settings_page(request: Request):
    return templates.TemplateResponse(request, "settings.html", {"request": request})


@app.get("/secrets", response_class=HTMLResponse, include_in_schema=False)
async def secrets_page(request: Request):
    return templates.TemplateResponse(request, "secrets/index.html", {"request": request})


@app.get("/storage", response_class=HTMLResponse, include_in_schema=False)
async def storage_page(request: Request):
    return templates.TemplateResponse(request, "storage/index.html", {"request": request})


# DELIBERATELY UNGATED — no _feature_gate, no _profile_page_gate, and please do not "fix"
# that. This page is a catalog of guided demos, and a persona may only ever surface things;
# the moment it can 404 a page it has become a second install_profile. Every card on it
# carries its own state instead: `ready` links, `needs_flag` points at Settings, and
# `masked` renders with no href at all, resolved through services/feature_flags so a card
# can never link to a page this instance's profile refuses. tests/test_use_cases_page pins
# the absence of a gate here, because adding one would look like an improvement.
@app.get("/use-cases", response_class=HTMLResponse, include_in_schema=False)
async def use_cases_page(request: Request):
    return templates.TemplateResponse(request, "use_cases.html", {"request": request})


@app.get("/images", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("cloud_pages")])
async def images_page(request: Request):
    return templates.TemplateResponse(request, "images/index.html", {"request": request})


@app.get("/desktops", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("vdesktops_enabled")])
async def desktops_page(request: Request):
    """Virtual-desktop management page. Nav-, page- and router-gated on
    vdesktops_enabled."""
    return templates.TemplateResponse(request, "desktops/index.html", {"request": request})


@app.get("/directories", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("directories_enabled")])
async def directories_page(request: Request):
    """Managed Active Directory (AWS + GCP): build, discover, register, destroy."""
    return templates.TemplateResponse(request, "directories/index.html", {"request": request})


@app.get("/directories/health", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("directories_enabled")])
async def directory_health_page(request: Request):
    """Directory health: is each directory up and answering. Infrastructure only —
    identity posture is Identity Security Insights' (services/directory_health_service)."""
    return templates.TemplateResponse(request, "directories/health.html", {"request": request})


@app.get("/databases", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("cloud_database_enabled")])
async def databases_page(request: Request):
    """Cloud database infrastructure page. Nav- and page-gated on
    cloud_database_enabled; the /api/databases router self-gates per call.
    PostgreSQL/MySQL/SQL Server are live across AWS/Azure/GCP."""
    return templates.TemplateResponse(request, "databases/index.html", {
        "request": request,
        # Not in the shared feature map: this is a sub-setting of the Password Safe
        # panel, not an integration toggle. The provision form needs it as the INITIAL
        # state of its "Onboard into Password Safe" checkbox — the API treats an absent
        # choice as "the configured default", so a box that started unticked while the
        # setting was on would silently turn onboarding off for that database.
        "clouddb_ps_onboarding_enabled": config_service.get_bool(
            "clouddb_ps_onboarding_enabled", settings.clouddb_ps_onboarding_enabled)
    })


@app.get("/functions", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("cloud_functions_enabled")])
async def functions_page(request: Request):
    """Cloud Functions page (preview). Nav-, page- and router-gated on
    cloud_functions_enabled."""
    return templates.TemplateResponse(request, "functions/index.html", {"request": request})


@app.get("/credential-gateway", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("credential_gateway_enabled")])
async def credential_gateway_page(request: Request):
    """Credential Gateway page. Nav-, page- and router-gated on
    credential_gateway_enabled."""
    return templates.TemplateResponse(request, "credential_gateway/index.html",
                                      {"request": request})


@app.get("/k8s", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("k8s_management_enabled")])
async def k8s_page(request: Request):
    """Kubernetes management page — Phase 3a. Nav-, page- and router-gated on
    k8s_management_enabled."""
    return templates.TemplateResponse(request, "k8s/index.html", {"request": request})


@app.get("/agents", response_class=HTMLResponse, include_in_schema=False)
async def agents_page(request: Request):
    """Remote on-prem agents, and the hypervisor connections they reach, as one page.

    Two tabs, each gated inside the template on the flags its own half needs:

      * **Agents** -- the containers that poll out of a private network for work
        (remote_agents_enabled, /api/agents);
      * **Connections** -- where each hypervisor lives and how to authenticate to it
        (any of the six hypervisor flags, /api/connections).

    DELIBERATELY UNGATED, matching /k8s and the other feature pages: with remote agents off
    the Agents panel is the only thing that tells an operator where the switch lives, and a
    404 cannot say that. Nav-gated on remote_agents_enabled (+ admin) instead; the
    /api/agents router this page calls is feature-gated and every route on it needs the
    `agents` scope. (/api/agent, singular, is the agents' own signed protocol — a
    separate router on a separate prefix, because that prefix is what the remote-agent
    gateway publishes to the network the agents live on.)

    /connections renders this same template opened on the Connections tab, and keeps its
    own any-of-six gate — see that route for why it is still here.
    """
    return templates.TemplateResponse(
        request, "agents/index.html", {"request": request, "initial_tab": "agents"})


@app.get("/demo", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("demo_pages")])
async def demo_page(request: Request):
    """The Demo hub: every demo cell and every page a demo runs from, on one page.

    The estate instance's counterpart to /pov, and profile-gated the same way in the other
    direction -- a POV instance hosts its cells inside a POV, not here.

    It is NOT /use-cases, and must not grow into it. Use cases is the catalog of scripts,
    deliberately ungated and curated by persona; this is the operational view -- what is
    deployed, in what state, and where to manage it -- behind `demo:read` on its API. The
    page links there for the scripts.

    ``build_panels`` is which cell forms the Build tab offers: the cell's flag AND its
    cloud's credentials, the same two conditions the cloud page's tab renders on. Resolved
    here because cloud credentials are not in the shared template context.
    """
    pra = feature_flags.enabled("pra_enabled")
    ready = {c: feature_flags.cloud_configured(c) for c in ("gcp", "aws", "azure")}
    ot_clouds = [c for c in ("gcp", "aws", "azure") if pra and ready[c]]
    offered = {
        # One OT panel with a cloud toggle: offered when any cloud is ready.
        "ot": bool(ot_clouds),
        "net": feature_flags.enabled("netcell_enabled") and ready["gcp"],
        # The agent cell's own preview flag, as on the Workload Lab. Not tied to a cloud:
        # its host is any VM the dashboard deployed. The tab's /options call lists what
        # else is missing (the MCP server, a SPIRE trust domain).
        "agent": feature_flags.enabled("agentcell_enabled"),
        # Custom cells (api/custom_cell): offered once any cloud is configured. Each item
        # is built through its own cloud's path, which checks that cloud when it runs.
        "custom": any(ready.values()),
    }
    build_panels = [key for key, ok in offered.items() if ok]
    return templates.TemplateResponse(request, "demo/index.html", {
        "request": request, "build_panels": build_panels, "ot_clouds": ot_clouds})


@app.get("/workspace", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_profile_page_gate("workspace_pages")])
async def workspace_page(request: Request):
    """A persona's Workspace: where someone who DOES the role starts -- a getting-started
    checklist ticked by their own jobs, their resources, and the pages the role uses.

    The estate profile's page, like /demo, and gated by nothing else. NOT gated by persona:
    a persona may never hide a page (services/personas), so any signed-in user may open any
    role's workspace. Which one they land on is the persona's job; the API resolves it.

    Login still lands on the dashboard; its workspace band points here.
    """
    return templates.TemplateResponse(request, "workspace/index.html", {"request": request})


@app.get("/pov", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pov_environments_enabled")])
async def pov_page(request: Request):
    """POV environments. Nav-, page- and router-gated on pov_environments_enabled, which is
    available on a POV instance only — see docs/profiles/pov/README.md.

    The page gate goes through _feature_gate (and so through feature_flags.enabled) rather
    than config_service, because that is also what renders the nav link. Without it this
    route rendered the POV page on a DEMO instance to anyone who typed the URL — a page
    whose whole premise is a registry of customer tenants that a demo instance does not have.
    """
    return templates.TemplateResponse(request, "pov/index.html", {"request": request})


@app.get("/pov/templates", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pov_environments_enabled")])
async def pov_templates_page(request: Request):
    """The template builder and blueprint registry.

    Under /pov rather than at /skytap: authoring the templates a POV is built from is part
    of the POV feature, and services/lab_platforms opens by saying that naming the feature
    after its first platform is the mistake that module exists to prevent. The page carries
    the same platform selector the POV page does.

    Same gate as /pov, and for the same reason — this page writes to a customer's lab
    platform account, which a demo instance does not have.
    """
    return templates.TemplateResponse(request, "pov/templates.html", {"request": request})


# ALSO DECLARED BEFORE /pov/{env_id}, for the reason spelled out below it. "access" is a
# literal segment, and the parameterised route would otherwise capture it — an accessor's
# own page would 404 as "No such POV environment", which is both wrong and the most
# alarming possible message for the one audience outside the account.
@app.get("/pov/access", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pov_environments_enabled")])
async def pov_access_page(request: Request):
    """The POV accessor's page: a prospect's view of the one POV they were given.

    Standalone, not part of the dashboard shell — see the template. It carries no server
    -side auth for the same reason no HTML route here does: the token lives in the browser
    and every read on the page goes through /api/pov/accessor/self, which resolves the POV
    from the session's own binding and is the only route a POV accessor may reach.
    """
    return templates.TemplateResponse(request, "pov/access.html", {"request": request})


# A THIRD route declared before /pov/{env_id}, same reason as the two above: "cloud" is a
# literal segment and the parameterised route would capture it.
#
# Its own POV-owned page rather than re-opening /aws on a POV instance. The demo cloud
# consoles stay 404 here because their deploys resolve the GLOBAL BeyondTrust tenant
# singletons; this one shows and never creates.
@app.get("/pov/cloud", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pov_environments_enabled")])
async def pov_cloud_page(request: Request):
    """What this POV instance has running on its cloud provider, and what is orphaned.

    Read-only by construction: there is no deploy control here and no endpoint behind one.
    The reason to render it at all is the orphan sweep — `pov_reconcile` can tell you a
    POV's environment has gone, and cannot tell you the cloud is holding one no row
    remembers, which is the direction cost leaks in.
    """
    return templates.TemplateResponse(request, "pov/cloud.html", {"request": request})

# DECLARED AFTER /pov/templates, AND THAT IS LOAD-BEARING. Starlette matches routes in
# declaration order, so a `{env_id}` route declared above the literal one would capture
# "templates" as an environment id -- the builder page would 404 as "No such POV
# environment" and nothing else would look wrong. tests/test_pov_use_cases pins the order.
@app.get("/pov/{env_id}", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pov_environments_enabled")])
async def pov_detail_page(request: Request, env_id: str):
    """One POV, in depth: its VMs, what is wired into it, its share link and its use cases.

    The POV page is a table of rows and every slice so far has added a column to it. The
    use-case checklist does not fit that shape -- it is per-role, per-product and stateful
    -- so this is where a POV gets a page of its own instead of a wider row.

    The id is passed to the template and NOT resolved here: every read on this page goes
    through /api/pov/managed/{id}, which already 404s an unknown id behind the same gate.
    Looking the row up twice would put a database call on an HTML route that has no other
    reason to touch one.
    """
    return templates.TemplateResponse(request, "pov/detail.html",
                                      {"request": request, "env_id": env_id})


@app.get("/pov/{env_id}/report", response_class=HTMLResponse, include_in_schema=False,
         dependencies=[_feature_gate("pov_environments_enabled")])
async def pov_report_page(request: Request, env_id: str):
    """One POV's close-out report, laid out to print to PDF.

    Like /pov/{env_id}, the id is not resolved here: the page reads
    /api/pov/managed/{id}/summary with the browser's token, which carries the POV gates
    and serves a destroyed POV as readily as a live one.
    """
    return templates.TemplateResponse(request, "pov/report.html",
                                      {"request": request, "env_id": env_id})


def _rbac_context(request: Request, initial_tab: str) -> dict:
    """The shared context for the RBAC page, which THREE routes render.

    One copy of the permission catalog, not three. This block used to be duplicated verbatim
    between the /users and /groups routes, and its whole purpose is that the grid cannot
    drift from what `require_permission` enforces -- so keeping N copies of it was the one
    thing most likely to reintroduce the drift.

    **No key here may be named `persona`, `persona_label` or `persona_source`.** The
    `_profile_context` processor returns those, and a processor's return is applied AFTER a
    route's own context and overwrites it silently -- the value simply does not arrive, with
    nothing to debug. Same reason the persona picker's key is `persona_options`.

    **The role list is deliberately NOT injected here**, unlike the permission catalog. Every
    HTML route in this app is an unauthenticated shell -- the token lives in localStorage and
    is sent as a Bearer header on /api/* only -- so anything rendered into this template is
    readable by an anonymous GET. The catalog is a static property of the build and safe;
    the roles an operator has defined are their configuration. The pickers fetch /api/roles
    with the token, like every other list on this page, and that endpoint is require_admin.
    It also avoids putting a database call on an HTML route that has no other reason to
    touch one.

    **The workgroup list is not injected either, for exactly that reason.** It used to be,
    as ``list(settings.workgroups.keys())`` -- and was doubly wrong: that dict is a
    bootstrap seed read once by ``workgroup_service.seed_if_empty`` and is ``{}`` at
    runtime, so both pickers rendered EMPTY. An operator could create a workgroup on
    /workgroups and then had no way to put anybody in one. Reading the ``workgroups`` table
    here would have fixed the emptiness and kept the other half of the problem: a
    workgroup name is operator configuration, not a build constant, and this template is
    anonymously readable. Both tabs now fetch ``/api/groups/workgroups`` in ``init()``,
    like the role pickers beside them.
    """
    return {
        "request": request,
        # Which tab this route opens on. The container also honours a #fragment, which wins,
        # so a bookmarked /rbac#roles still lands where the reader left it.
        "initial_tab": initial_tab,
        # Injected from the backend catalog so the assignment grid can't drift from
        # api/auth.py (it was hard-coded in the template once, and had already drifted).
        "permission_scopes": auth.PERMISSION_SCOPES,
        # Same reasoning for the persona picker: injected from the registry so the
        # dropdown cannot name a focus the resolver does not know. NOT called
        # "persona"/"persona_label"/"persona_source" -- see the docstring above.
        "persona_options": [{"key": p.key, "label": p.label}
                            for p in personas.all_personas()],
        "permission_levels": auth.PERMISSION_LEVELS,
        # Which levels each scope actually offers, so the grid renders a checkbox only
        # where one means something. Same anti-drift reasoning: a hard-coded copy in the
        # template would keep offering "delete" on a read-only scope, and the server
        # would 422 the save.
        "permission_scope_levels": auth.PERMISSION_SCOPE_LEVELS,
        # How the grid groups those scopes into collapsible sections. Derived, and it
        # covers every scope: one absent from the group map falls into "Ungrouped"
        # rather than rendering nowhere, because a scope with no row is a permission
        # nobody can grant.
        "permission_scope_groups": auth.grouped_permission_scopes(),
    }


@app.get("/rbac", response_class=HTMLResponse, include_in_schema=False)
async def rbac_page(request: Request):
    """Role-based access control: users, identity-provider group mappings, and roles.

    DELIBERATELY UNGATED, like /agents and the other always-present pages. There is no
    feature flag to hide identity administration behind -- every install has users -- and no
    grantable permission scope either: every route this page calls is `require_admin`,
    because anyone who can edit a user, or a role a user holds, can make themselves an
    administrator. `tests/test_permission_catalog._NAV_EXEMPT` records that reasoning, and
    `docs/admin/permissions.md` states it in prose.
    """
    return templates.TemplateResponse(request, "rbac/index.html", _rbac_context(request, "users"))


@app.get("/users", response_class=HTMLResponse, include_in_schema=False)
async def users_page(request: Request):
    """The Users TAB of the RBAC page.

    It stopped being a page of its own: a user's effective access is the union of their own
    grid and whatever their identity-provider groups confer, so answering "what can this
    person do?" meant holding this page and /groups open together.

    This route stayed, rendering the same template opened on that tab, and it is NOT a
    leftover alias. `docs/runbooks/entitle-user-jit-phase-0-resolver.md` and
    `docs/design/entitle-user-jit.md` print `/users` as a thing to open, and a 301 cannot
    carry a query string. Unlike /connections -- the other route in this codebase that
    survives its page's consolidation -- there is no gate here for a test to parse out of the
    body, because identity administration is never feature-gated. Do not add a decorative one
    to make the two look alike.
    """
    return templates.TemplateResponse(request, "rbac/index.html", _rbac_context(request, "users"))


@app.get("/groups", response_class=HTMLResponse, include_in_schema=False)
async def groups_page(request: Request):
    """The Groups TAB of the RBAC page -- identity-provider group mappings.

    Kept as a real route for the same reasons as /users above, and rather more of them: the
    two Entitle runbooks and `docs/platform/oidc.md` walk an operator through opening
    `/groups`, and `templates/settings.html` links it from the single-sign-on panel.

    Not gated on an identity provider being configured, even though the tab is only useful
    with one. You add group mappings WHILE wiring single sign-on up -- before the first SSO
    login can succeed -- so a gate would 404 the page at precisely the moment it is needed.
    """
    return templates.TemplateResponse(request, "rbac/index.html", _rbac_context(request, "groups"))


@app.get("/workstreams", response_class=HTMLResponse, include_in_schema=False)
@app.get("/workgroups", response_class=HTMLResponse, include_in_schema=False)
async def workgroups_page(request: Request):
    """The Workstreams TAB of the RBAC page.

    Users read "Workstream"; the code, the API (/api/workgroups), the database and the cloud
    `Workgroup` tag keep "workgroup", because Password Safe has its own workgroups and the
    two sat side by side in the same forms. /workstreams is the page's name now. /workgroups
    keeps rendering it, not redirecting, for the bookmarks and runbooks that print it -- the
    same reason /users and /groups survive above.

    A workgroup is the object half of access control -- a permission scope says what a
    principal may DO, a workgroup says which VMs, databases and clusters they may do it TO --
    so it belongs beside the tabs that grant the scopes. `docs/admin/permissions.md` has always
    opened by calling those two questions the whole model.

    Kept as a real route for the same reasons as /users and /groups, plus one of its own:
    unlike them, this page is reachable by a NON-ADMIN. 7 of the 8 /api/workgroups routes
    are gated on the grantable `workgroups` scope rather than require_admin, and the page it
    replaced carried no admin redirect, so somebody holding `workgroups:read` has always been
    able to open it. The container gates per tab rather than per page to preserve exactly
    that -- see rbacPage() in rbac/index.html.
    """
    return templates.TemplateResponse(
        request, "rbac/index.html", _rbac_context(request, "workgroups"))


# ── Health / diagnostic ───────────────────────────────────────────────────────

@app.get("/api/health", tags=["health"])
async def health(deep: int = 0):
    """Quick health check.

    The default reply is the container/ACA probe and must not change. ``?deep=1`` is
    opt-in: it also does ``SELECT 1`` (off the event loop, short deadline) and adds
    ``"db": "ok" | "error"``; on ``error`` the status is 503.
    """
    body = {"status": "ok", "version": settings.api_version}
    if not deep:
        return body
    from .services import runtime_metrics
    body["db"] = await runtime_metrics.db_check()
    if body["db"] != "ok":
        body["status"] = "degraded"
        return JSONResponse(body, status_code=503)
    return body


@app.get("/api/metrics", tags=["health"])
async def metrics(format: str = "json", _admin=Depends(auth.require_admin)):
    """Event-loop lag, thread-pool and DB-pool saturation, and the job queue, as JSON
    (default) or, with ``?format=prometheus``, as Prometheus exposition text.

    Administrators only: queue depth and pool sizes describe the install. Per PROCESS for
    everything but the job counts (see services/runtime_metrics), so the reply carries its
    ``pid``. `async def` on purpose: a sync route would wait behind the very thread pool
    whose exhaustion this exists to show, and the one database read runs on its own thread
    under a deadline.
    """
    from .services import runtime_metrics
    if format not in ("json", "prometheus"):
        raise HTTPException(status_code=400, detail="format must be 'json' or 'prometheus'")
    snap = await runtime_metrics.snapshot()
    if format == "prometheus":
        from fastapi.responses import PlainTextResponse
        return PlainTextResponse(runtime_metrics.render_prometheus(snap),
                                 media_type=runtime_metrics.PROMETHEUS_CONTENT_TYPE)
    return snap


@app.get("/api/about", tags=["health"])
async def about(current_user=Depends(_docs_current_user)):
    """The running release (e.g. 26.10.42) and its build, for the About box.

    Authenticated, unlike /api/health: an exact version tells an anonymous scanner
    which advisories apply.
    """
    from .services import build_provenance
    return {**build_provenance.app_version(), "api_version": settings.api_version}


@app.get("/api/features", tags=["health"])
async def features():
    """Expose the enabled feature set to the frontend (reads from config_service
    so wizard changes are reflected immediately without a restart).

    A thin delegate: services/dashboard_collect reads the same map to decide which tiles
    to collect, and it must agree with what the page renders."""
    return feature_flags.feature_map()


# ── Personas ──────────────────────────────────────────────────────────────────
# Curation only, and these two endpoints are deliberately UNGATED. A persona reorders and
# surfaces; it never subtracts. Gating them would be the first step towards a persona that
# can hide something, which is the one thing services/personas.py exists to forbid.
#
# They sit beside /api/features rather than in their own router for the same reason that
# one does: a thin read-only delegate over a services/ module. Note both are also in
# _SETUP_BYPASS_PREFIXES — the wizard's Focus step reads the catalog BEFORE setup is
# complete, and without the bypass it would be handed a 302 to the wizard it is already in.

@app.get("/api/persona", tags=["health"])
async def persona(request: Request):
    """The active persona for THIS request: ordering hints plus its use-case cards.

    Resolved per request (query > cookie > instance default), so two SEs on one instance
    can hold different personas at the same time — which is the whole point, and why this
    is not an `install_profile`. Each card carries its own state, resolved through
    feature_flags, so a card can never be a link to a page this profile 404s.
    """
    key, source = personas.resolve(request)
    return personas.describe(key, source)


@app.get("/api/persona/catalog", tags=["health"])
async def persona_catalog():
    """Every persona and every card. Feeds the wizard picker and /use-cases.

    No Request: the catalog does not depend on who is asking. Card states still do — they
    resolve against this instance's profile and flags — but the persona LIST does not.
    """
    return {"personas": personas.catalog(),
            "default_persona": personas.default_persona()}


@app.get("/api/cache/status", tags=["health"])
async def cache_status(_admin=Depends(auth.require_admin)):
    """Return metadata for all cached keys (debug / admin). Administrators only: the key
    names alone map out which clouds, accounts and regions this install talks to.

    Three stores, deliberately: the in-memory one below is per-process and dies with the
    container, while `cost_cache` and `dashboard_stats` rows are shared across every worker
    and survive a rebuild. Comparing `fetched_at` across replicas is how you confirm those
    two are actually shared rather than silently per-worker.

    `dashboard_stats` is also the only place the tile collector is visible at all: it runs
    in dash-worker, writes no job rows, and logs only on failure. An empty list here on a
    running install means no collector is reaching the database."""
    entries = await cache_service.all_entries()
    from .services import cost_cache, dashboard_stat_cache
    db = SessionLocal()
    try:
        cost_rows = cost_cache.snapshot(db)
    except Exception as exc:  # noqa: BLE001 — a health endpoint must not 500 on a detail
        logger.warning("cache status: cost cache snapshot failed: %s", exc)
        cost_rows = []
    try:
        stat_rows = dashboard_stat_cache.snapshot(db)
    except Exception as exc:  # noqa: BLE001
        logger.warning("cache status: dashboard stats snapshot failed: %s", exc)
        stat_rows = []
    finally:
        db.close()
    return {
        "cache_type": "in-memory",
        "entry_count": len(entries),
        "entries": entries,
        "cost_cache": cost_rows,
        "dashboard_stats": stat_rows,
    }


