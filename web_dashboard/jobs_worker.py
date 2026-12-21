"""Dedicated background job runner.

A separate process (a second Compose service, or its own Container App, from the SAME
image — ``python -m web_dashboard.jobs_worker``) that executes the long-running Terraform
jobs the API used to run inline on a gunicorn request worker. Gunicorn recycles its
workers (``--timeout``), which killed those in-process jobs mid-apply and orphaned cloud
resources (an ACTIVE EKS control plane with no nodes + a zombie ``running`` job). Running
them here makes them survive worker recycling, crashes, and redeploys.

The ``jobs`` table is the queue: the API creates a ``pending`` job (payload in
``extra_data``); this runner claims it atomically, dispatches to the **same** service
functions the API used to call, and writes progress + Live Output to the DB — which the
WebSocket endpoint polls — so the UI is unchanged.

No AWS/ECS dependency: it runs anywhere Docker runs, sharing the DB + config + state
backend with the app via the same env/secrets.

**This runner executes several jobs at once, capped per tier.** It used to run exactly
one, and the answer to "run more" was more ``docker-compose`` replicas. That answer does
not survive contact with a PaaS host: on Azure Container Apps the worker is its own
Container App, so replicas exist — but each replica is another SQLAlchemy connection
pool, and on a small managed Postgres the connection budget, not CPU, is what caps total
concurrency. N slots inside one process share ONE pool; N replicas need N. So the
concurrency moved inside, and ``_run_loop`` became a supervisor that never awaits a job.

The caps are tiered because the jobs are not alike — a 40-minute Packer build and a
2-second expiry sweep were competing for the same single slot, in both directions. See
HEAVY/MEDIUM/LIGHT_TYPES below, and ``services/worker_policy.py`` for the numbers (which
are editable in Settings and re-read on every pass, so tuning needs no restart).
"""
import asyncio
import contextlib
import logging
import os
import signal
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Optional

from sqlalchemy import func
from sqlalchemy.orm import Session

from . import worker_health
from .database import SessionLocal, Job, init_db, pool_capacity
from .logging_context import LOG_FORMAT, correlation, install_log_correlation
from .services import job_service, worker_policy
from .utils.clock import utcnow

logger = logging.getLogger(__name__)

# Job types this runner owns. Beyond the Terraform provisions, the long image
# build / export / promote jobs now run here too — they used to be in-app FastAPI
# BackgroundTasks and got killed by gunicorn worker recycling (~5-min --timeout),
# leaving zombie 'running' jobs (the cloud op finished but nothing finalised it).
HANDLED_TYPES = (
    "k8s_provision", "k8s_decommission",
    "k8s_management", "k8s_secret_delivery", "k8s_entitle_agent", "k8s_entitle_register",
    "k8s_tunnel", "k8s_api_tunnel", "k8s_group_binding", "k8s_impersonator_binding",
    "k8s_entra_federation", "k8s_ps_token", "k8s_power",
    "rancher_node_deploy", "rancher_node_teardown", "rancher_entitle_register",
    "portainer_node_deploy", "portainer_node_teardown", "portainer_import",
    "portainer_adapter_pair",
    "clouddb_provision", "clouddb_decommission", "clouddb_entitle_register",
    "clouddb_power",
    "pov_env_provision", "pov_env_destroy", "pov_env_power", "pov_env_broker",
    "pov_env_wireup", "pov_env_ad_accounts", "pov_env_domain", "pov_env_jump_group_move",
    "pov_template_build", "pov_env_reconcile", "pov_env_add_vms", "pov_env_ready_check", "pov_env_seed",
    "clouddb_ps_register",
    "cloudfn_deploy", "cloudfn_update", "cloudfn_decommission",
    "cloudfn_entitle_register",
    "credential_gateway_deploy", "credential_gateway_teardown",
    "entitle_virtual_app", "entitle_persona_bundles",
    "clouddb_adapter_pair", "clouddb_dbops_deploy",
    "certca_provision", "certca_decommission", "cert_ps_register",
    "directory_provision", "directory_decommission",
    "spirelab_provision", "spirelab_decommission", "spirelab_k8s_link",
    "spirelab_ps_register", "spirelab_jwt_bundle", "spirelab_upgrade", "spirelab_federate",
    "spirelab_attr_probe",
    "workload_k8s_token", "workload_cloud_credential", "pipeline_role",
    "ansible_cloud_run", "ansible_local", "epml_sync",
    "windows_arc_join", "windows_hybrid_check",
    "vdesktop_pool_provision", "vdesktop_pool_teardown",
    "packer_aws_build", "packer_azure_build", "packer_gcp_build", "packer_oci_build",
    "aws_export_image", "gcp_export_image", "azure_export_image", "oci_export_image",
    "image_promote_aws", "image_promote_azure", "image_promote_gcp", "image_promote_oci",
    "ec2_deploy", "ec2_bulk_deploy", "ec2_destroy", "ec2_create_image", "ami_copy",
    "vm_pra",
    "ec2_power", "azure_power", "gce_power", "oci_power", "suspend_sweep",
    "spend_sweep",
    "oci_deploy", "oci_bulk_deploy", "oci_destroy",
    "azure_deploy", "azure_bulk_deploy", "azure_destroy", "azure_create_image",
    "gce_deploy", "gce_bulk_deploy", "gce_capture_image", "gce_destroy",
    "ot_cell_deploy",
    "gateway_deploy", "gateway_teardown",
    # A remote agent's host the dashboard deployed (services/agent_host_service): started,
    # stopped and deleted by hand or by the schedule sweep's agent-host pass.
    "agent_host_start", "agent_host_stop", "agent_host_delete",
    # Looks up the network of cloud VMs deployed before their launcher recorded it, so they
    # can match a network-narrowed Config-Management route (services/route_network_backfill).
    "route_network_backfill",
    # Auto-delete timer sweep. The app's loop only ENQUEUES one of these; _claim_one's
    # rowcount lock below is what makes a pass single-flight across two gunicorn workers
    # and three worker replicas. Running it here also gives each pass a job row, Live
    # Output and cancel — see services/expiry_reaper.
    "expiry_sweep",
    # Change-window backstop. Marks a scheduled job missed when its window closed before
    # anything could claim it, and materialises recurring schedules. The app's loop only
    # ENQUEUES one — see services/schedule_sweeper.
    "schedule_sweep",
    # Onboards one customer tenant by launching a one-shot browser container in ACI and
    # deleting it when it exits (services/tenant_robot_service).
    "tenant_robot",
)

# ── Concurrency tiers ─────────────────────────────────────────────────────────
#
# Every HANDLED_TYPES entry is in exactly ONE tuple below; tests/test_worker_tiers.py
# pins that statically, both directions, the same way test_worker_dispatch pins the
# dispatch table. An untiered type raises KeyError in the supervisor, which would take
# the loop down for EVERY job — hence a static test rather than a runtime default.
#
# The tiers are about which shared resource a job consumes, not how long it takes.

# HEAVY — a long LOCAL subprocess whose output is streamed line by line. Each holds a
# terraform/packer/docker process, at least one executor thread, and writes a JobLog row
# PER OUTPUT LINE through api.websocket.broadcast_progress. That per-line write is the
# real constraint: it is an INSERT plus a commit, so two concurrent streams are enough to
# saturate a small managed Postgres's IOPS. This tier is the reason the worker was serial.
HEAVY_TYPES = (
    "k8s_provision", "k8s_decommission",              # k8s_service, terraform apply/destroy
    "clouddb_provision", "clouddb_decommission",      # cloud_database_service, same
    "cloudfn_deploy", "cloudfn_update",               # cloud_function_service, same
    "cloudfn_decommission",
    "certca_provision", "certca_decommission",        # cert_lab_service, terraform apply/destroy
    "directory_provision", "directory_decommission",  # directory_service, terraform apply/destroy
    "clouddb_adapter_pair",                           # drives cloudfn_deploy's apply inline
    "portainer_adapter_pair",                         # same, for the portainer_access adapter
    "clouddb_dbops_deploy",                           # same, twice (deploy then audience)
    "credential_gateway_deploy", "credential_gateway_teardown",  # terraform apply/destroy
    "packer_aws_build", "packer_azure_build",         # packer_service._stream_command
    "packer_gcp_build", "packer_oci_build",
    "ansible_local",                                  # ansible_local_service, `docker run`
)

# MEDIUM — cloud-SDK orchestration that ALSO shells out BRIEFLY: a terraform init+apply in
# a TemporaryDirectory for a PRA jump / Entitle integration / Password Safe resource, or
# kubectl+helm when k8s_runner is "local" — which is the DEFAULT (k8s_runner_service.mode).
# Short, but they are real processes sharing one plugin cache (they serialize on
# terraform.plugin_cache_lock), and `helm upgrade --wait` holds a thread for minutes.
MEDIUM_TYPES = (
    # kubectl / helm in-process
    "k8s_management", "k8s_secret_delivery", "k8s_entitle_agent",
    "k8s_group_binding", "k8s_impersonator_binding", "k8s_entra_federation",
    # the above plus a short terraform (terraform_pra_service / entitle_registration_service
    # / ps_resource_service — k8s_ps_token applies RBAC with kubectl AND creates up to two
    # Password Safe managed systems, each a terraform apply in a tempdir)
    "k8s_tunnel", "k8s_api_tunnel", "k8s_entitle_register", "k8s_ps_token",
    "rancher_entitle_register", "clouddb_entitle_register", "cloudfn_entitle_register",
    # One terraform apply/destroy each, against Entitle only: a virtual application over
    # a directory's groups, and a set of persona bundles.
    "entitle_virtual_app", "entitle_persona_bundles",
    # SSM SendCommand / Azure Run Command against the shared jump host, then one short
    # terraform per Password Safe managed system (ps_resource_service) and — on the
    # register path — a re-broker of the DB's PRA tunnel. No streaming, no long process.
    "clouddb_ps_register",
    # Stop/start of a cloud database or a cluster's nodes, by the cloud SDK directly
    # (services/clouddb_power, services/k8s_power). No local process and no terraform,
    # but each holds a k8s/clouddb pool thread for a GKE/EKS node-pool walk that waits
    # out every operation in turn, and an AKS stop runs ten minutes or more. MEDIUM
    # rather than LIGHT so a demo-cell suspend that fans out across a dozen cells does
    # not take every light slot the image polls and sweeps rely on.
    "clouddb_power", "k8s_power",
    # One short terraform for the Password Safe managed system (ps_resource_service),
    # plus a ps-cli round trip to create the Secrets Safe folder the plugin writes into.
    "cert_ps_register",
    # The same shape as `k8s_ps_token` above and MEDIUM for the same two reasons: it
    # applies RBAC with kubectl (in-process by default — k8s_runner_service.mode) and
    # creates a Password Safe managed system, which is a terraform apply in a tempdir.
    # NOT light: light is for a parent awaiting HEAVY children, or a job with no local
    # process at all, and this one runs two.
    "workload_k8s_token",
    # One short terraform for the SPIFFE SVID managed system (ps_resource_service) plus a
    # few Password Safe REST lookups. No kubectl and no children — but a terraform apply in
    # a tempdir is what MEDIUM exists for, and it shares the plugin cache with every other
    # one, so it is not LIGHT either.
    "spirelab_ps_register",
    # cloud SDK + HTTP readiness poll + an OPT-IN short terraform for the PRA Web Jump
    "rancher_node_deploy", "rancher_node_teardown",
    "portainer_node_deploy", "portainer_node_teardown",
    # A serial run of small Portainer API writes — no local process, but it holds the
    # decoded bundle in memory and must not be starved behind a build.
    "portainer_import",
    # cloud SDK + a short terraform for the per-VM PRA Shell Jump. These do NOT stream and
    # run no long subprocess — worth stating because their names suggest otherwise.
    "ec2_deploy", "ec2_bulk_deploy", "ec2_destroy",
    "azure_deploy", "azure_bulk_deploy", "azure_destroy",
    "gce_deploy", "gce_bulk_deploy", "gce_destroy",
    "oci_deploy", "oci_bulk_deploy", "oci_destroy",
    # The same short PRA Shell Jump terraform, on its own, against a VM that exists.
    "vm_pra",
    # Drives one queued gce_deploy child (cloud SDK + the same short PRA terraforms
    # a gce_deploy runs), then two more short terraforms for the Web Jump + tunnel.
    "ot_cell_deploy",
    # Lab-platform API + a long poll today; from the wire-up slice these also run one
    # short terraform per VM for the PRA jump and the Password Safe managed system --
    # exactly ot_cell_deploy's shape. Tiered as MEDIUM now so the move does not need a
    # tier change on a live deployment.
    "pov_env_provision", "pov_env_destroy",
    # A template merge plus a long poll plus a VM re-read, and optionally a power-on --
    # the provision's shape with one fewer step, so the provision's tier.
    "pov_env_add_vms",
    # A template build is a provision plus a bake: the same lab-platform API and long poll,
    # plus one outbound SSH session to install the metadata runner. Same tier as the
    # provision it is shaped like — a local process (asyncssh) with no streamed output.
    "pov_template_build",
    # One short terraform per VM against the customer's PRA appliance — exactly
    # ot_cell_deploy's shape, and the tier that admits a local terraform process without
    # granting it light-tier concurrency.
    "pov_env_wireup",
    # Queues Ansible runs on the control node and calls Password Safe's REST API; no local
    # process, same tier as the wire-up it follows.
    "pov_env_ad_accounts",
    # Queues the promote and join plays and calls Password Safe's REST API: the same shape
    # as the accounts run it ends by handing to, only longer (a promotion reboots a guest).
    "pov_env_domain",
    # Same shape, one step longer: a destroy and a create per VM against the same
    # appliance, for a POV moving its jump items into an Asset Group of its own.
    "pov_env_jump_group_move",
    "vdesktop_pool_provision", "vdesktop_pool_teardown",
    # Polls a CLOUD runner, but its cloud="local" branch shells out to `docker run` and
    # reads the container's output line by line. MEDIUM is the tier that admits a local
    # process without granting it light-tier concurrency.
    "ansible_cloud_run",
    # The same runner shape (one play over OpenSSH), then ARM calls and a poll for the
    # AADLoginForWindows extension (windows_arc_service).
    "windows_arc_join",
)

# LIGHT — start a cloud operation, then sleep and check its API. No local process, no
# shared filesystem, no streamed output. Minutes to two hours of almost pure waiting —
# these are the jobs that must never queue behind a Packer build, and the whole reason
# this tiering exists.
LIGHT_TYPES = (
    "ec2_create_image", "ami_copy",                    # boto3 poll loops, no terraform
    "azure_create_image", "gce_capture_image",
    "aws_export_image", "azure_export_image",          # up to a 7200s timeout apiece
    "gcp_export_image", "oci_export_image",
    "image_promote_aws", "image_promote_azure",
    "image_promote_gcp", "image_promote_oci",
    "gateway_deploy", "gateway_teardown",              # pure cloud SDK (jumpoint_host_service)
    # Pure cloud SDK too, then a sleep-and-check wait for the agent to come online (start)
    # or for its running jobs to finish (stop). Mostly asleep, so LIGHT.
    "agent_host_start", "agent_host_stop", "agent_host_delete",
    "route_network_backfill",                          # one SDK read per VM, no local process
    "epml_sync",                                       # HTTP download + storage upload
    "windows_hybrid_check",                            # Graph polls, up to 90 minutes asleep
    "expiry_sweep",                                    # pure DB, sub-second
    # Pure DB as well, and sub-second: two indexed queries and a bounded UPDATE. It also
    # must not queue behind anything — it is the guard that stops a job running OUTSIDE
    # its change window, so a late pass is the one failure this feature cannot have.
    "schedule_sweep",
    # Pure DB as well: it evaluates schedules and enqueues *_power rows,
    # and powers nothing itself.
    "suspend_sweep",
    # Accrues against spend caps and enqueues *_power rows the same way. The price
    # lookups it makes are memoised reference data, not per-VM calls.
    "spend_sweep",
    # One start/stop call per instance and nothing else. Lighter than the
    # destroys (MEDIUM), which unpick PRA, Password Safe and Entitle on the way
    # out — and a suspend schedule can fan out a few of these at once, which is
    # exactly what this tier's higher cap is for.
    "ec2_power", "azure_power", "gce_power", "oci_power",
    # A runstate PUT and a poll loop. No local process, no streamed output, and the
    # waiting is almost all of it -- the definition of this tier.
    "pov_env_power",
    # One cloud-SDK ingress write, then four `ansible_local` CHILD jobs it drives and
    # awaits (spire_lab_service._run_stage). LIGHT is not a claim about duration — it is
    # a DEADLOCK constraint. Each child is HEAVY, and the HEAVY cap can be 1, so a
    # parent that held a HEAVY slot while waiting on a HEAVY child would wait forever.
    # The parent itself runs no local process and streams no output; the children do.
    "spirelab_provision", "spirelab_decommission", "spirelab_k8s_link",
    # Same shape as the three above: one `ansible_local` child it awaits (the bundle read),
    # then a Secrets Safe read-back. A parent waiting on a HEAVY child, so LIGHT.
    "spirelab_jwt_bundle",
    # Re-runs the install stages as awaited `ansible_local` children, so LIGHT for the
    # same deadlock reason.
    "spirelab_upgrade",
    # Re-applies the install, ports and federation stages as awaited `ansible_local`
    # children, then a `docker exec`. LIGHT for the same deadlock reason.
    "spirelab_federate",
    # A handful of Password Safe REST calls (find or create one attribute, assign it, read
    # it back) and a row update. No local process, no terraform, no children.
    "spirelab_attr_probe",
    # One or two HTTPS calls to Workload Credentials and a row update. No local process, no
    # terraform, no children. The one tier note here that is about COST rather than
    # concurrency: `generate` is BILLED PER ISSUANCE, so this job must never be retried
    # speculatively — if the issuance count ever climbs faster than the button is pressed,
    # job_service's retry path is the first place to look.
    "workload_cloud_credential",
    # A handful of IAM calls (create or tag-check, attach or detach, delete) and a row
    # update. No local process, no terraform, no children.
    "pipeline_role",
    # One metadata write, then up to fourteen minutes of polling our own agent row for an
    # enrolment that happens in the APP process. Nothing local, nothing streamed -- and
    # tiering it heavier would let one POV's enrolment wait block another POV's provision.
    "pov_env_broker",
    # One paginated collection read per configured lab platform, then a handful of row
    # updates. No local process, no streamed output — and it must never queue behind a
    # provision, because a stale runstate is what it exists to fix.
    "pov_env_reconcile",
    # Reads only: one platform reconcile, the health areas a demo leans on, the PRA->PS
    # link count, the Gateway's status and the preflight. Pressed minutes before a
    # customer call, so it must not queue behind somebody else's provision.
    "pov_env_ready_check",
    # A handful of Password Safe request/check-in round trips in one session. No local
    # process, no streamed output, and pressed minutes before a call.
    "pov_env_seed",
    # Creates an ACI group, then sleeps and polls it until the container exits (a few
    # minutes, 15 at most). No local process and nothing streamed: the waiting is all of it.
    "tenant_robot",
)

# At most ONE in flight per type, whatever the tier allows. These write DEPLOYMENT-global
# state, not just per-job state: the rancher/portainer node jobs rewrite global
# config_service keys (rancher_node_service), and config_service is process-wide.
# api/expiry.py's force_sweep also deliberately allows a second expiry_sweep row to be
# queued. A tier cap does not make any of that safe — this does.
#
# epml_sync is here for a different reason: MEMORY. It is the one light-tier job that holds
# a large payload in RAM — epml_service.download_package returns the whole agent package as
# bytes, and every asset-storage backend's upload takes bytes, so there is nowhere to
# stream it to without reworking a shared upload path that playbooks and scripts also use.
# One at a time bounds the worker's peak at a single package instead of multiplying it by
# the light cap, which matters on a container with a hard memory limit: an OOM there kills
# the container, and with it every OTHER job in flight.
#
# portainer_import is here for a third reason: IDEMPOTENCE. Two concurrent imports
# would each look up "does this user/team exist yet" against the same Portainer and
# both decide no, so a name that should have been matched gets created twice — and a
# duplicate team membership makes the FIRST revoke look successful while access
# remains (see portainer_service.add_team_member). One at a time is what makes the
# match-then-create pattern in run_import safe.
SINGLETON_TYPES = frozenset((
    "rancher_node_deploy", "rancher_node_teardown",
    "portainer_node_deploy", "portainer_node_teardown", "portainer_import",
    # Singleton for the same match-then-create reason as portainer_import: the pairing
    # refuses to redeploy an adapter that already exists, and two concurrent pairings
    # would both look, both find nothing, and both deploy — leaving a duplicate row
    # wedged in 'deploying' behind an "already exists" apply failure.
    "portainer_adapter_pair",
    "expiry_sweep",
    "suspend_sweep",
    # Singleton for the same reason the other sweeps are: two concurrent passes would
    # both accrue the same interval onto the same rows, double-billing every capped VM.
    "spend_sweep",
    # Singleton because two passes would both select the same overdue rows and both try
    # to reap them. `set_missed_window` is idempotent — it refuses a row that has already
    # left `pending` — so the DAMAGE is bounded, but each pass would still emit its own
    # `job.window_missed`, and telling an operator twice that one change was missed is
    # how a real alert starts getting ignored.
    "schedule_sweep",
    "epml_sync",
    # Every run signs in as the ONE shared Pathfinder account, and two sessions of one account
    # race each other (the tenant robot's queue claim says the same at the API).
    "tenant_robot",
))

_TIER_TYPES = (("heavy", HEAVY_TYPES), ("medium", MEDIUM_TYPES), ("light", LIGHT_TYPES))
_TIER_OF = {t: tier for tier, types in _TIER_TYPES for t in types}

POLL_INTERVAL = 2.0  # seconds between queue polls when idle

# While a worker owns a job it actively bumps the job's `updated_at` every
# HEARTBEAT_INTERVAL seconds. This is the liveness signal `reconcile_stale_jobs`
# keys off (its 10-min cutoff = ~10 missed beats): a job whose owner is alive
# keeps a fresh heartbeat even during quiet phases that don't stream output, so a
# starting/restarting SIBLING worker (or the app) can never reconcile-fail it.
# Must stay well under STALE_AFTER_MINUTES * 60.
HEARTBEAT_INTERVAL = 60.0

# The staleness cutoff, in ONE place. Passed to reconcile_stale_jobs and used by the
# shutdown drain to backdate abandoned heartbeats past it. Two different numbers would
# mean either a zombie that still looks alive, or a row failed out from under a live
# sibling worker.
STALE_AFTER_MINUTES = 10

# How often the sweep re-runs. Startup alone cannot reap a job orphaned by a ROLLING
# restart, which is how every PaaS host replaces a revision: Azure Container Apps (and a
# k8s rollout) starts the replacement and lets it become healthy BEFORE it SIGTERMs the
# old process, so the new worker's startup pass runs while the abandoned job's heartbeat
# is still fresh, skips it — correctly, it cannot tell a live sibling's job from a dying
# one — and then never looks again. The drain backdates on the way out precisely so the
# "next startup" catches it, but on a rolling swap that startup already happened, and the
# next one is whenever a human next deploys. Observed live: a k8s_ps_token job left
# `running` at 15% with no worker behind it, duration climbing, indistinguishable in the
# UI from work in progress. An interval makes the reap eventual rather than dependent on
# an unrelated future restart. Well under STALE_AFTER_MINUTES * 60 so the reap is prompt
# once the cutoff passes.
RECONCILE_INTERVAL = 60.0

# What one in-flight job costs the connection pool, and what the process needs on top.
# A job is not one connection: _dispatch holds a session for the whole job and several
# services open their own. The reserve covers the claim query, a heartbeat beat, the
# notification drain and the reconcile sweep.
_SESSIONS_PER_JOB = 2
_POOL_RESERVED = 4

# Last limits we logged/published, so a re-read every 2s doesn't mean a log line every 2s.
_last_published: Optional[tuple] = None


def _claim_one(db: Session, allowed: tuple = HANDLED_TYPES,
               max_attempts: int = 10) -> Optional[tuple]:
    """Atomically claim the oldest pending handled job and return ``(job_id,
    job_type, meta)`` — or ``None`` if nothing claimable is queued.

    The ``UPDATE ... WHERE status='pending'`` rowcount is the lock: only the caller
    whose UPDATE matched the row owns it, so two runners — or two TASKS inside one
    runner — never double-execute. Portable across SQLite (dev) + Postgres (prod) — no
    Postgres-only ``SKIP LOCKED``. Primitives (not the ORM row) are returned so the
    dispatcher can use a fresh session without detached-instance surprises.

    ``allowed`` is the set of job types the caller has capacity for right now; the
    tiered supervisor passes a subset. It goes INTO THE QUERY and must stay there:
    fetching the oldest pending row of any type and rejecting it in Python would
    re-SELECT that same unclaimable row on every attempt, forever. An empty ``allowed``
    means "no room anywhere", which is a fast return rather than a query.

    ``max_attempts`` bounds the lost-race retry. Losing the race cannot normally repeat
    (a row we lost is no longer ``pending``, so the next SELECT skips it), but that
    argument rests on nothing ever writing ``pending`` back onto a running row — an
    invariant this function cannot enforce. A bound turns a hypothetical hot loop into a
    logged giveup that the next poll tick retries.

    **``job_service.set_failed`` DOES write ``pending`` back onto a row** when
    ``retry_policy`` says a failure was transient — and it is worth being explicit that
    this does not touch the invariant above. It writes onto a **failed** row, never a
    running one, inside its own commit: by the time it runs, this function's UPDATE has
    long since moved the row through ``running``, so no claim is in flight to lose a race
    with. The requeued row is also not immediately claimable — ``retry_after`` holds it
    out of the filter above until its backoff has passed.

    NOTE the ordering change a narrowed ``allowed`` introduces: a NEWER light job
    overtakes an OLDER pending heavy one whose tier is full. That is the point — an
    image-export poll must not wait 40 minutes behind a Packer build — so the order below
    is only guaranteed WITHIN a tier. A heavy job cannot be starved by it: heavy capacity
    is only ever consumed by heavy jobs.

    **Scheduling lives in ``job_service.claimable_now``, not here.** A job booked for a
    change window is an ordinary ``pending`` row with a future ``scheduled_for``, so it
    is simply not selected until its window opens — no new status, no separate queue, and
    every job type in HANDLED_TYPES gets it at once. The same predicate is applied by
    ``agent_service.lease_one``; keeping it in one function is what stops the two from
    drifting, as they already did over ``retry_after``.

    A window that closes while a job is still waiting does NOT fall to this function:
    ``schedule_sweeper`` marks such a row missed, so it disappears from the filter above
    by becoming ``cancelled`` rather than by being skipped forever.
    """
    if not allowed:
        return None
    for _ in range(max_attempts):
        job = (
            db.query(Job)
            .filter(Job.status == "pending", Job.job_type.in_(allowed),
                    # A requeued job waits out its backoff; a SCHEDULED job waits for its
                    # change window to open; an unapproved one waits for a human. All
                    # three are NULL on almost every row, and NULL passes. Shared with
                    # agent_service.lease_one — see job_service.claimable_now for why
                    # these clauses may not be written out twice.
                    *job_service.claimable_now())
            # COALESCE, not created_at: within one window, the order that matters is when
            # each job was booked to run, not when the form was submitted. A change booked
            # three weeks ago must not jump ahead of one booked yesterday for an earlier
            # slot in the same window.
            .order_by(func.coalesce(Job.scheduled_for, Job.created_at).asc())
            .first()
        )
        if job is None:
            return None
        now = utcnow()
        claimed = (
            db.query(Job)
            .filter(Job.id == job.id, Job.status == "pending")
            .update(
                {Job.status: "running", Job.started_at: now, Job.updated_at: now},
                synchronize_session=False,
            )
        )
        db.commit()
        if claimed == 1:
            fresh = db.query(Job).filter(Job.id == job.id).first()
            return (fresh.id, fresh.job_type, fresh.metadata_dict or {})
        # Lost the race to another claimant — try the next candidate.
    logger.warning("job runner: gave up claiming after %d lost races", max_attempts)
    return None


async def _dispatch(job_id: str, job_type: str, meta: dict) -> None:
    """Run one claimed job by calling the same service fn the API used to schedule.
    The service fns own their own ``set_completed``/``set_failed`` and don't raise;
    the caller still backstops a leaked error so a bad job can't wedge the loop."""
    from .services import k8s_service, cloud_database_service
    db = SessionLocal()
    try:
        if job_type == "k8s_provision":
            await k8s_service.run_provision_apply(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                cloud=meta["cloud"], tf_variables=meta["tf_variables"])
        elif job_type == "k8s_decommission":
            await k8s_service.run_decommission(
                db, cluster_id=meta["cluster_id"], job_id=job_id)
        elif job_type == "k8s_power":
            await k8s_service.run_power(
                db, cluster_id=meta["cluster_id"], job_id=job_id, action=meta["action"])
        elif job_type == "k8s_management":
            await k8s_service.run_management_plane(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                mgmt_kind=meta.get("mgmt_kind", "rancher"))
        elif job_type == "k8s_secret_delivery":
            await k8s_service.run_secret_delivery(
                db, cluster_id=meta["cluster_id"], job_id=job_id, kind=meta["kind"])
        elif job_type == "k8s_entitle_agent":
            await k8s_service.run_entitle_agent(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "install"))
        elif job_type == "k8s_entitle_register":
            await k8s_service.run_entitle_register(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "register"))
        elif job_type == "k8s_tunnel":
            await k8s_service.run_tunnel(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "register"),
                jump_group=meta.get("jump_group"), jumpoint_name=meta.get("jumpoint_name"),
                pra_credential_ref=meta.get("pra_credential_ref"),
                vault_inject=meta.get("vault_inject", False),
                vault_account_group_id=meta.get("vault_account_group_id"))
        elif job_type == "vm_pra":
            from .services import vm_pra_service
            await vm_pra_service.run(db, job_id, meta)
        elif job_type == "k8s_api_tunnel":
            await k8s_service.run_api_tunnel(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "register"),
                jump_group=meta.get("jump_group"), jumpoint_name=meta.get("jumpoint_name"),
                pra_credential_ref=meta.get("pra_credential_ref"))
        elif job_type == "k8s_group_binding":
            await k8s_service.run_group_binding(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "bind"),
                group_id=meta.get("group_id"), role=meta.get("role"))
        elif job_type == "k8s_impersonator_binding":
            await k8s_service.run_impersonator_binding(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "apply"),
                group_id=meta.get("group_id"))
        elif job_type == "k8s_entra_federation":
            await k8s_service.run_entra_federation(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "enable"))
        elif job_type == "k8s_ps_token":
            from .services import ps_k8s_token_service
            await ps_k8s_token_service.run(
                db, cluster_id=meta["cluster_id"], job_id=job_id,
                action=meta.get("action", "register"),
                **{k: v for k, v in meta.items()
                   if k in ("mode", "ttl_seconds", "namespace", "service_account",
                            "cluster_name", "resource_group", "location",
                            "functional_account", "change_on_register", "mirror_to_pra")
                   and v is not None})
        elif job_type == "rancher_node_deploy":
            from .services import rancher_node_service
            await rancher_node_service.run_deploy(db, job_id=job_id, meta=meta)
        elif job_type == "rancher_node_teardown":
            from .services import rancher_node_service
            await rancher_node_service.run_teardown(db, job_id=job_id, meta=meta)
        elif job_type == "rancher_entitle_register":
            await k8s_service.run_rancher_entitle_register(
                db, job_id=job_id, action=meta.get("action", "register"))
        elif job_type == "portainer_node_deploy":
            from .services import portainer_node_service
            await portainer_node_service.run_deploy(db, job_id=job_id, meta=meta)
        elif job_type == "portainer_node_teardown":
            from .services import portainer_node_service
            await portainer_node_service.run_teardown(db, job_id=job_id, meta=meta)
        elif job_type == "portainer_import":
            from .services import portainer_import_service
            await portainer_import_service.run_import(db, job_id=job_id, meta=meta)
        elif job_type == "portainer_adapter_pair":
            # Stages the API token, deploys the portainer_access adapter, opens the
            # node firewall to it and registers it in Entitle — one job because the
            # four stages are useless individually. Also serves the retire direction.
            from .services import portainer_adapter_service
            await portainer_adapter_service.run_job(db, job_id=job_id, meta=meta)
        elif job_type in ("pov_env_provision", "pov_env_destroy", "pov_env_power",
                          "pov_env_broker", "pov_env_wireup", "pov_env_ad_accounts",
                          "pov_env_domain", "pov_env_jump_group_move", "pov_template_build",
                          "pov_env_reconcile", "pov_env_add_vms",
                          "pov_env_ready_check", "pov_env_seed"):
            from .services import (pov_ad_accounts, pov_broker, pov_domain, pov_env_service,
                                   pov_ready, pov_reconcile, pov_seed, pov_template_builder,
                                   pov_wireup)
            handler = {
                "pov_env_provision": pov_env_service.run_env_provision,
                "pov_env_destroy": pov_env_service.run_env_destroy,
                "pov_env_power": pov_env_service.run_env_power,
                "pov_env_add_vms": pov_env_service.run_env_add_vms,
                "pov_env_broker": pov_broker.run_env_broker,
                "pov_env_wireup": pov_wireup.run_env_wireup,
                "pov_env_ad_accounts": pov_ad_accounts.run_job,
                "pov_env_domain": pov_domain.run_job,
                "pov_env_jump_group_move": pov_wireup.run_env_jump_group_move,
                "pov_template_build": pov_template_builder.run_template_build,
                "pov_env_reconcile": pov_reconcile.run_reconcile,
                "pov_env_ready_check": pov_ready.run_live,
                "pov_env_seed": pov_seed.run_seed,
            }[job_type]
            await handler(job_id, meta)
        elif job_type == "clouddb_provision":
            await cloud_database_service.run_provision_apply(
                db, db_id=meta["db_id"], job_id=job_id,
                engine=meta["engine"], tf_variables=meta["tf_variables"])
        elif job_type == "clouddb_decommission":
            await cloud_database_service.run_decommission(
                db, db_id=meta["db_id"], job_id=job_id)
        elif job_type == "clouddb_entitle_register":
            await cloud_database_service.run_entitle_register(
                db, db_id=meta["db_id"], job_id=job_id,
                action=meta.get("action", "register"))
        elif job_type == "clouddb_ps_register":
            await cloud_database_service.run_ps_register(
                db, db_id=meta["db_id"], job_id=job_id,
                action=meta.get("action", "register"))
        elif job_type == "clouddb_power":
            await cloud_database_service.run_power(
                db, db_id=meta["db_id"], job_id=job_id, action=meta["action"])
        elif job_type == "certca_provision":
            from .services import cert_lab_service
            await cert_lab_service.run_provision_apply(
                db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "certca_decommission":
            from .services import cert_lab_service
            await cert_lab_service.run_decommission(
                db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "directory_provision":
            from .services import directory_service
            await directory_service.run_provision_apply(
                db, directory_id=meta["directory_id"], job_id=job_id)
        elif job_type == "directory_decommission":
            from .services import directory_service
            await directory_service.run_decommission(
                db, directory_id=meta["directory_id"], job_id=job_id)
        elif job_type == "cert_ps_register":
            from .services import cert_lab_service
            await cert_lab_service.run_ps_register(
                db, lab_id=meta["lab_id"], job_id=job_id,
                account_name=meta["account_name"],
                action=meta.get("action", "register"),
                address=meta.get("address", ""),
                # Which of the plugin's two platforms — "certificate" or "subca". A job
                # queued before the split carries neither, and the default is the leaf
                # package, which is what every such job was.
                package=meta.get("package", "certificate"))
        elif job_type == "spirelab_provision":
            # Opens the cloud ACL on tcp/8081, then drives the four SPIRE playbooks in
            # order as child `ansible_local` rows. One job because the stages are useless
            # individually — every one after the first asserts the server is up.
            from .services import spire_lab_service
            await spire_lab_service.run_provision(
                db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "spirelab_decommission":
            from .services import spire_lab_service
            await spire_lab_service.run_decommission(
                db, lab_id=meta["lab_id"], job_id=job_id,
                remove_software=bool(meta.get("remove_software")))
        elif job_type == "spirelab_k8s_link":
            # Opens tcp/8081 and tcp/8443 on the SPIRE host to the k3s node, then drives
            # five playbooks ALTERNATING HOSTS: k3s install and the agent on the node, the
            # OIDC provider and the registration entry on the SPIRE server. LIGHT for the
            # same reason as its two siblings -- it is a parent waiting on HEAVY children.
            from .services import spire_lab_service
            await spire_lab_service.run_k8s_link(
                db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "spirelab_ps_register":
            # Onboards the trust domain as a "SPIFFE SVID" managed system, or removes it.
            # Creates NO managed account: the plugin discovers its accounts as registration
            # entries, and one made here would move the count the lab asserts on.
            from .services import spire_lab_service
            await spire_lab_service.run_ps_register(
                db, lab_id=meta["lab_id"], job_id=job_id,
                action=meta.get("action", "register"))
        elif job_type == "spirelab_jwt_bundle":
            # Captures the trust domain's JWT-SVID keys (`bundle show -format spiffe`) so
            # the token endpoint can verify SVID client assertions from this lab.
            from .services import spire_lab_service
            await spire_lab_service.run_jwt_bundle_capture(
                db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "spirelab_upgrade":
            # Re-runs the install stages (server, OIDC provider, linked agent) at the
            # configured, pinned release.
            from .services import spire_lab_service
            await spire_lab_service.run_upgrade(db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "spirelab_federate":
            # SPIFFE federation with the dashboard's own SPIRE server: the lab's half as
            # playbook stages, then the dashboard's half (docker exec), or both removed.
            from .services import spire_lab_service
            await spire_lab_service.run_federation(
                db, lab_id=meta["lab_id"], job_id=job_id,
                action=meta.get("action", "federate"))
        elif job_type == "spirelab_attr_probe":
            # The attribute probe's setup: SpiffeTrustDomain on the lab's managed system,
            # created if the tenant lacks it, assigned and read back. Verify Functional
            # Account, which reads the answer, has no API and stays with the operator.
            from .services import spire_lab_service
            await spire_lab_service.run_attr_probe(
                db, lab_id=meta["lab_id"], job_id=job_id)
        elif job_type == "workload_cloud_credential":
            # Mints, revokes or retires a dynamic AWS/Azure credential. `issue` is the
            # metered call; `revoke` is refused up front on AWS, where STS will not withdraw
            # a credential it has already signed.
            from .services import workload_cloud_service
            await workload_cloud_service.run(
                db, row_id=meta["row_id"], job_id=job_id,
                action=meta.get("action", "issue"))
        elif job_type == "pipeline_role":
            # Creates or deletes one narrow IAM role for a CI/CD pipeline. The reaper's
            # teardown arrives here too, as action=destroy.
            from .services import pipeline_role_service
            await pipeline_role_service.run(
                db, row_id=meta["row_id"], job_id=job_id, action=meta.get("action", "create"))
        elif job_type == "workload_k8s_token":
            # One job type with an action, as `k8s_ps_token` does: register applies the
            # workload RBAC and the rotator's, onboards the managed system and rotates
            # once; rotate and deregister act on what register left. A neutral name
            # because the job row is read by a human, and "…_register" carrying
            # action=deregister reads as a mistake.
            from .services import workload_k8s_service
            await workload_k8s_service.run(
                db, row_id=meta["row_id"], job_id=job_id,
                action=meta.get("action", "register"))
        elif job_type == "cloudfn_deploy":
            from .services import cloud_function_service
            await cloud_function_service.run_deploy_apply(
                db, fn_id=meta["fn_id"], job_id=job_id,
                tf_variables=meta["tf_variables"])
        elif job_type == "cloudfn_update":
            from .services import cloud_function_service
            await cloud_function_service.run_update_apply(
                db, fn_id=meta["fn_id"], job_id=job_id,
                tf_variables=meta["tf_variables"])
        elif job_type == "cloudfn_decommission":
            from .services import cloud_function_service
            await cloud_function_service.run_decommission(
                db, fn_id=meta["fn_id"], job_id=job_id)
        elif job_type == "entitle_virtual_app":
            from .services import entitle_virtual_app_service
            await entitle_virtual_app_service.run_job(db, job_id=job_id, meta=meta)
        elif job_type == "entitle_persona_bundles":
            from .services import entitle_persona_bundles
            await entitle_persona_bundles.run_job(db, job_id=job_id, meta=meta)
        elif job_type == "cloudfn_entitle_register":
            from .services import cloud_function_service
            await cloud_function_service.run_entitle_register(
                db, fn_id=meta["fn_id"], job_id=job_id,
                action=meta.get("action", "register"))
        elif job_type == "clouddb_adapter_pair":
            # Stages a credential, deploys the adapter function and registers it —
            # one job because the three stages are useless individually.
            from .services import cloud_db_adapter_service
            await cloud_db_adapter_service.run_pairing(
                db, db_id=meta["db_id"], job_id=job_id,
                dry_run=meta.get("dry_run", True))
        elif job_type == "clouddb_dbops_deploy":
            # Deploys the Password Safe cloud-run channel's DB-Ops service for one
            # region, then re-applies it with its own URL as the audience. One job
            # because the service refuses every request between the two.
            from .services import clouddb_dbops_service
            await clouddb_dbops_service.run_deploy(
                db, region=meta["region"], job_id=job_id)
        elif job_type == "credential_gateway_deploy":
            # Deploy OR re-apply the managed Credential Gateway. A caller or connector
            # change is a re-apply of freshly rendered config, never an in-place edit.
            from .services import credential_gateway_service
            await credential_gateway_service.run_deploy(
                db, gw_id=meta["gw_id"], job_id=job_id, mode=meta.get("mode", "deploy"))
        elif job_type == "credential_gateway_teardown":
            from .services import credential_gateway_service
            await credential_gateway_service.run_teardown(
                db, gw_id=meta["gw_id"], job_id=job_id)
        elif job_type == "windows_hybrid_check":
            from .services import hybrid_join_service
            await hybrid_join_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "windows_arc_join":
            from .services import windows_arc_service
            await windows_arc_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "ansible_cloud_run":
            # Config-Management localhost Ansible run against a Kubernetes cluster or
            # cloud database — always executes on a transient in-cloud runner.
            from .services import ansible_cloud_run_service
            await ansible_cloud_run_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "epml_sync":
            # EPM-L: download the agent packages from BeyondTrust and upload them to
            # asset storage. A job because the packages are large and BeyondTrust's
            # download links expire ~30 min after listing.
            from .services import epml_sync_service
            await epml_sync_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "ansible_local":
            # Config-Management SSH/WinRM run against a VM or hypervisor group — the
            # counterpart of ansible_cloud_run above. The service owns its own
            # SessionLocal and the job lifecycle, and reconstructs the run's arguments
            # from the metadata the endpoint persisted (services/ansible_run_meta).
            from .services import ansible_local_run_service
            await ansible_local_run_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "vdesktop_pool_provision":
            # provision_seats / teardown_seats own their own SessionLocal + the
            # job lifecycle (set_running/set_completed) when given a job_id, so they
            # don't take this dispatcher's `db`. Args come from the job metadata the
            # desktops API stored at enqueue time.
            from .services import vdesktop_service
            await vdesktop_service.provision_seats(
                pool_name=meta["pool_name"], job_id=job_id,
                seat_ids=meta["seat_ids"], spec=meta["spec"])
        elif job_type == "vdesktop_pool_teardown":
            from .services import vdesktop_service
            await vdesktop_service.teardown_seats(meta["seat_ids"], job_id=job_id)
        elif job_type in ("packer_aws_build", "packer_azure_build", "packer_gcp_build",
                          "packer_oci_build"):
            # Packer image build (+ the nested auto-export). The service rebuilds the
            # request from the metadata the endpoint stored — secret refs only,
            # resolved at build launch.
            from .services import packer_build_service
            await packer_build_service.run_build(job_id, job_type, meta)
        elif job_type in ("aws_export_image", "gcp_export_image", "azure_export_image",
                          "oci_export_image"):
            from .services import packer_build_service
            await packer_build_service.run_export(job_id, job_type, meta)
        elif job_type in ("image_promote_aws", "image_promote_azure",
                          "image_promote_gcp", "image_promote_oci"):
            # SDK-driven automated promote to a target cloud.
            from .services import image_promote_service
            await image_promote_service.run(job_id, job_type, meta)
        elif job_type in ("ec2_deploy", "ec2_bulk_deploy", "ec2_destroy",
                          "ec2_create_image", "ami_copy", "ec2_power"):
            # EC2 lifecycle. The bulk children are created `queued`, so the claim
            # query above cannot pick them up alongside their ec2_bulk_deploy parent.
            from .services import aws_vm_service
            await aws_vm_service.run(job_id, job_type, meta)
        elif job_type in ("oci_deploy", "oci_bulk_deploy", "oci_destroy",
                          "oci_power"):
            # OCI compute lifecycle. Same parent/child split as EC2: a count > 1 deploy
            # creates `queued` children driven by the oci_bulk_deploy parent.
            from .services import oci_vm_service
            await oci_vm_service.run(job_id, job_type, meta)
        elif job_type in ("azure_deploy", "azure_bulk_deploy", "azure_destroy",
                          "azure_create_image", "azure_power"):
            # Azure VM lifecycle. Same parent/child split as EC2: the bulk children are
            # created `queued` so only the azure_bulk_deploy parent is claimable.
            from .services import azure_vm_service
            await azure_vm_service.run(job_id, job_type, meta)
        elif job_type in ("gce_deploy", "gce_bulk_deploy", "gce_capture_image",
                          "gce_destroy", "gce_power"):
            # GCE lifecycle. Same parent/child split as EC2, and the gce_bulk_deploy
            # parent additionally acquires ONE shared Jumpoint for the whole batch
            # instead of a paired bt-jumpoint-<vm> per instance.
            from .services import gcp_vm_service
            await gcp_vm_service.run(job_id, job_type, meta)
        elif job_type == "ot_cell_deploy":
            # OT demo cell: drives its queued gce_deploy child through
            # gcp_vm_service.run, then wires the PRA Web Jump + protocol tunnel.
            # The service owns the parent's terminal status.
            from .services import ot_service
            await ot_service.run_cell_deploy(job_id, meta)
        elif job_type == "route_network_backfill":
            from .services import route_network_backfill
            await route_network_backfill.run(db, job_id=job_id, meta=meta)
        elif job_type in ("agent_host_start", "agent_host_stop", "agent_host_delete"):
            from .services import agent_host_service
            await agent_host_service.run(db, job_id=job_id, meta=meta)
        elif job_type in ("gateway_deploy", "gateway_teardown"):
            # An operator-requested BeyondTrust Gateway host. Unlike the auto-ensured
            # one, nothing reference-counts it — it lives until someone removes it.
            from .services import gateway_service
            await gateway_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "expiry_sweep":
            # One auto-delete pass. The app enqueues these on a timer; winning the claim
            # above is what guarantees exactly one runs, however many app workers or
            # worker replicas are up.
            from .services import expiry_reaper
            await expiry_reaper.run(db, job_id=job_id, meta=meta)
        elif job_type == "suspend_sweep":
            # One suspend-schedule pass. Its own type rather than folded into the
            # auto-delete sweep: that one is gated on resource_expiry_enabled, and a
            # power window must work for an operator who never turned the destructive
            # timer on.
            from .services import suspend_sweeper
            await suspend_sweeper.run(db, job_id=job_id, meta=meta)
        elif job_type == "spend_sweep":
            # One spend-cap pass: accrue every capped VM, act on any that newly reached a
            # threshold. Its own type rather than folded into suspend_sweep — different
            # flag, and a different set of rows.
            from .services import spend_sweeper
            await spend_sweeper.run(db, job_id=job_id, meta=meta)
        elif job_type == "tenant_robot":
            # A one-shot ACI browser container that onboards a customer tenant. The service
            # owns the job lifecycle and deletes the container in its own finally.
            from .services import tenant_robot_service
            await tenant_robot_service.run(db, job_id=job_id, meta=meta)
        elif job_type == "schedule_sweep":
            # One change-window pass: mark every scheduled job whose window closed
            # before anything claimed it, and materialise due recurring schedules.
            # Unlike the three sweeps above this one has NO master flag — the guard it
            # provides is what makes a change window mean anything, and a deployment
            # where it was switched off would run bookings hours late instead.
            from .services import schedule_sweeper
            await schedule_sweeper.run(db, job_id=job_id, meta=meta)
        else:  # pragma: no cover — HANDLED_TYPES guards the claim
            logger.warning("job runner: unhandled job_type %s (job %s)", job_type, job_id)
    finally:
        db.close()


def _beat_once(job_id: str) -> None:
    """One heartbeat write. Synchronous on purpose — the caller hands it to a thread."""
    db = SessionLocal()
    try:
        db.query(Job).filter(Job.id == job_id, Job.status == "running").update(
            {Job.updated_at: utcnow()}, synchronize_session=False
        )
        db.commit()
    finally:
        db.close()


async def _heartbeat(job_id: str, interval: float = HEARTBEAT_INTERVAL) -> None:
    """Bump the owned job's ``updated_at`` every ``interval`` seconds so the row's
    heartbeat stays fresh independent of whether the job is streaming output.
    Guarded by ``status='running'`` so it can't resurrect a job the dispatch just
    completed/failed/cancelled. Runs for the lifetime of one ``_run_job`` and is
    cancelled in its ``finally``. Best-effort — a DB hiccup must not kill the job.

    The write goes through ``to_thread`` because this loop shares its event loop with
    every other in-flight job: a slow round trip here would delay their progress writes
    and their ``asyncio.sleep`` timers, and a heartbeat is precisely the thing that must
    not be late (10 missed beats and a sibling's reconcile fails a live job)."""
    while True:
        await asyncio.sleep(interval)
        try:
            await asyncio.to_thread(_beat_once, job_id)
        except Exception:
            logger.exception("job runner: heartbeat failed for job %s", job_id)


def _fail_backstop(job_id: str, exc: BaseException) -> None:
    """The service fns mark themselves failed; this backstops an error raised AROUND
    them (a missing metadata key, an import error) so a bad job is never left `running`.
    Lives here rather than in the supervisor so the per-job task owns it — an exception
    escaping a Task surfaces only as an "exception was never retrieved" warning on GC,
    and the row would sit `running` until the reconciler failed it ten minutes later."""
    db = SessionLocal()
    try:
        cur = job_service.get_job(db, job_id)
        if cur and cur.status == "running":
            job_service.set_failed(db, job_id, f"job runner error: {exc}")
    except Exception:
        logger.exception("job runner: could not mark job %s failed", job_id)
    finally:
        db.close()


# Job types that run with the EVERYDAY credential rather than the provisioning one.
#
# Every other job takes write privilege for its dispatch (``_wlc_provisioning``). These
# are timer-driven and read-only, and on Workload Credentials the provisioning lease is a
# METERED issuance: ``pov_env_reconcile`` runs every ten minutes (``job_service.
# ROUTINE_JOB_TYPES``), so in the provision scope it would keep a privileged credential
# alive around the clock, re-minted each TTL — dozens of billed issuances a day with
# nobody building anything, and a write credential live between jobs, which is exactly
# what the everyday/provision split exists to stop.
#
# A type may join ONLY if nothing it can reach writes to a cloud. ``pov_env_reconcile``
# lists and reads environments (``pov_reconcile.reconcile``) and, for the suspend
# schedule, only ENQUEUES ``pov_env_power`` — which runs as its own job, in the provision
# scope. A write attempted from a type in this set fails on the everyday role's
# permissions rather than silently borrowing privilege; that is the intended failure.
EVERYDAY_JOB_TYPES = frozenset({"pov_env_reconcile"})


@contextlib.contextmanager
def _wlc_provisioning(job_type: str = ""):
    """``workload_credential_lease.provisioning``, resolved lazily and fail-open.

    Lazy because the runner must not import the credential feature at module scope, and
    fail-open because a job failing to *start* over a credential feature that may not
    even be configured would be a far worse bug than the one the split prevents. When
    the lease module is unavailable this is a plain no-op and the job runs exactly as it
    did before. A no-op too for :data:`EVERYDAY_JOB_TYPES`, which keep the everyday
    credential.
    """
    if job_type in EVERYDAY_JOB_TYPES:
        yield
        return
    try:
        from .services.workload_credential_lease import provisioning
    except Exception:  # noqa: BLE001
        yield
        return
    with provisioning():
        yield


async def _run_job(job_id: str, job_type: str, meta: dict) -> None:
    """One claimed job, start to finish, in its own task.

    ``correlation`` is entered HERE, not in the supervisor. contextvars are SNAPSHOTTED
    per Task at ``create_task`` time, so a ``with correlation(job_id)`` in the loop body
    would tag whichever job the loop happened to be starting at that instant and leave
    every concurrent job's log lines carrying the same wrong id. Inside the task the
    value is private to that task — which is also why the heartbeat task created below
    inherits the right id for free.

    Nothing may propagate out of here: one job's crash can take down neither the loop nor
    a sibling.
    """
    with correlation(job_id):
        # Keep this job's heartbeat fresh for its whole run so a sibling worker's
        # startup reconcile can't false-fail it (see _heartbeat).
        hb = asyncio.create_task(_heartbeat(job_id), name=f"hb:{job_id}")
        try:
            # Write privilege, for the dispatch only. Inside the task rather than in the
            # supervisor for the same contextvars reason as `correlation` above, and
            # around the dispatch rather than the whole block for two more: the heartbeat
            # task is created above and snapshots the context as it stands then, so it
            # never inherits write privilege; and `with correlation(job_id):` stays a
            # single statement, which test_worker_tiers pins literally.
            #
            # A no-op until a second dynamic secret is configured, so this changes
            # nothing until an operator opts into the split.
            with _wlc_provisioning(job_type):
                await _dispatch(job_id, job_type, meta)
        except asyncio.CancelledError:
            # Shutdown drain. Deliberately NOT marked failed here: _drain backdates the
            # heartbeat so the next process's startup reconcile owns the row, and only
            # reconcile_stale_jobs also flips the owning cluster/database row.
            # (CancelledError is a BaseException on 3.8+, so `except Exception` below
            # already misses it — this clause is here so nobody "fixes" that into
            # `except BaseException`.)
            raise
        except Exception as exc:
            logger.exception("job runner: dispatch crashed for job %s", job_id)
            await asyncio.to_thread(_fail_backstop, job_id, exc)
        finally:
            hb.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await hb


def _reconcile_stale(when: str = "startup") -> None:
    """Fail jobs whose heartbeat went stale because a prior runner crashed or was
    restarted. Runs once before claiming any work and then every RECONCILE_INTERVAL —
    see that constant for why startup alone leaves a permanent zombie behind a rolling
    revision swap. Extracted from the loop so the loop can be tested with no database.
    ``STALE_AFTER_MINUTES`` is passed explicitly so it cannot drift from the value the
    shutdown drain backdates past.

    Synchronous: the caller hands the periodic pass to a thread, since this opens a
    session and can emit notifications (same rule as the heartbeat write)."""
    db = SessionLocal()
    try:
        n = job_service.reconcile_stale_jobs(db, stale_after_minutes=STALE_AFTER_MINUTES)
        if n:
            logger.warning("job runner: reconciled %d stale job(s) at %s", n, when)
    finally:
        db.close()


def _release_agent_credentials() -> None:
    """Hand back any Password Safe credential still held by a finished agent job.

    Synchronous for the same reason ``_reconcile_stale`` is, and paired with it: the
    reconcile is what makes an abandoned job terminal, and this is what releases what it
    was holding. Never allowed to raise — a Password Safe outage must not stop the runner
    claiming work, and an unreleased request expires on its own duration regardless."""
    db = SessionLocal()
    try:
        from .services import agent_ps_credential_service
        agent_ps_credential_service.sweep(db)
    except Exception as exc:  # noqa: BLE001
        logger.warning("job runner: agent credential release pass failed: %s", exc)
    finally:
        db.close()


def _refresh_wlc_leases() -> None:
    """Renew any Workload Credentials lease that is close to expiry.

    This is what makes the synchronous mint inside ``workload_credential_lease.credentials``
    rare rather than routine: by the time a request needs a credential, this pass has
    already replaced one that was running out. Without it every expiry boundary would put
    an HTTP round trip on a request thread, and that thread pool is small enough that one
    slow provider call has wedged the whole site before.

    Never allowed to raise, for the same reason as :func:`_release_agent_credentials`: a
    Workload Credentials outage must not stop the runner claiming work. A cloud that is
    not on the dynamic tier costs one config lookup and returns immediately.
    """
    try:
        from .services import workload_credential_lease as leases
        for cloud in leases.CLOUDS:
            for purpose in leases.warm_purposes_for(cloud):
                try:
                    if leases.refresh(cloud, purpose):
                        logger.info("job runner: renewed the %s/%s credential lease",
                                    cloud, purpose)
                except Exception as exc:  # noqa: BLE001 — one cloud must not stop the others
                    logger.warning("job runner: %s/%s lease refresh failed: %s",
                                   cloud, purpose, exc)
    except Exception as exc:  # noqa: BLE001
        logger.warning("job runner: credential lease refresh pass failed: %s", exc)


def _limits() -> dict:
    """Per-tier in-flight caps, clamped to what this process's DB pool can serve.

    Read on EVERY supervisor pass, not once at startup: the numbers live in
    ``worker_policy`` → ``config_service``, whose 5s cache makes the call essentially
    free and lets a Settings change on the app take effect here within ~5s without a
    restart or a redeploy. Same pattern as ``main._expiry_sweeper_loop`` re-reading its
    interval every iteration.

    The clamp exists because a job is not one connection (see _SESSIONS_PER_JOB).
    Clamping rather than refusing to boot is deliberate: a pool-exhausted worker fails
    jobs with opaque ``QueuePool limit ... timeout`` errors, which is strictly worse than
    running fewer at once and saying so — in the log AND in the Settings readout, since
    "I raised the cap and nothing changed" is otherwise undiagnosable from the UI.
    """
    caps = worker_policy.caps()
    total = caps["total"]
    capacity = pool_capacity()          # 0 = unbounded (SQLite's NullPool)
    reason = ""
    if capacity:
        affordable = max(1, (capacity - _POOL_RESERVED) // _SESSIONS_PER_JOB)
        if total > affordable:
            reason = (f"DB pool of {capacity} serves {affordable} concurrent job(s); "
                      f"raise DB_POOL_SIZE / DB_MAX_OVERFLOW to use {total}")
            total = affordable
    return {"heavy": caps["heavy"], "medium": caps["medium"], "light": caps["light"],
            "total": total, "configured": caps, "clamp_reason": reason,
            "capacity": capacity}


def _allowed_types(limits: dict, running: dict) -> tuple:
    """The job types there is room for right now, for ``_claim_one``'s IN clause.

    Returning an ALLOWLIST rather than post-filtering is what keeps the claim one round
    trip and ``_claim_one``'s retry finite (see its docstring). ``running`` maps task →
    ``(tier, job_type)`` so the singleton check costs nothing extra.
    """
    if len(running) >= limits["total"]:
        return ()
    in_flight = {"heavy": 0, "medium": 0, "light": 0}
    live_types = set()
    for tier, job_type in running.values():
        in_flight[tier] += 1
        live_types.add(job_type)
    out = []
    for tier, types in _TIER_TYPES:
        if in_flight[tier] < limits[tier]:
            out.extend(t for t in types
                       if not (t in SINGLETON_TYPES and t in live_types))
    return tuple(out)


async def _idle(running: dict, poll_interval: float, shutdown: asyncio.Event) -> None:
    """Wait until there is plausibly something to do: the next poll tick, a job finishing
    (which frees a tier slot worth refilling at once rather than after a full poll
    interval), or shutdown. ``asyncio.wait`` neither cancels the tasks nor consumes their
    results, so the done-callback bookkeeping is unaffected."""
    if not running:
        with contextlib.suppress(asyncio.TimeoutError):
            await asyncio.wait_for(shutdown.wait(), timeout=poll_interval)
        return
    await asyncio.wait(list(running), timeout=poll_interval,
                       return_when=asyncio.FIRST_COMPLETED)


def _publish_if_changed(limits: dict, in_flight: int) -> None:
    """Log and publish the resolved limits, but only when they actually change — this is
    called on every pass and a re-read every 2s must not mean a log line every 2s."""
    global _last_published
    threads = _executor_size(limits)
    sig = (limits["heavy"], limits["medium"], limits["light"], limits["total"],
           limits["clamp_reason"], threads)
    if sig == _last_published:
        return
    _last_published = sig
    if limits["clamp_reason"]:
        logger.warning("job runner: concurrency clamped — %s", limits["clamp_reason"])
    logger.info("job runner: caps heavy=%d medium=%d light=%d total=%d (threads=%d)",
                limits["heavy"], limits["medium"], limits["light"], limits["total"],
                threads)
    worker_policy.publish_runtime_status(
        configured=limits["configured"],
        effective={"heavy": limits["heavy"], "medium": limits["medium"],
                   "light": limits["light"], "total": limits["total"]},
        clamp_reason=limits["clamp_reason"], executor_threads_used=threads,
        pool_capacity=limits["capacity"], in_flight=in_flight)


async def _run_loop(poll_interval: float = POLL_INTERVAL,
                    shutdown: Optional[asyncio.Event] = None) -> None:
    """Claim work and run it concurrently, up to a per-tier cap.

    This is a supervisor, not a worker: it never awaits a job. The previous shape —
    claim, then wait for the dispatch to return — is what serialized everything, so a
    two-second expiry_sweep queued behind a forty-minute Packer build and vice versa.

    ``shutdown`` is created by the caller (``_main``) rather than held as a module global:
    an ``asyncio.Event`` binds to whichever loop first awaits it, so a module-level one
    works exactly once per process. That is true of production — ``main()`` calls
    ``asyncio.run`` once — but it makes the loop untestable and would break the moment
    anything wanted to restart it, which is a poor trade for a global.
    """
    if shutdown is None:
        shutdown = asyncio.Event()
    _reconcile_stale()
    last_reconcile = time.monotonic()
    running: dict = {}                  # task -> (tier, job_type)
    logger.info("job runner started; handling %d job types", len(HANDLED_TYPES))
    # Only now: _reconcile_stale() above is a synchronous DB write and can block on a
    # lock just like init_db can, so it belongs on the unhealthy side of this line.
    worker_health.mark(worker_health.RUNNING)

    while not shutdown.is_set():
        # One beat per pass. This is what a Liveness probe reads, and it is the only
        # thing that distinguishes a loop still claiming work from a process that is
        # merely still resident.
        worker_health.beat()
        # Off the event loop: this opens a session and may emit notifications, and every
        # in-flight job's progress writes share this loop.
        if time.monotonic() - last_reconcile >= RECONCILE_INTERVAL:
            last_reconcile = time.monotonic()
            await asyncio.to_thread(_reconcile_stale, "the periodic sweep")
            # Immediately after, and in that order: the pass above is what turns an
            # abandoned agent job terminal, and this is what then hands its Password Safe
            # credential back. `reconcile_stale_jobs` writes `failed` inline without ever
            # reaching the completion hook, so for a killed agent container this is the
            # only path that ever releases.
            await asyncio.to_thread(_release_agent_credentials)
            # Piggybacks on the same tick. Cheap when nothing is due (one row read per
            # cloud) and it is the difference between renewing a lease in the background
            # and renewing it on a request thread.
            await asyncio.to_thread(_refresh_wlc_leases)

        limits = _limits()
        _publish_if_changed(limits, len(running))
        allowed = _allowed_types(limits, running)

        claim = None
        if allowed:
            db = SessionLocal()
            try:
                claim = _claim_one(db, allowed)
            except Exception:
                logger.exception("job runner: claim failed")
            finally:
                db.close()

        if claim is None:
            await _idle(running, poll_interval, shutdown)
            continue

        job_id, job_type, meta = claim
        tier = _TIER_OF[job_type]
        task = asyncio.create_task(_run_job(job_id, job_type, meta), name=f"job:{job_id}")
        # Registered BEFORE the done-callback so the callback can never fire against a
        # dict the task was never in.
        running[task] = (tier, job_type)
        task.add_done_callback(running.pop)
        logger.info("job runner: claimed %s job %s (tier=%s, in flight=%d)",
                    job_type, job_id, tier, len(running))
        # No sleep: loop straight back so ONE pass fills every free slot. That is what
        # makes a burst of queued exports start together instead of one every 2s.

    worker_health.mark(worker_health.DRAINING)
    await _drain(running, float(worker_policy.drain_timeout_s()))


def _expire_heartbeats(job_ids: list) -> None:
    """Backdate abandoned jobs' ``updated_at`` past reconcile's cutoff. Guarded on
    ``status='running'`` so it can never touch a job that finished cleanly, or one a
    SIBLING worker owns."""
    if not job_ids:
        return
    stale = utcnow() - timedelta(minutes=STALE_AFTER_MINUTES + 1)
    db = SessionLocal()
    try:
        db.query(Job).filter(Job.id.in_(job_ids), Job.status == "running").update(
            {Job.updated_at: stale}, synchronize_session=False)
        db.commit()
    except Exception:
        logger.exception("job runner: could not expire heartbeats on shutdown")
    finally:
        db.close()


async def _drain(running: dict, timeout: float) -> None:
    """Stop owning work as cleanly as the platform's grace period allows.

    Claiming has already stopped (the supervisor's loop condition). Give what is in
    flight ``timeout`` seconds — enough for an expiry_sweep, a kubectl apply or an
    Entitle terraform, nowhere near enough for a two-hour image export. That asymmetry is
    the honest reason this is not "wait for the jobs".

    Anything still running is deliberately NOT requeued: the cloud side effect is already
    under way and re-running would launch it twice — the same reasoning that makes bulk
    children ``queued``. Instead the heartbeat is backdated past reconcile's cutoff so the
    next sweep fails the row immediately, with the resource-row flip, rather than it
    looking alive for ten more minutes. That sweep is whichever comes first: the next
    process's startup pass, or any worker's periodic one — this backdate cannot rely on a
    startup, because a ROLLING revision swap starts the replacement before it SIGTERMs us
    and that startup is already in the past (see RECONCILE_INTERVAL). Backdated BEFORE the
    cancel as well as after: if the platform's SIGKILL lands during the cancel window we
    still want the first UPDATE committed. Both are idempotent.
    """
    if not running:
        return
    ids = [t.get_name().removeprefix("job:") for t in running]
    logger.warning("job runner: shutting down with %d job(s) in flight, %.0fs budget",
                   len(ids), timeout)
    await asyncio.to_thread(_expire_heartbeats, ids)

    pending = set(running)
    if timeout > 0:
        _, pending = await asyncio.wait(list(running), timeout=timeout)
        if not pending:
            logger.info("job runner: all in-flight jobs finished before shutdown")
            return
        ids = [t.get_name().removeprefix("job:") for t in pending]
    for t in pending:
        t.cancel()
    # Cancelling lets each job's `finally` run (which stops its heartbeat), so the second
    # backdate below cannot be undone by a beat firing in the gap.
    with contextlib.suppress(Exception):
        await asyncio.wait(pending, timeout=5)
    await asyncio.to_thread(_expire_heartbeats, ids)
    logger.warning("job runner: abandoned %d job(s) to the next stale sweep: %s",
                   len(ids), ", ".join(ids))


def _executor_size(limits: dict) -> int:
    """Threads for the worker's DEFAULT executor.

    Every blocking cloud SDK call in this codebase goes through ``asyncio.to_thread``,
    which uses the loop's default ThreadPoolExecutor — sized ``min(32, cpu_count + 4)``.
    ``os.cpu_count()`` is not cgroup-aware on 3.12, so in a container that is computed
    from the HOST's CPU count: a non-deterministic ceiling that has nothing to do with
    the CPU this process was actually given.

    It has to be explicit here because several cloud pollers are SYNCHRONOUS
    ``while True: ... time.sleep(n)`` loops wrapped in ``to_thread`` (an image export
    runs to a 7200s timeout), so they OCCUPY a thread for the whole wait rather than per
    call. Exhaust the pool and the next ``to_thread`` — a terraform init, a helm call —
    queues behind a two-hour sleep: the job sits ``running`` at 0% while its heartbeat,
    which runs on the event loop, keeps beating. A hang that reports healthy is the worst
    failure mode available, so the pool is sized generously; threads parked in ``sleep``
    cost little.

    Sized only in the worker: the app process's default executor serves request-path work
    with completely different characteristics.
    """
    explicit = worker_policy.executor_threads()
    if explicit > 0:
        return explicit
    derived = (4 * limits["heavy"] + 3 * limits["medium"] + 2 * limits["light"] + 8)
    # heavy  x4: init (which BLOCKS on the plugin-cache flock), apply, `output -json`,
    #            and the destroy-retry path.
    # medium x3: kubectl -> helm repo add/update -> helm upgrade, or init -> apply ->
    #            output; sequential per job but overlapping across jobs.
    # light  x2: the parked synchronous poller, plus one for whatever else it calls.
    # +8:        heartbeats, cancel_checks, config reads, the notification drain.
    return min(worker_policy.EXECUTOR_THREADS_CEILING, max(16, derived))


def _install_signal_handlers(loop, shutdown: asyncio.Event) -> None:
    """Set the shutdown event on SIGTERM/SIGINT.

    The worker had no signal handling at all, and a PaaS host sends SIGTERM on EVERY
    revision change and scale-in. With the default disposition the process dies instantly
    and every in-flight job sits ``running`` until the 10-minute reconciler — so a
    redeploy silently broke whatever was mid-flight and the operator saw nothing for ten
    minutes. With several jobs in flight that multiplies.

    Only the FIRST signal drains: the handler is not re-armed, so a second signal takes
    the default disposition and an operator can always force the issue.
    """
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, shutdown.set)
        except (NotImplementedError, RuntimeError, AttributeError):
            # Windows dev host: add_signal_handler is not implemented there. call_soon_
            # threadsafe because signal.signal's handler runs in the main thread's signal
            # context, not on the loop — setting an Event from there is not safe.
            with contextlib.suppress(ValueError, OSError, AttributeError):
                signal.signal(
                    sig, lambda *_: loop.call_soon_threadsafe(shutdown.set))


async def _spiffe_token_loop(interval: float = 60.0) -> None:
    """Keep THIS container's copy of the dashboard's JWT-SVID files fresh.

    On Docker Compose a no-op forever: the worker mounts the app's token volume read-only
    and reads the app's files (``dashboard_identity.writes_here`` is False). On a managed
    container runtime nothing crosses the two deployments, so Terraform and Packer here
    would find no files at all — this loop gives the worker its own, minted through the
    database relay to the app's SPIRE sidecar (services/spire_relay). A peer of the job
    runner for the same reason as the drain below: not a job type, never raises.
    """
    from .services import dashboard_identity
    while True:
        try:
            if dashboard_identity.enabled() and dashboard_identity.writes_here():
                await asyncio.to_thread(dashboard_identity.refresh)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 -- a background loop: log, carry on
            logger.warning("dashboard SPIFFE tokens: refresh failed: %s", exc)
        await asyncio.sleep(interval)


async def _main() -> None:
    """Run the job runner and the notification drain concurrently.

    The drain is a *peer* of the job runner, not a job type and not a step inside
    ``_run_loop``: putting delivery in the queue would park an alert behind a 30-minute
    terraform apply — and park the apply behind a stalled webhook POST. It is started
    unconditionally and no-ops while notifications are off, so flipping the Settings
    toggle needs no restart. Its failures are its own (it owns a try/except per pass) and
    it can never take the job runner down with it.

    The runner itself now runs SEVERAL jobs at once, capped per tier — see the tier
    tuples above and ``services/worker_policy``. ``docker-compose`` replicas still
    multiply those caps (the claim is atomic), so replica-based scale-out is unchanged;
    the caps exist because replicas are not a free, or even an available, knob everywhere.
    """
    from .services import (cloud_executor, dashboard_collect, directory_health_service,
                           notification_service)

    loop = asyncio.get_running_loop()
    threads = _executor_size(_limits())
    executor = ThreadPoolExecutor(max_workers=threads, thread_name_prefix="jobs-worker")
    loop.set_default_executor(executor)
    logger.info("job runner: default executor sized to %d threads "
                "(the stdlib default here would be %d)",
                threads, min(32, (os.cpu_count() or 1) + 4))
    # Blocking cloud SDK calls have their own per-provider pools and their own deadline.
    # This process must say so BEFORE any job runs: the request-path default is 60s, which
    # is right for a dashboard tile and would kill a two-hour image export.
    cloud_executor.use_worker_defaults()
    # Owned here, not at module level: an asyncio.Event binds to the loop that first
    # awaits it (see _run_loop).
    shutdown = asyncio.Event()
    _install_signal_handlers(loop, shutdown)

    drain = asyncio.create_task(notification_service.drain_loop(), name="notify-drain")
    # Peer of the job runner, for the same reason the drain is one — and emphatically NOT
    # a job type. Every HANDLED_TYPES entry must appear in exactly one tier tuple (pinned
    # by tests/test_worker_tiers), an untiered type raises in the supervisor and takes the
    # loop down for every job, a pass would spend a LIGHT slot that belongs to real work,
    # and a row every 60s would flood the jobs table. It self-schedules, owns a try/except
    # per pass, and its failures are its own.
    #
    # This worker is the PRIMARY collector; the app's lifespan runs the same loop with a
    # long deference window as a fallback for installs with no worker at all.
    stats = asyncio.create_task(dashboard_collect.collect_loop(), name="dash-stats")
    # Same reasoning again: directory health checks call cloud and identity-provider APIs,
    # so they run here, once, rather than in every gunicorn worker. A no-op while
    # Directories is off or its interval is 0.
    dirhealth = asyncio.create_task(directory_health_service.check_loop(),
                                    name="directory-health")
    # And the estate-wide health areas (services/health): BeyondTrust tenants, Gateways,
    # Password Safe, Entitle, agents. Each area is a no-op while its feature is off.
    from .services.health import runner as health_runner
    health = asyncio.create_task(health_runner.run_loop(), name="health")
    spiffe = asyncio.create_task(_spiffe_token_loop(), name="spiffe-tokens")
    # The safety net for on-demand Azure VM egress: a NAT gateway left behind by a
    # deferred or missed release bills by the hour. A no-op while the feature is off.
    from .services import azure_nat_service
    aznat = asyncio.create_task(azure_nat_service.reclaim_loop(), name="azure-vm-nat")
    # Loop-lag + thread-pool numbers for the health payload. Report-only (see
    # worker_health); started here with the other peers so _run_loop is untouched.
    lagmon = asyncio.create_task(worker_health.loop_lag_monitor(), name="loop-lag")
    try:
        await _run_loop(shutdown=shutdown)   # returns once shutdown is set and jobs drain
    finally:
        for task in (drain, stats, dirhealth, health, spiffe, aznat, lagmon):
            task.cancel()
        for task in (drain, stats, dirhealth, health, spiffe, aznat, lagmon):
            with contextlib.suppress(asyncio.CancelledError):
                await task
        # Non-blocking: a poller's thread still parked in time.sleep() would otherwise
        # hold shutdown open for its full remaining wait.
        executor.shutdown(wait=False, cancel_futures=True)


def main() -> None:
    install_log_correlation()
    logging.basicConfig(
        level=logging.INFO,
        format=LOG_FORMAT,
    )
    from .config import settings
    settings.require_jwt_secret_key()
    # depends_on only waits for the DB to be healthy, not for the app's migrations;
    # if the runner wins the boot race the new JobLog table must still exist.
    # BEFORE init_db, and that ordering is the point: init_db can block indefinitely on
    # its advisory lock when the app and the runner cold-start together, and that is
    # exactly the state we need to be able to observe. The endpoint reports unhealthy
    # until the run loop turns, so a probe fails while we are stuck here instead of
    # reporting a container that is up and doing nothing. See worker_health.
    worker_health.serve()
    # init_db is advisory-locked (Postgres) + idempotent, so racing the app is safe.
    init_db()
    worker_health.mark(worker_health.DB_READY)
    logger.info("job runner: database ready")
    asyncio.run(_main())


if __name__ == "__main__":
    main()
