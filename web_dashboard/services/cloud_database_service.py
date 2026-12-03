"""
Database infrastructure — the engine/cloud-agnostic service seam (community).

Provisions **private** managed databases (Postgres / MySQL / SQL Server / Oracle /
MongoDB) reached only through a BeyondTrust PRA tunnel, and records each in the ``cloud_databases``
inventory table. Shaped like the other cloud services; drives Terraform via a
per-job deploy dir (``terraform/deployments/{job_id}``).

Also **registers** databases it did not provision (``source='registered'``) — on-premises
(``cloud='local'``) or in a cloud — so they can be Config Management targets. Provisioning
needs a Terraform module and is therefore cloud-only; registering needs only somewhere to
reach, which is why ``VALID_REGISTER_CLOUDS`` is wider than ``VALID_CLOUDS``.

Implements **postgres / mysql / sqlserver across aws / azure / gcp** plus Oracle on
OCI end-to-end on the dashboard side (record + Terraform variables + apply/destroy
plumbing); see ``_IMPLEMENTED`` for the supported engine/cloud matrix —
anything outside it raises ``NotImplementedError``. Every engine in
``VALID_ENGINES`` can be *registered*, MongoDB included. The PRA tunnel is brokered
with the ``beyondtrust/sra`` Terraform provider (``terraform_pra_service``) —
**never ``btapi``** — so Oracle and MongoDB ride its generic tcp tunnel until the
provider ships the dedicated PRA 26.3 tunnel resources. Credentials are stored encrypted in the DB via ``config_service``
(community has no Password Safe dependency).

``provision`` does the synchronous record-keeping and returns; the actual
``terraform apply`` runs in :func:`run_provision_apply` (scheduled as a
background task by the API). The real apply needs cloud creds — dev mocks it.
"""
from __future__ import annotations

import json
import logging
import os
import re
import secrets
import shutil
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..database import CloudDatabase, Job
from . import (cloud_db_adapter_service, config_service, job_service, terraform,
               terraform_provider_env)
from .region_config import resolve_region  # noqa: F401  (used via _az by clouddb_tf_inputs; patch point)
from ..utils.clock import utcnow

logger = logging.getLogger(__name__)

# Every engine here can be registered and tunnelled; which (engine, cloud) pairs can
# also be PROVISIONED is _IMPLEMENTED. Every engine tunnels over its own sra provider
# resource (terraform_pra_service._DB_TUNNEL_RESOURCE; Oracle/MongoDB need >= 1.5.0).
# ps_database_catalog keeps a literal copy of this set and _DEFAULT_PORTS, pinned to
# these by test_ps_database_catalog — change both together.
VALID_ENGINES = {"postgres", "mysql", "sqlserver", "oracle", "mongodb"}
VALID_CLOUDS = {"aws", "azure", "gcp", "oci"}
# Clouds a database may be REGISTERED from. Wider than VALID_CLOUDS because
# provisioning needs a Terraform module and registering needs only somewhere to reach:
# 'local' is an on-prem database, run against by the local runner (the same shape a
# kubeconfig-registered k8s cluster already has).
VALID_REGISTER_CLOUDS = VALID_CLOUDS | {"local"}
_IMPLEMENTED = {
    ("postgres", "aws"), ("postgres", "gcp"), ("postgres", "azure"),
    ("mysql", "aws"), ("mysql", "azure"), ("mysql", "gcp"),
    ("sqlserver", "aws"), ("sqlserver", "gcp"), ("sqlserver", "azure"),
    # OCI Autonomous Database (ATP/ADW) — a managed PaaS, unlike the RDS/Cloud
    # SQL/Flexible-Server engines; reached over a generic PRA tcp tunnel (no SSH
    # jump-host managed-user path — that's AWS-only, gated on cloud=="aws").
    ("oracle", "oci"),
    # AWS RDS for Oracle — SE2 license-included, single-tenant CDB (one PDB), so
    # Entitle's PDB-only Oracle connector can manage it.
    ("oracle", "aws"),
    # MongoDB Atlas. `cloud` is the BACKING provider the cluster runs on — and the
    # cloud whose PRA gateway reaches it — not "atlas": that keeps the per-region
    # config, the gateway host and its egress IP (the Atlas access list's /32) on the
    # machinery every other row uses. provider="atlas" is what marks the row.
    ("mongodb", "aws"), ("mongodb", "azure"), ("mongodb", "gcp"),
}
_PROVIDER = {
    ("postgres", "aws"): "rds",
    ("postgres", "gcp"): "cloudsql",
    ("postgres", "azure"): "flexibleserver",
    ("mysql", "aws"): "rds",
    ("mysql", "azure"): "flexibleserver",
    ("mysql", "gcp"): "cloudsql",
    ("sqlserver", "aws"): "rds",
    ("sqlserver", "gcp"): "cloudsql",
    ("sqlserver", "azure"): "sql_database",
    ("oracle", "oci"): "autonomous",
    ("oracle", "aws"): "rds",
    ("mongodb", "aws"): "atlas",
    ("mongodb", "azure"): "atlas",
    ("mongodb", "gcp"): "atlas",
}

# SQL Server managed offerings that CAN satisfy Entitle's Microsoft SQL Server
# connector, which requires sysadmin (standard mode) or CONTROL SERVER + a fixed
# permission set (least-privilege mode). NONE of the managed SQL Server flavors this
# dashboard provisions today qualify: GCP Cloud SQL (provider "cloudsql") and AWS RDS
# (provider "rds") reserve sysadmin/CONTROL SERVER for the platform, and Azure SQL
# Database (provider "sql_database") is a logical server with no server-level grants.
# Empty today; PR2's Entitle-compatible offerings add "rds_custom" (AWS RDS Custom)
# and "sql_managed_instance" (Azure SQL Managed Instance), which DO grant sysadmin.
_ENTITLE_VIABLE_SQLSERVER_PROVIDERS: frozenset = frozenset()


# ── Moved to clouddb_views.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_views import (  # noqa: E402,F401
    _PS_ONBOARDING_CLOUDS,
    _PS_PLUGINLESS_ENGINES,
    _entitle_connector_mints,
    _entitle_ineligible_reason,
    _entitle_viable,
    _fill_adapter_state,
    _power_state,
    _power_unsupported,
    _ps_ineligible_reason,
    _serialize,
    get_database,
    list_databases,
)


# terraform/<dir> module per (engine, cloud) — relative to repo root (parents[2]).
_REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
_TEMPLATE_DIRS = {
    ("postgres", "aws"): os.path.join(_REPO_ROOT, "terraform", "db_postgres"),
    ("postgres", "gcp"): os.path.join(_REPO_ROOT, "terraform", "db_gcp_postgres"),
    ("postgres", "azure"): os.path.join(_REPO_ROOT, "terraform", "db_azure_postgres"),
    ("mysql", "aws"): os.path.join(_REPO_ROOT, "terraform", "db_mysql"),
    ("mysql", "azure"): os.path.join(_REPO_ROOT, "terraform", "db_azure_mysql"),
    ("mysql", "gcp"): os.path.join(_REPO_ROOT, "terraform", "db_gcp_mysql"),
    ("sqlserver", "aws"): os.path.join(_REPO_ROOT, "terraform", "db_sqlserver"),
    ("sqlserver", "gcp"): os.path.join(_REPO_ROOT, "terraform", "db_gcp_sqlserver"),
    ("sqlserver", "azure"): os.path.join(_REPO_ROOT, "terraform", "db_azure_sqlserver"),
    ("oracle", "oci"): os.path.join(_REPO_ROOT, "terraform", "db_oci_autonomous"),
    ("oracle", "aws"): os.path.join(_REPO_ROOT, "terraform", "db_aws_oracle"),
    ("mongodb", "aws"): os.path.join(_REPO_ROOT, "terraform", "db_atlas_mongodb"),
    ("mongodb", "azure"): os.path.join(_REPO_ROOT, "terraform", "db_atlas_mongodb"),
    ("mongodb", "gcp"): os.path.join(_REPO_ROOT, "terraform", "db_atlas_mongodb"),
}
_DEPLOYMENTS_DIR = os.path.join(_REPO_ROOT, "terraform", "deployments")

# ── Moved to clouddb_entitle.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_entitle import (  # noqa: E402,F401
    _DEFAULT_PORTS,
    _deregister_entitle_core,
    _engine_connection_vars,
    _entitle_register_core,
    _ps_onboarded_connection_vars,
    _record_entitle_registration,
    _register_entitle,
    _registered_connection_vars,
    _registration_enabled,
    ansible_connection_vars,
    connection_info,
    run_entitle_register,
)

# tf_variables keys that hold the admin secret — stripped before the -var set is
# persisted to the job metadata (a secret is never written to jobs.extra_data).
# run_provision_apply re-injects the password from the secrets backend. aws/gcp
# use master_password; azure's Flexible Server module uses administrator_password;
# OCI Autonomous DB uses admin_password.
_SECRET_TF_KEYS = ("master_password", "administrator_password", "admin_password")


class CloudDatabaseError(Exception):
    pass


async def _to_thread(fn, /, *args, **kwargs):
    """Run a blocking cloud-database call on clouddb's OWN bounded thread pool.

    These calls used to go to the event loop's default ThreadPoolExecutor — one unbounded
    queue shared by every provider, about 8 threads in-container, with no deadline. That is
    the shape that took the whole dashboard down for 30 minutes on 2026-08-12 when two
    clouds went slow upstream: requests that needed nothing from clouddb queued behind
    calls that never returned. See services/cloud_executor.py, which is explicit that a
    bigger shared pool is not the fix, because a shared pool of any size is still a shared
    failure domain.

    Refusals become CloudDatabaseError so every existing ``except CloudDatabaseError`` — which is what turns a
    failure into a 503 or an unavailable tile — keeps working unchanged. Anything cloud-database
    itself raises propagates untouched.

    ``cloud_executor`` is imported INSIDE the function on purpose: this module is loaded by
    file path under a non-dotted name in its own tests, and a top-level relative import
    fails there with "attempted relative import with no known parent package".
    """
    from . import cloud_executor
    try:
        return await cloud_executor.run("clouddb", fn, *args, **kwargs)
    except cloud_executor.CloudCallError as exc:
        raise CloudDatabaseError(str(exc)) from exc


def terraform_available() -> bool:
    return shutil.which(settings.terraform_executable) is not None


# Resources of the GCP Cloud SQL modules that live INSIDE the instance and die with it.
# Once the instance is proven gone, decommission drops these from state (see 4b there).
_GCP_SQL_CHILD_TYPES = ("google_sql_database", "google_sql_user")


def template_dir(engine: str, cloud: str) -> str:
    return _TEMPLATE_DIRS[(engine, cloud)]


def _deploy_dir(job_id: str) -> str:
    return os.path.join(_DEPLOYMENTS_DIR, job_id)


def _db_name_from(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_]", "_", name).strip("_").lower() or "appdb"
    if not slug[0].isalpha():
        slug = "db_" + slug
    return slug[:63]


# ── Moved to clouddb_tf_inputs.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_tf_inputs import (  # noqa: E402,F401
    _ATLAS_BACKING_PROVIDER,
    _ATLAS_REGION_NAMES,
    _REGIONAL_NETWORK_VARS,
    _atlas_tier,
    _aws_db_security_groups,
    _build_tf_variables,
    _gcp_iam_auth_wanted,
    _oracle_db_name,
    _oracle_rds_db_name,
    atlas_region_name,
    regional_network_ids,
)


def _is_atlas(row) -> bool:
    return (getattr(row, "provider", None) or "") == "atlas"


def _atlas_env() -> dict:
    """The mongodbatlas provider's service-account credentials, as the environment
    variables it reads. Fresh reads: the secret may have been saved from the app process
    seconds ago, inside config_service's cache TTL."""
    client_id = config_service.get_fresh("atlas_client_id") or _cfg("atlas_client_id")
    secret = config_service.get_fresh("atlas_client_secret") or _cfg("atlas_client_secret")
    if not (client_id and secret):
        raise CloudDatabaseError(
            "MongoDB Atlas is not configured: set the service account client ID and "
            "secret under Settings → Databases → MongoDB Atlas")
    return {"MONGODB_ATLAS_CLIENT_ID": client_id, "MONGODB_ATLAS_CLIENT_SECRET": secret}


def _tf_env(row) -> Optional[dict]:
    """Terraform subprocess environment for this row's module: the Atlas service
    account for an Atlas cluster (its module touches no cloud API), the cloud's own
    credentials for everything else."""
    if _is_atlas(row):
        return _atlas_env()
    return terraform_provider_env.provider_env(row.cloud)


def _atlas_access_cidrs(egress_ip: Optional[str]) -> list[str]:
    """The access list for a new cluster: the gateway's /32 plus configured extras."""
    cidrs = [f"{egress_ip}/32"] if egress_ip else []
    for extra in (_cfg("atlas_extra_access_cidrs") or "").split(","):
        extra = extra.strip()
        if extra and extra not in cidrs:
            cidrs.append(extra if "/" in extra else f"{extra}/32")
    return cidrs


def connection_db_name(row, tf_variables: Optional[dict] = None) -> str:
    """The database an admin session actually opens against this row — what the
    Databases page and the Connection modal show, and what every admin-session
    consumer connects to: the PRA protocol tunnel (:func:`_broker_tunnel`), the
    native Entitle connector (:func:`_entitle_register_core`), the Secrets Safe
    admin document, the managed-user creation and the Ansible connection vars.
    Not display-only — changing it changes what those sessions open.

    Deliberately distinct from the *catalog* stored in ``row.db_name``: for SQL Server
    you always connect to the ``master`` system database. RDS creates no user database
    at all (the module omits ``db_name``), and the Azure/GCP admin paths target
    ``master`` on purpose even though their modules do create a catalog alongside it —
    so the substitution is applied on read and never stored. Storing it would poison
    the Entitle adapter, whose ``FN_DB_NAME`` must name a real catalog or nothing.

    Pure: no ``Session``, no job lookup, because :func:`_serialize` calls it per row.
    ``tf_variables`` is an optional *fallback* source for the callers that already hold
    the provisioning job's var set. It only fills a blank ``row.db_name``, so passing it
    can never change an answer the row already gives — it keeps a row the backfill has
    not reached yet (provisioned before the column existed, on an instance that has not
    restarted since) resolvable, which is where these callers used to read from.
    """
    engine = row.engine or ""
    registered = (getattr(row, "source", None) or "provisioned") == "registered"
    if engine == "sqlserver":
        # A registered row is somebody else's server, so the operator's entry wins and
        # master is only the fallback — the same asymmetry _registered_connection_vars
        # already has. A provisioned one is always reached through master.
        return (row.db_name or "master") if registered else "master"
    # A provisioned Oracle name is derived from the row id (the ADB db_name on OCI, the
    # PDB on RDS), so it stays resolvable even for a row the backfill could not reach.
    # Never invent one for a registered Oracle row.
    if engine == "oracle" and not row.db_name and not registered:
        if (row.cloud or "") == "aws":
            return _oracle_rds_db_name(row.id)
        return _oracle_db_name(row.id)
    # A MongoDB session authenticates against an auth database (authSource), not a
    # catalog it opens; "admin" is the server default for both a self-hosted mongod
    # and Atlas, so it is a safe fallback even for a registered row.
    if engine == "mongodb":
        return row.db_name or "admin"
    return row.db_name or (tf_variables or {}).get("db_name", "") or ""




def _canonical_workgroup(workgroup):
    """Canonical storage form for a workgroup name, or None when blank.

    Shape only -- it does NOT check the workgroup exists, and deliberately does not
    import workgroup_service to do so. Two reasons:

    1. **Layering.** Validating a workgroup means authorizing it (may this user tag a
       resource into it?), and that needs a ``User``, which this layer never has. That
       check lives at the API edge, in ``api.cloud_databases._resolve_workgroup``, which is
       where the caller's identity actually is.
    2. **Import surface.** ``workgroup_service`` reaches into ``..database`` for
       ``User``/``VMWorkgroupOverride``/``Workgroup``. Several test modules stub
       ``web_dashboard.database`` with only the symbols this module names, so touching
       it from here -- at import time OR inside a function -- breaks them with
       ``cannot import name 'User'``.

    Lowercasing is not cosmetic: ``inventory_service.row_visible_to`` and
    ``expiry_policy.exempt_workgroups`` both compare lowercase, so a stored "Team-A"
    would be invisible to every member of "team-a", including whoever typed it.
    """
    return (workgroup or "").strip().lower() or None


def provision(
    db: Session, *, engine: str, cloud: str, region: str, name: str,
    created_by: str, master_username: str = "dbadmin",
    vault_account_group_id: Optional[int] = None,
    jump_group: Optional[str] = None, jumpoint_name: Optional[str] = None,
    pra_credential_ref: Optional[str] = None,
    register_in_entitle: bool = False,
    register_in_passwordsafe: Optional[bool] = None,
    workgroup: Optional[str] = None, **opts,
) -> dict:
    """Record a new managed database: validate, mint the admin credential, write
    the ``CloudDatabase`` row + a provisioning ``Job``, and return the Terraform
    variables the apply will use. Does **not** run Terraform — the API schedules
    :func:`run_provision_apply`. Returns ``{ok, db_id, job_id, tf_variables}``.
    """
    if engine not in VALID_ENGINES:
        raise CloudDatabaseError(f"unknown engine {engine!r} (expected one of {sorted(VALID_ENGINES)})")
    if cloud not in VALID_CLOUDS:
        raise CloudDatabaseError(f"unknown cloud {cloud!r} (expected one of {sorted(VALID_CLOUDS)})")
    if not region:
        raise CloudDatabaseError("region is required")
    if (engine, cloud) not in _IMPLEMENTED:
        raise NotImplementedError(
            f"{engine} on {cloud} is not available yet"
        )
    if _PROVIDER.get((engine, cloud)) == "atlas":
        # Everything the Atlas apply needs that can be checked now, BEFORE the row
        # exists: a failure past this point leaves a row stuck in "provisioning".
        if not (opts.get("atlas_org_id") or _cfg("atlas_org_id")):
            raise CloudDatabaseError(
                "MongoDB Atlas is not configured: set the organization ID under "
                "Settings → Databases → MongoDB Atlas")
        _atlas_env()
        if not opts.get("atlas_region"):
            atlas_region_name(cloud, region)

    wg = _canonical_workgroup(workgroup)

    from . import expiry_policy
    row = CloudDatabase(
        engine=engine,
        provider=_PROVIDER.get((engine, cloud)),
        cloud=cloud,
        region=region,
        port=_DEFAULT_PORTS.get(engine),
        status="provisioning",
        created_by=created_by,
        created_at=utcnow(),
        jump_group=(jump_group or "").strip() or None,
        jumpoint_name=(jumpoint_name or "").strip() or None,
        pra_credential_ref=(pra_credential_ref or "").strip() or None,
        workgroup=wg,
        # Auto-delete timer from the global default; None (no timer) unless the feature
        # is on AND a default is configured. Only this PROVISION path stamps one —
        # register_database deliberately does not, since deleting a registered row only
        # deregisters it. See expiry_policy.default_expiry_for_kind.
        # The workgroup is passed so an exempt one is never stamped, rather than stamped
        # and then skipped by the sweeper.
        expires_at=expiry_policy.default_expiry_for_kind(
            "database", source="provisioned", workgroup=wg),
    )
    db.add(row)
    db.commit()
    db.refresh(row)

    # Mint the admin master credential and stash it via the encrypted config
    # store — never returned in plaintext after this point. Oracle rejects the
    # default token_urlsafe(24) on both clouds: 32 chars is over the 30-char cap of
    # OCI Autonomous DB and RDS for Oracle alike, and ADB also wants a guaranteed
    # upper/lower/digit mix — so use the complexity generator for every Oracle.
    if engine == "oracle":
        from . import cloud_db_sql_service as _sql
        master_password = _sql.generate_password(24)  # 24 chars, guaranteed upper/lower/digit/symbol
    else:
        master_password = secrets.token_urlsafe(24)
    config_service.set(f"clouddb/{row.id}/admin", master_password)
    row.credentials_ref = f"config://clouddb/{row.id}/admin"
    db.commit()

    job_meta = {"db_id": row.id, "engine": engine, "cloud": cloud, "name": name,
                "register_in_entitle": bool(register_in_entitle)}
    # Password Safe onboarding is a THREE-state choice, and absent is the important
    # one: True/False are the operator's explicit answer from the provision form's
    # checkbox, and ABSENT means "whatever the Password Safe DB onboarding setting says
    # when the apply gets there". Every caller that predates the checkbox — the API
    # without the field, the tests, any script — sends absent, so their behaviour is
    # exactly what it was. Only written when the caller actually chose.
    if register_in_passwordsafe is not None:
        job_meta["register_in_passwordsafe"] = bool(register_in_passwordsafe)
    if vault_account_group_id:
        # Carried via job metadata (not tf_variables — those map 1:1 to the
        # cloud module's declared variables) for _broker_tunnel to pick up.
        job_meta["vault_account_group_id"] = int(vault_account_group_id)

    # Build the -var set BEFORE creating the job so its (secret-stripped) copy can
    # be embedded in the job metadata atomically. The apply runs in a separate
    # process (the dedicated job runner) that polls for pending jobs and dispatches
    # them reading meta["tf_variables"]. If the job were committed without
    # tf_variables and patched in by a follow-up call, the runner could claim it in
    # that gap and dispatch with no tf_variables → KeyError('tf_variables'). The
    # master password is NEVER persisted to jobs.extra_data — run_provision_apply
    # re-injects it from the secrets backend before the apply / tunnel read it back.
    tf_variables = _build_tf_variables(
        engine=engine, cloud=cloud, region=region, db_id=row.id,
        db_name=_db_name_from(name), master_username=master_username,
        master_password=master_password, opts=opts,
    )
    job_meta["tf_variables"] = {k: v for k, v in tf_variables.items()
                                if k not in _SECRET_TF_KEYS}
    # Record the catalog on the row as well, so nothing depends on this job surviving:
    # the Databases page shows it and the Entitle cloud-function adapter scopes its
    # grants to it. Exactly the -var, with no engine substitution — that is what makes
    # the column definitionally equal to what Terraform was handed. RDS SQL Server
    # leaves it NULL because its module creates no user database (see the branch in
    # _build_tf_variables); `master` is applied on read by connection_db_name instead.
    row.db_name = tf_variables.get("db_name") or None
    db.commit()
    job = job_service.create_job(
        db, job_type="clouddb_provision", created_by=created_by,
        metadata=job_meta, workgroup=wg,
    )

    logger.info("clouddb provisioned record db_id=%s engine=%s cloud=%s job_id=%s",
                row.id, engine, cloud, job.id)
    return {"ok": True, "db_id": row.id, "job_id": job.id, "tf_variables": tf_variables}


def _cfg(key: str) -> str:
    val = config_service.get(key)
    if val:
        return val
    return getattr(settings, key, "") or ""


def _row_region(row) -> str:
    """The region a database row's own resources live in.

    The ROW wins over the configured default region. Every caller below read the flat
    per-cloud region key FIRST, which makes a region choice a no-op for everything
    that is not the Terraform apply (the apply resolves the row's region properly):
    the Gateway host, the SSM endpoints and the DB-client transport all went to the
    DEFAULT region while the row, the job and the operator all said otherwise.

    On Azure that read as harmless, because the key was composed as ``azure_region``
    — which is not a config key at all (Azure's is ``azure_location``) — so it
    returned "" and the row won by accident. That is why #726's live failure looked
    Azure-specific when it was not: ``aws_region`` IS a key, so a us-west-2 database
    really did ensure us-east-2's Gateway host, reclaim its SSM endpoints, and pack
    ``us-east-2`` into its Password Safe plugin address.

    Falls back to the configured default for a blank region, normalises what it
    returns (so "West US 2" resolves like every other region string), and tolerates a
    cloud with no region dimension — an agent-sourced or OCI row — rather than
    raising into a best-effort teardown.
    """
    from . import region_catalog
    try:
        return region_catalog.resolve(row.cloud, row.region)
    except ValueError:
        return (row.region or "").strip()


# Provider credentials for the terraform subprocess moved to the shared
# services/terraform_provider_env module (reused by k8s_service); call sites use
# terraform_provider_env.provider_env(cloud).


def _pra_configured() -> bool:
    """True when a PRA/SRA appliance + Gateway + Asset Group are configured —
    the prerequisites for brokering a tunnel. When false, a DB is still
    provisioned/recorded; it just isn't reachable until PRA is set up."""
    return all(_cfg(k) for k in ("bt_api_host", "bt_jumpoint_name", "bt_jump_group_name"))


def _pscli_configured() -> bool:
    """True when the Password Safe OAuth client (shared by ps-cli and the
    ps_api_service REST calls) is configured — the gate for staging the DB
    admin credential as a functional account + Secrets Safe secret."""
    return all(_cfg(k) for k in ("pscli_api_url", "pscli_client_id", "pscli_client_secret"))


async def _resolve_ecs_deploy_key() -> str:
    """BeyondTrust Gateway Docker deploy key — same resolution as the EC2
    deploy flow (api/aws.py:_resolve_aws_ecs_deploy_key): direct config field
    first, then the legacy Password-Safe title. Empty when neither is set."""
    direct = _cfg("aws_ecs_docker_deploy_key")
    if direct:
        return direct
    title = _cfg("bt_ps_deploy_key_title")
    if title:
        from . import btapi_service
        try:
            return await btapi_service.get_ps_secret(title)
        except Exception as exc:
            logger.warning("clouddb: deploy key fetch from Password Safe failed: %s", exc)
    return ""


async def _ensure_jumpoint_node(region: str) -> None:
    """Make sure the ECS-hosted Gateway (the PRA gateway) has at least one
    live node before brokering a tunnel. The tunnel jump item can be created
    with zero nodes online, but it shows 'Unavailable' in PRA until a node
    registers — so check the Gateway cluster for a running task and start one
    (the same launch the EC2 deploy flow does) only when there is none.
    Non-fatal throughout, like the EC2 path."""
    from . import aws_service
    cluster = _cfg("bt_ecs_cluster")
    family = _cfg("bt_ecs_task_family")
    try:
        tasks = await aws_service.list_ecs_tasks(region, cluster)
    except Exception as exc:
        logger.warning("clouddb: could not list Gateway ECS tasks (%s) — skipping node check", exc)
        return
    live = [t for t in tasks
            if t.get("lastStatus") in ("PROVISIONING", "PENDING", "RUNNING")
            and f"task-definition/{family}:" in (t.get("taskDefinitionArn") or "")]
    if live:
        logger.info("clouddb: Gateway node already up (%d live task(s) in cluster %s)",
                    len(live), cluster)
        return

    launch_type = (_cfg("bt_ecs_launch_type") or "EC2").upper()
    subnet_id = _cfg("bt_ecs_jumpoint_subnet_id")
    sg_ids = [s.strip() for s in _cfg("bt_ecs_jumpoint_security_group_id").split(",") if s.strip()]
    deploy_key = await _resolve_ecs_deploy_key()
    # EC2/host-networking takes its network from the container instance (the
    # sandbox provisions it), so only the deploy key is required here; the
    # legacy FARGATE path still needs a task subnet + SG.
    missing_net = (launch_type != "EC2") and not (subnet_id and sg_ids)
    if not deploy_key or missing_net:
        need = "aws_ecs_docker_deploy_key"
        if missing_net:
            need += ", bt_ecs_jumpoint_subnet_id, bt_ecs_jumpoint_security_group_id"
        logger.warning(
            "clouddb: no live Gateway node and cannot auto-start one — set %s. "
            "The tunnel will show Unavailable in PRA until a Gateway node is online.",
            need)
        return
    try:
        arn = await aws_service.run_ecs_jumpoint_task(
            region=region,
            cluster=cluster,
            task_family=family,
            subnet_id=subnet_id,
            security_group_ids=sg_ids,
            deploy_key=deploy_key,
            cpu=_cfg("bt_ecs_cpu"),
            memory=_cfg("bt_ecs_memory"),
            execution_role_arn=_cfg("bt_ecs_execution_role_arn"),
            image=_cfg("bt_ecs_image"),
            launch_type=launch_type,
        )
        logger.info("clouddb: started Gateway ECS node %s (launch_type=%s) — "
                    "registers with PRA in ~1-2 min", arn.split("/")[-1], launch_type)
    except Exception as exc:
        logger.warning("clouddb: Gateway ECS node launch failed (non-fatal): %s", exc)


async def _broker_tunnel(db: Session, *, row: CloudDatabase, job_id: str,
                         engine: str, tf_variables: dict,
                         override_cred: Optional[tuple] = None) -> None:
    """Phase 2: provision a PRA protocol-tunnel jump to the private DB via the
    beyondtrust/sra provider, record ``jump_item_id`` on the row, and stash the
    tunnel's Terraform state in the provisioning job's metadata for teardown.
    Non-fatal: a failure leaves the DB up with no tunnel (retryable).

    ``override_cred`` — when the Password Safe onboarding is active it passes
    ``(managed_user, managed_password)`` so the injected/vaulted credential is the
    dedicated managed DB user (the rotation target) rather than the master admin."""
    from . import terraform_pra_service as pra
    # The shared Gateway host was ensured at the start of run_provision_apply
    # (so its ~2-min boot overlaps the RDS apply); ensure again here — idempotent
    # and cheap when the host is already up — so the task is running before we
    # broker the tunnel.
    from . import jumpoint_host_service
    try:
        await jumpoint_host_service.ensure_jumpoint_host(row.cloud, _row_region(row))
    except Exception as exc:
        logger.warning("clouddb: ensure gateway host (broker) failed (non-fatal): %s", exc)
    try:
        jump_name = tf_variables.get("identifier") or f"clouddb-{row.id[:8]}"
        job = db.query(Job).filter(Job.id == job_id).first()
        vault_group_id = ((job.metadata_dict or {}).get("vault_account_group_id")
                          if job is not None else None)
        # Per-DB PRA overrides win over the configured defaults.
        cred_ref = row.pra_credential_ref
        client_secret = config_service.resolve_reference(cred_ref) if cred_ref else ""
        # The admin credential's variable name differs per cloud (aws/gcp use
        # master_username/master_password; azure's Flexible Server module uses
        # administrator_login/administrator_password). Normalize so the Vault
        # account is minted for every cloud — otherwise on Azure both resolve
        # empty, want_vault is False, and the tunnel comes up with no credential
        # to inject (no warning, since the vault account is never attempted).
        admin_username = (tf_variables.get("master_username")
                          or tf_variables.get("administrator_login")
                          or ("ADMIN" if engine == "oracle" else ""))
        admin_password = (tf_variables.get("master_password")
                          or tf_variables.get("administrator_password")
                          or tf_variables.get("admin_password") or "")
        if override_cred:
            admin_username, admin_password = override_cred
        vault_account_name = f"{jump_name}-admin"
        tun = await pra.provision_db_tunnel(
            engine=engine,
            name=jump_name,
            hostname=row.private_host,
            jump_group_name=row.jump_group or _cfg("bt_jump_group_name"),
            jumpoint_name=row.jumpoint_name or _cfg("bt_jumpoint_name"),
            client_secret=client_secret,
            username=admin_username,
            # The admin session catalog, resolved from the row by the same function
            # the Databases page and the Connection dialog use — NOT the Entitle
            # grant scope (cloud_db_adapter_service._database_name).
            database=connection_db_name(row, tf_variables),
            tag="clouddb",
            # Vault account for credential injection at tunnel launch; rides in
            # the same workspace/state so decommission destroys it too. The
            # account group makes it visible to users via group policies.
            admin_password=admin_password,
            vault_account_name=vault_account_name,
            vault_account_group_id=vault_group_id,
            # A tcp tunnel (oracle / mongodb) forwards this port; the
            # protocol-aware tunnels ignore it.
            port=row.port or _DEFAULT_PORTS.get(engine, 0),
        )
        row.jump_item_id = tun.get("tunnel_jump_id") or None
        db.commit()
        job = db.query(Job).filter(Job.id == job_id).first()
        if job is not None:
            meta = job.metadata_dict or {}
            meta["tunnel_tf_state"] = tun.get("tf_state_json")   # scrubbed of secrets
            meta["vault_account_id"] = tun.get("vault_account_id")
            meta["vault_account_name"] = vault_account_name      # pravault managed-account name
            job.metadata_dict = meta
            db.commit()
        logger.info("clouddb tunnel brokered db_id=%s jump_item_id=%s vault_account_id=%s",
                    row.id, row.jump_item_id, tun.get("vault_account_id"))
    except Exception as exc:
        logger.warning("clouddb tunnel brokering failed db_id=%s (DB is up, no tunnel): %s",
                       row.id, exc)




# Actions accepted by the post-provision entitle-register endpoint / job.
VALID_ENTITLE_DB_ACTIONS = ("register", "deregister")

# Actions accepted by the post-provision ps-register endpoint / job.
VALID_PS_DB_ACTIONS = ("register", "deregister")


def _provision_job_for(db: Session, db_id: str) -> Optional[Job]:
    """The most recent ``clouddb_provision`` Job for this DB — where a DB's mutable
    operational metadata lives (``tf_variables`` minus secrets, the tunnel/Entitle
    TF state). Mirrors the lookup :func:`run_decommission` uses so registration
    state is stashed exactly where teardown reads it."""
    jobs = (db.query(Job)
              .filter(Job.job_type == "clouddb_provision")
              .order_by(Job.created_at.desc()).all())
    return next((j for j in jobs if (j.metadata_dict or {}).get("db_id") == db_id), None)






async def _pair_adapter(db: Session, *, row: CloudDatabase, engine: str,
                        job_id: str) -> None:
    """Queue the adapter pairing for an engine the native connector can't serve.

    Non-fatal, exactly like :func:`_register_entitle`: a provisioned database that
    works is the primary deliverable, and a failed Entitle wiring should never fail
    the provision that produced it. Queued rather than run inline because pairing
    itself deploys a function (a full terraform apply) — doing that inside the DB's
    own apply would put two streamed terraform runs in one job.
    """
    from . import cloud_db_adapter_service
    try:
        result = cloud_db_adapter_service.start_pairing(
            db, row=row, created_by="clouddb-provision",
            # Dry run: the adapter is deployed and registered, but its first act is
            # to report the SQL it WOULD run. Arming it is a deliberate second step.
            dry_run=True)
        logger.info("clouddb: adapter pairing queued db_id=%s job_id=%s (%s)",
                    row.id, result["job_id"],
                    cloud_db_adapter_service.adapter_required(engine))
    except Exception as exc:
        logger.warning("clouddb: adapter pairing could not be queued db_id=%s "
                       "(non-fatal): %s", row.id, exc)




async def _store_ps_credentials(db: Session, *, row: CloudDatabase, job_id: str,
                                tf_variables: dict) -> None:
    """Stage the admin credential in BeyondTrust Password Safe:

    1. A FUNCTIONAL ACCOUNT — the privileged account a future Ansible playbook
       will hand to Password Safe when it onboards this DB as a managed system
       and creates a managed account on it.
    2. A Secrets Safe TEXT SECRET holding the connection document — what that
       playbook (and humans) read for the actual account-creation step.

    Both best-effort, independent of each other and of PRA; ids/refs land in
    the provisioning job's metadata so decommission can retire them."""
    if not _pscli_configured():
        logger.info("clouddb: Password Safe (pscli_*) not configured — skipping "
                    "functional-account + Secrets Safe staging for db_id=%s", row.id)
        return
    name = f"{tf_variables.get('identifier') or f'clouddb-{row.id[:8]}'}-admin"
    stash: dict = {}
    # Per-cloud credential key normalization (see _broker_tunnel): aws/gcp use
    # master_*, azure's Flexible Server module uses administrator_*.
    admin_username = (tf_variables.get("master_username")
                      or tf_variables.get("administrator_login")
                      or ("ADMIN" if row.engine == "oracle" else "dbadmin"))
    admin_password = (tf_variables.get("master_password")
                      or tf_variables.get("administrator_password")
                      or tf_variables.get("admin_password") or "")

    try:
        from . import ps_api_service
        fa_id = await ps_api_service.create_functional_account(
            engine=row.engine,
            account_name=admin_username,
            display_name=name,
            password=admin_password,
            description=(
                f"Admin credential for dashboard-provisioned database "
                f"{tf_variables.get('identifier', '')} (db_id={row.id}); used as the "
                f"functional account when the DB is onboarded as a PS managed system."
            ),
        )
        stash["ps_functional_account_id"] = fa_id
        stash["ps_functional_account_name"] = name
        logger.info("clouddb: Password Safe functional account %r created (id=%s) db_id=%s",
                    name, fa_id, row.id)
    except Exception as exc:
        logger.warning("clouddb: functional-account creation failed db_id=%s (non-fatal): %s",
                       row.id, exc)

    try:
        from . import secrets_backend_service
        secret_doc = json.dumps({
            "engine": row.engine,
            "host": row.private_host,
            "port": row.port,
            # This document records the ADMIN credential, so it must carry the
            # catalog that credential actually connects to — the same one the tunnel
            # targets. The raw tf db_name was wrong for ("sqlserver", "aws"), whose
            # var set omits db_name: it stored an empty database on an otherwise
            # usable credential record.
            "database": connection_db_name(row, tf_variables),
            "username": admin_username,
            "password": admin_password,
        })
        ref = await _to_thread(
            secrets_backend_service.write_bt_secrets_safe, name, secret_doc)
        stash["bt_secret_ref"] = ref
        logger.info("clouddb: Secrets Safe secret stored at %r db_id=%s", ref, row.id)
    except Exception as exc:
        logger.warning("clouddb: Secrets Safe write failed db_id=%s (non-fatal): %s",
                       row.id, exc)

    if stash:
        job = db.query(Job).filter(Job.id == job_id).first()
        if job is not None:
            meta = job.metadata_dict or {}
            meta.update(stash)
            job.metadata_dict = meta
            db.commit()


# ── Optional Password Safe DB onboarding (AWS / Azure / GCP, opt-in) ──────────

def _dbops_audience(row: CloudDatabase, db=None) -> str:
    """Address field 4 for a GCP ``cloud-run`` managed system, or ``""``.

    Resolution order, and the order is the whole point:

    1. The **dashboard-deployed DB-Ops service in this database's own region**, as
       recorded on its ``CloudFunction`` row. Needs a session, so callers that have
       one pass it.
    2. ``clouddb_ps_gcp_dbops_audience`` — the flat config key, for a service the
       operator deployed, or one behind a custom domain / Private Service Connect.

    The instinct is to let the explicit config key win, and that instinct is the trap
    this repo has already been bitten by (see the note on the key in config.py). A
    flat key answers "which service" globally, but a Cloud Run service on Direct VPC
    egress is REGION-LOCKED. An operator who sets the key for a us-east1 service and
    then onboards a database in europe-west1 would address every rotation for it at a
    service that cannot reach the instance — and a rotation that times out may already
    have applied the change. A per-region recorded fact must beat a global setting.
    """
    if db is not None:
        try:
            from . import clouddb_dbops_service
            recorded = clouddb_dbops_service.audience_for_region(db, row.region or "")
        except Exception as exc:
            # Never let this be the thing that breaks onboarding: the fallback below
            # is exactly the behaviour that shipped before the service existed.
            logger.warning("dbops audience lookup failed for %s: %s", row.id, exc)
            recorded = ""
        if recorded:
            return recorded
    return _cfg("clouddb_ps_gcp_dbops_audience")


def _ps_db_onboarding_enabled(row: CloudDatabase, db=None) -> bool:
    """Gate for the full Password Safe DB onboarding: the Password Safe OAuth
    client configured, the operator opt-in flag set, and a supported cloud —
    AWS (SSM plugin), Azure (Run Command plugins, unless the Azure method is set to
    "off") or GCP (Cloud SQL plugins on the data-api channel, off by default). When
    off, the DB still provisions and the legacy admin-credential staging runs instead."""
    if not (_pscli_configured()
            and config_service.get_bool("clouddb_ps_onboarding_enabled", False)):
        return False
    if row.cloud == "aws":
        return True
    if row.cloud == "azure":
        return (config_service.get("passwordsafe_azure_db_registration_method")
                or "runcommand").lower() != "off"
    if row.cloud == "gcp":
        if (config_service.get("passwordsafe_gcp_db_registration_method")
                or "off").lower() == "off":
            return False
        if row.engine not in _GCP_CHANNEL_DEFAULTS:
            return False
        # The cloud-run channel talks to a Cloud Run service inside the VPC, and the
        # managed-system address carries that service's audience. The dashboard can now
        # DEPLOY that service itself (clouddb_dbops_service) — one per region — so
        # either a deployed service in this row's region or the config-key override
        # satisfies this. With neither there is no address to build, so the channel is
        # off rather than broken.
        channel = _gcp_channel(row.engine)
        if channel == "cloud-run" and not _dbops_audience(row, db):
            return False
        # data-api + SQL Server needs the address's fasecret= option, and there is no
        # sensible default for it: with no IAM database authentication the Data API has
        # to be given the functional account's password out of Secret Manager. Off
        # rather than broken, exactly as the cloud-run audience is above — an address
        # with an empty fasecret= is refused by the plugin's own pre-flight, and finding
        # that out from a rotation failure is the outcome this gate exists to avoid.
        if (channel == "data-api" and not _iam_db_auth(row.engine, channel)
                and not _dbgcp_fa_secret_available(row)):
            return False
        return True
    return False



# Engines each cloud's plugin set can actually manage, as a STRUCTURAL fact. GCP used to
# restrict this to postgres+mysql because Cloud SQL for SQL Server has no IAM database
# authentication and the data-api channel would have needed the functional account's
# password mirrored into Secret Manager. The cloud-run channel removes that: the
# credential travels in the request body and Password Safe stays the sole authority. So
# SQL Server is now a CONFIGURATION question — is the Cloud Run service deployed and its
# audience known? — which _ps_db_onboarding_enabled answers, not this function.
_PS_ONBOARDING_ENGINES: dict = {}


# Which plugin channel drives each GCP engine. These are the plugin's own recommended
# defaults: postgres/mysql on data-api (zero infrastructure, and under IAM database auth
# zero stored secrets), sqlserver on cloud-run (no IAM database auth exists for it, so
# data-api would need Secret Manager as a second authority for the credential). An
# operator can override with clouddb_ps_gcp_channel.
_GCP_CHANNEL_DEFAULTS = {"postgres": "data-api", "mysql": "data-api",
                         "sqlserver": "cloud-run"}
_GCP_CHANNELS = ("data-api", "cloud-run")


def _gcp_channel(engine: str) -> str:
    """The plugin channel to drive for ``engine`` on GCP.

    ``clouddb_ps_gcp_channel`` is ``auto`` (per-engine default above) or an explicit
    channel.

    ``admin-api`` is a third channel the plugin implements and ``ps_resource_service``
    validates, but the dashboard does not EMIT it, and that is a considered choice
    rather than a gap: it needs ``cloudsql.users.update``, which among predefined roles
    lives only in the very broad ``roles/cloudsql.admin`` (against
    ``roles/cloudsql.instanceUser`` for data-api), it performs no database login at all
    so Verify proves only the GCP identity, and it reaches only the instance's user
    REGISTRY — a principal created inside the database with ``CREATE ROLE`` can be
    invisible to it.

    An unrecognised value is logged rather than silently swapped for the default. A
    channel name that parses everywhere else in the stack and then quietly does not
    apply is how an operator concludes a setting is broken."""
    choice = (_cfg("clouddb_ps_gcp_channel") or "auto").strip().lower()
    if choice in _GCP_CHANNELS:
        return choice
    default = _GCP_CHANNEL_DEFAULTS.get(engine, "data-api")
    if choice and choice != "auto":
        logger.warning(
            "clouddb: clouddb_ps_gcp_channel=%r is not a channel the dashboard can "
            "build an address for (%s) — using %r for engine %r. 'admin-api' is a valid "
            "plugin channel but is not emitted here; see _gcp_channel.",
            choice, "/".join(_GCP_CHANNELS), default, engine)
    return default




def _ps_onboarding_opted(meta: dict) -> bool:
    """The per-database Password Safe choice recorded on the provisioning job.

    Absent means "follow the configured default", which is simply the capability flag —
    i.e. exactly the behaviour before the provision form offered a checkbox. Resolved
    HERE, at apply time, rather than at provision time, so the answer reflects the
    settings as they are when the work actually runs."""
    opted = (meta or {}).get("register_in_passwordsafe")
    return True if opted is None else bool(opted)


def _managed_user_name(db_id: str) -> str:
    """A safe, per-database DB identifier for the dedicated managed user
    (letter-led, ``[A-Za-z0-9_]`` — see cloud_db_sql_service._IDENT_RE)."""
    return f"psafe_{db_id.replace('-', '')[:12]}"


def _fa_db_user_name(db_id: str) -> str:
    """The dedicated per-database login Password Safe's functional account signs in AS,
    on the one path where the dashboard owns both halves of that credential (GCP Cloud
    SQL SQL Server on ``cloud-run`` in "create" mode -- see
    :func:`_create_db_managed_user_gcp`).

    Derived from :func:`_managed_user_name` rather than spelled independently, so the
    pair cannot drift and ``sys.sql_logins`` reads as "the managed account and its
    rotator". The managed name is always exactly 18 characters and this one always 21,
    so the two sets are disjoint BY LENGTH for every db_id -- a stronger guarantee than
    "the prefixes differ", which a later tidy-up of either prefix could quietly break.

    Deliberately NOT a bare ``psfa_`` prefix: that is the convention for the accounts an
    operator creates by hand in "reference" mode (``psfa_pg``, ``psfa_mssql``), and a
    dashboard-owned login that looks like one of those invites someone to point the
    reference-mode config key at it."""
    return f"{_managed_user_name(db_id)}_fa"


# ── Moved to clouddb_fa_sql.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_fa_sql import (  # noqa: E402,F401
    _apply_fa_grant_gcp,
    _create_db_managed_user_gcp,
    _dbgcp_fa_secret_available,
    _derived_iam_db_user,
    _fa_discovery_grant_statement,
    _fa_grant_statement,
    _fa_login_password,
    _fa_login_statement,
    _fa_secret_resource_name,
    _fa_secret_version_configured,
    _grant_secret_id,
    _iam_db_user_to_register,
    _observed_iam_db_user,
    _ps_fa_mode,
    _report_fa_db_prereqs,
    _stage_fa_secret_gcp,
)


async def _drop_dedicated_fa_login(*, row: CloudDatabase, meta: dict) -> str:
    """Drop the functional account's dedicated database login on a DEREGISTER, and
    retire its stored password with it. Returns a sentence for the caller's job-log
    line, or ``""`` when there is no such login.

    The counterpart of :func:`_fa_login_password`, and only reachable where the
    dashboard minted both halves: GCP Cloud SQL SQL Server on ``cloud-run``. Nothing
    equivalent is needed on a DECOMMISSION -- the login dies with the instance, which is
    also why the ``psafe_*`` managed user has no drop there.

    **Only ever the login this dashboard created.** A recorded ``fa_db_user`` is the
    built-in admin on the ``data-api`` channel and the rotator IAM principal under IAM
    database authentication, so the name is checked against
    :func:`_fa_db_user_name` rather than trusted -- dropping either of the others would
    be the dashboard deleting a principal it does not own, one of them the instance's
    own administrator.

    **Runs AFTER the Password Safe teardown, and is non-fatal.** After, because dropping
    the login first would leave a live managed system signed in as a principal that no
    longer exists if the teardown then failed. Non-fatal, because the deregister's own
    job is already done by that point: raising would fail a job whose Password Safe work
    succeeded, and the retry is not available either -- ``run_ps_register`` refuses a
    second deregister with "no Password Safe onboarding recorded", the onboarding having
    just been removed. So a failure is reported with the statement to paste, which is
    the one form of it an operator can act on.

    **The stored password is deleted only if the drop succeeded.** It is dead the moment
    the login is, but while the login survives that key is the only record of its
    credential anywhere -- Password Safe's copy went with the functional account.
    """
    from . import cloud_db_sql_service as sql
    recorded = (meta.get("ps_db_fa_db_user") or "").strip()
    if row is None or row.cloud != "gcp" or recorded != _fa_db_user_name(row.id):
        return ""
    manual = "; ".join(sql._mssql_drop_login(user=recorded))
    project = (meta.get("ps_db_fa_sm_project") or _cfg("gcp_project")
               or _cfg("gcp_project_id"))
    instance = row.instance_id
    if not project or not instance:
        return (f" The functional account's dedicated login {recorded!r} could NOT be "
                f"dropped: this onboarding recorded no project ({project!r}) or instance "
                f"({instance!r}) to reach. Drop it as an admin: {manual}")
    try:
        from . import gcp_service
        existed = await gcp_service.delete_cloudsql_user(project, instance, recorded)
    except Exception as exc:
        logger.warning("clouddb: dropping the dedicated functional-account login %r on "
                       "%s failed: %s", recorded, instance, exc)
        return (f" The functional account's dedicated login {recorded!r} could NOT be "
                f"dropped ({exc}). Password Safe's copy of its password went with the "
                f"functional account, so this login can no longer be used or rotated — "
                f"drop it as an admin: {manual}")
    config_service.delete(f"clouddb/{row.id}/psfa")
    logger.info("clouddb: dropped the dedicated functional-account login %r on %s "
                "db_id=%s (existed=%s)", recorded, instance, row.id, existed)
    return (f" The functional account's dedicated login {recorded!r} was dropped too."
            if existed else
            f" The functional account's dedicated login {recorded!r} was already gone.")


async def _create_db_managed_user(db: Session, *, row: CloudDatabase,
                                  log_job_id: str, engine: str,
                                  tf_variables: dict) -> dict:
    """Create the dedicated managed DB user from the admin credential by running
    the DB client on the shared Gateway host over AWS SSM. Returns the onboarding
    context (managed user + password, jump host id, region, db name, admin user,
    client image). Raises on failure so the caller falls back to admin staging.

    ``log_job_id`` is named for the only thing any of the three builders does with a
    job: append operator-facing lines. It is NOT where anything is stashed, and it is
    deliberately not called ``job_id`` — under that name the post-hoc registration path
    handed all three the PROVISIONING job (the one it stashes ids on) and every remedy
    they printed landed on a job nobody reopens."""
    from . import aws_service, jumpoint_host_service
    from . import cloud_db_sql_service as sql
    region = _row_region(row)
    host_id = await jumpoint_host_service.ensure_jumpoint_host(row.cloud, region)
    if not host_id:
        raise CloudDatabaseError(
            "no SSM jump host available — the shared Gateway host must be up to run "
            "the DB client (check aws_ecs_docker_deploy_key + gateway config)")
    admin_username = (tf_variables.get("master_username")
                      or tf_variables.get("administrator_login") or "dbadmin")
    admin_password = (config_service.get(f"clouddb/{row.id}/admin")
                      or tf_variables.get("master_password") or "")
    # Admin-session catalog. For sqlserver this is doubly required: the statement
    # is CREATE LOGIN (server-level), and cloud_db_sql_service._mssql_command
    # hardcodes `-d master` anyway, so any other value here would be discarded.
    db_name = connection_db_name(row, tf_variables)
    managed_user = _managed_user_name(row.id)
    managed_pw = sql.generate_password()
    image = sql.resolve_client_image(
        engine, _cfg(f"clouddb_db_client_image_{engine}"))
    port = row.port or sql.default_port(engine)
    # Make the jump host plugin-ready. A separate SSM call from the onboard batch, as
    # on Azure, so a staging failure is distinguishable from a managed-user failure.
    # The warning is driven by the CONFIG, not by an empty command list: prep is no
    # longer key material alone (SQL Server installs the native client), so "nothing
    # to send" and "no key material to send" stopped being the same condition.
    if engine not in _PS_NATIVE_ENGINES and not (
            _cfg("clouddb_ps_ssm_plugin_private_key")
            and _cfg("clouddb_ps_ssm_key_directory")):
        logger.warning("clouddb: clouddb_ps_ssm_plugin_private_key / "
                       "clouddb_ps_ssm_key_directory is blank — NOT staging plugin key "
                       "material on the jump host; the first AWS rotation will fail to "
                       "decrypt unless you placed it there by hand")
    # A native engine has no SSM plugin to make ready: the client image is all it runs.
    prep = [] if engine in _PS_NATIVE_ENGINES else _ssm_jump_prep_commands(engine, image)
    if prep:
        # Longer timeout when the engine's client is a package install (SQL Server
        # pulls Microsoft's RHEL feed); the key drop alone is five instant commands.
        prep_timeout = 600 if (not image and _SSM_CLIENT_INSTALL.get(engine)) else 120
        prep_res = await aws_service.ssm_send_command(region, host_id, prep,
                                                     timeout=prep_timeout)
        if prep_res.get("status") != "Success" or int(prep_res.get("response_code", -1)) != 0:
            raise CloudDatabaseError(
                f"jump-host plugin prep failed (status={prep_res.get('status')}, "
                f"rc={prep_res.get('response_code')}): {_run_detail(prep_res)}")
        logger.info("clouddb: prepped jump host %s db_id=%s (engine=%s)",
                    host_id, row.id, engine)
    cmds = sql.onboard_commands(
        engine, host=row.private_host, port=port,
        database=db_name, admin_user=admin_username, admin_password=admin_password,
        managed_user=managed_user, managed_password=managed_pw, client_image=image,
        # SQL Server's managed offerings are not interchangeable and the flavor decides
        # whether the login needs a contained user as well. Read from the adapter
        # service's map rather than a second copy of it here.
        flavor=cloud_db_adapter_service.flavor_for(engine, row.cloud))
    result = await aws_service.ssm_send_command(region, host_id, cmds, timeout=300)
    if result.get("status") != "Success" or int(result.get("response_code", -1)) != 0:
        raise CloudDatabaseError(
            f"managed-user creation on the jump host failed "
            f"(status={result.get('status')}, rc={result.get('response_code')}): "
            f"{_run_detail(result)}")
    logger.info("clouddb: managed DB user %r created (or reset to this run's password) "
                "via SSM on %s db_id=%s", managed_user, host_id, row.id)
    return {"managed_user": managed_user, "managed_pw": managed_pw, "jump_host_id": host_id,
            "region": region, "db_name": db_name, "admin_username": admin_username,
            "client_image": image, "port": port}


def _run_detail(res: dict) -> str:
    """The reportable tail of an ssm_send_command / vm_run_command result.

    Never returns "", because a failure message that ends at the colon is the one
    shape an operator cannot act on or even search for — it says a remote script
    failed and then declines to say anything else."""
    return ((res.get("stderr") or res.get("stdout") or "").strip()[:400]
            or "the remote command returned no output")


def _plugin_key_drop_commands(kdir: str, private_key: str, passphrase: str) -> list:
    """Shell commands that drop the plugin RSA key material into ``kdir`` (dir 700,
    files 600) so a custom plugin can decrypt the RSA-wrapped login password.

    Shared by both clouds. The key and passphrase are base64-encoded here and decoded
    on the host, so no PEM newline or quote ever hits the shell literally."""
    import base64
    b64key = base64.b64encode(private_key.encode()).decode()
    b64pass = base64.b64encode(passphrase.encode()).decode()
    return [
        f"mkdir -p {kdir}",
        f"chmod 700 {kdir}",
        f"printf '%s' '{b64key}' | base64 -d > {kdir}/private.pem",
        f"printf '%s' '{b64pass}' | base64 -d > {kdir}/passphrase.txt",
        f"chmod 600 {kdir}/private.pem {kdir}/passphrase.txt",
    ]


# The one DB client the shared Gateway host needs installed, for the one engine with
# no client image to run: there is no sqlcmd container (see
# cloud_db_sql_service._ENGINE), so SQL Server onboarding invokes the native binary.
# PostgreSQL and MySQL still run postgres:16 / mysql:8.4 as a ``docker run`` and
# install nothing — this host is shared with the gateway workload, so it gets a
# package only where a container cannot do the job.
#
# dnf, not apt: the host is the ECS-optimized AL2023 AMI
# (jumpoint_host_service), so it takes Microsoft's RHEL 9 feed rather than the Ubuntu
# one the Azure jump VM uses. The path is cloud_db_sql_service.SQLCMD_PATH — spelled
# out here, as in _AZURE_CLIENT_INSTALL, because this dict is built at import time and
# this module imports that one function-locally.
_SSM_CLIENT_INSTALL = {
    "sqlserver": [
        "[ -x /opt/mssql-tools18/bin/sqlcmd ] || { "
        "rpm --import https://packages.microsoft.com/keys/microsoft.asc; "
        "curl -fsSL https://packages.microsoft.com/config/rhel/9/prod.repo "
        "-o /etc/yum.repos.d/mssql-release.repo; "
        "ACCEPT_EULA=Y dnf install -y mssql-tools18; }",
    ],
}


def _ssm_jump_prep_commands(engine: str = "", client_image: str = "") -> list:
    """Commands (run as root on the shared Gateway host over SSM) that make it ready
    for the "{engine} SSM Custom Plugin": drop the plugin RSA key material where the
    plugin reads it, and install the native DB client when this engine has no client
    image to run. The AWS counterpart of :func:`_azure_jump_prep_commands`.

    ``client_image`` is the effective image for ``engine``: a non-empty one means the
    container path is in use, so nothing is installed.

    Key material FIRST, install second, verification last. Azure's prep learned the
    hard way that a client install ahead of the key drop puts an external Microsoft
    repo on the critical path of the one step a rotation cannot do without; and the
    verification tail is what makes a failed install loud — AWS-RunShellScript reports
    the script's last exit code, so a mid-script stumble would otherwise be masked and
    only surface as the managed-user step's "sqlcmd: not found".

    Returns ``[]`` when there is nothing to do; the caller logs an absent key drop,
    because that is a failure which only ever surfaces at the first rotation."""
    cmds: list = []
    priv = _cfg("clouddb_ps_ssm_plugin_private_key")
    kdir = _cfg("clouddb_ps_ssm_key_directory")
    if priv and kdir:
        cmds += _plugin_key_drop_commands(
            kdir.rstrip("/"), priv, _cfg("clouddb_ps_ssm_plugin_passphrase"))
    if not client_image and _SSM_CLIENT_INSTALL.get(engine):
        cmds += _SSM_CLIENT_INSTALL[engine]
        # Names the remedy, because this string is the whole of what the operator sees
        # (jobs surface error_message only).
        cmds.append(
            "[ -x /opt/mssql-tools18/bin/sqlcmd ] || { echo 'sqlcmd 18 is not "
            "installed at /opt/mssql-tools18/bin/sqlcmd on the shared gateway host "
            "and the mssql-tools18 install above failed (check the host can reach "
            "packages.microsoft.com); "
            "alternatively set clouddb_db_client_image_sqlserver to a mirrored image "
            "carrying sqlcmd 18 at that path to use the container client instead' "
            ">&2; exit 1; }")
    return cmds


_AZURE_CLIENT_INSTALL = {
    "postgres": ["command -v psql >/dev/null 2>&1 || "
                 "{ apt-get update && apt-get install -y postgresql-client; }"],
    "mysql": ["command -v mysql >/dev/null 2>&1 || "
              "{ apt-get update && apt-get install -y mysql-client; }"],
    "sqlserver": [
        "[ -x /opt/mssql-tools18/bin/sqlcmd ] || { "
        "curl -fsSL https://packages.microsoft.com/keys/microsoft.asc -o /etc/apt/trusted.gpg.d/microsoft.asc; "
        "curl -fsSL https://packages.microsoft.com/config/ubuntu/22.04/prod.list -o /etc/apt/sources.list.d/mssql-release.list; "
        "apt-get update; ACCEPT_EULA=Y apt-get install -y mssql-tools18 unixodbc-dev; }"],
}


def _azure_jump_prep_commands(engine: str = "") -> list:
    """Shell commands (run as root on the jump VM over Azure Run Command) that make
    it plugin-ready: ensure the native DB client THIS engine's plugin invokes is
    installed — idempotent, so an already-prepped or fresh (cloud-init) VM is a fast
    no-op, and a reused VM the head start missed gets it — and drop the plugin RSA
    key material to /root/psplugin so the "{engine} Azure Run Command Plugin" can
    decrypt the RSA-wrapped login password.

    Only this engine's client, because the script runs under ``set -e`` on a SHARED
    VM: installing all three made a PostgreSQL onboarding depend on the SQL Server
    toolchain — an external Microsoft apt repo, a GPG key and an EULA — and a
    stumble anywhere in that leg aborted the run before the key material was even
    staged. No engine named (no caller does that today) keeps the old all-three
    behaviour, matching the fresh-VM cloud-init head start.

    For SQL Server the install is no longer just a head start for the plugin: the
    onboarding's OWN managed-user step invokes this same
    /opt/mssql-tools18/bin/sqlcmd (there is no sqlcmd container image to run — see
    cloud_db_sql_service._ENGINE), so this leg failing now fails the registration
    outright rather than deferring the pain to the first rotation."""
    cmds = list(_AZURE_CLIENT_INSTALL.get(engine) or
                [c for e in ("postgres", "mysql", "sqlserver")
                 for c in _AZURE_CLIENT_INSTALL[e]])
    priv = config_service.get("clouddb_ps_azure_plugin_private_key") or ""
    if priv:
        cmds += _plugin_key_drop_commands(
            "/root/psplugin", priv,
            config_service.get("clouddb_ps_azure_plugin_passphrase") or "")
    else:
        # Historically silent, and the single worst trap in this feature: prep reports
        # success, the DB provisions, the managed system registers, and only the first
        # rotation fails, with nothing in the job pointing here.
        logger.warning("clouddb: clouddb_ps_azure_plugin_private_key is blank — NOT "
                       "staging plugin key material on the jump VM; the first Azure "
                       "rotation will fail to decrypt")
    return cmds


async def _create_db_managed_user_azure(db: Session, *, row: CloudDatabase,
                                        log_job_id: str, engine: str,
                                        tf_variables: dict) -> dict:
    """Azure counterpart of :func:`_create_db_managed_user`: prep the shared
    ``clouddb-jumpoint`` VM for the plugin (native clients + RSA key material) and
    create the dedicated managed DB user from the admin credential by running the DB
    client there over Azure VM Run Command. Returns the onboarding context. Raises
    on failure so the caller falls back to admin staging."""
    from . import azure_service, jumpoint_host_service
    from . import cloud_db_sql_service as sql
    # The DATABASE's own region first, and the resource group resolved FROM it — the
    # flat `azure_resource_group` is the default region's, and both clouddb jump VMs
    # carry the SAME name, so a flat group silently addresses the default region's VM.
    # Proven live 2026-09-02: a westus2 MySQL onboarding ran its client on the centralus
    # jumpoint and failed with "Unknown MySQL server host … (-2)" — the database's
    # private DNS zone and VNet only exist in its own region. `rg` also rides into the
    # plugin address that _onboard_ps_managed_systems registers, so the same slip aims
    # every later rotation at the wrong VM as well.
    region = _row_region(row)
    host = await jumpoint_host_service.ensure_jumpoint_host(row.cloud, region)
    if not host:
        raise CloudDatabaseError(
            "no Azure jump VM available — the shared clouddb-jumpoint VM must be up to "
            "run the DB client (check azure_aci_deploy_key + azure_jumpoint_subnet_id)")
    # Resolved by the gateway service, not here: it owns where it PUT the VM, and its
    # location normalisation is part of that answer.
    rg = jumpoint_host_service.azure_host_resource_group(region)
    admin_username = (tf_variables.get("administrator_login")
                      or tf_variables.get("master_username") or "dbadmin")
    admin_password = (config_service.get(f"clouddb/{row.id}/admin")
                      or tf_variables.get("administrator_password") or "")
    # Admin-session catalog. For sqlserver this is doubly required: the statement
    # is CREATE LOGIN (server-level), and cloud_db_sql_service._mssql_command
    # hardcodes `-d master` anyway, so any other value here would be discarded.
    db_name = connection_db_name(row, tf_variables)
    managed_user = _managed_user_name(row.id)
    managed_pw = sql.generate_password()
    image = sql.resolve_client_image(
        engine, _cfg(f"clouddb_db_client_image_{engine}"))
    port = row.port or sql.default_port(engine)
    # Make the jump VM plugin-ready (clients + key material). Longer timeout: a first
    # run on a VM the cloud-init head start missed installs packages.
    prep = _azure_jump_prep_commands(engine)
    prep_res = await azure_service.vm_run_command(rg, host, prep, timeout=600)
    if prep_res.get("status") != "Success":
        raise CloudDatabaseError(
            f"jump-VM plugin prep on {rg}/{host} ({region}) failed "
            f"(status={prep_res.get('status')}, "
            f"rc={prep_res.get('response_code')}): {_run_detail(prep_res)}")
    cmds = sql.onboard_commands(
        engine, host=row.private_host, port=port,
        database=db_name, admin_user=admin_username, admin_password=admin_password,
        managed_user=managed_user, managed_password=managed_pw, client_image=image,
        # azure_sql for SQL Server, and it is load-bearing here rather than cosmetic: it
        # is what adds the contained USER in master without which the managed login
        # cannot open a session, so Password Safe could never rotate it.
        flavor=cloud_db_adapter_service.flavor_for(engine, row.cloud))
    result = await azure_service.vm_run_command(rg, host, cmds, timeout=300)
    if result.get("status") != "Success" or int(result.get("response_code", -1)) != 0:
        raise CloudDatabaseError(
            # Naming the VM, its resource group and the region is the whole remedy for
            # a cross-region mis-address: the DB client's own error ("Unknown MySQL
            # server host") is about DNS and cannot say which VM resolved it, which is
            # what made #726 read as a broken database.
            f"managed-user creation on jump VM {rg}/{host} ({region}) failed "
            f"(status={result.get('status')}, rc={result.get('response_code')}): "
            f"{_run_detail(result)}")
    logger.info("clouddb: managed DB user %r created via Azure Run Command on %s db_id=%s",
                managed_user, host, row.id)
    return {"managed_user": managed_user, "managed_pw": managed_pw, "jump_vm_name": host,
            "resource_group": rg, "region": region, "db_name": db_name,
            "admin_username": admin_username, "client_image": image, "port": port}


# ── Moved to clouddb_ps_onboarding.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_ps_onboarding import (  # noqa: E402,F401
    _DBSSM_ASSUME_ROLE_PLACEHOLDER,
    _FA_MODE_REFERENCE,
    _FA_NAME_SHAPES,
    _FA_PASSWORD_SHAPES,
    _PS_NATIVE_ENGINES,
    _PS_NATIVE_PLATFORM_DEFAULTS,
    _admit_instance_to_dbops,
    _dbssm_assume_role,
    _dbssm_fa_fields,
    _fa_db_login,
    _gcp_sa_key_segment,
    _iam_db_auth,
    _normalise_gcp_sa_key,
    _onboard_ps_managed_systems,
    _onboard_ps_pravault,
    _ps_native_workgroup_name,
    _ps_onboard_post_hoc,
    _record_ps_db_registration,
    _register_ps_native_db,
    _resolve_db_functional_account,
    _resolve_host_ip,
    _validate_referenced_fa_name,
    _warn_if_not_a_dbops_invoker,
    run_ps_register,
)


def _stash_on_job(db: Session, job_id: str, update: dict) -> None:
    """Merge ``update`` into a job's metadata and commit. The Password Safe onboarding
    calls this after EACH remote object it creates rather than once at the end, so a
    later failure can never strand an object with nothing recorded to remove it."""
    job = db.query(Job).filter(Job.id == job_id).first()
    if job is None:
        logger.warning("clouddb: job %s is gone — cannot record %s",
                       job_id, sorted(update))
        return
    meta = job.metadata_dict or {}
    meta.update(update)
    job.metadata_dict = meta
    db.commit()


# Generic terraform line → (pct, message) milestones for the DB job's progress bar
# (engine-agnostic phrases, since the resource type varies by cloud).
# Every needle is anchored on the "<address>: " separator terraform prints before the
# action, and the "still" rows come first. Both matter: "creating..." is a SUBSTRING of
# "still creating...", so the bare phrase matched every "Still creating" line and won on
# order, leaving the rows below it dead code -- a multi-minute create sat at the lower pct
# looking wedged (and a destroy never left it either). k8s_service._MILESTONES dodges this
# by spelling the resource out; these tables cannot (the resource varies by cloud/engine),
# so they anchor on the separator instead.
_DB_MILESTONES = [
    ("plan:",                  20, "Planning…"),
    (": still creating",       55, "Creating the database (this can take several minutes)…"),
    (": creating...",          40, "Creating the database…"),
    (": creation complete",    85, "Database created; brokering access…"),
    (": still destroying",     60, "Destroying the database…"),
    (": destroying...",        40, "Destroying the database…"),
    (": destruction complete", 90, "Cleaning up…"),
]


def _job_stream(job_id: str, start_pct: int, start_msg: str):
    """Build an async ``on_line`` callback for ``terraform.apply``/``destroy`` that
    streams each line to the job's Live Output + advances a coarse progress bar.
    The per-line ``broadcast_progress`` also heartbeats the job row, which the
    startup reconcile uses to distinguish a live job from a dead one."""
    from ..api.websocket import broadcast_progress
    state = {"pct": start_pct, "msg": start_msg}

    async def on_line(line: str) -> None:
        job_service.cancel_check(job_id, state)  # stop terraform if the job was cancelled
        low = line.lower()
        for needle, pct, msg in _DB_MILESTONES:
            if needle in low:
                state["pct"], state["msg"] = max(state["pct"], pct), msg
                break
        await broadcast_progress(job_id, state["pct"], state["msg"], log_line=line)

    return on_line


# Apply failures after which GCP may still be finishing (or have already finished) the
# Cloud SQL instance, leaving it created but ABSENT from Terraform state -- so it can be
# imported back instead of orphaned. Two distinct ways that happens:
#   * the create operation-wait error -- the google provider clears the resource id
#     (``d.SetId("")``) and drops the mid-create instance from state;
#   * an INTERRUPTED apply -- terraform caught a SIGINT/SIGTERM and shut down with the
#     create still in flight ("Interrupt received." / "Error: execution halted" /
#     "Error: Request cancelled"), so it never recorded the instance at all. GCP finishes
#     the create regardless and bills for it.
# Matching wide is cheap: the reclaim's first act is one label-guarded GET that returns
# immediately when the instance is absent or is not ours (see
# gcp_service._wait_sql_instance_runnable_sync), so a false positive costs a single HTTP
# call -- and only an instance carrying OUR clouddb-id label is ever adopted.
_GCP_RECLAIMABLE_APPLY_MARKERS = (
    "error waiting for create instance",
    "interrupt received",
    "execution halted",
    "request cancelled",
)


async def _reclaim_gcp_sql_instance(
    *, row: CloudDatabase, job_id: str, engine: str, tf_variables: dict, exc: Exception,
) -> Optional[dict]:
    """GCP-only self-heal for an apply that left a Cloud SQL instance created but out of
    Terraform state (:data:`_GCP_RECLAIMABLE_APPLY_MARKERS` lists the two ways). Left
    alone that instance is a billable orphan :func:`run_decommission` has to sweep, and
    its name is blocked for ~a week.

    Instead: poll GCP for the instance (guarded on our ``clouddb-id`` label) until it is
    RUNNABLE, ``terraform import`` it back into state, then re-apply to converge (create
    the database + user, read outputs). Returns the outputs dict on success, or ``None``
    when this is not a reclaimable failure or the instance cannot be reclaimed — the
    caller then fails the job as before."""
    if row.cloud != "gcp" or _is_atlas(row):
        return None
    low = str(exc).lower()
    if not any(m in low for m in _GCP_RECLAIMABLE_APPLY_MARKERS):
        return None
    from . import gcp_service
    project = (tf_variables.get("project")
               or _cfg("gcp_project") or _cfg("gcp_project_id"))
    name = tf_variables.get("identifier") or f"clouddb-{row.id[:8]}"
    logger.warning("clouddb apply: GCP apply failed with the create possibly in flight "
                   "for %s — checking whether GCP created the instance anyway", name)
    body = await gcp_service.wait_sql_instance_runnable(project, name, row.id)
    if not body:
        logger.warning("clouddb apply: %s not reclaimable (absent / not ours / not "
                       "RUNNABLE) — failing the provision", name)
        return None
    logger.warning("clouddb apply: %s is RUNNABLE despite the failed apply — importing "
                   "it into state and re-applying to converge", name)
    try:
        await terraform.import_resource(
            _deploy_dir(job_id), "google_sql_database_instance.this", f"{project}/{name}",
            env=terraform_provider_env.provider_env(row.cloud),
            template_dir=template_dir(engine, row.cloud), variables=tf_variables)
    except terraform.TerraformError as imp_exc:
        # An INTERRUPTED apply can have committed the instance to state before it was
        # stopped (the create-wait error never does — it always clears the id). Terraform
        # then refuses the import as "Resource already managed by Terraform", which means
        # state is already correct and the re-apply below is the only part still missing.
        # Without this the widened trigger would turn a recoverable interrupt into a
        # second, more confusing failure.
        if "already managed by terraform" not in str(imp_exc).lower():
            raise
        logger.info("clouddb apply: %s is already in state — skipping the import and "
                    "re-applying to converge", name)
    return await terraform.apply(
        _deploy_dir(job_id), tf_variables, template_dir=template_dir(engine, row.cloud),
        env=terraform_provider_env.provider_env(row.cloud),
        on_line=_job_stream(job_id, 40, "Reclaiming the created instance…"),
    )


# Create-time capacity stockouts, keyed by cloud: (error code the cloud embeds in
# the raw apply output, the tf variable naming the size that sold out, a sizing
# hint for the retry). Azure polls the create for many minutes before admitting
# CapacityNotAvailable ("Capacity is not available in this region/zone"), so the
# raw TerraformError is hundreds of plan/"Still creating…" lines with the one
# actionable line at the bottom. GCP is deliberately absent: its create-wait
# failure mode is handled by _reclaim_gcp_sql_instance, and Cloud SQL has
# no comparable stockout code to key on.
_DB_CAPACITY_STOCKOUTS = {
    "azure": ("Azure", "CapacityNotAvailable", "sku_name",
              "Burstable B-series SKUs stock out most often; a General Purpose "
              "SKU (e.g. GP_Standard_D2s_v3) usually has capacity."),
    "aws": ("AWS", "InsufficientDBInstanceCapacity", "instance_class",
            "Small burstable classes (db.t3.*) stock out most often; a larger "
            "class usually has capacity."),
}


def _distill_provision_failure(row: CloudDatabase, tf_variables: dict,
                               exc: Exception) -> str:
    """The ``set_failed`` string for a provision failure. The failed-job detail
    shows ``error_message`` ONLY, so a known failure must carry its cause and
    remedy here — and for a capacity stockout the raw TerraformError buries that
    one actionable line under the whole streamed apply (which the job's Live
    Output already persists verbatim). Unknown failures pass through unchanged.
    """
    if not isinstance(exc, terraform.TerraformError):
        return str(exc)
    sig = _DB_CAPACITY_STOCKOUTS.get(row.cloud)
    if not sig or sig[1].lower() not in str(exc).lower():
        return str(exc)
    cloud_name, code, size_var, hint = sig
    size = tf_variables.get(size_var) or "the requested size"
    region = row.region or "the requested region"
    return (
        f"{cloud_name} has no {size} capacity in {region} right now ({code}: a "
        f"capacity stockout on the cloud side, not a quota or configuration "
        f"problem). Delete this database — that also cleans up the failed create "
        f"attempt — then provision again with a different compute size, or in a "
        f"different region that has database networking configured. {hint} "
        f"The full Terraform output is in this job's Live Output."
    )


async def run_provision_apply(
    db: Session, *, db_id: str, job_id: str, engine: str, tf_variables: dict,
) -> None:
    """Background task: drive ``terraform apply`` for the engine module, fill the
    live fields on the ``CloudDatabase`` row, then broker the PRA tunnel so the
    private DB is reachable (Phase 2). Marks the job + row failed on apply error.
    Mocked in dev."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        logger.warning("clouddb apply: row %s vanished", db_id)
        return
    job_service.set_running(db, job_id)
    try:
        # The job's persisted tf_variables OMIT the master password — a secret is never
        # written to jobs.extra_data. Re-inject it from the secrets backend into the key
        # the engine module (and the downstream PRA tunnel + credential staging, which
        # read it back out of tf_variables) expect.
        #
        # get_fresh, not get: provision() wrote this key from the APP process moments
        # ago, and the runner claims the job within one POLL_INTERVAL (2s) — well inside
        # config_service's 5s cache TTL, which the supervisor pass keeps permanently
        # warm by re-reading worker_policy every poll. A cached read therefore returns
        # "" for a row that is certainly in app_config, most of the time.
        #
        # And an empty read must fail HERE. Skipping the injection (what this used to
        # do) handed terraform a var set with no master_password, so the apply died on
        # "No value for required variable" pointing at the module's variable block —
        # a missing-secret bug wearing a Terraform bug's clothes, and one that looked
        # like it belonged to whichever engine/region happened to draw the short straw.
        _pw_key = ("master_password" if _is_atlas(row) else
                   {"azure": "administrator_password", "oci": "admin_password"}.get(row.cloud, "master_password"))
        _pw = config_service.get_fresh(f"clouddb/{db_id}/admin")
        if not _pw:
            raise CloudDatabaseError(
                f"the admin credential for this database is unreadable: "
                f"config://clouddb/{db_id}/admin holds no value, so Terraform would run "
                f"with no {_pw_key}. It is minted once at provision and cannot be "
                f"re-derived — delete this database and provision a new one."
            )
        tf_variables[_pw_key] = _pw

        # An Atlas cluster's endpoint is public and admits only its access list, so the
        # gateway must be up BEFORE the apply: its egress IP is the list's /32. With no
        # gateway (PRA unconfigured) or no knowable IP, refuse now — before a billable
        # cluster exists that nothing could ever reach.
        if _is_atlas(row):
            if not _pra_configured():
                raise CloudDatabaseError(
                    "a MongoDB Atlas cluster is reachable only through the PRA gateway, "
                    "and PRA is not configured")
            from . import jumpoint_host_service
            placement: dict = {}
            await jumpoint_host_service.ensure_jumpoint_host(
                row.cloud, _row_region(row), placement=placement)
            egress_ip = placement.get("egress_ip")
            if not egress_ip:
                raise CloudDatabaseError(
                    f"the {row.cloud} gateway in {_row_region(row)} reported no egress IP, "
                    f"so the Atlas access list would admit nothing — check the gateway "
                    f"host has a public IP")
            tf_variables["access_cidrs"] = _atlas_access_cidrs(egress_ip)
            job_service.append_job_log(
                db, job_id, f"Atlas access list: {', '.join(tf_variables['access_cidrs'])}")

        # Kick the shared Gateway host EARLY (only when PRA is configured) so its
        # ~2-min boot overlaps the 5-10-min RDS apply instead of stacking after it.
        if _pra_configured() and not _is_atlas(row):
            try:
                from . import jumpoint_host_service
                await jumpoint_host_service.ensure_jumpoint_host(row.cloud, _row_region(row))
            except Exception as exc:
                logger.warning("clouddb: ensure gateway host (pre-apply) failed (non-fatal): %s", exc)

        # On-demand SSM interface endpoints for the AWS dbssm onboarding path so a
        # private-subnet target reaches the SSM control plane. Ref-counted; torn
        # down with the last EC2/DB. Independent of PRA. Best-effort.
        if row.cloud == "aws" and not _is_atlas(row):
            try:
                from . import ssm_endpoint_service
                await ssm_endpoint_service.ensure_ssm_endpoints(_row_region(row))
            except Exception as exc:
                logger.warning("clouddb: ensure SSM endpoints (pre-apply) failed (non-fatal): %s", exc)

        try:
            outputs = await terraform.apply(
                _deploy_dir(job_id), tf_variables, template_dir=template_dir(engine, row.cloud),
                env=_tf_env(row),
                on_line=_job_stream(job_id, 5, "Provisioning the database…"),
            )
        except terraform.TerraformError as exc:
            # GCP Cloud SQL self-heal: both the transient "Error waiting for Create
            # Instance" and an interrupted apply can leave the instance created but out
            # of state. Try to reclaim it via import + re-apply rather than failing and
            # leaving a billable orphan.
            outputs = await _reclaim_gcp_sql_instance(
                row=row, job_id=job_id, engine=engine, tf_variables=tf_variables, exc=exc)
            if outputs is None:
                raise
        row.instance_id = str(outputs.get("instance_id") or "")
        row.private_host = str(outputs.get("private_host") or "")
        if outputs.get("project_id"):
            # The Atlas cluster's own project — what Entitle's Atlas integration is
            # scoped to, and which a post-hoc Register reads back from here — and its
            # replica set, which a Config Management run needs to find the primary.
            _pj = db.query(Job).filter(Job.id == job_id).first()
            if _pj is not None:
                _pm = _pj.metadata_dict or {}
                _pm["atlas_project_id"] = str(outputs.get("project_id"))
                _pm["atlas_replica_set"] = str(outputs.get("replica_set") or "")
                _pj.metadata_dict = _pm
        if outputs.get("port"):
            row.port = int(outputs["port"])
        row.status = "available"
        db.commit()

        # Where it lives, so a cloud Config route can send its runs to an agent. Never
        # fails the provision: an unrecorded database simply stays on the remote worker.
        from . import clouddb_network
        await clouddb_network.record_on_provision(
            db, row, log=lambda line: job_service.append_job_log(db, job_id, line))

        # Optional Password Safe DB onboarding (AWS / Azure / GCP, opt-in). Create
        # the dedicated managed user FIRST so the tunnel/vault injects it, then let PS
        # own its rotation. Any failure falls back to the legacy admin staging. The
        # three clouds reach the private DB differently: AWS runs the client on the ECS
        # gateway over SSM, Azure on the jump VM over Run Command, and GCP not at all —
        # it uses the Cloud SQL Admin API, which needs no network path.
        #
        # Two gates, and they answer different questions: _ps_db_onboarding_enabled is
        # "is this deployment set up for it", _ps_onboarding_opted is "did the operator
        # ask for it on THIS database" (absent → yes, see there). The choice covers THIS
        # onboarding only — the legacy admin-credential staging in the else branch is a
        # separate thing on its own gate (pscli), and quietly switching it off here would
        # make a checkbox labelled "managed system + managed account" do more than it says.
        _ps_job = db.query(Job).filter(Job.id == job_id).first()
        _ps_choice = _ps_onboarding_opted((_ps_job.metadata_dict or {}) if _ps_job else {})
        onboard_ctx = None
        # _ps_ineligible_reason too: the button and the API pre-flight consult it, and
        # without it here an engine no plugin covers (Oracle on RDS) would reach the SQL
        # builders, fail, and log a fallback warning on every provision.
        if (row.private_host and _ps_choice and _ps_ineligible_reason(row) is None
                and _ps_db_onboarding_enabled(row, db)):
            try:
                if row.cloud == "azure":
                    onboard_ctx = await _create_db_managed_user_azure(
                        db, row=row, log_job_id=job_id, engine=engine,
                        tf_variables=tf_variables)
                elif row.cloud == "gcp":
                    onboard_ctx = await _create_db_managed_user_gcp(
                        db, row=row, log_job_id=job_id, engine=engine,
                        tf_variables=tf_variables)
                else:
                    onboard_ctx = await _create_db_managed_user(
                        db, row=row, log_job_id=job_id, engine=engine,
                        tf_variables=tf_variables)
            except Exception as exc:
                logger.warning("clouddb: PS managed-user creation failed db_id=%s "
                               "(falling back to admin staging): %s", db_id, exc)
                # The fallback keeps the database reachable (the tunnel is brokered
                # with the admin credential), but it must be visible on the job page —
                # a warning only in the app log is invisible to the operator who
                # ticked the box.
                job_service.append_job_log(
                    db, job_id,
                    f"Password Safe managed-user creation failed — the tunnel keeps "
                    f"the admin credential and onboarding was skipped: {exc}. Use "
                    f"'Register in Password Safe' on the Databases page to retry.")
                onboard_ctx = None

        # Phase 2: broker the PRA tunnel (only when PRA is configured + we have a host).
        # With PS onboarding active, inject the managed user; otherwise the admin cred.
        if row.private_host and _pra_configured():
            override = (onboard_ctx["managed_user"], onboard_ctx["managed_pw"]) if onboard_ctx else None
            await _broker_tunnel(db, row=row, job_id=job_id, engine=engine,
                                 tf_variables=tf_variables, override_cred=override)

        if onboard_ctx:
            # Full Password Safe onboarding (managed systems + accounts + PRA Vault sync).
            # A failure here FAILS the job. It shipped once as best-effort: the managed-
            # system create was rejected ("The field 'IPAddress' is required.") and the
            # job page said completed — the operator opted in, got no Password Safe
            # artifacts, and only a mid-log line said so. This branch has no fallback,
            # so a green job here is simply false. The ROW stays "available": the
            # database exists and the tunnel is brokered, and run_ps_register — the
            # remedy — refuses any row that is not.
            try:
                await _onboard_ps_managed_systems(
                    db, row=row, job_id=job_id, engine=engine, tf_variables=tf_variables, ctx=onboard_ctx)
            except Exception as exc:
                logger.warning("clouddb: PS managed-system onboarding failed db_id=%s: %s",
                               db_id, exc)
                raise CloudDatabaseError(
                    f"the database was created and is available, but Password Safe "
                    f"onboarding failed: {exc}. Fix the cause, then use 'Register in "
                    f"Password Safe' on the Databases page to finish onboarding — the "
                    f"database does not need to be re-provisioned.") from exc
        else:
            if not _ps_choice:
                logger.info("clouddb: Password Safe onboarding skipped for db_id=%s — the "
                            "provision opted out; the Databases page's Register in Password "
                            "Safe action onboards it later", db_id)
            # Legacy: stage the admin credential (functional account + Secrets Safe doc)
            # — independent of PRA (gated only on pscli_* config). Non-fatal.
            try:
                await _store_ps_credentials(db, row=row, job_id=job_id, tf_variables=tf_variables)
            except Exception as exc:
                logger.warning("clouddb credential staging failed db_id=%s (non-fatal): %s",
                               db_id, exc)

        # Register the DB as an Entitle integration (opt-in, non-fatal). Gated by
        # the global capability flag AND the per-build choice (on the job metadata).
        _job = db.query(Job).filter(Job.id == job_id).first()
        _reg_choice = bool((_job.metadata_dict or {}).get("register_in_entitle")) if _job else False
        if row.private_host and _reg_choice and _registration_enabled():
            # Two routes to Entitle, chosen by whether the NATIVE connector can
            # actually do just-in-time accounts for this engine. MySQL's assigns
            # persistent roles and never mints an account; SQL Server's needs
            # sysadmin, which managed flavors do not grant (and which
            # _entitle_ineligible_reason blocks outright). Both are served by a REST
            # adapter instead — a db_grant Cloud Function deployed beside the
            # database. Postgres keeps the native connector, which works.
            from . import cloud_db_adapter_service
            if cloud_db_adapter_service.adapter_required(engine):
                await _pair_adapter(db, row=row, engine=engine, job_id=job_id)
            else:
                await _register_entitle(db, row=row, engine=engine,
                                        tf_variables=tf_variables)

        job_service.set_completed(db, job_id)
        logger.info("clouddb apply complete db_id=%s host=%s tunnel=%s",
                    db_id, row.private_host, row.jump_item_id)
    except Exception as exc:
        # Only a failure BEFORE the database reached "available" demotes the row. After
        # that point (Password Safe onboarding, Entitle registration) the database is
        # real and usable, and the retry actions for those steps (run_ps_register,
        # run_entitle_register) refuse any row that is not "available" — demoting it
        # would lock the operator out of the very remedy the failure message names.
        if row.status != "available":
            row.status = "failed"
        db.commit()
        job_service.set_failed(db, job_id,
                               _distill_provision_failure(row, tf_variables, exc))
        logger.exception("clouddb apply failed db_id=%s: %s", db_id, exc)


# Password Safe DB onboarding teardown, as (managed-system state key, functional-account
# key, label) triples. PRA Vault first: it is the mirror, and removing the DB system
# first would leave the mirror pointing at nothing for the width of the teardown.
_PS_TEARDOWN_STEPS = (
    ("ps_pravault_registration_tf_state", "ps_pravault_functional_account_id", "PRA Vault"),
    ("ps_db_registration_tf_state", "ps_db_functional_account_id", "DB"),
)
# Everything else the onboarding records: context for the plugins and the ids an
# operator reads back. Nothing to delete remotely, so these are cleared once the
# managed systems they describe are gone.
_PS_CONTEXT_KEYS = (
    "ps_db_managed_user", "ps_db_jump_host_id", "ps_db_region", "ps_db_admin_username",
    "ps_db_client_image", "ps_db_name", "ps_db_system_id", "ps_db_account_id",
    "ps_pravault_system_id", "ps_pravault_account_id",
    "ps_db_functional_account_ref", "ps_pravault_functional_account_ref",
    "ps_db_fa_sm_resource", "ps_db_fa_sm_project", "ps_db_fa_db_user",
    "ps_db_fa_sa_key_names",
)


def _recorded_sa_key_names(meta) -> list:
    """The GCP service-account keys SA: mode minted for this database.

    Tolerates a bare string as well as a list: ``ps_db_fa_sa_key_names`` is metadata on a
    job row, which outlives any one release, and a row written by a build that recorded a
    single name must still be readable — the value it names is a live credential.
    """
    value = (meta or {}).get("ps_db_fa_sa_key_names")
    if isinstance(value, str):
        return [value] if value else []
    return [str(v) for v in (value or []) if v]


def _has_ps_onboarding(meta: dict) -> bool:
    """Whether a provisioning job's metadata records Password Safe objects to remove.

    A minted service-account key counts even though it is not a Password Safe object at
    all. SA: mode records it BEFORE the functional account exists — so an onboarding that
    died in between records nothing else, and without this the teardown would report
    "nothing to remove" and leave a live credential behind.
    """
    meta = meta or {}
    return bool(_recorded_sa_key_names(meta)) or any(
        meta.get(k) for step in _PS_TEARDOWN_STEPS for k in step[:2])


async def _teardown_ps_onboarding(db: Session, *, row: Optional[CloudDatabase],
                                  prov_job: Optional[Job], progress_job_id: str,
                                  progress: int = 50) -> list[str]:
    """Remove the Password Safe DB onboarding artifacts recorded on the provisioning
    job's metadata: each managed system (from its stored Terraform state) and then the
    functional account it used — in that order, because a managed system that still
    references a functional account blocks the account's delete.

    Shared by :func:`run_decommission`, where the database goes away too, and by the
    standalone Deregister in :func:`run_ps_register`, where it does not. That second
    caller is why each key is cleared INDIVIDUALLY, on the success of its own step: a
    key left behind after a successful removal has the next decommission destroy
    something that is already gone, and a key cleared after a FAILED removal is an
    object in the customer's Password Safe that nothing will ever retry.

    Only accounts the dashboard MINTED are deleted. In ``reference`` mode the id was
    stashed under ``ps_*_functional_account_ref`` — a key this loop never reads — so an
    operator-created functional account survives every teardown.

    Returns the error strings; empty means everything recorded was removed."""
    meta = (prov_job.metadata_dict or {}) if prov_job else {}
    if not _has_ps_onboarding(meta):
        # Say so, rather than returning in silence. A teardown that skips because nothing
        # was recorded is indistinguishable, in the job log, from one that had nothing to
        # do -- which is how an orphaned managed system goes unnoticed: the destroy log
        # shows only Terraform and the job still goes green. Observed live 2026-08-24.
        logger.info("clouddb: no Password Safe onboarding recorded on provision job %s "
                    "for db_id=%s - skipping PS teardown",
                    getattr(prov_job, "id", None), row.id if row is not None else "?")
        job_service.append_job_log(
            db, progress_job_id,
            "No Password Safe onboarding was recorded for this database, so there is "
            "nothing to remove. If it WAS onboarded, its managed system is orphaned and "
            "needs removing by hand.")
        return []
    db_id = row.id if row is not None else "?"
    errors: list[str] = []
    done: list[str] = []
    job_service.update_progress(db, progress_job_id, progress,
                                "Removing Password Safe managed systems…")
    from . import ps_resource_service, ps_api_service
    for state_key, fa_key, label in _PS_TEARDOWN_STEPS:
        state = meta.get(state_key)
        if state:
            try:
                await ps_resource_service.deregister(state)
                done.append(state_key)
                logger.info("clouddb %s managed system removed db_id=%s", label, db_id)
            except Exception as exc:
                errors.append(f"{label} managed system: {exc}")
                logger.warning("clouddb %s managed system removal for %s failed: %s",
                               label, db_id, exc)
                continue   # its functional account is still referenced — leave it
        fa = meta.get(fa_key)
        if fa:
            try:
                await ps_api_service.delete_functional_account(int(fa))
                done.append(fa_key)
                logger.info("clouddb %s functional account %s deleted db_id=%s",
                            label, fa, db_id)
            except Exception as exc:
                errors.append(f"{label} functional account: {exc}")
                logger.warning("clouddb %s functional-account delete for %s failed: %s",
                               label, db_id, exc)

    # The one context key with something to DELETE remotely: the regional secret
    # mirroring the functional account's database password on the data-api + SQL Server
    # path. Removed after the managed system, because the plugin reads it on every
    # rotation and deleting it first would break the last one. Best-effort and never
    # fatal — but noisy on failure, since what is left behind is a live credential.
    #
    # ``resource_id`` / ``ps_db_fa_sm_*``, not ``secret_id``, and the reason is the same
    # one gcp_service._write_regional_secret_sync spells out: this value is the secret's
    # NAME, the failure path has to log it so an operator knows which one to delete by
    # hand, and a name containing "secret" makes CodeQL's clear-text-logging query treat
    # it as the credential itself (py/clear-text-logging-sensitive-data). Naming it for
    # what it actually is beats suppressing a query that is right to be suspicious. The
    # credential never appears here at all.
    resource_id = meta.get("ps_db_fa_sm_resource")
    secret_gone = True
    if resource_id and "ps_db_registration_tf_state" in done:
        from . import gcp_service
        project = meta.get("ps_db_fa_sm_project") or _cfg("gcp_project")
        region = meta.get("ps_db_region") or ""
        secret_gone = bool(project and region) and await gcp_service.delete_regional_secret(
            project, region, resource_id)
        if not secret_gone:
            errors.append(
                f"the functional account's regional Secret Manager entry {resource_id} "
                f"in {region or '?'} was not deleted — it holds a database password, "
                f"remove it by hand")
        else:
            logger.info("clouddb: functional-account regional SM entry %s removed "
                        "db_id=%s", resource_id, db_id)

    # The second thing with something to DELETE remotely: the service-account key the
    # SA: identity mode minted for this database's functional account. Last, and gated on
    # BOTH the managed system and the functional account having gone — the key is the
    # credential that account authenticates with, so removing it while either still
    # exists breaks every rotation in the window between. A missing
    # ps_db_functional_account_id is a referenced account, which never had a minted key.
    sa_key_names = _recorded_sa_key_names(meta)
    sa_keys_gone = True
    # "gone" rather than "deregistered in this run": a key is recorded the instant GCP
    # mints it, which is BEFORE either object exists, so a failure part-way through
    # onboarding leaves a key whose functional account and managed system were never
    # created. That is precisely the case it must still be deleted in.
    system_gone = ("ps_db_registration_tf_state" in done
                   or not meta.get("ps_db_registration_tf_state"))
    fa_gone = ("ps_db_functional_account_id" in done
               or not meta.get("ps_db_functional_account_id"))
    if sa_key_names and system_gone and fa_gone:
        from . import gcp_service
        left = []
        for name in sa_key_names:
            if await gcp_service.delete_service_account_key(name):
                logger.info("clouddb: functional-account service-account key %s removed "
                            "db_id=%s", name, db_id)
                continue
            left.append(name)
            errors.append(
                f"the service-account key {name} minted for this database's functional "
                f"account was not deleted — it is a working credential for the rotation "
                f"identity, remove it by hand")
        sa_keys_gone = not left
        if sa_keys_gone:
            # Recorded here as well as in the context-key sweep below, which only runs
            # when a managed system was deregistered — and in the part-way case there was
            # none. Without this the names would survive a teardown that deleted them.
            done.append("ps_db_fa_sa_key_names")
        elif prov_job is not None:
            # Narrow the record to what is still live, so a retry does not re-attempt
            # deletes that already succeeded and, more to the point, so the list an
            # operator is told to clean up by hand is exactly the list that needs it.
            _stash_on_job(db, prov_job.id, {"ps_db_fa_sa_key_names": left})

    if prov_job is not None and done:
        # Clear only what came off cleanly; the context keys go with the DB managed
        # system, since they exist to describe it. The two credential keys are the
        # exception: they name something that still EXISTS when its delete failed, so
        # clearing them would leave a live database password in Secret Manager, or a live
        # service-account key in IAM, that nothing ever retries — the same rule the
        # per-step clearing above follows.
        if "ps_db_registration_tf_state" in done:
            keep = ((() if secret_gone
                     else ("ps_db_fa_sm_resource", "ps_db_fa_sm_project"))
                    + (() if sa_keys_gone else ("ps_db_fa_sa_key_names",)))
            done += [k for k in _PS_CONTEXT_KEYS if k in meta and k not in keep]
        fresh = dict(prov_job.metadata_dict or {})
        for key in done:
            fresh.pop(key, None)
        prov_job.metadata_dict = fresh
        db.commit()
    if row is not None and "ps_db_registration_tf_state" in done:
        row.ps_managed_system_id = None
        row.ps_managed_account_id = None
        db.commit()
    return errors


def start_power(db: Session, db_id: str, action: str, actor: str = "", *,
                restop: bool = False) -> dict:
    """Stop or start a provisioned database's instance: queues a ``clouddb_power`` job.

    The state machine, the per-cloud calls and the refusals live in
    :mod:`services.clouddb_power`; this is the entry point every caller (the API, a demo
    cell's suspend) uses, next to :func:`start_decommission`. Raises
    ``CloudDatabaseError`` for an unknown id, ``clouddb_power.PowerUnsupported`` for a
    database that can never be powered and ``clouddb_power.PowerRefused`` for one that
    cannot be right now (provisioning, decommissioning, another power job running)."""
    from . import clouddb_power
    return clouddb_power.start_power(db, db_id, action, actor, restop=restop)


async def run_power(db: Session, *, db_id: str, job_id: str, action: str) -> None:
    """Worker body of a ``clouddb_power`` job -- see :mod:`services.clouddb_power`."""
    from . import clouddb_power
    await clouddb_power.run_power(db, db_id=db_id, job_id=job_id, action=action)


def start_decommission(db: Session, db_id: str, created_by: str = "") -> dict:
    """Synchronously record the intent to decommission and schedule the work:
    flip the row to ``decommissioning`` and create a ``clouddb_decommission``
    Job. The actual teardown (PRA tunnel+vault, Password Safe, RDS
    ``terraform destroy``) runs in :func:`run_decommission` as a background task
    — it's minutes long and must not block the HTTP request (doing so timed out
    the browser mid-destroy and silently orphaned the Vault account). Returns
    ``{ok, db_id, job_id}``; mirrors :func:`provision`."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        raise CloudDatabaseError(f"database {db_id} not found")

    # A stop/start in flight would race the destroy for the instance. A STOPPED row is
    # fine -- run_decommission starts it first where the cloud needs that (see
    # clouddb_power.ensure_running_for_teardown); power_state keeps the fact that it
    # was stopped after the status below is overwritten.
    from . import clouddb_power
    if row.status in clouddb_power.TRANSITIONAL:
        raise clouddb_power.PowerRefused(
            f"database is {row.status} — wait for that to finish before deleting it")

    # Already in flight — return the existing job rather than starting a second.
    # Only short-circuit on an ACTIVE (pending/running) job; a cancelled/failed
    # prior decommission would otherwise wedge the row at "decommissioning" forever
    # (re-Delete becomes a silent no-op). Fall through to start a fresh teardown.
    if row.status == "decommissioning":
        existing = (db.query(Job)
                      .filter(Job.job_type == "clouddb_decommission",
                              Job.status.in_(("pending", "running")))
                      .order_by(Job.created_at.desc()).all())
        job = next((j for j in existing if (j.metadata_dict or {}).get("db_id") == db_id), None)
        if job:
            return {"ok": True, "db_id": db_id, "job_id": job.id}

    row.status = "decommissioning"
    db.commit()
    job = job_service.create_job(
        db, job_type="clouddb_decommission", created_by=created_by or row.created_by or "system",
        metadata={"db_id": db_id, "engine": row.engine, "cloud": row.cloud},
        # Inherit the database's workgroup, so the teardown is listed on /jobs under the
        # same workgroup as the database it tears down.
        workgroup=row.workgroup,
    )
    return {"ok": True, "db_id": db_id, "job_id": job.id}


async def run_decommission(db: Session, *, db_id: str, job_id: str) -> None:
    """Background teardown for a managed database. Removes the PRA tunnel + its
    Vault account, the staged Password Safe artifacts, and the RDS instance.
    Each step's failure is ACCUMULATED (not swallowed): any real teardown error
    leaves the row ``failed`` and the job ``failed`` with the details, so an
    orphaned Vault account / tunnel / instance is visible rather than hidden
    behind a false ``decommissioned``. Steps that simply didn't apply (PRA/PS
    never configured) are skips, not failures."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        job_service.set_failed(db, job_id, f"database {db_id} not found")
        return
    job_service.set_running(db, job_id)
    errors: list[str] = []
    warnings: list[str] = []

    jobs = (db.query(Job)
              .filter(Job.job_type == "clouddb_provision")
              .order_by(Job.created_at.desc()).all())
    deploy_job = next((j for j in jobs if (j.metadata_dict or {}).get("db_id") == db_id), None)
    meta = (deploy_job.metadata_dict or {}) if deploy_job else {}

    # 1. PRA tunnel + Vault account (the vault account rides in the tunnel's
    #    Terraform state and is destroyed with it).
    job_service.update_progress(db, job_id, 10, "Removing PRA tunnel + Vault account…")
    tun_state = meta.get("tunnel_tf_state")
    if tun_state:
        try:
            from . import terraform_pra_service as pra
            await pra.remove_db_tunnel(tun_state)
            logger.info("clouddb tunnel + vault removed db_id=%s", db_id)
        except Exception as exc:
            errors.append(f"PRA tunnel/Vault removal: {exc}")
            logger.warning("clouddb tunnel removal for %s failed: %s", db_id, exc)

    # 1b. Entitle integration (if this DB was registered).
    ent_state = meta.get("entitle_registration_tf_state")
    if ent_state:
        job_service.update_progress(db, job_id, 20, "Removing Entitle integration…")
        try:
            from . import entitle_registration_service as ent
            await ent.deregister(ent_state)
            logger.info("clouddb Entitle integration removed db_id=%s", db_id)
        except Exception as exc:
            warnings.append(f"Entitle integration removal: {exc}")
            logger.warning("clouddb Entitle deregister for %s failed (non-fatal): %s", db_id, exc)

    # 1c. On-demand Entitle DB reachability forwarder (GCP-only; no-op otherwise / if none).
    try:
        from . import entitle_db_proxy_service
        await entitle_db_proxy_service.teardown_db_forwarder(db, row)
    except Exception as exc:
        warnings.append(f"Entitle DB forwarder teardown: {exc}")
        logger.warning("clouddb forwarder teardown for %s failed (non-fatal): %s", db_id, exc)

    # 2. Password Safe functional account.
    fa_id = meta.get("ps_functional_account_id")
    if fa_id:
        job_service.update_progress(db, job_id, 35, "Removing Password Safe functional account…")
        try:
            from . import ps_api_service
            await ps_api_service.delete_functional_account(int(fa_id))
            logger.info("clouddb functional account %s deleted db_id=%s", fa_id, db_id)
        except Exception as exc:
            errors.append(f"Password Safe functional account: {exc}")
            logger.warning("clouddb functional-account delete for %s failed: %s", db_id, exc)

    # 3. Secrets Safe secret.
    secret_ref = meta.get("bt_secret_ref")
    if secret_ref:
        job_service.update_progress(db, job_id, 45, "Removing Secrets Safe secret…")
        try:
            from . import secrets_backend_service
            await _to_thread(secrets_backend_service.delete_bt_secrets_safe, secret_ref)
            logger.info("clouddb Secrets Safe secret %r deleted db_id=%s", secret_ref, db_id)
        except Exception as exc:
            errors.append(f"Secrets Safe secret: {exc}")
            logger.warning("clouddb secrets-safe delete for %s failed: %s", db_id, exc)

    # 3b. Password Safe DB onboarding artifacts (managed systems + functional
    #     accounts). The managed DB user itself dies with the database instance
    #     (step 4), so no DB-side drop is needed here. Shared with the standalone
    #     Deregister action, which runs the identical teardown on its own.
    errors += await _teardown_ps_onboarding(
        db, row=row, prov_job=deploy_job, progress_job_id=job_id, progress=50)
    meta = (deploy_job.metadata_dict or {}) if deploy_job else {}

    # 3c. A STOPPED instance: GCP and Azure destroy its databases/users through the
    #     instance, and refuse that while it is stopped, so start it first. AWS deletes
    #     a stopped RDS instance as it is. A failed start is a warning -- the destroy
    #     below still runs, and its own error is the one that fails the job.
    from . import clouddb_power
    power_warning = await clouddb_power.ensure_running_for_teardown(db, row, job_id)
    if power_warning:
        warnings.append(power_warning)

    # 4. The RDS instance itself (the long step).
    job_service.update_progress(db, job_id, 60, "Destroying the database instance…")
    destroy_error: Optional[str] = None
    destroy_kwargs: dict = {}
    if deploy_job:
        try:
            # terraform destroy still evaluates the module config, so it needs the
            # same -var set apply used (without it: "No value for required
            # variable"). The values don't change what's destroyed — resources
            # come from state — but every declared var must be set and provider
            # vars (e.g. the google provider's project/region) must be right.
            # Reconstruct from the row + config; the minted admin password is still
            # in the config store (deleted only after a clean decommission, below).
            destroy_vars = _build_tf_variables(
                engine=row.engine, cloud=row.cloud, region=row.region, db_id=db_id,
                db_name=_db_name_from(meta.get("name") or "appdb"),
                master_username="dbadmin",
                master_password=config_service.get(f"clouddb/{db_id}/admin") or "unused-on-destroy",
                opts={},
            )
            # State lives in the active storage backend, so destroy recovers even
            # if the deploy dir was lost to a container recreate — pass template_dir
            # so terraform.destroy rebuilds the module from it + the remote state.
            destroy_kwargs = dict(
                variables=destroy_vars,
                env=_tf_env(row),
                template_dir=template_dir(row.engine, row.cloud),
            )
            await terraform.destroy(
                _deploy_dir(deploy_job.id), **destroy_kwargs,
                on_line=_job_stream(job_id, 60, "Destroying the database…"),
            )
            logger.info("clouddb instance destroyed db_id=%s cloud=%s", db_id, row.cloud)
        except Exception as exc:
            destroy_error = f"DB destroy: {exc}"
            logger.warning("clouddb destroy for %s failed: %s", db_id, exc)
    else:
        errors.append("no provisioning job recorded for this database — the instance "
                      "may need manual termination in the cloud console")

    # 4b. Orphan safety net (GCP Cloud SQL only). The google provider drops a Cloud
    #     SQL instance from Terraform state when the create operation-wait errors
    #     (d.SetId("")), even though GCP finishes creating it — so a mid-create apply
    #     failure leaves a RUNNABLE instance the destroy above (empty state) can't
    #     reclaim. Delete it directly by name, guarded on the clouddb-id label so we
    #     never touch anything we didn't create. No-ops (404) after a clean destroy.
    #     (AWS/Azure providers taint the resource in state on the same error, so their
    #     destroy already covers it; only GCP exhibits the state-drop.)
    #
    #     The sweep also runs after a FAILED destroy (e.g. Postgres refusing DROP
    #     DATABASE with "being accessed by other users" — backends of a just-deleted
    #     forwarder the server has not noticed are dead). Deleting the instance takes
    #     its databases and users with it, but those stay in Terraform state, and the
    #     google provider can never refresh or delete them again: Cloud SQL answers
    #     403 notAuthorized, not 404, for a child of a missing instance. Left there,
    #     every later decommission fails on that 403 forever (job d2b06e68). So once
    #     the instance is PROVEN gone, forget the children and destroy again — the
    #     re-run is what confirms state is really empty, rather than assuming it.
    if row.cloud == "gcp" and not _is_atlas(row):
        job_service.update_progress(db, job_id, 80, "Checking for an orphaned instance…")
        try:
            from . import gcp_service
            project = _cfg("gcp_project") or _cfg("gcp_project_id")
            result = await gcp_service.sweep_orphan_sql_instance(
                project, f"clouddb-{db_id[:8]}", db_id)
            if result == "deleted":
                logger.warning("clouddb decommission: swept orphaned GCP instance "
                               "clouddb-%s (%s)", db_id[:8],
                               "Terraform destroy failed" if destroy_error else
                               "Terraform state was lost to a create-wait failure")
            if destroy_error and result in ("deleted", "not-found"):
                job_service.update_progress(
                    db, job_id, 82, "Instance is gone — clearing its databases from state…")
                forgot = await terraform.forget_resource_types(
                    _deploy_dir(deploy_job.id), _GCP_SQL_CHILD_TYPES,
                    env=destroy_kwargs.get("env"))
                logger.warning("clouddb decommission: instance clouddb-%s is gone; dropped "
                               "%s from state", db_id[:8], ", ".join(forgot) or "nothing")
                await terraform.destroy(
                    _deploy_dir(deploy_job.id), **destroy_kwargs,
                    on_line=_job_stream(job_id, 82, "Confirming the teardown…"),
                )
                destroy_error = None
                logger.info("clouddb instance destroyed db_id=%s cloud=gcp (after sweep)",
                            db_id)
        except Exception as exc:
            errors.append(f"GCP orphan sweep: {exc}")
            logger.warning("clouddb GCP orphan sweep for %s failed: %s", db_id, exc)
    if destroy_error:
        errors.insert(0, destroy_error)

    # 4c. The db_grant adapter, if this database was ever paired with one: the Cloud
    #     Function, its Entitle integration, and the admin credential staged in the
    #     cloud's own secret store for it to read. All three outlive the instance —
    #     nothing in the destroy above touches any of them.
    #
    #     Ordered function-then-credential because the function is its READER, and on
    #     GCP its Terraform holds the accessor binding on the secret. Same reasoning as
    #     the regional secret in _teardown_ps_onboarding.
    #
    #     Split on what each leftover IS. An orphaned function is billable and can only
    #     fail now, but it holds no credential and has its own Delete button on the
    #     Cloud Functions page — a warning, not something to wedge the database row at
    #     `failed` over. A leftover credential is a live database admin password that
    #     nothing will ever retry, so it fails the job, as the functional account's
    #     regional Secret Manager entry does. Never-paired rows return "" from both and
    #     record neither.
    job_service.update_progress(db, job_id, 85, "Retiring the JIT adapter…")
    try:
        retired_fn = await cloud_db_adapter_service.retire_adapter(db, row)
        if retired_fn:
            logger.info("clouddb decommission: adapter function %s retired db_id=%s",
                        retired_fn, db_id)
    except Exception as exc:
        warnings.append(f"JIT adapter teardown: {exc}")
        logger.warning("clouddb adapter teardown for %s failed (non-fatal): %s",
                       db_id, exc)
    try:
        # ``resource_id``, and the message is already the whole operator-facing
        # sentence, both for the reason spelled out over the regional secret above:
        # the value is a NAME the failure path has to print so an operator knows what
        # to delete, and a variable called `secret` makes CodeQL read it as the
        # credential. The credential never appears here at all.
        resource_id = await _to_thread(cloud_db_adapter_service.retire_admin_secret, row)
        if resource_id:
            logger.info("clouddb decommission: staged adapter credential %s retired "
                        "db_id=%s", resource_id, db_id)
    except Exception as exc:
        errors.append(str(exc))
        logger.warning("clouddb adapter credential retirement for %s failed: %s",
                       db_id, exc)

    if errors:
        row.status = "failed"
        db.commit()
        job_service.set_failed(db, job_id, "; ".join(errors + warnings))
        logger.error("clouddb decommission db_id=%s ended with errors: %s", db_id, errors)
        return

    row.status = "decommissioned"
    db.commit()
    # Retire the minted credentials from the encrypted config store too — the admin, and
    # the dedicated functional-account login's password where one was minted. Only on a
    # DECOMMISSION: a deregister must leave the psfa key alone, because reading it back
    # is what makes a later re-register converge on the password Password Safe already
    # holds (see _fa_login_password).
    config_service.delete(f"clouddb/{db_id}/admin")
    config_service.delete(f"clouddb/{db_id}/psfa")

    # Terminate the shared Gateway host if nothing is left using it (best-effort;
    # the row is no longer active, so it's excluded from the count).
    job_service.update_progress(db, job_id, 90, "Reclaiming idle Gateway host…")
    try:
        from . import jumpoint_host_service
        await jumpoint_host_service.teardown_jumpoint_host_if_idle(db, row.cloud, _row_region(row))
    except Exception as exc:
        warnings.append(f"Gateway host teardown: {exc}")
        logger.warning("clouddb: gateway host idle-teardown failed (non-fatal): %s", exc)

    # Reclaim the shared SSM interface endpoints if no EC2 instance / AWS cloud DB
    # is left (this row is already inactive, so it's excluded from the count).
    if row.cloud == "aws":
        try:
            from . import ssm_endpoint_service
            await ssm_endpoint_service.reclaim_ssm_endpoints(db, _row_region(row))
        except Exception as exc:
            warnings.append(f"SSM endpoints teardown: {exc}")
            logger.warning("clouddb: SSM endpoints idle-teardown failed (non-fatal): %s", exc)

    job_service.set_completed(db, job_id, {"db_id": db_id, **({"warnings": warnings} if warnings else {})})
    logger.info("clouddb decommissioned db_id=%s", db_id)




def backfill_provisioned_db_names(db: Session) -> int:
    """One-time: copy each provisioned row's catalog out of its provisioning job into
    ``cloud_databases.db_name``. Returns the number of rows written.

    Rows created before :func:`provision` started stamping the column carry their name
    only in ``jobs.extra_data["tf_variables"]``, so the Databases page has nothing to
    show and the Entitle adapter has nothing to fall back on. Idempotent and
    convergent — it only ever writes a NULL column, and two processes computing the
    same value for the same row is a benign last-write-wins, so it needs no advisory
    lock of its own (the one thing that could reintroduce the init_db deadlock class).

    A registered row is skipped: a blank name there is the operator's own choice, and
    inventing one would change what a Config-Management run connects to. A row whose
    job is gone stays NULL rather than getting a guessed value.
    """
    rows = db.query(CloudDatabase).filter(CloudDatabase.db_name.is_(None)).all()
    rows = [r for r in rows if (r.source or "provisioned") != "registered"]
    if not rows:
        return 0

    # One indexed pass over the jobs rather than _provision_job_for per row (that scans
    # every clouddb_provision job on each call). Ascending, so the last write into the
    # map is the newest job — the same row _provision_job_for would have picked.
    meta_by_db: dict[str, dict] = {}
    for job in (db.query(Job)
                  .filter(Job.job_type == "clouddb_provision")
                  .order_by(Job.created_at.asc()).all()):
        meta = job.metadata_dict or {}
        db_id = meta.get("db_id")
        if db_id:
            meta_by_db[db_id] = meta

    written = 0
    for row in rows:
        tfv = (meta_by_db.get(row.id) or {}).get("tf_variables") or {}
        # The same three keys the adapter reads: the SQL Server modules name it
        # differently, and Azure SQL's is the database resource, not an initial catalog.
        name = next((str(tfv[k]) for k in ("db_name", "database_name", "initial_catalog")
                     if tfv.get(k)), "")
        if name:
            row.db_name = name
            written += 1
    if written:
        db.commit()
    logger.info("clouddb db_name backfill: %s of %s candidate row(s) resolved",
                written, len(rows))
    return written




_MANAGED_REF_PREFIX = "psmanaged:"


def register_database(db: Session, *, engine: str, cloud: str, host: str,
                      port: int | None, db_name: str, managed_account: dict,
                      created_by: str, region: str = "", instance_id: str = "",
                      agent_id: str = "",
                      workgroup: Optional[str] = None) -> dict:
    """Record a database that already exists, so it can be a Config Management target.

    The sibling of :func:`k8s_service.register_cluster`: no Terraform, no provisioning
    job, just an inventory row plus the reference needed to reach it. ``cloud='local'``
    is an on-prem database — the local runner reaches it directly, the same shape a
    kubeconfig-registered cluster already has.

    ``agent_id`` names the remote agent that can reach it, and is what makes an on-prem
    database usable from a **cloud-hosted** dashboard: without it the run needs a sibling
    container on the dashboard's own host, which has neither a Docker socket on ECS/ACI/
    Container Apps nor a route to the LAN. Only meaningful with ``cloud='local'`` — a
    cloud database is reached by its own in-cloud runner — so it is refused elsewhere
    rather than stored and silently ignored.

    ``managed_account`` is a Password Safe system/account pair. The credential itself is
    never stored: it is checked out at run time by
    :func:`_registered_connection_vars`, so this row holds only ids and a name."""
    engine = (engine or "").strip().lower()
    cloud = (cloud or "").strip().lower()
    host = (host or "").strip()
    if engine not in VALID_ENGINES:
        raise CloudDatabaseError(
            f"unknown engine {engine!r} (expected one of {sorted(VALID_ENGINES)})")
    if cloud not in VALID_REGISTER_CLOUDS:
        raise CloudDatabaseError(
            f"unknown cloud {cloud!r} (expected one of {sorted(VALID_REGISTER_CLOUDS)})")
    if not host:
        raise CloudDatabaseError("a host is required — it is how the runner reaches the database")
    for key in ("system_id", "account_id"):
        if not (managed_account or {}).get(key):
            raise CloudDatabaseError(
                "a Password Safe managed account is required: the dashboard checks the "
                "credential out at run time rather than storing one")
    if db.query(CloudDatabase).filter(CloudDatabase.private_host == host,
                                      CloudDatabase.engine == engine).first():
        raise CloudDatabaseError(
            f"a {engine} database at {host!r} is already registered")

    agent_id = (agent_id or "").strip()
    if agent_id and cloud != "local":
        raise CloudDatabaseError(
            f"a remote agent can only broker a cloud='local' database; this one is "
            f"{cloud!r}, which is reached by its own in-cloud Ansible runner.")
    if agent_id:
        from ..database import RemoteAgent
        if not db.query(RemoteAgent).filter(RemoteAgent.id == agent_id,
                                            RemoteAgent.is_active.is_(True)).first():
            raise CloudDatabaseError("that remote agent is not registered.")

    wg = _canonical_workgroup(workgroup)

    row = CloudDatabase(
        agent_id=agent_id or None,
        engine=engine, cloud=cloud, source="registered",
        provider="registered", region=region or None, instance_id=instance_id or None,
        private_host=host, port=port or _DEFAULT_PORTS.get(engine),
        db_name=(db_name or "").strip() or None,
        status="available",
        created_at=utcnow(),
        credentials_ref=_MANAGED_REF_PREFIX + json.dumps({
            "system_id": managed_account["system_id"],
            "account_id": managed_account["account_id"],
            "account_name": managed_account.get("account_name") or "",
            "uses_ssh_key": bool(managed_account.get("uses_ssh_key")),
        }, sort_keys=True),
        created_by=created_by,
        workgroup=wg,
    )
    db.add(row)
    db.commit()
    logger.info("Registered %s database %s (%s) at %s", engine, row.id, cloud, host)
    return _serialize(row)




def deregister_database(db: Session, db_id: str) -> None:
    """Drop a registered database from the inventory.

    Deliberately not a decommission: the dashboard did not create this database and has
    no Terraform state for it, so there is nothing to destroy and destroying would be
    the wrong verb for someone else's data. :func:`run_decommission` stays the path for
    provisioned rows."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        raise CloudDatabaseError(f"database {db_id} not found")
    if row.source != "registered":
        raise CloudDatabaseError(
            f"database {db_id} was provisioned by the dashboard — it is decommissioned "
            "(Terraform destroy), not deregistered")
    db.delete(row)
    db.commit()
    logger.info("Deregistered database %s (%s)", db_id, row.private_host)


def managed_account_ref(row) -> dict:
    """The Password Safe system/account this registered row was registered with."""
    raw = (row.credentials_ref or "")
    if not raw.startswith(_MANAGED_REF_PREFIX):
        raise CloudDatabaseError(
            f"database {row.id} has no Password Safe managed account recorded — "
            "re-register it with an account so the credential can be checked out")
    return json.loads(raw[len(_MANAGED_REF_PREFIX):])




