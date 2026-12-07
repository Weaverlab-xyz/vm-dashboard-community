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
import shutil
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..database import CloudDatabase, Job
from . import cloud_db_adapter_service, config_service, terraform_provider_env
from . import job_service, terraform  # noqa: F401  (used via _az by the clouddb_* split modules; patch points)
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


# ── Moved to clouddb_provision.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_provision import (  # noqa: E402,F401
    _DB_CAPACITY_STOCKOUTS,
    _DB_MILESTONES,
    _GCP_RECLAIMABLE_APPLY_MARKERS,
    _broker_tunnel,
    _distill_provision_failure,
    _ensure_jumpoint_node,
    _job_stream,
    _pair_adapter,
    _pra_configured,
    _reclaim_gcp_sql_instance,
    _resolve_ecs_deploy_key,
    _store_ps_credentials,
    provision,
    run_provision_apply,
)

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



def _pscli_configured() -> bool:
    """True when the Password Safe OAuth client (shared by ps-cli and the
    ps_api_service REST calls) is configured — the gate for staging the DB
    admin credential as a functional account + Secrets Safe secret."""
    return all(_cfg(k) for k in ("pscli_api_url", "pscli_client_id", "pscli_client_secret"))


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


# ── Moved to clouddb_teardown.py ──
# Re-exported so every `cloud_database_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .clouddb_teardown import (  # noqa: E402,F401
    _PS_CONTEXT_KEYS,
    _PS_TEARDOWN_STEPS,
    _has_ps_onboarding,
    _recorded_sa_key_names,
    _teardown_ps_onboarding,
    run_decommission,
    run_power,
    start_decommission,
    start_power,
)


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




