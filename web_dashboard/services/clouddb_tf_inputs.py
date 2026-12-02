"""Terraform input building for the managed-database layer.

Split out of cloud_database_service.py: the per-engine, per-cloud Terraform variable
maps (`_build_tf_variables`), the Oracle and MongoDB Atlas naming helpers, the AWS
security-group and GCP IAM-auth helpers, and the region-scoped network check. Nothing in
here reaches back into the provisioning flow; it only reads config and row fields.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object. Shared helpers (`_cfg`, the logger, the error class)
are reached as `_az.NAME` at call time so a test patching them on cloud_database_service
still reaches this code. See docs/design/module-splits.md."""
from __future__ import annotations
import re
from typing import Optional


def _oracle_db_name(db_id: str) -> str:
    """OCI Autonomous DB ``db_name``: <=14 chars, alphanumeric, letter-led (no
    hyphens/underscores). Derived deterministically from the row id."""
    return ("adb" + re.sub(r"[^a-z0-9]", "", db_id.lower()))[:14]


def _oracle_rds_db_name(db_id: str) -> str:
    """RDS for Oracle ``db_name`` — the PDB on a CDB instance, the SID otherwise:
    <=8 alphanumerics, letter-led, stored upper-case by Oracle. Derived from the row
    id (``ORA`` + 5 hex) rather than the operator's name, which rarely fits 8 chars;
    the module upper-cases it, so the row holds the same spelling."""
    return ("ORA" + re.sub(r"[^a-z0-9]", "", db_id.lower()))[:8].upper()


# ── MongoDB Atlas helpers ─────────────────────────────────────────────────────

_ATLAS_BACKING_PROVIDER = {"aws": "AWS", "azure": "AZURE", "gcp": "GCP"}

# Atlas names Azure and GCP regions its own way (AWS is the region id upper-cased with
# underscores). Only regions a dashboard gateway plausibly runs in are listed; anything
# else needs the provision form's explicit atlas_region rather than a guess, because a
# wrong name fails the apply minutes in. Atlas's region tables:
# mongodb.com/docs/atlas/reference/microsoft-azure/ and .../google-gcp/
_ATLAS_REGION_NAMES = {
    "azure": {
        "eastus": "US_EAST", "eastus2": "US_EAST_2", "centralus": "US_CENTRAL",
        "northcentralus": "US_NORTH_CENTRAL", "southcentralus": "US_SOUTH_CENTRAL",
        "westus": "US_WEST", "westus2": "US_WEST_2", "westus3": "US_WEST_3",
        "westcentralus": "US_WEST_CENTRAL", "canadacentral": "CANADA_CENTRAL",
        "northeurope": "EUROPE_NORTH", "westeurope": "EUROPE_WEST",
        "uksouth": "UK_SOUTH", "australiaeast": "AUSTRALIA_EAST",
    },
    "gcp": {
        "us-central1": "CENTRAL_US", "us-east1": "EASTERN_US", "us-east4": "US_EAST_4",
        "us-west1": "WESTERN_US", "us-west2": "US_WEST_2", "us-west3": "US_WEST_3",
        "us-west4": "US_WEST_4", "europe-west1": "WESTERN_EUROPE",
        "europe-west2": "EUROPE_WEST_2", "europe-west3": "EUROPE_WEST_3",
        "northamerica-northeast1": "NORTH_AMERICA_NORTHEAST_1",
        "asia-east1": "EASTERN_ASIA_PACIFIC",
    },
}


def atlas_region_name(cloud: str, region: str) -> str:
    """The Atlas region name for a cloud region id (``us-east-1`` -> ``US_EAST_1``)."""
    region = (region or "").strip().lower()
    if cloud == "aws" and region:
        return region.upper().replace("-", "_")
    name = _ATLAS_REGION_NAMES.get(cloud, {}).get(region)
    if not name:
        raise _az.CloudDatabaseError(
            f"no Atlas region name is known for {cloud} region {region!r} — pass "
            f"atlas_region explicitly (Atlas's own name, e.g. US_EAST_2)")
    return name


def _atlas_tier(requested: Optional[str]) -> str:
    """FLEX unless the form or the configured default asks for a dedicated size."""
    return ((requested or _az._cfg("atlas_default_tier") or "FLEX").strip().upper()) or "FLEX"

def _aws_db_security_groups(regional: dict, opts: dict) -> list[str]:
    """Security groups to attach to an RDS instance. ``regional`` is that region's
    already-resolved config set (``resolve_region("aws", region)``).

    An explicit selection from the provision form always wins. When the caller
    picks none, fall back to the sandbox's DB-tier security group for that region
    (``aws_db_security_group_id`` / ``aws_region.<region>.db_security_group_id``)
    instead of letting Terraform attach the VPC *default* SG — which allows no
    ingress on 5432/3306/1433 from the Gateway, so the PRA tunnel to the new
    database times out. That group exists precisely to carry those rules.

    Blank config (no sandbox run) still yields ``[]`` → the VPC default group, the
    historical behaviour.
    """
    chosen = [sg for sg in (opts.get("vpc_security_group_ids") or []) if sg]
    if chosen:
        return chosen
    configured = regional["db_security_group_id"]
    return [configured] if configured else []


def _gcp_iam_auth_wanted() -> bool:
    """Whether a NEW Cloud SQL instance should come up with IAM database
    authentication on — i.e. whether GCP Password Safe onboarding is
    configured at all. Reads the same two switches as :func:`_ps_db_onboarding_enabled`
    minus the per-row parts, because tf variables are built before there is a row to
    inspect. Harmless when onboarding is later turned off; the flag only ever *permits*
    IAM authentication, it does not require it."""
    return (_az.config_service.get_bool("clouddb_ps_onboarding_enabled", False)
            and (_az.config_service.get("passwordsafe_gcp_db_registration_method")
                 or "off").lower() != "off")


def _build_tf_variables(
    *, engine: str, cloud: str, region: str, db_id: str, db_name: str,
    master_username: str, master_password: str, opts: dict,
) -> dict:
    """The Terraform -var set for the engine module (per engine/cloud branch below).

    The module itself hardcodes ``publicly_accessible = false`` — the private-only
    guarantee lives in the .tf, not in a toggle-able variable.

    Per-region resource ids (subnets, security groups, DB networks, resource group)
    resolve through ``region_config.resolve_region(cloud, region)`` so a database
    provisioned in a non-default region picks up that region's network; a blank
    field (or the default region) falls back to the flat config keys, so
    single-region installs are unchanged. An explicit value passed in ``opts``
    always wins.
    """
    if (engine, cloud) == ("postgres", "aws"):
        _aws = _az.resolve_region("aws", region)
        return {
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "db_name": db_name,
            "master_username": master_username,
            "master_password": master_password,
            "instance_class": opts.get("instance_class", "db.t3.micro"),
            "allocated_storage": opts.get("allocated_storage", 20),
            "db_subnet_group_name": opts.get("db_subnet_group_name")
                or _aws["db_subnet_group_name"],
            "vpc_security_group_ids": _aws_db_security_groups(_aws, opts),
            # Attach the force_ssl=0 parameter group the sandbox pre-created, so the
            # PRA protocol tunnel's cleartext gateway→RDS connection isn't rejected.
            # Per-region: the sandbox creates one group per region and emits it as
            # aws_region.<r>.db_parameter_group_name. Empty config → "" → module
            # falls back to the RDS default group.
            "parameter_group_name": _aws["db_parameter_group_name"],
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("mysql", "aws"):
        _aws = _az.resolve_region("aws", region)
        return {
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "db_name": db_name,
            "master_username": master_username,
            "master_password": master_password,
            "instance_class": opts.get("instance_class", "db.t3.micro"),
            "allocated_storage": opts.get("allocated_storage", 20),
            "db_subnet_group_name": opts.get("db_subnet_group_name")
                or _aws["db_subnet_group_name"],
            "vpc_security_group_ids": _aws_db_security_groups(_aws, opts),
            # MySQL's cleartext knob is require_secure_transport=0 (not
            # rds.force_ssl) — its own mysql8.0-family group the sandbox
            # pre-creates per region. Empty config → "" → module falls back to
            # the RDS default.
            "parameter_group_name": _aws["db_mysql_parameter_group_name"],
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("sqlserver", "aws"):
        # RDS SQL Server (sqlserver-ex). Mirrors mysql/aws but OMITS db_name — RDS for
        # SQL Server rejects it at creation; you connect to the `master` system DB
        # instead (the tunnel targets master for sqlserver). No no-SSL parameter group
        # is needed: RDS SQL Server's rds.force_ssl defaults to optional and the PRA
        # mssql tunnel is TDS-aware (handles encryption itself), so RDS's default group
        # is fine. db.t3.small min (SQL Server needs >=2 GiB; t3.micro is too small).
        # The AWS form defaults instance_class to db.t3.micro (1 GiB) — too small for SQL
        # Server (needs >=2 GiB; micro is unsupported for sqlserver-ex) — so bump any
        # *.micro class up to db.t3.small.
        sqlserver_class = opts.get("instance_class") or "db.t3.small"
        if sqlserver_class.endswith(".micro"):
            sqlserver_class = "db.t3.small"
        _aws = _az.resolve_region("aws", region)
        return {
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "master_username": master_username,
            "master_password": master_password,
            "instance_class": sqlserver_class,
            "allocated_storage": opts.get("allocated_storage", 20),
            "db_subnet_group_name": opts.get("db_subnet_group_name")
                or _aws["db_subnet_group_name"],
            "vpc_security_group_ids": _aws_db_security_groups(_aws, opts),
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("oracle", "aws"):
        # RDS for Oracle, SE2 license-included. The default engine is oracle-se2-cdb
        # (single-tenant): db_name becomes the one PDB and the service a client and
        # Entitle connect to. Like SQL Server it needs >= 2 GiB, so the AWS form's
        # *.micro default is bumped to db.t3.small. No parameter group: there is no
        # server-side TLS to relax (the tcp tunnel forwards bytes), and the sandbox DB
        # SG must admit 1521 from the Gateway SG (setup-aws.sh does since this landed).
        oracle_class = opts.get("instance_class") or "db.t3.small"
        if oracle_class.endswith(".micro"):
            oracle_class = "db.t3.small"
        _aws = _az.resolve_region("aws", region)
        return {
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "engine": opts.get("oracle_engine") or "oracle-se2-cdb",
            "db_name": _oracle_rds_db_name(db_id),
            "master_username": master_username,
            "master_password": master_password,
            "instance_class": oracle_class,
            "allocated_storage": max(int(opts.get("allocated_storage") or 20), 20),
            "db_subnet_group_name": opts.get("db_subnet_group_name")
                or _aws["db_subnet_group_name"],
            "vpc_security_group_ids": _aws_db_security_groups(_aws, opts),
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if engine == "mongodb" and cloud in _ATLAS_BACKING_PROVIDER:
        # MongoDB Atlas, in its own per-cluster project (see the module). The cluster
        # runs on the row's cloud in the row's region, beside the PRA gateway that
        # reaches it. access_cidrs is filled in run_provision_apply from the gateway's
        # egress IP — it cannot be known here, before the gateway is ensured.
        return {
            "org_id": opts.get("atlas_org_id") or _az._cfg("atlas_org_id"),
            "identifier": f"clouddb-{db_id[:8]}",
            "tier": _atlas_tier(opts.get("atlas_tier")),
            "backing_provider": _ATLAS_BACKING_PROVIDER[cloud],
            "atlas_region": opts.get("atlas_region") or atlas_region_name(cloud, region),
            "master_username": master_username,
            "master_password": master_password,
            "access_cidrs": list(opts.get("access_cidrs") or []),
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("postgres", "gcp"):
        # The private_network the instance gets its private IP on; the sandbox
        # configures private-services-access on it. ssl_mode defaults inside the
        # module to ALLOW_UNENCRYPTED_AND_ENCRYPTED so the PRA tunnel's cleartext
        # gateway→DB connection is accepted (mirrors AWS's force_ssl=0).
        return {
            "project": _az._cfg("gcp_project") or _az._cfg("gcp_project_id"),
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "db_name": db_name,
            "master_username": master_username,
            "master_password": master_password,
            "tier": opts.get("tier", "db-f1-micro"),
            "disk_size": opts.get("disk_size", 20),
            "private_network": opts.get("private_network") or _az.resolve_region("gcp", region)["db_network"],
            "labels": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
            "iam_authentication": _gcp_iam_auth_wanted(),
        }

    if (engine, cloud) == ("mysql", "gcp"):
        # Cloud SQL MySQL — identical wiring to postgres/gcp (same private_network +
        # ssl_mode knobs). The module pins database_version=MYSQL_8_4 so the admin is
        # created on caching_sha2_password (Cloud SQL MySQL 8.0 uses mysql_native_password,
        # which the PRA tunnel rejects) and edition=ENTERPRISE to keep db-f1-micro on 8.4.
        return {
            "project": _az._cfg("gcp_project") or _az._cfg("gcp_project_id"),
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "db_name": db_name,
            "master_username": master_username,
            "master_password": master_password,
            "tier": opts.get("tier", "db-f1-micro"),
            "disk_size": opts.get("disk_size", 20),
            "private_network": opts.get("private_network") or _az.resolve_region("gcp", region)["db_network"],
            "labels": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
            "iam_authentication": _gcp_iam_auth_wanted(),
        }

    if (engine, cloud) == ("sqlserver", "gcp"):
        # Cloud SQL SQL Server. Mirrors postgres/gcp, but the admin login is the built-in
        # `sqlserver` account (set via the module's root_password) — force master_username
        # to "sqlserver" (Cloud SQL ignores any other name). SQL Server needs a db-custom-*
        # tier (no shared-core); the module defaults database_version=SQLSERVER_2022_STANDARD.
        # (The tunnel targets `master`, set in _broker_tunnel.)
        # The GCP form's tier picker defaults to db-f1-micro (shared-core), which Cloud SQL
        # rejects for SQL Server ("requires a custom machine type") — coerce any non-db-custom
        # tier to a db-custom one.
        sqlserver_tier = opts.get("tier") or ""
        if not sqlserver_tier.startswith("db-custom"):
            sqlserver_tier = "db-custom-2-7680"
        return {
            "project": _az._cfg("gcp_project") or _az._cfg("gcp_project_id"),
            "region": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "db_name": db_name,
            "master_username": "sqlserver",
            "master_password": master_password,
            "tier": sqlserver_tier,
            "disk_size": opts.get("disk_size", 20),
            "private_network": opts.get("private_network") or _az.resolve_region("gcp", region)["db_network"],
            "labels": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("postgres", "azure"):
        # VNet-integrated private Flexible Server. The delegated subnet + private
        # DNS zone are sandbox-created; the module references them. require_secure_
        # transport=OFF (set in the module) is the force_ssl=0 analog for the tunnel.
        _azr = _az.resolve_region("azure", region)
        return {
            "resource_group_name": opts.get("resource_group_name") or _azr["resource_group"],
            "location": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "administrator_login": master_username,
            "administrator_password": master_password,
            "sku_name": opts.get("sku_name", "B_Standard_B1ms"),
            "storage_mb": opts.get("storage_mb", 32768),
            "db_name": db_name,
            "delegated_subnet_id": opts.get("delegated_subnet_id") or _azr["db_subnet_id"],
            "private_dns_zone_id": opts.get("private_dns_zone_id") or _azr["db_private_dns_zone_id"],
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("mysql", "azure"):
        # VNet-integrated private MySQL Flexible Server. Mirrors postgres/azure but
        # reads the MySQL-specific delegated subnet + DNS zone (a delegated subnet
        # hosts only one flexible-server type, so MySQL needs its own). The module's
        # require_secure_transport=OFF is the cleartext-tunnel knob; MySQL 8.0's admin
        # defaults to caching_sha2_password, which the PRA tunnel needs.
        _azr = _az.resolve_region("azure", region)
        return {
            "resource_group_name": opts.get("resource_group_name") or _azr["resource_group"],
            "location": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "administrator_login": master_username,
            "administrator_password": master_password,
            "sku_name": opts.get("sku_name", "B_Standard_B1ms"),
            "storage_mb": opts.get("storage_mb", 32768),
            "db_name": db_name,
            "delegated_subnet_id": opts.get("delegated_subnet_id") or _azr["db_mysql_subnet_id"],
            "private_dns_zone_id": opts.get("private_dns_zone_id") or _azr["db_mysql_private_dns_zone_id"],
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("sqlserver", "azure"):
        # Azure SQL Database + Private Endpoint (no flexible-server analog for SQL).
        # Same azure credential shape (administrator_login/password) but reads the
        # SQL-Server-specific PE subnet + privatelink.database.windows.net DNS zone the
        # sandbox creates. The module forces public_network_access_enabled=false; Azure
        # SQL's forced TLS is fine because the mssql tunnel does backend TLS itself.
        # (The tunnel targets `master`, set in _broker_tunnel.)
        # The Azure form's SKU picker offers Flexible-Server SKUs (B_Standard_*, GP_Standard_*),
        # which are invalid for azurerm_mssql_database (Azure SQL DB wants Basic / S0 / P1 /
        # GP_S_Gen5_1 / …). Coerce any Flexible-Server SKU to Basic; honor a real SQL-DB SKU.
        sqlserver_sku = opts.get("sku_name") or "Basic"
        if "_Standard_" in sqlserver_sku:
            sqlserver_sku = "Basic"
        _azr = _az.resolve_region("azure", region)
        return {
            "resource_group_name": opts.get("resource_group_name") or _azr["resource_group"],
            "location": region,
            "identifier": f"clouddb-{db_id[:8]}",
            "administrator_login": master_username,
            "administrator_password": master_password,
            "sku_name": sqlserver_sku,
            "db_name": db_name,
            # SQL Server gets its own PE subnet + privatelink zone, per region.
            "subnet_id": opts.get("subnet_id") or _azr["db_sqlserver_subnet_id"],
            "private_dns_zone_id": opts.get("private_dns_zone_id") or _azr["db_sqlserver_private_dns_zone_id"],
            "tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    if (engine, cloud) == ("oracle", "oci"):
        # OCI Autonomous Database (ATP/ADW). Free-tier (default) is a PUBLIC
        # endpoint reached over the PRA tcp tunnel from the public-subnet gateway
        # (Always-Free ADB can't sit in a VCN); a private endpoint needs is_free_tier
        # false + a subnet. The admin login is always ADMIN; only the password is a
        # variable (mapped from the minted master_password). db_name is ADB-shaped
        # (<=14 alnum, letter-led) — distinct from the generic db_name arg.
        is_free = bool(opts.get("oci_is_free_tier", True))
        return {
            "compartment_ocid": opts.get("oci_compartment_ocid") or _az._cfg("oci_compartment_ocid") or _az._cfg("oci_tenancy_ocid"),
            "identifier": f"clouddb-{db_id[:8]}",
            "db_name": _oracle_db_name(db_id),
            "admin_password": master_password,
            "db_workload": (opts.get("oci_db_workload") or "OLTP").upper(),
            "is_free_tier": is_free,
            "cpu_core_count": int(opts.get("oci_cpu_core_count") or 1),
            "data_storage_size_in_tbs": int(opts.get("oci_data_storage_tbs") or 1),
            # Private endpoint only when explicitly paid + a subnet is given.
            "subnet_ocid": ("" if is_free else (opts.get("oci_subnet_ocid") or _az._cfg("oci_default_subnet_ocid") or "")),
            "is_mtls_connection_required": False,
            "freeform_tags": {"managed-by": "vm-dashboard", "clouddb-id": db_id},
        }

    raise NotImplementedError(f"{engine}/{cloud} Terraform variables not implemented")


# The Terraform variables that name a REGION-SCOPED network resource, per cloud.
# Only AWS and Azure appear: GCP's ``private_network`` is a *global* VPC (Cloud SQL
# takes its private IP from a global private-services-access range, so any region
# works), and OCI's Autonomous DB free tier is a public endpoint with no network of
# ours. Those two clouds therefore cannot be cross-region, and have nothing to check.
_REGIONAL_NETWORK_VARS: dict[str, tuple[str, ...]] = {
    "azure": ("delegated_subnet_id", "subnet_id"),
    "aws": ("db_subnet_group_name", "vpc_security_group_ids"),
}


def regional_network_ids(*, engine: str, cloud: str, region: str,
                         opts: Optional[dict] = None) -> dict:
    """The region-scoped network resources a provision would attach to, as
    ``{terraform var: value}`` with blanks dropped (lists stay lists).

    Answers "which subnet / DB subnet group / security groups is this database about
    to land on?" so a caller can confirm they really live in ``region`` *before* any
    row, credential or job exists. That check matters because
    :func:`region_config.resolve_region` falls every field back to the flat config
    keys: a region with no config set of its own — or with the DB subnet field left
    blank — silently resolves to the DEFAULT region's subnet, and Azure only says so
    ~90 seconds into the apply ("VnetWithDifferentLocationNotSupported").

    Built by running the real :func:`_build_tf_variables` and picking the network keys
    out of it, so the resolution order (opts override → region entry → flat key) has
    exactly ONE implementation and the guard can never drift from what the apply does.
    The placeholder identity/secret arguments below feed no network variable.

    Returns ``{}`` for a cloud with nothing to check or an unimplemented combo — the
    caller's job here is to validate a network, not the engine/cloud matrix.
    """
    keys = _REGIONAL_NETWORK_VARS.get((cloud or "").strip().lower())
    if not keys:
        return {}
    try:
        tf = _build_tf_variables(
            engine=engine, cloud=cloud, region=region,
            db_id="0" * 36, db_name="probe", master_username="probe",
            master_password="probe", opts=dict(opts or {}),
        )
    except (NotImplementedError, _az.CloudDatabaseError, ValueError):
        return {}
    out: dict = {}
    for key in keys:
        val = tf.get(key)
        if isinstance(val, (list, tuple)):
            items = [str(v).strip() for v in val if v and str(v).strip()]
            if items:
                out[key] = items
        elif val and str(val).strip():
            out[key] = str(val).strip()
    return out


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
