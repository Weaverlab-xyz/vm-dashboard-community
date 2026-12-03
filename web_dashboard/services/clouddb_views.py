"""Read-side shaping for the managed-database layer.

Split out of cloud_database_service.py: `list_databases` / `get_database` and the row
serializer behind them, plus the eligibility checks the pages ask (can this row be managed
by Entitle, can it be onboarded into Password Safe) and the tables those checks read.
Nothing here provisions or tears anything down; it only reads rows and reports.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object. Shared helpers are reached as `_az.NAME` at call time so
a test patching them on cloud_database_service still reaches this code. See
docs/design/module-splits.md."""
from ..database import CloudDatabase
from typing import Optional
from sqlalchemy.orm import Session


def _entitle_ineligible_reason(engine: str, provider: Optional[str], *,
                               source: Optional[str] = None,
                               cloud: Optional[str] = None) -> Optional[str]:
    """``None`` if this cloud DB can be onboarded to Entitle, else the reason it can't,
    worded for the user. Single source of truth for all three gates — the button (via
    :func:`_serialize`'s ``entitle_viable``), the API pre-flight, and
    :func:`_entitle_register_core` — so they can't disagree about what is offerable.

    Three independent blockers, each with its own message:

    * a **registered** database (``source="registered"``) was never provisioned here, so
      there is no provisioning job, no ``tf_variables`` and no ``config://clouddb/<id>/
      admin`` entry for :func:`_entitle_register_core` to build the connector's admin
      credential from. Its Password Safe managed account is checked out at run time and
      never stored on the row, so registration can only ever fail. Checked first: it
      holds for every engine, and it is the most fundamental.
    * **MongoDB** has no database-login connector at all. Only an Atlas cluster
      (``provider="atlas"``) qualifies, through Entitle's API-key based Atlas MongoDB
      integration — see the Atlas branch of :func:`_entitle_register_core`.
    * **SQL Server**'s connector needs sysadmin/CONTROL SERVER, which the managed
      flavors this dashboard provisions can't grant (see
      ``_ENTITLE_VIABLE_SQLSERVER_PROVIDERS``).

    ``cloud`` only sharpens the SQL Server message for a row whose ``provider`` is unset;
    omitting it is safe.
    """
    if (source or "provisioned") == "registered":
        return ("Register in Entitle is only supported on dashboard-provisioned "
                "databases. This database was registered, so there is no provisioning "
                "credential to give the Entitle connector — its Password Safe managed "
                "account is checked out at run time and never stored.")
    if engine == "mongodb" and (provider or "") != "atlas":
        return ("Entitle has no database-login connector for self-hosted MongoDB. Its "
                "only Mongo integration is Atlas MongoDB, so only dashboard-provisioned "
                "Atlas clusters can be registered.")
    if engine == "sqlserver" and (provider or "") not in _az._ENTITLE_VIABLE_SQLSERVER_PROVIDERS:
        return (f"Entitle's Microsoft SQL Server connector requires sysadmin/CONTROL "
                f"SERVER, which managed {provider or cloud or 'cloud'} SQL Server does "
                f"not grant. Register is only supported on Entitle-compatible SQL Server "
                f"(Azure SQL Managed Instance / AWS RDS Custom).")
    return None


def _entitle_connector_mints(engine: str, provider: Optional[str] = None) -> bool:
    """Whether Entitle's connector for this row mints ephemeral accounts. The DB table
    lives with the HCL that sets ``allow_creating_accounts`` from it; Atlas MongoDB is
    its own integration, which does."""
    if (provider or "") == "atlas":
        return True
    from .entitle_registration_service import db_connector_mints
    return db_connector_mints(engine or "")


def _entitle_viable(engine: str, provider: Optional[str],
                    source: Optional[str] = None) -> bool:
    """Whether this cloud DB can be managed by its Entitle DB connector — the boolean
    face of :func:`_entitle_ineligible_reason` (see there for the blockers)."""
    return _entitle_ineligible_reason(engine, provider, source=source) is None


# Clouds whose DB plugin the dashboard can actually drive. AWS = the "{engine} SSM
# Custom Plugin", reached with SendCommand to the shared Gateway host; Azure = the
# "{engine} Azure Run Command Plugin", reached with Run Command on the ref-counted
# clouddb-jumpoint VM; GCP = the "GCP Cloud SQL {engine}" plugins, which need no
# transport into the VPC at all — they reach a private-IP instance through Google's
# control plane (the Cloud SQL Data API). OCI has no equivalent, so there is nothing to
# onboard it WITH — not a switch that is off.
_PS_ONBOARDING_CLOUDS = ("aws", "azure", "gcp")


# Engines Password Safe onboarding cannot serve at all, each with its reason. Oracle is
# NOT here: it onboards on Password Safe's native platform (_PS_NATIVE_ENGINES), on RDS.
_PS_PLUGINLESS_ENGINES = {
    "mongodb": ("Password Safe cannot rotate a MongoDB Atlas database user: Atlas changes "
                "database users only through its Admin API, which Password Safe's native "
                "MongoDB platform does not use. A custom plugin calling the Atlas API is "
                "the path; until one exists, Atlas users are not onboarded."),
}


def _ps_ineligible_reason(row: CloudDatabase) -> Optional[str]:
    """``None`` if this database can be onboarded into Password Safe, else the reason it
    can't, worded for the user. One source of truth for the button (via
    :func:`_serialize`'s ``ps_viable``), the API pre-flight and the job — the same
    arrangement :func:`_entitle_ineligible_reason` has, and for the same reason: three
    places deciding independently is how a button ends up offering what the API rejects.

    STRUCTURAL blockers only — facts about the row that no amount of configuration
    changes. Whether the feature is switched on is the separate, configuration-time
    question :func:`_ps_db_onboarding_enabled` answers."""
    if (row.source or "provisioned") == "registered":
        return ("Password Safe onboarding is only supported on dashboard-provisioned "
                "databases. A registered database has no admin credential stored here "
                "to create the rotatable managed user with — onboard it in Password "
                "Safe directly, then use Import from Password Safe to record it.")
    if (row.cloud or "") not in _PS_ONBOARDING_CLOUDS:
        return (f"Password Safe onboarding needs a way into the private database — AWS "
                f"Systems Manager, Azure Run Command, or the GCP Cloud SQL Data API. "
                f"{(row.cloud or 'this cloud').upper()} has none of them, so there is no "
                f"supported path for it yet.")
    if (row.engine or "") in _PS_PLUGINLESS_ENGINES:
        return _PS_PLUGINLESS_ENGINES[row.engine]
    if (row.engine or "") == "oracle" and (row.provider or "") != "rds":
        return ("Password Safe onboarding for Oracle covers AWS RDS only: creating the "
                "rotatable managed user needs a way to run SQL on the database, and only "
                "AWS has one here (SSM to the gateway host). Onboard this Autonomous "
                "Database in Password Safe directly.")
    engines = _az._PS_ONBOARDING_ENGINES.get(row.cloud or "")
    if engines and (row.engine or "") not in engines:
        return (f"{(row.cloud or '').upper()} Password Safe onboarding covers "
                f"{' and '.join(engines)} only. Cloud SQL for SQL Server has no IAM "
                f"database authentication, so the functional account would need a stored "
                f"password mirrored into Secret Manager — a second authority for the "
                f"credential Password Safe exists to own.")
    return None


def list_databases(db: Session) -> list[dict]:
    # Hide cleanly-decommissioned rows so old endpoints don't linger; keep
    # available/provisioning/decommissioning and `failed` (a failed decommission
    # is an orphan the operator still needs to see).
    rows = (db.query(CloudDatabase)
              .filter(CloudDatabase.status != "decommissioned")
              .order_by(CloudDatabase.created_at.desc()).all())
    out = [_serialize(r) for r in rows]
    _fill_adapter_state(db, rows, out)
    return out


def _fill_adapter_state(db: Session, rows: list, serialized: list[dict]) -> None:
    """Stamp each row's existing db_grant adapter, if it has one, onto its projection.

    ONE query for the whole page (the adapter name is derived from the database id, and
    cloud_functions.name is indexed), which is why this is here rather than in the pure
    per-row :func:`_serialize`. Non-fatal: the adapter badge is not worth 500ing the
    Databases page over, and a blank adapter_fn_id merely re-offers a button the API
    would then refuse with a 409 naming the function.
    """
    from . import cloud_function_service
    pairs = [(r, s) for r, s in zip(rows, serialized) if s.get("adapter_viable")]
    if not pairs:
        return
    try:
        names = {r.id: _az.cloud_db_adapter_service.adapter_name(r) for r, _ in pairs}
        found = cloud_function_service.find_by_names(
            db, names.values(), workload=_az.cloud_db_adapter_service.ADAPTER_WORKLOAD)
    except Exception as exc:                                   # pragma: no cover
        _az.logger.warning("clouddb: adapter lookup failed (non-fatal): %s", exc)
        return
    for row, payload in pairs:
        fn = found.get(names[row.id])
        if fn is not None:
            payload["adapter_fn_id"] = fn.id
            payload["adapter_status"] = fn.status or ""


def get_database(db: Session, db_id: str) -> Optional[dict]:
    """One serialized row, or None. Lets a caller branch on ``source`` without reaching
    for the ORM itself."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    return _serialize(row) if row else None


def _power_unsupported(r) -> Optional[str]:
    from . import clouddb_power
    return clouddb_power.unsupported_reason(r)


def _power_state(r) -> dict:
    from . import clouddb_power
    return clouddb_power.read_state(r)


def _serialize(r: CloudDatabase) -> dict:
    return {
        "id": r.id, "engine": r.engine, "provider": r.provider, "cloud": r.cloud,
        "region": r.region, "instance_id": r.instance_id, "private_host": r.private_host,
        "port": r.port, "status": r.status, "jump_item_id": r.jump_item_id,
        # Stop/start (services/clouddb_power). powerable is the structural gate for the
        # Stop/Start buttons, from the same function the API refuses with.
        "powerable": _power_unsupported(r) is None,
        "stopped_at": _power_state(r).get("stopped_at"),
        "power_error": _power_state(r).get("last_error") or "",
        # Drives the delete verb (deregister vs decommission) and the UI badge.
        "source": r.source or "provisioned", "db_name": r.db_name,
        # db_name is the raw catalog (NULL where no user database exists);
        # connect_db_name is what you actually open a session against. Both are
        # projected because the page shows the pair when they differ — see
        # connection_db_name for why the substitution is never stored.
        "connect_db_name": _az.connection_db_name(r),
        "entitle_integration_id": r.entitle_integration_id,
        "entitle_viable": _entitle_viable(r.engine, r.provider, r.source),
        # Whether that connector mints ephemeral accounts (vs. assigning standing
        # roles) — the page words the Register button and its confirm from this.
        "entitle_mints": _entitle_connector_mints(r.engine, r.provider),
        # Password Safe DB onboarding. The ids are not secrets — they are what an
        # operator reads back in the Password Safe UI — and ps_viable is the STRUCTURAL
        # half of the button's gate (see _ps_ineligible_reason); whether the feature is
        # switched on is answered separately, by the page's password_safe_enabled and
        # then by the API.
        "ps_managed_system_id": r.ps_managed_system_id or "",
        "ps_managed_account_id": r.ps_managed_account_id or "",
        "ps_onboarded": bool(r.ps_managed_system_id),
        "ps_viable": _ps_ineligible_reason(r) is None,
        # The db_grant Entitle adapter (a Cloud Function deployed beside the database).
        # adapter_viable is the structural half of the row button's gate, from the same
        # function the API rejects with; adapter_fn_id is DECLARED here and filled in by
        # list_databases, because answering "does one already exist?" needs a Session and
        # this projection is pure by contract (see connection_db_name). A key the row
        # template reads must exist here either way.
        "adapter_viable": _az.cloud_db_adapter_service.adapter_ineligible_reason(r) is None,
        "adapter_fn_id": "",
        "adapter_status": "",
        # getattr, matching the `agent_id` line below and for the same reason: several
        # test modules hand this projection a lightweight stand-in rather than an ORM
        # row, and a bare r.workgroup would AttributeError on every one of them. ""
        # means untagged, which the visibility helpers read as creator-scoped.
        "workgroup": getattr(r, "workgroup", None) or "",
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat() if r.created_at else None,
        # Which remote agent brokers Config-Management runs against this database, or None
        # for one the dashboard reaches itself. An id, not a credential — safe to project.
        "agent_id": getattr(r, "agent_id", None),
    }


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
