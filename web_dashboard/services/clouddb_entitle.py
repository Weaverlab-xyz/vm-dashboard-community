"""Entitle registration and connection variables for the managed-database layer.

Split out of cloud_database_service.py: registering and deregistering a database as an
Entitle integration, and the connection facts built from a row (`connection_info`,
`ansible_connection_vars` and the helpers under it) that the Ansible runs and the
Entitle registration both read.

`_provision_job_for` and `connection_db_name` deliberately stay in cloud_database_service:
tests patch the first, and this code calls it, so the call has to resolve through the
original (`_az._provision_job_for`) for a patch to reach it. See docs/design/module-splits.md.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object."""
from ..database import CloudDatabase
from typing import Optional
from sqlalchemy.orm import Session


# oracle = the ADB TLS (no-wallet) listener port. mTLS would be 1522.
_DEFAULT_PORTS = {"postgres": 5432, "mysql": 3306, "sqlserver": 1433, "oracle": 1521,
                  "mongodb": 27017}


def _registration_enabled() -> bool:
    """Global Entitle-registration capability flag (per-build choice is separate)."""
    return _az.config_service.get_bool("entitle_registration_enabled", False)


async def _entitle_register_core(db: Session, *, row: CloudDatabase, engine: str,
                                 tf_variables: Optional[dict] = None) -> None:
    """Register the managed DB as an Entitle integration (PostgreSQL / MySQL /
    SQL Server) so users can request JIT access. Records ``entitle_integration_id``
    on the row and stashes the registration's Terraform state in the DB's
    **provisioning-job** metadata — where :func:`run_decommission` reads
    ``entitle_registration_tf_state`` for teardown, regardless of which job
    triggered the registration. Private (PRA-only) DB → attaches the shared
    Entitle agent. **Raises** on failure (the caller decides whether that's fatal).

    ``tf_variables`` is supplied on the provision path (password already re-injected);
    the post-hoc path passes ``None`` and we reconstruct the admin credential from
    the provisioning job metadata + the encrypted config store."""
    # Refuse an un-onboardable row up front, before any Entitle or Terraform work:
    # a registered DB has no provisioning credential to register with, and managed SQL
    # Server would yield an integration that then fails Entitle's resource sync
    # ("missing required server permissions"). See _entitle_ineligible_reason. On the
    # provision path _register_entitle swallows this, so non-viable rows simply never
    # auto-register; on the user-initiated path run_entitle_register surfaces it as a
    # failed job — and the API rejects it with a 400 before the job is even queued.
    reason = _az._entitle_ineligible_reason(engine, row.provider, source=row.source,
                                        cloud=row.cloud)
    if reason:
        raise _az.CloudDatabaseError(reason)
    from . import entitle_registration_service as ent
    prov_job = _az._provision_job_for(db, row.id)
    if _az._is_atlas(row):
        # Atlas MongoDB is an API-key integration scoped to the cluster's own project:
        # no admin credential, no forwarder, no agent.
        meta = (prov_job.metadata_dict or {}) if prov_job else {}
        result = await ent.register_atlas(
            name=(meta.get("tf_variables") or {}).get("identifier") or f"clouddb-{row.id[:8]}",
            project_id=meta.get("atlas_project_id") or "")
        _record_entitle_registration(db, row, prov_job, result)
        return
    tfv = tf_variables if tf_variables is not None else \
        ((prov_job.metadata_dict or {}).get("tf_variables") if prov_job else None) or {}

    # Per-cloud admin credential key normalization (mirrors _broker_tunnel). The
    # password is never in job metadata (scrubbed) — fall back to the config store
    # (still present until a clean decommission). Cloud SQL SQL Server forces the
    # 'sqlserver' admin login; everything else defaults to 'dbadmin'.
    default_user = ("ADMIN" if engine == "oracle"
                    else "sqlserver" if (engine == "sqlserver" and row.cloud == "gcp")
                    else "dbadmin")
    admin_username = (tfv.get("master_username")
                      or tfv.get("administrator_login") or default_user)
    admin_password = (tfv.get("master_password")
                      or tfv.get("administrator_password")
                      or tfv.get("admin_password")
                      or _az.config_service.get(f"clouddb/{row.id}/admin") or "")
    if not admin_password:
        raise _az.CloudDatabaseError(
            f"no admin credential available for db_id={row.id} "
            f"(provisioning job pruned?) — cannot register in Entitle")

    # Entitle's Microsoft SQL Server connector requires a `version` field — its
    # connection schema lists version/user/password/server/database as mandatory,
    # so omitting it fails schema matching with API 400 "Didn't find matching
    # connection schema" (the same class of failure the postgres `username`/
    # `database` bug caused). Entitle documents 2017/2019; default to "2019", which
    # is compatible with the SQL Server 2022 Cloud SQL provisions for the login/role
    # DDL the connector runs. Override per-tenant via the `entitle_sqlserver_version`
    # config key. Postgres/MySQL don't take a version on this path (postgres has no
    # version field; MySQL registration isn't a current target — see note below).
    version = ""
    if engine == "sqlserver":
        version = _az._cfg("entitle_sqlserver_version") or "2019"
    elif engine == "oracle" and (row.provider or "") == "autonomous":
        # The Oracle connector's `protocol` rides the same slot. OCI Autonomous DB's
        # no-wallet 1521 listener is TLS-only, so plain tcp would never handshake.
        version = "tcps"

    # GCP Cloud SQL's private IP is unreachable from the Entitle agent's own GKE VPC
    # (non-transitive peering). Stand up an on-demand socat forwarder in the sandbox
    # VPC and point Entitle at it. Returns None (no override) for non-GCP DBs or when
    # gcp_entitle_db_proxy_enabled is off; AWS RDS is reachable directly. Raises on a
    # hard failure so a post-hoc register job fails clearly (the provision-path
    # wrapper swallows it).
    from . import entitle_db_proxy_service
    reg_host, reg_port = row.private_host, row.port or 0
    fwd = await entitle_db_proxy_service.ensure_db_forwarder(db, row)
    if fwd:
        reg_host, reg_port = fwd

    result = await ent.register_database(
        engine=engine,
        name=tfv.get("identifier") or f"clouddb-{row.id[:8]}",
        host=reg_host,
        port=reg_port,
        username=admin_username,
        password=admin_password,
        # The connector logs in as the admin and mints server-level principals, so
        # this is the admin-session catalog, not the grant scope. Unreachable for
        # sqlserver today: _entitle_ineligible_reason above rejects every managed
        # flavor (_ENTITLE_VIABLE_SQLSERVER_PROVIDERS is empty), so the sqlserver
        # branch only starts running when RDS Custom / SQL MI are added — both real
        # instances where master is right and `USE` works.
        database=_az.connection_db_name(row, tfv),
        version=version,
        private=True,   # dashboard-built DBs are private (publicly_accessible=false)
        tag="clouddb",
    )
    _record_entitle_registration(db, row, prov_job, result)


def _record_entitle_registration(db: Session, row: CloudDatabase, prov_job, result: dict) -> None:
    """Record a registration on the row, and its Terraform state on the PROVISIONING
    job — where run_decommission reads ``entitle_registration_tf_state`` for teardown."""
    row.entitle_integration_id = result.get("integration_id") or None
    db.commit()
    if prov_job is not None:
        j = db.query(_az.Job).filter(_az.Job.id == prov_job.id).first()
        if j is not None:
            meta = j.metadata_dict or {}
            meta["entitle_registration_tf_state"] = result.get("tf_state_json")
            j.metadata_dict = meta
            db.commit()
    _az.logger.info("clouddb registered in Entitle db_id=%s integration_id=%s",
                row.id, row.entitle_integration_id)


async def _register_entitle(db: Session, *, row: CloudDatabase, engine: str,
                            tf_variables: Optional[dict] = None) -> None:
    """Non-fatal wrapper used on the provision path: register the DB in Entitle but
    never let a registration failure fail the provision (the DB is up regardless)."""
    try:
        await _entitle_register_core(db, row=row, engine=engine, tf_variables=tf_variables)
    except Exception as exc:
        _az.logger.warning("clouddb Entitle registration failed db_id=%s (DB is up): %s",
                       row.id, exc)


async def _deregister_entitle_core(db: Session, *, row: CloudDatabase) -> None:
    """Destroy the DB's Entitle integration using the state stashed on its
    provisioning job, then clear ``entitle_integration_id`` + the state key.
    **Raises** on a real destroy failure."""
    from . import entitle_registration_service as ent, entitle_db_proxy_service
    prov_job = _az._provision_job_for(db, row.id)
    ent_state = ((prov_job.metadata_dict or {}).get("entitle_registration_tf_state")
                 if prov_job else None)
    if ent_state:
        await ent.deregister(ent_state)   # raises on a real failure — surfaced by the caller
        row.entitle_integration_id = None
        db.commit()
        j = db.query(_az.Job).filter(_az.Job.id == prov_job.id).first()
        if j is not None:
            meta = j.metadata_dict or {}
            meta.pop("entitle_registration_tf_state", None)
            j.metadata_dict = meta
            db.commit()
        _az.logger.info("clouddb Entitle integration deregistered db_id=%s", row.id)
    else:
        # Nothing recorded to destroy — just clear any stale id so the UI recovers.
        if row.entitle_integration_id:
            row.entitle_integration_id = None
            db.commit()
        _az.logger.info("clouddb Entitle deregister: no stored state for db_id=%s "
                    "(nothing to destroy)", row.id)
    # Tear down the on-demand GCP reachability forwarder (best-effort; no-op for
    # non-GCP DBs or when none was created). Only reached after a successful
    # deregister above, so a failed destroy leaves the forwarder for retry.
    await entitle_db_proxy_service.teardown_db_forwarder(db, row)


async def run_entitle_register(db: Session, *, db_id: str, job_id: str,
                               action: str = "register") -> None:
    """Worker entry for a ``clouddb_entitle_register`` job: register or deregister
    the DB as an Entitle integration with Job tracking. Mirrors
    ``k8s_service.run_entitle_register``. Marks the job failed on error (unlike the
    provision path's non-fatal wrapper, a post-hoc request should surface failures)."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        _az.job_service.set_failed(db, job_id, f"database {db_id} not found")
        return
    _az.job_service.set_running(db, job_id)
    try:
        if action == "deregister":
            _az.job_service.update_progress(db, job_id, 30, "Removing Entitle integration…")
            await _deregister_entitle_core(db, row=row)
        else:
            if not _registration_enabled():
                raise _az.CloudDatabaseError(
                    "Entitle registration is disabled (set entitle_registration_enabled)")
            if not row.private_host:
                raise _az.CloudDatabaseError(
                    "database has no private host yet — wait for provisioning to finish")
            _az.job_service.update_progress(db, job_id, 30, "Registering database in Entitle…")
            await _entitle_register_core(db, row=row, engine=row.engine, tf_variables=None)
            if not row.entitle_integration_id:
                raise _az.CloudDatabaseError("Entitle registration returned no integration id")
        _az.job_service.set_completed(db, job_id, {
            "db_id": db_id, "action": action,
            "entitle_integration_id": row.entitle_integration_id,
        })
        _az.logger.info("clouddb entitle %s complete db_id=%s integration_id=%s",
                    action, db_id, row.entitle_integration_id)
    except Exception as exc:
        _az.job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("clouddb entitle %s job failed db_id=%s: %s", action, db_id, exc)


def connection_info(db: Session, db_id: str) -> dict:
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        raise _az.CloudDatabaseError(f"database {db_id} not found")
    # jump_item_id is the PRA protocol-tunnel jump a user opens to reach the
    # private DB (populated once the tunnel is brokered; null if PRA is unset).
    return {
        "db_id": row.id, "engine": row.engine, "cloud": row.cloud,
        "provider": row.provider,
        # source lets a caller tell a provisioned row from a registered one without
        # reaching for the ORM — the Entitle pre-flight in the API needs it.
        "source": row.source or "provisioned",
        "status": row.status, "private_host": row.private_host, "port": row.port,
        "jump_item_id": row.jump_item_id,
        # The database to name in a connection string / after sqlcmd's -d.
        "db_name": row.db_name, "connect_db_name": _az.connection_db_name(row),
    }


def _engine_connection_vars(row, prov_meta: Optional[dict] = None) -> dict:
    """The keys only some engines need, merged into the engine-independent set.

    MongoDB authenticates against an auth database rather than opening a catalog, and an
    Atlas cluster additionally requires TLS and wants its replica set named so the
    driver can find the primary. Nothing is added for the SQL engines, whose plays (and
    whose tests) pin the exact six keys."""
    if (row.engine or "") != "mongodb":
        return {}
    atlas = _az._is_atlas(row)
    return {
        "db_provider": row.provider or "",
        "db_auth_source": _az.connection_db_name(row) or "admin",
        "db_tls": atlas,
        "db_replica_set": ((prov_meta or {}).get("atlas_replica_set") or "") if atlas else "",
    }


async def _registered_connection_vars(row) -> dict:
    """Connection vars for a registered database, credential checked out just-in-time.

    Mirrors the VM path in ``ansible_local_run_service``: check out against the pinned
    system/account, use the value inline, and let the request expire on its duration.
    That path only checks a request back in when it made an ephemeral store copy — the
    inline runners (local, ACI) leave expiry to Password Safe, and this is one of those.
    """
    from . import btapi_service
    ref = _az.managed_account_ref(row)
    duration = int(_az._cfg("ansible_managed_request_duration_min") or 60)
    try:
        _req_id, credential = await btapi_service.get_ps_credential_with_request(
            ref["system_id"], ref["account_id"], duration_min=duration,
            uses_ssh_key=ref.get("uses_ssh_key", False))
    except btapi_service.BTAPIError as exc:
        raise _az.CloudDatabaseError(
            f"Password Safe checkout failed for database {row.id}: {exc}") from exc
    if not credential:
        raise _az.CloudDatabaseError(
            f"Password Safe returned an empty credential for database {row.id}")

    engine = row.engine
    # connection_db_name already encodes the registered asymmetry: the operator's
    # own entry wins and master is only the fallback.
    db_name = _az.connection_db_name(row)
    from . import managed_accounts as ma
    return {
        "db_engine": engine,
        "db_login_host": row.private_host or "",
        "db_login_port": row.port or _DEFAULT_PORTS.get(engine),
        # The account name is the login identity, minus any cloud-plugin scope suffix —
        # the same normalization the SSH path applies before using it as ansible_user.
        "db_login_user": ma.ssh_login_user(ref.get("account_name") or ""),
        "db_login_password": credential,
        "db_name": db_name,
        **_engine_connection_vars(row),
    }


async def _ps_onboarded_connection_vars(db: Session, row) -> dict:
    """Connection vars for a PROVISIONED database, connecting as the Password Safe
    managed account this row was onboarded with rather than as the stored admin.

    Mirrors :func:`_registered_connection_vars` exactly — same just-in-time checkout,
    same request duration, same "let the request expire on its own" contract, because
    these runners inject the value inline and never make an ephemeral store copy. The
    only difference is where the ref comes from: a registered row carries a
    ``psmanaged:`` blob in ``credentials_ref``; a provisioned one carries the pair of
    id columns that onboarding wrote.

    **The account this connects as is privilege-free**, and that is deliberate on the
    onboarding side: ``cloud_db_sql_service`` creates ``psafe_<id12>`` with a bare
    LOGIN and no GRANTs, because it exists to be rotated rather than to read anything
    (on Azure SQL it gets a contained user in ``master`` only). So a playbook that
    actually touches data will fail on permissions unless the operator has granted
    this user what it needs out of band. That is why the caller gates this on an
    opt-in that defaults OFF — see ``clouddb_ansible_use_ps_account``.
    """
    from . import btapi_service

    duration = int(_az._cfg("ansible_managed_request_duration_min") or 60)
    try:
        _req_id, credential = await btapi_service.get_ps_credential_with_request(
            int(row.ps_managed_system_id), int(row.ps_managed_account_id),
            duration_min=duration)
    except btapi_service.BTAPIError as exc:
        raise _az.CloudDatabaseError(
            f"Password Safe checkout failed for database {row.id}: {exc}") from exc
    except (TypeError, ValueError) as exc:
        raise _az.CloudDatabaseError(
            f"database {row.id} has a malformed Password Safe onboarding record "
            f"(system={row.ps_managed_system_id!r} account={row.ps_managed_account_id!r}) "
            f"— re-register it in Password Safe") from exc
    if not credential:
        raise _az.CloudDatabaseError(
            f"Password Safe returned an empty credential for database {row.id}")

    prov_job = _az._provision_job_for(db, row.id)
    tfv = ((prov_job.metadata_dict or {}).get("tf_variables") if prov_job else None) or {}
    return {
        "db_engine": row.engine,
        "db_login_host": row.private_host or "",
        "db_login_port": row.port or _DEFAULT_PORTS.get(row.engine),
        # Derived, never spelled a second time: the name here and the name the
        # onboarding SQL created have to be the same string or the login fails with a
        # credential that is perfectly valid.
        "db_login_user": _az._managed_user_name(row.id),
        "db_login_password": credential,
        "db_name": _az.connection_db_name(row, tfv),
        **_engine_connection_vars(row, prov_job.metadata_dict if prov_job else None),
    }


async def ansible_connection_vars(db: Session, db_id: str) -> dict:
    """Connection variables an Ansible ``localhost`` play uses to reach this managed
    DB over the network. Resolved server-side and injected as **scrubbed secret
    extra-vars** — the operator never sees them.

    The per-cloud admin-credential normalization mirrors :func:`_broker_tunnel` /
    :func:`_entitle_register_core` exactly:
      - user     — ``master_username`` | ``administrator_login`` from the provisioning
                   job's tf_variables, with the Cloud SQL SQL Server (``sqlserver``) /
                   Oracle (``ADMIN``) overrides, else ``dbadmin``.
      - password — the encrypted config store (``clouddb/{id}/admin``); tf_variables
                   never carry it (scrubbed).
      - db_name  — :func:`connection_db_name`: ``master`` for SQL Server (you connect
                   to ``master``; RDS omits a db_name), the ADB name for Oracle, else
                   the recorded catalog. **Not** the Entitle grant scope — see
                   ``cloud_db_adapter_service._database_name``.

    The returned keys are engine-independent so one sample playbook maps them onto any
    module's args (``login_host: "{{ db_login_host }}"`` …). Raises
    :class:`CloudDatabaseError` when the row or its admin credential can't be resolved."""
    row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
    if not row:
        raise _az.CloudDatabaseError(f"database {db_id} not found")
    # A registered database has no Terraform state and no provisioning job, so there is
    # no tf_variables to read a credential out of. It carries a Password Safe managed
    # account instead, checked out at run time. Everything below this line is the
    # provisioned path, unchanged.
    if row.source == "registered":
        return await _registered_connection_vars(row)
    # A PROVISIONED row that was onboarded into Password Safe can connect as its OWN
    # managed account — the per-object credential, unique by construction, with no
    # picker needed. Opt-in and OFF by default because that account is deliberately
    # privilege-free (see _ps_onboarded_connection_vars); turning it on without
    # granting it anything turns working runs into permission errors.
    if (row.ps_managed_system_id and row.ps_managed_account_id
            and _az.config_service.get_bool("clouddb_ansible_use_ps_account", False)):
        return await _ps_onboarded_connection_vars(db, row)
    engine = row.engine
    prov_job = _az._provision_job_for(db, db_id)
    tfv = ((prov_job.metadata_dict or {}).get("tf_variables") if prov_job else None) or {}

    default_user = ("ADMIN" if engine == "oracle"
                    else "sqlserver" if (engine == "sqlserver" and row.cloud == "gcp")
                    else "dbadmin")
    admin_username = (tfv.get("master_username")
                      or tfv.get("administrator_login") or default_user)
    admin_password = (tfv.get("master_password")
                      or tfv.get("administrator_password")
                      or tfv.get("admin_password")
                      or _az.config_service.get(f"clouddb/{row.id}/admin") or "")
    if not admin_password:
        raise _az.CloudDatabaseError(
            f"no admin credential available for db_id={row.id} "
            f"(provisioning job pruned?) — cannot build Ansible connection vars")

    # The play connects as the admin, so this is the admin-session catalog — the same
    # one the tunnel targets. connection_db_name already carries the Oracle fallback.
    db_name = _az.connection_db_name(row, tfv)

    return {
        "db_engine": engine,
        "db_login_host": row.private_host or "",
        "db_login_port": row.port or _DEFAULT_PORTS.get(engine),
        "db_login_user": admin_username,
        "db_login_password": admin_password,
        "db_name": db_name,
        **_engine_connection_vars(row, prov_job.metadata_dict if prov_job else None),
    }


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
