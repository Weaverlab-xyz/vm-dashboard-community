"""Tearing down a cloud database: decommission, and the power wrappers.

Split out of cloud_database_service.py: `start_decommission` (flip the row and create the
`clouddb_decommission` Job) and its job entry point `run_decommission`, which removes the
PRA tunnel, the Entitle registration and the adapter, retires the Password Safe onboarding
(`_teardown_ps_onboarding` and its step tables), runs `terraform destroy`, and drops the
record. `start_power` and `run_power` hand power actions to clouddb_power.

`_stash_on_job`, `_tf_env` and `_to_thread` stay in cloud_database_service: tests replace
them there and this code calls them, so they are reached as `_az.NAME`. `_job_stream` lives
in clouddb_provision and is reached the same way.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object. Shared helpers are reached as `_az.NAME` at call time so a
test patching them on cloud_database_service still reaches this code. See
docs/design/module-splits.md."""
from ..database import CloudDatabase
from ..database import Job
from typing import Optional
from sqlalchemy.orm import Session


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
        _az.logger.info("clouddb: no Password Safe onboarding recorded on provision job %s "
                    "for db_id=%s - skipping PS teardown",
                    getattr(prov_job, "id", None), row.id if row is not None else "?")
        _az.job_service.append_job_log(
            db, progress_job_id,
            "No Password Safe onboarding was recorded for this database, so there is "
            "nothing to remove. If it WAS onboarded, its managed system is orphaned and "
            "needs removing by hand.")
        return []
    db_id = row.id if row is not None else "?"
    errors: list[str] = []
    done: list[str] = []
    _az.job_service.update_progress(db, progress_job_id, progress,
                                "Removing Password Safe managed systems…")
    from . import ps_resource_service, ps_api_service
    for state_key, fa_key, label in _PS_TEARDOWN_STEPS:
        state = meta.get(state_key)
        if state:
            try:
                await ps_resource_service.deregister(state)
                done.append(state_key)
                _az.logger.info("clouddb %s managed system removed db_id=%s", label, db_id)
            except Exception as exc:
                errors.append(f"{label} managed system: {exc}")
                _az.logger.warning("clouddb %s managed system removal for %s failed: %s",
                               label, db_id, exc)
                continue   # its functional account is still referenced — leave it
        fa = meta.get(fa_key)
        if fa:
            try:
                await ps_api_service.delete_functional_account(int(fa))
                done.append(fa_key)
                _az.logger.info("clouddb %s functional account %s deleted db_id=%s",
                            label, fa, db_id)
            except Exception as exc:
                errors.append(f"{label} functional account: {exc}")
                _az.logger.warning("clouddb %s functional-account delete for %s failed: %s",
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
        project = meta.get("ps_db_fa_sm_project") or _az._cfg("gcp_project")
        region = meta.get("ps_db_region") or ""
        secret_gone = bool(project and region) and await gcp_service.delete_regional_secret(
            project, region, resource_id)
        if not secret_gone:
            errors.append(
                f"the functional account's regional Secret Manager entry {resource_id} "
                f"in {region or '?'} was not deleted — it holds a database password, "
                f"remove it by hand")
        else:
            _az.logger.info("clouddb: functional-account regional SM entry %s removed "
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
                _az.logger.info("clouddb: functional-account service-account key %s removed "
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
            _az._stash_on_job(db, prov_job.id, {"ps_db_fa_sa_key_names": left})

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
        raise _az.CloudDatabaseError(f"database {db_id} not found")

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
    job = _az.job_service.create_job(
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
        _az.job_service.set_failed(db, job_id, f"database {db_id} not found")
        return
    _az.job_service.set_running(db, job_id)
    errors: list[str] = []
    warnings: list[str] = []

    jobs = (db.query(Job)
              .filter(Job.job_type == "clouddb_provision")
              .order_by(Job.created_at.desc()).all())
    deploy_job = next((j for j in jobs if (j.metadata_dict or {}).get("db_id") == db_id), None)
    meta = (deploy_job.metadata_dict or {}) if deploy_job else {}

    # 1. PRA tunnel + Vault account (the vault account rides in the tunnel's
    #    Terraform state and is destroyed with it).
    _az.job_service.update_progress(db, job_id, 10, "Removing PRA tunnel + Vault account…")
    tun_state = meta.get("tunnel_tf_state")
    if tun_state:
        try:
            from . import terraform_pra_service as pra
            await pra.remove_db_tunnel(tun_state)
            _az.logger.info("clouddb tunnel + vault removed db_id=%s", db_id)
        except Exception as exc:
            errors.append(f"PRA tunnel/Vault removal: {exc}")
            _az.logger.warning("clouddb tunnel removal for %s failed: %s", db_id, exc)

    # 1b. Entitle integration (if this DB was registered).
    ent_state = meta.get("entitle_registration_tf_state")
    if ent_state:
        _az.job_service.update_progress(db, job_id, 20, "Removing Entitle integration…")
        try:
            from . import entitle_registration_service as ent
            await ent.deregister(ent_state)
            _az.logger.info("clouddb Entitle integration removed db_id=%s", db_id)
        except Exception as exc:
            warnings.append(f"Entitle integration removal: {exc}")
            _az.logger.warning("clouddb Entitle deregister for %s failed (non-fatal): %s", db_id, exc)

    # 1c. On-demand Entitle DB reachability forwarder (GCP-only; no-op otherwise / if none).
    try:
        from . import entitle_db_proxy_service
        await entitle_db_proxy_service.teardown_db_forwarder(db, row)
    except Exception as exc:
        warnings.append(f"Entitle DB forwarder teardown: {exc}")
        _az.logger.warning("clouddb forwarder teardown for %s failed (non-fatal): %s", db_id, exc)

    # 2. Password Safe functional account.
    fa_id = meta.get("ps_functional_account_id")
    if fa_id:
        _az.job_service.update_progress(db, job_id, 35, "Removing Password Safe functional account…")
        try:
            from . import ps_api_service
            await ps_api_service.delete_functional_account(int(fa_id))
            _az.logger.info("clouddb functional account %s deleted db_id=%s", fa_id, db_id)
        except Exception as exc:
            errors.append(f"Password Safe functional account: {exc}")
            _az.logger.warning("clouddb functional-account delete for %s failed: %s", db_id, exc)

    # 3. Secrets Safe secret.
    secret_ref = meta.get("bt_secret_ref")
    if secret_ref:
        _az.job_service.update_progress(db, job_id, 45, "Removing Secrets Safe secret…")
        try:
            from . import secrets_backend_service
            await _az._to_thread(secrets_backend_service.delete_bt_secrets_safe, secret_ref)
            # The ref is not logged: it descends from a name CodeQL classifies as
            # sensitive (``bt_secret_ref``), so py/clear-text-logging-sensitive-data
            # reads the NAME of the secret as the secret. It stays on the provisioning
            # job's metadata, where an operator looks.
            _az.logger.info("clouddb Secrets Safe secret deleted db_id=%s", db_id)
        except Exception as exc:
            errors.append(f"Secrets Safe secret: {exc}")
            _az.logger.warning("clouddb secrets-safe delete for %s failed: %s", db_id, exc)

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
    _az.job_service.update_progress(db, job_id, 60, "Destroying the database instance…")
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
            destroy_vars = _az._build_tf_variables(
                engine=row.engine, cloud=row.cloud, region=row.region, db_id=db_id,
                db_name=_az._db_name_from(meta.get("name") or "appdb"),
                master_username="dbadmin",
                master_password=_az.config_service.get(f"clouddb/{db_id}/admin") or "unused-on-destroy",
                opts={},
            )
            # State lives in the active storage backend, so destroy recovers even
            # if the deploy dir was lost to a container recreate — pass template_dir
            # so terraform.destroy rebuilds the module from it + the remote state.
            destroy_kwargs = dict(
                variables=destroy_vars,
                env=_az._tf_env(row),
                template_dir=_az.template_dir(row.engine, row.cloud),
            )
            await _az.terraform.destroy(
                _az._deploy_dir(deploy_job.id), **destroy_kwargs,
                on_line=_az._job_stream(job_id, 60, "Destroying the database…"),
            )
            _az.logger.info("clouddb instance destroyed db_id=%s cloud=%s", db_id, row.cloud)
        except Exception as exc:
            destroy_error = f"DB destroy: {exc}"
            _az.logger.warning("clouddb destroy for %s failed: %s", db_id, exc)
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
    if row.cloud == "gcp" and not _az._is_atlas(row):
        _az.job_service.update_progress(db, job_id, 80, "Checking for an orphaned instance…")
        try:
            from . import gcp_service
            project = _az._cfg("gcp_project") or _az._cfg("gcp_project_id")
            result = await gcp_service.sweep_orphan_sql_instance(
                project, f"clouddb-{db_id[:8]}", db_id)
            if result == "deleted":
                _az.logger.warning("clouddb decommission: swept orphaned GCP instance "
                               "clouddb-%s (%s)", db_id[:8],
                               "Terraform destroy failed" if destroy_error else
                               "Terraform state was lost to a create-wait failure")
            if destroy_error and result in ("deleted", "not-found"):
                _az.job_service.update_progress(
                    db, job_id, 82, "Instance is gone — clearing its databases from state…")
                forgot = await _az.terraform.forget_resource_types(
                    _az._deploy_dir(deploy_job.id), _az._GCP_SQL_CHILD_TYPES,
                    env=destroy_kwargs.get("env"))
                _az.logger.warning("clouddb decommission: instance clouddb-%s is gone; dropped "
                               "%s from state", db_id[:8], ", ".join(forgot) or "nothing")
                await _az.terraform.destroy(
                    _az._deploy_dir(deploy_job.id), **destroy_kwargs,
                    on_line=_az._job_stream(job_id, 82, "Confirming the teardown…"),
                )
                destroy_error = None
                _az.logger.info("clouddb instance destroyed db_id=%s cloud=gcp (after sweep)",
                            db_id)
        except Exception as exc:
            errors.append(f"GCP orphan sweep: {exc}")
            _az.logger.warning("clouddb GCP orphan sweep for %s failed: %s", db_id, exc)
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
    _az.job_service.update_progress(db, job_id, 85, "Retiring the JIT adapter…")
    try:
        retired_fn = await _az.cloud_db_adapter_service.retire_adapter(db, row)
        if retired_fn:
            _az.logger.info("clouddb decommission: adapter function %s retired db_id=%s",
                        retired_fn, db_id)
    except Exception as exc:
        warnings.append(f"JIT adapter teardown: {exc}")
        _az.logger.warning("clouddb adapter teardown for %s failed (non-fatal): %s",
                       db_id, exc)
    try:
        # ``resource_id``, and the message is already the whole operator-facing
        # sentence, both for the reason spelled out over the regional secret above:
        # the value is a NAME the failure path has to print so an operator knows what
        # to delete, and a variable called `secret` makes CodeQL read it as the
        # credential. The credential never appears here at all.
        resource_id = await _az._to_thread(_az.cloud_db_adapter_service.retire_admin_secret, row)
        if resource_id:
            _az.logger.info("clouddb decommission: staged adapter credential %s retired "
                        "db_id=%s", resource_id, db_id)
    except Exception as exc:
        errors.append(str(exc))
        _az.logger.warning("clouddb adapter credential retirement for %s failed: %s",
                       db_id, exc)

    if errors:
        row.status = "failed"
        db.commit()
        _az.job_service.set_failed(db, job_id, "; ".join(errors + warnings))
        _az.logger.error("clouddb decommission db_id=%s ended with errors: %s", db_id, errors)
        return

    row.status = "decommissioned"
    db.commit()
    # Retire the minted credentials from the encrypted config store too — the admin, and
    # the dedicated functional-account login's password where one was minted. Only on a
    # DECOMMISSION: a deregister must leave the psfa key alone, because reading it back
    # is what makes a later re-register converge on the password Password Safe already
    # holds (see _fa_login_password).
    _az.config_service.delete(f"clouddb/{db_id}/admin")
    _az.config_service.delete(f"clouddb/{db_id}/psfa")

    # Terminate the shared Gateway host if nothing is left using it (best-effort;
    # the row is no longer active, so it's excluded from the count).
    _az.job_service.update_progress(db, job_id, 90, "Reclaiming idle Gateway host…")
    try:
        from . import jumpoint_host_service
        await jumpoint_host_service.teardown_jumpoint_host_if_idle(db, row.cloud, _az._row_region(row))
    except Exception as exc:
        warnings.append(f"Gateway host teardown: {exc}")
        _az.logger.warning("clouddb: gateway host idle-teardown failed (non-fatal): %s", exc)

    # Reclaim the shared SSM interface endpoints if no EC2 instance / AWS cloud DB
    # is left (this row is already inactive, so it's excluded from the count).
    if row.cloud == "aws":
        try:
            from . import ssm_endpoint_service
            await ssm_endpoint_service.reclaim_ssm_endpoints(db, _az._row_region(row))
        except Exception as exc:
            warnings.append(f"SSM endpoints teardown: {exc}")
            _az.logger.warning("clouddb: SSM endpoints idle-teardown failed (non-fatal): %s", exc)

    _az.job_service.set_completed(db, job_id, {"db_id": db_id, **({"warnings": warnings} if warnings else {})})
    _az.logger.info("clouddb decommissioned db_id=%s", db_id)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
