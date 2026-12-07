"""Provisioning a cloud database with Terraform, and everything the apply does around it.

Split out of cloud_database_service.py: `provision` (validate, record the row and its
`clouddb_provision` Job) and its job entry point `run_provision_apply`, with what the apply
needs. That covers the progress milestones read from Terraform's log, the GCP SQL instance
reclaim after a create that half-failed, the provision-failure summary, the PRA Gateway
and DB tunnel (`_pra_configured`, `_resolve_ecs_deploy_key`, `_ensure_jumpoint_node`,
`_broker_tunnel`), the adapter pairing and the Password Safe credential stash.

`_create_db_managed_user` and its Azure variant stay in cloud_database_service: a test
replaces one there and `run_provision_apply` calls them, so they are reached as `_az.NAME`.
`_tf_env`, `_cfg`, `_pscli_configured` and `_stash_on_job` stay for the same reason or
because code that stays calls them.

Everything is re-exported from cloud_database_service, so `cloud_database_service.NAME`
still resolves to the same object. Shared helpers are reached as `_az.NAME` at call time so a
test patching them on cloud_database_service still reaches this code. See
docs/design/module-splits.md."""
import json
import secrets
from ..database import CloudDatabase
from typing import Optional
from sqlalchemy.orm import Session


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
    if engine not in _az.VALID_ENGINES:
        raise _az.CloudDatabaseError(f"unknown engine {engine!r} (expected one of {sorted(_az.VALID_ENGINES)})")
    if cloud not in _az.VALID_CLOUDS:
        raise _az.CloudDatabaseError(f"unknown cloud {cloud!r} (expected one of {sorted(_az.VALID_CLOUDS)})")
    if not region:
        raise _az.CloudDatabaseError("region is required")
    if (engine, cloud) not in _az._IMPLEMENTED:
        raise NotImplementedError(
            f"{engine} on {cloud} is not available yet"
        )
    if _az._PROVIDER.get((engine, cloud)) == "atlas":
        # Everything the Atlas apply needs that can be checked now, BEFORE the row
        # exists: a failure past this point leaves a row stuck in "provisioning".
        if not (opts.get("atlas_org_id") or _az._cfg("atlas_org_id")):
            raise _az.CloudDatabaseError(
                "MongoDB Atlas is not configured: set the organization ID under "
                "Settings → Databases → MongoDB Atlas")
        _az._atlas_env()
        if not opts.get("atlas_region"):
            _az.atlas_region_name(cloud, region)

    wg = _az._canonical_workgroup(workgroup)

    from . import expiry_policy
    row = CloudDatabase(
        engine=engine,
        provider=_az._PROVIDER.get((engine, cloud)),
        cloud=cloud,
        region=region,
        port=_az._DEFAULT_PORTS.get(engine),
        status="provisioning",
        created_by=created_by,
        created_at=_az.utcnow(),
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
    _az.config_service.set(f"clouddb/{row.id}/admin", master_password)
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
    tf_variables = _az._build_tf_variables(
        engine=engine, cloud=cloud, region=region, db_id=row.id,
        db_name=_az._db_name_from(name), master_username=master_username,
        master_password=master_password, opts=opts,
    )
    job_meta["tf_variables"] = {k: v for k, v in tf_variables.items()
                                if k not in _az._SECRET_TF_KEYS}
    # Record the catalog on the row as well, so nothing depends on this job surviving:
    # the Databases page shows it and the Entitle cloud-function adapter scopes its
    # grants to it. Exactly the -var, with no engine substitution — that is what makes
    # the column definitionally equal to what Terraform was handed. RDS SQL Server
    # leaves it NULL because its module creates no user database (see the branch in
    # _build_tf_variables); `master` is applied on read by connection_db_name instead.
    row.db_name = tf_variables.get("db_name") or None
    db.commit()
    job = _az.job_service.create_job(
        db, job_type="clouddb_provision", created_by=created_by,
        metadata=job_meta, workgroup=wg,
    )

    _az.logger.info("clouddb provisioned record db_id=%s engine=%s cloud=%s job_id=%s",
                row.id, engine, cloud, job.id)
    return {"ok": True, "db_id": row.id, "job_id": job.id, "tf_variables": tf_variables}


def _pra_configured() -> bool:
    """True when a PRA/SRA appliance + Gateway + Asset Group are configured —
    the prerequisites for brokering a tunnel. When false, a DB is still
    provisioned/recorded; it just isn't reachable until PRA is set up."""
    return all(_az._cfg(k) for k in ("bt_api_host", "bt_jumpoint_name", "bt_jump_group_name"))


async def _resolve_ecs_deploy_key() -> str:
    """BeyondTrust Gateway Docker deploy key — same resolution as the EC2
    deploy flow (api/aws.py:_resolve_aws_ecs_deploy_key): direct config field
    first, then the legacy Password-Safe title. Empty when neither is set."""
    direct = _az._cfg("aws_ecs_docker_deploy_key")
    if direct:
        return direct
    title = _az._cfg("bt_ps_deploy_key_title")
    if title:
        from . import btapi_service
        try:
            return await btapi_service.get_ps_secret(title)
        except Exception as exc:
            _az.logger.warning("clouddb: deploy key fetch from Password Safe failed: %s", exc)
    return ""


async def _ensure_jumpoint_node(region: str) -> None:
    """Make sure the ECS-hosted Gateway (the PRA gateway) has at least one
    live node before brokering a tunnel. The tunnel jump item can be created
    with zero nodes online, but it shows 'Unavailable' in PRA until a node
    registers — so check the Gateway cluster for a running task and start one
    (the same launch the EC2 deploy flow does) only when there is none.
    Non-fatal throughout, like the EC2 path."""
    from . import aws_service
    cluster = _az._cfg("bt_ecs_cluster")
    family = _az._cfg("bt_ecs_task_family")
    try:
        tasks = await aws_service.list_ecs_tasks(region, cluster)
    except Exception as exc:
        _az.logger.warning("clouddb: could not list Gateway ECS tasks (%s) — skipping node check", exc)
        return
    live = [t for t in tasks
            if t.get("lastStatus") in ("PROVISIONING", "PENDING", "RUNNING")
            and f"task-definition/{family}:" in (t.get("taskDefinitionArn") or "")]
    if live:
        _az.logger.info("clouddb: Gateway node already up (%d live task(s) in cluster %s)",
                    len(live), cluster)
        return

    launch_type = (_az._cfg("bt_ecs_launch_type") or "EC2").upper()
    subnet_id = _az._cfg("bt_ecs_jumpoint_subnet_id")
    sg_ids = [s.strip() for s in _az._cfg("bt_ecs_jumpoint_security_group_id").split(",") if s.strip()]
    deploy_key = await _resolve_ecs_deploy_key()
    # EC2/host-networking takes its network from the container instance (the
    # sandbox provisions it), so only the deploy key is required here; the
    # legacy FARGATE path still needs a task subnet + SG.
    missing_net = (launch_type != "EC2") and not (subnet_id and sg_ids)
    if not deploy_key or missing_net:
        need = "aws_ecs_docker_deploy_key"
        if missing_net:
            need += ", bt_ecs_jumpoint_subnet_id, bt_ecs_jumpoint_security_group_id"
        _az.logger.warning(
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
            cpu=_az._cfg("bt_ecs_cpu"),
            memory=_az._cfg("bt_ecs_memory"),
            execution_role_arn=_az._cfg("bt_ecs_execution_role_arn"),
            image=_az._cfg("bt_ecs_image"),
            launch_type=launch_type,
        )
        _az.logger.info("clouddb: started Gateway ECS node %s (launch_type=%s) — "
                    "registers with PRA in ~1-2 min", arn.split("/")[-1], launch_type)
    except Exception as exc:
        _az.logger.warning("clouddb: Gateway ECS node launch failed (non-fatal): %s", exc)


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
        await jumpoint_host_service.ensure_jumpoint_host(row.cloud, _az._row_region(row))
    except Exception as exc:
        _az.logger.warning("clouddb: ensure gateway host (broker) failed (non-fatal): %s", exc)
    try:
        jump_name = tf_variables.get("identifier") or f"clouddb-{row.id[:8]}"
        job = db.query(_az.Job).filter(_az.Job.id == job_id).first()
        vault_group_id = ((job.metadata_dict or {}).get("vault_account_group_id")
                          if job is not None else None)
        # Per-DB PRA overrides win over the configured defaults.
        cred_ref = row.pra_credential_ref
        client_secret = _az.config_service.resolve_reference(cred_ref) if cred_ref else ""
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
            jump_group_name=row.jump_group or _az._cfg("bt_jump_group_name"),
            jumpoint_name=row.jumpoint_name or _az._cfg("bt_jumpoint_name"),
            client_secret=client_secret,
            username=admin_username,
            # The admin session catalog, resolved from the row by the same function
            # the Databases page and the Connection dialog use — NOT the Entitle
            # grant scope (cloud_db_adapter_service._database_name).
            database=_az.connection_db_name(row, tf_variables),
            tag="clouddb",
            # Vault account for credential injection at tunnel launch; rides in
            # the same workspace/state so decommission destroys it too. The
            # account group makes it visible to users via group policies.
            admin_password=admin_password,
            vault_account_name=vault_account_name,
            vault_account_group_id=vault_group_id,
            # A tcp tunnel (oracle / mongodb) forwards this port; the
            # protocol-aware tunnels ignore it.
            port=row.port or _az._DEFAULT_PORTS.get(engine, 0),
        )
        row.jump_item_id = tun.get("tunnel_jump_id") or None
        db.commit()
        job = db.query(_az.Job).filter(_az.Job.id == job_id).first()
        if job is not None:
            meta = job.metadata_dict or {}
            meta["tunnel_tf_state"] = tun.get("tf_state_json")   # scrubbed of secrets
            meta["vault_account_id"] = tun.get("vault_account_id")
            meta["vault_account_name"] = vault_account_name      # pravault managed-account name
            job.metadata_dict = meta
            db.commit()
        _az.logger.info("clouddb tunnel brokered db_id=%s jump_item_id=%s vault_account_id=%s",
                    row.id, row.jump_item_id, tun.get("vault_account_id"))
    except Exception as exc:
        _az.logger.warning("clouddb tunnel brokering failed db_id=%s (DB is up, no tunnel): %s",
                       row.id, exc)




# Actions accepted by the post-provision entitle-register endpoint / job.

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
        _az.logger.info("clouddb: adapter pairing queued db_id=%s job_id=%s (%s)",
                    row.id, result["job_id"],
                    cloud_db_adapter_service.adapter_required(engine))
    except Exception as exc:
        _az.logger.warning("clouddb: adapter pairing could not be queued db_id=%s "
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
    if not _az._pscli_configured():
        _az.logger.info("clouddb: Password Safe (pscli_*) not configured — skipping "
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
        _az.logger.info("clouddb: Password Safe functional account %r created (id=%s) db_id=%s",
                    name, fa_id, row.id)
    except Exception as exc:
        _az.logger.warning("clouddb: functional-account creation failed db_id=%s (non-fatal): %s",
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
            "database": _az.connection_db_name(row, tf_variables),
            "username": admin_username,
            "password": admin_password,
        })
        ref = await _az._to_thread(
            secrets_backend_service.write_bt_secrets_safe, name, secret_doc)
        stash["bt_secret_ref"] = ref
        _az.logger.info("clouddb: Secrets Safe secret stored at %r db_id=%s", ref, row.id)
    except Exception as exc:
        _az.logger.warning("clouddb: Secrets Safe write failed db_id=%s (non-fatal): %s",
                       row.id, exc)

    if stash:
        job = db.query(_az.Job).filter(_az.Job.id == job_id).first()
        if job is not None:
            meta = job.metadata_dict or {}
            meta.update(stash)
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
        _az.job_service.cancel_check(job_id, state)  # stop terraform if the job was cancelled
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
    if row.cloud != "gcp" or _az._is_atlas(row):
        return None
    low = str(exc).lower()
    if not any(m in low for m in _GCP_RECLAIMABLE_APPLY_MARKERS):
        return None
    from . import gcp_service
    project = (tf_variables.get("project")
               or _az._cfg("gcp_project") or _az._cfg("gcp_project_id"))
    name = tf_variables.get("identifier") or f"clouddb-{row.id[:8]}"
    _az.logger.warning("clouddb apply: GCP apply failed with the create possibly in flight "
                   "for %s — checking whether GCP created the instance anyway", name)
    body = await gcp_service.wait_sql_instance_runnable(project, name, row.id)
    if not body:
        _az.logger.warning("clouddb apply: %s not reclaimable (absent / not ours / not "
                       "RUNNABLE) — failing the provision", name)
        return None
    _az.logger.warning("clouddb apply: %s is RUNNABLE despite the failed apply — importing "
                   "it into state and re-applying to converge", name)
    try:
        await _az.terraform.import_resource(
            _az._deploy_dir(job_id), "google_sql_database_instance.this", f"{project}/{name}",
            env=_az.terraform_provider_env.provider_env(row.cloud),
            template_dir=_az.template_dir(engine, row.cloud), variables=tf_variables)
    except _az.terraform.TerraformError as imp_exc:
        # An INTERRUPTED apply can have committed the instance to state before it was
        # stopped (the create-wait error never does — it always clears the id). Terraform
        # then refuses the import as "Resource already managed by Terraform", which means
        # state is already correct and the re-apply below is the only part still missing.
        # Without this the widened trigger would turn a recoverable interrupt into a
        # second, more confusing failure.
        if "already managed by terraform" not in str(imp_exc).lower():
            raise
        _az.logger.info("clouddb apply: %s is already in state — skipping the import and "
                    "re-applying to converge", name)
    return await _az.terraform.apply(
        _az._deploy_dir(job_id), tf_variables, template_dir=_az.template_dir(engine, row.cloud),
        env=_az.terraform_provider_env.provider_env(row.cloud),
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
    if not isinstance(exc, _az.terraform.TerraformError):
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
        _az.logger.warning("clouddb apply: row %s vanished", db_id)
        return
    _az.job_service.set_running(db, job_id)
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
        _pw_key = ("master_password" if _az._is_atlas(row) else
                   {"azure": "administrator_password", "oci": "admin_password"}.get(row.cloud, "master_password"))
        _pw = _az.config_service.get_fresh(f"clouddb/{db_id}/admin")
        if not _pw:
            raise _az.CloudDatabaseError(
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
        if _az._is_atlas(row):
            if not _pra_configured():
                raise _az.CloudDatabaseError(
                    "a MongoDB Atlas cluster is reachable only through the PRA gateway, "
                    "and PRA is not configured")
            from . import jumpoint_host_service
            placement: dict = {}
            await jumpoint_host_service.ensure_jumpoint_host(
                row.cloud, _az._row_region(row), placement=placement)
            egress_ip = placement.get("egress_ip")
            if not egress_ip:
                raise _az.CloudDatabaseError(
                    f"the {row.cloud} gateway in {_az._row_region(row)} reported no egress IP, "
                    f"so the Atlas access list would admit nothing — check the gateway "
                    f"host has a public IP")
            tf_variables["access_cidrs"] = _az._atlas_access_cidrs(egress_ip)
            _az.job_service.append_job_log(
                db, job_id, f"Atlas access list: {', '.join(tf_variables['access_cidrs'])}")

        # Kick the shared Gateway host EARLY (only when PRA is configured) so its
        # ~2-min boot overlaps the 5-10-min RDS apply instead of stacking after it.
        if _pra_configured() and not _az._is_atlas(row):
            try:
                from . import jumpoint_host_service
                await jumpoint_host_service.ensure_jumpoint_host(row.cloud, _az._row_region(row))
            except Exception as exc:
                _az.logger.warning("clouddb: ensure gateway host (pre-apply) failed (non-fatal): %s", exc)

        # On-demand SSM interface endpoints for the AWS dbssm onboarding path so a
        # private-subnet target reaches the SSM control plane. Ref-counted; torn
        # down with the last EC2/DB. Independent of PRA. Best-effort.
        if row.cloud == "aws" and not _az._is_atlas(row):
            try:
                from . import ssm_endpoint_service
                await ssm_endpoint_service.ensure_ssm_endpoints(_az._row_region(row))
            except Exception as exc:
                _az.logger.warning("clouddb: ensure SSM endpoints (pre-apply) failed (non-fatal): %s", exc)

        try:
            outputs = await _az.terraform.apply(
                _az._deploy_dir(job_id), tf_variables, template_dir=_az.template_dir(engine, row.cloud),
                env=_az._tf_env(row),
                on_line=_job_stream(job_id, 5, "Provisioning the database…"),
            )
        except _az.terraform.TerraformError as exc:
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
            _pj = db.query(_az.Job).filter(_az.Job.id == job_id).first()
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
            db, row, log=lambda line: _az.job_service.append_job_log(db, job_id, line))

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
        _ps_job = db.query(_az.Job).filter(_az.Job.id == job_id).first()
        _ps_choice = _az._ps_onboarding_opted((_ps_job.metadata_dict or {}) if _ps_job else {})
        onboard_ctx = None
        # _ps_ineligible_reason too: the button and the API pre-flight consult it, and
        # without it here an engine no plugin covers (Oracle on RDS) would reach the SQL
        # builders, fail, and log a fallback warning on every provision.
        if (row.private_host and _ps_choice and _az._ps_ineligible_reason(row) is None
                and _az._ps_db_onboarding_enabled(row, db)):
            try:
                if row.cloud == "azure":
                    onboard_ctx = await _az._create_db_managed_user_azure(
                        db, row=row, log_job_id=job_id, engine=engine,
                        tf_variables=tf_variables)
                elif row.cloud == "gcp":
                    onboard_ctx = await _az._create_db_managed_user_gcp(
                        db, row=row, log_job_id=job_id, engine=engine,
                        tf_variables=tf_variables)
                else:
                    onboard_ctx = await _az._create_db_managed_user(
                        db, row=row, log_job_id=job_id, engine=engine,
                        tf_variables=tf_variables)
            except Exception as exc:
                _az.logger.warning("clouddb: PS managed-user creation failed db_id=%s "
                               "(falling back to admin staging): %s", db_id, exc)
                # The fallback keeps the database reachable (the tunnel is brokered
                # with the admin credential), but it must be visible on the job page —
                # a warning only in the app log is invisible to the operator who
                # ticked the box.
                _az.job_service.append_job_log(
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
                await _az._onboard_ps_managed_systems(
                    db, row=row, job_id=job_id, engine=engine, tf_variables=tf_variables, ctx=onboard_ctx)
            except Exception as exc:
                _az.logger.warning("clouddb: PS managed-system onboarding failed db_id=%s: %s",
                               db_id, exc)
                raise _az.CloudDatabaseError(
                    f"the database was created and is available, but Password Safe "
                    f"onboarding failed: {exc}. Fix the cause, then use 'Register in "
                    f"Password Safe' on the Databases page to finish onboarding — the "
                    f"database does not need to be re-provisioned.") from exc
        else:
            if not _ps_choice:
                _az.logger.info("clouddb: Password Safe onboarding skipped for db_id=%s — the "
                            "provision opted out; the Databases page's Register in Password "
                            "Safe action onboards it later", db_id)
            # Legacy: stage the admin credential (functional account + Secrets Safe doc)
            # — independent of PRA (gated only on pscli_* config). Non-fatal.
            try:
                await _store_ps_credentials(db, row=row, job_id=job_id, tf_variables=tf_variables)
            except Exception as exc:
                _az.logger.warning("clouddb credential staging failed db_id=%s (non-fatal): %s",
                               db_id, exc)

        # Register the DB as an Entitle integration (opt-in, non-fatal). Gated by
        # the global capability flag AND the per-build choice (on the job metadata).
        _job = db.query(_az.Job).filter(_az.Job.id == job_id).first()
        _reg_choice = bool((_job.metadata_dict or {}).get("register_in_entitle")) if _job else False
        if row.private_host and _reg_choice and _az._registration_enabled():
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
                await _az._register_entitle(db, row=row, engine=engine,
                                        tf_variables=tf_variables)

        _az.job_service.set_completed(db, job_id)
        _az.logger.info("clouddb apply complete db_id=%s host=%s tunnel=%s",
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
        _az.job_service.set_failed(db, job_id,
                               _distill_provision_failure(row, tf_variables, exc))
        _az.logger.exception("clouddb apply failed db_id=%s: %s", db_id, exc)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import cloud_database_service as _az  # noqa: E402
