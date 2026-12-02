"""Cloud Run Jobs runners: the one-shot Cloud Run Jobs the dashboard launches.

The Ansible runner (mirrors the ACI runner in azure_service.py and the ECS one in aws_service.py),
the Kubernetes runner, and the Ansible localhost runner used for Kubernetes-cluster and
cloud-database targets. Moved out of gcp_service.py, which re-exports every name here, so
`gcp_service.run_cloud_run_ansible_task`, `run_cloud_run_k8s_task` and
`run_cloud_run_ansible_local_task` (what ansible_local_run_service, k8s_runner_service,
rancher_api_runner and vyos_link_service call) resolve as before.

Nothing else in gcp_service.py calls anything here, so every caller is in another module and
reaches these through gcp_service at call time; that is why a test that replaces
`gcp_service.run_cloud_run_ansible_task` still takes effect. The two Cloud Run helpers these
runners share with the job listing, the reaper and the promote runner (`_require_run`,
`_fetch_cloud_run_job_logs`) stay in gcp_service.py.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(the credential helper, GCPError, the logger, the shared Cloud Run helpers) is looked up as
`_az.NAME` AT CALL TIME, never bound with `from .gcp_service import NAME`. Tests patch those helpers
on gcp_service; a name bound at import time here would keep pointing at the real one and the patch
would silently stop reaching this code. `_az` is bound at the bottom of the file so that either
module can be imported first."""


_ANSIBLE_RUNNER_PREFIX = "ansible-runner"

def _windows_ssh_args(windows: bool) -> str:
    from . import ansible_vm_cmd
    return ansible_vm_cmd.windows_ssh_args() if windows else ""


def _run_cloud_run_ansible_sync(
    project_id: str, region: str, image: str,
    target_ip: str, ansible_user: str,
    playbook_b64: str, ssh_key_b64: str, job_id: str,
    vpc_connector: str = "",
    vpc_network: str = "", vpc_subnetwork: str = "",
    secret_entries: list | None = None, manifest_b64: str = "",
    service_account: str = "",
    ps_env: dict | None = None,
    runner_fetch: dict | None = None,
    windows: bool = False,
) -> tuple:
    """
    Create a Cloud Run Job that runs a single Ansible playbook, wait for it to
    finish, return (exit_code, log_output), and delete the job.

    VPC reach for a private SSH target (e.g. a sandbox VM's internal IP), two
    mutually exclusive modes mirroring the k8s runner — **direct VPC egress**
    (``vpc_network`` / ``vpc_subnetwork``: the task gets a NIC in the subnet;
    serverless, no standing infra, immune to the Serverless-VPC-Access
    connector's shared-core zonal stockouts) wins over the legacy **connector**
    (``vpc_connector`` annotation) when both are set. Either way egress stays
    private-ranges-only.
    """
    import time
    _az._require_run()
    from google.cloud import run_v2

    creds = _az._gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    job_name = f"{_ANSIBLE_RUNNER_PREFIX}-{job_id[:8]}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    from . import cloud_ansible_secrets as _cas
    _secret_prefix = (_cas.command_prefix() if manifest_b64 else "") + (
        _cas.fetch_prefix() if runner_fetch else "")
    _secret_ev = _cas.extra_vars_arg() if (manifest_b64 or runner_fetch) else ""
    cmd = (
        "set -e && "
        "echo \"$PLAYBOOK_B64\" | base64 -d > /tmp/playbook.yml && "
        "echo \"$SSH_KEY_B64\" | base64 -d > /tmp/ssh_key && "
        "chmod 600 /tmp/ssh_key && "
        + _secret_prefix +
        f"ansible-playbook -i '{target_ip},' "
        "--forks 1 "
        f"-u {ansible_user} "
        "--private-key /tmp/ssh_key "
        + _windows_ssh_args(windows) + _secret_ev +
        "--ssh-extra-args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null' "
        "/tmp/playbook.yml"
    )

    # GCP secret-env: each secret var references a Secret Manager secret (must live
    # in this project). The manifest env is plain (non-secret env→var mapping).
    _secret_env = []
    if manifest_b64:
        _secret_env.append(run_v2.EnvVar(name=_cas.MANIFEST_ENV, value=manifest_b64))
        for e in (secret_entries or []):
            _secret_env.append(run_v2.EnvVar(
                name=e["env"],
                value_source=run_v2.EnvVarSource(
                    secret_key_ref=run_v2.SecretKeySelector(secret=e["secret_name"], version="latest")),
            ))

    task_template = run_v2.TaskTemplate(
        containers=[
            run_v2.Container(
                image=image,
                command=["sh", "-c", cmd],
                env=[
                    run_v2.EnvVar(name="PLAYBOOK_B64", value=playbook_b64),
                    run_v2.EnvVar(name="SSH_KEY_B64", value=ssh_key_b64),
                ] + _secret_env
                # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup —
                # plain env, same channel as SSH_KEY_B64 (no Secret Manager needed).
                + [run_v2.EnvVar(name=k, value=v) for k, v in (ps_env or {}).items()]
                # Collect-from-dashboard: the fetch script and where/as whom to collect.
                # The job is deleted after the run; the token is single-use regardless.
                + ([run_v2.EnvVar(name=_cas.FETCH_ENV, value=runner_fetch["script_b64"])]
                   if runner_fetch else [])
                + [run_v2.EnvVar(name=k, value=v)
                   for k, v in ((runner_fetch or {}).get("env") or {}).items()],
                resources=run_v2.ResourceRequirements(
                    limits={"cpu": "1000m", "memory": "512Mi"},
                ),
            )
        ],
        max_retries=0,
        timeout="1200s",
        # Pin the job identity so an ephemeral secret's accessor can be bound to
        # exactly this SA (secret-env / ephemeral managed-account checkout). Blank
        # → the project default compute SA (unchanged legacy behaviour).
        **({"service_account": service_account} if service_account else {}),
    )

    if vpc_network or vpc_subnetwork:
        ni_kwargs = {}
        if vpc_network:
            ni_kwargs["network"] = vpc_network
        if vpc_subnetwork:
            ni_kwargs["subnetwork"] = vpc_subnetwork
        task_template.vpc_access = run_v2.VpcAccess(
            network_interfaces=[run_v2.VpcAccess.NetworkInterface(**ni_kwargs)],
            egress=run_v2.VpcAccess.VpcEgress.PRIVATE_RANGES_ONLY,
        )

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector and not (vpc_network or vpc_subnetwork):
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "ansible-runner"},
    )

    _az.logger.info("Cloud Run Ansible: creating job %s in %s/%s", job_name, project_id, region)
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    created_job = create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        execution = run_op.result()
        execution_name = execution.name

        # Poll until execution completes (max 20 min)
        for _ in range(120):
            exec_info = executions_client.get_execution(name=execution_name)
            if exec_info.completion_time and not exec_info.reconciling:
                succeeded = exec_info.succeeded_count or 0
                failed = exec_info.failed_count or 0
                exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                break
            time.sleep(10)

        try:
            output = _az._fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds)
        except Exception as log_err:
            _az.logger.warning("Cloud Run Ansible: could not retrieve logs: %s", log_err)

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            _az.logger.info("Cloud Run Ansible: deleted job %s", job_name)
        except Exception as del_err:
            _az.logger.warning("Cloud Run Ansible: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_ansible_task(
    project_id: str, region: str, image: str,
    target_ip: str, ansible_user: str,
    playbook_b64: str, ssh_key_b64: str, job_id: str,
    vpc_connector: str = "",
    vpc_network: str = "", vpc_subnetwork: str = "",
    service_account: str = "",
    secret_entries: list | None = None, manifest_b64: str = "",
    ps_env: dict | None = None,
    runner_fetch: dict | None = None,
    windows: bool = False,
) -> tuple:
    """
    Run an Ansible playbook via a GCP Cloud Run Job.
    Returns (exit_code, output_log). ``vpc_network``/``vpc_subnetwork`` enable
    direct VPC egress (preferred over the ``vpc_connector`` annotation).
    """
    try:
        return await _az._to_thread(
            _run_cloud_run_ansible_sync,
            project_id, region, image,
            target_ip, ansible_user,
            playbook_b64, ssh_key_b64, job_id,
            vpc_connector,
            vpc_network, vpc_subnetwork,
            secret_entries, manifest_b64,
            service_account,
            ps_env,
            runner_fetch,
            windows,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to run Cloud Run Ansible task: {e}") from e


# ── Cloud Run Kubernetes runner ───────────────────────────────────────────────

_K8S_RUNNER_PREFIX = "k8s-runner"


def _run_cloud_run_k8s_sync(
    project_id: str, region: str, image: str,
    command: str, kubeconfig_b64: str, stdin_b64: str, job_id: str,
    vpc_connector: str = "", vpc_network: str = "", vpc_subnetwork: str = "",
) -> tuple:
    """
    Create a Cloud Run Job that runs a single kubectl/helm command against a
    cluster's API, wait for it to finish, return (exit_code, log_output), and
    delete the job.

    Modelled on `_run_cloud_run_ansible_sync` — same create / run / poll / logs /
    cleanup shape. The stock kubectl+helm `image`, the generic shell `command`,
    and the kubeconfig (decoded from the ``KUBECONFIG_B64`` env into
    ``$KUBECONFIG``) are the only differences.

    VPC reach (for private targets, e.g. the Rancher node's internal IP), two
    mutually exclusive modes — **direct VPC egress** (``vpc_network`` /
    ``vpc_subnetwork``: the task gets a NIC in the subnet; serverless, no standing
    infra, immune to the Serverless-VPC-Access connector's shared-core zonal
    stockouts) wins over the legacy **connector** (``vpc_connector`` annotation)
    when both are set. Either way egress stays private-ranges-only.
    """
    import time
    _az._require_run()
    from google.cloud import run_v2

    creds = _az._gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    # Unique per invocation: a fixed "-adhoc" name (empty job_id — the SA-token mint,
    # apply/get helpers) collided (409 "already exists") when two runner ops overlapped
    # or one left a leftover. A uuid suffix removes the clash entirely; the finally-block
    # still deletes this run's job, and the log fetch scopes by this exact name + time.
    import uuid
    _suffix = job_id[:8] if job_id else uuid.uuid4().hex[:8]
    job_name = f"{_K8S_RUNNER_PREFIX}-{_suffix}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    setup = (
        "set -e; "
        'printf %s "$KUBECONFIG_B64" | base64 -d > /tmp/kubeconfig; '
        "export KUBECONFIG=/tmp/kubeconfig; "
    )
    if stdin_b64:
        full_cmd = setup + 'printf %s "$STDIN_B64" | base64 -d | ' + command
    else:
        full_cmd = setup + command

    env = [run_v2.EnvVar(name="KUBECONFIG_B64", value=kubeconfig_b64)]
    if stdin_b64:
        env.append(run_v2.EnvVar(name="STDIN_B64", value=stdin_b64))

    task_template = run_v2.TaskTemplate(
        containers=[
            run_v2.Container(
                image=image,
                command=["sh", "-c", full_cmd],
                env=env,
                resources=run_v2.ResourceRequirements(
                    limits={"cpu": "1000m", "memory": "512Mi"},
                ),
            )
        ],
        max_retries=0,
        timeout="1200s",
    )

    if vpc_network or vpc_subnetwork:
        ni_kwargs = {}
        if vpc_network:
            ni_kwargs["network"] = vpc_network
        if vpc_subnetwork:
            ni_kwargs["subnetwork"] = vpc_subnetwork
        task_template.vpc_access = run_v2.VpcAccess(
            network_interfaces=[run_v2.VpcAccess.NetworkInterface(**ni_kwargs)],
            egress=run_v2.VpcAccess.VpcEgress.PRIVATE_RANGES_ONLY,
        )

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector and not (vpc_network or vpc_subnetwork):
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "k8s-runner"},
    )

    # A prior run's job can linger — its delete in the finally below failed, the run
    # crashed before reaching it, or two adhoc runs raced on the fixed
    # "k8s-runner-adhoc" name — which then 409s "already exists" on create. Remove any
    # leftover of the same name first (best-effort; NotFound is the normal case).
    try:
        jobs_client.delete_job(name=job_resource_name).result()
        _az.logger.info("Cloud Run k8s: removed a pre-existing job %s before create", job_name)
    except Exception as stale_err:
        _az.logger.debug("Cloud Run k8s: no pre-existing job %s to remove (%s)", job_name, stale_err)

    _az.logger.info("Cloud Run k8s: creating job %s in %s/%s", job_name, project_id, region)
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        execution = run_op.result()
        execution_name = execution.name

        # Poll until execution completes (max 20 min)
        for _ in range(120):
            exec_info = executions_client.get_execution(name=execution_name)
            if exec_info.completion_time and not exec_info.reconciling:
                succeeded = exec_info.succeeded_count or 0
                failed = exec_info.failed_count or 0
                exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                break
            time.sleep(10)

        try:
            # Scope the log query to this execution's start (create_time) so a reused
            # job name doesn't pull a prior run's output; the label-based scope lagged
            # ingestion. run_v2 exposes create_time as a tz-aware datetime.
            # container_only: callers parse this output as a VALUE (minted SA tokens,
            # jsonpath reads), so platform entries must not satisfy the ingestion wait
            # — a "Container called exit(0)." line returned as the whole output is what
            # a token readback then base64-decodes into garbage.
            _ct = getattr(execution, "create_time", None)
            _floor = _ct.isoformat().replace("+00:00", "Z") if hasattr(_ct, "isoformat") else ""
            output = _az._fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds,
                                               start_rfc3339=_floor, container_only=True)
        except Exception as log_err:
            _az.logger.warning("Cloud Run k8s: could not retrieve logs: %s", log_err)

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            _az.logger.info("Cloud Run k8s: deleted job %s", job_name)
        except Exception as del_err:
            _az.logger.warning("Cloud Run k8s: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_k8s_task(
    *,
    project_id: str, region: str, image: str,
    command: str, kubeconfig_b64: str, stdin_b64: str = "", job_id: str,
    vpc_connector: str = "", vpc_network: str = "", vpc_subnetwork: str = "",
) -> tuple:
    """
    Run a kubectl/helm command against a cluster's API via a GCP Cloud Run Job.
    Returns (exit_code, output_log). ``vpc_network``/``vpc_subnetwork`` enable
    direct VPC egress (preferred over the ``vpc_connector`` annotation).
    """
    try:
        return await _az._to_thread(
            _run_cloud_run_k8s_sync,
            project_id, region, image,
            command, kubeconfig_b64, stdin_b64, job_id,
            vpc_connector, vpc_network, vpc_subnetwork,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to run Cloud Run k8s task: {e}") from e


# ── Cloud Run Ansible localhost runner (Kubernetes-cluster / cloud-database) ──

def _run_cloud_run_ansible_local_sync(
    project_id: str, region: str, image: str,
    playbook_b64: str, conn_vars_b64: str, kubeconfig_b64: str, job_id: str,
    vpc_connector: str = "", service_account: str = "",
    ps_env: dict | None = None,
) -> tuple:
    """Create a Cloud Run Job that runs a **localhost** Ansible play (the k8s/DB
    path — Ansible reaches OUT to the cluster API / DB endpoint instead of SSHing to
    a VM), wait for it, return (exit_code, log_output), and delete the job. Mirrors
    ``_run_cloud_run_ansible_sync``; the command is localhost (no SSH key) and the
    connection material rides the ephemeral job env. Uses the ansible-cloud image."""
    import time
    import uuid
    _az._require_run()
    from google.cloud import run_v2
    from .ansible_localhost_cmd import build_localhost_command

    creds = _az._gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    _suffix = job_id[:8] if job_id else uuid.uuid4().hex[:8]
    job_name = f"{_ANSIBLE_RUNNER_PREFIX}-local-{_suffix}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    cmd = build_localhost_command(
        with_conn_vars=bool(conn_vars_b64), with_kubeconfig=bool(kubeconfig_b64))

    env = [run_v2.EnvVar(name="PLAYBOOK_B64", value=playbook_b64)]
    if conn_vars_b64:
        env.append(run_v2.EnvVar(name="CONN_VARS_B64", value=conn_vars_b64))
    if kubeconfig_b64:
        env.append(run_v2.EnvVar(name="KUBECONFIG_B64", value=kubeconfig_b64))
    # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — plain env,
    # same channel as the connection material above.
    for k, v in (ps_env or {}).items():
        env.append(run_v2.EnvVar(name=k, value=v))

    task_template = run_v2.TaskTemplate(
        containers=[
            run_v2.Container(
                image=image,
                command=["sh", "-c", cmd],
                env=env,
                resources=run_v2.ResourceRequirements(
                    limits={"cpu": "1000m", "memory": "512Mi"},
                ),
            )
        ],
        max_retries=0,
        timeout="1200s",
        **({"service_account": service_account} if service_account else {}),
    )

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector:
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "ansible-runner"},
    )

    # Remove any leftover of the same name first (best-effort; NotFound is normal).
    try:
        jobs_client.delete_job(name=job_resource_name).result()
        _az.logger.info("Cloud Run ansible-local: removed a pre-existing job %s before create", job_name)
    except Exception as stale_err:
        _az.logger.debug("Cloud Run ansible-local: no pre-existing job %s to remove (%s)", job_name, stale_err)

    _az.logger.info("Cloud Run ansible-local: creating job %s in %s/%s", job_name, project_id, region)
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        execution = run_op.result()
        execution_name = execution.name

        for _ in range(120):
            exec_info = executions_client.get_execution(name=execution_name)
            if exec_info.completion_time and not exec_info.reconciling:
                succeeded = exec_info.succeeded_count or 0
                failed = exec_info.failed_count or 0
                exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                break
            time.sleep(10)

        try:
            _ct = getattr(execution, "create_time", None)
            _floor = _ct.isoformat().replace("+00:00", "Z") if hasattr(_ct, "isoformat") else ""
            output = _az._fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds, start_rfc3339=_floor)
        except Exception as log_err:
            _az.logger.warning("Cloud Run ansible-local: could not retrieve logs: %s", log_err)

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            _az.logger.info("Cloud Run ansible-local: deleted job %s", job_name)
        except Exception as del_err:
            _az.logger.warning("Cloud Run ansible-local: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_ansible_local_task(
    *,
    project_id: str, region: str, image: str,
    playbook_b64: str, conn_vars_b64: str = "", kubeconfig_b64: str = "", job_id: str,
    vpc_connector: str = "", service_account: str = "",
    ps_env: dict | None = None,
) -> tuple:
    """Run a localhost Ansible play (k8s/DB target) via a GCP Cloud Run Job.
    Returns (exit_code, output_log)."""
    try:
        return await _az._to_thread(
            _run_cloud_run_ansible_local_sync,
            project_id, region, image,
            playbook_b64, conn_vars_b64, kubeconfig_b64, job_id,
            vpc_connector, service_account, ps_env,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to run Cloud Run ansible-local task: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
