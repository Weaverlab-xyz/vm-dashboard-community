"""ECS Fargate runners: the one-shot ECS tasks the dashboard launches, and generic Compose-to-ECS.

The Ansible runner, the Kubernetes runner, the Ansible localhost runner used for Kubernetes-cluster
and cloud-database targets, and a generic Docker Compose to ECS Fargate task. Moved out of
aws_service.py, which re-exports every name here, so `aws_service.run_ecs_ansible_task`,
`run_ecs_k8s_task`, `run_ecs_ansible_local_task`, `deploy_compose_ecs` (what ansible_local_run_service,
k8s_runner_service and api/containers call) resolve as before.

Nothing else in aws_service.py calls anything here, so every caller is in another module and reaches
these through aws_service at call time. That is why a test that replaces
`aws_service.run_ecs_ansible_task` still takes effect.

How this file reaches the rest of aws_service, and why it matters. Everything it needs from there
(the ECS client helper, AWSError, the botocore exception classes, the logger) is looked up as
`_az.NAME` AT CALL TIME, never bound with `from .aws_service import NAME`. Tests patch those helpers
on aws_service; a name bound at import time here would keep pointing at the real one and the patch
would silently stop reaching this code. `_az` is bound at the bottom of the file so that either
module can be imported first."""


# ── ECS Ansible runner ────────────────────────────────────────────────────────

def _windows_args(windows: bool) -> str:
    from . import ansible_vm_cmd
    return ansible_vm_cmd.windows_ssh_args() if windows else ""


def _runner_public_ip() -> str:
    """``assignPublicIp`` for the Ansible and Kubernetes Fargate runners. On by default:
    a public subnet's internet gateway gives the task egress and no inbound path. A
    private subnet that egresses through NAT turns ``ansible_ecs_assign_public_ip`` off."""
    from . import config_service
    return "ENABLED" if config_service.get_bool("ansible_ecs_assign_public_ip", True) else "DISABLED"


def _run_ecs_ansible_sync(
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    target_ip: str,
    ansible_user: str,
    playbook_b64: str,
    ssh_key_b64: str,
    job_id: str,
    secret_entries: list | None = None,
    manifest_b64: str = "",
    ps_env: dict | None = None,
    task_role_arn: str = "",
    runner_fetch: dict | None = None,
    windows: bool = False,
) -> tuple:
    """Create an ECS Fargate task that runs one Ansible playbook, wait for it to
    finish, retrieve CloudWatch logs, and return (exit_code, output). ``windows``: the
    target is a Windows server over OpenSSH (ansible_vm_cmd.WINDOWS_SSH_VARS)."""
    import time
    ecs = _az._get_ecs(region)
    logs_client = _az.aws_client("logs", region)
    log_group = "/ecs/ansible-runner"
    log_stream_prefix = f"ansible/{job_id[:8]}"

    try:
        logs_client.create_log_group(logGroupName=log_group)
    except _az.ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise

    from . import cloud_ansible_secrets as _cas
    _secret_prefix = (_cas.command_prefix() if manifest_b64 else "") + (
        _cas.fetch_prefix() if runner_fetch else "")
    _secret_ev = _cas.extra_vars_arg() if (manifest_b64 or runner_fetch) else ""
    cmd = (
        "set -e && "
        'echo "$PLAYBOOK_B64" | base64 -d > /tmp/playbook.yml && '
        'echo "$SSH_KEY_B64" | base64 -d > /tmp/ssh_key && '
        "chmod 600 /tmp/ssh_key && "
        + _secret_prefix +
        f"ansible-playbook -i '{target_ip},' --forks 1 "
        f"-u {ansible_user} --private-key /tmp/ssh_key "
        + _windows_args(windows) + _secret_ev +
        "--ssh-extra-args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null' "
        "/tmp/playbook.yml"
    )

    # ECS secrets: valueFrom → Secrets Manager ARN (the execution role must be
    # allowed secretsmanager:GetSecretValue on it). Defined on the task def.
    _secrets_def = [{"name": e["env"], "valueFrom": e["arn"]} for e in (secret_entries or [])]

    td_kwargs: dict = dict(
        family=task_family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu=str(cpu),
        memory=str(memory),
        containerDefinitions=[{
            "name": "ansible",
            "image": image,
            "essential": True,
            "command": ["sh", "-c", cmd],
            # The playbook (and the secret-var manifest, which carries var *names*
            # not values) ride the per-run task definition, NOT the RunTask
            # override. AWS caps the RunTask containerOverrides at 8192 bytes, and
            # a larger playbook + the ~4.5 KB base64 SSH key together blow that
            # limit (InvalidParameterException). A playbook isn't a credential —
            # real secrets are injected via `secrets`/valueFrom (below) or the
            # ephemeral store — so it's safe on the task def; only the SSH key
            # stays an ephemeral RunTask override so it isn't retained in task-def
            # revision history.
            "environment": [{"name": "PLAYBOOK_B64", "value": playbook_b64}]
                + ([{"name": _cas.MANIFEST_ENV, "value": manifest_b64}] if manifest_b64 else [])
                # Collect-from-dashboard: the fetch SCRIPT is code, not a credential, so
                # it rides the task definition (it would not fit the 8192-byte override).
                + ([{"name": _cas.FETCH_ENV, "value": runner_fetch["script_b64"]}]
                   if runner_fetch else []),
            **({"secrets": _secrets_def} if _secrets_def else {}),
            "logConfiguration": {
                "logDriver": "awslogs",
                "options": {
                    "awslogs-group": log_group,
                    "awslogs-region": region,
                    "awslogs-stream-prefix": log_stream_prefix,
                },
            },
        }],
    )
    if execution_role_arn:
        td_kwargs["executionRoleArn"] = execution_role_arn
    # The task's own identity — what collect-from-dashboard proves (a presigned
    # sts:GetCallerIdentity). It needs no permissions; it only has to be WHO the task is.
    if task_role_arn:
        td_kwargs["taskRoleArn"] = task_role_arn

    td_resp = ecs.register_task_definition(**td_kwargs)
    task_def_arn = td_resp["taskDefinition"]["taskDefinitionArn"]

    ecs.create_cluster(clusterName=cluster)

    run_resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=task_def_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id] if subnet_id else [],
            "securityGroups": security_group_ids or [],
            "assignPublicIp": _runner_public_ip(),
        }},
        # The SSH key and the PASSWORD_SAFE_* creds ride the RunTask override
        # (ephemeral, tiny — comfortably under the 8192-byte overrides cap), so the
        # client secret is never retained in task-def revision history; everything
        # non-secret is on the task def above.
        overrides={"containerOverrides": [{
            "name": "ansible",
            "environment": (
                [{"name": "SSH_KEY_B64", "value": ssh_key_b64}]
                + [{"name": k, "value": v} for k, v in (ps_env or {}).items()]
                # The run's single-use collect token and where to use it: per-run
                # override only, never the task definition's revision history.
                + [{"name": k, "value": v}
                   for k, v in ((runner_fetch or {}).get("env") or {}).items()]
            ),
        }]},
        count=1,
    )

    tasks = run_resp.get("tasks", [])
    if not tasks:
        raise _az.AWSError(f"ECS ansible task failed to start: {run_resp.get('failures', [])}")

    task_arn = tasks[0]["taskArn"]
    task_id = task_arn.split("/")[-1]

    # Poll until stopped (max 20 min)
    exit_code = 1
    for _ in range(120):
        desc = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])
        t = desc.get("tasks", [{}])[0]
        if t.get("lastStatus") == "STOPPED":
            for c in t.get("containers", []):
                if c.get("name") == "ansible":
                    ec = c.get("exitCode")
                    exit_code = ec if ec is not None else 1
                    break
            break
        time.sleep(10)

    # Retrieve CloudWatch logs
    output = ""
    try:
        log_stream = f"{log_stream_prefix}/ansible/{task_id}"
        log_resp = logs_client.get_log_events(
            logGroupName=log_group,
            logStreamName=log_stream,
            startFromHead=True,
        )
        output = "\n".join(e["message"] for e in log_resp.get("events", []))
    except Exception as log_err:
        _az.logger.warning("ECS Ansible: could not retrieve logs: %s", log_err)

    return exit_code, output


async def run_ecs_ansible_task(
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    target_ip: str,
    ansible_user: str,
    playbook_b64: str,
    ssh_key_b64: str,
    job_id: str,
    secret_entries: list | None = None,
    manifest_b64: str = "",
    ps_env: dict | None = None,
    task_role_arn: str = "",
    runner_fetch: dict | None = None,
    windows: bool = False,
) -> tuple:
    """Run an Ansible playbook via ECS Fargate. Returns (exit_code, output)."""
    try:
        return await _az._to_thread(
            _run_ecs_ansible_sync,
            region, cluster, task_family, image, cpu, memory,
            subnet_id, security_group_ids, execution_role_arn,
            target_ip, ansible_user, playbook_b64, ssh_key_b64, job_id,
            secret_entries, manifest_b64, ps_env, task_role_arn, runner_fetch, windows,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to run ECS Ansible task: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── ECS Kubernetes runner ─────────────────────────────────────────────────────

def _run_ecs_k8s_sync(
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    command: str,
    kubeconfig_b64: str,
    stdin_b64: str,
    job_id: str,
) -> tuple:
    """Create an ECS Fargate task that runs one kubectl/helm command against a
    cluster's API, wait for it to finish, retrieve CloudWatch logs, and return
    (exit_code, output).

    Modelled on `_run_ecs_ansible_sync` — same task-def-register / run-task /
    poll-describe-tasks / pull-CloudWatch-logs shape. The stock kubectl+helm
    `image`, the generic shell `command`, and the kubeconfig (decoded from
    ``KUBECONFIG_B64`` env into ``$KUBECONFIG``) are the only differences."""
    import time
    import uuid
    ecs = _az._get_ecs(region)
    logs_client = _az.aws_client("logs", region)
    log_group = "/ecs/k8s-runner"
    # Unique per invocation when there is no job to name it after, matching the
    # GCP/Azure launchers. ECS itself never collided the way a named Cloud Run job
    # or ACI group does — run_task always makes a fresh task and the stream carries
    # its id — but under the previous fixed prefix two concurrent ad-hoc runs
    # interleaved into one group of streams, which is exactly the log you need to
    # read when they race.
    log_stream_prefix = f"k8s/{job_id[:8]}" if job_id else f"k8s/{uuid.uuid4().hex[:8]}"

    try:
        logs_client.create_log_group(logGroupName=log_group)
    except _az.ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise

    # Decode the kubeconfig from the env var into $KUBECONFIG, then run the
    # caller's ready-to-run shell command (optionally piping decoded stdin in).
    setup = (
        "set -e; "
        'printf %s "$KUBECONFIG_B64" | base64 -d > /tmp/kubeconfig; '
        "export KUBECONFIG=/tmp/kubeconfig; "
    )
    if stdin_b64:
        full_cmd = setup + 'printf %s "$STDIN_B64" | base64 -d | ' + command
    else:
        full_cmd = setup + command

    td_kwargs: dict = dict(
        family=task_family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu=str(cpu),
        memory=str(memory),
        containerDefinitions=[{
            "name": "k8s",
            "image": image,
            "essential": True,
            "command": ["sh", "-c", full_cmd],
            "logConfiguration": {
                "logDriver": "awslogs",
                "options": {
                    "awslogs-group": log_group,
                    "awslogs-region": region,
                    "awslogs-stream-prefix": log_stream_prefix,
                },
            },
        }],
    )
    if execution_role_arn:
        td_kwargs["executionRoleArn"] = execution_role_arn

    td_resp = ecs.register_task_definition(**td_kwargs)
    task_def_arn = td_resp["taskDefinition"]["taskDefinitionArn"]

    ecs.create_cluster(clusterName=cluster)

    environment = [{"name": "KUBECONFIG_B64", "value": kubeconfig_b64}]
    if stdin_b64:
        environment.append({"name": "STDIN_B64", "value": stdin_b64})

    run_resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=task_def_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id] if subnet_id else [],
            "securityGroups": security_group_ids or [],
            "assignPublicIp": _runner_public_ip(),
        }},
        overrides={"containerOverrides": [{
            "name": "k8s",
            "environment": environment,
        }]},
        count=1,
    )

    tasks = run_resp.get("tasks", [])
    if not tasks:
        raise _az.AWSError(f"ECS k8s task failed to start: {run_resp.get('failures', [])}")

    task_arn = tasks[0]["taskArn"]
    task_id = task_arn.split("/")[-1]

    # Poll until stopped (max 20 min)
    exit_code = 1
    for _ in range(120):
        desc = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])
        t = desc.get("tasks", [{}])[0]
        if t.get("lastStatus") == "STOPPED":
            for c in t.get("containers", []):
                if c.get("name") == "k8s":
                    ec = c.get("exitCode")
                    exit_code = ec if ec is not None else 1
                    break
            break
        time.sleep(10)

    # Retrieve CloudWatch logs
    output = ""
    try:
        log_stream = f"{log_stream_prefix}/k8s/{task_id}"
        log_resp = logs_client.get_log_events(
            logGroupName=log_group,
            logStreamName=log_stream,
            startFromHead=True,
        )
        output = "\n".join(e["message"] for e in log_resp.get("events", []))
    except Exception as log_err:
        _az.logger.warning("ECS k8s: could not retrieve logs: %s", log_err)

    return exit_code, output


async def run_ecs_k8s_task(
    *,
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    command: str,
    kubeconfig_b64: str,
    stdin_b64: str = "",
    job_id: str,
) -> tuple:
    """Run a kubectl/helm command against a cluster's API via ECS Fargate.
    Returns (exit_code, output)."""
    try:
        return await _az._to_thread(
            _run_ecs_k8s_sync,
            region, cluster, task_family, image, cpu, memory,
            subnet_id, security_group_ids, execution_role_arn,
            command, kubeconfig_b64, stdin_b64, job_id,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to run ECS k8s task: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── ECS Ansible localhost runner (Kubernetes-cluster / cloud-database targets) ──

def _run_ecs_ansible_local_sync(
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    playbook_b64: str,
    conn_vars_b64: str,
    kubeconfig_b64: str,
    job_id: str,
    ps_env: dict | None = None,
) -> tuple:
    """ECS Fargate task that runs a **localhost** Ansible play — the k8s/DB path,
    where Ansible reaches OUT to the cluster API / DB endpoint instead of SSHing to
    a VM. Mirrors ``_run_ecs_ansible_sync`` (register / run / poll / pull logs); the
    only differences are the localhost command (no ``-i '<ip>,'``, no SSH key) and
    the connection material riding the ephemeral override env. Uses the ansible-cloud
    image, which carries the k8s/DB collections + client libs."""
    import time
    from .ansible_localhost_cmd import build_localhost_command
    ecs = _az._get_ecs(region)
    logs_client = _az.aws_client("logs", region)
    log_group = "/ecs/ansible-runner"
    log_stream_prefix = f"ansible-local/{job_id[:8]}" if job_id else "ansible-local/adhoc"

    try:
        logs_client.create_log_group(logGroupName=log_group)
    except _az.ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise

    cmd = build_localhost_command(
        with_conn_vars=bool(conn_vars_b64), with_kubeconfig=bool(kubeconfig_b64))

    td_kwargs: dict = dict(
        family=task_family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu=str(cpu),
        memory=str(memory),
        containerDefinitions=[{
            "name": "ansible",
            "image": image,
            "essential": True,
            "command": ["sh", "-c", cmd],
            # The playbook rides the task-def env (it isn't a credential). The
            # connection material (DB password / kubeconfig bearer token) stays an
            # ephemeral RunTask override so it isn't retained in task-def history.
            "environment": [{"name": "PLAYBOOK_B64", "value": playbook_b64}],
            "logConfiguration": {
                "logDriver": "awslogs",
                "options": {
                    "awslogs-group": log_group,
                    "awslogs-region": region,
                    "awslogs-stream-prefix": log_stream_prefix,
                },
            },
        }],
    )
    if execution_role_arn:
        td_kwargs["executionRoleArn"] = execution_role_arn

    td_resp = ecs.register_task_definition(**td_kwargs)
    task_def_arn = td_resp["taskDefinition"]["taskDefinitionArn"]

    ecs.create_cluster(clusterName=cluster)

    override_env = []
    if conn_vars_b64:
        override_env.append({"name": "CONN_VARS_B64", "value": conn_vars_b64})
    if kubeconfig_b64:
        override_env.append({"name": "KUBECONFIG_B64", "value": kubeconfig_b64})
    # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — rides the same
    # ephemeral override env as the connection material, so the client secret is never in
    # task-def revision history.
    override_env += [{"name": k, "value": v} for k, v in (ps_env or {}).items()]

    run_resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=task_def_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id] if subnet_id else [],
            "securityGroups": security_group_ids or [],
            "assignPublicIp": _runner_public_ip(),
        }},
        overrides={"containerOverrides": [{
            "name": "ansible",
            "environment": override_env,
        }]},
        count=1,
    )

    tasks = run_resp.get("tasks", [])
    if not tasks:
        raise _az.AWSError(f"ECS ansible-local task failed to start: {run_resp.get('failures', [])}")

    task_arn = tasks[0]["taskArn"]
    task_id = task_arn.split("/")[-1]

    # Poll until stopped (max 20 min)
    exit_code = 1
    for _ in range(120):
        desc = ecs.describe_tasks(cluster=cluster, tasks=[task_arn])
        t = desc.get("tasks", [{}])[0]
        if t.get("lastStatus") == "STOPPED":
            for c in t.get("containers", []):
                if c.get("name") == "ansible":
                    ec = c.get("exitCode")
                    exit_code = ec if ec is not None else 1
                    break
            break
        time.sleep(10)

    # Retrieve CloudWatch logs
    output = ""
    try:
        log_stream = f"{log_stream_prefix}/ansible/{task_id}"
        log_resp = logs_client.get_log_events(
            logGroupName=log_group,
            logStreamName=log_stream,
            startFromHead=True,
        )
        output = "\n".join(e["message"] for e in log_resp.get("events", []))
    except Exception as log_err:
        _az.logger.warning("ECS ansible-local: could not retrieve logs: %s", log_err)

    return exit_code, output


async def run_ecs_ansible_local_task(
    *,
    region: str,
    cluster: str,
    task_family: str,
    image: str,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    playbook_b64: str,
    conn_vars_b64: str = "",
    kubeconfig_b64: str = "",
    job_id: str,
    ps_env: dict | None = None,
) -> tuple:
    """Run a localhost Ansible play (k8s/DB target) via ECS Fargate.
    Returns (exit_code, output)."""
    try:
        return await _az._to_thread(
            _run_ecs_ansible_local_sync,
            region, cluster, task_family, image, cpu, memory,
            subnet_id, security_group_ids, execution_role_arn,
            playbook_b64, conn_vars_b64, kubeconfig_b64, job_id, ps_env,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to run ECS ansible-local task: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")

# ── Generic Docker Compose → ECS Fargate task ────────────────────────────────

def _deploy_compose_ecs_sync(
    region: str,
    cluster: str,
    family: str,
    services: list,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    assign_public_ip: bool = True,
) -> dict:
    """Register a Fargate task definition with one containerDefinition per
    compose service and launch a single task. Returns task info.

    Fargate sizing is task-level (`cpu`/`memory`); compose per-service limits map
    to per-container `memoryReservation` when present. awslogs is configured so
    container output is reachable from CloudWatch like the other runners."""
    ecs = _az._get_ecs(region)
    logs_client = _az.aws_client("logs", region)
    log_group = "/ecs/compose"
    try:
        logs_client.create_log_group(logGroupName=log_group)
    except _az.ClientError as e:
        if e.response["Error"]["Code"] != "ResourceAlreadyExistsException":
            raise

    container_defs = []
    for svc in services:
        cdef: dict = {
            "name": svc.name,
            "image": svc.image,
            "essential": True,
            "environment": [{"name": k, "value": v} for k, v in svc.env],
            "logConfiguration": {
                "logDriver": "awslogs",
                "options": {
                    "awslogs-group": log_group,
                    "awslogs-region": region,
                    "awslogs-stream-prefix": family,
                },
            },
        }
        if svc.entrypoint:
            cdef["entryPoint"] = svc.entrypoint
        if svc.command:
            cdef["command"] = svc.command
        if svc.ports:
            cdef["portMappings"] = [
                {"containerPort": cport, "hostPort": cport, "protocol": proto}
                for _host, cport, proto in svc.ports
            ]
        if svc.memory_mb:
            cdef["memoryReservation"] = int(svc.memory_mb)
        container_defs.append(cdef)

    td_kwargs: dict = dict(
        family=family,
        networkMode="awsvpc",
        requiresCompatibilities=["FARGATE"],
        cpu=str(cpu),
        memory=str(memory),
        containerDefinitions=container_defs,
    )
    if execution_role_arn:
        td_kwargs["executionRoleArn"] = execution_role_arn

    td_resp = ecs.register_task_definition(**td_kwargs)
    task_def_arn = td_resp["taskDefinition"]["taskDefinitionArn"]

    ecs.create_cluster(clusterName=cluster)

    run_resp = ecs.run_task(
        cluster=cluster,
        taskDefinition=task_def_arn,
        launchType="FARGATE",
        networkConfiguration={"awsvpcConfiguration": {
            "subnets": [subnet_id] if subnet_id else [],
            "securityGroups": security_group_ids or [],
            "assignPublicIp": "ENABLED" if assign_public_ip else "DISABLED",
        }},
        count=1,
        startedBy="vm-dashboard-compose",
    )

    tasks = run_resp.get("tasks", [])
    if not tasks:
        raise _az.AWSError(f"ECS compose task failed to start: {run_resp.get('failures', [])}")
    task_arn = tasks[0]["taskArn"]
    return {
        "task_arn": task_arn,
        "task_id": task_arn.split("/")[-1],
        "cluster": cluster,
        "task_definition": task_def_arn.split("/")[-1],
        "containers": [c["name"] for c in container_defs],
    }


async def deploy_compose_ecs(
    region: str,
    cluster: str,
    family: str,
    services: list,
    cpu: str,
    memory: str,
    subnet_id: str,
    security_group_ids: list,
    execution_role_arn: str,
    assign_public_ip: bool = True,
) -> dict:
    """Deploy a parsed compose spec to a new ECS Fargate task."""
    try:
        return await _az._to_thread(
            _deploy_compose_ecs_sync,
            region, cluster, family, services, cpu, memory,
            subnet_id, security_group_ids, execution_role_arn, assign_public_ip,
        )
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to deploy compose to ECS: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
