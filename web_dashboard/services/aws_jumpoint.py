"""The SRA gateway's AWS host: its ECS container instance, task definition, task run, stop and listing.

Split out of aws_service.py. Shared helpers (the EC2 and ECS clients, the root-volume helpers,
the thread shim, AWSError and the botocore errors) are read through `_az` at call time, so a test
that patches them on aws_service still reaches this code. aws_service re-exports every name here."""


def _run_container_instance_sync(
    region: str, ami_id: str, instance_type: str, subnet_id: str,
    security_group_ids: list, instance_profile: str, user_data: str, name_tag: str,
) -> dict:
    ec2 = _az._get_ec2(region)
    tags = [
        {"Key": "Name", "Value": name_tag},
        # managed-by matches dashboard EC2 instances so the sandbox VPC
        # sweep / rollback cleans the host up too.
        {"Key": "managed-by", "Value": "vm-dashboard"},
    ]
    resp = ec2.run_instances(
        ImageId=ami_id,
        InstanceType=instance_type,
        MinCount=1,
        MaxCount=1,
        # NetworkInterfaces (not top-level SubnetId/SecurityGroupIds) so we can
        # force a public IP regardless of the subnet's auto-assign setting.
        NetworkInterfaces=[{
            "DeviceIndex": 0,
            "SubnetId": subnet_id,
            "Groups": security_group_ids,
            "AssociatePublicIpAddress": True,
        }],
        IamInstanceProfile={"Name": instance_profile},
        UserData=user_data,  # boto3 base64-encodes for run_instances
        BlockDeviceMappings=_az._root_bdm_sync(region, ami_id),
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags},
                           _az._volume_tag_spec(tags)],
    )
    inst = resp["Instances"][0]
    return {"instance_id": inst["InstanceId"], "state": inst["State"]["Name"]}


async def run_container_instance(
    region: str, *, ami_id: str, instance_type: str, subnet_id: str,
    security_group_ids: list, instance_profile: str, user_data: str, name_tag: str,
) -> dict:
    """Launch an ECS container instance (the EC2 capacity for the Jumpoint)."""
    try:
        return await _az._to_thread(
            _run_container_instance_sync, region, ami_id, instance_type, subnet_id,
            security_group_ids, instance_profile, user_data, name_tag,
        )
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to launch container instance: {e}") from e


def _ensure_task_definition_sync(
    region: str,
    family: str,
    cpu: str,
    memory: str,
    execution_role_arn: str,
    image: str = "beyondtrust/sra-jumpoint",
    launch_type: str = "EC2",
) -> str:
    """Register the bt-jumpoint task definition if a matching one doesn't exist.

    The jumpoint needs PROTOCOL-TUNNEL capabilities (NET_ADMIN/NET_RAW/IPC_LOCK +
    /dev/net/tun) which only the EC2 launch type can grant — Fargate forbids them.
    A task-def family may already exist from a prior FARGATE run, so we re-register
    a new revision when the existing one's compatibility doesn't match.
    """
    ec2 = launch_type.upper() == "EC2"
    ecs = _az._get_ecs(region)
    try:
        resp = ecs.describe_task_definition(taskDefinition=family)
        td = resp["taskDefinition"]
        compat = set(td.get("requiresCompatibilities") or td.get("compatibilities") or [])
        # Reuse only when the existing revision already targets the launch type
        # we want — otherwise fall through and register a fresh revision.
        if (("EC2" in compat) if ec2 else ("FARGATE" in compat)):
            return td["taskDefinitionArn"]
    except _az.ClientError as e:
        if e.response["Error"]["Code"] not in ("ClientException", "InvalidParameterException"):
            raise

    container = {
        "name": "jumpoint",
        "image": image,
        "essential": True,
        "environment": [],  # DEPLOY_KEY passed as run-time override
    }
    if ec2:
        # EC2 launch type: host networking (uses the instance's ENI/SG) + the
        # Linux caps and TUN device the jumpoint needs to build tunnels.
        kwargs = {
            "family": family,
            "networkMode": "host",
            "requiresCompatibilities": ["EC2"],
            "containerDefinitions": [{
                **container,
                "memory": int(memory) if str(memory).isdigit() else 512,
                "linuxParameters": {
                    "capabilities": {"add": ["NET_ADMIN", "NET_RAW", "IPC_LOCK"]},
                    "devices": [{
                        "hostPath": "/dev/net/tun",
                        "containerPath": "/dev/net/tun",
                        "permissions": ["read", "write"],
                    }],
                    "initProcessEnabled": True,
                },
            }],
        }
    else:
        kwargs = {
            "family": family,
            "networkMode": "awsvpc",
            "requiresCompatibilities": ["FARGATE"],
            "cpu": cpu,
            "memory": memory,
            "containerDefinitions": [container],
        }
    if execution_role_arn:
        kwargs["executionRoleArn"] = execution_role_arn

    resp = ecs.register_task_definition(**kwargs)
    return resp["taskDefinition"]["taskDefinitionArn"]


def _run_ecs_task_sync(
    region: str,
    cluster: str,
    task_family: str,
    subnet_id: str,
    security_group_ids: list,
    deploy_key: str,
    cpu: str,
    memory: str,
    execution_role_arn: str,
    image: str = "beyondtrust/sra-jumpoint",
    launch_type: str = "EC2",
    host_instance_id: str = "",
) -> str:
    """Ensure the ECS cluster exists, register the task definition if needed,
    then launch one jumpoint task. Returns the task ARN.

    launch_type "EC2" (default) places the task on EC2 capacity with host
    networking so it can do protocol tunneling; "FARGATE" is the legacy,
    tunnel-incapable path. EC2 capacity is provisioned by the sandbox script.

    ``host_instance_id`` pins the task to one container instance. With several
    gateway hosts in the same cluster, ECS's default placement would otherwise be
    free to stack two tasks on one host and leave another bare — each gateway host
    needs its own task, so the caller names the host it just launched.
    """
    ec2 = launch_type.upper() == "EC2"
    ecs = _az._get_ecs(region)

    # Ensure the ECS service-linked role exists (required before first ECS use in an account)
    try:
        iam = _az.aws_client("iam", region)
        iam.create_service_linked_role(AWSServiceName="ecs.amazonaws.com")
    except _az.ClientError as e:
        # "InvalidInput" means the role already exists — that's fine
        if e.response["Error"]["Code"] != "InvalidInput":
            raise

    # Create cluster (idempotent — returns existing if already present)
    ecs.create_cluster(clusterName=cluster)

    task_def_arn = _ensure_task_definition_sync(
        region, task_family, cpu, memory, execution_role_arn, image, launch_type
    )

    run_kwargs = {
        "cluster": cluster,
        "taskDefinition": task_def_arn,
        "launchType": "EC2" if ec2 else "FARGATE",
        "overrides": {
            "containerOverrides": [
                {
                    "name": "jumpoint",
                    "environment": [{"name": "DEPLOY_KEY", "value": deploy_key}],
                }
            ]
        },
        "count": 1,
    }
    if ec2 and host_instance_id:
        # Cluster query language; ec2InstanceId is a built-in field.
        run_kwargs["placementConstraints"] = [
            {"type": "memberOf", "expression": f"ec2InstanceId == {host_instance_id}"}
        ]
    if not ec2:
        # awsvpc networking is Fargate-only here; the EC2 task uses host
        # networking (the container instance's ENI/SG), so no networkConfiguration.
        run_kwargs["networkConfiguration"] = {
            "awsvpcConfiguration": {
                "subnets": [subnet_id],
                "securityGroups": security_group_ids,
                "assignPublicIp": "ENABLED",
            }
        }

    resp = ecs.run_task(**run_kwargs)

    tasks = resp.get("tasks", [])
    if not tasks:
        failures = resp.get("failures", [])
        raise _az.AWSError(f"ECS task failed to start: {failures}")
    return tasks[0]["taskArn"]


def _stop_ecs_task_sync(region: str, cluster: str, task_arn: str) -> None:
    ecs = _az._get_ecs(region)
    ecs.stop_task(
        cluster=cluster,
        task=task_arn,
        reason="EC2 instance destroyed via Infrastructure Management Dashboard",
    )


async def run_ecs_jumpoint_task(
    region: str,
    cluster: str,
    task_family: str,
    subnet_id: str,
    security_group_ids: list,
    deploy_key: str,
    cpu: str = "256",
    memory: str = "512",
    execution_role_arn: str = "",
    image: str = "beyondtrust/sra-jumpoint",
    launch_type: str = "EC2",
    host_instance_id: str = "",
) -> str:
    """Start an ECS task running the BeyondTrust Gateway container. Returns the
    task ARN. launch_type "EC2" (default) is tunnel-capable; "FARGATE" is legacy.
    ``host_instance_id`` pins the task to one container instance — see
    :func:`_run_ecs_task_sync`."""
    try:
        return await _az._to_thread(
            _run_ecs_task_sync,
            region, cluster, task_family, subnet_id, security_group_ids,
            deploy_key, cpu, memory, execution_role_arn, image, launch_type,
            host_instance_id,
        )
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to start ECS Jumpoint task: {e}") from e


async def stop_ecs_jumpoint_task(region: str, cluster: str, task_arn: str) -> None:
    """Stop a running ECS Jumpoint task."""
    try:
        await _az._to_thread(_stop_ecs_task_sync, region, cluster, task_arn)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to stop ECS task {task_arn}: {e}") from e


def _list_container_instances_sync(region: str, cluster: str) -> list:
    ecs = _az._get_ecs(region)
    arns = ecs.list_container_instances(cluster=cluster).get("containerInstanceArns", [])
    if not arns:
        return []
    resp = ecs.describe_container_instances(cluster=cluster, containerInstances=arns)
    return [{"arn": c["containerInstanceArn"], "status": c.get("status"),
             "ec2_instance_id": c.get("ec2InstanceId")}
            for c in resp.get("containerInstances", [])]


async def list_container_instances(region: str, cluster: str) -> list:
    """Return registered ECS container instances (the EC2 capacity) with status —
    used to poll for the Jumpoint host coming online before running the task."""
    try:
        return await _az._to_thread(_list_container_instances_sync, region, cluster)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to list container instances: {e}") from e


# ── ECS task listing ──────────────────────────────────────────────────────────

def _list_ecs_tasks_sync(region: str, cluster: str, include_stopped: bool) -> list[dict]:
    ecs = _az._get_ecs(region)
    arns: list[str] = []
    statuses = ["RUNNING", "STOPPED"] if include_stopped else ["RUNNING"]
    for status in statuses:
        paginator = ecs.get_paginator("list_tasks")
        for page in paginator.paginate(cluster=cluster, desiredStatus=status):
            arns.extend(page.get("taskArns", []))
    if not arns:
        return []
    results: list[dict] = []
    for i in range(0, len(arns), 100):
        resp = ecs.describe_tasks(cluster=cluster, tasks=arns[i:i + 100])
        results.extend(resp.get("tasks", []))
    return results


async def list_ecs_tasks(region: str, cluster: str, include_stopped: bool = False) -> list[dict]:
    """List ECS tasks in the given cluster."""
    try:
        return await _az._to_thread(_list_ecs_tasks_sync, region, cluster, include_stopped)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to list ECS tasks: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
