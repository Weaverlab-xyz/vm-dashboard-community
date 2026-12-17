"""SSM on EC2: Parameter Store reads, Run Command and SSM documents, the wait for an instance's SSM
agent to come online, and the interface VPC endpoints that let a private subnet reach SSM
(the endpoints, their security group, the VPC Lambda count that keeps them, and the group delete).

Split out of aws_service.py. Shared helpers (the EC2 client, the boto3 client factory, the thread
shim, AWSError and the botocore errors) are read through `_az` at call time, so a test that patches
them on aws_service still reaches this code. aws_service re-exports every name here."""


# ── SSM parameters, Run Command and documents ─────────────────────────────────

def _get_ssm_parameter_sync(region: str, name: str) -> str:
    _az._require_boto3()
    ssm = _az.aws_client("ssm", region)
    return ssm.get_parameter(Name=name)["Parameter"]["Value"]


def get_ssm_parameter_sync(region: str, name: str) -> str:
    """Read an SSM parameter value from a synchronous caller.

    The public face of ``_get_ssm_parameter_sync``, added for ``pov_cloud_cost``, which
    resolves Pricing API region names inside a price lookup that is already running in a
    worker thread and has no event loop to await on. Same call, same permission — the
    alternative was a second module reaching into this one's private, which is how a
    private stops being one.
    """
    return _get_ssm_parameter_sync(region, name)


async def get_ssm_parameter(region: str, name: str) -> str:
    """Read an SSM parameter value (used to resolve the ECS-optimized AMI id)."""
    try:
        return await _az._to_thread(_get_ssm_parameter_sync, region, name)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to read SSM parameter {name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _run_ssm_command_sync(region: str, instance_id: str, commands: list,
                          timeout: int, poll_interval: int) -> dict:
    """Send an AWS-RunShellScript command to a managed instance and poll to
    completion. Returns {status, response_code, stdout, stderr, command_id}.

    Used to run DB-client SQL on the shared Jumpoint host (the only dashboard
    component with line-of-sight to the private DB) — the same SSM SendCommand
    path Password Safe's DB custom plugin uses for rotation."""
    return _run_ssm_document_sync(
        region, instance_id, "AWS-RunShellScript",
        {"commands": list(commands),
         # SSM caps executionTimeout at 172800; keep it >= our poll window.
         "executionTimeout": [str(max(int(timeout), 60))]},
        timeout, poll_interval, comment="vm-dashboard cloud-db onboarding")


def _run_ssm_document_sync(region: str, instance_id: str, document: str,
                           parameters: dict, timeout: int, poll_interval: int,
                           comment: str = "vm-dashboard") -> dict:
    """Send any SSM document to one managed instance and poll to a terminal status.
    Returns {status, response_code, stdout, stderr, command_id}."""
    import time
    _az._require_boto3()
    ssm = _az.aws_client("ssm", region)
    send = ssm.send_command(
        InstanceIds=[instance_id],
        DocumentName=document,
        Comment=comment[:100],
        Parameters=parameters,
    )
    command_id = send["Command"]["CommandId"]
    # The invocation isn't queryable for a beat after send — tolerate the
    # InvocationDoesNotExist race while polling for a terminal status.
    terminal = {"Success", "Failed", "Cancelled", "TimedOut", "Undeliverable", "Terminated"}
    deadline = time.monotonic() + max(int(timeout), 60)
    inv: dict = {}
    while time.monotonic() < deadline:
        time.sleep(poll_interval)
        try:
            inv = ssm.get_command_invocation(CommandId=command_id, InstanceId=instance_id)
        except _az.ClientError as e:
            if e.response.get("Error", {}).get("Code") == "InvocationDoesNotExist":
                continue
            raise
        if inv.get("Status") in terminal:
            break
    return {
        "command_id": command_id,
        "status": inv.get("Status", "TimedOut"),
        "response_code": inv.get("ResponseCode", -1),
        "stdout": inv.get("StandardOutputContent", "") or "",
        "stderr": inv.get("StandardErrorContent", "") or "",
    }


async def ssm_send_document(region: str, instance_id: str, document: str,
                            parameters: dict, *, timeout: int = 600,
                            poll_interval: int = 5, comment: str = "vm-dashboard") -> dict:
    """Run an SSM ``document`` on one instance and wait. Same contract as
    :func:`ssm_send_command`: never raises on a failed command, only on AWS errors."""
    try:
        return await _az._to_thread(_run_ssm_document_sync, region, instance_id, document,
                                parameters, timeout, poll_interval, comment)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"SSM SendCommand ({document}) to {instance_id} failed: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _ssm_ping_status_sync(region: str, instance_id: str) -> str:
    _az._require_boto3()
    ssm = _az.aws_client("ssm", region)
    resp = ssm.describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [instance_id]}])
    info = resp.get("InstanceInformationList") or []
    return (info[0].get("PingStatus") or "") if info else ""


async def wait_ssm_online(region: str, instance_id: str, *, timeout_s: int = 900,
                          interval_s: int = 15) -> None:
    """Wait until the instance's SSM agent reports ``Online``. Raises AWSError at the
    deadline, naming the usual causes."""
    import asyncio
    import time as _time
    start = _time.monotonic()
    while True:
        try:
            status = await _az._to_thread(_ssm_ping_status_sync, region, instance_id)
        except (_az.ClientError, _az.BotoCoreError) as e:
            raise _az.AWSError(f"SSM DescribeInstanceInformation for {instance_id} failed: {e}") from e
        if status == "Online":
            return
        if _time.monotonic() - start >= timeout_s:
            raise _az.AWSError(
                f"{instance_id} never came online in Systems Manager (last status "
                f"{status or 'not registered'}). It needs the SSM instance profile and a "
                f"route to the SSM endpoints (NAT or VPC interface endpoints).")
        await asyncio.sleep(interval_s)


async def ssm_send_command(region: str, instance_id: str, commands: list, *,
                           timeout: int = 300, poll_interval: int = 3) -> dict:
    """Run shell ``commands`` on an SSM-managed instance and wait for the result.

    Returns ``{command_id, status, response_code, stdout, stderr}``. A non-Success
    status (or non-zero response_code) is surfaced to the caller — this never raises
    on a failed command, only on an AWS/transport error, so callers decide whether a
    SQL failure is fatal."""
    try:
        return await _az._to_thread(
            _run_ssm_command_sync, region, instance_id, commands, timeout, poll_interval)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"SSM SendCommand to {instance_id} failed: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── SSM interface VPC-endpoint primitives (on-demand private-subnet SSM; see
#    ssm_endpoint_service). Interface endpoints bill hourly, so the dashboard
#    creates them on the first EC2/DB deploy and deletes them with the last. ─────

def _ensure_ssm_vpce_security_group_sync(region: str, vpc_id: str, vpc_cidr: str, name: str) -> str:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [name]},
        {"Name": "vpc-id", "Values": [vpc_id]},
    ])
    if resp.get("SecurityGroups"):
        return resp["SecurityGroups"][0]["GroupId"]
    sg = ec2.create_security_group(
        GroupName=name,
        Description="SSM interface endpoints - HTTPS ingress from this VPC",
        VpcId=vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            # dashboard-sandbox DELIBERATELY, unlike the endpoint itself (which is
            # vm-dashboard so its ~$7/mo lands in the dashboard scope on /costs).
            # rollback.sh:48 builds Name=tag:managed-by,Values=dashboard-sandbox and
            # step 2b deletes security groups with exactly that filter; AWS refuses
            # DeleteVpc while any non-default SG remains, so retagging this would leave
            # the SG behind and wedge the whole sandbox teardown. Security groups are
            # free and never appear in Cost Explorer, so this costs no attribution.
            "Tags": [{"Key": "Name", "Value": name},
                     {"Key": "managed-by", "Value": "dashboard-sandbox"}],
        }],
    )
    sg_id = sg["GroupId"]
    # SSM agents reach the endpoints over HTTPS only, from anywhere in the VPC.
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "IpRanges": [{"CidrIp": vpc_cidr}]}],
    )
    return sg_id


async def ensure_ssm_vpce_security_group(region: str, *, vpc_id: str, vpc_cidr: str, name: str) -> str:
    """Find-or-create the SSM-endpoint SG (443 ingress from ``vpc_cidr``)."""
    try:
        return await _az._to_thread(_ensure_ssm_vpce_security_group_sync, region, vpc_id, vpc_cidr, name)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to ensure SSM endpoint security group: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _find_ssm_endpoints_sync(region: str, vpc_id: str, service_names: list) -> dict:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_vpc_endpoints(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "service-name", "Values": service_names},
    ])
    out: dict = {}
    for ep in resp.get("VpcEndpoints", []):
        out[ep["ServiceName"]] = {"endpoint_id": ep["VpcEndpointId"], "state": ep.get("State")}
    return out


async def find_ssm_endpoints(region: str, *, vpc_id: str, service_names: list) -> dict:
    """Return {service_name: {endpoint_id, state}} for the given VPC + service names."""
    try:
        return await _az._to_thread(_find_ssm_endpoints_sync, region, vpc_id, service_names)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to list VPC endpoints: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _count_vpc_lambdas_sync(region: str, vpc_id: str) -> int:
    _az._require_boto3()
    lam = _az.aws_client("lambda", region)
    n = 0
    for page in lam.get_paginator("list_functions").paginate():
        for fn in page.get("Functions", []):
            if ((fn.get("VpcConfig") or {}).get("VpcId") or "") == vpc_id:
                n += 1
    return n


async def count_vpc_lambdas(region: str, *, vpc_id: str) -> int:
    """How many Lambda functions are attached to this VPC.

    Gates the ``secretsmanager`` endpoint sweep. A vpc-mode Lambda in a private subnet
    has no route to the public Secrets Manager API, so deleting the endpoint under it
    fails its secret reads at RUNTIME with a timeout, not at deploy time — the exact
    silent breakage the cost doc warns about. Asked of AWS rather than the dashboard DB
    because the sandbox script creates these functions, so no local row would exist."""
    try:
        return await _az._to_thread(_count_vpc_lambdas_sync, region, vpc_id)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to list Lambda functions: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _create_ssm_endpoint_sync(region: str, vpc_id: str, service_name: str, subnet_id: str,
                              security_group_ids: list, name_tag: str) -> str:
    ec2 = _az._get_ec2(region)
    resp = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service_name,
        SubnetIds=[subnet_id],
        SecurityGroupIds=security_group_ids,
        PrivateDnsEnabled=True,
        TagSpecifications=[{
            "ResourceType": "vpc-endpoint",
            # vm-dashboard, not dashboard-sandbox: the DASHBOARD creates and deletes
            # these, and each bills ~$7/mo while it exists, so they belong in the
            # dashboard scope on /costs (cost_service.get_aws_managed_breakdown).
            # Safe for teardown — rollback.sh sweeps endpoints by vpc-id, not by tag.
            "Tags": [{"Key": "Name", "Value": name_tag},
                     {"Key": "managed-by", "Value": "vm-dashboard"}],
        }],
    )
    return resp["VpcEndpoint"]["VpcEndpointId"]


async def create_ssm_endpoint(region: str, *, vpc_id: str, service_name: str, subnet_id: str,
                              security_group_ids: list, name_tag: str) -> str:
    """Create one Interface VPC endpoint (private DNS enabled) — mirrors the sandbox
    script's ``aws ec2 create-vpc-endpoint``."""
    try:
        return await _az._to_thread(
            _create_ssm_endpoint_sync, region, vpc_id, service_name, subnet_id,
            security_group_ids, name_tag)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to create VPC endpoint {service_name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _delete_ssm_endpoints_sync(region: str, endpoint_ids: list) -> None:
    if not endpoint_ids:
        return
    ec2 = _az._get_ec2(region)
    ec2.delete_vpc_endpoints(VpcEndpointIds=endpoint_ids)
    # Interface-endpoint ENIs linger briefly after delete; wait so a follow-up SG
    # delete doesn't hit DependencyViolation and the subnet/VPC can be torn down.
    import time
    for _ in range(24):  # ~60s budget
        resp = ec2.describe_vpc_endpoints(
            Filters=[{"Name": "vpc-endpoint-id", "Values": endpoint_ids}])
        remaining = [e for e in resp.get("VpcEndpoints", [])
                     if e.get("State") not in ("deleted", None)]
        if not remaining:
            return
        time.sleep(2.5)


async def delete_ssm_endpoints(region: str, endpoint_ids: list) -> None:
    """Delete VPC endpoints and wait for their ENIs to clear."""
    try:
        await _az._to_thread(_delete_ssm_endpoints_sync, region, endpoint_ids)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to delete VPC endpoints: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _delete_security_group_sync(region: str, sg_id: str) -> None:
    ec2 = _az._get_ec2(region)
    import time
    last_err = None
    for _ in range(6):  # ~15s: ENIs from a just-deleted endpoint may still detach
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except _az.ClientError as e:
            msg = str(e)
            if "InvalidGroup.NotFound" in msg:
                return
            if "DependencyViolation" not in msg:
                raise
            last_err = e
        time.sleep(2.5)
    if last_err:
        raise last_err


async def delete_security_group(region: str, sg_id: str) -> None:
    """Delete a security group (no-op if already gone; retries past a transient
    DependencyViolation while endpoint ENIs finish detaching)."""
    try:
        await _az._to_thread(_delete_security_group_sync, region, sg_id)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to delete security group {sg_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
