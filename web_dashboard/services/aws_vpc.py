"""VPC primitives on EC2: subnet lookups, secondary private IPs, the source/dest check, an instance's
primary ENI, default routes through an ENI, and the shared on-demand NAT instance (its AMI, launch
and security group; see nat_instance_service).

Split out of aws_service.py. Shared helpers (the EC2 client, the root-volume helpers, the thread
shim, the logger, AWSError and the botocore errors) are read through `_az` at call time, so a test
that patches them on aws_service still reaches this code. aws_service re-exports every name here."""
from typing import Optional


# ── NAT instance primitives (shared on-demand egress; see nat_instance_service) ──

def _find_nat_ami_sync(region: str, arch: str) -> str:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_images(
        Owners=["amazon"],  # AL2023 is published under the "amazon" owner alias
        Filters=[
            {"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-*-{arch}"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": [arch]},
        ],
    )
    imgs = sorted(resp.get("Images", []), key=lambda i: i.get("CreationDate", ""), reverse=True)
    if not imgs:
        raise _az.AWSError(f"No available AL2023 {arch} AMI found in {region}")
    return imgs[0]["ImageId"]


async def find_nat_ami(region: str, arch: str = "arm64") -> str:
    """Newest Amazon Linux 2023 AMI id for ``arch`` via DescribeImages — mirrors
    the EKS module's data.aws_ami.nat and avoids needing an ssm:GetParameter grant."""
    try:
        return await _az._to_thread(_find_nat_ami_sync, region, arch)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to resolve NAT AMI: {e}") from e


def _run_nat_instance_sync(
    region: str, ami_id: str, instance_type: str, subnet_id: str,
    security_group_ids: list, user_data: str, name_tag: str,
) -> dict:
    ec2 = _az._get_ec2(region)
    tags = [
        {"Key": "Name", "Value": name_tag},
        # managed-by matches dashboard EC2 instances so the sandbox VPC
        # sweep / rollback cleans the NAT up too.
        {"Key": "managed-by", "Value": "vm-dashboard"},
    ]
    resp = ec2.run_instances(
        ImageId=ami_id,
        InstanceType=instance_type,
        MinCount=1,
        MaxCount=1,
        # Auto-assigned public IP (NOT an EIP) so egress works with zero standing
        # cost — the instance is terminated when the last VM is destroyed. No
        # IamInstanceProfile: a NAT instance needs no AWS API access.
        NetworkInterfaces=[{
            "DeviceIndex": 0,
            "SubnetId": subnet_id,
            "Groups": security_group_ids,
            "AssociatePublicIpAddress": True,
        }],
        UserData=user_data,  # boto3 base64-encodes for run_instances
        BlockDeviceMappings=_az._root_bdm_sync(region, ami_id),
        TagSpecifications=[{"ResourceType": "instance", "Tags": tags},
                           _az._volume_tag_spec(tags)],
    )
    inst = resp["Instances"][0]
    return {"instance_id": inst["InstanceId"], "state": inst["State"]["Name"]}


async def run_nat_instance(
    region: str, *, ami_id: str, instance_type: str, subnet_id: str,
    security_group_ids: list, user_data: str, name_tag: str,
) -> dict:
    """Launch the shared NAT instance (auto public IP, no instance profile, no EIP)."""
    try:
        return await _az._to_thread(
            _run_nat_instance_sync, region, ami_id, instance_type, subnet_id,
            security_group_ids, user_data, name_tag,
        )
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to launch NAT instance: {e}") from e


def _subnet_auto_assigns_public_ips_sync(region: str, subnet_id: str) -> Optional[bool]:
    ec2 = _az._get_ec2(region)
    subnets = ec2.describe_subnets(SubnetIds=[subnet_id]).get("Subnets") or []
    if not subnets:
        return None
    return bool(subnets[0].get("MapPublicIpOnLaunch"))


async def subnet_auto_assigns_public_ips(region: str, subnet_id: str) -> Optional[bool]:
    """Whether ``subnet_id`` hands its instances a public IP at launch.

    EC2 has no per-instance external-IP switch the way GCE and Azure do -- the
    subnet's MapPublicIpOnLaunch decides -- so this is the only way to know, before
    launching, whether an instance will come up addressable from the internet.

    ``None`` means "could not tell" (no such subnet, or the read failed): callers
    must treat that as unknown rather than as either answer, because both a false
    refusal and a false all-clear are worse than saying so.
    """
    try:
        return await _az._to_thread(_subnet_auto_assigns_public_ips_sync, region, subnet_id)
    except (_az.ClientError, _az.BotoCoreError) as e:
        _az.logger.warning("could not read subnet %s in %s: %s", subnet_id, region, e)
        return None


def _subnet_vpc_id_sync(region: str, subnet_id: str) -> str:
    ec2 = _az._get_ec2(region)
    subnets = ec2.describe_subnets(SubnetIds=[subnet_id]).get("Subnets") or []
    return subnets[0].get("VpcId", "") if subnets else ""


async def subnet_vpc_id(region: str, subnet_id: str) -> str:
    """The VPC a subnet belongs to, or ``""``.

    A security group is created IN a VPC, and nothing on an EC2 deploy's job row
    records which one -- only the subnet. Rather than add a field to every deploy, the
    one caller that needs it (the OT zone) resolves it here and records the answer on
    its own row so teardown does not have to ask again.
    """
    if not subnet_id:
        return ""
    try:
        return await _az._to_thread(_subnet_vpc_id_sync, region, subnet_id)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to resolve the VPC for {subnet_id}: {e}") from e


def _subnet_availability_zone_sync(region: str, subnet_id: str) -> str:
    ec2 = _az._get_ec2(region)
    subnets = ec2.describe_subnets(SubnetIds=[subnet_id]).get("Subnets") or []
    return (subnets[0].get("AvailabilityZone") if subnets else "") or ""


async def subnet_availability_zone(region: str, subnet_id: str) -> str:
    """The AZ a subnet lives in.

    A data volume is zonal and may only be attached inside one AZ, so this is the only
    AZ a new one may be created in -- guessing would produce a volume the instance can
    never mount, which surfaces as a mount failure at boot rather than an API error.
    """
    try:
        az = await _az._to_thread(_subnet_availability_zone_sync, region, subnet_id)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to read subnet {subnet_id}: {e}") from e
    if not az:
        raise _az.AWSError(f"Subnet {subnet_id} was not found in {region}, so the node's "
                       f"data volume has no availability zone to be created in.")
    return az


def _subnet_cidr_sync(region: str, subnet_id: str) -> str:
    ec2 = _az._get_ec2(region)
    subnets = ec2.describe_subnets(SubnetIds=[subnet_id]).get("Subnets") or []
    return (subnets[0].get("CidrBlock") if subnets else "") or ""


async def subnet_cidr(region: str, subnet_id: str) -> str:
    """The IPv4 CIDR of a subnet, or "" — the range a network-tunnel address pool is
    carved out of. Best-effort on purpose: a pool we cannot derive must not stop the
    Gateway from coming up, so this returns "" rather than raising (unlike its sibling
    ``subnet_availability_zone``, where a wrong answer creates an unmountable volume).
    """
    try:
        return await _az._to_thread(_subnet_cidr_sync, region, subnet_id)
    except (_az.ClientError, _az.BotoCoreError, _az.NoCredentialsError) as e:
        _az.logger.warning("tunnel-pool: cannot read subnet %s in %s: %s", subnet_id, region, e)
        return ""


def _subnet_network_sync(region: str, subnet_id: str) -> dict:
    ec2 = _az._get_ec2(region)
    subnets = ec2.describe_subnets(SubnetIds=[subnet_id]).get("Subnets") or []
    if not subnets:
        return {}
    s = subnets[0]
    vpc_id = s.get("VpcId") or ""
    vpc_cidrs = []
    if vpc_id:
        for vpc in ec2.describe_vpcs(VpcIds=[vpc_id]).get("Vpcs") or []:
            for a in vpc.get("CidrBlockAssociationSet") or []:
                if (a.get("CidrBlockState") or {}).get("State", "associated") == "associated":
                    vpc_cidrs.append(a.get("CidrBlock") or "")
            if not vpc_cidrs and vpc.get("CidrBlock"):
                vpc_cidrs.append(vpc["CidrBlock"])
    name = next((t.get("Value") for t in s.get("Tags") or [] if t.get("Key") == "Name"), "")
    return {"subnet_cidrs": [s.get("CidrBlock") or ""], "subnet_name": name or subnet_id,
            "network_name": vpc_id, "network_cidrs": vpc_cidrs}


async def subnet_network(region: str, subnet_id: str) -> dict:
    """A subnet's IPv4 range and its VPC's, for a form to suggest:
    ``{"subnet_cidrs", "subnet_name", "network_name", "network_cidrs"}``, or ``{}`` when
    the subnet does not exist. Raises AWSError when it cannot be read."""
    try:
        return await _az._to_thread(_subnet_network_sync, region, subnet_id)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to read subnet {subnet_id}: {e}") from e


def _assign_secondary_private_ips_sync(region: str, eni_id: str,
                                       ips: list) -> list:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])
    enis = resp.get("NetworkInterfaces") or []
    if not enis:
        return []
    have = {a.get("PrivateIpAddress") for a in (enis[0].get("PrivateIpAddresses") or [])}
    missing = [ip for ip in ips if ip not in have]
    if not missing:
        return list(ips)
    # AllowReassignment=False so we never steal an address off a live host; a
    # collision raises and the caller degrades to "no network tunnel here".
    ec2.assign_private_ip_addresses(
        NetworkInterfaceId=eni_id, PrivateIpAddresses=missing, AllowReassignment=False)
    return list(ips)


async def assign_secondary_private_ips(region: str, eni_id: str, ips: list) -> list:
    """Register ``ips`` as SECONDARY private addresses on ``eni_id``; return the pool
    actually present afterwards.

    This is the AWS half of a PRA **Network Tunnel**: the Gateway leases one of these
    to the operator and ARPs to check the fabric knows it. An address VPC has never
    heard of gets no reply and the agent refuses the lease.

    Additive and idempotent — only MISSING addresses are assigned, and the primary is
    never touched. **Never fatal**: protocol tunnels, Web Jumps and every other Gateway
    function work without a pool, so a failure is logged (with the addresses, so the
    operator can do it by hand) and reported as an empty pool.
    """
    if not ips:
        return []
    try:
        return await _az._to_thread(_assign_secondary_private_ips_sync, region, eni_id, ips)
    except (_az.ClientError, _az.BotoCoreError, _az.NoCredentialsError) as e:
        _az.logger.warning("tunnel-pool: could not assign %s to %s: %s",
                       ", ".join(ips), eni_id, e)
        return []


def _set_source_dest_check_sync(region: str, instance_id: str, value: bool) -> None:
    ec2 = _az._get_ec2(region)
    ec2.modify_instance_attribute(InstanceId=instance_id, SourceDestCheck={"Value": value})


async def set_source_dest_check(region: str, instance_id: str, value: bool) -> None:
    """Toggle an instance's source/dest check (must be False to route/NAT)."""
    try:
        await _az._to_thread(_set_source_dest_check_sync, region, instance_id, value)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to set source/dest check on {instance_id}: {e}") from e


def _get_instance_primary_eni_sync(region: str, instance_id: str) -> str:
    ec2 = _az._get_ec2(region)
    # A just-launched instance is eventually consistent — describe_instances by id
    # can briefly raise InvalidInstanceID.NotFound (or return no ENI yet). Retry
    # past the lag so the NAT route can be attached right after launch.
    import time
    last_err = None
    for _ in range(8):  # ~20s budget
        try:
            resp = ec2.describe_instances(InstanceIds=[instance_id])
            for r in resp.get("Reservations", []):
                for i in r.get("Instances", []):
                    for eni in i.get("NetworkInterfaces", []):
                        if eni.get("Attachment", {}).get("DeviceIndex") == 0:
                            return eni["NetworkInterfaceId"]
        except _az.ClientError as e:
            if "InvalidInstanceID.NotFound" not in str(e):
                raise
            last_err = e
        time.sleep(2.5)
    raise _az.AWSError(f"No primary ENI found for instance {instance_id}"
                   + (f" (last: {last_err})" if last_err else ""))


async def get_instance_primary_eni(region: str, instance_id: str) -> str:
    """Return the DeviceIndex-0 ENI id of an instance — the NAT route target."""
    try:
        return await _az._to_thread(_get_instance_primary_eni_sync, region, instance_id)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to get primary ENI for {instance_id}: {e}") from e


def _default_route_target_sync(region: str, rt_id: str) -> str | None:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_route_tables(RouteTableIds=[rt_id])
    for rt in resp.get("RouteTables", []):
        for rte in rt.get("Routes", []):
            if rte.get("DestinationCidrBlock") == "0.0.0.0/0":
                return (rte.get("NetworkInterfaceId") or rte.get("NatGatewayId")
                        or rte.get("GatewayId"))
    return None


def _upsert_default_route_via_eni_sync(region: str, rt_id: str, eni_id: str) -> None:
    ec2 = _az._get_ec2(region)
    current = _default_route_target_sync(region, rt_id)
    if current == eni_id:
        return  # already correct
    if current is None:
        ec2.create_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0",
                         NetworkInterfaceId=eni_id)
    else:
        # Stale target (e.g. NAT was replaced) — repoint it.
        ec2.replace_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0",
                          NetworkInterfaceId=eni_id)


async def upsert_default_route_via_eni(region: str, rt_id: str, eni_id: str) -> None:
    """Ensure ``rt_id`` has ``0.0.0.0/0 -> eni_id`` (create / replace-if-stale / no-op)."""
    try:
        await _az._to_thread(_upsert_default_route_via_eni_sync, region, rt_id, eni_id)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to set default route on {rt_id}: {e}") from e


def _delete_default_route_sync(region: str, rt_id: str) -> None:
    ec2 = _az._get_ec2(region)
    try:
        ec2.delete_route(RouteTableId=rt_id, DestinationCidrBlock="0.0.0.0/0")
    except _az.ClientError as e:
        if "InvalidRoute.NotFound" not in str(e):
            raise


async def delete_default_route(region: str, rt_id: str) -> None:
    """Delete the ``0.0.0.0/0`` route from ``rt_id`` (no-op if already absent)."""
    try:
        await _az._to_thread(_delete_default_route_sync, region, rt_id)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to delete default route on {rt_id}: {e}") from e


def _ensure_nat_security_group_sync(region: str, vpc_id: str, vpc_cidr: str, name: str) -> str:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_security_groups(Filters=[
        {"Name": "group-name", "Values": [name]},
        {"Name": "vpc-id", "Values": [vpc_id]},
    ])
    if resp.get("SecurityGroups"):
        return resp["SecurityGroups"][0]["GroupId"]
    sg = ec2.create_security_group(
        GroupName=name,
        Description="NAT instance - ingress from this VPC, egress all",
        VpcId=vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            "Tags": [{"Key": "Name", "Value": name},
                     {"Key": "managed-by", "Value": "vm-dashboard"}],
        }],
    )
    sg_id = sg["GroupId"]
    # Ingress: all protocols from the VPC (forwarded traffic from private VMs).
    # Egress: default 0.0.0.0/0 all is present on create — leave it.
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": vpc_cidr}]}],
    )
    return sg_id


async def ensure_nat_security_group(region: str, *, vpc_id: str, vpc_cidr: str, name: str) -> str:
    """Find-or-create the NAT SG (ingress all from ``vpc_cidr``, egress all).
    Fallback for sandboxes that predate the script pre-creating it."""
    try:
        return await _az._to_thread(_ensure_nat_security_group_sync, region, vpc_id, vpc_cidr, name)
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to ensure NAT security group: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
