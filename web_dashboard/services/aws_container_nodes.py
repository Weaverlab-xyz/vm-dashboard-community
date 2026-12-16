"""The dashboard's managed container nodes on EC2 (the Portainer CE server and the Rancher
management plane): their user data, launch, listing, readiness wait, and the durable data volume.

Each node runs ONE container on ONE VM with a public, source-restricted IP. On GCP that is a COS
instance whose container comes from the `gce-container-declaration` metadata; there is no AWS
equivalent of konlet, so the EC2 side runs `docker run` from user-data instead.

The AMI is the ECS-optimized Amazon Linux 2023 image, resolved per region from its SSM public
parameter (the same one the gateway host uses). It already carries Docker, so nothing is installed
at boot -- but the instance deliberately does NOT join an ECS cluster and gets no instance profile:
these nodes need no AWS API access, exactly like their GCE counterparts, and joining a cluster would
add a task definition and the ecsInstanceRole policy dependency for no benefit.

NOTE ON USER-DATA AND SECRETS: user-data is readable from inside the instance (IMDS) and via
ec2:DescribeInstanceAttribute. The Rancher bootstrap password and Portainer's bcrypt admin hash
therefore live at the same exposure as GCE instance metadata does for the same two values -- this
is parity with the existing GCP path, not a new weakening, but it is the reason neither node is
given a real secret beyond its own first-run credential.

Split out of aws_service.py. Shared helpers (the EC2 client, the managed-by tag value, the
root-volume helpers, the thread shim, the logger, AWSError and the botocore errors) are read
through `_az` at call time, so a test that patches them on aws_service still reaches this code.
aws_service re-exports every name here."""


#: The ECS-optimized Amazon Linux 2023 AMI, per region, from its SSM public parameter.
#: Public because the managed nodes want the same image the Gateway host uses -- it
#: already carries Docker -- and resolving it here means there is no per-region AMI map
#: to maintain anywhere.
ECS_OPTIMIZED_AMI_SSM = "/aws/service/ecs/optimized-ami/amazon-linux-2023/recommended/image_id"

#: Where a durable data volume gets mounted, and the device slot it is asked for.
#: On Nitro instances the requested name is NOT what appears in /dev, which is why the
#: user-data below resolves the volume through /dev/disk/by-id instead of trusting it.
NODE_DATA_MOUNT = "/mnt/node-data"
_NODE_DATA_DEVICE = "/dev/sdf"


def container_node_user_data(docker_cmd: str, *, data_volume_id: str = "",
                             mount_path: str = NODE_DATA_MOUNT) -> str:
    """Cloud-init-free bash user-data that starts one container, after mounting the
    node's durable volume if it has one.

    The wait loop is load-bearing rather than defensive. An existing EBS volume cannot
    be attached by ``run_instances`` (block-device mappings only create new ones), so
    the attach happens *after* the instance is running -- which is after user-data has
    started. Without the wait, Portainer would come up against an unmounted directory
    and write its database to the root volume, which is precisely the failure GCP avoids
    by letting konlet own the mount. Mount first, container second, always.

    The device is resolved through ``/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_*``
    because on Nitro instances the requested ``/dev/sdf`` is not what shows up in /dev;
    the requested path is kept as a fallback for the older instance families where it is.
    """
    lines = ["#!/bin/bash", "set -uo pipefail",
             "systemctl enable --now docker || true"]
    if data_volume_id:
        by_id = f"/dev/disk/by-id/nvme-Amazon_Elastic_Block_Store_{data_volume_id.replace('-', '')}"
        lines += [
            f'MP={mount_path}',
            f'BYID={by_id}',
            f'DEV={_NODE_DATA_DEVICE}',
            'mkdir -p "$MP"',
            # Up to 5 minutes: the attach is issued once the instance reaches `running`,
            # which can trail user-data by a while on a cold start.
            'for _ in $(seq 1 60); do',
            '  if [ -b "$BYID" ]; then DEV="$BYID"; break; fi',
            '  if [ -b "$DEV" ]; then break; fi',
            '  sleep 5',
            'done',
            'if [ -b "$DEV" ]; then',
            # blkid is the "has this ever been formatted?" test. Formatting a volume that
            # already holds the node's state would be an unrecoverable data loss, so the
            # mkfs is strictly conditional on blkid finding nothing.
            '  if ! blkid "$DEV" >/dev/null 2>&1; then mkfs.ext4 -F "$DEV"; fi',
            '  mount "$DEV" "$MP"',
            '  echo "$DEV $MP ext4 defaults,nofail 0 2" >> /etc/fstab',
            'else',
            # Fail loudly in the log rather than silently starting the container against
            # the root volume -- a node that looks fine and loses its state on the next
            # recreate is the worse outcome.
            '  echo "node-data volume never appeared; refusing to start the container" >&2',
            '  exit 1',
            'fi',
        ]
    lines.append(docker_cmd)
    return "\n".join(lines) + "\n"


def _run_ec2_container_node_sync(
    region: str, ami_id: str, instance_type: str, subnet_id: str,
    security_group_ids: list, user_data: str, name_tag: str, purpose: str,
    root_disk_gb: int, public_ip: bool = True,
) -> dict:
    ec2 = _az._get_ec2(region)
    node_tags = [
        {"Key": "Name", "Value": name_tag},
        {"Key": "managed-by", "Value": _az._NODE_MANAGED_TAG},
        # `purpose` is how the node is found again, mirroring the GCE label of
        # the same name. Without it a node is indistinguishable from any other
        # dashboard EC2 instance.
        {"Key": "purpose", "Value": purpose},
    ]
    kwargs = {
        "ImageId": ami_id,
        "InstanceType": instance_type,
        "MinCount": 1,
        "MaxCount": 1,
        # Auto-assigned public IP, not an Elastic IP: the node is disposable and an
        # unattached EIP bills. This matches the GCE side's ephemeral external IP, and
        # with it the caveat that a recreate changes the address. None at all for a node
        # that only dials OUT (a deployed remote agent): it sits in the private subnet and
        # reaches the internet through the VMs' NAT.
        "NetworkInterfaces": [{
            "DeviceIndex": 0,
            "SubnetId": subnet_id,
            "Groups": security_group_ids,
            "AssociatePublicIpAddress": bool(public_ip),
        }],
        "UserData": user_data,  # boto3 base64-encodes for run_instances
        # Unconditional, not `if root_disk_gb`: the mapping is what pins
        # DeleteOnTermination, so gating it on a resize meant a default-sized node
        # inherited the AMI's flag and stranded its root volume on terminate.
        "BlockDeviceMappings": _az._root_bdm_sync(region, ami_id, size_gb=root_disk_gb),
        "TagSpecifications": [{"ResourceType": "instance", "Tags": node_tags},
                              _az._volume_tag_spec(node_tags)],
    }
    inst = ec2.run_instances(**kwargs)["Instances"][0]
    return {"instance_id": inst["InstanceId"], "state": inst["State"]["Name"],
            "vpc_id": inst.get("VpcId") or ""}


async def run_ec2_container_node(
    region: str, *, ami_id: str, instance_type: str, subnet_id: str,
    security_group_ids: list, user_data: str, name_tag: str, purpose: str,
    root_disk_gb: int = 0, public_ip: bool = True,
) -> dict:
    """Launch a managed container node (no instance profile; an auto-assigned public IP
    unless ``public_ip`` is False)."""
    try:
        return await _az._to_thread(
            _run_ec2_container_node_sync, region, ami_id, instance_type, subnet_id,
            security_group_ids, user_data, name_tag, purpose, root_disk_gb, public_ip,
        )
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to launch the {purpose} node: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _format_container_node(inst: dict, purpose: str) -> dict:
    """Project an EC2 instance into the cloud-neutral node shape the UI reads.

    ``zone`` carries the availability zone: it is the field the node tables and the
    relocation check already read, and an AZ is the AWS answer to the same question.
    """
    tags = {t.get("Key"): t.get("Value") for t in (inst.get("Tags") or [])}
    ports = {"rancher": 443, "portainer": 9443}.get(purpose, 443)
    ip = inst.get("PublicIpAddress") or ""
    launched = inst.get("LaunchTime")
    return {
        "name": tags.get("Name", "") or inst.get("InstanceId", ""),
        "instance_id": inst.get("InstanceId", ""),
        "zone": (inst.get("Placement") or {}).get("AvailabilityZone", ""),
        # EC2 state names are lowercase; the node tables badge on RUNNING, so normalise
        # here rather than making every reader know which cloud it is looking at.
        "status": (inst.get("State") or {}).get("Name", "unknown").upper(),
        "machine_type": inst.get("InstanceType", ""),
        "image": tags.get("container-image", ""),
        "internal_ip": inst.get("PrivateIpAddress") or "",
        "external_ip": ip,
        "url": (f"https://{ip}" if ports == 443 else f"https://{ip}:{ports}") if ip else "",
        "created_at": launched.isoformat() if launched else None,
    }


def _list_ec2_container_nodes_sync(region: str, purpose: str) -> list:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_instances(Filters=[
        {"Name": "tag:purpose", "Values": [purpose]},
        {"Name": "tag:managed-by", "Values": [_az._NODE_MANAGED_TAG]},
        # A terminated instance is gone but lingers in describe_instances for an hour;
        # reporting it would make a torn-down node look like it is still there.
        {"Name": "instance-state-name",
         "Values": ["pending", "running", "stopping", "stopped"]},
    ])
    out = []
    for res in resp.get("Reservations", []):
        for inst in res.get("Instances", []):
            out.append(_format_container_node(inst, purpose))
    return out


async def list_ec2_container_nodes(region: str, purpose: str) -> list:
    """Every managed container node of ``purpose`` in ``region`` (tag query)."""
    try:
        return await _az._to_thread(_list_ec2_container_nodes_sync, region, purpose)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to list {purpose} nodes: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


_NODE_READY_TIMEOUT_S = 240
_NODE_READY_POLL_S = 5


async def await_container_node(region: str, instance_id: str, purpose: str) -> dict:
    """Read a just-launched node back once it has an address, in the same shape the UI
    and the relocation check use.

    ``run_instances`` answers before the instance has a public IP or an AZ recorded, and
    the deploy needs both immediately: the URL it pins, and the zone it persists so a
    later teardown looks in the right place. Polling here rather than in the caller
    keeps "what is this node" answered by one function whatever created it.
    """
    import asyncio
    deadline = asyncio.get_event_loop().time() + _NODE_READY_TIMEOUT_S
    last = {}
    while asyncio.get_event_loop().time() < deadline:
        for node in await list_ec2_container_nodes(region, purpose):
            if node.get("instance_id") == instance_id:
                last = node
                if node.get("external_ip"):
                    return node
        await asyncio.sleep(_NODE_READY_POLL_S)
    # Hand back whatever was seen rather than raising: the caller checks for the
    # address and reports a far more specific failure than "timed out" would be.
    return last or {"instance_id": instance_id, "status": "UNKNOWN"}


# ── Durable data volume for a managed node (Portainer /data) ─────────────────

def _find_node_data_volume_sync(region: str, name: str) -> dict:
    ec2 = _az._get_ec2(region)
    vols = ec2.describe_volumes(Filters=[
        {"Name": "tag:Name", "Values": [name]},
        {"Name": "tag:managed-by", "Values": [_az._NODE_MANAGED_TAG]},
        {"Name": "status", "Values": ["available", "in-use", "creating"]},
    ]).get("Volumes") or []
    if not vols:
        return {}
    v = vols[0]
    return {"volume_id": v["VolumeId"], "zone": v.get("AvailabilityZone", ""),
            "size_gb": v.get("Size", 0), "state": v.get("State", "")}


async def find_node_data_volume(region: str, name: str) -> dict:
    """The node's durable data volume, or ``{}``.

    Read BEFORE a launch: an EBS volume is zonal, so an existing one pins the node's AZ,
    and a volume that already holds an initialized Portainer database means the stored
    admin credential -- not a freshly generated one -- is the only one that can sign in.
    """
    try:
        return await _az._to_thread(_find_node_data_volume_sync, region, name)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to look up the data volume {name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _ensure_node_data_volume_sync(region: str, name: str, az: str, size_gb: int) -> dict:
    existing = _find_node_data_volume_sync(region, name)
    if existing:
        return {**existing, "created": False}
    ec2 = _az._get_ec2(region)
    v = ec2.create_volume(
        AvailabilityZone=az, Size=int(size_gb), VolumeType="gp3",
        TagSpecifications=[{"ResourceType": "volume", "Tags": [
            {"Key": "Name", "Value": name},
            {"Key": "managed-by", "Value": _az._NODE_MANAGED_TAG},
        ]}],
    )
    ec2.get_waiter("volume_available").wait(
        VolumeIds=[v["VolumeId"]],
        WaiterConfig={"Delay": 5, "MaxAttempts": 24})
    return {"volume_id": v["VolumeId"], "zone": az, "size_gb": int(size_gb),
            "state": "available", "created": True}


async def ensure_node_data_volume(region: str, *, name: str, az: str,
                                  size_gb: int) -> dict:
    """Find-or-create the node's durable data volume in ``az``."""
    try:
        return await _az._to_thread(_ensure_node_data_volume_sync, region, name, az, size_gb)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to ensure the data volume {name}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _attach_node_data_volume_sync(region: str, volume_id: str, instance_id: str,
                                  device: str) -> None:
    ec2 = _az._get_ec2(region)
    vol = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    for att in vol.get("Attachments") or []:
        if att.get("InstanceId") == instance_id:
            return  # already ours -- a redeploy that reused the instance
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 5, "MaxAttempts": 60})
    ec2.attach_volume(VolumeId=volume_id, InstanceId=instance_id, Device=device)
    ec2.get_waiter("volume_in_use").wait(
        VolumeIds=[volume_id], WaiterConfig={"Delay": 5, "MaxAttempts": 24})
    # Without this the volume goes away with the instance, which is the opposite of what
    # "durable state" means -- and it would be discovered only on the next teardown.
    ec2.modify_instance_attribute(
        InstanceId=instance_id,
        BlockDeviceMappings=[{"DeviceName": device,
                              "Ebs": {"DeleteOnTermination": False}}])


async def attach_node_data_volume(region: str, *, volume_id: str, instance_id: str,
                                  device: str = _NODE_DATA_DEVICE) -> None:
    """Attach the durable volume to a running node, and pin it to survive termination."""
    try:
        await _az._to_thread(_attach_node_data_volume_sync, region, volume_id,
                         instance_id, device)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to attach the data volume {volume_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _delete_node_data_volume_sync(region: str, volume_id: str) -> None:
    ec2 = _az._get_ec2(region)
    try:
        ec2.get_waiter("volume_available").wait(
            VolumeIds=[volume_id], WaiterConfig={"Delay": 5, "MaxAttempts": 36})
    except Exception as exc:  # noqa: BLE001 -- try the delete anyway and report ITS error
        _az.logger.warning("data volume %s did not detach cleanly (%s) — attempting delete",
                       volume_id, exc)
    ec2.delete_volume(VolumeId=volume_id)


async def delete_node_data_volume(region: str, volume_id: str) -> None:
    """Delete a node's data volume once its instance has released it.

    Waits for ``available`` first: a volume still attached to a terminating instance
    refuses deletion, and the raw error ("VolumeInUse") reads as a permissions problem.
    """
    try:
        await _az._to_thread(_delete_node_data_volume_sync, region, volume_id)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to delete the data volume {volume_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
