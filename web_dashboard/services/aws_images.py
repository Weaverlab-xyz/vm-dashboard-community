"""AMIs on EC2: the account's AMI listing, the Packer source-family map and its newest-AMI lookup,
community AMI search, copy and status, describe and deregister, re-registering an AMI (rename, ENA,
block-device fixes), and creating an image from a running instance.

Split out of aws_service.py. Shared helpers (the EC2 client, the thread shim, AWSError and the
botocore errors) are read through `_az` at call time, so a test that patches them on aws_service
still reaches this code. aws_service re-exports every name here, and aws_image_promote reaches the
copy, status and deregister calls through it."""
from typing import Optional


# ── AMI operations ─────────────────────────────────────────────────────────────

def _list_amis_sync(region: str) -> list:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_images(Owners=["self"])
    images = resp.get("Images", [])
    # Sort newest first
    images.sort(key=lambda x: x.get("CreationDate", ""), reverse=True)
    return [_format_ami(img) for img in images]


def _format_ami(img: dict) -> dict:
    name = img.get("Name", "")
    tags = {t["Key"]: t["Value"] for t in img.get("Tags", [])}
    return {
        "ami_id": img["ImageId"],
        "name": name or tags.get("Name", img["ImageId"]),
        "description": img.get("Description", ""),
        "state": img.get("State", ""),
        "creation_date": img.get("CreationDate", ""),
        "architecture": img.get("Architecture", ""),
        "virtualization_type": img.get("VirtualizationType", ""),
        "root_device_type": img.get("RootDeviceType", ""),
        "platform": img.get("Platform", "linux"),
        "size_gb": sum(
            bdm.get("Ebs", {}).get("VolumeSize", 0)
            for bdm in img.get("BlockDeviceMappings", [])
        ),
        "ena_support": img.get("EnaSupport", False),
        "tags": tags,
    }


async def list_amis(region: str) -> list:
    """Return all AMIs owned by the account."""
    try:
        return await _az._to_thread(_list_amis_sync, region)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to list AMIs: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured. Check ~/.aws/credentials or environment variables.")


# OS-family → newest-AMI resolution for the Packer "Build Image" path. The GCP
# build takes a source image *family* (debian-12) and Compute Engine resolves it;
# EC2 has no equivalent, so this map is ours — the same publisher owners/name
# patterns the community-AMI browser uses, pinned per family so a build recipe
# ("source family debian-12") works identically on both clouds. ssh_username is
# the image's canonical login user: Debian AMIs use `admin`, not ec2-user.
AMI_FAMILIES = {
    "debian-12":    {"owners": ["136693071363"], "name": "debian-12-amd64-*",
                     "ssh_username": "admin"},
    "debian-13":    {"owners": ["136693071363"], "name": "debian-13-amd64-*",
                     "ssh_username": "admin"},
    "ubuntu-22.04": {"owners": ["099720109477"],
                     "name": "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*",
                     "ssh_username": "ubuntu"},
    "ubuntu-24.04": {"owners": ["099720109477"],
                     "name": "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*",
                     "ssh_username": "ubuntu"},
    "al2023":       {"owners": ["amazon"], "name": "al2023-ami-2023.*-kernel-*-x86_64",
                     "ssh_username": "ec2-user"},
    # Windows: no SSH user. The build connects over WinRM as Administrator, with the
    # password Packer reads back from GetPasswordData (generate_aws_windows_template).
    "windows-server-2022": {"owners": ["amazon"],
                            "name": "Windows_Server-2022-English-Full-Base-*",
                            "ssh_username": "", "os_type": "Windows"},
}


def _find_ami_by_family_sync(region: str, family: str) -> dict:
    spec = AMI_FAMILIES.get((family or "").strip().lower())
    if not spec:
        raise _az.AWSError(
            f"unknown source AMI family {family!r} — one of {', '.join(sorted(AMI_FAMILIES))}")
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_images(
        Owners=spec["owners"],
        Filters=[
            {"Name": "name", "Values": [spec["name"]]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )
    imgs = sorted(resp.get("Images", []), key=lambda i: i.get("CreationDate", ""), reverse=True)
    if not imgs:
        raise _az.AWSError(f"no available {family} AMI found in {region}")
    return {"ami_id": imgs[0]["ImageId"], "name": imgs[0].get("Name", ""),
            "ssh_username": spec["ssh_username"],
            "os_type": spec.get("os_type", "Linux")}


async def find_ami_by_family(region: str, family: str) -> dict:
    """Newest public AMI for an OS family (``AMI_FAMILIES``) via DescribeImages.
    Returns ``{ami_id, name, ssh_username}``."""
    try:
        return await _az._to_thread(_find_ami_by_family_sync, region, family)
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to resolve {family} AMI: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── Community AMI search ──────────────────────────────────────────────────────

# Well-known free-tier-compatible AMI owners and name patterns.
# AWS does not tag AMIs as "free tier" — eligibility is determined by instance
# type (t2.micro / t3.micro).  These owners publish the images most commonly
# used with free-tier instances.
_COMMUNITY_AMI_SOURCES = {
    "amazon-linux": {
        "owners": ["amazon"],
        "filters": [
            {"Name": "name", "Values": ["al2023-ami-*-x86_64", "amzn2-ami-hvm-*-x86_64-gp2"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
        "os_type": "amazon-linux",
    },
    "ubuntu": {
        "owners": ["099720109477"],   # Canonical
        "filters": [
            {"Name": "name", "Values": ["ubuntu/images/hvm-ssd/ubuntu-*-amd64-server-*",
                                        "ubuntu/images/hvm-ssd-gp3/ubuntu-*-amd64-server-*"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
        "os_type": "ubuntu",
    },
    "debian": {
        "owners": ["136693071363"],   # Debian
        "filters": [
            {"Name": "name", "Values": ["debian-*-amd64-*"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
        "os_type": "debian",
    },
}

_FREE_TIER_NOTE = "Compatible with t2.micro / t3.micro (free tier)"


def _search_community_amis_sync(region: str, os_filter: Optional[str]) -> list:
    ec2 = _az._get_ec2(region)
    sources = (
        [_COMMUNITY_AMI_SOURCES[os_filter]]
        if os_filter and os_filter in _COMMUNITY_AMI_SOURCES
        else list(_COMMUNITY_AMI_SOURCES.values())
    )

    results = []
    for src in sources:
        resp = ec2.describe_images(Owners=src["owners"], Filters=src["filters"])
        images = resp.get("Images", [])
        images.sort(key=lambda x: x.get("CreationDate", ""), reverse=True)
        for img in images[:20]:
            entry = _format_ami(img)
            entry["os_type"] = src["os_type"]
            entry["free_tier_note"] = _FREE_TIER_NOTE
            results.append(entry)

    results.sort(key=lambda x: x.get("creation_date", ""), reverse=True)
    return results


async def search_community_amis(region: str, os_filter: Optional[str] = None) -> list:
    """Return free-tier-compatible community AMIs (Amazon Linux, Ubuntu, Debian)."""
    try:
        return await _az._to_thread(_search_community_amis_sync, region, os_filter)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to search community AMIs: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _copy_ami_sync(
    region: str,
    source_ami_id: str,
    name: str,
    description: str,
) -> str:
    """Copy a public AMI into this account. Returns the new AMI ID (state: pending)."""
    ec2 = _az._get_ec2(region)
    resp = ec2.copy_image(
        Name=name,
        Description=description or f"Copied from {source_ami_id}",
        SourceImageId=source_ami_id,
        SourceRegion=region,
    )
    new_ami_id = resp["ImageId"]
    # Tag immediately so we can identify it later
    ec2.create_tags(
        Resources=[new_ami_id],
        Tags=[
            {"Key": "managed-by", "Value": "vm-dashboard"},
            {"Key": "CopiedFrom", "Value": source_ami_id},
            {"Key": "Name", "Value": name},
        ],
    )
    return new_ami_id


async def copy_ami(
    region: str,
    source_ami_id: str,
    name: str,
    description: str = "",
) -> str:
    """Copy a community AMI into the account. Returns the new AMI ID."""
    try:
        return await _az._to_thread(_copy_ami_sync, region, source_ami_id, name, description)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to copy AMI {source_ami_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _get_ami_status_sync(region: str, ami_id: str) -> dict:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_images(ImageIds=[ami_id])
    images = resp.get("Images", [])
    if not images:
        return {"ami_id": ami_id, "state": "not-found", "name": ""}
    img = images[0]
    return {
        "ami_id": ami_id,
        "state": img.get("State", ""),
        "name": img.get("Name", ""),
        "state_reason": img.get("StateReason", {}).get("Message", ""),
    }


async def get_ami_status(region: str, ami_id: str) -> dict:
    """Poll the state of an AMI (used during copy to check for 'available')."""
    try:
        return await _az._to_thread(_get_ami_status_sync, region, ami_id)
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to get AMI status for {ami_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _describe_ami_sync(region: str, ami_id: str) -> dict:
    ec2 = _az._get_ec2(region)
    resp = ec2.describe_images(ImageIds=[ami_id])
    images = resp.get("Images", [])
    if not images:
        return {"name": ami_id, "description": ""}
    img = images[0]
    return {
        "name": img.get("Name", ami_id),
        "description": img.get("Description", ""),
        "platform": img.get("PlatformDetails", ""),
    }


async def describe_ami(region: str, ami_id: str) -> dict:
    """Return name and description for a single AMI."""
    try:
        return await _az._to_thread(_describe_ami_sync, region, ami_id)
    except (_az.ClientError, _az.BotoCoreError) as e:
        return {"name": ami_id, "description": ""}
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


def _deregister_ami_sync(region: str, ami_id: str,
                         keep_snapshot_ids: Optional[list] = None) -> list[str]:
    """Deregister an AMI and delete its backing snapshots. Returns list of deleted snapshot IDs.

    ``keep_snapshot_ids`` holds back snapshots another AMI still references. EC2 would
    refuse the delete anyway, but that arrives as a swallowed ClientError below — an
    intent that important should not be expressed as a silently ignored failure.
    """
    ec2 = _az._get_ec2(region)
    keep = set(keep_snapshot_ids or ())

    # Collect snapshot IDs before deregistering
    resp = ec2.describe_images(ImageIds=[ami_id], Owners=["self"])
    images = resp.get("Images", [])
    if not images:
        raise _az.AWSError(f"AMI {ami_id} not found or not owned by this account.")

    snapshot_ids = [
        mapping["Ebs"]["SnapshotId"]
        for mapping in images[0].get("BlockDeviceMappings", [])
        if "Ebs" in mapping and "SnapshotId" in mapping["Ebs"]
        and mapping["Ebs"]["SnapshotId"] not in keep
    ]

    ec2.deregister_image(ImageId=ami_id)

    deleted_snapshots = []
    for snap_id in snapshot_ids:
        try:
            ec2.delete_snapshot(SnapshotId=snap_id)
            deleted_snapshots.append(snap_id)
        except _az.ClientError:
            pass  # Snapshot may already be deleted or shared — skip silently

    return deleted_snapshots


async def deregister_ami(region: str, ami_id: str) -> list[str]:
    """Deregister an AMI and delete its backing EBS snapshots."""
    try:
        return await _az._to_thread(_deregister_ami_sync, region, ami_id)
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to deregister AMI {ami_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── Re-registering an AMI (rename, ENA, block-device fixes) ───────────────────
#
# register_image is the ONLY point at which an AMI's block-device mapping can be
# set: import_image auto-generates one and copy_image has no mapping parameter at
# all. Anything that has to correct a mapping therefore has to re-register.

# Attributes describe_images reports that register_image can carry forward. Omitting
# one silently downgrades the image rather than failing: a UEFI image re-registered
# without BootMode comes back legacy-BIOS (and may not boot), and dropping
# EnaSupport/SriovNetSupport quietly costs the network capability the source
# advertised. copy_image preserved all of this implicitly; register_image sets only
# what it is given, so the list has to be explicit.
_AMI_CARRY_FORWARD = ("Architecture", "VirtualizationType", "EnaSupport",
                      "SriovNetSupport", "BootMode", "TpmSupport", "ImdsSupport",
                      "KernelId", "RamdiskId")


def _ami_bdms_for_register(img: dict, *, pin_delete_on_termination: bool = False) -> list:
    """Project an AMI's block-device mappings into register_image's accepted shape.

    ``pin_delete_on_termination`` forces the ROOT device to die with its instance.
    ImportImage and many Packer builders emit ``DeleteOnTermination: false``, which
    strands an untagged root volume on every terminate — see ``_root_bdm_sync`` for
    the launch-side half of the same defect. Only the root device is pinned: a data
    disk in the mapping may be meant to outlive its instance, and this is not the
    place to decide that.
    """
    root_dev = img.get("RootDeviceName", "")
    bdms = []
    for bdm in img.get("BlockDeviceMappings", []):
        new_bdm: dict = {"DeviceName": bdm["DeviceName"]}
        if "Ebs" in bdm:
            ebs = bdm["Ebs"]
            new_ebs: dict = {k: ebs[k] for k in
                             ("SnapshotId", "VolumeSize", "VolumeType",
                              "DeleteOnTermination") if k in ebs}
            if ebs.get("Encrypted"):
                new_ebs["Encrypted"] = True
            if pin_delete_on_termination and bdm["DeviceName"] == root_dev:
                new_ebs["DeleteOnTermination"] = True
            new_bdm["Ebs"] = new_ebs
        elif "VirtualName" in bdm:
            new_bdm["VirtualName"] = bdm["VirtualName"]
        bdms.append(new_bdm)
    return bdms


def _ami_register_kwargs(img: dict, *, name: str, description: str, bdms: list) -> dict:
    """register_image kwargs that preserve everything describe_images reported."""
    kwargs: dict = {
        "Name": name,
        "RootDeviceName": img.get("RootDeviceName", "/dev/sda1"),
        "BlockDeviceMappings": bdms,
    }
    if description:
        kwargs["Description"] = description
    for key in _AMI_CARRY_FORWARD:
        val = img.get(key)
        if val:
            kwargs[key] = val
    return kwargs


def _register_with_ena_sync(region: str, ami_id: str) -> str:
    """Re-register an AMI from the same backing snapshot(s) with EnaSupport=True.
    Returns the new AMI ID. The original AMI is left intact."""
    ec2 = _az._get_ec2(region)

    resp = ec2.describe_images(ImageIds=[ami_id], Owners=["self"])
    images = resp.get("Images", [])
    if not images:
        raise _az.AWSError(f"AMI {ami_id} not found or not owned by this account.")

    img = images[0]
    if img.get("EnaSupport"):
        raise _az.AWSError(f"AMI {ami_id} already has ENA enabled.")

    # Pin the root disk while we're re-registering anyway: an ENA copy of an AMI
    # that leaked its root volume would otherwise inherit the leak.
    bdms = _ami_bdms_for_register(img, pin_delete_on_termination=True)

    old_name = img.get("Name", ami_id)
    new_name = (old_name[:124] + "-ena") if len(old_name) > 124 else (old_name + "-ena")

    desc = img.get("Description")
    kwargs = _ami_register_kwargs(
        img, name=new_name, description=(desc + " (ENA enabled)") if desc else "",
        bdms=bdms)
    kwargs["EnaSupport"] = True

    new_ami_id = ec2.register_image(**kwargs)["ImageId"]

    ec2.create_tags(
        Resources=[new_ami_id],
        Tags=[
            {"Key": "Name", "Value": new_name},
            {"Key": "managed-by", "Value": "vm-dashboard"},
            {"Key": "SourceAMI", "Value": ami_id},
        ],
    )
    return new_ami_id


async def enable_ena_support(region: str, ami_id: str) -> str:
    """Re-register an AMI with EnaSupport=True (same backing snapshot, new AMI ID).
    Returns the new AMI ID. The original AMI is left intact."""
    try:
        return await _az._to_thread(_register_with_ena_sync, region, ami_id)
    except _az.AWSError:
        raise
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to enable ENA on {ami_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# ── Create image from running instance ────────────────────────────────────────

def _create_image_sync(
    region: str,
    instance_id: str,
    name: str,
    description: str,
    no_reboot: bool,
) -> str:
    """Create an AMI from a running instance. Returns the new AMI ID (state: pending)."""
    ec2 = _az._get_ec2(region)
    resp = ec2.create_image(
        InstanceId=instance_id,
        Name=name,
        Description=description or f"Created from {instance_id}",
        NoReboot=no_reboot,
        TagSpecifications=[
            {
                "ResourceType": "image",
                "Tags": [
                    {"Key": "Name", "Value": name},
                    {"Key": "managed-by", "Value": "vm-dashboard"},
                    {"Key": "SourceInstance", "Value": instance_id},
                ],
            }
        ],
    )
    return resp["ImageId"]


async def create_image_from_instance(
    region: str,
    instance_id: str,
    name: str,
    description: str = "",
    no_reboot: bool = True,
) -> str:
    """Create an AMI from a running EC2 instance. Returns the new AMI ID."""
    try:
        return await _az._to_thread(
            _create_image_sync, region, instance_id, name, description, no_reboot
        )
    except (_az.ClientError, _az.BotoCoreError) as e:
        raise _az.AWSError(f"Failed to create image from {instance_id}: {e}") from e
    except _az.NoCredentialsError:
        raise _az.AWSError("AWS credentials not configured.")


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import aws_service as _az  # noqa: E402
