"""AMIs on EC2 (listing, the Packer family lookup, community search, copy, status, describe,
deregister, re-register with ENA, image from instance), driven through a fake EC2 client.

The code lives in ``services/aws_images.py`` and is re-exported by ``aws_service``.
``test_ami_register_mappings`` covers the block-device projection; the listing's callers
(``test_aws_cache_scope``, ``test_mcp_rbac``, ``test_cache_warmer_parity``) replace it whole.
This file runs the rest of the moved code. Every shared helper it reads (``_get_ec2``,
``_to_thread``) is patched ON ``aws_service``, so a patch that stopped reaching the moved code
fails here. The botocore errors are the real ones.

Runs under pytest, or standalone:  python tests/test_aws_images.py
"""
import asyncio
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from botocore.exceptions import ClientError  # noqa: E402

from web_dashboard.services import aws_service  # noqa: E402

REGION = "test-east-1"


def _client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


_DENIED = _client_error("UnauthorizedOperation")


class _World:
    def __init__(self):
        self.calls = []
        self.threads = 0
        self.images = []                 # describe_images result, any query
        self.errors = {}                 # method name -> exception
        self.snapshot_errors = set()     # snapshot ids whose delete fails


class _Ec2:
    def __init__(self, w):
        self.w = w

    def _call(self, name, kw):
        self.w.calls.append((name, kw))
        if name in self.w.errors:
            raise self.w.errors[name]

    def describe_images(self, **kw):
        self._call("describe_images", kw)
        return {"Images": self.w.images}

    def copy_image(self, **kw):
        self._call("copy_image", kw)
        return {"ImageId": "ami-copy"}

    def create_tags(self, **kw):
        self._call("create_tags", kw)

    def deregister_image(self, **kw):
        self._call("deregister_image", kw)

    def delete_snapshot(self, SnapshotId):
        self._call("delete_snapshot", SnapshotId)
        if SnapshotId in self.w.snapshot_errors:
            raise _client_error("InvalidSnapshot.InUse", "DeleteSnapshot")

    def register_image(self, **kw):
        self._call("register_image", kw)
        return {"ImageId": "ami-ena"}

    def create_image(self, **kw):
        self._call("create_image", kw)
        return {"ImageId": "ami-from-i"}


def _patched(world, fn, *args, **kwargs):
    """Run ``fn`` with every shared helper the moved code reads patched on aws_service."""
    def get_ec2(region):
        assert region == REGION
        return _Ec2(world)

    async def to_thread(f, *a):
        world.threads += 1
        return f(*a)

    names = {"_get_ec2": get_ec2, "_to_thread": to_thread}
    saved = {n: getattr(aws_service, n) for n in names}
    for n, v in names.items():
        setattr(aws_service, n, v)
    try:
        return asyncio.run(fn(*args, **kwargs))
    finally:
        for n, v in saved.items():
            setattr(aws_service, n, v)


def _calls(world, name):
    return [c[1] for c in world.calls if c[0] == name]


def _expect_aws_error(world, fn, *args, match, **kwargs):
    try:
        _patched(world, fn, *args, **kwargs)
    except aws_service.AWSError as e:
        assert match in str(e), str(e)
    else:
        raise AssertionError(f"expected AWSError matching {match!r}")


def _img(ami, date, **extra):
    return {"ImageId": ami, "CreationDate": date, "Name": f"name-{ami}", **extra}


# ── listing and the family lookup ────────────────────────────────────────────

def test_the_accounts_amis_are_listed_newest_first_in_the_ui_shape():
    w = _World()
    w.images = [_img("ami-old", "2026-01-01"),
                {"ImageId": "ami-new", "CreationDate": "2026-11-01", "State": "available",
                 "Tags": [{"Key": "Name", "Value": "tagged"}], "EnaSupport": True,
                 "BlockDeviceMappings": [{"Ebs": {"VolumeSize": 30}},
                                         {"Ebs": {"VolumeSize": 10}}, {}]}]
    out = _patched(w, aws_service.list_amis, REGION)
    assert [a["ami_id"] for a in out] == ["ami-new", "ami-old"] and w.threads == 1
    new = out[0]
    assert new["name"] == "tagged" and new["size_gb"] == 40 and new["ena_support"] is True
    assert new["platform"] == "linux" and new["tags"] == {"Name": "tagged"}
    assert _calls(w, "describe_images") == [{"Owners": ["self"]}]
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.list_amis, REGION, match="Failed to list AMIs")


def test_a_packer_family_resolves_to_its_newest_ami_and_login_user():
    w = _World()
    w.images = [_img("ami-1", "2026-01-01"), _img("ami-2", "2026-06-01")]
    out = _patched(w, aws_service.find_ami_by_family, REGION, " Debian-12 ")
    assert out == {"ami_id": "ami-2", "name": "name-ami-2", "ssh_username": "admin",
                   "os_type": "Linux"}
    (kw,) = _calls(w, "describe_images")
    assert kw["Owners"] == aws_service.AMI_FAMILIES["debian-12"]["owners"]
    win = _patched(w, aws_service.find_ami_by_family, REGION, "windows-server-2022")
    assert win["os_type"] == "Windows" and win["ssh_username"] == ""


def test_an_unknown_or_empty_family_and_a_read_error_are_aws_errors():
    w = _World()
    _expect_aws_error(w, aws_service.find_ami_by_family, REGION, "beos-5",
                      match="unknown source AMI family 'beos-5'")
    assert _calls(w, "describe_images") == []
    _expect_aws_error(w, aws_service.find_ami_by_family, REGION, "al2023",
                      match="no available al2023 AMI found")
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.find_ami_by_family, REGION, "al2023",
                      match="Failed to resolve al2023 AMI")


# ── community search, copy and status ────────────────────────────────────────

def test_community_search_covers_every_source_or_just_the_one_asked_for():
    w = _World()
    w.images = [_img(f"ami-{i:02d}", f"2026-01-{i + 1:02d}") for i in range(25)]
    every = _patched(w, aws_service.search_community_amis, REGION)
    assert len(_calls(w, "describe_images")) == 3, "one query per community source"
    assert len(every) == 60, "at most 20 per source"
    assert every[0]["creation_date"] >= every[-1]["creation_date"]
    assert every[0]["free_tier_note"] and every[0]["os_type"] in {
        "amazon-linux", "ubuntu", "debian"}
    w = _World()
    w.images = [_img("ami-u", "2026-01-01")]
    (only,) = _patched(w, aws_service.search_community_amis, REGION, "ubuntu")
    assert only["os_type"] == "ubuntu"
    assert _calls(w, "describe_images")[0]["Owners"] == ["099720109477"]
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.search_community_amis, REGION,
                      match="Failed to search community AMIs")


def test_a_copied_ami_is_tagged_with_its_source():
    w = _World()
    assert _patched(w, aws_service.copy_ami, REGION, "ami-src", "my-copy") == "ami-copy"
    (kw,) = _calls(w, "copy_image")
    assert kw["SourceImageId"] == "ami-src" and kw["SourceRegion"] == REGION
    assert kw["Description"] == "Copied from ami-src"
    tags = _calls(w, "create_tags")[0]["Tags"]
    assert {"Key": "CopiedFrom", "Value": "ami-src"} in tags
    assert {"Key": "managed-by", "Value": "vm-dashboard"} in tags
    w.errors["copy_image"] = _DENIED
    _expect_aws_error(w, aws_service.copy_ami, REGION, "ami-src", "c",
                      match="Failed to copy AMI ami-src")


def test_the_status_of_an_ami_and_of_one_that_is_gone():
    w = _World()
    assert _patched(w, aws_service.get_ami_status, REGION, "ami-x") == {
        "ami_id": "ami-x", "state": "not-found", "name": ""}
    w.images = [_img("ami-x", "d", State="failed", StateReason={"Message": "copy failed"})]
    out = _patched(w, aws_service.get_ami_status, REGION, "ami-x")
    assert out["state"] == "failed" and out["state_reason"] == "copy failed"
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.get_ami_status, REGION, "ami-x",
                      match="Failed to get AMI status for ami-x")


def test_describe_falls_back_to_the_id_and_never_raises_on_a_read_error():
    w = _World()
    assert _patched(w, aws_service.describe_ami, REGION, "ami-x") == {
        "name": "ami-x", "description": ""}
    w.images = [_img("ami-x", "d", Description="base", PlatformDetails="Linux/UNIX")]
    assert _patched(w, aws_service.describe_ami, REGION, "ami-x") == {
        "name": "name-ami-x", "description": "base", "platform": "Linux/UNIX"}
    w.errors["describe_images"] = _DENIED
    assert _patched(w, aws_service.describe_ami, REGION, "ami-x") == {
        "name": "ami-x", "description": ""}


# ── deregister ───────────────────────────────────────────────────────────────

async def _sync_call(fn, *a, **k):
    """Run a sync function inside _patched, for the paths only another module calls."""
    return fn(*a, **k)


def _backed(ami, *snaps):
    return _img(ami, "d", BlockDeviceMappings=[{"DeviceName": f"/dev/sd{i}",
                                                "Ebs": {"SnapshotId": s}}
                                               for i, s in enumerate(snaps)])


def test_deregister_deletes_the_snapshots_it_may_and_skips_a_refused_one():
    w = _World()
    w.images = [_backed("ami-1", "snap-a", "snap-b", "snap-keep")]
    w.snapshot_errors = {"snap-b"}
    out = _patched(w, aws_service.deregister_ami, REGION, "ami-1")
    assert out == ["snap-a", "snap-keep"]
    assert _calls(w, "deregister_image") == [{"ImageId": "ami-1"}]
    # keep_snapshot_ids is the sync path aws_image_promote uses.
    w = _World()
    w.images = [_backed("ami-1", "snap-a", "snap-keep")]
    deleted = _patched(w, _sync_call, aws_service._deregister_ami_sync, REGION, "ami-1",
                       keep_snapshot_ids=["snap-keep"])
    assert deleted == ["snap-a"]


def test_deregistering_a_missing_ami_or_a_refusal_is_an_aws_error():
    w = _World()
    _expect_aws_error(w, aws_service.deregister_ami, REGION, "ami-x",
                      match="AMI ami-x not found or not owned")
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.deregister_ami, REGION, "ami-x",
                      match="Failed to deregister AMI ami-x")


# ── re-register with ENA, and image from instance ────────────────────────────

def test_ena_reregisters_from_the_same_snapshots_with_the_root_pinned():
    w = _World()
    w.images = [_img("ami-1", "d", Name="base", Description="golden",
                     RootDeviceName="/dev/xvda", Architecture="x86_64", BootMode="uefi",
                     BlockDeviceMappings=[{"DeviceName": "/dev/xvda",
                                           "Ebs": {"SnapshotId": "snap-r",
                                                   "DeleteOnTermination": False}}])]
    assert _patched(w, aws_service.enable_ena_support, REGION, "ami-1") == "ami-ena"
    (kw,) = _calls(w, "register_image")
    assert kw["Name"] == "base-ena" and kw["Description"] == "golden (ENA enabled)"
    assert kw["EnaSupport"] is True and kw["BootMode"] == "uefi"
    assert kw["BlockDeviceMappings"][0]["Ebs"]["DeleteOnTermination"] is True
    assert {"Key": "SourceAMI", "Value": "ami-1"} in _calls(w, "create_tags")[0]["Tags"]


def test_a_long_name_is_cut_to_fit_and_ena_errors_are_aws_errors():
    w = _World()
    w.images = [_img("ami-1", "d", Name="n" * 130, RootDeviceName="/dev/xvda")]
    _patched(w, aws_service.enable_ena_support, REGION, "ami-1")
    name = _calls(w, "register_image")[0]["Name"]
    assert name == "n" * 124 + "-ena" and len(name) == 128
    w = _World()
    _expect_aws_error(w, aws_service.enable_ena_support, REGION, "ami-x",
                      match="AMI ami-x not found or not owned")
    w.images = [_img("ami-x", "d", EnaSupport=True)]
    _expect_aws_error(w, aws_service.enable_ena_support, REGION, "ami-x",
                      match="already has ENA enabled")
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.enable_ena_support, REGION, "ami-x",
                      match="Failed to enable ENA on ami-x")


def test_an_image_is_created_from_an_instance_without_a_reboot():
    w = _World()
    out = _patched(w, aws_service.create_image_from_instance, REGION, "i-1", "snap-of-i")
    assert out == "ami-from-i"
    (kw,) = _calls(w, "create_image")
    assert kw["NoReboot"] is True and kw["Description"] == "Created from i-1"
    tags = kw["TagSpecifications"][0]["Tags"]
    assert {"Key": "SourceInstance", "Value": "i-1"} in tags
    w.errors["create_image"] = _DENIED
    _expect_aws_error(w, aws_service.create_image_from_instance, REGION, "i-1", "n",
                      match="Failed to create image from i-1")


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
