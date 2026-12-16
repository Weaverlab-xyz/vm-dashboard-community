"""The managed container nodes on EC2 (Portainer server, Rancher server) and their durable
data volume, driven through a fake EC2 client.

The code lives in ``services/aws_container_nodes.py`` and is re-exported by
``aws_service``. ``test_node_aws`` covers the user data; the node services' tests
replace the rest whole. This file runs the moved code. Every shared helper it reads
(``_get_ec2``, ``_NODE_MANAGED_TAG``, ``_root_bdm_sync``, ``_volume_tag_spec``,
``_to_thread``, ``logger``) is patched ON ``aws_service``, so a patch that stopped
reaching the moved code fails here. The botocore errors are the real ones.

The readiness wait's own timing constants live in the new module, so that is where this
file shortens them.

Runs under pytest, or standalone:  python tests/test_aws_container_nodes.py
"""
import asyncio
import datetime
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from botocore.exceptions import ClientError  # noqa: E402

from web_dashboard.services import aws_container_nodes, aws_service  # noqa: E402

REGION = "test-east-1"
TAG = "test-managed-tag"        # patched _NODE_MANAGED_TAG, distinct from the real one
BDM = [{"DeviceName": "/dev/test"}]


def _client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class _World:
    def __init__(self):
        self.calls = []
        self.threads = 0
        self.warnings = []
        self.instances = []          # describe_instances result instances
        self.volumes = []            # describe_volumes(Filters) result
        self.volume_by_id = {}       # describe_volumes(VolumeIds) result
        self.reads = 0               # describe_instances calls
        self.ip_after = 0            # the node gets its address on this read (0 = never)
        self.waiter_errors = {}      # waiter name -> exception
        self.error = None            # raised by the next EC2 call


class _Waiter:
    def __init__(self, w, name):
        self.w, self.name = w, name

    def wait(self, **kw):
        self.w.calls.append(("wait", self.name))
        if self.name in self.w.waiter_errors:
            raise self.w.waiter_errors[self.name]


class _Ec2:
    def __init__(self, w):
        self.w = w

    def _maybe_fail(self):
        if self.w.error:
            raise self.w.error

    def run_instances(self, **kw):
        self._maybe_fail()
        self.w.calls.append(("run_instances", kw))
        return {"Instances": [{"InstanceId": "i-node", "State": {"Name": "pending"},
                               "VpcId": "vpc-1"}]}

    def describe_instances(self, Filters):
        self._maybe_fail()
        self.w.calls.append(("describe_instances", Filters))
        self.w.reads += 1
        out = []
        for inst in self.w.instances:
            inst = dict(inst)
            if self.w.ip_after and self.w.reads >= self.w.ip_after:
                inst["PublicIpAddress"] = "203.0.113.7"
            out.append(inst)
        return {"Reservations": [{"Instances": out}]}

    def describe_volumes(self, Filters=None, VolumeIds=None):
        self._maybe_fail()
        if VolumeIds:
            return {"Volumes": [self.w.volume_by_id[v] for v in VolumeIds]}
        self.w.calls.append(("describe_volumes", Filters))
        return {"Volumes": self.w.volumes}

    def create_volume(self, **kw):
        self.w.calls.append(("create_volume", kw))
        return {"VolumeId": "vol-new"}

    def attach_volume(self, **kw):
        self.w.calls.append(("attach_volume", kw))

    def modify_instance_attribute(self, **kw):
        self.w.calls.append(("modify_instance_attribute", kw))

    def delete_volume(self, VolumeId):
        self.w.calls.append(("delete_volume", VolumeId))

    def get_waiter(self, name):
        return _Waiter(self.w, name)


class _Logger:
    def __init__(self, w):
        self.w = w

    def warning(self, msg, *args):
        self.w.warnings.append(msg % args)


def _patched(world, fn, *args, **kwargs):
    """Run ``fn`` with every shared helper the moved code reads patched on aws_service."""
    def get_ec2(region):
        assert region == REGION
        return _Ec2(world)

    def root_bdm(region, ami_id, *, size_gb=0):
        world.calls.append(("root_bdm", (ami_id, size_gb)))
        return BDM

    async def to_thread(f, *a):
        world.threads += 1
        return f(*a)

    names = {"_get_ec2": get_ec2, "_NODE_MANAGED_TAG": TAG, "_root_bdm_sync": root_bdm,
             "_volume_tag_spec": lambda tags: {"ResourceType": "volume", "Tags": tags,
                                               "patched": True},
             "_to_thread": to_thread, "logger": _Logger(world)}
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


def _inst(purpose_tags=True, ip=""):
    inst = {"InstanceId": "i-node", "InstanceType": "t3.medium",
            "State": {"Name": "running"}, "Placement": {"AvailabilityZone": "test-east-1b"},
            "PrivateIpAddress": "10.0.0.5",
            "LaunchTime": datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.timezone.utc),
            "Tags": [{"Key": "Name", "Value": "portainer-1"},
                     {"Key": "container-image", "Value": "portainer/portainer-ce:2"}]}
    if ip:
        inst["PublicIpAddress"] = ip
    return inst


_LAUNCH = dict(ami_id="ami-ecs", instance_type="t3.medium", subnet_id="subnet-1",
               security_group_ids=["sg-1"], user_data="#!/bin/bash", name_tag="portainer-1",
               purpose="portainer")


# ── launch ───────────────────────────────────────────────────────────────────

def test_a_node_is_launched_with_the_managed_tag_a_sized_root_and_tagged_volumes():
    w = _World()
    out = _patched(w, aws_service.run_ec2_container_node, REGION, root_disk_gb=40, **_LAUNCH)
    assert out == {"instance_id": "i-node", "state": "pending", "vpc_id": "vpc-1"}
    assert w.threads == 1
    (kw,) = _calls(w, "run_instances")
    tags = kw["TagSpecifications"][0]["Tags"]
    assert {"Key": "managed-by", "Value": TAG} in tags
    assert {"Key": "purpose", "Value": "portainer"} in tags
    assert kw["TagSpecifications"][1]["patched"] is True
    assert kw["BlockDeviceMappings"] is BDM
    assert _calls(w, "root_bdm") == [("ami-ecs", 40)]
    assert kw["NetworkInterfaces"][0]["AssociatePublicIpAddress"] is True
    assert "IamInstanceProfile" not in kw, "a managed node needs no AWS API access"


def test_a_node_without_a_public_ip_and_a_failed_launch():
    w = _World()
    _patched(w, aws_service.run_ec2_container_node, REGION, public_ip=False, **_LAUNCH)
    assert _calls(w, "run_instances")[0]["NetworkInterfaces"][0][
        "AssociatePublicIpAddress"] is False
    w = _World()
    w.error = _client_error("InsufficientInstanceCapacity", "RunInstances")
    _expect_aws_error(w, aws_service.run_ec2_container_node, REGION,
                      match="Failed to launch the portainer node", **_LAUNCH)


# ── listing and the readiness wait ───────────────────────────────────────────

def test_nodes_are_listed_by_purpose_and_managed_tag_in_the_ui_shape():
    w = _World()
    w.instances = [_inst(ip="203.0.113.7")]
    (node,) = _patched(w, aws_service.list_ec2_container_nodes, REGION, "portainer")
    (filters,) = _calls(w, "describe_instances")
    assert {"Name": "tag:managed-by", "Values": [TAG]} in filters
    assert {"Name": "tag:purpose", "Values": ["portainer"]} in filters
    assert node == {
        "name": "portainer-1", "instance_id": "i-node", "zone": "test-east-1b",
        "status": "RUNNING", "machine_type": "t3.medium",
        "image": "portainer/portainer-ce:2", "internal_ip": "10.0.0.5",
        "external_ip": "203.0.113.7", "url": "https://203.0.113.7:9443",
        "created_at": "2026-12-16T12:00:00+00:00"}


def test_a_rancher_node_has_a_plain_https_url_and_an_unnamed_node_its_id():
    w = _World()
    inst = _inst(ip="203.0.113.8")
    inst["Tags"] = []
    del inst["LaunchTime"]
    w.instances = [inst]
    (node,) = _patched(w, aws_service.list_ec2_container_nodes, REGION, "rancher")
    assert node["url"] == "https://203.0.113.8"
    assert node["name"] == "i-node" and node["created_at"] is None


def test_a_listing_error_is_an_aws_error():
    w = _World()
    w.error = _client_error("UnauthorizedOperation", "DescribeInstances")
    _expect_aws_error(w, aws_service.list_ec2_container_nodes, REGION, "rancher",
                      match="Failed to list rancher nodes")


def _fast_wait(timeout_s):
    saved = (aws_container_nodes._NODE_READY_TIMEOUT_S, aws_container_nodes._NODE_READY_POLL_S)
    aws_container_nodes._NODE_READY_TIMEOUT_S = timeout_s
    aws_container_nodes._NODE_READY_POLL_S = 0
    return saved


def _restore_wait(saved):
    aws_container_nodes._NODE_READY_TIMEOUT_S, aws_container_nodes._NODE_READY_POLL_S = saved


def test_the_readiness_wait_returns_the_node_once_it_has_an_address():
    w = _World()
    w.instances = [_inst()]
    w.ip_after = 3
    saved = _fast_wait(60)
    try:
        node = _patched(w, aws_service.await_container_node, REGION, "i-node", "portainer")
    finally:
        _restore_wait(saved)
    assert node["external_ip"] == "203.0.113.7" and w.reads == 3


def test_the_readiness_wait_hands_back_what_it_saw_when_time_runs_out():
    w = _World()
    w.instances = [_inst()]
    saved = _fast_wait(0.05)
    try:
        node = _patched(w, aws_service.await_container_node, REGION, "i-node", "portainer")
        assert node["instance_id"] == "i-node" and node["external_ip"] == ""
        w = _World()
        node = _patched(w, aws_service.await_container_node, REGION, "i-gone", "portainer")
        assert node == {"instance_id": "i-gone", "status": "UNKNOWN"}
    finally:
        _restore_wait(saved)


# ── the durable data volume ──────────────────────────────────────────────────

def test_an_existing_data_volume_is_found_and_reused():
    w = _World()
    assert _patched(w, aws_service.find_node_data_volume, REGION, "pdata") == {}
    w.volumes = [{"VolumeId": "vol-1", "AvailabilityZone": "test-east-1b", "Size": 20,
                  "State": "available"}]
    found = _patched(w, aws_service.find_node_data_volume, REGION, "pdata")
    assert found == {"volume_id": "vol-1", "zone": "test-east-1b", "size_gb": 20,
                     "state": "available"}
    assert {"Name": "tag:managed-by", "Values": [TAG]} in _calls(w, "describe_volumes")[0]
    out = _patched(w, aws_service.ensure_node_data_volume, REGION, name="pdata",
                   az="test-east-1a", size_gb=50)
    assert out == {**found, "created": False}
    assert _calls(w, "create_volume") == []


def test_a_missing_data_volume_is_created_tagged_and_waited_for():
    w = _World()
    out = _patched(w, aws_service.ensure_node_data_volume, REGION, name="pdata",
                   az="test-east-1a", size_gb="30")
    assert out == {"volume_id": "vol-new", "zone": "test-east-1a", "size_gb": 30,
                   "state": "available", "created": True}
    (kw,) = _calls(w, "create_volume")
    assert kw["Size"] == 30 and kw["VolumeType"] == "gp3"
    assert {"Key": "managed-by", "Value": TAG} in kw["TagSpecifications"][0]["Tags"]
    assert _calls(w, "wait") == ["volume_available"]


def test_the_volume_is_attached_after_the_instance_runs_and_kept_on_termination():
    w = _World()
    w.volume_by_id["vol-1"] = {"VolumeId": "vol-1", "Attachments": []}
    _patched(w, aws_service.attach_node_data_volume, REGION, volume_id="vol-1",
             instance_id="i-node")
    assert _calls(w, "wait") == ["instance_running", "volume_in_use"]
    assert _calls(w, "attach_volume") == [
        {"VolumeId": "vol-1", "InstanceId": "i-node", "Device": "/dev/sdf"}]
    (mod,) = _calls(w, "modify_instance_attribute")
    assert mod["BlockDeviceMappings"] == [
        {"DeviceName": "/dev/sdf", "Ebs": {"DeleteOnTermination": False}}]


def test_a_volume_already_on_the_instance_is_left_alone():
    w = _World()
    w.volume_by_id["vol-1"] = {"VolumeId": "vol-1", "Attachments": [{"InstanceId": "i-node"}]}
    _patched(w, aws_service.attach_node_data_volume, REGION, volume_id="vol-1",
             instance_id="i-node")
    assert _calls(w, "attach_volume") == [] and _calls(w, "wait") == []


def test_a_volume_is_deleted_even_when_it_does_not_detach_cleanly():
    w = _World()
    _patched(w, aws_service.delete_node_data_volume, REGION, "vol-1")
    assert _calls(w, "delete_volume") == ["vol-1"] and w.warnings == []
    w = _World()
    w.waiter_errors["volume_available"] = RuntimeError("Max attempts exceeded")
    _patched(w, aws_service.delete_node_data_volume, REGION, "vol-1")
    assert _calls(w, "delete_volume") == ["vol-1"]
    assert len(w.warnings) == 1 and "vol-1" in w.warnings[0]


def test_data_volume_errors_are_aws_errors():
    for fn, args, kwargs, match in (
        (aws_service.find_node_data_volume, (REGION, "pdata"), {},
         "Failed to look up the data volume pdata"),
        (aws_service.ensure_node_data_volume, (REGION,),
         {"name": "pdata", "az": "a", "size_gb": 1}, "Failed to ensure the data volume pdata"),
        (aws_service.attach_node_data_volume, (REGION,),
         {"volume_id": "vol-1", "instance_id": "i"}, "Failed to attach the data volume vol-1"),
    ):
        w = _World()
        w.error = _client_error("UnauthorizedOperation", "DescribeVolumes")
        _expect_aws_error(w, fn, *args, match=match, **kwargs)
    w = _World()
    saved = _Ec2.delete_volume
    _Ec2.delete_volume = lambda self, VolumeId: (_ for _ in ()).throw(
        _client_error("VolumeInUse", "DeleteVolume"))
    try:
        _expect_aws_error(w, aws_service.delete_node_data_volume, REGION, "vol-1",
                          match="Failed to delete the data volume vol-1")
    finally:
        _Ec2.delete_volume = saved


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
