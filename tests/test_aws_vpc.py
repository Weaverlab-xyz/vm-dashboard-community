"""The VPC primitives on EC2 (subnet lookups, secondary IPs, the source/dest check, the
primary ENI, default routes) and the shared NAT instance, driven through a fake EC2 client.

The code lives in ``services/aws_vpc.py`` and is re-exported by ``aws_service``. Its
callers' tests (``test_agent_hosts``, ``test_ot_airgap_guard``,
``test_aws_jumpoint_tunnel_pool``) replace it whole; this file runs the moved code. Every
shared helper it reads (``_get_ec2``, ``_root_bdm_sync``, ``_volume_tag_spec``,
``_to_thread``, ``logger``) is patched ON ``aws_service``, so a patch that stopped reaching
the moved code fails here. The botocore errors are the real ones.

Runs under pytest, or standalone:  python tests/test_aws_vpc.py
"""
import asyncio
import os
import sys
import time

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from botocore.exceptions import ClientError  # noqa: E402

from web_dashboard.services import aws_service  # noqa: E402

REGION = "test-east-1"
BDM = [{"DeviceName": "/dev/test"}]


def _client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class _World:
    def __init__(self):
        self.calls = []
        self.threads = 0
        self.warnings = []
        self.images = []
        self.subnets = {}            # subnet id -> dict
        self.vpcs = {}               # vpc id -> dict
        self.enis = {}               # eni id -> dict
        self.instance_reads = []     # describe_instances answers, in order (exception or dict)
        self.routes = []             # the route table's routes
        self.groups = []             # describe_security_groups result
        self.errors = {}             # method name -> exception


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

    def run_instances(self, **kw):
        self._call("run_instances", kw)
        return {"Instances": [{"InstanceId": "i-nat", "State": {"Name": "pending"}}]}

    def describe_subnets(self, SubnetIds):
        self._call("describe_subnets", SubnetIds)
        return {"Subnets": [self.w.subnets[s] for s in SubnetIds if s in self.w.subnets]}

    def describe_vpcs(self, VpcIds):
        self._call("describe_vpcs", VpcIds)
        return {"Vpcs": [self.w.vpcs[v] for v in VpcIds if v in self.w.vpcs]}

    def describe_network_interfaces(self, NetworkInterfaceIds):
        self._call("describe_network_interfaces", NetworkInterfaceIds)
        return {"NetworkInterfaces": [self.w.enis[e] for e in NetworkInterfaceIds
                                      if e in self.w.enis]}

    def assign_private_ip_addresses(self, **kw):
        self._call("assign_private_ip_addresses", kw)

    def modify_instance_attribute(self, **kw):
        self._call("modify_instance_attribute", kw)

    def describe_instances(self, InstanceIds):
        self._call("describe_instances", InstanceIds)
        answer = self.w.instance_reads.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    def describe_route_tables(self, RouteTableIds):
        self._call("describe_route_tables", RouteTableIds)
        return {"RouteTables": [{"Routes": self.w.routes}]}

    def create_route(self, **kw):
        self._call("create_route", kw)

    def replace_route(self, **kw):
        self._call("replace_route", kw)

    def delete_route(self, **kw):
        self._call("delete_route", kw)

    def describe_security_groups(self, Filters):
        self._call("describe_security_groups", Filters)
        return {"SecurityGroups": self.w.groups}

    def create_security_group(self, **kw):
        self._call("create_security_group", kw)
        return {"GroupId": "sg-nat"}

    def authorize_security_group_ingress(self, **kw):
        self._call("authorize_security_group_ingress", kw)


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

    def root_bdm(region, ami_id):
        world.calls.append(("root_bdm", ami_id))
        return BDM

    async def to_thread(f, *a):
        world.threads += 1
        return f(*a)

    names = {"_get_ec2": get_ec2, "_root_bdm_sync": root_bdm,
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


_DENIED = _client_error("UnauthorizedOperation")


# ── the NAT instance ─────────────────────────────────────────────────────────

def test_the_newest_nat_ami_is_chosen_and_none_is_an_aws_error():
    w = _World()
    w.images = [{"ImageId": "ami-old", "CreationDate": "2026-01-01"},
                {"ImageId": "ami-new", "CreationDate": "2026-11-01"}]
    assert _patched(w, aws_service.find_nat_ami, REGION) == "ami-new"
    (kw,) = _calls(w, "describe_images")
    assert {"Name": "architecture", "Values": ["arm64"]} in kw["Filters"]
    w = _World()
    _expect_aws_error(w, aws_service.find_nat_ami, REGION, "x86_64",
                      match="No available AL2023 x86_64 AMI")
    w = _World()
    w.errors["describe_images"] = _DENIED
    _expect_aws_error(w, aws_service.find_nat_ami, REGION, match="Failed to resolve NAT AMI")


def test_the_nat_instance_carries_its_user_data_a_public_ip_and_tagged_volumes():
    w = _World()
    out = _patched(w, aws_service.run_nat_instance, REGION, ami_id="ami-nat",
                   instance_type="t4g.nano", subnet_id="subnet-pub",
                   security_group_ids=["sg-nat"], user_data="#!/bin/bash\nnat",
                   name_tag="nat-1")
    assert out == {"instance_id": "i-nat", "state": "pending"} and w.threads == 1
    (kw,) = _calls(w, "run_instances")
    assert kw["UserData"] == "#!/bin/bash\nnat"
    assert kw["NetworkInterfaces"][0]["AssociatePublicIpAddress"] is True
    assert kw["BlockDeviceMappings"] is BDM and _calls(w, "root_bdm") == ["ami-nat"]
    assert kw["TagSpecifications"][1]["patched"] is True
    w = _World()
    w.errors["run_instances"] = _DENIED
    _expect_aws_error(w, aws_service.run_nat_instance, REGION, ami_id="a",
                      instance_type="t", subnet_id="s", security_group_ids=[],
                      user_data="", name_tag="n", match="Failed to launch NAT instance")


def test_the_nat_security_group_is_reused_or_created_open_to_the_vpc():
    w = _World()
    w.groups = [{"GroupId": "sg-existing"}]
    assert _patched(w, aws_service.ensure_nat_security_group, REGION, vpc_id="vpc-1",
                    vpc_cidr="10.0.0.0/16", name="nat-sg") == "sg-existing"
    assert _calls(w, "create_security_group") == []
    w = _World()
    assert _patched(w, aws_service.ensure_nat_security_group, REGION, vpc_id="vpc-1",
                    vpc_cidr="10.0.0.0/16", name="nat-sg") == "sg-nat"
    (ing,) = _calls(w, "authorize_security_group_ingress")
    assert ing["IpPermissions"] == [{"IpProtocol": "-1",
                                     "IpRanges": [{"CidrIp": "10.0.0.0/16"}]}]
    w = _World()
    w.errors["describe_security_groups"] = _DENIED
    _expect_aws_error(w, aws_service.ensure_nat_security_group, REGION, vpc_id="v",
                      vpc_cidr="c", name="n", match="Failed to ensure NAT security group")


# ── subnet lookups ───────────────────────────────────────────────────────────

def _subnet(**extra):
    return {"SubnetId": "subnet-1", "VpcId": "vpc-1", "AvailabilityZone": "test-east-1c",
            "CidrBlock": "10.0.1.0/24", "MapPublicIpOnLaunch": True, **extra}


def test_the_public_ip_check_answers_true_false_or_unknown():
    w = _World()
    w.subnets["subnet-1"] = _subnet()
    assert _patched(w, aws_service.subnet_auto_assigns_public_ips, REGION, "subnet-1") is True
    w.subnets["subnet-1"] = _subnet(MapPublicIpOnLaunch=False)
    assert _patched(w, aws_service.subnet_auto_assigns_public_ips, REGION, "subnet-1") is False
    assert _patched(w, aws_service.subnet_auto_assigns_public_ips, REGION, "subnet-x") is None
    w = _World()
    w.errors["describe_subnets"] = _DENIED
    assert _patched(w, aws_service.subnet_auto_assigns_public_ips, REGION, "subnet-1") is None
    assert len(w.warnings) == 1 and "subnet-1" in w.warnings[0]


def test_the_vpc_zone_and_cidr_of_a_subnet():
    w = _World()
    w.subnets["subnet-1"] = _subnet()
    assert _patched(w, aws_service.subnet_vpc_id, REGION, "subnet-1") == "vpc-1"
    assert _patched(w, aws_service.subnet_vpc_id, REGION, "") == ""
    assert _patched(w, aws_service.subnet_vpc_id, REGION, "subnet-x") == ""
    assert _patched(w, aws_service.subnet_availability_zone, REGION,
                    "subnet-1") == "test-east-1c"
    assert _patched(w, aws_service.subnet_cidr, REGION, "subnet-1") == "10.0.1.0/24"
    assert _patched(w, aws_service.subnet_cidr, REGION, "subnet-x") == ""


def test_a_missing_subnet_has_no_zone_and_read_errors_are_handled():
    w = _World()
    _expect_aws_error(w, aws_service.subnet_availability_zone, REGION, "subnet-x",
                      match="Subnet subnet-x was not found")
    w = _World()
    w.errors["describe_subnets"] = _DENIED
    _expect_aws_error(w, aws_service.subnet_availability_zone, REGION, "subnet-1",
                      match="Failed to read subnet subnet-1")
    _expect_aws_error(w, aws_service.subnet_vpc_id, REGION, "subnet-1",
                      match="Failed to resolve the VPC for subnet-1")
    # The tunnel pool is best-effort: a CIDR it cannot read is an empty answer and a warning.
    assert _patched(w, aws_service.subnet_cidr, REGION, "subnet-1") == ""
    assert any("tunnel-pool" in m for m in w.warnings)


def test_subnet_network_reads_the_vpc_cidrs_that_are_associated():
    w = _World()
    w.subnets["subnet-1"] = _subnet(Tags=[{"Key": "Name", "Value": "app-a"}])
    w.vpcs["vpc-1"] = {"CidrBlock": "10.0.0.0/16", "CidrBlockAssociationSet": [
        {"CidrBlock": "10.0.0.0/16", "CidrBlockState": {"State": "associated"}},
        {"CidrBlock": "10.9.0.0/16", "CidrBlockState": {"State": "disassociated"}},
        {"CidrBlock": "10.1.0.0/16"}]}
    assert _patched(w, aws_service.subnet_network, REGION, "subnet-1") == {
        "subnet_cidrs": ["10.0.1.0/24"], "subnet_name": "app-a",
        "network_name": "vpc-1", "network_cidrs": ["10.0.0.0/16", "10.1.0.0/16"]}
    # No association set: fall back to the VPC's primary block; no Name tag: the id.
    w.subnets["subnet-1"] = _subnet()
    w.vpcs["vpc-1"] = {"CidrBlock": "10.0.0.0/16"}
    net = _patched(w, aws_service.subnet_network, REGION, "subnet-1")
    assert net["network_cidrs"] == ["10.0.0.0/16"] and net["subnet_name"] == "subnet-1"
    assert _patched(w, aws_service.subnet_network, REGION, "subnet-x") == {}
    w = _World()
    w.errors["describe_subnets"] = _DENIED
    _expect_aws_error(w, aws_service.subnet_network, REGION, "subnet-1",
                      match="Failed to read subnet subnet-1")


# ── ENIs and the source/dest check ───────────────────────────────────────────

def test_only_the_missing_secondary_ips_are_assigned():
    w = _World()
    w.enis["eni-1"] = {"PrivateIpAddresses": [{"PrivateIpAddress": "10.0.1.10"}]}
    ips = ["10.0.1.10", "10.0.1.11"]
    assert _patched(w, aws_service.assign_secondary_private_ips, REGION, "eni-1", ips) == ips
    (kw,) = _calls(w, "assign_private_ip_addresses")
    assert kw["PrivateIpAddresses"] == ["10.0.1.11"] and kw["AllowReassignment"] is False
    w.calls.clear()
    w.enis["eni-1"]["PrivateIpAddresses"].append({"PrivateIpAddress": "10.0.1.11"})
    assert _patched(w, aws_service.assign_secondary_private_ips, REGION, "eni-1", ips) == ips
    assert _calls(w, "assign_private_ip_addresses") == []
    assert _patched(w, aws_service.assign_secondary_private_ips, REGION, "eni-x", ips) == []
    assert _patched(w, aws_service.assign_secondary_private_ips, REGION, "eni-1", []) == []


def test_a_secondary_ip_failure_is_logged_never_raised():
    w = _World()
    w.enis["eni-1"] = {"PrivateIpAddresses": []}
    w.errors["assign_private_ip_addresses"] = _client_error("PrivateIpAddressLimitExceeded")
    assert _patched(w, aws_service.assign_secondary_private_ips, REGION, "eni-1",
                    ["10.0.1.11"]) == []
    assert len(w.warnings) == 1 and "10.0.1.11" in w.warnings[0]


def test_the_source_dest_check_is_set_and_its_failure_is_an_aws_error():
    w = _World()
    _patched(w, aws_service.set_source_dest_check, REGION, "i-nat", False)
    assert _calls(w, "modify_instance_attribute") == [
        {"InstanceId": "i-nat", "SourceDestCheck": {"Value": False}}]
    w.errors["modify_instance_attribute"] = _DENIED
    _expect_aws_error(w, aws_service.set_source_dest_check, REGION, "i-nat", False,
                      match="Failed to set source/dest check on i-nat")


def _no_sleep():
    saved = time.sleep
    time.sleep = lambda _s: None
    return saved


def test_the_primary_eni_is_found_after_the_instance_becomes_visible():
    w = _World()
    eni0 = {"NetworkInterfaceId": "eni-0", "Attachment": {"DeviceIndex": 0}}
    eni1 = {"NetworkInterfaceId": "eni-1", "Attachment": {"DeviceIndex": 1}}
    w.instance_reads = [
        _client_error("InvalidInstanceID.NotFound", "DescribeInstances"),
        {"Reservations": [{"Instances": [{"NetworkInterfaces": [eni1, eni0]}]}]}]
    saved = _no_sleep()
    try:
        assert _patched(w, aws_service.get_instance_primary_eni, REGION, "i-nat") == "eni-0"
    finally:
        time.sleep = saved


def test_no_primary_eni_and_other_errors_are_aws_errors():
    w = _World()
    w.instance_reads = [_client_error("InvalidInstanceID.NotFound", "DescribeInstances")] * 8
    saved = _no_sleep()
    try:
        _expect_aws_error(w, aws_service.get_instance_primary_eni, REGION, "i-nat",
                          match="No primary ENI found for instance i-nat (last:")
        w = _World()
        w.instance_reads = [_DENIED]
        _expect_aws_error(w, aws_service.get_instance_primary_eni, REGION, "i-nat",
                          match="Failed to get primary ENI for i-nat")
    finally:
        time.sleep = saved


# ── default routes ───────────────────────────────────────────────────────────

def test_the_default_route_is_created_replaced_or_left_alone():
    w = _World()
    _patched(w, aws_service.upsert_default_route_via_eni, REGION, "rtb-1", "eni-0")
    assert _calls(w, "create_route") == [{"RouteTableId": "rtb-1",
                                          "DestinationCidrBlock": "0.0.0.0/0",
                                          "NetworkInterfaceId": "eni-0"}]
    w = _World()
    w.routes = [{"DestinationCidrBlock": "10.0.0.0/16", "GatewayId": "local"},
                {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1"}]
    _patched(w, aws_service.upsert_default_route_via_eni, REGION, "rtb-1", "eni-0")
    assert len(_calls(w, "replace_route")) == 1 and _calls(w, "create_route") == []
    w = _World()
    w.routes = [{"DestinationCidrBlock": "0.0.0.0/0", "NetworkInterfaceId": "eni-0"}]
    _patched(w, aws_service.upsert_default_route_via_eni, REGION, "rtb-1", "eni-0")
    assert _calls(w, "replace_route") == [] and _calls(w, "create_route") == []
    w.errors["describe_route_tables"] = _DENIED
    _expect_aws_error(w, aws_service.upsert_default_route_via_eni, REGION, "rtb-1", "eni-0",
                      match="Failed to set default route on rtb-1")


def test_deleting_a_missing_default_route_is_not_an_error():
    w = _World()
    _patched(w, aws_service.delete_default_route, REGION, "rtb-1")
    assert len(_calls(w, "delete_route")) == 1
    w.errors["delete_route"] = _client_error("InvalidRoute.NotFound", "DeleteRoute")
    _patched(w, aws_service.delete_default_route, REGION, "rtb-1")
    w.errors["delete_route"] = _DENIED
    _expect_aws_error(w, aws_service.delete_default_route, REGION, "rtb-1",
                      match="Failed to delete default route on rtb-1")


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
