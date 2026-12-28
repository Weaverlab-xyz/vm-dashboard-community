"""Security groups on EC2 (the managed node's group, the OT demo cell's Purdue zones, instance
group assignment, the group lookup, and the inbound rule for an existing instance), driven
through a fake EC2 client.

The code lives in ``services/aws_security_groups.py`` and is re-exported by ``aws_service``.
``test_ot_multicloud_zones`` and ``test_spire_lab_wiring`` read its source; its callers' tests
(the node services, ``ot_service``, ``spire_lab_service``) replace it whole. This file runs it.
Every shared helper it reads (``_get_ec2``, ``_to_thread``, ``logger``, ``_NODE_MANAGED_TAG``)
is patched ON ``aws_service``, so a patch that stopped reaching the moved code fails here. The
botocore errors are the real ones, and ``time.sleep`` is faked so the release retry is instant.

Runs under pytest, or standalone:  python tests/test_aws_security_groups.py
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
TAG = "managed-tag-under-test"   # stands in for _NODE_MANAGED_TAG, to prove it is read late


def _client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


def _tcp(port, cidrs=(), groups=()):
    perm = {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
            "IpRanges": [{"CidrIp": c} for c in cidrs]}
    if groups:
        perm["UserIdGroupPairs"] = [{"GroupId": g} for g in groups]
    return perm


class _World:
    def __init__(self):
        self.calls = []
        self.threads = 0
        self.sleeps = 0
        self.warnings = []
        self.by_name = {}            # group name -> id (the find-by-name lookup)
        self.groups = {}             # id -> describe_security_groups entry
        self.instance_groups = None  # list of ids, or None for "no such instance"
        self.errors = {}             # method -> exception, or a list consumed in order


class _Ec2:
    def __init__(self, w):
        self.w = w

    def _call(self, name, kw):
        self.w.calls.append((name, kw))
        err = self.w.errors.get(name)
        if isinstance(err, list):
            if err:
                e = err.pop(0)
                if e is not None:
                    raise e
        elif err is not None:
            raise err

    def describe_security_groups(self, **kw):
        self._call("describe_security_groups", kw)
        if "Filters" in kw:
            name = kw["Filters"][0]["Values"][0]
            gid = self.w.by_name.get(name)
            return {"SecurityGroups": [{"GroupId": gid}] if gid else []}
        return {"SecurityGroups": [dict(self.w.groups[g], GroupId=g) for g in kw["GroupIds"]]}

    def create_security_group(self, **kw):
        self._call("create_security_group", kw)
        self.w.groups["sg-new"] = {
            "IpPermissions": [],
            # AWS opens egress on a new group; the zone code must revoke it.
            "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
        }
        return {"GroupId": "sg-new"}

    def create_tags(self, **kw):
        self._call("create_tags", kw)

    def authorize_security_group_ingress(self, **kw):
        self._call("authorize_security_group_ingress", kw)

    def revoke_security_group_ingress(self, **kw):
        self._call("revoke_security_group_ingress", kw)

    def authorize_security_group_egress(self, **kw):
        self._call("authorize_security_group_egress", kw)

    def revoke_security_group_egress(self, **kw):
        self._call("revoke_security_group_egress", kw)

    def delete_security_group(self, **kw):
        self._call("delete_security_group", kw)

    def describe_instances(self, **kw):
        self._call("describe_instances", kw)
        if self.w.instance_groups is None:
            return {"Reservations": []}
        return {"Reservations": [{"Instances": [
            {"SecurityGroups": [{"GroupId": g} for g in self.w.instance_groups]}]}]}

    def modify_instance_attribute(self, **kw):
        self._call("modify_instance_attribute", kw)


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

    async def to_thread(f, *a):
        world.threads += 1
        return f(*a)

    def sleep(_s):
        world.sleeps += 1

    names = {"_get_ec2": get_ec2, "_to_thread": to_thread, "logger": _Logger(world),
             "_NODE_MANAGED_TAG": TAG}
    saved = {n: getattr(aws_service, n) for n in names}
    saved_sleep = time.sleep
    for n, v in names.items():
        setattr(aws_service, n, v)
    time.sleep = sleep
    try:
        return asyncio.run(fn(*args, **kwargs))
    finally:
        for n, v in saved.items():
            setattr(aws_service, n, v)
        time.sleep = saved_sleep


def _calls(world, name):
    return [c[1] for c in world.calls if c[0] == name]


def _expect_aws_error(world, fn, *args, match, **kwargs):
    try:
        _patched(world, fn, *args, **kwargs)
    except aws_service.AWSError as e:
        assert match in str(e), str(e)
    else:
        raise AssertionError(f"expected AWSError matching {match!r}")


def _pairs(perms):
    """IpPermissions as {(port, source)} so assertions don't depend on grouping order."""
    out = set()
    for p in perms:
        for r in p.get("IpRanges") or []:
            out.add((p.get("FromPort"), r["CidrIp"]))
        for g in p.get("UserIdGroupPairs") or []:
            out.add((p.get("FromPort"), g["GroupId"]))
    return out


def _ingress_added(world):
    return set().union(*[_pairs(c["IpPermissions"])
                         for c in _calls(world, "authorize_security_group_ingress")])


def _ingress_revoked(world):
    return set().union(*[_pairs(c["IpPermissions"])
                         for c in _calls(world, "revoke_security_group_ingress")])


# ── the managed node's group ────────────────────────────────────────────────

def test_a_node_group_is_not_created_just_to_hold_nothing():
    w = _World()
    out = _patched(w, aws_service.ensure_node_security_group, REGION, vpc_id="vpc-1",
                   name="node-sg", ports=[443], source_cidrs=[])
    assert out == {"name": "node-sg", "id": "", "opened": False, "created": False}
    assert not _calls(w, "create_security_group")


def test_a_new_node_group_is_tagged_and_opened_per_port_with_acme_on_80():
    w = _World()
    out = _patched(w, aws_service.ensure_node_security_group, REGION, vpc_id="vpc-1",
                   name="node-sg", ports=[443, 9443], source_cidrs=["10.0.0.0/8", "1.2.3.4/32"],
                   acme_open=True)
    assert out == {"name": "node-sg", "id": "sg-new", "opened": True, "created": True,
                   "acme_open": True}
    assert w.threads == 1, "the EC2 work runs through aws_service._to_thread"
    (tags,) = _calls(w, "create_tags")
    assert {"Key": "managed-by", "Value": TAG} in tags["Tags"]
    (auth,) = _calls(w, "authorize_security_group_ingress")
    assert [p["FromPort"] for p in auth["IpPermissions"]] == [80, 443, 9443], "one entry per port"
    assert _pairs(auth["IpPermissions"]) == {
        (80, "0.0.0.0/0"), (443, "10.0.0.0/8"), (443, "1.2.3.4/32"),
        (9443, "10.0.0.0/8"), (9443, "1.2.3.4/32")}
    assert not _calls(w, "revoke_security_group_ingress")


def test_a_node_group_is_diffed_on_its_own_ports_and_closes_on_an_empty_source_set():
    w = _World()
    w.by_name["node-sg"] = "sg-1"
    w.groups["sg-1"] = {"IpPermissions": [
        _tcp(443, ["10.0.0.0/8", "9.9.9.9/32"]),
        _tcp(22, ["5.5.5.5/32"]),                         # someone else's rule: left alone
        {"IpProtocol": "udp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "8.8.8.8/32"}]},        # not tcp: left alone
    ]}
    out = _patched(w, aws_service.ensure_node_security_group, REGION, vpc_id="vpc-1",
                   name="node-sg", ports=[443], source_cidrs=["10.0.0.0/8", "1.1.1.1/32"])
    assert out["created"] is False and out["opened"] is True
    assert _ingress_added(w) == {(443, "1.1.1.1/32")}
    assert _ingress_revoked(w) == {(443, "9.9.9.9/32")}

    w.calls.clear()
    out = _patched(w, aws_service.ensure_node_security_group, REGION, vpc_id="vpc-1",
                   name="node-sg", ports=[443], source_cidrs=[])
    assert out["opened"] is False and out["id"] == "sg-1"
    assert _ingress_revoked(w) == {(443, "10.0.0.0/8"), (443, "9.9.9.9/32")}
    assert not _calls(w, "delete_security_group"), "an attached group is emptied, not deleted"


def test_a_failed_tag_is_logged_and_an_api_error_is_an_aws_error():
    w = _World()
    w.errors["create_tags"] = _client_error("RequestLimitExceeded")
    out = _patched(w, aws_service.ensure_node_security_group, REGION, vpc_id="vpc-1",
                   name="node-sg", ports=[443], source_cidrs=["10.0.0.0/8"])
    assert out["id"] == "sg-new"
    assert any("tagging failed" in m for m in w.warnings), w.warnings

    w = _World()
    w.errors["create_security_group"] = _client_error("UnauthorizedOperation")
    _expect_aws_error(w, aws_service.ensure_node_security_group, REGION, vpc_id="vpc-1",
                      name="node-sg", ports=[443], source_cidrs=["10.0.0.0/8"],
                      match="Failed to apply ingress for node-sg")


def test_the_release_retries_a_lingering_eni_and_gives_up_with_a_warning():
    w = _World()
    assert _patched(w, aws_service.release_node_security_group, REGION,
                    vpc_id="vpc-1", name="gone") is True
    assert not _calls(w, "delete_security_group")

    w = _World()
    w.by_name["node-sg"] = "sg-1"
    w.errors["delete_security_group"] = [_client_error("DependencyViolation")] * 2 + [None]
    assert _patched(w, aws_service.release_node_security_group, REGION,
                    vpc_id="vpc-1", name="node-sg") is True
    assert len(_calls(w, "delete_security_group")) == 3 and w.sleeps == 2

    w = _World()
    w.by_name["node-sg"] = "sg-1"
    w.errors["delete_security_group"] = _client_error("DependencyViolation")
    assert _patched(w, aws_service.release_node_security_group, REGION,
                    vpc_id="vpc-1", name="node-sg") is False
    assert len(_calls(w, "delete_security_group")) == 12
    assert any("still referenced" in m for m in w.warnings), w.warnings


def test_the_release_never_raises_an_api_error_and_the_ot_zone_delete_shares_it():
    w = _World()
    w.by_name["zone-sg"] = "sg-z"
    w.errors["delete_security_group"] = _client_error("UnauthorizedOperation")
    assert _patched(w, aws_service.delete_ot_zone_security_group, REGION,
                    vpc_id="vpc-1", name="zone-sg") is False
    assert len(_calls(w, "delete_security_group")) == 1, "only a dependency is retried"
    assert any("delete failed" in m for m in w.warnings), w.warnings


# ── the OT Purdue zones ─────────────────────────────────────────────────────

def test_a_new_zone_group_takes_its_ingress_and_revokes_the_default_egress():
    w = _World()
    out = _patched(w, aws_service.ensure_ot_zone_security_group, REGION, vpc_id="vpc-1",
                   name="cell", ingress=[{"port": 502, "cidrs": ["10.1.0.0/24"],
                                          "group_ids": ["sg-broker"]}], egress=[])
    assert out == {"name": "cell", "id": "sg-new", "created": True, "ingress": 2, "egress": 0}
    (create,) = _calls(w, "create_security_group")
    assert create["Description"] == aws_service._OT_ZONE_DESCRIPTION
    (tags,) = _calls(w, "create_tags")
    assert {"Key": "managed-by", "Value": TAG} in tags["Tags"]
    assert _ingress_added(w) == {(502, "10.1.0.0/24"), (502, "sg-broker")}
    assert not _calls(w, "authorize_security_group_egress")
    (revoke,) = _calls(w, "revoke_security_group_egress")
    assert revoke["IpPermissions"] == [
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], "the air gap"

    w = _World()
    w.errors["create_tags"] = _client_error("RequestLimitExceeded")
    out = _patched(w, aws_service.ensure_ot_zone_security_group, REGION, vpc_id="vpc-1",
                   name="cell", ingress=[], egress=[])
    assert out["id"] == "sg-new" and _calls(w, "revoke_security_group_egress")
    assert any("OT zone SG cell: tagging failed" in m for m in w.warnings), w.warnings


def test_a_zone_group_converges_removing_drift_on_ports_it_does_not_name():
    w = _World()
    w.by_name["dmz"] = "sg-d"
    w.groups["sg-d"] = {
        "IpPermissions": [_tcp(443, ["10.0.0.0/8"]), _tcp(3389, ["0.0.0.0/0"], ["sg-old"])],
        "IpPermissionsEgress": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
             "IpRanges": [{"CidrIp": "203.0.113.0/24"}]},
            {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        ],
    }
    out = _patched(w, aws_service.ensure_ot_zone_security_group, REGION, vpc_id="vpc-1",
                   name="dmz", ingress=[{"port": 443, "cidrs": ["10.0.0.0/8"]}],
                   egress=[{"protocol": "tcp", "port": 443, "cidrs": ["203.0.113.0/24"]},
                           {"protocol": "udp", "port": 53, "cidrs": ["10.0.0.2/32"]}])
    assert out["created"] is False and out["egress"] == 2
    assert not _calls(w, "authorize_security_group_ingress")
    assert _ingress_revoked(w) == {(3389, "0.0.0.0/0"), (3389, "sg-old")}
    (add_e,) = _calls(w, "authorize_security_group_egress")
    assert add_e["IpPermissions"] == [{"IpProtocol": "udp", "FromPort": 53, "ToPort": 53,
                                       "IpRanges": [{"CidrIp": "10.0.0.2/32"}]}]
    (drop_e,) = _calls(w, "revoke_security_group_egress")
    assert drop_e["IpPermissions"] == [{"IpProtocol": "-1",
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]

    w.errors["describe_security_groups"] = _client_error("UnauthorizedOperation")
    _expect_aws_error(w, aws_service.ensure_ot_zone_security_group, REGION, vpc_id="vpc-1",
                      name="dmz", ingress=[], egress=[], match="Failed to apply the OT zone dmz")


def test_an_instances_groups_are_replaced_and_the_old_set_returned():
    w = _World()
    w.instance_groups = ["sg-a", "sg-b"]
    prev = _patched(w, aws_service.set_instance_security_groups, REGION,
                    instance_id="i-1", group_ids=["sg-zone"])
    assert prev == ["sg-a", "sg-b"]
    assert _calls(w, "modify_instance_attribute") == [{"InstanceId": "i-1", "Groups": ["sg-zone"]}]

    w = _World()
    _expect_aws_error(w, aws_service.set_instance_security_groups, REGION,
                      instance_id="i-1", group_ids=[], match="no security group at all")
    assert not w.calls and w.threads == 0
    _expect_aws_error(w, aws_service.set_instance_security_groups, REGION,
                      instance_id="i-1", group_ids=["sg-zone"], match="not found in")
    assert not _calls(w, "modify_instance_attribute"), "nothing replaced on an unknown instance"

    w = _World()
    w.instance_groups = ["sg-a"]
    w.errors["modify_instance_attribute"] = _client_error("InvalidGroup.NotFound")
    _expect_aws_error(w, aws_service.set_instance_security_groups, REGION,
                      instance_id="i-1", group_ids=["sg-zone"],
                      match="Failed to set security groups on i-1")


def test_a_group_is_found_by_name_in_its_vpc():
    w = _World()
    w.by_name["web"] = "sg-web"
    assert _patched(w, aws_service.find_security_group_id, REGION,
                    vpc_id="vpc-1", name="web") == "sg-web"
    (q,) = _calls(w, "describe_security_groups")
    assert {"Name": "vpc-id", "Values": ["vpc-1"]} in q["Filters"]
    assert _patched(w, aws_service.find_security_group_id, REGION,
                    vpc_id="vpc-1", name="nope") is None
    w.errors["describe_security_groups"] = _client_error("UnauthorizedOperation")
    _expect_aws_error(w, aws_service.find_security_group_id, REGION, vpc_id="vpc-1",
                      name="web", match="Failed to look up security group web")


# ── the inbound rule on an existing instance ────────────────────────────────

def test_the_inbound_rule_goes_to_the_group_that_already_holds_one():
    w = _World()
    w.instance_groups = ["sg-a", "sg-b"]
    w.groups = {"sg-a": {"IpPermissions": [_tcp(22, ["5.5.5.5/32"])]},
                "sg-b": {"IpPermissions": [_tcp(8443, ["1.1.1.1/32"])]}}
    out = _patched(w, aws_service.ensure_instance_inbound_rule, REGION, "i-1",
                   ports=[8443], source_cidrs=["2.2.2.2/32"], description="ignored")
    assert out == {"group_id": "sg-b", "opened": True, "created": False, "groups_closed": []}
    assert w.threads == 1
    (auth,) = _calls(w, "authorize_security_group_ingress")
    assert auth["GroupId"] == "sg-b" and _pairs(auth["IpPermissions"]) == {(8443, "2.2.2.2/32")}
    (rev,) = _calls(w, "revoke_security_group_ingress")
    assert rev["GroupId"] == "sg-b" and _pairs(rev["IpPermissions"]) == {(8443, "1.1.1.1/32")}

    w.groups["sg-b"] = {"IpPermissions": []}
    w.calls.clear()
    out = _patched(w, aws_service.ensure_instance_inbound_rule, REGION, "i-1",
                   ports=[8443], source_cidrs=["2.2.2.2/32"])
    assert out["group_id"] == "sg-a", "with no group holding one, the first is chosen"


def test_closing_the_inbound_rule_revokes_it_on_every_attached_group():
    w = _World()
    w.instance_groups = ["sg-a", "sg-b", "sg-c"]
    w.groups = {"sg-a": {"IpPermissions": [_tcp(8443, ["1.1.1.1/32"]), _tcp(22, ["5.5.5.5/32"])]},
                "sg-b": {"IpPermissions": []},
                "sg-c": {"IpPermissions": [_tcp(8443, ["3.3.3.3/32"])]}}
    out = _patched(w, aws_service.ensure_instance_inbound_rule, REGION, "i-1",
                   ports=[8443], source_cidrs=[])
    assert out == {"group_id": "sg-a,sg-c", "opened": False, "created": False,
                   "groups_closed": ["sg-a", "sg-c"]}
    assert _ingress_revoked(w) == {(8443, "1.1.1.1/32"), (8443, "3.3.3.3/32")}, \
        "the hand-added port 22 rule is left alone"


def test_the_inbound_rule_passes_a_lookup_error_through_and_wraps_an_api_error():
    w = _World()
    _expect_aws_error(w, aws_service.ensure_instance_inbound_rule, REGION, "i-gone",
                      ports=[8443], source_cidrs=["2.2.2.2/32"], match="EC2 instance i-gone not found")
    w = _World()
    w.instance_groups = []
    _expect_aws_error(w, aws_service.ensure_instance_inbound_rule, REGION, "i-1",
                      ports=[8443], source_cidrs=["2.2.2.2/32"], match="has no security group")
    w = _World()
    w.instance_groups = ["sg-a"]
    w.groups = {"sg-a": {"IpPermissions": []}}
    w.errors["authorize_security_group_ingress"] = _client_error("RulesPerSecurityGroupLimitExceeded")
    _expect_aws_error(w, aws_service.ensure_instance_inbound_rule, REGION, "i-1",
                      ports=[8443], source_cidrs=["2.2.2.2/32"],
                      match="Failed to apply inbound rule for instance i-1")


if __name__ == "__main__":
    tests = sorted((n, f) for n, f in globals().items() if n.startswith("test_") and callable(f))
    passed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"ok   {name}")
        except Exception as exc:  # noqa: BLE001 — report and carry on
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    print(f"\n{passed}/{len(tests)} passed")
    raise SystemExit(0 if passed == len(tests) else 1)
