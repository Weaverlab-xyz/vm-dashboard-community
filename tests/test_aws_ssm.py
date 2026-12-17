"""SSM on EC2 (Parameter Store reads, Run Command and documents, the online wait, and the
interface-endpoint lifecycle), driven through fake EC2, SSM and Lambda clients.

The code lives in ``services/aws_ssm.py`` and is re-exported by ``aws_service``. Its callers'
tests (``ssm_endpoint_service``, the Jumpoint and cloud-DB SQL paths, ``pov_cloud_cost``) replace
it whole, so this file is what runs it. Every shared helper it reads (``_get_ec2``,
``aws_client``, ``_require_boto3``, ``_to_thread``) is patched ON ``aws_service``, so a patch
that stopped reaching the moved code fails here. The botocore errors are the real ones, and
``time.sleep`` / ``time.monotonic`` are faked so the polling loops run instantly.

Runs under pytest, or standalone:  python tests/test_aws_ssm.py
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


def _client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class _World:
    def __init__(self):
        self.calls = []
        self.threads = 0
        self.boto_checks = 0
        self.sleeps = 0
        self.clock = 0.0
        self.tick = 0.0                  # how far time.monotonic moves per read
        self.errors = {}                 # method name -> exception, or a list consumed in order
        self.params = {}
        self.invocations = []            # successive get_command_invocation answers
        self.ping = []                   # successive PingStatus answers ("" = not registered)
        self.security_groups = []
        self.endpoints = []              # describe_vpc_endpoints, per call (list of lists)
        self.lambda_pages = []


class _Client:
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


class _Ssm(_Client):
    def get_parameter(self, **kw):
        self._call("get_parameter", kw)
        return {"Parameter": {"Value": self.w.params[kw["Name"]]}}

    def send_command(self, **kw):
        self._call("send_command", kw)
        return {"Command": {"CommandId": "cmd-1"}}

    def get_command_invocation(self, **kw):
        self._call("get_command_invocation", kw)
        return self.w.invocations.pop(0) if self.w.invocations else {"Status": "InProgress"}

    def describe_instance_information(self, **kw):
        self._call("describe_instance_information", kw)
        status = self.w.ping.pop(0) if self.w.ping else ""
        return {"InstanceInformationList": [{"PingStatus": status}] if status else []}


class _Ec2(_Client):
    def describe_security_groups(self, **kw):
        self._call("describe_security_groups", kw)
        return {"SecurityGroups": self.w.security_groups}

    def create_security_group(self, **kw):
        self._call("create_security_group", kw)
        return {"GroupId": "sg-new"}

    def authorize_security_group_ingress(self, **kw):
        self._call("authorize_security_group_ingress", kw)

    def describe_vpc_endpoints(self, **kw):
        self._call("describe_vpc_endpoints", kw)
        return {"VpcEndpoints": self.w.endpoints.pop(0) if self.w.endpoints else []}

    def create_vpc_endpoint(self, **kw):
        self._call("create_vpc_endpoint", kw)
        return {"VpcEndpoint": {"VpcEndpointId": "vpce-new"}}

    def delete_vpc_endpoints(self, **kw):
        self._call("delete_vpc_endpoints", kw)

    def delete_security_group(self, **kw):
        self._call("delete_security_group", kw)


class _Paginator:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return iter(self.pages)


class _Lambda(_Client):
    def get_paginator(self, name):
        assert name == "list_functions"
        self._call("list_functions", {})
        return _Paginator(self.w.lambda_pages)


def _patched(world, fn, *args, **kwargs):
    """Run ``fn`` with every shared helper the moved code reads patched on aws_service,
    and the clock faked so a poll loop neither sleeps nor waits."""
    def get_ec2(region):
        assert region == REGION
        return _Ec2(world)

    def aws_client(service, region="", **kw):
        assert region == REGION
        return {"ssm": _Ssm, "lambda": _Lambda}[service](world)

    def require_boto3():
        world.boto_checks += 1

    async def to_thread(f, *a):
        world.threads += 1
        return f(*a)

    def sleep(_s):
        world.sleeps += 1

    def monotonic():
        # Only the moved code sees the fake clock; the event loop keeps the real one.
        if not sys._getframe(1).f_globals.get("__name__", "").endswith(".aws_ssm"):
            return real_monotonic()
        world.clock += world.tick
        return world.clock

    async def no_wait(_s):
        world.sleeps += 1

    names = {"_get_ec2": get_ec2, "aws_client": aws_client,
             "_require_boto3": require_boto3, "_to_thread": to_thread}
    saved = {n: getattr(aws_service, n) for n in names}
    saved_time = (time.sleep, time.monotonic, asyncio.sleep)
    real_monotonic = saved_time[1]
    for n, v in names.items():
        setattr(aws_service, n, v)
    time.sleep, time.monotonic = sleep, monotonic
    try:
        async def run():
            asyncio.sleep = no_wait  # after the loop starts, so asyncio.run is untouched
            try:
                return await fn(*args, **kwargs)
            finally:
                asyncio.sleep = saved_time[2]
        return asyncio.run(run())
    finally:
        for n, v in saved.items():
            setattr(aws_service, n, v)
        time.sleep, time.monotonic = saved_time[0], saved_time[1]


def _calls(world, name):
    return [c[1] for c in world.calls if c[0] == name]


def _expect_aws_error(world, fn, *args, match, **kwargs):
    try:
        _patched(world, fn, *args, **kwargs)
    except aws_service.AWSError as e:
        assert match in str(e), str(e)
    else:
        raise AssertionError(f"expected AWSError matching {match!r}")


async def _sync_call(fn, *a, **k):
    """Run a sync function inside _patched, for the entry points only other modules call."""
    return fn(*a, **k)


# ── Parameter Store ─────────────────────────────────────────────────────────

def test_a_parameter_is_read_from_ssm_async_and_from_a_sync_caller():
    w = _World()
    w.params["/aws/service/ecs/ami"] = "ami-ecs"
    assert _patched(w, aws_service.get_ssm_parameter, REGION, "/aws/service/ecs/ami") == "ami-ecs"
    assert w.threads == 1 and w.boto_checks == 1
    assert aws_service.get_ssm_parameter_sync.__module__.endswith("aws_ssm")
    assert _patched(w, _sync_call, aws_service.get_ssm_parameter_sync,
                    REGION, "/aws/service/ecs/ami") == "ami-ecs"
    assert w.threads == 1, "the sync face must not go through the thread shim"


def test_a_parameter_read_error_is_an_aws_error():
    w = _World()
    w.errors["get_parameter"] = _client_error("ParameterNotFound", "GetParameter")
    _expect_aws_error(w, aws_service.get_ssm_parameter, REGION, "/missing",
                      match="Failed to read SSM parameter /missing")


# ── Run Command and documents ───────────────────────────────────────────────

def test_a_shell_command_runs_and_rides_out_the_invocation_race():
    w = _World()
    w.errors["get_command_invocation"] = [_client_error("InvocationDoesNotExist"), None]
    w.invocations = [{"Status": "Success", "ResponseCode": 0,
                      "StandardOutputContent": "ok\n", "StandardErrorContent": None}]
    w.tick = 1.0
    out = _patched(w, aws_service.ssm_send_command, REGION, "i-1", ["echo ok"], timeout=10)
    assert out == {"command_id": "cmd-1", "status": "Success", "response_code": 0,
                   "stdout": "ok\n", "stderr": ""}
    (send,) = _calls(w, "send_command")
    assert send["DocumentName"] == "AWS-RunShellScript"
    assert send["InstanceIds"] == ["i-1"]
    assert send["Parameters"]["commands"] == ["echo ok"]
    assert send["Parameters"]["executionTimeout"] == ["60"], "floored at 60 seconds"
    assert len(_calls(w, "get_command_invocation")) == 2


def test_a_failed_command_is_returned_and_a_send_error_is_an_aws_error():
    w = _World()
    w.invocations = [{"Status": "Failed", "ResponseCode": 2, "StandardErrorContent": "boom"}]
    w.tick = 1.0
    out = _patched(w, aws_service.ssm_send_command, REGION, "i-1", ["false"])
    assert out["status"] == "Failed" and out["response_code"] == 2 and out["stderr"] == "boom"

    w = _World()
    w.errors["send_command"] = _client_error("InvalidInstanceId", "SendCommand")
    _expect_aws_error(w, aws_service.ssm_send_command, REGION, "i-1", ["true"],
                      match="SSM SendCommand to i-1 failed")


def test_a_command_that_never_finishes_reports_its_last_status():
    w = _World()
    w.tick = 40.0           # the 60s floor passes after a poll or two
    out = _patched(w, aws_service.ssm_send_command, REGION, "i-1", ["sleep 999"], timeout=1)
    assert out["status"] == "InProgress" and out["response_code"] == -1
    w2 = _World()
    w2.tick = 1000.0        # past the deadline before the first poll
    out = _patched(w2, aws_service.ssm_send_command, REGION, "i-1", ["true"])
    assert out["status"] == "TimedOut" and not _calls(w2, "get_command_invocation")


def test_a_document_carries_its_parameters_and_a_poll_error_is_an_aws_error():
    w = _World()
    w.invocations = [{"Status": "Success", "ResponseCode": 0}]
    w.tick = 1.0
    comment = "x" * 150
    out = _patched(w, aws_service.ssm_send_document, REGION, "i-2", "AWS-JoinDirectory",
                   {"directoryId": ["d-1"]}, comment=comment)
    assert out["status"] == "Success"
    (send,) = _calls(w, "send_command")
    assert send["DocumentName"] == "AWS-JoinDirectory"
    assert send["Parameters"] == {"directoryId": ["d-1"]}
    assert send["Comment"] == "x" * 100, "SSM caps the comment at 100 characters"

    w = _World()
    w.tick = 1.0
    w.errors["get_command_invocation"] = _client_error("AccessDeniedException")
    _expect_aws_error(w, aws_service.ssm_send_document, REGION, "i-2", "AWS-JoinDirectory", {},
                      match="SSM SendCommand (AWS-JoinDirectory) to i-2 failed")


# ── the online wait ─────────────────────────────────────────────────────────

def test_the_online_wait_polls_until_the_agent_is_online():
    w = _World()
    w.ping = ["", "ConnectionLost", "Online"]
    assert _patched(w, aws_service.wait_ssm_online, REGION, "i-3", interval_s=1) is None
    assert len(_calls(w, "describe_instance_information")) == 3
    assert w.sleeps == 2


def test_the_online_wait_names_the_last_status_at_the_deadline():
    w = _World()
    w.tick = 10.0
    _expect_aws_error(w, aws_service.wait_ssm_online, REGION, "i-3", timeout_s=5,
                      match="last status not registered")
    w = _World()
    w.tick = 10.0
    w.ping = ["ConnectionLost"]
    _expect_aws_error(w, aws_service.wait_ssm_online, REGION, "i-3", timeout_s=5,
                      match="last status ConnectionLost")
    w = _World()
    w.errors["describe_instance_information"] = _client_error("AccessDeniedException")
    _expect_aws_error(w, aws_service.wait_ssm_online, REGION, "i-3",
                      match="SSM DescribeInstanceInformation for i-3 failed")


# ── the interface endpoints ─────────────────────────────────────────────────

def test_the_endpoint_security_group_is_reused_or_created_with_https_from_the_vpc():
    w = _World()
    w.security_groups = [{"GroupId": "sg-old"}]
    assert _patched(w, aws_service.ensure_ssm_vpce_security_group, REGION,
                    vpc_id="vpc-1", vpc_cidr="10.0.0.0/16", name="ssm-vpce") == "sg-old"
    assert not _calls(w, "create_security_group")

    w = _World()
    assert _patched(w, aws_service.ensure_ssm_vpce_security_group, REGION,
                    vpc_id="vpc-1", vpc_cidr="10.0.0.0/16", name="ssm-vpce") == "sg-new"
    (create,) = _calls(w, "create_security_group")
    assert create["VpcId"] == "vpc-1" and create["GroupName"] == "ssm-vpce"
    tags = {t["Key"]: t["Value"] for t in create["TagSpecifications"][0]["Tags"]}
    assert tags["managed-by"] == "dashboard-sandbox", "rollback.sh deletes SGs by this tag"
    (ingress,) = _calls(w, "authorize_security_group_ingress")
    (perm,) = ingress["IpPermissions"]
    assert (perm["FromPort"], perm["ToPort"]) == (443, 443)
    assert perm["IpRanges"] == [{"CidrIp": "10.0.0.0/16"}]

    w = _World()
    w.errors["describe_security_groups"] = _client_error("UnauthorizedOperation")
    _expect_aws_error(w, aws_service.ensure_ssm_vpce_security_group, REGION,
                      vpc_id="vpc-1", vpc_cidr="10.0.0.0/16", name="ssm-vpce",
                      match="Failed to ensure SSM endpoint security group")


def test_endpoints_are_found_by_service_and_created_as_dashboard_owned():
    w = _World()
    w.endpoints = [[{"ServiceName": "com.amazonaws.r.ssm", "VpcEndpointId": "vpce-1",
                     "State": "available"}]]
    found = _patched(w, aws_service.find_ssm_endpoints, REGION, vpc_id="vpc-1",
                     service_names=["com.amazonaws.r.ssm", "com.amazonaws.r.ec2messages"])
    assert found == {"com.amazonaws.r.ssm": {"endpoint_id": "vpce-1", "state": "available"}}
    w.errors["describe_vpc_endpoints"] = _client_error("UnauthorizedOperation")
    _expect_aws_error(w, aws_service.find_ssm_endpoints, REGION, vpc_id="vpc-1",
                      service_names=[], match="Failed to list VPC endpoints")
    del w.errors["describe_vpc_endpoints"]

    eid = _patched(w, aws_service.create_ssm_endpoint, REGION, vpc_id="vpc-1",
                   service_name="com.amazonaws.r.ssm", subnet_id="subnet-1",
                   security_group_ids=["sg-1"], name_tag="ssm-ep")
    assert eid == "vpce-new"
    (create,) = _calls(w, "create_vpc_endpoint")
    assert create["VpcEndpointType"] == "Interface" and create["PrivateDnsEnabled"] is True
    assert create["SubnetIds"] == ["subnet-1"] and create["SecurityGroupIds"] == ["sg-1"]
    tags = {t["Key"]: t["Value"] for t in create["TagSpecifications"][0]["Tags"]}
    assert tags == {"Name": "ssm-ep", "managed-by": "vm-dashboard"}

    w.errors["create_vpc_endpoint"] = _client_error("VpcEndpointLimitExceeded")
    _expect_aws_error(w, aws_service.create_ssm_endpoint, REGION, vpc_id="vpc-1",
                      service_name="com.amazonaws.r.ssm", subnet_id="subnet-1",
                      security_group_ids=[], name_tag="x",
                      match="Failed to create VPC endpoint com.amazonaws.r.ssm")


def test_only_the_vpcs_own_lambdas_are_counted_across_pages():
    w = _World()
    w.lambda_pages = [
        {"Functions": [{"VpcConfig": {"VpcId": "vpc-1"}}, {"VpcConfig": None}]},
        {"Functions": [{"VpcConfig": {"VpcId": "vpc-2"}}, {}, {"VpcConfig": {"VpcId": "vpc-1"}}]},
    ]
    assert _patched(w, aws_service.count_vpc_lambdas, REGION, vpc_id="vpc-1") == 2
    assert w.boto_checks == 1
    w.errors["list_functions"] = _client_error("AccessDeniedException")
    _expect_aws_error(w, aws_service.count_vpc_lambdas, REGION, vpc_id="vpc-1",
                      match="Failed to list Lambda functions")


def test_endpoint_delete_waits_for_them_to_clear_and_skips_an_empty_list():
    w = _World()
    _patched(w, aws_service.delete_ssm_endpoints, REGION, [])
    assert not w.calls

    w = _World()
    w.endpoints = [[{"VpcEndpointId": "vpce-1", "State": "deleting"}],
                   [{"VpcEndpointId": "vpce-1", "State": "deleted"}]]
    _patched(w, aws_service.delete_ssm_endpoints, REGION, ["vpce-1"])
    assert _calls(w, "delete_vpc_endpoints") == [{"VpcEndpointIds": ["vpce-1"]}]
    assert len(_calls(w, "describe_vpc_endpoints")) == 2 and w.sleeps == 1

    w = _World()
    w.errors["delete_vpc_endpoints"] = _client_error("InvalidVpcEndpointId.NotFound")
    _expect_aws_error(w, aws_service.delete_ssm_endpoints, REGION, ["vpce-x"],
                      match="Failed to delete VPC endpoints")


def test_a_security_group_delete_retries_a_dependency_and_tolerates_not_found():
    w = _World()
    w.errors["delete_security_group"] = [_client_error("DependencyViolation"), None]
    _patched(w, aws_service.delete_security_group, REGION, "sg-1")
    assert len(_calls(w, "delete_security_group")) == 2 and w.sleeps == 1

    w = _World()
    w.errors["delete_security_group"] = _client_error("InvalidGroup.NotFound")
    _patched(w, aws_service.delete_security_group, REGION, "sg-1")
    assert len(_calls(w, "delete_security_group")) == 1

    w = _World()
    w.errors["delete_security_group"] = _client_error("DependencyViolation")
    _expect_aws_error(w, aws_service.delete_security_group, REGION, "sg-1",
                      match="Failed to delete security group sg-1")
    assert len(_calls(w, "delete_security_group")) == 6, "gives up after six tries"

    w = _World()
    w.errors["delete_security_group"] = _client_error("UnauthorizedOperation")
    _expect_aws_error(w, aws_service.delete_security_group, REGION, "sg-1",
                      match="UnauthorizedOperation")
    assert len(_calls(w, "delete_security_group")) == 1, "other errors are not retried"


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
