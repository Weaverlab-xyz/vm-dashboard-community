"""The SRA gateway's AWS host and task, driven through fake EC2, ECS and IAM clients.

The code lives in ``services/aws_jumpoint.py`` and is re-exported by ``aws_service``.
The other tests that name it replace it whole (``test_gateway_host_scoping``,
``test_clouddb_provision``, ``test_containers_page_resilience``); this file runs the moved
code. Every shared helper it reads (``_get_ec2``, ``_get_ecs``, ``aws_client``,
``_root_bdm_sync``, ``_volume_tag_spec``, ``_to_thread``) is patched ON ``aws_service``, so a
patch that stopped reaching the moved code fails here. The botocore errors are the real ones.

Runs under pytest, or standalone:  python tests/test_aws_jumpoint.py
"""
import asyncio
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from botocore.exceptions import ClientError, NoCredentialsError  # noqa: E402

from web_dashboard.services import aws_service  # noqa: E402

REGION = "test-east-1"
BDM = [{"DeviceName": "/dev/test", "Ebs": {"Encrypted": True}}]


def _client_error(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class _World:
    def __init__(self):
        self.calls = []
        self.threads = 0
        self.task_def = None          # describe_task_definition result, or None = not found
        self.run_task_resp = {"tasks": [{"taskArn": "arn:task/1"}]}
        self.iam_error = "InvalidInput"   # the role already exists
        self.instances = []            # container instances
        self.tasks = {"RUNNING": [], "STOPPED": []}
        self.run_instances_error = None


class _Ec2:
    def __init__(self, w):
        self.w = w

    def run_instances(self, **kw):
        if self.w.run_instances_error:
            raise self.w.run_instances_error
        self.w.calls.append(("run_instances", kw))
        return {"Instances": [{"InstanceId": "i-host", "State": {"Name": "pending"}}]}


class _Paginator:
    def __init__(self, w):
        self.w = w

    def paginate(self, cluster, desiredStatus):
        arns = self.w.tasks[desiredStatus]
        # Two pages, so the walk over pages is exercised.
        half = len(arns) // 2
        return [{"taskArns": arns[:half]}, {"taskArns": arns[half:]}]


class _Ecs:
    def __init__(self, w):
        self.w = w

    def describe_task_definition(self, taskDefinition):
        if self.w.task_def is None:
            raise _client_error("ClientException", "DescribeTaskDefinition")
        return {"taskDefinition": self.w.task_def}

    def register_task_definition(self, **kw):
        self.w.calls.append(("register_task_definition", kw))
        return {"taskDefinition": {"taskDefinitionArn": f"arn:td/{kw['family']}:2"}}

    def create_cluster(self, clusterName):
        self.w.calls.append(("create_cluster", clusterName))

    def run_task(self, **kw):
        self.w.calls.append(("run_task", kw))
        return self.w.run_task_resp

    def stop_task(self, **kw):
        self.w.calls.append(("stop_task", kw))

    def list_container_instances(self, cluster):
        return {"containerInstanceArns": [c["containerInstanceArn"] for c in self.w.instances]}

    def describe_container_instances(self, cluster, containerInstances):
        return {"containerInstances": [c for c in self.w.instances
                                       if c["containerInstanceArn"] in containerInstances]}

    def get_paginator(self, name):
        assert name == "list_tasks"
        return _Paginator(self.w)

    def describe_tasks(self, cluster, tasks):
        assert len(tasks) <= 100, "describe_tasks takes at most 100 ARNs"
        self.w.calls.append(("describe_tasks", len(tasks)))
        return {"tasks": [{"taskArn": a} for a in tasks]}


class _Iam:
    def __init__(self, w):
        self.w = w

    def create_service_linked_role(self, AWSServiceName):
        self.w.calls.append(("create_service_linked_role", AWSServiceName))
        if self.w.iam_error:
            raise _client_error(self.w.iam_error, "CreateServiceLinkedRole")


def _patched(world, fn, *args, **kwargs):
    """Run ``fn`` with every shared helper the moved code reads patched on aws_service."""
    def get_ec2(region):
        assert region == REGION
        return _Ec2(world)

    def get_ecs(region):
        assert region == REGION
        return _Ecs(world)

    def client(service, region):
        assert (service, region) == ("iam", REGION), (service, region)
        return _Iam(world)

    def root_bdm(region, ami_id):
        world.calls.append(("root_bdm", ami_id))
        return BDM

    async def to_thread(f, *a):
        world.threads += 1
        return f(*a)

    names = {"_get_ec2": get_ec2, "_get_ecs": get_ecs, "aws_client": client,
             "_root_bdm_sync": root_bdm,
             "_volume_tag_spec": lambda tags: {"ResourceType": "volume", "Tags": tags,
                                               "patched": True},
             "_to_thread": to_thread}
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


# ── the container instance ───────────────────────────────────────────────────

def test_the_container_instance_gets_a_public_ip_the_profile_and_tagged_volumes():
    w = _World()
    out = _patched(w, aws_service.run_container_instance, REGION, ami_id="ami-ecs",
                   instance_type="t3.small", subnet_id="subnet-1",
                   security_group_ids=["sg-1"], instance_profile="ecsInstanceRole",
                   user_data="#!/bin/bash", name_tag="gw-host")
    assert out == {"instance_id": "i-host", "state": "pending"}
    assert w.threads == 1
    (kw,) = _calls(w, "run_instances")
    nic = kw["NetworkInterfaces"][0]
    assert nic["SubnetId"] == "subnet-1" and nic["Groups"] == ["sg-1"]
    assert nic["AssociatePublicIpAddress"] is True
    assert kw["IamInstanceProfile"] == {"Name": "ecsInstanceRole"}
    assert kw["BlockDeviceMappings"] is BDM
    assert _calls(w, "root_bdm") == ["ami-ecs"]
    inst_tags, vol_spec = kw["TagSpecifications"]
    assert {"Key": "managed-by", "Value": "vm-dashboard"} in inst_tags["Tags"]
    assert vol_spec["patched"] is True and vol_spec["Tags"] == inst_tags["Tags"]


def test_a_failed_launch_and_missing_credentials_are_aws_errors():
    w = _World()
    w.run_instances_error = _client_error("InsufficientInstanceCapacity", "RunInstances")
    kw = dict(ami_id="a", instance_type="t", subnet_id="s", security_group_ids=[],
              instance_profile="p", user_data="", name_tag="n")
    _expect_aws_error(w, aws_service.run_container_instance, REGION,
                      match="Failed to launch container instance", **kw)
    # NoCredentialsError subclasses BotoCoreError, so the first except clause takes it and
    # the "not configured" branch after it never runs; the message still names the cause.
    w.run_instances_error = NoCredentialsError()
    _expect_aws_error(w, aws_service.run_container_instance, REGION,
                      match="Unable to locate credentials", **kw)


# ── the task ─────────────────────────────────────────────────────────────────

def test_an_ec2_task_registers_a_tunnel_capable_definition_pinned_to_its_host():
    w = _World()
    arn = _patched(w, aws_service.run_ecs_jumpoint_task, REGION, "cl", "fam", "subnet-1",
                   ["sg-1"], "key-123", execution_role_arn="arn:role",
                   host_instance_id="i-host")
    assert arn == "arn:task/1"
    assert _calls(w, "create_service_linked_role") == ["ecs.amazonaws.com"]
    assert _calls(w, "create_cluster") == ["cl"]
    (td,) = _calls(w, "register_task_definition")
    assert td["networkMode"] == "host" and td["requiresCompatibilities"] == ["EC2"]
    assert td["executionRoleArn"] == "arn:role"
    lp = td["containerDefinitions"][0]["linuxParameters"]
    assert set(lp["capabilities"]["add"]) == {"NET_ADMIN", "NET_RAW", "IPC_LOCK"}
    assert lp["devices"][0]["hostPath"] == "/dev/net/tun"
    (run,) = _calls(w, "run_task")
    assert run["launchType"] == "EC2" and run["taskDefinition"] == "arn:td/fam:2"
    assert run["placementConstraints"] == [
        {"type": "memberOf", "expression": "ec2InstanceId == i-host"}]
    assert "networkConfiguration" not in run
    env = run["overrides"]["containerOverrides"][0]["environment"]
    assert env == [{"name": "DEPLOY_KEY", "value": "key-123"}]


def test_a_matching_definition_is_reused_and_a_fargate_only_one_is_replaced():
    w = _World()
    w.task_def = {"taskDefinitionArn": "arn:td/fam:1", "requiresCompatibilities": ["EC2"]}
    _patched(w, aws_service.run_ecs_jumpoint_task, REGION, "cl", "fam", "s", [], "k")
    assert _calls(w, "register_task_definition") == []
    assert _calls(w, "run_task")[0]["taskDefinition"] == "arn:td/fam:1"

    w = _World()
    w.task_def = {"taskDefinitionArn": "arn:td/fam:1", "compatibilities": ["FARGATE"]}
    _patched(w, aws_service.run_ecs_jumpoint_task, REGION, "cl", "fam", "s", [], "k")
    assert len(_calls(w, "register_task_definition")) == 1


def test_a_fargate_task_uses_awsvpc_networking_and_no_placement():
    w = _World()
    _patched(w, aws_service.run_ecs_jumpoint_task, REGION, "cl", "fam", "subnet-1",
             ["sg-1"], "k", cpu="512", memory="1024", launch_type="FARGATE",
             host_instance_id="i-ignored")
    (td,) = _calls(w, "register_task_definition")
    assert td["networkMode"] == "awsvpc" and td["requiresCompatibilities"] == ["FARGATE"]
    assert (td["cpu"], td["memory"]) == ("512", "1024")
    assert "executionRoleArn" not in td
    (run,) = _calls(w, "run_task")
    assert run["launchType"] == "FARGATE" and "placementConstraints" not in run
    vpc = run["networkConfiguration"]["awsvpcConfiguration"]
    assert vpc == {"subnets": ["subnet-1"], "securityGroups": ["sg-1"],
                   "assignPublicIp": "ENABLED"}


def test_a_task_that_does_not_start_and_an_iam_refusal_are_aws_errors():
    w = _World()
    w.run_task_resp = {"tasks": [], "failures": [{"reason": "RESOURCE:MEMORY"}]}
    _expect_aws_error(w, aws_service.run_ecs_jumpoint_task, REGION, "cl", "fam", "s", [],
                      "k", match="RESOURCE:MEMORY")
    w = _World()
    w.iam_error = "AccessDenied"
    _expect_aws_error(w, aws_service.run_ecs_jumpoint_task, REGION, "cl", "fam", "s", [],
                      "k", match="Failed to start ECS Jumpoint task")
    assert _calls(w, "run_task") == []


def test_stopping_a_task_names_the_cluster_and_the_reason():
    w = _World()
    _patched(w, aws_service.stop_ecs_jumpoint_task, REGION, "cl", "arn:task/9")
    (kw,) = _calls(w, "stop_task")
    assert kw["cluster"] == "cl" and kw["task"] == "arn:task/9" and kw["reason"]


def test_a_refused_stop_is_an_aws_error_naming_the_task():
    w = _World()
    saved = _Ecs.stop_task
    _Ecs.stop_task = lambda self, **kw: (_ for _ in ()).throw(
        _client_error("InvalidParameterException", "StopTask"))
    try:
        _expect_aws_error(w, aws_service.stop_ecs_jumpoint_task, REGION, "cl", "arn:task/9",
                          match="Failed to stop ECS task arn:task/9")
    finally:
        _Ecs.stop_task = saved


# ── listings ─────────────────────────────────────────────────────────────────

def test_container_instances_are_listed_with_their_ec2_ids():
    w = _World()
    assert _patched(w, aws_service.list_container_instances, REGION, "cl") == []
    w.instances = [{"containerInstanceArn": "arn:ci/1", "status": "ACTIVE",
                    "ec2InstanceId": "i-1"}]
    assert _patched(w, aws_service.list_container_instances, REGION, "cl") == [
        {"arn": "arn:ci/1", "status": "ACTIVE", "ec2_instance_id": "i-1"}]


def test_a_container_instance_listing_error_is_an_aws_error():
    w = _World()
    saved = _Ecs.list_container_instances
    _Ecs.list_container_instances = lambda self, cluster: (_ for _ in ()).throw(
        _client_error("ClusterNotFoundException", "ListContainerInstances"))
    try:
        _expect_aws_error(w, aws_service.list_container_instances, REGION, "cl",
                          match="Failed to list container instances")
    finally:
        _Ecs.list_container_instances = saved


def test_tasks_are_listed_in_batches_and_stopped_ones_only_on_request():
    w = _World()
    assert _patched(w, aws_service.list_ecs_tasks, REGION, "cl") == []
    w.tasks["RUNNING"] = [f"arn:task/r{i}" for i in range(150)]
    w.tasks["STOPPED"] = ["arn:task/s0"]
    running = _patched(w, aws_service.list_ecs_tasks, REGION, "cl")
    assert len(running) == 150
    assert _calls(w, "describe_tasks") == [100, 50]
    every = _patched(w, aws_service.list_ecs_tasks, REGION, "cl", include_stopped=True)
    assert {"taskArn": "arn:task/s0"} in every and len(every) == 151


def test_a_listing_error_is_an_aws_error():
    w = _World()

    def boom(*_a, **_k):
        raise _client_error("ClusterNotFoundException", "ListTasks")

    saved = _Ecs.get_paginator
    _Ecs.get_paginator = lambda self, name: type("P", (), {"paginate": boom})()
    try:
        _expect_aws_error(w, aws_service.list_ecs_tasks, REGION, "cl",
                          match="Failed to list ECS tasks")
    finally:
        _Ecs.get_paginator = saved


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
