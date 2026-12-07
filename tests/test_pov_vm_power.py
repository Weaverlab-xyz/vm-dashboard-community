"""Start / Suspend for ONE guest of a POV.

The job half (``run_env_power`` with a ``vm_id``) is in test_pov_lifecycle.py and the Azure
filter in test_pov_cloud_azure.py. This file holds the rest: the route, the Skytap call, the
cloud dispatch and the per-cloud instance filters. No pytest: CI runs the files directly.

    python tests/test_pov_vm_power.py
"""
import asyncio
import contextlib
import os
import sys
import uuid
from types import SimpleNamespace

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-pov-vm-power")

from web_dashboard import database as d  # noqa: E402

d.Base.metadata.create_all(bind=d.engine)

from web_dashboard.services import (pov_aws_service, pov_azure_service,  # noqa: E402
                                    pov_cloud_aws, pov_cloud_azure, pov_cloud_env,
                                    pov_cloud_gcp, pov_cloud_oci, pov_env_service,
                                    pov_gcp_service, pov_oci_service, skytap_service)


def _run(coro):
    return asyncio.run(coro)


def _raises(exc_type, fn, *args):
    try:
        fn(*args)
    except exc_type as exc:
        return exc
    raise AssertionError(f"{fn} did not raise {exc_type.__name__}")


# ── the route ────────────────────────────────────────────────────────────────

class _Operator:
    username = "tester"
    is_admin = True
    is_effective_admin = True
    effective_permissions_dict = {}
    accessor_env_id = None
    pov_env_ids_list = []


def _client():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from web_dashboard.api import pov as pov_api
    from web_dashboard.api.auth import get_current_user

    def _db():
        db = d.SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app = FastAPI()
    app.include_router(pov_api.router)
    app.dependency_overrides[get_current_user] = lambda: _Operator()
    app.dependency_overrides[d.get_db] = _db
    return TestClient(app, raise_server_exceptions=False)


def _env_with_vm(status="active"):
    db = d.SessionLocal()
    env = d.PovEnvironment(platform="skytap", name="vmp-" + uuid.uuid4().hex[:6],
                           template_id="1", status=status, platform_environment_id="sky-1")
    db.add(env)
    db.commit()
    db.add(d.PovEnvironmentVM(environment_id=env.id, platform_vm_id="vm-1", name="dc01"))
    db.commit()
    env_id = env.id
    db.close()
    return env_id


def _power_jobs(env_id):
    db = d.SessionLocal()
    rows = [j.metadata_dict for j in db.query(d.Job).filter(d.Job.job_type == "pov_env_power")
            if j.metadata_dict.get("environment_id") == env_id]
    db.close()
    return rows


def test_the_route_queues_a_job_for_the_named_guest():
    client = _client()
    env_id = _env_with_vm()
    res = client.post(f"/api/pov/managed/{env_id}/vms/vm-1/power", json={"runstate": "Suspended"})
    assert res.status_code == 202, res.text
    assert res.json()["vm_id"] == "vm-1" and res.json()["runstate"] == "suspended"
    assert _power_jobs(env_id) == [{"environment_id": env_id, "vm_id": "vm-1",
                                    "runstate": "suspended"}]
    # A second change while the first is queued is refused, not stacked.
    again = client.post(f"/api/pov/managed/{env_id}/vms/vm-1/power", json={"runstate": "running"})
    assert again.status_code == 409 and "already running" in again.json()["detail"]
    assert len(_power_jobs(env_id)) == 1


def test_the_route_refuses_what_it_should():
    client = _client()
    env_id = _env_with_vm()
    url = f"/api/pov/managed/{env_id}/vms/vm-1/power"
    # Only start and suspend are offered per guest.
    assert client.post(url, json={"runstate": "halted"}).status_code == 422
    assert client.post(f"/api/pov/managed/{env_id}/vms/nope/power",
                       json={"runstate": "running"}).status_code == 404
    assert client.post(f"/api/pov/managed/{uuid.uuid4()}/vms/vm-1/power",
                       json={"runstate": "running"}).status_code == 404
    busy = _env_with_vm(status="provisioning")
    res = client.post(f"/api/pov/managed/{busy}/vms/vm-1/power", json={"runstate": "running"})
    assert res.status_code == 409 and "provisioned" in res.json()["detail"]
    assert _power_jobs(env_id) == [] and _power_jobs(busy) == []


# ── the job's waiting ────────────────────────────────────────────────────────

def test_the_wait_returns_when_the_guest_reports_the_target():
    states = iter(["busy", "busy", "running"])

    class Adapter:
        async def get_environment(self, env_id):
            return {"vms": [{"id": "v1", "runstate": next(states)}]}

    orig = pov_env_service._adapter
    pov_env_service._adapter = lambda env: Adapter()
    try:
        env = SimpleNamespace(platform_environment_id="e1")
        found = _run(pov_env_service._wait_for_vm_runstate(env, "v1", "running", 5, 0))
        assert found["runstate"] == "running"
    finally:
        pov_env_service._adapter = orig


def test_the_wait_fails_when_the_guest_vanishes():
    class Adapter:
        async def get_environment(self, env_id):
            return {"vms": [{"id": "other", "runstate": "running"}]}

    orig = pov_env_service._adapter
    pov_env_service._adapter = lambda env: Adapter()
    try:
        env = SimpleNamespace(platform_environment_id="e1")
        exc = _raises(RuntimeError, lambda: _run(
            pov_env_service._wait_for_vm_runstate(env, "v1", "running", 5, 0)))
        assert "no longer reports" in str(exc)
    finally:
        pov_env_service._adapter = orig


def test_a_failed_refresh_after_the_change_does_not_fail_the_job():
    """The guest is already in the state asked for; a read that errors afterwards is a
    warning, not a failed job that invites a second, redundant click."""
    class Adapter:
        calls = 0

        async def set_vm_runstate(self, env_id, vm_id, runstate):
            return {}

        async def get_environment(self, env_id):
            Adapter.calls += 1
            if Adapter.calls > 1:
                raise RuntimeError("rate limited")
            return {"vms": [{"id": "vm-1", "runstate": "running"}]}

    env_id = _env_with_vm()
    from web_dashboard.services import job_service, lab_platforms
    orig = lab_platforms.adapter
    lab_platforms.adapter = lambda platform: Adapter()
    try:
        db = d.SessionLocal()
        job = job_service.create_job(db, job_type="pov_env_power", created_by="t",
                                     metadata={"environment_id": env_id, "vm_id": "vm-1",
                                               "runstate": "running"})
        jid = job.id
        db.close()
        _run(pov_env_service.run_env_power(
            jid, {"environment_id": env_id, "vm_id": "vm-1", "runstate": "running"}))
        db = d.SessionLocal()
        assert db.query(d.Job).filter(d.Job.id == jid).first().status == "completed"
        db.close()
    finally:
        lab_platforms.adapter = orig


# ── Skytap ───────────────────────────────────────────────────────────────────

def test_skytap_puts_the_runstate_on_the_guest_under_its_environment():
    sent = []

    class Client:
        async def request(self, method, path, **kw):
            sent.append((method, path, kw.get("json")))
            return {}

    async def get_environment(env_id):
        return {"id": env_id, "vms": []}

    o_client, o_get = skytap_service._client, skytap_service.get_environment
    skytap_service._client = lambda: Client()
    skytap_service.get_environment = get_environment
    try:
        out = _run(skytap_service.set_vm_runstate(" e1 ", " v1 ", "Suspended"))
        assert out == {"id": "e1", "vms": []}
        assert sent == [("PUT", "/v2/configurations/e1/vms/v1", {"runstate": "suspended"})]
        _raises(skytap_service.SkytapError,
                lambda: _run(skytap_service.set_vm_runstate("e1", "v1", "melting")))
        _raises(skytap_service.SkytapError,
                lambda: _run(skytap_service.set_vm_runstate("e1", "", "running")))
    finally:
        skytap_service._client, skytap_service.get_environment = o_client, o_get
    assert len(sent) == 1, "a refused request must not reach the platform"


# ── the cloud dispatch ───────────────────────────────────────────────────────

def _patched_cloud_env(vms, runstate_after="stopped"):
    powered = []

    class Driver:
        @staticmethod
        async def power(env_id, region, action, vm_ids=None):
            powered.append((env_id, region, action, vm_ids))

    async def get_environment(cloud, env_id):
        return {"id": env_id, "runstate": runstate_after, "vms": vms}

    saved = (pov_cloud_env.driver, pov_cloud_env.get_environment, pov_cloud_env.recorded_region)
    pov_cloud_env.driver = lambda cloud: Driver
    pov_cloud_env.get_environment = get_environment
    pov_cloud_env.recorded_region = lambda env_id, cloud: "r1"
    return powered, saved


def _unpatch_cloud_env(saved):
    pov_cloud_env.driver, pov_cloud_env.get_environment, pov_cloud_env.recorded_region = saved


def test_cloud_vm_runstate_checks_the_guest_then_narrows_the_driver_call():
    powered, saved = _patched_cloud_env([{"id": "i-1"}, {"id": "i-2"}])
    try:
        out = _run(pov_cloud_env.set_vm_runstate("aws", "pov-x", " i-2 ", "suspended"))
        assert out["id"] == "pov-x"
        assert powered == [("pov-x", "r1", "stop", {"i-2"})]
        _run(pov_cloud_env.set_vm_runstate("aws", "pov-x", "i-1", "running"))
        assert powered[-1] == ("pov-x", "r1", "start", {"i-1"})
    finally:
        _unpatch_cloud_env(saved)


def test_cloud_vm_runstate_refuses_a_foreign_guest_and_an_unknown_state():
    powered, saved = _patched_cloud_env([{"id": "i-1"}])
    try:
        exc = _raises(pov_cloud_env.CloudEnvError, lambda: _run(
            pov_cloud_env.set_vm_runstate("aws", "pov-x", "i-other", "running")))
        assert "no VM" in str(exc)
        _raises(pov_cloud_env.CloudEnvError, lambda: _run(
            pov_cloud_env.set_vm_runstate("aws", "pov-x", "i-1", "melting")))
    finally:
        _unpatch_cloud_env(saved)
    assert powered == [], "a refused change must never reach the driver"


def test_each_cloud_service_hands_the_guest_to_the_shared_dispatch():
    seen = []

    async def fake(cloud, env_id, vm_id, runstate):
        seen.append((cloud, env_id, vm_id, runstate))
        return {}

    orig = pov_cloud_env.set_vm_runstate
    pov_cloud_env.set_vm_runstate = fake
    try:
        for mod, cloud in ((pov_aws_service, "aws"), (pov_azure_service, "azure"),
                           (pov_gcp_service, "gcp"), (pov_oci_service, "oci")):
            _run(mod.set_vm_runstate("e", "v", "running"))
            assert seen[-1] == (cloud, "e", "v", "running")
    finally:
        pov_cloud_env.set_vm_runstate = orig


# ── the per-cloud filters ────────────────────────────────────────────────────

def test_aws_stops_only_the_named_instance_of_this_environment():
    calls = []
    ec2 = SimpleNamespace(start_instances=lambda **kw: calls.append(("start", kw)),
                          stop_instances=lambda **kw: calls.append(("stop", kw)))
    o = (pov_cloud_aws.aws_service._get_ec2_pinned, pov_cloud_aws._describe_sync)
    pov_cloud_aws.aws_service._get_ec2_pinned = lambda region: ec2
    pov_cloud_aws._describe_sync = lambda region, filters: [
        {"InstanceId": "i-1"}, {"InstanceId": "i-2"}]
    try:
        assert pov_cloud_aws._power_sync("pov-x", "r", "stop", {"i-2"}) == 1
        assert calls[-1] == ("stop", {"InstanceIds": ["i-2"]})
        assert pov_cloud_aws._power_sync("pov-x", "r", "start", {"i-9"}) == 0
        assert len(calls) == 1, "an id outside the environment must call nothing"
        assert pov_cloud_aws._power_sync("pov-x", "r", "start") == 2
        assert calls[-1] == ("start", {"InstanceIds": ["i-1", "i-2"]})
        seen = []
        orig_sync = pov_cloud_aws._power_sync
        pov_cloud_aws._power_sync = lambda *a: seen.append(a) or 1
        try:
            _run(pov_cloud_aws.power("pov-x", "r", "stop", ["i-1"]))
            _run(pov_cloud_aws.power("pov-x", "r", "stop"))
        finally:
            pov_cloud_aws._power_sync = orig_sync
        assert seen[0][-1] == {"i-1"} and seen[1][-1] is None
    finally:
        pov_cloud_aws.aws_service._get_ec2_pinned, pov_cloud_aws._describe_sync = o


def test_gcp_stops_only_the_named_instance():
    ops = []

    class _Op:
        def result(self):
            return None

    insts = SimpleNamespace(
        start=lambda **kw: ops.append(("start", kw["instance"])) or _Op(),
        stop=lambda **kw: ops.append(("stop", kw["instance"])) or _Op())
    found = [SimpleNamespace(name="a", zone="z/us-a"), SimpleNamespace(name="b", zone="z/us-a")]
    o = (pov_cloud_gcp._clients, pov_cloud_gcp._instances_sync)
    pov_cloud_gcp._clients = lambda: {"instances": insts}
    pov_cloud_gcp._instances_sync = lambda project, flt: found
    try:
        assert pov_cloud_gcp._power_sync("p", "pov-x", "stop", {"b"}) == 1
        assert ops == [("stop", "b")]
        assert pov_cloud_gcp._power_sync("p", "pov-x", "start") == 2
        assert ops[1:] == [("start", "a"), ("start", "b")]

        @contextlib.asynccontextmanager
        async def _priv(project, why):
            yield

        seen = []
        saved = (pov_cloud_gcp._project, pov_cloud_gcp._privileged, pov_cloud_gcp._power_sync)
        pov_cloud_gcp._project = lambda env_id: "p"
        pov_cloud_gcp._privileged = _priv
        pov_cloud_gcp._power_sync = lambda *a: seen.append(a) or 1
        try:
            _run(pov_cloud_gcp.power("pov-x", "r", "stop", ["a"]))
            _run(pov_cloud_gcp.power("pov-x", "r", "stop"))
        finally:
            pov_cloud_gcp._project, pov_cloud_gcp._privileged, pov_cloud_gcp._power_sync = saved
        assert seen[0][-1] == {"a"} and seen[1][-1] is None
    finally:
        pov_cloud_gcp._clients, pov_cloud_gcp._instances_sync = o


def test_oci_stops_only_the_named_instance():
    acts = []
    compute = SimpleNamespace(instance_action=lambda iid, act: acts.append((iid, act)))
    mine = [SimpleNamespace(id="o-1"), SimpleNamespace(id="o-2")]
    o = (pov_cloud_oci._clients, pov_cloud_oci._list_instances_sync, pov_cloud_oci._of_env)
    pov_cloud_oci._clients = lambda: (compute, None, None)
    pov_cloud_oci._list_instances_sync = lambda c, comp: mine
    pov_cloud_oci._of_env = lambda inst, env_id: True
    try:
        assert pov_cloud_oci._power_sync("c", "pov-x", "stop", {"o-2"}) == 1
        assert acts == [("o-2", "SOFTSTOP")]
        assert pov_cloud_oci._power_sync("c", "pov-x", "start") == 2
        seen = []
        saved = (pov_cloud_oci._compartment, pov_cloud_oci._power_sync)
        pov_cloud_oci._compartment = lambda env_id: "c"
        pov_cloud_oci._power_sync = lambda *a: seen.append(a) or 1
        try:
            _run(pov_cloud_oci.power("pov-x", "r", "stop", ["o-1"]))
            _run(pov_cloud_oci.power("pov-x", "r", "stop"))
        finally:
            pov_cloud_oci._compartment, pov_cloud_oci._power_sync = saved
        assert seen[0][-1] == {"o-1"} and seen[1][-1] is None
    finally:
        pov_cloud_oci._clients, pov_cloud_oci._list_instances_sync, pov_cloud_oci._of_env = o


def test_azure_power_passes_the_filter_through():
    seen = []

    async def clients():
        return None, "compute", None, None

    saved = (pov_cloud_azure._clients, pov_cloud_azure._power_sync)
    pov_cloud_azure._clients = clients
    pov_cloud_azure._power_sync = lambda *a: seen.append(a) or 1
    try:
        _run(pov_cloud_azure.power("rg", "r", "stop", ["a"]))
        _run(pov_cloud_azure.power("rg", "r", "stop"))
    finally:
        pov_cloud_azure._clients, pov_cloud_azure._power_sync = saved
    assert seen[0][-1] == {"a"} and seen[1][-1] is None


if __name__ == "__main__":
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print("FAIL", name, repr(exc))
    sys.exit(1 if failed else 0)
