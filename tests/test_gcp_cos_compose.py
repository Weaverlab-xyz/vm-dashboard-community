"""The TCP forwarder and the Docker Compose deploy on COS-on-GCE, driven through a fake
Compute client.

Both live in ``services/gcp_cos_compose.py`` and are re-exported by ``gcp_service``.
The other tests that name them stub ``gcp_service`` out
(``test_entitle_db_proxy_placement``) or replace the listing whole
(``test_containers_page_resilience``); this file runs the moved code. The real
``compute_v1`` resource types are used (CI installs google-cloud-compute) and only the
instances client is replaced. Every shared helper the moved code reads
(``_require_compute``, ``_gcp_creds``, the network qualifiers, the gateway's network tag,
``_terminate_instance_sync``, ``_container_image_from_metadata``, ``_to_thread``) is
patched ON ``gcp_service``, so a patch that stopped reaching the moved code fails here.

Runs under pytest, or standalone:  python tests/test_gcp_cos_compose.py
"""
import asyncio
import os
import sys
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

try:
    import yaml
    from google.api_core.exceptions import NotFound
    from google.cloud import compute_v1
except Exception as exc:  # pragma: no cover — google-cloud-compute absent
    try:
        import pytest
        pytest.skip(f"google-cloud-compute unavailable: {exc}", allow_module_level=True)
    except ModuleNotFoundError:
        print(f"SKIP: {exc}")
        sys.exit(0)

from web_dashboard.services import gcp_service  # noqa: E402

P = "proj"
ZONE = "us-central1-a"
GATEWAY_TAG = "test-gateway-tag"     # patched _JUMPOINT_LABEL, distinct from the real one


class _Op:
    def result(self, timeout=None):
        return None


class _World:
    def __init__(self):
        self.instances = {}          # (zone, name) -> namespace
        self.inserted = []           # (zone, Instance)
        self.calls = []
        self.start_error = None
        self.listing = []
        self.compute_checked = False


def _vm(status="RUNNING", ip="10.0.0.9"):
    nic = types.SimpleNamespace(network_i_p=ip)
    return types.SimpleNamespace(status=status, self_link="sl", network_interfaces=[nic])


class _Instances:
    def __init__(self, world):
        self.w = world

    def get(self, project, zone, instance):
        if (zone, instance) not in self.w.instances:
            raise NotFound(instance)
        return self.w.instances[(zone, instance)]

    def start(self, project, zone, instance):
        self.w.calls.append(("vm.start", zone, instance))
        if self.w.start_error:
            raise self.w.start_error
        self.w.instances[(zone, instance)].status = "RUNNING"
        return _Op()

    def insert(self, project, zone, instance_resource):
        self.w.calls.append(("vm.insert", zone, instance_resource.name))
        self.w.inserted.append((zone, instance_resource))
        self.w.instances[(zone, instance_resource.name)] = _vm()
        return _Op()

    def aggregated_list(self, request):
        return self.w.listing


def _patched(world, fn, *args, **kwargs):
    """Run ``fn`` with a fake client on compute_v1 and the shared helpers patched on
    gcp_service. Restores everything afterwards."""
    # The client may only be built after the PATCHED _require_compute ran and with the
    # PATCHED credentials: the real helpers would also work offline, so this is what
    # shows the moved code still reaches them through gcp_service.
    world.compute_checked = False

    def make_client(credentials=None):
        assert world.compute_checked, "_require_compute did not reach gcp_service's"
        assert credentials == "creds", f"credentials {credentials!r} not from _gcp_creds"
        return _Instances(world)

    def require_compute():
        world.compute_checked = True

    def terminate(project, zone, name):
        if world.instances.pop((zone, name), None) is None:
            raise RuntimeError("404 instance not found")
        world.calls.append(("vm.delete", zone, name))

    async def inline(f, /, *a, **kw):
        return f(*a, **kw)

    helpers = {
        "_require_compute": require_compute,
        "_gcp_creds": lambda: "creds",
        "_qualify_subnetwork": lambda sub, project, zone: f"qualified-sub:{sub}@{zone}",
        "_qualify_network": lambda net: f"qualified-net:{net}",
        "_JUMPOINT_LABEL": GATEWAY_TAG,
        "_terminate_instance_sync": terminate,
        "_container_image_from_metadata": lambda inst: "nginx:1.27",
        "_to_thread": inline,
    }
    saved_client = compute_v1.InstancesClient
    saved_helpers = {k: getattr(gcp_service, k) for k in helpers}
    compute_v1.InstancesClient = make_client
    for k, v in helpers.items():
        setattr(gcp_service, k, v)
    try:
        return fn(*args, **kwargs)
    finally:
        compute_v1.InstancesClient = saved_client
        for k, v in saved_helpers.items():
            setattr(gcp_service, k, v)


def _svc(name, image, *, entrypoint=(), command=(), env=(), restart=""):
    return types.SimpleNamespace(name=name, image=image, entrypoint=list(entrypoint),
                                 command=list(command), env=list(env), restart=restart)


# ── TCP forwarder ────────────────────────────────────────────────────────────────

def test_the_socat_relay_listens_and_forwards_to_the_target():
    spec = yaml.safe_load(gcp_service._socat_container_spec_yaml(
        "alpine/socat:1", 15432, "10.8.0.3", 5432))
    c = spec["spec"]["containers"][0]
    assert c["args"] == ["-dd", "TCP-LISTEN:15432,fork,reuseaddr", "TCP:10.8.0.3:5432"]
    assert spec["spec"]["restartPolicy"] == "Always"


def test_a_fresh_forwarder_carries_both_tags_and_returns_its_internal_ip():
    w = _World()
    out = _patched(w, gcp_service._run_gce_db_forwarder_sync, P, ZONE, "fwd-1",
                   15432, "10.8.0.3", 5432, "alpine/socat:1", subnetwork="lab-subnet")
    assert out == {"name": "fwd-1", "zone": ZONE, "internal_ip": "10.0.0.9",
                   "status": "RUNNING", "reused": False}
    _zone, inst = w.inserted[0]
    assert list(inst.tags.items) == [GATEWAY_TAG, "bt-db-forwarder"]
    assert dict(inst.labels) == {"managed-by": "vm-dashboard", "purpose": "bt-db-forwarder"}
    nic = inst.network_interfaces[0]
    assert nic.subnetwork == f"qualified-sub:lab-subnet@{ZONE}"
    assert inst.machine_type == f"zones/{ZONE}/machineTypes/e2-micro"


def test_an_existing_forwarder_is_reused_and_started_when_stopped():
    w = _World()
    w.instances[(ZONE, "fwd-1")] = _vm(status="TERMINATED")
    out = _patched(w, gcp_service._run_gce_db_forwarder_sync, P, ZONE, "fwd-1",
                   15432, "10.8.0.3", 5432, "img", network="vpc-f", create_external_ip=False)
    assert out["reused"] is True and out["status"] == "RUNNING" and not w.inserted

    w.instances[(ZONE, "fwd-1")] = _vm(status="TERMINATED")
    w.start_error = RuntimeError("quota")
    out = _patched(w, gcp_service._run_gce_db_forwarder_sync, P, ZONE, "fwd-1",
                   15432, "10.8.0.3", 5432, "img")
    assert out["reused"] is True and out["status"] == "TERMINATED"


def test_a_forwarder_on_a_plain_network_and_its_teardown():
    w = _World()
    out = _patched(w, asyncio.run, gcp_service.run_gce_db_forwarder(
        P, ZONE, "fwd-2", 13306, "10.8.0.4", 3306, "img", network="vpc-f",
        create_external_ip=False))
    assert out["reused"] is False
    nic = w.inserted[0][1].network_interfaces[0]
    assert nic.network == "qualified-net:vpc-f" and not nic.access_configs
    _patched(w, asyncio.run, gcp_service.stop_gce_db_forwarder(P, ZONE, "fwd-2"))
    assert ("vm.delete", ZONE, "fwd-2") in w.calls
    # Gone already: not an error.
    _patched(w, asyncio.run, gcp_service.stop_gce_db_forwarder(P, ZONE, "fwd-2"))


def test_forwarder_failures_are_reported():
    w = _World()

    def broken(project, zone, name):
        raise RuntimeError("403 permission denied")
    try:
        _patched(w, lambda: (setattr(gcp_service, "_terminate_instance_sync", broken),
                             asyncio.run(gcp_service.stop_gce_db_forwarder(P, ZONE, "f"))))
    except gcp_service.GCPError as e:
        assert "Failed to stop GCE db-forwarder" in str(e)
    else:
        raise AssertionError("expected GCPError")

    def boom(*a, **k):
        raise ValueError("bad request")
    w = _World()
    saved = _Instances.insert
    _Instances.insert = boom
    try:
        _patched(w, asyncio.run, gcp_service.run_gce_db_forwarder(
            P, ZONE, "f", 1, "h", 2, "img"))
    except gcp_service.GCPError as e:
        assert "Failed to start GCE db-forwarder" in str(e)
    else:
        raise AssertionError("expected GCPError")
    finally:
        _Instances.insert = saved


# ── Docker Compose ───────────────────────────────────────────────────────────────

def test_the_compose_spec_maps_entrypoint_command_env_and_restart():
    spec = yaml.safe_load(gcp_service._compose_container_spec_yaml([
        _svc("web", "nginx:1.27", entrypoint=["/docker-entrypoint.sh"],
             command=["nginx", "-g", "daemon off;"], env=[("MODE", "prod")],
             restart="on-failure"),
        _svc("cache", "redis:7"),
    ]))
    web, cache = spec["spec"]["containers"]
    assert web["command"] == ["/docker-entrypoint.sh"]
    assert web["args"] == ["nginx", "-g", "daemon off;"]
    assert web["env"] == [{"name": "MODE", "value": "prod"}]
    assert set(cache) == {"name", "image", "stdin", "tty"}
    assert spec["spec"]["restartPolicy"] == "OnFailure"
    spec = yaml.safe_load(gcp_service._compose_container_spec_yaml([_svc("a", "i")]))
    assert spec["spec"]["restartPolicy"] == "Always"


def test_a_compose_deploy_creates_a_labelled_instance_and_refuses_a_name_in_use():
    w = _World()
    services = [_svc("web", "nginx:1.27"), _svc("cache", "redis:7")]
    out = _patched(w, asyncio.run, gcp_service.deploy_compose_gce(
        P, ZONE, "stack-1", services, network="vpc-c", create_external_ip=True))
    assert out["containers"] == ["web", "cache"] and out["status"] == "RUNNING"
    _zone, inst = w.inserted[0]
    assert dict(inst.labels) == {"managed-by": "vm-dashboard", "purpose": "compose"}
    nic = inst.network_interfaces[0]
    assert nic.network == "qualified-net:vpc-c" and len(nic.access_configs) == 1

    out = _patched(w, gcp_service._deploy_compose_gce_sync, P, ZONE, "stack-2", services,
                   subnetwork="lab-subnet")
    assert w.inserted[1][1].network_interfaces[0].subnetwork == \
        f"qualified-sub:lab-subnet@{ZONE}"

    try:
        _patched(w, asyncio.run, gcp_service.deploy_compose_gce(P, ZONE, "stack-1", services))
    except gcp_service.GCPError as e:
        assert "already exists" in str(e)
    else:
        raise AssertionError("expected GCPError for a name in use")


def test_the_compose_listing_reads_only_compose_instances_and_wraps_errors():
    w = _World()
    nic = types.SimpleNamespace(network_i_p="10.0.0.5",
                                access_configs=[types.SimpleNamespace(nat_i_p="203.0.113.5")])
    mine = types.SimpleNamespace(name="stack-1", labels={"purpose": "compose"},
                                 network_interfaces=[nic], status="RUNNING",
                                 machine_type=f"zones/{ZONE}/machineTypes/e2-small",
                                 creation_timestamp="2026-12-15T00:00:00Z")
    other = types.SimpleNamespace(name="gw", labels={"purpose": "bt-jumpoint"})
    w.listing = [(f"zones/{ZONE}", types.SimpleNamespace(instances=[mine, other]))]
    rows = _patched(w, asyncio.run, gcp_service.list_gce_compose(P))
    assert rows == [{"name": "stack-1", "zone": ZONE, "status": "RUNNING",
                     "machine_type": "e2-small", "image": "nginx:1.27",
                     "internal_ip": "10.0.0.5", "external_ip": "203.0.113.5",
                     "created_at": "2026-12-15T00:00:00Z"}]

    w.listing = None                                   # iterating None raises TypeError
    try:
        _patched(w, asyncio.run, gcp_service.list_gce_compose(P))
    except gcp_service.GCPError as e:
        assert "Failed to list GCE compose" in str(e)
    else:
        raise AssertionError("expected GCPError")

    saved = _Instances.insert
    _Instances.insert = lambda *a, **k: (_ for _ in ()).throw(ValueError("bad request"))
    try:
        _patched(_World(), asyncio.run, gcp_service.deploy_compose_gce(
            P, ZONE, "s", [_svc("a", "i")]))
    except gcp_service.GCPError as e:
        assert "Failed to deploy compose to GCE" in str(e)
    else:
        raise AssertionError("expected GCPError")
    finally:
        _Instances.insert = saved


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
