"""The SRA gateway on COS-on-GCE, driven through a fake Compute client.

The gateway's container spec, launcher, teardown and listing live in
``services/gcp_jumpoint.py`` and are re-exported by ``gcp_service``.
``test_gcp_jumpoint_tunnel_pool`` and ``test_gateway_registry`` pin the launcher's
shape by reading its source; this file runs it. The real ``compute_v1`` resource types
are used (CI installs google-cloud-compute) and only the instances client is replaced.
Every shared helper the moved code reads (``_require_compute``, ``_gcp_creds``, the
regional lookup, the zone fallback, the network qualifiers, the subnetwork CIDR, the IP
and image readers, ``_terminate_instance_sync``, ``_to_thread``) is patched ON
``gcp_service``, so a patch that stopped reaching the moved code fails here.

Runs under pytest, or standalone:  python tests/test_gcp_gateway_launch.py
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
    from google.api_core.exceptions import Conflict, NotFound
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
REGION = "us-west1"
SUBNET_CIDR = "10.20.0.0/20"


class _Op:
    def result(self, timeout=None):
        return None


class _World:
    def __init__(self):
        self.instances = {}          # (zone, name) -> namespace
        self.inserted = []           # (zone, Instance)
        self.calls = []
        self.insert_errors = {}      # zone -> Exception
        self.start_error = None
        self.listing = []
        self.compute_checked = False


def _vm(status="RUNNING", *, can_ip_forward=True, alias="10.20.15.240/29", ext="203.0.113.4"):
    nic = types.SimpleNamespace(
        alias_ip_ranges=[types.SimpleNamespace(ip_cidr_range=alias)] if alias else [])
    return types.SimpleNamespace(status=status, self_link="sl", can_ip_forward=can_ip_forward,
                                 network_interfaces=[nic], ext=ext)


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
        err = self.w.insert_errors.get(zone)
        if isinstance(err, Conflict):
            # Another replica won the race: the instance now exists.
            self.w.instances[(zone, instance_resource.name)] = _vm(ext="203.0.113.99")
        if err is not None:
            raise err
        self.w.inserted.append((zone, instance_resource))
        self.w.instances[(zone, instance_resource.name)] = _vm()
        return _Op()

    def aggregated_list(self, request):
        return self.w.listing


def _patched(world, fn, *args, zones=("us-west1-a", "us-west1-b"), **kwargs):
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

    def find_in_region(client, project, name, region):
        for (zone, n) in world.instances:
            if n == name and zone.startswith(region):
                return zone
        return ""

    def terminate(project, zone, name):
        if world.instances.pop((zone, name), None) is None:
            raise RuntimeError("404 instance not found")
        world.calls.append(("vm.delete", zone, name))

    async def inline(f, /, *a, **kw):
        return f(*a, **kw)

    helpers = {
        "_require_compute": require_compute,
        "_gcp_creds": lambda: "creds",
        "_find_instance_zone_in_region": find_in_region,
        "_rancher_candidate_zones": lambda project, region, zone, creds, log_label="": (
            world.calls.append(("zones", region, zone, log_label)) or list(zones)),
        "_qualify_subnetwork": lambda sub, project, zone: f"qualified-sub:{sub}@{zone}",
        "_qualify_network": lambda net: f"qualified-net:{net}",
        "_subnetwork_cidr_sync": lambda project, region, sub: SUBNET_CIDR,
        "_external_ip_of": lambda inst: inst.ext,
        "_terminate_instance_sync": terminate,
        "_container_image_from_metadata": lambda inst: "beyondtrust/jumpoint:1",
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


def _capacity_error():
    return RuntimeError("ZONE_RESOURCE_POOL_EXHAUSTED: us-west1-a is out of e2-micro")


# ── Container spec ───────────────────────────────────────────────────────────────

def test_the_gateway_container_is_privileged_and_carries_the_deploy_key():
    spec = yaml.safe_load(gcp_service._jumpoint_container_spec_yaml("bt/jp:1", "key-123"))
    c = spec["spec"]["containers"][0]
    assert c["securityContext"] == {"privileged": True}
    assert c["env"] == [{"name": "DEPLOY_KEY", "value": "key-123"}]
    assert spec["spec"]["restartPolicy"] == "Always"


# ── Launcher ─────────────────────────────────────────────────────────────────────

def test_a_fresh_launch_in_a_subnetwork_gets_the_derived_tunnel_pool():
    w = _World()
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "", "gw-1", "bt/jp:1", "key",
                   subnetwork="lab-subnet", region=REGION)
    assert out["zone"] == "us-west1-a" and out["reused"] is False
    assert out["tunnel_pool"] == "10.20.15.240/29" and out["external_ip"] == "203.0.113.4"
    _zone, inst = w.inserted[0]
    assert inst.can_ip_forward is True
    nic = inst.network_interfaces[0]
    assert nic.subnetwork == "qualified-sub:lab-subnet@us-west1-a"
    assert [a.ip_cidr_range for a in nic.alias_ip_ranges] == ["10.20.15.240/29"]
    assert list(inst.tags.items) == ["bt-jumpoint"]
    assert dict(inst.labels) == {"managed-by": "vm-dashboard", "purpose": "bt-jumpoint"}
    assert ("zones", REGION, "", "gateway") in w.calls


def test_a_paired_gateway_passes_off_and_a_plain_network_gets_no_pool():
    w = _World()
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "us-west1-a", "gw-vm", "img",
                   "key", subnetwork="lab-subnet", tunnel_pool_spec="off")
    assert out["tunnel_pool"] == ""
    assert not w.inserted[0][1].can_ip_forward

    w = _World()
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "us-west1-a", "gw-net", "img",
                   "key", network="vpc-g", create_external_ip=False)
    nic = w.inserted[0][1].network_interfaces[0]
    assert nic.network == "qualified-net:vpc-g" and not nic.access_configs
    assert out["tunnel_pool"] == ""


def test_a_capacity_failure_moves_on_and_the_last_zone_raises():
    w = _World()
    w.insert_errors["us-west1-a"] = _capacity_error()
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "", "gw", "img", "key",
                   region=REGION)
    assert out["zone"] == "us-west1-b"

    w = _World()
    w.insert_errors["us-west1-a"] = _capacity_error()
    try:
        _patched(w, gcp_service._run_gce_jumpoint_sync, P, "", "gw", "img", "key",
                 region=REGION, zones=("us-west1-a",))
    except RuntimeError as e:
        assert "ZONE_RESOURCE_POOL_EXHAUSTED" in str(e)
    else:
        raise AssertionError("expected the last zone's error")

    try:
        _patched(w, gcp_service._run_gce_jumpoint_sync, P, "", "gw", "img", "key",
                 region=REGION, zones=())
    except gcp_service.GCPError as e:
        assert "No GCE zone" in str(e)
    else:
        raise AssertionError("expected GCPError with no zone at all")


def test_losing_the_create_race_returns_the_instance_that_won():
    w = _World()
    w.insert_errors["us-west1-a"] = Conflict("already exists")
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "", "gw", "img", "key",
                   subnetwork="lab-subnet", region=REGION)
    assert out["reused"] is True and out["tunnel_pool"] == ""
    assert out["external_ip"] == "203.0.113.99"


def test_an_existing_gateway_is_found_region_wide_and_started_if_stopped():
    w = _World()
    w.instances[("us-west1-c", "gw")] = _vm(status="TERMINATED")
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "us-west1-a", "gw", "img", "key")
    assert out["reused"] is True and out["zone"] == "us-west1-c"
    assert out["status"] == "RUNNING" and out["tunnel_pool"] == "10.20.15.240/29"
    assert out["tunnel_pool_warning"] == "" and not w.inserted

    w.instances[("us-west1-c", "gw")] = _vm(status="TERMINATED")
    w.start_error = RuntimeError("quota")
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "us-west1-a", "gw", "img", "key")
    assert out["status"] == "TERMINATED" and out["reused"] is True


def test_an_old_gateway_without_tunnel_support_is_reported_not_rebuilt():
    w = _World()
    w.instances[("us-west1-a", "gw")] = _vm(can_ip_forward=False, alias="")
    out = _patched(w, gcp_service._run_gce_jumpoint_sync, P, "us-west1-a", "gw", "img", "key")
    assert out["tunnel_pool"] == ""
    assert "canIpForward=false" in out["tunnel_pool_warning"]
    assert "no alias IP range" in out["tunnel_pool_warning"]
    assert not [c for c in w.calls if c[0] in ("vm.insert", "vm.delete", "vm.start")]


# ── Teardown, listing and the async wrappers ─────────────────────────────────────

def test_teardown_deletes_the_vm_and_a_missing_vm_is_not_an_error():
    w = _World()
    w.instances[("us-west1-a", "gw")] = _vm()
    _patched(w, asyncio.run, gcp_service.stop_gce_jumpoint(P, "us-west1-a", "gw"))
    assert ("vm.delete", "us-west1-a", "gw") in w.calls
    _patched(w, asyncio.run, gcp_service.stop_gce_jumpoint(P, "us-west1-a", "gw"))


def test_a_real_teardown_failure_is_reported():
    w = _World()

    def broken(project, zone, name):
        raise RuntimeError("403 permission denied")
    try:
        _patched(w, lambda: (setattr(gcp_service, "_terminate_instance_sync", broken),
                             asyncio.run(gcp_service.stop_gce_jumpoint(P, "us-west1-a", "gw"))))
    except gcp_service.GCPError as e:
        assert "Failed to stop GCE Jumpoint" in str(e)
    else:
        raise AssertionError("expected GCPError")


def test_the_listing_reads_only_gateways():
    w = _World()
    nic = types.SimpleNamespace(network_i_p="10.0.0.5",
                                access_configs=[types.SimpleNamespace(nat_i_p="203.0.113.5")])
    mine = types.SimpleNamespace(name="gw", labels={"purpose": "bt-jumpoint"},
                                 network_interfaces=[nic], status="RUNNING",
                                 machine_type="zones/us-west1-a/machineTypes/e2-micro",
                                 creation_timestamp="2026-12-15T00:00:00Z")
    other = types.SimpleNamespace(name="rancher", labels={"purpose": "rancher"})
    w.listing = [("zones/us-west1-a", types.SimpleNamespace(instances=[mine, other]))]
    rows = _patched(w, asyncio.run, gcp_service.list_gce_jumpoints(P))
    assert rows == [{"name": "gw", "zone": "us-west1-a", "status": "RUNNING",
                     "machine_type": "e2-micro", "image": "beyondtrust/jumpoint:1",
                     "internal_ip": "10.0.0.5", "external_ip": "203.0.113.5",
                     "created_at": "2026-12-15T00:00:00Z"}]


def test_the_async_wrappers_launch_and_wrap_unexpected_errors():
    w = _World()
    out = _patched(w, asyncio.run, gcp_service.run_gce_jumpoint(
        P, "", "gw", "img", "key", region=REGION, tunnel_pool_spec="off"))
    assert out["zone"] == "us-west1-a"

    w = _World()
    w.listing = None                                   # iterating None raises TypeError
    w.insert_errors["us-west1-a"] = ValueError("bad request")
    checks = [
        (lambda: gcp_service.list_gce_jumpoints(P), "Failed to list GCE Jumpoint"),
        (lambda: gcp_service.run_gce_jumpoint(P, "", "gw", "img", "key", region=REGION),
         "Failed to start GCE Jumpoint"),
    ]
    for make, want in checks:
        try:
            _patched(w, asyncio.run, make())
        except gcp_service.GCPError as e:
            assert want in str(e), str(e)
        else:
            raise AssertionError(f"expected GCPError: {want}")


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
