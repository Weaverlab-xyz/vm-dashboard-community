"""The Rancher node on COS-on-GCE, driven through fake Compute clients.

The launcher, its firewalls, the teardown and the listing live in
``services/gcp_rancher.py`` and are re-exported by ``gcp_service``. The other Rancher
tests stub ``gcp_service`` out (``test_rancher_firewall_merge``) or cover the shared
zone helpers (``test_rancher_multiregion``); this file runs the moved code. The real
``compute_v1`` resource types are used (CI installs google-cloud-compute) and only the
two clients are replaced. Every shared helper the moved code reads
(``_require_compute``, ``_gcp_creds``, the zone fallback, the IP readers,
``_terminate_instance_sync``, ``_container_image_from_metadata``, ``_to_thread``) is
patched ON ``gcp_service``, so a patch that stopped reaching the moved code fails here.

Runs under pytest, or standalone:  python tests/test_gcp_rancher_launch.py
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
REGION = "us-east1"


class _Op:
    def result(self, timeout=None):
        return None


class _World:
    """The project's firewalls and instances, shared by the two clients."""

    def __init__(self):
        self.firewalls = {}          # name -> Firewall
        self.instances = {}          # (zone, name) -> namespace
        self.inserted = []           # (zone, Instance)
        self.calls = []
        self.insert_errors = {}      # zone -> Exception
        self.start_error = None
        self.listing = []
        self.compute_checked = False


class _Firewalls:
    def __init__(self, world):
        self.w = world

    def get(self, project, firewall):
        if firewall not in self.w.firewalls:
            raise NotFound(firewall)
        return self.w.firewalls[firewall]

    def patch(self, project, firewall, firewall_resource):
        self.w.calls.append(("fw.patch", firewall))
        self.w.firewalls[firewall] = firewall_resource
        return _Op()

    def insert(self, project, firewall_resource):
        self.w.calls.append(("fw.insert", firewall_resource.name))
        self.w.firewalls[firewall_resource.name] = firewall_resource
        return _Op()

    def delete(self, project, firewall):
        self.w.calls.append(("fw.delete", firewall))
        if self.w.firewalls.pop(firewall, None) is None:
            raise NotFound(firewall)
        return _Op()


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
        if err is not None:
            raise err
        self.w.inserted.append((zone, instance_resource))
        self.w.instances[(zone, instance_resource.name)] = types.SimpleNamespace(
            status="RUNNING", self_link=f"zones/{zone}/instances/{instance_resource.name}",
            ext="203.0.113.8", int_="10.0.0.8")
        return _Op()

    def aggregated_list(self, request):
        return self.w.listing


def _patched(world, fn, *args, zones=("us-east1-b", "us-east1-c"), **kwargs):
    """Run ``fn`` with fake clients on compute_v1 and the shared helpers patched on
    gcp_service. Restores everything afterwards."""
    # A client may only be built after the PATCHED _require_compute ran and with the
    # PATCHED credentials: the real helpers would also work offline, so this is what
    # shows the moved code still reaches them through gcp_service.
    world.compute_checked = False

    def client(cls):
        def make(credentials=None):
            assert world.compute_checked, "_require_compute did not reach gcp_service's"
            assert credentials == "creds", f"credentials {credentials!r} not from _gcp_creds"
            return cls(world)
        return make

    def require_compute():
        world.compute_checked = True

    def terminate(project, zone, name):
        if world.instances.pop((zone, name), None) is None:
            raise RuntimeError("404 instance not found")
        world.calls.append(("vm.delete", zone, name))

    async def inline(f, /, *a, **kw):
        return f(*a, **kw)

    clients = {"FirewallsClient": client(_Firewalls), "InstancesClient": client(_Instances)}
    helpers = {
        "_require_compute": require_compute,
        "_gcp_creds": lambda: "creds",
        "_rancher_candidate_zones": lambda project, region, zone, creds, log_label="": (
            world.calls.append(("zones", region, zone)) or list(zones)),
        "_external_ip_of": lambda inst: inst.ext,
        "_internal_ip_of": lambda inst: inst.int_,
        "_terminate_instance_sync": terminate,
        "_container_image_from_metadata": lambda inst: "rancher/rancher:v2.9",
        "_to_thread": inline,
    }
    saved_clients = {k: getattr(compute_v1, k) for k in clients}
    saved_helpers = {k: getattr(gcp_service, k) for k in helpers}
    for k, v in clients.items():
        setattr(compute_v1, k, v)
    for k, v in helpers.items():
        setattr(gcp_service, k, v)
    try:
        return fn(*args, **kwargs)
    finally:
        for k, v in saved_clients.items():
            setattr(compute_v1, k, v)
        for k, v in saved_helpers.items():
            setattr(gcp_service, k, v)


def _capacity_error():
    return RuntimeError("ZONE_RESOURCE_POOL_EXHAUSTED: us-east1-b is out of e2-medium")


# ── Container spec ───────────────────────────────────────────────────────────────

def test_the_container_is_privileged_and_carries_args_only_when_given():
    spec = yaml.safe_load(gcp_service._rancher_container_spec_yaml("rancher/rancher:v2.9", "pw"))
    c = spec["spec"]["containers"][0]
    assert c["securityContext"] == {"privileged": True}
    assert c["env"] == [{"name": "CATTLE_BOOTSTRAP_PASSWORD", "value": "pw"}]
    assert "args" not in c
    spec = yaml.safe_load(gcp_service._rancher_container_spec_yaml(
        "rancher/rancher:v2.9", "pw", ("--acme-domain", "rancher.example.com")))
    assert spec["spec"]["containers"][0]["args"] == ["--acme-domain", "rancher.example.com"]


# ── Firewalls ────────────────────────────────────────────────────────────────────

def test_the_management_rule_is_created_then_patched_on_80_and_443():
    w = _World()
    out = _patched(w, gcp_service._ensure_rancher_firewall_sync,
                   P, "vpc-r", "rancher", ["198.51.100.0/24"], "fw-rancher")
    assert out == {"name": "fw-rancher", "opened": True, "created": True, "acme_open": False}
    fw = w.firewalls["fw-rancher"]
    assert fw.network == "global/networks/vpc-r" and list(fw.target_tags) == ["rancher"]
    assert [list(a.ports) for a in fw.allowed] == [["80", "443"]]
    out = _patched(w, gcp_service._ensure_rancher_firewall_sync,
                   P, "vpc-r", "rancher", ["192.0.2.0/24"], "fw-rancher")
    assert out["created"] is False
    assert list(w.firewalls["fw-rancher"].source_ranges) == ["192.0.2.0/24"]


def test_acme_opens_port_80_to_the_world_in_its_own_rule_and_closes_it_again():
    w = _World()
    out = _patched(w, gcp_service._ensure_rancher_firewall_sync,
                   P, "", "rancher", ["198.51.100.0/24"], "fw-rancher", acme_open=True)
    assert out["acme_open"] is True
    acme = w.firewalls["fw-rancher-acme"]
    assert list(acme.source_ranges) == ["0.0.0.0/0"]
    assert [list(a.ports) for a in acme.allowed] == [["80"]]
    assert acme.network == "global/networks/default"
    # The management rule keeps its own source set.
    assert list(w.firewalls["fw-rancher"].source_ranges) == ["198.51.100.0/24"]
    # Re-applied: patched in place. Turned off: removed.
    _patched(w, gcp_service._ensure_rancher_firewall_sync,
             P, "", "rancher", ["198.51.100.0/24"], "fw-rancher", acme_open=True)
    assert ("fw.patch", "fw-rancher-acme") in w.calls
    _patched(w, gcp_service._ensure_rancher_firewall_sync,
             P, "", "rancher", ["198.51.100.0/24"], "fw-rancher", acme_open=False)
    assert "fw-rancher-acme" not in w.firewalls


def test_no_source_cidrs_closes_the_node_and_teardown_removes_both_rules():
    w = _World()
    _patched(w, gcp_service._ensure_rancher_firewall_sync,
             P, "", "rancher", ["198.51.100.0/24"], "fw-rancher", acme_open=True)
    out = _patched(w, gcp_service._ensure_rancher_firewall_sync,
                   P, "", "rancher", [], "fw-rancher", acme_open=True)
    assert out == {"name": "fw-rancher", "opened": False, "acme_open": True}
    assert "fw-rancher" not in w.firewalls and "fw-rancher-acme" in w.firewalls
    # Already closed: still no error.
    _patched(w, gcp_service._ensure_rancher_firewall_sync,
             P, "", "rancher", [], "fw-rancher")
    w.firewalls["fw-rancher"] = object()
    w.firewalls["fw-rancher-acme"] = object()
    _patched(w, gcp_service._delete_rancher_firewall_sync, P, "fw-rancher")
    assert w.firewalls == {}
    _patched(w, gcp_service._delete_rancher_firewall_sync, P, "fw-rancher")


# ── Launcher ─────────────────────────────────────────────────────────────────────

def test_a_machine_too_small_for_rancher_is_refused_before_any_call():
    w = _World()
    try:
        _patched(w, gcp_service._run_gce_rancher_sync, P, "", "r", "img", "pw",
                 machine_type="e2-small", region=REGION)
    except gcp_service.GCPError as e:
        assert "Rancher will OOM" in str(e)
    else:
        raise AssertionError("expected GCPError")
    assert w.calls == []


def test_a_fresh_launch_builds_the_cos_instance_and_returns_its_url():
    w = _World()
    out = _patched(w, gcp_service._run_gce_rancher_sync, P, "", "rancher-server",
                   "rancher/rancher:v2.9", "pw", subnetwork="lab-subnet", region=REGION,
                   container_args=("--acme-domain", "r.example.com"))
    assert out["zone"] == "us-east1-b" and out["reused"] is False
    assert out["url"] == "https://203.0.113.8" and out["internal_ip"] == "10.0.0.8"
    _zone, inst = w.inserted[0]
    assert inst.machine_type == "zones/us-east1-b/machineTypes/e2-medium"
    assert inst.network_interfaces[0].subnetwork == \
        f"projects/{P}/regions/{REGION}/subnetworks/lab-subnet"
    assert dict(inst.labels) == {"managed-by": "vm-dashboard", "purpose": "rancher"}
    decl = {i.key: i.value for i in inst.metadata.items}["gce-container-declaration"]
    assert "--acme-domain" in decl
    assert ("zones", REGION, "") in w.calls


def test_a_capacity_failure_moves_to_the_next_zone_and_the_last_zone_raises():
    w = _World()
    w.insert_errors["us-east1-b"] = _capacity_error()
    out = _patched(w, gcp_service._run_gce_rancher_sync, P, "", "r", "img", "pw",
                   network="vpc-r", region=REGION, create_external_ip=False)
    assert out["zone"] == "us-east1-c" and out["url"] == "" and out["external_ip"] == ""
    _zone, inst = w.inserted[0]
    assert inst.network_interfaces[0].network == "global/networks/vpc-r"
    assert not inst.network_interfaces[0].access_configs

    w = _World()
    w.insert_errors["us-east1-b"] = _capacity_error()
    try:
        _patched(w, gcp_service._run_gce_rancher_sync, P, "", "r", "img", "pw",
                 region=REGION, zones=("us-east1-b",))
    except RuntimeError as e:
        assert "ZONE_RESOURCE_POOL_EXHAUSTED" in str(e)
    else:
        raise AssertionError("expected the last zone's error")

    try:
        _patched(w, gcp_service._run_gce_rancher_sync, P, "", "r", "img", "pw",
                 region=REGION, zones=())
    except gcp_service.GCPError as e:
        assert "No available zone" in str(e)
    else:
        raise AssertionError("expected GCPError with no candidate zones")


def test_a_stopped_node_is_started_and_reused_even_when_the_start_fails():
    w = _World()
    w.instances[("us-east1-b", "r")] = types.SimpleNamespace(
        status="TERMINATED", self_link="sl", ext="203.0.113.9", int_="10.0.0.9")
    out = _patched(w, gcp_service._run_gce_rancher_sync, P, "us-east1-b", "r", "img", "pw")
    assert out["reused"] is True and out["status"] == "RUNNING"
    assert out["url"] == "https://203.0.113.9" and not w.inserted

    w = _World()
    w.instances[("us-east1-b", "r")] = types.SimpleNamespace(
        status="TERMINATED", self_link="sl", ext="203.0.113.9", int_="10.0.0.9")
    w.start_error = RuntimeError("quota")
    out = _patched(w, gcp_service._run_gce_rancher_sync, P, "us-east1-b", "r", "img", "pw")
    assert out["reused"] is True and out["status"] == "TERMINATED"


# ── Teardown, listing and the async wrappers ─────────────────────────────────────

def test_teardown_deletes_the_vm_and_both_rules_and_tolerates_a_missing_vm():
    w = _World()
    w.instances[("us-east1-b", "r")] = types.SimpleNamespace(status="RUNNING")
    w.firewalls["fw"] = object()
    w.firewalls["fw-acme"] = object()
    _patched(w, asyncio.run, gcp_service.stop_gce_rancher(
        P, "us-east1-b", "r", delete_firewall=True, firewall_name="fw"))
    assert ("vm.delete", "us-east1-b", "r") in w.calls and w.firewalls == {}
    # The VM is gone now: a 404 is not an error.
    _patched(w, asyncio.run, gcp_service.stop_gce_rancher(P, "us-east1-b", "r"))


def test_a_real_teardown_failure_is_reported():
    w = _World()

    def broken(project, zone, name):
        raise RuntimeError("403 permission denied")
    try:
        _patched(w, lambda: (setattr(gcp_service, "_terminate_instance_sync", broken),
                             asyncio.run(gcp_service.stop_gce_rancher(P, "us-east1-b", "r"))))
    except gcp_service.GCPError as e:
        assert "Failed to stop GCE Rancher node" in str(e)
    else:
        raise AssertionError("expected GCPError")


def test_the_listing_reads_only_rancher_nodes():
    w = _World()
    nic = types.SimpleNamespace(network_i_p="10.0.0.5",
                                access_configs=[types.SimpleNamespace(nat_i_p="203.0.113.5")])
    mine = types.SimpleNamespace(name="rancher-server", labels={"purpose": "rancher"},
                                 network_interfaces=[nic], status="RUNNING",
                                 machine_type="zones/us-east1-b/machineTypes/e2-medium",
                                 creation_timestamp="2026-12-15T00:00:00Z")
    other = types.SimpleNamespace(name="portainer", labels={"purpose": "portainer"})
    w.listing = [("zones/us-east1-b", types.SimpleNamespace(instances=[mine, other]))]
    rows = _patched(w, asyncio.run, gcp_service.list_gce_rancher(P))
    assert rows == [{"name": "rancher-server", "zone": "us-east1-b", "status": "RUNNING",
                     "machine_type": "e2-medium", "image": "rancher/rancher:v2.9",
                     "internal_ip": "10.0.0.5", "external_ip": "203.0.113.5",
                     "url": "https://203.0.113.5", "created_at": "2026-12-15T00:00:00Z"}]


def test_the_async_wrappers_launch_and_open_and_wrap_unexpected_errors():
    w = _World()

    async def go():
        launched = await gcp_service.run_gce_rancher(P, "", "r", "img", "pw", region=REGION)
        opened = await gcp_service.ensure_rancher_firewall(
            P, "vpc", "rancher", ["198.51.100.0/24"], "fw", acme_open=True)
        return launched, opened
    launched, opened = _patched(w, asyncio.run, go())
    assert launched["zone"] == "us-east1-b" and opened["opened"] and opened["acme_open"]

    w = _World()
    w.listing = None                                   # iterating None raises TypeError
    w.insert_errors["us-east1-b"] = ValueError("bad request")
    checks = [
        (lambda: gcp_service.list_gce_rancher(P), "Failed to list GCE Rancher"),
        (lambda: gcp_service.run_gce_rancher(P, "", "r", "img", "pw", region=REGION),
         "Failed to start GCE Rancher node"),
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
