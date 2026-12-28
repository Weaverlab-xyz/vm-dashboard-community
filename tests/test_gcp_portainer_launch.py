"""The Portainer node on COS-on-GCE, driven through fake Compute clients.

The launcher, its data disk, its firewall, the teardown and the listing live in
``services/gcp_portainer.py`` and are re-exported by ``gcp_service``.
``test_portainer_node_service`` pins their shape by reading the source; this file runs
them. The real ``compute_v1`` resource types are used (CI installs
google-cloud-compute) and only the three clients are replaced. Every shared helper the
moved code reads (``_require_compute``, ``_gcp_creds``, the zone fallback, the IP
readers, ``_terminate_instance_sync``, ``_container_image_from_metadata``,
``_to_thread``) is patched ON ``gcp_service``, as the callers' tests do, so a patch
that stopped reaching the moved code fails here.

Runs under pytest, or standalone:  python tests/test_gcp_portainer_launch.py
"""
import asyncio
import os
import sys
import types

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

try:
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
REGION = "us-central1"


class _Op:
    def result(self, timeout=None):
        return None


# ── Fake clients ────────────────────────────────────────────────────────────────

class _World:
    """The project's firewalls, disks and instances, shared by the three clients."""

    def __init__(self):
        self.firewalls = {}          # name -> Firewall
        self.disks = {}              # (zone, name) -> namespace
        self.instances = {}          # (zone, name) -> namespace
        self.inserted = []           # (zone, Instance) for every instance insert
        self.calls = []
        self.insert_errors = {}      # zone -> Exception for an instance insert
        self.disk_conflict = False
        self.disk_delete_error = None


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


class _Disks:
    def __init__(self, world):
        self.w = world

    def _disk(self, zone, name, size_gb):
        return types.SimpleNamespace(name=name, size_gb=size_gb,
                                     self_link=f"zones/{zone}/disks/{name}")

    def get(self, project, zone, disk):
        if (zone, disk) not in self.w.disks:
            raise NotFound(disk)
        return self.w.disks[(zone, disk)]

    def insert(self, project, zone, disk_resource):
        self.w.calls.append(("disk.insert", zone, disk_resource.name))
        self.w.disks[(zone, disk_resource.name)] = self._disk(
            zone, disk_resource.name, disk_resource.size_gb)
        if self.w.disk_conflict:
            raise Conflict("already exists")
        return _Op()

    def delete(self, project, zone, disk):
        self.w.calls.append(("disk.delete", zone, disk))
        if self.w.disk_delete_error:
            raise self.w.disk_delete_error
        if self.w.disks.pop((zone, disk), None) is None:
            raise NotFound(disk)
        return _Op()

    def aggregated_list(self, request):
        by_zone = {}
        for (zone, _name), d in self.w.disks.items():
            by_zone.setdefault(zone, []).append(d)
        return [(f"zones/{z}", types.SimpleNamespace(disks=ds)) for z, ds in by_zone.items()]


class _Instances:
    def __init__(self, world):
        self.w = world

    def get(self, project, zone, instance):
        if (zone, instance) not in self.w.instances:
            raise NotFound(instance)
        return self.w.instances[(zone, instance)]

    def start(self, project, zone, instance):
        self.w.calls.append(("vm.start", zone, instance))
        self.w.instances[(zone, instance)].status = "RUNNING"
        return _Op()

    def insert(self, project, zone, instance_resource):
        self.w.calls.append(("vm.insert", zone, instance_resource.name))
        err = self.w.insert_errors.get(zone)
        if err is not None:
            raise err
        self.w.inserted.append((zone, instance_resource))
        self.w.instances[(zone, instance_resource.name)] = types.SimpleNamespace(
            name=instance_resource.name, status="RUNNING",
            self_link=f"zones/{zone}/instances/{instance_resource.name}",
            ext="203.0.113.7", int_="10.0.0.7")
        return _Op()

    def aggregated_list(self, request):
        return self.w.listing


def _patched(world, fn, *args, zones=("us-central1-a", "us-central1-b"), **kwargs):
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

    clients = {"FirewallsClient": client(_Firewalls), "DisksClient": client(_Disks),
               "InstancesClient": client(_Instances)}
    helpers = {
        "_require_compute": require_compute,
        "_gcp_creds": lambda: "creds",
        "_rancher_candidate_zones": lambda project, region, zone, creds, log_label="": (
            world.calls.append(("zones", region, zone, log_label)) or list(zones)),
        "_external_ip_of": lambda inst: inst.ext,
        "_internal_ip_of": lambda inst: inst.int_,
        "_terminate_instance_sync": lambda project, zone, name: (
            world.calls.append(("vm.delete", zone, name))
            if world.instances.pop((zone, name), None) is not None
            else (_ for _ in ()).throw(RuntimeError("404 not found"))),
        "_container_image_from_metadata": lambda inst: "portainer/portainer-ce:2",
    }

    async def inline(f, /, *a, **kw):
        return f(*a, **kw)
    helpers["_to_thread"] = inline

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
    return RuntimeError("ZONE_RESOURCE_POOL_EXHAUSTED: us-central1-a is out of e2-small")


# ── Firewall ─────────────────────────────────────────────────────────────────────

def test_the_firewall_is_created_then_patched_and_opens_only_the_ui_and_edge_ports():
    w = _World()
    out = _patched(w, gcp_service._ensure_portainer_firewall_sync,
                   P, "vpc-a", "portainer", ["198.51.100.0/24"], "fw-portainer")
    assert out == {"name": "fw-portainer", "opened": True, "created": True}
    fw = w.firewalls["fw-portainer"]
    assert fw.network == "global/networks/vpc-a" and list(fw.target_tags) == ["portainer"]
    assert [list(a.ports) for a in fw.allowed] == [["9443", "8000"]]

    out = _patched(w, gcp_service._ensure_portainer_firewall_sync,
                   P, "projects/x/global/networks/vpc-a", "portainer", ["192.0.2.0/24"],
                   "fw-portainer")
    assert out["created"] is False
    assert list(w.firewalls["fw-portainer"].source_ranges) == ["192.0.2.0/24"]


def test_no_source_cidrs_closes_the_node_by_deleting_the_rule():
    w = _World()
    _patched(w, gcp_service._ensure_portainer_firewall_sync,
             P, "", "portainer", ["198.51.100.0/24"], "fw-portainer")
    out = _patched(w, gcp_service._ensure_portainer_firewall_sync,
                   P, "", "portainer", [], "fw-portainer")
    assert out == {"name": "fw-portainer", "opened": False}
    assert "fw-portainer" not in w.firewalls
    # Absent already: still closed, still no error. Same for the teardown delete.
    out = _patched(w, gcp_service._ensure_portainer_firewall_sync,
                   P, "", "portainer", [], "fw-portainer")
    assert out["opened"] is False
    _patched(w, gcp_service._delete_portainer_firewall_sync, P, "fw-portainer")


# ── Data disk ────────────────────────────────────────────────────────────────────

def test_the_data_disk_is_created_once_and_found_by_name_in_its_zone():
    w = _World()
    made = _patched(w, gcp_service._ensure_portainer_data_disk_sync,
                    P, "us-central1-b", "portainer-data-1", 20)
    assert made["created"] is True and made["size_gb"] == 20
    again = _patched(w, gcp_service._ensure_portainer_data_disk_sync,
                     P, "us-central1-b", "portainer-data-1", 50)
    assert again["created"] is False and again["size_gb"] == 20   # never resized
    found = _patched(w, gcp_service._find_portainer_data_disk_sync, P, "portainer-data-1")
    assert found["zone"] == "us-central1-b"
    assert _patched(w, gcp_service._find_portainer_data_disk_sync, P, "other") == {}


def test_a_concurrent_disk_create_is_not_an_error_and_a_missing_disk_deletes_quietly():
    w = _World()
    w.disk_conflict = True
    made = _patched(w, gcp_service._ensure_portainer_data_disk_sync,
                    P, "us-central1-a", "d", 10)
    assert made["name"] == "d"
    _patched(w, gcp_service._delete_portainer_data_disk_sync, P, "us-central1-a", "d")
    _patched(w, gcp_service._delete_portainer_data_disk_sync, P, "us-central1-a", "d")
    assert ("us-central1-a", "d") not in w.disks


# ── Launcher ─────────────────────────────────────────────────────────────────────

def test_a_fresh_launch_builds_the_cos_instance_and_returns_its_url():
    w = _World()
    out = _patched(w, gcp_service._run_gce_portainer_sync, P, "", "portainer-server",
                   "portainer/portainer-ce:2", subnetwork="lab-subnet", region=REGION)
    assert out["zone"] == "us-central1-a" and out["reused"] is False
    assert out["url"] == "https://203.0.113.7:9443"
    assert out["internal_ip"] == "10.0.0.7" and out["data_disk_reused"] is False
    zone, inst = w.inserted[0]
    assert inst.machine_type == "zones/us-central1-a/machineTypes/e2-small"
    assert inst.network_interfaces[0].subnetwork == \
        f"projects/{P}/regions/{REGION}/subnetworks/lab-subnet"
    assert dict(inst.labels) == {"managed-by": "vm-dashboard", "purpose": "portainer"}
    assert [d.boot for d in inst.disks] == [True]
    assert ("zones", REGION, "", "portainer") in w.calls


def test_a_capacity_failure_moves_to_the_next_zone_and_removes_the_disk_it_made():
    w = _World()
    w.insert_errors["us-central1-a"] = _capacity_error()
    out = _patched(w, gcp_service._run_gce_portainer_sync, P, "", "portainer-server",
                   "img", network="vpc-a", region=REGION, data_disk_name="pd-1")
    assert out["zone"] == "us-central1-b"
    assert ("disk.delete", "us-central1-a", "pd-1") in w.calls
    _zone, inst = w.inserted[0]
    data = inst.disks[1]
    assert data.auto_delete is False and data.device_name == "portainer-data"
    assert inst.network_interfaces[0].network == "global/networks/vpc-a"


def test_a_failed_cleanup_does_not_stop_the_fallback_and_the_last_zone_raises():
    w = _World()
    w.insert_errors["us-central1-a"] = _capacity_error()
    w.disk_delete_error = RuntimeError("disk busy")
    out = _patched(w, gcp_service._run_gce_portainer_sync, P, "", "n", "img",
                   region=REGION, data_disk_name="pd-1")
    assert out["zone"] == "us-central1-b"

    w = _World()
    w.insert_errors["us-central1-a"] = _capacity_error()
    try:
        _patched(w, gcp_service._run_gce_portainer_sync, P, "", "n", "img",
                 region=REGION, zones=("us-central1-a",))
    except RuntimeError as e:
        assert "ZONE_RESOURCE_POOL_EXHAUSTED" in str(e)
    else:
        raise AssertionError("expected the last zone's error")

    try:
        _patched(w, gcp_service._run_gce_portainer_sync, P, "", "n", "img",
                 region=REGION, zones=())
    except gcp_service.GCPError as e:
        assert "No available zone" in str(e)
    else:
        raise AssertionError("expected GCPError with no candidate zones")


def test_an_existing_data_disk_pins_the_zone_and_marks_the_state_reused():
    w = _World()
    w.disks[("us-east1-c", "pd-1")] = types.SimpleNamespace(
        name="pd-1", size_gb=10, self_link="zones/us-east1-c/disks/pd-1")
    out = _patched(w, gcp_service._run_gce_portainer_sync, P, "us-central1-a", "n", "img",
                   region=REGION, data_disk_name="pd-1")
    assert out["zone"] == "us-east1-c" and out["data_disk_reused"] is True
    assert not [c for c in w.calls if c[0] == "zones"], "the zone fallback must not run"


def test_a_stopped_node_is_started_and_reused():
    w = _World()
    w.instances[("us-central1-a", "n")] = types.SimpleNamespace(
        name="n", status="TERMINATED", self_link="sl", ext="203.0.113.9", int_="10.0.0.9")
    out = _patched(w, gcp_service._run_gce_portainer_sync, P, "us-central1-a", "n", "img",
                   create_external_ip=False, data_disk_name="pd-1")
    assert out["reused"] is True and out["status"] == "RUNNING"
    assert out["external_ip"] == "" and out["url"] == ""
    assert out["data_disk_reused"] is True
    assert ("vm.start", "us-central1-a", "n") in w.calls and not w.inserted


# ── Teardown, listing and the async wrappers ─────────────────────────────────────

def test_teardown_keeps_the_disk_unless_asked_and_tolerates_a_missing_vm():
    w = _World()
    w.instances[("us-central1-a", "n")] = types.SimpleNamespace(status="RUNNING")
    w.disks[("us-central1-b", "pd-1")] = types.SimpleNamespace(
        name="pd-1", size_gb=10, self_link="sl")
    w.firewalls["fw"] = object()
    _patched(w, asyncio.run, gcp_service.stop_gce_portainer(
        P, "us-central1-a", "n", delete_firewall=True, firewall_name="fw",
        data_disk_name="pd-1"))
    assert ("us-central1-b", "pd-1") in w.disks and "fw" not in w.firewalls

    # The VM is gone now (404 is not an error); this time the disk goes too, from the
    # zone it actually lives in rather than the one passed.
    _patched(w, asyncio.run, gcp_service.stop_gce_portainer(
        P, "us-central1-a", "n", data_disk_name="pd-1", delete_data_disk=True))
    assert ("disk.delete", "us-central1-b", "pd-1") in w.calls


def test_teardown_reports_a_data_disk_it_could_not_remove():
    w = _World()
    w.disks[("us-central1-b", "pd-1")] = types.SimpleNamespace(
        name="pd-1", size_gb=10, self_link="sl")
    w.disk_delete_error = RuntimeError("in use")
    try:
        _patched(w, asyncio.run, gcp_service.stop_gce_portainer(
            P, "us-central1-a", "n", data_disk_name="pd-1", delete_data_disk=True))
    except gcp_service.GCPError as e:
        assert "could not be removed" in str(e) and "us-central1-b" in str(e)
    else:
        raise AssertionError("expected GCPError")


def test_the_listing_reads_only_portainer_nodes():
    w = _World()
    nic = types.SimpleNamespace(network_i_p="10.0.0.5",
                                access_configs=[types.SimpleNamespace(nat_i_p="203.0.113.5")])
    mine = types.SimpleNamespace(name="portainer-server", labels={"purpose": "portainer"},
                                 network_interfaces=[nic], status="RUNNING",
                                 machine_type="zones/us-central1-a/machineTypes/e2-small",
                                 creation_timestamp="2026-12-14T00:00:00Z")
    other = types.SimpleNamespace(name="rancher", labels={"purpose": "rancher"})
    w.listing = [("zones/us-central1-a", types.SimpleNamespace(instances=[mine, other])),
                 ("zones/us-central1-b", types.SimpleNamespace(instances=[]))]
    rows = _patched(w, asyncio.run, gcp_service.list_gce_portainer(P))
    assert rows == [{"name": "portainer-server", "zone": "us-central1-a", "status": "RUNNING",
                     "machine_type": "e2-small", "image": "portainer/portainer-ce:2",
                     "internal_ip": "10.0.0.5", "external_ip": "203.0.113.5",
                     "url": "https://203.0.113.5:9443",
                     "created_at": "2026-12-14T00:00:00Z"}]


def test_the_async_wrappers_launch_find_and_open_through_the_patched_to_thread():
    w = _World()

    async def go():
        launched = await gcp_service.run_gce_portainer(P, "", "n", "img", region=REGION)
        opened = await gcp_service.ensure_portainer_firewall(
            P, "vpc", "portainer", ["198.51.100.0/24"], "fw")
        found = await gcp_service.find_portainer_data_disk(P, "none")
        return launched, opened, found
    launched, opened, found = _patched(w, asyncio.run, go())
    assert launched["zone"] == "us-central1-a" and opened["opened"] and found == {}


def test_the_async_wrappers_turn_unexpected_errors_into_gcp_errors():
    w = _World()
    w.listing = None   # iterating None raises TypeError inside the listing
    checks = [
        (lambda: gcp_service.list_gce_portainer(P), "Failed to list GCE Portainer"),
        (lambda: gcp_service.run_gce_portainer(P, "", "n", "img", region=REGION),
         "Failed to start GCE Portainer node"),
    ]
    w.insert_errors["us-central1-a"] = ValueError("bad request")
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
