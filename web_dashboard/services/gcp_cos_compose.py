"""Container-Optimized OS workloads on GCE: the on-demand TCP forwarder and generic Docker Compose.

The socat forwarder that gives Entitle a reachable address for a private database
(`run_gce_db_forwarder`, `stop_gce_db_forwarder`), and the generic Docker Compose deploy onto a COS
instance with its listing (`deploy_compose_gce`, `list_gce_compose`). Both run their containers
through konlet's gce-container-declaration. Moved out of gcp_service.py, which re-exports every
name here, so `gcp_service.run_gce_db_forwarder`, `deploy_compose_gce` and `list_gce_compose`
(what entitle_db_proxy_service, dashboard_collect and api/containers call) resolve as before.

Nothing else in gcp_service.py calls anything here, so every caller is in another module and
reaches these through gcp_service at call time; that is why a test that replaces
`gcp_service.list_gce_compose` still takes effect. The firewall primitives that sat between the
two ranges (`ensure_firewall_rule`, `ensure_segmentation_rule`, `delete_firewall_rule`) and the
egress primitives stay in gcp_service.py: ot_service, aws_service, entitle_db_proxy_service,
gcp_nat_service and gcp_vm_service call them.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(the credential and compute helpers, the network qualifiers, `_container_image_from_metadata`,
`_terminate_instance_sync`, the gateway's network tag `_JUMPOINT_LABEL`, `_to_thread`, GCPError,
the logger) is looked up as `_az.NAME` AT CALL TIME, never bound with
`from .gcp_service import NAME`. Tests patch those helpers on gcp_service; a name bound at import
time here would keep pointing at the real one and the patch would silently stop reaching this
code. `_az` is bound at the bottom of the file so that either module can be imported first."""


# ── On-demand TCP forwarder (COS-on-GCE) for Entitle DB reachability ──────────
# A private Cloud SQL instance's PSA IP is reachable ONLY from the sandbox VPC,
# and GCP VPC peering is non-transitive — so the Entitle agent (in its own GKE
# VPC, one peering hop away) can't route to it. This runs a tiny socat relay in
# the sandbox VPC that the agent CAN reach over the GKE↔sandbox peering; socat
# forwards to the Cloud SQL private IP. Driven by entitle_db_proxy_service.

_DB_FORWARDER_LABEL = "bt-db-forwarder"


def _socat_container_spec_yaml(image: str, listen_port: int,
                               target_host: str, target_port: int) -> str:
    """gce-container-declaration YAML for a one-container socat TCP relay
    (``listen_port`` → ``target_host:target_port``). COS containers share the host
    network, so the listener binds the VM's NIC directly. socat is transparent L4 —
    the DB negotiates TLS/auth end-to-end with the client through it, so no protocol
    handling is needed here."""
    import yaml
    spec = {
        "spec": {
            "containers": [{
                "name": "socat",
                "image": image,
                # image ENTRYPOINT is `socat`; args become its CMD.
                "args": [
                    "-dd",
                    f"TCP-LISTEN:{listen_port},fork,reuseaddr",
                    f"TCP:{target_host}:{target_port}",
                ],
                "stdin": False,
                "tty": False,
            }],
            "restartPolicy": "Always",
        }
    }
    return yaml.safe_dump(spec, default_flow_style=False)


def _run_gce_db_forwarder_sync(
    project_id: str, zone: str, name: str,
    listen_port: int, target_host: str, target_port: int, image: str,
    network: str = "", subnetwork: str = "", machine_type: str = "e2-micro",
    cos_image_family: str = "cos-stable", create_external_ip: bool = True,
) -> dict:
    """Launch (or reuse) a small COS GCE instance running a socat TCP relay to a
    private DB. Idempotent on name; returns the instance's internal IP so the caller
    can point Entitle's connection host at it. Tags: ``bt-jumpoint`` (inherits the
    sandbox egress-allow to the Cloud SQL PSA range) + ``bt-db-forwarder`` (target of
    the runtime ingress rule from the GKE agent)."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)

    def _internal_ip(info) -> str:
        for nic in info.network_interfaces:
            if nic.network_i_p:
                return nic.network_i_p
        return ""

    # Reuse a RUNNING relay; start a stopped one (COS re-runs the container on boot).
    try:
        existing = client.get(project=project_id, zone=zone, instance=name)
        if existing.status != "RUNNING":
            try:
                client.start(project=project_id, zone=zone, instance=name).result(timeout=180)
                existing = client.get(project=project_id, zone=zone, instance=name)
            except Exception as start_err:
                _az.logger.warning("db-forwarder '%s' start failed (status=%s): %s",
                               name, existing.status, start_err)
        return {"name": name, "zone": zone, "internal_ip": _internal_ip(existing),
                "status": existing.status, "reused": True}
    except NotFound:
        pass

    instance = compute_v1.Instance()
    instance.name = name
    instance.machine_type = f"zones/{zone}/machineTypes/{machine_type}"

    disk = compute_v1.AttachedDisk()
    disk.boot = True
    disk.auto_delete = True
    disk.initialize_params = compute_v1.AttachedDiskInitializeParams()
    disk.initialize_params.source_image = (
        f"projects/cos-cloud/global/images/family/{cos_image_family}")
    disk.initialize_params.disk_size_gb = 10
    instance.disks = [disk]

    nic = compute_v1.NetworkInterface()
    if subnetwork:
        nic.subnetwork = _az._qualify_subnetwork(subnetwork, project_id, zone)
    elif network:
        nic.network = _az._qualify_network(network)
    if create_external_ip:
        nic.access_configs = [compute_v1.AccessConfig(
            name="External NAT", type_="ONE_TO_ONE_NAT")]
    instance.network_interfaces = [nic]

    instance.metadata = compute_v1.Metadata(items=[
        compute_v1.Items(key="gce-container-declaration",
                         value=_socat_container_spec_yaml(image, listen_port, target_host, target_port)),
        compute_v1.Items(key="google-logging-enabled", value="true"),
    ])
    instance.labels = {"managed-by": "vm-dashboard", "purpose": _DB_FORWARDER_LABEL}
    instance.tags = compute_v1.Tags(items=[_az._JUMPOINT_LABEL, _DB_FORWARDER_LABEL])

    _az.logger.info("Starting GCE socat db-forwarder '%s' in %s (%s → %s:%s, image=%s)",
                name, zone, listen_port, target_host, target_port, image)
    client.insert(project=project_id, zone=zone, instance_resource=instance).result(timeout=300)
    info = client.get(project=project_id, zone=zone, instance=name)
    return {"name": name, "zone": zone, "internal_ip": _internal_ip(info),
            "status": info.status, "reused": False}


async def run_gce_db_forwarder(
    project_id: str, zone: str, name: str,
    listen_port: int, target_host: str, target_port: int, image: str,
    network: str = "", subnetwork: str = "", machine_type: str = "e2-micro",
    create_external_ip: bool = True,
) -> dict:
    """Async wrapper for :func:`_run_gce_db_forwarder_sync`."""
    try:
        return await _az._to_thread(
            _run_gce_db_forwarder_sync, project_id, zone, name,
            listen_port, target_host, target_port, image,
            network, subnetwork, machine_type, "cos-stable", create_external_ip)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to start GCE db-forwarder '{name}': {e}") from e


async def stop_gce_db_forwarder(project_id: str, zone: str, name: str) -> None:
    """Delete the forwarder instance. Quiet no-op if it doesn't exist."""
    try:
        await _az._to_thread(_az._terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        msg = str(e)
        if "404" in msg or "not found" in msg.lower():
            return
        raise _az.GCPError(f"Failed to stop GCE db-forwarder '{name}': {e}") from e


# ── Generic Docker Compose → GCE Container-Optimized OS instance ──────────────
# Cloud Run Jobs are single-container, so multi-service compose runs on a COS
# GCE instance via the gce-container-declaration konlet spec (same mechanism as
# the Jumpoint, generalized to N containers).

_COMPOSE_LABEL = "compose"

# konlet exposes a single instance-level restart policy.
_GCE_RESTART_MAP = {
    "always": "Always",
    "unless-stopped": "Always",
    "on-failure": "OnFailure",
    "no": "Never",
}


def _compose_container_spec_yaml(services: list) -> str:
    """Build the gce-container-declaration YAML for a parsed compose spec.

    COS containers share the VM's host network, so compose port mappings aren't
    expressed here — reachability is governed by the instance's firewall tags.
    konlet maps `command` → image ENTRYPOINT and `args` → image CMD, so compose
    `entrypoint` becomes konlet `command` and compose `command` becomes `args`."""
    import yaml
    containers = []
    restart_policy = "Always"
    for svc in services:
        c: dict = {"name": svc.name, "image": svc.image, "stdin": False, "tty": False}
        if svc.entrypoint:
            c["command"] = list(svc.entrypoint)
        if svc.command:
            c["args"] = list(svc.command)
        if svc.env:
            c["env"] = [{"name": k, "value": v} for k, v in svc.env]
        containers.append(c)
        if svc.restart:
            restart_policy = _GCE_RESTART_MAP.get(svc.restart, restart_policy)
    spec = {"spec": {"containers": containers, "restartPolicy": restart_policy}}
    return yaml.safe_dump(spec, default_flow_style=False)


def _deploy_compose_gce_sync(
    project_id: str,
    zone: str,
    name: str,
    services: list,
    machine_type: str = "e2-small",
    network: str = "",
    subnetwork: str = "",
    create_external_ip: bool = False,
    cos_image_family: str = "cos-stable",
) -> dict:
    """Launch a COS GCE instance running all compose services as containers."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)

    try:
        client.get(project=project_id, zone=zone, instance=name)
        raise _az.GCPError(f"A GCE instance named '{name}' already exists in {zone}.")
    except NotFound:
        pass

    instance = compute_v1.Instance()
    instance.name = name
    instance.machine_type = f"zones/{zone}/machineTypes/{machine_type}"

    disk = compute_v1.AttachedDisk()
    disk.boot = True
    disk.auto_delete = True
    disk.initialize_params = compute_v1.AttachedDiskInitializeParams()
    disk.initialize_params.source_image = (
        f"projects/cos-cloud/global/images/family/{cos_image_family}"
    )
    disk.initialize_params.disk_size_gb = 10
    instance.disks = [disk]

    nic = compute_v1.NetworkInterface()
    if subnetwork:
        nic.subnetwork = _az._qualify_subnetwork(subnetwork, project_id, zone)
    elif network:
        nic.network = _az._qualify_network(network)
    if create_external_ip:
        nic.access_configs = [compute_v1.AccessConfig(
            name="External NAT", type_="ONE_TO_ONE_NAT",
        )]
    instance.network_interfaces = [nic]

    container_yaml = _compose_container_spec_yaml(services)
    instance.metadata = compute_v1.Metadata(items=[
        compute_v1.Items(key="gce-container-declaration", value=container_yaml),
        compute_v1.Items(key="google-logging-enabled", value="true"),
    ])
    instance.labels = {"managed-by": "vm-dashboard", "purpose": _COMPOSE_LABEL}

    _az.logger.info(
        "GCE compose: creating COS instance '%s' in %s (%d services, machine=%s)",
        name, zone, len(services), machine_type,
    )
    op = client.insert(project=project_id, zone=zone, instance_resource=instance)
    op.result(timeout=300)

    info = client.get(project=project_id, zone=zone, instance=name)
    return {
        "name": name, "zone": zone, "self_link": info.self_link,
        "status": info.status, "containers": [s.name for s in services],
    }


async def deploy_compose_gce(
    project_id: str,
    zone: str,
    name: str,
    services: list,
    machine_type: str = "e2-small",
    network: str = "",
    subnetwork: str = "",
    create_external_ip: bool = False,
) -> dict:
    """Deploy a parsed compose spec to a new COS GCE instance."""
    try:
        return await _az._to_thread(
            _deploy_compose_gce_sync,
            project_id, zone, name, services, machine_type,
            network, subnetwork, create_external_ip, "cos-stable",
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to deploy compose to GCE: {e}") from e


def _list_gce_compose_sync(project_id: str) -> list[dict]:
    """List compose COS instances across all zones (labels.purpose=compose)."""
    _az._require_compute()
    from google.cloud import compute_v1

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    request = compute_v1.AggregatedListInstancesRequest(
        project=project_id,
        filter=f'labels.purpose = "{_COMPOSE_LABEL}"',
    )
    results = []
    for zone_path, scoped in client.aggregated_list(request=request):
        for inst in (scoped.instances or []):
            labels = dict(inst.labels) if inst.labels else {}
            if labels.get("purpose") != _COMPOSE_LABEL:
                continue
            internal_ip = ""
            external_ip = ""
            for nic in inst.network_interfaces:
                internal_ip = nic.network_i_p or internal_ip
                for ac in nic.access_configs:
                    if ac.nat_i_p:
                        external_ip = ac.nat_i_p
            results.append({
                "name":         inst.name,
                "zone":         zone_path.split("/")[-1],
                "status":       inst.status,
                "machine_type": inst.machine_type.split("/")[-1] if inst.machine_type else "",
                "image":        _az._container_image_from_metadata(inst),
                "internal_ip":  internal_ip,
                "external_ip":  external_ip,
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_compose(project_id: str) -> list[dict]:
    """List the compose container instances (COS on GCE) in the project."""
    try:
        return await _az._to_thread(_list_gce_compose_sync, project_id)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to list GCE compose instances: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
