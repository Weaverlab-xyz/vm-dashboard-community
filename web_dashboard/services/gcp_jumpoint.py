"""The BeyondTrust SRA gateway on COS-on-GCE: its container spec, launcher, teardown and listing.

The konlet container declaration for the gateway, the launcher (`run_gce_jumpoint`: reuse a live
node, otherwise pick a zone and launch, with the tunnel-pool alias range), the teardown
(`stop_gce_jumpoint`) and the node listing (`list_gce_jumpoints`), plus `_JUMPOINT_LABEL`, the
network tag the gateway VM carries. Moved out of gcp_service.py, which re-exports every name here,
so `gcp_service.run_gce_jumpoint`, `stop_gce_jumpoint`, `list_gce_jumpoints` and
`_JUMPOINT_LABEL` (what jumpoint_host_service, gcp_vm_service, ot_service, dashboard_collect and
api/containers use) resolve as before.

Nothing else in gcp_service.py calls the functions here, so every caller is in another module and
reaches them through gcp_service at call time; that is why a test that replaces
`gcp_service.list_gce_jumpoints` still takes effect. The TCP forwarder still in gcp_service.py
reads `_JUMPOINT_LABEL` at call time, through the re-export. The subnetwork helpers that sat
between these ranges (`subnetwork_network`, `_subnetwork_cidr_sync`) stay in gcp_service.py:
agent_host_service uses them too.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(the credential and compute helpers, the zone fallback, the network qualifiers, the subnetwork
CIDR lookup, the IP and image readers, `_terminate_instance_sync`, `_to_thread`, GCPError, the
logger) is looked up as `_az.NAME` AT CALL TIME, never bound with `from .gcp_service import NAME`.
Tests patch those helpers on gcp_service; a name bound at import time here would keep pointing at
the real one and the patch would silently stop reaching this code. `_az` is bound at the bottom of
the file so that either module can be imported first."""


# ── BeyondTrust SRA Jumpoint on COS-on-GCE ────────────────────────────────────
# Cloud Run Service requires the container to bind to $PORT and serve HTTP; the
# BT SRA Jumpoint is an outbound-only daemon, so Cloud Run is not viable. Use a
# small Container-Optimised-OS GCE instance instead — closest behavioural match
# to AWS ECS Fargate / Azure ACI for this purpose.

_JUMPOINT_LABEL = "bt-jumpoint"


def _jumpoint_container_spec_yaml(container_image: str, deploy_key: str) -> str:
    """Generate the gce-container-declaration metadata YAML.
    COS reads this on first boot and runs the container under containerd.

    ``securityContext.privileged: true`` is load-bearing for **protocol tunneling**:
    a BeyondTrust Jumpoint needs NET_ADMIN + NET_RAW + IPC_LOCK and access to
    /dev/net/tun. konlet only exposes the all-or-nothing ``privileged`` flag (no
    granular caps/devices), and privileged grants all of those plus host /dev
    (COS ships the tun module). Without it the jumpoint registers online but
    tunnel data times out — the same serverless limitation that rules out Cloud
    Run. A GCE COS VM is a real VM, so privileged IS permitted here."""
    import yaml
    spec = {
        "spec": {
            "containers": [{
                "name": "jumpoint",
                "image": container_image,
                "env": [{"name": "DEPLOY_KEY", "value": deploy_key}],
                "securityContext": {"privileged": True},
                "stdin": False,
                "tty": False,
            }],
            "restartPolicy": "Always",
        }
    }
    return yaml.safe_dump(spec, default_flow_style=False)


def _run_gce_jumpoint_sync(
    project_id: str,
    zone: str,
    name: str,
    container_image: str,
    deploy_key: str,
    network: str = "",
    subnetwork: str = "",
    machine_type: str = "e2-micro",
    cos_image_family: str = "cos-stable",
    create_external_ip: bool = True,
    region: str = "",
    tunnel_pool_spec: str = "",
) -> dict:
    """Launch a small COS GCE instance running the BT Jumpoint container.
    Idempotent on existence: if an instance with the same name is already
    RUNNING in the region, returns its info without re-creating.

    On a fresh launch, sibling zones in the same region are tried on
    ``ZONE_RESOURCE_POOL_EXHAUSTED`` — same as the Portainer/Rancher node launchers.
    Without it a single capacity-exhausted zone silently leaves the deployment with
    NO gateway (the ensure path is best-effort for its callers, so the error is only
    logged), and every Web Jump and tunnel that needs a broker fails."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import Conflict, NotFound

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    region = (region or (zone.rsplit("-", 1)[0] if zone else "")).strip()

    # Reuse if already present — but "reused" must mean a LIVE gateway. A name match
    # alone isn't enough: a STOPPED/TERMINATED VM was previously reported reused with a
    # dead jumpoint (no gateway for the tunnel). If it isn't RUNNING, start it — COS
    # re-runs the jumpoint container on boot — and wait for RUNNING before returning.
    #
    # Looked up REGION-wide, not in `zone` alone: with the sibling-zone fallback below
    # an earlier launch may have landed in another zone of the region, and a
    # zone-scoped get would 404 there and insert a DUPLICATE gateway (GCE names are
    # unique per zone, not per region).
    found_zone = _az._find_instance_zone_in_region(client, project_id, name, region) or zone
    try:
        if not found_zone:
            # Nothing to reuse and nowhere to look: a blank zone with no regional match
            # means this is a first launch. (A get with an empty zone is a 400, not the
            # NotFound this block is written to absorb.)
            raise NotFound("no zone to check for an existing gateway")
        existing = client.get(project=project_id, zone=found_zone, instance=name)
        status = existing.status
        if status != "RUNNING":
            _az.logger.info("GCE Jumpoint '%s' exists but status=%s — starting it for a live gateway",
                        name, status)
            try:
                start_op = client.start(project=project_id, zone=found_zone, instance=name)
                start_op.result(timeout=180)
                existing = client.get(project=project_id, zone=found_zone, instance=name)
                status = existing.status
            except Exception as start_err:
                _az.logger.warning("GCE Jumpoint '%s' start failed (status=%s): %s",
                               name, status, start_err)
        # NETWORK-TUNNEL READINESS, reported but never repaired. Unlike Azure — whose
        # NIC is a separately-updatable ARM resource — `canIpForward` is a property of
        # the GCE instance and is settable only at insert (or on a TERMINATED
        # instance). Reconciling it here would mean stopping a gateway that deploys,
        # cloud databases and k8s tunnels all share, dropping every live session, on a
        # path they call routinely. So say so loudly and leave it alone.
        nics = list(existing.network_interfaces or [])
        aliases = list(getattr(nics[0], "alias_ip_ranges", []) or []) if nics else []
        gaps = []
        if not getattr(existing, "can_ip_forward", False):
            gaps.append("canIpForward=false")
        if not aliases:
            gaps.append("no alias IP range")
        warning = ""
        if gaps:
            warning = (f"gateway '{name}' predates network-tunnel support "
                       f"({', '.join(gaps)}) — protocol tunnels are unaffected, but a "
                       f"NETWORK tunnel needs the VM recreated")
            _az.logger.warning("tunnel-pool: %s", warning)
        return {
            "name": name, "zone": found_zone, "self_link": existing.self_link,
            "status": status, "reused": True,
            # Surface the ephemeral egress IP even on reuse: the Web-Jump firewall
            # (_jumpoint_cidrs) needs it, and a reclaimed VM's IP may have changed.
            "external_ip": _az._external_ip_of(existing),
            "tunnel_pool": "" if gaps else (aliases[0].ip_cidr_range or ""),
            "tunnel_pool_warning": warning,
        }
    except NotFound:
        pass

    # Zones to try, resolved BEFORE the instance is built: the subnet self-link is
    # region-scoped, so it is qualified once against the region every candidate shares
    # (and picking a real zone here also handles a blank ``zone``).
    candidate_zones = [z for z in (_az._rancher_candidate_zones(project_id, region, zone, creds,
                                                            log_label="gateway")
                                   or [zone]) if z]
    if not candidate_zones:
        raise _az.GCPError(f"No GCE zone to launch gateway '{name}' in "
                       f"(region={region!r}, zone={zone!r})")

    instance = compute_v1.Instance()
    instance.name = name

    # Boot disk from Container-Optimised OS
    disk = compute_v1.AttachedDisk()
    disk.boot = True
    disk.auto_delete = True
    disk.initialize_params = compute_v1.AttachedDiskInitializeParams()
    disk.initialize_params.source_image = (
        f"projects/cos-cloud/global/images/family/{cos_image_family}"
    )
    disk.initialize_params.disk_size_gb = 10
    instance.disks = [disk]

    # Network
    nic = compute_v1.NetworkInterface()
    if subnetwork:
        nic.subnetwork = _az._qualify_subnetwork(subnetwork, project_id, candidate_zones[0])
    elif network:
        nic.network = _az._qualify_network(network)
    if create_external_ip:
        nic.access_configs = [compute_v1.AccessConfig(
            name="External NAT", type_="ONE_TO_ONE_NAT",
        )]

    # NETWORK-TUNNEL ADDRESS POOL — both halves are CREATE-ONLY on GCE, which is why
    # they are here and not in a reconcile step. `can_ip_forward` lets the gateway
    # emit packets whose source is a leased address rather than its own; the alias
    # range is what makes the fabric answer ARP for those addresses, without which the
    # agent rejects its own lease (`No valid ARP reply received`). Spelled as a CIDR
    # because that is what an alias range is — see services/tunnel_pool.py.
    pool_cidr = ""
    if subnetwork:
        from . import tunnel_pool as _tp
        pool_cidr = _tp.resolve_pool_cidr(
            tunnel_pool_spec,
            _az._subnetwork_cidr_sync(project_id, region, subnetwork), "gcp")
    if pool_cidr:
        instance.can_ip_forward = True
        nic.alias_ip_ranges = [compute_v1.AliasIpRange(ip_cidr_range=pool_cidr)]
        _az.logger.info("tunnel-pool: gateway '%s' network-tunnel pool = %s — this must "
                    "match Managed IP Addresses for Protocol Tunnel on the Gateway in "
                    "the Pathfinder console", name, pool_cidr)
    instance.network_interfaces = [nic]

    # COS reads gce-container-declaration on first boot and runs the container
    container_yaml = _jumpoint_container_spec_yaml(container_image, deploy_key)
    instance.metadata = compute_v1.Metadata(items=[
        compute_v1.Items(key="gce-container-declaration", value=container_yaml),
        compute_v1.Items(key="google-logging-enabled", value="true"),
    ])

    instance.labels = {"managed-by": "vm-dashboard", "purpose": _JUMPOINT_LABEL}
    # Network tag — paired with the sandbox firewall rule
    # `${prefix}-allow-ssh-from-jumpoint` (source-tags=bt-jumpoint) so the
    # Jumpoint can SSH into VMs in the user-VM subnet.
    instance.tags = compute_v1.Tags(items=[_JUMPOINT_LABEL])

    # Insert into the first candidate zone with capacity; on
    # ZONE_RESOURCE_POOL_EXHAUSTED fall through to the region's sibling zones.
    launch_zone, reused, last_err = "", False, None
    for cand in candidate_zones:
        instance.machine_type = f"zones/{cand}/machineTypes/{machine_type}"
        _az.logger.info(
            "Starting GCE COS Jumpoint '%s' in %s (image=%s, machine=%s, deploy_key_len=%d)",
            name, cand, container_image, machine_type, len(deploy_key or ""),
        )
        try:
            op = client.insert(project=project_id, zone=cand, instance_resource=instance)
            op.result(timeout=300)
            launch_zone = cand
            break
        except Conflict:
            # Lost a find-or-create race: another worker replica created this instance
            # between our get() above and this insert. GCE instance names are unique per
            # zone, so a 409 means the thing we wanted now exists — which is success, not
            # failure. Returning it (rather than raising into the caller's blanket except,
            # which would yield None) matters because the shared host is ref-counted on
            # jumpoint_host_id: a caller that got None would record no reference and let
            # the host be reclaimed while it still needed it.
            _az.logger.info("GCE Jumpoint '%s' was created concurrently — reusing it", name)
            launch_zone, reused = cand, True
            break
        except Exception as e:
            if _az._should_try_next_zone(e) and cand != candidate_zones[-1]:
                _az.logger.warning("Gateway zone %s could not take the instance (%s) — trying "
                               "the next zone in %s", cand, e, region)
                last_err = e
                continue
            raise
    if not launch_zone:
        raise _az.GCPError(f"Failed to launch gateway '{name}' in region '{region}': {last_err}")

    # Re-fetched after the insert (or after losing the race), so both the status and
    # the egress IP describe whichever instance actually exists now.
    info = client.get(project=project_id, zone=launch_zone, instance=name)
    return {
        "name": name, "zone": launch_zone, "self_link": info.self_link,
        "status": info.status, "reused": reused,
        # The Web-Jump firewall (_jumpoint_cidrs) whitelists this /32 so the Jumpoint
        # host can reach a source-restricted Rancher/Portainer node.
        "external_ip": _az._external_ip_of(info),
        # Blank when we lost the race (that instance was built by whoever won, and
        # may or may not carry a pool) — read back rather than assumed.
        "tunnel_pool": ("" if reused else pool_cidr),
        "tunnel_pool_warning": "",
    }


async def run_gce_jumpoint(
    project_id: str,
    zone: str,
    name: str,
    container_image: str,
    deploy_key: str,
    network: str = "",
    subnetwork: str = "",
    machine_type: str = "e2-micro",
    create_external_ip: bool = True,
    region: str = "",
    tunnel_pool_spec: str = "",
) -> dict:
    """Async wrapper for _run_gce_jumpoint_sync.

    ``tunnel_pool_spec`` is the network-tunnel alias range: blank derives one from the
    gateway's subnetwork, an explicit CIDR pins it, and ``"off"`` disables it — which
    is what a PER-VM paired gateway must pass, since every gateway in one subnetwork
    would otherwise derive the same range and GCE refuses overlapping alias ranges.
    """
    try:
        return await _az._to_thread(
            _run_gce_jumpoint_sync,
            project_id, zone, name, container_image, deploy_key,
            network, subnetwork, machine_type, "cos-stable", create_external_ip,
            region, tunnel_pool_spec,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to start GCE Jumpoint '{name}': {e}") from e


async def stop_gce_jumpoint(project_id: str, zone: str, name: str) -> None:
    """Delete the GCE Jumpoint instance. Quiet no-op if it doesn't exist."""
    try:
        await _az._to_thread(_az._terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        # NotFound is benign; log everything else
        msg = str(e)
        if "404" in msg or "not found" in msg.lower():
            return
        raise _az.GCPError(f"Failed to stop GCE Jumpoint '{name}': {e}") from e


def _list_gce_jumpoints_sync(project_id: str) -> list[dict]:
    """List Jumpoint COS instances across all zones (labels.purpose=bt-jumpoint).
    Aggregated list because each Jumpoint follows its paired VM's deploy zone."""
    _az._require_compute()
    from google.cloud import compute_v1

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    request = compute_v1.AggregatedListInstancesRequest(
        project=project_id,
        filter=f'labels.purpose = "{_JUMPOINT_LABEL}"',
    )

    results = []
    for zone_path, scoped in client.aggregated_list(request=request):
        for inst in (scoped.instances or []):
            labels = dict(inst.labels) if inst.labels else {}
            if labels.get("purpose") != _JUMPOINT_LABEL:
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


async def list_gce_jumpoints(project_id: str) -> list[dict]:
    """List the BT Jumpoint container instances (COS on GCE) in the project."""
    try:
        return await _az._to_thread(_list_gce_jumpoints_sync, project_id)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to list GCE Jumpoint instances: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
