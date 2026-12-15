"""Rancher management node on COS-on-GCE: the launcher, its firewalls, its teardown and its listing.

The privileged container spec konlet runs, the source-restricted management firewall and the
optional ACME HTTP-01 rule beside it, the launcher (`run_gce_rancher`), the teardown
(`stop_gce_rancher`) and the node listing (`list_gce_rancher`). Moved out of gcp_service.py,
which re-exports every name here, so `gcp_service.run_gce_rancher`, `stop_gce_rancher`,
`ensure_rancher_firewall` and `list_gce_rancher` (what rancher_node_service, rancher_service,
k8s_service and managed_node_service call) resolve as before.

Nothing else in gcp_service.py calls anything here, so every caller is in another module and
reaches these through gcp_service at call time. The zone-fallback helpers that sat in the same
section (`_rancher_candidate_zones`, `_should_try_next_zone`, `_external_ip_of`,
`_internal_ip_of` and the rest) stay in gcp_service.py: the Portainer, gateway and instance
launchers use them too.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(the credential and compute helpers, the zone fallback, the IP readers,
`_container_image_from_metadata`, `_terminate_instance_sync`, `_to_thread`, GCPError, the logger)
is looked up as `_az.NAME` AT CALL TIME, never bound with `from .gcp_service import NAME`. Tests
patch those helpers on gcp_service; a name bound at import time here would keep pointing at the
real one and the patch would silently stop reaching this code. `_az` is bound at the bottom of the
file so that either module can be imported first."""


# ── Rancher management node on COS-on-GCE ─────────────────────────────────────
# The central Rancher server runs as a SINGLE privileged container on a COS GCE
# VM with a PUBLIC (source-restricted) IP — the same konlet mechanism as the
# Jumpoint above, and the direct analogue of Rancher's single-node docker
# install (`docker run -d --privileged -p 80:80 -p 443:443 rancher/rancher`).
# Privileged is required for Rancher's embedded components; COS runs the
# container on the HOST network, so 80/443 bind on the VM and reachability is
# governed by the firewall (see _ensure_rancher_firewall_sync). The node is
# EPHEMERAL: the boot disk auto-deletes and the IP is ephemeral, so a delete
# wipes state — acceptable for the disposable-lab posture.

_RANCHER_LABEL = "rancher"

# Shared-core / <4 GB machine types Rancher will OOM on. Best-effort guard; not
# exhaustive (custom types etc.), but catches the common footguns.
_RANCHER_TOO_SMALL = {"e2-micro", "e2-small", "f1-micro", "g1-small", "e2-highcpu-2"}


def _rancher_container_spec_yaml(container_image: str, bootstrap_password: str,
                                 container_args: tuple = ()) -> str:
    """Generate the gce-container-declaration konlet YAML for the Rancher server.

    ``securityContext.privileged: true`` mirrors the single-node docker install's
    ``--privileged``. No port block is needed: COS runs the container on the host
    network, so Rancher binds host 80/443 directly (firewall-governed). The
    bootstrap password is injected as ``CATTLE_BOOTSTRAP_PASSWORD`` (Rancher 2.6+
    first-run admin password)."""
    import yaml
    container = {
        "name": "rancher",
        "image": container_image,
        "env": [{"name": "CATTLE_BOOTSTRAP_PASSWORD", "value": bootstrap_password}],
        "securityContext": {"privileged": True},
        "stdin": False,
        "tty": False,
    }
    # konlet's "args" are the container's ARGS, not its entrypoint -- the same
    # position docker gives everything after the image name, which is where
    # --acme-domain goes. Omitted entirely when empty so the declaration stays
    # byte-identical for nodes that do not use it.
    if container_args:
        container["args"] = [str(a) for a in container_args]
    spec = {"spec": {"containers": [container], "restartPolicy": "Always"}}
    return yaml.safe_dump(spec, default_flow_style=False)


def _ensure_acme_firewall_sync(client, compute_v1, NotFound, project_id: str,
                               network: str, tag: str, name: str, wanted: bool) -> None:
    """Get-or-create/delete the port-80-from-anywhere rule an ACME HTTP-01 challenge
    needs. Idempotent and self-removing, so it tracks the ACME setting rather than
    latching open once someone tries a certificate."""
    if not wanted:
        try:
            client.delete(project=project_id, firewall=name).result(timeout=60)
            _az.logger.info("ACME challenge firewall '%s' deleted (ACME is off)", name)
        except NotFound:
            pass
        return

    fw = compute_v1.Firewall()
    fw.name = name
    fw.network = network if "/" in network else f"global/networks/{network or 'default'}"
    fw.direction = "INGRESS"
    fw.allowed = [compute_v1.Allowed(I_p_protocol="tcp", ports=["80"])]
    fw.source_ranges = ["0.0.0.0/0"]
    fw.target_tags = [tag]
    try:
        client.get(project=project_id, firewall=name)
        client.patch(project=project_id, firewall=name, firewall_resource=fw).result(timeout=60)
    except NotFound:
        client.insert(project=project_id, firewall_resource=fw).result(timeout=60)
    _az.logger.info("ACME challenge firewall '%s' in place (tcp 80 from 0.0.0.0/0, tag=%s)", name, tag)


def _ensure_rancher_firewall_sync(
    project_id: str,
    network: str,
    tag: str,
    source_cidrs: list[str],
    name: str,
    acme_open: bool = False,
) -> dict:
    """Get-or-create/patch a source-restricted INGRESS firewall (tcp 80/443)
    scoped to the Rancher VM's network ``tag``. Idempotent: patches source_ranges
    on an existing rule so CIDR edits in Settings take effect on redeploy.

    Fail-closed: an EMPTY ``source_cidrs`` opens nothing — if a rule by this name
    already exists it is DELETED (removing CIDRs closes the node). The caller
    (rancher_node_service) decides whether an empty list means "closed" or
    (with gcp_rancher_allow_open) ["0.0.0.0/0"]."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)

    # The ACME challenge is its own rule: Let's Encrypt validates HTTP-01 from
    # addresses it does not publish, so port 80 cannot be source-restricted — but 443
    # still must be, and one rule cannot carry two source sets. Converged before the
    # fail-closed return below so that turning ACME off removes it even on a node
    # whose management rule is being closed at the same time.
    _ensure_acme_firewall_sync(client, compute_v1, NotFound, project_id,
                               network, tag, f"{name}-acme", acme_open)

    if not source_cidrs:
        # Fail closed — ensure no rule is left open.
        try:
            op = client.delete(project=project_id, firewall=name)
            op.result(timeout=60)
            _az.logger.warning("Rancher firewall '%s' deleted — no allowed source CIDRs (node is unreachable)", name)
        except NotFound:
            pass
        return {"name": name, "opened": False, "acme_open": bool(acme_open)}

    fw = compute_v1.Firewall()
    fw.name = name
    fw.network = network if "/" in network else f"global/networks/{network or 'default'}"
    fw.direction = "INGRESS"
    fw.allowed = [compute_v1.Allowed(I_p_protocol="tcp", ports=["80", "443"])]
    fw.source_ranges = list(source_cidrs)
    fw.target_tags = [tag]

    try:
        client.get(project=project_id, firewall=name)
        op = client.patch(project=project_id, firewall=name, firewall_resource=fw)
        op.result(timeout=60)
        created = False
    except NotFound:
        op = client.insert(project=project_id, firewall_resource=fw)
        op.result(timeout=60)
        created = True
    _az.logger.info("Rancher firewall '%s' %s (tcp 80/443, sources=%s, tag=%s)",
                name, "created" if created else "updated", source_cidrs, tag)
    return {"name": name, "opened": True, "created": created,
            "acme_open": bool(acme_open)}


def _delete_rancher_firewall_sync(project_id: str, name: str) -> None:
    """Delete the Rancher ingress firewall rules (quiet no-op if absent).

    Both of them: the ACME challenge rule is a sibling of the management rule, and
    leaving it behind would keep port 80 open to the world against a network tag that
    a later node reuses.
    """
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound
    creds = _az._gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)
    for fw_name in (name, f"{name}-acme"):
        try:
            op = client.delete(project=project_id, firewall=fw_name)
            op.result(timeout=60)
        except NotFound:
            pass


def _run_gce_rancher_sync(
    project_id: str,
    zone: str,
    name: str,
    container_image: str,
    bootstrap_password: str,
    network: str = "",
    subnetwork: str = "",
    machine_type: str = "e2-medium",
    boot_disk_gb: int = 30,
    network_tag: str = "rancher",
    cos_image_family: str = "cos-stable",
    create_external_ip: bool = True,
    region: str = "",
    container_args: tuple = (),
) -> dict:
    """Launch (or reuse) a COS GCE instance running the Rancher server container.
    Idempotent on existence: a RUNNING same-named VM is returned as-is; a stopped
    one is started (COS re-runs the container on boot). Returns the public IP +
    derived https URL so the caller can pin server-url and bootstrap.

    ``zone`` may be blank — the launcher then auto-picks a valid zone in ``region``
    (falling back to ``region_of(zone)`` when only a zone is given). On a fresh
    launch it tries sibling zones in the same region on ``ZONE_RESOURCE_POOL_EXHAUSTED``
    so a single capacity-exhausted zone doesn't fail the deploy."""
    if machine_type in _RANCHER_TOO_SMALL:
        raise _az.GCPError(
            f"machine_type '{machine_type}' has <4 GB RAM — Rancher will OOM. "
            f"Use e2-medium (4 GB) or larger.")
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    region = (region or (zone.rsplit("-", 1)[0] if zone else "")).strip()

    # Reuse a LIVE node when an exact zone is known. As with the Jumpoint, a name
    # match isn't enough — a stopped VM has no Rancher listening, so start it and
    # wait for RUNNING. (Skipped for a blank zone: a fresh launch has nothing to
    # reuse, and the caller relocates any node that lives in a different region.)
    if zone:
        try:
            existing = client.get(project=project_id, zone=zone, instance=name)
            status = existing.status
            if status != "RUNNING":
                _az.logger.info("GCE Rancher '%s' exists but status=%s — starting it", name, status)
                try:
                    start_op = client.start(project=project_id, zone=zone, instance=name)
                    start_op.result(timeout=180)
                    existing = client.get(project=project_id, zone=zone, instance=name)
                    status = existing.status
                except Exception as start_err:
                    _az.logger.warning("GCE Rancher '%s' start failed (status=%s): %s", name, status, start_err)
            external_ip = _az._external_ip_of(existing) if create_external_ip else ""
            return {
                "name": name, "zone": zone, "self_link": existing.self_link,
                "status": status, "external_ip": external_ip,
                "internal_ip": _az._internal_ip_of(existing),
                "url": f"https://{external_ip}" if external_ip else "", "reused": True,
            }
        except NotFound:
            pass

    candidate_zones = _az._rancher_candidate_zones(project_id, region, zone, creds)
    if not candidate_zones:
        raise _az.GCPError(
            f"No available zone found in region '{region or '(unknown)'}' for the "
            f"Rancher node — check the region has a configured subnet and UP zones.")

    instance = compute_v1.Instance()
    instance.name = name

    # Boot disk from Container-Optimised OS. Ephemeral: auto_delete=True — a VM
    # delete discards /var/lib/rancher (state), matching the disposable posture.
    disk = compute_v1.AttachedDisk()
    disk.boot = True
    disk.auto_delete = True
    disk.initialize_params = compute_v1.AttachedDiskInitializeParams()
    disk.initialize_params.source_image = (
        f"projects/cos-cloud/global/images/family/{cos_image_family}"
    )
    disk.initialize_params.disk_size_gb = boot_disk_gb
    instance.disks = [disk]

    nic = compute_v1.NetworkInterface()
    # GCE's networkInterfaces fields want partial/full self-links, not bare names
    # (the sandbox emits bare names like 'dashboard-sandbox-vpc'). Normalize them
    # so a custom-mode VPC lands in a valid subnetwork instead of failing with
    # "URL is malformed" — mirrors _ensure_rancher_firewall_sync's network ref.
    # The subnet is region-scoped and every candidate zone shares one region, so
    # this is computed once.
    if subnetwork:
        if "/" in subnetwork:
            nic.subnetwork = subnetwork
        else:
            nic.subnetwork = f"projects/{project_id}/regions/{region}/subnetworks/{subnetwork}"
    elif network:
        nic.network = network if "/" in network else f"global/networks/{network}"
    if create_external_ip:
        nic.access_configs = [compute_v1.AccessConfig(
            name="External NAT", type_="ONE_TO_ONE_NAT",
        )]
    instance.network_interfaces = [nic]

    container_yaml = _rancher_container_spec_yaml(container_image, bootstrap_password,
                                                  container_args)
    instance.metadata = compute_v1.Metadata(items=[
        compute_v1.Items(key="gce-container-declaration", value=container_yaml),
        compute_v1.Items(key="google-logging-enabled", value="true"),
    ])
    instance.labels = {"managed-by": "vm-dashboard", "purpose": _RANCHER_LABEL}
    instance.tags = compute_v1.Tags(items=[network_tag])

    # Insert into the first candidate zone with capacity; on
    # ZONE_RESOURCE_POOL_EXHAUSTED fall through to the region's sibling zones.
    launch_zone = ""
    last_err = None
    for cand in candidate_zones:
        instance.machine_type = f"zones/{cand}/machineTypes/{machine_type}"
        _az.logger.info("Starting GCE COS Rancher '%s' in %s (image=%s, machine=%s)",
                    name, cand, container_image, machine_type)
        try:
            op = client.insert(project=project_id, zone=cand, instance_resource=instance)
            op.result(timeout=300)
            launch_zone = cand
            break
        except Exception as e:
            if _az._should_try_next_zone(e) and cand != candidate_zones[-1]:
                _az.logger.warning("Rancher zone %s could not take the instance (%s) — trying "
                               "the next zone in %s", cand, e, region)
                last_err = e
                continue
            raise
    if not launch_zone:
        raise _az.GCPError(f"Failed to launch Rancher node in region '{region}': {last_err}")

    info = client.get(project=project_id, zone=launch_zone, instance=name)
    external_ip = _az._external_ip_of(info) if create_external_ip else ""
    return {
        "name": name, "zone": launch_zone, "self_link": info.self_link,
        "status": info.status, "external_ip": external_ip,
        "internal_ip": _az._internal_ip_of(info),
        "url": f"https://{external_ip}" if external_ip else "", "reused": False,
    }


async def run_gce_rancher(
    project_id: str,
    zone: str,
    name: str,
    container_image: str,
    bootstrap_password: str,
    network: str = "",
    subnetwork: str = "",
    machine_type: str = "e2-medium",
    boot_disk_gb: int = 30,
    network_tag: str = "rancher",
    create_external_ip: bool = True,
    region: str = "",
    container_args: tuple = (),
) -> dict:
    """Async wrapper for _run_gce_rancher_sync."""
    try:
        return await _az._to_thread(
            _run_gce_rancher_sync,
            project_id, zone, name, container_image, bootstrap_password,
            network, subnetwork, machine_type, boot_disk_gb, network_tag,
            "cos-stable", create_external_ip, region, container_args,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to start GCE Rancher node '{name}': {e}") from e


async def ensure_rancher_firewall(project_id: str, network: str, tag: str,
                                  source_cidrs: list[str], name: str,
                                  *, acme_open: bool = False) -> dict:
    """Async wrapper for _ensure_rancher_firewall_sync."""
    try:
        return await _az._to_thread(
            _ensure_rancher_firewall_sync, project_id, network, tag, source_cidrs, name,
            acme_open)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to configure Rancher firewall '{name}': {e}") from e


async def stop_gce_rancher(project_id: str, zone: str, name: str, *,
                           delete_firewall: bool = False, firewall_name: str = "") -> None:
    """Delete the Rancher node VM (quiet no-op if absent). Optionally delete its
    ingress firewall rule too."""
    try:
        await _az._to_thread(_az._terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        msg = str(e)
        if not ("404" in msg or "not found" in msg.lower()):
            raise _az.GCPError(f"Failed to stop GCE Rancher node '{name}': {e}") from e
    if delete_firewall and firewall_name:
        try:
            await _az._to_thread(_delete_rancher_firewall_sync, project_id, firewall_name)
        except Exception as e:
            _az.logger.warning("Rancher firewall '%s' delete failed (continuing): %s", firewall_name, e)


def _list_gce_rancher_sync(project_id: str) -> list[dict]:
    """List Rancher node COS instances across zones (labels.purpose=rancher)."""
    _az._require_compute()
    from google.cloud import compute_v1

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    request = compute_v1.AggregatedListInstancesRequest(
        project=project_id,
        filter=f'labels.purpose = "{_RANCHER_LABEL}"',
    )
    results = []
    for zone_path, scoped in client.aggregated_list(request=request):
        for inst in (scoped.instances or []):
            labels = dict(inst.labels) if inst.labels else {}
            if labels.get("purpose") != _RANCHER_LABEL:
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
                "url":          f"https://{external_ip}" if external_ip else "",
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_rancher(project_id: str) -> list[dict]:
    """List the Rancher management-node container instances (COS on GCE)."""
    try:
        return await _az._to_thread(_list_gce_rancher_sync, project_id)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to list GCE Rancher node instances: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
