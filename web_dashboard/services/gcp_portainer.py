"""Portainer CE server on COS-on-GCE: the launcher, its data disk, its firewall and its listing.

The container spec konlet runs, the firewall rule for the Portainer ports, the optional data disk
that outlives the VM (find, ensure, delete), the launcher (`run_gce_portainer`), the teardown
(`stop_gce_portainer`) and the node listing (`list_gce_portainer`). Moved out of gcp_service.py,
which re-exports every name here, so `gcp_service.run_gce_portainer`, `stop_gce_portainer`,
`find_portainer_data_disk`, `ensure_portainer_firewall`, `_ensure_portainer_firewall_sync` and
`list_gce_portainer` (what portainer_node_service, portainer_edge_service and managed_node_service
call) resolve as before.

Nothing else in gcp_service.py calls anything here, so every caller is in another module and
reaches these through gcp_service at call time; that is why a test that replaces
`gcp_service.list_gce_portainer` still takes effect. The generic startup-node launcher
(`run_gce_startup_node`, which agent_host_service uses) sat in the same section but stays in
gcp_service.py, as do the zone-fallback helpers and `_terminate_instance_sync`, which the
Rancher and gateway launchers share.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(the credential and compute helpers, the zone fallback, `_container_image_from_metadata`,
`_terminate_instance_sync`, `_to_thread`, GCPError, the logger) is looked up as `_az.NAME` AT CALL
TIME, never bound with `from .gcp_service import NAME`. Tests patch those helpers on gcp_service;
a name bound at import time here would keep pointing at the real one and the patch would silently
stop reaching this code. `_az` is bound at the bottom of the file so that either module can be
imported first."""


# ── Portainer CE server on COS-on-GCE ────────────────────────────────────────
# The managed Portainer server runs as a single container on a COS GCE VM with a
# PUBLIC (source-restricted) IP — the same konlet mechanism as the Rancher node
# above, and the direct analogue of the documented docker install
# (`docker run -d -p 9443:9443 -v portainer_data:/data portainer/portainer-ce`).
# Unlike Rancher this container is NOT privileged: the server only talks to remote
# Docker hosts over the API, so it needs neither the host Docker socket nor extra
# capabilities. COS runs it on the HOST network, so 9443 (HTTPS UI) and 8000 (Edge
# agent tunnel) bind on the VM and reachability is governed by the firewall.
#
# By DEFAULT the node is EPHEMERAL like Rancher's: /data lives on the auto-delete
# boot disk, so a teardown wipes users, endpoints and settings — a disposable-lab
# posture. Pass ``data_disk_name`` to instead back /data with a SEPARATE persistent
# disk that survives a teardown (see :func:`_ensure_portainer_data_disk_sync`).

_PORTAINER_LABEL = "portainer"

# Host path backing the container's /data volume (Portainer's whole state dir) when
# no persistent data disk is used.
_PORTAINER_DATA_HOSTPATH = "/var/lib/portainer"

# Device name of the optional persistent data disk. konlet resolves a
# gcePersistentDisk volume as /dev/disk/by-id/google-<pdName>, so the disk MUST be
# attached with device_name == pdName or the container never starts.
_PORTAINER_DATA_DEVICE = "portainer-data"


def _portainer_container_spec_yaml(container_image: str,
                                   admin_password_hash: str = "",
                                   data_pd_name: str = "") -> str:
    """Generate the gce-container-declaration konlet YAML for the Portainer server.

    No ``privileged`` and no Docker-socket mount — the managed server administers
    REMOTE Docker hosts through the Portainer API, so it needs neither. ``/data`` is
    bind-mounted to a host path on the boot disk so a container restart (COS re-runs
    it on every boot) keeps state; a VM delete still discards it. No port block is
    needed: COS runs the container on the host network, so Portainer binds host
    9443/8000 directly (firewall-governed).

    ``admin_password_hash`` (bcrypt) is passed as ``--admin-password`` so Portainer
    creates the admin user AT STARTUP. That is what makes the deploy deterministic:
    Portainer only accepts ``POST /api/users/admin/init`` for a short window after the
    container starts and then fences off its whole API with "Administrator
    initialization timeout" — a window the dashboard was racing (and losing) while it
    waited for the node to serve, leaving a node nobody could ever log into. Passing
    the hash up front means there is no window to lose. konlet hands ``args`` straight
    to the entrypoint (no shell), so the ``$`` in a bcrypt hash needs no escaping.

    ``data_pd_name`` switches the /data volume from a boot-disk host path to a
    ``gcePersistentDisk`` volume, which is what makes the node's state durable. konlet
    owns the whole mount: it resolves ``/dev/disk/by-id/google-<pdName>``, runs
    ``mkfs.ext4`` when the disk has no filesystem and ``fsck`` when it does, mounts it,
    and only then starts the container. That ordering is why this is a declaration
    change rather than a cloud-init mount unit — there is no window where Portainer
    could come up against an unmounted directory and write its DB to the boot disk.

    The key names here are konlet's, not Kubernetes': ``gcePersistentDisk`` takes
    ``pdName``/``fsType``/``partition`` and has NO ``readOnly`` (that lives on the
    volumeMount). A misspelled key is not a validation error — konlet sees an empty
    volume and the container starts with nothing mounted."""
    import yaml
    spec = {
        "spec": {
            "containers": [{
                "name": "portainer",
                "image": container_image,
                "volumeMounts": [{
                    "name": "portainer-data",
                    "mountPath": "/data",
                    "readOnly": False,
                }],
                "stdin": False,
                "tty": False,
            }],
            "volumes": [{
                "name": "portainer-data",
                "gcePersistentDisk": {"pdName": data_pd_name, "fsType": "ext4"},
            } if data_pd_name else {
                "name": "portainer-data",
                "hostPath": {"path": _PORTAINER_DATA_HOSTPATH},
            }],
            "restartPolicy": "Always",
        }
    }
    if admin_password_hash:
        spec["spec"]["containers"][0]["args"] = ["--admin-password", admin_password_hash]
    return yaml.safe_dump(spec, default_flow_style=False)


def _ensure_portainer_firewall_sync(
    project_id: str,
    network: str,
    tag: str,
    source_cidrs: list[str],
    name: str,
) -> dict:
    """Get-or-create/patch a source-restricted INGRESS firewall (tcp 9443/8000)
    scoped to the Portainer VM's network ``tag``. Idempotent: patches source_ranges
    on an existing rule so CIDR edits in Settings take effect on redeploy.

    9443 is the HTTPS UI/API; 8000 is the Edge agent tunnel. The legacy plain-HTTP
    9000 port is deliberately NOT opened.

    Fail-closed: an EMPTY ``source_cidrs`` opens nothing — if a rule by this name
    already exists it is DELETED (removing CIDRs closes the node). The caller
    (portainer_node_service) decides whether an empty list means "closed" or
    (with gcp_portainer_allow_open) ["0.0.0.0/0"]."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)

    if not source_cidrs:
        # Fail closed — ensure no rule is left open.
        try:
            op = client.delete(project=project_id, firewall=name)
            op.result(timeout=60)
            _az.logger.warning("Portainer firewall '%s' deleted — no allowed source CIDRs "
                           "(node is unreachable)", name)
        except NotFound:
            pass
        return {"name": name, "opened": False}

    fw = compute_v1.Firewall()
    fw.name = name
    fw.network = network if "/" in network else f"global/networks/{network or 'default'}"
    fw.direction = "INGRESS"
    fw.allowed = [compute_v1.Allowed(I_p_protocol="tcp", ports=["9443", "8000"])]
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
    _az.logger.info("Portainer firewall '%s' %s (tcp 9443/8000, sources=%s, tag=%s)",
                name, "created" if created else "updated", source_cidrs, tag)
    return {"name": name, "opened": True, "created": created}


def _delete_portainer_firewall_sync(project_id: str, name: str) -> None:
    """Delete the Portainer ingress firewall rule (quiet no-op if absent)."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound
    creds = _az._gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)
    try:
        op = client.delete(project=project_id, firewall=name)
        op.result(timeout=60)
    except NotFound:
        pass


def _portainer_url(external_ip: str) -> str:
    """The HTTPS UI/API URL for a Portainer node (self-signed cert on :9443)."""
    return f"https://{external_ip}:9443" if external_ip else ""


def _find_portainer_data_disk_sync(project_id: str, disk_name: str) -> dict:
    """Locate an existing Portainer data disk anywhere in the project.

    A persistent disk is ZONAL and can only attach to an instance in its own zone, so
    an existing disk PINS the node's zone. Returning the zone lets the launcher refuse
    to fall back to a sibling zone, which would otherwise silently launch a node with
    a brand-new empty disk and leave the real state orphaned in the old zone."""
    _az._require_compute()
    from google.cloud import compute_v1

    creds = _az._gcp_creds()
    client = compute_v1.DisksClient(credentials=creds)
    request = compute_v1.AggregatedListDisksRequest(
        project=project_id, filter=f'name = "{disk_name}"')
    for zone_path, scoped in client.aggregated_list(request=request):
        for disk in (scoped.disks or []):
            if disk.name == disk_name:
                return {"name": disk.name, "zone": zone_path.split("/")[-1],
                        "self_link": disk.self_link, "size_gb": int(disk.size_gb or 0)}
    return {}


def _ensure_portainer_data_disk_sync(project_id: str, zone: str, disk_name: str,
                                     size_gb: int = 10) -> dict:
    """Create the Portainer data disk in ``zone`` if it isn't there already.

    Idempotent: an existing disk is returned untouched (never resized, never
    reformatted — konlet's fsck path expects to find the filesystem it made). The disk
    is created blank; konlet formats it ext4 on first boot."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import Conflict, NotFound

    creds = _az._gcp_creds()
    client = compute_v1.DisksClient(credentials=creds)
    try:
        existing = client.get(project=project_id, zone=zone, disk=disk_name)
        return {"name": existing.name, "zone": zone, "self_link": existing.self_link,
                "size_gb": int(existing.size_gb or 0), "created": False}
    except NotFound:
        pass

    disk = compute_v1.Disk()
    disk.name = disk_name
    disk.size_gb = size_gb
    disk.type_ = f"zones/{zone}/diskTypes/pd-balanced"
    disk.labels = {"managed-by": "vm-dashboard", "purpose": _PORTAINER_LABEL}
    _az.logger.info("Creating Portainer data disk '%s' in %s (%d GB)", disk_name, zone, size_gb)
    try:
        op = client.insert(project=project_id, zone=zone, disk_resource=disk)
        op.result(timeout=180)
    except Conflict:
        # Raced another deploy — the disk now exists, which is all we needed.
        _az.logger.info("Portainer data disk '%s' already created concurrently", disk_name)
    info = client.get(project=project_id, zone=zone, disk=disk_name)
    return {"name": info.name, "zone": zone, "self_link": info.self_link,
            "size_gb": int(info.size_gb or 0), "created": True}


def _delete_portainer_data_disk_sync(project_id: str, zone: str, disk_name: str) -> None:
    """Delete the Portainer data disk. A missing disk is success."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.DisksClient(credentials=creds)
    try:
        op = client.delete(project=project_id, zone=zone, disk=disk_name)
        op.result(timeout=180)
        _az.logger.info("Deleted Portainer data disk '%s' in %s", disk_name, zone)
    except NotFound:
        _az.logger.info("Portainer data disk '%s' already absent in %s", disk_name, zone)


def _run_gce_portainer_sync(
    project_id: str,
    zone: str,
    name: str,
    container_image: str,
    network: str = "",
    subnetwork: str = "",
    machine_type: str = "e2-small",
    boot_disk_gb: int = 20,
    network_tag: str = "portainer",
    cos_image_family: str = "cos-stable",
    create_external_ip: bool = True,
    region: str = "",
    admin_password_hash: str = "",
    data_disk_name: str = "",
    data_disk_gb: int = 10,
) -> dict:
    """Launch (or reuse) a COS GCE instance running the Portainer CE server.
    Idempotent on existence: a RUNNING same-named VM is returned as-is; a stopped
    one is started (COS re-runs the container on boot). Returns the public IP +
    derived https URL so the caller can pin portainer_url and bootstrap.

    ``admin_password_hash`` (bcrypt) initializes the admin user at container start —
    see :func:`_portainer_container_spec_yaml`. It only applies to a FRESH launch:
    konlet reads the declaration from instance metadata at boot, so a reused VM keeps
    whatever it was created with.

    ``zone`` may be blank — the launcher then auto-picks a valid zone in ``region``
    (falling back to ``region_of(zone)`` when only a zone is given). On a fresh
    launch it tries sibling zones in the same region on ``ZONE_RESOURCE_POOL_EXHAUSTED``
    so a single capacity-exhausted zone doesn't fail the deploy.

    ``data_disk_name`` backs /data with a separate persistent disk that OUTLIVES the
    VM, which is what makes the node durable. Two rules fall out of a PD being zonal:
    an EXISTING disk pins the zone (the sibling-zone fallback is disabled, because
    launching next door would abandon the real state), and a disk this call created
    only to hit a capacity failure is deleted again before moving on, so an exhausted
    zone doesn't litter empty disks."""
    _az._require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    region = (region or (zone.rsplit("-", 1)[0] if zone else "")).strip()

    # Reuse a LIVE node when an exact zone is known — a stopped VM has no Portainer
    # listening, so start it and wait for RUNNING. (Skipped for a blank zone: a fresh
    # launch has nothing to reuse, and the caller relocates an out-of-region node.)
    if zone:
        try:
            existing = client.get(project=project_id, zone=zone, instance=name)
            status = existing.status
            if status != "RUNNING":
                _az.logger.info("GCE Portainer '%s' exists but status=%s — starting it", name, status)
                try:
                    start_op = client.start(project=project_id, zone=zone, instance=name)
                    start_op.result(timeout=180)
                    existing = client.get(project=project_id, zone=zone, instance=name)
                    status = existing.status
                except Exception as start_err:
                    _az.logger.warning("GCE Portainer '%s' start failed (status=%s): %s",
                                   name, status, start_err)
            external_ip = _az._external_ip_of(existing) if create_external_ip else ""
            return {
                "name": name, "zone": zone, "self_link": existing.self_link,
                "status": status, "external_ip": external_ip,
                "internal_ip": _az._internal_ip_of(existing),
                "url": _portainer_url(external_ip), "reused": True,
                # The VM survived, so its Portainer DB did too — the caller must treat
                # the admin credential as pre-existing whether or not a PD is in play.
                "data_disk_name": data_disk_name,
                "data_disk_reused": bool(data_disk_name),
            }
        except NotFound:
            pass

    # An existing data disk pins the zone: attaching is only possible in its own zone,
    # and launching elsewhere would strand the state. Do this BEFORE picking candidate
    # zones so the pin also overrides a caller-supplied region.
    existing_disk = (_find_portainer_data_disk_sync(project_id, data_disk_name)
                     if data_disk_name else {})
    if existing_disk:
        pinned = existing_disk["zone"]
        if zone and zone != pinned:
            _az.logger.warning(
                "Portainer data disk '%s' lives in %s but zone %s was requested — "
                "pinning to %s to keep the existing state (a zone move needs a "
                "snapshot, not a relaunch)", data_disk_name, pinned, zone, pinned)
        candidate_zones = [pinned]
        region = pinned.rsplit("-", 1)[0] or region
    else:
        candidate_zones = _az._rancher_candidate_zones(project_id, region, zone, creds,
                                                   log_label="portainer")
    if not candidate_zones:
        raise _az.GCPError(
            f"No available zone found in region '{region or '(unknown)'}' for the "
            f"Portainer node — check the region has a configured subnet and UP zones.")

    instance = compute_v1.Instance()
    instance.name = name

    # Boot disk from Container-Optimised OS. Ephemeral: auto_delete=True — a VM
    # delete discards /var/lib/portainer (state), matching the disposable posture.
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
    # Bare names must be normalized to partial self-links (see the Rancher launcher).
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

    container_yaml = _portainer_container_spec_yaml(
        container_image, admin_password_hash,
        data_pd_name=_PORTAINER_DATA_DEVICE if data_disk_name else "")
    instance.metadata = compute_v1.Metadata(items=[
        compute_v1.Items(key="gce-container-declaration", value=container_yaml),
        compute_v1.Items(key="google-logging-enabled", value="true"),
    ])
    instance.labels = {"managed-by": "vm-dashboard", "purpose": _PORTAINER_LABEL}
    instance.tags = compute_v1.Tags(items=[network_tag])

    # Insert into the first candidate zone with capacity; on
    # ZONE_RESOURCE_POOL_EXHAUSTED fall through to the region's sibling zones.
    launch_zone = ""
    last_err = None
    for cand in candidate_zones:
        instance.machine_type = f"zones/{cand}/machineTypes/{machine_type}"
        # The data disk must exist before the insert that attaches it, and it is zonal
        # — so it is created per candidate zone, not once up front.
        disk_created_here = False
        if data_disk_name:
            ensured = _ensure_portainer_data_disk_sync(
                project_id, cand, data_disk_name, data_disk_gb)
            disk_created_here = ensured.get("created", False)
            data_disk = compute_v1.AttachedDisk()
            data_disk.boot = False
            data_disk.auto_delete = False   # the whole point: outlive the VM
            data_disk.source = ensured["self_link"]
            data_disk.device_name = _PORTAINER_DATA_DEVICE  # must match pdName
            instance.disks = [disk, data_disk]
        _az.logger.info("Starting GCE COS Portainer '%s' in %s (image=%s, machine=%s)",
                    name, cand, container_image, machine_type)
        try:
            op = client.insert(project=project_id, zone=cand, instance_resource=instance)
            op.result(timeout=300)
            launch_zone = cand
            break
        except Exception as e:
            if _az._should_try_next_zone(e) and cand != candidate_zones[-1]:
                _az.logger.warning("Portainer zone %s could not take the instance (%s) — trying "
                               "the next zone in %s", cand, e, region)
                # Only a disk THIS iteration created is safe to remove; a pre-existing
                # one holds real state and is why the zone list is pinned to one entry.
                if disk_created_here:
                    try:
                        _delete_portainer_data_disk_sync(project_id, cand, data_disk_name)
                    except Exception as disk_err:
                        _az.logger.warning("Could not clean up the empty Portainer data disk "
                                       "in %s (continuing): %s", cand, disk_err)
                last_err = e
                continue
            raise
    if not launch_zone:
        raise _az.GCPError(f"Failed to launch Portainer node in region '{region}': {last_err}")

    info = client.get(project=project_id, zone=launch_zone, instance=name)
    external_ip = _az._external_ip_of(info) if create_external_ip else ""
    return {
        "name": name, "zone": launch_zone, "self_link": info.self_link,
        "status": info.status, "external_ip": external_ip,
        "internal_ip": _az._internal_ip_of(info),
        "url": _portainer_url(external_ip), "reused": False,
        "data_disk_name": data_disk_name,
        # A FRESH VM on a PRE-EXISTING disk is the durable-redeploy case: the VM is new
        # but Portainer's DB (admin user, tokens, environments) came back with the disk.
        # The caller must not mint a new admin password for it — Portainer ignores
        # --admin-password once an admin exists, so the new password would be a fiction.
        "data_disk_reused": bool(existing_disk),
    }


async def run_gce_portainer(
    project_id: str,
    zone: str,
    name: str,
    container_image: str,
    network: str = "",
    subnetwork: str = "",
    machine_type: str = "e2-small",
    boot_disk_gb: int = 20,
    network_tag: str = "portainer",
    create_external_ip: bool = True,
    region: str = "",
    admin_password_hash: str = "",
    data_disk_name: str = "",
    data_disk_gb: int = 10,
) -> dict:
    """Async wrapper for _run_gce_portainer_sync."""
    try:
        return await _az._to_thread(
            _run_gce_portainer_sync,
            project_id, zone, name, container_image,
            network, subnetwork, machine_type, boot_disk_gb, network_tag,
            "cos-stable", create_external_ip, region, admin_password_hash,
            data_disk_name, data_disk_gb,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to start GCE Portainer node '{name}': {e}") from e


async def ensure_portainer_firewall(project_id: str, network: str, tag: str,
                                    source_cidrs: list[str], name: str) -> dict:
    """Async wrapper for _ensure_portainer_firewall_sync."""
    try:
        return await _az._to_thread(
            _ensure_portainer_firewall_sync, project_id, network, tag, source_cidrs, name)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to configure Portainer firewall '{name}': {e}") from e


async def stop_gce_portainer(project_id: str, zone: str, name: str, *,
                             delete_firewall: bool = False, firewall_name: str = "",
                             data_disk_name: str = "",
                             delete_data_disk: bool = False) -> None:
    """Delete the Portainer node VM (quiet no-op if absent). Optionally delete its
    ingress firewall rule too.

    The data disk is PRESERVED unless ``delete_data_disk`` is set. That default is the
    durable posture: a teardown is how you move or resize the node, and the disk is the
    only copy of the users, environments and settings. Deleting it is a separate,
    explicit act because it is the one irreversible part of a teardown."""
    try:
        await _az._to_thread(_az._terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        msg = str(e)
        if not ("404" in msg or "not found" in msg.lower()):
            raise _az.GCPError(f"Failed to stop GCE Portainer node '{name}': {e}") from e
    if delete_firewall and firewall_name:
        try:
            await _az._to_thread(_delete_portainer_firewall_sync, project_id, firewall_name)
        except Exception as e:
            _az.logger.warning("Portainer firewall '%s' delete failed (continuing): %s",
                           firewall_name, e)
    if delete_data_disk and data_disk_name:
        # Must follow the VM delete — an attached disk cannot be removed. The disk may
        # live in a different zone than the caller thinks, so resolve it rather than
        # trusting ``zone``.
        found = await _az._to_thread(_find_portainer_data_disk_sync, project_id, data_disk_name)
        if found:
            try:
                await _az._to_thread(_delete_portainer_data_disk_sync,
                                 project_id, found["zone"], data_disk_name)
            except Exception as e:
                raise _az.GCPError(
                    f"The Portainer node was deleted but its data disk "
                    f"'{data_disk_name}' in {found['zone']} could not be removed: {e}"
                ) from e


async def find_portainer_data_disk(project_id: str, disk_name: str) -> dict:
    """The Portainer data disk (``{}`` when there is none), for reporting whether the
    node's state is durable and which zone it pins."""
    try:
        return await _az._to_thread(_find_portainer_data_disk_sync, project_id, disk_name)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to look up Portainer data disk '{disk_name}': {e}") from e


def _list_gce_portainer_sync(project_id: str) -> list[dict]:
    """List Portainer server COS instances across zones (labels.purpose=portainer)."""
    _az._require_compute()
    from google.cloud import compute_v1

    creds = _az._gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    request = compute_v1.AggregatedListInstancesRequest(
        project=project_id,
        filter=f'labels.purpose = "{_PORTAINER_LABEL}"',
    )
    results = []
    for zone_path, scoped in client.aggregated_list(request=request):
        for inst in (scoped.instances or []):
            labels = dict(inst.labels) if inst.labels else {}
            if labels.get("purpose") != _PORTAINER_LABEL:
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
                "url":          _portainer_url(external_ip),
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_portainer(project_id: str) -> list[dict]:
    """List the managed Portainer server container instances (COS on GCE)."""
    try:
        return await _az._to_thread(_list_gce_portainer_sync, project_id)
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to list GCE Portainer node instances: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
