"""Azure side of cross-cloud image promotion: export a managed image to a VHD blob, import a VHD
back as a managed image, and the ACI task that runs the promote runner.

Moved out of azure_service.py, which re-exports every name here, so `azure_service.NAME` (what
packer_build_service, image_registry_service and promote_runner_service call) resolves as before.

How this file reaches the rest of azure_service, and why it matters. Everything it needs from
there (the credential and client helpers, AzureError, the logger, the ACI and compute SDK
model classes, shared constants) is looked up as `_az.NAME` AT CALL TIME, never bound with
`from .azure_service import NAME`. Tests patch those helpers on azure_service; a name bound at
import time here would keep pointing at the real one and the patch would silently stop reaching
this code. `_az` is bound at the bottom of the file so that either module can be imported first."""
import time
import uuid


# ── Export managed image to VHD blob (portable artefact) ──────────────────────

def _export_managed_image_to_vhd_sync(
    cred,
    sub_id: str,
    image_rg: str,
    image_name: str,
    dest_storage_account: str,
    dest_container: str,
    dest_blob_name: str,
    sas_duration_seconds: int,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> dict:
    """Snapshot the image's OS disk, grant SAS access, server-side copy to blob.

    The managed image format is not directly downloadable; the canonical export
    pattern is snapshot → SAS → server-side blob copy → revoke + cleanup. The
    snapshot and SAS access are torn down on success or failure.

    Returns {blob_url, format, snapshot_name}.
    """
    import time
    from azure.mgmt.compute.models import GrantAccessData, Snapshot, CreationData
    from azure.storage.blob import BlobServiceClient

    compute = _az._get_compute(cred, sub_id)

    image = compute.images.get(image_rg, image_name)
    os_disk = image.storage_profile.os_disk
    location = image.location

    # Identify the underlying source (managed disk, snapshot, or unmanaged blob).
    source_disk_id = None
    if os_disk.managed_disk and os_disk.managed_disk.id:
        source_disk_id = os_disk.managed_disk.id
    elif os_disk.snapshot and os_disk.snapshot.id:
        source_disk_id = os_disk.snapshot.id
    elif os_disk.blob_uri:
        if progress_cb:
            progress_cb(f"Image is unmanaged — copying blob {os_disk.blob_uri} directly")
        return _copy_unmanaged_blob_sync(
            cred, os_disk.blob_uri, dest_storage_account, dest_container,
            dest_blob_name, poll_interval, timeout, progress_cb,
        )
    else:
        raise _az.AzureError(f"Image {image_name} has no recognizable OS disk source for export")

    # 1. Take a snapshot of the source disk (works for both Disk and Snapshot IDs —
    #    snapshots created from snapshots are supported).
    snapshot_name = f"export-{image_name}-{uuid.uuid4().hex[:8]}"
    if progress_cb:
        progress_cb(f"Creating snapshot {snapshot_name} from {source_disk_id}")
    # Use the SDK model objects (not a raw dict) so the request serializes to the
    # ARM REST shape — camelCase keys under `properties`. A raw snake_case dict is
    # sent verbatim by the track2 SDK, which Azure rejects with
    # "Could not find member 'creation_data' on object of type 'ResourceDefinition'".
    snap_params = Snapshot(
        location=location,
        creation_data=CreationData(create_option="Copy", source_resource_id=source_disk_id),
        incremental=False,
    )
    compute.snapshots.begin_create_or_update(image_rg, snapshot_name, snap_params).result()

    sas_url = None
    try:
        # 2. Grant read access to the snapshot — yields a SAS-style URL we can pass
        #    to the destination blob's start_copy_from_url for a fully server-side copy.
        if progress_cb:
            progress_cb(f"Granting SAS access on {snapshot_name}")
        access_op = compute.snapshots.begin_grant_access(
            image_rg, snapshot_name,
            GrantAccessData(access="Read", duration_in_seconds=sas_duration_seconds),
        )
        access = access_op.result()
        sas_url = access.access_sas

        # 3. Kick off server-side copy to the destination blob.
        account_url = f"https://{dest_storage_account}.blob.core.windows.net"
        svc = BlobServiceClient(account_url=account_url, credential=cred)
        container_client = svc.get_container_client(dest_container)
        try:
            container_client.create_container()
        except Exception:
            pass
        blob_client = container_client.get_blob_client(dest_blob_name)

        if progress_cb:
            progress_cb(f"Starting server-side copy → {account_url}/{dest_container}/{dest_blob_name}")
        blob_client.start_copy_from_url(sas_url)

        # 4. Poll copy status.
        started = time.time()
        last_progress = ""
        while True:
            props = blob_client.get_blob_properties()
            status = (props.copy.status or "").lower()
            progress = props.copy.progress or ""
            if progress and progress != last_progress and progress_cb:
                progress_cb(f"Copy {status}: {progress}")
                last_progress = progress

            if status == "success":
                blob_url = f"{account_url}/{dest_container}/{dest_blob_name}"
                if progress_cb:
                    progress_cb(f"Copy complete: {blob_url}")
                return {"blob_url": blob_url, "format": "vhd", "snapshot_name": snapshot_name}
            if status in ("failed", "aborted"):
                raise _az.AzureError(f"Blob copy ended in state '{status}': {props.copy.status_description}")

            if time.time() - started > timeout:
                raise _az.AzureError(f"Blob copy timed out after {timeout}s (last status: {status})")
            time.sleep(poll_interval)

    finally:
        # Best-effort cleanup. Errors here are logged but do not mask the primary outcome.
        try:
            compute.snapshots.begin_revoke_access(image_rg, snapshot_name).wait()
        except Exception as e:
            _az.logger.warning("Failed to revoke SAS on snapshot %s: %s", snapshot_name, e)
        try:
            compute.snapshots.begin_delete(image_rg, snapshot_name).wait()
        except Exception as e:
            _az.logger.warning("Failed to delete snapshot %s: %s", snapshot_name, e)


def _copy_unmanaged_blob_sync(
    cred,
    source_blob_url: str,
    dest_storage_account: str,
    dest_container: str,
    dest_blob_name: str,
    poll_interval: int,
    timeout: int,
    progress_cb,
) -> dict:
    """Server-side copy from one Azure blob URL to another (unmanaged image path)."""
    import time
    from azure.storage.blob import BlobServiceClient

    account_url = f"https://{dest_storage_account}.blob.core.windows.net"
    svc = BlobServiceClient(account_url=account_url, credential=cred)
    container_client = svc.get_container_client(dest_container)
    try:
        container_client.create_container()
    except Exception:
        pass
    blob_client = container_client.get_blob_client(dest_blob_name)

    blob_client.start_copy_from_url(source_blob_url)
    started = time.time()
    while True:
        props = blob_client.get_blob_properties()
        status = (props.copy.status or "").lower()
        if status == "success":
            blob_url = f"{account_url}/{dest_container}/{dest_blob_name}"
            return {"blob_url": blob_url, "format": "vhd", "snapshot_name": ""}
        if status in ("failed", "aborted"):
            raise _az.AzureError(f"Blob copy ended in state '{status}': {props.copy.status_description}")
        if time.time() - started > timeout:
            raise _az.AzureError(f"Blob copy timed out after {timeout}s")
        time.sleep(poll_interval)


async def export_managed_image_to_vhd(
    image_rg: str,
    image_name: str,
    dest_storage_account: str,
    dest_container: str,
    dest_blob_name: str,
    sas_duration_seconds: int = 3600,
    poll_interval: int = 15,
    timeout: int = 7200,
    progress_cb=None,
) -> dict:
    """Export a managed image (or unmanaged image) to a VHD blob.

    Returns {blob_url, format, snapshot_name}. progress_cb is an optional sync
    callable taking a single string for streaming status into a Job log.
    """
    try:
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _export_managed_image_to_vhd_sync,
            cred, sub_id, image_rg, image_name,
            dest_storage_account, dest_container, dest_blob_name,
            sas_duration_seconds, poll_interval, timeout, progress_cb,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to export image {image_name} to VHD: {e}") from e


# ── Import VHD to managed image (cross-cloud promote target side) ────────────

def _create_image_from_blob_sync(
    cred,
    sub_id: str,
    target_rg: str,
    location: str,
    image_name: str,
    blob_uri: str,
    os_type: str,
    hyper_v_generation: str,
    storage_account_id: str,
    progress_cb,
) -> dict:
    """Create a managed image from a VHD blob URI. Returns
    {resource_id, provisioning_state, name}.

    Mirrors `images.begin_create_or_update` from the Azure compute SDK. The
    blob URI must be reachable from the target subscription — usually it
    lives in `storage_account_id`'s same subscription, which the dashboard's
    AAD credential already has access to. Promotes uses this after the
    promote runner has staged the VHD in the dest container.
    """
    from azure.mgmt.compute.models import (
        Image, ImageStorageProfile, ImageOSDisk, OperatingSystemTypes as ComputeOSType,
        OperatingSystemStateTypes, HyperVGenerationTypes, SubResource,
    )

    if progress_cb:
        progress_cb(f"Creating managed image '{image_name}' in {target_rg} from {blob_uri[:80]}…")

    compute = _az._get_compute(cred, sub_id)

    os_t = ComputeOSType.LINUX if os_type.lower() == "linux" else ComputeOSType.WINDOWS
    gen = (
        HyperVGenerationTypes.V2
        if (hyper_v_generation or "").upper() in ("V2", "GEN2")
        else HyperVGenerationTypes.V1
    )

    os_disk_kwargs: dict = {
        "os_type": os_t,
        "os_state": OperatingSystemStateTypes.GENERALIZED,
        "blob_uri": blob_uri,
    }
    if storage_account_id:
        os_disk_kwargs["storage_account"] = SubResource(id=storage_account_id)

    img_params = Image(
        location=location,
        hyper_v_generation=gen,
        storage_profile=ImageStorageProfile(
            os_disk=ImageOSDisk(**os_disk_kwargs),
            zone_resilient=False,
        ),
        tags={"managed-by": "vm-dashboard", "Purpose": "promote-target"},
    )

    # Bounded wait: a stuck image-create (unreadable/malformed source blob) must
    # fail the promote, not hang the in-app background task forever.
    poller = compute.images.begin_create_or_update(target_rg, image_name, img_params)
    deadline = time.monotonic() + _az._IMAGE_CREATE_TIMEOUT_S
    while not poller.done():
        if time.monotonic() > deadline:
            raise _az.AzureError(
                f"Managed image '{image_name}' did not finish creating within "
                f"{_az._IMAGE_CREATE_TIMEOUT_S // 60} min — the source VHD blob may be "
                f"unreadable by the target subscription or malformed ({blob_uri[:120]})."
            )
        poller.wait(15)
    img = poller.result()
    if progress_cb:
        progress_cb(f"Image create returned: {img.provisioning_state} ({img.id})")
    return {
        "resource_id": img.id,
        "name": img.name,
        "provisioning_state": img.provisioning_state,
    }


async def create_image_from_blob(
    target_rg: str,
    location: str,
    image_name: str,
    blob_uri: str,
    os_type: str = "Linux",
    hyper_v_generation: str = "V2",
    storage_account_id: str = "",
    progress_cb=None,
) -> dict:
    """Create a managed image from a VHD blob. Returns {resource_id, name,
    provisioning_state}. `blob_uri` should be the full HTTPS blob URL (no
    SAS — same-subscription AAD trust is sufficient when the operator's
    dashboard SP has read on the source storage account)."""
    try:
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _create_image_from_blob_sync,
            cred, sub_id, target_rg, location, image_name, blob_uri,
            os_type, hyper_v_generation, storage_account_id, progress_cb,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to create image '{image_name}' from blob: {e}") from e


# ── ACI Promote-runner task ──────────────────────────────────────────────────

_PROMOTE_RUNNER_PREFIX = "promote-runner"

# ACI's `command` is the full exec form — it *replaces* the image's
# ENTRYPOINT+CMD, it does not append to the ENTRYPOINT the way AWS ECS's
# container `command` override does. So we must include the runner's
# entrypoint here ourselves; passing only the argv makes ACI try to exec
# `--source-url` as the binary ("executable file not found in $PATH").
# Must stay in lockstep with ENTRYPOINT in runners/promote/Dockerfile.
_PROMOTE_RUNNER_ENTRYPOINT = ["python", "/entrypoint.py"]


def _run_aci_promote_runner_sync(
    cred,
    sub_id: str,
    rg: str,
    location: str,
    subnet_id: str,
    image: str,
    cpu: float,
    memory_gb: float,
    runner_args: list,
    azure_env: dict,
    job_id: str,
    acr_server: str = "",
    acr_username: str = "",
    acr_password: str = "",
    poll_seconds_max: int = 7200,
) -> tuple:
    """Launch the promote-runner image as an ACI container group, wait for
    it to stop, return (exit_code, log_output), and delete the group.

    Mirrors `_run_aci_ansible_sync`. The runner takes its argv from the
    container `command` field rather than env vars; Azure credentials for
    the dest-side upload are passed as `secure_value` env vars.
    """
    import time
    aci = _az._get_aci(cred, sub_id)
    group_name = f"{_PROMOTE_RUNNER_PREFIX}-{job_id[:8]}"

    env_vars = []
    for k, v in (azure_env or {}).items():
        # Tenant ID and client ID aren't strictly secret but treating
        # everything uniformly keeps the ACI portal from leaking them.
        env_vars.append(_az.EnvironmentVariable(name=k, secure_value=v))

    container = _az.Container(
        name="promote-runner",
        image=image,
        resources=_az.ResourceRequirements(
            requests=_az.ResourceRequests(cpu=cpu, memory_in_gb=memory_gb),
        ),
        # ACI replaces (not appends to) the image entrypoint, so prepend the
        # runner's entrypoint ourselves — see _PROMOTE_RUNNER_ENTRYPOINT.
        command=_PROMOTE_RUNNER_ENTRYPOINT + list(runner_args),
        environment_variables=env_vars,
    )

    group_params = _az.ContainerGroup(
        location=location,
        containers=[container],
        os_type=_az.OperatingSystemTypes.LINUX,
        restart_policy="Never",
        tags={"managed-by": "vm-dashboard", "Purpose": "promote-runner"},
    )
    if subnet_id:
        from azure.mgmt.containerinstance.models import ContainerGroupSubnetId
        group_params.subnet_ids = [ContainerGroupSubnetId(id=subnet_id)]
    if acr_server and acr_username and acr_password:
        from azure.mgmt.containerinstance.models import ImageRegistryCredential
        group_params.image_registry_credentials = [
            ImageRegistryCredential(server=acr_server, username=acr_username, password=acr_password)
        ]

    output = ""
    exit_code = 1
    state = ""
    try:
        _az.logger.info("ACI promote-runner: creating container group %s in %s/%s", group_name, rg, location)
        # .result() blocks until the create LRO settles. When the container
        # can't start (e.g. a bad entrypoint), this *raises* after ACI's
        # provisioning timeout — keep it inside the try so the finally still
        # deletes the failed group instead of leaking it in the subscription.
        aci.container_groups.begin_create_or_update(rg, group_name, group_params).result()

        waited = 0
        # Default 2 hours — multi-GB transfers + qemu-img convert can take a while.
        while waited < poll_seconds_max:
            cg = aci.container_groups.get(rg, group_name)
            state = (cg.instance_view.state if cg.instance_view else "") or ""
            if state in ("Succeeded", "Failed", "Stopped"):
                break
            time.sleep(10)
            waited += 10

        try:
            log_resp = aci.containers.list_logs(rg, group_name, "promote-runner")
            output = log_resp.content or ""
        except Exception as log_err:
            _az.logger.warning("ACI promote-runner: could not retrieve logs: %s", log_err)
            output = f"(failed to retrieve container logs: {log_err})"

        try:
            cg = aci.container_groups.get(rg, group_name)
            for c in (cg.containers or []):
                if c.name == "promote-runner" and c.instance_view and c.instance_view.current_state:
                    ec = c.instance_view.current_state.exit_code
                    exit_code = ec if ec is not None else (0 if state == "Succeeded" else 1)
                    break
            else:
                exit_code = 0 if state == "Succeeded" else 1
        except Exception as ec_err:
            _az.logger.warning("ACI promote-runner: could not get exit code: %s", ec_err)
            exit_code = 0 if state == "Succeeded" else 1

    finally:
        # Always delete the container group — same lifecycle as ACI Ansible
        # and ACI Jumpoint. Promote runs are one-shot.
        try:
            aci.container_groups.begin_delete(rg, group_name).result()
            _az.logger.info("ACI promote-runner: deleted container group %s", group_name)
        except Exception as del_err:
            _az.logger.warning("ACI promote-runner: could not delete group %s: %s", group_name, del_err)

    return exit_code, output


async def run_aci_promote_runner_task(
    rg: str,
    location: str,
    subnet_id: str,
    image: str,
    cpu: float,
    memory_gb: float,
    runner_args: list,
    azure_env: dict,
    job_id: str,
    acr_server: str = "",
    acr_username: str = "",
    acr_password: str = "",
    poll_seconds_max: int = 7200,
) -> tuple:
    """Run the promote-runner image as an ACI container group.
    Returns (exit_code, log_output)."""
    try:
        cred, sub_id = await _az._ensure_creds()
        return await _az._to_thread(
            _run_aci_promote_runner_sync,
            cred, sub_id, rg, location, subnet_id, image, cpu, memory_gb,
            runner_args, azure_env, job_id, acr_server, acr_username,
            acr_password, poll_seconds_max,
        )
    except _az.AzureError:
        raise
    except Exception as e:
        raise _az.AzureError(f"Failed to run ACI promote-runner task: {e}") from e


def _delete_staged_blob_sync(
    cred,
    storage_account: str,
    container: str,
    blob_name: str,
) -> None:
    """Delete a single blob from an Azure storage account. Used for promote
    cleanup after the cloud-side image-create reaches Succeeded."""
    from azure.storage.blob import BlobServiceClient
    account_url = f"https://{storage_account}.blob.core.windows.net"
    svc = BlobServiceClient(account_url=account_url, credential=cred)
    blob_client = svc.get_blob_client(container=container, blob=blob_name)
    blob_client.delete_blob()


async def delete_staged_blob(storage_account: str, container: str, blob_name: str) -> None:
    """Best-effort cleanup of a staged blob in any Azure storage account
    the dashboard's AAD credential can reach. Unlike
    `storage_service.delete_image_in("azure_blob", ...)` this targets an
    explicit account/container instead of the configured hub container."""
    try:
        cred, _sub_id = await _az._ensure_creds()
        await _az._to_thread(
            _delete_staged_blob_sync, cred, storage_account, container, blob_name,
        )
    except Exception as e:
        raise _az.AzureError(f"Failed to delete staged blob {storage_account}/{container}/{blob_name}: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import azure_service as _az  # noqa: E402
