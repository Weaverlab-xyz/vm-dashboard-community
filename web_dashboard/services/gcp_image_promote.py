"""GCP side of cross-cloud image promotion: export a custom image to a VHD on GCS (with the zone
ladder and the Cloud Build log handling that make it survive a bad zone), import a GCS-staged
tar.gz as a custom image, the Cloud Run Job that runs the promote runner, and deleting the staged
object afterwards.

Moved out of gcp_service.py, which re-exports every name here, so `gcp_service.NAME` (what
packer_build_service, image_registry_service and promote_runner_service call, and what
tests/test_gcp_export_zone_ladder.py imports) resolves as before. The Cloud Run helpers the promote
runner shares with the other runners (`_require_run`, `_fetch_cloud_run_job_logs`) stay in
gcp_service.py and are reached like every other shared name.

How this file reaches the rest of gcp_service, and why it matters. Everything it needs from there
(the credential and config helpers, GCPError, the logger, the shared Cloud Run helpers) is looked
up as `_az.NAME` AT CALL TIME, never bound with `from .gcp_service import NAME`. Tests patch those
helpers on gcp_service (`_gcp_creds`, `_cfg`); a name bound at import time here would keep pointing
at the real one and the patch would silently stop reaching this code. The standard-library names it
uses are imported directly, because an annotation like `Optional[str]` is evaluated when the
function is defined, before `_az` exists. `_az` is bound at the bottom of the file so that either
module can be imported first."""
import time
from typing import Optional
from datetime import datetime
from datetime import timedelta
from datetime import timezone


# ── Export custom image to VHD on GCS (portable artefact) ─────────────────────

def _fetch_cloud_build_log(project_id: str, build_id: str, creds, tail: int = 30,
                           since: Optional[datetime] = None) -> str:
    """Return the last `tail` non-empty lines of a Cloud Build's step output from
    Cloud Logging. Used to surface the *real* export failure (e.g. the Daisy
    `ZONE_RESOURCE_POOL_EXHAUSTED` or a 503 SERVICE_UNAVAILABLE creating the
    export worker VM) instead of the SDK's generic "Build failed; check build
    logs for details".

    A timestamp lower bound is REQUIRED, not optional: Cloud Logging's
    ``entries:list`` returns *nothing* for an otherwise-correct build_id filter
    without one (measured live: 0 entries vs 112 with a bound). Omitting it
    silently defeated this whole surfacing path — the fetch returned empty and
    the job fell back to the generic "Build failed". Pass the build's create_time
    as ``since`` for a tight window; otherwise a 24h lookback is used (the exact
    build_id filter keeps it from matching unrelated builds)."""
    if not build_id:
        return ""
    try:
        from google.auth.transport.requests import AuthorizedSession
    except ImportError:
        return ""
    floor = since or (datetime.now(timezone.utc) - timedelta(hours=24))
    if floor.tzinfo is None:
        floor = floor.replace(tzinfo=timezone.utc)
    # A few minutes of slack absorbs create_time vs log-ingestion clock skew.
    ts = (floor - timedelta(minutes=5)).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    session = AuthorizedSession(creds or _az._gcp_creds())
    body = {
        "resourceNames": [f"projects/{project_id}"],
        "filter": (f'resource.type="build" resource.labels.build_id="{build_id}" '
                   f'timestamp>="{ts}"'),
        "orderBy": "timestamp asc",
        "pageSize": 1000,
    }
    resp = session.post("https://logging.googleapis.com/v2/entries:list", json=body, timeout=30)
    resp.raise_for_status()
    lines = []
    for entry in resp.json().get("entries", []):
        text = entry.get("textPayload") or entry.get("jsonPayload", {}).get("message", "")
        if text and text.strip():
            lines.append(text.rstrip())
    return "\n".join(lines[-tail:])


# Substrings that mark a *transient* Compute capacity/availability failure while
# Daisy creates the export worker VM — worth an automatic retry, since a fresh
# build often lands in a zone/pool that has room. Deliberately excludes quota
# and permission errors, which won't fix themselves on retry.
_TRANSIENT_EXPORT_MARKERS = (
    "service unavailable",
    "httperrorstatuscode:503",
    "code: 503",
    "zone_resource_pool_exhausted",
    "resource_pool_exhausted",
    "resource pool exhausted",
    "does not have enough resources",
    "resource_availability",
)


def _is_transient_export_error(text: str) -> bool:
    """True if an export failure detail looks like a retryable Compute-capacity blip."""
    tl = (text or "").lower()
    return any(m in tl for m in _TRANSIENT_EXPORT_MARKERS)


def _export_build_error_detail(project_id, build_id, creds, since, fallback: str) -> str:
    """Best-effort real error for a failed export build: the Cloud Logging step-log
    tail if we can read it, else ``fallback`` (usually the SDK's generic message)."""
    tail = ""
    try:
        tail = _fetch_cloud_build_log(project_id, build_id, creds, since=since)
    except Exception as log_err:
        _az.logger.warning("Cloud Build export: could not retrieve build log: %s", log_err)
    return tail.strip() or fallback


def _gcs_bucket_region_sync(bucket: str, creds=None) -> str:
    """Lowercase location of ``bucket`` ("us-central1"), or "" if it can't be read.

    Returns the raw GCS location, so a multi-region bucket yields "us" and a
    dual-region one "nam4" — neither matches a compute region, which is what
    callers rely on to mean "no single region to prefer". Best-effort by design:
    the export must still run if the caller lacks buckets.get."""
    try:
        from google.cloud import storage as gcs
    except ImportError:
        return ""
    try:
        client = gcs.Client(credentials=creds or _az._gcp_creds(), project=_az._cfg("gcp_project_id"))
        return (client.get_bucket(bucket).location or "").strip().lower()
    except Exception as e:
        _az.logger.warning("export: could not read location of gs://%s (%s); "
                       "zone ladder will not prefer the hub region", bucket, e)
        return ""


def _export_candidate_zones(project_id: str, preferred_zone: str, creds, limit: int = 10,
                            hub_region: str = "") -> list:
    """Ordered list of zones to try for the export worker VM.

    The Daisy exporter creates a temporary VM in a single zone and fails hard
    with ZONE_RESOURCE_POOL_EXHAUSTED when that zone is out of capacity — and,
    left to its own devices, it keeps picking the *same* zone, so a plain retry
    doesn't help. Tried in order:
      1. ``hub_region``'s UP zones (see below) — the preferred zone first if it
         happens to live there,
      2. the preferred zone and its region's other UP zones (a single-zone blip),
      3. one UP zone from each *other* US region — so a whole-region outage
         (e.g. us-central1 at capacity, observed 2026-07-15) still finds
         somewhere to run the export.

    ``hub_region`` is the region of the *destination* bucket, and it outranks
    ``preferred_zone`` because it is what decides the egress bill. The exporter
    writes the whole ~17 GB disk from the worker VM to the hub bucket, so a
    worker outside the hub's region pays inter-region egress on every attempt —
    not just on a fallback. This used to be waved off as "some GCS egress"; the
    2026-08-31 cost audit priced it at $1.32 in a single day (67 GB across four
    us-east1 attempts against a us-central1 hub), which was 15% of that month's
    entire GCP bill. Anchoring on the config's zone instead of the bucket meant
    a project whose configured zone simply differed from its hub bucket paid
    that on *every* export, first attempt included.

    Best-effort: falls back to ``[preferred]`` (or ``[""]`` — let Daisy choose)
    if the project's zones can't be enumerated."""
    pref = (preferred_zone or "").strip()
    try:
        from google.auth.transport.requests import AuthorizedSession
        session = AuthorizedSession(creds or _az._gcp_creds())
        resp = session.get(
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}/zones",
            timeout=30,
        )
        resp.raise_for_status()
        up = sorted(z["name"] for z in resp.json().get("items", [])
                    if z.get("status") == "UP" and z.get("name"))
    except Exception as e:
        _az.logger.warning("export: could not enumerate zones (%s); no zone fallback", e)
        return [pref] if pref else [""]

    return _order_export_zones(up, pref, hub_region, limit)


def _order_export_zones(up: list, preferred_zone: str, hub_region: str = "",
                        limit: int = 10) -> list:
    """Pure ordering half of :func:`_export_candidate_zones` — see its docstring
    for the ordering rules and why ``hub_region`` outranks the preferred zone.
    Split out so the ladder is testable without a cloud account."""
    pref = (preferred_zone or "").strip()

    def region_of(z: str) -> str:
        return z.rsplit("-", 1)[0]

    up_set = set(up)
    pref_region = region_of(pref) if pref else ""
    hub = (hub_region or "").strip().lower()
    ordered: list = []

    def add(z: str) -> None:
        if z and z not in ordered:
            ordered.append(z)

    # The hub bucket's region first — it owns the egress bill. A multi-region or
    # dual-region bucket ("US", "NAM4") has no single region to match, so `hub`
    # simply won't equal any region_of(z) and this block no-ops.
    if hub:
        if pref in up_set and region_of(pref) == hub:
            add(pref)
        for z in up:
            if region_of(z) == hub:
                add(z)
    if pref in up_set:
        add(pref)
    for z in up:                       # same-region siblings (single-zone blip)
        if region_of(z) == pref_region:
            add(z)
    seen_regions = set()               # then one zone per other US region
    for z in up:
        r = region_of(z)
        if r in (pref_region, hub) or not r.startswith("us-") or r in seen_regions:
            continue
        seen_regions.add(r)
        add(z)

    return ordered[:limit] or ([pref] if pref else [""])


def _export_custom_image_to_vhd_sync(
    project_id: str,
    image_name: str,
    dest_bucket: str,
    dest_object: str,
    network: str,
    subnet: str,
    timeout: int,
    progress_cb,
    zone: str = "",
    retry_delay: int = 20,
) -> dict:
    """Trigger the Daisy gce_vm_image_export workflow via Cloud Build.

    The container `gcr.io/compute-image-tools/gce_vm_image_export` accepts
    `-format=vpc` to produce a VHD blob written to gs://dest_bucket/dest_object.
    Args also include `-source_image` and `-destination_uri`.

    On a transient Compute-capacity failure (503 SERVICE_UNAVAILABLE /
    ZONE_RESOURCE_POOL_EXHAUSTED while creating the export worker VM) the export
    is retried in a *different* zone via the `-zone` flag — same-region siblings
    first, then other US regions if the whole region is out of capacity — a plain
    retry is useless because the exporter otherwise keeps picking the same
    exhausted zone (see _export_candidate_zones). Non-transient failures (quota,
    permissions, a bad source image) raise immediately. ``zone`` is the preferred
    first zone.

    Returns {gs_url, format, build_id}.
    """
    from google.cloud.devtools import cloudbuild_v1
    creds = _az._gcp_creds()
    client = cloudbuild_v1.CloudBuildClient(credentials=creds)

    dest_uri = f"gs://{dest_bucket}/{dest_object}"
    base_args = [
        "-timeout=" + f"{max(timeout - 600, 600)}s",
        "-source_image=" + image_name,
        "-client_id=api",
        "-format=vpc",
        "-destination_uri=" + dest_uri,
    ]
    if network:
        base_args.append("-network=" + network)
    if subnet:
        base_args.append("-subnet=" + subnet)

    # Prefer the hub bucket's own region: the worker writes the whole disk there,
    # so any other region bills inter-region egress on every attempt.
    zones = _export_candidate_zones(
        project_id, zone, creds, hub_region=_gcs_bucket_region_sync(dest_bucket, creds))
    total = len(zones)
    last_err: Optional[_az.GCPError] = None
    for attempt, z in enumerate(zones, start=1):
        args = list(base_args)
        if z:
            args.append("-zone=" + z)
        build = cloudbuild_v1.Build(
            steps=[
                cloudbuild_v1.BuildStep(
                    name="gcr.io/compute-image-tools/gce_vm_image_export:release",
                    args=args,
                    env=["BUILD_ID=$BUILD_ID"],
                )
            ],
            timeout={"seconds": timeout},
            tags=["vm-cli-dashboard", "image-export"],
            # Force step output to Cloud Logging (not GCS-only, which is the default
            # here and leaves nothing queryable). Without this the build's real error
            # — e.g. the Daisy ZONE_RESOURCE_POOL_EXHAUSTED — never reaches Cloud
            # Logging, so _fetch_cloud_build_log finds only audit entries and the job
            # falls back to the generic "Build failed". Requires the build's service
            # account to have roles/logging.logWriter (granted in setup-gcp.sh).
            options=cloudbuild_v1.BuildOptions(
                logging=cloudbuild_v1.BuildOptions.LoggingMode.CLOUD_LOGGING_ONLY,
            ),
        )

        if progress_cb:
            where = f" in {z}" if z else ""
            suffix = f" (attempt {attempt}/{total}{where})" if total > 1 else where
            progress_cb(f"Submitting Cloud Build export for {image_name} → {dest_uri}{suffix}")

        op = client.create_build(project_id=project_id, build=build)
        metadata = op.metadata
        build_id = metadata.build.id if metadata and metadata.build else ""
        build_create = getattr(metadata.build, "create_time", None) if (metadata and metadata.build) else None
        if progress_cb and build_id:
            progress_cb(f"Cloud Build {build_id} started — polling")

        # op.result() blocks until the build finishes and RAISES on failure with a
        # useless generic "Build failed; check build logs for details". Pull the
        # build's own log tail (the Daisy error — a ZONE_RESOURCE_POOL_EXHAUSTED,
        # a 503 creating the worker VM, a permission denial) so the operator sees
        # the real reason instead of having to `gcloud builds log`.
        try:
            result = op.result(timeout=timeout)
            status = cloudbuild_v1.Build.Status(result.status).name if result.status else "UNKNOWN"
            if status == "SUCCESS":
                if progress_cb:
                    progress_cb(f"Export complete: {dest_uri}")
                return {"gs_url": dest_uri, "format": "vhd", "build_id": build_id}
            detail = _export_build_error_detail(
                project_id, build_id, creds, build_create, result.status_detail or status)
            err = _az.GCPError(f"Cloud Build {build_id} ended in status {status}:\n{detail}")
        except Exception as build_err:
            detail = _export_build_error_detail(
                project_id, build_id, creds, build_create, str(build_err))
            err = _az.GCPError(f"Cloud Build {build_id or '(unknown)'} export failed:\n{detail}")

        last_err = err
        if attempt < total and _is_transient_export_error(str(err)):
            next_zone = zones[attempt]
            _az.logger.warning("Cloud Build export: transient failure in zone %r (attempt %d/%d), "
                           "retrying in %r: %s", z or "(default)", attempt, total, next_zone,
                           detail.splitlines()[-1] if detail else "")
            if progress_cb:
                progress_cb(f"Export hit a capacity error in {z or 'the default zone'}; "
                            f"retrying in {next_zone} in {retry_delay}s…")
            time.sleep(retry_delay)
            continue
        raise err

    # Loop only exits here if the last attempt failed transiently with no zones left.
    raise last_err


async def export_custom_image_to_vhd(
    project_id: str,
    image_name: str,
    dest_bucket: str,
    dest_object: str,
    network: str = "",
    subnet: str = "",
    timeout: int = 7200,
    progress_cb=None,
    zone: str = "",
) -> dict:
    """Export a GCE custom image to a VHD on GCS via the Daisy workflow.

    Returns {gs_url, format, build_id}. progress_cb is an optional sync callable
    taking a single string for streaming status into a Job log. ``zone`` is the
    preferred zone for the export worker VM; on a capacity failure the export
    retries in sibling zones of the same region.
    """
    try:
        from google.cloud.devtools import cloudbuild_v1  # noqa: F401
    except ImportError:
        raise _az.GCPError("google-cloud-build is not installed — run: pip install google-cloud-build")
    try:
        return await _az._to_thread(
            _export_custom_image_to_vhd_sync,
            project_id, image_name, dest_bucket, dest_object,
            network, subnet, timeout, progress_cb, zone,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to export image {image_name} to VHD: {e}") from e


# ── Import GCS-staged tar.gz → custom image (cross-cloud promote target) ─────

# images.insert from a raw-disk tarball converts server-side and can take a
# while for a multi-GB disk; 40 min is generous but still bounds a genuinely
# stuck operation so it fails the promote instead of hanging forever.
_IMAGE_INSERT_TIMEOUT_S = 2400


def _create_image_from_gcs_sync(
    project_id: str,
    image_name: str,
    gcs_url: str,
    description: str,
    family: str,
    progress_cb,
) -> dict:
    """Call `compute.images.insert` with `rawDisk.source = <gs://...>` and
    poll until the operation completes. Returns
    {name, self_link, status}. Mirrors the AWS / Azure import shape so the
    image-registry orchestration can treat all three targets uniformly.

    The GCS object must be a .tar.gz containing exactly one `disk.raw`
    entry — see runners/promote/entrypoint.py for the wrapping step.
    """
    _az._require_compute()
    from google.cloud import compute_v1

    if progress_cb:
        progress_cb(f"Creating custom image '{image_name}' in {project_id} from {gcs_url}")

    creds = _az._gcp_creds()
    images_client = compute_v1.ImagesClient(credentials=creds)

    # compute.images.insert rejects the gs:// scheme for rawDisk.source ("not a
    # valid Google Cloud Storage object or Artifact Registry URL") — it requires
    # the https://storage.googleapis.com/<bucket>/<object> form. Normalise here so
    # the caller can pass either.
    raw_source = gcs_url
    if raw_source.startswith("gs://"):
        raw_source = "https://storage.googleapis.com/" + raw_source[len("gs://"):]

    image = compute_v1.Image(
        name=image_name,
        description=description,
        family=family or None,
        raw_disk=compute_v1.RawDisk(source=raw_source),
    )
    op = images_client.insert(project=project_id, image_resource=image)
    # Bounded wait: a stuck images.insert (unreadable/malformed rawDisk source)
    # must fail the promote, not hang the in-app background task forever.
    import concurrent.futures
    try:
        op.result(timeout=_IMAGE_INSERT_TIMEOUT_S)  # blocks until READY/FAILED
    except concurrent.futures.TimeoutError:
        raise _az.GCPError(
            f"Custom image '{image_name}' did not finish creating within "
            f"{_IMAGE_INSERT_TIMEOUT_S // 60} min — the source object may be "
            f"unreadable or malformed ({raw_source[:120]})."
        )

    created = images_client.get(project=project_id, image=image_name)
    if progress_cb:
        progress_cb(f"Image insert returned: status={created.status} ({created.self_link})")
    return {
        "name": created.name,
        "self_link": created.self_link,
        "status": created.status or "",
    }


async def create_image_from_gcs(
    project_id: str,
    image_name: str,
    gcs_url: str,
    description: str = "",
    family: str = "",
    progress_cb=None,
) -> dict:
    """Create a GCP custom image from a tar.gz on GCS. Returns
    {name, self_link, status}. Caller is expected to have already staged
    the tar.gz at `gcs_url` (the promote runner does this)."""
    try:
        return await _az._to_thread(
            _create_image_from_gcs_sync,
            project_id, image_name, gcs_url, description, family, progress_cb,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to create image '{image_name}' from {gcs_url}: {e}") from e


# ── Cloud Run Promote-runner Job ─────────────────────────────────────────────

_PROMOTE_RUNNER_PREFIX = "promote-runner"


def _run_cloud_run_promote_runner_sync(
    project_id: str,
    region: str,
    image: str,
    runner_args: list,
    job_id: str,
    cpu: str,
    memory: str,
    timeout_seconds: int,
    vpc_connector: str = "",
    service_account_email: str = "",
) -> tuple:
    """Create a Cloud Run Job that runs the promote-runner image, wait for it
    to finish, return (exit_code, log_output), and delete the job.

    Modelled on `_run_cloud_run_ansible_sync` — same create/run/poll/delete
    shape. Differences:
      - Container args come from `runner_args`, not env-var-decoded script.
      - Wider default CPU/memory (qemu-img headroom for multi-GB VHDs).
      - Optional service account so the container can write to the dest
        GCS bucket via workload identity instead of a JSON key.
    """
    import time
    _az._require_run()
    from google.cloud import run_v2

    creds = _az._gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    job_name = f"{_PROMOTE_RUNNER_PREFIX}-{job_id[:8]}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    container = run_v2.Container(
        image=image,
        # Dockerfile ENTRYPOINT runs the python script; `args` becomes argv.
        # Cloud Run distinguishes command (override entrypoint) from args
        # (append to entrypoint), so we use `args` to keep the entrypoint
        # intact.
        args=list(runner_args),
        resources=run_v2.ResourceRequirements(
            limits={"cpu": cpu, "memory": memory},
        ),
    )

    task_template = run_v2.TaskTemplate(
        containers=[container],
        max_retries=0,
        timeout=f"{int(timeout_seconds)}s",
    )
    if service_account_email:
        task_template.service_account = service_account_email

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector:
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "promote-runner"},
    )

    _az.logger.info(
        "Cloud Run promote-runner: creating job %s in %s/%s",
        job_name, project_id, region,
    )
    # The job name is derived from the image id (stable across runs), so a run
    # that was cancelled or whose app process restarted before the finally-delete
    # ran can leave the job behind — making create_job 409 "already exists".
    # Best-effort delete any stale instance first so retries are idempotent.
    from google.api_core import exceptions as _gcp_exc
    try:
        jobs_client.delete_job(name=job_resource_name).result()
        _az.logger.info("Cloud Run promote-runner: removed stale job %s before create", job_name)
    except _gcp_exc.NotFound:
        pass
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        try:
            execution = run_op.result()
            execution_name = execution.name

            # Poll until completion. Multi-GB image transfers + qemu-img + tar
            # can easily exceed 20 minutes, so allow up to 2h by default.
            waited = 0
            # Poll every 10s; ceiling at the explicit timeout passed in (the
            # Cloud Run Job's own timeout will cut us off too).
            while waited < timeout_seconds:
                exec_info = executions_client.get_execution(name=execution_name)
                if exec_info.completion_time and not exec_info.reconciling:
                    succeeded = exec_info.succeeded_count or 0
                    failed = exec_info.failed_count or 0
                    exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                    break
                time.sleep(10)
                waited += 10
        except Exception as run_err:
            # The run LRO raises when the execution fails to reach a clean state
            # (e.g. the task was OOM-killed). Keep exit_code=1 and fall through to
            # log retrieval so the container's own output is surfaced instead of a
            # bare Cloud Run "Task ... exit code 1". execution_name may be None here.
            _az.logger.warning("Cloud Run promote-runner: execution failed: %s", run_err)

        try:
            output = _az._fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds)
        except Exception as log_err:
            _az.logger.warning("Cloud Run promote-runner: could not retrieve logs: %s", log_err)
            output = f"(failed to retrieve Cloud Logging entries: {log_err})"

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            _az.logger.info("Cloud Run promote-runner: deleted job %s", job_name)
        except Exception as del_err:
            _az.logger.warning("Cloud Run promote-runner: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_promote_runner_task(
    project_id: str,
    region: str,
    image: str,
    runner_args: list,
    job_id: str,
    cpu: str = "4",
    memory: str = "16Gi",
    timeout_seconds: int = 7200,
    vpc_connector: str = "",
    service_account_email: str = "",
) -> tuple:
    """Run the promote-runner image as a Cloud Run Job. Returns
    (exit_code, log_output)."""
    try:
        return await _az._to_thread(
            _run_cloud_run_promote_runner_sync,
            project_id, region, image, runner_args, job_id,
            cpu, memory, timeout_seconds, vpc_connector, service_account_email,
        )
    except _az.GCPError:
        raise
    except Exception as e:
        raise _az.GCPError(f"Failed to run Cloud Run promote-runner job: {e}") from e


def _delete_gcs_object_sync(bucket: str, object_name: str) -> None:
    """Delete a single GCS object. Used for promote cleanup after the
    cloud-side image-create reaches READY."""
    try:
        from google.cloud import storage as gcs  # noqa: F401
    except ImportError:
        raise _az.GCPError("google-cloud-storage is not installed")
    from google.cloud import storage as gcs
    client = gcs.Client(credentials=_az._gcp_creds(), project=_az._cfg("gcp_project_id"))
    client.bucket(bucket).blob(object_name).delete()


async def delete_gcs_object(bucket: str, object_name: str) -> None:
    """Best-effort cleanup of a staged GCS object. Targets an explicit bucket
    so it works even when the staging lives outside `storage_gcs_bucket`."""
    try:
        await _az._to_thread(_delete_gcs_object_sync, bucket, object_name)
    except Exception as e:
        raise _az.GCPError(f"Failed to delete gs://{bucket}/{object_name}: {e}") from e


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import gcp_service as _az  # noqa: E402
