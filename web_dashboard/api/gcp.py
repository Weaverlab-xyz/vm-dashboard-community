"""
GCP (Google Cloud Platform) API endpoints.

Mirrors the AWS and Azure router patterns:
  - config helpers read from config_service (DB) first, fall back to settings
  - background tasks create a Job record and update progress
  - cache_service used for expensive GCP API calls
"""
import json
import logging
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..config import settings
from ..database import Job, User, get_db
from ..models.gcp import (
    GCPCreateImageRequest,
    GCPBulkDeployJobResult,
    GCPBulkDeployRequest,
    GCPBulkDeployResponse,
    GCPDeployRequest,
    GCPDeployResponse,
    GCPImageListResponse,
    GCPInstanceListResponse,
    GCPNetworkOptions,
    GCPSSHKeyDetail,
)
from ..models.vm_pra import VmPraRequest
from .workgroups import enforce_secret_bindings
from ..models.schedule import SCHEDULE_FIELDS, ScheduleRequestMixin
from ..services import change_window_service, cache_service, cloud_stats, deploy_batch, job_service, region_catalog, workgroup_service
from ..services import gcp_service
from .auth import require_admin, require_permission
from ..services import vm_suspend_policy
from ..services import tag_policy
from ..services import vm_pra_service
from . import unmanaged
from . import tag_batch
from .power_batch import queue_power_batch

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/gcp", tags=["gcp"])


# ── Config helpers ────────────────────────────────────────────────────────────

def _find_deploy_job(db: Session, job_type: str, meta_key: str, value: str):
    """The completed, not-yet-destroyed deploy job for one resource, or None.

    Shared by destroy and power so the two cannot disagree about what counts as an active
    deployment — they resolve the same row, and therefore the same workgroup.
    """
    for job in (db.query(Job)
                .filter(Job.job_type == job_type, Job.status == "completed")
                .order_by(Job.created_at.desc())
                .all()):
        meta = job.metadata_dict
        if meta.get(meta_key) == value and not meta.get("destroyed"):
            return job
    return None


def _gcp_cfg(key: str, fallback: str = "") -> str:
    from ..services import config_service
    return config_service.get(key) or getattr(settings, key, None) or fallback


def _gcp_project() -> str:
    return _gcp_cfg("gcp_project_id")


def _gcp_zone() -> str:
    return _gcp_cfg("gcp_zone") or "us-central1-a"


def _gcp_region() -> str:
    zone = _gcp_zone()
    cfg_region = _gcp_cfg("gcp_region")
    if cfg_region:
        return cfg_region
    parts = zone.rsplit("-", 1)
    return parts[0] if len(parts) == 2 else zone


# Cache identities for the two project-scoped GCP caches. Exported as builders so
# every reader and writer produces a byte-identical key — same convention as
# api/aws.py and api/azure.py. GCP has no startup warmer, but the read/write split
# inside this module is enough to make a drifted key a silent permanent miss.
CACHE_KEY_INSTANCES = "gcp_instances"
CACHE_KEY_CUSTOM_IMAGES = "gcp_custom_images"


def instances_cache_key(project_id: str) -> str:
    """Cache key for the dashboard GCE inventory, scoped to the project it was read
    from. Three call sites share it (`_build_gcp_instances` writes, `list_instances`
    and `_gcp_instances_unfiltered` read) and a write/read key that disagree is a
    silent permanent miss, so they resolve it here rather than each spelling it out.

    Project, not region: `_build_gcp_instances` already iterates every zone a deploy
    job recorded, so the payload spans regions by construction. What it does *not*
    span is projects — `gcp_project_id` is operator-changeable in Settings, and the
    cached payload literally embeds the `project_id` it was built for, so after a
    switch the page kept reporting the old project's instances under its old id."""
    return cache_service.key_param(CACHE_KEY_INSTANCES, project=project_id)


def custom_images_cache_key(project_id: str) -> str:
    """Cache key for the custom (private) image list, scoped per project.

    A custom image lives in the project that owns it, and the payload echoes the
    `project_id` back. GCE images are global *within* a project, so project is the
    only dimension needed here — not region."""
    return cache_service.key_param(CACHE_KEY_CUSTOM_IMAGES, project=project_id)


def _resolve_zone(zone: Optional[str]) -> str:
    """Resolve the effective GCE zone for a request. Format validation is delegated
    to the shared region catalog; a blank/None zone falls back to the configured
    default (``_gcp_zone()``); a malformed zone is rejected with HTTP 400 so a typo
    can't silently deploy into the default zone."""
    if zone is None or not zone.strip():
        return _gcp_zone()
    z = region_catalog.normalize("gcp", zone)
    if not region_catalog.validate_zone(z):
        raise HTTPException(status_code=400, detail=f"Invalid GCP zone '{zone}'")
    return z


def _region_from_zone(zone: str) -> str:
    """Derive the region a zone belongs to (us-central1-a → us-central1). Falls
    back to the configured default region (``_gcp_region()``, which derives from the
    configured zone when ``gcp_region`` is unset) if the zone doesn't parse."""
    parts = (zone or "").rsplit("-", 1)
    if len(parts) == 2 and region_catalog.validate("gcp", parts[0]):
        return parts[0]
    return _gcp_region()


def _reject_cross_region_subnetwork(subnetwork: str, zone: str, region: str) -> None:
    """400 when an explicitly-picked subnetwork lives in another region than ``zone``.

    GCE catches this itself, but only at insert time and only as::

        Invalid value for field 'resource.networkInterfaces[0].subnetwork': …
        Scope of the specified subnetwork doesn't match the scope of the instance

    — which names neither region, and arrives after the job rows exist (a bulk deploy
    creates N children and fails all of them). Rejecting the request instead keeps the
    mismatch in front of the operator, where it is fixable.

    Blank subnets and bare names are left alone: those are region-qualified from the
    instance zone downstream (``gcp_service._qualify_subnetwork``) and cannot conflict.
    """
    sn_region = gcp_service.subnetwork_region(subnetwork)
    if not sn_region or sn_region == region:
        return
    raise HTTPException(
        status_code=400,
        detail=(f"Subnetwork is in {sn_region} but zone {zone} is in {region}. "
                f"GCP subnetworks are regional — pick a {region} subnetwork, or a zone "
                f"in {sn_region}."),
    )






def _gcp_ssh_secret() -> str:
    return _gcp_cfg("gcp_ssh_key_secret_name")




def _validate_workgroup(db: Session, user: User, workgroup: str) -> str:
    """Validate that `workgroup` exists and the user has access. Returns canonical name."""
    wg = workgroup_service.get(db, workgroup)
    if not wg:
        raise HTTPException(status_code=400, detail=f"Unknown workstream '{workgroup}'")
    canonical = wg.name
    if not user.is_effective_admin and canonical not in [w.lower() for w in user.workgroups_list]:
        raise HTTPException(status_code=403, detail=f"You do not have access to workstream '{canonical}'")
    return canonical


def _accessible_workgroups(user: User) -> Optional[List[str]]:
    """Return the canonical workgroup names the user can see, or None for administrators
    (flag, role or Entitle grant -- `is_effective_admin`, the same rule as require_admin)."""
    if user.is_effective_admin:
        return None
    return [w.lower() for w in user.workgroups_list]


def _assert_can_act(user: User, workgroup, what: str, action: str = "destroy it") -> None:
    """Refuse acting on something this user cannot see.

    Guards both teardown and power: the question is ownership, which does not
    change with the verb.

    Reads this module's own :func:`_accessible_workgroups`, so the Destroy button and
    the instance list cannot disagree about who owns what. A resource with no deploy job has
    no workgroup, which makes it admin-only — the same answer the listing gives. "Admin"
    is ``is_effective_admin``, through ``_accessible_workgroups``, as everywhere in the app.
    """
    accessible = _accessible_workgroups(user)
    if accessible is None:
        return
    wg = (workgroup or "").strip().lower()
    if not wg:
        raise HTTPException(
            status_code=403,
            detail=(f"{what} is not assigned to a workstream, so only an admin can "
                    f"{action}."))
    if wg not in accessible:
        raise HTTPException(
            status_code=403, detail=f"Access denied to workstream '{wg}'")


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/public-images", response_model=GCPImageListResponse)
async def list_public_images(
    os_filter: str = Query("all", description="Filter by OS: all/debian/ubuntu/rhel/rocky/centos/cos/windows"),
    current_user: User = Depends(require_permission("gcp", "read")),
):
    """List GCP public images from well-known image projects."""
    cache_key = cache_service.key_global(f"gcp_public_images_{os_filter}")
    cached = await cache_service.get(cache_key)
    if cached:
        return cached["data"]

    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured — run the setup wizard.")

    try:
        images = await gcp_service.list_public_images(os_filter=os_filter)
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    result = GCPImageListResponse(images=images, project_id=project_id)
    await cache_service.set(cache_key, result.model_dump(), ttl=600)
    return result


@router.get("/custom-images", response_model=GCPImageListResponse)
async def list_custom_images(
    current_user: User = Depends(require_permission("gcp", "read")),
):
    """List custom (private) images in the configured GCP project."""
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured — run the setup wizard.")

    # Keyed per project: a custom image lives in the project that owns it, and
    # `gcp_project_id` is operator-changeable in Settings. Under a single global key
    # the old project's images (and the `project_id` echoed in this very payload)
    # were served for the whole TTL after the switch. GCE images are global within a
    # project, so project is the only dimension needed here — not region.
    cache_key = custom_images_cache_key(project_id)
    cached = await cache_service.get(cache_key)
    if cached:
        return cached["data"]

    try:
        images = await gcp_service.list_custom_images(project_id=project_id)
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    result = GCPImageListResponse(images=images, project_id=project_id)
    await cache_service.set(cache_key, result.model_dump(), ttl=120)
    return result


@router.get("/network-options", response_model=GCPNetworkOptions)
async def network_options(
    zone: Optional[str] = None,
    bust: bool = Query(False),
    current_user: User = Depends(require_permission("gcp", "read")),
):
    """Return zones, machine types, and subnetworks for a project/region. ``?zone=``
    scopes the lookup to a specific zone's region (defaults to the configured
    zone/region); the cache is keyed per region so regions never collide."""
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured — run the setup wizard.")

    # No zone param → keep the exact historical defaults (honours the gcp_region
    # config override). An explicit zone derives its own region.
    if zone:
        _zone = _resolve_zone(zone)
        _region = _region_from_zone(_zone)
    else:
        _zone = _gcp_zone()
        _region = _gcp_region()

    # The Zone dropdown must offer zones across every configured region, not just
    # the current one — otherwise multi-region setups (gcp_region_configs) can't
    # deploy outside the default region. Collect the default region plus every
    # per-region config set so the returned zone list spans all of them.
    from ..services import region_config
    _zone_regions = set(region_config.load_region_configs("gcp").keys())
    _zone_regions.add(_gcp_region())
    _zone_regions.add(_region)

    cache_key = cache_service.key_param("gcp_network_opts", region=_region)
    if not bust:
        cached = await cache_service.get(cache_key)
        if cached:
            # cache_service.get() wraps the payload in {"data": ..., "cached_at": ...};
            # return the inner payload so the response matches the cache-miss shape
            # (issue #5 — deploy modal dropdowns were blank on cache hit because the
            # frontend received {data, cached_at} instead of the options dict).
            return cached["data"]

    try:
        opts = await gcp_service.get_network_options(
            project_id=project_id,
            region=_region,
            zone=_zone,
            zone_regions=sorted(_zone_regions),
        )
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    from datetime import datetime, timezone
    opts["cached_at"] = datetime.now(timezone.utc).isoformat()
    result = GCPNetworkOptions(**opts)
    await cache_service.set(cache_key, result.model_dump(), ttl=300)
    return result


async def _build_gcp_instances(db, project_id: str) -> list:
    """Query completed, non-destroyed gce_deploy jobs, fetch live per-zone state,
    cache the full list under `gcp_instances`, and return it (unfiltered). Shared
    by /instances and /dashboard-stats. Raises gcp_service.GCPError on a live-API
    failure (callers decide how to surface it)."""
    deploy_jobs = (
        db.query(Job)
        .filter(Job.job_type == "gce_deploy", Job.status == "completed")
        .order_by(Job.created_at.desc())
        .all()
    )
    by_zone: dict = {}
    job_meta: dict = {}
    for job in deploy_jobs:
        if not job.extra_data:
            continue
        try:
            data = json.loads(job.extra_data)
        except Exception:
            continue
        if data.get("destroyed"):
            continue
        name = data.get("instance_name")
        zone = data.get("zone") or _gcp_zone()
        if name:
            by_zone.setdefault(zone, []).append(name)
            # Pure policy, no I/O — the same function the power path warns with and
            # the suspend scheduler refuses with. Read here so the page can name the
            # count in its confirmation BEFORE queueing.
            # The literal — the query filters on `gce_deploy` already.
            _ok, _why = vm_suspend_policy.schedulable("gce_deploy", data)
            job_meta[name] = {
                "job_id": job.id,
                "deployed_by": job.created_by,
                "extra": data,
                "workgroup": (job.workgroup or data.get("workgroup") or "").lower() or None,
                "suspend_warning": None if _ok else _why,
                "pra_jump_id": vm_pra_service.jump_id(data),
            }

    instances = []
    for zone, names in by_zone.items():
        region = _region_from_zone(zone)
        live = await gcp_service.describe_instances(project_id=project_id, zone=zone, instance_names=names)
        for inst in live:
            meta = job_meta.get(inst["instance_name"], {})
            inst["job_id"] = meta.get("job_id")
            inst["deployed_by"] = meta.get("deployed_by")
            inst["workgroup"] = meta.get("workgroup") or inst.get("workgroup")
            inst["suspend_warning"] = meta.get("suspend_warning")
            inst["pra_jump_id"] = meta.get("pra_jump_id")
            inst["os_type"] = (meta.get("extra") or {}).get("os_type") or ""
            inst["region"] = inst.get("region") or region
            # GCE calls them labels. The service hands over the raw dict; the page
            # binds to the classified chip list.
            inst["tags"] = tag_policy.normalise(inst.get("tags"), "gcp")
            instances.append(inst)

    full = GCPInstanceListResponse(instances=instances, project_id=project_id, zone=_gcp_zone())
    await cache_service.set(instances_cache_key(project_id), full.model_dump(), ttl=60)
    return instances


async def _gcp_instances_unfiltered(db, project_id: str) -> list:
    """Full dashboard GCE instances, cache-aware (reads the gcp_instances cache,
    builds + caches on miss)."""
    cached = await cache_service.get(instances_cache_key(project_id))
    if cached:
        return (cached.get("data") or {}).get("instances") or []
    return await _build_gcp_instances(db, project_id)


_IDENTITY_CACHE_KEY = "gcp_identity_keys"
_IDENTITY_TTL = 60


@router.get("/identities", summary="Service account keys: age and expiry, read-only")
async def gcp_identities(_: User = Depends(require_admin)) -> dict:
    from ..services import feature_flags
    if not feature_flags.flags().get("cloud_identity_discovery_enabled"):
        # 404, not 403: with the flag off the capability does not exist.
        raise HTTPException(status_code=404,
                            detail="Cloud identity discovery is not enabled on this instance.")
    try:
        result, cached_at = await cache_service.get_or_refresh(
            _IDENTITY_CACHE_KEY, _IDENTITY_TTL, gcp_service.list_service_account_keys)
    except gcp_service.GCPError as exc:
        logger.warning("Service account keys discovery failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    return {**result, "cached_at": cached_at, "cloud": "gcp"}


_SECRETS_CACHE_KEY = "gcp_secrets_inventory"


@router.get("/secrets", summary="Secret Manager inventory: names and dates, never a value")
async def gcp_secrets(_: User = Depends(require_admin)) -> dict:
    """Secret Manager secrets, read-only, on the Cloud credentials flag and admin gate. Lists
    metadata only: nothing here or behind it reads a value."""
    from ..services import feature_flags
    if not feature_flags.flags().get("cloud_identity_discovery_enabled"):
        raise HTTPException(status_code=404,
                            detail="Cloud identity discovery is not enabled on this instance.")
    try:
        result, cached_at = await cache_service.get_or_refresh(
            _SECRETS_CACHE_KEY, _IDENTITY_TTL, gcp_service.list_secret_manager_secrets)
    except gcp_service.GCPError as exc:
        logger.warning("Secret Manager inventory failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    # The join runs on each request rather than in the cache, so a reference added in
    # Settings shows as managed at once.
    from ..services import cloud_secret_discovery as csd
    result = csd.with_references(result)
    return {**result, "cached_at": cached_at, "cloud": "gcp"}


@router.get("/dashboard-stats")
async def gcp_dashboard_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "read")),
):
    """One-call counts for the GCP dashboard tiles (instances total+running,
    custom images total) — reuses the gcp_instances / gcp_custom_images caches +
    RBAC. A null section → the tile shows unavailable."""
    out = {"instances": None, "images": None}
    project_id = _gcp_project()
    if not project_id:
        return out
    try:
        instances = await _gcp_instances_unfiltered(db, project_id)
        accessible = _accessible_workgroups(current_user)
        out["instances"] = cloud_stats.summarize_instances(instances, accessible, "status")
        out["instances"]["by_region"] = cloud_stats.summarize_by_region(
            instances, accessible, "status", "region")
    except gcp_service.GCPError:
        pass
    try:
        cached = await cache_service.get(
            custom_images_cache_key(project_id))
        if cached:
            imgs = (cached.get("data") or {}).get("images") or []
        else:
            imgs = await gcp_service.list_custom_images(project_id=project_id)
        out["images"] = {"total": len(imgs)}
    except gcp_service.GCPError:
        pass
    return out


# ── Instances this dashboard did not deploy ──────────────────────────────────

async def _fetch_unmanaged_live() -> list:
    """Every instance in the project. One aggregated call rather than a zone fan-out: the
    zones the dashboard knows about are the ones it deployed into, which is precisely the
    set that cannot contain somebody else's VM."""
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400,
                            detail="GCP project ID not configured — run the setup wizard.")
    return await gcp_service.list_all_instances(project_id)


router.add_api_route(
    "/unmanaged",
    unmanaged.unmanaged_endpoint(
        "gcp", job_type="gce_deploy", fetch_live=_fetch_unmanaged_live,
        accessible_workgroups=_accessible_workgroups,
        cache_key="gcp_unmanaged_instances",
        user_dep=require_permission("gcp", "read")),
    methods=["GET"],
    summary="GCE instances this dashboard did not deploy (power only, never destroy)")


@router.get("/instances", response_model=GCPInstanceListResponse)
async def list_instances(
    bust: bool = Query(False),
    workgroup: Optional[str] = None,
    current_user: User = Depends(require_permission("gcp", "read")),
    db: Session = Depends(get_db),
):
    """List GCE instances deployed via this dashboard (derived from job records + live GCP state).

    Non-admins see only instances whose Job.workgroup (or `workgroup` label) is
    in their workgroup list. `?workgroup=<name>` narrows further.
    """
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured — run the setup wizard.")

    accessible = _accessible_workgroups(current_user)
    if workgroup is not None:
        canonical = workgroup.lower()
        if accessible is not None and canonical not in accessible:
            raise HTTPException(status_code=403, detail=f"No access to workstream '{canonical}'")

    cache_key = instances_cache_key(project_id)
    if not bust:
        cached = await cache_service.get(cache_key)
        if cached:
            # cache_service.get() wraps the payload in {"data": ..., "cached_at": ...};
            # unwrap to get the actual response (GCPInstanceListResponse shape).
            payload = cached.get("data") or {}
            inst_list = payload.get("instances")
            if inst_list is not None:
                filtered = []
                for inst in inst_list:
                    inst_wg = (inst.get("workgroup") or "").lower() or None
                    if workgroup is not None and inst_wg != workgroup.lower():
                        continue
                    if accessible is not None:
                        if inst_wg is None or inst_wg not in accessible:
                            continue
                    filtered.append(inst)
                payload = {**payload, "instances": filtered}
            return payload

    try:
        instances = await _build_gcp_instances(db, project_id)
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    filtered = []
    for inst in instances:
        inst_wg = (inst.get("workgroup") or "").lower() or None
        if workgroup is not None and inst_wg != workgroup.lower():
            continue
        if accessible is not None:
            if inst_wg is None or inst_wg not in accessible:
                continue
        filtered.append(inst)
    return GCPInstanceListResponse(instances=filtered, project_id=project_id, zone=_gcp_zone())


@router.get("/instances/{instance_name}/admin-password")
async def get_instance_admin_password(
    instance_name: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "write")),
):
    """The Windows administrator password of an instance deployed via this dashboard.

    Set through the windows-keys exchange at deploy and kept in Password Safe / a secret
    manager (never the dashboard database). ``gcp:write`` because it hands out a working
    administrator credential; 409 when Password Safe manages the account."""
    import asyncio
    from ..services import windows_admin_secret
    meta = owner = None
    for job in db.query(Job).filter(Job.job_type == "gce_deploy").all():
        m = job.metadata_dict
        if m.get("instance_name") == instance_name and not m.get("destroyed"):
            meta, owner = m, job
            break
    if meta is None or owner is None:
        raise HTTPException(status_code=404,
                            detail=f"No active deployment record for instance {instance_name}.")
    # A working administrator credential for the instance: only for its workstream.
    _assert_can_act(current_user, owner.workgroup, f"Instance '{instance_name}'",
                    "read its credentials")
    if meta.get("admin_password_custody") == "passwordsafe_managed":
        raise HTTPException(
            status_code=409,
            detail=(f"Password Safe manages the administrator account on {instance_name} "
                    f"(managed account {meta.get('ps_managed_account_id')}). Check the "
                    "credential out from Password Safe, or connect through the PRA Shell Jump "
                    "(or RDP jump), which injects it."))
    backend, ref = meta.get("admin_password_backend"), meta.get("admin_password_ref")
    if not (backend and ref):
        raise HTTPException(status_code=404,
                            detail=f"No stored administrator password for {instance_name} "
                                   "— Linux, or deployed before GCP Windows support.")
    try:
        password = await asyncio.to_thread(windows_admin_secret.read, backend, ref)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=f"Secrets backend read failed: {e}")
    if not password:
        raise HTTPException(status_code=404,
                            detail=f"Secret '{ref}' is empty or missing in backend '{backend}'.")
    job_service.log_audit(db, current_user.username, "gce_instance_admin_password_read",
                          details={"instance_name": instance_name, "backend": backend})
    return {"instance_name": instance_name,
            "username": meta.get("admin_username") or "gcpadmin",
            "password": password,
            "ip": meta.get("private_ip") or meta.get("public_ip"),
            "backend": backend, "secret_ref": ref}


@router.get("/secrets/ssh-key", response_model=GCPSSHKeyDetail)
async def get_configured_ssh_key(
    workgroup: str = "",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "read")),
):
    """Return a preview of the SSH public key from the configured Secret Manager secret,
    or the one bound to ``workgroup`` when it has one."""
    from .workgroups import bound_ssh_secret
    project_id = _gcp_project()
    secret_name = bound_ssh_secret(db, current_user, "gcp", workgroup) or _gcp_ssh_secret()
    if not project_id or not secret_name:
        raise HTTPException(
            status_code=404,
            detail="SSH key secret not configured — add gcp_ssh_key_secret_name in the wizard.",
        )
    try:
        pub_key = await gcp_service.get_ssh_public_key(project_id=project_id, secret_name=secret_name)
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return GCPSSHKeyDetail(secret_name=secret_name, public_key_preview=pub_key[:80])


@router.get("/secrets/ssh-keys")
async def list_ssh_key_secret_names(
    current_user: User = Depends(require_permission("gcp", "read")),
):
    """Candidate secrets for the per-launch SSH-key-secret override picker."""
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured.")
    try:
        return {"secrets": await gcp_service.list_secret_names(project_id)}
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=str(exc)) from exc


async def _validate_gcp_ssh_override(project_id: str, payload: GCPDeployRequest) -> None:
    """Validate an optional per-launch SSH-key-secret override: must be a JSON object
    carrying a public_key, else the VM would be unreachable. Shared by the single and
    batch paths so a batch can't skip a check the single deploy makes."""
    if not payload.ssh_key_secret_override:
        return
    from ..services import ssh_key_secret
    try:
        raw = await gcp_service.get_secret(project_id, payload.ssh_key_secret_override)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"SSH key secret '{payload.ssh_key_secret_override}' could not be read: {e}")
    try:
        ssh_key_secret.validate_public_key_secret(raw, secret_name=payload.ssh_key_secret_override)
    except ssh_key_secret.SshKeySecretError as e:
        raise HTTPException(status_code=400, detail=str(e))


async def _fan_out_batch(
    payload: GCPDeployRequest, db: Session, current_user: User,
    *, project_id: str, zone: str, region: str,
) -> GCPDeployResponse:
    """Fan a ``count > 1`` deploy out into one ``gce_bulk_deploy`` parent plus N
    ``queued`` ``gce_deploy`` children sharing a batch_id.

    A separate module-level function, NOT an ``if`` inside ``deploy_instance``, and
    that is load-bearing rather than stylistic: ``test_worker_dispatch``'s
    children-are-unclaimable rule walks the AST **per function**, so a create_job with
    ``children`` in its metadata sitting in the same function as the single deploy's
    ``pending`` create_job reads as a violation — the runtime branch that keeps them
    apart is invisible to a static walk. Nested defs don't help either; ast.walk
    descends into them.
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **payload.schedule_fields())

    names = deploy_batch.expand_names(payload.instance_name, payload.count, "gcp")
    deploy_batch.reject_name_collisions(db, "gce_deploy", names)
    # Policy gate every VM in the batch before creating a single row — a denial partway
    # through would strand queued children that nothing can claim or reconcile.
    await deploy_batch.enforce_admission(
        "gcp:gce:deploy",
        requests=deploy_batch.batch_request_docs(
            {"region": region, "zone": zone, "instance_type": payload.machine_type,
             "image": payload.image_self_link},
            names),
        actor=current_user, db=db,
    )
    await _validate_gcp_ssh_override(project_id, payload)

    batch_id = uuid.uuid4().hex[:12]
    children = []
    for name in names:
        # Each child carries its own complete request, with count reset to 1 so the
        # runner rebuilds a plain single deploy from it.
        child_req = payload.model_copy(update={"instance_name": name, "count": 1})
        job = job_service.create_job(
            db,
            job_type="gce_deploy",
            created_by=current_user.username,
            workgroup=payload.workgroup,
            # `queued`, not `pending`: the runner claims on status='pending', so a
            # pending child would be deployed a second time alongside its parent.
            status="queued",
            batch_id=batch_id,
            metadata={
                "project_id":      project_id,
                "zone":            zone,
                "region":          region,
                "instance_name":   name,
                "machine_type":    payload.machine_type,
                "image_self_link": payload.image_self_link,
                "image_name":      payload.image_name,
                "workgroup":       payload.workgroup,
                "bulk":            True,
                "req":             child_req.model_dump(exclude=SCHEDULE_FIELDS),
            },
        )
        job_service.set_cloud_resource_id(db, job.id, name)
        job_service.log_audit(
            db, current_user.username, "gce_deploy",
            details={"instance_name": name, "zone": zone,
                     "machine_type": payload.machine_type,
                     "workgroup": payload.workgroup, "bulk": True},
        )
        children.append({"job_id": job.id, "instance_name": name,
                         "req": child_req.model_dump(exclude=SCHEDULE_FIELDS)})

    # One parent for the batch — this is the row the runner claims, and it drives the
    # queued children above behind a single shared Jumpoint.
    parent = job_service.create_job(
        db,
        job_type="gce_bulk_deploy",
        created_by=current_user.username,
        workgroup=payload.workgroup,
        batch_id=batch_id,
        metadata={
            "project_id": project_id,
            "zone":       zone,
            "region":     region,
            "workgroup":  payload.workgroup,
            "children":   children,
        },
        **_sched,
    )
    return GCPDeployResponse(
        job_id=parent.id,
        status="pending",
        message=f"Deploying {len(names)} instances ({names[0]} … {names[-1]})…",
        count=len(names),
        batch_id=batch_id,
        job_ids=[c["job_id"] for c in children],
        names=names,
    )


# ── Bulk Deploy (multi-select: one VM per selected image) ─────────────────────

@router.post("/bulk-deploy", response_model=GCPBulkDeployResponse)
async def bulk_deploy_instances(
    req: GCPBulkDeployRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "write")),
):
    """Deploy one GCE instance per selected image, sharing one Jumpoint for the batch.

    The other axis from the deploy form's Count: that launches N copies of one image,
    this launches one VM per image the operator ticked.

    The runner needs no changes for this — ``gce_bulk_deploy`` already rebuilds a full
    ``GCPDeployRequest`` per child from ``children[].req``, so a per-child image is
    simply a different value in a field it already reads.
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    if not req.items:
        raise HTTPException(status_code=400, detail="At least one image is required.")

    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured — run the setup wizard.")

    zone = _resolve_zone(req.zone)
    region = _region_from_zone(zone)
    _reject_cross_region_subnetwork(req.subnetwork, zone, region)
    workgroup = _validate_workgroup(db, current_user, req.workgroup)
    enforce_secret_bindings("gcp", req, workgroup, current_user)

    # Names here are typed per row in the bulk modal, so unlike the count path they can
    # genuinely repeat. Both checks run before anything is created.
    names = [i.instance_name for i in req.items]
    for name in names:
        deploy_batch.validate_name(name, "gcp")
    deploy_batch.reject_name_collisions(db, "gce_deploy", names)

    # Policy gate every VM before the first create_job — a denial partway through would
    # strand queued children that nothing can claim or reconcile. Per item because each
    # carries its own image.
    await deploy_batch.enforce_admission(
        "gcp:gce:deploy",
        requests=[{"region": region, "zone": zone,
                   "instance_type": req.machine_type, "image": item.image_self_link,
                   "name": item.instance_name,
                   "count": len(req.items), "batch": True}
                  for item in req.items],
        actor=current_user, db=db,
    )

    batch_id = uuid.uuid4().hex[:12]
    children, results = [], []
    for item in req.items:
        # Each child carries a complete single-deploy request — its own image, count 1.
        child_req = GCPDeployRequest(
            image_self_link=item.image_self_link,
            image_name=item.image_name,
            instance_name=item.instance_name,
            machine_type=req.machine_type,
            zone=zone,
            subnetwork=req.subnetwork,
            create_external_ip=req.create_external_ip,
            ssh_username=req.ssh_username,
            disk_size_gb=req.disk_size_gb,
            network_tags=req.network_tags,
            workgroup=workgroup,
            register_in_entitle=req.register_in_entitle,
            register_in_passwordsafe=req.register_in_passwordsafe,
            ad_directory_id=req.ad_directory_id,
            ad_ou=req.ad_ou,
            entra_join_mode=req.entra_join_mode,
            enable_rdp=req.enable_rdp,
            ssh_key_secret_override=req.ssh_key_secret_override,
            enable_pra=req.enable_pra,
            skip_post_deploy=req.skip_post_deploy,
            jump_group=req.jump_group,
            jumpoint_name=req.jumpoint_name,
            pra_credential_ref=req.pra_credential_ref,
            docker_deploy_key_ref=req.docker_deploy_key_ref,
            count=1,
        )
        job = job_service.create_job(
            db,
            job_type="gce_deploy",
            created_by=current_user.username,
            workgroup=workgroup,
            # `queued`, not `pending`: the runner claims on status='pending', so a
            # pending child would be deployed a second time alongside its parent.
            status="queued",
            batch_id=batch_id,
            metadata={
                "project_id":      project_id,
                "zone":            zone,
                "region":          region,
                "instance_name":   item.instance_name,
                "machine_type":    req.machine_type,
                "image_self_link": item.image_self_link,
                "image_name":      item.image_name,
                "workgroup":       workgroup,
                "bulk":            True,
                "req":             child_req.model_dump(exclude=SCHEDULE_FIELDS),
            },
        )
        job_service.set_cloud_resource_id(db, job.id, item.instance_name)
        job_service.log_audit(
            db, current_user.username, "gce_deploy",
            details={"instance_name": item.instance_name, "zone": zone,
                     "machine_type": req.machine_type,
                     "workgroup": workgroup, "bulk": True},
        )
        children.append({"job_id": job.id, "instance_name": item.instance_name,
                         "req": child_req.model_dump(exclude=SCHEDULE_FIELDS)})
        results.append(GCPBulkDeployJobResult(
            image_self_link=item.image_self_link,
            instance_name=item.instance_name,
            job_id=job.id, status="queued"))

    job_service.create_job(
        db,
        job_type="gce_bulk_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={
            "project_id": project_id,
            "zone":       zone,
            "region":     region,
            "workgroup":  workgroup,
            "children":   children,
        },
        **_sched,
    )
    return GCPBulkDeployResponse(jobs=results, count=len(results), batch_id=batch_id)


def deploy_admission(payload, workgroup: str):
    """The admission gate's ``(action, request)`` for one GCE deploy.

    One builder, called by this handler AND by a custom demo cell's booking check
    (services/custom_cell_service.launch), so the policy judges the same request at
    booking as at build. Resolve region exactly as the handler does; ``workgroup`` is the
    already-validated canonical name.
    """
    zone = _resolve_zone(payload.zone)
    return "gcp:gce:deploy", {
        "region": _region_from_zone(zone), "zone": zone,
        "instance_type": payload.machine_type, "image": payload.image_self_link,
        "name": payload.instance_name, "count": 1, "batch": False,
        "workgroup": workgroup}


@router.post("/deploy", response_model=GCPDeployResponse)
async def deploy_instance(
    payload: GCPDeployRequest,
    current_user: User = Depends(require_permission("gcp", "write")),
    db: Session = Depends(get_db),
):
    """Deploy one or more GCE instances from an image. Runs in background; returns the
    job ID immediately. ``count > 1`` fans out into a batch (see ``_fan_out_batch``)."""
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **payload.schedule_fields())

    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured — run the setup wizard.")

    zone = _resolve_zone(payload.zone)
    payload.zone = zone            # normalise so the runner uses the resolved zone
    region = _region_from_zone(zone)
    _reject_cross_region_subnetwork(payload.subnetwork, zone, region)
    workgroup = _validate_workgroup(db, current_user, payload.workgroup)
    payload.workgroup = workgroup
    enforce_secret_bindings("gcp", payload, workgroup, current_user)

    if payload.count > 1:
        return await _fan_out_batch(payload, db, current_user,
                                    project_id=project_id, zone=zone, region=region)

    # Pre-action policy gate (inert unless enabled + this action is gated). The
    # region must come from the *requested* zone so the allowed-regions guardrail
    # checks where the VM actually lands, not the global default region.
    from ..services import admission_service
    _action, _request = deploy_admission(payload, workgroup)
    _gate = admission_service.enforce(
        _action, request=_request,
        actor=current_user, db=db,
        # The booking, so the gate admits a change that ACCEPTS the
        # window it would otherwise refuse for.
        scheduled=_sched,
        # This seam hands the verdict to create_job below, so a policy that says a
        # change needs a second person produces a job awaiting approval rather than
        # a refusal. See admission_service.enforce.
        approvable=True,
    )
    # Merged rather than splatted separately: both dicts can carry
    # `approval_required`, and `f(**a, **b)` with a shared key is a TypeError. OR
    # semantics, because either reason to require approval is sufficient.
    _sched = {**_sched, **_gate} if _gate else _sched

    await _validate_gcp_ssh_override(project_id, payload)

    job = job_service.create_job(
        db,
        job_type="gce_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        metadata={
            "project_id":       project_id,
            "zone":             zone,
            "region":           region,
            "instance_name":    payload.instance_name,
            "machine_type":     payload.machine_type,
            "image_self_link":  payload.image_self_link,
            "image_name":       payload.image_name,
            "workgroup":        workgroup,
            # Full request so the runner can rebuild the deploy call. Only secret
            # *references* live on it, resolved at deploy time.
            "req":              payload.model_dump(exclude=SCHEDULE_FIELDS),
        },
        **_sched,
    )
    job_service.set_cloud_resource_id(db, job.id, payload.instance_name)
    job_service.log_audit(
        db,
        current_user.username,
        "gce_deploy",
        details={"instance_name": payload.instance_name, "zone": zone, "machine_type": payload.machine_type, "workgroup": workgroup},
    )

    return GCPDeployResponse(job_id=job.id, status="pending", message=f"Deploying {payload.instance_name}…")




class _WorkgroupReassignRequest(BaseModel):
    workgroup: str


@router.patch("/instances/{instance_name}/workgroup")
async def reassign_instance_workgroup(
    instance_name: str,
    req: _WorkgroupReassignRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """Rewrite the `workgroup` label on a GCE instance and update the originating
    Job row. Admin only."""
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured")

    wg = workgroup_service.get(db, req.workgroup)
    if not wg:
        raise HTTPException(status_code=400, detail=f"Unknown workstream '{req.workgroup}'")
    canonical = wg.name

    job = db.query(Job).filter(Job.cloud_resource_id == instance_name).first()
    if job is None:
        for j in db.query(Job).filter(Job.job_type == "gce_deploy").all():
            if j.metadata_dict.get("instance_name") == instance_name:
                job = j
                break

    zone = (job.metadata_dict.get("zone") if job else None) or _gcp_zone()

    try:
        await gcp_service.set_workgroup_label(project_id, zone, instance_name, canonical)
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"GCE label update failed: {exc}")

    previous = job.workgroup if job is not None else None
    if job is not None:
        job.workgroup = canonical
        meta = job.metadata_dict
        # The workstream the VM was DEPLOYED in, kept across reassignment: a
        # Config-Management route narrowed to a workstream stands for that workstream's
        # network, which reassigning ownership does not move (config_mgmt_route_service).
        meta.setdefault("deploy_workgroup", previous or canonical)
        meta["workgroup"] = canonical
        job.metadata_dict = meta
        if not job.cloud_resource_id:
            job.cloud_resource_id = instance_name
        db.commit()

    await cache_service.invalidate_prefix(CACHE_KEY_INSTANCES)
    # The VM's Password Safe system follows it: the old workstream's attributes off, the
    # new one's on. Reported, never raised — the tag rewrite above already happened.
    from ..services import ps_workstream_attrs
    ps_report = await ps_workstream_attrs.on_reassign(db, job, previous)
    return {"instance_name": instance_name, "workgroup": canonical, "job_id": job.id if job else None,
            "ps_attributes": ps_report}


@router.post("/instances/{instance_name}/create-image", response_model=GCPDeployResponse)
def create_image_from_instance(
    instance_name: str,
    payload: GCPCreateImageRequest,
    current_user: User = Depends(require_permission("gcp", "write")),
    db: Session = Depends(get_db),
):
    """Capture a GCE instance as a custom image. Runs in background.

    Ownership first, as destroy and power check it: an image is a full copy of the disk.
    Not deployed here means admin-only."""
    deploy_job = _find_deploy_job(db, "gce_deploy", "instance_name", instance_name)
    _assert_can_act(current_user, deploy_job.workgroup if deploy_job else None,
                    f"Instance '{instance_name}'", "image it")
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **payload.schedule_fields())

    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured.")
    zone = _gcp_zone()

    job = job_service.create_job(
        db,
        job_type="gce_capture_image",
        created_by=current_user.username,
        # project_id and zone are resolved here and persisted, not re-derived in the
        # runner: _gcp_project()/_gcp_zone() return whatever is configured at run time,
        # which would capture from the wrong project if the default changed.
        metadata={
            "instance_name": instance_name,
            "image_name": payload.image_name,
            "description": payload.description,
            "project_id": project_id,
            "zone": zone,
        },
        **_sched,
    )
    return GCPDeployResponse(
        job_id=job.id, status="pending",
        message=f"Creating image {payload.image_name} from {instance_name}…"
    )




@router.delete("/instances/{instance_name}")
def destroy_instance(
    instance_name: str,
    zone: str = Query("", description="Zone the instance is in; defaults to configured zone"),
    current_user: User = Depends(require_permission("gcp", "delete")),
    # Query parameters, not a request body: this is a DELETE, and a body on DELETE is
    # legal but poorly supported by intermediaries — and `API.del()` in app.js takes a
    # path only. Blank on all three means "destroy now", which is every existing caller.
    run_at: str = Query("", description="YYYY-MM-DDTHH:MM, local to run_timezone"),
    run_timezone: str = Query("", description="IANA name; blank = UTC"),
    change_window_id: str = Query("", description="Book into a named change window"),
    db: Session = Depends(get_db),
):
    """Terminate a GCE instance. Runs in background."""
    # Resolved before the admission gate so a workgroup-constrained destroy can
    # ACCEPT the window the gate offers. Without this the refusal is a dead end:
    # the operator is told to book it and has no way to.
    _sched = change_window_service.schedule_kwargs(
        db, run_at=run_at, run_timezone=run_timezone,
        change_window_id=change_window_id)

    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured.")
    resolved_zone = _resolve_zone(zone)

    # Find the original deploy job so we can retrieve bt_tf_state for Shell Jump removal
    deploy_job = _find_deploy_job(db, "gce_deploy", "instance_name", instance_name)

    _assert_can_act(current_user, deploy_job.workgroup if deploy_job else None,
                        f"Instance '{instance_name}'")

    # Pre-action policy gate (inert unless enabled + this action is gated).
    from ..services import admission_service
    admission_service.enforce(
        "gcp:gce:destroy",
        request={"region": resolved_zone, "name": instance_name,
                 "workgroup": deploy_job.workgroup if deploy_job else None,
                 "has_deploy_job": deploy_job is not None},
        actor=current_user, db=db,
        scheduled=_sched,
    )

    job = job_service.create_job(
        db,
        job_type="gce_destroy",
        created_by=current_user.username,
        # Carried from the deploy row so the teardown is scoped like the thing it tears
        # down; None when the instance has no deploy job, which is admin-only above.
        workgroup=deploy_job.workgroup if deploy_job else None,
        metadata={
            "instance_name": instance_name,
            "zone": resolved_zone,
            "deploy_job_id": deploy_job.id if deploy_job else None,
            # Persisted rather than re-derived in the runner — see create-image above.
            # A destroy aimed at the wrong project is the worst version of this bug.
            "project_id": project_id,
        },
        **_sched,
    )
    job_service.log_audit(
        db, current_user.username, "gce_destroy",
        details={"instance_name": instance_name, "zone": resolved_zone},
    )
    return {"job_id": job.id, "status": "pending", "message": f"Terminating {instance_name}…"}








async def cached_tags_by_name() -> dict:
    """``{lowercased instance name: label chips}`` from the instance cache. **Never fetches.**
    See api/aws.py::cached_tags_by_name for why this is cache-only.
    """
    project_id = _gcp_project()
    if not project_id:
        return {}
    cached = await cache_service.get(instances_cache_key(project_id))
    rows = ((cached or {}).get("data") or {}).get("instances") or []
    return {(r.get("instance_name") or "").lower(): r.get("tags") or []
            for r in rows if r.get("instance_name")}


# ── Tags (GCE calls them labels) ──────────────────────────────────────────────

class TagTarget(BaseModel):
    instance_name: str
    zone: str = ""


class TagEditRequest(BaseModel):
    """One edit, applied to every target. The per-VM editor posts a list of one."""
    targets: List[TagTarget]
    add: dict = {}
    remove: List[str] = []


@router.post("/instances/pra", status_code=202,
             summary="Add, re-apply or remove a VM's PRA Shell Jump")
def set_instance_pra(
    payload: VmPraRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "write")),
):
    """Wire a VM this dashboard deployed into BeyondTrust PRA after the fact, or take it
    out — the row action that makes PRA an opt-in rather than a deploy-form decision.
    Queues a ``vm_pra`` job (see services/vm_pra_service); the jump's state is written
    onto the deploy row, so Destroy removes it like a deploy-time one."""
    from ..services import vm_pra_service
    deploy_job = _find_deploy_job(db, "gce_deploy", "instance_name", payload.instance)
    if not deploy_job:
        raise HTTPException(
            status_code=404,
            detail=f"No active deployment found for {payload.instance}.")
    _assert_can_act(current_user, deploy_job.workgroup, f"Instance '{payload.instance}'",
                    "change its PRA access")
    if payload.action == "register":
        # A credential bound to the VM's workstream applies here as at deploy time.
        enforce_secret_bindings("gcp", payload, deploy_job.workgroup, current_user)
    try:
        job = vm_pra_service.queue(db, cloud="gcp", deploy_job=deploy_job,
                                   payload=payload, username=current_user.username)
    except vm_pra_service.VmPraError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "job_id": job.id, "action": payload.action}


@router.post("/instances/tags", summary="Add or remove labels across a selection")
async def edit_instance_labels(
    payload: TagEditRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "write")),
):
    """Apply one label edit to one or many GCE instances.

    GCE labels are lowercase-only and reject a colon; `tag_policy.validate_edit` refuses
    an illegal key up front with a sentence naming the rule, so an operator who typed
    `Env=Prod` learns why rather than collecting a provider 400 per VM.
    """
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400,
                            detail="GCP project ID not configured — run the setup wizard.")

    # The zone is part of a GCE instance's identity, not an attribute of it. A target
    # that omits it falls back to the configured zone, exactly as the power path does.
    async def _apply(target: TagTarget):
        return await gcp_service.update_tags(project_id, target.zone or _gcp_zone(),
                                             target.instance_name,
                                             payload.add, payload.remove)

    result = await tag_batch.apply_tag_edit(
        db, cloud="gcp", targets=payload.targets,
        add=payload.add, remove=payload.remove,
        apply_one=_apply, label_of=lambda t: t.instance_name,
        created_by=current_user.username)

    await cache_service.invalidate(instances_cache_key(project_id))
    return result


# ── Power (start / suspend) ──────────────────────────────────────────────────
# Parity with the six surfaces that have always had it — the five hypervisors plus VMware
# Workstation. A cloud VM was deploy-or-destroy, so an operator who wanted one off
# overnight used the cloud console, which puts this dashboard's inventory out of step with
# reality.
#
# The identifier travels in the BODY, not the path, matching every existing /power/* route
# here. It is also the only shape that works across all four clouds: api/oci.py binds an
# OCID with a greedy `:path` converter, which would swallow a `/power/start` suffix whole.
#
# `write`, not `delete`: stopping a VM changes its state, it does not remove it.
#
# Deliberately NOT behind admission control, where destroy is. `services/spend_policy.py`
# already made the argument this leans on — a reversible action earns a lighter brake than
# an irreversible one — and a change-freeze that forbade *suspending* a VM would forbid
# the cheapest thing an operator can do during one. Ownership is the gate here.

class PowerOpRequest(BaseModel):
    instance_name: str
    zone: str = ""


async def _queue_one(db, current_user, *, op: str, payload: PowerOpRequest,
                     batch_id=None, sched=None) -> dict:
    """Queue ONE GCE power op. The only path that does, single or bulk.

    Returns ``{"job_id", "status", "task", "warning"}``. ``task`` is always None: a
    cloud power op is a ``gce_power`` row the jobs worker claims, so there is no local work
    for this process to run and no serial batch walk to arrange — the LIGHT tier's cap
    is what paces a fan-out, and ``jobs_worker`` says so where it tiers these.

    ``warning`` is prose the operator should read but which must not refuse the request;
    see the ``stop`` branch below. Empty on ``start``.

    This function exists so that bulk power adds selection and not a second code path.
    Every gate below applied to one button press before bulk existed and applies
    unchanged to each VM in a selection; tests/test_cloud_power.py pins that both routes
    come through here and that neither does its own deploy-row lookup or ownership check.
    """
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured.")
    resolved_zone = _resolve_zone(payload.zone)
    deploy_job = _find_deploy_job(db, "gce_deploy", "instance_name", payload.instance_name)
    _assert_can_act(current_user, deploy_job.workgroup if deploy_job else None, f"Instance '{payload.instance_name}'")

    # A stop is reversible; what a stop can BREAK is not. `vm_suspend_policy` refuses to
    # *schedule* a suspend for three reasons — a VM wired into PRA, Password Safe or
    # Entitle at a PUBLIC address (which none of the four clouds guarantees across a
    # stop, and `terraform_pra_service` exposes no repair short of destroy-and-recreate),
    # an Azure VM whose private address is not pinned, and a VM under Password Safe
    # auto-management.
    #
    # This does NOT refuse. The single button never has — "ownership is the gate here" —
    # and a bulk route that refused what a row allows would be the under-offering bug the
    # on-prem toolbar had to fix. It WARNS, because bulk is exactly when nobody is
    # thinking about any individual VM, and the policy already returns operator-facing
    # prose for the purpose. An instance with no deploy row has no metadata to judge.
    warning = ""
    if op == "stop" and deploy_job is not None:
        ok, reason = vm_suspend_policy.schedulable(
            deploy_job.job_type, deploy_job.metadata_dict)
        if not ok:
            warning = reason

    job = job_service.create_job(
        db,
        job_type="gce_power",
        created_by=current_user.username,
        workgroup=deploy_job.workgroup if deploy_job else None,
        batch_id=batch_id,
        metadata={"action": op, "instance_name": payload.instance_name, "zone": resolved_zone,
                  "project_id": project_id,
                  "deploy_job_id": deploy_job.id if deploy_job else None},
        **(sched or {}),
    )
    job_service.log_audit(db, current_user.username, "gce_power",
                          details={"action": op, "instance_name": payload.instance_name, "zone": resolved_zone})
    return {"job_id": job.id, "status": "pending", "task": None, "warning": warning}


def _power_endpoint(op: str):
    async def _handler(
        payload: PowerOpRequest,
        db: Session = Depends(get_db),
        current_user: User = Depends(require_permission("gcp", "write")),
    ):
        result = await _queue_one(db, current_user, op=op, payload=payload)
        verb = "Start" if op == "start" else "Suspend"
        return {"job_id": result["job_id"], "status": result["status"],
                "message": f"{verb} queued"}

    return _handler


# Two, and only two: no cloud path here has a shutdown, a restart or a reset, and
# tests/test_cloud_power.py pins that each router exposes exactly start and stop. So
# this is the whole set rather than a toolbar decision, unlike the on-prem routers'.
BULK_OPS = ("start", "stop")


class BulkPowerRequest(ScheduleRequestMixin, BaseModel):
    """One op, many VMs. `targets` carries the same payload the single route takes.

    The op is a FIELD and the identifiers are in the BODY, matching every other
    `/power/*` route here — `api/oci.py` binds an OCID with a greedy `:path` converter
    that would swallow a `/power/...` suffix whole, so a path-shaped bulk route could
    not exist on all four clouds.
    """
    op: str
    targets: List[PowerOpRequest]


@router.post("/power/bulk", summary="Power op across a selection of instances")
async def bulk_power(
    payload: BulkPowerRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "write")),
):
    """Queue one power op per selected instance, all sharing a ``batch_id``.

    `write`, not `delete`, and no admission gate — the same two decisions the single
    route makes, for the reasons recorded above it. No `background_tasks`: every target
    is a worker job, so there is nothing for this process to run.
    """
    op = payload.op.strip().lower()
    # One booking for the whole batch — a selection split across a window boundary
    # would be the worst of both outcomes. `{}` for an immediate op, leaving each
    # create_job exactly as it was.
    _sched = change_window_service.schedule_kwargs(db, **payload.schedule_fields())
    return await queue_power_batch(
        db, kind="gcp", op=payload.op, targets=payload.targets,
        allowed_ops=BULK_OPS,
        queue_one=lambda target, batch_id: _queue_one(
            db, current_user, op=op, payload=target, batch_id=batch_id,
            sched=_sched),
        label_of=lambda target: target.instance_name,
        created_by=current_user.username,
        # Tells the batch helper this is a booking, so its guard can refuse a path
        # whose power op would run in-process NOW instead of via the worker.
        scheduled=bool(_sched))


router.add_api_route("/power/start", _power_endpoint("start"), methods=["POST"],
                     summary="Start a stopped instance")
router.add_api_route("/power/stop", _power_endpoint("stop"), methods=["POST"],
                     summary="Stop an instance (stop, not suspend — suspend still bills for preserved RAM)")


# ── Export custom image to portable VHD on hub backend ───────────────────────

class ExportImageRequest(ScheduleRequestMixin, BaseModel):
    image_name: str  # Registry name to record the exported image under


class ExportImageResponse(BaseModel):
    job_id: str
    status: str
    message: str


@router.post("/images/{image_name}/export", response_model=ExportImageResponse)
def export_custom_image(
    image_name: str,
    req: ExportImageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("gcp", "write")),
):
    """Manually export a custom GCE image to VHD on the hub backend and
    register it in the image registry. Useful when the auto-export during
    build was skipped or failed."""
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured.")

    job = job_service.create_job(
        db,
        job_type="gcp_export_image",
        created_by=current_user.username,
        metadata={"image_name": image_name, "registry_name": req.image_name,
                  "project_id": project_id, "created_by": current_user.username},
        **_sched,
    )
    job_service.log_audit(
        db, current_user.username, "gcp_export_image",
        details={"image_name": image_name, "registry_name": req.image_name},
    )

    # Enqueued as a pending job; the worker container claims + runs it
    # (survives gunicorn worker recycling, unlike an in-app BackgroundTask).
    return ExportImageResponse(
        job_id=job.id,
        status="pending",
        message=f"Export of {image_name} queued",
    )


@router.delete("/images/{image_name}")
async def delete_image(
    image_name: str,
    current_user: User = Depends(require_permission("gcp", "delete")),
    db: Session = Depends(get_db),
):
    """Delete a custom GCP image."""
    project_id = _gcp_project()
    if not project_id:
        raise HTTPException(status_code=400, detail="GCP project ID not configured.")
    try:
        await gcp_service.delete_image(project_id=project_id, image_name=image_name)
    except gcp_service.GCPError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    job_service.log_audit(db, current_user.username, "gce_delete_image", details={"image_name": image_name})
    await cache_service.invalidate_prefix(CACHE_KEY_CUSTOM_IMAGES)
    return {"ok": True, "image_name": image_name}
