"""
AWS API endpoints:
  GET  /api/aws/amis                          - List all AMIs owned by the account
  GET  /api/aws/community-amis                - Browse free-tier-compatible public AMIs
  GET  /api/aws/instances                     - List dashboard-deployed EC2 instances (with live state)
  GET  /api/aws/network-options               - Subnets and SGs for the deploy form
  GET  /api/aws/secrets/ssh-keys              - List SSH public key secrets from Secrets Manager
  GET  /api/aws/secrets/ssh-keys/{name}       - Retrieve a specific SSH public key for preview
  POST /api/aws/deploy                        - Launch an EC2 instance from an AMI via boto3
  POST /api/aws/amis/copy                     - Copy a community AMI into this account as a private AMI
  DELETE /api/aws/ami/{id}                    - Deregister a private AMI and delete its snapshots
  DELETE /api/aws/instances/{id}              - Terminate a dashboard-deployed EC2 instance via boto3
"""
import logging
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from ..config import settings
from ..database import Job, User, get_db
from ..models.aws import (
    AMIInfo,
    AMIListResponse,
    BulkDeployJobResult,
    BulkDeployRequest,
    BulkDeployResponse,
    CommunityAMIInfo,
    CommunityAMIListResponse,
    CopyAMIRequest,
    CopyAMIResponse,
    CreateImageRequest,
    CreateImageResponse,
    DeployRequest,
    DeployResponse,
    DestroyResponse,
    EC2InstanceInfo,
    EC2InstanceListResponse,
    NetworkOptions,
    SSHKeySecretDetail,
)
from ..models.vm_pra import VmPraRequest
from .workgroups import enforce_secret_bindings
from ..models.schedule import ScheduleRequestMixin
from ..services import change_window_service, aws_service, deploy_batch, job_service, cache_service, cloud_stats, region_catalog, workgroup_service
from ..services.aws_service import AWSError
from .auth import require_admin, require_permission
from ..services import vm_suspend_policy
from ..services import tag_policy
from ..services import vm_pra_service
from . import unmanaged
from . import tag_batch
from .power_batch import queue_power_batch

from pydantic import BaseModel

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/aws", tags=["aws"])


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
    the instance list cannot disagree about who owns what — "you may destroy what you
    can see" holds by construction rather than by two rules being kept in step.

    An untagged resource is admin-only, which is exactly what the list endpoint already
    does with it (``inst_wg is None`` is filtered out for non-admins). "Admin" is
    ``is_effective_admin``, through ``_accessible_workgroups``, as everywhere in the app.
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


def _aws_cfg(key: str, fallback: str = "") -> str:
    """Read a config key from config_service first, fall back to settings env var."""
    from ..services import config_service
    return config_service.get(key) or getattr(settings, key, None) or fallback

def _aws_region() -> str:
    return _aws_cfg("aws_region") or "us-east-2"


def _resolve_region(region: Optional[str]) -> str:
    """Resolve the effective AWS region for a request. Format validation is
    delegated to the shared region catalog; a blank/None region falls back to the
    configured default (``_aws_region()``); a malformed region is rejected with HTTP
    400 so a typo can't silently deploy into the default region."""
    if region is None or not region.strip():
        return _aws_region()
    r = region_catalog.normalize("aws", region)
    if not region_catalog.validate("aws", r):
        raise HTTPException(status_code=400, detail=f"Invalid AWS region '{region}'")
    return r

def _ssh_key_secret() -> str:
    return _aws_cfg("ec2_ssh_key_secret") or ""

def _ssm_instance_profile() -> str:
    return _aws_cfg("ec2_ssm_instance_profile") or ""


async def _validate_ssh_key_override(override: Optional[str]) -> None:
    """When the operator overrides the SSH key secret at launch, require it to be a
    JSON object with a ``public_key`` (so the VM is reachable). Raises HTTP 400."""
    if not override:
        return
    from ..services import ssh_key_secret
    try:
        raw = await aws_service.get_secret(override, _aws_region())
    except Exception as e:  # noqa: BLE001 — get_secret lets botocore's ClientError through
        # (a missing secret, an AccessDenied, a bad token), not only AWSError, and that was
        # a 500. Since a workstream's bound secret fills this in on every deploy into it,
        # a bound secret someone deleted would 500 every one of them. GCP's twin catches
        # everything for the same reason.
        raise HTTPException(status_code=400, detail=f"SSH key secret '{override}' could not be read: {e}")
    try:
        ssh_key_secret.validate_public_key_secret(raw, secret_name=override)
    except ssh_key_secret.SshKeySecretError as e:
        raise HTTPException(status_code=400, detail=str(e))


async def _resolve_aws_ecs_deploy_key() -> str:
    """Return the BeyondTrust Jumpoint Docker deploy key for AWS ECS launches.

    Resolution order:
      1. Direct DB field `aws_ecs_docker_deploy_key` (preferred, backend-neutral
         — config_service resolves through whichever secrets backend the user
         picked on /secrets).
      2. Legacy Password-Safe-only fallback via `bt_ps_deploy_key_title`.
    Returns empty string if neither is configured (caller decides if that's fatal).
    """
    direct = _aws_cfg("aws_ecs_docker_deploy_key")
    if direct:
        return direct
    title = _aws_cfg("bt_ps_deploy_key_title")
    if title:
        from ..services import btapi_service
        try:
            return await btapi_service.get_ps_secret(title)
        except Exception as e:
            logger.warning("AWS ECS deploy key fetch from Password Safe failed (%s)", e)
    return ""


# ── AMI listing ───────────────────────────────────────────────────────────────

CACHE_KEY_AMIS = "aws_amis"


def amis_cache_key(region: str) -> str:
    """Cache key for the AMI list, scoped per region — the one place this is built.

    An AMI id only resolves in the region that owns it, and this router is
    multi-region (``DeployRequest.region``, ``?region=`` below). Under the previous
    single ``key_global`` key the first region to warm the cache owned it for the
    whole TTL, so the deploy form offered another region's ids and EC2 rejected the
    launch with ``InvalidAMIID.NotFound`` — which names no region and reads like a
    deleted image. Same per-region keying as ``network_opts_cache_key`` below."""
    return cache_service.key_param(CACHE_KEY_AMIS, region=region)


async def _fetch_amis(region: str) -> list:
    """AMIs owned by this account, in ``region``. Shared by /amis, /dashboard-stats
    and the startup warmer in main.py, which pairs it with ``amis_cache_key`` through
    ``_warm_scoped_loop`` so the key can never name a different region than the data
    stored under it."""
    return await aws_service.list_amis(region)


@router.get("/amis", response_model=AMIListResponse)
async def list_amis(
    region: Optional[str] = None,
    current_user: User = Depends(require_permission("aws", "read")),
):
    """List all AMIs owned by this AWS account. ``?region=`` scopes the lookup to a
    specific region (defaults to the configured ``aws_region``); served from a
    per-region cache (5 min TTL) so regions never collide."""
    _region = _resolve_region(region)
    cache_key = amis_cache_key(_region)
    ttl = cache_service.TTL[CACHE_KEY_AMIS]

    try:
        amis, cached_at = await cache_service.get_or_refresh(
            cache_key, ttl, lambda: _fetch_amis(_region))
        return AMIListResponse(
            amis=[AMIInfo(**a) for a in amis],
            count=len(amis),
            cached_at=cached_at,
            region=_region,
        )
    except AWSError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Network options for deploy form ──────────────────────────────────────────

# Cache identity for the per-region network options. Exported as a builder so the
# startup warmer in main.py produces the byte-identical key this route reads: the
# warmer used to write key_global("aws_network_opts") while the route read
# key_param(region=...), so it filled a key nobody looked at and the first
# network-options request of every session still paid a live EC2 round-trip.
CACHE_KEY_NETWORK_OPTS = "aws_network_opts"


def network_opts_cache_key(region: str) -> str:
    """Cache key for `region`'s network options — the one place this key is built."""
    return cache_service.key_param(CACHE_KEY_NETWORK_OPTS, region=region)


@router.get("/network-options", response_model=NetworkOptions)
async def network_options(
    region: Optional[str] = None,
    current_user: User = Depends(require_permission("aws", "read")),
):
    """Return key pairs, subnets, and security groups for the deploy form. Served from
    cache (10 min TTL). ``?region=`` scopes the lookup to a specific region (defaults to
    the configured ``aws_region``); the cache is keyed per region so regions never collide."""
    _region = _resolve_region(region)
    cache_key = network_opts_cache_key(_region)
    ttl = cache_service.TTL[CACHE_KEY_NETWORK_OPTS]

    async def _fetch():
        return await aws_service.get_network_options(_region)

    try:
        opts, cached_at = await cache_service.get_or_refresh(cache_key, ttl, _fetch)
        return NetworkOptions(**opts, cached_at=cached_at)
    except AWSError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── EC2 instance listing ──────────────────────────────────────────────────────

# Cache identity for the dashboard-deployed instance list.
CACHE_KEY_INSTANCES = "aws_instances"


def instances_cache_key() -> str:
    """Cache key for the instance list — the one place this key is built."""
    return cache_service.key_global(CACHE_KEY_INSTANCES)


async def _fetch_instances(db: Session) -> list:
    """Dashboard-deployed EC2 instances (completed, non-destroyed ec2_deploy jobs)
    merged with live state. Shared by /instances and /dashboard-stats so both hit
    the same cache key. Returns dicts carrying `state` + `workgroup`.

    This is also the startup warmer's fetcher (main.py::_warm_aws_instances) — it
    must be, because the warmer writes the same key these routes read. A separate
    copy in main.py omitted `region`/`workgroup`/`key_name`, and /instances drops
    every row whose `workgroup` is None for a non-admin, so each warmer pass
    silently emptied the list for every non-admin user and blanked the by-region
    tile. tests/test_cache_warmer_parity.py pins warmer and reader together."""
    deploy_jobs = (
        db.query(Job)
        .filter(Job.job_type == "ec2_deploy", Job.status == "completed")
        .order_by(Job.created_at.desc())
        .all()
    )
    # Group instance IDs by the region recorded on their deploy job so each is
    # described in the region it actually lives in. Jobs from before multi-region
    # support carry no region and fall back to the configured default.
    default_region = _aws_region()
    active_jobs = []
    instance_ids = []
    ids_by_region: dict[str, list[str]] = {}
    for job in deploy_jobs:
        meta = job.metadata_dict
        if meta.get("destroyed"):
            continue
        iid = meta.get("instance_id")
        if iid:
            active_jobs.append(job)
            instance_ids.append(iid)
            ids_by_region.setdefault(meta.get("region") or default_region, []).append(iid)

    if not instance_ids:
        return []

    live_by_id = {}
    region_by_id = {}
    for region, ids in ids_by_region.items():
        for inst in await aws_service.describe_instances(region, ids):
            live_by_id[inst["instance_id"]] = inst
            region_by_id[inst["instance_id"]] = region
    job_by_instance = {job.metadata_dict.get("instance_id"): job for job in active_jobs}

    result = []
    for iid in instance_ids:
        live = live_by_id.get(iid)
        if not live:
            continue
        job = job_by_instance.get(iid)
        wg = (job.workgroup or "").lower() if job and job.workgroup else None
        # Pure policy, no I/O — the same function api/aws.py's power path warns with and
        # the suspend scheduler refuses with. Computed here so the page can name the
        # count in its confirmation BEFORE queueing, which is the whole point of a
        # warning that does not block.
        warn = ""
        if job is not None:
            # The literal, not `job.job_type`: the query above filters on
            # `ec2_deploy`, so it is known, and `schedulable` returns a FALSE warning
            # rather than an error for an unrecognised type.
            ok, reason = vm_suspend_policy.schedulable("ec2_deploy", job.metadata_dict)
            if not ok:
                warn = reason
        result.append({
            **live,
            "key_name": live.get("key_name"),
            "region": region_by_id.get(iid, default_region),
            "workgroup": wg,
            "job_id": job.id if job else None,
            "deployed_by": job.created_by if job else None,
            "suspend_warning": warn or None,
            "pra_jump_id": vm_pra_service.jump_id(job.metadata_dict) if job else None,
            # The raw EC2 Tags dict is already on `live` and is spread in above; this
            # OVERWRITES it with the render-ready chip list the page binds to. It has
            # to be an overwrite rather than an addition: `tags` on the response model
            # is a list, and the spread would hand pydantic a dict.
            "tags": tag_policy.normalise(live.get("tags"), "aws"),
        })
    return result



async def _fetch_instances_fresh() -> list:
    """Own session, so a stale-while-revalidate background refresh is safe.

    ``get_or_refresh`` may run the fetcher as a detached task that OUTLIVES the request. A
    fetcher closing over the ``Depends(get_db)`` session then runs against a Session the
    request has already closed — and SQLAlchemy lets a closed Session be reused, so it
    quietly checks out a FRESH pooled connection that nothing ever returns. On 5+5 per
    process that is the ``QueuePool limit ... reached`` failure. The other interleaving is
    worse: the task can start while the request is still in flight and use the same Session
    concurrently, raising ``IllegalStateChangeError`` — possibly out of ``get_db``'s
    ``finally``, i.e. a 500 on a response that was already computed.

    Same pattern and same reason as the fetcher in ``api/inventory.py``.
    """
    from ..database import SessionLocal
    s = SessionLocal()
    try:
        return await _fetch_instances(s)
    finally:
        s.close()

async def cached_tags_by_name() -> dict:
    """``{lowercased instance name: tag chips}`` from the instance cache. **Never fetches.**

    For /inventory's Tags column. That page is a cheap DB aggregation and must stay one,
    so this reads the cache this module's listing already fills and returns ``{}`` on a
    miss — a cold worker shows no tags rather than turning /inventory into four cloud
    fan-outs. The startup warmer fills it per process.
    """
    cached = await cache_service.get(instances_cache_key())
    rows = (cached or {}).get("data") or []
    return {(r.get("name") or "").lower(): r.get("tags") or []
            for r in rows if r.get("name")}


# ── VMs this dashboard did not deploy ────────────────────────────────────────

def _discovery_regions() -> list:
    """Regions unmanaged discovery covers: every configured one, plus the default.

    The managed listing derives its regions from the deploy jobs, which by definition
    cannot name a region holding only somebody else's instances. So this reads the
    operator's configured region set instead — the same source the Azure listing fans out
    over — and falls back to the default when none is configured.
    """
    from ..services.region_config import load_region_configs
    regions = {region_catalog.normalize("aws", r) for r in load_region_configs("aws")}
    regions.discard("")
    regions.add(_aws_region())
    return sorted(r for r in regions if r)


async def _fetch_unmanaged_live() -> list:
    rows = []
    for region in _discovery_regions():
        try:
            rows.extend(await aws_service.list_all_instances(region))
        except AWSError:
            # One unreachable region must not blank the whole list — the same posture the
            # Azure listing takes per resource group.
            logger.warning("Unmanaged discovery: could not list instances in %s", region,
                           exc_info=True)
    return rows


router.add_api_route(
    "/unmanaged",
    unmanaged.unmanaged_endpoint(
        "aws", job_type="ec2_deploy", fetch_live=_fetch_unmanaged_live,
        accessible_workgroups=_accessible_workgroups,
        cache_key="aws_unmanaged_instances",
        user_dep=require_permission("aws", "read")),
    methods=["GET"],
    summary="EC2 instances this dashboard did not deploy (power only, never destroy)")


# ── Long-lived credentials this dashboard did not create ─────────────────────
#
# Admin-only and flag-gated, exactly as the unmanaged VM listing treats a row with no
# workgroup; there is no workgroup tag on an IAM user to widen it, and no new RBAC scope.
# GET only, and nothing here or behind it changes a key.

_IDENTITY_CACHE_KEY = "aws_iam_access_keys"
_IDENTITY_TTL = 60


@router.get("/identities", summary="IAM access keys: age and last use, read-only")
async def aws_identities(_: User = Depends(require_admin)) -> dict:
    from ..services import feature_flags
    if not feature_flags.flags().get("cloud_identity_discovery_enabled"):
        # 404, not 403: with the flag off the capability does not exist.
        raise HTTPException(status_code=404,
                            detail="Cloud identity discovery is not enabled on this instance.")
    try:
        result, cached_at = await cache_service.get_or_refresh(
            _IDENTITY_CACHE_KEY, _IDENTITY_TTL, aws_service.list_iam_access_keys)
    except AWSError as exc:
        logger.warning("IAM access key discovery failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    return {**result, "cached_at": cached_at, "cloud": "aws"}


_SECRETS_CACHE_KEY = "aws_secrets_inventory"


@router.get("/secrets", summary="Secrets Manager inventory: names, age and rotation, never a value")
async def aws_secrets(_: User = Depends(require_admin)) -> dict:
    """The configured region's Secrets Manager secrets, read-only, on the Cloud credentials
    flag and admin gate. Lists metadata only: nothing here or behind it reads a value."""
    from ..services import feature_flags
    if not feature_flags.flags().get("cloud_identity_discovery_enabled"):
        raise HTTPException(status_code=404,
                            detail="Cloud identity discovery is not enabled on this instance.")
    try:
        result, cached_at = await cache_service.get_or_refresh(
            _SECRETS_CACHE_KEY, _IDENTITY_TTL, aws_service.list_secrets_inventory)
    except AWSError as exc:
        logger.warning("Secrets Manager inventory failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    # The join runs on each request rather than in the cache, so a reference added in
    # Settings shows as managed at once.
    from ..services import cloud_secret_discovery as csd
    result = csd.with_references(result)
    return {**result, "cached_at": cached_at, "cloud": "aws"}


@router.get("/dashboard-stats")
async def aws_dashboard_stats(
    current_user: User = Depends(require_permission("aws", "read")),
):
    """One-call counts for the AWS dashboard tiles (instances total+running, AMIs
    total) — reuses the same cached data + RBAC as the list endpoints, so it adds
    no cloud calls on a warm cache. A null section → the tile shows unavailable."""
    # No `db`: the fetcher owns its session, so there is none here to capture by accident.
    out = {"instances": None, "images": None}
    try:
        raw, _ = await cache_service.get_or_refresh(
            instances_cache_key(),
            cache_service.TTL[CACHE_KEY_INSTANCES],
            _fetch_instances_fresh)
        accessible = _accessible_workgroups(current_user)
        out["instances"] = cloud_stats.summarize_instances(raw, accessible, "state")
        out["instances"]["by_region"] = cloud_stats.summarize_by_region(
            raw, accessible, "state", "region")
    except AWSError:
        pass
    try:
        _region = _aws_region()
        amis, _ = await cache_service.get_or_refresh(
            amis_cache_key(_region),
            cache_service.TTL[CACHE_KEY_AMIS],
            lambda: _fetch_amis(_region))
        out["images"] = {"total": len(amis)}
    except AWSError:
        pass
    return out


@router.get("/instances", response_model=EC2InstanceListResponse)
async def list_instances(
    workgroup: Optional[str] = None,
    current_user: User = Depends(require_permission("aws", "read")),
):
    """
    List dashboard-deployed EC2 instances. Served from cache (1 min TTL).
    Queries jobs DB for completed ec2_deploy jobs, then fetches live state from AWS.

    Filtering: non-admins see only instances whose `Job.workgroup` is in their
    workgroup list. Admins see all. `?workgroup=<name>` narrows further.
    """
    # No `db`: the fetcher owns its session, so there is none here to capture by accident.
    accessible = _accessible_workgroups(current_user)
    if workgroup is not None:
        canonical = workgroup.lower()
        if accessible is not None and canonical not in accessible:
            raise HTTPException(status_code=403, detail=f"No access to workstream '{canonical}'")

    cache_key = instances_cache_key()
    ttl = cache_service.TTL[CACHE_KEY_INSTANCES]

    try:
        raw, cached_at = await cache_service.get_or_refresh(
            cache_key, ttl, _fetch_instances_fresh)
        filtered = []
        for inst in raw:
            inst_wg = inst.get("workgroup")
            if workgroup is not None and inst_wg != workgroup.lower():
                continue
            if accessible is not None:
                if inst_wg is None or inst_wg not in accessible:
                    continue
            filtered.append(inst)
        instances = [EC2InstanceInfo(**i) for i in filtered]
        return EC2InstanceListResponse(instances=instances, count=len(instances), cached_at=cached_at)
    except AWSError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Community AMI browser ────────────────────────────────────────────────────

@router.get("/community-amis", response_model=CommunityAMIListResponse)
async def list_community_amis(
    os_filter: Optional[str] = None,
    current_user: User = Depends(require_permission("aws", "read")),
):
    """
    Browse free-tier-compatible public AMIs from well-known AWS owners
    (Amazon Linux, Ubuntu, Debian).  Pass ?os_filter=amazon-linux|ubuntu|debian
    to narrow results; omit for all three.
    """
    try:
        amis = await aws_service.search_community_amis(_aws_region(), os_filter)
        return CommunityAMIListResponse(
            amis=[CommunityAMIInfo(**a) for a in amis],
            count=len(amis),
        )
    except AWSError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Copy community AMI → private ─────────────────────────────────────────────

@router.post("/amis/copy", response_model=CopyAMIResponse)
def copy_community_ami(
    req: CopyAMIRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """
    Copy a public/community AMI into this AWS account as a private AMI.
    The copy runs as a background job (AWS typically takes 2–10 minutes).
    Track progress at /jobs/{job_id}.
    """
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    job = job_service.create_job(
        db,
        job_type="ami_copy",
        created_by=current_user.username,
        metadata={
            "source_ami_id": req.source_ami_id,
            "name": req.name,
            "description": req.description,
        },
        **_sched,
    )

    job_service.log_audit(
        db, current_user.username, "ami_copy",
        details={"source_ami_id": req.source_ami_id, "name": req.name},
    )

    return CopyAMIResponse(
        job_id=job.id,
        status="pending",
        message=f"AMI copy queued: {req.source_ami_id} → {req.name}",
    )


# ── SSH key secret preview (Secrets Manager) ─────────────────────────────────

@router.get("/secrets/ssh-key", response_model=SSHKeySecretDetail)
async def get_configured_ssh_key(
    workgroup: str = "",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "read")),
):
    """Retrieve the configured SSH public key from Secrets Manager for preview in the deploy modal.

    With ``workgroup``, the key bound to that workstream (if any) is previewed instead —
    the one its deploys will actually use."""
    from .workgroups import bound_ssh_secret
    secret_name = bound_ssh_secret(db, current_user, "aws", workgroup) or _ssh_key_secret()
    if not secret_name:
        raise HTTPException(
            status_code=404,
            detail="No SSH key secret configured. Go to Setup → AWS Advanced settings."
        )
    try:
        detail = await aws_service.get_ssh_public_key_from_secret(_aws_region(), secret_name)
        return SSHKeySecretDetail(**detail)
    except AWSError as e:
        raise HTTPException(status_code=404, detail=str(e))


@router.get("/secrets/ssh-keys")
async def list_ssh_key_secret_names(
    current_user: User = Depends(require_permission("aws", "read")),
):
    """Candidate secrets for the per-launch SSH-key-secret override picker."""
    try:
        return {"secrets": await aws_service.list_secret_names(_aws_region())}
    except AWSError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Deploy ────────────────────────────────────────────────────────────────────

async def _fan_out_batch(
    req: DeployRequest, db: Session, current_user: User,
    *, region: str, workgroup: str,
) -> DeployResponse:
    """Fan a ``count > 1`` deploy out into one ``ec2_bulk_deploy`` parent plus N
    ``queued`` ``ec2_deploy`` children — the same parent type the multi-select bulk
    route already uses, with every child sharing the one AMI.

    Repeating the same ``ami_id`` across the children is the correct degenerate case
    for ``_BulkItem``: only ``instance_name`` varies, so the runner's existing
    reconstruction needs no change at all.

    A separate module-level function, NOT an ``if`` inside ``deploy_ami``:
    ``test_worker_dispatch``'s children-are-unclaimable rule walks the AST per
    function, so a ``children``-carrying create_job in the same function as the single
    deploy's ``pending`` one reads as a violation whatever the runtime branch does.
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    names = deploy_batch.expand_names(req.instance_name, req.count, "aws")
    deploy_batch.reject_name_collisions(db, "ec2_deploy", names)
    await deploy_batch.enforce_admission(
        "aws:ec2:deploy",
        requests=deploy_batch.batch_request_docs(
            {"region": region, "instance_type": req.instance_type, "image": req.ami_id},
            names),
        actor=current_user, db=db,
    )

    batch_id = uuid.uuid4().hex[:12]
    children = []
    for name in names:
        job = job_service.create_job(
            db,
            job_type="ec2_deploy",
            created_by=current_user.username,
            workgroup=workgroup,
            # `queued`, not `pending`: the runner claims on status='pending', so a
            # pending child would be launched a second time alongside its parent.
            status="queued",
            batch_id=batch_id,
            metadata={
                "ami_id": req.ami_id,
                "instance_name": name,
                "instance_type": req.instance_type,
                "region": region,
                "subnet_id": req.subnet_id,
                "security_group_ids": req.security_group_ids,
                "workgroup": workgroup,
                "bulk": True,
                "register_in_entitle": req.register_in_entitle,
                "register_in_passwordsafe": req.register_in_passwordsafe,
                "ad_directory_id": req.ad_directory_id,
                "ad_ou": req.ad_ou,
                "entra_join_mode": req.entra_join_mode,
                "enable_rdp": req.enable_rdp,
                "ssh_key_secret_override": req.ssh_key_secret_override,
                "enable_pra": req.enable_pra,
                "skip_post_deploy": req.skip_post_deploy,
            },
        )
        job_service.log_audit(
            db, current_user.username, "ec2_deploy",
            details={"ami_id": req.ami_id, "instance_name": name,
                     "workgroup": workgroup, "bulk": True},
        )
        children.append({"job_id": job.id, "ami_id": req.ami_id, "instance_name": name})

    parent = job_service.create_job(
        db,
        job_type="ec2_bulk_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={
            "instance_type": req.instance_type,
            "region": region,
            "subnet_id": req.subnet_id,
            "security_group_ids": req.security_group_ids,
            "workgroup": workgroup,
            # The runner rebuilds the whole PRA call from the parent, so anything
            # omitted here is silently skipped rather than failing loudly.
            "jump_group": req.jump_group,
            "jumpoint_name": req.jumpoint_name,
            "pra_credential_ref": req.pra_credential_ref,
            "children": children,
        },
        **_sched,
    )
    return DeployResponse(
        job_id=parent.id,
        status="pending",
        message=f"EC2 deployment queued for {len(names)} instances ({names[0]} … {names[-1]})",
        count=len(names),
        batch_id=batch_id,
        job_ids=[c["job_id"] for c in children],
        names=names,
    )


def deploy_admission(req, workgroup: str):
    """The admission gate's ``(action, request)`` for one EC2 deploy.

    One builder, called by this handler AND by a custom demo cell's booking check
    (services/custom_cell_service.launch), so the policy judges the same request at
    booking as at build. Resolve region exactly as the handler does; ``workgroup`` is the
    already-validated canonical name.
    """
    return "aws:ec2:deploy", {
        "region": _resolve_region(req.region), "instance_type": req.instance_type,
        "image": req.ami_id, "name": req.instance_name,
        "count": 1, "batch": False,
        "workgroup": workgroup}


@router.post("/deploy", response_model=DeployResponse)
async def deploy_ami(
    req: DeployRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """
    Launch one or more EC2 instances from an AMI using the AWS API.
    Returns a job_id trackable at /api/jobs/{job_id} or /api/ws/jobs/{job_id}.
    ``count > 1`` fans out into a batch (see ``_fan_out_batch``).
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    workgroup = _validate_workgroup(db, current_user, req.workgroup)

    enforce_secret_bindings("aws", req, workgroup, current_user)
    region = _resolve_region(req.region)
    await _validate_ssh_key_override(req.ssh_key_secret_override)

    if req.count > 1:
        return await _fan_out_batch(req, db, current_user,
                                    region=region, workgroup=workgroup)

    # Pre-action policy gate (inert unless enabled + this action is gated).
    from ..services import admission_service
    _action, _request = deploy_admission(req, workgroup)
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

    job = job_service.create_job(
        db,
        job_type="ec2_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        metadata={
            "ami_id": req.ami_id,
            "instance_name": req.instance_name,
            "instance_type": req.instance_type,
            "region": region,
            "subnet_id": req.subnet_id,
            "security_group_ids": req.security_group_ids,
            "workgroup": workgroup,
            "register_in_entitle": req.register_in_entitle,
            "register_in_passwordsafe": req.register_in_passwordsafe,
            "ad_directory_id": req.ad_directory_id,
            "ad_ou": req.ad_ou,
            "entra_join_mode": req.entra_join_mode,
            "enable_rdp": req.enable_rdp,
            "ssh_key_secret_override": req.ssh_key_secret_override,
            "enable_pra": req.enable_pra,
            "skip_post_deploy": req.skip_post_deploy,
            # PRA jump-group fields: the runner rebuilds the whole call from this
            # metadata, so anything omitted here is silently skipped at deploy time
            # rather than failing loudly. All three are *references*, not secrets.
            "jump_group": req.jump_group,
            "jumpoint_name": req.jumpoint_name,
            "pra_credential_ref": req.pra_credential_ref,
        },
        **_sched,
    )

    job_service.log_audit(
        db, current_user.username, "ec2_deploy",
        details={"ami_id": req.ami_id, "instance_name": req.instance_name, "workgroup": workgroup},
    )

    return DeployResponse(
        job_id=job.id,
        status="pending",
        message=f"EC2 deployment queued for AMI {req.ami_id}",
    )


# ── Bulk Deploy ───────────────────────────────────────────────────────────────

@router.post("/bulk-deploy", response_model=BulkDeployResponse)
async def bulk_deploy_amis(
    req: BulkDeployRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """
    Launch multiple EC2 instances from a list of AMIs in one request.
    Each AMI gets its own job_id. All share the same instance type, key pair,
    subnet, and security groups. A single ECS Jumpoint container is started for
    the entire batch (instead of one per instance). Returns a list of job IDs.
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    if not req.items:
        raise HTTPException(status_code=400, detail="At least one AMI item is required.")

    workgroup = _validate_workgroup(db, current_user, req.workgroup)

    enforce_secret_bindings("aws", req, workgroup, current_user)
    region = _resolve_region(req.region)
    await _validate_ssh_key_override(req.ssh_key_secret_override)

    # Names here are hand-typed per row in the bulk modal, so unlike the count path
    # they can genuinely repeat. Checked before anything is created.
    deploy_batch.reject_name_collisions(
        db, "ec2_deploy", [i.instance_name for i in req.items])

    # Policy gate every item BEFORE the first create_job. This route had no gate at
    # all, so allowed_regions / instance_size_caps / prod_window silently did not
    # apply to batches. Per item because each carries its own AMI.
    await deploy_batch.enforce_admission(
        "aws:ec2:deploy",
        requests=[{"region": region, "instance_type": req.instance_type,
                   "image": item.ami_id, "name": item.instance_name,
                   "count": len(req.items), "batch": True}
                  for item in req.items],
        actor=current_user, db=db,
    )

    # Create one job per instance up front so callers get all job IDs immediately.
    #
    # These are created ``queued``, not ``pending``: the parent ec2_bulk_deploy job
    # below drives them, and the runner claims on `status='pending' AND job_type IN
    # HANDLED_TYPES`. Left pending they would be claimed and deployed a second time,
    # concurrently with the parent — every instance launched twice.
    batch_id = uuid.uuid4().hex[:12]
    job_items: list[tuple[str, object]] = []
    for item in req.items:
        job = job_service.create_job(
            db,
            job_type="ec2_deploy",
            created_by=current_user.username,
            workgroup=workgroup,
            status="queued",
            batch_id=batch_id,
            metadata={
                "ami_id": item.ami_id,
                "instance_name": item.instance_name,
                "instance_type": req.instance_type,
                "region": region,
                "subnet_id": req.subnet_id,
                "security_group_ids": req.security_group_ids,
                "workgroup": workgroup,
                "bulk": True,
                "register_in_entitle": req.register_in_entitle,
                "register_in_passwordsafe": req.register_in_passwordsafe,
                "ad_directory_id": req.ad_directory_id,
                "ad_ou": req.ad_ou,
                "entra_join_mode": req.entra_join_mode,
                "enable_rdp": req.enable_rdp,
                "ssh_key_secret_override": req.ssh_key_secret_override,
                "enable_pra": req.enable_pra,
                "skip_post_deploy": req.skip_post_deploy,
            },
        )
        job_service.log_audit(
            db, current_user.username, "ec2_deploy",
            details={"ami_id": item.ami_id, "instance_name": item.instance_name, "workgroup": workgroup, "bulk": True},
        )
        job_items.append((job.id, item))

    # One parent job for the whole batch — the runner claims this, and it drives the
    # queued children above, sharing a single ECS Jumpoint container across them.
    job_service.create_job(
        db,
        job_type="ec2_bulk_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={
            "instance_type": req.instance_type,
            "region": region,
            "subnet_id": req.subnet_id,
            "security_group_ids": req.security_group_ids,
            "workgroup": workgroup,
            # The runner rebuilds the whole PRA call from the parent, so anything
            # omitted here is silently skipped rather than failing loudly — which is
            # exactly what used to happen to these three.
            "jump_group": req.jump_group,
            "jumpoint_name": req.jumpoint_name,
            "pra_credential_ref": req.pra_credential_ref,
            "children": [
                {"job_id": job_id, "ami_id": item.ami_id,
                 "instance_name": item.instance_name}
                for job_id, item in job_items
            ],
        },
        **_sched,
    )

    results = [
        BulkDeployJobResult(
            ami_id=item.ami_id,
            instance_name=item.instance_name,
            job_id=job_id,
            status="queued",
        )
        for job_id, item in job_items
    ]
    return BulkDeployResponse(jobs=results, count=len(results), batch_id=batch_id)


# ── Deregister AMI ────────────────────────────────────────────────────────────

@router.post("/ami/{ami_id}/enable-ena")
async def enable_ami_ena(
    ami_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """Enable ENA (Enhanced Networking) on a private AMI.
    OVA-imported AMIs lack ENA by default; this is required for t3/m5/c5/r5+ instance types.
    This is a metadata-only change — no snapshot modification needed."""
    try:
        new_ami_id = await aws_service.enable_ena_support(_aws_region(), ami_id)
    except AWSError as e:
        raise HTTPException(status_code=400, detail=str(e))

    job_service.log_audit(
        db, current_user.username, "enable_ena",
        details={"source_ami_id": ami_id, "new_ami_id": new_ami_id},
    )
    # By prefix, not by key: the AMI list is cached per region now, so an
    # exact-key invalidate would silently clear nothing. Over-clearing the
    # other regions just costs them one refetch.
    await cache_service.invalidate_prefix(CACHE_KEY_AMIS)
    return {"success": True, "source_ami_id": ami_id, "new_ami_id": new_ami_id}


@router.delete("/ami/{ami_id}")
async def deregister_ami(
    ami_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "delete")),
):
    """Deregister a private AMI and delete its backing EBS snapshots."""
    try:
        deleted_snapshots = await aws_service.deregister_ami(_aws_region(), ami_id)
    except AWSError as e:
        raise HTTPException(status_code=400, detail=str(e))

    job_service.log_audit(
        db, current_user.username, "deregister_ami",
        details={"ami_id": ami_id, "deleted_snapshots": deleted_snapshots},
    )
    # Invalidate the private AMI list cache
    # By prefix, not by key: the AMI list is cached per region now, so an
    # exact-key invalidate would silently clear nothing. Over-clearing the
    # other regions just costs them one refetch.
    await cache_service.invalidate_prefix(CACHE_KEY_AMIS)

    return {
        "deregistered": True,
        "ami_id": ami_id,
        "deleted_snapshots": deleted_snapshots,
    }


# ── Reassign workgroup ───────────────────────────────────────────────────────

class _WorkgroupReassignRequest(BaseModel):
    workgroup: str


@router.patch("/instances/{instance_id}/workgroup")
async def reassign_instance_workgroup(
    instance_id: str,
    req: _WorkgroupReassignRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """Rewrite the `Workgroup` tag on an EC2 instance and update the originating
    Job row. Admin only."""
    wg = workgroup_service.get(db, req.workgroup)
    if not wg:
        raise HTTPException(status_code=400, detail=f"Unknown workstream '{req.workgroup}'")
    canonical = wg.name

    region = _aws_cfg("aws_region") or "us-east-2"
    try:
        await aws_service.set_workgroup_tag(region, instance_id, canonical)
    except AWSError as exc:
        raise HTTPException(status_code=502, detail=str(exc))

    job = db.query(Job).filter(Job.cloud_resource_id == instance_id).first()
    if job is None:
        for j in db.query(Job).filter(Job.job_type == "ec2_deploy").all():
            if j.metadata_dict.get("instance_id") == instance_id:
                job = j
                break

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
            job.cloud_resource_id = instance_id
        db.commit()

    await cache_service.invalidate(instances_cache_key())
    # The VM's Password Safe system follows it: the old workstream's attributes off, the
    # new one's on. Reported, never raised — the tag rewrite above already happened.
    from ..services import ps_workstream_attrs
    ps_report = await ps_workstream_attrs.on_reassign(db, job, previous)
    return {"instance_id": instance_id, "workgroup": canonical, "job_id": job.id if job else None,
            "ps_attributes": ps_report}


# ── Tags ──────────────────────────────────────────────────────────────────────

class TagTarget(BaseModel):
    instance_id: str


class TagEditRequest(BaseModel):
    """One edit, applied to every target. The per-VM editor posts a list of one."""
    targets: List[TagTarget]
    add: dict = {}
    remove: List[str] = []


def _instance_regions(db: Session, instance_ids: set) -> dict:
    """``{instance_id: region}`` from the deploy jobs, for the ids asked about.

    Resolved per instance rather than from ``aws_region`` config, unlike the older
    reassign route beside this: deploys have been region-scoped since multi-region
    landed, so a VM in us-west-2 on an install defaulting to us-east-2 would otherwise
    get an ``InvalidInstanceID.NotFound`` for a tag edit that is perfectly valid. The
    same resolution ``_fetch_instances`` does.
    """
    default_region = _aws_region()
    out = {}
    for job in db.query(Job).filter(Job.job_type == "ec2_deploy").all():
        meta = job.metadata_dict
        iid = meta.get("instance_id")
        if iid and iid in instance_ids:
            out[iid] = meta.get("region") or default_region
    return out


@router.post("/instances/pra", status_code=202,
             summary="Add, re-apply or remove a VM's PRA Shell Jump")
def set_instance_pra(
    payload: VmPraRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """Wire a VM this dashboard deployed into BeyondTrust PRA after the fact, or take it
    out — the row action that makes PRA an opt-in rather than a deploy-form decision.
    Queues a ``vm_pra`` job (see services/vm_pra_service); the jump's state is written
    onto the deploy row, so Destroy removes it like a deploy-time one."""
    from ..services import vm_pra_service
    deploy_job = _find_deploy_job(db, "ec2_deploy", "instance_id", payload.instance)
    if not deploy_job:
        raise HTTPException(
            status_code=404,
            detail=f"No active deployment found for {payload.instance}.")
    _assert_can_act(current_user, deploy_job.workgroup, f"Instance {payload.instance}",
                    "change its PRA access")
    if payload.action == "register":
        # A credential bound to the VM's workstream applies here as at deploy time.
        enforce_secret_bindings("aws", payload, deploy_job.workgroup, current_user)
    try:
        job = vm_pra_service.queue(db, cloud="aws", deploy_job=deploy_job,
                                   payload=payload, username=current_user.username)
    except vm_pra_service.VmPraError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "job_id": job.id, "action": payload.action}


@router.post("/instances/tags", summary="Add or remove tags across a selection")
async def edit_instance_tags(
    payload: TagEditRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """Apply one tag edit to one or many EC2 instances.

    Gated on the existing `aws:write`, deliberately not on a new `tags` scope:
    api/auth.py records that adding a scope silently revokes it for everyone, because
    nothing is stored against a key nobody has been granted yet.
    """
    regions = _instance_regions(db, {t.instance_id for t in payload.targets})

    async def _apply(target: TagTarget):
        region = regions.get(target.instance_id)
        if not region:
            # No deploy job means this dashboard did not create it. Refused for the same
            # reason unmanaged_vms.assert_not_unmanaged refuses a destroy: the listing
            # this edit is launched from only ever shows VMs we deployed, so reaching
            # here means an API caller aimed at somebody else's instance.
            raise HTTPException(
                status_code=404,
                detail=f"{target.instance_id} is not an instance this dashboard deployed")
        return await aws_service.update_tags(region, target.instance_id,
                                             payload.add, payload.remove)

    result = await tag_batch.apply_tag_edit(
        db, cloud="aws", targets=payload.targets,
        add=payload.add, remove=payload.remove,
        apply_one=_apply, label_of=lambda t: t.instance_id,
        created_by=current_user.username)

    # The listing cache holds the old chips for up to its TTL otherwise. Process-local,
    # so a sibling gunicorn worker can still serve the previous tags for that minute —
    # the same staleness every other mutation here has, and not worth a shared bus.
    await cache_service.invalidate(instances_cache_key())
    return result


# ── Terminate ─────────────────────────────────────────────────────────────────

@router.delete("/instances/{instance_id}", response_model=DestroyResponse)
def destroy_instance(
    instance_id: str,
    # Query parameters, not a request body: this is a DELETE, and a body on DELETE is
    # legal but poorly supported by intermediaries — and `API.del()` in app.js takes a
    # path only. Blank on all three means "destroy now", which is every existing caller.
    run_at: str = Query("", description="YYYY-MM-DDTHH:MM, local to run_timezone"),
    run_timezone: str = Query("", description="IANA name; blank = UTC"),
    change_window_id: str = Query("", description="Book into a named change window"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "delete")),
):
    """
    Terminate a dashboard-deployed EC2 instance via the AWS API.
    Only instances tracked in the dashboard DB can be terminated here.
    """
    # Resolved before the admission gate so a workgroup-constrained destroy can
    # ACCEPT the window the gate offers. Without this the refusal is a dead end:
    # the operator is told to book it and has no way to.
    _sched = change_window_service.schedule_kwargs(
        db, run_at=run_at, run_timezone=run_timezone,
        change_window_id=change_window_id)

    deploy_job = _find_deploy_job(db, "ec2_deploy", "instance_id", instance_id)
    if not deploy_job:
        raise HTTPException(
            status_code=404,
            detail=f"No active deployment found for instance {instance_id}. "
                   "It may have already been terminated or was not deployed from this dashboard.",
        )

    _assert_can_act(current_user, deploy_job.workgroup, f"Instance {instance_id}")

    # Terminate in the region the instance was deployed into (fall back to default
    # for instances deployed before multi-region support recorded a region).
    region = deploy_job.metadata_dict.get("region") or _aws_region()

    # Pre-action policy gate (inert unless enabled + this action is gated). Destroy is
    # the higher-blast-radius half of the pair and was ungated for its whole life.
    from ..services import admission_service
    admission_service.enforce(
        "aws:ec2:destroy",
        request={"region": region, "name": instance_id,
                 "workgroup": deploy_job.workgroup, "has_deploy_job": True},
        actor=current_user, db=db,
        scheduled=_sched,
    )

    destroy_job = job_service.create_job(
        db,
        job_type="ec2_destroy",
        created_by=current_user.username,
        # Carried from the deploy row so the teardown is scoped like the thing it tears
        # down; without it the destroy job belongs to no workgroup at all.
        workgroup=deploy_job.workgroup,
        metadata={
            "instance_id": instance_id,
            "deploy_job_id": deploy_job.id,
            "region": region,
        },
        **_sched,
    )

    job_service.log_audit(
        db, current_user.username, "ec2_destroy",
        details={"instance_id": instance_id},
    )

    return DestroyResponse(
        job_id=destroy_job.id,
        status="pending",
        message=f"EC2 instance {instance_id} termination queued",
    )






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
    instance_id: str


async def _queue_one(db, current_user, *, op: str, payload: PowerOpRequest,
                     batch_id=None, sched=None) -> dict:
    """Queue ONE EC2 power op. The only path that does, single or bulk.

    Returns ``{"job_id", "status", "task", "warning"}``. ``task`` is always None: a
    cloud power op is a ``ec2_power`` row the jobs worker claims, so there is no local work
    for this process to run and no serial batch walk to arrange — the LIGHT tier's cap
    is what paces a fan-out, and ``jobs_worker`` says so where it tiers these.

    ``warning`` is prose the operator should read but which must not refuse the request;
    see the ``stop`` branch below. Empty on ``start``.

    This function exists so that bulk power adds selection and not a second code path.
    Every gate below applied to one button press before bulk existed and applies
    unchanged to each VM in a selection; tests/test_cloud_power.py pins that both routes
    come through here and that neither does its own deploy-row lookup or ownership check.
    """
    deploy_job = _find_deploy_job(db, "ec2_deploy", "instance_id", payload.instance_id)
    if deploy_job:
        region = deploy_job.metadata_dict.get("region") or _aws_region()
        workgroup = deploy_job.workgroup
    else:
        # No deploy job: this may be an instance the dashboard did not deploy. The
        # region comes from DISCOVERY, never from the request — a caller-supplied one
        # would make this "stop any instance of this id in any region the credentials
        # reach". Not discovered means not actionable, which keeps what you can act on
        # equal to what you can see. `unmanaged.find` is cached per `cache_key`, so a
        # batch of undeployed instances costs one fetch rather than one each.
        row = await unmanaged.find(
            "aws", payload.instance_id, job_type="ec2_deploy",
            fetch_live=_fetch_unmanaged_live, cache_key="aws_unmanaged_instances")
        if not row:
            raise HTTPException(
                status_code=404,
                detail=f"No active deployment found for instance {payload.instance_id}.")
        region = row.get("region") or _aws_region()
        workgroup = row.get("workgroup")
    _assert_can_act(current_user, workgroup, f"Instance {payload.instance_id}")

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
        job_type="ec2_power",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={"action": op, "instance_id": payload.instance_id, "region": region,
                  "deploy_job_id": deploy_job.id if deploy_job else None,
                  "unmanaged": deploy_job is None},
        **(sched or {}),
    )
    job_service.log_audit(db, current_user.username, "ec2_power",
                          details={"action": op, "instance_id": payload.instance_id})
    return {"job_id": job.id, "status": "pending", "task": None, "warning": warning}


def _power_endpoint(op: str):
    async def _handler(
        payload: PowerOpRequest,
        db: Session = Depends(get_db),
        current_user: User = Depends(require_permission("aws", "write")),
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
    current_user: User = Depends(require_permission("aws", "write")),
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
        db, kind="aws", op=payload.op, targets=payload.targets,
        allowed_ops=BULK_OPS,
        queue_one=lambda target, batch_id: _queue_one(
            db, current_user, op=op, payload=target, batch_id=batch_id,
            sched=_sched),
        label_of=lambda target: target.instance_id,
        created_by=current_user.username,
        # Tells the batch helper this is a booking, so its guard can refuse a path
        # whose power op would run in-process NOW instead of via the worker.
        scheduled=bool(_sched))


router.add_api_route("/power/start", _power_endpoint("start"), methods=["POST"],
                     summary="Start a stopped instance")
router.add_api_route("/power/stop", _power_endpoint("stop"), methods=["POST"],
                     summary="Stop an instance (a plain stop, never Hibernate)")


# ── Export AMI to portable VHD on hub backend ────────────────────────────────

class ExportImageRequest(ScheduleRequestMixin, BaseModel):
    image_name: str  # Registry name to record the exported image under


class ExportImageResponse(BaseModel):
    job_id: str
    status: str
    message: str


@router.post("/amis/{ami_id}/export", response_model=ExportImageResponse)
def export_ami(
    ami_id: str,
    req: ExportImageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """Manually export an existing AMI to VHD on the hub backend and register
    it in the image registry. Useful when the auto-export in the Packer build
    flow was skipped or failed but the AMI itself is fine."""
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    job = job_service.create_job(
        db,
        job_type="aws_export_image",
        created_by=current_user.username,
        metadata={"ami_id": ami_id, "image_name": req.image_name,
                  "region": _aws_region(), "created_by": current_user.username},
        **_sched,
    )
    job_service.log_audit(
        db, current_user.username, "aws_export_image",
        details={"ami_id": ami_id, "image_name": req.image_name},
    )

    # Enqueued as a pending job; the worker container claims + runs it
    # (survives gunicorn worker recycling, unlike an in-app BackgroundTask).
    return ExportImageResponse(
        job_id=job.id,
        status="pending",
        message=f"Export of {ami_id} queued",
    )


# ── Create image from instance ────────────────────────────────────────────────

@router.post("/instances/{instance_id}/create-image", response_model=CreateImageResponse)
def create_image_from_instance(
    instance_id: str,
    req: CreateImageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """
    Create an AMI from a running EC2 instance (AWS CreateImage API).
    By default the instance is NOT rebooted (no_reboot=True), so the image
    may have filesystem inconsistencies — suitable for most Linux workloads.
    The image creation runs as a background job; AWS typically takes 5–20 minutes.

    Ownership first, as destroy and power check it: an image is a full copy of the disk,
    so imaging another workstream's instance hands you its data. Not deployed here means
    admin-only.
    """
    deploy_job = _find_deploy_job(db, "ec2_deploy", "instance_id", instance_id)
    _assert_can_act(current_user, deploy_job.workgroup if deploy_job else None,
                    f"Instance {instance_id}", "image it")
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    job = job_service.create_job(
        db,
        job_type="ec2_create_image",
        created_by=current_user.username,
        metadata={
            "instance_id": instance_id,
            "name": req.name,
            "description": req.description,
            "no_reboot": req.no_reboot,
        },
        **_sched,
    )

    job_service.log_audit(
        db, current_user.username, "ec2_create_image",
        details={"instance_id": instance_id, "name": req.name},
    )

    return CreateImageResponse(
        job_id=job.id,
        status="pending",
        message=f"Image creation queued for instance {instance_id}",
    )


# ── SSH key retrieval from Secrets Manager ────────────────────────────────────

@router.get("/instances/{instance_id}/admin-password")
async def get_instance_admin_password(
    instance_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "write")),
):
    """Return the Administrator password of a Windows instance deployed via this
    dashboard.

    The deploy recovers it with a one-time key pair and writes it to Password
    Safe / a secret manager (never the dashboard database), keeping only the
    (backend, ref) pair in job metadata. ``aws:write`` because this hands out a
    working administrator credential. 409 when Password Safe manages the account:
    the dashboard no longer holds a valid copy."""
    import asyncio
    from ..services import windows_admin_secret

    meta = owner = None
    for job in db.query(Job).filter(Job.job_type == "ec2_deploy").all():
        m = job.metadata_dict
        if m.get("instance_id") == instance_id and not m.get("destroyed"):
            meta, owner = m, job
            break
    if meta is None or owner is None:
        raise HTTPException(status_code=404,
                            detail=f"No active deployment record for instance {instance_id}.")
    # A working administrator credential for the instance: only for its workstream.
    _assert_can_act(current_user, owner.workgroup, f"Instance {instance_id}",
                    "read its credentials")
    if meta.get("admin_password_custody") == "passwordsafe_managed":
        raise HTTPException(
            status_code=409,
            detail=(f"Password Safe manages the Administrator account on {instance_id} "
                    f"(managed account {meta.get('ps_managed_account_id')}). Check the "
                    "credential out from Password Safe, or connect through the PRA Shell Jump "
                    "(or RDP jump), which injects it."))
    backend, ref = meta.get("admin_password_backend"), meta.get("admin_password_ref")
    if not (backend and ref):
        raise HTTPException(
            status_code=404,
            detail=f"No stored Administrator password for {instance_id} — Linux, or "
                   "deployed before Windows password capture existed.")
    try:
        password = await asyncio.to_thread(windows_admin_secret.read, backend, ref)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=f"Secrets backend read failed: {e}")
    if not password:
        raise HTTPException(status_code=404,
                            detail=f"Secret '{ref}' is empty or missing in backend '{backend}'.")
    job_service.log_audit(db, current_user.username, "aws_instance_admin_password_read",
                          details={"instance_id": instance_id, "backend": backend})
    return {
        "instance_id": instance_id,
        "username": meta.get("admin_username") or "Administrator",
        "password": password,
        "ip": meta.get("private_ip") or meta.get("public_ip"),
        "backend": backend,
        "secret_ref": ref,
    }


@router.get("/instances/{instance_id}/ssh-key")
async def get_instance_ssh_key(
    instance_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("aws", "read")),
):
    """
    Retrieve the private key for the EC2 key pair used by this instance.
    Looks up the key name from the deploy job record, then fetches the PEM
    contents from Secrets Manager using the naming convention:
        ec2/keypairs/<key-name>

    Store the private key there once (via AWS Console or CLI) and this
    endpoint will surface it whenever you need to SSH into the instance.
    """
    # Find the deploy job to get the key_name
    deploy_jobs = (
        db.query(Job)
        .filter(Job.job_type == "ec2_deploy", Job.status == "completed")
        .all()
    )
    key_name = owner = None
    for job in deploy_jobs:
        meta = job.metadata_dict
        if meta.get("instance_id") == instance_id and not meta.get("destroyed"):
            key_name, owner = meta.get("key_name"), job
            break

    if not key_name or owner is None:
        raise HTTPException(
            status_code=404,
            detail="No active deployment record found for this instance, or key name is unknown.",
        )
    # The private key is a login to the instance, so the same rule as its other credentials.
    _assert_can_act(current_user, owner.workgroup, f"Instance {instance_id}",
                    "read its credentials")

    try:
        private_key = await aws_service.get_keypair_private_key(_aws_region(), key_name)
    except AWSError as e:
        raise HTTPException(status_code=404, detail=str(e))

    # Get current IP from live instance state
    instances = await aws_service.describe_instances(_aws_region(), [instance_id])
    ip = None
    if instances:
        ip = instances[0].get("public_ip") or instances[0].get("private_ip")

    secret_name = f"ec2/keypairs/{key_name}"
    ssh_command = f"ssh -i <key-file> ec2-user@{ip}" if ip else None
    job_service.log_audit(db, current_user.username, "aws_instance_ssh_key_read",
                          details={"instance_id": instance_id, "key_name": key_name})

    return {
        "instance_id": instance_id,
        "key_name": key_name,
        "secret_name": secret_name,
        "private_key": private_key,
        "ip": ip,
        "ssh_command": ssh_command,
    }
