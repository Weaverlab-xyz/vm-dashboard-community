"""
Azure API endpoints:
  GET    /api/azure/images              - List private images (gallery + managed)
  GET    /api/azure/marketplace-images  - Browse Azure Marketplace images
  GET    /api/azure/vms                 - List dashboard-deployed Azure VMs (live state)
  GET    /api/azure/network-options     - Subnets, NSGs, VM sizes for the deploy form
  GET    /api/azure/keyvault-ssh-key   - Retrieve SSH public key from Azure Key Vault
  POST   /api/azure/deploy              - Deploy an Azure VM from an image
  POST   /api/azure/bulk-deploy         - Deploy multiple Azure VMs
  DELETE /api/azure/vms/{vm_name}       - Terminate a dashboard-deployed Azure VM
  POST   /api/azure/vms/{vm_name}/create-image - Capture an image from a VM
  DELETE /api/azure/images/{image_name} - Delete a gallery or managed image (?source=)
"""
import asyncio
import logging
import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

logger = logging.getLogger(__name__)
from sqlalchemy.orm import Session

from ..config import settings
from ..database import Job, User, VirtualDesktop, get_db
from ..models.azure import (
    AzureBulkDeployItem,
    AzureBulkDeployRequest,
    AzureBulkDeployResponse,
    AzureCreateImageRequest,
    AzureDeployRequest,
    AzureDeployResponse,
    AzureImageInfo,
    AzureNetworkOptions,
    AzureSubnetInfo,
    AzureNSGInfo,
    AzureSSHKeyInfo,
    AzureVMInfo,
)
from ..models.vm_pra import VmPraRequest
from .workgroups import enforce_secret_bindings
from ..models.schedule import SCHEDULE_FIELDS, ScheduleRequestMixin
from ..services import (azure_service, azure_listing, change_window_service,
                        deploy_batch, job_service,
                        cache_service, cloud_stats, region_catalog, unmanaged_vms,
                        workgroup_service)
from ..services.azure_service import AzureError
from .auth import require_admin, require_permission
from ..services import vm_suspend_policy
from ..services import tag_policy
from ..services import vm_pra_service
from . import unmanaged
from . import tag_batch
from .power_batch import queue_power_batch

router = APIRouter(prefix="/api/azure", tags=["azure"])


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
    the VM list cannot disagree about who owns what. An untagged resource is admin-only,
    matching what the listing already does with it. "Admin" is ``is_effective_admin``,
    through ``_accessible_workgroups``, as everywhere in the app.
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


def _cfg(key: str, fallback: str = "") -> str:
    """Read a value from config_service (DB/wizard) with env-var fallback."""
    from ..services import config_service
    return config_service.get(key) or getattr(settings, key, fallback)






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


def _rg():
    return _cfg("azure_resource_group") or "vm-cli-rg"


def _loc():
    return _cfg("azure_location") or "centralus"


def _rg_for(location: str) -> str:
    """Resource group for a given region, resolved through the per-region config
    sets (PR3). Falls back per-field to the flat ``azure_resource_group`` when the
    region isn't configured or is the default — so single-region setups are
    unchanged."""
    from ..services.region_config import resolve_azure_region
    return resolve_azure_region(location)["resource_group"] or "vm-cli-rg"


def _resolve_location(location: Optional[str]) -> str:
    """Resolve the effective Azure location for a request. Format validation +
    normalisation (display names like "East US 2" → the compact form) are delegated
    to the shared region catalog; a blank/None location falls back to the configured
    default (``_loc()``); a malformed location is rejected with HTTP 400."""
    if location is None or not location.strip():
        return _loc()
    loc = region_catalog.normalize("azure", location)
    if not region_catalog.validate("azure", loc):
        raise HTTPException(status_code=400, detail=f"Invalid Azure location '{location}'")
    return loc




async def _reject_cross_region_network(subnet_id: str, nsg_ids, location: str) -> None:
    """400 when a picked subnet/NSG lives in a region other than ``location``.

    Azure catches this itself — ``azure_service._validate_deploy_consistency`` raises
    before any resource is created — but that runs in the RUNNER, per VM: on a bulk
    deploy it fires once the N child job rows already exist and fails every one of
    them. Rejecting the request instead keeps the mismatch in front of the operator,
    where it is fixable, and creates no jobs.

    The mismatch is easy to submit because a subnet's ARM id embeds the VNet's
    resource group, not its region, so a stale picker selection reads as plausible:
    the sandbox names its VNet/subnet identically in every region it is run in.

    Ids whose region can't be resolved are left alone (see ``resource_locations``) —
    the runner-side check is still behind this.
    """
    ids = [i for i in [subnet_id, *(nsg_ids or [])] if i and str(i).strip()]
    if not ids:
        return
    want = region_catalog.normalize("azure", location)
    found = await azure_service.resource_locations(ids)
    for rid in ids:
        actual = found.get(rid) or ""
        if not actual or region_catalog.normalize("azure", actual) == want:
            continue
        kind = "subnet" if "/subnets/" in rid else "NSG"
        raise HTTPException(
            status_code=400,
            detail=(f"The selected {kind} '{rid.rsplit('/', 1)[-1]}' is in {actual}, but "
                    f"the deploy location is {location}. Azure VNets and NSGs are "
                    f"regional — pick a {kind} in {location}, or deploy into {actual}."),
        )


async def _validate_ssh_key_override(override) -> None:
    """When the operator overrides the SSH key secret at launch, require it to be a
    Key Vault keypair JSON with a ``public_key`` (resolve_azure_ssh_public_key raises
    a detailed error otherwise). Raises HTTP 400."""
    if not override:
        return
    kv_url = _cfg("azure_key_vault_url")
    try:
        await azure_service.resolve_azure_ssh_public_key(kv_url, override, "")
    except AzureError as e:
        raise HTTPException(status_code=400, detail=f"SSH key secret '{override}' is invalid: {e}")




# ── Private images (gallery + managed) ───────────────────────────────────────

CACHE_KEY_IMAGES = "azure_images"


def images_cache_key(location: str) -> str:
    """Cache key for the private-image list, scoped per location — the one place this
    key is built.

    This does not read one fixed gallery: ``_fetch_private_images`` resolves
    ``gallery_name`` / ``gallery_resource_group`` / ``resource_group`` per region
    through ``azure_region_configs``. A single ``key_global`` key therefore let
    whichever region loaded first own the list for the whole TTL, and the Images tab
    showed another region's gallery. Same per-region keying as
    ``network_opts_cache_key`` below."""
    return cache_service.key_param(CACHE_KEY_IMAGES, location=location)


async def _fetch_private_images(location: str) -> dict:
    """Shared Image Gallery images + standalone Managed Images for ``location``.
    Shared by /images, /dashboard-stats and the startup warmer in main.py, so all
    three agree on the key AND on how the gallery is resolved.

    Gallery defaults resolve through the per-region config sets (PR3). With no
    region map configured this returns the flat azure_shared_image_gallery /
    azure_gallery_resource_group / azure_resource_group values verbatim — which is
    all the warmer used to read, so on a multi-region setup its pass overwrote the
    correctly-resolved payload with one built from the flat defaults."""
    from ..services.region_config import resolve_azure_region
    region = resolve_azure_region(location)
    return await azure_service.list_private_images(
        region["gallery_name"],
        region["gallery_resource_group"],
        region["resource_group"] or "vm-cli-rg",
    )


@router.get("/images")
async def list_images(
    location: Optional[str] = None,
    current_user: User = Depends(require_permission("azure", "read")),
):
    """List private images: Shared Image Gallery images + standalone Managed Images.
    ``?location=`` scopes the lookup to a specific region (defaults to the configured
    ``azure_location``); served from a per-region cache (5 min)."""
    loc = _resolve_location(location)
    cache_key = images_cache_key(loc)
    ttl = cache_service.TTL[CACHE_KEY_IMAGES]

    try:
        payload, cached_at = await cache_service.get_or_refresh(
            cache_key, ttl, lambda: _fetch_private_images(loc))
        images = payload.get("images", [])
        warnings = payload.get("warnings", [])
        return {
            "images": [AzureImageInfo(**i) for i in images],
            "count": len(images),
            "cached_at": cached_at,
            "warnings": warnings,
            "location": loc,
        }
    except AzureError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Marketplace images ────────────────────────────────────────────────────────

@router.get("/marketplace-images")
async def list_marketplace_images(
    os_filter: Optional[str] = None,
    current_user: User = Depends(require_permission("azure", "read")),
):
    """
    Browse Azure Marketplace images. Pass ?os_filter=ubuntu|rhel|debian
    to narrow results; omit for all.
    """
    import logging
    logger = logging.getLogger(__name__)
    logger.info("API: marketplace-images called with os_filter=%s", os_filter)
    try:
        images = await azure_service.list_marketplace_images(
            _loc(), os_filter or "all"
        )
        logger.info("API: returned %d marketplace images", len(images))
        return {"images": [AzureImageInfo(**i) for i in images], "count": len(images)}
    except AzureError as e:
        logger.error("API: AzureError - %s", e, exc_info=True)
        raise HTTPException(status_code=503, detail=str(e))
    except Exception as e:
        logger.error("API: Unexpected error - %s", e, exc_info=True)
        raise HTTPException(status_code=500, detail=str(e))


# ── Network options for deploy form ──────────────────────────────────────────

# Cache identity for the per-location network options. Exported as a builder so the
# startup warmer in main.py produces the byte-identical key this route reads — the
# warmer used to write key_global("azure_network_opts") against this route's
# key_param(location=...), warming a key nobody read.
CACHE_KEY_NETWORK_OPTS = "azure_network_opts"


def network_opts_cache_key(location: str) -> str:
    """Cache key for `location`'s network options — the one place this key is built."""
    return cache_service.key_param(CACHE_KEY_NETWORK_OPTS, location=location)


async def _fetch_network_options(location: str) -> dict:
    """Locations, VM sizes, subnets, NSGs for `location`. Shared by /network-options
    and the startup warmer so both resolve the resource groups the same way."""
    return await azure_service.get_network_options(
        location, _cfg("azure_vnet_resource_group"), _rg()
    )


@router.get("/network-options", response_model=AzureNetworkOptions)
async def network_options(
    location: Optional[str] = None,
    bust: bool = False,
    current_user: User = Depends(require_permission("azure", "read")),
):
    """Return locations, VM sizes, subnets, NSGs. Subnets/NSGs/sizes are scoped to
    ``location`` (default: the configured ``azure_location``); pass ?location= to
    target another region. Served from a per-region cache (10 min); ?bust=true forces a refresh."""
    loc = _resolve_location(location)
    cache_key = network_opts_cache_key(loc)
    ttl = cache_service.TTL[CACHE_KEY_NETWORK_OPTS]

    try:
        if bust:
            await cache_service.invalidate(cache_key)
        opts, cached_at = await cache_service.get_or_refresh(
            cache_key, ttl, lambda: _fetch_network_options(loc))
        return AzureNetworkOptions(
            location=opts.get("location", ""),
            locations=opts["locations"],
            vm_sizes=opts["vm_sizes"],
            subnets=[AzureSubnetInfo(**s) for s in opts["subnets"]],
            nsgs=[AzureNSGInfo(**n) for n in opts["nsgs"]],
            ssh_keys=[AzureSSHKeyInfo(**k) for k in opts["ssh_keys"]],
            warnings=opts.get("warnings", []),
        )
    except AzureError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Key Vault SSH key ─────────────────────────────────────────────────────────

@router.get("/keyvault-ssh-key")
async def get_keyvault_ssh_key(
    workgroup: str = "",
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "read")),
):
    """Retrieve the SSH public key stored in Azure Key Vault.

    Prefers the unified `azure_ssh_keypair_secret_name` (JSON with
    public_key/private_key fields), falling back to legacy
    `azure_ssh_key_secret_name`. With ``workgroup``, the key bound to that workstream
    (if any) wins — the form submits this key, and it must be the one the deploy uses.
    """
    from .workgroups import bound_ssh_secret
    kv_url           = _cfg("azure_key_vault_url")
    bound            = bound_ssh_secret(db, current_user, "azure", workgroup)
    unified_secret   = bound or _cfg("azure_ssh_keypair_secret_name")
    legacy_secret    = "" if bound else _cfg("azure_ssh_key_secret_name")
    if not kv_url:
        raise HTTPException(
            status_code=503,
            detail="Key Vault not configured. Add the Key Vault URL in Settings → Azure.",
        )
    try:
        key_text = await azure_service.resolve_azure_ssh_public_key(
            kv_url, unified_secret, legacy_secret
        )
        return {
            "secret_name": unified_secret or legacy_secret,
            "ssh_public_key": key_text,
        }
    except AzureError as e:
        raise HTTPException(status_code=503, detail=str(e))


@router.get("/secrets/ssh-keys")
async def list_ssh_key_secret_names(
    current_user: User = Depends(require_permission("azure", "read")),
):
    """Candidate Key Vault secrets for the per-launch SSH-key-secret override picker."""
    kv_url = _cfg("azure_key_vault_url")
    if not kv_url:
        raise HTTPException(status_code=503, detail="Key Vault not configured.")
    try:
        return {"secrets": await azure_service.list_kv_secret_names(kv_url)}
    except AzureError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── VM SSH key retrieval (mirrors /api/aws/instances/{id}/ssh-key) ───────────

@router.get("/vms/{vm_name}/ssh-key")
async def get_vm_ssh_key(
    vm_name: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "read")),
):
    """Return the SSH private key for an Azure VM deployed via this dashboard.

    The private key comes from the unified keypair secret in Azure Key Vault
    (`azure_ssh_keypair_secret_name`, JSON `{public_key, private_key}`) or its
    legacy single-purpose fallback. Closes issue #7 where operators had no way
    to retrieve the private key matching the public key the dashboard had just
    injected into the VM, so SSH attempts with a locally-stored copy could
    fail silently if the local file and the KV secret had drifted.

    Includes a `keypair_matches` field with the result of verifying that the
    stored public_key actually corresponds to the stored private_key — if
    `false`, the operator knows the unified KV secret is internally
    inconsistent and SSH will not work until it's repaired.
    """
    # Ownership before the key leaves Key Vault. The keypair is SHARED by every VM this
    # dashboard deployed, so this cannot make one VM's key private from another's; what it
    # does is stop someone with no VM in any of their workstreams reading it at all, and
    # keep this route answering the same "who may act on this VM" question as the rest.
    job = db.query(Job).filter(Job.cloud_resource_id == vm_name).first()
    if job is None:
        for j in db.query(Job).filter(Job.job_type == "azure_deploy").all():
            if j.metadata_dict.get("vm_name") == vm_name:
                job = j
                break
    _assert_can_act(current_user, job.workgroup if job else None, f"VM '{vm_name}'",
                    "read its credentials")

    kv_url           = _cfg("azure_key_vault_url")
    unified_secret   = _cfg("azure_ssh_keypair_secret_name")
    legacy_pubkey    = _cfg("azure_ssh_key_secret_name")
    legacy_privkey   = _cfg("azure_ssh_private_key_secret_name")
    if not kv_url:
        raise HTTPException(
            status_code=503,
            detail="Key Vault not configured. Add the Key Vault URL in Settings → Azure.",
        )

    # Pull both keys so we can run the match check below.
    try:
        public_key = await azure_service.resolve_azure_ssh_public_key(
            kv_url, unified_secret, legacy_pubkey,
        )
    except AzureError as e:
        raise HTTPException(status_code=503, detail=f"Public key fetch failed: {e}")
    try:
        private_key = await azure_service.resolve_azure_ssh_private_key(
            kv_url, unified_secret, legacy_privkey,
        )
    except AzureError as e:
        raise HTTPException(status_code=503, detail=f"Private key fetch failed: {e}")

    # The deploy job resolved above carries the IP for an ssh-ready command.
    meta = job.metadata_dict if job else {}
    ip = meta.get("public_ip") or meta.get("private_ip")
    ssh_username = meta.get("ssh_username") or "azureuser"
    ssh_command = f"ssh -i <key-file> {ssh_username}@{ip}" if ip else None

    keypair_check = azure_service.verify_ssh_keypair(public_key, private_key)

    return {
        "vm_name": vm_name,
        "public_key": public_key,
        "private_key": private_key,
        "secret_name": unified_secret or legacy_pubkey,
        "ip": ip,
        "ssh_username": ssh_username,
        "ssh_command": ssh_command,
        "keypair_matches": keypair_check["matches"],
        "keypair_check_error": keypair_check.get("error"),
        # `derived_public_key` is the OpenSSH public string computed from the
        # private key — when keypair_matches is False this lets the operator
        # see exactly what their private key SHOULD pair with vs what's in KV.
        "derived_public_key": keypair_check.get("derived_public_key"),
    }


@router.get("/vms/{vm_name}/admin-password")
async def get_vm_admin_password(
    vm_name: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "write")),
):
    """Return the generated local-admin password for a Windows VM deployed via
    this dashboard.

    ``azure:write``, not ``read``: this hands out a working administrator
    credential, which is more than seeing that the VM exists. When Password
    Safe manages the account the dashboard no longer holds a valid copy, so it
    answers 409 and points at Password Safe / PRA instead.

    Windows deploys store the password in the configured secrets backend and
    keep only the (backend, ref) pair in job metadata, so this resolves the
    VM's deploy job (single/bulk via cloud_resource_id, desktop-pool seats via
    the pool job's seat_passwords map) and reads the secret back. Permission
    parity with /vms/{vm_name}/ssh-key, which returns Linux private keys."""
    from ..services import secrets_backend_service

    backend = ref = username = ip = None
    owner = None   # the job whose workstream decides who may read this credential

    job = db.query(Job).filter(Job.cloud_resource_id == vm_name).first()
    if job is None:
        for j in db.query(Job).filter(Job.job_type == "azure_deploy").all():
            if j.metadata_dict.get("vm_name") == vm_name:
                job = j
                break
    if job is not None:
        meta = job.metadata_dict
        if meta.get("admin_password_custody") == "passwordsafe_managed":
            raise HTTPException(
                status_code=409,
                detail=(f"Password Safe manages the administrator account on '{vm_name}' "
                        f"(managed account {meta.get('ps_managed_account_id')}). Check the "
                        "credential out from Password Safe, or connect through the PRA Shell Jump "
                        "(or RDP jump), which injects it."),
            )
        if meta.get("admin_password_ref"):
            owner = job
            backend = meta.get("admin_password_backend") or "database"
            ref = meta["admin_password_ref"]
            username = meta.get("admin_username") or meta.get("ssh_username")
            ip = meta.get("public_ip") or meta.get("private_ip")

    if ref is None:
        # Desktop-pool seats: the pool provision job records per-seat refs.
        for j in db.query(Job).filter(Job.job_type == "vdesktop_pool_provision").all():
            entry = (j.metadata_dict.get("seat_passwords") or {}).get(vm_name)
            if entry:
                owner = j
                backend = entry.get("backend") or "database"
                ref = entry.get("ref")
                username = entry.get("username")
                break

    if not ref:
        raise HTTPException(
            status_code=404,
            detail=f"No stored admin password for '{vm_name}' — Linux VM, or deployed outside this dashboard.",
        )
    _assert_can_act(current_user, owner.workgroup if owner else None, f"VM '{vm_name}'",
                    "read its credentials")

    try:
        password = await asyncio.to_thread(secrets_backend_service.read_sync, backend, ref)
    except Exception as e:
        raise HTTPException(status_code=503, detail=f"Secrets backend read failed: {e}")
    if not password:
        raise HTTPException(
            status_code=404,
            detail=f"Secret '{ref}' is empty or missing in backend '{backend}'.",
        )

    job_service.log_audit(
        db, current_user.username, "azure_vm_admin_password_read",
        details={"vm_name": vm_name, "backend": backend},
    )
    return {
        "vm_name": vm_name,
        "username": username or "azureuser",
        "password": password,
        "ip": ip,
        "backend": backend,
        "secret_ref": ref,
    }


# ── VM listing ────────────────────────────────────────────────────────────────

def _listing_resource_groups(job_meta: dict) -> set:
    """Resource groups the VM listing must cover — see services.azure_listing."""
    def _configured_regions():
        from ..services.region_config import load_region_configs
        return list(load_region_configs("azure"))

    return azure_listing.listing_resource_groups(
        job_meta, default_rg=_rg, rg_for=_rg_for,
        configured_regions=_configured_regions)


def _deploy_job_meta(db: Session) -> dict:
    """vm_name → the deploy-job facts the listing and the destroy fan-out both need.

    One reader, because both callers feed it to ``_listing_resource_groups``: if the
    destroy path enumerated resource groups differently from the listing, a VM could
    be listed and then not found when Destroy was pressed — which is exactly the bug
    ``_destroy_without_deploy_job`` was fixed for."""
    deploy_jobs = (
        db.query(Job)
        .filter(Job.job_type == "azure_deploy")
        .order_by(Job.created_at.desc())
        .all()
    )
    return {
        j.metadata_dict["vm_name"]: {
            "id": j.id,
            "created_by": j.created_by,
            "resource_group": j.metadata_dict.get("resource_group"),
            "destroyed": j.metadata_dict.get("destroyed", False),
            "workgroup": (j.workgroup or j.metadata_dict.get("workgroup") or "").lower() or None,
            # Pure policy, no I/O — the same function the power path warns with and the
            # suspend scheduler refuses with. Read here so the page can name the count
            # in its confirmation BEFORE queueing, which is the point of a warning that
            # does not block.
            "suspend_warning": _suspend_warning(j),
            "pra_jump_id": vm_pra_service.jump_id(j.metadata_dict),
        }
        for j in deploy_jobs if j.metadata_dict.get("vm_name")
    }


# The shared BeyondTrust Gateway host is created on demand by whichever VM / database /
# K8s tunnel first needs it and is reused by the rest, so it has no deployer — naming
# one would be naming whoever happened to be first. "clouddb-jumpoint" is the tag hosts
# carried before they were tagged "gateway"; existing hosts still carry it.
_GATEWAY_PURPOSES = frozenset({"gateway", "clouddb-jumpoint"})
SHARED_GATEWAY_DEPLOYER = "shared (Gateway)"


def _rancher_deployers(db: Session) -> dict:
    """vm_name → who deployed the Azure Rancher management node.

    Kept out of ``_deploy_job_meta`` on purpose: that map also drives which resource
    groups the DESTROY fan-out searches and which rows carry a job_id, and the Rancher
    node has its own teardown. This only answers the Deployed By column. A deploy that
    REUSED a running node didn't create it, so the newest non-reuse deploy wins; a
    node only ever seen through reuses falls back to the newest deploy of any kind."""
    jobs = (
        db.query(Job)
        .filter(Job.job_type == "rancher_node_deploy", Job.status == "completed")
        .order_by(Job.created_at.desc())
        .all()
    )
    created: dict = {}
    reused: dict = {}
    for j in jobs:
        md = j.metadata_dict
        name = md.get("name")
        if md.get("cloud") != "azure" or not name or not j.created_by:
            continue
        (reused if md.get("reused") else created).setdefault(name, j.created_by)
    return {**reused, **created}


def _deployed_by(vm: dict, meta, rancher: dict) -> str:
    if meta:
        return meta["created_by"]
    if (vm.get("tags") or {}).get("purpose") in _GATEWAY_PURPOSES:
        return SHARED_GATEWAY_DEPLOYER
    return rancher.get(vm["name"]) or "unknown"


def _suspend_warning(job) -> "str | None":
    """Why suspending this VM may need repairing afterwards, or None.

    The job type is the LITERAL, not `job.job_type`: the query above filters on
    `azure_deploy`, so it is already known — and this function is reached from
    `_deploy_job_meta`, which the DESTROY fan-out also calls. Reading an attribute here
    made destroy depend on one it never needed, and a row that lacked it 500'd a delete.
    Passing "" would have been worse than an AttributeError: `schedulable` answers
    "Only cloud VMs can carry a suspend schedule" for an unknown type, which would have
    put a false warning on every VM instead of failing loudly.
    """
    ok, reason = vm_suspend_policy.schedulable("azure_deploy", job.metadata_dict)
    return None if ok else reason


async def _fetch_vms(db: Session) -> list:
    """Dashboard-deployed Azure VMs (azure_deploy jobs) merged with live power
    state. Shared by /vms and /dashboard-stats. Workgroup is normalized to
    lowercase so both the list filter and the stats RBAC compare consistently."""
    job_meta = _deploy_job_meta(db)

    resource_groups = _listing_resource_groups(job_meta)

    live_vms = []
    live_vm_names = set()
    for rg in sorted(resource_groups):
        try:
            for vm in await azure_service.describe_vms(rg):
                if vm["name"] not in live_vm_names:
                    live_vms.append(vm)
                    live_vm_names.add(vm["name"])
        except AzureError:
            # One unreachable/deleted RG shouldn't blank the whole list.
            logger.warning("Azure VM listing: describe_vms failed for resource group %s", rg,
                           exc_info=True)

    # Anything a deploy job knows about but no RG listing returned — e.g. a VM
    # excluded by tag filtering — is still fetched by name.
    for vm_name, meta in job_meta.items():
        if vm_name not in live_vm_names and not meta["destroyed"]:
            rg = meta["resource_group"] or _rg()
            try:
                vm_data = await azure_service.get_vm(rg, vm_name)
                if vm_data:
                    live_vms.append(vm_data)
                    live_vm_names.add(vm_name)
            except Exception:
                pass

    rancher = _rancher_deployers(db)
    result = []
    for vm in live_vms:
        meta = job_meta.get(vm["name"])
        wg = ((meta or {}).get("workgroup") or vm.get("workgroup") or "").lower() or None
        result.append({
            **vm,
            "workgroup": wg,
            "job_id": meta["id"] if meta else None,
            "deployed_by": _deployed_by(vm, meta, rancher),
            "suspend_warning": (meta or {}).get("suspend_warning"),
            "pra_jump_id": (meta or {}).get("pra_jump_id"),
            # Overwrites the raw tag dict `**vm` spread in — the response model takes
            # the chip list, not the provider shape. See api/aws.py for the why.
            "tags": tag_policy.normalise(vm.get("tags"), "azure"),
        })
    return result



async def cached_tags_by_name() -> dict:
    """``{lowercased VM name: tag chips}`` from the VM cache. **Never fetches.**
    See api/aws.py::cached_tags_by_name for why this is cache-only.
    """
    cached = await cache_service.get(cache_service.key_global("azure_vms"))
    rows = (cached or {}).get("data") or []
    return {(r.get("name") or "").lower(): r.get("tags") or []
            for r in rows if r.get("name")}


# ── VMs this dashboard did not deploy ────────────────────────────────────────

async def _fetch_unmanaged_live() -> list:
    """Every VM in every resource group the listing covers, tag filter dropped.

    Reuses ``_listing_resource_groups`` rather than reading config again: the set of groups
    worth looking in is the same question the managed listing already answers, and two
    readers of it would drift the first time somebody adds a region.
    """
    from ..database import SessionLocal
    session = SessionLocal()
    try:
        groups = _listing_resource_groups(_deploy_job_meta(session))
    finally:
        session.close()

    rows = []
    for rg in sorted(groups):
        try:
            rows.extend(await azure_service.list_all_vms(rg))
        except AzureError:
            logger.warning("Unmanaged discovery: could not list VMs in %s", rg, exc_info=True)
    return rows


router.add_api_route(
    "/unmanaged",
    unmanaged.unmanaged_endpoint(
        "azure", job_type="azure_deploy", fetch_live=_fetch_unmanaged_live,
        accessible_workgroups=_accessible_workgroups,
        cache_key="azure_unmanaged_vms",
        user_dep=require_permission("azure", "read")),
    methods=["GET"],
    summary="Azure VMs this dashboard did not deploy (power only, never destroy)")


async def _fetch_vms_fresh() -> list:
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
        return await _fetch_vms(s)
    finally:
        s.close()

@router.get("/dashboard-stats")
async def azure_dashboard_stats(
    current_user: User = Depends(require_permission("azure", "read")),
):
    """One-call counts for the Azure dashboard tiles (VMs total+running, images
    total) — reuses the same cached data + RBAC as the list endpoints. A null
    section → the tile shows unavailable."""
    # No `db`: the fetcher owns its session, so there is none here to capture by accident.
    out = {"instances": None, "images": None}
    try:
        raw, _ = await cache_service.get_or_refresh(
            cache_service.key_global("azure_vms"),
            cache_service.TTL["azure_vms"],
            _fetch_vms_fresh)
        accessible = _accessible_workgroups(current_user)
        out["instances"] = cloud_stats.summarize_instances(raw, accessible, "state")
        # Azure keys region as "location" on the VM rows.
        out["instances"]["by_region"] = cloud_stats.summarize_by_region(
            raw, accessible, "state", "location")
    except AzureError:
        pass
    try:
        loc = _loc()
        payload, _ = await cache_service.get_or_refresh(
            images_cache_key(loc),
            cache_service.TTL[CACHE_KEY_IMAGES],
            lambda: _fetch_private_images(loc))
        out["images"] = {"total": len(payload.get("images", []))}
    except AzureError:
        pass
    return out


_IDENTITY_CACHE_KEY = "azure_identity_keys"
_IDENTITY_TTL = 60


@router.get("/identities", summary="App registration secrets and certificates: age and expiry, read-only")
async def azure_identities(_: User = Depends(require_admin)) -> dict:
    from ..services import feature_flags
    if not feature_flags.flags().get("cloud_identity_discovery_enabled"):
        # 404, not 403: with the flag off the capability does not exist.
        raise HTTPException(status_code=404,
                            detail="Cloud identity discovery is not enabled on this instance.")
    try:
        result, cached_at = await cache_service.get_or_refresh(
            _IDENTITY_CACHE_KEY, _IDENTITY_TTL, azure_service.list_app_credentials)
    except AzureError as exc:
        logger.warning("App registration secrets and certificates discovery failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    return {**result, "cached_at": cached_at, "cloud": "azure"}


_SECRETS_CACHE_KEY = "azure_secrets_inventory"


@router.get("/secrets", summary="Key Vault inventory: names and dates, never a value")
async def azure_secrets(_: User = Depends(require_admin)) -> dict:
    """Key Vault secrets, read-only, on the Cloud credentials flag and admin gate. Lists
    metadata only: nothing here or behind it reads a value."""
    from ..services import feature_flags
    if not feature_flags.flags().get("cloud_identity_discovery_enabled"):
        raise HTTPException(status_code=404,
                            detail="Cloud identity discovery is not enabled on this instance.")
    try:
        result, cached_at = await cache_service.get_or_refresh(
            _SECRETS_CACHE_KEY, _IDENTITY_TTL, azure_service.list_key_vault_secrets)
    except AzureError as exc:
        logger.warning("Key Vault inventory failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    # The join runs on each request rather than in the cache, so a reference added in
    # Settings shows as managed at once.
    from ..services import cloud_secret_discovery as csd
    result = csd.with_references(result)
    return {**result, "cached_at": cached_at, "cloud": "azure"}


@router.get("/vms")
async def list_vms(
    bust: bool = False,
    workgroup: Optional[str] = None,
    current_user: User = Depends(require_permission("azure", "read")),
):
    """
    List dashboard-deployed Azure VMs with live power state.
    Served from cache (1 min TTL). Pass ?bust=true to force a fresh fetch.

    Non-admins see only VMs whose Job.workgroup (or workgroup tag) is in their
    workgroup list. `?workgroup=<name>` narrows further.
    """
    # No `db`: the fetcher owns its session, so there is none here to capture by accident.
    accessible = _accessible_workgroups(current_user)
    if workgroup is not None:
        canonical = workgroup.lower()
        if accessible is not None and canonical not in accessible:
            raise HTTPException(status_code=403, detail=f"No access to workstream '{canonical}'")

    cache_key = cache_service.key_global("azure_vms")
    ttl = cache_service.TTL["azure_vms"]

    try:
        if bust:
            await cache_service.invalidate(cache_key)
        raw, cached_at = await cache_service.get_or_refresh(cache_key, ttl, _fetch_vms_fresh)
        filtered = []
        for vm in raw:
            vm_wg = (vm.get("workgroup") or "").lower() or None
            vm["workgroup"] = vm_wg
            if workgroup is not None and vm_wg != workgroup.lower():
                continue
            if accessible is not None:
                if vm_wg is None or vm_wg not in accessible:
                    continue
            filtered.append(vm)
        vms = [AzureVMInfo(**v) for v in filtered]
        return {"vms": vms, "count": len(vms), "cached_at": cached_at}
    except AzureError as e:
        raise HTTPException(status_code=503, detail=str(e))


# ── Deploy ────────────────────────────────────────────────────────────────────

async def _fan_out_batch(
    req: AzureDeployRequest, db: Session, current_user: User,
    *, loc: str, rg: str, workgroup: str,
) -> AzureDeployResponse:
    """Fan a ``count > 1`` deploy out into one ``azure_bulk_deploy`` parent plus N
    ``queued`` ``azure_deploy`` children — the same parent type the multi-select bulk
    route uses, with every child built from the one image.

    A separate module-level function, NOT an ``if`` inside ``deploy_vm``:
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

    names = deploy_batch.expand_names(req.vm_name, req.count, "azure")
    deploy_batch.reject_name_collisions(db, "azure_deploy", names)
    await deploy_batch.enforce_admission(
        "azure:vm:deploy",
        requests=deploy_batch.batch_request_docs(
            {"region": loc, "instance_type": req.vm_size, "image": req.image_id},
            names),
        actor=current_user, db=db,
    )

    # The runner reconstructs an AzureBulkDeployRequest from the parent, so build one
    # here from the single request. Fields the bulk model doesn't declare (vm_name,
    # count) are dropped; everything it shares — including the PRA overrides — carries.
    bulk = AzureBulkDeployRequest(
        items=[AzureBulkDeployItem(vm_name=n) for n in names],
        **{k: v for k, v in req.model_dump().items()
           if k in AzureBulkDeployRequest.model_fields and k != "items"},
    )

    batch_id = uuid.uuid4().hex[:12]
    children = []
    for name in names:
        job = job_service.create_job(
            db,
            job_type="azure_deploy",
            created_by=current_user.username,
            workgroup=workgroup,
            # `queued`, not `pending`: the runner claims on status='pending', so a
            # pending child would be created a second time alongside its parent.
            status="queued",
            batch_id=batch_id,
            metadata={
                "image_id": req.image_id,
                "vm_name": name,
                "vm_size": req.vm_size,
                "location": loc,
                "resource_group": rg,
                "subnet_id": req.subnet_id,
                "nsg_ids": req.nsg_ids,
                "create_public_ip": req.create_public_ip,
                "os_type": req.os_type,
                "trusted_launch": req.trusted_launch,
                "ssh_username": req.ssh_username,
                "workgroup": workgroup,
                "bulk": True,
                "register_in_entitle": req.register_in_entitle,
                "register_in_passwordsafe": req.register_in_passwordsafe,
                "ssh_key_secret_override": req.ssh_key_secret_override,
            },
        )
        job_service.set_cloud_resource_id(db, job.id, name)
        job_service.log_audit(
            db, current_user.username, "azure_deploy",
            details={"image_id": req.image_id, "vm_name": name,
                     "workgroup": workgroup, "bulk": True},
        )
        children.append({"job_id": job.id, "vm_name": name})

    parent = job_service.create_job(
        db,
        job_type="azure_bulk_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={
            "location": loc,
            "resource_group": rg,
            "workgroup": workgroup,
            "req": bulk.model_dump(exclude=SCHEDULE_FIELDS),
            "children": children,
        },
        **_sched,
    )
    return AzureDeployResponse(
        job_id=parent.id,
        vm_name=names[0],
        message=f"Azure deployment queued for {len(names)} VMs ({names[0]} … {names[-1]})",
        count=len(names),
        batch_id=batch_id,
        job_ids=[c["job_id"] for c in children],
        names=names,
    )


def deploy_admission(req, workgroup: str):
    """The admission gate's ``(action, request)`` for one Azure VM deploy.

    One builder, called by this handler AND by a custom demo cell's booking check
    (services/custom_cell_service.launch), so the policy judges the same request at
    booking as at build. Resolve region exactly as the handler does; ``workgroup`` is the
    already-validated canonical name.
    """
    return "azure:vm:deploy", {
        "region": _resolve_location(req.location), "instance_type": req.vm_size,
        "image": req.image_id, "name": req.vm_name,
        "count": 1, "batch": False,
        "workgroup": workgroup}


@router.post("/deploy", response_model=AzureDeployResponse)
async def deploy_vm(
    req: AzureDeployRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "write")),
):
    """
    Deploy one or more Azure VMs from a private image (gallery, managed, or
    marketplace). Returns a job_id trackable at /api/jobs/{job_id} or /ws/jobs/{job_id}.
    ``count > 1`` fans out into a batch (see ``_fan_out_batch``).
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    if req.os_type.lower() != "windows" and not req.ssh_public_key.strip():
        raise HTTPException(status_code=400, detail="ssh_public_key is required for Linux deploys.")
    loc = _resolve_location(req.location)
    req.location = loc            # normalise so the runner uses the resolved location
    # Resource group resolves through the chosen region's config set (PR3) so a
    # deploy in a non-default region lands in that region's RG; falls back to the
    # flat azure_resource_group for single-region setups.
    rg = req.resource_group or _rg_for(loc)
    await _reject_cross_region_network(req.subnet_id, req.nsg_ids, loc)
    workgroup = _validate_workgroup(db, current_user, req.workgroup)
    req.workgroup = workgroup
    enforce_secret_bindings("azure", req, workgroup, current_user)
    await _validate_ssh_key_override(req.ssh_key_secret_override)

    if req.count > 1:
        return await _fan_out_batch(req, db, current_user,
                                    loc=loc, rg=rg, workgroup=workgroup)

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
        job_type="azure_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        metadata={
            "image_id": req.image_id,
            "image_publisher": req.image_publisher,
            "image_offer": req.image_offer,
            "image_sku": req.image_sku,
            "image_version": req.image_version,
            "vm_name": req.vm_name,
            "vm_size": req.vm_size,
            "location": loc,
            "resource_group": rg,
            "subnet_id": req.subnet_id,
            "nsg_ids": req.nsg_ids,
            "create_public_ip": req.create_public_ip,
            "os_type": req.os_type,
            "trusted_launch": req.trusted_launch,
            "ssh_username": req.ssh_username,  # so /vms/{name}/ssh-key + /admin-password can echo the right user
            "workgroup": workgroup,
            # Full request so the runner can rebuild the deploy call. Only secret
            # *references* live on it, resolved at deploy time — same shape as the
            # OCI and Packer jobs.
            "req": req.model_dump(exclude=SCHEDULE_FIELDS),
        },
        **_sched,
    )
    job_service.set_cloud_resource_id(db, job.id, req.vm_name)

    job_service.log_audit(
        db, current_user.username, "azure_deploy",
        details={"image_id": req.image_id, "vm_name": req.vm_name, "workgroup": workgroup},
    )

    return AzureDeployResponse(
        job_id=job.id,
        vm_name=req.vm_name,
        message=f"Azure VM deployment queued: {req.vm_name}",
    )


# ── Bulk Deploy ───────────────────────────────────────────────────────────────

@router.post("/bulk-deploy", response_model=AzureBulkDeployResponse)
async def bulk_deploy_vms(
    req: AzureBulkDeployRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "write")),
):
    """
    Deploy multiple Azure VMs in one request.
    Each VM gets its own job_id. One ACI Jumpoint container is shared across the batch.
    """
    # Resolved BEFORE anything is created. It depends only on the three request
    # fields and the database, so there is nothing to validate first -- and in the
    # fan-out this ordering is load-bearing: resolving after the children loop would
    # let a bad time 400 with a batch of `queued` children already committed and no
    # parent to ever drive them. `{}` for an immediate deploy, which leaves every
    # create_job below byte-for-byte what it was.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    if not req.items:
        raise HTTPException(status_code=400, detail="At least one VM item is required.")
    if req.os_type.lower() != "windows" and not req.ssh_public_key.strip():
        raise HTTPException(status_code=400, detail="ssh_public_key is required for Linux deploys.")

    loc = _resolve_location(req.location)
    req.location = loc            # normalise so the runner uses the resolved location
    # Region-aware RG resolution (PR3) — see deploy_vm above.
    rg = req.resource_group or _rg_for(loc)
    await _reject_cross_region_network(req.subnet_id, req.nsg_ids, loc)
    workgroup = _validate_workgroup(db, current_user, req.workgroup)
    req.workgroup = workgroup
    enforce_secret_bindings("azure", req, workgroup, current_user)
    await _validate_ssh_key_override(req.ssh_key_secret_override)

    # Bulk means one VM per selected IMAGE, so every item has to resolve to one —
    # either its own or the batch-level default.
    for item in req.items:
        if not (item.image_id or req.image_id):
            raise HTTPException(
                status_code=400,
                detail=f"VM '{item.vm_name}' has no image: set image_id on the item "
                       "or supply a request-level image_id.")

    # Names here are hand-typed per row in the bulk modal, so unlike the count path
    # they can genuinely repeat. Checked before anything is created.
    deploy_batch.reject_name_collisions(
        db, "azure_deploy", [i.vm_name for i in req.items])

    # Policy gate every item BEFORE the first create_job. This route had no gate at
    # all, so allowed_regions / instance_size_caps / prod_window silently did not
    # apply to batches. Per item because each carries its own image.
    await deploy_batch.enforce_admission(
        "azure:vm:deploy",
        requests=[{"region": loc, "instance_type": req.vm_size,
                   "image": item.image_id or req.image_id, "name": item.vm_name,
                   "count": len(req.items), "batch": True}
                  for item in req.items],
        actor=current_user, db=db,
    )

    # One job row per VM so callers get all job IDs immediately.
    #
    # Created ``queued``, not ``pending``: the parent azure_bulk_deploy job below drives
    # them, and the runner claims on `status='pending' AND job_type IN HANDLED_TYPES`.
    # Left pending they would be claimed and deployed a second time, concurrently with
    # the parent — every VM created twice.
    batch_id = uuid.uuid4().hex[:12]
    job_items = []
    children = []
    for item in req.items:
        # Resolve the per-item image once, here, so the runner never has to re-derive
        # the fallback and the child row records what was actually used.
        resolved = {
            "image_id":        item.image_id or req.image_id,
            "image_publisher": item.image_publisher if item.image_publisher is not None else req.image_publisher,
            "image_offer":     item.image_offer if item.image_offer is not None else req.image_offer,
            "image_sku":       item.image_sku if item.image_sku is not None else req.image_sku,
            "image_version":   item.image_version if item.image_version is not None else req.image_version,
            "os_type":         item.os_type or req.os_type,
            "trusted_launch":  req.trusted_launch if item.trusted_launch is None else item.trusted_launch,
        }
        job = job_service.create_job(
            db,
            job_type="azure_deploy",
            created_by=current_user.username,
            workgroup=workgroup,
            status="queued",
            batch_id=batch_id,
            metadata={
                "image_id": resolved["image_id"],
                "vm_name": item.vm_name,
                "vm_size": req.vm_size,
                "location": loc,
                "resource_group": rg,
                "subnet_id": req.subnet_id,
                "nsg_ids": req.nsg_ids,
                "create_public_ip": req.create_public_ip,
                "os_type": resolved["os_type"],
                "trusted_launch": resolved["trusted_launch"],
                "ssh_username": req.ssh_username,
                "workgroup": workgroup,
                "bulk": True,
                # Parity with the AWS children. The runner reads these off the parent's
                # req blob today, so this changes no behaviour — it is what the jobs UI
                # and any future per-child rerun would read.
                "register_in_entitle": req.register_in_entitle,
                "register_in_passwordsafe": req.register_in_passwordsafe,
                "ssh_key_secret_override": req.ssh_key_secret_override,
            },
        )
        job_service.set_cloud_resource_id(db, job.id, item.vm_name)
        job_service.log_audit(
            db, current_user.username, "azure_deploy",
            details={"image_id": resolved["image_id"], "vm_name": item.vm_name,
                     "workgroup": workgroup, "bulk": True},
        )
        job_items.append((job.id, item.vm_name))
        children.append({"job_id": job.id, "vm_name": item.vm_name, **resolved})

    # One parent job for the whole batch — the runner claims this, and it drives the
    # queued children above, sharing a single ACI Jumpoint container across them.
    job_service.create_job(
        db,
        job_type="azure_bulk_deploy",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={
            "location": loc,
            "resource_group": rg,
            "workgroup": workgroup,
            "req": req.model_dump(exclude=SCHEDULE_FIELDS),
            "children": children,
        },
        **_sched,
    )

    return AzureBulkDeployResponse(
        jobs=[AzureDeployResponse(job_id=jid, vm_name=vn) for jid, vn in job_items],
        batch_id=batch_id,
    )


# ── Reassign workgroup ───────────────────────────────────────────────────────

class _WorkgroupReassignRequest(BaseModel):
    workgroup: str


@router.patch("/vms/{vm_name}/workgroup")
async def reassign_vm_workgroup(
    vm_name: str,
    req: _WorkgroupReassignRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_admin),
):
    """Rewrite the `workgroup` tag on an Azure VM and update the originating Job
    row. Admin only."""
    wg = workgroup_service.get(db, req.workgroup)
    if not wg:
        raise HTTPException(status_code=400, detail=f"Unknown workstream '{req.workgroup}'")
    canonical = wg.name

    job = db.query(Job).filter(Job.cloud_resource_id == vm_name).first()
    if job is None:
        for j in db.query(Job).filter(Job.job_type == "azure_deploy").all():
            if j.metadata_dict.get("vm_name") == vm_name:
                job = j
                break

    rg = (job.metadata_dict.get("resource_group") if job else None) or _rg()

    try:
        await azure_service.set_workgroup_tag(rg, vm_name, canonical)
    except AzureError as exc:
        raise HTTPException(status_code=502, detail=str(exc))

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
            job.cloud_resource_id = vm_name
        db.commit()

    await cache_service.invalidate(cache_service.key_global("azure_vms"))
    # The VM's Password Safe system follows it: the old workstream's attributes off, the
    # new one's on. Reported, never raised — the tag rewrite above already happened.
    from ..services import ps_workstream_attrs
    ps_report = await ps_workstream_attrs.on_reassign(db, job, previous)
    return {"vm_name": vm_name, "workgroup": canonical, "job_id": job.id if job else None,
            "ps_attributes": ps_report}


# ── Tags ──────────────────────────────────────────────────────────────────────

class TagTarget(BaseModel):
    vm_name: str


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
    current_user: User = Depends(require_permission("azure", "write")),
):
    """Wire a VM this dashboard deployed into BeyondTrust PRA after the fact, or take it
    out — the row action that makes PRA an opt-in rather than a deploy-form decision.
    Queues a ``vm_pra`` job (see services/vm_pra_service); the jump's state is written
    onto the deploy row, so Destroy removes it like a deploy-time one."""
    from ..services import vm_pra_service
    deploy_job = _find_deploy_job(db, "azure_deploy", "vm_name", payload.instance)
    if not deploy_job:
        raise HTTPException(
            status_code=404,
            detail=f"No active deployment found for {payload.instance}.")
    _assert_can_act(current_user, deploy_job.workgroup, f"VM '{payload.instance}'",
                    "change its PRA access")
    if payload.action == "register":
        # A credential bound to the VM's workstream applies here as at deploy time.
        enforce_secret_bindings("azure", payload, deploy_job.workgroup, current_user)
    try:
        job = vm_pra_service.queue(db, cloud="azure", deploy_job=deploy_job,
                                   payload=payload, username=current_user.username)
    except vm_pra_service.VmPraError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return {"ok": True, "job_id": job.id, "action": payload.action}


@router.post("/instances/tags", summary="Add or remove tags across a selection")
async def edit_vm_tags(
    payload: TagEditRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "write")),
):
    """Apply one tag edit to one or many Azure VMs.

    The route is `/instances/tags` on all four clouds even though this module's listing
    is `/vms` — a shared editor that had to know each cloud's noun for the same object
    is a lookup table waiting to disagree with itself.
    """
    # The resource group is per VM and only the deploy job knows it; `_rg()` config is
    # the fallback the listing uses for a job that predates the field.
    job_meta = _deploy_job_meta(db)

    async def _apply(target: TagTarget):
        meta = job_meta.get(target.vm_name)
        if meta is None or meta.get("destroyed"):
            raise HTTPException(
                status_code=404,
                detail=f"{target.vm_name} is not a VM this dashboard deployed")
        return await azure_service.update_tags(meta["resource_group"] or _rg(),
                                               target.vm_name,
                                               payload.add, payload.remove)

    result = await tag_batch.apply_tag_edit(
        db, cloud="azure", targets=payload.targets,
        add=payload.add, remove=payload.remove,
        apply_one=_apply, label_of=lambda t: t.vm_name,
        created_by=current_user.username)

    await cache_service.invalidate(cache_service.key_global("azure_vms"))
    return result


# ── Terminate ─────────────────────────────────────────────────────────────────

@router.delete("/vms/{vm_name}")
async def destroy_vm(
    vm_name: str,
    # Query parameters, not a request body: this is a DELETE, and a body on DELETE is
    # legal but poorly supported by intermediaries — and `API.del()` in app.js takes a
    # path only. Blank on all three means "destroy now", which is every existing caller.
    run_at: str = Query("", description="YYYY-MM-DDTHH:MM, local to run_timezone"),
    run_timezone: str = Query("", description="IANA name; blank = UTC"),
    change_window_id: str = Query("", description="Book into a named change window"),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "delete")),
):
    """Terminate a dashboard-deployed Azure VM and clean up NIC/PIP.

    The normal path matches the VM's completed ``azure_deploy`` job (and marks it
    ``destroyed``). VDI **pool seats** (deployed via the desktop-pool path, no
    ``azure_deploy`` job) and cloud-recovered VMs ("deployed by: unknown") have no
    such job — for those we FALL BACK: confirm the VM still exists in Azure and
    terminate it anyway, so the Azure-tab Destroy button isn't a dead 404."""
    # Resolved before the admission gate so a workgroup-constrained destroy can
    # ACCEPT the window the gate offers. Without this the refusal is a dead end:
    # the operator is told to book it and has no way to.
    _sched = change_window_service.schedule_kwargs(
        db, run_at=run_at, run_timezone=run_timezone,
        change_window_id=change_window_id)

    deploy_job = _find_deploy_job(db, "azure_deploy", "vm_name", vm_name)

    if not deploy_job:
        # No deploy job means no workgroup to check against, so this path is
        # admin-only by construction — the listing hides these from non-admins too.
        _assert_can_act(current_user, None, f"VM '{vm_name}'")
        return await _destroy_without_deploy_job(vm_name, db, current_user,
                                                sched=_sched)

    # Resolve the resource group here and persist it: the runner rebuilds the call from
    # metadata, and re-deriving it there would read whatever `azure_resource_group` is
    # configured at run time rather than the group the VM was actually deployed into.
    _assert_can_act(current_user, deploy_job.workgroup, f"VM '{vm_name}'")

    rg = deploy_job.metadata_dict.get("resource_group") or _rg()

    # Pre-action policy gate (inert unless enabled + this action is gated).
    from ..services import admission_service
    admission_service.enforce(
        "azure:vm:destroy",
        request={"region": deploy_job.metadata_dict.get("location", ""), "name": vm_name,
                 "workgroup": deploy_job.workgroup, "has_deploy_job": True},
        actor=current_user, db=db,
        scheduled=_sched,
    )

    destroy_job = job_service.create_job(
        db,
        job_type="azure_destroy",
        created_by=current_user.username,
        # Carried from the deploy row so the teardown is scoped like the thing it tears
        # down; without it the destroy job belongs to no workgroup at all.
        workgroup=deploy_job.workgroup,
        metadata={"vm_name": vm_name, "deploy_job_id": deploy_job.id, "resource_group": rg},
        **_sched,
    )

    job_service.log_audit(
        db, current_user.username, "azure_destroy",
        details={"vm_name": vm_name},
    )

    return {"job_id": destroy_job.id, "status": "pending", "message": f"Azure VM '{vm_name}' termination queued"}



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
    vm_name: str


async def _queue_one(db, current_user, *, op: str, payload: PowerOpRequest,
                     batch_id=None, sched=None) -> dict:
    """Queue ONE Azure power op. The only path that does, single or bulk.

    Returns ``{"job_id", "status", "task", "warning"}``. ``task`` is always None: a
    cloud power op is a ``azure_power`` row the jobs worker claims, so there is no local work
    for this process to run and no serial batch walk to arrange — the LIGHT tier's cap
    is what paces a fan-out, and ``jobs_worker`` says so where it tiers these.

    ``warning`` is prose the operator should read but which must not refuse the request;
    see the ``stop`` branch below. Empty on ``start``.

    This function exists so that bulk power adds selection and not a second code path.
    Every gate below applied to one button press before bulk existed and applies
    unchanged to each VM in a selection; tests/test_cloud_power.py pins that both routes
    come through here and that neither does its own deploy-row lookup or ownership check.
    """
    deploy_job = _find_deploy_job(db, "azure_deploy", "vm_name", payload.vm_name)
    if deploy_job:
        rg = deploy_job.metadata_dict.get("resource_group") or _rg()
        workgroup = deploy_job.workgroup
    else:
        # No deploy job: this may be a VM the dashboard did not deploy. The resource
        # group comes from DISCOVERY and never from the request — guessing it, or
        # taking it from the caller, deallocates the wrong VM, which is what the
        # comment that used to sit here was refusing to risk. Discovery removes the
        # guess rather than the caution: not discovered is still a 404. `unmanaged.find`
        # is cached per `cache_key`, so a batch costs one fetch rather than one each.
        row = await unmanaged.find(
            "azure", payload.vm_name, job_type="azure_deploy",
            fetch_live=_fetch_unmanaged_live, cache_key="azure_unmanaged_vms")
        if not row:
            raise HTTPException(
                status_code=404,
                detail=f"No active deployment found for VM '{payload.vm_name}'.")
        rg = row.get("resource_group") or _rg()
        workgroup = row.get("workgroup")
    _assert_can_act(current_user, workgroup, f"VM '{payload.vm_name}'")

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
        job_type="azure_power",
        created_by=current_user.username,
        workgroup=workgroup,
        batch_id=batch_id,
        metadata={"action": op, "vm_name": payload.vm_name, "resource_group": rg,
                  "deploy_job_id": deploy_job.id if deploy_job else None,
                  "unmanaged": deploy_job is None},
        **(sched or {}),
    )
    job_service.log_audit(db, current_user.username, "azure_power",
                          details={"action": op, "vm_name": payload.vm_name})
    return {"job_id": job.id, "status": "pending", "task": None, "warning": warning}


def _power_endpoint(op: str):
    async def _handler(
        payload: PowerOpRequest,
        db: Session = Depends(get_db),
        current_user: User = Depends(require_permission("azure", "write")),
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
    current_user: User = Depends(require_permission("azure", "write")),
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
        db, kind="azure", op=payload.op, targets=payload.targets,
        allowed_ops=BULK_OPS,
        queue_one=lambda target, batch_id: _queue_one(
            db, current_user, op=op, payload=target, batch_id=batch_id,
            sched=_sched),
        label_of=lambda target: target.vm_name,
        created_by=current_user.username,
        # Tells the batch helper this is a booking, so its guard can refuse a path
        # whose power op would run in-process NOW instead of via the worker.
        scheduled=bool(_sched))


router.add_api_route("/power/start", _power_endpoint("start"), methods=["POST"],
                     summary="Start a stopped instance")
router.add_api_route("/power/stop", _power_endpoint("stop"), methods=["POST"],
                     summary="Deallocate a VM (never a plain power-off, which keeps billing compute)")


async def _destroy_without_deploy_job(
    vm_name: str, db: Session, current_user: User, *, sched: dict = None,
) -> dict:
    """Fallback destroy for VMs that have no completed ``azure_deploy`` job — VDI
    pool seats and cloud-recovered ("unknown") VMs.

    Locate the VM across every resource group the VM listing covers (preferring the
    RG parsed from a matching desktop-seat's ARM ``vm_resource_id``), keep the 404
    when it is genuinely nowhere, then terminate it via the same ``_run_destroy``
    task with no deploy job. If a desktop-seat row backs this VM, drop it (and its
    PRA RDP jump) so destroying the VM here doesn't strand the seat row + jump.

    The fan-out is the fix for a Destroy button that 404'd on a VM sitting right
    there in the table: this used to probe the flat ``azure_resource_group`` alone,
    which names the DEFAULT region's group, while the listing already fans out over
    every configured region's group. Anything in a non-default region was therefore
    listed and then reported "may have already been terminated" — the one message
    that reads like the VM is already gone."""
    from ..services import vdesktop_service

    # Prefer the seat's full ARM id for the RG (more reliable than any config read).
    seat_rg = None
    seat = (
        db.query(VirtualDesktop)
        .filter(
            (VirtualDesktop.vm_resource_id == vm_name)
            | VirtualDesktop.vm_resource_id.like("%/" + vm_name)
        )
        .first()
    )
    if seat is not None and seat.vm_resource_id and "/" in seat.vm_resource_id:
        seat_rg, _ = vdesktop_service._parse_vm_id(seat.vm_resource_id)

    candidates = azure_listing.destroy_probe_order(
        _listing_resource_groups(_deploy_job_meta(db)), preferred=seat_rg)

    vm = None
    answered_rg = None
    probe_error = None
    for candidate in candidates:
        try:
            found = await azure_service.get_vm(candidate, vm_name)
        except AzureError as exc:
            # One unreachable group must not mask a VM sitting in the next one —
            # same reason the listing swallows a failed describe_vms per RG. The
            # error is only surfaced if NO group answers.
            probe_error = probe_error or exc
            logger.warning("Azure destroy: get_vm failed for rg=%s vm=%s: %s",
                           candidate, vm_name, exc)
            continue
        if found:
            vm, answered_rg = found, candidate
            break

    if vm is None:
        if probe_error is not None:
            raise HTTPException(status_code=502, detail=str(probe_error))
        raise HTTPException(
            status_code=404,
            detail=f"No active deployment found for VM '{vm_name}', and no VM by that name "
                   f"exists in any resource group this dashboard knows about "
                   f"({', '.join(candidates) or 'none'}). It may have already been "
                   "terminated, or it lives in a region that is not configured here.",
        )

    # Found a VM by name — but this route reaches VMs with no deploy job, and since
    # unmanaged discovery that includes ones this dashboard never created. `get_vm`
    # answers regardless of tags by design, so the ownership question has to be asked
    # here. A VDI seat and a pruned-job VM both carry the dashboard's tag and pass; a VM
    # somebody else launched does not, and destroying it was never this tool's to offer.
    try:
        unmanaged_vms.assert_not_unmanaged(vm.get("tags"), f"VM '{vm_name}'")
    except unmanaged_vms.UnmanagedVMError as exc:
        raise HTTPException(status_code=403, detail=str(exc))

    # The ARM id is authoritative for the group; the probe order only tells us which
    # group answered, and ARM's own casing of the id is what later calls should use.
    rg = azure_listing.resource_group_from_vm_id(vm.get("vm_id")) or answered_rg

    # Best-effort: drop the desktop-seat row (+ its PRA RDP jump) before terminating
    # the VM, so the Azure-tab Destroy doesn't leave an orphaned seat / stranded jump.
    try:
        await vdesktop_service.drop_seat_by_vm(db, vm_name)
    except Exception as exc:
        logger.warning("desktop seat cleanup failed for Azure-tab destroy vm=%s: %s", vm_name, exc)

    destroy_job = job_service.create_job(
        db,
        job_type="azure_destroy",
        created_by=current_user.username,
        metadata={"vm_name": vm_name, "resource_group": rg, "deploy_job_id": None},
        **(sched or {}),
    )
    job_service.log_audit(
        db, current_user.username, "azure_destroy",
        details={"vm_name": vm_name, "fallback": True},
    )
    # No deploy job to fetch/mark-destroyed: _run_destroy treats a missing
    # deploy_job_id as "nothing extra to clean up" and still terminates the VM.
    return {"job_id": destroy_job.id, "status": "pending", "message": f"Azure VM '{vm_name}' termination queued"}


# ── Create image from VM ──────────────────────────────────────────────────────

@router.post("/vms/{vm_name}/create-image")
def create_image_from_vm(
    vm_name: str,
    req: AzureCreateImageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "write")),
):
    """
    Capture a managed image from an Azure VM.
    If generalize=True: VM will be deallocated + generalized (VM becomes unusable).
    """
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    deploy_jobs = (
        db.query(Job)
        .filter(Job.job_type == "azure_deploy", Job.status == "completed")
        .all()
    )
    deploy_job = next(
        (j for j in deploy_jobs if j.metadata_dict.get("vm_name") == vm_name
         and not j.metadata_dict.get("destroyed")),
        None,
    )
    # Ownership, as destroy and power check it: an image copies the disk, and
    # generalize=True also leaves the VM unusable. Not deployed here means admin-only.
    _assert_can_act(current_user, deploy_job.workgroup if deploy_job else None,
                    f"VM '{vm_name}'", "image it")
    rg = deploy_job.metadata_dict.get("resource_group") if deploy_job else _rg()

    job = job_service.create_job(
        db,
        job_type="azure_create_image",
        created_by=current_user.username,
        metadata={
            "vm_name": vm_name,
            "image_name": req.name,
            "description": req.description,
            "generalize": req.generalize,
            "resource_group": rg,
        },
        **_sched,
    )

    job_service.log_audit(
        db, current_user.username, "azure_create_image",
        details={"vm_name": vm_name, "image_name": req.name, "generalize": req.generalize},
    )

    return {"job_id": job.id, "status": "pending", "message": f"Image capture queued for VM '{vm_name}'"}


# ── Export managed image to portable VHD on hub backend ──────────────────────

class ExportImageRequest(ScheduleRequestMixin, BaseModel):
    image_name: str  # Registry name to record the exported image under
    resource_group: Optional[str] = None  # Defaults to the configured azure_resource_group
    os_type: str = "Linux"  # Guest OS recorded on the registry row ("Linux" | "Windows")


class ExportImageResponse(BaseModel):
    job_id: str
    status: str
    message: str


@router.post("/images/{image_name}/export", response_model=ExportImageResponse)
def export_managed_image(
    image_name: str,
    req: ExportImageRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "write")),
):
    """Manually export a managed image to VHD on the hub backend and register
    it in the image registry. Useful when the auto-export during build was
    skipped or failed."""
    # `{}` for an immediate run, so the create_job below is unchanged when nobody
    # books a window. Resolved before it, so a bad time is a 400 rather than an
    # image job that quietly never starts.
    _sched = change_window_service.schedule_kwargs(db, **req.schedule_fields())

    rg = req.resource_group or _rg()
    job = job_service.create_job(
        db,
        job_type="azure_export_image",
        created_by=current_user.username,
        metadata={"image_name": image_name, "registry_name": req.image_name,
                  "resource_group": rg, "os_type": req.os_type,
                  "created_by": current_user.username},
        **_sched,
    )
    job_service.log_audit(
        db, current_user.username, "azure_export_image",
        details={"image_name": image_name, "registry_name": req.image_name},
    )

    # Enqueued as a pending job; the worker container claims + runs it
    # (survives gunicorn worker recycling, unlike an in-app BackgroundTask).
    return ExportImageResponse(
        job_id=job.id,
        status="pending",
        message=f"Export of {image_name} queued",
    )


# ── Delete image ──────────────────────────────────────────────────────────────

@router.delete("/images/{image_name}")
async def delete_image(
    image_name: str,
    source: str = "managed",
    resource_group: Optional[str] = None,
    location: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_permission("azure", "delete")),
):
    """Delete a private image — a gallery image definition (with all its versions) or
    a standalone managed image.

    The gallery and the RGs come from the same region config the list was built from,
    never from the caller: ``resource_group`` only picks WHICH of the RGs the list
    scanned the managed image lives in, and anything else is refused."""
    from ..services.region_config import resolve_azure_region
    region = resolve_azure_region(_resolve_location(location))
    gallery = region["gallery_name"]
    gallery_rg = region["gallery_resource_group"]
    vm_rg = region["resource_group"] or "vm-cli-rg"

    if source == "gallery":
        if not (gallery and gallery_rg):
            raise HTTPException(status_code=400, detail="No Shared Image Gallery is configured for this region")
        target_rg = gallery_rg
    elif source == "managed":
        target_rg = resource_group or vm_rg
        if target_rg.lower() not in {r.lower() for r in (gallery_rg, vm_rg) if r}:
            raise HTTPException(status_code=400, detail=f"Resource group '{target_rg}' is not one this dashboard manages images in")
    else:
        raise HTTPException(status_code=400, detail="source must be 'gallery' or 'managed'")

    try:
        if source == "gallery":
            await azure_service.delete_gallery_image(gallery_rg, gallery, image_name)
        else:
            await azure_service.delete_image(target_rg, image_name)
    except AzureError as e:
        raise HTTPException(status_code=400, detail=str(e))

    job_service.log_audit(
        db, current_user.username, "azure_delete_image",
        details={"image_name": image_name, "source": source, "resource_group": target_rg,
                 "gallery_name": gallery if source == "gallery" else ""},
    )
    # By prefix, not by key: the image list is cached per location now, so an
    # exact-key invalidate would silently clear nothing.
    await cache_service.invalidate_prefix(CACHE_KEY_IMAGES)
    return {"deleted": True, "image_name": image_name}


# ── Background task helpers ───────────────────────────────────────────────────









