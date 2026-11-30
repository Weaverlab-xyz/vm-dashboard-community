"""
Google Cloud Platform service layer — Compute Engine + Secret Manager.

Credential priority (highest to lowest):
  1. config_service DB (wizard-stored service account JSON)
  2. Application Default Credentials (gcloud auth / Workload Identity)

All blocking SDK calls run in _to_thread() — GCP's OWN bounded pool, not the event
loop's shared default executor — so the FastAPI event loop is never blocked AND a slow
GCP cannot starve the other providers. See services/cloud_executor.py.
"""
import hashlib
import json
import re
import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import cloud_executor

logger = logging.getLogger(__name__)


class GCPError(Exception):
    pass


async def _to_thread(fn, /, *args, **kwargs):
    """Run a blocking Compute/Storage/Secret-Manager call on GCP's own thread pool.

    Translates the executor's refusals into GCPError so every existing ``except
    GCPError`` — which is what turns a failure into a 503 or an unavailable tile —
    keeps working unchanged. Anything the SDK itself raises propagates untouched.
    """
    try:
        return await cloud_executor.run("gcp", fn, *args, **kwargs)
    except cloud_executor.CloudCallError as exc:
        raise GCPError(str(exc)) from exc


# ── Public image catalog ──────────────────────────────────────────────────────

_PUBLIC_IMAGE_PROJECTS: dict[str, tuple[str, str]] = {
    "debian":  ("debian-cloud",       "Debian"),
    "ubuntu":  ("ubuntu-os-cloud",    "Ubuntu"),
    "rhel":    ("rhel-cloud",         "Red Hat Enterprise Linux"),
    "rocky":   ("rocky-linux-cloud",  "Rocky Linux"),
    "centos":  ("centos-cloud",       "CentOS"),
    "cos":     ("cos-cloud",          "Container-Optimized OS"),
    "windows": ("windows-cloud",      "Windows Server"),
}

_DEFAULT_MACHINE_TYPES = [
    "e2-micro", "e2-small", "e2-medium",
    "e2-standard-2", "e2-standard-4", "e2-standard-8", "e2-standard-16",
    "e2-highmem-2", "e2-highmem-4", "e2-highmem-8",
    "n2-standard-2", "n2-standard-4", "n2-standard-8",
    "n2-highmem-2", "n2-highmem-4",
    "c2-standard-4", "c2-standard-8",
    "t2d-standard-1", "t2d-standard-2", "t2d-standard-4",
]


# ── Credential helpers ────────────────────────────────────────────────────────

def _cfg(key: str) -> str:
    from ..services import config_service
    return config_service.get(key) or ""


def _gcp_project() -> str:
    return _cfg("gcp_project_id")


def _gcp_zone() -> str:
    return _cfg("gcp_zone") or "us-central1-a"


def _gcp_region() -> str:
    zone = _gcp_zone()
    # Derive region from zone (strip last segment: us-central1-a → us-central1)
    parts = zone.rsplit("-", 1)
    return _cfg("gcp_region") or (parts[0] if len(parts) == 2 else zone)


def _gcp_creds():
    """Return google-auth credentials, or None for ADC: the stored service-account key,
    else the dashboard's own SPIFFE identity (``cloud_federation``), else ADC."""
    try:
        from google.oauth2 import service_account as _sa
    except ImportError:
        raise GCPError("google-auth is not installed — run: pip install google-auth")

    # Both keys, as cloud_federation._stored_key and the Terraform env read them: with
    # only gcp_credentials_json set, SDK calls fell to ADC while Terraform used the key.
    raw = _cfg("gcp_service_account_json") or _cfg("gcp_credentials_json")
    if not raw:
        from . import cloud_federation
        return cloud_federation.gcp_credentials()  # None → ADC fallback
    try:
        info = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GCPError(f"gcp_service_account_json is not valid JSON: {exc}") from exc
    return _sa.Credentials.from_service_account_info(
        info,
        scopes=["https://www.googleapis.com/auth/cloud-platform"],
    )


def gke_get_token() -> str:
    """Mint a short-lived GCP OAuth access token for GKE API auth — the server-side
    equivalent of the ``gke-gcloud-auth-plugin`` exec a GKE kubeconfig invokes. GKE
    accepts a cloud-platform access token as a bearer token, so this lets a transient
    kubectl/helm container authenticate to GKE without ``gcloud``/the auth plugin,
    mirroring :func:`aws_service.eks_get_token`. Synchronous (called from the sync
    runner kubeconfig prep)."""
    from google.auth.transport.requests import Request
    creds = _gcp_creds()
    if creds is None:  # ADC
        try:
            import google.auth
        except ImportError:
            raise GCPError("google-auth is not installed — run: pip install google-auth")
        creds, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"])
    creds.refresh(Request())
    if not creds.token:
        raise GCPError("GKE token mint returned an empty access token")
    return creds.token


# ── GKE fleet + Connect Gateway + IAM (Workforce Identity Federation) ─────────
#
# The "Entra federation" action's GCP leg. A workforce (WIF) user reaches a private
# GKE cluster ONLY through Connect Gateway (connectgateway.googleapis.com) — the
# cluster's own authenticator can't validate a workforce token — so we register the
# cluster to the project's fleet, enable the Connect Gateway APIs, and grant the
# workforce group's principalSet the gkehub.gateway* roles. Kubernetes RBAC (the
# principalSet ClusterRoleBinding) is applied separately by k8s_service. All REST via
# an AuthorizedSession (google-auth only — gkehub/resourcemanager have no client lib
# wired here). Synchronous; callers wrap in _to_thread.

_GATEWAY_ROLES = ("roles/gkehub.gatewayEditor", "roles/gkehub.viewer")


def _authed_session():
    """An AuthorizedSession bound to the dashboard's GCP creds (SA JSON or ADC),
    cloud-platform scope — for the fleet / Connect Gateway / IAM REST calls."""
    from google.auth.transport.requests import AuthorizedSession
    creds = _gcp_creds()
    if creds is None:  # ADC
        import google.auth
        creds, _ = google.auth.default(
            scopes=["https://www.googleapis.com/auth/cloud-platform"])
    return AuthorizedSession(creds)


def _poll_lro(session, op: dict, base: str, timeout_s: int = 300) -> dict:
    """Poll a GCP long-running operation (``op`` has a ``name``) under ``base`` (the
    API root, e.g. https://gkehub.googleapis.com/v1) until done. Returns the final op."""
    import time
    if not op.get("name") or op.get("done"):
        return op
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        r = session.get(f"{base}/{op['name']}")
        r.raise_for_status()
        cur = r.json()
        if cur.get("done"):
            if cur.get("error"):
                raise GCPError(f"GCP operation failed: {cur['error']}")
            return cur
        time.sleep(5)
    raise GCPError(f"GCP operation {op['name']} did not complete within {timeout_s}s")


def project_number(project: str = "") -> str:
    """Resolve a project's numeric id (the Connect Gateway URL uses the number)."""
    project = project or _gcp_project()
    s = _authed_session()
    r = s.get(f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}")
    r.raise_for_status()
    return str(r.json().get("projectNumber") or "")


def enable_connect_gateway_apis(project: str = "") -> None:
    """Ensure the APIs GKE Entra federation needs are enabled (idempotent).

    Includes cloudresourcemanager.googleapis.com — not a Connect Gateway API per se,
    but the project-level get/setIamPolicy the gateway-IAM grant uses (and the
    project-number lookup) require it, and it is not enabled by default on every
    project. Without it those calls fail with a "403 Forbidden … :getIamPolicy" that
    is really a SERVICE_DISABLED. Enabling it here lets a fresh project self-heal."""
    project = project or _gcp_project()
    s = _authed_session()
    r = s.post(
        f"https://serviceusage.googleapis.com/v1/projects/{project}/services:batchEnable",
        json={"serviceIds": ["connectgateway.googleapis.com",
                             "gkeconnect.googleapis.com", "gkehub.googleapis.com",
                             "cloudresourcemanager.googleapis.com"]})
    r.raise_for_status()
    _poll_lro(s, r.json(), "https://serviceusage.googleapis.com/v1")


def register_fleet_membership(project: str, location: str, cluster_name: str,
                              membership_id: str = "") -> str:
    """Register a GKE cluster to the project's fleet (idempotent) so Connect Gateway
    can reach it; returns the membership id. ``location`` is the cluster's zone or
    region. GKE-on-GCP clusters get the Connect agent installed automatically."""
    project = project or _gcp_project()
    membership_id = membership_id or cluster_name
    s = _authed_session()
    base = "https://gkehub.googleapis.com/v1"
    parent = f"projects/{project}/locations/global"
    if s.get(f"{base}/{parent}/memberships/{membership_id}").status_code == 200:
        return membership_id  # already registered
    resource_link = (f"//container.googleapis.com/projects/{project}"
                     f"/locations/{location}/clusters/{cluster_name}")
    r = s.post(f"{base}/{parent}/memberships?membershipId={membership_id}",
               json={"endpoint": {"gkeCluster": {"resourceLink": resource_link}}})
    r.raise_for_status()
    _poll_lro(s, r.json(), base)
    return membership_id


def grant_gateway_iam(principal_set: str, project: str = "", roles: tuple = _GATEWAY_ROLES) -> None:
    """Add ``principal_set`` to the Connect Gateway IAM roles on the project so its
    members can reach the cluster through the gateway (idempotent)."""
    _modify_project_iam(principal_set, project, roles, add=True)


def revoke_gateway_iam(principal_set: str, project: str = "", roles: tuple = _GATEWAY_ROLES) -> None:
    """Remove ``principal_set`` from the Connect Gateway IAM roles (idempotent)."""
    _modify_project_iam(principal_set, project, roles, add=False)


def _modify_project_iam(member: str, project: str, roles: tuple, *, add: bool) -> None:
    project = project or _gcp_project()
    s = _authed_session()
    base = f"https://cloudresourcemanager.googleapis.com/v1/projects/{project}"
    r = s.post(f"{base}:getIamPolicy", json={"options": {"requestedPolicyVersion": 3}})
    r.raise_for_status()
    policy = r.json()
    bindings = policy.setdefault("bindings", [])
    changed = False
    for role in roles:
        b = next((x for x in bindings if x.get("role") == role and not x.get("condition")), None)
        if add:
            if b is None:
                bindings.append({"role": role, "members": [member]})
                changed = True
            elif member not in b.get("members", []):
                b.setdefault("members", []).append(member)
                changed = True
        elif b is not None and member in b.get("members", []):
            b["members"].remove(member)
            changed = True
    if changed:
        s.post(f"{base}:setIamPolicy", json={"policy": policy}).raise_for_status()


# ── GKE impersonation gate (Cloud IAM half of the Entitle fine-grained tier) ──
#
# GKE authorizes the `impersonate` verb through Cloud IAM *as well as* Kubernetes
# RBAC, so k8s_service's `entitle-impersonator` ClusterRole is only half the grant:
# without `container.clusters.impersonate` the API server refuses with
#   cannot impersonate resource "users" … requires one of
#   ["container.clusters.impersonate"] permission(s) in Cloud IAM or a Kubernetes
#   RBAC role with verb "impersonate" for resource "users"
# even though the RBAC half matches (confirmed live 2026-07-30 — the same group
# principalSet grants `view` on the same cluster). No predefined role carries that
# permission without also carrying broad cluster admin (roles/container.admin), which
# would hand the group standing admin and defeat the fine-grained JIT story, so we
# create/reuse a project CUSTOM role holding exactly that one permission.
#
# The role is project-scoped and shared by every cluster (GKE clusters have no IAM
# policy of their own), which is why k8s_service ref-counts the binding on removal.
#
# CAVEAT (verified by hand 2026-07-30): the permission IS allowed in a custom role, but
# Google marks it **TESTING** stage — `gcloud iam roles create` warns "not mature and
# they can go away in the future … do not use them in production systems". So this whole
# tier can break on a Google-side change with no action from us. If create/bind starts
# failing on a permission-not-recognised error, that is the first thing to check.

_IMPERSONATE_PERMISSION = "container.clusters.impersonate"
_IMPERSONATE_ROLE_ID = "dashboardGkeImpersonator"


def impersonate_role_name(project: str = "") -> str:
    """Full resource name of the custom impersonation role (no API call)."""
    return f"projects/{project or _gcp_project()}/roles/{_IMPERSONATE_ROLE_ID}"


def ensure_impersonate_role(project: str = "") -> str:
    """Create-or-reuse the project custom role carrying ONLY
    ``container.clusters.impersonate``; returns its full role name. Idempotent.

    Handles the soft-delete window: GCP keeps a deleted custom role for ~7 days and
    `create` on it fails ALREADY_EXISTS, so a role marked ``deleted`` is undeleted
    instead. An existing role missing the permission (hand-edited) is patched.
    Requires ``roles/iam.roleAdmin`` (or equivalent) on the dashboard SA."""
    project = project or _gcp_project()
    s = _authed_session()
    base = f"https://iam.googleapis.com/v1/projects/{project}/roles"
    name = impersonate_role_name(project)
    body = {"title": "Dashboard GKE Impersonator",
            "description": ("Cloud IAM half of the Entitle fine-grained k8s JIT tier: "
                            "lets a federated principal use kubectl --as on GKE. "
                            "Managed by the dashboard."),
            "includedPermissions": [_IMPERSONATE_PERMISSION],
            "stage": "GA"}
    r = s.get(f"https://iam.googleapis.com/v1/{name}")
    if r.status_code == 200:
        cur = r.json()
        if cur.get("deleted"):
            s.post(f"https://iam.googleapis.com/v1/{name}:undelete", json={}).raise_for_status()
            cur = {}
        if _IMPERSONATE_PERMISSION not in (cur.get("includedPermissions") or []):
            s.patch(f"https://iam.googleapis.com/v1/{name}", json=body).raise_for_status()
        return name
    if r.status_code != 404:
        raise GCPError(f"could not read the GKE impersonation role: {r.status_code} {r.text}")
    c = s.post(f"{base}?roleId={_IMPERSONATE_ROLE_ID}", json={"role": body})
    if c.status_code == 403:
        raise GCPError(
            "denied creating the GKE impersonation custom role — the dashboard service "
            "account needs roles/iam.roleAdmin (re-run scripts/sandbox/*/setup-gcp) or "
            f"an operator can pre-create {name} with the single permission "
            f"{_IMPERSONATE_PERMISSION}: {c.text}")
    if c.status_code >= 400:
        # Surface Google's own message rather than a bare HTTPError — the interesting
        # case is a 400 saying the permission is not supported in custom roles, whose
        # only workaround is a predefined role that carries it (roles/container.admin,
        # which also grants standing cluster admin — an operator decision, not ours).
        raise GCPError(
            f"could not create the GKE impersonation custom role {name} "
            f"({c.status_code}): {c.text}")
    logger.info("Created the GKE impersonation custom role %s", name)
    return name


def grant_impersonate_iam(principal_set: str, project: str = "") -> None:
    """Let ``principal_set`` use ``kubectl --as`` on this project's GKE clusters:
    ensure the custom role exists, then bind it (idempotent). Cloud IAM changes take
    ~1-2 min to propagate, so the first `--as` right after this may still 403."""
    project = project or _gcp_project()
    role = ensure_impersonate_role(project)
    _modify_project_iam(principal_set, project, (role,), add=True)


def revoke_impersonate_iam(principal_set: str, project: str = "") -> None:
    """Remove ``principal_set``'s impersonation binding (idempotent). The custom role
    itself is left in place — it is project-wide and other clusters may still bind
    it (and re-creating it costs an extra permission)."""
    project = project or _gcp_project()
    _modify_project_iam(principal_set, project, (impersonate_role_name(project),), add=False)


def connect_gateway_server_url(membership_id: str, project: str = "", location: str = "global") -> str:
    """The Connect Gateway kube-apiserver URL for a fleet membership (uses the project
    NUMBER, per the gateway URL scheme)."""
    return (f"https://connectgateway.googleapis.com/v1/projects/{project_number(project)}"
            f"/locations/{location}/gkeMemberships/{membership_id}")


def find_gke_cluster(name: str, project: str = "") -> tuple:
    """Locate a GKE cluster by name across all locations in the project. Returns
    (name, location) — location is the zone (zonal) or region (regional), needed for
    the fleet membership resourceLink. Raises when the cluster isn't found."""
    project = project or _gcp_project()
    s = _authed_session()
    r = s.get(f"https://container.googleapis.com/v1/projects/{project}/locations/-/clusters")
    r.raise_for_status()
    for c in (r.json().get("clusters") or []):
        if c.get("name") == name:
            return c["name"], c.get("location") or ""
    raise GCPError(f"GKE cluster '{name}' not found in project {project}")


def _require_compute():
    try:
        from google.cloud import compute_v1  # noqa: F401
    except ImportError:
        raise GCPError("google-cloud-compute is not installed — run: pip install google-cloud-compute")


def _require_secretmanager():
    try:
        from google.cloud import secretmanager_v1  # noqa: F401
    except ImportError:
        raise GCPError("google-cloud-secret-manager is not installed — run: pip install google-cloud-secret-manager")


# ── Image operations ──────────────────────────────────────────────────────────

def _list_custom_images_sync(project_id: str) -> list[dict]:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.ImagesClient(credentials=creds)
    images = []
    for img in client.list(project=project_id):
        if img.deprecated and img.deprecated.state in ("DEPRECATED", "OBSOLETE", "DELETED"):
            continue
        images.append({
            "self_link":    img.self_link,
            "name":         img.name,
            "description":  img.description or "",
            "status":       img.status or "READY",
            "creation_date": img.creation_timestamp or "",
            "disk_size_gb": img.disk_size_gb,
            "source":       "custom",
            "family":       img.family or "",
            "labels":       dict(img.labels) if img.labels else {},
        })
    images.sort(key=lambda x: x["creation_date"], reverse=True)
    return images


async def list_custom_images(project_id: str) -> list[dict]:
    return await _to_thread(_list_custom_images_sync, project_id)


def _list_public_images_sync(os_filter: str = "all") -> list[dict]:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.ImagesClient(credentials=creds)
    results = []

    targets = (
        {os_filter: _PUBLIC_IMAGE_PROJECTS[os_filter]}
        if os_filter != "all" and os_filter in _PUBLIC_IMAGE_PROJECTS
        else _PUBLIC_IMAGE_PROJECTS
    )

    for os_key, (pub_project, os_label) in targets.items():
        try:
            for img in client.list(project=pub_project):
                if img.deprecated and img.deprecated.state != "":
                    continue
                results.append({
                    "self_link":    img.self_link,
                    "name":         img.name,
                    "description":  img.description or img.name,
                    "status":       img.status or "READY",
                    "creation_date": img.creation_timestamp or "",
                    "disk_size_gb": img.disk_size_gb,
                    "source":       "public",
                    "family":       img.family or "",
                    "os_label":     os_label,
                    "os_key":       os_key,
                })
        except Exception as exc:
            logger.warning("Could not list images for project %s: %s", pub_project, exc)

    # Sort newest first within each group
    results.sort(key=lambda x: x["creation_date"], reverse=True)
    return results


async def list_public_images(os_filter: str = "all") -> list[dict]:
    return await _to_thread(_list_public_images_sync, os_filter)


def _delete_image_sync(project_id: str, image_name: str) -> None:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.ImagesClient(credentials=creds)
    op = client.delete(project=project_id, image=image_name)
    op.result()


async def delete_image(project_id: str, image_name: str) -> None:
    await _to_thread(_delete_image_sync, project_id, image_name)


def _create_image_from_instance_sync(
    project_id: str,
    zone: str,
    instance_name: str,
    image_name: str,
    description: str = "",
    no_stop: bool = True,
) -> dict:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    images_client = compute_v1.ImagesClient(credentials=creds)
    instances_client = compute_v1.InstancesClient(credentials=creds)

    instance = instances_client.get(project=project_id, zone=zone, instance=instance_name)
    boot_disk = next((d for d in instance.disks if d.boot), None)
    if not boot_disk:
        raise GCPError(f"No boot disk found on instance {instance_name}")

    image = compute_v1.Image(
        name=image_name,
        description=description,
        source_disk=boot_disk.source,
    )
    op = images_client.insert(project=project_id, image_resource=image)
    op.result()
    created = images_client.get(project=project_id, image=image_name)
    return {
        "self_link":    created.self_link,
        "name":         created.name,
        "description":  created.description or "",
        "status":       created.status or "READY",
        "creation_date": created.creation_timestamp or "",
        "disk_size_gb": created.disk_size_gb,
        "source":       "custom",
    }


async def create_image_from_instance(
    project_id: str,
    zone: str,
    instance_name: str,
    image_name: str,
    description: str = "",
) -> dict:
    return await _to_thread(
        _create_image_from_instance_sync,
        project_id, zone, instance_name, image_name, description,
    )


# ── Network options ───────────────────────────────────────────────────────────

def _get_network_options_sync(project_id: str, region: str, zone: str,
                              zone_regions: Optional[list] = None) -> dict:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()

    # Zones — offered across every region the picker should expose: the current
    # ``region`` plus any additional multi-region regions in ``zone_regions``
    # (derived from gcp_region_configs). ZonesClient.list returns the whole
    # project in a single call, so filtering to the wanted set costs nothing
    # extra and keeps the Zone dropdown complete regardless of which zone is
    # currently selected (otherwise only the default region's zones show).
    wanted = {r for r in (zone_regions or []) if r}
    wanted.add(region)
    zones_client = compute_v1.ZonesClient(credentials=creds)
    zones = sorted(
        z.name for z in zones_client.list(project=project_id)
        if any(z.region.endswith(f"/{r}") for r in wanted)
    )
    if not zones:
        zones = [zone]

    # Machine types for the requested zone
    try:
        mt_client = compute_v1.MachineTypesClient(credentials=creds)
        machine_types = sorted({mt.name for mt in mt_client.list(project=project_id, zone=zone)})
    except Exception:
        machine_types = _DEFAULT_MACHINE_TYPES

    # Subnetworks in region
    subnets_client = compute_v1.SubnetworksClient(credentials=creds)
    subnets = []
    try:
        for sn in subnets_client.list(project=project_id, region=region):
            subnets.append({
                "name":          sn.name,
                "self_link":     sn.self_link,
                "ip_cidr_range": sn.ip_cidr_range or "",
                "network":       sn.network.split("/")[-1] if sn.network else "default",
            })
    except Exception as exc:
        logger.warning("Could not list subnetworks: %s", exc)

    # SSH key configured?
    ssh_secret = _cfg("gcp_ssh_key_secret_name")

    return {
        "zones":          zones,
        "machine_types":  machine_types,
        "subnetworks":    subnets,
        "region":         region,
        "ssh_key_configured": bool(ssh_secret),
    }


async def get_network_options(project_id: str, region: str, zone: str,
                              zone_regions: Optional[list] = None) -> dict:
    return await _to_thread(_get_network_options_sync, project_id, region, zone, zone_regions)


def reserved_cidrs(project_id: str = "") -> set:
    """Every IP range already claimed in the project — subnetworks (all regions,
    primary + secondary) plus the private control-plane block of every GKE cluster.

    Feeds the GKE master-CIDR allocator (``k8s_service._gke_master_cidr``): GCP
    rejects a control-plane range that overlaps anything in the VPC the cluster
    touches, and the check is VPC-wide, so a range in use by a cluster in ANOTHER
    region still conflicts.

    The **cluster scan is the load-bearing leg**. GCP blames the conflict on the
    system-managed ``gke-<cluster>-<hash>-pe-subnet`` that backs a private control
    plane, but that subnet is NOT returned by ``subnetworks.list`` (verified
    against a live conflict) — only ``privateClusterConfig.masterIpv4CidrBlock``
    exposes the range, including for clusters this dashboard never provisioned or
    orphaned from a failed apply. The subnetwork scan is defense in depth: it
    keeps the allocator off real subnets if the base block is ever pointed at
    space the sandbox uses.

    Best-effort and project-wide (over-reserving only shifts the allocator to a
    later slot): each leg is independent and a failure is logged, not raised —
    the caller still gets whatever the other leg found. Synchronous; the caller
    is the sync provision path."""
    project_id = project_id or _gcp_project()
    out: set = set()
    if not project_id:
        return out

    try:
        _require_compute()
        from google.cloud import compute_v1
        client = compute_v1.SubnetworksClient(credentials=_gcp_creds())
        # aggregated_list yields (scope, SubnetworksScopedList) for every region in
        # one call — a per-region list would miss the cross-region conflicts.
        for _scope, scoped in client.aggregated_list(project=project_id, timeout=30):
            for sn in (scoped.subnetworks or []):
                if sn.ip_cidr_range:
                    out.add(sn.ip_cidr_range)
                for sr in (sn.secondary_ip_ranges or []):
                    if sr.ip_cidr_range:
                        out.add(sr.ip_cidr_range)
    except Exception as exc:
        logger.warning("GCP reserved_cidrs: subnetwork scan failed (%s)", exc)

    try:
        session = _authed_session()
        # locations/- = every zonal and regional cluster in the project.
        r = session.get(
            f"https://container.googleapis.com/v1/projects/{project_id}/locations/-/clusters",
            timeout=30)
        r.raise_for_status()
        for cluster in (r.json().get("clusters") or []):
            block = (cluster.get("privateClusterConfig") or {}).get("masterIpv4CidrBlock")
            if block:
                out.add(block)
    except Exception as exc:
        logger.warning("GCP reserved_cidrs: GKE cluster scan failed (%s)", exc)

    return out


# ── Secret Manager ────────────────────────────────────────────────────────────

def _get_secret_sync(project_id: str, secret_name: str) -> str:
    _require_secretmanager()
    from google.cloud import secretmanager_v1

    creds = _gcp_creds()
    client = secretmanager_v1.SecretManagerServiceClient(credentials=creds)
    name = f"projects/{project_id}/secrets/{secret_name}/versions/latest"
    response = client.access_secret_version(request={"name": name})
    return response.payload.data.decode("UTF-8")


async def get_secret(project_id: str, secret_name: str) -> str:
    return await _to_thread(_get_secret_sync, project_id, secret_name)


def _list_secret_names_sync(project_id: str) -> list:
    _require_secretmanager()
    from google.cloud import secretmanager_v1

    client = secretmanager_v1.SecretManagerServiceClient(credentials=_gcp_creds())
    parent = f"projects/{project_id}"
    return sorted(s.name.split("/")[-1] for s in client.list_secrets(request={"parent": parent}))


async def list_secret_names(project_id: str) -> list:
    """Return every Secret Manager secret id — candidate set for the per-launch
    SSH-key-secret override picker."""
    return await _to_thread(_list_secret_names_sync, project_id)


def _clean_public_key(value: str) -> str:
    """Sanitize an SSH public key for metadata injection.

    GCE's instance "ssh-keys" metadata is line-delimited (`user:key\nuser:key…`),
    so any CR or LF embedded inside a single key entry corrupts the value and
    the guest agent silently rejects it. Strip all internal whitespace except
    the single space separating algorithm/blob/comment.
    """
    if not value:
        return ""
    # Collapse any CR/LF into nothing — a valid ssh-rsa entry is one line.
    flat = value.replace("\r", "").replace("\n", "").strip()
    # Collapse runs of whitespace inside (algorithm[ ]blob[ ]comment).
    return " ".join(flat.split())


def _ssh_key_breadcrumbs(value: str) -> dict:
    """Non-sensitive structured info about an SSH public key for log lines."""
    if not value:
        return {"algo": "(empty)", "len": 0, "comment": "(none)", "sha256_12": "—"}
    parts = value.split(None, 2)
    return {
        "algo": parts[0] if parts else "(empty)",
        "len": len(value),
        "comment": parts[2] if len(parts) >= 3 else "(none)",
        "sha256_12": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12],
    }


async def get_ssh_public_key(project_id: str, secret_name: str) -> str:
    """Retrieve an SSH public key from Secret Manager.
    Supports: JSON with a 'public_key' field, or raw public key string.
    """
    raw = await get_secret(project_id, secret_name)
    try:
        data = json.loads(raw)
        pub = _clean_public_key(data.get("public_key") or data.get("publicKey") or "")
    except (json.JSONDecodeError, AttributeError):
        pub = _clean_public_key(raw)
    crumbs = _ssh_key_breadcrumbs(pub)
    logger.info(
        "SSH public key from Secret Manager '%s': algo=%s len=%d sha256_12=%s comment=%r",
        secret_name, crumbs["algo"], crumbs["len"], crumbs["sha256_12"], crumbs["comment"],
    )
    return pub


async def get_ssh_private_key(project_id: str, secret_name: str) -> str:
    """Retrieve the SSH **private** key (PEM) from Secret Manager.

    Only available when the secret is a JSON keypair with a ``private_key`` field
    (the same unified-keypair shape ``get_ssh_public_key`` reads ``public_key`` from).
    Returns ``""`` when the secret holds only a raw/public key — i.e. no private key
    is stored alongside. Never logs the key material.
    """
    raw = await get_secret(project_id, secret_name)
    try:
        data = json.loads(raw)
        priv = data.get("private_key") or data.get("privateKey") or ""
    except (json.JSONDecodeError, AttributeError):
        priv = ""  # raw secret = public key only; no private key available
    return priv.strip() if priv else ""


# ── Instance operations ───────────────────────────────────────────────────────

def _qualify_subnetwork(subnetwork: str, project_id: str, zone: str) -> str:
    """Normalize a subnetwork ref for GCE's ``networkInterfaces[].subnetwork``,
    which wants a partial/full self-link — a bare name (the sandbox emits
    ``dashboard-sandbox-vm-subnet``) is rejected with "The URL is malformed".
    Subnets are region-scoped, so the region is derived from the instance zone.
    Already-qualified values (containing a "/") pass through untouched."""
    if not subnetwork or "/" in subnetwork:
        return subnetwork
    region = zone.rsplit("-", 1)[0]
    return f"projects/{project_id}/regions/{region}/subnetworks/{subnetwork}"


def subnetwork_region(subnetwork: str) -> str:
    """The region baked into a subnetwork ref, or "" when it carries none.

    Reads the ``regions/<region>/subnetworks/<name>`` segment of a full or partial
    self-link. A bare name has no region (``_qualify_subnetwork`` derives one from the
    instance zone), so it returns "" — callers must treat that as "no conflict", not
    as a mismatch.

    Exists so a deploy can be rejected at request time when the picked subnet lives in
    a different region than the target zone: GCE only reports that as an opaque
    "Scope of the specified subnetwork doesn't match the scope of the instance" 400
    once the job is already running, and the sandbox names its subnet identically in
    every region, so the two are indistinguishable in a picker.
    """
    parts = [p for p in (subnetwork or "").split("/") if p]
    try:
        return parts[parts.index("regions") + 1]
    except (ValueError, IndexError):
        return ""


def _qualify_network(network: str) -> str:
    """Normalize a VPC network ref for GCE's ``networkInterfaces[].network``.
    A bare name (``dashboard-sandbox-vpc``) is likewise rejected as a malformed
    URL, so wrap it as a global partial self-link when it isn't already a path."""
    if not network or "/" in network:
        return network
    return f"global/networks/{network}"


# Markers of a GCE *server-side* blip on instances.insert — the API returning
# "503 … Internal error. Please try again or contact Google Support. (Code: …)",
# a 500/backendError, or the connection dropping mid-request. These clear on
# their own, so the same zone is worth another try.
#
# Capacity is deliberately NOT in here even though a stockout also surfaces as a
# 503: re-inserting into a zone that just told us it has no room does not help —
# that one needs a *different* zone (see _is_zone_capacity_error and the sibling
# ladders in _run_gce_rancher_sync / _export_custom_image_to_vhd_sync).
_TRANSIENT_INSERT_STATUS = (500, 502, 503, 504)

_TRANSIENT_INSERT_MARKERS = (
    "internal error",
    "internal server error",
    "internalerror",
    "backenderror",
    "service unavailable",
    "serviceunavailable",
    "deadline exceeded",
    "connection reset",
    "connection aborted",
    "remote end closed",
)


def _is_transient_insert_error(e) -> bool:
    """True when a GCE insert failed for a reason that a plain retry can fix.

    Order matters: a zone stockout is reported as ``503 SERVICE UNAVAILABLE
    ZONE_RESOURCE_POOL_EXHAUSTED``, so it would match a 5xx test too — check
    capacity first and hand those to the zone-rotation logic instead of burning
    retries in a zone that has no room."""
    if _is_zone_capacity_error(e):
        return False
    # google.api_core exceptions carry the HTTP status on `.code`. Preferred over
    # a substring hunt for "503", which also matches the digits landing in a URL,
    # an instance name or a quota limit.
    if getattr(e, "code", None) in _TRANSIENT_INSERT_STATUS:
        return True
    msg = str(e).lower()
    return any(m in msg for m in _TRANSIENT_INSERT_MARKERS)


# A GCE instance that exists and is on its way up. Anything else (TERMINATED,
# SUSPENDED) is a create that landed badly — not something to adopt silently.
_INSERT_LIVE_STATES = ("PROVISIONING", "STAGING", "RUNNING", "REPAIRING")


def _insert_instance_with_retry(client, project_id: str, zone: str, instance_name: str,
                                instance, attempts: int = 3, delay: int = 15,
                                op_timeout: int = 600) -> None:
    """``instances.insert`` + wait, retried on a transient GCE-side failure.

    Without this a single "503 Internal error. Please try again" — Google's own
    advice — failed the whole deploy job and left the operator to re-submit the
    form by hand (observed 2026-08-12 in us-east1-b).

    Before each retry the instance is looked up: a 503 on the POST usually means
    the insert never happened, but the write can land with the response lost, and
    re-inserting that name would 409 instead of returning the VM the user asked
    for. A found instance in a live state is adopted and waited out; a found
    instance in any other state re-raises, so a genuinely broken create still
    fails loudly rather than being reported as a success."""
    from google.api_core.exceptions import NotFound

    for attempt in range(1, attempts + 1):
        try:
            op = client.insert(project=project_id, zone=zone, instance_resource=instance)
            op.result(timeout=op_timeout)
            return
        except TimeoutError as e:
            # op.result() ran out of patience — the operation is very likely still
            # going, so re-inserting would 409. Raise, but with the context the bare
            # TimeoutError (empty message) would otherwise cost the job row.
            raise GCPError(
                f"GCE insert for '{instance_name}' in {zone} did not complete within "
                f"{op_timeout}s — check the instance in the console before retrying") from e
        except Exception as e:
            if attempt >= attempts or not _is_transient_insert_error(e):
                raise
            try:
                existing = client.get(project=project_id, zone=zone, instance=instance_name)
            except NotFound:
                existing = None
            except Exception as get_err:  # noqa: BLE001 — probe only; fall through to the retry
                logger.warning("GCP deploy %s: could not check whether the instance "
                               "already exists (%s); retrying the insert", instance_name, get_err)
                existing = None
            if existing is not None:
                if existing.status not in _INSERT_LIVE_STATES:
                    raise
                logger.warning("GCP deploy %s: insert reported %s but the instance exists "
                               "(status=%s) — adopting it instead of re-inserting",
                               instance_name, e, existing.status)
                _wait_for_instance_running(client, project_id, zone, instance_name)
                return
            logger.warning("GCP deploy %s: transient GCE error on attempt %d/%d, retrying "
                           "in %ds: %s", instance_name, attempt, attempts, delay, e)
            time.sleep(delay)


def _wait_for_instance_running(client, project_id: str, zone: str, instance_name: str,
                               timeout: int = 300, interval: int = 5) -> None:
    """Poll an adopted instance until it leaves PROVISIONING/STAGING.

    Only used on the adopt path — normally ``op.result()`` has already waited, and
    the caller reads the instance's IPs straight after, which a still-provisioning
    VM does not have yet. Best-effort: a timeout logs and returns rather than
    failing a deploy whose VM is simply slow to boot."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        info = client.get(project=project_id, zone=zone, instance=instance_name)
        if info.status not in ("PROVISIONING", "STAGING"):
            return
        time.sleep(interval)
    logger.warning("GCP deploy %s: adopted instance still provisioning after %ds — "
                   "continuing; IPs may be incomplete", instance_name, timeout)


def _launch_instance_sync(
    project_id: str,
    zone: str,
    instance_name: str,
    machine_type: str,
    image_self_link: str,
    subnetwork: str,
    create_external_ip: bool,
    ssh_username: str,
    ssh_public_key: str,
    disk_size_gb: int = 20,
    network_tags: Optional[list[str]] = None,
    labels: Optional[dict] = None,
    windows: bool = False,
    extra_metadata: Optional[dict] = None,
    service_account_email: str = "",
) -> dict:
    _require_compute()
    from google.cloud import compute_v1

    if windows:
        # No SSH key on Windows; the administrator password comes from the windows-keys
        # exchange after boot (reset_windows_password). Windows images will not boot
        # from a disk smaller than the image itself, which is 50 GB on every
        # windows-cloud family.
        disk_size_gb = max(int(disk_size_gb or 0), WINDOWS_MIN_DISK_GB)
        logger.info("GCP deploy %s: Windows image, %d GB boot disk, no SSH key",
                    instance_name, disk_size_gb)
    else:
        # Sanitize the public key — GCE's "ssh-keys" metadata is line-delimited,
        # so any embedded CR/LF in this value silently corrupts the entry.
        ssh_public_key = _clean_public_key(ssh_public_key)
        crumbs = _ssh_key_breadcrumbs(ssh_public_key)
        logger.info(
            "GCP deploy %s: injecting SSH key algo=%s len=%d sha256_12=%s comment=%r as user=%s",
            instance_name, crumbs["algo"], crumbs["len"], crumbs["sha256_12"], crumbs["comment"],
            ssh_username,
        )

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)

    instance = compute_v1.Instance()
    instance.name = instance_name
    instance.machine_type = f"zones/{zone}/machineTypes/{machine_type}"

    # Boot disk
    boot_disk = compute_v1.AttachedDisk()
    boot_disk.boot = True
    boot_disk.auto_delete = True
    boot_disk.initialize_params = compute_v1.AttachedDiskInitializeParams(
        source_image=image_self_link,
        disk_size_gb=disk_size_gb,
        disk_type=f"zones/{zone}/diskTypes/pd-balanced",
    )
    instance.disks = [boot_disk]

    # Network interface
    nic = compute_v1.NetworkInterface()
    if subnetwork:
        nic.subnetwork = _qualify_subnetwork(subnetwork, project_id, zone)
    else:
        nic.name = "default"
    if create_external_ip:
        nic.access_configs = [compute_v1.AccessConfig(
            name="External NAT",
            type_="ONE_TO_ONE_NAT",
        )]
    instance.network_interfaces = [nic]

    # SSH key (Linux) plus any caller metadata — e.g. managed-ad-domain for a domain join.
    items = [] if windows else [
        compute_v1.Items(key="ssh-keys", value=f"{ssh_username}:{ssh_public_key}")]
    for k, v in (extra_metadata or {}).items():
        items.append(compute_v1.Items(key=k, value=str(v)))
    instance.metadata = compute_v1.Metadata(items=items)

    if service_account_email:
        instance.service_accounts = [compute_v1.ServiceAccount(
            email=service_account_email,
            scopes=["https://www.googleapis.com/auth/cloud-platform"])]

    # Labels
    merged_labels = {"managed-by": "vm-dashboard"}
    if labels:
        merged_labels.update(labels)
    instance.labels = merged_labels

    # Firewall tags
    if network_tags:
        instance.tags = compute_v1.Tags(items=network_tags)

    _insert_instance_with_retry(client, project_id, zone, instance_name, instance)

    # Fetch live IP addresses after boot
    info = client.get(project=project_id, zone=zone, instance=instance_name)
    public_ip = None
    private_ip = None
    network = subnetwork_link = ""
    for nic_info in info.network_interfaces:
        private_ip = nic_info.network_i_p
        network = network or (getattr(nic_info, "network", "") or "")
        subnetwork_link = subnetwork_link or (getattr(nic_info, "subnetwork", "") or "")
        for ac in nic_info.access_configs:
            if ac.nat_i_p:
                public_ip = ac.nat_i_p

    return {
        "instance_name": instance_name,
        "zone":          zone,
        "machine_type":  machine_type,
        "status":        info.status,
        "public_ip":     public_ip,
        "private_ip":    private_ip,
        "self_link":     info.self_link,
        # The VPC network it landed in: a Config-Management route may be narrowed to one
        # network (config_mgmt_route_service.network_of).
        "network":       network,
        "subnetwork":    subnetwork_link,
    }


async def launch_instance(
    project_id: str,
    zone: str,
    instance_name: str,
    machine_type: str,
    image_self_link: str,
    subnetwork: str,
    create_external_ip: bool,
    ssh_username: str,
    ssh_public_key: str,
    disk_size_gb: int = 20,
    network_tags: Optional[list[str]] = None,
    labels: Optional[dict] = None,
    windows: bool = False,
    extra_metadata: Optional[dict] = None,
    service_account_email: str = "",
) -> dict:
    return await _to_thread(
        _launch_instance_sync,
        project_id, zone, instance_name, machine_type, image_self_link,
        subnetwork, create_external_ip, ssh_username, ssh_public_key,
        disk_size_gb, network_tags, labels, windows, extra_metadata,
        service_account_email,
    )


# ── Windows: image detection and the windows-keys password exchange ───────────
#
# GCE has no "get password" call. The google-guest-agent on a Windows instance watches
# the `windows-keys` metadata entry; when a new key appears it creates (or resets) the
# named local account with a random password, RSA-OAEP-encrypts that password to the
# key's public half, and writes the result as JSON to serial port 4. This is exactly
# what `gcloud compute reset-windows-password` does. The private half never leaves
# process memory, and the entry is removed again once the password is read.

WINDOWS_MIN_DISK_GB = 50
_WINDOWS_KEYS = "windows-keys"


def _image_is_windows_sync(image_self_link: str) -> bool:
    link = (image_self_link or "").lower()
    if "windows-cloud" in link or "/windows-" in link:
        return True
    _require_compute()
    from google.cloud import compute_v1
    m = re.search(r"projects/([^/]+)/global/images/(?:family/)?([^/]+)", image_self_link or "")
    if not m:
        return False
    client = compute_v1.ImagesClient(credentials=_gcp_creds())
    try:
        if "/family/" in image_self_link:
            img = client.get_from_family(project=m.group(1), family=m.group(2))
        else:
            img = client.get(project=m.group(1), image=m.group(2))
    except Exception as e:  # noqa: BLE001 — an unreadable image is not a Windows one
        logger.info("GCP: could not read image %s to detect its OS: %s", image_self_link, e)
        return False
    if any("windows-cloud" in (lic or "").lower() for lic in (img.licenses or [])):
        return True
    return any((f.type_ or "").upper() == "WINDOWS" for f in (img.guest_os_features or []))


async def image_is_windows(image_self_link: str) -> bool:
    """Whether an image is Windows: by name for the public windows-cloud images, else
    by its licences / guest OS features (a custom image built from one)."""
    return await _to_thread(_image_is_windows_sync, image_self_link)


def windows_key_entry(username: str, public_key, *, email: str = "vm-dashboard",
                      ttl_s: int = 600) -> dict:
    """The JSON object the guest agent expects in ``windows-keys`` for one key."""
    import base64
    from datetime import timedelta
    nums = public_key.public_numbers()
    n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    expire = (datetime.now(timezone.utc) + timedelta(seconds=ttl_s)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    return {"userName": username, "modulus": base64.b64encode(n).decode(),
            "exponent": base64.b64encode(e).decode(), "email": email, "expireOn": expire}


def _metadata_without(items, key: str, drop_modulus: str = "") -> list:
    """Metadata items with ``key`` filtered. For windows-keys, drops only the entry
    carrying ``drop_modulus`` (other users' keys stay); for any other key, drops it."""
    out = []
    for it in items or []:
        if it.key != key:
            out.append((it.key, it.value))
            continue
        if not drop_modulus:
            continue
        kept = [ln for ln in (it.value or "").splitlines()
                if ln.strip() and drop_modulus not in ln]
        if kept:
            out.append((it.key, "\n".join(kept)))
    return out


def _set_windows_key_sync(project_id: str, zone: str, instance_name: str,
                          entry: Optional[dict], remove_modulus: str = "") -> None:
    """Add ``entry`` to ``windows-keys`` (or, with ``entry=None``, remove the line for
    ``remove_modulus``), preserving every other metadata item and the fingerprint."""
    _require_compute()
    from google.cloud import compute_v1
    client = compute_v1.InstancesClient(credentials=_gcp_creds())
    inst = client.get(project=project_id, zone=zone, instance=instance_name)
    md = inst.metadata
    pairs = _metadata_without(md.items, _WINDOWS_KEYS,
                              drop_modulus=remove_modulus or "\x00")
    if entry is not None:
        existing = next((v for k, v in pairs if k == _WINDOWS_KEYS), "")
        pairs = [(k, v) for k, v in pairs if k != _WINDOWS_KEYS]
        value = "\n".join(x for x in (existing, json.dumps(entry)) if x)
        pairs.append((_WINDOWS_KEYS, value))
    body = compute_v1.Metadata(
        fingerprint=md.fingerprint,
        items=[compute_v1.Items(key=k, value=v) for k, v in pairs])
    op = client.set_metadata(project=project_id, zone=zone, instance=instance_name,
                             metadata_resource=body)
    op.result(timeout=120)


def _serial_port_sync(project_id: str, zone: str, instance_name: str, port: int) -> str:
    _require_compute()
    from google.cloud import compute_v1
    client = compute_v1.InstancesClient(credentials=_gcp_creds())
    out = client.get_serial_port_output(project=project_id, zone=zone,
                                        instance=instance_name, port=port)
    return out.contents or ""


def _serial_port_4_sync(project_id: str, zone: str, instance_name: str) -> str:
    return _serial_port_sync(project_id, zone, instance_name, 4)


async def serial_port_output(project_id: str, zone: str, instance_name: str, *,
                             port: int = 1) -> str:
    """The retained output of one serial port. Port 1 is where GCE's metadata-script
    runner logs what a startup script prints; raises until the instance is up."""
    return await _to_thread(_serial_port_sync, project_id, zone, instance_name, port)


def parse_windows_password_reply(serial: str, modulus_b64: str) -> Optional[dict]:
    """The guest agent's JSON reply for OUR key, from serial port 4 output, or None.
    Port 4 carries every reply ever written, so match on the modulus."""
    for line in reversed((serial or "").splitlines()):
        line = line.strip()
        if not line.startswith("{") or modulus_b64 not in line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if obj.get("modulus") == modulus_b64:
            return obj
    return None


def decrypt_windows_password(encrypted_b64: str, private_key) -> str:
    import base64
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    blob = base64.b64decode(encrypted_b64)
    return private_key.decrypt(blob, padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA1()), algorithm=hashes.SHA1(),
        label=None)).decode("utf-8")


async def reset_windows_password(project_id: str, zone: str, instance_name: str,
                                 username: str, *, timeout_s: int = 1200,
                                 interval_s: int = 15, on_wait=None) -> str:
    """Create/reset ``username`` on a Windows instance; return its password.

    Waits for the guest agent (it only answers once Windows has finished first boot,
    which is several minutes after the instance is RUNNING), then removes our key from
    metadata whatever happened."""
    import asyncio
    import time as _time
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    entry = windows_key_entry(username, key.public_key(), ttl_s=timeout_s + 300)
    modulus = entry["modulus"]
    try:
        try:
            await _to_thread(_set_windows_key_sync, project_id, zone, instance_name, entry)
        except Exception as e:  # noqa: BLE001
            raise GCPError(f"Could not write windows-keys on {instance_name}: {e}") from e
        start = _time.monotonic()
        while True:
            try:
                serial = await _to_thread(_serial_port_4_sync, project_id, zone, instance_name)
            except Exception as e:  # noqa: BLE001 — not readable until the VM is up
                serial = ""
                logger.debug("serial port 4 of %s not readable yet: %s", instance_name, e)
            reply = parse_windows_password_reply(serial, modulus)
            if reply:
                if reply.get("errorMessage"):
                    raise GCPError(f"The guest agent on {instance_name} refused the "
                                   f"password reset: {reply['errorMessage']}")
                if reply.get("encryptedPassword"):
                    return decrypt_windows_password(reply["encryptedPassword"], key)
            elapsed = _time.monotonic() - start
            if elapsed >= timeout_s:
                raise GCPError(
                    f"The guest agent on {instance_name} did not answer the password reset "
                    f"within {int(elapsed // 60)} min. The image may not run "
                    f"google-guest-agent, or Windows has not finished first boot.")
            if on_wait:
                on_wait(int(elapsed))
            await asyncio.sleep(interval_s)
    finally:
        try:
            await _to_thread(_set_windows_key_sync, project_id, zone, instance_name,
                             None, modulus)
        except Exception as e:  # noqa: BLE001 — the key has expireOn as a backstop
            logger.warning("could not remove windows-keys entry from %s: %s", instance_name, e)



# ── Power (start / suspend) ───────────────────────────────────────────────────
# A cloud VM was deploy-or-destroy until this. The per-cloud verb is not interchangeable —
# each cloud has a wrong choice that looks right and costs money.


def _power_instance_sync(project_id: str, zone: str, instance_name: str, action: str) -> None:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    if action == "start":
        client.start(project=project_id, zone=zone, instance=instance_name).result()
        return
    # `stop`, not `suspend`. GCE's suspend preserves RAM to disk and CHARGES for that
    # storage plus the reserved resources; stop lands on TERMINATED, where only the disks
    # bill. TERMINATED is what a suspend schedule is actually aiming at, despite the word.
    client.stop(project=project_id, zone=zone, instance=instance_name).result()


async def power_instance(project_id: str, zone: str, instance_name: str,
                         action: str) -> None:
    """Start or stop one GCE instance."""
    try:
        await _to_thread(_power_instance_sync, project_id, zone, instance_name, action)
    except Exception as e:
        raise GCPError(f"Failed to {action} {instance_name}: {e}") from e


def _describe_instances_sync(project_id: str, zone: str, instance_names: list[str]) -> list[dict]:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    results = []
    for name in instance_names:
        try:
            info = client.get(project=project_id, zone=zone, instance=name)
            public_ip = None
            private_ip = None
            for nic in info.network_interfaces:
                private_ip = nic.network_i_p
                for ac in nic.access_configs:
                    if ac.nat_i_p:
                        public_ip = ac.nat_i_p
            labels = dict(info.labels) if info.labels else {}
            results.append({
                "instance_name": info.name,
                "zone":          zone,
                "machine_type":  info.machine_type.split("/")[-1],
                "status":        info.status,
                "public_ip":     public_ip,
                "private_ip":    private_ip,
                "self_link":     info.self_link,
                "creation_timestamp": info.creation_timestamp or "",
                "workgroup":     labels.get("workgroup") or None,
                # The whole label dict, not just the workgroup read out of it. The
                # aggregated listing below (_list_all_instances_sync) has always
                # carried it; this path dropped it, so the managed GCE listing was the
                # only cloud VM listing with no labels to show.
                "tags":          labels,
            })
        except Exception as exc:
            logger.warning("Could not describe GCE instance %s: %s", name, exc)
            results.append({
                "instance_name": name,
                "zone":          zone,
                "status":        "UNKNOWN",
                "error":         str(exc),
            })
    return results


async def describe_instances(project_id: str, zone: str, instance_names: list[str]) -> list[dict]:
    return await _to_thread(_describe_instances_sync, project_id, zone, instance_names)


def _list_all_instances_sync(project_id: str) -> list[dict]:
    """Every instance in the project, whoever created it.

    Aggregated rather than per-zone: an operator's own VMs are wherever they put them, and
    a zone list would have to be guessed from the dashboard's own config — which is
    exactly the set that cannot contain them. One aggregated call covers the project and
    reports the zone each instance is actually in.

    GCP has labels, not tags (``tags`` on a GCE instance is the firewall-target list, a
    different thing entirely). They are surfaced under ``tags`` because that is the key the
    cloud-neutral policy reads; the value is the label map.
    """
    _require_compute()
    from google.cloud import compute_v1

    client = compute_v1.InstancesClient(credentials=_gcp_creds())
    results = []
    for zone_path, scoped in client.aggregated_list(project=project_id):
        for info in getattr(scoped, "instances", None) or []:
            if (info.status or "").upper() == "TERMINATED":
                # GCE keeps a deleted instance listed briefly; a power button on one is a
                # button that cannot work.
                continue
            public_ip = private_ip = None
            for nic in info.network_interfaces:
                private_ip = nic.network_i_p
                for ac in nic.access_configs:
                    if ac.nat_i_p:
                        public_ip = ac.nat_i_p
            labels = dict(info.labels) if info.labels else {}
            results.append({
                "instance_name": info.name,
                # "zones/us-central1-a" -> "us-central1-a"; the aggregated key carries the
                # scope prefix and every power call wants the bare zone.
                "zone":          zone_path.split("/")[-1],
                "machine_type":  info.machine_type.split("/")[-1],
                "status":        info.status,
                "public_ip":     public_ip,
                "private_ip":    private_ip,
                "self_link":     info.self_link,
                "creation_timestamp": info.creation_timestamp or "",
                "workgroup":     labels.get("workgroup") or None,
                "tags":          labels,
            })
    return results


async def list_all_instances(project_id: str) -> list[dict]:
    """Every non-terminated GCE instance in the project, dashboard-deployed or not."""
    return await _to_thread(_list_all_instances_sync, project_id)


def _set_workgroup_label_sync(project_id: str, zone: str, instance_name: str, workgroup: str) -> None:
    """Merge a `workgroup` label into the instance (preserves other labels).
    Compute Engine requires the current `label_fingerprint` for optimistic
    concurrency on label edits."""
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    info = client.get(project=project_id, zone=zone, instance=instance_name)
    labels = dict(info.labels) if info.labels else {}
    labels["workgroup"] = workgroup
    req = compute_v1.InstancesSetLabelsRequest(
        labels=labels,
        label_fingerprint=info.label_fingerprint,
    )
    op = client.set_labels(
        project=project_id,
        zone=zone,
        instance=instance_name,
        instances_set_labels_request_resource=req,
    )
    try:
        op.result(timeout=30)
    except Exception as exc:  # noqa: BLE001
        # Best-effort: the instance exists and the operation may still complete after the
        # wait, so this does not fail the deploy. But the workgroup label is what scopes
        # who may see and act on the VM, so a miss must be visible, not silent.
        logger.warning("GCE %s/%s: workgroup label %r not confirmed within 30s: %s",
                       zone, instance_name, workgroup, exc)


def _update_labels_sync(project_id: str, zone: str, instance_name: str,
                        add: dict, remove: list) -> tuple:
    """Apply an operator's label edit to one instance. Returns ``(before, after)``.

    Carries ``label_fingerprint`` for the same reason ``_set_workgroup_label_sync``
    does: Compute Engine uses it for optimistic concurrency, and a set_labels without
    it — or with a stale one — is rejected rather than silently clobbering a concurrent
    edit. Read and write are therefore one fingerprint apart, which is the point.
    """
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    info = client.get(project=project_id, zone=zone, instance=instance_name)
    before = dict(info.labels) if info.labels else {}
    after = {k: v for k, v in before.items() if k not in set(remove or [])}
    after.update(add or {})
    if after == before:
        return before, after
    req = compute_v1.InstancesSetLabelsRequest(
        labels=after, label_fingerprint=info.label_fingerprint)
    op = client.set_labels(project=project_id, zone=zone, instance=instance_name,
                          instances_set_labels_request_resource=req)
    # Unlike the workgroup writer beside this, a failure here is NOT swallowed: that one
    # is a best-effort side effect of an admin reassign whose real record is the Job row,
    # while this IS the operator's edit and reporting success for a rejected fingerprint
    # would show the new chips until the next refresh silently put the old ones back.
    op.result(timeout=30)
    return before, after


async def update_tags(project_id: str, zone: str, instance_name: str,
                      add: dict, remove: list) -> tuple:
    """Merge an operator's label edit into a GCE instance. Returns ``(before, after)``.

    Named ``update_tags`` rather than ``update_labels`` so the four clouds present one
    name to the route layer — GCE's ``tags`` are network tags and are not this.
    """
    return await _to_thread(_update_labels_sync, project_id, zone, instance_name,
                            add, remove)


async def set_workgroup_label(project_id: str, zone: str, instance_name: str, workgroup: str) -> None:
    """Rewrite the `workgroup` label on a GCE instance (preserves other labels).
    Used by the admin reassign endpoint."""
    await _to_thread(_set_workgroup_label_sync, project_id, zone, instance_name, workgroup)


def _terminate_instance_sync(project_id: str, zone: str, instance_name: str) -> None:
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    op = client.delete(project=project_id, zone=zone, instance=instance_name)
    op.result()


async def terminate_instance(project_id: str, zone: str, instance_name: str) -> None:
    await _to_thread(_terminate_instance_sync, project_id, zone, instance_name)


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


def _subnetwork_cidr_sync(project_id: str, region: str, subnetwork: str) -> str:
    """The ``ipCidrRange`` of ``subnetwork`` (bare name or self-link), or "".

    Best-effort: a pool we cannot derive must never stop the gateway coming up, so
    every failure returns "" rather than raising.
    """
    if not (project_id and subnetwork):
        return ""
    name = subnetwork.rstrip("/").split("/")[-1]
    region = subnetwork_region(subnetwork) or region
    if not region:
        return ""
    try:
        from google.cloud import compute_v1
        client = compute_v1.SubnetworksClient(credentials=_gcp_creds())
        return client.get(project=project_id, region=region,
                          subnetwork=name).ip_cidr_range or ""
    except Exception as e:  # noqa: BLE001 - never fatal, see docstring
        logger.warning("tunnel-pool: cannot read subnetwork %s in %s: %s", name, region, e)
        return ""


def _subnetwork_network_sync(project_id: str, region: str, subnetwork: str) -> dict:
    from google.cloud import compute_v1
    name = subnetwork.rstrip("/").split("/")[-1]
    region = subnetwork_region(subnetwork) or region
    sn = compute_v1.SubnetworksClient(credentials=_gcp_creds()).get(
        project=project_id, region=region, subnetwork=name)
    cidrs = [sn.ip_cidr_range] if sn.ip_cidr_range else []
    return {"subnet_cidrs": cidrs, "subnet_name": name,
            "network_name": (sn.network or "").rstrip("/").split("/")[-1],
            # A GCP VPC is global and has no range of its own: each subnetwork carries one.
            "network_cidrs": []}


async def subnetwork_network(project_id: str, region: str, subnetwork: str) -> dict:
    """A subnetwork's range, for a form to suggest, in the shape of
    ``aws_service.subnet_network``. Raises GCPError when it cannot be read."""
    if not (project_id and subnetwork):
        return {}
    try:
        return await _to_thread(_subnetwork_network_sync, project_id, region, subnetwork)
    except Exception as e:  # noqa: BLE001 - the SDK raises several unrelated types
        raise GCPError(f"Failed to read subnetwork {subnetwork}: {e}") from e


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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import Conflict, NotFound

    creds = _gcp_creds()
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
    found_zone = _find_instance_zone_in_region(client, project_id, name, region) or zone
    try:
        if not found_zone:
            # Nothing to reuse and nowhere to look: a blank zone with no regional match
            # means this is a first launch. (A get with an empty zone is a 400, not the
            # NotFound this block is written to absorb.)
            raise NotFound("no zone to check for an existing gateway")
        existing = client.get(project=project_id, zone=found_zone, instance=name)
        status = existing.status
        if status != "RUNNING":
            logger.info("GCE Jumpoint '%s' exists but status=%s — starting it for a live gateway",
                        name, status)
            try:
                start_op = client.start(project=project_id, zone=found_zone, instance=name)
                start_op.result(timeout=180)
                existing = client.get(project=project_id, zone=found_zone, instance=name)
                status = existing.status
            except Exception as start_err:
                logger.warning("GCE Jumpoint '%s' start failed (status=%s): %s",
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
            logger.warning("tunnel-pool: %s", warning)
        return {
            "name": name, "zone": found_zone, "self_link": existing.self_link,
            "status": status, "reused": True,
            # Surface the ephemeral egress IP even on reuse: the Web-Jump firewall
            # (_jumpoint_cidrs) needs it, and a reclaimed VM's IP may have changed.
            "external_ip": _external_ip_of(existing),
            "tunnel_pool": "" if gaps else (aliases[0].ip_cidr_range or ""),
            "tunnel_pool_warning": warning,
        }
    except NotFound:
        pass

    # Zones to try, resolved BEFORE the instance is built: the subnet self-link is
    # region-scoped, so it is qualified once against the region every candidate shares
    # (and picking a real zone here also handles a blank ``zone``).
    candidate_zones = [z for z in (_rancher_candidate_zones(project_id, region, zone, creds,
                                                            log_label="gateway")
                                   or [zone]) if z]
    if not candidate_zones:
        raise GCPError(f"No GCE zone to launch gateway '{name}' in "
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
        nic.subnetwork = _qualify_subnetwork(subnetwork, project_id, candidate_zones[0])
    elif network:
        nic.network = _qualify_network(network)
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
            _subnetwork_cidr_sync(project_id, region, subnetwork), "gcp")
    if pool_cidr:
        instance.can_ip_forward = True
        nic.alias_ip_ranges = [compute_v1.AliasIpRange(ip_cidr_range=pool_cidr)]
        logger.info("tunnel-pool: gateway '%s' network-tunnel pool = %s — this must "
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
        logger.info(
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
            logger.info("GCE Jumpoint '%s' was created concurrently — reusing it", name)
            launch_zone, reused = cand, True
            break
        except Exception as e:
            if _should_try_next_zone(e) and cand != candidate_zones[-1]:
                logger.warning("Gateway zone %s could not take the instance (%s) — trying "
                               "the next zone in %s", cand, e, region)
                last_err = e
                continue
            raise
    if not launch_zone:
        raise GCPError(f"Failed to launch gateway '{name}' in region '{region}': {last_err}")

    # Re-fetched after the insert (or after losing the race), so both the status and
    # the egress IP describe whichever instance actually exists now.
    info = client.get(project=project_id, zone=launch_zone, instance=name)
    return {
        "name": name, "zone": launch_zone, "self_link": info.self_link,
        "status": info.status, "reused": reused,
        # The Web-Jump firewall (_jumpoint_cidrs) whitelists this /32 so the Jumpoint
        # host can reach a source-restricted Rancher/Portainer node.
        "external_ip": _external_ip_of(info),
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
        return await _to_thread(
            _run_gce_jumpoint_sync,
            project_id, zone, name, container_image, deploy_key,
            network, subnetwork, machine_type, "cos-stable", create_external_ip,
            region, tunnel_pool_spec,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to start GCE Jumpoint '{name}': {e}") from e


async def stop_gce_jumpoint(project_id: str, zone: str, name: str) -> None:
    """Delete the GCE Jumpoint instance. Quiet no-op if it doesn't exist."""
    try:
        await _to_thread(_terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        # NotFound is benign; log everything else
        msg = str(e)
        if "404" in msg or "not found" in msg.lower():
            return
        raise GCPError(f"Failed to stop GCE Jumpoint '{name}': {e}") from e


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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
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
                logger.warning("db-forwarder '%s' start failed (status=%s): %s",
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
        nic.subnetwork = _qualify_subnetwork(subnetwork, project_id, zone)
    elif network:
        nic.network = _qualify_network(network)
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
    instance.tags = compute_v1.Tags(items=[_JUMPOINT_LABEL, _DB_FORWARDER_LABEL])

    logger.info("Starting GCE socat db-forwarder '%s' in %s (%s → %s:%s, image=%s)",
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
        return await _to_thread(
            _run_gce_db_forwarder_sync, project_id, zone, name,
            listen_port, target_host, target_port, image,
            network, subnetwork, machine_type, "cos-stable", create_external_ip)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to start GCE db-forwarder '{name}': {e}") from e


async def stop_gce_db_forwarder(project_id: str, zone: str, name: str) -> None:
    """Delete the forwarder instance. Quiet no-op if it doesn't exist."""
    try:
        await _to_thread(_terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        msg = str(e)
        if "404" in msg or "not found" in msg.lower():
            return
        raise GCPError(f"Failed to stop GCE db-forwarder '{name}': {e}") from e


def _ensure_firewall_rule_sync(project: str, name: str, network: str,
                               source_ranges: list, target_tags: list,
                               protocol: str, ports: list) -> None:
    """Idempotently create an INGRESS allow firewall rule (leave it if it already
    exists). ``network`` may be a bare name or a self-link."""
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)
    try:
        client.get(project=project, firewall=name)
        return  # already present — assume correct
    except NotFound:
        pass
    net = network if "/" in network else f"projects/{project}/global/networks/{network}"
    rule = compute_v1.Firewall(
        name=name, network=net, direction="INGRESS",
        source_ranges=list(source_ranges), target_tags=list(target_tags),
        allowed=[compute_v1.Allowed(I_p_protocol=protocol, ports=[str(p) for p in ports])],
        description="dashboard: allow the Entitle agent (GKE) to reach on-demand DB forwarders",
    )
    client.insert(project=project, firewall_resource=rule).result(timeout=120)


async def ensure_firewall_rule(*, project: str, name: str, network: str,
                               source_ranges: list, target_tags: list,
                               protocol: str = "tcp", ports: Optional[list] = None) -> None:
    """Async wrapper: idempotently ensure an INGRESS allow firewall rule."""
    try:
        await _to_thread(_ensure_firewall_rule_sync, project, name, network,
                                source_ranges, target_tags, protocol, ports or [])
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to ensure firewall rule '{name}': {e}") from e


def _ensure_segmentation_rule_sync(project: str, name: str, network: str, *,
                                   direction: str, action: str, priority: int,
                                   source_ranges: list, source_tags: list,
                                   destination_ranges: list, target_tags: list,
                                   protocol: str, ports: list,
                                   description: str) -> None:
    """Idempotently create one zone-segmentation firewall rule.

    Separate from ``ensure_firewall_rule`` above rather than an extension of it: that
    one is ALLOW/INGRESS-only at the implied priority and stamps a fixed description
    naming the Entitle DB forwarder. Segmenting a network needs the other half of the
    vocabulary — DENY, EGRESS, an explicit priority to outrank standing rules, and
    ``source_tags`` so a rule survives the source VM being recreated with a new IP.
    """
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    client = compute_v1.FirewallsClient(credentials=_gcp_creds())
    try:
        client.get(project=project, firewall=name)
        return  # already present — leave it alone
    except NotFound:
        pass
    net = network if "/" in network else f"projects/{project}/global/networks/{network}"
    rule = compute_v1.Firewall(
        name=name, network=net, direction=direction, priority=int(priority),
        target_tags=list(target_tags), description=description)
    if direction == "EGRESS":
        rule.destination_ranges = list(destination_ranges)
    else:
        if source_ranges:
            rule.source_ranges = list(source_ranges)
        if source_tags:
            rule.source_tags = list(source_tags)
    spec = {"I_p_protocol": protocol}
    if ports and protocol != "all":
        spec["ports"] = [str(port) for port in ports]
    if action == "deny":
        rule.denied = [compute_v1.Denied(**spec)]
    else:
        rule.allowed = [compute_v1.Allowed(**spec)]
    client.insert(project=project, firewall_resource=rule).result(timeout=120)


async def ensure_segmentation_rule(*, project: str, name: str, network: str,
                                   direction: str = "INGRESS", action: str = "allow",
                                   priority: int = 1000,
                                   source_ranges: Optional[list] = None,
                                   source_tags: Optional[list] = None,
                                   destination_ranges: Optional[list] = None,
                                   target_tags: Optional[list] = None,
                                   protocol: str = "tcp",
                                   ports: Optional[list] = None,
                                   description: str = "") -> None:
    """Async wrapper: idempotently ensure one segmentation firewall rule."""
    try:
        await _to_thread(_ensure_segmentation_rule_sync, project, name, network,
                         direction=direction, action=action, priority=priority,
                         source_ranges=source_ranges or [], source_tags=source_tags or [],
                         destination_ranges=destination_ranges or [],
                         target_tags=target_tags or [], protocol=protocol,
                         ports=ports or [], description=description)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to ensure firewall rule '{name}': {e}") from e


async def delete_firewall_rule(project: str, name: str) -> None:
    """Delete a firewall rule; quiet no-op if it doesn't exist."""
    def _sync():
        _require_compute()
        from google.cloud import compute_v1
        client = compute_v1.FirewallsClient(credentials=_gcp_creds())
        client.delete(project=project, firewall=name).result()
    try:
        await _to_thread(_sync)
    except Exception as e:
        msg = str(e)
        if "404" in msg or "not found" in msg.lower():
            return
        raise GCPError(f"Failed to delete firewall rule '{name}': {e}") from e


# ── On-demand VM egress primitives (Cloud NAT + egress ALLOW; see gcp_nat_service) ──
#
# The sandbox deliberately leaves the vm-subnet OFF Cloud NAT and adds a priority-1000
# EGRESS DENY on the VM network tag (setup-gcp.sh) — two independent gates, so a VM
# has no outbound internet. These primitives open BOTH on demand and close them again
# when the last VM goes, so there is no standing egress (or standing cost) for VMs that
# don't exist. Neither one touches the sandbox's permanent posture: the NAT is a SECOND
# gateway on the same Cloud Router, and the ALLOW is a separate higher-priority rule.

def nats_excluding(nats, nat_name: str) -> list:
    """Every Cloud NAT gateway on a router EXCEPT ``nat_name``.

    The one piece of logic both halves depend on, kept pure so it can be tested without
    the SDK. ``routers.patch`` REPLACES the repeated ``nats`` field wholesale, so the
    NAT gateways we are not touching (the sandbox's jumpoint-subnet + k8s ones) have to be
    read back and re-sent verbatim or they are silently dropped — which would cut the PRA
    Gateway's own egress, i.e. the SSH path to every VM in the sandbox."""
    return [n for n in nats if getattr(n, "name", None) != nat_name]


def _ensure_vm_egress_nat_sync(project: str, region: str, router: str, nat_name: str,
                               subnetwork: str) -> bool:
    """Idempotently add a Cloud NAT gateway scoped to ``subnetwork``'s primary range.
    Returns True if it created one, False if it was already there."""
    _require_compute()
    from google.cloud import compute_v1

    client = compute_v1.RoutersClient(credentials=_gcp_creds())
    current = client.get(project=project, region=region, router=router)
    others = nats_excluding(current.nats, nat_name)
    if len(others) != len(list(current.nats)):
        return False  # already present — leave it alone

    sub = subnetwork if "/" in subnetwork else (
        f"projects/{project}/regions/{region}/subnetworks/{subnetwork}")
    desired = others + [compute_v1.RouterNat(
        name=nat_name,
        nat_ip_allocate_option="AUTO_ONLY",
        source_subnetwork_ip_ranges_to_nat="LIST_OF_SUBNETWORKS",
        subnetworks=[compute_v1.RouterNatSubnetworkToNat(
            name=sub, source_ip_ranges_to_nat=["PRIMARY_IP_RANGE"])],
    )]
    client.patch(project=project, region=region, router=router,
                 router_resource=compute_v1.Router(nats=desired)).result(timeout=300)
    return True


async def ensure_vm_egress_nat(*, project: str, region: str, router: str, nat_name: str,
                               subnetwork: str) -> bool:
    """Async wrapper: ensure the on-demand VM Cloud NAT gateway exists."""
    try:
        return await _to_thread(_ensure_vm_egress_nat_sync, project, region,
                                router, nat_name, subnetwork)
    except Exception as e:
        raise GCPError(f"Failed to ensure Cloud NAT '{nat_name}' on router "
                       f"'{router}' ({region}): {e}") from e


def _delete_vm_egress_nat_sync(project: str, region: str, router: str, nat_name: str) -> bool:
    """Remove ONLY ``nat_name`` from the router, preserving every other gateway."""
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    client = compute_v1.RoutersClient(credentials=_gcp_creds())
    try:
        current = client.get(project=project, region=region, router=router)
    except NotFound:
        return False  # no router → nothing to reclaim
    kept = nats_excluding(current.nats, nat_name)
    if len(kept) == len(list(current.nats)):
        return False  # already gone
    client.patch(project=project, region=region, router=router,
                 router_resource=compute_v1.Router(nats=kept)).result(timeout=300)
    return True


async def delete_vm_egress_nat(*, project: str, region: str, router: str,
                               nat_name: str) -> bool:
    """Async wrapper: drop the on-demand VM Cloud NAT gateway. Quiet if absent."""
    try:
        return await _to_thread(_delete_vm_egress_nat_sync, project, region,
                                router, nat_name)
    except Exception as e:
        raise GCPError(f"Failed to delete Cloud NAT '{nat_name}' on router "
                       f"'{router}' ({region}): {e}") from e


def _ensure_egress_allow_rule_sync(project: str, name: str, network: str,
                                   target_tags: list, priority: int,
                                   destination_ranges: list) -> None:
    """Idempotently create an EGRESS ALLOW rule that outranks the sandbox's
    priority-1000 ``*-deny-vm-egress``. Lower number = higher precedence in GCP."""
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    client = compute_v1.FirewallsClient(credentials=_gcp_creds())
    try:
        client.get(project=project, firewall=name)
        return  # already present — assume correct
    except NotFound:
        pass
    net = network if "/" in network else f"projects/{project}/global/networks/{network}"
    rule = compute_v1.Firewall(
        name=name, network=net, direction="EGRESS", priority=priority,
        target_tags=list(target_tags), destination_ranges=list(destination_ranges),
        allowed=[compute_v1.Allowed(I_p_protocol="all")],
        description="dashboard: on-demand VM internet egress (paired with the "
                    "on-demand Cloud NAT; removed when the last VM is destroyed)",
    )
    client.insert(project=project, firewall_resource=rule).result(timeout=180)


async def ensure_egress_allow_rule(*, project: str, name: str, network: str,
                                   target_tags: list, priority: int = 900,
                                   destination_ranges: Optional[list] = None) -> None:
    """Async wrapper: idempotently ensure the on-demand EGRESS ALLOW rule."""
    try:
        await _to_thread(_ensure_egress_allow_rule_sync, project, name, network,
                         target_tags, priority,
                         destination_ranges or ["0.0.0.0/0"])
    except Exception as e:
        raise GCPError(f"Failed to ensure egress allow rule '{name}': {e}") from e


def _container_image_from_metadata(info) -> str:
    """Best-effort: pull the container image out of the gce-container-declaration
    metadata COS boots from. Returns "" on any parse failure."""
    try:
        import yaml
        for item in info.metadata.items:
            if item.key == "gce-container-declaration":
                spec = yaml.safe_load(item.value)
                return spec["spec"]["containers"][0]["image"]
    except Exception:
        pass
    return ""


def _list_gce_jumpoints_sync(project_id: str) -> list[dict]:
    """List Jumpoint COS instances across all zones (labels.purpose=bt-jumpoint).
    Aggregated list because each Jumpoint follows its paired VM's deploy zone."""
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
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
                "image":        _container_image_from_metadata(inst),
                "internal_ip":  internal_ip,
                "external_ip":  external_ip,
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_jumpoints(project_id: str) -> list[dict]:
    """List the BT Jumpoint container instances (COS on GCE) in the project."""
    try:
        return await _to_thread(_list_gce_jumpoints_sync, project_id)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to list GCE Jumpoint instances: {e}") from e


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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)

    try:
        client.get(project=project_id, zone=zone, instance=name)
        raise GCPError(f"A GCE instance named '{name}' already exists in {zone}.")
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
        nic.subnetwork = _qualify_subnetwork(subnetwork, project_id, zone)
    elif network:
        nic.network = _qualify_network(network)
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

    logger.info(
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
        return await _to_thread(
            _deploy_compose_gce_sync,
            project_id, zone, name, services, machine_type,
            network, subnetwork, create_external_ip, "cos-stable",
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to deploy compose to GCE: {e}") from e


def _list_gce_compose_sync(project_id: str) -> list[dict]:
    """List compose COS instances across all zones (labels.purpose=compose)."""
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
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
                "image":        _container_image_from_metadata(inst),
                "internal_ip":  internal_ip,
                "external_ip":  external_ip,
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_compose(project_id: str) -> list[dict]:
    """List the compose container instances (COS on GCE) in the project."""
    try:
        return await _to_thread(_list_gce_compose_sync, project_id)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to list GCE compose instances: {e}") from e


# ── Cloud Run Jobs listing (Ansible / promote / k8s runners) ─────────────────
# The runner jobs (labels.managed-by=vm-dashboard) delete themselves when their
# execution finishes, so this panel is meant to be an "in-flight jobs" view — the
# GCP analogue of the ECS-tasks / ACI-container-groups panels. That self-delete is
# best-effort though (see the `finally` blocks in the runners below: a worker
# restart between the execution ending and the delete landing strands the job), so
# finished runners DO accumulate in the project. They are filtered out here rather
# than in the UI, so the containers panel and the dashboard tile — which just
# counts what this returns — agree. Runner jobs are regional, so we sweep every
# region a runner can target and cap the result.

def _cloud_run_runner_regions() -> list[str]:
    """Distinct regions any Cloud Run runner can target (ansible/promote/k8s)."""
    regions: list[str] = []
    for r in (_gcp_region(),
              _cfg("gcp_ansible_cloud_run_region"),
              _cfg("promote_runner_gcp_region")):
        if r and r not in regions:
            regions.append(r)
    return regions


def _cloud_run_job_status(job) -> str:
    """Best-effort execution state for a Cloud Run Job resource."""
    try:
        pb = job._pb
        if not pb.HasField("latest_created_execution"):
            return "PENDING"
        if pb.latest_created_execution.HasField("completion_time"):
            return "COMPLETED"
        return "RUNNING"
    except Exception:
        # Field shape varies across google-cloud-run versions; a listed runner job
        # is almost always mid-execution (they self-delete on completion).
        return "RUNNING"


def _cloud_run_job_row(job, region: str) -> Optional[dict]:
    """Shape a listed Cloud Run Job into a panel row, or None to hide it.

    Hidden are foreign jobs (not ours to report) and runners whose execution has
    already finished — this is an in-flight view, and a stranded COMPLETED job is
    cleanup debris, not work in progress. A job whose state can't be read is KEPT:
    the fallback in `_cloud_run_job_status` is "RUNNING", and hiding a live runner
    is the worse error of the two.
    """
    labels = dict(job.labels) if job.labels else {}
    if labels.get("managed-by") != "vm-dashboard":
        return None
    status = _cloud_run_job_status(job)
    if status == "COMPLETED":
        return None
    image = ""
    try:
        conts = job.template.template.containers
        if conts:
            image = conts[0].image
    except Exception:
        pass
    created_at = ""
    try:
        if job.create_time:
            created_at = job.create_time.isoformat()
    except Exception:
        pass
    return {
        "name":       job.name.split("/")[-1],
        "region":     region,
        "purpose":    labels.get("purpose", ""),
        "image":      image,
        "status":     status,
        "created_at": created_at,
    }


# ── Stranded-runner reaper ────────────────────────────────────────────────────
# `_cloud_run_job_row` HIDES a finished runner; this reaps it. Each runner deletes
# its own job in a `finally`, but that delete is best-effort — a worker restart (or
# a delete that itself fails) between the execution ending and the delete landing
# leaves a COMPLETED job sitting in the project forever. The live project was
# holding k8s-runner jobs from four separate days that way.
#
# Same safety-net shape as ephemeral_gc.sweep() and the Cloud SQL orphan sweep: it
# only ever touches a resource it can positively identify as ours and finished, it
# runs opportunistically off a path that is already walking the regions, and every
# failure is logged rather than raised.

_CLOUD_RUN_REAP_AGE_MIN_DEFAULT = 60

# A runner's own lifetime bounds how recent a job the reaper may touch: the
# execution times out at 1200s and the poll loop waits up to 120 x 10s on top, then
# logs are fetched, and only then does the `finally` delete run. Reaping inside that
# window would pull the job out from under a live runner — its next get_execution
# would 404 and fail a run whose work had actually succeeded. 30 min is the floor
# regardless of what the config says.
_CLOUD_RUN_REAP_AGE_MIN_FLOOR = 30


def _cloud_run_reap_enabled() -> bool:
    """Whether the OPPORTUNISTIC sweep runs. The explicit reap action ignores this."""
    from . import config_service
    return config_service.get_bool("gcp_cloud_run_job_reap_enabled", True)


def _cloud_run_reap_min_age_s() -> int:
    """How long a finished runner job must have sat before the reaper may delete it."""
    raw = _cfg("gcp_cloud_run_job_reap_age_minutes")
    if not raw:
        from ..config import settings
        raw = getattr(settings, "gcp_cloud_run_job_reap_age_minutes",
                      _CLOUD_RUN_REAP_AGE_MIN_DEFAULT)
    try:
        minutes = int(raw)
    except (TypeError, ValueError):
        minutes = _CLOUD_RUN_REAP_AGE_MIN_DEFAULT
    return max(_CLOUD_RUN_REAP_AGE_MIN_FLOOR, minutes) * 60


def _cloud_run_job_finished_age_s(job, *, now: Optional[datetime] = None) -> Optional[float]:
    """Seconds since this job's execution finished, or None when that can't be read.

    Prefers the execution's `completion_time`. Falls back to the job's `create_time`,
    which OVERSTATES the age by however long the run took — bounded, since the runners
    cap an execution at 1200s, and harmless against an age guard floored well above a
    runner's whole lifetime. The fallback matters: it keeps the reaper working across
    the google-cloud-run field-shape drift that `_cloud_run_job_status` already guards
    for, instead of silently leaking again.

    None means "don't reap" — the reaper only ever deletes a job it can date.
    """
    now = now or datetime.now(timezone.utc)

    def _age(ts) -> Optional[float]:
        try:
            if hasattr(ts, "ToDatetime"):  # protobuf Timestamp
                ts = ts.ToDatetime()       # naive UTC on older protobuf; tz-aware on newer
            if not isinstance(ts, datetime):
                return None
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            return (now - ts).total_seconds()
        except Exception:
            return None

    try:
        # HasField first: an UNSET protobuf Timestamp reads back as epoch 0, which
        # would date every job to 1970 and make the age guard meaningless.
        ref = job._pb.latest_created_execution
        completion = ref.completion_time if ref.HasField("completion_time") else None
    except Exception:
        completion = None
    if completion is not None:
        age = _age(completion)
        if age is not None:
            return age
    return _age(getattr(job, "create_time", None))


def _cloud_run_reap_target(job, region: str, *, min_age_s: float) -> Optional[dict]:
    """Describe a job that is safe to reap, or None to leave it alone.

    Three guards, all of which must hold:

      * ``labels.managed-by == vm-dashboard`` — the project holds Cloud Run Jobs we
        did not create, and the reaper must never delete one of them;
      * the execution has FINISHED. A PENDING or RUNNING job is live work. Note this
        guard fails safe by construction: `_cloud_run_job_status` falls back to
        "RUNNING" when it can't read the fields, so field-shape drift can only ever
        make the reaper do nothing — never make it delete a running job;
      * it finished at least ``min_age_s`` ago, so the reaper cannot race the
        runner's own cleanup (see `_CLOUD_RUN_REAP_AGE_MIN_FLOOR`).
    """
    labels = dict(job.labels) if job.labels else {}
    if labels.get("managed-by") != "vm-dashboard":
        return None
    if _cloud_run_job_status(job) != "COMPLETED":
        return None
    age = _cloud_run_job_finished_age_s(job)
    if age is None or age < min_age_s:
        return None
    return {
        "name":      job.name.split("/")[-1],
        "full_name": job.name,
        "region":    region,
        "purpose":   labels.get("purpose", ""),
        "age_s":     int(age),
    }


def _reap_cloud_run_jobs(jobs_client, targets: list[dict]) -> dict:
    """Delete each target, best-effort. Returns ``{"reaped": [...], "failed": n}``.

    Deletes are submitted but not waited on. The job is already finished — the LRO is
    only tidying up — and blocking a containers-page render on N sequential waits is
    the worse trade. A delete that never lands is simply retried by the next sweep;
    reaping is idempotent, since a job that did go away is just NotFound next time.
    """
    reaped: list[dict] = []
    failed = 0
    for t in targets:
        try:
            jobs_client.delete_job(name=t["full_name"])
        except Exception as exc:  # noqa: BLE001 — a 403/404 here must stay non-fatal
            failed += 1
            logger.warning("Cloud Run reaper: could not delete %s in %s: %s",
                           t["name"], t["region"], exc)
            continue
        reaped.append(t)
        logger.info("Cloud Run reaper: deleted stranded %s job %s in %s (finished %s ago)",
                    t["purpose"] or "runner", t["name"], t["region"],
                    timedelta(seconds=t["age_s"]))
    return {"reaped": reaped, "failed": failed}


def _list_cloud_run_jobs_sync(project_id: str, limit: int = 20) -> list[dict]:
    """List in-flight dashboard-managed Cloud Run Jobs (newest first, capped at
    `limit`). Finished jobs are dropped before the cap, so a backlog of stranded
    COMPLETED runners can never crowd out a job that is actually running.

    Doubles as the opportunistic reaper: this walk already visits every runner region
    and already reads each job's state, so reaping what it hides costs no extra list
    calls. Entirely best-effort — the cleanup can never fail the listing."""
    _require_run()
    from google.cloud import run_v2

    creds = _gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)

    results: list[dict] = []
    errors: list[str] = []
    reap_targets: list[dict] = []
    reap_age_s = _cloud_run_reap_min_age_s() if _cloud_run_reap_enabled() else None
    regions = _cloud_run_runner_regions()
    for region in regions:
        parent = f"projects/{project_id}/locations/{region}"
        try:
            for job in jobs_client.list_jobs(parent=parent):
                row = _cloud_run_job_row(job, region)
                if row is not None:
                    results.append(row)
                elif reap_age_s is not None:
                    # Only a HIDDEN job can be debris — anything shown is in flight.
                    # The reap guards re-check ownership, so a foreign job hidden by
                    # the row filter is still never a candidate here.
                    target = _cloud_run_reap_target(job, region, min_age_s=reap_age_s)
                    if target is not None:
                        reap_targets.append(target)
        except Exception as e:  # one region being unavailable shouldn't blank the panel
            errors.append(f"{region}: {e}")
            logger.warning("Cloud Run list_jobs failed in %s: %s", region, e)

    # Every region errored (Cloud Run API off / no permission) → surface it.
    if not results and errors and len(errors) == len(regions):
        raise GCPError("; ".join(errors))

    # Reap AFTER the walk — never delete while paging a list — and behind its own
    # guard, so a delete that 403s can't blank the panel we are about to return.
    if reap_targets:
        try:
            _reap_cloud_run_jobs(jobs_client, reap_targets)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Cloud Run reaper: opportunistic sweep failed (non-fatal): %s", exc)

    results.sort(key=lambda j: j["created_at"] or "", reverse=True)
    return results[:limit]


async def list_cloud_run_jobs(project_id: str, limit: int = 20) -> list[dict]:
    """List the dashboard-managed Cloud Run runner jobs currently in flight."""
    try:
        return await _to_thread(_list_cloud_run_jobs_sync, project_id, limit)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to list Cloud Run jobs: {e}") from e


def _reap_stranded_cloud_run_jobs_sync(
    project_id: str, *, min_age_s: Optional[float] = None,
) -> dict:
    """Sweep every runner region and delete stranded FINISHED runner jobs.

    The explicit form of the opportunistic sweep in `_list_cloud_run_jobs_sync` —
    identical guards, identical deletes — for an operator who wants the debris gone
    now rather than on the next containers-page load, and the way to clear a backlog
    that accrued while the automatic sweep was disabled. Returns what it reaped.

    ``min_age_s`` overrides the configured guard (tests only; the endpoint does not
    expose it). Raises :class:`GCPError` only when EVERY region failed to list —
    unlike the listing path, an operator asking for a reap should hear that it could
    not run at all. Individual delete failures are counted, not raised."""
    _require_run()
    from google.cloud import run_v2

    if min_age_s is None:
        min_age_s = _cloud_run_reap_min_age_s()
    creds = _gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)

    targets: list[dict] = []
    errors: list[str] = []
    regions = _cloud_run_runner_regions()
    for region in regions:
        parent = f"projects/{project_id}/locations/{region}"
        try:
            for job in jobs_client.list_jobs(parent=parent):
                target = _cloud_run_reap_target(job, region, min_age_s=min_age_s)
                if target is not None:
                    targets.append(target)
        except Exception as e:  # noqa: BLE001 — one bad region shouldn't stop the rest
            errors.append(f"{region}: {e}")
            logger.warning("Cloud Run reaper: list_jobs failed in %s: %s", region, e)

    if errors and len(errors) == len(regions):
        raise GCPError("; ".join(errors))

    outcome = _reap_cloud_run_jobs(jobs_client, targets)
    logger.info("Cloud Run reaper: swept %s — reaped %d, failed %d",
                ", ".join(regions) or "no regions",
                len(outcome["reaped"]), outcome["failed"])
    return {
        "reaped":  outcome["reaped"],
        "failed":  outcome["failed"],
        "regions": regions,
        "errors":  errors,
    }


async def reap_stranded_cloud_run_jobs(project_id: str) -> dict:
    """Delete dashboard-managed Cloud Run runner jobs left behind by a run whose
    self-delete never landed. Never touches a job that is pending or running."""
    try:
        return await _to_thread(_reap_stranded_cloud_run_jobs_sync, project_id)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to reap stranded Cloud Run jobs: {e}") from e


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
            logger.info("ACME challenge firewall '%s' deleted (ACME is off)", name)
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
    logger.info("ACME challenge firewall '%s' in place (tcp 80 from 0.0.0.0/0, tag=%s)", name, tag)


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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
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
            logger.warning("Rancher firewall '%s' deleted — no allowed source CIDRs (node is unreachable)", name)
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
    logger.info("Rancher firewall '%s' %s (tcp 80/443, sources=%s, tag=%s)",
                name, "created" if created else "updated", source_cidrs, tag)
    return {"name": name, "opened": True, "created": created,
            "acme_open": bool(acme_open)}


def _delete_rancher_firewall_sync(project_id: str, name: str) -> None:
    """Delete the Rancher ingress firewall rules (quiet no-op if absent).

    Both of them: the ACME challenge rule is a sibling of the management rule, and
    leaving it behind would keep port 80 open to the world against a network tag that
    a later node reuses.
    """
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound
    creds = _gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)
    for fw_name in (name, f"{name}-acme"):
        try:
            op = client.delete(project=project_id, firewall=fw_name)
            op.result(timeout=60)
        except NotFound:
            pass


def _external_ip_of(info) -> str:
    """Best-effort: pull the ephemeral external IP off a compute instance."""
    for nic in (info.network_interfaces or []):
        for ac in (nic.access_configs or []):
            if ac.nat_i_p:
                return ac.nat_i_p
    return ""


def _find_instance_zone_in_region(client, project_id: str, name: str, region: str) -> str:
    """The zone in ``region`` where instance ``name`` lives, or ``""``.

    Needed wherever a launcher has zone fallback: the VM may sit in a sibling zone of
    the one we'd pick today, and a zone-scoped ``get`` would 404 and create a second
    copy under the same name (GCE names are unique per zone, not per region).
    Best-effort — a lookup failure returns ``""``, which just means "insert"."""
    if not region:
        return ""
    try:
        from google.cloud import compute_v1
        request = compute_v1.AggregatedListInstancesRequest(
            project=project_id, filter=f'name = "{name}"')
        for zone_path, scoped in client.aggregated_list(request=request):
            for inst in (scoped.instances or []):
                zone_name = zone_path.split("/")[-1]
                if inst.name == name and zone_name.rsplit("-", 1)[0] == region:
                    return zone_name
    except Exception as e:  # noqa: BLE001 — inventory read; the caller can still insert
        logger.warning("could not search region %s for instance '%s' (%s)", region, name, e)
    return ""


def _internal_ip_of(info) -> str:
    """Best-effort: pull the primary internal (VPC) IP off a compute instance —
    the address in-cloud runners reach it at (VPC-connector egress is
    private-ranges-only, so the public IP is unroutable from them)."""
    for nic in (info.network_interfaces or []):
        if nic.network_i_p:
            return nic.network_i_p
    return ""


def _is_zone_capacity_error(e) -> bool:
    """True when a GCE insert failed because the *zone* is out of capacity —
    ``ZONE_RESOURCE_POOL_EXHAUSTED`` / "does not have enough resources". Anything
    else (quota, bad subnet, permission) would fail identically elsewhere."""
    msg = str(e).upper()
    return ("ZONE_RESOURCE_POOL_EXHAUSTED" in msg
            or "DOES NOT HAVE ENOUGH RESOURCES" in msg)


def _should_try_next_zone(e) -> bool:
    """True when a failed instance insert is worth re-attempting in a SIBLING zone.

    Two things qualify, and the next zone answers both: it is a different capacity
    pool *and* a different set of servers. Capacity was the original case; the 503
    "Internal error. Please try again" that failed a live deploy on 2026-08-12 is
    the other, and gating only on capacity meant one GCE-side blip took out the
    shared gateway — and with it every tunnel and Web Jump that needs a broker —
    while a perfectly good sibling zone sat unused.

    Everything else (quota, a bad subnet, a missing permission) fails identically
    wherever it runs, so those still raise on the first attempt."""
    return _is_zone_capacity_error(e) or _is_transient_insert_error(e)


def _rancher_candidate_zones(project_id: str, region: str, preferred_zone: str,
                             creds, limit: int = 8, *, log_label: str = "rancher") -> list:
    """Ordered UP zones to try for a COS management node, **within one region**.

    The node's subnet is region-scoped, so we never cross regions here (unlike the
    image-export worker's :func:`_export_candidate_zones`, whose source image is
    global). Order: the preferred zone first (tried even if not listed UP — a zone
    can be UP yet capacity-exhausted), then the region's other UP zones sorted. This
    also picks a valid zone when ``preferred_zone`` is blank, sidestepping the
    "region has no -a zone" trap (us-east1 starts at -b). Best-effort: falls back to
    ``[preferred_zone]`` (or ``[]``) if zones can't be enumerated."""
    pref = (preferred_zone or "").strip()
    region = (region or "").strip()
    try:
        from google.auth.transport.requests import AuthorizedSession
        session = AuthorizedSession(creds or _gcp_creds())
        resp = session.get(
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}/zones",
            timeout=30,
        )
        resp.raise_for_status()
        up = sorted(z["name"] for z in resp.json().get("items", [])
                    if z.get("status") == "UP" and z.get("name")
                    and z["name"].rsplit("-", 1)[0] == region)
    except Exception as e:
        logger.warning("%s: could not enumerate zones (%s); no zone fallback", log_label, e)
        return [pref] if pref else []

    ordered: list = []
    if pref:
        ordered.append(pref)
    for z in up:
        if z not in ordered:
            ordered.append(z)
    return ordered[:limit] or ([pref] if pref else [])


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
        raise GCPError(
            f"machine_type '{machine_type}' has <4 GB RAM — Rancher will OOM. "
            f"Use e2-medium (4 GB) or larger.")
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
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
                logger.info("GCE Rancher '%s' exists but status=%s — starting it", name, status)
                try:
                    start_op = client.start(project=project_id, zone=zone, instance=name)
                    start_op.result(timeout=180)
                    existing = client.get(project=project_id, zone=zone, instance=name)
                    status = existing.status
                except Exception as start_err:
                    logger.warning("GCE Rancher '%s' start failed (status=%s): %s", name, status, start_err)
            external_ip = _external_ip_of(existing) if create_external_ip else ""
            return {
                "name": name, "zone": zone, "self_link": existing.self_link,
                "status": status, "external_ip": external_ip,
                "internal_ip": _internal_ip_of(existing),
                "url": f"https://{external_ip}" if external_ip else "", "reused": True,
            }
        except NotFound:
            pass

    candidate_zones = _rancher_candidate_zones(project_id, region, zone, creds)
    if not candidate_zones:
        raise GCPError(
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
        logger.info("Starting GCE COS Rancher '%s' in %s (image=%s, machine=%s)",
                    name, cand, container_image, machine_type)
        try:
            op = client.insert(project=project_id, zone=cand, instance_resource=instance)
            op.result(timeout=300)
            launch_zone = cand
            break
        except Exception as e:
            if _should_try_next_zone(e) and cand != candidate_zones[-1]:
                logger.warning("Rancher zone %s could not take the instance (%s) — trying "
                               "the next zone in %s", cand, e, region)
                last_err = e
                continue
            raise
    if not launch_zone:
        raise GCPError(f"Failed to launch Rancher node in region '{region}': {last_err}")

    info = client.get(project=project_id, zone=launch_zone, instance=name)
    external_ip = _external_ip_of(info) if create_external_ip else ""
    return {
        "name": name, "zone": launch_zone, "self_link": info.self_link,
        "status": info.status, "external_ip": external_ip,
        "internal_ip": _internal_ip_of(info),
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
        return await _to_thread(
            _run_gce_rancher_sync,
            project_id, zone, name, container_image, bootstrap_password,
            network, subnetwork, machine_type, boot_disk_gb, network_tag,
            "cos-stable", create_external_ip, region, container_args,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to start GCE Rancher node '{name}': {e}") from e


async def ensure_rancher_firewall(project_id: str, network: str, tag: str,
                                  source_cidrs: list[str], name: str,
                                  *, acme_open: bool = False) -> dict:
    """Async wrapper for _ensure_rancher_firewall_sync."""
    try:
        return await _to_thread(
            _ensure_rancher_firewall_sync, project_id, network, tag, source_cidrs, name,
            acme_open)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to configure Rancher firewall '{name}': {e}") from e


async def stop_gce_rancher(project_id: str, zone: str, name: str, *,
                           delete_firewall: bool = False, firewall_name: str = "") -> None:
    """Delete the Rancher node VM (quiet no-op if absent). Optionally delete its
    ingress firewall rule too."""
    try:
        await _to_thread(_terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        msg = str(e)
        if not ("404" in msg or "not found" in msg.lower()):
            raise GCPError(f"Failed to stop GCE Rancher node '{name}': {e}") from e
    if delete_firewall and firewall_name:
        try:
            await _to_thread(_delete_rancher_firewall_sync, project_id, firewall_name)
        except Exception as e:
            logger.warning("Rancher firewall '%s' delete failed (continuing): %s", firewall_name, e)


def _list_gce_rancher_sync(project_id: str) -> list[dict]:
    """List Rancher node COS instances across zones (labels.purpose=rancher)."""
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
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
                "image":        _container_image_from_metadata(inst),
                "internal_ip":  internal_ip,
                "external_ip":  external_ip,
                "url":          f"https://{external_ip}" if external_ip else "",
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_rancher(project_id: str) -> list[dict]:
    """List the Rancher management-node container instances (COS on GCE)."""
    try:
        return await _to_thread(_list_gce_rancher_sync, project_id)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to list GCE Rancher node instances: {e}") from e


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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
    client = compute_v1.FirewallsClient(credentials=creds)

    if not source_cidrs:
        # Fail closed — ensure no rule is left open.
        try:
            op = client.delete(project=project_id, firewall=name)
            op.result(timeout=60)
            logger.warning("Portainer firewall '%s' deleted — no allowed source CIDRs "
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
    logger.info("Portainer firewall '%s' %s (tcp 9443/8000, sources=%s, tag=%s)",
                name, "created" if created else "updated", source_cidrs, tag)
    return {"name": name, "opened": True, "created": created}


def _delete_portainer_firewall_sync(project_id: str, name: str) -> None:
    """Delete the Portainer ingress firewall rule (quiet no-op if absent)."""
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound
    creds = _gcp_creds()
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
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import Conflict, NotFound

    creds = _gcp_creds()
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
    logger.info("Creating Portainer data disk '%s' in %s (%d GB)", disk_name, zone, size_gb)
    try:
        op = client.insert(project=project_id, zone=zone, disk_resource=disk)
        op.result(timeout=180)
    except Conflict:
        # Raced another deploy — the disk now exists, which is all we needed.
        logger.info("Portainer data disk '%s' already created concurrently", disk_name)
    info = client.get(project=project_id, zone=zone, disk=disk_name)
    return {"name": info.name, "zone": zone, "self_link": info.self_link,
            "size_gb": int(info.size_gb or 0), "created": True}


def _delete_portainer_data_disk_sync(project_id: str, zone: str, disk_name: str) -> None:
    """Delete the Portainer data disk. A missing disk is success."""
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
    client = compute_v1.DisksClient(credentials=creds)
    try:
        op = client.delete(project=project_id, zone=zone, disk=disk_name)
        op.result(timeout=180)
        logger.info("Deleted Portainer data disk '%s' in %s", disk_name, zone)
    except NotFound:
        logger.info("Portainer data disk '%s' already absent in %s", disk_name, zone)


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
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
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
                logger.info("GCE Portainer '%s' exists but status=%s — starting it", name, status)
                try:
                    start_op = client.start(project=project_id, zone=zone, instance=name)
                    start_op.result(timeout=180)
                    existing = client.get(project=project_id, zone=zone, instance=name)
                    status = existing.status
                except Exception as start_err:
                    logger.warning("GCE Portainer '%s' start failed (status=%s): %s",
                                   name, status, start_err)
            external_ip = _external_ip_of(existing) if create_external_ip else ""
            return {
                "name": name, "zone": zone, "self_link": existing.self_link,
                "status": status, "external_ip": external_ip,
                "internal_ip": _internal_ip_of(existing),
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
            logger.warning(
                "Portainer data disk '%s' lives in %s but zone %s was requested — "
                "pinning to %s to keep the existing state (a zone move needs a "
                "snapshot, not a relaunch)", data_disk_name, pinned, zone, pinned)
        candidate_zones = [pinned]
        region = pinned.rsplit("-", 1)[0] or region
    else:
        candidate_zones = _rancher_candidate_zones(project_id, region, zone, creds,
                                                   log_label="portainer")
    if not candidate_zones:
        raise GCPError(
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
        logger.info("Starting GCE COS Portainer '%s' in %s (image=%s, machine=%s)",
                    name, cand, container_image, machine_type)
        try:
            op = client.insert(project=project_id, zone=cand, instance_resource=instance)
            op.result(timeout=300)
            launch_zone = cand
            break
        except Exception as e:
            if _should_try_next_zone(e) and cand != candidate_zones[-1]:
                logger.warning("Portainer zone %s could not take the instance (%s) — trying "
                               "the next zone in %s", cand, e, region)
                # Only a disk THIS iteration created is safe to remove; a pre-existing
                # one holds real state and is why the zone list is pinned to one entry.
                if disk_created_here:
                    try:
                        _delete_portainer_data_disk_sync(project_id, cand, data_disk_name)
                    except Exception as disk_err:
                        logger.warning("Could not clean up the empty Portainer data disk "
                                       "in %s (continuing): %s", cand, disk_err)
                last_err = e
                continue
            raise
    if not launch_zone:
        raise GCPError(f"Failed to launch Portainer node in region '{region}': {last_err}")

    info = client.get(project=project_id, zone=launch_zone, instance=name)
    external_ip = _external_ip_of(info) if create_external_ip else ""
    return {
        "name": name, "zone": launch_zone, "self_link": info.self_link,
        "status": info.status, "external_ip": external_ip,
        "internal_ip": _internal_ip_of(info),
        "url": _portainer_url(external_ip), "reused": False,
        "data_disk_name": data_disk_name,
        # A FRESH VM on a PRE-EXISTING disk is the durable-redeploy case: the VM is new
        # but Portainer's DB (admin user, tokens, environments) came back with the disk.
        # The caller must not mint a new admin password for it — Portainer ignores
        # --admin-password once an admin exists, so the new password would be a fiction.
        "data_disk_reused": bool(existing_disk),
    }


def _run_gce_startup_node_sync(project_id: str, region: str, zone: str, name: str, *,
                               startup_script: str, subnetwork: str, network: str,
                               machine_type: str, boot_disk_gb: int, labels: dict,
                               network_tag: str) -> dict:
    """A Container-Optimized OS VM with NO external IP that runs ``startup_script`` at
    boot. COS ships Docker and runs the ``startup-script`` metadata key on every boot, so
    a node that only dials out — a deployed remote agent — needs nothing else. Egress is
    the VM subnet's Cloud NAT, ensured by the caller."""
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
    client = compute_v1.InstancesClient(credentials=creds)
    candidate_zones = _rancher_candidate_zones(project_id, region, zone, creds,
                                               log_label=labels.get("purpose", "node"))
    if not candidate_zones:
        raise GCPError(f"No available zone found in region '{region}' for node '{name}'.")

    instance = compute_v1.Instance()
    instance.name = name
    disk = compute_v1.AttachedDisk()
    disk.boot = True
    disk.auto_delete = True
    disk.initialize_params = compute_v1.AttachedDiskInitializeParams()
    disk.initialize_params.source_image = "projects/cos-cloud/global/images/family/cos-stable"
    disk.initialize_params.disk_size_gb = boot_disk_gb
    instance.disks = [disk]

    nic = compute_v1.NetworkInterface()
    if subnetwork:
        nic.subnetwork = (subnetwork if "/" in subnetwork
                          else f"projects/{project_id}/regions/{region}/subnetworks/{subnetwork}")
    elif network:
        nic.network = network if "/" in network else f"global/networks/{network}"
    # No access_configs: no external IP, by design.
    instance.network_interfaces = [nic]
    instance.metadata = compute_v1.Metadata(items=[
        compute_v1.Items(key="startup-script", value=startup_script),
        compute_v1.Items(key="google-logging-enabled", value="true"),
    ])
    instance.labels = {"managed-by": "vm-dashboard", **labels}
    if network_tag:
        instance.tags = compute_v1.Tags(items=[network_tag])

    last_err = None
    for cand in candidate_zones:
        instance.machine_type = f"zones/{cand}/machineTypes/{machine_type}"
        try:
            client.insert(project=project_id, zone=cand, instance_resource=instance).result(
                timeout=300)
        except Exception as e:
            if _should_try_next_zone(e) and cand != candidate_zones[-1]:
                logger.warning("node %s: zone %s could not take it (%s) — trying the next",
                               name, cand, e)
                last_err = e
                continue
            raise
        info = client.get(project=project_id, zone=cand, instance=name)
        nics = list(getattr(info, "network_interfaces", []) or [])
        return {"name": name, "zone": cand, "internal_ip": _internal_ip_of(info),
                "network": (getattr(nics[0], "network", "") or "") if nics else ""}
    raise GCPError(f"Failed to launch node '{name}' in region '{region}': {last_err}")


async def run_gce_startup_node(project_id: str, region: str, zone: str, name: str, *,
                               startup_script: str, subnetwork: str = "",
                               network: str = "", machine_type: str = "e2-small",
                               boot_disk_gb: int = 20, labels: Optional[dict] = None,
                               network_tag: str = "") -> dict:
    """Launch a private COS node that runs a startup script. See the sync half."""
    try:
        return await _to_thread(
            _run_gce_startup_node_sync, project_id, region, zone, name,
            startup_script=startup_script, subnetwork=subnetwork, network=network,
            machine_type=machine_type, boot_disk_gb=boot_disk_gb,
            labels=labels or {}, network_tag=network_tag)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to launch node '{name}': {e}") from e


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
        return await _to_thread(
            _run_gce_portainer_sync,
            project_id, zone, name, container_image,
            network, subnetwork, machine_type, boot_disk_gb, network_tag,
            "cos-stable", create_external_ip, region, admin_password_hash,
            data_disk_name, data_disk_gb,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to start GCE Portainer node '{name}': {e}") from e


async def ensure_portainer_firewall(project_id: str, network: str, tag: str,
                                    source_cidrs: list[str], name: str) -> dict:
    """Async wrapper for _ensure_portainer_firewall_sync."""
    try:
        return await _to_thread(
            _ensure_portainer_firewall_sync, project_id, network, tag, source_cidrs, name)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to configure Portainer firewall '{name}': {e}") from e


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
        await _to_thread(_terminate_instance_sync, project_id, zone, name)
    except Exception as e:
        msg = str(e)
        if not ("404" in msg or "not found" in msg.lower()):
            raise GCPError(f"Failed to stop GCE Portainer node '{name}': {e}") from e
    if delete_firewall and firewall_name:
        try:
            await _to_thread(_delete_portainer_firewall_sync, project_id, firewall_name)
        except Exception as e:
            logger.warning("Portainer firewall '%s' delete failed (continuing): %s",
                           firewall_name, e)
    if delete_data_disk and data_disk_name:
        # Must follow the VM delete — an attached disk cannot be removed. The disk may
        # live in a different zone than the caller thinks, so resolve it rather than
        # trusting ``zone``.
        found = await _to_thread(_find_portainer_data_disk_sync, project_id, data_disk_name)
        if found:
            try:
                await _to_thread(_delete_portainer_data_disk_sync,
                                 project_id, found["zone"], data_disk_name)
            except Exception as e:
                raise GCPError(
                    f"The Portainer node was deleted but its data disk "
                    f"'{data_disk_name}' in {found['zone']} could not be removed: {e}"
                ) from e


async def find_portainer_data_disk(project_id: str, disk_name: str) -> dict:
    """The Portainer data disk (``{}`` when there is none), for reporting whether the
    node's state is durable and which zone it pins."""
    try:
        return await _to_thread(_find_portainer_data_disk_sync, project_id, disk_name)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to look up Portainer data disk '{disk_name}': {e}") from e


def _list_gce_portainer_sync(project_id: str) -> list[dict]:
    """List Portainer server COS instances across zones (labels.purpose=portainer)."""
    _require_compute()
    from google.cloud import compute_v1

    creds = _gcp_creds()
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
                "image":        _container_image_from_metadata(inst),
                "internal_ip":  internal_ip,
                "external_ip":  external_ip,
                "url":          _portainer_url(external_ip),
                "created_at":   inst.creation_timestamp or "",
            })
    return results


async def list_gce_portainer(project_id: str) -> list[dict]:
    """List the managed Portainer server container instances (COS on GCE)."""
    try:
        return await _to_thread(_list_gce_portainer_sync, project_id)
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to list GCE Portainer node instances: {e}") from e


# ── Cloud Run Jobs Ansible runner (mirrors ACI runner in azure_service.py) ───

_ANSIBLE_RUNNER_PREFIX = "ansible-runner"


def _require_run():
    try:
        from google.cloud import run_v2  # noqa: F401
    except ImportError:
        raise GCPError("google-cloud-run is not installed — run: pip install google-cloud-run")


def _fetch_cloud_run_job_logs(project_id: str, job_name: str, execution_name: str, creds,
                              start_rfc3339: str = "", container_only: bool = False) -> str:
    """Retrieve Cloud Run job stdout/stderr from Cloud Logging via REST.

    ``container_only`` restricts the query to the container's own stdout/stderr
    logNames. Without it, `resource.type="cloud_run_job"` also matches Cloud Run
    platform entries — audit events with no textPayload, and varlog/system lines
    like "Container called exit(0)." — which both satisfy the ingestion-wait loop
    below before the real stdout arrives AND pollute the returned text. Callers
    that *parse* the output as a value (the k8s runner: minted SA tokens, jsonpath
    reads) must pass True; the Ansible callers keep the platform lines because
    system messages (e.g. an OOM kill) are useful in failure logs."""
    try:
        from google.auth.transport.requests import AuthorizedSession
    except ImportError:
        return ""

    session = AuthorizedSession(creds or _gcp_creds())
    url = "https://logging.googleapis.com/v2/entries:list"
    # execution_name may be absent (e.g. run_job failed before returning the
    # execution) — fall back to filtering by job_name so failures are still
    # surfaced rather than crashing on a None .split().
    filter_parts = [
        'resource.type="cloud_run_job"',
        f'resource.labels.job_name="{job_name}"',
    ]
    if container_only:
        filter_parts.append(
            f'logName=("projects/{project_id}/logs/run.googleapis.com%2Fstdout"'
            f' OR "projects/{project_id}/logs/run.googleapis.com%2Fstderr")'
        )
    # Scope to THIS run by timestamp rather than the per-execution label: the label
    # (run.googleapis.com/execution_name) IS on the entries, but it lags Cloud Logging
    # ingestion past our retry window, so filtering on it returned nothing. The floor is
    # this run's start — delete-before-create means the fixed job name isn't reused
    # concurrently, so only this run's logs are at/after it.
    if start_rfc3339:
        filter_parts.append(f'timestamp>="{start_rfc3339}"')
    body = {
        "resourceNames": [f"projects/{project_id}"],
        "filter": " ".join(filter_parts),
        "orderBy": "timestamp asc",
        "pageSize": 1000,
    }
    # Cloud Logging ingestion lags container exit by seconds-to-tens-of-seconds. The
    # k8s runner reads command OUTPUT from these logs (e.g. a minted SA token via
    # `kubectl create token`), so an immediate query usually returns nothing — retry
    # until entries appear rather than handing the caller an empty result.
    import json as _json
    import time
    lines = []
    last_count = -1
    for _attempt in range(24):  # ~120s: Cloud Logging ingestion of Cloud Run Job stdout lags well past a few seconds here
        resp = session.post(url, json=body, timeout=30)
        resp.raise_for_status()
        entries = resp.json().get("entries", [])
        last_count = len(entries)
        if entries:
            for entry in entries:
                text = entry.get("textPayload") or entry.get("jsonPayload", {}).get("message", "")
                if text:
                    lines.append(text)
            if lines:
                break
            logger.warning("Cloud Run k8s logs: %d entries but no text in textPayload/jsonPayload.message "
                           "— raw sample: %s", len(entries), _json.dumps(entries[:2])[:1800])
            break
        time.sleep(5)
    if not lines:
        logger.warning("Cloud Run k8s logs: no usable text (last entry count=%d, filter=%s)",
                       last_count, " ".join(filter_parts))
    return "\n".join(lines)


def _windows_ssh_args(windows: bool) -> str:
    from . import ansible_vm_cmd
    return ansible_vm_cmd.windows_ssh_args() if windows else ""


def _run_cloud_run_ansible_sync(
    project_id: str, region: str, image: str,
    target_ip: str, ansible_user: str,
    playbook_b64: str, ssh_key_b64: str, job_id: str,
    vpc_connector: str = "",
    vpc_network: str = "", vpc_subnetwork: str = "",
    secret_entries: list | None = None, manifest_b64: str = "",
    service_account: str = "",
    ps_env: dict | None = None,
    runner_fetch: dict | None = None,
    windows: bool = False,
) -> tuple:
    """
    Create a Cloud Run Job that runs a single Ansible playbook, wait for it to
    finish, return (exit_code, log_output), and delete the job.

    VPC reach for a private SSH target (e.g. a sandbox VM's internal IP), two
    mutually exclusive modes mirroring the k8s runner — **direct VPC egress**
    (``vpc_network`` / ``vpc_subnetwork``: the task gets a NIC in the subnet;
    serverless, no standing infra, immune to the Serverless-VPC-Access
    connector's shared-core zonal stockouts) wins over the legacy **connector**
    (``vpc_connector`` annotation) when both are set. Either way egress stays
    private-ranges-only.
    """
    import time
    _require_run()
    from google.cloud import run_v2

    creds = _gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    job_name = f"{_ANSIBLE_RUNNER_PREFIX}-{job_id[:8]}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    from . import cloud_ansible_secrets as _cas
    _secret_prefix = (_cas.command_prefix() if manifest_b64 else "") + (
        _cas.fetch_prefix() if runner_fetch else "")
    _secret_ev = _cas.extra_vars_arg() if (manifest_b64 or runner_fetch) else ""
    cmd = (
        "set -e && "
        "echo \"$PLAYBOOK_B64\" | base64 -d > /tmp/playbook.yml && "
        "echo \"$SSH_KEY_B64\" | base64 -d > /tmp/ssh_key && "
        "chmod 600 /tmp/ssh_key && "
        + _secret_prefix +
        f"ansible-playbook -i '{target_ip},' "
        "--forks 1 "
        f"-u {ansible_user} "
        "--private-key /tmp/ssh_key "
        + _windows_ssh_args(windows) + _secret_ev +
        "--ssh-extra-args='-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null' "
        "/tmp/playbook.yml"
    )

    # GCP secret-env: each secret var references a Secret Manager secret (must live
    # in this project). The manifest env is plain (non-secret env→var mapping).
    _secret_env = []
    if manifest_b64:
        _secret_env.append(run_v2.EnvVar(name=_cas.MANIFEST_ENV, value=manifest_b64))
        for e in (secret_entries or []):
            _secret_env.append(run_v2.EnvVar(
                name=e["env"],
                value_source=run_v2.EnvVarSource(
                    secret_key_ref=run_v2.SecretKeySelector(secret=e["secret_name"], version="latest")),
            ))

    task_template = run_v2.TaskTemplate(
        containers=[
            run_v2.Container(
                image=image,
                command=["sh", "-c", cmd],
                env=[
                    run_v2.EnvVar(name="PLAYBOOK_B64", value=playbook_b64),
                    run_v2.EnvVar(name="SSH_KEY_B64", value=ssh_key_b64),
                ] + _secret_env
                # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup —
                # plain env, same channel as SSH_KEY_B64 (no Secret Manager needed).
                + [run_v2.EnvVar(name=k, value=v) for k, v in (ps_env or {}).items()]
                # Collect-from-dashboard: the fetch script and where/as whom to collect.
                # The job is deleted after the run; the token is single-use regardless.
                + ([run_v2.EnvVar(name=_cas.FETCH_ENV, value=runner_fetch["script_b64"])]
                   if runner_fetch else [])
                + [run_v2.EnvVar(name=k, value=v)
                   for k, v in ((runner_fetch or {}).get("env") or {}).items()],
                resources=run_v2.ResourceRequirements(
                    limits={"cpu": "1000m", "memory": "512Mi"},
                ),
            )
        ],
        max_retries=0,
        timeout="1200s",
        # Pin the job identity so an ephemeral secret's accessor can be bound to
        # exactly this SA (secret-env / ephemeral managed-account checkout). Blank
        # → the project default compute SA (unchanged legacy behaviour).
        **({"service_account": service_account} if service_account else {}),
    )

    if vpc_network or vpc_subnetwork:
        ni_kwargs = {}
        if vpc_network:
            ni_kwargs["network"] = vpc_network
        if vpc_subnetwork:
            ni_kwargs["subnetwork"] = vpc_subnetwork
        task_template.vpc_access = run_v2.VpcAccess(
            network_interfaces=[run_v2.VpcAccess.NetworkInterface(**ni_kwargs)],
            egress=run_v2.VpcAccess.VpcEgress.PRIVATE_RANGES_ONLY,
        )

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector and not (vpc_network or vpc_subnetwork):
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "ansible-runner"},
    )

    logger.info("Cloud Run Ansible: creating job %s in %s/%s", job_name, project_id, region)
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    created_job = create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        execution = run_op.result()
        execution_name = execution.name

        # Poll until execution completes (max 20 min)
        for _ in range(120):
            exec_info = executions_client.get_execution(name=execution_name)
            if exec_info.completion_time and not exec_info.reconciling:
                succeeded = exec_info.succeeded_count or 0
                failed = exec_info.failed_count or 0
                exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                break
            time.sleep(10)

        try:
            output = _fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds)
        except Exception as log_err:
            logger.warning("Cloud Run Ansible: could not retrieve logs: %s", log_err)

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            logger.info("Cloud Run Ansible: deleted job %s", job_name)
        except Exception as del_err:
            logger.warning("Cloud Run Ansible: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_ansible_task(
    project_id: str, region: str, image: str,
    target_ip: str, ansible_user: str,
    playbook_b64: str, ssh_key_b64: str, job_id: str,
    vpc_connector: str = "",
    vpc_network: str = "", vpc_subnetwork: str = "",
    service_account: str = "",
    secret_entries: list | None = None, manifest_b64: str = "",
    ps_env: dict | None = None,
    runner_fetch: dict | None = None,
    windows: bool = False,
) -> tuple:
    """
    Run an Ansible playbook via a GCP Cloud Run Job.
    Returns (exit_code, output_log). ``vpc_network``/``vpc_subnetwork`` enable
    direct VPC egress (preferred over the ``vpc_connector`` annotation).
    """
    try:
        return await _to_thread(
            _run_cloud_run_ansible_sync,
            project_id, region, image,
            target_ip, ansible_user,
            playbook_b64, ssh_key_b64, job_id,
            vpc_connector,
            vpc_network, vpc_subnetwork,
            secret_entries, manifest_b64,
            service_account,
            ps_env,
            runner_fetch,
            windows,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to run Cloud Run Ansible task: {e}") from e


# ── Cloud Run Kubernetes runner ───────────────────────────────────────────────

_K8S_RUNNER_PREFIX = "k8s-runner"


def _run_cloud_run_k8s_sync(
    project_id: str, region: str, image: str,
    command: str, kubeconfig_b64: str, stdin_b64: str, job_id: str,
    vpc_connector: str = "", vpc_network: str = "", vpc_subnetwork: str = "",
) -> tuple:
    """
    Create a Cloud Run Job that runs a single kubectl/helm command against a
    cluster's API, wait for it to finish, return (exit_code, log_output), and
    delete the job.

    Modelled on `_run_cloud_run_ansible_sync` — same create / run / poll / logs /
    cleanup shape. The stock kubectl+helm `image`, the generic shell `command`,
    and the kubeconfig (decoded from the ``KUBECONFIG_B64`` env into
    ``$KUBECONFIG``) are the only differences.

    VPC reach (for private targets, e.g. the Rancher node's internal IP), two
    mutually exclusive modes — **direct VPC egress** (``vpc_network`` /
    ``vpc_subnetwork``: the task gets a NIC in the subnet; serverless, no standing
    infra, immune to the Serverless-VPC-Access connector's shared-core zonal
    stockouts) wins over the legacy **connector** (``vpc_connector`` annotation)
    when both are set. Either way egress stays private-ranges-only.
    """
    import time
    _require_run()
    from google.cloud import run_v2

    creds = _gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    # Unique per invocation: a fixed "-adhoc" name (empty job_id — the SA-token mint,
    # apply/get helpers) collided (409 "already exists") when two runner ops overlapped
    # or one left a leftover. A uuid suffix removes the clash entirely; the finally-block
    # still deletes this run's job, and the log fetch scopes by this exact name + time.
    import uuid
    _suffix = job_id[:8] if job_id else uuid.uuid4().hex[:8]
    job_name = f"{_K8S_RUNNER_PREFIX}-{_suffix}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    setup = (
        "set -e; "
        'printf %s "$KUBECONFIG_B64" | base64 -d > /tmp/kubeconfig; '
        "export KUBECONFIG=/tmp/kubeconfig; "
    )
    if stdin_b64:
        full_cmd = setup + 'printf %s "$STDIN_B64" | base64 -d | ' + command
    else:
        full_cmd = setup + command

    env = [run_v2.EnvVar(name="KUBECONFIG_B64", value=kubeconfig_b64)]
    if stdin_b64:
        env.append(run_v2.EnvVar(name="STDIN_B64", value=stdin_b64))

    task_template = run_v2.TaskTemplate(
        containers=[
            run_v2.Container(
                image=image,
                command=["sh", "-c", full_cmd],
                env=env,
                resources=run_v2.ResourceRequirements(
                    limits={"cpu": "1000m", "memory": "512Mi"},
                ),
            )
        ],
        max_retries=0,
        timeout="1200s",
    )

    if vpc_network or vpc_subnetwork:
        ni_kwargs = {}
        if vpc_network:
            ni_kwargs["network"] = vpc_network
        if vpc_subnetwork:
            ni_kwargs["subnetwork"] = vpc_subnetwork
        task_template.vpc_access = run_v2.VpcAccess(
            network_interfaces=[run_v2.VpcAccess.NetworkInterface(**ni_kwargs)],
            egress=run_v2.VpcAccess.VpcEgress.PRIVATE_RANGES_ONLY,
        )

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector and not (vpc_network or vpc_subnetwork):
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "k8s-runner"},
    )

    # A prior run's job can linger — its delete in the finally below failed, the run
    # crashed before reaching it, or two adhoc runs raced on the fixed
    # "k8s-runner-adhoc" name — which then 409s "already exists" on create. Remove any
    # leftover of the same name first (best-effort; NotFound is the normal case).
    try:
        jobs_client.delete_job(name=job_resource_name).result()
        logger.info("Cloud Run k8s: removed a pre-existing job %s before create", job_name)
    except Exception as stale_err:
        logger.debug("Cloud Run k8s: no pre-existing job %s to remove (%s)", job_name, stale_err)

    logger.info("Cloud Run k8s: creating job %s in %s/%s", job_name, project_id, region)
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        execution = run_op.result()
        execution_name = execution.name

        # Poll until execution completes (max 20 min)
        for _ in range(120):
            exec_info = executions_client.get_execution(name=execution_name)
            if exec_info.completion_time and not exec_info.reconciling:
                succeeded = exec_info.succeeded_count or 0
                failed = exec_info.failed_count or 0
                exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                break
            time.sleep(10)

        try:
            # Scope the log query to this execution's start (create_time) so a reused
            # job name doesn't pull a prior run's output; the label-based scope lagged
            # ingestion. run_v2 exposes create_time as a tz-aware datetime.
            # container_only: callers parse this output as a VALUE (minted SA tokens,
            # jsonpath reads), so platform entries must not satisfy the ingestion wait
            # — a "Container called exit(0)." line returned as the whole output is what
            # a token readback then base64-decodes into garbage.
            _ct = getattr(execution, "create_time", None)
            _floor = _ct.isoformat().replace("+00:00", "Z") if hasattr(_ct, "isoformat") else ""
            output = _fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds,
                                               start_rfc3339=_floor, container_only=True)
        except Exception as log_err:
            logger.warning("Cloud Run k8s: could not retrieve logs: %s", log_err)

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            logger.info("Cloud Run k8s: deleted job %s", job_name)
        except Exception as del_err:
            logger.warning("Cloud Run k8s: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_k8s_task(
    *,
    project_id: str, region: str, image: str,
    command: str, kubeconfig_b64: str, stdin_b64: str = "", job_id: str,
    vpc_connector: str = "", vpc_network: str = "", vpc_subnetwork: str = "",
) -> tuple:
    """
    Run a kubectl/helm command against a cluster's API via a GCP Cloud Run Job.
    Returns (exit_code, output_log). ``vpc_network``/``vpc_subnetwork`` enable
    direct VPC egress (preferred over the ``vpc_connector`` annotation).
    """
    try:
        return await _to_thread(
            _run_cloud_run_k8s_sync,
            project_id, region, image,
            command, kubeconfig_b64, stdin_b64, job_id,
            vpc_connector, vpc_network, vpc_subnetwork,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to run Cloud Run k8s task: {e}") from e


# ── Cloud Run Ansible localhost runner (Kubernetes-cluster / cloud-database) ──

def _run_cloud_run_ansible_local_sync(
    project_id: str, region: str, image: str,
    playbook_b64: str, conn_vars_b64: str, kubeconfig_b64: str, job_id: str,
    vpc_connector: str = "", service_account: str = "",
    ps_env: dict | None = None,
) -> tuple:
    """Create a Cloud Run Job that runs a **localhost** Ansible play (the k8s/DB
    path — Ansible reaches OUT to the cluster API / DB endpoint instead of SSHing to
    a VM), wait for it, return (exit_code, log_output), and delete the job. Mirrors
    ``_run_cloud_run_ansible_sync``; the command is localhost (no SSH key) and the
    connection material rides the ephemeral job env. Uses the ansible-cloud image."""
    import time
    import uuid
    _require_run()
    from google.cloud import run_v2
    from .ansible_localhost_cmd import build_localhost_command

    creds = _gcp_creds()
    jobs_client = run_v2.JobsClient(credentials=creds)
    executions_client = run_v2.ExecutionsClient(credentials=creds)

    _suffix = job_id[:8] if job_id else uuid.uuid4().hex[:8]
    job_name = f"{_ANSIBLE_RUNNER_PREFIX}-local-{_suffix}"
    parent = f"projects/{project_id}/locations/{region}"
    job_resource_name = f"{parent}/jobs/{job_name}"

    cmd = build_localhost_command(
        with_conn_vars=bool(conn_vars_b64), with_kubeconfig=bool(kubeconfig_b64))

    env = [run_v2.EnvVar(name="PLAYBOOK_B64", value=playbook_b64)]
    if conn_vars_b64:
        env.append(run_v2.EnvVar(name="CONN_VARS_B64", value=conn_vars_b64))
    if kubeconfig_b64:
        env.append(run_v2.EnvVar(name="KUBECONFIG_B64", value=kubeconfig_b64))
    # PASSWORD_SAFE_* for an in-playbook beyondtrust.secrets_safe lookup — plain env,
    # same channel as the connection material above.
    for k, v in (ps_env or {}).items():
        env.append(run_v2.EnvVar(name=k, value=v))

    task_template = run_v2.TaskTemplate(
        containers=[
            run_v2.Container(
                image=image,
                command=["sh", "-c", cmd],
                env=env,
                resources=run_v2.ResourceRequirements(
                    limits={"cpu": "1000m", "memory": "512Mi"},
                ),
            )
        ],
        max_retries=0,
        timeout="1200s",
        **({"service_account": service_account} if service_account else {}),
    )

    exec_template = run_v2.ExecutionTemplate(template=task_template)
    if vpc_connector:
        exec_template.annotations = {
            "run.googleapis.com/vpc-access-connector": vpc_connector,
            "run.googleapis.com/vpc-access-egress": "private-ranges-only",
        }

    job = run_v2.Job(
        template=exec_template,
        labels={"managed-by": "vm-dashboard", "purpose": "ansible-runner"},
    )

    # Remove any leftover of the same name first (best-effort; NotFound is normal).
    try:
        jobs_client.delete_job(name=job_resource_name).result()
        logger.info("Cloud Run ansible-local: removed a pre-existing job %s before create", job_name)
    except Exception as stale_err:
        logger.debug("Cloud Run ansible-local: no pre-existing job %s to remove (%s)", job_name, stale_err)

    logger.info("Cloud Run ansible-local: creating job %s in %s/%s", job_name, project_id, region)
    create_op = jobs_client.create_job(parent=parent, job_id=job_name, job=job)
    create_op.result()

    output = ""
    exit_code = 1
    execution_name = None

    try:
        run_op = jobs_client.run_job(name=job_resource_name)
        execution = run_op.result()
        execution_name = execution.name

        for _ in range(120):
            exec_info = executions_client.get_execution(name=execution_name)
            if exec_info.completion_time and not exec_info.reconciling:
                succeeded = exec_info.succeeded_count or 0
                failed = exec_info.failed_count or 0
                exit_code = 0 if (succeeded > 0 and failed == 0) else 1
                break
            time.sleep(10)

        try:
            _ct = getattr(execution, "create_time", None)
            _floor = _ct.isoformat().replace("+00:00", "Z") if hasattr(_ct, "isoformat") else ""
            output = _fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds, start_rfc3339=_floor)
        except Exception as log_err:
            logger.warning("Cloud Run ansible-local: could not retrieve logs: %s", log_err)

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            logger.info("Cloud Run ansible-local: deleted job %s", job_name)
        except Exception as del_err:
            logger.warning("Cloud Run ansible-local: could not delete job %s: %s", job_name, del_err)

    return exit_code, output


async def run_cloud_run_ansible_local_task(
    *,
    project_id: str, region: str, image: str,
    playbook_b64: str, conn_vars_b64: str = "", kubeconfig_b64: str = "", job_id: str,
    vpc_connector: str = "", service_account: str = "",
    ps_env: dict | None = None,
) -> tuple:
    """Run a localhost Ansible play (k8s/DB target) via a GCP Cloud Run Job.
    Returns (exit_code, output_log)."""
    try:
        return await _to_thread(
            _run_cloud_run_ansible_local_sync,
            project_id, region, image,
            playbook_b64, conn_vars_b64, kubeconfig_b64, job_id,
            vpc_connector, service_account, ps_env,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to run Cloud Run ansible-local task: {e}") from e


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
    session = AuthorizedSession(creds or _gcp_creds())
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
        logger.warning("Cloud Build export: could not retrieve build log: %s", log_err)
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
        client = gcs.Client(credentials=creds or _gcp_creds(), project=_cfg("gcp_project_id"))
        return (client.get_bucket(bucket).location or "").strip().lower()
    except Exception as e:
        logger.warning("export: could not read location of gs://%s (%s); "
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
        session = AuthorizedSession(creds or _gcp_creds())
        resp = session.get(
            f"https://compute.googleapis.com/compute/v1/projects/{project_id}/zones",
            timeout=30,
        )
        resp.raise_for_status()
        up = sorted(z["name"] for z in resp.json().get("items", [])
                    if z.get("status") == "UP" and z.get("name"))
    except Exception as e:
        logger.warning("export: could not enumerate zones (%s); no zone fallback", e)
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
    creds = _gcp_creds()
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
    last_err: Optional[GCPError] = None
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
            err = GCPError(f"Cloud Build {build_id} ended in status {status}:\n{detail}")
        except Exception as build_err:
            detail = _export_build_error_detail(
                project_id, build_id, creds, build_create, str(build_err))
            err = GCPError(f"Cloud Build {build_id or '(unknown)'} export failed:\n{detail}")

        last_err = err
        if attempt < total and _is_transient_export_error(str(err)):
            next_zone = zones[attempt]
            logger.warning("Cloud Build export: transient failure in zone %r (attempt %d/%d), "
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
        raise GCPError("google-cloud-build is not installed — run: pip install google-cloud-build")
    try:
        return await _to_thread(
            _export_custom_image_to_vhd_sync,
            project_id, image_name, dest_bucket, dest_object,
            network, subnet, timeout, progress_cb, zone,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to export image {image_name} to VHD: {e}") from e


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
    _require_compute()
    from google.cloud import compute_v1

    if progress_cb:
        progress_cb(f"Creating custom image '{image_name}' in {project_id} from {gcs_url}")

    creds = _gcp_creds()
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
        raise GCPError(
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
        return await _to_thread(
            _create_image_from_gcs_sync,
            project_id, image_name, gcs_url, description, family, progress_cb,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to create image '{image_name}' from {gcs_url}: {e}") from e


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
    _require_run()
    from google.cloud import run_v2

    creds = _gcp_creds()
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

    logger.info(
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
        logger.info("Cloud Run promote-runner: removed stale job %s before create", job_name)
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
            logger.warning("Cloud Run promote-runner: execution failed: %s", run_err)

        try:
            output = _fetch_cloud_run_job_logs(project_id, job_name, execution_name, creds)
        except Exception as log_err:
            logger.warning("Cloud Run promote-runner: could not retrieve logs: %s", log_err)
            output = f"(failed to retrieve Cloud Logging entries: {log_err})"

    finally:
        try:
            del_op = jobs_client.delete_job(name=job_resource_name)
            del_op.result()
            logger.info("Cloud Run promote-runner: deleted job %s", job_name)
        except Exception as del_err:
            logger.warning("Cloud Run promote-runner: could not delete job %s: %s", job_name, del_err)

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
        return await _to_thread(
            _run_cloud_run_promote_runner_sync,
            project_id, region, image, runner_args, job_id,
            cpu, memory, timeout_seconds, vpc_connector, service_account_email,
        )
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(f"Failed to run Cloud Run promote-runner job: {e}") from e


def _delete_gcs_object_sync(bucket: str, object_name: str) -> None:
    """Delete a single GCS object. Used for promote cleanup after the
    cloud-side image-create reaches READY."""
    try:
        from google.cloud import storage as gcs  # noqa: F401
    except ImportError:
        raise GCPError("google-cloud-storage is not installed")
    from google.cloud import storage as gcs
    client = gcs.Client(credentials=_gcp_creds(), project=_cfg("gcp_project_id"))
    client.bucket(bucket).blob(object_name).delete()


async def delete_gcs_object(bucket: str, object_name: str) -> None:
    """Best-effort cleanup of a staged GCS object. Targets an explicit bucket
    so it works even when the staging lives outside `storage_gcs_bucket`."""
    try:
        await _to_thread(_delete_gcs_object_sync, bucket, object_name)
    except Exception as e:
        raise GCPError(f"Failed to delete gs://{bucket}/{object_name}: {e}") from e


# ── Cloud SQL orphan sweep (decommission safety net) ──────────────────────────
#
# The google provider drops a Cloud SQL instance from Terraform state when the
# create *operation-wait* errors — it calls d.SetId("") — even though GCP finishes
# creating the instance asynchronously. A mid-create `terraform apply` failure
# (e.g. a transient poll error) therefore leaves a RUNNABLE, billable instance that
# the follow-up `terraform destroy` (running against the now-empty state) silently
# no-ops over, orphaning a database the dashboard believes it decommissioned.
# cloud_database_service calls this after destroy as a direct-API safety net: it
# deletes the instance by its deterministic name, but ONLY when it carries our
# `clouddb-id` label, so a name collision or a manually-created instance is never
# touched. (The AWS/Azure providers taint the resource in state on the same error,
# so their destroy already reclaims it — only GCP needs this.)

_SQLADMIN_BASE = "https://sqladmin.googleapis.com/sql/v1beta4"


def _sweep_orphan_sql_instance_sync(
    project: str, name: str, clouddb_id: str,
    *, ready_timeout_s: int = 300, delete_timeout_s: int = 300,
) -> str:
    """Delete Cloud SQL instance ``name`` in ``project`` iff it exists AND is labeled
    ``clouddb-id=<clouddb_id>``. An instance still mid-create (``PENDING_CREATE``)
    rejects deletion, so wait (bounded by ``ready_timeout_s``) for it to leave that
    state first. Returns ``"not-found"`` (nothing to reclaim — the normal path after
    a clean destroy), ``"skipped-unlabeled"`` (an instance by this name exists but
    isn't ours), or ``"deleted"``. Raises :class:`GCPError` on a real delete failure
    so the caller can surface the orphan rather than hide it. Synchronous; callers
    wrap in ``_to_thread``."""
    s = _authed_session()
    inst_url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{name}"

    r = s.get(inst_url)
    if r.status_code == 404:
        return "not-found"
    r.raise_for_status()
    body = r.json()
    labels = (body.get("settings") or {}).get("userLabels") or {}
    if labels.get("clouddb-id") != clouddb_id:
        logger.info("gcp sql sweep: %s exists but clouddb-id %r != %r — leaving it",
                    name, labels.get("clouddb-id"), clouddb_id)
        return "skipped-unlabeled"

    # A create still in flight can't be deleted; wait (bounded) for it to settle.
    deadline = time.monotonic() + ready_timeout_s
    state = body.get("state")
    while state in ("PENDING_CREATE", "SQL_INSTANCE_STATE_UNSPECIFIED", "MAINTENANCE") \
            and time.monotonic() < deadline:
        time.sleep(10)
        r = s.get(inst_url)
        if r.status_code == 404:
            return "not-found"
        r.raise_for_status()
        state = r.json().get("state")

    d = s.delete(inst_url)
    if d.status_code == 404:
        return "not-found"
    if not d.ok:
        raise GCPError(f"delete {name} failed: HTTP {d.status_code} {d.text[:300]}")

    # Poll the delete operation to DONE for a definitive result. A slow delete that
    # hasn't finished by delete_timeout_s is still counted as swept (it was accepted);
    # only an explicit operation error is treated as a failure.
    op_name = (d.json() or {}).get("name")
    if op_name:
        op_url = f"{_SQLADMIN_BASE}/projects/{project}/operations/{op_name}"
        op_deadline = time.monotonic() + delete_timeout_s
        while time.monotonic() < op_deadline:
            po = s.get(op_url)
            po.raise_for_status()
            oj = po.json()
            if oj.get("status") == "DONE":
                errs = (oj.get("error") or {}).get("errors")
                if errs:
                    raise GCPError(f"delete {name} operation error: {errs}")
                break
            time.sleep(5)
    logger.info("gcp sql sweep: deleted orphaned instance %s (project=%s)", name, project)
    return "deleted"


async def sweep_orphan_sql_instance(project: str, name: str, clouddb_id: str) -> str:
    """Async wrapper for :func:`_sweep_orphan_sql_instance_sync`."""
    return await _to_thread(
        _sweep_orphan_sql_instance_sync, project, name, clouddb_id)


def _wait_sql_instance_runnable_sync(
    project: str, name: str, clouddb_id: str, *, ready_timeout_s: int = 900,
) -> Optional[dict]:
    """Return the Cloud SQL instance body once it is ``RUNNABLE`` and labeled
    ``clouddb-id=<clouddb_id>``; ``None`` if no such instance exists, it isn't ours,
    it lands in a terminal non-runnable state (e.g. ``FAILED``), or it doesn't settle
    within ``ready_timeout_s``.

    This is the read-side companion to :func:`_sweep_orphan_sql_instance_sync`: the
    google provider drops a mid-create Cloud SQL instance from Terraform state when
    the create operation-wait errors (``d.SetId("")``) even though GCP finishes the
    create. The provisioner uses this to detect that the instance came up anyway so
    it can ``terraform import`` it back rather than orphan it. The label guard means
    we never adopt an instance we didn't create. Synchronous; callers wrap in
    ``_to_thread``."""
    s = _authed_session()
    inst_url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{name}"
    deadline = time.monotonic() + ready_timeout_s
    while True:
        r = s.get(inst_url)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        body = r.json()
        labels = (body.get("settings") or {}).get("userLabels") or {}
        if labels.get("clouddb-id") != clouddb_id:
            logger.info("gcp sql reclaim: %s exists but clouddb-id %r != %r — not ours",
                        name, labels.get("clouddb-id"), clouddb_id)
            return None
        state = body.get("state")
        if state == "RUNNABLE":
            return body
        if state in ("PENDING_CREATE", "SQL_INSTANCE_STATE_UNSPECIFIED", "MAINTENANCE"):
            if time.monotonic() >= deadline:
                logger.warning("gcp sql reclaim: %s still %s after %ss — giving up",
                               name, state, ready_timeout_s)
                return None
            time.sleep(10)
            continue
        # Terminal non-runnable (FAILED, SUSPENDED, PENDING_DELETE, …) — not reclaimable.
        logger.warning("gcp sql reclaim: %s in non-runnable state %s — not reclaiming",
                       name, state)
        return None


async def wait_sql_instance_runnable(project: str, name: str, clouddb_id: str) -> Optional[dict]:
    """Async wrapper for :func:`_wait_sql_instance_runnable_sync`."""
    return await _to_thread(
        _wait_sql_instance_runnable_sync, project, name, clouddb_id)

# ── Cloud SQL rotation prerequisites + control-plane SQL ──────────────────────
#
# The GCP Cloud SQL Password Safe plugins reach a PRIVATE-IP instance through Google's
# control plane rather than a jump host, so onboarding one needs no network path at all
# — which is why the dashboard does its own onboarding work the same way. Everything
# below rides the _authed_session() + _SQLADMIN_BASE pair already used above; note that
# ``sql/v1beta4`` serves the Admin API (instances.patch, users.*) AND the Data API
# (instances.executeSql), so one base covers both.

# The Data API is off by default PER INSTANCE. gcloud spells this ``--data-api-access``;
# the REST spelling is kept here as a constant so a Google rename is a one-line fix
# rather than a hunt, and _ensure_cloudsql_rotation_prereqs_sync reports the equivalent
# gcloud command when the field is rejected.
_SQL_DATA_API_FIELD = "dataApiAccess"
_SQL_DATA_API_ON = "ALLOW_DATA_API"
# The IAM-database-authentication flag is spelled DIFFERENTLY per engine: PostgreSQL
# uses the dotted `cloudsql.iam_authentication`, MySQL the underscored
# `cloudsql_iam_authentication`. Sending the wrong one is not a soft failure — Cloud SQL
# answers `404 invalidFlagName` and rejects the whole patch (or create). SQL Server has
# no IAM database auth at all, which is why callers pass iam_auth=False for it.
_SQL_IAM_AUTH_FLAG = "cloudsql.iam_authentication"
_SQL_IAM_AUTH_FLAG_MYSQL = "cloudsql_iam_authentication"


def _sql_iam_auth_flag(database_version: str) -> str:
    """Flag name that turns IAM database authentication on for ``database_version``
    (the Cloud SQL ``databaseVersion`` string, e.g. ``MYSQL_8_4``, ``POSTGRES_16``)."""
    return (_SQL_IAM_AUTH_FLAG_MYSQL
            if str(database_version or "").upper().startswith("MYSQL")
            else _SQL_IAM_AUTH_FLAG)


def _sql_wait_operation(session, project: str, op_name: str, *, timeout_s: int,
                        what: str) -> None:
    """Poll a Cloud SQL long-running Operation to DONE and raise on its error
    collection. An operation that has not finished by ``timeout_s`` raises too --
    unlike the orphan sweep, every caller here needs the change to have actually
    landed before the next step runs."""
    if not op_name:
        return
    op_url = f"{_SQLADMIN_BASE}/projects/{project}/operations/{op_name}"
    deadline = time.monotonic() + timeout_s
    while True:
        r = session.get(op_url)
        r.raise_for_status()
        body = r.json()
        if body.get("status") == "DONE":
            errs = (body.get("error") or {}).get("errors")
            if errs:
                raise GCPError(f"{what} operation error: {errs}")
            return
        if time.monotonic() >= deadline:
            raise GCPError(f"{what} did not finish within {timeout_s}s "
                           f"(operation {op_name} still {body.get('status')})")
        time.sleep(5)


def _ensure_cloudsql_rotation_prereqs_sync(
    project: str, instance: str, *, iam_auth: bool = True, timeout_s: int = 600,
) -> dict:
    """Idempotently enable, on Cloud SQL instance ``instance``, the two things the
    Password Safe ``data-api`` plugins need: the **Cloud SQL Data API** (off by default
    per instance) and, for PostgreSQL/MySQL, the IAM-database-authentication flag —
    whose name is engine-dependent, so it is read off the instance's ``databaseVersion``
    rather than hard-coded (see :func:`_sql_iam_auth_flag`).

    Reads first and patches only what is missing, so a re-provision or a repeated
    registration is a no-op rather than a restart. Returns
    ``{"data_api": bool, "iam_auth": bool, "patched": bool}`` describing the state
    afterwards. Synchronous; callers wrap in ``_to_thread``.

    **databaseFlags is a REPLACE list, not a merge** -- patching it with only our flag
    would silently drop every other flag on the instance, so the existing list is read
    and merged. (Same trap as ``routers.patch`` replacing a Cloud NAT's nats list.)"""
    s = _authed_session()
    inst_url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}"
    r = s.get(inst_url)
    if r.status_code == 404:
        raise GCPError(f"Cloud SQL instance {instance!r} not found in project {project!r}")
    r.raise_for_status()
    inst_body = r.json() or {}
    settings_body = inst_body.get("settings") or {}
    iam_flag = _sql_iam_auth_flag(inst_body.get("databaseVersion"))

    want_data_api = str(settings_body.get(_SQL_DATA_API_FIELD) or "") != _SQL_DATA_API_ON
    flags = list(settings_body.get("databaseFlags") or [])
    have_iam = any(str(f.get("name")) == iam_flag
                   and str(f.get("value")).lower() == "on" for f in flags)
    want_iam = bool(iam_auth) and not have_iam

    if not want_data_api and not want_iam:
        return {"data_api": True, "iam_auth": bool(iam_auth), "patched": False}

    patch: dict = {"settings": {}}
    if want_data_api:
        patch["settings"][_SQL_DATA_API_FIELD] = _SQL_DATA_API_ON
    if want_iam:
        merged = [f for f in flags if str(f.get("name")) != iam_flag]
        merged.append({"name": iam_flag, "value": "on"})
        patch["settings"]["databaseFlags"] = merged

    pr = s.patch(inst_url, json=patch)
    if not pr.ok:
        detail = (pr.text or "")[:400]
        if want_data_api and _SQL_DATA_API_FIELD.lower() in detail.lower():
            raise GCPError(
                f"enabling the Cloud SQL Data API on {instance} was rejected "
                f"(HTTP {pr.status_code}): {detail}. If the REST field has been renamed, "
                f"run it by hand: gcloud sql instances patch {instance} "
                f"--project={project} --data-api-access={_SQL_DATA_API_ON}")
        raise GCPError(f"patch {instance} failed: HTTP {pr.status_code} {detail}")
    _sql_wait_operation(s, project, (pr.json() or {}).get("name"),
                        timeout_s=timeout_s, what=f"patch {instance}")
    logger.info("gcp sql prereqs: %s data_api_patched=%s iam_auth_patched=%s (project=%s)",
                instance, want_data_api, want_iam, project)
    return {"data_api": True, "iam_auth": bool(iam_auth), "patched": True}


async def ensure_cloudsql_rotation_prereqs(project: str, instance: str,
                                           *, iam_auth: bool = True) -> dict:
    """Async wrapper for :func:`_ensure_cloudsql_rotation_prereqs_sync`."""
    return await _to_thread(_ensure_cloudsql_rotation_prereqs_sync, project, instance,
                            iam_auth=iam_auth)


def _create_cloudsql_user_sync(
    project: str, instance: str, name: str, *, password: str = "",
    iam_service_account: bool = False, host: str = "", timeout_s: int = 300,
) -> None:
    """Create a Cloud SQL user via ``users.insert`` -- **no database connection**, so
    this works against a private-IP instance from anywhere with control-plane access.
    This is what replaces the AWS SSM / Azure Run Command jump-host hop for GCP.

    ``iam_service_account=True`` registers an IAM principal (no password); otherwise a
    built-in user with ``password``. An existing user of the same name is never a
    failure, so a retried job converges rather than dying: an IAM principal is left
    alone (it carries no credential), and a password user is UPDATED to ``password``.
    Updating matters — the caller mints a fresh password per run and hands it to
    Password Safe as the seed, so leaving the old one in place would seed a credential
    that authenticates to nothing. Synchronous; callers wrap in ``_to_thread``."""
    s = _authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/users"
    body: dict = {"name": name}
    if host:
        body["host"] = host
    if iam_service_account:
        body["type"] = "CLOUD_IAM_SERVICE_ACCOUNT"
    else:
        body["password"] = password
    r = s.post(url, json=body)
    if r.status_code == 409 or (not r.ok and "already exists" in (r.text or "").lower()):
        if iam_service_account or not password:
            logger.info("gcp sql user %s already exists on %s -- leaving it", name, instance)
            return
        params = {"name": name}
        if host:
            params["host"] = host
        u = s.put(url, params=params, json=body)
        if not u.ok:
            raise GCPError(f"user {name!r} already exists on {instance} and resetting its "
                           f"password failed: HTTP {u.status_code} {(u.text or '')[:300]}")
        _sql_wait_operation(s, project, (u.json() or {}).get("name"),
                            timeout_s=timeout_s, what=f"update user {name!r} on {instance}")
        logger.info("gcp sql user %s already exists on %s -- reset its password to this "
                    "run's credential", name, instance)
        return
    if not r.ok:
        raise GCPError(f"create user {name!r} on {instance} failed: "
                       f"HTTP {r.status_code} {(r.text or '')[:300]}")
    _sql_wait_operation(s, project, (r.json() or {}).get("name"),
                        timeout_s=timeout_s, what=f"create user {name!r} on {instance}")


async def create_cloudsql_user(project: str, instance: str, name: str, *,
                               password: str = "", iam_service_account: bool = False,
                               host: str = "") -> None:
    """Async wrapper for :func:`_create_cloudsql_user_sync`."""
    return await _to_thread(_create_cloudsql_user_sync, project, instance, name,
                            password=password, iam_service_account=iam_service_account,
                            host=host)


def _delete_cloudsql_user_sync(project: str, instance: str, name: str, *,
                               host: str = "", timeout_s: int = 300) -> bool:
    """Delete a Cloud SQL user via ``users.delete``. Returns False when the user (or the
    instance) is already gone, so decommission is idempotent. Synchronous."""
    s = _authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/users"
    params = {"name": name}
    if host:
        params["host"] = host
    r = s.delete(url, params=params)
    if r.status_code == 404:
        return False
    if not r.ok:
        raise GCPError(f"delete user {name!r} on {instance} failed: "
                       f"HTTP {r.status_code} {(r.text or '')[:300]}")
    _sql_wait_operation(s, project, (r.json() or {}).get("name"),
                        timeout_s=timeout_s, what=f"delete user {name!r} on {instance}")
    return True


async def delete_cloudsql_user(project: str, instance: str, name: str,
                               *, host: str = "") -> bool:
    """Async wrapper for :func:`_delete_cloudsql_user_sync`."""
    return await _to_thread(_delete_cloudsql_user_sync, project, instance, name, host=host)


def _list_cloudsql_users_sync(project: str, instance: str) -> list:
    """``users.list`` -- the registry as the Admin API sees it. Note this MISSES
    principals created inside the database with ``CREATE ROLE``; it is used here only
    to read back what an IAM ``users.insert`` actually stored."""
    s = _authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/users"
    r = s.get(url)
    if r.status_code == 404:
        return []
    r.raise_for_status()
    return list((r.json() or {}).get("items") or [])


async def list_cloudsql_users(project: str, instance: str) -> list:
    """Async wrapper for :func:`_list_cloudsql_users_sync`."""
    return await _to_thread(_list_cloudsql_users_sync, project, instance)


def _execute_cloudsql_sql_sync(
    project: str, instance: str, database: str, statement: str,
    *, auto_iam_authn: bool = True, user: str = "", password_secret_version: str = "",
) -> list:
    """Run ``statement`` against ``database`` on ``instance`` through the Cloud SQL
    **Data API** (``instances.executeSql``) and return the result rows.

    No database connection is opened from here -- Google's control plane executes the
    SQL -- so this reaches a private-IP instance with no jump host, no relay and no VPC
    path. It authenticates as the *caller*: ``auto_iam_authn`` uses the dashboard's own
    service account as an IAM database user, otherwise a built-in ``user`` whose
    password comes from Secret Manager.

    ``executeSql`` returns **HTTP 200 even when the SQL failed** -- the failure is
    reported in a ``status`` object alongside an empty ``results`` envelope. Code that
    checked only the HTTP status would report every failed statement as a success, which
    on a rotation path leaves Password Safe holding a password the database never
    accepted. This therefore requires POSITIVE confirmation: an absent-or-OK ``status``
    *and* a well-formed ``results`` envelope. Never the mere absence of an error.

    Synchronous; callers wrap in ``_to_thread``."""
    s = _authed_session()
    url = f"{_SQLADMIN_BASE}/projects/{project}/instances/{instance}/executeSql"
    body: dict = {
        "sqlStatement": statement,
        "database": database,
        "partialResultMode": "FAIL_PARTIAL_RESULT",
    }
    if auto_iam_authn:
        body["autoIamAuthn"] = True
    else:
        body["user"] = user
        if password_secret_version:
            body["passwordSecretVersion"] = password_secret_version

    r = s.post(url, json=body)
    if not r.ok:
        detail = (r.text or "")[:400]
        low = detail.lower()
        if "executesql" in low and ("disabled" in low or "not enabled" in low):
            raise GCPError(
                f"the Cloud SQL Data API is disabled on instance {instance}. Enable it: "
                f"gcloud sql instances patch {instance} --project={project} "
                f"--data-api-access={_SQL_DATA_API_ON}")
        if r.status_code == 403:
            raise GCPError(
                f"executeSql on {instance} was denied (HTTP 403): {detail}. The caller "
                f"needs cloudsql.instances.executesql and cloudsql.instances.login -- "
                f"roles/cloudsql.instanceUser is the smallest predefined role with both.")
        raise GCPError(f"executeSql on {instance} failed: HTTP {r.status_code} {detail}")

    payload = r.json() or {}
    # Positive confirmation, in this order: an explicit non-OK status is the failure the
    # HTTP code did not report, and a missing results envelope means we cannot prove the
    # statement ran at all.
    status = payload.get("status")
    if isinstance(status, dict) and status:
        code = status.get("code")
        if code not in (None, 0) or status.get("message") or status.get("errors"):
            raise GCPError(
                f"executeSql on {instance} returned HTTP 200 but the statement failed: "
                f"{str(status)[:400]}")
    if "results" not in payload:
        raise GCPError(
            f"executeSql on {instance} returned HTTP 200 with no results envelope, so the "
            f"statement cannot be confirmed to have run: {str(payload)[:300]}")
    return list(payload.get("results") or [])


async def execute_cloudsql_sql(project: str, instance: str, database: str, statement: str,
                               *, auto_iam_authn: bool = True, user: str = "",
                               password_secret_version: str = "") -> list:
    """Async wrapper for :func:`_execute_cloudsql_sql_sync`."""
    return await _to_thread(_execute_cloudsql_sql_sync, project, instance, database,
                            statement, auto_iam_authn=auto_iam_authn, user=user,
                            password_secret_version=password_secret_version)


# ── Regional Secret Manager, for executeSql's passwordSecretVersion ───────────
#
# The Data API accepts ONLY a regional secret. Handing it the global form --
# "projects/*/secrets/*/versions/*", which is what secrets_backend_service's
# write_gcp_sm creates and what the plugin article's own fasecret= example prints --
# fails with:
#
#   The provided Secret ID [...] does not match the expected format
#   [projects/*/locations/*/secrets/*/versions/*]
#
# So these cannot reuse the Secrets-page backend. Regional secrets also live behind a
# per-region endpoint (secretmanager.<region>.rep.googleapis.com) rather than the
# global host, and the installed google-cloud-secret-manager/gcloud may predate
# regional support entirely, so this is deliberately plain REST on the authed session.

def _regional_sm_base(region: str) -> str:
    return f"https://secretmanager.{region}.rep.googleapis.com/v1"


# ``resource_id`` rather than ``secret_id`` throughout: it is the secret's NAME, and the
# cleanup path below has to log it so an operator knows which one to remove by hand. A
# parameter named *secret* makes CodeQL's clear-text-logging query treat that name as
# the credential itself (py/clear-text-logging-sensitive-data). Renaming says what the
# value actually is instead of suppressing a query that is right to be suspicious. The
# credential is ``value``, which is never logged and never put in an error message.

def _write_regional_secret_sync(project: str, region: str, resource_id: str,
                                value: str) -> str:
    """Create (if absent) a REGIONAL secret and add ``value`` as a new version.
    Returns the full version resource name for ``passwordSecretVersion``.

    Synchronous; callers wrap in ``_to_thread``."""
    import base64

    s = _authed_session()
    base = _regional_sm_base(region)
    parent = f"{base}/projects/{project}/locations/{region}/secrets"

    r = s.post(f"{parent}?secretId={resource_id}", json={})
    # 409 is the secret already existing from an earlier onboarding of the same row --
    # expected on a re-register, and we add a new version below regardless.
    if not r.ok and r.status_code != 409:
        raise GCPError(
            f"could not create the regional secret {resource_id!r} in {region} "
            f"(HTTP {r.status_code}): {(r.text or '')[:300]}")

    payload = base64.b64encode(value.encode()).decode()
    vr = s.post(f"{parent}/{resource_id}:addVersion", json={"payload": {"data": payload}})
    if not vr.ok:
        # Deliberately no response body here: this is the one request that CARRIED the
        # credential, so echoing what came back is the wrong habit to build even though
        # Google does not mirror the payload.
        raise GCPError(
            f"could not add a version to the regional secret {resource_id!r} in "
            f"{region} (HTTP {vr.status_code})")
    return f"projects/{project}/locations/{region}/secrets/{resource_id}/versions/latest"


async def write_regional_secret(project: str, region: str, resource_id: str,
                                value: str) -> str:
    """Async wrapper for :func:`_write_regional_secret_sync`."""
    return await _to_thread(_write_regional_secret_sync, project, region, resource_id,
                            value)


def _delete_regional_secret_sync(project: str, region: str, resource_id: str) -> bool:
    """Best-effort delete of a regional secret. Returns whether it is gone.

    Never raises: this only ever runs in a cleanup path, where the credential having
    been *used* already matters more than the tidy-up, and a failure here must not
    mask the outcome of the statement it was staged for."""
    try:
        s = _authed_session()
        base = _regional_sm_base(region)
        r = s.delete(f"{base}/projects/{project}/locations/{region}/secrets/{resource_id}")
        if r.ok or r.status_code == 404:
            return True
        logger.warning("gcp: regional secret %s in %s not deleted (HTTP %s) — it holds an "
                       "admin credential, remove it by hand", resource_id, region,
                       r.status_code)
    except Exception as exc:  # noqa: BLE001
        logger.warning("gcp: regional secret %s in %s not deleted (%s) — it holds an "
                       "admin credential, remove it by hand", resource_id, region, exc)
    return False


async def delete_regional_secret(project: str, region: str, resource_id: str) -> bool:
    """Async wrapper for :func:`_delete_regional_secret_sync`."""
    return await _to_thread(_delete_regional_secret_sync, project, region, resource_id)


# ── Service-account keys, for Password Safe's SA: identity mode ───────────────
#
# The "GCP Cloud SQL {engine}" plugin's SA: mode carries a base64 service-account key in
# the FIRST segment of the functional account's password — the only mode open to a
# Resource Broker with no GCP identity of its own, and therefore the only one Cloud SQL
# SQL Server can use (see cloud_database_service._gcp_sa_key_segment).
#
# `keys.create` is the only way to obtain that material: a key's private half is returned
# exactly ONCE, in the create response, and no API reads it back afterwards. That is also
# why the delete below is not optional — an un-deleted key is a live credential that
# nothing else in the system is tracking.
#
# Plain REST on the authed session, like the regional-secret pair above:
# google-api-python-client is not a dependency here and this is two calls.

_IAM_V1 = "https://iam.googleapis.com/v1"


def _mint_service_account_key_sync(service_account_email: str) -> tuple:
    """Create a JSON key for ``service_account_email`` → ``(resource_name, material)``.

    ``material`` is ``privateKeyData`` verbatim, which the IAM API returns ALREADY
    base64-encoded — and base64-of-the-JSON-document is exactly the encoding the
    plugin's ``GcpKeyReader`` expects, so the key document is never decoded, never
    written to disk and never held in clear on this path. The caller still runs it
    through the same validator an operator-pasted key goes through; sharing one
    validator is what keeps the two sources from drifting.

    ``resource_name`` is ``projects/<p>/serviceAccounts/<email>/keys/<id>`` — the
    handle the delete takes, and the only part of this that is safe to log or persist.

    ``projects/-`` rather than a project id, deliberately: the rotator service account
    may live in a different project from the Cloud SQL instance being onboarded (a
    shared-identity project is a normal layout), and ``-`` resolves the account by email
    wherever it is. Synchronous; callers wrap in ``_to_thread``.
    """
    email = (service_account_email or "").strip()
    if not email:
        raise GCPError("no service account was named to mint a key for")
    s = _authed_session()
    r = s.post(f"{_IAM_V1}/projects/-/serviceAccounts/{email}/keys",
               json={"privateKeyType": "TYPE_GOOGLE_CREDENTIALS_FILE",
                     "keyAlgorithm": "KEY_ALG_RSA_2048"})
    if not r.ok:
        # 403 here is usually one of two things, and the operator cannot tell them apart
        # from the raw body: no roles/iam.serviceAccountKeyAdmin on the account, or the
        # org policy constraints/iam.disableServiceAccountKeyCreation. Name both.
        raise GCPError(
            f"could not create a service-account key for {email} (HTTP {r.status_code}): "
            f"{(r.text or '')[:300]}. The dashboard's own credentials need "
            f"roles/iam.serviceAccountKeyAdmin on that account, and the project must not "
            f"be under constraints/iam.disableServiceAccountKeyCreation")
    body = r.json() if (r.text or "").strip() else {}
    resource_name = str(body.get("name") or "")
    material = str(body.get("privateKeyData") or "")
    if not resource_name or not material:
        # No body here: this is the one response that CARRIED the credential.
        raise GCPError(
            f"the service-account key create for {email} returned HTTP {r.status_code} "
            f"with no name/privateKeyData, so no key can be confirmed to exist — check "
            f"for one on that account by hand before retrying")
    logger.info("gcp: minted service-account key %s for %s", resource_name, email)
    return resource_name, material


async def mint_service_account_key(service_account_email: str) -> tuple:
    """Async wrapper for :func:`_mint_service_account_key_sync`."""
    return await _to_thread(_mint_service_account_key_sync, service_account_email)


def _delete_service_account_key_sync(resource_name: str) -> bool:
    """Best-effort delete of a service-account key by resource name. Returns whether it
    is gone.

    Never raises: this only ever runs in a cleanup path, and a failure here must not
    mask the outcome of the teardown it is part of. It IS logged loudly, because what is
    left behind is a working credential for the account Password Safe rotates with."""
    try:
        s = _authed_session()
        r = s.delete(f"{_IAM_V1}/{resource_name}")
        if r.ok or r.status_code == 404:
            return True
        logger.warning("gcp: service-account key %s not deleted (HTTP %s) — it is a live "
                       "credential, remove it by hand", resource_name, r.status_code)
    except Exception as exc:  # noqa: BLE001
        logger.warning("gcp: service-account key %s not deleted (%s) — it is a live "
                       "credential, remove it by hand", resource_name, exc)
    return False


async def delete_service_account_key(resource_name: str) -> bool:
    """Async wrapper for :func:`_delete_service_account_key_sync`."""
    return await _to_thread(_delete_service_account_key_sync, resource_name)


# ── Inbound access to an instance the dashboard already launched ──────────────
# `ensure_rancher_firewall` / `ensure_portainer_firewall` above each hard-code their
# feature's ports and expect the LAUNCHER to have put the matching network tag on a new
# VM. This pair is the generic, after-the-fact case: an instance that already exists,
# opened on ports the caller names. It is what the SPIRE lab needs — the runbook's "cloud
# gate".
#
# **A GCE firewall rule cannot name an instance.** It selects by network tag, so opening
# a port here is two writes, not one: the tag goes on the instance and the rule targets
# the tag. That is why a rule created by hand in the console appears correct and does
# nothing — the tag is the half people miss.


def _instance_tag_for(rule_name: str, instance_name: str) -> str:
    """The network tag this rule targets.

    GCE tags allow lowercase letters, digits and hyphens, must start with a letter and
    are capped at 63 characters — a superset of neither the rule name nor an instance
    name, so both are sanitized rather than trusted.
    """
    raw = f"{rule_name}-{instance_name}".lower()
    cleaned = "".join(ch if (ch.isalnum() or ch == "-") else "-" for ch in raw)
    cleaned = cleaned.strip("-") or "dashboard-ingress"
    if not cleaned[0].isalpha():
        cleaned = f"t-{cleaned}"
    return cleaned[:63].rstrip("-")


def _ensure_instance_tag_sync(client, compute_v1, project_id: str, zone: str,
                              instance_name: str, tag: str) -> bool:
    """Add ``tag`` to the instance, preserving the others. True if it was added.

    Compute Engine requires the current tags fingerprint for optimistic concurrency, the
    same as a label edit — so this is a read-modify-write and never a blind set.
    """
    info = client.get(project=project_id, zone=zone, instance=instance_name)
    items = list(info.tags.items) if (info.tags and info.tags.items) else []
    if tag in items:
        return False
    items.append(tag)
    op = client.set_tags(
        project=project_id, zone=zone, instance=instance_name,
        tags_resource=compute_v1.Tags(
            items=items,
            fingerprint=info.tags.fingerprint if info.tags else None))
    op.result(timeout=60)
    return True


def _ensure_instance_inbound_rule_sync(project_id: str, zone: str, instance_name: str,
                                       rule_name: str, ports: list,
                                       source_cidrs: list) -> dict:
    """Converge one source-restricted INGRESS firewall rule for an existing instance.

    Fail-closed on an empty ``source_cidrs``: the rule is DELETED, which is what closes
    the port — a rule with no source ranges is rejected by the API. The instance's tag is
    deliberately LEFT in place. It grants nothing on its own once no rule targets it, and
    removing it is another read-modify-write against a fingerprint that a concurrent edit
    can invalidate — a teardown must not fail on tidying up.
    """
    _require_compute()
    from google.cloud import compute_v1
    from google.api_core.exceptions import NotFound

    creds = _gcp_creds()
    instances = compute_v1.InstancesClient(credentials=creds)
    firewalls = compute_v1.FirewallsClient(credentials=creds)
    tag = _instance_tag_for(rule_name, instance_name)
    fw_name = tag                                  # one rule per instance per feature

    if not source_cidrs:
        try:
            firewalls.delete(project=project_id, firewall=fw_name).result(timeout=60)
            logger.warning("firewall %r deleted — no allowed source CIDRs (tcp/%s is "
                           "closed on %s)", fw_name, ports, instance_name)
        except NotFound:
            pass
        return {"firewall": fw_name, "tag": tag, "opened": False, "created": False}

    info = instances.get(project=project_id, zone=zone, instance=instance_name)
    nics = list(info.network_interfaces or [])
    if not nics:
        raise GCPError(f"GCE instance {instance_name!r} has no network interface")
    network = nics[0].network

    tagged = _ensure_instance_tag_sync(instances, compute_v1, project_id, zone,
                                       instance_name, tag)

    fw = compute_v1.Firewall()
    fw.name = fw_name
    fw.network = network
    fw.direction = "INGRESS"
    fw.allowed = [compute_v1.Allowed(I_p_protocol="tcp",
                                     ports=[str(p) for p in ports])]
    fw.source_ranges = list(source_cidrs)
    fw.target_tags = [tag]
    fw.description = "vm-dashboard: source-restricted ingress to a lab service"

    try:
        firewalls.get(project=project_id, firewall=fw_name)
        firewalls.patch(project=project_id, firewall=fw_name,
                        firewall_resource=fw).result(timeout=60)
        created = False
    except NotFound:
        firewalls.insert(project=project_id, firewall_resource=fw).result(timeout=60)
        created = True
    logger.info("firewall %r %s (tcp %s, sources=%s, tag=%s, tag_added=%s)",
                fw_name, "created" if created else "updated", ports, source_cidrs,
                tag, tagged)
    return {"firewall": fw_name, "tag": tag, "opened": True, "created": created,
            "tag_added": tagged}


async def ensure_instance_inbound_rule(project_id: str, zone: str, instance_name: str, *,
                                       rule_name: str, ports: list,
                                       source_cidrs: list) -> dict:
    """Open (or close) ``ports`` inbound to an existing instance from ``source_cidrs``.

    Fail-closed: an empty ``source_cidrs`` deletes the rule and returns
    ``opened: False``. Callers key off that rather than off the absence of an error.
    """
    try:
        return await _to_thread(
            _ensure_instance_inbound_rule_sync, project_id, zone, instance_name,
            rule_name, list(ports), list(source_cidrs))
    except GCPError:
        raise
    except Exception as e:
        raise GCPError(
            f"Failed to apply inbound rule for instance {instance_name}: {e}") from e


async def instance_network(project_id: str, zone: str, instance_name: str) -> Optional[str]:
    """The VPC network self-link an instance's first NIC is on; None if it no longer
    exists. For the Config-Management route network backfill (route_network_backfill)."""
    _require_compute()

    def _sync():
        from google.api_core.exceptions import NotFound
        from google.cloud import compute_v1
        client = compute_v1.InstancesClient(credentials=_gcp_creds())
        try:
            info = client.get(project=project_id, zone=zone, instance=instance_name)
        except NotFound:
            return None
        nics = list(info.network_interfaces or [])
        return (getattr(nics[0], "network", "") or "") if nics else ""
    try:
        return await _to_thread(_sync)
    except Exception as e:  # noqa: BLE001 — named for the job's log
        raise GCPError(f"Could not read the network of {instance_name}: {e}") from e
