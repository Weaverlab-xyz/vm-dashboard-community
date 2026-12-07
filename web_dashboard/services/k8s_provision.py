"""Creating, powering and tearing down Terraform-provisioned Kubernetes clusters.

Split out of k8s_service.py: `create_cluster` and its job entry point
`run_provision_apply`, with what they need. That covers the per-cloud Terraform variables
(EKS, AKS, GKE and OKE, including the GKE private control-plane CIDR allocation), the
provision-form pickers (`provision_options`, `K8S_VERSIONS`, `K8S_NODE_TYPES`), the
kubeconfig assembled from the apply's outputs, the progress milestones read from
Terraform's log, and the rollback of a failed apply. Power (`start_power`, `run_power`),
decommission (`start_decommission`, `run_decommission`) and `delete_cluster` live here too.

Registering an existing cluster (`register_cluster`) and the config readers (`_cfg`,
`_cfg_list`) stay in k8s_service: they are shared, and tests replace `_cfg_list` there.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
import os
import uuid
from typing import Optional
from sqlalchemy.orm import Session

from . import region_catalog


# ── §1.1a: cluster provisioning (Terraform) ───────────────────────────────────
# A per-cloud terraform/k8s_cluster/<dir> module driven by the terraform.py
# subprocess wrapper with a per-job_id deploy dir — the exact shape
# cloud_database_service proved. AWS EKS first; GCP/Azure fan out later. The
# generated kubeconfig is stored via the same secrets-backend path
# register_cluster uses, and the row flips to ``registered`` so every downstream
# flow (manage / broker / secrets / delete) applies unchanged.

_REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
_CLUSTER_TEMPLATE_DIRS = {
    "aws": os.path.join(_REPO_ROOT, "terraform", "k8s_cluster", "aws_eks"),
    "azure": os.path.join(_REPO_ROOT, "terraform", "k8s_cluster", "azure_aks"),
    "gcp": os.path.join(_REPO_ROOT, "terraform", "k8s_cluster", "gcp_gke"),
    "oci": os.path.join(_REPO_ROOT, "terraform", "k8s_cluster", "oci_oke"),
}
_DEPLOYMENTS_DIR = os.path.join(_REPO_ROOT, "terraform", "deployments")
_PROVISION_IMPLEMENTED = ("aws", "azure", "gcp", "oci")


def _deploy_dir(job_id: str) -> str:
    return os.path.join(_DEPLOYMENTS_DIR, job_id)


def _cluster_template_dir(cloud: str) -> str:
    return _CLUSTER_TEMPLATE_DIRS[cloud]


def _eks_name(name: str) -> str:
    """A valid EKS cluster name from the dashboard cluster name: keep alnum + '-',
    ensure it starts alphanumeric, cap length."""
    slug = "".join(c if (c.isalnum() or c == "-") else "-" for c in (name or "")).strip("-")
    if not slug or not slug[0].isalnum():
        slug = "k8s-" + slug
    return slug[:100]


def create_cluster(db: Session, *, cloud: str, name: str, region: str,
                   created_by: str, workgroup: Optional[str] = None, **opts) -> dict:
    """Provision a new cluster with Terraform (the ``terraform/k8s_cluster/<cloud>``
    module), then store its kubeconfig and flip to ``registered`` (§1.1a).

    Synchronous record-keeping only — validate, insert a ``provisioning`` row + a
    ``k8s_provision`` Job, and return the Terraform variables the apply will use.
    Does **not** run Terraform — the API schedules :func:`run_provision_apply` as a
    background task. Mirrors ``cloud_database_service.provision``.

    ``workgroup`` is declared explicitly rather than left to ``**opts`` on purpose: opts
    is forwarded verbatim to :func:`_build_cluster_tf_variables`, and a workgroup is a
    dashboard-side visibility tag, not a Terraform input."""
    name = (name or "").strip()
    if not name:
        raise _az.K8sError("cluster name is required")
    if cloud not in _az.VALID_CLOUDS:
        raise _az.K8sError(f"unknown cloud {cloud!r} (expected one of {', '.join(_az.VALID_CLOUDS)})")
    if cloud not in _PROVISION_IMPLEMENTED:
        raise NotImplementedError(
            f"cluster provisioning for {cloud!r} is not supported "
            f"(implemented: {', '.join(_PROVISION_IMPLEMENTED)})"
        )
    if not (region or "").strip():
        raise _az.K8sError("region is required")
    if db.query(_az.K8sCluster).filter(_az.K8sCluster.name == name).first():
        raise _az.K8sError(f"a cluster named {name!r} is already registered")

    wg = _az._canonical_workgroup(workgroup)

    cluster_id = str(uuid.uuid4())
    from . import expiry_policy
    row = _az.K8sCluster(
        id=cluster_id, cloud=cloud, name=name, status="provisioning",
        source="provisioned", region=region, created_by=created_by,
        workgroup=wg,
        # Auto-delete timer from the global default; None (no timer) unless the feature
        # is on AND a default is configured. Only this PROVISION path stamps one —
        # register_cluster deliberately does not, since deleting a registered cluster
        # only drops the dashboard's record. See expiry_policy.default_expiry_for_kind.
        # The workgroup is passed because an exempt workgroup must not be stamped at all,
        # not merely skipped later by the sweeper.
        expires_at=expiry_policy.default_expiry_for_kind(
            "k8s", source="provisioned", workgroup=wg),
    )
    db.add(row)
    db.commit()

    # Build the -var set BEFORE creating the job so it can be embedded in the job
    # metadata atomically. The apply runs in a separate process (the dedicated job
    # runner) that polls for pending jobs. If the job were committed without
    # tf_variables and patched in by a follow-up call, the runner could claim it in
    # that gap and dispatch with no tf_variables → KeyError('tf_variables'). k8s
    # tf_variables carry no secrets, so embedding them at create time is safe.
    tf_variables = _build_cluster_tf_variables(
        cloud=cloud, cluster_id=cluster_id, name=name, region=region, opts=opts, db=db)

    from . import job_service
    meta = {"cluster_id": cluster_id, "cloud": cloud, "name": name,
            "region": region, "tf_variables": tf_variables}
    # The Password Safe token-registration opt-in rides the job metadata (not
    # tf_variables — it is a post-provision step, not a module input). None means
    # "use the configured default", resolved at chain time so a Settings change
    # between enqueue and apply is honored.
    if opts.get("register_token_in_passwordsafe") is not None:
        meta["register_token_in_passwordsafe"] = bool(opts["register_token_in_passwordsafe"])
    job = job_service.create_job(
        db, job_type="k8s_provision", created_by=created_by, metadata=meta,
        workgroup=wg,
    )
    row.deploy_job_id = job.id
    db.commit()

    _az.logger.info("k8s provision record cluster_id=%s cloud=%s name=%s job_id=%s",
                cluster_id, cloud, name, job.id)
    return {"ok": True, "cluster_id": cluster_id, "job_id": job.id, "tf_variables": tf_variables}


def _gke_name(name: str) -> str:
    """A valid GKE cluster name: lowercase alnum + '-', start alphanumeric, no
    trailing '-', cap 40 (GKE's limit)."""
    return _eks_name(name).lower()[:40].rstrip("-") or "k8s-cluster"


# ── Provision-form pickers (§1.1a): curated per-cloud static lists ─────────────
# Strict-select sources for the provision modal (mirrors aws_service's curated
# DB_INSTANCE_CLASSES — there's no live EKS-version/instance-type discovery API).
# provision_options() always merges the configured value in + first, so a strict
# select can't exclude it.
K8S_VERSIONS = {
    "aws":   ["1.36", "1.35", "1.34", "1.33"],
    "azure": ["1.36", "1.35", "1.34", "1.33"],
    "gcp":   ["1.36", "1.35", "1.34", "1.33"],
    # OKE uses the v-prefixed patch format, and it *does* have a live version API —
    # provision_options() reads it (oci_service.oke_cluster_versions) and only falls
    # back to this list when OCI is unconfigured/unreachable. OKE rejects retired
    # versions outright, so keep this in step with `oci ce cluster-options get`.
    "oci":   ["v1.36.1", "v1.35.2", "v1.34.2", "v1.33.1"],
}
K8S_NODE_TYPES = {
    "aws":   ["t3.small", "t3.medium", "t3.large", "t3.xlarge",
              "m5.large", "m5.xlarge", "c5.large", "c5.xlarge"],
    "azure": ["Standard_B2s", "Standard_B2ms", "Standard_D2s_v3",
              "Standard_D4s_v3", "Standard_DS2_v2"],
    "gcp":   ["e2-small", "e2-medium", "e2-standard-2", "e2-standard-4",
              "n2-standard-2", "n2-standard-4"],
    # A1.Flex (Always-Free Ampere) first; the flex shapes take an OCPU/memory config.
    # As with the versions above, OKE has a live shape API — provision_options()
    # reads it (oci_service.oke_node_pool_shapes) and only falls back to this list
    # when OCI is unconfigured/unreachable. OKE accepts only a SUBSET of OCI's
    # compute shapes and the subset differs by region and tenancy, so keep every
    # entry here one OKE actually offers (`oci ce node-pool-options get`):
    # E4.Flex sat in this list unsupported and killed provisions ~10 minutes in, at
    # node-pool creation, with the VCN and cluster already built.
    "oci":   ["VM.Standard.A1.Flex", "VM.Standard.A2.Flex", "VM.Standard.E5.Flex"],
}
# Region lists come from the shared services/region_catalog (region_ids per cloud);
# the K8s-specific version + node-size catalogs stay here.


def _with_configured_first(values: list, configured: str) -> list:
    """Return ``values`` with ``configured`` guaranteed present and first
    (order-preserving, de-duplicated). Empty ``configured`` → ``values`` unchanged.
    Keeps a strict ``<select>`` from ever excluding the configured/sandbox value."""
    seen, out = set(), []
    for v in [configured, *values]:
        v = (v or "").strip()
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


# ── GKE private control-plane (master) CIDR allocation ───────────────────────
# A private GKE cluster reserves a /28 for its control plane, and GCP enforces
# that range as unique across the whole VPC the cluster touches: it materializes
# as a system-managed `gke-<cluster>-<hash>-pe-subnet` subnetwork, and subnet
# ranges may not overlap ANYWHERE in the network, other regions included. One
# hard-coded module default therefore only ever works for the first cluster —
# co-located clusters all sit in the shared sandbox VPC, and self-contained ones
# export their subnet routes into it over the peering — so the second cluster
# dies ~40s into the apply with
#   Conflicting IP cidr range: Invalid IPCidrRange: 172.16.8.0/28 conflicts with
#   existing subnetwork 'gke-<other>-pe-subnet' in region '<other-region>'
# Hence a distinct /28 per cluster, carved from a base block the sandbox never
# uses (its subnets live in 10.x — see scripts/sandbox/*/setup-gcp*).
# NB the pe-subnet GCP blames is invisible to `subnetworks.list`, so a range in
# use is discoverable only from the owning cluster's masterIpv4CidrBlock — and a
# cluster left in ERROR by a failed apply still holds its range.
_GKE_MASTER_CIDR_BASE = "172.16.0.0/16"
_GKE_MASTER_PREFIX = 28
# What the module defaulted to before per-cluster allocation: a cluster the
# dashboard provisioned back then holds this range with nothing recorded.
_GKE_LEGACY_MASTER_CIDR = "172.16.8.0/28"


def _gke_recorded_master_cidrs(db: Optional[Session]) -> set:
    """The control-plane /28 held by every GKE cluster this dashboard still owns,
    read back from each cluster's provisioning Job (``tf_variables.master_cidr``).
    A cluster provisioned before per-cluster allocation recorded nothing but still
    holds the module's old default, so count that. Registered (not provisioned)
    clusters contribute nothing — their range is unknown here, and the live scan
    in :func:`gcp_service.reserved_cidrs` covers them. Empty when ``db`` is None."""
    out: set = set()
    if db is None:
        return out
    try:
        rows = db.query(_az.K8sCluster).filter(_az.K8sCluster.cloud == "gcp").all()
        metas: dict = {}
        job_ids = [r.deploy_job_id for r in rows if r.deploy_job_id]
        if job_ids:
            for job in db.query(_az.Job).filter(_az.Job.id.in_(job_ids)).all():
                metas[job.id] = (job.metadata_dict or {}).get("tf_variables") or {}
        for row in rows:
            recorded = str(metas.get(row.deploy_job_id or "", {}).get("master_cidr") or "").strip()
            if recorded:
                out.add(recorded)
            elif row.source == "provisioned":
                out.add(_GKE_LEGACY_MASTER_CIDR)
    except Exception as exc:
        _az.logger.warning("GKE master-CIDR: could not read the recorded ranges (%s)", exc)
    return out


def _gke_master_cidr(db: Optional[Session], *, project: str) -> str:
    """Allocate a free /28 for a new GKE cluster's private control plane — the
    lowest slot in ``gcp_gke_master_cidr_base`` that overlaps neither a range this
    dashboard already handed out nor anything live in the project."""
    import ipaddress
    configured = _az._cfg("gcp_gke_master_cidr_base", _GKE_MASTER_CIDR_BASE)
    try:
        base = ipaddress.ip_network(configured, strict=False)
        if base.prefixlen > _GKE_MASTER_PREFIX:
            raise ValueError(f"must be /{_GKE_MASTER_PREFIX} or wider")
    except ValueError as exc:
        _az.logger.warning("gcp_gke_master_cidr_base %r is unusable (%s) — using %s",
                       configured, exc, _GKE_MASTER_CIDR_BASE)
        base = ipaddress.ip_network(_GKE_MASTER_CIDR_BASE)

    taken = _gke_recorded_master_cidrs(db)
    if project:
        try:
            from . import gcp_service
            taken |= gcp_service.reserved_cidrs(project)
        except Exception as exc:
            # Non-fatal: the recorded ranges alone still separate our own clusters.
            _az.logger.warning("GKE master-CIDR: live range scan failed (%s)", exc)
    taken_nets = []
    for cidr in taken:
        try:
            taken_nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            continue

    for candidate in base.subnets(new_prefix=_GKE_MASTER_PREFIX):
        if not any(candidate.overlaps(net) for net in taken_nets):
            _az.logger.info("GKE master-CIDR: allocated %s from %s (%d range(s) in use)",
                        candidate, base, len(taken_nets))
            return str(candidate)
    raise _az.K8sError(
        f"no free /{_GKE_MASTER_PREFIX} left in {base} for the GKE control plane — "
        f"widen gcp_gke_master_cidr_base or decommission an unused cluster")


def _build_cluster_tf_variables(*, cloud: str, cluster_id: str, name: str,
                                region: str, opts: dict,
                                db: Optional[Session] = None) -> dict:
    """The Terraform ``-var`` set for the cluster module (aws EKS / azure AKS /
    gcp GKE).

    All three clouds' modules create their own network (self-contained VPC +
    egress). The AWS module additionally peers its VPC back to the sandbox VPC
    (``aws_vpc_id`` / ``aws_vpc_cidr`` / ``aws_private_route_table_id``) and opens
    the DB/VM SGs for direct management-plane access. k8s version + node size
    fall back to config then the module defaults; ``node_instance_type`` maps to
    the per-cloud node-size var (EKS instance type / AKS vm_size / GKE machine
    type).

    ``db`` is only needed by the GKE control-plane CIDR allocator (which reads the
    ranges already handed out); without it that allocation starts from an empty
    ledger, so pass it on any path that provisions."""
    _tags = {"managed-by": "vm-dashboard", "k8s-cluster-id": cluster_id}
    if cloud == "aws":
        tf = {
            "region": region,
            "cluster_name": _eks_name(f"k8s-{name}"),
            "tags": {"managed-by": "vm-dashboard", "k8s-cluster-id": cluster_id},
        }
        # The EKS module builds its own VPC / subnets / NAT-instance egress
        # (self-contained, like AKS/GKE). Optional per-cluster VPC CIDR override so
        # concurrent peered clusters don't overlap (each needs a distinct block).
        vpc_cidr = opts.get("vpc_cidr") or _az._cfg("aws_eks_vpc_cidr")
        if vpc_cidr:
            tf["vpc_cidr"] = vpc_cidr
        version = opts.get("k8s_version") or _az._cfg("aws_eks_k8s_version")
        if version:
            tf["k8s_version"] = version
        node_type = opts.get("node_instance_type") or _az._cfg("aws_eks_node_instance_type")
        if node_type:
            tf["node_instance_type"] = node_type
        if opts.get("node_count"):
            tf["node_desired"] = int(opts["node_count"])
        # EBS CSI driver (dynamic PVCs) — opt-in; the module default is OFF (most
        # demo/federation clusters have no storage workloads + it's the slowest,
        # most failure-prone provision step). The node launch template raises the
        # IMDS hop limit so the driver's controller can fetch node-role creds when
        # it IS enabled (e.g. a Rancher management plane).
        if opts.get("enable_ebs_csi"):
            tf["enable_ebs_csi"] = True
        # Peer the cluster's own VPC back to the sandbox VPC so an in-cluster agent
        # can reach the private VMs/DBs directly (Entitle/PRA also brokers access
        # without this). Only when the sandbox emitted its VPC id + return RT.
        sandbox_vpc = _az._cfg("aws_vpc_id")
        if sandbox_vpc:
            tf["sandbox_vpc_id"] = sandbox_vpc
            tf["sandbox_vpc_cidr"] = _az._cfg("aws_vpc_cidr")
            tf["sandbox_private_route_table_id"] = _az._cfg("aws_private_route_table_id")
            db_sg = _az._cfg("aws_db_security_group_id")
            if db_sg:
                tf["db_security_group_id"] = db_sg
            vm_sg = _az._cfg("aws_default_security_group_id")
            if vm_sg:
                tf["vm_security_group_id"] = vm_sg
        return tf

    if cloud == "azure":
        # Deploy into the dashboard's configured resource group (region-resolved,
        # exactly like VMs / containers / VDI desktops) instead of letting the
        # module create a dedicated '<cluster>-rg'. The dashboard's service
        # principal is typically scoped to that existing RG, not the whole
        # subscription, so creating a fresh RG fails with
        #   403 AuthorizationFailed on Microsoft.Resources/.../resourcegroups/read.
        # Passing resource_group_name flips the module's RG count to 0 (uses the
        # existing RG); the cluster's VNet/subnet are still self-contained inside it.
        from .region_config import resolve_azure_region
        _arc = resolve_azure_region(region) or {}
        rg = _arc.get("resource_group") or "vm-cli-rg"
        tf = {
            "location": region,
            "cluster_name": _eks_name(f"k8s-{name}"),
            "resource_group_name": rg,
            "tags": _tags,
        }
        version = opts.get("k8s_version") or _az._cfg("azure_aks_k8s_version")
        if version:
            tf["k8s_version"] = version
        vm_size = opts.get("node_instance_type") or _az._cfg("azure_aks_node_vm_size")
        if vm_size:
            tf["vm_size"] = vm_size
        if opts.get("node_count"):
            tf["node_count"] = int(opts["node_count"])
        cidrs = opts.get("authorized_cidrs") or _az._cfg_list("azure_aks_authorized_cidrs")
        if cidrs:
            tf["authorized_ip_ranges"] = cidrs
        # Entitle agent workload identity + per-cluster Key Vault (azure_secret_manager):
        # the module derives the Key Vault name from cluster_id and sets the federated
        # credential subject from the namespace/SA — which must match the agent install
        # (setup_entitle_agent). cluster_id is passed on destroy too (row.id), so the
        # vault name stays stable.
        tf["cluster_id"] = cluster_id
        # With the everyday credential federated, the apply runs as the Workload
        # Credentials provisioning app; the request path, which drives the k8s pages,
        # needs cluster admin too. Config-backed, so destroy keeps the same set.
        # The same test as workload_credential_lease.everyday_from_federation, read
        # directly: this builder stays free of the lease module's database imports.
        everyday = _az._cfg("azure_everyday_principal_id")
        federated = (_az._cfg("wlc_azure_everyday_source") or "").strip().lower() == "federation"
        if everyday and federated:
            tf["extra_admin_principal_ids"] = [everyday]
        tf["agent_namespace"] = _az._cfg("entitle_agent_namespace", "entitle")
        tf["agent_service_account"] = _az._cfg("entitle_agent_service_account", "entitle-agent-sa")
        # Peer the AKS VNet back to the sandbox VNet so an in-cluster agent (Entitle
        # SSH ephemeral) can reach the private lab VMs — Azure parity with the aws/gcp
        # branches above. Prefer an explicit azure_vnet_id; else derive it from the
        # region-resolved vm-subnet id (…/virtualNetworks/<vnet>/subnets/<subnet>).
        # `_arc` is region-resolved (per-region entry → flat key fallback), so a
        # non-default-region cluster peers to THAT region's VNet; it's config-backed
        # so it also flows through the destroy path (opts={}). No NSG rule is needed —
        # the sandbox vm-subnet's VirtualNetwork-tag rule covers peered space.
        sandbox_vnet_id = _az._cfg("azure_vnet_id")
        if not sandbox_vnet_id:
            subnet_id = _arc.get("default_subnet_id") or ""
            if "/subnets/" in subnet_id:
                sandbox_vnet_id = subnet_id.split("/subnets/")[0]
        if sandbox_vnet_id:
            tf["sandbox_vnet_id"] = sandbox_vnet_id
            tf["sandbox_vnet_name"] = _az._cfg("azure_vnet_name") or sandbox_vnet_id.rsplit("/", 1)[-1]
            tf["sandbox_vnet_rg"] = _arc.get("vnet_resource_group") or ""
        return tf

    if cloud == "gcp":
        project = _az._cfg("gcp_project") or _az._cfg("gcp_project_id")
        if not project:
            raise _az.K8sError("gcp_project is not configured — GKE provisioning needs a project id")
        tf = {
            "project": project,
            "region": region,
            "cluster_name": _gke_name(f"k8s-{name}"),
            "tags": _tags,
        }
        # Zone: an explicit form value wins, else the region-config zone (Settings →
        # Multi-region / gcp_region.<region>.zone; flat gcp_zone for the default
        # region). The config fallback only applies when the zone actually sits in
        # the target region — resolve_region falls back to the flat gcp_zone for
        # regions without an entry, and leaking the default region's zone would
        # provision cross-region. Left blank, the module picks the region's first
        # available zone (NOT "<region>-a": us-east1/europe-west1 have no -a zone,
        # and GKE reports a nonexistent zone as a misleading 403
        # LOCATION_POLICY_VIOLATED "Permission denied on 'locations/…'").
        from .region_config import resolve_region
        _grc = resolve_region("gcp", region) or {}
        zone = str(opts.get("zone") or "").strip()
        if not zone:
            rc_zone = (_grc.get("zone") or "").strip()
            if rc_zone.startswith(f"{region}-"):
                zone = rc_zone
        if zone:
            tf["zone"] = zone
        version = opts.get("k8s_version") or _az._cfg("gcp_gke_k8s_version")
        if version:
            tf["k8s_version"] = version
        machine = opts.get("node_instance_type") or _az._cfg("gcp_gke_machine_type")
        if machine:
            tf["machine_type"] = machine
        if opts.get("node_count"):
            tf["node_count"] = int(opts["node_count"])
        cidrs = opts.get("authorized_cidrs") or _az._cfg_list("gcp_gke_authorized_cidrs")
        if cidrs:
            tf["authorized_cidrs"] = cidrs
        # A distinct /28 for the private control plane — the module default only
        # fits one cluster per VPC (see _gke_master_cidr). The destroy path passes
        # the recorded value through opts so its -var set matches the apply's.
        tf["master_cidr"] = opts.get("master_cidr") or _gke_master_cidr(db, project=project)
        # Reach the private lab resources from an in-cluster agent. Two modes,
        # region-resolved (per-region entry → flat gcp_* fallback) so they also flow
        # through the destroy path (opts={}):
        #   1. CO-LOCATION (preferred, gcp_k8s_subnetwork set): provision the cluster
        #      DIRECTLY in the sandbox VPC. Its nodes then reach BOTH the lab VMs
        #      (intra-VPC) AND the Cloud SQL private IP — the sandbox VPC owns the
        #      servicenetworking/PSA peering, and GCP peering is non-transitive so a
        #      separate cluster VPC never could. ip-masq (applied at agent install)
        #      SNATs pod→Cloud SQL to the node IP.
        #   2. PEERING (fallback, gcp_k8s_subnetwork blank): self-contained VPC peered
        #      to the sandbox VPC — reaches lab VMs (SSH) only; DB JIT stays on the PRA
        #      tunnel. GCP parity with the aws_eks sandbox_vpc peering.
        # (_grc is resolved above, alongside the zone.)
        sandbox_net = _grc.get("network") or ""
        k8s_subnet = _grc.get("k8s_subnetwork") or ""
        if k8s_subnet and sandbox_net and sandbox_net != "default":
            tf["existing_network"] = sandbox_net
            tf["existing_subnetwork"] = k8s_subnet
            tf["pods_range_name"] = _grc.get("k8s_pods_range") or "gke-pods"
            tf["services_range_name"] = _grc.get("k8s_services_range") or "gke-services"
            node_tag = _grc.get("k8s_node_tag") or ""
            if node_tag:
                tf["node_network_tags"] = [node_tag]
            nat_ip = _az._cfg("gcp_nat_ip")
            if nat_ip:
                tf["nat_public_ip"] = nat_ip
        elif sandbox_net and sandbox_net != "default":
            tf["sandbox_network"] = sandbox_net
            vm_tags = [t.strip() for t in (_grc.get("default_network_tag") or "").split(",") if t.strip()]
            if vm_tags:
                tf["sandbox_vm_target_tags"] = vm_tags
        return tf

    if cloud == "oci":
        # OKE (BASIC cluster = free control plane) in a self-contained VCN. The
        # compartment comes from config; the node pool defaults to a single
        # Always-Free A1.Flex node (2 OCPU / 12 GB — the whole free Ampere budget).
        tf = {
            "compartment_ocid": _az._cfg("oci_compartment_ocid") or _az._cfg("oci_tenancy_ocid"),
            "cluster_name": _gke_name(f"k8s-{name}"),   # OKE names: <=63, DNS-ish; reuse the GKE sanitizer
            "tags": _tags,
        }
        # The provision form reuses the shared `vpc_cidr` request field for the VCN
        # CIDR (it shows as "Cluster VCN CIDR" for oci) — there is no separate
        # `vcn_cidr` request field.
        vcn_cidr = opts.get("vpc_cidr") or _az._cfg("oci_oke_vcn_cidr")
        if vcn_cidr:
            tf["vcn_cidr"] = vcn_cidr
        version = opts.get("k8s_version") or _az._cfg("oci_oke_k8s_version")
        if version:
            tf["k8s_version"] = version
        shape = opts.get("node_instance_type") or _az._cfg("oci_oke_node_shape")
        if shape:
            tf["node_shape"] = shape
        if opts.get("node_ocpus"):
            tf["node_ocpus"] = int(opts["node_ocpus"])
        if opts.get("node_memory_gbs"):
            tf["node_memory_gbs"] = int(opts["node_memory_gbs"])
        if opts.get("node_count"):
            tf["node_count"] = int(opts["node_count"])
        if opts.get("node_image_id"):
            tf["node_image_id"] = opts["node_image_id"]
        return tf

    raise NotImplementedError(f"{cloud} cluster Terraform variables not implemented")


async def provision_options(cloud: str, region: str = "") -> dict:
    """Assemble the provision-form pickers for one cloud (region-scoped). Curated
    static lists for regions / node sizes / k8s versions (the configured value is
    merged in + first). Every cloud's module builds its own network, so there is no
    subnet override on any cloud — ``subnets`` / ``configured_subnet_ids`` are always
    empty (kept for response-shape compatibility). Raises K8sError on an unknown
    cloud."""
    cloud = (cloud or "aws").strip().lower()
    if cloud not in _PROVISION_IMPLEMENTED:
        raise _az.K8sError(f"unknown cloud {cloud!r} (expected one of {', '.join(_PROVISION_IMPLEMENTED)})")

    cfg_region = region_catalog.default_region_key(cloud)
    cfg_node = {"aws": "aws_eks_node_instance_type", "azure": "azure_aks_node_vm_size",
                "gcp": "gcp_gke_machine_type", "oci": "oci_oke_node_shape"}[cloud]
    cfg_ver = {"aws": "aws_eks_k8s_version", "azure": "azure_aks_k8s_version",
               "gcp": "gcp_gke_k8s_version", "oci": "oci_oke_k8s_version"}[cloud]

    configured_region = _az._cfg(cfg_region)
    region = (region or "").strip() or configured_region
    # configured region first, then the just-picked region, then the curated set.
    regions = _with_configured_first(
        _with_configured_first(region_catalog.region_ids(cloud), region), configured_region)

    versions = K8S_VERSIONS[cloud]
    node_types = K8S_NODE_TYPES[cloud]
    if cloud == "oci":
        # OKE is the one cloud here with live version- AND shape-discovery APIs, and
        # the one that hard-rejects both: a retired version 400s at CreateCluster,
        # and a shape outside OKE's subset of OCI's compute shapes fails at
        # node-pool creation — ~10 minutes into the apply, with the VCN and cluster
        # already built. Both lists also rot on their own schedule (OKE retires
        # versions; the shape subset differs by region and tenancy), so read them
        # live and fall back to the curated lists when OCI is unconfigured or
        # unreachable so the modal still opens. No region argument on either: every
        # OKE cluster lands in the configured oci_region regardless of the region
        # picked here, so the SDK's own config region is the right one.
        from . import oci_service
        try:
            live = await oci_service.oke_cluster_versions()
            if live:
                versions = live
        except Exception as exc:  # noqa: BLE001 — never block the form on OCI
            _az.logger.warning("OKE version discovery failed; using the curated list: %s", exc)
        try:
            live_shapes = await oci_service.oke_node_pool_shapes()
            if live_shapes:
                node_types = live_shapes
        except Exception as exc:  # noqa: BLE001 — never block the form on OCI
            _az.logger.warning("OKE shape discovery failed; using the curated list: %s", exc)

    out = {
        "cloud": cloud,
        "region": region,
        "regions": regions,
        # Discovery for the pickers only. Nothing validates a submitted shape or
        # version against these, deliberately: they are scoped to one region and
        # tenancy, and a hard gate would reject a value valid in another region.
        "node_instance_types": _with_configured_first(node_types, _az._cfg(cfg_node)),
        "k8s_versions": _with_configured_first(versions, _az._cfg(cfg_ver)),
        "subnets": [],
        "configured_subnet_ids": [],
    }
    # Every cloud module builds its own network now (EKS self-contained + peered),
    # so no per-cloud subnet options are served.
    return out


def _assemble_eks_kubeconfig(*, cluster_name: str, endpoint: str, ca_b64: str,
                             region: str) -> str:
    """An exec-based kubeconfig for an EKS cluster: API server + inline CA + an
    ``aws eks get-token`` exec block. The CA is inline so the PRA tunnel's
    ``_parse_ca_cert`` works; auth is via the exec plugin. The transient
    kubectl/helm runner can't run the ``aws`` plugin, so ``_runner_kubeconfig``
    swaps in a server-minted bearer token (``aws_service.eks_get_token``) for
    runner use."""
    cfg = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{
            "name": cluster_name,
            "cluster": {"server": endpoint, "certificate-authority-data": ca_b64},
        }],
        "contexts": [{
            "name": cluster_name,
            "context": {"cluster": cluster_name, "user": cluster_name},
        }],
        "current-context": cluster_name,
        "users": [{
            "name": cluster_name,
            "user": {"exec": {
                "apiVersion": "client.authentication.k8s.io/v1beta1",
                "command": "aws",
                "args": ["eks", "get-token", "--cluster-name", cluster_name,
                         "--region", region],
            }},
        }],
    }
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


def _exec_kubeconfig(*, cluster_name: str, endpoint: str, ca_b64: str,
                     command: str, args: list) -> str:
    """A kubeconfig whose user auths via an exec plugin. The exec block is only a
    marker for the runner — ``_runner_kubeconfig`` recognises ``command`` (aws /
    kubelogin / gke-gcloud-auth-plugin) and swaps it for a server-minted bearer
    token, so the plugin binary never has to exist in the throwaway container."""
    cfg = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [{
            "name": cluster_name,
            "cluster": {"server": endpoint, "certificate-authority-data": ca_b64},
        }],
        "contexts": [{
            "name": cluster_name,
            "context": {"cluster": cluster_name, "user": cluster_name},
        }],
        "current-context": cluster_name,
        "users": [{
            "name": cluster_name,
            "user": {"exec": {
                "apiVersion": "client.authentication.k8s.io/v1beta1",
                "command": command,
                "args": args,
            }},
        }],
    }
    return _az.yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)


def _assemble_aks_kubeconfig(*, cluster_name: str, endpoint: str, ca_b64: str) -> str:
    """An exec (``kubelogin``) kubeconfig for an AKS cluster. The runner swaps the
    exec for a server-minted AAD token (``azure_service.aks_get_token``)."""
    from . import azure_service
    return _exec_kubeconfig(
        cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64,
        command="kubelogin",
        args=["get-token", "--server-id", azure_service.AKS_AAD_SERVER_APP_ID, "--login", "spn"])


def _assemble_gke_kubeconfig(*, cluster_name: str, endpoint: str, ca_b64: str) -> str:
    """An exec (``gke-gcloud-auth-plugin``) kubeconfig for a GKE cluster. The runner
    swaps the exec for a server-minted OAuth token (``gcp_service.gke_get_token``)."""
    return _exec_kubeconfig(
        cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64,
        command="gke-gcloud-auth-plugin", args=[])


def _assemble_oke_kubeconfig(*, cluster_name: str, endpoint: str, ca_b64: str,
                             cluster_ocid: str, region: str) -> str:
    """An exec (``oci ce cluster generate-token``) kubeconfig for an OKE cluster.
    The runner swaps the exec for a server-minted OKE token
    (``oci_service.oke_get_token``)."""
    return _exec_kubeconfig(
        cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64,
        command="oci",
        args=["ce", "cluster", "generate-token", "--cluster-id", cluster_ocid,
              "--region", region])


def _assemble_cluster_kubeconfig(*, cloud: str, cluster_name: str, endpoint: str,
                                 ca_b64: str, region: str, cluster_ocid: str = "") -> str:
    """Pick the per-cloud kubeconfig assembler for a freshly provisioned cluster."""
    if cloud == "azure":
        return _assemble_aks_kubeconfig(cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64)
    if cloud == "gcp":
        return _assemble_gke_kubeconfig(cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64)
    if cloud == "oci":
        return _assemble_oke_kubeconfig(
            cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64,
            cluster_ocid=cluster_ocid, region=region)
    return _assemble_eks_kubeconfig(
        cluster_name=cluster_name, endpoint=endpoint, ca_b64=ca_b64, region=region)


# Terraform line → (progress_pct, message) milestones for the job's progress bar.
# Needles are full ``resource: action`` phrases so a provision stream and a
# decommission stream never cross-match. pct is applied with max() so progress is
# monotonic; unmatched (plain) lines keep the current pct/msg.
_MILESTONES = [
    ("initializing the backend",                  10, "Initializing Terraform…"),
    ("terraform has been successfully initialized", 12, "Initialized; planning…"),
    ("plan:",                                     18, "Planning…"),
    # provision — the EKS control plane is the long pole (~10 min)
    ("aws_eks_cluster.this: creating",            35, "Creating the EKS control plane (~10 min)…"),
    ("aws_eks_cluster.this: still creating",      45, "Creating the EKS control plane (~10 min)…"),
    ("aws_eks_cluster.this: creation complete",   78, "Control plane ready; creating the node group…"),
    ("aws_eks_node_group.this: creating",         85, "Creating the node group…"),
    ("aws_eks_node_group.this: still creating",   88, "Creating the node group…"),
    ("aws_eks_node_group.this: creation complete", 95, "Node group ready; finalizing…"),
    # decommission
    ("aws_eks_node_group.this: destroying",       25, "Destroying the node group…"),
    ("aws_eks_node_group.this: still destroying", 35, "Destroying the node group…"),
    ("aws_eks_cluster.this: destroying",          45, "Destroying the EKS control plane…"),
    ("aws_eks_cluster.this: still destroying",    60, "Destroying the EKS control plane…"),
    ("aws_eks_cluster.this: destruction complete", 90, "Cleaning up IAM roles…"),
    # provision — Azure AKS (control plane is the long pole)
    ("azurerm_kubernetes_cluster.this: creating",            35, "Creating the AKS cluster (~5-10 min)…"),
    ("azurerm_kubernetes_cluster.this: still creating",      55, "Creating the AKS cluster (~5-10 min)…"),
    ("azurerm_kubernetes_cluster.this: creation complete",   90, "AKS cluster ready; finalizing…"),
    ("azurerm_kubernetes_cluster.this: destroying",          40, "Destroying the AKS cluster…"),
    ("azurerm_kubernetes_cluster.this: still destroying",    60, "Destroying the AKS cluster…"),
    ("azurerm_kubernetes_cluster.this: destruction complete", 88, "Cleaning up the resource group…"),
    # provision — GCP GKE (cluster, then node pool)
    ("google_container_cluster.this: creating",              30, "Creating the GKE cluster (~5-10 min)…"),
    ("google_container_cluster.this: still creating",        45, "Creating the GKE cluster (~5-10 min)…"),
    ("google_container_cluster.this: creation complete",     75, "Cluster ready; creating the node pool…"),
    ("google_container_node_pool.this: creating",            82, "Creating the node pool…"),
    ("google_container_node_pool.this: still creating",      88, "Creating the node pool…"),
    ("google_container_node_pool.this: creation complete",   95, "Node pool ready; finalizing…"),
    ("google_container_node_pool.this: destroying",          25, "Destroying the node pool…"),
    ("google_container_cluster.this: destroying",            45, "Destroying the GKE cluster…"),
    ("google_container_cluster.this: still destroying",      60, "Destroying the GKE cluster…"),
    ("google_container_cluster.this: destruction complete",  88, "Cleaning up the VPC + NAT…"),
    # provision — OCI OKE (cluster, then node pool)
    ("oci_containerengine_cluster.this: creating",           30, "Creating the OKE cluster (~5-10 min)…"),
    ("oci_containerengine_cluster.this: still creating",     45, "Creating the OKE cluster (~5-10 min)…"),
    ("oci_containerengine_cluster.this: creation complete",  75, "Cluster ready; creating the node pool…"),
    ("oci_containerengine_node_pool.this: creating",         82, "Creating the node pool…"),
    ("oci_containerengine_node_pool.this: still creating",   88, "Creating the node pool…"),
    ("oci_containerengine_node_pool.this: creation complete", 95, "Node pool ready; finalizing…"),
    ("oci_containerengine_node_pool.this: destroying",       25, "Destroying the node pool…"),
    ("oci_containerengine_cluster.this: destroying",         45, "Destroying the OKE cluster…"),
    ("oci_containerengine_cluster.this: still destroying",   60, "Destroying the OKE cluster…"),
    ("oci_containerengine_cluster.this: destruction complete", 88, "Cleaning up the VCN + NAT…"),
]


def _tf_milestone(line: str, cur_pct: int, cur_msg: str) -> tuple:
    """Map a terraform line to (pct, message); plain lines keep the current pair."""
    low = line.lower()
    for needle, pct, msg in _MILESTONES:
        if needle in low:
            return max(cur_pct, pct), msg
    return cur_pct, cur_msg


async def _rollback_failed_provision(*, cluster_id: str, job_id: str, cloud: str,
                                     tf_variables: dict) -> str:
    """Best-effort ``terraform destroy`` of a provision that died part-way through.
    Returns a note to append to the job's error message (never raises).

    A failed apply is **not** a no-op in the cloud — Terraform keeps whatever it
    managed to create, and the deploy dir's state still references it. Observed on
    GKE: the initial node pool hit GCE_STOCKOUT, so the apply failed, but the
    cluster object survived in ERROR state with 0 nodes *and* went on holding its
    private control-plane /28. That subnetwork doesn't show up in ``gcloud compute
    networks subnets list``, so the orphan is invisible until the NEXT provision
    dies with "Conflicting IP cidr range … conflicts with existing subnetwork".
    Tearing the partial deployment down here keeps a failed provision cheap and
    keeps the next one unblocked.

    Deliberately non-fatal: the apply error is the thing the operator needs to see,
    so a rollback that itself fails must not replace it. The caller appends the
    returned note instead — and the ``failed`` row stays put, so Delete (which runs
    :func:`run_decommission`) can retry the teardown.
    """
    from . import terraform, terraform_provider_env
    from ..api.websocket import broadcast_progress
    _az.logger.warning("k8s provision: apply failed for %s — rolling back the partial "
                   "deployment (terraform destroy)", cluster_id)

    # NB: no job_service.cancel_check in this stream, unlike the apply's on_line.
    # Cancelling the job is one of the ways we get here, and re-checking would
    # abort the rollback on its first line — leaving behind exactly the orphan
    # this function exists to clean up. The per-line broadcast still heartbeats
    # the job row, which the startup reconcile needs to see during a long destroy.
    async def on_line(line: str) -> None:
        await broadcast_progress(job_id, 90, "Rolling back the failed provision…",
                                 log_line=line)

    try:
        await broadcast_progress(job_id, 90, "Provision failed — rolling back…")
        await terraform.destroy(
            _deploy_dir(job_id),
            env=terraform_provider_env.provider_env(cloud),
            template_dir=_cluster_template_dir(cloud),
            variables=tf_variables,   # destroy evaluates the config; same -var set as apply
            on_line=on_line,
        )
    except Exception as exc:
        _az.logger.error("k8s provision rollback FAILED cluster_id=%s: %s", cluster_id, exc)
        return ("\n\n[rollback] terraform destroy also failed — MANUAL CLEANUP REQUIRED. "
                "Whatever the apply created is still live in the cloud (on GKE the "
                "cluster keeps holding its control-plane CIDR and will block the next "
                f"provision). Delete the cluster to retry the teardown. Cause: {exc}")
    _az.logger.info("k8s provision rollback complete cluster_id=%s — partial deployment destroyed",
                cluster_id)
    return ("\n\n[rollback] The partial deployment was destroyed — no cloud resources "
            "should remain from this attempt.")


def _explain_apply_failure(cloud: str, tf_variables: dict, text: str) -> str:
    """Prefix a *zonal capacity* apply failure with what the operator has to do.

    A GKE cluster is created with a one-node default pool in a SINGLE zone (the
    module's ``zone`` — Settings → Multi-region, else the region's first UP zone),
    so a zone with no room for that machine type fails the create ~35 min in, once
    the node pool's instance group gives up:
      Not all instances running in IGM … [GCE_STOCKOUT]: … does not have enough
      resources available to fulfill the request.
    Retrying the same zone just repeats it, so name the zone + the way out instead
    of leaving that buried under a wall of instance-group text. The half-created
    cluster is already gone by the time this is read — :func:`_rollback_failed_provision`
    runs first and appends its own ``[rollback]`` note after this message.
    """
    low = text.lower()
    if cloud != "gcp" or not ("stockout" in low or "does not have enough resources" in low):
        return text
    zone = str(tf_variables.get("zone") or "").strip() or "the region's first available zone"
    machine = str(tf_variables.get("machine_type") or "").strip() or "the node machine type"
    return (f"{zone} has no capacity for {machine} (GCE_STOCKOUT) — GKE could not create "
            f"the cluster's first node. Retry in another zone (Settings → Multi-region → "
            f"the region's zone; blank picks the region's first available zone) or with a "
            f"different machine type.\n\n{text}")


def _chain_ps_token_registration(db: Session, *, provision_job_id: str,
                                 cluster_id: str, created_by: str) -> None:
    """Enqueue the Password Safe token registration a provision opted into.

    The opt-in rides the provision job's metadata; absent means "the settings
    default" (``k8s_ps_token_register_on_provision``), resolved here — at chain time —
    so a Settings change made while the cluster was building is honored. Created
    ``pending`` deliberately: the worker must claim it like any other job (it is not a
    parent-driven child), and its failure is its own, never the provision's."""
    from . import job_service, ps_k8s_token_service
    provision = db.query(_az.Job).filter(_az.Job.id == provision_job_id).first()
    meta = (provision.metadata_dict or {}) if provision else {}
    opted = meta.get("register_token_in_passwordsafe")
    if opted is None:
        opted = ps_k8s_token_service._cfg_bool("k8s_ps_token_register_on_provision", False)
    if not opted:
        return
    if not ps_k8s_token_service.enabled():
        _az.logger.info("k8s provision: PS token registration requested for %s but the "
                    "feature is disabled — skipping", cluster_id)
        return
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    job = job_service.create_job(
        db, job_type="k8s_ps_token", created_by=created_by or "system",
        metadata={"cluster_id": cluster_id, "action": "register"},
        workgroup=(row.workgroup if row else None))
    _az.logger.info("k8s provision: chained PS token registration for %s (job %s)",
                cluster_id, job.id)


async def run_provision_apply(db: Session, *, cluster_id: str, job_id: str,
                              cloud: str, tf_variables: dict) -> None:
    """**§1.1a** background task: ``terraform apply`` the cluster module, assemble a
    kubeconfig from its outputs, store it as a secrets-backend reference (the same
    path :func:`register_cluster` uses), and flip the row to ``registered`` — after
    which the Phase 2-4 flows treat it like any registered cluster.

    On failure: roll the partial deployment back (see
    :func:`_rollback_failed_provision`), then mark the row + job failed. The row is
    left at ``failed`` either way — it's the operator's record that the attempt
    happened, and if the rollback didn't fully succeed, Delete re-runs the destroy.
    Mirrors ``cloud_database_service.run_provision_apply``."""
    from . import config_service, job_service, terraform, terraform_provider_env
    from ..api.websocket import broadcast_progress
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if not row:
        _az.logger.warning("k8s provision: row %s vanished", cluster_id)
        return
    job_service.set_running(db, job_id)
    _p = {"pct": 5, "msg": "Starting provision…"}

    async def on_line(line: str) -> None:
        job_service.cancel_check(job_id, _p)  # stop terraform if the job was cancelled
        _p["pct"], _p["msg"] = _tf_milestone(line, _p["pct"], _p["msg"])
        await broadcast_progress(job_id, _p["pct"], _p["msg"], log_line=line)

    registered = False   # flipped once the row is committed as "registered"
    try:
        outputs = await terraform.apply(
            _deploy_dir(job_id), tf_variables,
            template_dir=_cluster_template_dir(cloud),
            env=terraform_provider_env.provider_env(cloud),
            on_line=on_line,
        )
        endpoint = str(outputs.get("endpoint") or "")
        ca_b64 = str(outputs.get("ca_certificate") or "")
        cluster_out_name = str(outputs.get("cluster_name") or tf_variables.get("cluster_name") or row.name)
        if not (endpoint and ca_b64):
            raise _az.K8sError("cluster apply did not return endpoint + ca_certificate outputs")

        kubeconfig = _assemble_cluster_kubeconfig(
            cloud=cloud, cluster_name=cluster_out_name, endpoint=endpoint,
            ca_b64=ca_b64, region=row.region or "",
            cluster_ocid=str(outputs.get("cluster_ocid") or ""))
        ref = _az._KUBECONFIG_KEY.format(cluster_id=cluster_id)
        config_service.set(ref, kubeconfig)
        # Azure: capture the agent's workload-identity client id + per-cluster Key
        # Vault name (module outputs) so setup_entitle_agent can thread them into the
        # chart's platform.azure.* values for kmsType=azure_secret_manager.
        if cloud == "azure":
            azure_client_id = str(outputs.get("agent_identity_client_id") or "")
            azure_kv_name = str(outputs.get("agent_key_vault_name") or "")
            if azure_client_id:
                config_service.set(f"entitle_agent_azure_client_id_{cluster_id}", azure_client_id)
            if azure_kv_name:
                config_service.set(f"entitle_agent_azure_key_vault_name_{cluster_id}", azure_kv_name)
        # Capture the cluster's stable NAT egress IP (module output) so the Rancher
        # node firewall can auto-allow it — the private cluster's cattle-cluster-agent
        # dials OUT from this address to import.
        egress_ip = str(outputs.get("nat_public_ip") or "").strip()
        if egress_ip:
            row.egress_ip = egress_ip
        row.kubeconfig_ref = ref
        row.api_server = endpoint
        row.status = "registered"
        db.commit()
        registered = True    # past this point the cluster is live — never roll back
        job_service.set_completed(db, job_id)
        _az.logger.info("k8s provision complete cluster_id=%s cluster=%s endpoint=%s egress_ip=%s",
                    cluster_id, cluster_out_name, endpoint, egress_ip or "-")
        # Best-effort: refresh the Rancher node firewall so this cluster's egress /32
        # is whitelisted before it's imported. Never fails the provision; no-ops when
        # the Rancher node isn't configured.
        try:
            from . import rancher_node_service
            await rancher_node_service.refresh_rancher_firewall(db)
        except Exception as exc:
            _az.logger.warning("k8s provision: rancher firewall refresh failed (non-fatal): %s", exc)
        # Chain the Password Safe token registration when the deploy opted in (else the
        # settings default). A separate claimable job, not inline: it talks to Password
        # Safe and the cluster and can fail on its own terms — never the provision's.
        try:
            _chain_ps_token_registration(db, provision_job_id=job_id,
                                         cluster_id=cluster_id,
                                         created_by=row.created_by or "system")
        except Exception as exc:  # noqa: BLE001
            _az.logger.warning("k8s provision: PS token registration chain failed "
                           "(non-fatal): %s", exc)
    except Exception as exc:
        # Tear down whatever the apply managed to create BEFORE the row goes failed,
        # so a failed provision doesn't leave a half-built cluster billing (and, on
        # GKE, squatting on a control-plane CIDR the next provision needs).
        note = "" if registered else await _rollback_failed_provision(
            cluster_id=cluster_id, job_id=job_id, cloud=cloud, tf_variables=tf_variables)
        row.status = "failed"
        db.commit()
        # …explained first (a zonal stockout's actionable line), then the rollback note.
        job_service.set_failed(
            db, job_id, f"{_explain_apply_failure(cloud, tf_variables, str(exc))}{note}")
        _az.logger.exception("k8s provision failed cluster_id=%s: %s", cluster_id, exc)


def start_power(db: Session, cluster_id: str, action: str, actor: str = "") -> dict:
    """Stop or start a provisioned cluster: queues a ``k8s_power`` job. GKE/EKS scale
    every node pool to 0 and remember the sizes; AKS uses its managed stop. The logic
    lives in :mod:`services.k8s_power`; this is the entry point, next to
    :func:`start_decommission`. Raises ``K8sError`` for an unknown id,
    ``k8s_power.PowerUnsupported`` and ``k8s_power.PowerRefused``."""
    from . import k8s_power
    return k8s_power.start_power(db, cluster_id, action, actor)


async def run_power(db: Session, *, cluster_id: str, job_id: str, action: str) -> None:
    """Worker body of a ``k8s_power`` job -- see :mod:`services.k8s_power`."""
    from . import k8s_power
    await k8s_power.run_power(db, cluster_id=cluster_id, job_id=job_id, action=action)


def start_decommission(db: Session, cluster_id: str, created_by: str = "") -> dict:
    """Record intent to decommission a **provisioned** cluster + schedule teardown:
    flip to ``decommissioning`` and create a ``k8s_decommission`` Job. The teardown
    (PRA tunnel → ``terraform destroy`` → drop the record) runs in
    :func:`run_decommission` as a background task — it's many minutes long and must
    not block the request. Mirrors ``cloud_database_service.start_decommission``."""
    from . import job_service
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    # NB: no central-Rancher guard here anymore — the central Rancher runs on an
    # external GCE COS node (not a K8sCluster row), so decommissioning a cluster
    # only removes its own import. The "don't orphan imports" guard now lives at
    # NODE teardown (see rancher_node_service.run_teardown + count_rancher_imports).
    # A stop/start in flight would race the destroy. A STOPPED cluster is fine:
    # run_decommission starts an AKS one first (k8s_power.ensure_running_for_teardown).
    from . import k8s_power
    if row.status in k8s_power.TRANSITIONAL:
        raise k8s_power.PowerRefused(f"cluster is {row.status} — wait for that to "
                                     f"finish before deleting it")
    if row.status == "decommissioning":
        # Only short-circuit if a teardown is actually still in flight. A prior
        # decommission that was cancelled/failed (e.g. the worker was busy and the
        # user cancelled it) leaves the row wedged at "decommissioning"; without the
        # status filter the stale job is returned and re-Delete is a silent no-op, so
        # the cluster can never be removed from the UI. Fall through to a fresh job.
        existing = (db.query(_az.Job)
                      .filter(_az.Job.job_type == "k8s_decommission",
                              _az.Job.status.in_(("pending", "running")))
                      .order_by(_az.Job.created_at.desc()).all())
        job = next((j for j in existing if (j.metadata_dict or {}).get("cluster_id") == cluster_id), None)
        if job:
            return {"ok": True, "cluster_id": cluster_id, "job_id": job.id}
    row.status = "decommissioning"
    db.commit()
    job = job_service.create_job(
        db, job_type="k8s_decommission", created_by=created_by or row.created_by or "system",
        metadata={"cluster_id": cluster_id, "cloud": row.cloud, "name": row.name},
        # Inherit the cluster's workgroup so the teardown appears on /jobs under the same
        # workgroup as the thing it is tearing down, the way cert_lab_service does it.
        workgroup=row.workgroup,
    )
    return {"ok": True, "cluster_id": cluster_id, "job_id": job.id}


async def run_decommission(db: Session, *, cluster_id: str, job_id: str) -> None:
    """Background teardown for a **provisioned** cluster: best-effort remove the PRA
    tunnel + Entitle registrations (the k8s integration, and the auto-minted agent
    token when this cluster hosts the Entitle agent), then ``terraform destroy`` the
    cluster, then drop the record + stored kubeconfig. Errors are ACCUMULATED → the
    row/job end ``failed`` (an orphaned cluster stays visible) rather than a false
    ``decommissioned``. Mirrors ``cloud_database_service.run_decommission``."""
    from . import config_service, entitle_registration_service, job_service, terraform, terraform_provider_env
    from ..api.websocket import broadcast_progress
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if not row:
        job_service.set_failed(db, job_id, f"cluster {cluster_id} not found")
        return
    job_service.set_running(db, job_id)
    _p = {"pct": 40, "msg": "Destroying the cluster…"}

    async def on_line(line: str) -> None:
        job_service.cancel_check(job_id, _p)  # stop terraform if the job was cancelled
        _p["pct"], _p["msg"] = _tf_milestone(line, _p["pct"], _p["msg"])
        await broadcast_progress(job_id, _p["pct"], _p["msg"], log_line=line)

    errors: list = []
    token_kept = ""

    # 0. A stopped AKS cluster has no API server, and step 1 talks to it. GKE/EKS keep
    #    theirs when stopped (only the nodes are gone), so this is a no-op for them.
    from . import k8s_power
    power_warning = await k8s_power.ensure_running_for_teardown(db, row, job_id)
    if power_warning:
        _az.logger.warning("k8s decommission %s: %s", cluster_id, power_warning)
        job_service.append_job_log(db, job_id, f"WARNING: {power_warning}")

    # 1. PRA tunnels + Entra wiring (best-effort; clears the k8s tunnel's pra_jump_id /
    #    state on the row and the config_service keys). disable_entra_federation matters
    #    most on GKE — its gateway IAM grant + fleet state are project-level and would
    #    otherwise outlive the destroyed cluster (EKS's OIDC config dies with it).
    job_service.update_progress(db, job_id, 15, "Removing PRA tunnels…")
    # The Password Safe token registration goes FIRST: it clears ps_token_account_id,
    # so deregister_pra_tunnel below then takes its normal ServiceAccount-revoke path
    # instead of the skip-because-managed branch.
    from . import ps_k8s_token_service
    for _dereg in (ps_k8s_token_service.deregister, _az.deregister_pra_tunnel,
                   _az.deregister_api_tunnel, _az.unbind_entra_group, _az.disable_entra_federation):
        try:
            await _dereg(db, cluster_id)
        except Exception as exc:
            errors.append(f"PRA tunnel removal: {exc}")
            _az.logger.warning("k8s decommission: tunnel removal for %s failed: %s", cluster_id, exc)

    # 1b. Rancher: remove this cluster's import from the central Rancher node via
    #     the direct HTTPS API (best-effort, log-only — a stale Rancher entry must
    #     not fail the cloud teardown).
    rancher_import_id = _az._cfg(f"rancher_cluster_id_{cluster_id}")
    if rancher_import_id:
        job_service.update_progress(db, job_id, 25, "Removing from Rancher…")
        try:
            from . import rancher_service
            if _az._cfg("rancher_server_url") and _az._cfg("rancher_api_token"):
                await rancher_service.delete_cluster_direct(
                    cluster_id=rancher_import_id, job_id=job_id)
            config_service.set(f"rancher_cluster_id_{cluster_id}", "")
            config_service.set(f"rancher_manifest_url_{cluster_id}", "")
        except Exception as exc:
            _az.logger.warning("k8s decommission: Rancher removal for %s failed: %s", cluster_id, exc)

    # 1c. Entitle: deregister the cluster's Kubernetes integration, and when this
    #     cluster hosts the Entitle agent, destroy the auto-minted agent token with it.
    #     Entitle refuses to re-mint an existing token name and the value can never be
    #     read back, so a token that outlives its host cluster wedges every future
    #     agent install on an unrecoverable "already exists". Failures are accumulated
    #     like the other teardown steps; the stash/host marker are kept on failure so
    #     a decommission retry converges.
    if (config_service.get(f"entitle_k8s_tfstate_{cluster_id}")
            or config_service.get(f"entitle_k8s_integration_id_{cluster_id}")):
        job_service.update_progress(db, job_id, 30, "Deregistering from Entitle…")
        try:
            await _az.register_cluster_in_entitle(cluster_id, action="deregister")
        except Exception as exc:
            errors.append(f"Entitle k8s integration deregister: {exc}")
            _az.logger.warning("k8s decommission: Entitle k8s deregister for %s failed: %s", cluster_id, exc)
    if config_service.get("entitle_agent_cluster_id") == cluster_id:
        job_service.update_progress(db, job_id, 32, "Destroying the Entitle agent token…")
        try:
            destroyed = await entitle_registration_service.destroy_agent_token()
            config_service.set("entitle_agent_cluster_id", "")
            if destroyed:
                _az.logger.info("k8s decommission: destroyed minted Entitle agent token '%s' "
                            "(host cluster %s is going away)", destroyed, cluster_id)
        except Exception as exc:
            if entitle_registration_service.agent_token_in_use(exc):
                # Other integrations still reference the shared token, so a retry can
                # never converge and would wedge this row at "failed" forever. Keep the
                # token + stash (the next install recovers it) and drop the host marker:
                # this cluster no longer hosts anything.
                config_service.set("entitle_agent_cluster_id", "")
                token_kept = str(exc)
                _az.logger.warning("k8s decommission: kept the Entitle agent token for %s — "
                               "integrations still use it: %s", cluster_id, exc)
            else:
                errors.append(f"Entitle agent token destroy: {exc} — the token stash was kept, "
                              "so a decommission retry will destroy it")
                _az.logger.warning("k8s decommission: agent-token destroy for %s failed: %s", cluster_id, exc)

    # 2. terraform destroy (the long step). State lives in the active storage
    #    backend, so destroy recovers a deploy dir lost to a container recreate —
    #    pass template_dir so the module is rebuilt from it + the remote state.
    job_service.update_progress(db, job_id, 40, "Destroying the cluster…")
    if row.deploy_job_id:
        try:
            # terraform destroy evaluates the module config, so it needs the same
            # -var set apply used (else "No value for required variable"). The values
            # don't change what's destroyed (resources come from state), but the
            # provider's region must be correct — reconstruct from the row. Carry the
            # GKE control-plane /28 over from the provisioning job rather than letting
            # the allocator hand out a fresh one (inert here, but a destroy shouldn't
            # burn a slot or hit the live range scan).
            prov_job = db.query(_az.Job).filter(_az.Job.id == row.deploy_job_id).first()
            prov_vars = ((prov_job.metadata_dict or {}).get("tf_variables") or {}) if prov_job else {}
            destroy_vars = _build_cluster_tf_variables(
                cloud=row.cloud, cluster_id=row.id, name=row.name,
                region=row.region or "", db=db,
                opts={"master_cidr": prov_vars.get("master_cidr") or _GKE_LEGACY_MASTER_CIDR})
            await terraform.destroy(
                _deploy_dir(row.deploy_job_id),
                env=terraform_provider_env.provider_env(row.cloud),
                template_dir=_cluster_template_dir(row.cloud),
                variables=destroy_vars,
                on_line=on_line,
            )
            _az.logger.info("k8s cluster destroyed cluster_id=%s cloud=%s", cluster_id, row.cloud)
        except Exception as exc:
            errors.append(f"cluster destroy: {exc}")
            _az.logger.warning("k8s destroy for %s failed: %s", cluster_id, exc)
    else:
        errors.append("no provisioning job recorded — the cluster may need manual "
                      "teardown in the cloud console")

    if errors:
        row.status = "failed"
        db.commit()
        job_service.set_failed(db, job_id, "; ".join(errors))
        _az.logger.error("k8s decommission cluster_id=%s ended with errors: %s", cluster_id, errors)
        return

    # 3. Drop the record + stored kubeconfig (same as the register-delete path).
    name = row.name
    if row.kubeconfig_ref:
        try:
            config_service.set(row.kubeconfig_ref, "")
        except Exception as exc:
            _az.logger.warning("k8s decommission: clearing kubeconfig for %s failed: %s", cluster_id, exc)
    # Clear the per-cluster Entitle-agent azure_secret_manager values (the MI + Key
    # Vault themselves are TF-managed and destroyed with the cluster above).
    for _k in (f"entitle_agent_azure_client_id_{cluster_id}",
               f"entitle_agent_azure_key_vault_name_{cluster_id}"):
        try:
            config_service.set(_k, "")
        except Exception as exc:
            _az.logger.warning("k8s decommission: clearing %s failed: %s", _k, exc)
    db.delete(row)
    db.commit()
    # Re-tighten the Rancher node firewall now the row is gone — its egress /32 must
    # drop out of the merged source set. Best-effort (must run AFTER the delete).
    try:
        from . import rancher_node_service
        await rancher_node_service.refresh_rancher_firewall(db)
    except Exception as exc:
        _az.logger.warning("k8s decommission: rancher firewall refresh failed (non-fatal): %s", exc)
    result = {"cluster_id": cluster_id, "deregistered": name}
    if token_kept:
        result["entitle_agent_token_kept"] = (
            "Entitle refused to delete the shared agent token because integrations still "
            "use it, so it was kept for the next agent install. If any of them are orphans "
            f"of this cluster, delete them in the Entitle console. ({token_kept})")
    job_service.set_completed(db, job_id, result)
    _az.logger.info("k8s decommissioned cluster_id=%s", cluster_id)


def delete_cluster(db: Session, cluster_id: str) -> dict:
    """Drop the cluster record and its stored kubeconfig. Phase 1 deregisters;
    it does not tear down a cloud-provisioned cluster (no Terraform yet)."""
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    if row.kubeconfig_ref:
        from . import config_service
        try:
            config_service.set(row.kubeconfig_ref, "")
        except Exception as exc:
            _az.logger.warning("clearing kubeconfig for %s failed: %s", cluster_id, exc)
    name = row.name
    db.delete(row)
    db.commit()
    _az.logger.info("Deregistered k8s cluster %s", name)
    return {"ok": True, "deregistered": name}


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
