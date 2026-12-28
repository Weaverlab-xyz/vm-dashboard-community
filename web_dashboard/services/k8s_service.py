"""Kubernetes cluster lifecycle.

A lifecycle service over the ``k8s_clusters`` table with two entry paths:
**provision** a new cluster with Terraform (``terraform/k8s_cluster/<cloud>`` for
aws/azure/gcp — see ``_PROVISION_IMPLEMENTED``) or **register** an
already-reachable cluster from its kubeconfig. Either way the kubeconfig is
stored as a **secrets-backend reference** (never in the row), plus list/get/
delete. On top of that: management-plane launch (Portainer / Rancher / Argo CD /
Headlamp — see ``VALID_MGMT_KINDS``), kubectl/helm run via the cloud-task
runner, brokered access via native PRA ``tunnel_type=k8s`` jump, and Entitle
cluster registration.
"""
import asyncio
import base64
import logging
import re
import shlex
import threading
import time
import uuid

import yaml
from typing import Optional

from sqlalchemy.orm import Session

from ..database import Job, K8sCluster

logger = logging.getLogger(__name__)

VALID_CLOUDS = ("aws", "azure", "gcp", "oci", "local")
VALID_MGMT_KINDS = ("rancher", "argocd", "headlamp")

# config_service key that holds a cluster's kubeconfig; the row stores this
# string as kubeconfig_ref and config_service.get() resolves it.
_KUBECONFIG_KEY = "k8s_kubeconfig_{cluster_id}"

# Phase 2 — management-plane launch = Rancher (import model). The central Rancher
# server runs as a single privileged container on a PUBLIC (source-restricted) GCE
# COS node (stood up on the Containers page — see gcp_service.run_gce_rancher /
# rancher_node_service), NOT as an in-cluster Helm workload. Every k8s cluster is
# imported into it via the direct HTTPS v3 API (cattle-cluster-agent dials OUT to
# the public server-url — fits private clusters on any cloud / on-prem). See
# launch_management_plane / _import_into_rancher.

# ── Moved to k8s_eso.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_eso import (  # noqa: E402,F401
    VALID_DELIVERY_KINDS,
    _ESO_HELM_CHART,
    _ESO_HELM_REPO_NAME,
    _ESO_HELM_REPO_URL,
    _eso_bt_api_url,
    _eso_clustersecretstore_manifest,
    _eso_credentials_secret_manifest,
    run_secret_delivery,
    setup_secret_delivery,
)


class K8sError(Exception):
    pass


class K8sCredentialRefused(K8sError):
    """A kubeconfig would have been handed to a person with a credential inside it."""


async def _to_thread(fn, /, *args, **kwargs):
    """Run a blocking kubernetes call on k8s's OWN bounded thread pool.

    These calls used to go to the event loop's default ThreadPoolExecutor — one unbounded
    queue shared by every provider, about 8 threads in-container, with no deadline. That is
    the shape that took the whole dashboard down for 30 minutes on 2026-08-12 when two
    clouds went slow upstream: requests that needed nothing from k8s queued behind
    calls that never returned. See services/cloud_executor.py, which is explicit that a
    bigger shared pool is not the fix, because a shared pool of any size is still a shared
    failure domain.

    Refusals become K8sError so every existing ``except K8sError`` — which is what turns a
    failure into a 503 or an unavailable tile — keeps working unchanged. Anything kubernetes
    itself raises propagates untouched.

    ``cloud_executor`` is imported INSIDE the function on purpose: this module is loaded by
    file path under a non-dotted name in its own tests, and a top-level relative import
    fails there with "attempted relative import with no known parent package".
    """
    from . import cloud_executor
    try:
        return await cloud_executor.run("k8s", fn, *args, **kwargs)
    except cloud_executor.CloudCallError as exc:
        raise K8sError(str(exc)) from exc


def _canonical_workgroup(workgroup):
    """Canonical storage form for a workgroup name, or None when blank.

    Shape only -- it does NOT check the workgroup exists, and deliberately does not
    import workgroup_service to do so. Two reasons:

    1. **Layering.** Validating a workgroup means authorizing it (may this user tag a
       resource into it?), and that needs a ``User``, which this layer never has. That
       check lives at the API edge, in ``api.k8s._resolve_workgroup``, which is
       where the caller's identity actually is.
    2. **Import surface.** ``workgroup_service`` reaches into ``..database`` for
       ``User``/``VMWorkgroupOverride``/``Workgroup``. Several test modules stub
       ``web_dashboard.database`` with only the symbols this module names, so touching
       it from here -- at import time OR inside a function -- breaks them with
       ``cannot import name 'User'``.

    Lowercasing is not cosmetic: ``inventory_service.row_visible_to`` and
    ``expiry_policy.exempt_workgroups`` both compare lowercase, so a stored "Team-A"
    would be invisible to every member of "team-a", including whoever typed it.
    """
    return (workgroup or "").strip().lower() or None


# ── Moved to k8s_tunnels.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_tunnels import (  # noqa: E402,F401
    _api_host_from_url,
    _apply_overrides,
    _entitle_rancher_grant,
    _parse_api_server,
    _parse_ca_cert,
    _pra_configured,
    console_url,
    deregister_api_tunnel,
    deregister_pra_tunnel,
    open_console,
    register_api_tunnel,
    register_pra_tunnel,
    register_rancher_ui_web_jump,
    remove_rancher_ui_web_jump,
    run_api_tunnel,
    run_tunnel,
)


def _row_oidc_provider(r: K8sCluster) -> str:
    """cluster_oidc_provider for a list row: a bad setting must not break the list."""
    try:
        return cluster_oidc_provider(r)
    except K8sError:
        return ""


def _power_unsupported(r):
    from . import k8s_power
    return k8s_power.unsupported_reason(r)


def _power_state(r) -> dict:
    from . import k8s_power
    return k8s_power.read_state(r)


def _serialize(r: K8sCluster) -> dict:
    from . import config_service
    return {
        "id":                    r.id,
        "cloud":                 r.cloud,
        "name":                  r.name,
        "status":                r.status,
        "source":                r.source,
        "region":                r.region,
        "api_server":            r.api_server,
        "mgmt_kind":             r.mgmt_kind,
        "mgmt_endpoint":         r.mgmt_endpoint,
        "pra_jump_id":           r.pra_jump_id,
        "jump_group":            r.jump_group,
        "jumpoint_name":         r.jumpoint_name,
        "pra_credential_ref":    r.pra_credential_ref,
        "secrets_delivery_kind": r.secrets_delivery_kind,
        "entitle_agent_installed": config_service.get("entitle_agent_cluster_id") == r.id,
        "api_tunnel_jump":       bool(config_service.get(f"k8s_api_tunnel_jump_{r.id}")),
        "entra_group_bound":     bool(config_service.get(f"k8s_entra_group_{r.id}")),
        "impersonator_bound":    bool(config_service.get(f"k8s_impersonator_{r.id}")),
        # On-prem only: an operator's assertion that the API server trusts Dex
        # (k3s-dex-auth.yml has run). Gates the person-facing Dex kubeconfig.
        "dex_trusted":           r.cloud == "local"
                                 and config_service.get(f"k8s_dex_trusted_{r.id}") in ("1", "true", "yes"),
        # On-prem only: the API server trusts the DASHBOARD's own SPIFFE identity
        # (k3s-dashboard-auth.yml has run), so routine operations present a short-lived
        # JWT-SVID instead of the admin kubeconfig. The audience is this cluster's alone.
        "spiffe_trusted":        _spiffe_trusted(r),
        "dashboard_audience":    dashboard_audience(r.id) if r.cloud == "local" else "",
        # AKS is natively Entra-integrated (always federated); EKS/GKE are federated
        # once the "IdP federation" action runs (tracked in config).
        "entra_federation_enabled": (r.cloud == "azure")
                                    or bool(config_service.get(f"k8s_entra_fed_{r.id}")),
        # Which IdP people sign in to it with (or would, once federated).
        "federation_provider":   _row_oidc_provider(r),
        # Password Safe token rotation. The ids are not secrets — they are exactly what
        # an operator pastes into the plugin's configuration. Whether the two accounts
        # are still SYNCED is deliberately not here: that lives in Password Safe, and is
        # read live by the ps-token/status endpoint rather than cached per row.
        "ps_token_managed":      bool(r.ps_token_account_id),
        "ps_token_account_id":   r.ps_token_account_id or "",
        "ps_pra_vault_account_id": r.ps_pra_vault_account_id or "",
        "pra_vault_account_id":  r.pra_vault_account_id or "",
        # "" rather than None for an untagged cluster: the row template renders it
        # directly, and the visibility helpers treat any falsy value as "no workgroup".
        # getattr for the same reason cloud_database_service._serialize uses it -- the
        # test stand-ins for this row declare their attributes explicitly.
        "workgroup":             getattr(r, "workgroup", None) or "",
        # The deployed agent its Kubernetes work runs on, or "" for the remote worker
        # (k8s_executor_service). As set — whether it still qualifies is read per use.
        "executor_agent_id":     getattr(r, "executor_agent_id", None) or "",
        # Stop/start (services/k8s_power). getattr for the stand-in reason above.
        "powerable":             _power_unsupported(r) is None,
        "stopped_at":            _power_state(r).get("stopped_at"),
        "power_error":           _power_state(r).get("last_error") or "",
        "created_by":            r.created_by,
        "created_at":            r.created_at.isoformat() if r.created_at else "",
    }


# ── Reads ─────────────────────────────────────────────────────────────────────

def list_clusters(db: Session) -> list[dict]:
    rows = db.query(K8sCluster).order_by(K8sCluster.created_at.desc()).all()
    return [_serialize(r) for r in rows]


def get_cluster(db: Session, cluster_id: str) -> dict:
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    return _serialize(row)


def resolve_kubeconfig(db: Session, cluster_id: str) -> str:
    """The kubeconfig the dashboard's own routine operations use for this cluster.

    The stored one — except for an on-prem cluster marked "Trusts dashboard identity",
    which gets the stored cluster entry (server and CA) with a short-lived JWT-SVID for
    the dashboard as its only credential (docs/design/dashboard-workload-identity.md,
    Slice 4). Every routine caller comes through here, so the admin client certificate
    stops being what they present.

    **No silent fallback.** A cluster marked trusted whose token cannot be minted is an
    error naming the break-glass, never a quiet return to the admin certificate.
    """
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    stored = stored_kubeconfig(db, cluster_id, row=row)
    if not _spiffe_trusted(row):
        return stored
    return _spiffe_kubeconfig(row, stored)


def stored_kubeconfig(db: Session, cluster_id: str, row=None) -> str:
    """The kubeconfig as registered, untouched. For the few callers that need the file
    itself rather than a credential to act with (the API-tunnel download for people,
    which strips the user anyway)."""
    if row is None:
        row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    if not row.kubeconfig_ref:
        raise K8sError(f"cluster {cluster_id} has no stored kubeconfig")
    from . import config_service
    kubeconfig = config_service.get(row.kubeconfig_ref)
    if not kubeconfig:
        raise K8sError(f"kubeconfig for {cluster_id} could not be resolved")
    return kubeconfig


def count_rancher_imports(db: Session) -> int:
    """Number of clusters currently imported into the Rancher node
    (``mgmt_kind='rancher'``). Feeds the node-teardown soft-guard, which warns
    before orphaning imports (see ``rancher_node_service.run_teardown``)."""
    return db.query(K8sCluster).filter(K8sCluster.mgmt_kind == "rancher").count()


# ── Writes ────────────────────────────────────────────────────────────────────

def register_cluster(db: Session, *, name: str, cloud: str, kubeconfig: str,
                     created_by: str, mgmt_kind: str = None,
                     workgroup: Optional[str] = None) -> dict:
    """Record an existing reachable cluster. Parses the API server from the
    kubeconfig, stores the kubeconfig as a secrets-backend reference, and
    inserts a ``registered`` row. The kubeconfig is never written to the row.

    ``workgroup`` is optional. Omitting it leaves the cluster creator-scoped, which is
    what every cluster registered before the column existed is -- so an API caller that
    predates this parameter keeps working unchanged."""
    name = (name or "").strip()
    if not name:
        raise K8sError("cluster name is required")
    if cloud not in VALID_CLOUDS:
        raise K8sError(f"unknown cloud {cloud!r} (expected one of {', '.join(VALID_CLOUDS)})")
    if mgmt_kind and mgmt_kind not in VALID_MGMT_KINDS:
        raise K8sError(f"unknown mgmt_kind {mgmt_kind!r} (expected one of {', '.join(VALID_MGMT_KINDS)})")
    if not (kubeconfig or "").strip():
        raise K8sError("kubeconfig is required")
    if db.query(K8sCluster).filter(K8sCluster.name == name).first():
        raise K8sError(f"a cluster named {name!r} is already registered")

    api_server = _parse_api_server(kubeconfig)
    if not api_server:
        raise K8sError("could not parse an API server from the kubeconfig")

    # Resolved before the kubeconfig is stowed below: config_service.set is a side effect
    # this function does not unwind, so an unknown workgroup has to fail first.
    #
    wg = _canonical_workgroup(workgroup)

    cluster_id = str(uuid.uuid4())
    ref = _KUBECONFIG_KEY.format(cluster_id=cluster_id)
    from . import config_service
    config_service.set(ref, kubeconfig)

    row = K8sCluster(
        id=cluster_id, cloud=cloud, name=name, status="registered",
        api_server=api_server, kubeconfig_ref=ref, mgmt_kind=mgmt_kind,
        created_by=created_by, workgroup=wg,
    )
    db.add(row)
    db.commit()
    logger.info("Registered k8s cluster %s (%s, api=%s)", name, cloud, api_server)
    return _serialize(row)


# ── Moved to k8s_provision.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_provision import (  # noqa: E402,F401
    K8S_NODE_TYPES,
    K8S_VERSIONS,
    _CLUSTER_TEMPLATE_DIRS,
    _DEPLOYMENTS_DIR,
    _GKE_LEGACY_MASTER_CIDR,
    _GKE_MASTER_CIDR_BASE,
    _GKE_MASTER_PREFIX,
    _MILESTONES,
    _PROVISION_IMPLEMENTED,
    _REPO_ROOT,
    _assemble_aks_kubeconfig,
    _assemble_cluster_kubeconfig,
    _assemble_eks_kubeconfig,
    _assemble_gke_kubeconfig,
    _assemble_oke_kubeconfig,
    _build_cluster_tf_variables,
    _chain_ps_token_registration,
    _cluster_template_dir,
    _deploy_dir,
    _eks_name,
    _exec_kubeconfig,
    _explain_apply_failure,
    _gke_master_cidr,
    _gke_name,
    _gke_recorded_master_cidrs,
    _rollback_failed_provision,
    _tf_milestone,
    _with_configured_first,
    create_cluster,
    delete_cluster,
    provision_options,
    run_decommission,
    run_power,
    run_provision_apply,
    start_decommission,
    start_power,
)

def _cfg_list(key: str) -> list:
    """A comma-separated config value as a trimmed list (empty when unset)."""
    return [s.strip() for s in _cfg(key).split(",") if s.strip()]



# ── Phase 2: management-plane launch (Rancher: central + import) ───────────────

# ── Moved to k8s_runner_ops.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_runner_ops import (  # noqa: E402,F401
    _apply_manifest_via_runner,
    _delete_manifest_via_runner,
    _helm_env,
    _helm_step,
    _helm_via_runner,
    _nested_from_dotted,
    _run_cluster_command,
    _run_sync,
    _write_kubeconfig,
    _yaml_quote,
)


def _runner_kubeconfig(kubeconfig: str) -> str:
    """Prepare a kubeconfig for a transient kubectl/helm runner. A managed cluster's
    kubeconfig authenticates with a cloud **exec** block — ``aws eks get-token``
    (EKS), ``kubelogin get-token`` (AAD-integrated AKS), or ``gke-gcloud-auth-plugin``
    (GKE) — but the throwaway container has none of those CLIs or cloud creds. So for
    each, mint a short-lived bearer token server-side (``aws_service.eks_get_token`` /
    ``azure_service.aks_get_token`` / ``gcp_service.gke_get_token``) and swap the exec
    block for a static ``token``. Any other kubeconfig (registered clusters using a
    raw token / client-cert / AKS ``--admin``) is returned **unchanged**. Best-effort:
    on any parse/mint error, return the original so working paths are unaffected."""
    try:
        cfg = yaml.safe_load(kubeconfig) or {}
        users = cfg.get("users") or []
        # The current-context's user (fall back to the only/first user).
        user_name = None
        current = cfg.get("current-context")
        if current:
            for ctx in cfg.get("contexts", []):
                if ctx.get("name") == current:
                    user_name = ctx.get("context", {}).get("user")
                    break
        entry = next((u for u in users if u.get("name") == user_name), None) or (users[0] if users else None)
        if not entry:
            return kubeconfig
        exec_blk = (entry.get("user") or {}).get("exec") or {}
        command = exec_blk.get("command") or ""
        args = exec_blk.get("args") or []

        def _arg(flag: str) -> str:
            return args[args.index(flag) + 1] if (flag in args and args.index(flag) + 1 < len(args)) else ""

        if command == "aws" and "get-token" in args:
            cluster_name = _arg("--cluster-name")
            if not cluster_name:
                return kubeconfig
            from . import aws_service
            token = aws_service.eks_get_token(cluster_name, _arg("--region"))
        elif command in ("kubelogin", "kubelogin.exe"):
            from . import azure_service
            token = azure_service.aks_get_token(_arg("--server-id") or azure_service.AKS_AAD_SERVER_APP_ID)
        elif command in ("gke-gcloud-auth-plugin", "gcloud"):
            from . import gcp_service
            token = gcp_service.gke_get_token()
        elif command == "oci" and "generate-token" in args:
            from . import oci_service
            cluster_ocid = _arg("--cluster-id")
            if not cluster_ocid:
                return kubeconfig
            token = oci_service.oke_get_token(cluster_ocid, _arg("--region"))
        else:
            return kubeconfig  # not a cloud exec-auth kubeconfig we mint for — leave as-is

        entry["user"] = {"token": token}
        return yaml.safe_dump(cfg, default_flow_style=False, sort_keys=False)
    except Exception as exc:
        logger.warning("runner kubeconfig token-prep failed (using exec kubeconfig as-is): %s", exc)
        return kubeconfig


# ── Kubernetes work on a cluster's owned agent (phase 3 of
# docs/design/remote-worker-and-agent.md) ──────────────────────────────────────
#
# When a cluster names a deployed agent the dashboard owns (k8s_executor_service), the
# wrappers below hand their work to it as `agent_k8s` steps instead of the remote worker.
# The agent runs only a closed set — apply, delete, helm upgrade, helm uninstall — and
# builds every command itself; a step describes, it never commands. Anything that does not
# fit that set stays on the worker. So do the token mints (they hand a secret BACK) and
# the Rancher transport.

# The agent's own `--set` rule (runners/agent/dashboard_agent/__init__.py _K8S_SET_RE), checked here first so
# a value it would refuse stays on the worker instead of failing on the agent.
_AGENT_SET_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\[\]\\-]{0,127}=[^\r\n]{0,1024}$")


def _agent_for(db, cluster):
    """The owned agent that runs ``cluster``'s Kubernetes work, or None for the worker."""
    if db is None or not getattr(cluster, "executor_agent_id", None):
        return None
    from . import k8s_executor_service
    return k8s_executor_service.executor_for(db, cluster)


def _parent_job_id(db) -> str:
    """The job this work is part of, so the agent's Live Output lands in it: the job worker
    runs each job under its id as the correlation id."""
    from ..logging_context import get_correlation_id
    cid = get_correlation_id()
    if cid and db.query(Job.id).filter(Job.id == cid).first() is not None:
        return cid
    return ""


async def _on_agent(db, cluster, steps: list, legacy) -> str:
    """Run ``steps`` on the cluster's owned agent and wait (k8s_agent_runner), or
    ``legacy()`` when it has none or it is offline. Same return and raise shape as the
    worker path, so no caller changes."""
    if not getattr(cluster, "executor_agent_id", None):
        return await legacy()
    from . import k8s_agent_runner
    return await k8s_agent_runner.run_steps(db, cluster, steps,
                                            parent_job_id=_parent_job_id(db), legacy=legacy)


async def _import_into_rancher(db: Session, row, kubeconfig) -> None:
    """Import THIS cluster into the central Rancher NODE (an external, public GCE
    COS VM). Creates the imported cluster via the direct HTTPS v3 API, then either
    auto-applies the registration manifest (when the dashboard holds a kubeconfig
    for this cluster) or records the ``kubectl apply`` command for the operator to
    run against an external/private cluster. Either way the cattle-cluster-agent
    dials OUT to the public server-url, so private clusters on any cloud / on-prem
    work with egress only. Sets mgmt_endpoint to the Rancher dashboard deep-link."""
    from . import config_service, rancher_service
    server_url = _cfg("rancher_server_url")
    api_token = _cfg("rancher_api_token")
    if not (server_url and api_token):
        raise K8sError("central Rancher node is not running — stand it up on the Containers page first")

    # Belt-and-suspenders: make sure this cluster's egress /32 is in the node
    # firewall before the agent tries to dial out (no-op for registered clusters
    # that have no captured egress_ip, and when the node isn't GCP-configured).
    try:
        from . import rancher_node_service
        await rancher_node_service.refresh_rancher_firewall(db)
    except Exception as exc:
        logger.warning("rancher import: firewall refresh failed (non-fatal): %s", exc)

    # Direct HTTPS to the public Rancher API (no in-cluster curl pods).
    rancher_cluster_id, manifest_url = await rancher_service.create_import_cluster_direct(name=row.name)

    config_service.set(f"rancher_cluster_id_{row.id}", rancher_cluster_id)
    row.mgmt_kind = "rancher"
    row.mgmt_endpoint = f"{server_url.rstrip('/')}/dashboard/c/{rancher_cluster_id}"

    if kubeconfig:
        # Dashboard holds a kubeconfig — auto-apply the registration manifest; the
        # applied cattle-cluster-agent dials out to server-url (works for private
        # clusters anywhere — the apply itself only needs runner egress).
        await _apply_manifest_via_runner(kubeconfig, manifest_url, target_cloud=row.cloud)
        row.status = "managed"
        logger.info("Cluster %s imported into Rancher + agent applied (%s)", row.name, row.mgmt_endpoint)
    else:
        # No kubeconfig (external/private cluster) — surface the apply command so
        # the operator registers it themselves. Reaches 'managed' once the agent
        # dials in (a follow-up can poll Rancher to flip the status).
        config_service.set(f"rancher_manifest_url_{row.id}", manifest_url)
        row.status = "awaiting_agent"
        logger.info("Cluster %s import created in Rancher — awaiting agent: kubectl apply -f %s",
                    row.name, manifest_url)


async def launch_management_plane(cluster_id: str, mgmt_kind: str = "rancher") -> None:
    """**Phase 2** — import a cluster into the central Rancher node.

    The central Rancher runs as an external, PUBLIC GCE COS node (stood up on the
    Containers page), so there is no "first cluster becomes central" step — EVERY
    cluster is an import (:func:`_import_into_rancher`). Requires the node's
    server-url + API token. Only ``rancher`` is wired; other kinds are accepted at
    registration but not launched here. Runs as a background task. The row reaches
    ``managed`` when the dashboard applies the agent, or ``awaiting_agent`` when the
    operator must apply it to an external cluster."""
    from ..database import SessionLocal
    db = SessionLocal()
    try:
        row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
        if row is None:
            return
        if mgmt_kind != "rancher":
            row.status = "failed"
            db.commit()
            logger.warning("management-plane launch: only 'rancher' is wired (got %r)", mgmt_kind)
            return
        if not (_cfg("rancher_server_url") and _cfg("rancher_api_token")):
            row.status = "failed"
            db.commit()
            raise K8sError("central Rancher node is not running — stand it up on the Containers page first")
        row.status = "deploying"
        db.commit()
        try:
            # "Does the dashboard hold a usable kubeconfig?" is the discriminator
            # (registered clusters can also carry one) — not provisioned-vs-registered.
            try:
                kubeconfig = resolve_kubeconfig(db, cluster_id)
            except K8sError:
                kubeconfig = None
            await _import_into_rancher(db, row, kubeconfig)
            db.commit()  # _import_into_rancher set the status (managed | awaiting_agent)
            logger.info("Cluster %s management plane up (rancher, status=%s, endpoint %s)",
                        row.name, row.status, row.mgmt_endpoint)
        except Exception as exc:
            row.status = "failed"
            db.commit()
            logger.warning("management-plane launch failed cluster=%s: %s", cluster_id, exc)
            raise  # surface to the job runner so the failure + reason land on the Job
    finally:
        db.close()


async def run_management_plane(db: Session, *, cluster_id: str, job_id: str,
                               mgmt_kind: str = "rancher") -> None:
    """Worker entry for a ``k8s_management`` job: drive :func:`launch_management_plane`
    with Job tracking + a heartbeat, so the outcome and any error are visible in the
    UI (it was a fire-and-forget background task with no Job). Mirrors the job
    lifecycle of ``run_provision_apply``."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        await broadcast_progress(job_id, 20, f"Launching {mgmt_kind} management plane…")
        await launch_management_plane(cluster_id, mgmt_kind)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        logger.exception("management-plane job failed cluster=%s", cluster_id)
        return
    db.expire_all()
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row and row.status == "managed":
        job_service.set_completed(db, job_id, {"mgmt_endpoint": row.mgmt_endpoint})
    elif row and row.status == "awaiting_agent":
        # External cluster (no dashboard kubeconfig) — success, but the operator
        # must apply the registration manifest to their cluster.
        manifest_url = _cfg(f"rancher_manifest_url_{cluster_id}")
        job_service.set_completed(db, job_id, {
            "mgmt_endpoint": row.mgmt_endpoint,
            "manifest_url": manifest_url,
            "apply_command": f"kubectl apply -f {manifest_url}" if manifest_url else "",
            "message": "Import created in Rancher — run the apply command on the target cluster.",
        })
    else:
        job_service.set_failed(
            db, job_id,
            f"management plane did not reach 'managed' (status={row.status if row else 'gone'})")


# ── Moved to k8s_entitle_agent.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_entitle_agent import (  # noqa: E402,F401
    VALID_ENTITLE_AGENT_ACTIONS,
    _AGENT_BEST_EFFORT_FAILED,
    _ENTITLE_AGENT_BEST_EFFORT_FAILED,
    _GKE_COLOCATE_NONMASQ_CIDRS,
    _entitle_agent_clusterrolebinding_manifest,
    _entitle_agent_install_oneshot_command,
    _entitle_agent_install_steps,
    _entitle_agent_remove_oneshot_command,
    _entitle_agent_secret_manifest,
    _gke_ip_masq_configmap,
    run_entitle_agent,
    setup_entitle_agent,
)


# ── Register the cluster as an Entitle Kubernetes integration ──────────────────
# The generic Entitle "Kubernetes" application (covers EKS/AKS/GKE via the K8s API),
# registered through entitle_registration_service like VMs/DBs. Two modes:
#   * In-Cluster — when the Entitle agent is installed on THIS cluster: register with
#     just a user_prefix; the agent provides access (private API clusters).
#   * External   — mint an Entitle ServiceAccount (cluster-admin — see below) + token
#     in-cluster and register host + token + CA (public API clusters).
# Integration id + Terraform state are stashed (encrypted) in config_service so the
# deregister path can tear it down. The ServiceAccount is bound to cluster-admin by
# design: Entitle's Kubernetes integration documents and requires it. A general RBAC
# broker can only grant permissions it already holds (K8s privilege-escalation
# prevention), so cluster-admin is necessary for Entitle to create short-lived access
# to arbitrary resources on a user's behalf — it is not a placeholder to scope down.
# See https://docs.beyondtrust.com/entitle/docs/entitle-integration-kubernetes.

VALID_ENTITLE_CLUSTER_ACTIONS = ("register", "deregister")

#: The Rancher NODE's Entitle actions. A superset of the per-cluster pair, because the
#: node is the one Entitle target this dashboard also owns the FIREWALL of —
#: ``reachability`` re-applies that firewall without touching the integration. It is
#: the only way out of the state a deploy-time auto-register used to leave behind (an
#: integration Entitle cannot reach), since ``register`` is not idempotent and running
#: it again would strand the existing integration rather than repair it.
VALID_ENTITLE_RANCHER_ACTIONS = ("register", "deregister", "reachability")


def _kubeconfig_host_ca(kubeconfig: str) -> tuple:
    """(API server URL, CA PEM) for the current-context cluster — or ("",""). """
    try:
        cfg = yaml.safe_load(kubeconfig) or {}
        cur = cfg.get("current-context")
        cl_name = None
        for ctx in cfg.get("contexts", []):
            if ctx.get("name") == cur:
                cl_name = (ctx.get("context") or {}).get("cluster")
                break
        clusters = cfg.get("clusters") or []
        cluster = next((c for c in clusters if c.get("name") == cl_name), None) or (clusters[0] if clusters else {})
        cdata = cluster.get("cluster") or {}
        host = cdata.get("server", "") or ""
        ca_b64 = cdata.get("certificate-authority-data", "") or ""
        ca = base64.b64decode(ca_b64).decode("utf-8") if ca_b64 else ""
        return host, ca
    except Exception as exc:  # noqa: BLE001
        logger.warning("kubeconfig host/CA parse failed: %s", exc)
        return "", ""


# ── Moved to k8s_sa_tokens.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_sa_tokens import (  # noqa: E402,F401
    _entitle_k8s_rbac_manifest,
    _extract_marker_token,
    _mint_entitle_sa_token,
    _mint_pra_sa_token,
    _run_sa_token_oneshot,
    _sa_token_oneshot_command,
)


async def register_cluster_in_entitle(cluster_id: str, action: str = "register") -> None:
    """Register (or deregister) a managed cluster as an Entitle Kubernetes integration.
    Background task. In-Cluster when the Entitle agent is installed on this cluster;
    External (mint SA + token) otherwise."""
    from ..database import SessionLocal
    from . import config_service, entitle_registration_service as ent
    db = SessionLocal()
    try:
        row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
        if row is None:
            return
        user_prefix = _cfg("entitle_k8s_user_prefix", "entitle")

        if action == "deregister":
            state = config_service.get(f"entitle_k8s_tfstate_{cluster_id}")
            if state:
                # Raise on a failed destroy and KEEP the stored state — it is the only
                # handle on the tenant-side integration, so clearing it after a failure
                # would orphan the object in Entitle with no way to remove it later.
                await ent.deregister(state)
            config_service.set(f"entitle_k8s_tfstate_{cluster_id}", "")
            config_service.set(f"entitle_k8s_integration_id_{cluster_id}", "")
            return

        # A register REPLACES the cluster's recorded integration, so remove that one
        # first. Only one state slot exists per cluster, and overwriting it orphaned the
        # previous integration in the tenant with no handle left to delete it. An
        # orphaned private integration also pins the agent token: Entitle refuses to
        # delete a token "used by integrations", which failed every later decommission
        # of the agent's host cluster (gke-east, 2026-09-30: a second Register click
        # orphaned a1d7dca9). A failed deregister raises and keeps the state, so a
        # retry converges instead of adding a second integration.
        prior_state = config_service.get(f"entitle_k8s_tfstate_{cluster_id}")
        prior_id = config_service.get(f"entitle_k8s_integration_id_{cluster_id}")
        if prior_state:
            await ent.deregister(prior_state)
            config_service.set(f"entitle_k8s_tfstate_{cluster_id}", "")
            config_service.set(f"entitle_k8s_integration_id_{cluster_id}", "")
            logger.info("cluster %s: removed its previous Entitle integration %s before "
                        "re-registering", row.name, prior_id or "(id not recorded)")
        elif prior_id:
            raise K8sError(
                f"cluster {row.name} is already registered as Entitle integration "
                f"{prior_id}, but its Terraform state was not recorded, so the dashboard "
                f"cannot remove it. Delete integration {prior_id} in the Entitle console "
                f"(Integrations), run Deregister on this cluster to clear the record, "
                f"then register again.")

        kubeconfig = resolve_kubeconfig(db, cluster_id)
        in_cluster = config_service.get("entitle_agent_cluster_id") == cluster_id
        if in_cluster:
            result = await ent.register_kubernetes(name=row.name, private=True, user_prefix=user_prefix)
        else:
            host, ca = _kubeconfig_host_ca(kubeconfig)
            if not host:
                raise K8sError("could not parse the API server host from the cluster kubeconfig")
            logger.warning(
                "cluster %s has no Entitle agent installed — registering the k8s connector in "
                "External/service-account mode: Entitle's cloud connects directly to the API server (%s) "
                "with a minted SA token, which is unhealthy for a private/unreachable API. Install the "
                "Entitle agent and re-register for In-Cluster (agent-brokered) access.", row.name, host)
            ns = _cfg("entitle_agent_namespace", "entitle")
            sa = _cfg("entitle_k8s_sa_name", "entitle-access")
            secret = f"{sa}-token"
            # Apply + token readback in ONE runner invocation, sentinel-wrapped.
            # The old apply-then-poll-the-Secret loop was both slow (each poll is a
            # fresh ~2-min container on a cloud runner) and unsafe: it base64-decoded
            # the runner's raw combined output, which on Cloud Run could be a platform
            # log line instead of the jsonpath value ("Container called exit(0)." →
            # UnicodeDecodeError 0x89). Same pattern as _mint_pra_sa_token.
            token = await _mint_entitle_sa_token(kubeconfig, ns, sa, secret,
                                                 target_cloud=row.cloud)
            result = await ent.register_kubernetes(
                name=row.name, private=False, user_prefix=user_prefix,
                host=host, token=token, ca_cert=ca)

        config_service.set(f"entitle_k8s_integration_id_{cluster_id}", result.get("integration_id") or "")
        config_service.set(f"entitle_k8s_tfstate_{cluster_id}", result.get("tf_state_json") or "")
        logger.info("cluster %s registered as Entitle Kubernetes integration %s (%s)",
                    row.name, result.get("integration_id"), "in-cluster" if in_cluster else "external")
    finally:
        db.close()


async def run_entitle_register(db: Session, *, cluster_id: str, job_id: str,
                               action: str = "register") -> None:
    """Worker entry for a ``k8s_entitle_register`` job: drive
    :func:`register_cluster_in_entitle` with Job tracking."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        await broadcast_progress(job_id, 20, f"Entitle Kubernetes integration: {action}…")
        await register_cluster_in_entitle(cluster_id, action)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        logger.exception("entitle k8s register job failed cluster=%s", cluster_id)
        return
    job_service.set_completed(db, job_id)


async def register_rancher_in_entitle(action: str = "register") -> dict:
    """Register (or deregister) the central Rancher NODE as an Entitle **Rancher**
    integration. Node-scoped (not per-cluster) — the node is the singleton mgmt
    plane. With a public source-restricted server-url, Entitle's cloud can reach
    it directly (``private=False``, no agent token); keep ``entitle_rancher_private``
    for tenants who lock the node behind CIDRs Entitle can't traverse. Writes
    ``entitle_rancher_integration_id`` + ``entitle_rancher_tfstate`` (consumed by
    deregister). Returns what the caller should show an operator — the registered URL
    and the new id — or ``{}`` for a deregister. Background task."""
    from . import config_service, entitle_registration_service as ent

    if action == "deregister":
        state = config_service.get("entitle_rancher_tfstate")
        if state:
            try:
                await ent.deregister(state)
            except Exception as exc:
                logger.warning("entitle rancher deregister failed (non-fatal): %s", exc)
        config_service.set("entitle_rancher_tfstate", "")
        config_service.set("entitle_rancher_integration_id", "")
        return {}

    server_url = _cfg("rancher_server_url")
    api_token = _cfg("rancher_api_token")
    if not (server_url and api_token):
        raise K8sError("Rancher node is not running — deploy it before registering in Entitle")
    verify = config_service.get_bool("rancher_verify_tls", False)
    private = config_service.get_bool("entitle_rancher_private", False)
    result = await ent.register_rancher(
        name=_cfg("entitle_rancher_app_slug", "rancher"),
        server_url=server_url, api_token=api_token, verify=verify, private=private)
    config_service.set("entitle_rancher_integration_id", result.get("integration_id") or "")
    config_service.set("entitle_rancher_tfstate", result.get("tf_state_json") or "")
    logger.info("Rancher node registered as Entitle integration %s (url=%s, private=%s)",
                result.get("integration_id"), result.get("url"), private)
    # Returned (and put in the job result by the caller) because a wrong url is
    # reported by Entitle's connector as a bare JSON-decode error that names neither
    # the URL nor Rancher — so this is the only place it can be checked from.
    return {"entitle_url": result.get("url") or "",
            "integration_id": result.get("integration_id") or ""}


async def apply_entitle_reachability(db, action: str = "register") -> dict:
    """Re-apply the node's firewall so its source set matches the integration that now
    exists (or no longer does), and report what the operator still has to fix.

    **Every path that creates the integration must call this**, and the deploy tail did
    not until 2026-09-22. The firewall half is not incidental: a ``private = false``
    integration is dialled DIRECTLY by Entitle's cloud, and its egress ranges are a
    source hitting the node's allow-list exactly like a Gateway's /32 — but
    registration talks to Entitle's *API*, never to the node, so it succeeds whether or
    not the node admits Entitle. Skip this and the first symptom is a connect TIMEOUT
    on the Entitle side, which reads like a broken integration rather than a missing
    firewall rule.

    The deploy path made that trap easy to fall into, because there the ordering does
    the damage on its own: the merge runs at 10%, long before the 90% auto-register
    creates the integration :func:`rancher_node_service._entitle_cidrs` gates on, so
    the ranges were computed as "no integration → none" and the node came up closed to
    Entitle with nothing saying so.

    Both directions: register ADDS Entitle's ranges, deregister takes them away again.
    Best-effort — the integration is real either way, and failing the caller here would
    report a registration that did happen as not having happened — so the outcome is
    RETURNED (for a job result, an API response) rather than left in a worker log.
    """
    from . import config_service, entitle_egress, rancher_node_service
    out: dict = {}
    try:
        fw = await rancher_node_service.refresh_rancher_firewall(db)
        out["firewall"] = fw.get("skipped") or "updated"
    except Exception as exc:
        logger.warning("Rancher firewall refresh after entitle %s failed "
                       "(continuing): %s", action, exc)
        out["firewall_warning"] = (
            f"The node firewall was not re-applied: {exc} Re-apply it from "
            f"Settings → Kubernetes, or redeploy the node.")

    if action != "deregister" and not config_service.get_bool("entitle_rancher_private", False):
        gap = entitle_egress.unconfigured_warning()
        if gap:
            # The one case where the caller succeeds and the feature still does not
            # work. Said in the result an operator opens, because nothing downstream
            # will say it: the integration is live and looks healthy.
            logger.warning("Rancher entitle %s: %s", action, gap)
            out["reachability_warning"] = gap
        else:
            out["entitle_source_cidrs"] = entitle_egress.cidrs()
    return out


async def run_rancher_entitle_register(db: Session, *, job_id: str,
                                       action: str = "register") -> None:
    """Worker entry for a ``rancher_entitle_register`` job: drive
    :func:`register_rancher_in_entitle` with Job tracking, then re-apply the node's
    firewall (:func:`apply_entitle_reachability`) so Entitle can actually reach what it
    just registered.

    ``action="reachability"`` runs the firewall half ALONE. That is the repair for a
    node whose integration was created by the deploy tail before that path re-applied
    the firewall: the integration is fine and only the allow-list is stale, and
    :func:`register_rancher_in_entitle` is not idempotent, so re-registering would
    strand the existing integration instead of fixing it.
    """
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    registered: dict = {}
    if action != "reachability":
        try:
            await broadcast_progress(job_id, 20, f"Entitle Rancher integration: {action}…")
            registered = await register_rancher_in_entitle(action) or {}
        except Exception as exc:
            job_service.set_failed(db, job_id, str(exc))
            logger.exception("entitle rancher register job failed action=%s", action)
            return

    result: dict = {"action": action, **registered}
    await broadcast_progress(job_id, 70, "Updating the node firewall…")
    result.update(await apply_entitle_reachability(db, action))
    job_service.set_completed(db, job_id, result)


# ── Phase 3b: native PRA tunnel_type=k8s jump (beyondtrust/sra) + Entitle JIT ──
#
# Community provisions the PRA tunnel with the beyondtrust/sra Terraform provider
# (terraform_pra_service) — never btapi — matching the managed-database tunnel.
# The tunnel routes through a configurable Jumpoint (the "separate jumpoint"),
# looked up by NAME. The in-cluster Jumpoint pod (the prod plan's primary host)
# is out of scope here.

def _cfg(key: str, default: str = "") -> str:
    from . import config_service
    from ..config import settings
    val = config_service.get(key)
    if val:
        return val
    return str(getattr(settings, key, "") or default)


# ── Password-Safe-managed ServiceAccount token ────────────────────────────────
#
# The token _mint_pra_sa_token creates can instead be a Password Safe managed
# account, rotated by the "Kubernetes Service Account Token" plugin. Once it is,
# the dashboard must stop minting: the plugin sweeps only the token Secrets
# carrying ITS OWN labels (beyondtrust.com/managed-by=password-safe), so the
# Secret this module creates — which has an annotation and no labels — would never
# be swept and would stay valid forever. That is not a broken PRA copy; it is
# worse and quieter: a permanent, unrotatable, unaudited cluster-admin bearer
# token, defeating the only reason to choose the revoking token mode.
#
# See services/ps_k8s_token_service.py and docs/design/k8s-sa-token-rotation.md.

# ClusterRole names + rules from the plugin's own scripts/rbac.yaml.
_PS_ROTATOR_ROLE = "password-safe-token-rotator"
_PS_ROTATOR_ROLE_BOUND = "password-safe-token-rotator-bound"


def _ps_rotator_rbac_manifest(*, mode: str, subject_kind: str, subject_name: str,
                              subject_namespace: str = "") -> str:
    """ClusterRole + ClusterRoleBinding for the rotation plugin's functional account.

    LongLived needs ``serviceaccounts`` get/list plus ``secrets``
    create/get/list/delete, because it rotates by creating a new token Secret and
    deleting the old ones. Bound needs ``serviceaccounts/token`` create and **no
    access to Secrets at all** — strictly less privilege, which is the reason to
    prefer it where a brief stale window is acceptable.

    Deliberately NOT folded into _entitle_k8s_rbac_manifest: that manifest renders a
    cluster-admin binding for a different subject, is shared with the Entitle
    External-Access path, and is re-rendered and ``kubectl delete``d by
    deregister_pra_tunnel — so anything added to it would be destroyed when the PRA
    tunnel is removed, and this RBAC has to outlive the tunnel."""
    bound = (mode or "").strip().lower() == "bound"
    role = _PS_ROTATOR_ROLE_BOUND if bound else _PS_ROTATOR_ROLE
    if bound:
        rules = (
            '  - apiGroups: [""]\n'
            '    resources: ["serviceaccounts"]\n'
            '    verbs: ["get", "list"]\n'
            '  - apiGroups: [""]\n'
            '    resources: ["serviceaccounts/token"]\n'
            '    verbs: ["create"]\n'
        )
    else:
        rules = (
            '  - apiGroups: [""]\n'
            '    resources: ["serviceaccounts"]\n'
            '    verbs: ["get", "list"]\n'
            '  - apiGroups: [""]\n'
            '    resources: ["secrets"]\n'
            '    verbs: ["create", "get", "list", "delete"]\n'
        )
    manifest = (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n"
        f"  name: {role}\nrules:\n{rules}"
    )
    if not subject_name:
        # No subject configured: apply the role only. Harmless and idempotent, and
        # Password Safe's own Verify Functional Account names what is still missing.
        return manifest

    subject = f"- kind: {subject_kind}\n  name: {subject_name}\n"
    if subject_kind == "ServiceAccount":
        subject += f"  namespace: {subject_namespace}\n"
    else:
        # A User/Group subject needs the RBAC API group; a ServiceAccount must NOT
        # have it. Getting this wrong is silently accepted and matches nothing.
        subject += "  apiGroup: rbac.authorization.k8s.io\n"
    return (
        manifest + "---\n"
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n"
        f"  name: {role}-binding\n"
        "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n"
        f"  name: {role}\nsubjects:\n{subject}"
    )


def _ps_rotator_subject(cloud: str) -> tuple:
    """``(kind, name, namespace)`` for the rotator ClusterRoleBinding, from config.

    The subject differs per cloud and a wrong one fails as an opaque 401/403 at the
    first rotation rather than at bind time, so each cloud names its own config key
    and a missing one is reported by name.

    These come from config rather than being derived because the dashboard only knows
    the functional account's NAME — its cloud identity lives in Password Safe. AKS
    needs the service principal's object id, which is a different GUID from the client
    id in the functional account's username and would require a Graph lookup; and an
    AWS access key id cannot be mapped to a principal ARN at all without the secret.
    GKE is the exception: there the functional account's own name IS the subject, so
    the caller passes it in when config is blank.

    None of which holds once a rotation has been ATTEMPTED: the AKS 403 names the
    principal it refused, and ``ps_k8s_token_service._harvest_aks_principal_oid`` reads
    the object id back out of it for the remedy. That is a failure-path affordance, not
    a substitute for the config key — bind time is before any rotation has run."""
    c = (cloud or "").strip().lower()
    if c == "gcp":
        return ("User", _cfg("k8s_ps_rotator_gke_sa_email"), "")
    if c == "azure":
        return ("User", _cfg("k8s_ps_rotator_aks_sp_object_id"), "")
    if c == "aws":
        return ("User", _cfg("k8s_ps_rotator_eks_username", "passwordsafe-rotator"), "")
    return ("ServiceAccount",
            _cfg("k8s_ps_rotator_bootstrap_sa", "password-safe-rotator"),
            _cfg("k8s_ps_rotator_bootstrap_namespace", "beyondtrust"))


async def apply_ps_rotator_rbac(db: Session, cluster_id: str, *, mode: str,
                                subject_name: str = "") -> str:
    """Apply the rotator ClusterRole (+ binding when a subject is known). Returns a
    human-readable note for the job result."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    kind, name, namespace = _ps_rotator_subject(row.cloud)
    name = subject_name or name
    manifest = _ps_rotator_rbac_manifest(
        mode=mode, subject_kind=kind, subject_name=name, subject_namespace=namespace)
    if kind == "ServiceAccount" and name:
        # The generic path's bootstrap ServiceAccount has to exist before it can be
        # bound; on the cloud paths the subject is a cloud identity we never create.
        manifest = (
            "apiVersion: v1\nkind: Namespace\nmetadata:\n"
            f"  name: {namespace}\n---\n"
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n"
            f"  name: {name}\n  namespace: {namespace}\n---\n" + manifest
        )
    await _apply_manifest_via_runner(
        resolve_kubeconfig(db, cluster_id), manifest, target_cloud=row.cloud,
        db=db, cluster=row)
    if not name:
        return ("rotator ClusterRole applied; no binding subject is configured for "
                f"{row.cloud or 'this cloud'} — run Verify Functional Account in Password "
                "Safe, which names the missing verbs and prints the ClusterRole to apply")
    return f"rotator RBAC applied ({kind} {name})"


async def remove_ps_rotator_rbac(db: Session, cluster_id: str, *, mode: str) -> None:
    """Best-effort teardown of the rotator ClusterRole + binding."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        return
    kind, name, namespace = _ps_rotator_subject(row.cloud)
    manifest = _ps_rotator_rbac_manifest(
        mode=mode, subject_kind=kind, subject_name=name, subject_namespace=namespace)
    await _delete_manifest_via_runner(
        resolve_kubeconfig(db, cluster_id), manifest, target_cloud=row.cloud,
        db=db, cluster=row)


async def delete_legacy_pra_token_secret(db: Session, cluster_id: str) -> None:
    """Delete the dashboard-minted ``<sa>-token`` Secret.

    Called ONLY after the PRA Vault account carries a Password-Safe-issued token —
    delete it any earlier and the brokered session loses the credential it is
    currently using. Deleting the Secret, not the manifest: the manifest also carries
    the Namespace, ServiceAccount and ClusterRoleBinding, all of which must survive
    (the plugin binds every token it issues to the ServiceAccount's uid, so recreating
    the SA would invalidate every token Password Safe has issued)."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        return
    ns = _cfg("pra_k8s_namespace", "pra-access")
    sa = _cfg("pra_k8s_sa_name", "pra-access")
    command = (f"kubectl -n {shlex.quote(ns)} delete secret {shlex.quote(f'{sa}-token')} "
               f"--ignore-not-found")
    kubeconfig = resolve_kubeconfig(db, cluster_id)
    # On the cluster's owned agent the same delete is a Secret manifest: a step names an
    # object, never a command.
    secret = yaml.safe_dump({"apiVersion": "v1", "kind": "Secret",
                             "metadata": {"name": f"{sa}-token", "namespace": ns}})
    await _on_agent(db, row, [{"kind": "delete", "manifest": secret}],
                    lambda: _run_cluster_command(kubeconfig, command, target_cloud=row.cloud))


async def _resolve_pra_sa_token(db: Session, row: K8sCluster, kubeconfig: str) -> tuple:
    """``(token, source)`` for PRA Vault injection.

    ``source`` is ``"password_safe"`` when this cluster's ServiceAccount token is a
    Password Safe managed account: the CURRENT value is checked out of Password Safe
    and nothing is minted. Minting here would leave an unlabelled token Secret the
    rotation plugin never sweeps — a cluster-admin credential nothing rotates (see
    the section comment above). Otherwise ``"minted"``, and the legacy mint runs."""
    if row.ps_token_account_id:
        from . import ps_k8s_token_service
        return await ps_k8s_token_service.current_token(db, row.id), "password_safe"
    return await _mint_pra_sa_token(kubeconfig, target_cloud=row.cloud), "minted"


# ── Moved to k8s_kubeconfigs.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_kubeconfigs import (  # noqa: E402,F401
    _EMBEDDED_CREDENTIAL_KEYS,
    _KUBELOGIN_MACHINE_LOGINS,
    _connect_gateway_kubeconfig,
    _dex_oidc_login_kubeconfig,
    _dex_settings,
    _embedded_credential_keys,
    _entra_aks_user_login_kubeconfig,
    _oidc_login_kubeconfig,
    _onprem_dex_tunnel_kubeconfig,
    _repoint_kubeconfig_to_tunnel,
    build_api_tunnel_kubeconfig,
    build_entra_oidc_kubeconfig,
    dex_trust_key,
)


# ── The dashboard's own identity on on-prem clusters (Slice 4) ───────────────
# k3s-dashboard-auth.yml makes the API server trust the dashboard's SPIFFE issuer for one
# audience per cluster; this side mints a JWT-SVID for that audience and puts it in the
# kubeconfig every routine operation uses. Thirty minutes, so a long `helm --wait` does not
# outlive its token; re-minted once ten remain. In memory only, like the EKS/AKS/GKE
# tokens _runner_kubeconfig mints — never in a file.

SPIFFE_K8S_TTL_S = 1800
_SPIFFE_K8S_REMINT_S = 600
_SPIFFE_K8S_USER = "vm-dashboard-spiffe"
_svid_cache: dict = {}
_svid_lock = threading.Lock()


def spiffe_trust_key(cluster_id: str) -> str:
    return f"k8s_spiffe_trusted_{cluster_id}"


def dashboard_audience(cluster_id: str) -> str:
    """This cluster's audience for the dashboard's JWT-SVID: ``<issuer>/k8s/<cluster id>``.
    Per cluster, so a token one API server sees cannot be replayed at another. The play
    is given exactly this string (the Kubernetes page shows it)."""
    from . import dashboard_identity
    issuer = dashboard_identity.issuer()
    return f"{issuer}/k8s/{cluster_id}" if issuer else ""


def _spiffe_trusted(row) -> bool:
    from . import config_service
    return (row.cloud == "local"
            and config_service.get(spiffe_trust_key(row.id)) in ("1", "true", "yes"))


def _dashboard_svid(cluster_id: str, now: Optional[float] = None) -> str:
    """A JWT-SVID for the dashboard, for this cluster's audience, cached per process."""
    from . import dashboard_identity, dashboard_spire
    now = time.time() if now is None else now
    with _svid_lock:
        hit = _svid_cache.get(cluster_id)
        if hit and hit[1] - now > _SPIFFE_K8S_REMINT_S:
            return hit[0]
    breakglass = ("Untick 'Trusts dashboard identity' on the Kubernetes page to fall back "
                  "to the stored admin kubeconfig (break-glass).")
    if not dashboard_identity.enabled():
        raise K8sError("This cluster is marked as trusting the dashboard's identity, but "
                       "the dashboard's SPIFFE identity is off (Settings → SPIFFE and SPIRE). "
                       + breakglass)
    audience = dashboard_audience(cluster_id)
    try:
        td = dashboard_spire.trust_domain()
        token = dashboard_spire.mint_jwt(audience, SPIFFE_K8S_TTL_S, td)
        dashboard_identity._check_minted(token, audience, dashboard_spire.dashboard_id(td),
                                         dashboard_identity.issuer())
    except (dashboard_spire.DashboardSpireError, dashboard_identity.IdentityError) as exc:
        raise K8sError(f"Could not mint the dashboard's token for this cluster: {exc} "
                       + breakglass) from exc
    exp = float(dashboard_identity.claims(token).get("exp") or now + SPIFFE_K8S_TTL_S)
    with _svid_lock:
        _svid_cache[cluster_id] = (token, exp)
    return token


def _spiffe_kubeconfig(row, stored: str) -> str:
    """The stored kubeconfig's cluster (server and CA kept) with the dashboard's JWT-SVID
    as its only user. The client certificate and key are not carried over."""
    cfg = yaml.safe_load(stored) or {}
    contexts = cfg.get("contexts") or []
    current = cfg.get("current-context")
    ctx = next((c for c in contexts if c.get("name") == current), None) or (
        contexts[0] if contexts else {})
    cluster_name = (ctx.get("context") or {}).get("cluster")
    clusters = cfg.get("clusters") or []
    cluster = next((c for c in clusters if c.get("name") == cluster_name), None) or (
        clusters[0] if clusters else None)
    if not cluster:
        raise K8sError(f"cluster {row.id}'s stored kubeconfig names no cluster to reach")
    token = _dashboard_svid(row.id)
    context = {"cluster": cluster["name"], "user": _SPIFFE_K8S_USER}
    namespace = (ctx.get("context") or {}).get("namespace")
    if namespace:
        context["namespace"] = namespace
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config",
        "clusters": [cluster],
        "users": [{"name": _SPIFFE_K8S_USER, "user": {"token": token}}],
        "contexts": [{"name": _SPIFFE_K8S_USER, "context": context}],
        "current-context": _SPIFFE_K8S_USER,
    }, sort_keys=False)


def set_spiffe_trust(db: Session, cluster_id: str, trusted: bool) -> dict:
    """Record (or clear) that an on-prem cluster's API server trusts the dashboard's own
    SPIFFE identity — the operator's statement that k3s-dashboard-auth.yml has run."""
    from . import config_service, dashboard_identity
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    if row.cloud != "local":
        raise K8sError("'Trusts dashboard identity' applies to on-prem clusters; managed "
                       "clusters already get short-lived tokens from their cloud")
    if trusted and not dashboard_identity.enabled():
        raise K8sError("Turn on the dashboard's SPIFFE identity (Settings → SPIFFE and SPIRE) "
                       "first: the cluster would trust a token nothing mints.")
    config_service.set(spiffe_trust_key(cluster_id), "1" if trusted else "")
    with _svid_lock:
        _svid_cache.pop(cluster_id, None)
    return {"cluster_id": cluster_id, "spiffe_trusted": bool(trusted),
            "dashboard_audience": dashboard_audience(cluster_id)}


def set_dex_trust(db: Session, cluster_id: str, trusted: bool) -> dict:
    """Record (or clear) that an on-prem cluster's API server trusts Dex."""
    from . import config_service
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    if row.cloud != "local":
        raise K8sError("'Trusts Dex' applies to on-prem clusters; managed clusters keep "
                       "their native authentication")
    config_service.set(dex_trust_key(cluster_id), "1" if trusted else "")
    return {"cluster_id": cluster_id, "dex_trusted": bool(trusted)}


# ── Which IdP a managed cluster federates with ────────────────────────────────
#
# Entra was the only one. EKS takes any OIDC issuer and a GCP workforce pool can front
# any OIDC IdP, so the provider is a setting (k8s_oidc_provider): ``entra`` keeps its
# own keys and behaviour exactly; okta / pingone / oidc share the k8s_oidc_* keys. AKS
# is the exception — its managed AAD integration trusts Entra and nothing else — so an
# AKS cluster is always ``entra`` whatever the setting says. k8s_entra_fed_<cid> holds
# the provider a cluster was federated WITH ("1" predates the choice and means entra),
# so disable undoes the right thing after the setting has changed.

K8S_OIDC_PROVIDERS = {
    "entra": "Entra ID",
    "okta": "Okta",
    "pingone": "PingOne",
    "oidc": "OIDC",
}
_OIDC_GRANT_TYPES = ("device-code", "authcode")


# ── Moved to k8s_impersonation.py ──
# Re-exported so every `k8s_service.NAME` (private ones included) still resolves. The
# code there reaches the shared helpers THROUGH this module at call time, so a test
# that patches one here still reaches it.
from .k8s_impersonation import (  # noqa: E402,F401
    _ENTRA_GROUP_BINDING_NAME,
    _IMPERSONATOR_NAME,
    _configured_oidc_provider,
    _default_rbac_group,
    _eks_groups_prefix,
    _entitle_impersonator_manifest,
    _entra_group_bind_command,
    _entra_group_crb_manifest,
    _entra_group_unbind_command,
    _federated_provider,
    _rbac_group_subject,
    _workforce_principalset,
    apply_impersonator_binding,
    bind_entra_group,
    cluster_oidc_provider,
    oidc_provider_for,
    remove_impersonator_binding,
    run_group_binding,
    run_impersonator_binding,
    unbind_entra_group,
)


# ── Entra OIDC federation → cluster trust (real-identity JIT) ─────────────────
#
# Make a cluster TRUST Entra as the token issuer so a user's own Entra token (not
# an impersonation subject, not the dashboard's cloud SP) authenticates and its
# group OIDs match the RBAC `Group` binding done by bind_entra_group. Per-cluster
# action, per cloud: EKS associates a shared Entra app as an OIDC identity provider
# (bare group OID subject, matching AKS); AKS is native (no-op); GKE uses Workforce
# Identity Federation + Connect Gateway (Phase 2). Enable state is tracked in
# config_service (k8s_entra_fed_{cid}); the EKS name+region are cached alongside
# (k8s_entra_fed_eks_{cid}) so disable works without re-reading the kubeconfig.

def _entra_oidc_settings() -> dict:
    """Resolve the shared Entra OIDC app settings for EKS federation. Issuer derives
    from azure_tenant_id when entra_oidc_issuer_url is unset. Raises when the client
    id (audience) or a resolvable issuer is missing."""
    client_id = _cfg("entra_oidc_client_id")
    if not client_id:
        raise K8sError("no Entra OIDC app configured — set entra_oidc_client_id on "
                       "Settings (k8s panel): the shared Entra app registration's "
                       "Application (client) ID")
    issuer = _cfg("entra_oidc_issuer_url")
    if not issuer:
        tenant = _cfg("azure_tenant_id")
        if not tenant:
            raise K8sError("no Entra issuer — set entra_oidc_issuer_url, or azure_tenant_id "
                           "to derive https://login.microsoftonline.com/<tenant>/v2.0")
        issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"
    return {
        "client_id": client_id,
        "issuer": issuer,
        "username_claim": _cfg("entra_oidc_username_claim", "oid") or "oid",
        "groups_claim": _cfg("entra_oidc_groups_claim", "groups") or "groups",
    }


def _oidc_settings(provider: str) -> dict:
    """The app a cluster federated with ``provider`` trusts, plus how EKS maps its
    claims and how kubelogin signs in. Entra resolves exactly as it always has. The
    others need an explicit issuer and client: there is no tenant to derive one from."""
    if provider == "entra":
        return {**_entra_oidc_settings(), "provider": "entra", "username_prefix": "entra:",
                "groups_prefix": "", "grant_type": "device-code"}
    label = K8S_OIDC_PROVIDERS[provider]
    issuer = _cfg("k8s_oidc_issuer_url").strip()
    client_id = _cfg("k8s_oidc_client_id").strip()
    if not issuer or not client_id:
        raise K8sError(f"no {label} app configured — set k8s_oidc_issuer_url and "
                       "k8s_oidc_client_id on Settings (k8s panel): the issuer exactly as "
                       "its discovery document advertises it, and the public client "
                       "kubelogin signs in with")
    if not issuer.startswith("https://"):
        raise K8sError(f"the {label} issuer must be an https:// URL (got {issuer!r})")
    grant = (_cfg("k8s_oidc_grant_type", "device-code") or "device-code").strip().lower()
    if grant not in _OIDC_GRANT_TYPES:
        raise K8sError(f"k8s_oidc_grant_type must be one of {', '.join(_OIDC_GRANT_TYPES)}")
    return {
        "provider": provider,
        "client_id": client_id,
        "issuer": issuer,
        "username_claim": _cfg("k8s_oidc_username_claim", "sub").strip() or "sub",
        "groups_claim": _cfg("k8s_oidc_groups_claim", "groups").strip() or "groups",
        "username_prefix": f"{provider}:",
        "groups_prefix": _eks_groups_prefix(provider),
        "grant_type": grant,
    }


def _eks_name_region(kubeconfig: str) -> tuple:
    """Extract the EKS cluster name + region from a stored EKS kubeconfig's
    ``aws eks get-token`` exec args (robust for both provisioned and registered
    clusters). ("", "") when the kubeconfig isn't an EKS exec config."""
    try:
        cfg = yaml.safe_load(kubeconfig) or {}
        for u in (cfg.get("users") or []):
            exec_blk = (u.get("user") or {}).get("exec") or {}
            args = exec_blk.get("args") or []
            if exec_blk.get("command") == "aws" and "get-token" in args:
                def _arg(flag: str, args=args) -> str:
                    return args[args.index(flag) + 1] if (flag in args and args.index(flag) + 1 < len(args)) else ""
                return _arg("--cluster-name"), _arg("--region")
    except Exception:
        pass
    return "", ""


async def enable_entra_federation(db: Session, cluster_id: str) -> dict:
    """Make the cluster TRUST the configured IdP (k8s_oidc_provider) so users
    authenticate as themselves. EKS: associate the IdP's app as the cluster's OIDC
    identity provider (async on AWS's side — the worker polls to ACTIVE). AKS: native
    Entra (no-op, whatever the setting). GKE: Workforce Identity Federation — the pool's
    provider is whichever IdP the org created it for. Records the provider in
    config_service. A cluster federated with another provider must be disabled first:
    EKS takes one OIDC provider per cluster, and the GKE grant names the old group."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    if row is None:
        raise K8sError(f"cluster {cluster_id} not found")
    from . import config_service
    if row.cloud == "azure":
        config_service.set(f"k8s_entra_fed_{cluster_id}", "entra")
        return {"cloud": "azure", "native": True, "status": "ACTIVE", "provider": "entra"}
    provider = _configured_oidc_provider()
    current = _federated_provider(cluster_id)
    if current and current != provider:
        raise K8sError(f"this cluster is federated with {K8S_OIDC_PROVIDERS[current]}, and "
                       f"Settings now name {K8S_OIDC_PROVIDERS[provider]} — disable "
                       "federation on it first, then enable again")
    if row.cloud == "aws":
        oidc = _oidc_settings(provider)
        name, region = _eks_name_region(resolve_kubeconfig(db, cluster_id))
        if not name:
            raise K8sError("could not determine the EKS cluster name from its kubeconfig "
                           "— is this an EKS cluster with an `aws eks get-token` kubeconfig?")
        region = region or _cfg("aws_region")
        from . import aws_service
        res = await _to_thread(
            aws_service.associate_eks_oidc, name, region,
            issuer_url=oidc["issuer"], client_id=oidc["client_id"],
            username_claim=oidc["username_claim"], groups_claim=oidc["groups_claim"],
            username_prefix=oidc["username_prefix"], groups_prefix=oidc["groups_prefix"],
            config_name=provider)
        config_service.set(f"k8s_entra_fed_{cluster_id}", provider)
        config_service.set(f"k8s_entra_fed_eks_{cluster_id}", f"{name}|{region}")
        logger.info("Enabled %s OIDC federation on EKS cluster %s (region %s, already=%s)",
                    K8S_OIDC_PROVIDERS[provider], name, region, res.get("already"))
        return {"cloud": "aws", "eks_cluster": name, "region": region, "provider": provider,
                "config_name": provider, **res}
    if row.cloud == "gcp":
        # GKE: Workforce Identity Federation + Connect Gateway. Register the cluster
        # to the fleet, enable the Connect Gateway APIs, and grant the workforce
        # group's principalSet the gkehub.gateway* roles. The RBAC binding (the
        # principalSet ClusterRoleBinding) is applied by the separate Entra-group action.
        from . import gcp_service
        project = _cfg("gcp_project_id")
        if not project:
            raise K8sError("gcp_project_id is not configured")
        gid = _default_rbac_group(provider)        # GKE grants the Connect Gateway IAM to it
        principal = _workforce_principalset(gid)   # also validates gcp_workforce_pool_id
        name, location = await _to_thread(
            gcp_service.find_gke_cluster, _gke_name(f"k8s-{row.name}"), project)
        await _to_thread(gcp_service.enable_connect_gateway_apis, project)
        membership = await _to_thread(
            gcp_service.register_fleet_membership, project, location, name)
        await _to_thread(gcp_service.grant_gateway_iam, principal, project)
        config_service.set(f"k8s_entra_fed_{cluster_id}", provider)
        config_service.set(f"k8s_entra_fed_gke_{cluster_id}", membership)
        logger.info("Enabled GKE WIF federation (%s) for %s (membership %s, principalSet=%s)",
                    K8S_OIDC_PROVIDERS[provider], name, membership, principal)
        return {"cloud": "gcp", "membership": membership, "location": location,
                "principal_set": principal, "status": "ACTIVE", "provider": provider}
    raise K8sError(f"IdP federation is not supported for {row.cloud} clusters")


async def disable_entra_federation(db: Session, cluster_id: str) -> dict:
    """Remove the cluster's IdP trust (idempotent, best-effort) — for the provider it
    was federated WITH, not the one Settings name now. EKS: disassociate the OIDC IdP.
    AKS: native (no-op). Clears the enable state."""
    row = db.query(K8sCluster).filter(K8sCluster.id == cluster_id).first()
    from . import config_service
    if row is None or not config_service.get(f"k8s_entra_fed_{cluster_id}"):
        return {"ok": True, "removed": False}
    provider = _federated_provider(cluster_id)
    if row.cloud == "aws":
        try:
            cached = config_service.get(f"k8s_entra_fed_eks_{cluster_id}") or ""
            if "|" in cached:
                name, region = cached.split("|", 1)
            else:
                name, region = _eks_name_region(resolve_kubeconfig(db, cluster_id))
                region = region or _cfg("aws_region")
            from . import aws_service
            await _to_thread(aws_service.disassociate_eks_oidc, name, region, provider)
        except Exception as exc:
            logger.warning("EKS OIDC disassociate for %s failed (non-fatal): %s", cluster_id, exc)
    elif row.cloud == "gcp":
        # Revoke the workforce group's Connect Gateway IAM. Leave the fleet membership
        # in place (harmless, and re-enable reuses it — deregistering is slow).
        try:
            gid = _default_rbac_group(provider)
            from . import gcp_service
            await _to_thread(
                gcp_service.revoke_gateway_iam, _workforce_principalset(gid), _cfg("gcp_project_id"))
        except Exception as exc:
            logger.warning("GKE gateway IAM revoke for %s failed (non-fatal): %s", cluster_id, exc)
    config_service.set(f"k8s_entra_fed_{cluster_id}", "")
    config_service.set(f"k8s_entra_fed_eks_{cluster_id}", "")
    config_service.set(f"k8s_entra_fed_gke_{cluster_id}", "")
    return {"ok": True, "removed": True}



async def run_entra_federation(db: Session, *, cluster_id: str, job_id: str,
                               action: str = "enable") -> None:
    """Worker entry for a ``k8s_entra_federation`` job: enable/disable the cluster's
    Entra trust. The EKS associate is asynchronous on AWS's side (several minutes,
    cluster UPDATING) — poll to ACTIVE with a heartbeat so it isn't mistaken for a
    hang. Runs in the worker (no HTTP timeout)."""
    from . import job_service, aws_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        if action == "disable":
            await broadcast_progress(job_id, 20, "Disabling IdP federation…")
            await disable_entra_federation(db, cluster_id)
            job_service.set_completed(db, job_id)
            return
        await broadcast_progress(job_id, 15, "Enabling IdP federation…")
        res = await enable_entra_federation(db, cluster_id)
        if res.get("cloud") == "aws" and res.get("status") != "ACTIVE":
            name, region = res.get("eks_cluster"), res.get("region")
            label = K8S_OIDC_PROVIDERS.get(res.get("provider"), "IdP")
            await broadcast_progress(
                job_id, 40,
                f"Associating the {label} OIDC provider — EKS makes this ACTIVE in a few minutes…")
            for i in range(60):  # ~10 min at 10s
                status = await _to_thread(aws_service.describe_eks_oidc_status, name, region,
                                          res.get("config_name") or "entra")
                if status == "ACTIVE":
                    break
                await broadcast_progress(job_id, min(40 + i, 95),
                                         f"Waiting for the OIDC provider to become ACTIVE… ({status or 'pending'})")
                await asyncio.sleep(10)
            else:
                raise K8sError("EKS OIDC provider did not reach ACTIVE in time — check the "
                               "cluster's identity-provider config on AWS and retry")
        await broadcast_progress(job_id, 100, "IdP federation enabled.")
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        logger.exception("k8s Entra-federation job failed cluster=%s action=%s", cluster_id, action)
        return
    job_service.set_completed(db, job_id)


