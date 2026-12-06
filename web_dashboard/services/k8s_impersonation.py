"""IdP group RBAC and Entitle impersonation access for managed Kubernetes clusters.

Split out of k8s_service.py: which IdP a cluster federates with (`cluster_oidc_provider`,
`oidc_provider_for`), how a group becomes an RBAC subject per cloud (`_rbac_group_subject`:
the workforce principalSet on GKE, the prefixed group on EKS), binding that group to a
ClusterRole (`bind_entra_group`, `unbind_entra_group`, `run_group_binding`), and the
Entitle impersonator grant (`apply_impersonator_binding`, `remove_impersonator_binding`,
`run_impersonator_binding`), including its GKE Cloud IAM half.

`K8S_OIDC_PROVIDERS` and `_OIDC_GRANT_TYPES` deliberately stay in k8s_service, with the
comment that explains the provider choice: the federation code there reads them too, and
the module-splits map keeps `K8S_OIDC_PROVIDERS` in the core.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
import shlex
from sqlalchemy.orm import Session


def _configured_oidc_provider() -> str:
    p = (_az._cfg("k8s_oidc_provider", "entra") or "entra").strip().lower()
    if p not in _az.K8S_OIDC_PROVIDERS:
        raise _az.K8sError(f"unknown k8s_oidc_provider {p!r} — one of {', '.join(_az.K8S_OIDC_PROVIDERS)}")
    return p


def _federated_provider(cluster_id: str) -> str:
    """The provider the cluster was federated with, or "" when it isn't."""
    from . import config_service
    v = (config_service.get(f"k8s_entra_fed_{cluster_id}") or "").strip().lower()
    if not v:
        return ""
    return v if v in _az.K8S_OIDC_PROVIDERS else "entra"


def cluster_oidc_provider(row) -> str:
    """The provider people sign in to ``row`` with: always entra on AKS, else the one
    it was federated with, else the configured one."""
    if row.cloud == "azure":
        return "entra"
    return _federated_provider(row.id) or _configured_oidc_provider()


def oidc_provider_for(db: Session, cluster_id: str) -> str:
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    return cluster_oidc_provider(row)


def _default_rbac_group(provider: str) -> str:
    """The Settings default group for ``provider``: an Entra group Object ID, or the
    group exactly as another IdP's groups claim carries it (usually its name)."""
    if provider == "entra":
        gid = _az._cfg("entra_rbac_group_id")
        if not gid:
            raise _az.K8sError("no Entra group configured — set entra_rbac_group_id on Settings "
                           "(k8s panel) or pass a group Object ID")
        return gid
    gid = _az._cfg("k8s_oidc_rbac_group_id")
    if not gid:
        raise _az.K8sError(f"no {_az.K8S_OIDC_PROVIDERS[provider]} group configured — set "
                       "k8s_oidc_rbac_group_id on Settings (k8s panel) or pass the group "
                       "as the token's groups claim carries it")
    return gid


def _eks_groups_prefix(provider: str) -> str:
    """The groups prefix EKS is associated with. Entra's is empty, as it always was:
    its groups are Object IDs, which cannot collide with anything. Other IdPs emit group
    NAMES, and one named ``system:masters`` would otherwise BE that group — so they are
    prefixed, the same way k3s-dex-auth.yml prefixes Dex's with ``dex:``."""
    return "" if provider == "entra" else f"{provider}:"


def _rbac_group_subject(row, provider: str, gid: str) -> str:
    """The RBAC ``Group`` subject a group becomes on ``row``: the workforce principalSet
    on GKE, the prefixed group on EKS, the bare group elsewhere."""
    if row.cloud == "gcp":
        return _workforce_principalset(gid)
    if row.cloud == "aws":
        return _eks_groups_prefix(provider) + gid
    return gid


# ── Entra/IdP group → cluster RBAC (real-identity JIT) ────────────────────────
#
# Bind an Entra (AAD) group to a ClusterRole on a managed cluster: any member of
# the group gets that role when they authenticate as themselves (their AAD token
# carries the group OID → matches a `Group` RBAC subject). Entitle's Entra-ID
# integration JIT-grants group membership, so this is real-identity JIT without
# the synthetic `entitle:` impersonation subject the k8s (agent) connector uses.
# The group id + role default from config (entra_rbac_group_id / _role) and are
# overridable per call; tracked in config_service (k8s_entra_group_{cid}). The
# ClusterRoleBinding is a fixed name per cluster; rebind delete-then-creates so a
# role change works (roleRef is immutable under `apply`).

_ENTRA_GROUP_BINDING_NAME = "entra-group-binding"


def _entra_group_bind_command(role: str, group_id: str) -> str:
    """Shell command that (re)binds the Entra group to ``role`` on the cluster:
    delete-then-create the fixed-name ClusterRoleBinding (so a role change applies —
    roleRef is immutable under apply) with a ``Group`` subject = the Entra Object ID.
    Prints ``ENTRA_BOUND_OK`` only when create succeeds."""
    q_name = shlex.quote(_ENTRA_GROUP_BINDING_NAME)
    q_role, q_gid = shlex.quote(role), shlex.quote(group_id)
    return (
        f"kubectl delete clusterrolebinding {q_name} --ignore-not-found 1>&2 || true; "
        f"kubectl create clusterrolebinding {q_name} --clusterrole={q_role} --group={q_gid} 1>&2 "
        "&& echo ENTRA_BOUND_OK"
    )


def _entra_group_crb_manifest(role: str, subject: str) -> str:
    """The ClusterRoleBinding ``_entra_group_bind_command`` creates, as a manifest — the
    form a cluster's owned agent applies (it runs no command a step could name)."""
    return _az.yaml.safe_dump({
        "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
        "metadata": {"name": _ENTRA_GROUP_BINDING_NAME},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                    "name": role},
        "subjects": [{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group",
                      "name": subject}],
    }, sort_keys=False)


def _entra_group_unbind_command() -> str:
    """Shell command that removes the Entra-group ClusterRoleBinding (idempotent)."""
    q_name = shlex.quote(_ENTRA_GROUP_BINDING_NAME)
    return f"kubectl delete clusterrolebinding {q_name} --ignore-not-found 1>&2; echo ENTRA_UNBOUND_OK"


def _workforce_principalset(group_oid: str) -> str:
    """The GKE Workforce-Identity RBAC subject for an Entra group: the same group
    Object ID wrapped in the workforce-pool ``principalSet`` URI (GKE can't take a
    bare group id — its authenticator only knows workforce principals). Requires
    gcp_workforce_pool_id (set on Settings → Kubernetes)."""
    pool = _az._cfg("gcp_workforce_pool_id")
    if not pool:
        raise _az.K8sError("no GCP workforce pool configured — set gcp_workforce_pool_id on "
                       "Settings (k8s panel) to federate GKE (the pool your Entra WIF "
                       "provider lives in)")
    loc = _az._cfg("gcp_workforce_location", "global") or "global"
    return (f"principalSet://iam.googleapis.com/locations/{loc}"
            f"/workforcePools/{pool}/group/{group_oid}")


async def bind_entra_group(db: Session, cluster_id: str, *, group_id: str = None,
                           role: str = None) -> dict:
    """Bind the cluster's IdP group to a ClusterRole on the cluster. group_id/role fall
    back to config (entra_rbac_group_id — or k8s_oidc_rbac_group_id for a non-Entra
    provider — and entra_rbac_group_role, default cluster-admin). Idempotent —
    delete-then-create so a role change applies. The RBAC subject is cloud-aware: the
    bare group OID on EKS/AKS for Entra, ``<provider>:<group>`` on EKS for any other IdP
    (_eks_groups_prefix), the workforce ``principalSet`` URI on GKE."""
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    provider = cluster_oidc_provider(row)
    gid = (group_id or "").strip() or _default_rbac_group(provider)
    role = (role or "").strip() or _az._cfg("entra_rbac_group_role", "cluster-admin")
    subject = _rbac_group_subject(row, provider, gid)
    kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
    on_worker = []

    async def _worker():
        on_worker.append(1)
        return await _az._run_cluster_command(
            kubeconfig, _entra_group_bind_command(role, subject), target_cloud=row.cloud)
    # Delete then apply on the cluster's owned agent (roleRef is immutable under apply).
    crb = _entra_group_crb_manifest(role, subject)
    out = await _az._on_agent(db, row, [{"kind": "delete", "manifest": crb},
                                    {"kind": "apply", "manifest": crb}], _worker)
    if not on_worker:
        out = (out or "") + "\nENTRA_BOUND_OK"     # a completed agent job is the bind
    if "ENTRA_BOUND_OK" not in (out or ""):
        _az.logger.error("Entra group bind: no success sentinel (len=%d): %r",
                     len(out or ""), (out or "")[-800:])
        raise _az.K8sError("failed to bind the Entra group to the cluster — see the job logs")
    from . import config_service
    config_service.set(f"k8s_entra_group_{cluster_id}", gid)
    config_service.set(f"k8s_entra_group_role_{cluster_id}", role)
    _az.logger.info("Bound %s group %s (subject %s) → %s on cluster %s",
                _az.K8S_OIDC_PROVIDERS[provider], gid, subject, role, row.name)
    return {"group_id": gid, "role": role, "provider": provider, "subject": subject}


async def unbind_entra_group(db: Session, cluster_id: str) -> dict:
    """Remove the cluster's Entra-group ClusterRoleBinding + clear its config keys
    (best-effort, idempotent)."""
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    from . import config_service
    if row is None or not config_service.get(f"k8s_entra_group_{cluster_id}"):
        return {"ok": True, "removed": False}
    try:
        kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
        # Delete matches by kind and name, so the role here is irrelevant.
        await _az._on_agent(db, row, [{"kind": "delete", "manifest": _entra_group_crb_manifest(
                            "cluster-admin", "x")}],
                        lambda: _az._run_cluster_command(kubeconfig, _entra_group_unbind_command(),
                                                     target_cloud=row.cloud))
    except Exception as exc:
        _az.logger.warning("Entra group unbind for %s failed (non-fatal): %s", cluster_id, exc)
    config_service.set(f"k8s_entra_group_{cluster_id}", "")
    config_service.set(f"k8s_entra_group_role_{cluster_id}", "")
    return {"ok": True, "removed": True}


async def run_group_binding(db: Session, *, cluster_id: str, job_id: str, action: str = "bind",
                            group_id: str = None, role: str = None) -> None:
    """Worker entry for a ``k8s_group_binding`` job: bind/unbind an Entra group to a
    ClusterRole on the cluster (runs as a job — the bind drives the cloud runner)."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        if action == "unbind":
            await broadcast_progress(job_id, 20, "Removing the Entra-group binding…")
            await unbind_entra_group(db, cluster_id)
        else:
            await broadcast_progress(job_id, 20, "Binding the Entra group to the cluster…")
            await bind_entra_group(db, cluster_id, group_id=group_id, role=role)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("k8s Entra-group job failed cluster=%s action=%s", cluster_id, action)
        return
    job_service.set_completed(db, job_id)


# ── Entitle impersonation access (fine-grained per-cluster JIT) ───────────────
#
# Grant the Entra group cluster-wide `impersonate` on `users` ONLY. This is the
# authN/authZ split: the group (federation) authenticates the user AND lets them
# impersonate, but they have nothing to impersonate as until the Entitle
# **Kubernetes** integration JIT-binds `<prefix>:<email>` → a role on THIS cluster.
# They then run `kubectl --as=<prefix>:<email>` (over the TCP/API tunnel on GKE —
# the tunnel_type=k8s tunnel strips Impersonate-*). Because the JIT grant is
# per-cluster, one standing group gives login everywhere but admin only where a
# grant exists — finer-grained than one group bound straight to cluster-admin.
#
# GUARDRAIL: impersonate `users` only — NEVER `groups` (`--as-group=system:masters`
# would bypass RBAC entirely) and never serviceaccounts/uids/userextras. No
# `resourceNames` — RBAC can't wildcard them (there is no way to express
# "entitle:*@domain"), so the target is any User subject; in a group-federated
# cluster only Entitle's JIT `entitle:` subjects are ever bound to a User, so the
# effective blast radius is those time-boxed grants. Tracked in config
# (k8s_impersonator_{cid}); fixed names → `kubectl apply` is idempotent.

_IMPERSONATOR_NAME = "entitle-impersonator"


def _entitle_impersonator_manifest(group_subject: str) -> str:
    """ClusterRole (impersonate `users` only) + a ClusterRoleBinding of the Entra
    group to it. ``group_subject`` is the cloud-aware RBAC subject (workforce
    ``principalSet`` URI on GKE, bare group OID on EKS/AKS)."""
    return (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n"
        f"  name: {_IMPERSONATOR_NAME}\n"
        "rules:\n"
        '- apiGroups: [""]\n  resources: ["users"]\n  verbs: ["impersonate"]\n---\n'
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n"
        f"  name: {_IMPERSONATOR_NAME}\n"
        "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n"
        f"  name: {_IMPERSONATOR_NAME}\n"
        "subjects:\n"
        "- apiGroup: rbac.authorization.k8s.io\n  kind: Group\n"
        f"  name: {_az._yaml_quote(group_subject)}\n"
    )


async def apply_impersonator_binding(db: Session, cluster_id: str, *,
                                     group_id: str = None) -> dict:
    """Grant the Entra group cluster-wide ``impersonate`` on ``users``. Reuses the
    federation group id (_default_rbac_group, per-call overridable) and
    the cloud-aware subject. Idempotent (fixed names, ``kubectl apply``). Tracked in
    config ``k8s_impersonator_{cluster_id}``.

    On **GKE** the ClusterRole is only HALF the grant: GKE authorizes ``impersonate``
    through Cloud IAM as well as RBAC, so the group's principalSet also needs
    ``container.clusters.impersonate`` (gcp_service.grant_impersonate_iam). Skipping it
    was the bug that made this whole tier fail live on 2026-07-30 with a Forbidden that
    *looks* like an RBAC problem. EKS and AKS need no cloud-side counterpart: EKS
    authorizes impersonation purely in Kubernetes RBAC, and AKS ORs the Azure RBAC
    webhook with Kubernetes RBAC so the RBAC half stands on its own (reasoned, not
    live-tested — the AKS leg of this tier has never been exercised end to end)."""
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    if row is None:
        raise _az.K8sError(f"cluster {cluster_id} not found")
    provider = cluster_oidc_provider(row)
    gid = (group_id or "").strip() or _default_rbac_group(provider)
    subject = _rbac_group_subject(row, provider, gid)
    kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
    await _az._apply_manifest_via_runner(
        kubeconfig, _entitle_impersonator_manifest(subject), target_cloud=row.cloud,
        db=db, cluster=row)
    # Cloud IAM half (GKE only). Deliberately fatal: a half-applied grant is exactly
    # the silent-partial-success that produced the original bug, and both halves are
    # idempotent so a retry is safe.
    if row.cloud == "gcp":
        from . import gcp_service
        project = _az._cfg("gcp_project_id")
        if not project:
            raise _az.K8sError("gcp_project_id is not configured — GKE impersonation needs "
                           "the project to grant container.clusters.impersonate")
        await _az._to_thread(gcp_service.grant_impersonate_iam, subject, project)
    from . import config_service
    config_service.set(f"k8s_impersonator_{cluster_id}", gid)
    _az.logger.info("Applied Entitle impersonator binding (group %s) on cluster %s", gid, row.name)
    return {"group_id": gid, "cloud_iam_granted": row.cloud == "gcp"}


async def remove_impersonator_binding(db: Session, cluster_id: str) -> dict:
    """Delete the impersonator ClusterRole + ClusterRoleBinding + clear its config
    key (best-effort, idempotent). On GKE also drops the Cloud IAM half — but only
    when no OTHER cluster still has the same group bound (see below)."""
    row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
    from . import config_service
    gid = config_service.get(f"k8s_impersonator_{cluster_id}")
    if row is None or not gid:
        return {"ok": True, "removed": False}
    try:
        # Delete matches by kind+name, so the subject value is irrelevant here —
        # pass the raw gid (skip _workforce_principalset's pool-config dependency).
        await _az._delete_manifest_via_runner(
            _az.resolve_kubeconfig(db, cluster_id),
            _entitle_impersonator_manifest(gid), target_cloud=row.cloud, db=db, cluster=row)
    except Exception as exc:  # noqa: BLE001
        _az.logger.warning("Entitle impersonator unbind for %s failed (non-fatal): %s", cluster_id, exc)
    # Cloud IAM half (GKE): the custom-role binding is PROJECT-level, so it is shared by
    # every GKE cluster using this group — ref-count before revoking or removing
    # impersonation from one cluster silently breaks `--as` on all the others.
    iam_revoked = False
    if row.cloud == "gcp":
        shared = [c.id for c in db.query(_az.K8sCluster).filter(_az.K8sCluster.cloud == "gcp").all()
                  if c.id != cluster_id and config_service.get(f"k8s_impersonator_{c.id}") == gid]
        if shared:
            _az.logger.info("Keeping the GKE impersonate IAM binding for group %s — still used by %s",
                        gid, ", ".join(shared))
        else:
            try:
                from . import gcp_service
                await _az._to_thread(gcp_service.revoke_impersonate_iam,
                                        _workforce_principalset(gid), _az._cfg("gcp_project_id"))
                iam_revoked = True
            except Exception as exc:  # noqa: BLE001
                _az.logger.warning("GKE impersonate IAM revoke for %s failed (non-fatal): %s",
                               cluster_id, exc)
    config_service.set(f"k8s_impersonator_{cluster_id}", "")
    return {"ok": True, "removed": True, "cloud_iam_revoked": iam_revoked}


async def run_impersonator_binding(db: Session, *, cluster_id: str, job_id: str,
                                   action: str = "apply", group_id: str = None) -> None:
    """Worker entry for a ``k8s_impersonator_binding`` job: apply/remove the Entitle
    impersonator binding (the apply drives the cloud runner)."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        if action == "remove":
            await broadcast_progress(job_id, 20, "Removing the impersonation binding…")
            await remove_impersonator_binding(db, cluster_id)
        else:
            await broadcast_progress(job_id, 20, "Granting the Entra group impersonation access…")
            res = await apply_impersonator_binding(db, cluster_id, group_id=group_id)
            if res.get("cloud_iam_granted"):
                # Not a wait — just say so, because the first `kubectl --as` inside the
                # propagation window still 403s and reads exactly like a missing grant.
                await broadcast_progress(
                    job_id, 100,
                    "Granted (RBAC + Cloud IAM). Cloud IAM takes ~1-2 min to propagate — "
                    "a `kubectl --as` before then can still be Forbidden.")
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("k8s impersonator job failed cluster=%s action=%s", cluster_id, action)
        return
    job_service.set_completed(db, job_id)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
