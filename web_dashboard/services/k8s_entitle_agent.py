"""Installing and removing the Entitle Kubernetes agent on a cluster (agent-cluster bootstrap).

Split out of k8s_service.py: `setup_entitle_agent` and its job entry point
`run_entitle_agent`, with what they build. That covers the agent token Secret and the
ClusterRoleBinding, the GKE ip-masq ConfigMap that keeps co-located traffic un-masqueraded,
the one-shot install and remove commands the cloud runner runs, and the closed step list
the cluster's owned agent runs instead. `VALID_ENTITLE_AGENT_ACTIONS` and the two
best-effort sentinels live here too.

Nothing in k8s_service calls into this code and no test replaces a name in it, so it moved
as one block. Registering the cluster as an Entitle integration afterwards
(`register_cluster_in_entitle`) is a separate step and stays in k8s_service.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
import shlex
from typing import Optional
from sqlalchemy.orm import Session


# ── Entitle agent install (agent-cluster bootstrap, Task 7) ────────────────────
# Helm-installs BeyondTrust's Entitle agent into a managed cluster so PRIVATE
# resources (private RDS, PRA-only VMs) registered in Entitle are reachable. Shaped
# like setup_secret_delivery — an in-cluster install run as a tracked Job — rather
# than the Portainer-coupled management plane. The agent token is resolved
# server-side from the secrets backend and applied as a K8s Secret; it never lands
# on a row, in Terraform state, or in Helm values. See
# docs/design/entitle-resource-registration.md.
#
# ⚠️ VERIFICATION GATE: confirm the entitle-agent chart repo URL
# (entitle_agent_chart_repo) and the Helm value that points at the token Secret
# (entitle_agent_existing_secret_helm_key) against the published chart. Defaults
# follow BeyondTrust's documented `helm upgrade --install entitle-agent …`; if the
# chart only accepts a plaintext token, set entitle_agent_token_plaintext_helm_key.

VALID_ENTITLE_AGENT_ACTIONS = ("install", "remove")


def _entitle_agent_secret_manifest(namespace: str, secret_name: str, token: str) -> str:
    """Namespace + the K8s Secret the entitle-agent reads ``ENTITLE_TOKEN`` from
    (the key the entitleio/entitle provider's own Kubernetes example uses)."""
    return (
        "apiVersion: v1\n"
        "kind: Namespace\n"
        "metadata:\n"
        f"  name: {namespace}\n"
        "---\n"
        "apiVersion: v1\n"
        "kind: Secret\n"
        "metadata:\n"
        f"  name: {secret_name}\n"
        f"  namespace: {namespace}\n"
        "type: Opaque\n"
        "stringData:\n"
        f"  ENTITLE_TOKEN: {_az._yaml_quote(token)}\n"
    )


def _entitle_agent_clusterrolebinding_manifest(namespace: str, sa: str) -> str:
    """A ClusterRoleBinding granting the Entitle **agent** ServiceAccount
    cluster-admin. In In-Cluster (agent-brokered) mode Entitle drives this SA to
    enumerate the cluster (namespaces, roles, clusterroles) and to create/delete
    (Cluster)RoleBindings for JIT grants. The agent Helm chart only grants a
    namespace-scoped Role for self-management, so without this the integration
    reports "Failed to fetch the resources of <cluster>". Same cluster-admin
    requirement as the External SA (see _entitle_k8s_rbac_manifest); applied as a
    separate manifest so it doesn't depend on the chart's RBAC value schema."""
    return (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n"
        "  name: entitle-agent-cluster-admin\n"
        "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\n"
        "subjects:\n"
        f"- kind: ServiceAccount\n  name: {sa}\n  namespace: {namespace}\n"
    )


# Default nonMasqueradeCIDRs for a CO-LOCATED GKE cluster in the sandbox VPC
# (10.99.0.0/16). These are the ranges we keep DIRECT (no SNAT): the jumpoint /
# vm / k8s subnets + the VPC-native pod & service ranges (so pod→VM stays direct)
# and link-local (metadata server / Workload Identity). Everything else — the
# Cloud SQL PSA range (wherever GCP allocated it) and the internet — is
# masqueraded to the node IP. Overridable via config `gcp_k8s_nonmasq_cidrs` (CSV)
# for a non-standard sandbox. Kept as SPECIFIC ranges (not the whole /16) so it's
# robust even if the PSA /20 happens to land inside 10.99.0.0/16.
_GKE_COLOCATE_NONMASQ_CIDRS = [
    "10.99.1.0/24", "10.99.2.0/24", "10.99.3.0/24",
    "10.99.128.0/18", "10.99.192.0/20", "169.254.0.0/16",
]


def _gke_ip_masq_configmap(nonmasq_cidrs: list) -> str:
    """A ``kube-system/ip-masq-agent`` ConfigMap for a co-located GKE cluster.

    Pod alias IPs are NOT re-advertised across the sandbox↔servicenetworking (PSA)
    peering, so pod→Cloud SQL replies are unroutable unless the pod's source IP is
    SNAT'd to the node IP (which IS a subnet route the PSA peering propagates).
    ip-masq-agent masquerades everything EXCEPT ``nonMasqueradeCIDRs`` — we exempt
    the in-VPC ranges (pod→VM stays direct) so only the Cloud SQL range + internet
    get SNAT'd. Applied after the agent install via the same runner as the CRB.
    NB GKE honours this only if the managed ip-masq-agent DaemonSet is running
    (verify on first bring-up; apply the upstream DaemonSet if absent)."""
    import yaml as _yaml
    cfg_text = _yaml.safe_dump(
        {"nonMasqueradeCIDRs": list(nonmasq_cidrs), "masqLinkLocal": False,
         "resyncInterval": "60s"},
        default_flow_style=False)
    manifest = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "ip-masq-agent", "namespace": "kube-system"},
        "data": {"config": cfg_text},
    }
    return _yaml.safe_dump(manifest, default_flow_style=False)


#: Echoed (to stderr) by the one-shot install command when a best-effort manifest
#: fails, so the caller can log it without failing the install.
_ENTITLE_AGENT_BEST_EFFORT_FAILED = "ENTITLE_AGENT_BEST_EFFORT_APPLY_FAILED"


def _entitle_agent_install_oneshot_command(helm_args: list, *, secret_manifest_from_stdin: bool,
                                           manifests: list, best_effort_manifests: list) -> str:
    """The whole cloud-runner half of an Entitle agent install as ONE shell command:
    [apply the token Secret from stdin] → ``helm upgrade --install`` → apply each of
    ``manifests`` (failure fails the install) → apply each of ``best_effort_manifests``
    (failure only echoes ``_ENTITLE_AGENT_BEST_EFFORT_FAILED``). One command on purpose,
    like ``_sa_token_oneshot_command``: each runner call is a fresh cloud task, and on
    Cloud Run the old helm + CRB + ip-masq sequence was three of them — ~15 min, ~11 of
    it cold starts.

    The non-secret manifests ride the command as quoted literals; stdin is left for the
    one secret-bearing consumer (the token Secret, or helm's ``-f -`` values). The runner
    pipes stdin into ``<command>`` and a pipe binds only to the first command of an
    ``&&`` list, so the whole thing is a ``{ …; }`` group — that hands stdin to the
    group, where exactly one member reads it."""
    steps = []
    if secret_manifest_from_stdin:
        steps.append("kubectl apply -f - 1>&2")
    steps.append("helm " + " ".join(shlex.quote(a) for a in helm_args))
    for m in manifests:
        steps.append(f"printf '%s' {shlex.quote(m)} | kubectl apply -f -")
    for m in best_effort_manifests:
        steps.append(f"{{ printf '%s' {shlex.quote(m)} | kubectl apply -f - "
                     f"|| echo {_ENTITLE_AGENT_BEST_EFFORT_FAILED} 1>&2; }}")
    return "{ " + " && ".join(steps) + "; }"


#: What the agent prints for a best-effort step that failed (runners/agent/dashboard_agent/__init__.py
#: K8S_BEST_EFFORT_MARKER).
_AGENT_BEST_EFFORT_FAILED = "K8S_STEP_BEST_EFFORT_FAILED"


def _entitle_agent_install_steps(helm_args: list, values_stdin: Optional[str],
                                 secret_manifest: Optional[str], crb_manifest: str,
                                 ip_masq_manifest: Optional[str]) -> list:
    """The Entitle agent install as ``agent_k8s`` steps — the one-shot command's sequence:
    [the token Secret] → helm upgrade --install → the ClusterRoleBinding → [the GKE
    ip-masq ConfigMap, best effort]. ``[]`` when the helm argv has something the agent's
    helm step cannot carry (an operator's extra ``--set``, say); the install then stays on
    the runner."""
    try:
        helm = _az._helm_step(helm_args, values_stdin, add_eso_repo=False)
    except ValueError as exc:
        _az.logger.info("Entitle agent install stays on the runner: %s", exc)
        return []
    steps = [{"kind": "apply", "manifest": secret_manifest}] if secret_manifest else []
    steps += [helm, {"kind": "apply", "manifest": crb_manifest}]
    if ip_masq_manifest:
        steps.append({"kind": "apply", "manifest": ip_masq_manifest, "best_effort": True})
    return steps


def _entitle_agent_remove_oneshot_command(helm_args: list, delete_before: list,
                                          delete_after: list) -> str:
    """The cloud-runner half of an Entitle agent remove as ONE shell command:
    ``kubectl delete --ignore-not-found`` each of ``delete_before`` → ``helm`` →
    the same for each of ``delete_after``. ``&&``-chained, so the first failure stops
    the rest — the same stop-at-first-error as the separate calls it replaces. No
    stdin: every manifest here is non-secret and rides the command as a literal."""
    def _delete(m: str) -> str:
        return f"printf '%s' {shlex.quote(m)} | kubectl delete --ignore-not-found -f -"
    steps = [_delete(m) for m in delete_before]
    steps.append("helm " + " ".join(shlex.quote(a) for a in helm_args))
    steps += [_delete(m) for m in delete_after]
    return "{ " + " && ".join(steps) + "; }"


async def setup_entitle_agent(cluster_id: str, action: str = "install",
                              progress=None) -> None:
    """Install (or remove) the Entitle agent in a managed cluster. Background task.

      * ``install`` → resolve the agent token server-side (auto-minting one via the
        entitleio/entitle provider when ``entitle_agent_token_ref`` is unset), apply the
        ``ENTITLE_TOKEN`` Secret via the kubectl runner, then
        ``helm upgrade --install entitle-agent`` referencing it. Records the hosting
        cluster in ``entitle_agent_cluster_id``. On a cloud runner every cluster-side
        step runs as ONE runner task (``_entitle_agent_install_oneshot_command``).
      * ``remove``  → ``helm uninstall`` + delete the Secret (best-effort); when this
        cluster hosted the agent, also destroy the auto-minted agent token (Entitle
        refuses to re-mint an existing name, so a surviving token wedges every future
        install) and clear ``entitle_agent_cluster_id``.

    ``progress``, when given, is an ``async (pct, message, log_line=None)`` callable
    the job wrapper uses to move the bar and feed Live Output between steps.
    """
    from ..database import SessionLocal
    from . import config_service, entitle_registration_service, k8s_runner_service

    async def _progress(pct: int, message: str, log_line: Optional[str] = None) -> None:
        if progress is not None:
            await progress(pct, message, log_line)

    db = SessionLocal()
    try:
        row = db.query(_az.K8sCluster).filter(_az.K8sCluster.id == cluster_id).first()
        if row is None:
            return
        kubeconfig = _az.resolve_kubeconfig(db, cluster_id)
        namespace = _az._cfg("entitle_agent_namespace", "entitle")
        secret_name = _az._cfg("entitle_agent_secret_name", "entitle-agent-token")

        if action == "remove":
            await _progress(30, "Uninstalling the entitle-agent chart, RBAC binding and Secret…")
            try:
                agent_sa = _az._cfg("entitle_agent_service_account", "entitle-agent-sa")
                crb_manifest = _entitle_agent_clusterrolebinding_manifest(namespace, agent_sa)
                helm_args = ["uninstall", "entitle-agent", "-n", namespace]
                # Placeholder token: a delete matches by name, so no secret is involved.
                secret_manifest = _entitle_agent_secret_manifest(namespace, secret_name, "x")
                if _az._agent_for(db, row) is not None:
                    # On the cluster's owned agent: the same three, as steps.
                    await _az._on_agent(db, row, [
                        {"kind": "delete", "manifest": crb_manifest},
                        {"kind": "helm_uninstall", "release": "entitle-agent",
                         "namespace": namespace},
                        {"kind": "delete", "manifest": secret_manifest},
                    ], lambda: k8s_runner_service.run(
                        kubeconfig=_az._runner_kubeconfig(kubeconfig),
                        command=_entitle_agent_remove_oneshot_command(
                            helm_args, [crb_manifest], [secret_manifest]),
                        target_cloud=row.cloud, job_id=""))
                elif k8s_runner_service.mode(row.cloud) == "local":
                    await _az._delete_manifest_via_runner(kubeconfig, crb_manifest, target_cloud=row.cloud)
                    await _az._helm_via_runner(kubeconfig, helm_args, add_eso_repo=False,
                                           target_cloud=row.cloud)
                    await _az._delete_manifest_via_runner(kubeconfig, secret_manifest, target_cloud=row.cloud)
                else:
                    # One cold-started runner task instead of three (see the install).
                    await k8s_runner_service.run(
                        kubeconfig=_az._runner_kubeconfig(kubeconfig),
                        command=_entitle_agent_remove_oneshot_command(
                            helm_args, [crb_manifest], [secret_manifest]),
                        target_cloud=row.cloud, job_id="")
            except Exception as exc:
                _az.logger.warning("entitle-agent teardown for %s partially failed: %s", cluster_id, exc)
            if config_service.get("entitle_agent_cluster_id") == cluster_id:
                # This cluster hosted the agent, so the auto-minted token dies with it.
                # Only OUR mint is destroyed (proof = the stored tf state); an
                # operator-supplied ENTITLE_AGENT_TOKEN_REF is never touched. A failed
                # destroy fails the job loudly and KEEPS the stash + host marker so a
                # retry converges — clearing them would orphan the tenant-side token,
                # which is exactly the wedge this destroy exists to prevent.
                await _progress(80, "Destroying the minted Entitle agent token…")
                try:
                    destroyed = await entitle_registration_service.destroy_agent_token()
                except entitle_registration_service.EntitleRegistrationError as exc:
                    if entitle_registration_service.agent_token_in_use(exc):
                        # Integrations still reference the shared token: keep it (the
                        # stash lets the next install reuse it) and release the host.
                        config_service.set("entitle_agent_cluster_id", "")
                        _az.logger.warning("entitle-agent remove: kept the agent token for %s — "
                                       "integrations still use it: %s", cluster_id, exc)
                        return
                    raise _az.K8sError(
                        f"Entitle agent uninstalled, but destroying its minted agent token "
                        f"failed: {exc} — the token stash was kept; retry the remove to "
                        "destroy it (a re-install would reuse the stashed value). Until "
                        "then the token name stays taken in the tenant.") from exc
                config_service.set("entitle_agent_cluster_id", "")
                if destroyed:
                    _az.logger.info("entitle-agent remove: destroyed minted agent token '%s' — "
                                "the name is free to re-mint", destroyed)
            return

        # action == "install"
        repo = _az._cfg("entitle_agent_chart_repo")
        if not repo:
            raise _az.K8sError(
                "entitle_agent_chart_repo is not configured (Helm repo URL for the entitle-agent chart)")
        # Resolve the agent token, auto-minting one (via the entitleio/entitle provider)
        # when none is configured yet — so the install stays one-click. Resolved
        # server-side; never persisted on this install's row/TF state.
        await _progress(25, "Resolving the Entitle agent token…")
        try:
            token = await entitle_registration_service.ensure_agent_token()
        except entitle_registration_service.EntitleRegistrationError as exc:
            raise _az.K8sError(f"Entitle agent token unavailable: {exc}") from exc
        if not token:
            raise _az.K8sError("Entitle agent token resolved empty after mint")

        # Per-cloud KMS backend: AKS uses azure_secret_manager (Azure Key Vault via
        # workload identity — the in-cluster-Secrets path 401s there); EKS/GKE keep
        # kubernetes_secret_manager. Blank per-cloud → the shared entitle_agent_kms_type.
        kms_type = (_az._cfg(f"entitle_agent_kms_type_{row.cloud}")
                    or _az._cfg("entitle_agent_kms_type")
                    or "kubernetes_secret_manager")
        helm_args = ["upgrade", "--install", "entitle-agent", _az._cfg("entitle_agent_chart", "entitle-agent"),
                     "--repo", repo, "--namespace", namespace, "--create-namespace", "--wait",
                     "--set", f"kmsType={kms_type}"]
        # azure_secret_manager: the agent vaults its keys in the per-cluster Key Vault
        # via workload identity. The azure_aks module built the MI + federated credential
        # + vault + Secrets-Officer grant and run_provision_apply captured the client id +
        # vault name; thread them into the chart. The chart auto-wires the SA annotation +
        # pod label from platform.mode=azure + platform.azure.clientId (verified via
        # `helm template`), so no manual annotation/label --set is needed.
        if row.cloud == "azure" and kms_type == "azure_secret_manager":
            client_id = config_service.get(f"entitle_agent_azure_client_id_{cluster_id}")
            kv_name = config_service.get(f"entitle_agent_azure_key_vault_name_{cluster_id}")
            tenant_id = _az._cfg("azure_tenant_id")
            sa_name = _az._cfg("entitle_agent_service_account", "entitle-agent-sa")
            missing = [n for n, v in (("client id", client_id), ("key vault name", kv_name),
                                      ("tenant id", tenant_id)) if not v]
            if missing:
                raise _az.K8sError(
                    f"azure_secret_manager needs the agent managed-identity {', '.join(missing)} — "
                    "provision the AKS cluster with the workload-identity module, or set "
                    "entitle_agent_kms_type_azure to kubernetes_secret_manager")
            helm_args += ["--set", "platform.mode=azure",
                          "--set", f"platform.azure.clientId={client_id}",
                          "--set", f"platform.azure.keyVaultName={kv_name}",
                          "--set", f"platform.azure.tenantId={tenant_id}",
                          "--set", f"serviceAccount.name={sa_name}"]
        ver = _az._cfg("entitle_agent_chart_version")
        if ver:
            helm_args += ["--version", ver]

        plaintext_key = _az._cfg("entitle_agent_token_plaintext_helm_key")
        helm_values_stdin = None
        if plaintext_key:
            # The published chart takes the token as a plaintext value (no
            # existingSecret option). Pass it as a Helm values doc over stdin
            # (`-f -`) rather than `--set-string`, so the token never appears in
            # the runner's process args. Resolved server-side, never on a row/TF
            # state; it does still land in the in-cluster Helm release Secret
            # (chart limitation — unavoidable with this chart).
            helm_values_stdin = _az.yaml.safe_dump(
                _az._nested_from_dotted(plaintext_key, token), default_flow_style=False)
            helm_args += ["-f", "-"]
        secret_manifest = None
        if not plaintext_key:
            # Existing-Secret path (for a future chart version): apply the Secret +
            # point the chart at it so the token stays out of Helm values.
            secret_manifest = _entitle_agent_secret_manifest(namespace, secret_name, token)
            helm_args += ["--set",
                          f"{_az._cfg('entitle_agent_existing_secret_helm_key', 'agent.existingSecret')}={secret_name}"]

        # Operator-supplied extra --set args (the chart bundles Datadog, which may
        # need datadog.datadog.apiKey etc.). Comma-separated key=value list.
        for extra in (s.strip() for s in _az._cfg("entitle_agent_helm_extra_set").split(",")):
            if extra:
                helm_args += ["--set", extra]

        # Grant the agent ServiceAccount cluster-admin. In-Cluster mode drives this
        # SA to enumerate the cluster and manage JIT (Cluster)RoleBindings, but the
        # chart only gives it a namespace Role — without this the Entitle integration
        # reports "Failed to fetch the resources". The chart creates the SA (name from
        # entitle_agent_service_account, matching the chart default), so bind it after.
        agent_sa = _az._cfg("entitle_agent_service_account", "entitle-agent-sa")
        crb_manifest = _entitle_agent_clusterrolebinding_manifest(namespace, agent_sa)
        # Co-located GKE (in the sandbox VPC): SNAT pod→Cloud SQL to the node IP so
        # the PSA peering routes replies back — otherwise the agent's DB resource
        # Sync times out even though nodes can reach the DB. Only for a GCP cluster
        # provisioned in co-location mode (gcp_k8s_subnetwork set). Best-effort.
        ip_masq_manifest = None
        if row.cloud == "gcp":
            from .region_config import resolve_region
            if (resolve_region("gcp", row.region) or {}).get("k8s_subnetwork"):
                nonmasq = _az._cfg_list("gcp_k8s_nonmasq_cidrs") or _GKE_COLOCATE_NONMASQ_CIDRS
                ip_masq_manifest = _gke_ip_masq_configmap(nonmasq)

        runner = k8s_runner_service.mode(row.cloud)
        steps = (_entitle_agent_install_steps(
            helm_args, helm_values_stdin, secret_manifest, crb_manifest, ip_masq_manifest)
            if _az._agent_for(db, row) is not None else [])
        if steps:
            # On the cluster's owned agent: the one-shot's sequence as steps, in one job.
            # Falls back to the cloud runner's one-shot when the agent is offline.
            await _progress(35, "Installing the chart + RBAC on the cluster's agent…")
            out = await _az._on_agent(db, row, steps, lambda: k8s_runner_service.run(
                kubeconfig=_az._runner_kubeconfig(kubeconfig),
                command=_entitle_agent_install_oneshot_command(
                    helm_args, secret_manifest_from_stdin=bool(secret_manifest),
                    manifests=[crb_manifest],
                    best_effort_manifests=[ip_masq_manifest] if ip_masq_manifest else []),
                target_cloud=row.cloud, stdin_text=secret_manifest or helm_values_stdin,
                job_id=""))
            if ip_masq_manifest:
                if (_ENTITLE_AGENT_BEST_EFFORT_FAILED in (out or "")
                        or _AGENT_BEST_EFFORT_FAILED in (out or "")):
                    _az.logger.warning("ip-masq-agent ConfigMap apply failed on %s "
                                   "(pod→Cloud SQL reachability may need it)", row.name)
                else:
                    _az.logger.info("Applied ip-masq-agent ConfigMap on co-located GKE cluster %s", row.name)
        elif runner == "local":
            # In-process kubectl/helm: each call is seconds, so keep them separate
            # and report each step.
            if secret_manifest:
                await _progress(30, "Applying the agent token Secret…")
                await _az._apply_manifest_via_runner(kubeconfig, secret_manifest, target_cloud=row.cloud)
            await _progress(35, "Installing the entitle-agent Helm chart (waits for the pods)…")
            await _az._helm_via_runner(kubeconfig, helm_args, add_eso_repo=False,
                                   values_stdin=helm_values_stdin, target_cloud=row.cloud)
            await _progress(80, "Granting the agent ServiceAccount cluster-admin…")
            await _az._apply_manifest_via_runner(kubeconfig, crb_manifest, target_cloud=row.cloud)
            if ip_masq_manifest:
                await _progress(85, "Applying the ip-masq-agent ConfigMap…")
                try:
                    await _az._apply_manifest_via_runner(kubeconfig, ip_masq_manifest, target_cloud=row.cloud)
                    _az.logger.info("Applied ip-masq-agent ConfigMap on co-located GKE cluster %s", row.name)
                except Exception as exc:
                    _az.logger.warning("ip-masq-agent ConfigMap apply failed on %s "
                                   "(pod→Cloud SQL reachability may need it): %s", row.name, exc)
        else:
            # Cloud runner: every call is a cold-started cloud task, so the whole
            # sequence runs as ONE (see _entitle_agent_install_oneshot_command).
            command = _entitle_agent_install_oneshot_command(
                helm_args, secret_manifest_from_stdin=bool(secret_manifest),
                manifests=[crb_manifest],
                best_effort_manifests=[ip_masq_manifest] if ip_masq_manifest else [])
            await _progress(
                35, f"Installing the chart + RBAC in one {runner.upper()} runner task "
                    "(cold start + helm --wait, typically 5–8 min)…")
            out = await k8s_runner_service.run(
                kubeconfig=_az._runner_kubeconfig(kubeconfig), command=command,
                target_cloud=row.cloud, stdin_text=secret_manifest or helm_values_stdin,
                job_id="")
            # Live Output was empty for the whole install; give it the runner's tail.
            # (Secrets ride stdin and are never echoed — the output is helm's status
            # + NOTES and kubectl's "configured" lines.)
            for line in [ln for ln in (out or "").splitlines() if ln.strip()][-40:]:
                await _progress(85, "Runner task finished", line)
            if ip_masq_manifest:
                if _ENTITLE_AGENT_BEST_EFFORT_FAILED in (out or ""):
                    _az.logger.warning("ip-masq-agent ConfigMap apply failed on %s "
                                   "(pod→Cloud SQL reachability may need it)", row.name)
                else:
                    _az.logger.info("Applied ip-masq-agent ConfigMap on co-located GKE cluster %s", row.name)
        config_service.set("entitle_agent_cluster_id", cluster_id)
        _az.logger.info("Entitle agent installed on cluster %s (ns=%s)", row.name, namespace)
        # If a k8s connector was already registered for this cluster (before the agent
        # existed) it used External/service-account mode; now that the agent is present,
        # re-register it In-Cluster (agent-brokered) so it no longer depends on Entitle's
        # cloud reaching the API directly. Best-effort, non-fatal.
        if config_service.get(f"entitle_k8s_integration_id_{cluster_id}"):
            await _progress(90, "Re-registering the Entitle Kubernetes connector In-Cluster…")
            try:
                await _az.register_cluster_in_entitle(cluster_id, action="deregister")
                await _az.register_cluster_in_entitle(cluster_id, action="register")
                _az.logger.info("re-registered Entitle k8s connector for %s In-Cluster after agent install", row.name)
            except Exception as exc:
                _az.logger.warning("In-Cluster re-registration of the Entitle connector for %s failed "
                               "(non-fatal): %s", row.name, exc)
    finally:
        db.close()


async def run_entitle_agent(db: Session, *, cluster_id: str, job_id: str,
                            action: str = "install") -> None:
    """Worker entry for a ``k8s_entitle_agent`` job: drive :func:`setup_entitle_agent`
    with Job tracking so an install/remove failure is visible + durable."""
    from . import job_service
    from ..api.websocket import broadcast_progress
    job_service.set_running(db, job_id)
    try:
        await broadcast_progress(job_id, 20, f"Entitle agent: {action}…")

        async def _progress(pct: int, message: str, log_line: Optional[str] = None) -> None:
            await broadcast_progress(job_id, pct, message, log_line)

        await setup_entitle_agent(cluster_id, action, progress=_progress)
    except Exception as exc:
        job_service.set_failed(db, job_id, str(exc))
        _az.logger.exception("entitle-agent job failed cluster=%s", cluster_id)
        return
    job_service.set_completed(db, job_id)


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
