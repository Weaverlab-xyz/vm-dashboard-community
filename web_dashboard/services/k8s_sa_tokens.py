"""ServiceAccount token minting for managed Kubernetes clusters.

Split out of k8s_service.py: the Entitle and PRA ServiceAccount token one-shots
(`_mint_entitle_sa_token`, `_mint_pra_sa_token`) and the RBAC manifest and marker-token
helpers they share.

`_resolve_pra_sa_token` deliberately stays in k8s_service: tests replace both it and
`_mint_pra_sa_token`, and it calls the latter, so it must resolve that name in k8s_service.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
import shlex
import shutil


def _entitle_k8s_rbac_manifest(namespace: str, sa: str, secret: str) -> str:
    """Namespace + a ServiceAccount bound to cluster-admin + a long-lived SA token
    Secret (K8s 1.24+ no longer auto-creates token Secrets) for Entitle's
    External-Access connection. cluster-admin is required by Entitle's K8s
    integration (see the register-cluster note above), not a placeholder. Also
    reused by ``_mint_pra_sa_token`` for the PRA-injected, brokered-session token,
    which is intentionally privileged."""
    return (
        "apiVersion: v1\nkind: Namespace\nmetadata:\n"
        f"  name: {namespace}\n---\n"
        "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n"
        f"  name: {sa}\n  namespace: {namespace}\n---\n"
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n"
        f"  name: {sa}-binding\n"
        "roleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\n"
        "subjects:\n"
        f"- kind: ServiceAccount\n  name: {sa}\n  namespace: {namespace}\n---\n"
        "apiVersion: v1\nkind: Secret\nmetadata:\n"
        f"  name: {secret}\n  namespace: {namespace}\n"
        "  annotations:\n"
        f"    kubernetes.io/service-account.name: {sa}\n"
        "type: kubernetes.io/service-account-token\n"
    )


def _sa_token_oneshot_command(ns: str, sa: str, secret: str, *, marker: str,
                              fallback_duration: str, unavailable: str,
                              fallback_notice: str = "") -> str:
    """One shell command that applies the RBAC manifest from stdin (its output
    redirected to stderr so stdout stays clean), polls the token Secret's
    ``.data.token``, falls back to a bound TokenRequest (``kubectl create token``)
    when the controller doesn't populate it, and prints the token sentinel-wrapped
    (``<marker><…><marker>``). The sentinel is what makes the readback safe: a cloud
    runner's log capture interleaves stderr and can carry non-command lines, so the
    raw output must never be treated as the value itself (a Cloud Run platform line
    returned as the whole output is how the Entitle registration once base64-decoded
    "Container called exit(0)." into garbage). One command on purpose: on a Cloud Run
    runner each kubectl call is a fresh ~2-min container, so apply-then-poll as
    separate calls is ~7 containers (~14 min). ``fallback_notice``, when set, is
    echoed (to stderr) before the TokenRequest fallback so the caller can tell which
    path produced the token."""
    q_ns, q_sa, q_sec = shlex.quote(ns), shlex.quote(sa), shlex.quote(secret)
    notice = f"echo {fallback_notice} 1>&2; " if fallback_notice else ""
    return (
        "kubectl apply -f - 1>&2 && { tok=''; "
        "for i in $(seq 1 10); do "
        f"v=$(kubectl -n {q_ns} get secret {q_sec} -o jsonpath='{{.data.token}}' 2>/dev/null || true); "
        "if [ -n \"$v\" ]; then tok=$(printf '%s' \"$v\" | base64 -d 2>/dev/null); break; fi; sleep 2; done; "
        f"if [ -z \"$tok\" ]; then {notice}tok=$(kubectl -n {q_ns} create token {q_sa} --duration={fallback_duration} 2>/dev/null || true); fi; "
        f"if [ -z \"$tok\" ]; then echo {unavailable} 1>&2; exit 3; fi; "
        f"printf '{marker}<%s>{marker}\\n' \"$tok\"; }}"
    )


def _extract_marker_token(out: str, marker: str) -> str:
    """The sentinel-wrapped value from runner output, or ``""``. rfind → the LAST
    marker, so a reused runner-job name that pulled more than one run's logs still
    yields THIS run's (newest) token. Never treat the raw output as the value: a
    cloud runner's log capture interleaves stderr and platform lines (e.g. Cloud
    Run's "Container called exit(0).")."""
    out = out or ""
    start = marker + "<"
    _i = out.rfind(start)
    return out[_i + len(start):].partition(">" + marker)[0].strip() if _i != -1 else ""


async def _run_sa_token_oneshot(kubeconfig: str, manifest: str, command: str,
                                target_cloud: str, *, marker: str) -> tuple:
    """Run a ``_sa_token_oneshot_command`` (manifest on stdin) — in-process when
    ``k8s_runner=local``, otherwise as a one-shot cloud task — and extract the
    sentinel-wrapped token. Returns ``(token, output)``; ``token`` is ``""`` when no
    marker was found."""
    from . import k8s_runner_service
    if k8s_runner_service.mode(target_cloud) == "local":
        tmpdir = _az._write_kubeconfig(kubeconfig)
        try:
            out = await _az._to_thread(_az._run_sync, ["sh", "-c", command], manifest, _az._helm_env(tmpdir))
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    else:
        out = await k8s_runner_service.run(
            kubeconfig=_az._runner_kubeconfig(kubeconfig), command=command,
            target_cloud=target_cloud, stdin_text=manifest, job_id="")
    out = out or ""
    return _extract_marker_token(out, marker), out


async def _mint_entitle_sa_token(kubeconfig: str, ns: str, sa: str, secret: str,
                                 *, target_cloud: str = "") -> str:
    """Apply the Entitle External-Access RBAC (namespace + cluster-admin SA + token
    Secret) and read the SA bearer token back in a single runner invocation.

    Prefers the long-lived Secret token — Entitle stores this credential for the
    life of the integration. The TokenRequest fallback covers clusters whose
    controller doesn't populate manually-created token Secrets, but its lifetime is
    capped by the cluster (hours-to-days), so getting it logs a loud warning that
    the integration will die when it expires."""
    manifest = _entitle_k8s_rbac_manifest(ns, sa, secret)
    command = _sa_token_oneshot_command(
        ns, sa, secret, marker="ETKN", fallback_duration="8760h",
        unavailable="entitle-token-unavailable",
        fallback_notice="entitle-token-source-tokenrequest")
    token, out = await _run_sa_token_oneshot(
        kubeconfig, manifest, command, target_cloud, marker="ETKN")
    if not token:
        _az.logger.error("entitle SA token mint: no ETKN marker in runner output (len=%d): %r",
                     len(out), out[-1200:])
        raise _az.K8sError(
            "could not obtain the Entitle service-account token — the token Secret "
            "never populated and the TokenRequest fallback failed; see the worker "
            "logs. If this cluster's API is private, install the Entitle agent and "
            "re-register for In-Cluster access instead.")
    if "entitle-token-source-tokenrequest" in out:
        _az.logger.warning(
            "entitle SA token for external access came from the TokenRequest fallback "
            "— its lifetime is capped by the cluster (e.g. ~48h on GKE), so this "
            "integration will stop working when it expires. Re-register then, or "
            "install the Entitle agent and use In-Cluster access.")
    return token


async def _mint_pra_sa_token(kubeconfig: str, target_cloud: str = "") -> str:
    """Mint a cluster-admin ServiceAccount bearer token for PRA Vault injection in a
    **single** runner invocation: apply the SA + cluster-admin binding + token Secret,
    then read the token — preferring the long-lived Secret token (K8s populates
    ``.data.token`` for a manually-created service-account-token Secret) and falling
    back to a bound ``kubectl create token`` (TokenRequest) when the controller
    doesn't populate it. The token is echoed sentinel-wrapped (``BTKN<…>BTKN``) so it
    survives the runner's combined stdout/stderr log capture (see
    ``_sa_token_oneshot_command`` — shared with the Entitle External-Access mint)."""
    ns = _az._cfg("pra_k8s_namespace", "pra-access")
    sa = _az._cfg("pra_k8s_sa_name", "pra-access")
    secret = f"{sa}-token"
    manifest = _entitle_k8s_rbac_manifest(ns, sa, secret)
    # stdin (the manifest) is piped into `kubectl apply -f -`; the rest runs after `&&`
    # and reads no stdin. KUBECONFIG is exported by the runner (cloud) / _helm_env (local).
    command = _sa_token_oneshot_command(
        ns, sa, secret, marker="BTKN", fallback_duration="24h",
        unavailable="pra-token-unavailable")
    token, out = await _run_sa_token_oneshot(
        kubeconfig, manifest, command, target_cloud, marker="BTKN")
    if not token:
        _az.logger.error("PRA token mint: no BTKN marker in runner output (len=%d): %r",
                     len(out), out[-1200:])
        raise _az.K8sError("could not mint the PRA ServiceAccount token — see the job logs")
    return token


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
