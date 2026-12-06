"""Running Kubernetes work on a cluster: the remote worker's command, manifest and helm
transport, and the closed `agent_k8s` step set a cluster's owned agent runs instead.

Split out of k8s_service.py: `_run_cluster_command` and `_run_sync`, the temporary
kubeconfig and helm environment (`_write_kubeconfig`, `_helm_env`), the agent helm step
(`_helm_step`), and the three wrappers every other module uses
(`_apply_manifest_via_runner`, `_delete_manifest_via_runner`, `_helm_via_runner`), with the
YAML helpers they share (`_yaml_quote`, `_nested_from_dotted`).

These deliberately stay in k8s_service:
- `_runner_kubeconfig`: tests replace it, and every wrapper here calls it.
- `_on_agent`, `_agent_for`, `_parent_job_id` and `_AGENT_SET_RE`, with the banner that
  explains the agent's closed step set. `_on_agent` is a hub that a dozen callers reach.
- `_import_into_rancher` and the management-plane launch: a test replaces
  `_apply_manifest_via_runner` on k8s_service, and a caller moved here beside it would no
  longer see the replacement.

Everything is re-exported from k8s_service, so `k8s_service.NAME` still resolves to the same
object. Shared helpers are reached as `_az.NAME` at call time so a test patching them on
k8s_service still reaches this code. See docs/design/module-splits.md."""
import os
import shlex
import shutil
import subprocess
import tempfile
from typing import Optional


async def _run_cluster_command(kubeconfig: str, command: str, target_cloud: str = "") -> str:
    """Run an arbitrary shell command against the cluster (KUBECONFIG exported),
    returning stdout. Backs the Rancher API calls, which run as one-shot
    ``kubectl run … curl`` pods inside the cluster (rancher_service builds them).
    Local mode runs in-process; otherwise a one-shot cloud task (k8s_runner_service)."""
    from . import k8s_runner_service
    if k8s_runner_service.mode(target_cloud) == "local":
        tmpdir = _write_kubeconfig(kubeconfig)
        try:
            env = _helm_env(tmpdir)  # exports KUBECONFIG into the tmpdir
            return await _az._to_thread(_run_sync, ["sh", "-c", command], None, env)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
    return await k8s_runner_service.run(
        kubeconfig=_az._runner_kubeconfig(kubeconfig), command=command,
        target_cloud=target_cloud, job_id="")


def _run_sync(cmd: list, stdin_data: Optional[str] = None, env: Optional[dict] = None) -> str:
    """Run a command, returning stdout; raise K8sError with stderr on failure.
    asyncio's subprocess support is unreliable under uvicorn's SelectorEventLoop
    on Windows, so callers wrap this in this module's ``_to_thread`` — the k8s
    pool, not the shared default executor. ``stdin_data`` is streamed to the
    process stdin (used to pipe secret-bearing manifests to
    ``kubectl apply -f -`` without touching disk)."""
    proc = subprocess.run(cmd, capture_output=True, text=True, input=stdin_data, env=env)
    if proc.returncode != 0:
        raise _az.K8sError(f"command failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout



def _write_kubeconfig(kubeconfig: str) -> str:
    """Token-prep the kubeconfig (swap the cloud exec block for a static bearer
    token -- see ``_runner_kubeconfig``) and write it to a fresh private tmpdir;
    return the dir. ``kubectl`` / ``helm`` are baked into the image and run
    **in-process** (subprocess), NOT as sibling containers over a Docker socket, so
    this file is read by the same process -- no docker.sock, no shared volume, no
    cross-container file perms. Dropping that dependency is what lets the dashboard
    run on managed/serverless runtimes (ACI / Cloud Run / ECS-Fargate). Caller
    cleans up the dir with shutil.rmtree."""
    tmpdir = tempfile.mkdtemp(prefix="k8s_")
    with open(os.path.join(tmpdir, "kubeconfig"), "w") as fh:
        fh.write(_az._runner_kubeconfig(kubeconfig))
    return tmpdir


def _helm_env(tmpdir: str) -> dict:
    """Environment for an in-process ``helm`` run: KUBECONFIG plus helm's
    cache/config/data homes pointed at the per-op tmpdir, since the runtime user's
    ``$HOME`` may be read-only on a managed runtime."""
    env = dict(os.environ)
    env["KUBECONFIG"] = os.path.join(tmpdir, "kubeconfig")
    env["HELM_CACHE_HOME"] = os.path.join(tmpdir, "cache")
    env["HELM_CONFIG_HOME"] = os.path.join(tmpdir, "config")
    env["HELM_DATA_HOME"] = os.path.join(tmpdir, "data")
    return env



def _helm_step(helm_args: list, values_stdin: Optional[str], add_eso_repo: bool) -> dict:
    """The ``agent_k8s`` step for a ``helm`` argv, or ValueError when it uses anything the
    agent's closed set has no field for — the call then stays on the worker."""
    args = list(helm_args)
    if args[:1] == ["uninstall"] and len(args) >= 2:
        step = {"kind": "helm_uninstall", "release": args[1]}
        rest = args[2:]
    elif args[:2] == ["upgrade", "--install"] and len(args) >= 4:
        step = {"kind": "helm_upgrade", "release": args[2], "chart": args[3], "set": []}
        rest = args[4:]
    else:
        raise ValueError(f"helm {' '.join(args[:2])} is not a step the agent runs")
    i = 0
    while i < len(rest):
        flag = rest[i]
        value = rest[i + 1] if i + 1 < len(rest) else None
        if flag in ("-n", "--namespace") and value:
            step["namespace"], i = value, i + 2
        elif step["kind"] == "helm_upgrade" and flag == "--repo" and value:
            step["repo"], i = value, i + 2
        elif step["kind"] == "helm_upgrade" and flag == "--version" and value:
            step["version"], i = value, i + 2
        elif step["kind"] == "helm_upgrade" and flag == "--timeout" and value:
            step["timeout"], i = value, i + 2
        elif step["kind"] == "helm_upgrade" and flag == "--set" and value:
            if not _az._AGENT_SET_RE.match(value):
                raise ValueError("a --set value the agent would refuse")
            step["set"].append(value)
            i += 2
        elif step["kind"] == "helm_upgrade" and flag in ("-f", "--values") and value == "-":
            if values_stdin is None:
                raise ValueError("-f - with no values")
            step["values"], i = values_stdin, i + 2
        elif step["kind"] == "helm_upgrade" and flag == "--create-namespace":
            step["create_namespace"], i = True, i + 1
        elif step["kind"] == "helm_upgrade" and flag == "--wait":
            step["wait"], i = True, i + 1
        else:
            raise ValueError(f"helm flag {flag!r} has no agent step field")
    if not step.get("namespace"):
        raise ValueError("helm with no namespace")
    if step["kind"] == "helm_upgrade":
        # The ESO chart is named through its repo alias; the agent adds no repos, so the
        # step names the repo by URL and the chart by its own name.
        prefix = _az._ESO_HELM_REPO_NAME + "/"
        if add_eso_repo and step["chart"].startswith(prefix) and "repo" not in step:
            step["chart"], step["repo"] = step["chart"][len(prefix):], _az._ESO_HELM_REPO_URL
        if "/" in step["chart"] and "repo" not in step:
            raise ValueError("a chart named through a repo alias the agent does not have")
    return step


async def _apply_manifest_via_runner(kubeconfig: str, manifest_ref: str, target_cloud: str = "",
                                     *, db=None, cluster=None) -> str:
    """Apply a manifest with ``kubectl``. ``manifest_ref`` is a URL
    (``kubectl apply -f <url>``) or inline YAML; the latter is streamed to
    ``kubectl apply -f -`` over stdin so secret-bearing manifests never touch disk.

    Default (``k8s_runner=local``): the baked-in ``kubectl`` runs in-process
    (subprocess -- no Docker socket, so it works on managed/serverless runtimes).
    Otherwise the equivalent command runs as a one-shot cloud task with clean
    egress to the cluster API (see ``k8s_runner_service``).

    With ``db`` and ``cluster``, an inline manifest runs on the cluster's owned agent when
    it has one. A URL manifest (the Rancher import) stays here: the agent applies only
    what it is handed."""
    from . import k8s_runner_service
    if (not manifest_ref.startswith(("http://", "https://"))
            and _az._agent_for(db, cluster) is not None):
        return await _az._on_agent(db, cluster, [{"kind": "apply", "manifest": manifest_ref}],
                               lambda: _apply_manifest_via_runner(kubeconfig, manifest_ref,
                                                                  target_cloud))
    if k8s_runner_service.mode(target_cloud) == "local":
        tmpdir = _write_kubeconfig(kubeconfig)
        try:
            kpath = os.path.join(tmpdir, "kubeconfig")
            is_url = manifest_ref.startswith(("http://", "https://"))
            if is_url:
                cmd = ["kubectl", "--kubeconfig", kpath, "apply", "-f", manifest_ref]
                stdin_data = None
            else:
                cmd = ["kubectl", "--kubeconfig", kpath, "apply", "-f", "-"]
                stdin_data = manifest_ref
            _az.logger.info("k8s apply: source=%s", "url" if is_url else "inline")
            return await _az._to_thread(_run_sync, cmd, stdin_data)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    is_url = manifest_ref.startswith(("http://", "https://"))
    if is_url:
        command = f"kubectl apply -f {shlex.quote(manifest_ref)}"
        stdin_text = None
    else:
        command = "kubectl apply -f -"
        stdin_text = manifest_ref
    _az.logger.info("k8s apply (cloud runner): source=%s", "url" if is_url else "inline")
    return await k8s_runner_service.run(
        kubeconfig=_az._runner_kubeconfig(kubeconfig), command=command,
        target_cloud=target_cloud, stdin_text=stdin_text, job_id="")


async def _delete_manifest_via_runner(kubeconfig: str, manifest: str, target_cloud: str = "",
                                      *, db=None, cluster=None) -> str:
    """``kubectl delete -f -`` an inline manifest over stdin (best-effort teardown).

    Local (``k8s_runner=local``) runs the baked-in ``kubectl`` in-process;
    otherwise it runs as a one-shot cloud task (see ``k8s_runner_service``). With
    ``db`` and ``cluster``, on the cluster's owned agent when it has one."""
    from . import k8s_runner_service
    if _az._agent_for(db, cluster) is not None:
        return await _az._on_agent(db, cluster, [{"kind": "delete", "manifest": manifest}],
                               lambda: _delete_manifest_via_runner(kubeconfig, manifest,
                                                                   target_cloud))
    if k8s_runner_service.mode(target_cloud) == "local":
        tmpdir = _write_kubeconfig(kubeconfig)
        try:
            kpath = os.path.join(tmpdir, "kubeconfig")
            cmd = ["kubectl", "--kubeconfig", kpath, "delete", "--ignore-not-found", "-f", "-"]
            return await _az._to_thread(_run_sync, cmd, manifest)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    return await k8s_runner_service.run(
        kubeconfig=_az._runner_kubeconfig(kubeconfig),
        command="kubectl delete --ignore-not-found -f -",
        target_cloud=target_cloud, stdin_text=manifest, job_id="")


async def _helm_via_runner(kubeconfig: str, helm_args: list, add_eso_repo: bool = True,
                           values_stdin: Optional[str] = None, target_cloud: str = "",
                           *, db=None, cluster=None) -> str:
    """Run ``helm`` against the cluster. ``values_stdin`` is streamed to helm's
    stdin -- pass ``-f -`` in ``helm_args`` so secret values ride stdin instead of
    the process args.

    Local (``k8s_runner=local``) runs the baked-in ``helm`` in-process (no Docker
    socket); otherwise the equivalent ``helm`` command runs as a one-shot cloud
    task with clean egress to the cluster API (see ``k8s_runner_service``).

    With ``db`` and ``cluster``, on the cluster's owned agent when it has one — unless the
    argv uses something the agent's helm step has no field for, which stays here."""
    from . import k8s_runner_service
    if _az._agent_for(db, cluster) is not None:
        try:
            step = _helm_step(helm_args, values_stdin, add_eso_repo)
        except ValueError as exc:
            _az.logger.info("k8s helm stays on the runner for %s: %s", cluster.name, exc)
        else:
            return await _az._on_agent(db, cluster, [step], lambda: _helm_via_runner(
                kubeconfig, helm_args, add_eso_repo, values_stdin, target_cloud))
    if k8s_runner_service.mode(target_cloud) == "local":
        tmpdir = _write_kubeconfig(kubeconfig)
        try:
            env = _helm_env(tmpdir)
            if add_eso_repo:
                await _az._to_thread(
                    _run_sync, ["helm", "repo", "add", _az._ESO_HELM_REPO_NAME, _az._ESO_HELM_REPO_URL], None, env)
                await _az._to_thread(_run_sync, ["helm", "repo", "update"], None, env)
            # NB: don't log helm_args — they can carry --set secrets
            # (operator-supplied entitle_agent_helm_extra_set, etc.).
            _az.logger.info("k8s helm: local in-process (%d args)", len(helm_args))
            return await _az._to_thread(_run_sync, ["helm", *helm_args], values_stdin, env)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    # KUBECONFIG is exported by the runner shell, so no --kubeconfig is needed.
    prefix = ""
    if add_eso_repo:
        prefix = f"helm repo add {_az._ESO_HELM_REPO_NAME} {_az._ESO_HELM_REPO_URL} && helm repo update && "
    command = prefix + "helm " + " ".join(shlex.quote(a) for a in helm_args)
    _az.logger.info("k8s helm: cloud runner (%d args)", len(helm_args))
    return await k8s_runner_service.run(
        kubeconfig=_az._runner_kubeconfig(kubeconfig), command=command,
        target_cloud=target_cloud, stdin_text=values_stdin, job_id="")


def _yaml_quote(value: str) -> str:
    """Double-quoted YAML scalar, safe for arbitrary strings."""
    return '"' + (value or "").replace("\\", "\\\\").replace('"', '\\"') + '"'


def _nested_from_dotted(dotted_key: str, value: str) -> dict:
    """Turn ``a.b.c`` + value into ``{"a": {"b": {"c": value}}}`` so a secret can
    ride a Helm ``-f -`` (stdin) values doc instead of a ``--set`` argument."""
    parts = dotted_key.split(".")
    root: dict = {}
    node = root
    for p in parts[:-1]:
        node[p] = {}
        node = node[p]
    node[parts[-1]] = value
    return root


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
from . import k8s_service as _az  # noqa: E402
