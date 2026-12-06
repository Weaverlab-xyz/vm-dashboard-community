"""Unit tests for k8s_runner_ops: the remote worker's command, manifest and helm transport.

Split out of k8s_service. test_k8s_runner_ops_on_agent pins the owned-agent half. This file
covers the other two transports, which nothing exercised:

* **local** (``k8s_runner=local``): the kubeconfig is token-prepped through
  ``_runner_kubeconfig`` into a private tmpdir, kubectl/helm run in-process through
  ``_to_thread``, secret-bearing input rides stdin rather than argv, and the tmpdir is
  removed afterwards, even when the command fails;
* **cloud runner**: the one command line handed to k8s_runner_service, its quoting, and the
  token-prepped kubeconfig;
* ``_run_sync``: stdout on success, K8sError carrying stderr on failure.

Each test replaces ``_to_thread`` and ``_runner_kubeconfig`` on **k8s_service**, the
module tests patch. That the replacements are seen here is the property the split depends
on (they stay in k8s_service and are reached as ``_az.NAME`` at call time).

Runs under pytest, or standalone:  python tests/test_k8s_runner_ops.py
"""
import asyncio
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
os.environ.setdefault("DATABASE_URL", "sqlite:///" + os.path.join(
    tempfile.mkdtemp(prefix="k8s-runner-ops-"), "t.db").replace("\\", "/"))
os.environ.setdefault("JWT_SECRET_KEY", "x" * 32)

try:
    import fastapi  # noqa: F401
except ModuleNotFoundError as exc:  # pragma: no cover: no app deps installed
    print(f"SKIP: {exc}")
    sys.exit(0)

from web_dashboard.services import k8s_runner_ops as ops  # noqa: E402
from web_dashboard.services import k8s_runner_service, k8s_service as k  # noqa: E402

KUBECONFIG = "apiVersion: v1\nkind: Config\nusers: [{name: u, user: {exec: {command: aws}}}]\n"
PREPPED = "apiVersion: v1\nkind: Config\nusers: [{name: u, user: {token: T}}]\n"


class _Scene:
    """A runner mode, a recording ``_to_thread`` (nothing really runs), a recording cloud
    runner, and a ``_runner_kubeconfig`` that marks what it prepared."""

    def __init__(self, mode="local", fail=False):
        self.mode, self.fail = mode, fail
        self.calls, self.cloud, self.kubeconfigs_seen, self.tmpdirs = [], [], [], []

    def __enter__(self):
        self.saved = (k._to_thread, k._runner_kubeconfig, k8s_runner_service.mode,
                      k8s_runner_service.run)

        async def to_thread(fn, *args):
            assert fn is ops._run_sync, fn
            cmd, stdin, env = (list(args) + [None, None])[:3]
            self.calls.append({"cmd": cmd, "stdin": stdin, "env": env})
            for part in cmd:
                if isinstance(part, str) and part.endswith(os.sep + "kubeconfig"):
                    self.kubeconfigs_seen.append(open(part, encoding="utf-8").read())
                    self.tmpdirs.append(os.path.dirname(part))
            if env and "KUBECONFIG" in env:
                self.kubeconfigs_seen.append(open(env["KUBECONFIG"], encoding="utf-8").read())
                self.tmpdirs.append(os.path.dirname(env["KUBECONFIG"]))
            if self.fail:
                raise k.K8sError("command failed (1): boom")
            return "out"

        async def run(**kw):
            self.cloud.append(kw)
            return "cloud-out"

        k._to_thread = to_thread
        k._runner_kubeconfig = lambda kc: PREPPED if kc == KUBECONFIG else kc
        k8s_runner_service.mode = lambda target_cloud="": self.mode
        k8s_runner_service.run = run
        return self

    def __exit__(self, *exc):
        (k._to_thread, k._runner_kubeconfig, k8s_runner_service.mode,
         k8s_runner_service.run) = self.saved

    def all_tmpdirs_removed(self):
        return self.tmpdirs and not any(os.path.exists(d) for d in self.tmpdirs)


# ── _run_sync ─────────────────────────────────────────────────────────────────

def test_run_sync_returns_stdout_and_streams_stdin():
    assert ops._run_sync([sys.executable, "-c", "import sys; print(sys.stdin.read()[::-1])"],
                         "abc") == "cba\n"


def test_run_sync_raises_k8s_error_with_stderr():
    try:
        ops._run_sync([sys.executable, "-c", "import sys; sys.stderr.write('nope'); sys.exit(3)"])
    except k.K8sError as exc:
        assert "(3)" in str(exc) and "nope" in str(exc)
    else:
        raise AssertionError("expected K8sError")


# ── Local, in-process ─────────────────────────────────────────────────────────

def test_write_kubeconfig_writes_the_token_prepped_config_privately():
    with _Scene():
        d = ops._write_kubeconfig(KUBECONFIG)
    try:
        assert open(os.path.join(d, "kubeconfig"), encoding="utf-8").read() == PREPPED
        assert os.path.basename(d).startswith("k8s_")
        if os.name == "posix":
            assert os.stat(d).st_mode & 0o077 == 0     # mkdtemp: owner only
    finally:
        import shutil
        shutil.rmtree(d, ignore_errors=True)


def test_local_command_exports_the_prepped_kubeconfig_and_cleans_up():
    with _Scene() as s:
        assert asyncio.run(ops._run_cluster_command(KUBECONFIG, "kubectl get ns")) == "out"
    (call,) = s.calls
    assert call["cmd"] == ["sh", "-c", "kubectl get ns"]
    assert s.kubeconfigs_seen == [PREPPED]
    assert call["env"]["HELM_CACHE_HOME"].startswith(s.tmpdirs[0])
    assert s.all_tmpdirs_removed()


def test_local_inline_apply_rides_stdin_not_argv():
    secret = "apiVersion: v1\nkind: Secret\ndata: {token: c2VjcmV0}\n"
    with _Scene() as s:
        asyncio.run(ops._apply_manifest_via_runner(KUBECONFIG, secret))
    (call,) = s.calls
    assert call["cmd"][-2:] == ["-f", "-"] and call["stdin"] == secret
    assert not any("c2VjcmV0" in part for part in call["cmd"])
    assert s.kubeconfigs_seen == [PREPPED] and s.all_tmpdirs_removed()


def test_local_url_apply_passes_the_url():
    url = "https://rancher.example.com/v3/import/abc.yaml"
    with _Scene() as s:
        asyncio.run(ops._apply_manifest_via_runner(KUBECONFIG, url))
    assert s.calls[0]["cmd"][-2:] == ["-f", url] and s.calls[0]["stdin"] is None


def test_local_delete_ignores_not_found_and_cleans_up_on_failure():
    with _Scene(fail=True) as s:
        try:
            asyncio.run(ops._delete_manifest_via_runner(KUBECONFIG, "kind: X\n"))
        except k.K8sError:
            pass
        else:
            raise AssertionError("expected the K8sError to propagate")
    assert "--ignore-not-found" in s.calls[0]["cmd"] and s.calls[0]["stdin"] == "kind: X\n"
    assert s.all_tmpdirs_removed()


def test_local_helm_adds_the_eso_repo_first_and_values_ride_stdin():
    with _Scene() as s:
        asyncio.run(ops._helm_via_runner(KUBECONFIG, ["upgrade", "--install", "x", "c", "-f", "-"],
                                         values_stdin="password: hunter2\n"))
    cmds = [c["cmd"] for c in s.calls]
    assert cmds[0] == ["helm", "repo", "add", k._ESO_HELM_REPO_NAME, k._ESO_HELM_REPO_URL]
    assert cmds[1] == ["helm", "repo", "update"]
    assert cmds[2] == ["helm", "upgrade", "--install", "x", "c", "-f", "-"]
    assert s.calls[2]["stdin"] == "password: hunter2\n"
    assert all(c["env"]["KUBECONFIG"] == s.calls[0]["env"]["KUBECONFIG"] for c in s.calls)
    assert s.all_tmpdirs_removed()


def test_local_helm_without_the_eso_repo_runs_helm_alone():
    with _Scene() as s:
        asyncio.run(ops._helm_via_runner(KUBECONFIG, ["uninstall", "x"], add_eso_repo=False))
    assert [c["cmd"] for c in s.calls] == [["helm", "uninstall", "x"]]


# ── Cloud runner ──────────────────────────────────────────────────────────────

def test_cloud_command_carries_the_prepped_kubeconfig():
    with _Scene(mode="ecs") as s:
        assert asyncio.run(ops._run_cluster_command(KUBECONFIG, "kubectl get ns", "aws")) == "cloud-out"
    assert s.calls == []
    assert s.cloud == [{"kubeconfig": PREPPED, "command": "kubectl get ns",
                        "target_cloud": "aws", "job_id": ""}]


def test_cloud_apply_quotes_a_url_and_streams_an_inline_manifest():
    with _Scene(mode="ecs") as s:
        asyncio.run(ops._apply_manifest_via_runner(KUBECONFIG, "https://h/x y.yaml"))
        asyncio.run(ops._apply_manifest_via_runner(KUBECONFIG, "kind: X\n"))
        asyncio.run(ops._delete_manifest_via_runner(KUBECONFIG, "kind: X\n"))
    assert s.cloud[0]["command"] == "kubectl apply -f 'https://h/x y.yaml'"
    assert s.cloud[0]["stdin_text"] is None
    assert (s.cloud[1]["command"], s.cloud[1]["stdin_text"]) == ("kubectl apply -f -", "kind: X\n")
    assert s.cloud[2]["command"] == "kubectl delete --ignore-not-found -f -"
    assert all(c["kubeconfig"] == PREPPED for c in s.cloud)


def test_cloud_helm_prefixes_the_repo_and_quotes_every_arg():
    with _Scene(mode="ecs") as s:
        asyncio.run(ops._helm_via_runner(KUBECONFIG, ["upgrade", "x", "--set", "a=b c;rm -rf /"],
                                         values_stdin="v: 1\n"))
        asyncio.run(ops._helm_via_runner(KUBECONFIG, ["list"], add_eso_repo=False))
    first, second = s.cloud
    assert first["command"] == (
        f"helm repo add {k._ESO_HELM_REPO_NAME} {k._ESO_HELM_REPO_URL} && helm repo update && "
        "helm upgrade x --set 'a=b c;rm -rf /'")
    assert first["stdin_text"] == "v: 1\n"
    assert second["command"] == "helm list"


if __name__ == "__main__":
    fns = [v for name, v in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e!r}")
    sys.exit(1 if failures else 0)
