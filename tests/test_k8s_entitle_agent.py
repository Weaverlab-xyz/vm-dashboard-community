"""Unit tests for k8s_entitle_agent: installing and removing the Entitle agent on a cluster.

Split out of k8s_service. test_entitle_agent_token_lifecycle pins the token handling by
reading the source; test_entitle_agent_oneshot pins the one-shot command builders. This
file runs ``setup_entitle_agent`` itself, on each transport, which nothing did:

* **install**, on the cluster's own agent (one job of steps, falling back to the runner),
  in-process (``k8s_runner=local``: Secret, helm, the ClusterRoleBinding, each its own
  call) and on a cloud runner (one command, the token on stdin, never in argv);
* the per-cloud KMS backend, the Azure workload-identity values and their refusal, the
  plaintext-token Helm values, the chart version and operator ``--set`` extras, and the
  co-located GKE ip-masq ConfigMap (best effort);
* the refusals before anything runs: no chart repo, a failed or empty token mint;
* re-registering an existing Entitle connector In-Cluster afterwards (best effort);
* **remove** on each transport, and the minted-token destroy when this cluster hosted
  the agent: destroyed, kept because integrations still use it, or a loud failure that
  keeps the host marker so a retry converges;
* ``run_entitle_agent``: the job is completed, or failed with the error.

Every test replaces the shared helpers (``_cfg``, ``_on_agent``, ``_helm_via_runner`` …)
on **k8s_service**, the module tests patch. That the replacements are seen here is the
property the split depends on.

Stubs the DB / config / Entitle / runner modules so nothing real is reached. Runs under
pytest or standalone:  python tests/test_k8s_entitle_agent.py
"""
import asyncio
import os
import sys
import types

import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


def _stub(name, **attrs):
    mod = sys.modules.setdefault(name, types.ModuleType(name))
    for key, val in attrs.items():
        setattr(mod, key, val)
    return mod


_stub("web_dashboard.config", settings=object())
_stub("sqlalchemy")
_stub("sqlalchemy.orm", Session=object)


class _Session:
    """What ``SessionLocal()`` returns: one query, always answered with ``_STATE.row``."""
    closed = 0

    def query(self, _model):
        return self

    def filter(self, *_a):
        return self

    def first(self):
        return _STATE.row

    def close(self):
        _Session.closed += 1


_stub("web_dashboard.database", Job=type("Job", (), {}),
      K8sCluster=type("K8sCluster", (), {"id": None}), SessionLocal=_Session)

_CONF: dict = {}
_stub("web_dashboard.services.config_service",
      get=lambda key: _CONF.get(key, ""), set=lambda key, val: _CONF.__setitem__(key, val))


class _RegErr(Exception):
    pass


_ers = _stub("web_dashboard.services.entitle_registration_service",
             EntitleRegistrationError=_RegErr,
             agent_token_in_use=lambda exc: "in use" in str(exc))
_runner = _stub("web_dashboard.services.k8s_runner_service")
_region = _stub("web_dashboard.services.region_config")
_jobs = _stub("web_dashboard.services.job_service")
_ws = _stub("web_dashboard.api.websocket")

from web_dashboard.services import k8s_entitle_agent as ea  # noqa: E402
from web_dashboard.services import k8s_service as k  # noqa: E402

KUBECONFIG = "apiVersion: v1\nkind: Config\n"
MINTED = "minted-by-the-stub"   # the value the stubbed ensure_agent_token returns


class _Row:
    def __init__(self, cloud="aws", region="us-east-1"):
        self.id, self.name, self.cloud, self.region = "c1", "demo", cloud, region


class _State:
    row = None


_STATE = _State()


class _Scene:
    """A cluster row, a config, a transport, and a recording of every call that would
    have touched the cluster or Entitle."""

    def __init__(self, cloud="aws", *, transport="ecs", cfg=None, conf=None, agent_out="",
                 runner_out="", token=MINTED, mint_error=None, destroy=None, region=None,
                 apply_fails_on=None, register_fails=False):
        self.row = _Row(cloud)
        self.transport, self.agent_out, self.runner_out = transport, agent_out, runner_out
        self.cfg = {"entitle_agent_chart_repo": "https://charts.example.com", **(cfg or {})}
        self.conf = conf or {}
        self.token, self.mint_error, self.destroy = token, mint_error, destroy
        self.region, self.apply_fails_on, self.register_fails = region or {}, apply_fails_on, register_fails
        self.calls, self.progress = [], []

    def __enter__(self):
        _STATE.row = self.row
        _CONF.clear()
        _CONF.update(self.conf)
        names = ("_cfg", "_cfg_list", "resolve_kubeconfig", "_agent_for", "_on_agent",
                 "_runner_kubeconfig", "_apply_manifest_via_runner",
                 "_delete_manifest_via_runner", "_helm_via_runner", "register_cluster_in_entitle")
        self.saved = {n: getattr(k, n) for n in names}
        self.saved_mods = [(m, a, getattr(m, a, None)) for m, a in (
            (_runner, "mode"), (_runner, "run"), (_ers, "ensure_agent_token"),
            (_ers, "destroy_agent_token"), (_region, "resolve_region"))]
        rec = self.calls.append

        k._cfg = lambda key, default="": self.cfg.get(key, default)
        k._cfg_list = lambda key: [s for s in self.cfg.get(key, "").split(",") if s]
        k.resolve_kubeconfig = lambda db, cid: KUBECONFIG
        k._agent_for = lambda db, row: object() if self.transport == "agent" else None
        k._runner_kubeconfig = lambda kc: "PREPPED"

        async def on_agent(db, row, steps, fallback):
            rec(("agent", steps))
            self.fallback = fallback
            return self.agent_out

        async def apply(kc, manifest, target_cloud=""):
            rec(("apply", manifest))
            if self.apply_fails_on and self.apply_fails_on in manifest:
                raise k.K8sError("apply failed")

        async def delete(kc, manifest, target_cloud=""):
            rec(("delete", manifest))

        async def helm(kc, args, add_eso_repo=True, values_stdin=None, target_cloud=""):
            rec(("helm", args, values_stdin, add_eso_repo))

        async def register(cid, action="register"):
            rec(("register", action))
            if self.register_fails:
                raise RuntimeError("entitle down")

        async def run(**kw):
            rec(("runner", kw))
            return self.runner_out

        async def ensure():
            rec(("mint",))
            if self.mint_error:
                raise self.mint_error
            return self.token

        async def destroy():
            rec(("destroy",))
            if isinstance(self.destroy, Exception):
                raise self.destroy
            return self.destroy or ""

        k._on_agent, k._apply_manifest_via_runner = on_agent, apply
        k._delete_manifest_via_runner, k._helm_via_runner = delete, helm
        k.register_cluster_in_entitle = register
        _runner.mode = lambda target_cloud="": "local" if self.transport == "local" else "ecs"
        _runner.run = run
        _ers.ensure_agent_token, _ers.destroy_agent_token = ensure, destroy
        _region.resolve_region = lambda cloud, region: self.region
        return self

    def __exit__(self, *exc):
        for n, v in self.saved.items():
            setattr(k, n, v)
        for m, a, v in self.saved_mods:
            setattr(m, a, v)

    def run(self, action="install"):
        async def progress(pct, message, log_line=None):
            self.progress.append((pct, message, log_line))
        asyncio.run(ea.setup_entitle_agent("c1", action, progress=progress))

    def kinds(self):
        return [c[0] for c in self.calls]

    def one(self, kind):
        (call,) = [c for c in self.calls if c[0] == kind]
        return call


def _raises(fn, exc_type=k.K8sError):
    try:
        fn()
    except exc_type as exc:
        return str(exc)
    raise AssertionError(f"expected {exc_type.__name__}")


def _kinds(manifest):
    """The ``kind`` of each document in a (possibly multi-document) manifest."""
    return [d["kind"] for d in yaml.safe_load_all(manifest) if d]


def _set_value(args, prefix):
    """The value of the ``--set`` whose key starts with ``prefix``."""
    for a, b in zip(args, args[1:]):
        if a == "--set" and b.startswith(prefix):
            return b.split("=", 1)[1]
    return None


# ── install: refusals before anything runs ───────────────────────────────────────

def test_an_unknown_cluster_is_a_no_op():
    with _Scene() as s:
        _STATE.row = None
        s.run()
    assert s.calls == []


def test_install_without_a_chart_repo_refuses_before_minting():
    with _Scene(cfg={"entitle_agent_chart_repo": ""}) as s:
        msg = _raises(s.run)
    assert "entitle_agent_chart_repo" in msg and s.calls == []


def test_a_failed_or_empty_mint_refuses_the_install():
    with _Scene(mint_error=_RegErr("tenant said no")) as s:
        assert "tenant said no" in _raises(s.run)
    assert s.kinds() == ["mint"]
    with _Scene(token="") as s:
        assert "resolved empty" in _raises(s.run)
    assert s.kinds() == ["mint"]


# ── install: cloud runner ────────────────────────────────────────────────────────

def test_cloud_runner_install_is_one_task_with_the_token_on_stdin():
    with _Scene(runner_out="Release installed\n\nNOTES: ok\n") as s:
        s.run()
    (_, kw), = [c for c in s.calls if c[0] == "runner"]
    assert kw["kubeconfig"] == "PREPPED" and kw["target_cloud"] == "aws"
    assert MINTED not in kw["command"], "the token must never ride the command line"
    assert "Secret" in _kinds(kw["stdin_text"])
    assert kw["command"].startswith("{ kubectl apply -f - 1>&2 && helm upgrade --install")
    assert "--set kmsType=kubernetes_secret_manager" in kw["command"]
    assert "agent.existingSecret=entitle-agent-token" in kw["command"]
    assert "ClusterRoleBinding" in kw["command"]
    assert _CONF["entitle_agent_cluster_id"] == "c1"
    assert [p[2] for p in s.progress if p[2]] == ["Release installed", "NOTES: ok"]


def test_plaintext_helm_key_sends_the_token_as_values_on_stdin():
    with _Scene(cfg={"entitle_agent_token_plaintext_helm_key": "agent.token",
                     "entitle_agent_chart_version": "1.2.3",
                     "entitle_agent_helm_extra_set": " datadog.apiKey=x , ,a=b"}) as s:
        s.run()
    (_, kw), = [c for c in s.calls if c[0] == "runner"]
    assert yaml.safe_load(kw["stdin_text"]) == {"agent": {"token": MINTED}}
    assert MINTED not in kw["command"]
    assert "-f -" in kw["command"] and "existingSecret" not in kw["command"]
    assert "kubectl apply -f - 1>&2" not in kw["command"], "no Secret to read from stdin"
    assert "--version 1.2.3" in kw["command"]
    assert "--set datadog.apiKey=x --set a=b" in kw["command"]


def test_the_per_cloud_kms_type_wins_over_the_shared_one():
    with _Scene(cfg={"entitle_agent_kms_type_aws": "aws_secret_manager",
                     "entitle_agent_kms_type": "shared"}) as s:
        s.run()
    assert "kmsType=aws_secret_manager" in s.one("runner")[1]["command"]
    with _Scene(cfg={"entitle_agent_kms_type": "shared"}) as s:
        s.run()
    assert "kmsType=shared" in s.one("runner")[1]["command"]


def test_azure_key_vault_wires_the_workload_identity_values():
    cfg = {"entitle_agent_kms_type_azure": "azure_secret_manager", "azure_tenant_id": "TEN"}
    conf = {"entitle_agent_azure_client_id_c1": "CID", "entitle_agent_azure_key_vault_name_c1": "KV"}
    with _Scene("azure", transport="local", cfg=cfg, conf=conf) as s:
        s.run()
    args = s.one("helm")[1]
    assert _set_value(args, "platform.mode") == "azure"
    assert _set_value(args, "platform.azure.clientId") == "CID"
    assert _set_value(args, "platform.azure.keyVaultName") == "KV"
    assert _set_value(args, "platform.azure.tenantId") == "TEN"
    assert _set_value(args, "serviceAccount.name") == "entitle-agent-sa"


def test_azure_key_vault_without_the_identity_refuses_and_names_what_is_missing():
    cfg = {"entitle_agent_kms_type_azure": "azure_secret_manager"}
    with _Scene("azure", cfg=cfg, conf={"entitle_agent_azure_client_id_c1": "CID"}) as s:
        msg = _raises(s.run)
    assert "key vault name, tenant id" in msg and "client id" not in msg
    assert s.kinds() == ["mint"]


def test_cloud_runner_logs_a_failed_ip_masq_apply_without_failing():
    region = {"k8s_subnetwork": "sub"}
    with _Scene("gcp", region=region, runner_out=ea._ENTITLE_AGENT_BEST_EFFORT_FAILED) as s:
        s.run()
    cmd = s.one("runner")[1]["command"]
    assert "ip-masq-agent" in cmd and f"|| echo {ea._ENTITLE_AGENT_BEST_EFFORT_FAILED}" in cmd
    assert _CONF["entitle_agent_cluster_id"] == "c1"


def test_gke_outside_colocation_gets_no_ip_masq_configmap():
    with _Scene("gcp", region={}) as s:
        s.run()
    assert "ip-masq-agent" not in s.one("runner")[1]["command"]


# ── install: in-process ──────────────────────────────────────────────────────────

def test_local_install_runs_secret_helm_and_binding_as_separate_calls():
    with _Scene("gcp", transport="local", region={"k8s_subnetwork": "sub"},
                cfg={"gcp_k8s_nonmasq_cidrs": "10.0.0.0/8"}) as s:
        s.run()
    assert s.kinds() == ["mint", "apply", "helm", "apply", "apply"]
    secret, crb, masq = (c[1] for c in s.calls if c[0] == "apply")
    assert "Secret" in _kinds(secret)
    assert "ClusterRoleBinding" in crb
    assert "10.0.0.0/8" in masq and "ip-masq-agent" in masq
    _, args, stdin, add_eso = s.one("helm")
    assert args[:3] == ["upgrade", "--install", "entitle-agent"] and stdin is None
    assert add_eso is False
    assert _CONF["entitle_agent_cluster_id"] == "c1"


def test_local_ip_masq_failure_is_best_effort():
    with _Scene("gcp", transport="local", region={"k8s_subnetwork": "sub"},
                apply_fails_on="ip-masq-agent") as s:
        s.run()
    assert _CONF["entitle_agent_cluster_id"] == "c1"


# ── install: the cluster's own agent ─────────────────────────────────────────────

def test_agent_install_sends_the_sequence_as_steps_with_a_runner_fallback():
    with _Scene("gcp", transport="agent", region={"k8s_subnetwork": "sub"},
                agent_out=ea._AGENT_BEST_EFFORT_FAILED) as s:
        s.run()
        steps = s.one("agent")[1]
        assert [st["kind"] for st in steps][0] == "apply"
        assert steps[-1]["best_effort"] is True and "ip-masq-agent" in steps[-1]["manifest"]
        assert "runner" not in s.kinds()
        asyncio.run(s.fallback())          # the agent was offline: one runner task instead
    kw = s.one("runner")[1]
    assert MINTED not in kw["command"] and "Secret" in _kinds(kw["stdin_text"])
    assert _CONF["entitle_agent_cluster_id"] == "c1"


def test_an_extra_set_the_agent_cannot_carry_keeps_the_install_on_the_runner():
    orig = k._helm_step

    def refuse(*a, **kw):
        raise ValueError("cannot carry it")
    k._helm_step = refuse
    try:
        with _Scene(transport="agent") as s:
            s.run()
    finally:
        k._helm_step = orig
    assert "agent" not in s.kinds() and "runner" in s.kinds()


# ── install: re-registering the connector ────────────────────────────────────────

def test_an_existing_connector_is_re_registered_in_cluster():
    with _Scene(conf={"entitle_k8s_integration_id_c1": "int-1"}) as s:
        s.run()
    assert [c for c in s.calls if c[0] == "register"] == [("register", "deregister"),
                                                          ("register", "register")]


def test_a_failed_re_registration_does_not_fail_the_install():
    with _Scene(conf={"entitle_k8s_integration_id_c1": "int-1"}, register_fails=True) as s:
        s.run()
    assert _CONF["entitle_agent_cluster_id"] == "c1"


def test_no_connector_means_no_re_registration():
    with _Scene() as s:
        s.run()
    assert "register" not in s.kinds()


# ── remove ───────────────────────────────────────────────────────────────────────

def test_cloud_runner_remove_is_one_task_and_leaves_another_hosts_token_alone():
    with _Scene(conf={"entitle_agent_cluster_id": "other"}) as s:
        s.run("remove")
    assert s.kinds() == ["runner"]
    cmd = s.one("runner")[1]["command"]
    assert "helm uninstall entitle-agent -n entitle" in cmd
    assert cmd.count("kubectl delete --ignore-not-found") == 2
    assert _CONF["entitle_agent_cluster_id"] == "other"


def test_local_remove_runs_each_step_and_destroys_the_minted_token():
    with _Scene(transport="local", conf={"entitle_agent_cluster_id": "c1"},
                destroy="entitle-agent-token") as s:
        s.run("remove")
    assert s.kinds() == ["delete", "helm", "delete", "destroy"]
    assert s.one("helm")[1] == ["uninstall", "entitle-agent", "-n", "entitle"]
    assert _CONF["entitle_agent_cluster_id"] == ""


def test_agent_remove_sends_three_steps():
    with _Scene(transport="agent") as s:
        s.run("remove")
        steps = s.one("agent")[1]
        asyncio.run(s.fallback())
    assert [st["kind"] for st in steps] == ["delete", "helm_uninstall", "delete"]
    assert "helm uninstall" in s.one("runner")[1]["command"]


def test_a_failed_teardown_still_destroys_the_token():
    with _Scene(transport="local", conf={"entitle_agent_cluster_id": "c1"}) as s:
        async def boom(*a, **kw):
            raise k.K8sError("cluster gone")
        k._delete_manifest_via_runner = boom
        s.run("remove")
    assert s.kinds() == ["destroy"] and _CONF["entitle_agent_cluster_id"] == ""


def test_a_token_still_in_use_is_kept_and_the_host_released():
    with _Scene(conf={"entitle_agent_cluster_id": "c1"},
                destroy=_RegErr("token in use by 2 integrations")) as s:
        s.run("remove")
    assert _CONF["entitle_agent_cluster_id"] == ""


def test_a_failed_destroy_fails_loudly_and_keeps_the_host_marker():
    with _Scene(conf={"entitle_agent_cluster_id": "c1"}, destroy=_RegErr("403")) as s:
        msg = _raises(lambda: s.run("remove"))
    assert "403" in msg and "retry the remove" in msg
    assert _CONF["entitle_agent_cluster_id"] == "c1", "clearing it would orphan the token"


# ── run_entitle_agent ────────────────────────────────────────────────────────────

def _job_scene():
    events = []
    _jobs.set_running = lambda db, jid: events.append(("running", jid))
    _jobs.set_completed = lambda db, jid: events.append(("completed", jid))
    _jobs.set_failed = lambda db, jid, err: events.append(("failed", jid, err))

    async def broadcast(jid, pct, message, log_line=None):
        events.append(("progress", pct))
    _ws.broadcast_progress = broadcast
    return events


def test_the_job_completes_and_forwards_progress():
    events = _job_scene()
    with _Scene(conf={"entitle_agent_cluster_id": "other"}):
        asyncio.run(ea.run_entitle_agent(None, cluster_id="c1", job_id="j1", action="remove"))
    assert events[0] == ("running", "j1") and events[-1] == ("completed", "j1")
    assert ("progress", 30) in events


def test_the_job_fails_with_the_error():
    events = _job_scene()
    with _Scene(cfg={"entitle_agent_chart_repo": ""}):
        asyncio.run(ea.run_entitle_agent(None, cluster_id="c1", job_id="j1"))
    assert events[-1][:2] == ("failed", "j1") and "entitle_agent_chart_repo" in events[-1][2]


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
