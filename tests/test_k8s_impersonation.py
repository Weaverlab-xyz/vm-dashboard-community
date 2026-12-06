"""Unit tests for k8s_impersonation: IdP group RBAC and Entitle impersonation access.

Split out of k8s_service. test_entra_group, test_entra_federation and
test_k8s_oidc_providers already pin the bind command, the GKE Cloud IAM half and the
provider settings. This file covers what nothing else did:

* the impersonator manifest's GUARDRAIL: `impersonate` on `users` and nothing else.
  `groups` would let `--as-group=system:masters` bypass RBAC entirely.
* which provider a cluster signs in with (`oidc_provider_for`, `cluster_oidc_provider`)
  and the RBAC subject a group becomes on each cloud;
* the bind/unbind paths on a cluster's owned agent and on the cloud runner;
* the two job entry points (`run_group_binding`, `run_impersonator_binding`);
* that a patch on k8s_service still reaches the moved code, which is the property the
  split depends on.

Stubs the DB / sqlalchemy imports so k8s_service loads without an app/DB (same as
test_entra_federation). Runs under pytest or standalone.
"""
import asyncio
import os
import sys
import types

import yaml

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_cfg_stub = types.ModuleType("web_dashboard.config")
_cfg_stub.settings = object()
sys.modules.setdefault("web_dashboard.config", _cfg_stub)
sys.modules.setdefault("sqlalchemy", types.ModuleType("sqlalchemy"))
_orm = types.ModuleType("sqlalchemy.orm")
_orm.Session = object
sys.modules.setdefault("sqlalchemy.orm", _orm)
_db = types.ModuleType("web_dashboard.database")
_db.Job = type("Job", (), {})
_db.K8sCluster = type("K8sCluster", (), {"id": None, "cloud": None})
sys.modules.setdefault("web_dashboard.database", _db)

# config_service is imported inside the actions; dict-backed, no DB.
_CONF: dict = {}
_conf_stub = types.ModuleType("web_dashboard.services.config_service")
_conf_stub.get = lambda key: _CONF.get(key, "")
_conf_stub.set = lambda key, val: _CONF.__setitem__(key, val)
sys.modules.setdefault("web_dashboard.services.config_service", _conf_stub)

# The job entry points import job_service and the websocket broadcaster at call time.
_JOBS: list = []
_job_stub = types.ModuleType("web_dashboard.services.job_service")
_job_stub.set_running = lambda db, jid: _JOBS.append(("running", jid))
_job_stub.set_completed = lambda db, jid, result=None: _JOBS.append(("completed", jid))
_job_stub.set_failed = lambda db, jid, err, **kw: _JOBS.append(("failed", jid, err))
sys.modules["web_dashboard.services.job_service"] = _job_stub
_PROGRESS: list = []
_ws_stub = types.ModuleType("web_dashboard.api.websocket")


async def _broadcast(job_id, pct, message, log_line=None):
    _PROGRESS.append((job_id, pct, message))
_ws_stub.broadcast_progress = _broadcast
sys.modules["web_dashboard.api.websocket"] = _ws_stub

from web_dashboard.services import k8s_impersonation as imp  # noqa: E402
from web_dashboard.services import k8s_service as k  # noqa: E402


class _Row:
    def __init__(self, cid, cloud, name=""):
        self.id, self.cloud, self.name = cid, cloud, name or cid


class _FakeQuery:
    def __init__(self, rows):
        self._rows = rows

    def filter(self, *a, **kw):
        return self

    def first(self):
        return self._rows[0] if self._rows else None

    def all(self):
        return list(self._rows)


class _FakeDB:
    """Filters are ignored: the target cluster is rows[0]."""

    def __init__(self, rows):
        self._rows = rows

    def query(self, *a, **kw):
        return _FakeQuery(self._rows)


class _Patch:
    """Set names on k8s_service for one test and put them back. Patching k8s_service,
    not k8s_impersonation, is deliberate: it is what every other test does, and the
    moved code must still see it."""

    def __init__(self, **names):
        self._names = names
        self._saved = {}

    def __enter__(self):
        for n, v in self._names.items():
            self._saved[n] = getattr(k, n)
            setattr(k, n, v)
        return self

    def __exit__(self, *exc):
        for n, v in self._saved.items():
            setattr(k, n, v)
        _CONF.clear()
        _JOBS.clear()
        _PROGRESS.clear()


def _cfg_from(values):
    return lambda key, default="": values.get(key, default)


# ── The split itself ──────────────────────────────────────────────────────────

def test_every_moved_name_is_the_same_object_on_k8s_service():
    for name in ("bind_entra_group", "unbind_entra_group", "run_group_binding",
                 "apply_impersonator_binding", "remove_impersonator_binding",
                 "run_impersonator_binding", "cluster_oidc_provider", "oidc_provider_for",
                 "_entitle_impersonator_manifest", "_rbac_group_subject"):
        assert getattr(k, name) is getattr(imp, name), name
    # The provider table stays in the core: the federation code there reads it too.
    assert "K8S_OIDC_PROVIDERS" not in vars(imp)
    assert imp._az is k


def test_a_patch_on_k8s_service_reaches_the_moved_code():
    with _Patch(_cfg=_cfg_from({"k8s_oidc_provider": "okta"})):
        assert imp._configured_oidc_provider() == "okta"
    with _Patch(_cfg=_cfg_from({"k8s_oidc_provider": "pingone"})):
        assert imp._configured_oidc_provider() == "pingone"


# ── The impersonator manifest's guardrail ─────────────────────────────────────

def _docs(manifest):
    return [d for d in yaml.safe_load_all(manifest) if d]


def test_impersonator_role_grants_impersonate_on_users_and_nothing_else():
    role, binding = _docs(imp._entitle_impersonator_manifest("GROUP-OID"))
    assert role["kind"] == "ClusterRole"
    assert role["rules"] == [{"apiGroups": [""], "resources": ["users"],
                              "verbs": ["impersonate"]}]
    text = imp._entitle_impersonator_manifest("GROUP-OID")
    for forbidden in ("groups", "serviceaccounts", "uids", "userextras", "*"):
        assert forbidden not in role["rules"][0]["resources"], forbidden
        assert f'"{forbidden}"' not in text, forbidden
    assert binding["kind"] == "ClusterRoleBinding"
    assert binding["roleRef"]["name"] == role["metadata"]["name"] == imp._IMPERSONATOR_NAME


def test_impersonator_binding_subject_is_the_group_exactly_as_given():
    # A GKE principalSet carries slashes and colons; a hostile value carries quotes.
    for subject in ("principalSet://iam.googleapis.com/locations/global/workforcePools/p/group/G",
                    'odd "quoted"\\name: x'):
        _, binding = _docs(imp._entitle_impersonator_manifest(subject))
        assert binding["subjects"] == [{"apiGroup": "rbac.authorization.k8s.io",
                                        "kind": "Group", "name": subject}]


# ── Which provider, which subject ─────────────────────────────────────────────

def test_oidc_provider_for_unknown_cluster_raises():
    try:
        imp.oidc_provider_for(_FakeDB([]), "missing")
    except k.K8sError as exc:
        assert "missing" in str(exc)
    else:
        raise AssertionError("expected K8sError")


def test_aks_is_always_entra_whatever_the_setting():
    with _Patch(_cfg=_cfg_from({"k8s_oidc_provider": "okta"})):
        _CONF["k8s_entra_fed_c1"] = "okta"
        assert imp.oidc_provider_for(_FakeDB([_Row("c1", "azure")]), "c1") == "entra"


def test_federated_provider_wins_over_the_setting_and_legacy_one_means_entra():
    with _Patch(_cfg=_cfg_from({"k8s_oidc_provider": "okta"})):
        _CONF["k8s_entra_fed_c1"] = "PingOne"
        assert imp.cluster_oidc_provider(_Row("c1", "aws")) == "pingone"
        _CONF["k8s_entra_fed_c1"] = "1"          # predates the provider choice
        assert imp.cluster_oidc_provider(_Row("c1", "aws")) == "entra"
        _CONF["k8s_entra_fed_c1"] = ""
        assert imp.cluster_oidc_provider(_Row("c1", "aws")) == "okta"


def test_an_unknown_configured_provider_is_refused():
    with _Patch(_cfg=_cfg_from({"k8s_oidc_provider": "keycloak"})):
        try:
            imp.cluster_oidc_provider(_Row("c1", "gcp"))
        except k.K8sError as exc:
            assert "keycloak" in str(exc)
        else:
            raise AssertionError("expected K8sError")


def test_rbac_subject_per_cloud():
    cfg = {"gcp_workforce_pool_id": "pool", "gcp_workforce_location": "global"}
    with _Patch(_cfg=_cfg_from(cfg)):
        assert imp._rbac_group_subject(_Row("c", "aws"), "entra", "G") == "G"
        assert imp._rbac_group_subject(_Row("c", "aws"), "okta", "admins") == "okta:admins"
        assert imp._rbac_group_subject(_Row("c", "azure"), "entra", "G") == "G"
        assert imp._rbac_group_subject(_Row("c", "oci"), "oidc", "admins") == "admins"
        assert imp._rbac_group_subject(_Row("c", "gcp"), "entra", "G") == (
            "principalSet://iam.googleapis.com/locations/global/workforcePools/pool/group/G")


def test_default_group_must_be_configured_for_each_provider():
    with _Patch(_cfg=_cfg_from({})):
        for provider, key in (("entra", "entra_rbac_group_id"),
                              ("okta", "k8s_oidc_rbac_group_id")):
            try:
                imp._default_rbac_group(provider)
            except k.K8sError as exc:
                assert key in str(exc)
            else:
                raise AssertionError(f"expected K8sError for {provider}")
    with _Patch(_cfg=_cfg_from({"entra_rbac_group_id": "E", "k8s_oidc_rbac_group_id": "O"})):
        assert imp._default_rbac_group("entra") == "E"
        assert imp._default_rbac_group("oidc") == "O"


# ── Bind / unbind ─────────────────────────────────────────────────────────────

def _bind_patches(on_agent):
    return _Patch(_cfg=_cfg_from({"entra_rbac_group_id": "GID", "k8s_oidc_provider": "entra"}),
                  resolve_kubeconfig=lambda db, cid: "kubeconfig",
                  _on_agent=on_agent)


def test_bind_on_the_owned_agent_records_the_group_and_role():
    seen = {}

    async def agent(db, row, steps, worker):
        seen["steps"] = steps
        return "applied"                     # the agent ran it; the worker never did
    with _bind_patches(agent):
        res = asyncio.run(imp.bind_entra_group(_FakeDB([_Row("c1", "aws")]), "c1",
                                               role="view"))
        assert res == {"group_id": "GID", "role": "view", "provider": "entra",
                       "subject": "GID"}
        assert [s["kind"] for s in seen["steps"]] == ["delete", "apply"]
        assert yaml.safe_load(seen["steps"][1]["manifest"])["roleRef"]["name"] == "view"
        assert _CONF["k8s_entra_group_c1"] == "GID"
        assert _CONF["k8s_entra_group_role_c1"] == "view"


def test_bind_on_the_runner_without_the_sentinel_fails_and_records_nothing():
    async def runner_only(db, row, steps, worker):
        return await worker()

    async def silent(kubeconfig, command, target_cloud=""):
        return "Error from server (Forbidden)"
    with _bind_patches(runner_only), _Patch(_run_cluster_command=silent):
        try:
            asyncio.run(imp.bind_entra_group(_FakeDB([_Row("c1", "aws")]), "c1"))
        except k.K8sError:
            pass
        else:
            raise AssertionError("expected K8sError")
        assert "k8s_entra_group_c1" not in _CONF


def test_unbind_is_a_no_op_when_nothing_is_bound():
    res = asyncio.run(imp.unbind_entra_group(_FakeDB([_Row("c1", "aws")]), "c1"))
    assert res == {"ok": True, "removed": False}


def test_unbind_clears_the_keys_even_when_the_cluster_delete_fails():
    async def broken(db, row, steps, worker):
        raise RuntimeError("cluster unreachable")
    with _bind_patches(broken):
        _CONF.update({"k8s_entra_group_c1": "GID", "k8s_entra_group_role_c1": "view"})
        res = asyncio.run(imp.unbind_entra_group(_FakeDB([_Row("c1", "aws")]), "c1"))
        assert res == {"ok": True, "removed": True}
        assert _CONF["k8s_entra_group_c1"] == "" and _CONF["k8s_entra_group_role_c1"] == ""


def test_gke_impersonator_apply_without_a_project_fails_before_recording():
    applied = []

    async def apply(kubeconfig, manifest, target_cloud="", db=None, cluster=None):
        applied.append(manifest)
    cfg = {"entra_rbac_group_id": "GID", "gcp_workforce_pool_id": "pool"}
    with _Patch(_cfg=_cfg_from(cfg), resolve_kubeconfig=lambda db, cid: "kc",
                _apply_manifest_via_runner=apply):
        try:
            asyncio.run(imp.apply_impersonator_binding(_FakeDB([_Row("c1", "gcp")]), "c1"))
        except k.K8sError as exc:
            assert "gcp_project_id" in str(exc)
        else:
            raise AssertionError("expected K8sError")
        assert len(applied) == 1                 # RBAC half applied (idempotent) ...
        assert "k8s_impersonator_c1" not in _CONF   # ... but not recorded as granted


# ── Job entry points ──────────────────────────────────────────────────────────

def test_run_group_binding_dispatches_and_completes():
    calls = []

    async def bind(db, cid, *, group_id=None, role=None):
        calls.append(("bind", cid, group_id, role))

    async def unbind(db, cid):
        calls.append(("unbind", cid))
    saved = (imp.bind_entra_group, imp.unbind_entra_group)
    imp.bind_entra_group, imp.unbind_entra_group = bind, unbind
    try:
        asyncio.run(imp.run_group_binding(None, cluster_id="c1", job_id="j1",
                                          group_id="G", role="view"))
        asyncio.run(imp.run_group_binding(None, cluster_id="c1", job_id="j2", action="unbind"))
        assert calls == [("bind", "c1", "G", "view"), ("unbind", "c1")]
        assert _JOBS == [("running", "j1"), ("completed", "j1"),
                         ("running", "j2"), ("completed", "j2")]
    finally:
        imp.bind_entra_group, imp.unbind_entra_group = saved
        _JOBS.clear()
        _PROGRESS.clear()


def test_run_impersonator_binding_fails_the_job_with_the_error():
    async def boom(db, cid, *, group_id=None):
        raise k.K8sError("no group configured")
    saved = imp.apply_impersonator_binding
    imp.apply_impersonator_binding = boom
    try:
        asyncio.run(imp.run_impersonator_binding(None, cluster_id="c1", job_id="j1"))
        assert _JOBS == [("running", "j1"), ("failed", "j1", "no group configured")]
    finally:
        imp.apply_impersonator_binding = saved
        _JOBS.clear()
        _PROGRESS.clear()


def test_run_impersonator_binding_warns_about_iam_propagation_on_gke():
    async def granted(db, cid, *, group_id=None):
        return {"group_id": "G", "cloud_iam_granted": True}

    async def removed(db, cid):
        return {"ok": True}
    saved = (imp.apply_impersonator_binding, imp.remove_impersonator_binding)
    imp.apply_impersonator_binding, imp.remove_impersonator_binding = granted, removed
    try:
        asyncio.run(imp.run_impersonator_binding(None, cluster_id="c1", job_id="j1"))
        assert any(pct == 100 and "propagate" in msg for _, pct, msg in _PROGRESS)
        asyncio.run(imp.run_impersonator_binding(None, cluster_id="c1", job_id="j2",
                                                 action="remove"))
        assert _JOBS[-1] == ("completed", "j2")
    finally:
        imp.apply_impersonator_binding, imp.remove_impersonator_binding = saved
        _JOBS.clear()
        _PROGRESS.clear()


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
