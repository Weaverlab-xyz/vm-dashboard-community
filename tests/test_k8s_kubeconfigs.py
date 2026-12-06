"""Unit tests for k8s_kubeconfigs: the kubeconfigs people download for a cluster.

Split out of k8s_service. test_entra_federation, test_k8s_tunnel_kubeconfig_creds and
test_k8s_onprem_dex_kubeconfig pin the pure transforms. This file covers what nothing
exercised: ``build_entra_oidc_kubeconfig`` end to end on each cloud, and the refusals
around it:

* EKS: the stored kubeconfig, repointed at the API tunnel's local port, with every user's
  exec replaced by ``kubectl oidc-login`` against the federated IdP. No token anywhere.
* AKS: the same tunnel repoint, with Azure kubelogin flipped out of service-principal mode.
* GKE: a Connect Gateway kubeconfig, never the tunnel, for the recorded fleet membership
  (or the default one), and a readable error when the gateway URL cannot be built.
* An unknown cluster, a kubeconfig with no cluster to repoint, and an unparseable one.

Every test replaces ``_cfg``, ``resolve_kubeconfig`` and ``_oidc_settings`` on
**k8s_service**, which keeps them, so it also proves the moved code still sees a patch.

Stubs the DB / sqlalchemy imports so k8s_service loads without an app/DB (same as
test_entra_federation). Runs under pytest or standalone.
"""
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

# The AKS transform reads only the two well-known AAD app ids from azure_service.
_azs = types.ModuleType("web_dashboard.services.azure_service")
_azs.AKS_AAD_SERVER_APP_ID = "6dae42f8-4368-4678-94ff-3960e28e3630"
_azs.AKS_AAD_CLIENT_APP_ID = "80faf920-1908-4b52-b5ef-a8e7bedfc67a"
sys.modules.setdefault("web_dashboard.services.azure_service", _azs)

_CONF: dict = {}
_conf_stub = types.ModuleType("web_dashboard.services.config_service")
_conf_stub.get = lambda key: _CONF.get(key, "")
_conf_stub.set = lambda key, val: _CONF.__setitem__(key, val)
sys.modules.setdefault("web_dashboard.services.config_service", _conf_stub)

from web_dashboard.services import gcp_service as g  # noqa: E402
from web_dashboard.services import k8s_kubeconfigs as kc  # noqa: E402
from web_dashboard.services import k8s_service as k  # noqa: E402

_CA = "TEST_CA_B64"


def _stored(command, args, server="https://abcd.gr7.us-east-2.eks.amazonaws.com"):
    return yaml.safe_dump({
        "apiVersion": "v1", "kind": "Config", "current-context": "ctx",
        "clusters": [{"name": "cl", "cluster": {"server": server,
                                                "certificate-authority-data": _CA}}],
        "contexts": [{"name": "ctx", "context": {"cluster": "cl", "user": "u"}}],
        "users": [{"name": "u", "user": {"exec": {
            "apiVersion": "client.authentication.k8s.io/v1beta1",
            "command": command, "args": args}}}],
    })


_EKS = _stored("aws", ["eks", "get-token", "--cluster-name", "demo"])
_AKS = _stored("kubelogin", ["get-token", "--server-id", _azs.AKS_AAD_SERVER_APP_ID,
                             "--login", "spn"], server="https://demo.hcp.eastus.azmk8s.io:443")
_OIDC = {"issuer": "https://idp.example.com", "client_id": "CLIENT",
         "username_claim": "email", "groups_claim": "groups"}


class _Row:
    def __init__(self, cid, cloud, name="demo"):
        self.id, self.cloud, self.name = cid, cloud, name


class _FakeDB:
    def __init__(self, rows):
        self._rows = rows

    def query(self, *a, **kw):
        return self

    def filter(self, *a, **kw):
        return self

    def first(self):
        return self._rows[0] if self._rows else None


class _Patch:
    """Replace names on k8s_service (where tests patch them) for one test."""

    def __init__(self, **names):
        self._names, self._saved = names, {}

    def __enter__(self):
        for n, v in self._names.items():
            self._saved[n] = getattr(k, n)
            setattr(k, n, v)
        return self

    def __exit__(self, *exc):
        for n, v in self._saved.items():
            setattr(k, n, v)
        _CONF.clear()


def _cfg_from(values):
    return lambda key, default="": values.get(key, default)


def _tokens(text):
    cfg = yaml.safe_load(text)
    return [key for u in cfg.get("users", []) for key in (u.get("user") or {})
            if key in k._EMBEDDED_CREDENTIAL_KEYS]


def _server(text):
    return yaml.safe_load(text)["clusters"][0]["cluster"]


# ── build_entra_oidc_kubeconfig ───────────────────────────────────────────────

def test_unknown_cluster_is_refused():
    with _Patch(_cfg=_cfg_from({})):
        try:
            kc.build_entra_oidc_kubeconfig(_FakeDB([]), "nope")
        except k.K8sError as exc:
            assert "nope" in str(exc)
        else:
            raise AssertionError("expected K8sError")


def test_eks_download_is_oidc_login_through_the_tunnel_port():
    seen = []
    with _Patch(_cfg=_cfg_from({"k8s_api_tunnel_local_port": "7443", "k8s_oidc_provider": "okta"}),
                resolve_kubeconfig=lambda db, cid: _EKS,
                _oidc_settings=lambda provider: seen.append(provider) or _OIDC):
        out = kc.build_entra_oidc_kubeconfig(_FakeDB([_Row("c1", "aws")]), "c1")
    assert seen == ["okta"]
    cluster = _server(out)
    assert cluster["server"] == "https://127.0.0.1:7443"
    assert cluster["tls-server-name"] == "abcd.gr7.us-east-2.eks.amazonaws.com"
    assert cluster["certificate-authority-data"] == _CA
    exec_ = yaml.safe_load(out)["users"][0]["user"]["exec"]
    assert exec_["command"] == "kubectl" and exec_["args"][0] == "oidc-login"
    flags = dict(a.split("=", 1) for a in exec_["args"] if "=" in a)
    assert flags["--oidc-issuer-url"] == _OIDC["issuer"], flags
    assert flags["--oidc-client-id"] == _OIDC["client_id"], flags
    assert _tokens(out) == []


def test_aks_download_flips_kubelogin_to_a_user_sign_in_through_the_tunnel():
    with _Patch(_cfg=_cfg_from({"azure_tenant_id": "TENANT"}),
                resolve_kubeconfig=lambda db, cid: _AKS):
        out = kc.build_entra_oidc_kubeconfig(_FakeDB([_Row("c1", "azure")]), "c1")
    assert _server(out)["server"] == "https://127.0.0.1:6443"
    args = yaml.safe_load(out)["users"][0]["user"]["exec"]["args"]
    assert "spn" not in args, args
    assert _tokens(out) == []


def test_gke_download_is_the_connect_gateway_for_the_recorded_membership():
    calls = []
    saved = g.connect_gateway_server_url
    g.connect_gateway_server_url = lambda m, p, loc: calls.append((m, p, loc)) or (
        f"https://connectgateway.googleapis.com/v1/projects/{p}/locations/{loc}/gkeMemberships/{m}")
    try:
        with _Patch(_cfg=_cfg_from({"gcp_project_id": "proj"}),
                    resolve_kubeconfig=lambda db, cid: (_ for _ in ()).throw(
                        AssertionError("GKE must not use the tunnel"))):
            _CONF["k8s_entra_fed_gke_c1"] = "fleet-member"
            out = kc.build_entra_oidc_kubeconfig(_FakeDB([_Row("c1", "gcp")]), "c1")
            assert calls == [("fleet-member", "proj", "global")]
            assert _server(out)["server"].endswith("/gkeMemberships/fleet-member")
            assert _tokens(out) == []
            # No recorded membership: the default name the provision path gives it.
            calls.clear()
            kc.build_entra_oidc_kubeconfig(_FakeDB([_Row("c2", "gcp", name="Demo")]), "c2")
            assert calls[0][0] == k._gke_name("k8s-Demo")
    finally:
        g.connect_gateway_server_url = saved


def test_gke_gateway_failure_is_a_readable_k8s_error():
    saved = g.connect_gateway_server_url

    def boom(*a):
        raise RuntimeError("fleet API disabled")
    g.connect_gateway_server_url = boom
    try:
        with _Patch(_cfg=_cfg_from({"gcp_project_id": "proj"})):
            try:
                kc.build_entra_oidc_kubeconfig(_FakeDB([_Row("c1", "gcp")]), "c1")
            except k.K8sError as exc:
                assert "Connect Gateway" in str(exc) and "fleet API disabled" in str(exc)
            else:
                raise AssertionError("expected K8sError")
    finally:
        g.connect_gateway_server_url = saved


# ── The refusals around it ────────────────────────────────────────────────────

def test_repoint_refuses_a_kubeconfig_with_no_cluster():
    try:
        kc._repoint_kubeconfig_to_tunnel("apiVersion: v1\nkind: Config\nclusters: []\n", 6443)
    except k.K8sError as exc:
        assert "no cluster entry" in str(exc)
    else:
        raise AssertionError("expected K8sError")


def test_an_unparseable_kubeconfig_counts_as_carrying_a_credential():
    # Refusing is the safe answer: nothing can prove it holds no credential.
    assert kc._embedded_credential_keys("users: [unclosed") == ["(unparseable kubeconfig)"]
    assert kc._embedded_credential_keys(_EKS) == []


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
