"""The Credential Gateway router: the gate, the 404, the one-time token, and that every
change queues exactly one apply.

The endpoint functions are plain callables, so they are called directly with a stubbed
service. Nothing here needs a database, a cloud or a terraform binary: what is pinned is the
router's own behaviour (what it refuses, what it returns, what it never leaks).
"""
import os
import sys

# Normalised: coverage keys a module by the path it was imported through, so a `tests/..`
# root would file this test's lines under a different name than the rest of the suite.
_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-credential-gateway-api")

from fastapi import HTTPException  # noqa: E402

from web_dashboard.api import credential_gateway as api  # noqa: E402
from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import credential_gateway_service as svc  # noqa: E402


class _User:
    username = "admin"


class _Row:
    id = "gw-1"
    name = "ccgw"
    status = "available"
    ccp_url = "https://ccgw-ccp.example.io"
    proxy_host = "ccgw-proxy.internal.example"
    proxy_port = "3128"
    spec = None


class _Stubbed:
    """Enable the flag and replace the service's I/O with recorders."""

    def __init__(self, row=_Row(), enabled=True):
        self.row, self.enabled, self.calls = row, enabled, []

    def __enter__(self):
        self._saved = (config_service.get_bool, svc.current, svc.ensure_mutable,
                       svc.start_apply, svc.start_deploy, svc.start_teardown,
                       svc.deploy_ineligible_reason, svc.provider_type, svc.image_ref)
        config_service.get_bool = lambda key, default=False: self.enabled
        svc.current = lambda db: self.row
        svc.ensure_mutable = lambda row: None
        svc.start_apply = lambda db, row, created_by="": (
            self.calls.append("apply") or {"ok": True, "job_id": "job-1"})
        svc.start_deploy = lambda db, created_by="": {"ok": True, "job_id": "job-d"}
        svc.start_teardown = lambda db, row, created_by="": {"ok": True, "job_id": "job-t"}
        svc.deploy_ineligible_reason = lambda db: None
        svc.provider_type = lambda: "workloadcreds"
        svc.image_ref = lambda: "ghcr.io/example/credential-gateway:26.1.0"
        return self

    def __exit__(self, *exc):
        (config_service.get_bool, svc.current, svc.ensure_mutable, svc.start_apply,
         svc.start_deploy, svc.start_teardown, svc.deploy_ineligible_reason,
         svc.provider_type, svc.image_ref) = self._saved


def _status(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except HTTPException as exc:
        return exc.status_code
    return None


def test_everything_is_refused_while_the_flag_is_off():
    with _Stubbed(enabled=False):
        assert _status(api.get_instance, db=None, user=_User()) == 403
        assert _status(api.deploy, db=None, user=_User()) == 403
        assert _status(api.add_caller, api.CallerRequest(name="ci-job"),
                       db=None, user=_User()) == 403


def test_no_instance_answers_404_for_every_change():
    with _Stubbed(row=None):
        assert _status(api.teardown, db=None, user=_User()) == 404
        assert _status(api.add_caller, api.CallerRequest(name="ci-job"),
                       db=None, user=_User()) == 404
        assert _status(api.remove_caller, "ci-job", db=None, user=_User()) == 404
        assert _status(api.remove_connector, "x", db=None, user=_User()) == 404
        assert _status(api.remove_account, "x", db=None, user=_User()) == 404
        assert _status(api.terraform_cloud_usage, db=None, user=_User()) == 404


def test_get_reports_the_instance_and_why_a_deploy_is_blocked():
    with _Stubbed(row=None):
        svc.deploy_ineligible_reason = lambda db: "no Azure subscription configured"
        out = api.get_instance(db=None, user=_User())
    assert out["gateway"] is None
    assert out["deploy_blocked"] == "no Azure subscription configured"
    assert out["provider_type"] == "workloadcreds" and out["image"].endswith(":26.1.0")


def test_deploy_and_teardown_return_their_job():
    with _Stubbed():
        assert api.deploy(db=None, user=_User())["job_id"] == "job-d"
        assert api.teardown(db=None, user=_User())["job_id"] == "job-t"


def test_a_service_refusal_is_a_400_not_a_500():
    with _Stubbed():
        def refuse(*a, **kw):
            raise svc.CredentialGatewayError("nope")
        svc.start_deploy = refuse
        svc.add_caller = refuse
        assert _status(api.deploy, db=None, user=_User()) == 400
        assert _status(api.add_caller, api.CallerRequest(name="ci-job"),
                       db=None, user=_User()) == 400


def test_a_new_caller_token_is_returned_once_and_queues_one_apply():
    with _Stubbed() as ctx:
        saved = svc.add_caller
        svc.add_caller = lambda db, row, name, cidrs=None: {"name": name, "token": "T" * 43}
        try:
            out = api.add_caller(api.CallerRequest(name="ci-job"), db=None, user=_User())
        finally:
            svc.add_caller = saved
    assert out == {"caller": "ci-job", "token": "T" * 43, "job_id": "job-1"}
    assert ctx.calls == ["apply"]


def test_removals_queue_an_apply():
    with _Stubbed() as ctx:
        saved = (svc.remove_caller, svc.remove_connector, svc.remove_account)
        svc.remove_caller = svc.remove_connector = svc.remove_account = (
            lambda db, row, name: None)
        try:
            for fn in (api.remove_caller, api.remove_connector, api.remove_account):
                assert fn("x", db=None, user=_User())["job_id"] == "job-1"
        finally:
            svc.remove_caller, svc.remove_connector, svc.remove_account = saved
    assert ctx.calls == ["apply", "apply", "apply"]


def test_a_connect_returns_usage_with_a_placeholder_and_the_token_separately():
    with _Stubbed():
        saved = svc.connect_terraform_cloud
        svc.connect_terraform_cloud = lambda *a, **kw: {
            "connector": "tfc-app-terraform-io", "host": "app.terraform.io",
            "caller": "terraform", "token": "REAL-TOKEN-" + "x" * 32}
        try:
            out = api.connect_terraform_cloud(
                api.TerraformCloudRequest(secret_path="a/b"), db=None, user=_User())
        finally:
            svc.connect_terraform_cloud = saved
    assert out["token"].startswith("REAL-TOKEN-")
    assert "REAL-TOKEN" not in str(out["usage"]), "usage text must carry a placeholder"
    assert out["job_id"] == "job-1"


def test_each_integration_endpoint_connects_and_queues_an_apply():
    result = {"caller": "c", "safe": "Prod", "object": "k", "app_id": "ansible"}
    with _Stubbed() as ctx:
        names = ("connect_github", "connect_github_actions", "connect_kubernetes",
                 "connect_ansible", "connect_mcp_gateway", "connect_spiffe")
        saved = {n: getattr(svc, n) for n in names}
        for n in names:
            setattr(svc, n, lambda *a, **kw: dict(result))
        try:
            ref = dict(secret_path="a/b")
            calls = [
                lambda: api.connect_github(api.GitHubRequest(refresh_on_401=True, **ref), db=None, user=_User()),
                lambda: api.connect_github_actions(
                    api.GitHubActionsRequest(repo="a/b", safe="Prod", object="k", **ref),
                    db=None, user=_User()),
                lambda: api.connect_kubernetes(
                    api.KubernetesRequest(issuer="https://i.example", namespace="n",
                                          safe="Prod", object="k", **ref),
                    db=None, user=_User()),
                lambda: api.connect_ansible(
                    api.AnsibleRequest(app_id="ansible", safe="Prod", object="k", **ref),
                    db=None, user=_User()),
                lambda: api.connect_mcp_gateway(
                    api.McpGatewayRequest(host="mcp.example.com", path="/pf", **ref),
                    db=None, user=_User()),
                lambda: api.connect_spiffe(
                    api.SpiffeRequest(issuer="https://oidc.example.org", trust_domain="example.org",
                                      spiffe_prefix="spiffe://example.org/ci/", safe="Prod",
                                      object="k", **ref),
                    db=None, user=_User()),
            ]
            for call in calls:
                out = call()
                assert out["job_id"] == "job-1" and out["usage"]
        finally:
            for n, fn in saved.items():
                setattr(svc, n, fn)
    assert len(ctx.calls) == 6


def test_the_integration_list_and_usage_endpoints():
    with _Stubbed():
        listed = api.list_integrations(user=_User())
        assert {i["id"] for i in listed} == set(svc.INTEGRATIONS)
        assert _status(api.integration_usage, "nope", db=None, user=_User()) == 404
        out = api.integration_usage("ansible", db=None, user=_User())
        assert "cyberark.pas.cyberark_credential" in out["snippet"]
        assert api.terraform_cloud_usage(db=None, user=_User())["status"] == "from-docs"
        mcp = api.integration_usage("mcp-gateway", path="/pf", db=None, user=_User())
        assert mcp["url"].endswith("/pf") and "<identity-token>" in mcp["header"]   # OIDC is the default
        shared = api.integration_usage("mcp-gateway", path="/pf", auth="token", db=None, user=_User())
        assert "<caller-token>" in shared["header"]


if __name__ == "__main__":
    failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("ok  ", name)
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print("FAIL", name, "-", exc)
    sys.exit(1 if failed else 0)
