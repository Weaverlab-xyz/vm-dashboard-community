"""The managed Credential Gateway: config rendering, callers, the Terraform connector.

The properties worth pinning are the ones whose failure is a gateway that DEPLOYS but does
the wrong thing, because the gateway parses its config strictly and ignores what it cannot
match:

  * a pinned, known-schema image only -- `latest` or an untaught line is refused
  * no secret value ever appears in a rendered config; secrets are files / env names
  * the two apps get the listener each one needs, and the admin console is never rendered
  * a caller whose token is missing or under the gateway's 20-char floor refuses the apply
    instead of silently never matching
  * the Terraform connector has the exact shape the gateway's own catalog entry declares
  * every variable the service sends is one the module declares (terraform treats an
    undeclared -var as a hard error)

No database, no cloud, no terraform binary: config_service is stubbed and the module is
read as text. Stdlib + PyYAML.
"""
import os
import json
import re
import sys

import yaml

# Normalised: coverage keys a module by the path it was imported through, so a `tests/..`
# root would file this test's lines under a different name than the rest of the suite.
_ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, _ROOT)
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-credential-gateway")

from web_dashboard.services import config_service  # noqa: E402
from web_dashboard.services import credential_gateway_service as svc  # noqa: E402

_TF = os.path.join(_ROOT, "terraform", "credential_gateway", "azure_container_app", "main.tf")
_TF_AWS = os.path.join(_ROOT, "terraform", "credential_gateway", "aws_ecs_fargate", "main.tf")
_TF_GCP = os.path.join(_ROOT, "terraform", "credential_gateway", "gcp_cloud_run", "main.tf")

_WLC_TOKEN = "wlc-pat-0123456789abcdef0123456789"


class _Db:
    def commit(self):
        pass


class _Row:
    def __init__(self, **kw):
        self.id = kw.get("id", "gw-1")
        self.name = kw.get("name", svc.DEFAULT_NAME)
        self.region = kw.get("region", "centralus")
        self.status = kw.get("status", "available")
        self.cloud = kw.get("cloud", "azure")
        self.spec = kw.get("spec", None)
        self.updated_at = None
        self.proxy_host = kw.get("proxy_host", "ccgw-proxy.internal.example")
        self.proxy_port = kw.get("proxy_port", "3128")


class _Config:
    """Swap config_service's accessors for a dict, restoring on exit."""

    def __init__(self, **values):
        self.values = {
            "credential_gateway_image_version": "26.1.0",
            "credential_gateway_image_repo": "ghcr.io/weaverlab-xyz/credential-gateway",
            "credential_gateway_provider_type": "workloadcreds",
            "credential_gateway_wlc_site_id": "00000000-0000-0000-0000-000000000001",
            "credential_gateway_wlc_token": _WLC_TOKEN,
            "credential_gateway_max_replicas": "3",
            "azure_resource_group": "rg-lab",
            "azure_location": "centralus",
        }
        self.values.update(values)
        self.written = {}

    def __enter__(self):
        self._saved = (config_service.get, config_service.get_fresh, config_service.set,
                       config_service.delete, config_service.get_bool)
        lookup = lambda key, default="", *a, **kw: self.values.get(  # noqa: E731
            key, self.written.get(key, default))
        config_service.get = lookup
        config_service.get_fresh = lookup
        config_service.set = lambda key, value, *a, **kw: self.written.__setitem__(key, value)
        config_service.delete = lambda key, *a, **kw: self.written.pop(key, None)
        config_service.get_bool = lambda key, default=False: bool(
            self.values.get(key, default))
        return self

    def __exit__(self, *exc):
        (config_service.get, config_service.get_fresh, config_service.set,
         config_service.delete, config_service.get_bool) = self._saved


# ── Versions ─────────────────────────────────────────────────────────────────

def test_known_schema_lines_are_accepted():
    assert svc.schema_for_version("26.1.0") == "26.1"
    assert svc.schema_for_version("v26.0.3") == "26.0"


def test_an_untaught_or_unpinned_version_is_refused():
    """The gateway rejects unknown config fields, so rendering for a line this code has not
    been taught is how a deploy ends up crash-looping."""
    for bad in ("27.0.0", "99.9.9", "latest", "", "26"):
        try:
            svc.schema_for_version(bad)
        except svc.CredentialGatewayError:
            continue
        raise AssertionError(f"{bad!r} should have been refused")
    with _Config(credential_gateway_image_version="latest"):
        try:
            svc.image_ref()
        except svc.CredentialGatewayError:
            pass
        else:
            raise AssertionError("image_ref must refuse :latest")


def test_the_image_is_pinned_to_the_configured_tag():
    with _Config():
        assert svc.image_ref() == "ghcr.io/weaverlab-xyz/credential-gateway:26.1.0"


# ── Rendering ────────────────────────────────────────────────────────────────

def test_each_app_gets_only_its_own_listener_and_never_the_console():
    with _Config():
        row = _Row()
        provider, _files, _env = svc.render_provider()
        ccp = yaml.safe_load(svc.render_config(row, "ccp", provider))
        proxy = yaml.safe_load(svc.render_config(row, "proxy", provider))
    assert ccp["ccp"] == {"listen": ":8443", "insecure_http": True}
    assert "proxy" not in ccp
    assert proxy["proxy"] == {"listen": ":3128"}
    assert "ccp" not in proxy
    for doc in (ccp, proxy):
        assert "admin" not in doc, "the management console must not be rendered at all"
        assert doc["audit_file"] == "stdout"
        assert doc["ops"] == {"listen": ":8081"}
        assert doc["fleet_size"] == 3
        assert doc["connectors_dir"] == svc.MOUNT


def test_no_secret_value_appears_in_a_rendered_config():
    with _Config() as cfg:
        row = _Row()
        svc.add_caller(_Db(), row, name="ci-runners")
        caller_token = cfg.written[svc.caller_secret_key(row.id, "ci-runners")]
        rendered = svc.render_files(row)
    for text in (rendered["ccp_config"], rendered["proxy_config"]):
        assert _WLC_TOKEN not in text
        assert caller_token not in text
        assert f"{svc.MOUNT}/provider-token" in text
        assert f"{svc.MOUNT}/caller-ci-runners.token" in text
    assert rendered["common_files"]["provider-token"] == _WLC_TOKEN
    assert rendered["common_files"]["caller-ci-runners.token"] == caller_token


def test_password_safe_provider_passes_its_key_by_env_name_not_value():
    with _Config(credential_gateway_provider_type="passwordsafe",
                 credential_gateway_ps_base_url="https://ps.example.com/",
                 credential_gateway_ps_api_key="ps-key-value-0123456789",
                 credential_gateway_ps_runas="svc-ccgw"):
        provider, files, env = svc.render_provider()
    assert provider["api_key_env"] == "PS_API_KEY"
    assert "ps-key-value-0123456789" not in str(provider)
    assert provider["base_url"] == "https://ps.example.com"
    assert "cache_ttl" not in provider, "a check-in may rotate the password; never cache"
    assert env == {"PS_API_KEY": "ps-api-key"}
    assert files == {"ps-api-key": "ps-key-value-0123456789"}


def test_an_incomplete_provider_refuses_to_render():
    for values in ({"credential_gateway_wlc_token": ""},
                   {"credential_gateway_wlc_site_id": ""},
                   {"credential_gateway_provider_type": "passwordsafe"},
                   {"credential_gateway_provider_type": "vault"}):
        with _Config(**values):
            try:
                svc.render_provider()
            except svc.CredentialGatewayError:
                continue
        raise AssertionError(f"{values} should have been refused")


def test_a_caller_with_no_usable_token_refuses_the_apply():
    """The gateway ignores a token under 20 characters, so a caller whose secret went
    missing would silently stop matching. Refuse instead."""
    with _Config() as cfg:
        row = _Row()
        svc.add_caller(_Db(), row, name="pipeline")
        cfg.written[svc.caller_secret_key(row.id, "pipeline")] = "short"
        try:
            svc.render_files(row)
        except svc.CredentialGatewayError as exc:
            assert "pipeline" in str(exc)
        else:
            raise AssertionError("a caller with a short token must refuse the render")


# ── Callers ──────────────────────────────────────────────────────────────────

def test_a_minted_caller_token_clears_the_gateways_floor():
    with _Config():
        minted = svc.add_caller(_Db(), _Row(), name="ci-job")
    assert len(minted["token"]) >= 20


def test_caller_names_are_validated_and_unique():
    with _Config():
        row = _Row()
        svc.add_caller(_Db(), row, name="ci-job")
        for bad in ("ci-job", "ci", "CI x", "1ci-job", "a", "ci_runner"):
            try:
                svc.add_caller(_Db(), row, name=bad)
            except svc.CredentialGatewayError:
                continue
            raise AssertionError(f"{bad!r} should have been refused")
        try:
            svc.add_caller(_Db(), row, name="ok", cidrs=["not-a-cidr"])
        except svc.CredentialGatewayError:
            pass
        else:
            raise AssertionError("a bad CIDR must be refused")


def test_removing_a_caller_in_use_is_refused_and_removal_deletes_its_secret():
    with _Config() as cfg:
        row = _Row()
        svc.connect_terraform_cloud(_Db(), row, secret_path="prod/terraform/token")
        try:
            svc.remove_caller(_Db(), row, "terraform")
        except svc.CredentialGatewayError as exc:
            assert "still used" in str(exc)
        else:
            raise AssertionError("a caller a connector uses must not be removable")
        svc.remove_connector(_Db(), row, "tfc-app-terraform-io")
        svc.remove_caller(_Db(), row, "terraform")
        assert svc.caller_secret_key(row.id, "terraform") not in cfg.written


# ── Terraform Cloud connector ────────────────────────────────────────────────

def test_the_terraform_connector_matches_the_gateways_own_catalog_shape():
    """integrations/entries/terraform-cloud.yaml in the gateway repo: match.host
    app.terraform.io, inject type bearer. The ref locates the token; the caller never
    sees it."""
    with _Config() as cfg:
        row = _Row()
        result = svc.connect_terraform_cloud(_Db(), row, secret_path="/prod/terraform/token/")
        files = svc.render_files(row)["common_files"]
    assert result["connector"] == "tfc-app-terraform-io"
    assert result["host"] == "app.terraform.io"
    assert len(result["token"]) >= 20
    connector = yaml.safe_load(files["conn-tfc-app-terraform-io.yaml"])
    assert connector == {
        "name": "tfc-app-terraform-io",
        "match": {"host": "app.terraform.io"},
        "provider": svc.PROVIDER_NAME,
        "ref": {"path": "prod/terraform/token"},
        "inject": {"type": "bearer"},
        "callers": ["terraform"],
    }
    assert cfg.written, "the caller token must be stored encrypted"


def test_terraform_enterprise_host_and_a_second_connect():
    with _Config():
        row = _Row()
        out = svc.connect_terraform_cloud(_Db(), row, host="TFE.Example.com",
                                          secret_path="a/b", caller_name="tfe-ci")
        assert out["host"] == "tfe.example.com"
        for kwargs in ({"host": "TFE.example.com"}, {"host": "bad host!"}):
            try:
                svc.connect_terraform_cloud(_Db(), row, secret_path="a/b",
                                            caller_name="other", **kwargs)
            except svc.CredentialGatewayError:
                continue
            raise AssertionError(f"{kwargs} should have been refused")


def test_an_existing_caller_is_reused_without_minting_a_second_token():
    with _Config():
        row = _Row()
        svc.add_caller(_Db(), row, name="terraform")
        out = svc.connect_terraform_cloud(_Db(), row, secret_path="a/b")
    assert out["token"] is None


def test_the_password_safe_reference_needs_system_and_account():
    with _Config(credential_gateway_provider_type="passwordsafe",
                 credential_gateway_ps_base_url="https://ps.example.com",
                 credential_gateway_ps_api_key="ps-key-value-0123456789",
                 credential_gateway_ps_runas="svc"):
        assert svc.terraform_cloud_ref(system="web01", account="svc-tf") == {
            "system": "web01", "account": "svc-tf"}
        for kwargs in ({"system": "web01"}, {"account": "svc-tf"}, {}):
            try:
                svc.terraform_cloud_ref(**kwargs)
            except svc.CredentialGatewayError:
                continue
            raise AssertionError(f"{kwargs} should have been refused")


def test_usage_is_honest_and_carries_no_real_token_by_default():
    usage = svc.terraform_cloud_usage(_Row())
    assert "<caller-token>" in usage["proxy_url"]
    assert "ccgw-proxy.internal.example:3128" in usage["proxy_url"]
    assert "not a Terraform provider" in usage["note"]
    assert usage["status"] == "from-docs"


# ── The module and the service agree ─────────────────────────────────────────

def test_every_variable_the_service_sends_is_declared_by_the_module():
    """Terraform treats an undeclared -var as a hard error, before touching anything."""
    with open(_TF, encoding="utf-8") as fh:
        declared = set(re.findall(r'^variable\s+"([^"]+)"', fh.read(), re.M))
    with _Config(credential_gateway_registry_user="octocat",
                 credential_gateway_registry_token="ghp_" + "x" * 30,
                 azure_subscription_id="sub"):
        sent = set(svc.tf_variables(_Row()))
    assert sent <= declared, f"module does not declare: {sorted(sent - declared)}"


def test_registry_credentials_are_sent_only_when_a_pull_user_is_set():
    with _Config():
        assert "registry_username" not in svc.tf_variables(_Row())
    with _Config(credential_gateway_registry_user="octocat",
                 credential_gateway_registry_token="ghp_" + "x" * 30):
        variables = svc.tf_variables(_Row())
    assert variables["registry_username"] == "octocat"
    assert variables["registry_password"].startswith("ghp_")


def test_the_module_pins_the_image_and_never_exposes_the_proxy_by_default():
    with open(_TF, encoding="utf-8") as fh:
        tf = fh.read()
    assert 'endswith(var.image, ":latest")' in tf
    assert re.search(r'variable "proxy_external"\s*\{[^}]*default\s*=\s*false', tf, re.S)


def test_the_image_ships_the_module():
    """A missing COPY is a _materialize failure at deploy time, in the published image only."""
    with open(os.path.join(_ROOT, "Dockerfile"), encoding="utf-8") as fh:
        assert "COPY terraform/credential_gateway/ ./terraform/credential_gateway/" in fh.read()


def test_a_busy_gateway_refuses_changes_before_anything_is_written():
    with _Config():
        for status in ("deploying", "updating", "deleting"):
            try:
                svc.ensure_mutable(_Row(status=status))
            except svc.CredentialGatewayError:
                continue
            raise AssertionError(f"{status} must refuse a change")
        svc.ensure_mutable(_Row(status="available"))
        svc.ensure_mutable(_Row(status="failed"))


# ── Curated integrations ─────────────────────────────────────────────────────

def _refused(fn, **kw):
    try:
        fn(**kw)
    except svc.CredentialGatewayError:
        return
    raise AssertionError(f"{kw} should have been refused")


def _rendered(row):
    provider = svc.render_provider()[0]
    return yaml.safe_load(svc.render_config(row, "ccp", provider))


def test_github_actions_caller_is_pinned_and_holds_no_secret():
    with _Config() as cfg:
        row = _Row()
        out = svc.connect_github_actions(_Db(), row, repo="acme/infra", branch="main",
                                         safe="Prod", obj="deploy-key", secret_path="a/b")
        assert out["subject"] == "repo:acme/infra:ref:refs/heads/main"
        assert not cfg.written, "a JWT caller has no token to store"
        doc = _rendered(row)
        assert doc["callers"] == [{"name": "github-actions", "jwt": {
            "issuer": svc.GITHUB_OIDC_ISSUER, "audience": "ccgateway",
            "subject": ["repo:acme/infra:ref:refs/heads/main"]}}]
        assert doc["ccp_accounts"] == [{"safe": "Prod", "object": "deploy-key",
                                        "provider": "gw", "ref": {"path": "a/b"},
                                        "callers": ["github-actions"]}]
        assert svc.render_files(row)  # no token file demanded for a JWT caller


def test_github_actions_refuses_wildcards_and_bad_repos():
    with _Config():
        for kw in ({"repo": "acme"}, {"repo": "acme/infra", "branch": "release/*"},
                   {"repo": "acme/infra", "branch": ""}):
            _refused(svc.connect_github_actions, db=_Db(), row=_Row(), safe="Prod",
                     obj="k", secret_path="a/b", **kw)


def test_kubernetes_namespace_prefix_and_exact_service_account():
    with _Config():
        row = _Row()
        out = svc.connect_kubernetes(_Db(), row, issuer="https://oidc.example/id/A/",
                                     namespace="billing", safe="Prod", obj="db",
                                     secret_path="a/b")
        assert out["subject"] == "system:serviceaccount:billing:"
        jwt = _rendered(row)["callers"][0]["jwt"]
        assert jwt["issuer"] == "https://oidc.example/id/A"
        assert jwt["subject_prefix"] == ["system:serviceaccount:billing:"]
        row2 = _Row()
        svc.connect_kubernetes(_Db(), row2, issuer="https://oidc.example/id/A",
                               namespace="billing", service_account="api", safe="Prod",
                               obj="db", secret_path="a/b")
        assert _rendered(row2)["callers"][0]["jwt"]["subject"] == [
            "system:serviceaccount:billing:api"]
        _refused(svc.connect_kubernetes, db=_Db(), row=_Row(), issuer="http://insecure",
                 namespace="x", safe="P", obj="o", secret_path="a/b")


def test_ansible_needs_an_ingress_allow_list_before_it_is_connected():
    with _Config():
        _refused(svc.connect_ansible, db=_Db(), row=_Row(), app_id="ansible", safe="Prod",
                 obj="db", secret_path="a/b")
    with _Config(credential_gateway_allowed_cidrs="203.0.113.0/24"):
        row = _Row()
        svc.connect_ansible(_Db(), row, app_id="ansible", safe="Prod", obj="db",
                            secret_path="a/b")
        assert _rendered(row)["callers"] == [{"name": "ansible", "app_id": "ansible"}]


def test_github_api_is_a_bearer_connector_on_api_github_com():
    with _Config():
        row = _Row()
        out = svc.connect_github(_Db(), row, secret_path="a/b")
        assert out["host"] == "api.github.com" and out["token"]
        spec = svc.load_spec(row)
        assert spec["connectors"][0]["inject"] == {"type": "bearer"}


def test_an_account_blocks_removing_its_caller_and_accounts_only_render_for_ccp():
    with _Config():
        row = _Row()
        svc.connect_github_actions(_Db(), row, repo="acme/infra", safe="Prod", obj="k",
                                   secret_path="a/b")
        _refused(svc.remove_caller, db=_Db(), row=row, name="github-actions")
        provider = svc.render_provider()[0]
        proxy = yaml.safe_load(svc.render_config(row, "proxy", provider))
        assert proxy["ccp_accounts"] == []
        svc.remove_account(_Db(), row, svc.load_spec(row)["accounts"][0]["name"])
        svc.remove_caller(_Db(), row, "github-actions")


def test_integration_usage_never_carries_a_token_and_is_labelled_from_docs():
    row = _Row()
    row.ccp_url = "https://ccgw-ccp.example.io"
    for key in svc.INTEGRATIONS:
        text = str(svc.integration_usage(row, key))
        assert "status" in text and "from-docs" in text
    _refused(svc.integration_usage, row=row, integration="nope")


def test_cloud_run_variables_are_declared_and_carry_no_proxy():
    with open(_TF_GCP, encoding="utf-8") as fh:
        tf = fh.read()
    declared = set(re.findall(r'^variable\s+"([^"]+)"', tf, re.M))
    with _Config(credential_gateway_registry_user="octocat",
                 credential_gateway_registry_token="ghp_" + "x" * 30,
                 gcp_project_id="proj", gcp_region="us-central1"):
        sent = svc.tf_variables(_Row(cloud="gcp", region="us-central1"))
    assert set(sent) <= declared, f"module does not declare: {sorted(set(sent) - declared)}"
    assert "proxy_config" not in sent and sent["project"] == "proj"
    assert 'endswith(var.image, ":latest")' in tf


def test_cloud_run_refuses_what_needs_a_proxy_or_an_ip_allow_list():
    row = _Row(cloud="gcp")
    with _Config(credential_gateway_allowed_cidrs="203.0.113.0/24"):
        _refused(svc.connect_terraform_cloud, db=_Db(), row=row, secret_path="a/b")
        _refused(svc.connect_github, db=_Db(), row=row, secret_path="a/b")
        _refused(svc.connect_ansible, db=_Db(), row=row, app_id="ansible", safe="P",
                 obj="o", secret_path="a/b")
        # A secretless JWT integration is exactly what Cloud Run CAN serve.
        svc.connect_github_actions(_Db(), row, repo="acme/infra", safe="Prod", obj="k",
                                   secret_path="a/b")
    assert not svc.has_proxy(row) and svc.has_proxy(_Row())


def test_a_cloud_run_deploy_needs_a_project_and_cannot_honour_a_cidr_allow_list():
    saved = svc.terraform_available
    svc.terraform_available = lambda: True
    try:
        with _Config(credential_gateway_cloud="gcp"):
            assert "GCP project" in svc.deploy_ineligible_reason(_Db())
        with _Config(credential_gateway_cloud="gcp", gcp_project_id="p", gcp_region="r",
                     credential_gateway_allowed_cidrs="203.0.113.0/24"):
            assert "allow-list" in svc.deploy_ineligible_reason(_Db())
    finally:
        svc.terraform_available = saved


def test_the_cloud_run_module_has_a_template_dir_and_unknown_clouds_fall_back_to_azure():
    assert os.path.isfile(os.path.join(svc.template_dir("gcp"), "main.tf"))
    assert svc.template_dir("nonsense") == svc.template_dir("azure")
    with _Config(credential_gateway_cloud="oci"):
        assert svc.deploy_cloud() == "azure"
    with _Config(credential_gateway_cloud="gcp"):
        assert svc.deploy_cloud() == "gcp"


def test_ecs_variables_are_declared_and_the_certificate_is_required():
    with open(_TF_AWS, encoding="utf-8") as fh:
        tf = fh.read()
    declared = set(re.findall(r'^variable\s+"([^"]+)"', tf, re.M))
    with _Config(credential_gateway_registry_user="octocat",
                 credential_gateway_registry_token="ghp_" + "x" * 30,
                 credential_gateway_aws_certificate_arn="arn:aws:acm:us-east-2:1:certificate/x",
                 credential_gateway_aws_subnet_ids="subnet-a, subnet-b",
                 credential_gateway_aws_vpc_id="vpc-1", aws_region="us-east-2"):
        sent = svc.tf_variables(_Row(cloud="aws", region="us-east-2"))
    assert set(sent) <= declared, f"module does not declare: {sorted(set(sent) - declared)}"
    assert sent["subnet_ids"] == ["subnet-a", "subnet-b"] and "proxy_config" in sent
    assert re.search(r'variable "certificate_arn"\s*\{[^}]*\}', tf, re.S)
    assert not re.search(r'variable "certificate_arn"\s*\{[^}]*default', tf, re.S)
    assert re.search(r'variable "proxy_external"\s*\{[^}]*default\s*=\s*false', tf, re.S)


def test_an_ecs_deploy_needs_a_certificate_and_a_whole_network_choice():
    saved = svc.terraform_available
    svc.terraform_available = lambda: True
    try:
        with _Config(credential_gateway_cloud="aws", aws_region="us-east-2"):
            assert "certificate" in svc.deploy_ineligible_reason(_Db())
        with _Config(credential_gateway_cloud="aws", aws_region="us-east-2",
                     credential_gateway_aws_certificate_arn="arn:x",
                     credential_gateway_aws_vpc_id="vpc-1"):
            assert "together" in svc.deploy_ineligible_reason(_Db())
    finally:
        svc.terraform_available = saved


def test_ecs_has_the_proxy_so_every_integration_is_offered_there():
    row = _Row(cloud="aws")
    assert svc.has_proxy(row)
    with _Config(credential_gateway_allowed_cidrs="203.0.113.0/24"):
        svc.connect_ansible(_Db(), row, app_id="ansible", safe="P", obj="o", secret_path="a/b")
    assert os.path.isfile(os.path.join(svc.template_dir("aws"), "main.tf"))


def test_autoscaling_bounds_reach_every_module_and_never_allow_zero():
    for cloud, lo, hi in (("azure", "min_replicas", "max_replicas"),
                          ("aws", "min_replicas", "max_replicas"),
                          ("gcp", "min_instances", "max_instances")):
        with _Config(credential_gateway_min_replicas="2", credential_gateway_max_replicas="5",
                     azure_subscription_id="s", gcp_project_id="p", gcp_region="r",
                     aws_region="us-east-2"):
            sent = svc.tf_variables(_Row(cloud=cloud))
        assert (sent[lo], sent[hi]) == (2, 5), cloud
    with _Config(credential_gateway_min_replicas="0", credential_gateway_max_replicas="3"):
        assert svc._min_replicas() == 1                  # zero is not a floor
    with _Config(credential_gateway_min_replicas="9", credential_gateway_max_replicas="3"):
        assert svc._min_replicas() == 3                  # a swapped pair cannot invert the range
        assert yaml.safe_load(svc.render_config(_Row(), "ccp", {"name": "gw"}))["fleet_size"] == 3


def test_ecs_scales_on_cpu_and_keeps_its_count_across_applies():
    with open(_TF_AWS, encoding="utf-8") as fh:
        tf = fh.read()
    assert "aws_appautoscaling_target" in tf and "ECSServiceAverageCPUUtilization" in tf
    assert re.search(r"ignore_changes\s*=\s*\[desired_count\]", tf)
    with _Config(credential_gateway_scale_cpu_target="500", aws_region="us-east-2"):
        assert svc.tf_variables(_Row(cloud="aws"))["cpu_target"] == 90     # clamped to the module's range
    with _Config(credential_gateway_scale_concurrency="40", gcp_project_id="p", gcp_region="r"):
        assert svc.tf_variables(_Row(cloud="gcp"))["concurrency"] == 40
    with open(_TF_GCP, encoding="utf-8") as fh:
        assert "min_instances must be at least 1" in fh.read()


def _mcp_row():
    row = _Row()
    row.ccp_url = "https://ccgw-ccp.example.io"
    return row


def test_the_mcp_gateway_needs_a_26_2_image_and_a_known_schema():
    assert svc.schema_for_version("26.2.0") == "26.2"
    with _Config(credential_gateway_image_version="26.1.0"):
        assert "26.2.0 or later" in svc.mcp_schema_problem()
        _refused(svc.connect_mcp_gateway, db=_Db(), row=_mcp_row(), host="mcp.example.com",
                 path="/pathfinder", secret_path="a/b", auth="token")
    with _Config(credential_gateway_image_version="26.2.0"):
        assert svc.mcp_schema_problem() is None


def test_the_mcp_role_renders_only_the_reverse_listener_and_never_a_secret():
    with _Config(credential_gateway_image_version="26.2.0",
                 credential_gateway_mcp_allowed_origins="https://app.example.com"):
        provider = svc.render_provider()[0]
        mcp = yaml.safe_load(svc.render_config(_mcp_row(), "mcp", provider))
        ccp = yaml.safe_load(svc.render_config(_mcp_row(), "ccp", provider))
    assert "ccp" not in mcp and "proxy" not in mcp and "reverse" not in ccp
    assert mcp["reverse"] == {"listen": ":8443", "insecure_http": True,
                              "allowed_origins": ["https://app.example.com"],
                              "max_stream_life": "1h", "stream_idle_timeout": "10m"}
    assert _WLC_TOKEN not in yaml.safe_dump(mcp)


def test_an_mcp_connector_exposes_a_path_and_the_client_token_is_minted_once():
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _mcp_row()
        out = svc.connect_mcp_gateway(_Db(), row, host="MCP.Example.com", path="/pathfinder/",
                                      upstream_path="/mcp/", secret_path="prod/pf/token",
                                      caller_name="research-agent", refresh_on_401=True,
                                      auth="token")
        assert out["path"] == "/pathfinder" and len(out["token"]) >= 20
        files = svc.render_files(row)
        body = yaml.safe_load(files["common_files"][f"conn-{out['connector']}.yaml"])
        assert body["match"] == {"host": "mcp.example.com"}
        assert body["reverse"] == {"enabled": True, "path": "/pathfinder", "upstream_path": "/mcp"}
        assert body["inject"] == {"type": "bearer"} and body["refresh_on_401"] is True
        assert body["callers"] == ["research-agent"] and files["mcp_config"]
        second = svc.connect_mcp_gateway(_Db(), row, host="mcp2.example.com", path="/other",
                                         secret_path="a/b", caller_name="research-agent",
                                         auth="token")
        assert second["token"] is None          # an existing caller is reused, not re-minted


def test_mcp_paths_hosts_and_duplicates_are_refused_before_anything_is_written():
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _mcp_row()
        for bad in ({"path": "pathfinder"}, {"path": "/a/../b"}, {"path": "/"},
                    {"path": "/ok", "host": "not a host"}, {"path": "/ok", "upstream_path": "/../x"}):
            kw = {"host": "mcp.example.com", "secret_path": "a/b", "auth": "token", **bad}
            _refused(svc.connect_mcp_gateway, db=_Db(), row=row, **kw)
        assert svc.load_spec(row)["connectors"] == [] and svc.load_spec(row)["callers"] == []
        svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf", secret_path="a/b",
                                auth="token")
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, host="x.example.com", path="/pf",
                 secret_path="a/b", caller_name="other-agent", auth="token")


def test_bad_mcp_settings_are_caught_here_not_by_a_crash_looping_revision():
    cases = {"credential_gateway_mcp_allowed_origins": "app.example.com",
             "credential_gateway_mcp_max_stream_life": "10s",
             "credential_gateway_mcp_stream_idle_timeout": "5s"}
    for key, value in cases.items():
        with _Config(credential_gateway_image_version="26.2.0", **{key: value}):
            assert svc.mcp_problem() and key.split("credential_gateway_")[1] in svc.mcp_problem()
    with _Config(credential_gateway_image_version="26.2.0",
                 credential_gateway_mcp_stream_idle_timeout=""):
        assert svc.mcp_problem() is None                  # blank idle timeout = off


def test_mcp_is_sent_to_every_module_only_when_a_connector_exists():
    for cloud, path in (("azure", _TF), ("aws", _TF_AWS), ("gcp", _TF_GCP)):
        with open(path, encoding="utf-8") as fh:
            declared = set(re.findall(r'^variable\s+"([^"]+)"', fh.read(), re.M))
        with _Config(credential_gateway_image_version="26.2.0", azure_subscription_id="s",
                     gcp_project_id="p", gcp_region="r", aws_region="us-east-2"):
            row = _mcp_row()
            row.cloud = cloud
            off = svc.tf_variables(row)
            svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf",
                                    secret_path="a/b", auth="token")
            on = svc.tf_variables(row)
        assert off["mcp_enabled"] is False and off["mcp_config"] == "", cloud
        assert on["mcp_enabled"] is True and "reverse" in on["mcp_config"], cloud
        assert {"mcp_enabled", "mcp_config"} <= declared and set(on) <= declared, cloud


def test_token_refresh_is_offered_on_the_bearer_connectors_and_needs_26_2():
    """refresh_on_401 re-reads a rotated token on a 401 and retries once. The gateway added it
    in 26.2.0 and parses config strictly, so an older image must never be sent it."""
    with _Config(credential_gateway_image_version="26.1.0"):
        for fn, kw in ((svc.connect_terraform_cloud, {}), (svc.connect_github, {})):
            _refused(fn, db=_Db(), row=_Row(), secret_path="a/b", refresh_on_401=True, **kw)
        row = _Row()
        svc.connect_github(_Db(), row, secret_path="a/b")               # off: fine on 26.1
        assert "refresh_on_401" not in svc.render_files(row)["common_files"]["conn-gh-api-github-com.yaml"]
        spec = svc.load_spec(row)
        spec["connectors"][0]["refresh_on_401"] = True                  # forced in by an old row
        row.spec = svc.json.dumps(spec)
        _refused(svc.render_files, row=row)                             # never rendered for 26.1
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _Row()
        svc.connect_terraform_cloud(_Db(), row, secret_path="a/b", refresh_on_401=True)
        files = svc.render_files(row)["common_files"]
        assert yaml.safe_load(files["conn-tfc-app-terraform-io.yaml"])["refresh_on_401"] is True


def test_the_mcp_listener_is_only_checked_by_connecting_on_cloud_run():
    """The reverse listener has no /healthz (anything off an exposed path is a 403), so an
    HTTP probe on it would never pass."""
    with open(_TF_GCP, encoding="utf-8") as fh:
        tf = fh.read()
    assert "tcp_socket" in tf and "each.value.http ? [1] : []" in tf


def test_mcp_usage_and_the_listing_carry_the_url_and_no_token():
    row = _mcp_row()
    row.spec = '{"mcp_url": "https://ccgw-mcp.example.io"}'
    for attr in ("image_version", "schema_version", "deploy_job_id", "error", "created_by"):
        setattr(row, attr, "")
    row.created_at = row.updated_at = None
    usage = svc.integration_usage(row, "mcp-gateway", path="/pathfinder", caller="research-agent",
                                  auth="token")
    assert usage["url"] == "https://ccgw-mcp.example.io/pathfinder" and "<caller-token>" in usage["claude"]
    assert svc.serialize(row)["mcp_url"] == "https://ccgw-mcp.example.io"
    assert "mcp-gateway" in svc.INTEGRATIONS


_ISS = "https://login.example.com/tenant/v2.0"


def test_oidc_is_the_default_for_an_mcp_server_and_mints_no_secret():
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _mcp_row()
        out = svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf",
                                      secret_path="a/b", caller_name="agent-1", issuer=_ISS,
                                      subject="agent-1, agent-2", claim="oid=abc-123")
        assert out["token"] is None and out["auth"] == "oidc" and out["issuer"] == _ISS
        caller = next(c for c in svc.load_spec(row)["callers"] if c["name"] == "agent-1")
        assert caller["auth"] == "jwt"
        assert caller["jwt"] == {"issuer": _ISS, "audience": "ccgateway",
                                 "subject": ["agent-1", "agent-2"], "claims": {"oid": "abc-123"}}
        provider = svc.render_provider()[0]
        rendered = yaml.safe_load(svc.render_config(row, "mcp", provider))
        entry = next(c for c in rendered["callers"] if c["name"] == "agent-1")
        assert entry == {"name": "agent-1", "jwt": caller["jwt"]}   # no token_file: no secret
        files = svc.render_files(row)
        assert not any(k.startswith("caller-") for k in files.get("common_files", {})), \
            "an OIDC caller must not get a token file"


def test_an_oidc_caller_must_name_who_and_use_an_exact_https_issuer():
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _mcp_row()
        base = {"host": "mcp.example.com", "path": "/pf", "secret_path": "a/b", "issuer": _ISS,
                "subject": "agent-1"}
        for bad in ({"subject": ""},                               # no rule: every identity matches
                    {"issuer": ""}, {"issuer": "http://login.example.com"},
                    {"issuer": "https://login.example.com/?x=1"},
                    {"subject": "*"}, {"subject": "", "subject_prefix": "agent-*"},
                    {"claim": "oid"}, {"claim": "oid=*"}, {"audience": "a b"},
                    {"auth": "basic"}):
            _refused(svc.connect_mcp_gateway, db=_Db(), row=row, **{**base, **bad})
        assert svc.load_spec(row)["callers"] == [] and svc.load_spec(row)["connectors"] == []
        # a claim rule alone is a valid way to name who
        svc.connect_mcp_gateway(_Db(), row, **{**base, "subject": "", "claim": "oid=abc"})
        # the issuer is stored as typed: a trailing slash is part of the string compared to iss
        svc.connect_mcp_gateway(_Db(), row, **{**base, "path": "/two", "caller_name": "agent-2",
                                               "issuer": "https://auth.example.com/"})
        two = next(c for c in svc.load_spec(row)["callers"] if c["name"] == "agent-2")
        assert two["jwt"]["issuer"] == "https://auth.example.com/"


def test_an_existing_caller_is_reused_only_with_the_same_sign_in():
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _mcp_row()
        kw = {"host": "mcp.example.com", "secret_path": "a/b", "caller_name": "agent-1",
              "issuer": _ISS, "subject": "agent-1"}
        svc.connect_mcp_gateway(_Db(), row, path="/one", **kw)
        svc.connect_mcp_gateway(_Db(), row, path="/two", **{**kw, "host": "mcp2.example.com"})
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, path="/three",
                 **{**kw, "host": "mcp3.example.com", "subject": "someone-else"})
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, path="/four",
                 **{**kw, "host": "mcp4.example.com", "auth": "token"})
        svc.connect_mcp_gateway(_Db(), row, path="/tok", host="mcp5.example.com",
                                secret_path="a/b", caller_name="shared", auth="token")
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, path="/five",
                 **{**kw, "host": "mcp6.example.com", "caller_name": "shared"})


def test_the_oidc_usage_text_recommends_it_and_never_shows_a_token():
    row = _mcp_row()
    row.spec = None
    usage = svc.integration_usage(row, "mcp-gateway", path="/pf", caller="agent-1",
                                  issuer=_ISS, audience="api://gw")
    assert "<identity-token>" in usage["header"] and "GATEWAY_IDENTITY_TOKEN" in usage["claude"]
    assert "Recommended" in usage["note"] and "api://gw" in usage["note"] and _ISS in usage["note"]
    assert "<caller-token>" not in usage["claude"]
    assert "shared secret" in svc.integration_usage(row, "mcp-gateway", auth="token")["note"]


def test_the_26_3_image_is_accepted_and_still_renders_the_mcp_listener():
    assert svc.schema_for_version("26.3.0") == "26.3"
    assert svc.schema_for_version("26.4.0") == "26.4"
    from web_dashboard.config import Settings          # the shipped default must be a taught line
    assert svc.schema_problem(Settings.model_fields["credential_gateway_image_version"].default) is None
    assert svc.schema_problem("26.6.0")             # a line this renderer was never taught
    with _Config(credential_gateway_image_version="26.3.0"):
        assert svc.mcp_schema_problem() is None
        row = _mcp_row()
        svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf", secret_path="a/b",
                                auth="token")
        mcp = yaml.safe_load(svc.render_config(row, "mcp", svc.render_provider()[0]))
    assert mcp["reverse"]["listen"] == ":8443" and "oauth" not in mcp["reverse"]


def test_groups_are_a_list_claim_on_the_oidc_caller_and_need_a_26_4_image():
    kw = {"host": "mcp.example.com", "path": "/pf", "secret_path": "a/b", "issuer": _ISS,
          "caller_name": "team"}
    with _Config(credential_gateway_image_version="26.4.0"):
        row = _mcp_row()
        out = svc.connect_mcp_gateway(_Db(), row, groups="g-1, Platform Team ,g-2", **kw)
        assert out["token"] is None
        caller = next(c for c in svc.load_spec(row)["callers"] if c["name"] == "team")
        # groups alone is a valid way to name who, and a name with a space survives
        assert caller["jwt"]["claims"] == {"groups": ["g-1", "Platform Team", "g-2"]}
        assert "subject" not in caller["jwt"]
        rendered = yaml.safe_load(svc.render_config(row, "mcp", svc.render_provider()[0]))
        assert next(c for c in rendered["callers"] if c["name"] == "team")["jwt"]["claims"] == \
            {"groups": ["g-1", "Platform Team", "g-2"]}
        # combined with another claim rule: both are kept, every rule must match
        both = _mcp_row()
        svc.connect_mcp_gateway(_Db(), both, groups="g-1", claim="tid=abc", **{**kw, "path": "/two"})
        assert next(c for c in svc.load_spec(both)["callers"])["jwt"]["claims"] == \
            {"tid": "abc", "groups": ["g-1"]}
    for version in ("26.2.0", "26.3.0"):
        with _Config(credential_gateway_image_version=version):
            row = _mcp_row()
            _refused(svc.connect_mcp_gateway, db=_Db(), row=row, groups="g-1", **kw)
            assert svc.load_spec(row)["callers"] == []
            # no groups: the older image still works exactly as before
            svc.connect_mcp_gateway(_Db(), row, subject="agent-1", **kw)


def test_bad_group_rules_are_refused_before_anything_is_written():
    with _Config(credential_gateway_image_version="26.4.0"):
        row = _mcp_row()
        base = {"host": "mcp.example.com", "path": "/pf", "secret_path": "a/b", "issuer": _ISS}
        for bad in ({"groups": "g-*"}, {"groups": "x" * 257},
                    {"groups": ",".join(f"g{i}" for i in range(65))},
                    {"groups": "g-1", "claim": "groups=g-2"}):      # two rules on one claim
            _refused(svc.connect_mcp_gateway, db=_Db(), row=row, **{**base, **bad})
        assert svc.load_spec(row)["callers"] == [] and svc.load_spec(row)["connectors"] == []
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, **base)       # still names no one
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, groups=" , ", **base)


_SPIRE = "https://oidc.example.org"


def test_a_spiffe_rule_must_name_who_inside_one_trust_domain():
    ok = svc.spiffe_caller_block(_SPIRE, "Example.Org", spiffe_prefix="spiffe://example.org/agents/")
    assert ok == {"issuer": _SPIRE, "audience": "ccgateway",
                  "subject_prefix": ["spiffe://example.org/agents/"]}
    both = svc.spiffe_caller_block(_SPIRE, "example.org", "api://gw",
                                   "spiffe://example.org/a/b, spiffe://example.org/c",
                                   jwks_url="https://oidc.example.org/keys")
    assert both["subject"] == ["spiffe://example.org/a/b", "spiffe://example.org/c"]
    assert both["audience"] == "api://gw" and both["jwks_url"] == "https://oidc.example.org/keys"
    for bad in ({"trust_domain": "not a domain"}, {"trust_domain": ""},
                {"spiffe_prefix": ""},                                    # no rule at all
                {"spiffe_prefix": "spiffe://example.org/"},               # the whole domain
                {"spiffe_prefix": "spiffe://example.org/agents"},         # no trailing /
                {"spiffe_prefix": "spiffe://other.org/agents/"},          # another domain
                {"spiffe_prefix": "spiffe://example.org/*/"},
                {"spiffe_id": "spiffe://example.org/", "spiffe_prefix": ""},
                {"spiffe_id": "spiffe://example.org/a/", "spiffe_prefix": ""},
                {"spiffe_id": "spiffe://other.org/a", "spiffe_prefix": ""},
                {"jwks_url": "http://oidc.example.org/keys"},
                {"issuer": "http://oidc.example.org"}):
        kw = {"issuer": _SPIRE, "trust_domain": "example.org",
              "spiffe_prefix": "spiffe://example.org/agents/", **bad}
        try:
            svc.spiffe_caller_block(**kw)
        except svc.CredentialGatewayError:
            continue
        raise AssertionError(f"accepted {bad}")


def test_an_mcp_server_can_sign_in_with_a_spire_jwt_svid_and_mints_no_secret():
    with _Config(credential_gateway_image_version="26.2.0"):
        row = _mcp_row()
        out = svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf",
                                      secret_path="a/b", caller_name="planner", auth="spiffe",
                                      issuer=_SPIRE, trust_domain="example.org",
                                      spiffe_id="spiffe://example.org/agents/planner")
        assert out["token"] is None and out["auth"] == "spiffe" and out["issuer"] == _SPIRE
        caller = next(c for c in svc.load_spec(row)["callers"] if c["name"] == "planner")
        assert caller["auth"] == "jwt"
        assert caller["jwt"]["subject"] == ["spiffe://example.org/agents/planner"]
        rendered = yaml.safe_load(svc.render_config(row, "mcp", svc.render_provider()[0]))
        assert next(c for c in rendered["callers"] if c["name"] == "planner") == \
            {"name": "planner", "jwt": caller["jwt"]}
        # a second server may reuse it with the same rules, never with different ones
        svc.connect_mcp_gateway(_Db(), row, host="mcp2.example.com", path="/two", secret_path="a/b",
                                caller_name="planner", auth="spiffe", issuer=_SPIRE,
                                trust_domain="example.org",
                                spiffe_id="spiffe://example.org/agents/planner")
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, host="mcp3.example.com", path="/three",
                 secret_path="a/b", caller_name="planner", auth="spiffe", issuer=_SPIRE,
                 trust_domain="example.org", spiffe_id="spiffe://example.org/agents/other")
        usage = svc.integration_usage(row, "mcp-gateway", path="/pf", caller="planner",
                                      auth="spiffe", audience="ccgateway")
        assert "<jwt-svid>" in usage["header"] and "spire-agent api fetch jwt" in usage["note"]


def test_the_spiffe_ccp_integration_adds_a_secretless_caller_and_an_account():
    with _Config():
        row = _mcp_row()
        out = svc.connect_spiffe(_Db(), row, issuer=_SPIRE, trust_domain="example.org",
                                 spiffe_prefix="spiffe://example.org/ci/", safe="Prod", obj="deploy-key",
                                 secret_path="a/b")
        spec = svc.load_spec(row)
        caller = next(c for c in spec["callers"] if c["name"] == "spiffe-workloads")
        assert caller["auth"] == "jwt" and caller["jwt"]["subject_prefix"] == ["spiffe://example.org/ci/"]
        assert out["subject"] == "spiffe://example.org/ci/"
        assert spec["accounts"][0]["safe"] == "Prod" and spec["accounts"][0]["callers"] == ["spiffe-workloads"]
        assert "spiffe" in svc.INTEGRATIONS
        snippet = svc.integration_usage(row, "spiffe", audience="ccgateway")["snippet"]
        assert "spire-agent api fetch jwt" in snippet and "Bearer $TOKEN" in snippet
        _refused(svc.connect_spiffe, db=_Db(), row=_mcp_row(), issuer=_SPIRE, trust_domain="example.org",
                 safe="Prod", obj="k", secret_path="a/b")          # no rule: refused before any write


_NATIVE = {"credential_gateway_image_version": "26.5.0",
           "credential_gateway_spiffe_trust_domain": "example.org",
           "credential_gateway_spiffe_bundle_endpoint": "https://spire.example.org:8443"}
_BUNDLE = '{"keys": [{"use": "x509-svid", "kty": "EC"}]}'


def test_the_26_5_image_is_taught_and_native_spiffe_needs_it():
    assert svc.schema_for_version("26.5.0") == "26.5"
    assert svc.schema_problem("26.6.0")
    with _Config(**{**_NATIVE, "credential_gateway_image_version": "26.4.0"}):
        assert svc.spiffe_native_configured()
        assert "26.5.0 or later" in svc.spiffe_native_problem()
    with _Config(**_NATIVE):
        assert svc.spiffe_native_problem() is None
    with _Config(credential_gateway_image_version="26.5.0"):
        assert not svc.spiffe_native_configured() and svc.spiffe_native_problem()


def test_a_native_spiffe_caller_renders_the_trust_section_and_the_id_rule():
    with _Config(**_NATIVE, credential_gateway_spiffe_audience="gw-aud"):
        row = _mcp_row()
        out = svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf",
                                      secret_path="a/b", caller_name="planner", auth="spiffe",
                                      spiffe_id="spiffe://example.org/agents/planner")
        assert out["native"] is True and out["token"] is None and out["audience"] == "gw-aud"
        caller = next(c for c in svc.load_spec(row)["callers"] if c["name"] == "planner")
        assert caller["auth"] == "spiffe"
        assert caller["spiffe"] == {"id": ["spiffe://example.org/agents/planner"]}
        for role in ("ccp", "proxy", "mcp"):
            doc = yaml.safe_load(svc.render_config(row, role, svc.render_provider()[0]))
            assert doc["spiffe"] == {"jwt_audience": "gw-aud", "trust_domains": [
                {"name": "example.org", "bundle_endpoint": "https://spire.example.org:8443"}]}
            entry = next(c for c in doc["callers"] if c["name"] == "planner")
            assert entry == {"name": "planner", "spiffe": caller["spiffe"]}      # no jwt, no token
        assert not any(k.startswith("caller-") for k in svc.render_files(row)["common_files"])
        usage = svc.integration_usage(row, "mcp-gateway", path="/pf", caller="planner",
                                      auth="spiffe", native=True, audience="gw-aud")
        assert "trust bundle" in usage["note"] and "gw-aud" in usage["note"]


def test_the_bootstrap_bundle_travels_as_a_file_and_is_checked_first():
    with _Config(**_NATIVE, credential_gateway_spiffe_bootstrap_bundle=_BUNDLE,
                 credential_gateway_spiffe_endpoint_id="spiffe://example.org/spire/server"):
        row = _mcp_row()
        svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf", secret_path="a/b",
                                auth="spiffe", spiffe_prefix="spiffe://example.org/agents/")
        doc = yaml.safe_load(svc.render_config(row, "ccp", svc.render_provider()[0]))
        td = doc["spiffe"]["trust_domains"][0]
        assert td["bootstrap_bundle"].endswith("/spiffe-bootstrap.json")
        assert td["endpoint_id"] == "spiffe://example.org/spire/server"
        files = svc.render_files(row)["common_files"]
        assert json.loads(files["spiffe-bootstrap.json"]) == json.loads(_BUNDLE)
    for bad in ({"credential_gateway_spiffe_bundle_endpoint": "http://spire.example.org"},
                {"credential_gateway_spiffe_bootstrap_bundle": "not json"},
                {"credential_gateway_spiffe_bootstrap_bundle": '{"keys": []}'},
                {"credential_gateway_spiffe_endpoint_id": "spiffe://example.org/spire/server"},
                {"credential_gateway_spiffe_trust_domain": "not a domain"}):
        with _Config(**{**_NATIVE, **bad}):
            assert svc.spiffe_native_problem(), bad


def test_native_never_falls_back_to_the_issuer_route_and_refuses_a_foreign_domain():
    kw = {"host": "mcp.example.com", "path": "/pf", "secret_path": "a/b", "auth": "spiffe",
          "caller_name": "planner", "issuer": "https://oidc.example.org",
          "spiffe_prefix": "spiffe://example.org/agents/"}
    # configured but the image is too old: refused, not quietly the issuer route
    with _Config(**{**_NATIVE, "credential_gateway_image_version": "26.4.0"}):
        row = _mcp_row()
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row, **kw)
        assert svc.load_spec(row)["callers"] == []
    with _Config(**_NATIVE):
        row = _mcp_row()
        for bad in ({"trust_domain": "other.org"},
                    {"spiffe_prefix": "spiffe://example.org/"},                  # the whole domain
                    {"spiffe_prefix": "spiffe://other.org/agents/"},
                    {"spiffe_prefix": ""}):
            _refused(svc.connect_mcp_gateway, db=_Db(), row=row, **{**kw, **bad})
        assert svc.load_spec(row)["callers"] == []
        svc.connect_mcp_gateway(_Db(), row, **kw)
        svc.connect_mcp_gateway(_Db(), row, **{**kw, "host": "mcp2.example.com", "path": "/two"})
        _refused(svc.connect_mcp_gateway, db=_Db(), row=row,
                 **{**kw, "host": "mcp3.example.com", "path": "/three",
                    "spiffe_prefix": "spiffe://example.org/other/"})
    # not configured: the issuer route still works, and still wants an issuer
    with _Config(credential_gateway_image_version="26.5.0"):
        row = _mcp_row()
        issuer_route = {**kw, "trust_domain": "example.org"}
        svc.connect_mcp_gateway(_Db(), row, **issuer_route)
        assert next(c for c in svc.load_spec(row)["callers"])["auth"] == "jwt"
        _refused(svc.connect_mcp_gateway, db=_Db(), row=_mcp_row(), **{**issuer_route, "issuer": ""})


def test_a_native_spiffe_ccp_integration_adds_a_secretless_caller_and_an_account():
    with _Config(**_NATIVE):
        row = _mcp_row()
        out = svc.connect_spiffe(_Db(), row, spiffe_prefix="spiffe://example.org/ci/",
                                 safe="Prod", obj="deploy-key", secret_path="a/b")
        assert out["native"] is True and out["subject"] == "spiffe://example.org/ci/"
        spec = svc.load_spec(row)
        caller = next(c for c in spec["callers"] if c["name"] == "spiffe-workloads")
        assert caller["auth"] == "spiffe" and caller["spiffe"] == {"id_prefix": ["spiffe://example.org/ci/"]}
        assert spec["accounts"][0]["callers"] == ["spiffe-workloads"]
        assert "spiffe" in yaml.safe_load(svc.render_config(row, "ccp", svc.render_provider()[0]))
        note = svc.integration_usage(row, "spiffe", native=True)["note"]
        assert "trust bundle" in note
    with _Config(**_NATIVE):                                # no spiffe caller: no section
        row = _mcp_row()
        svc.connect_mcp_gateway(_Db(), row, host="mcp.example.com", path="/pf", secret_path="a/b",
                                auth="token")
        assert "spiffe" not in yaml.safe_load(svc.render_config(row, "ccp", svc.render_provider()[0]))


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
