"""
Credential Gateway API — gated by the ``credential_gateway_enabled`` flag.

  GET    /api/credential-gateway                  — the instance (or null) + pre-flight
  POST   /api/credential-gateway/deploy           — deploy the two Container Apps
  DELETE /api/credential-gateway                  — tear it down (terraform destroy)
  POST   /api/credential-gateway/callers          — add a caller; token returned ONCE
  DELETE /api/credential-gateway/callers/{name}   — remove a caller
  DELETE /api/credential-gateway/connectors/{n}   — remove a connector
  POST   /api/credential-gateway/connectors/terraform-cloud — one-click Terraform connector
  GET    /api/credential-gateway/usage/terraform-cloud      — copy-paste usage
  POST   /api/credential-gateway/integrations/{github,github-actions,kubernetes,ansible}
  DELETE /api/credential-gateway/accounts/{name}  — remove a CCP account mapping
  GET    /api/credential-gateway/integrations     — the curated integration list
  GET    /api/credential-gateway/usage/{integration}

Reads need ``cloud_function:read``; every change is admin-only, because the gateway fronts
credential authority and a caller token is a credential. Each change re-renders the
gateway's config and queues a terraform apply, so the response carries a ``job_id``.
"""
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..config import settings
from ..database import User, get_db
from ..services import config_service, credential_gateway_service as svc
from ..services.credential_gateway_service import CredentialGatewayError
from .auth import require_admin, require_permission

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/credential-gateway", tags=["credential-gateway"])


def _require_enabled() -> None:
    if not config_service.get_bool("credential_gateway_enabled",
                                   settings.credential_gateway_enabled):
        raise HTTPException(status_code=403, detail="the Credential Gateway is disabled")


def _instance(db: Session):
    row = svc.current(db)
    if row is None:
        # 404, not 409: there is nothing here, and the same answer covers "never
        # deployed" and "deleted".
        raise HTTPException(status_code=404, detail="no Credential Gateway is deployed")
    return row


def _bad(exc: Exception) -> HTTPException:
    return HTTPException(status_code=400, detail=str(exc))


class CallerRequest(BaseModel):
    name: str
    cidrs: Optional[list[str]] = None


class TerraformCloudRequest(BaseModel):
    host: str = ""                 # blank -> app.terraform.io
    secret_path: str = ""          # Workload Credentials: where the API token lives
    system: str = ""               # Password Safe: managed system
    account: str = ""              # Password Safe: managed account
    caller_name: str = "terraform"
    cidrs: Optional[list[str]] = None
    refresh_on_401: bool = False   # re-read a rotated token on a 401 (gateway 26.2.0 or later)


@router.get("")
def get_instance(db: Session = Depends(get_db),
                 user: User = Depends(require_permission("cloud_function", "read"))):
    """The instance, plus why a deploy is (not) possible right now."""
    _require_enabled()
    return {"gateway": svc.serialize(svc.current(db)),
            "deploy_blocked": svc.deploy_ineligible_reason(db),
            "image": svc.image_ref() if _image_ok() else "",
            "provider_type": _provider_type(),
            "spiffe_native": _spiffe_native()}


def _spiffe_native() -> bool:
    """Whether callers are matched by SPIFFE ID. A settings read that fails must not take the
    status page down: the form then just shows the issuer fields."""
    try:
        return svc.spiffe_native_configured()
    except Exception as exc:  # noqa: BLE001
        logger.warning("credential gateway: could not read the SPIFFE settings: %s", exc)
        return False


def _image_ok() -> bool:
    try:
        svc.image_ref()
        return True
    except CredentialGatewayError:
        return False


def _provider_type() -> str:
    try:
        return svc.provider_type()
    except CredentialGatewayError:
        return ""


@router.post("/deploy")
def deploy(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    _require_enabled()
    try:
        return svc.start_deploy(db, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)


@router.delete("")
def teardown(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    _require_enabled()
    try:
        return svc.start_teardown(db, _instance(db), created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)


@router.post("/callers")
def add_caller(body: CallerRequest, db: Session = Depends(get_db),
               user: User = Depends(require_admin)):
    """Add a caller. The token is in THIS response and nowhere else -- copy it now."""
    _require_enabled()
    row = _instance(db)
    try:
        svc.ensure_mutable(row)
        minted = svc.add_caller(db, row, name=body.name, cidrs=body.cidrs)
        applied = svc.start_apply(db, row, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)
    return {"caller": minted["name"], "token": minted["token"], "job_id": applied["job_id"]}


@router.delete("/callers/{name}")
def remove_caller(name: str, db: Session = Depends(get_db),
                  user: User = Depends(require_admin)):
    _require_enabled()
    row = _instance(db)
    try:
        svc.ensure_mutable(row)
        svc.remove_caller(db, row, name)
        return svc.start_apply(db, row, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)


@router.delete("/connectors/{name}")
def remove_connector(name: str, db: Session = Depends(get_db),
                     user: User = Depends(require_admin)):
    _require_enabled()
    row = _instance(db)
    try:
        svc.ensure_mutable(row)
        svc.remove_connector(db, row, name)
        return svc.start_apply(db, row, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)


@router.post("/connectors/terraform-cloud")
def connect_terraform_cloud(body: TerraformCloudRequest, db: Session = Depends(get_db),
                            user: User = Depends(require_admin)):
    """The one-click Terraform Cloud connector: a caller plus a bearer-injecting proxy
    connector for the host. API-token injection only -- see the service docstring."""
    _require_enabled()
    row = _instance(db)
    try:
        svc.ensure_mutable(row)
        result = svc.connect_terraform_cloud(
            db, row, host=body.host, secret_path=body.secret_path, system=body.system,
            account=body.account, caller_name=body.caller_name, cidrs=body.cidrs,
            refresh_on_401=body.refresh_on_401)
        applied = svc.start_apply(db, row, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)
    # A placeholder, never the minted token: the token travels once, in its own field,
    # and the usage text stays on screen long after it has been dismissed.
    usage = svc.terraform_cloud_usage(row, host=result["host"], caller=result["caller"])
    return {**result, "job_id": applied["job_id"], "usage": usage}


@router.get("/usage/terraform-cloud")
def terraform_cloud_usage(host: str = "", caller: str = "terraform",
                          db: Session = Depends(get_db),
                          user: User = Depends(require_permission("cloud_function", "read"))):
    """Usage text pointed at this instance. Never contains a token -- a placeholder."""
    _require_enabled()
    return svc.terraform_cloud_usage(_instance(db), host=host, caller=caller)


# ── Curated integrations ─────────────────────────────────────────────────────

class _Ref(BaseModel):
    secret_path: str = ""          # Workload Credentials
    system: str = ""               # Password Safe
    account: str = ""


class GitHubRequest(_Ref):
    caller_name: str = "github"
    cidrs: Optional[list[str]] = None
    refresh_on_401: bool = False


class GitHubActionsRequest(_Ref):
    repo: str
    branch: str = "main"
    safe: str
    object: str
    caller_name: str = "github-actions"


class KubernetesRequest(_Ref):
    issuer: str
    namespace: str
    service_account: str = ""
    safe: str
    object: str
    caller_name: str = "k8s-pods"


class McpGatewayRequest(_Ref):
    host: str                      # the MCP server's host, e.g. mcp.example.com
    path: str                      # the public path on the gateway, e.g. /pathfinder
    upstream_path: str = ""        # prefix added on the way to the server, e.g. /mcp
    caller_name: str = "mcp-agent"
    refresh_on_401: bool = False
    # How the MCP client proves who it is. "oidc" (the default and the recommended one) takes
    # an identity token from an OpenID Connect issuer; "token" mints a shared secret.
    auth: str = "oidc"
    issuer: str = ""
    audience: str = ""
    subject: str = ""
    subject_prefix: str = ""
    claim: str = ""                # one exact claim rule, name=value
    groups: str = ""               # group names or ids, comma separated, any of (gateway 26.4)
    # auth="spiffe": a SPIRE JWT-SVID. issuer is the SPIRE OIDC discovery provider's URL.
    trust_domain: str = ""
    spiffe_id: str = ""
    spiffe_prefix: str = ""
    jwks_url: str = ""


class SpiffeRequest(_Ref):
    # issuer / jwks_url are only for the issuer route; with a trust domain and bundle endpoint
    # set in Settings (gateway 26.5) the caller is matched by SPIFFE ID and they are ignored.
    issuer: str = ""               # the SPIRE OIDC discovery provider, as in the token's iss
    trust_domain: str = ""
    audience: str = ""
    spiffe_id: str = ""
    spiffe_prefix: str = ""
    jwks_url: str = ""
    safe: str
    object: str
    caller_name: str = "spiffe-workloads"


class AnsibleRequest(_Ref):
    app_id: str
    safe: str
    object: str
    caller_name: str = "ansible"


@router.get("/integrations")
def list_integrations(user: User = Depends(require_permission("cloud_function", "read"))):
    _require_enabled()
    return [{"id": k, "clouds": list(svc.CLOUDS), **v} for k, v in svc.INTEGRATIONS.items()]


def _connect(db, user, fn, usage_name, **kwargs):
    row = _instance(db)
    try:
        svc.ensure_mutable(row)
        result = fn(db, row, **kwargs)
        applied = svc.start_apply(db, row, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)
    usage = svc.integration_usage(row, usage_name, caller=result.get("caller", ""),
                                  safe=result.get("safe", ""), object=result.get("object", ""),
                                  app_id=result.get("app_id", ""), path=result.get("path", ""),
                                  **({"auth": result.get("auth", "oidc"), "issuer": result.get("issuer", ""),
                                      "audience": result.get("audience", ""),
                                      "native": result.get("native", False)}
                                     if usage_name == "mcp-gateway" else {}),
                                  **({"audience": result.get("audience", ""),
                                      "native": result.get("native", False)}
                                     if usage_name == "spiffe" else {}))
    return {**result, "job_id": applied["job_id"], "usage": usage}


@router.post("/integrations/github")
def connect_github(body: GitHubRequest, db: Session = Depends(get_db),
                   user: User = Depends(require_admin)):
    _require_enabled()
    return _connect(db, user, svc.connect_github, "github", secret_path=body.secret_path,
                    system=body.system, account=body.account, caller_name=body.caller_name,
                    cidrs=body.cidrs, refresh_on_401=body.refresh_on_401)


@router.post("/integrations/github-actions")
def connect_github_actions(body: GitHubActionsRequest, db: Session = Depends(get_db),
                           user: User = Depends(require_admin)):
    _require_enabled()
    return _connect(db, user, svc.connect_github_actions, "github-actions", repo=body.repo,
                    branch=body.branch, safe=body.safe, obj=body.object,
                    secret_path=body.secret_path, system=body.system, account=body.account,
                    caller_name=body.caller_name)


@router.post("/integrations/kubernetes")
def connect_kubernetes(body: KubernetesRequest, db: Session = Depends(get_db),
                       user: User = Depends(require_admin)):
    _require_enabled()
    return _connect(db, user, svc.connect_kubernetes, "kubernetes", issuer=body.issuer,
                    namespace=body.namespace, service_account=body.service_account,
                    safe=body.safe, obj=body.object, secret_path=body.secret_path,
                    system=body.system, account=body.account, caller_name=body.caller_name)


@router.post("/integrations/mcp-gateway")
def connect_mcp_gateway(body: McpGatewayRequest, db: Session = Depends(get_db),
                        user: User = Depends(require_admin)):
    _require_enabled()
    return _connect(db, user, svc.connect_mcp_gateway, "mcp-gateway", host=body.host,
                    path=body.path, upstream_path=body.upstream_path,
                    secret_path=body.secret_path, system=body.system, account=body.account,
                    caller_name=body.caller_name, refresh_on_401=body.refresh_on_401,
                    auth=body.auth, issuer=body.issuer, audience=body.audience,
                    subject=body.subject, subject_prefix=body.subject_prefix,
                    claim=body.claim, groups=body.groups, trust_domain=body.trust_domain,
                    spiffe_id=body.spiffe_id, spiffe_prefix=body.spiffe_prefix,
                    jwks_url=body.jwks_url)


@router.post("/integrations/spiffe")
def connect_spiffe(body: SpiffeRequest, db: Session = Depends(get_db),
                   user: User = Depends(require_admin)):
    _require_enabled()
    return _connect(db, user, svc.connect_spiffe, "spiffe", issuer=body.issuer,
                    trust_domain=body.trust_domain, audience=body.audience,
                    spiffe_id=body.spiffe_id, spiffe_prefix=body.spiffe_prefix,
                    jwks_url=body.jwks_url, safe=body.safe, obj=body.object,
                    secret_path=body.secret_path, system=body.system, account=body.account,
                    caller_name=body.caller_name)


@router.post("/integrations/ansible")
def connect_ansible(body: AnsibleRequest, db: Session = Depends(get_db),
                    user: User = Depends(require_admin)):
    _require_enabled()
    return _connect(db, user, svc.connect_ansible, "ansible", app_id=body.app_id,
                    safe=body.safe, obj=body.object, secret_path=body.secret_path,
                    system=body.system, account=body.account, caller_name=body.caller_name)


@router.delete("/accounts/{name}")
def remove_account(name: str, db: Session = Depends(get_db),
                   user: User = Depends(require_admin)):
    _require_enabled()
    row = _instance(db)
    try:
        svc.ensure_mutable(row)
        svc.remove_account(db, row, name)
        return svc.start_apply(db, row, created_by=user.username)
    except CredentialGatewayError as exc:
        raise _bad(exc)


@router.get("/usage/{integration}")
def integration_usage(integration: str, safe: str = "Prod", object: str = "deploy-key",
                      app_id: str = "ansible", caller: str = "", path: str = "",
                      auth: str = "oidc", issuer: str = "", audience: str = "",
                      db: Session = Depends(get_db),
                      user: User = Depends(require_permission("cloud_function", "read"))):
    """Usage text pointed at this instance. Never contains a token -- a placeholder."""
    _require_enabled()
    if integration not in svc.INTEGRATIONS:
        raise HTTPException(status_code=404, detail="unknown integration")
    kwargs = {"safe": safe, "object": object, "app_id": app_id, "path": path,
              "auth": auth, "issuer": issuer, "audience": audience}
    if caller:
        kwargs["caller"] = caller
    try:
        return svc.integration_usage(_instance(db), integration, **kwargs)
    except CredentialGatewayError as exc:
        raise _bad(exc)
