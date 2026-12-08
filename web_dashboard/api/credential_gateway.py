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


@router.get("")
def get_instance(db: Session = Depends(get_db),
                 user: User = Depends(require_permission("cloud_function", "read"))):
    """The instance, plus why a deploy is (not) possible right now."""
    _require_enabled()
    return {"gateway": svc.serialize(svc.current(db)),
            "deploy_blocked": svc.deploy_ineligible_reason(db),
            "image": svc.image_ref() if _image_ok() else "",
            "provider_type": _provider_type()}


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
            account=body.account, caller_name=body.caller_name, cidrs=body.cidrs)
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
