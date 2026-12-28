"""
CI/CD workload identity API router (preview): which pipelines each cloud trusts.

GET  /api/pipeline-trust/aws               — IAM roles a GitHub Actions or GitLab OIDC
                                             provider can assume
GET  /api/pipeline-trust/azure-apps        — federated credentials on app registrations
GET  /api/pipeline-trust/azure-identities  — federated credentials on user-assigned
                                             managed identities
GET  /api/pipeline-trust/gcp               — workload identity pool providers, and the
                                             service accounts their principals can act as
GET    /api/pipeline-trust/roles           — the narrow trusts this dashboard built
POST   /api/pipeline-trust/roles           — build one on AWS, Azure or GCP
                                             (pipeline_trust_writes_enabled)
DELETE /api/pipeline-trust/roles/{id}      — take one down

Every row says how broad the trust is (``services/pipeline_trust``).

Gated behind ``pipeline_trust_enabled`` at router-include time (``main.py``).

**Administrators only, and no new RBAC scope**, as ``/api/{cloud}/identities``: a trust
policy describes the whole account, and there is no workgroup on a role to narrow it by.

**The listings are read-only**: nothing behind them edits a trust policy. The ``roles``
routes write, and only to roles this dashboard built: creation is off unless
``pipeline_trust_writes_enabled`` is on, and the rules it keeps are in
``services/pipeline_role_service``. Design: ``docs/design/identity-and-platform-gaps.md``
§3.4.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from .auth import require_admin
from ..database import User, get_db
from ..services import (aws_service, azure_service, cache_service, gcp_service,
                        pipeline_role_service as roles)
from ..services.aws_service import AWSError
from ..services.azure_service import AzureError
from ..services.gcp_service import GCPError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/pipeline-trust", tags=["pipeline-trust"])

# Short, as the credential listings: trust policies change with the estate, not with what
# this dashboard deployed.
_TTL = 60


async def _serve(cloud: str, cache_key: str, fetch, errors: tuple) -> dict:
    """One listing through the cache; a cloud SDK failure is a 503 naming the cloud."""
    try:
        result, cached_at = await cache_service.get_or_refresh(cache_key, _TTL, fetch)
    except errors as exc:
        logger.warning("Pipeline trust discovery on %s failed: %s", cloud, exc)
        raise HTTPException(status_code=503, detail=str(exc))
    return {**result, "cached_at": cached_at, "cloud": cloud}


@router.get("/aws", summary="IAM roles CI/CD pipelines can assume, read-only")
async def aws_trusts(_: User = Depends(require_admin)) -> dict:
    return await _serve("aws", "pipeline_trust_aws", aws_service.list_pipeline_trusts,
                        (AWSError,))


@router.get("/azure-apps",
            summary="Federated credentials on app registrations, read-only")
async def azure_app_trusts(_: User = Depends(require_admin)) -> dict:
    return await _serve("azure", "pipeline_trust_azure_apps",
                        azure_service.list_pipeline_trusts_apps, (AzureError,))


@router.get("/azure-identities",
            summary="Federated credentials on user-assigned managed identities, read-only")
async def azure_identity_trusts(_: User = Depends(require_admin)) -> dict:
    return await _serve("azure", "pipeline_trust_azure_identities",
                        azure_service.list_pipeline_trusts_identities, (AzureError,))


@router.get("/gcp",
            summary="Workload identity pool providers and the service accounts they reach, read-only")
async def gcp_trusts(_: User = Depends(require_admin)) -> dict:
    return await _serve("gcp", "pipeline_trust_gcp", gcp_service.list_pipeline_trusts,
                        (GCPError,))


# ── narrow trusts this dashboard builds ──────────────────────────────────────

class RoleRequest(BaseModel):
    cloud: str = "aws"          # aws | azure | gcp
    platform: str               # github | gitlab
    repository: str             # owner/name, or group/.../project
    ref_kind: str = "branch"    # branch | environment (GitHub only)
    ref_name: str
    policy_arn: str = ""        # AWS: the one managed policy the role holds
    resource_group: str = ""    # Azure: where the managed identity is
    identity: str = ""          # Azure: the user-assigned managed identity's name
    service_account: str = ""   # GCP: the service account the pipeline acts as
    pool: str = ""              # GCP: the workload identity pool id


@router.get("/roles", summary="Narrow pipeline trusts this dashboard built")
def list_roles(db: Session = Depends(get_db), _: User = Depends(require_admin)) -> dict:
    return {"writes_enabled": roles.writes_enabled(),
            "roles": [roles.describe(r) for r in roles.list_rows(db)]}


@router.post("/roles", status_code=202,
             summary="Build a trust for one repository and one branch or environment")
def create_role(req: RoleRequest, db: Session = Depends(get_db),
                user: User = Depends(require_admin)) -> dict:
    if not roles.writes_enabled():
        raise HTTPException(status_code=403, detail=(
            "Creating roles is off. Turn on pipeline_trust_writes_enabled in Settings → "
            "CI/CD workload identity."))
    try:
        return roles.register(db, cloud=req.cloud, platform=req.platform,
                              repository=req.repository, ref_kind=req.ref_kind,
                              ref_name=req.ref_name, policy_arn=req.policy_arn,
                              resource_group=req.resource_group, identity=req.identity,
                              service_account=req.service_account, pool=req.pool,
                              created_by=user.username)
    except roles.PipelineRoleError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.delete("/roles/{row_id}", status_code=202,
               summary="Delete a trust this dashboard built")
def delete_role(row_id: str, db: Session = Depends(get_db),
                user: User = Depends(require_admin)) -> dict:
    # Deleting stays allowed with writes off: turning creation off must not strand a role.
    if roles.get_row(db, row_id) is None:
        raise HTTPException(status_code=404, detail="pipeline role not found")
    try:
        return roles.start_decommission(db, row_id=row_id, created_by=user.username)
    except roles.PipelineRoleError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
