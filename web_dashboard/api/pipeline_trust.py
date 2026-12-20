"""
CI/CD workload identity API router (preview): which pipelines each cloud trusts.

GET  /api/pipeline-trust/aws               — IAM roles a GitHub Actions or GitLab OIDC
                                             provider can assume
GET  /api/pipeline-trust/azure-apps        — federated credentials on app registrations
GET  /api/pipeline-trust/azure-identities  — federated credentials on user-assigned
                                             managed identities
GET  /api/pipeline-trust/gcp               — workload identity pool providers, and the
                                             service accounts their principals can act as

Every row says how broad the trust is (``services/pipeline_trust``).

Gated behind ``pipeline_trust_enabled`` at router-include time (``main.py``).

**Administrators only, and no new RBAC scope**, as ``/api/{cloud}/identities``: a trust
policy describes the whole account, and there is no workgroup on a role to narrow it by.

**Read-only.** GET only, and nothing here or behind it edits a trust policy. Design:
``docs/design/identity-and-platform-gaps.md`` §3.4.
"""
import logging

from fastapi import APIRouter, Depends, HTTPException

from .auth import require_admin
from ..database import User
from ..services import aws_service, azure_service, cache_service, gcp_service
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
