"""
CI/CD workload identity API router (preview): which pipelines each cloud trusts.

GET  /api/pipeline-trust/aws   — IAM roles a GitHub Actions or GitLab OIDC provider can
                                 assume, with how broad each trust's subject is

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
from ..services import aws_service, cache_service
from ..services.aws_service import AWSError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/pipeline-trust", tags=["pipeline-trust"])

# Short, as the credential listings: trust policies change with the estate, not with what
# this dashboard deployed.
_TTL = 60


@router.get("/aws", summary="IAM roles CI/CD pipelines can assume, read-only")
async def aws_trusts(_: User = Depends(require_admin)) -> dict:
    try:
        result, cached_at = await cache_service.get_or_refresh(
            "pipeline_trust_aws", _TTL, aws_service.list_pipeline_trusts)
    except AWSError as exc:
        logger.warning("Pipeline trust discovery on AWS failed: %s", exc)
        raise HTTPException(status_code=503, detail=str(exc))
    return {**result, "cached_at": cached_at, "cloud": "aws"}
