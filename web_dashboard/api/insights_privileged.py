"""
Insights on the Privileged access page (preview): paths to privilege for a section's rows.

GET  /api/insights-privileged?section=&scope=&name=…  — for each named row, its Insights
                                                       node and the paths to it
POST /api/insights-privileged/explain                — Insights' AI explanation of one
                                                       path, on request, cached by version

Gated behind ``insights_privileged_enabled`` at router-include time (``main.py``).

**Administrators only**, as the page. The names are a section's own rows, sent by the page;
they only filter what Insights already lists. The explanation is the one POST: it changes
nothing, but spends the user's Insights AI budget, so the page asks for it one path at a
time. Design: ``docs/design/identity-and-platform-gaps.md`` §3.6 ("Next").
"""
import hashlib
import logging

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from .auth import require_admin
from ..database import User
from ..services import cache_service, insights_privileged as ip
from ..services.insights_service import InsightsError

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/insights-privileged", tags=["insights-privileged"])

# Insights re-scans on its own schedule; a page reload should not re-list every node.
_TTL = 600


@router.get("", summary="Insights' paths to privilege for a Privileged access section's rows")
async def read(section: str = Query(...), scope: str = Query("", max_length=200),
               name: list[str] = Query(default=[]),
               _: User = Depends(require_admin)) -> dict:
    if section not in ip.SECTIONS:
        raise HTTPException(status_code=400, detail="section must be aws, gcp or entra")
    if len(name) > ip.MAX_NAMES:
        raise HTTPException(status_code=400, detail=f"at most {ip.MAX_NAMES} names")
    names = sorted({n.strip() for n in name if n and n.strip() and len(n) <= 400})
    digest = hashlib.sha256("\n".join([section, scope] + names).encode()).hexdigest()[:24]

    async def fetch():
        return await ip.read(section, scope, names)
    body, cached_at = await cache_service.get_or_refresh(f"insights_pa:{digest}", _TTL, fetch)
    return {**body, "cached_at": cached_at}


class ExplainRequest(BaseModel):
    path_id: str
    version: str = ""


@router.post("/explain", summary="Insights' AI explanation of one path (spends AI budget)")
async def explain(body: ExplainRequest, _: User = Depends(require_admin)) -> dict:
    try:
        return await ip.explain(body.path_id, body.version)
    except InsightsError as exc:
        logger.info("Insights explanation failed: %s", exc)
        raise HTTPException(status_code=400 if "32-character" in str(exc) else 502,
                            detail=str(exc))
