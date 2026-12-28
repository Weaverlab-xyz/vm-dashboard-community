"""
BeyondTrust Identity Security Insights API router (preview).

GET  /api/insights/status                 — auth mode, resolved base URL, what is missing
POST /api/insights/test                   — one real call: site + credential + product scope
GET  /api/insights/features               — the features enabled on the site
GET  /api/insights/identities             — identities and their true / direct privilege
GET  /api/insights/recommendations        — posture-management findings
GET  /api/insights/detections             — ITDR findings
GET  /api/insights/paths                  — paths to privilege
POST /api/insights/explain                — an AI explanation of one finding or path (NDJSON)

Gated behind ``insights_enabled`` at router-include time (``main.py``).

**The list routes forward the caller's query string**, after checking every parameter name
against the resource's allowlist (``insights_service.ALLOWED``). The filters are
``name[op]=value`` (``status[in]=open,in_progress``) and repeat, so a fixed signature of
typed arguments would either drop them or re-declare the upstream reference. Values are
the upstream's to validate: it answers 400 with the offending name.

**Administrators only, and no new RBAC scope.** Adding a scope to the permission catalog
silently revokes it from every explicitly-permissioned user until backfilled (see
``tests/test_permission_catalog.py``), and this is a preview whose consumer is the person
configuring it. When findings reach a persona or a POV card, that change owns the scope
decision.

**Read-only.** The upstream can change the status of up to 100 findings per request; that
is deliberately not exposed. ``/explain`` is a POST because it carries a body, not because
it writes -- but it spends a per-site, per-user AI budget (120, refilled one per 30s), which
is a second reason it is not open to everyone.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from .auth import require_admin
from ..database import User
from ..services import insights_service
from ..services.insights_service import InsightsError

router = APIRouter(prefix="/api/insights", tags=["insights"])


def _fail(exc: InsightsError, status: int = 502):
    # A refusal of OUR input (unknown parameter, malformed id) is the caller's mistake.
    raise HTTPException(status_code=status, detail=str(exc))


@router.get("/status")
async def get_status(current_user: User = Depends(require_admin)):
    return insights_service.describe()


@router.post("/test")
async def test_connection(current_user: User = Depends(require_admin)):
    try:
        return await insights_service.test_connection()
    except InsightsError as exc:
        _fail(exc)


@router.get("/features")
async def get_features(current_user: User = Depends(require_admin)):
    try:
        return await insights_service.site_features()
    except InsightsError as exc:
        _fail(exc)


async def _list(resource: str, request: Request):
    pairs = list(request.query_params.multi_items())
    try:
        insights_service.check_query(resource, pairs)
    except InsightsError as exc:
        _fail(exc, status=400)
    try:
        return await insights_service.list_resource(resource, pairs)
    except InsightsError as exc:
        _fail(exc)


@router.get("/identities")
async def list_identities(request: Request, current_user: User = Depends(require_admin)):
    return await _list("identities", request)


@router.get("/recommendations")
async def list_recommendations(request: Request, current_user: User = Depends(require_admin)):
    return await _list("recommendations", request)


@router.get("/detections")
async def list_detections(request: Request, current_user: User = Depends(require_admin)):
    return await _list("detections", request)


@router.get("/paths")
async def list_paths(request: Request, current_user: User = Depends(require_admin)):
    return await _list("paths", request)


class ExplainRequest(BaseModel):
    """Exactly one of the three ids, each 32 lowercase hex."""
    detection_id: str = ""
    recommendation_id: str = ""
    path_id: str = ""


@router.post("/explain")
async def explain(body: ExplainRequest, current_user: User = Depends(require_admin)):
    given = {k: v for k, v in body.model_dump().items() if v}
    if len(given) != 1:
        raise HTTPException(status_code=400,
                            detail="Send exactly one of detection_id, recommendation_id, path_id.")
    (kind, object_id), = given.items()
    stream = insights_service.stream_explanation(kind, object_id)
    try:
        # Pull the first line here: a refusal (403 AI off, 404, 429) raises BEFORE any byte,
        # and once StreamingResponse has sent its headers it can no longer become an error.
        first = await stream.__anext__()
    except StopAsyncIteration:
        raise HTTPException(status_code=502, detail="Insights returned an empty explanation.")
    except InsightsError as exc:
        _fail(exc, status=400 if "32-character" in str(exc) else 502)

    async def _lines():
        yield first
        async for line in stream:
            yield line

    return StreamingResponse(_lines(), media_type="application/x-ndjson")
