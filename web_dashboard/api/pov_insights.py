"""A POV's Identity Security Insights tab: the CUSTOMER's site, read-only.

GET  /api/pov/managed/{env_id}/insights/{resource}   identities | recommendations |
                                                     detections | paths
POST /api/pov/managed/{env_id}/insights/explain      an AI explanation, streamed (NDJSON)

Registered on ``api/pov.py``'s router, like ``pov_wiring``, so the router-level gates cover
every route here: the ``pov:read`` floor and the per-POV instance gate, which answers 404
for a POV this user was not granted.

**It reads the POV's own tenant and nothing else.** The Insights tenant on the POV row
(site id + Personal Access Token) is resolved here and handed to ``insights_service`` as an
explicit ``Target``. There is no fall-back to the install's own ``insights_*`` settings:
that is the DEMO profile's one site, and a POV that quietly used it would show the SE's
estate findings in a customer's evaluation. A POV with no Insights tenant is a 409 that
says so.

Read-only, like ``api/insights.py``: the finding status update is not built. The explanation
is a POST because it carries a body, and spends the customer's per-user AI budget, so it
takes the same write-on-this-POV gate the other actions on a POV do.
"""
from fastapi import Depends, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session

from ..database import User, get_db
from ..services import bt_tenant_service, insights_service, pov_env_service
from ..services.insights_service import InsightsError
from .auth import get_current_user
from .pov import _POV_WRITE_OWN, router
from .insights import ExplainRequest


def _target(db: Session, env_id: str):
    """The POV's ``Target``, or the HTTP refusal that names what is missing. Sync: it
    touches the database, so the callers run it in the threadpool."""
    env = pov_env_service.get(db, env_id)
    if env is None:
        raise HTTPException(status_code=404, detail="No such POV environment")
    if not env.insights_tenant_id:
        raise HTTPException(
            status_code=409,
            detail="This POV has no Identity Security Insights tenant. Choose one on the "
                   "Setup tab (and register it first under BeyondTrust tenants).")
    try:
        tenant = bt_tenant_service.resolve(db, "insights", env.insights_tenant_id)
        return insights_service.target_from_tenant(tenant)
    except (bt_tenant_service.BTTenantError, InsightsError) as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/managed/{env_id}/insights/{resource}")
async def list_insights(env_id: str, resource: str, request: Request,
                        db: Session = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    if resource not in insights_service.PATHS:
        raise HTTPException(status_code=404, detail=f"no Insights resource {resource!r}")
    target = await run_in_threadpool(_target, db, env_id)
    pairs = list(request.query_params.multi_items())
    try:
        insights_service.check_query(resource, pairs)
    except InsightsError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        return await insights_service.list_resource(resource, pairs, target)
    except InsightsError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.post("/managed/{env_id}/insights/explain", dependencies=_POV_WRITE_OWN)
async def explain_insight(env_id: str, body: ExplainRequest,
                          db: Session = Depends(get_db),
                          current_user: User = Depends(get_current_user)):
    given = {k: v for k, v in body.model_dump().items() if v}
    if len(given) != 1:
        raise HTTPException(status_code=400,
                            detail="Send exactly one of detection_id, recommendation_id, path_id.")
    (kind, object_id), = given.items()
    target = await run_in_threadpool(_target, db, env_id)
    stream = insights_service.stream_explanation(kind, object_id, target)
    try:
        # The first line here, so a refusal (AI off, 404, 429) is still an HTTP error:
        # once StreamingResponse has sent its headers it cannot become one.
        first = await stream.__anext__()
    except StopAsyncIteration:
        raise HTTPException(status_code=502, detail="Insights returned an empty explanation.")
    except InsightsError as exc:
        raise HTTPException(status_code=400 if "32-character" in str(exc) else 502,
                            detail=str(exc)) from exc

    async def _lines():
        yield first
        async for line in stream:
            yield line

    return StreamingResponse(_lines(), media_type="application/x-ndjson")
