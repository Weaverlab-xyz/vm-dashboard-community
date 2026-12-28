"""
BeyondTrust Identity Security Insights API client (preview).

Insights is addressed through the Pathfinder public gateway, by SITE ID in the path::

    https://api.beyondtrust.io/sites/<site-id>/insights/v1/<resource>

(note ``sites/`` -- EPM-L's gateway path is ``site/<id>/epm/linux``; the two differ).

What is built, all from the published OpenAPI reference (pages dated 2026-12-09):

===========================  ======================================================
``GET  /v1/identities``      who, with ``true_privilege`` / ``direct_privilege`` 0-10
``GET  /v1/recommendations`` posture-management findings (a recommendation INSTANCE)
``GET  /v1/detections``      ITDR findings (a detection INSTANCE)
``GET  /v1/paths``           paths to privilege (``subgraph`` of nodes and edges)
``POST /v1/ai-explanations`` an AI explanation of ONE detection, recommendation or
                             path, streamed as NDJSON. A POST that changes nothing,
                             but it spends a per-site-per-user AI budget.
===========================  ======================================================

Two traps in the reference are worth knowing. The page called *list_recommendation_
instances* serves ``/v1/recommendations`` (and detections ``/v1/detections``): the page
name is not the path. And there is **no** ``limit`` parameter -- paging is ``page_size``
(1-100, default 10) + ``page_token``; an unknown parameter is a 400, not ignored.
The ``/v1/paths`` page was truncated when read, so a few of its filters came from a
summary; the upstream validates them either way.

**Auth.** Two modes, chosen by ``insights_auth_mode``:

``workload`` (default)
    The shared BeyondTrust platform identity (``bt_platform_identity``): this
    container's own OIDC token plus ``X-BT-Service-Name``, trusted by a Pathfinder
    Workload Identity whose Product Scopes include Insights. Nothing stored.
``pat``
    A Pathfinder Personal Access Token (``Authorization: Bearer <PAT>``), the same
    fallback EPM-L and Workload Credentials offer. A PAT acts as the user who created
    it, so any status change made with one is audited under that user.

The site id falls back to the shared ``bt_platform_site_id`` when ``insights_site_id`` is
blank, exactly as EPM-L's does.

**Read-only on purpose.** The API can also update the status of up to 100 findings per
request. That is a write against the customer's own findings and is NOT exposed here;
it needs its own permission decision. The only POST in this module is the AI
explanation, which reads.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

import httpx

logger = logging.getLogger(__name__)

PRODUCT = "insights"
DEFAULT_BASE_URL = "https://api.beyondtrust.io"
AUTH_WORKLOAD = "workload"
AUTH_PAT = "pat"


class InsightsError(Exception):
    """A refusal carrying the remedy, not just the cause."""


@dataclass(frozen=True)
class Target:
    """Where one call goes and how it authenticates, when it is NOT this install's own.

    The module's functions default to the install's settings (the demo profile's one site,
    workload identity first). A POV talks to the CUSTOMER'S site, whose Personal Access
    Token and site id live on a registry tenant, so those callers pass a ``Target`` built by
    :func:`target_from_tenant` and nothing here reads ``insights_*`` config for them. That
    is the point of the argument: a POV call that silently fell back to the install's own
    site would show the SE's estate findings in a customer's evaluation.
    """
    base: str
    headers: dict = field(default_factory=dict, repr=False)   # holds the PAT: never repr
    workload: bool = False


def target_from_tenant(tenant) -> Target:
    """A :class:`Target` for a registry tenant of kind ``insights``. PAT only."""
    site = sanitize_site_id(tenant.option("site_id"))
    if not site:
        raise InsightsError(
            f"Insights tenant {tenant.name!r} has no Pathfinder site ID. Add it on the "
            "tenant (Settings → BeyondTrust tenants).")
    if not tenant.secret:
        raise InsightsError(
            f"Insights tenant {tenant.name!r} has no Personal Access Token. Create one in "
            "that customer's Pathfinder under Manage Profile → Personal Access Tokens.")
    host = (tenant.api_base or DEFAULT_BASE_URL).rstrip("/")
    base = host if "/sites/" in host else f"{host}/sites/{site}/insights"
    return Target(base=base, headers={"Authorization": f"Bearer {tenant.secret}"})


def _cfg(key: str, default: str = "") -> str:
    from . import config_service
    from ..config import settings
    val = config_service.get(key)
    if not val:
        val = getattr(settings, key, "") or default
    return (val or "").strip()


def auth_mode() -> str:
    """``workload`` or ``pat``. Anything unrecognised reads as ``pat``.

    The same direction as ``workload_credentials_service.normalise_auth_mode``: a typo
    degrades to the mode whose failure is a plain 401, rather than to one that goes
    looking for a metadata endpoint.
    """
    raw = _cfg("insights_auth_mode", AUTH_WORKLOAD).lower()
    return AUTH_WORKLOAD if raw == AUTH_WORKLOAD else AUTH_PAT


def _uses_workload() -> bool:
    return auth_mode() == AUTH_WORKLOAD


def sanitize_site_id(raw: str) -> str:
    """Strip the noise a copy-pasted site UUID tends to carry."""
    return (raw or "").strip("\"'{}/ \t\r\n")


def site_id() -> str:
    sid = sanitize_site_id(_cfg("insights_site_id"))
    if not sid and _uses_workload():
        from . import bt_platform_identity
        sid = bt_platform_identity.site_id()
    if not sid:
        raise InsightsError(
            "Insights Site ID is not configured. Set it in Settings → Preview features → "
            "Identity Security Insights (the Pathfinder site UUID, shown under Insights → "
            "Insights Configuration → API).")
    return sid


def api_base() -> str:
    """``{host}/sites/{site}/insights``. A pasted full URL is used verbatim."""
    base = _cfg("insights_base_url", DEFAULT_BASE_URL).rstrip("/")
    if "/sites/" in base:
        return base
    return f"{base}/sites/{site_id()}/insights"


def auth_headers() -> dict:
    """The platform identity's headers, or the PAT. Never an empty bearer."""
    if _uses_workload():
        from . import bt_platform_identity
        try:
            return bt_platform_identity.headers(PRODUCT)
        except bt_platform_identity.IdentityError as exc:
            raise InsightsError(str(exc)) from exc
    pat = _cfg("insights_pat")
    if not pat:
        raise InsightsError(
            "Insights is on PAT auth but no Personal Access Token is set. Create one in "
            "Pathfinder under Manage Profile → Personal Access Tokens, or switch the auth "
            "mode to workload identity.")
    return {"Authorization": f"Bearer {pat}"}


def configured() -> bool:
    """Whether a site and a credential are in place, without making a call."""
    try:
        api_base()
        auth_headers()
        return True
    except InsightsError:
        return False


def describe() -> dict:
    """What an operator needs to see, with no secret in it."""
    out = {"auth_mode": auth_mode(), "configured": configured(), "base": "", "problem": ""}
    try:
        out["base"] = api_base()
        auth_headers()
    except InsightsError as exc:
        out["problem"] = str(exc)
    return out


def _client(target: Target | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=target.base if target else api_base(),
        headers={**(target.headers if target else auth_headers()), "Accept": "application/json"},
        timeout=30.0,
    )


def _is_workload(target: Target | None) -> bool:
    return target.workload if target else _uses_workload()


# ── what the API accepts ─────────────────────────────────────────────────────
# Top-level query parameter names per resource, from the reference. An unknown name is a
# 400 upstream (``unknown_query_parameter``); refusing it HERE says which one, before a
# call is spent. A filter is ``name[op]=value`` (deepObject) and is checked by its name.
_PAGING = {"page_size", "page_token", "skip", "include_total_size", "sort_direction", "sort"}
_FINDING = _PAGING | {"status", "severity", "theme", "categories", "deleted", "id",
                      "node_id", "identity_id", "workspace_id"}
ALLOWED = {
    "identities": _PAGING | {"true_privilege", "id", "node_id"},
    "recommendations": _FINDING | {"recommendation_definition_id"},
    "detections": _FINDING | {"detection_definition_id"},
    # /v1/paths: a few of these came from a summary of a truncated page (see the header).
    "paths": _PAGING | {"provider", "type", "source_id", "destination_id", "entitlement_id",
                        "privilege", "lateral_movement", "privilege_escalation",
                        "cross_provider", "id"},
}
PATHS = {name: f"/v1/{name}" for name in ALLOWED}

_ID = re.compile(r"^[0-9a-f]{32}$")
EXPLAIN_KINDS = ("detection_id", "recommendation_id", "path_id")


def query_name(key: str) -> str:
    """``status[in]`` -> ``status``."""
    return key.split("[", 1)[0]


def check_query(resource: str, pairs: list) -> list:
    """``pairs`` (``[(key, value), ...]``) if every name is one ``resource`` accepts.

    Raises :class:`InsightsError` naming the offender and the accepted names. Pairs, not a
    dict: ``neq`` and ``nin`` may repeat, and a dict would keep one.
    """
    allowed = ALLOWED.get(resource)
    if allowed is None:
        raise InsightsError(f"unknown Insights resource {resource!r}")
    for key, _ in pairs:
        if query_name(key) not in allowed:
            raise InsightsError(
                f"{query_name(key)!r} is not a parameter of /v1/{resource}. Accepted: "
                + ", ".join(sorted(allowed)) + ".")
    return [(k, str(v)) for k, v in pairs]


def _error_envelope(body: str) -> tuple:
    """``(code, message)`` from ``{"error": {"code", "message"}}``, else blanks."""
    try:
        err = (json.loads(body or "") or {}).get("error") or {}
        return str(err.get("code") or ""), str(err.get("message") or "")
    except (ValueError, AttributeError):
        return "", ""


def raise_for_api_error(status: int, body: str, action: str, workload: bool | None = None,
                        retry_after: str = "") -> None:
    """Translate a gateway refusal into one an operator can act on. Pure."""
    workload = _uses_workload() if workload is None else workload
    body = body or ""
    code, message = _error_envelope(body)
    if status == 403 and code in ("embedded_tier", "feature_disabled"):
        # An authenticated refusal about the SITE, not the credential: the workload-identity
        # advice would send an operator to fix a registration that is fine.
        raise InsightsError(f"{action}: Insights refused (HTTP 403 {code}) — "
                            f"{message or 'this feature is not available on this site'}.")
    if status in (401, 403):
        if workload:
            from . import bt_platform_identity
            raise InsightsError(
                f"BeyondTrust declined the workload identity (HTTP {status})"
                + bt_platform_identity.rejection_hint(PRODUCT)
                + (f" Response: {body[:200]}" if body else ""))
        raise InsightsError(
            f"BeyondTrust declined the Personal Access Token (HTTP {status}). Check that it "
            "has not expired (30, 60 or 90 days) and was created on this site, then re-paste "
            "it in Settings.")
    if status == 404:
        raise InsightsError(f"{action}: HTTP 404 — {message or 'not found on this site'}.")
    if status == 429:
        wait = f" Retry after {retry_after}s." if retry_after else ""
        raise InsightsError(
            f"{action}: rate limited (HTTP 429) — 120 requests per user per site, refilled at "
            f"1 a second, shared across tokens.{wait}")
    if status == 503 and code == "model_unavailable":
        raise InsightsError(f"{action}: the AI model is busy or unavailable (HTTP 503). "
                            "Try again shortly.")
    raise InsightsError(f"{action} failed: HTTP {status}"
                        + (f" {code}" if code else "") + f" — {(message or body)[:400]}")


async def get(path: str, params: Any = None, target: Target | None = None) -> Any:
    """``GET {api_base}/{path}``. Read-only; the door every list call goes through.

    ``params`` is a dict or a list of pairs (see :func:`check_query`).
    """
    path = "/" + path.lstrip("/")
    try:
        async with _client(target) as client:
            resp = await client.get(path, params=params or None)
    except httpx.HTTPError as exc:
        raise InsightsError(f"Could not reach the Insights API: {exc}") from exc
    if resp.status_code != 200:
        raise_for_api_error(resp.status_code, resp.text, f"GET {path}",
                            workload=_is_workload(target),
                            retry_after=resp.headers.get("Retry-After", ""))
    try:
        return resp.json()
    except ValueError as exc:
        raise InsightsError("The Insights API answered 200 with a body that is not JSON.") from exc


async def list_resource(resource: str, pairs: list | None = None,
                        target: Target | None = None) -> dict:
    """One page of ``identities``, ``recommendations``, ``detections`` or ``paths``.

    The envelope is ``{items, next_page_token, total_size}``; ``total_size`` is null unless
    ``include_total_size=true`` was sent.
    """
    checked = check_query(resource, pairs or [])   # also refuses an unknown resource
    return await get(PATHS[resource], checked, target)


async def site_features(target: Target | None = None) -> Any:
    """``GET /v1/site/features`` — the features enabled on this site.

    Named by the reference's gating notes (a 403 ``feature_disabled`` means a feature is
    off here, and AI explanations need ``insights_ai``); its response shape was not read.
    """
    return await get("/v1/site/features", None, target)


def explain_body(kind: str, object_id: str) -> dict:
    """The request body: exactly ONE of the three ids, 32 lowercase hex. Pure."""
    if kind not in EXPLAIN_KINDS:
        raise InsightsError(f"kind must be one of {', '.join(EXPLAIN_KINDS)}; got {kind!r}")
    if not _ID.match(object_id or ""):
        raise InsightsError(f"{kind} must be a 32-character lowercase hex id; got {object_id!r}")
    return {kind: object_id}


async def stream_explanation(kind: str, object_id: str,
                             target: Target | None = None) -> AsyncIterator[bytes]:
    """The AI explanation as upstream NDJSON lines (``text`` events, then one ``end`` or
    ``error``), passed through untouched.

    Refuses BEFORE the first byte: a non-200 raises :class:`InsightsError` on the first
    ``__anext__``, so a caller can turn it into an HTTP error. An ``error`` event after the
    stream has started stays in-band, because the status line is already sent -- the API
    does the same (HTTP 200 with a ``type: error`` line).
    """
    body = explain_body(kind, object_id)
    try:
        async with _client(target) as client:
            async with client.stream("POST", "/v1/ai-explanations", json=body,
                                     headers={"Accept": "application/x-ndjson"}) as resp:
                if resp.status_code != 200:
                    text = (await resp.aread()).decode("utf-8", "replace")
                    raise_for_api_error(resp.status_code, text, "POST /v1/ai-explanations",
                                        workload=_is_workload(target),
                                        retry_after=resp.headers.get("Retry-After", ""))
                async for line in resp.aiter_lines():
                    if line.strip():
                        yield (line + "\n").encode("utf-8")
    except httpx.HTTPError as exc:
        raise InsightsError(f"Could not reach the Insights API: {exc}") from exc


async def test_connection() -> dict:
    """One ``GET /v1/identities?page_size=1&include_total_size=true``.

    Proves the site, the credential AND that Pathfinder accepts the identity for Insights;
    the token fetch alone (``bt_platform_identity.test_identity``) proves only that this
    container HAS one. ``total_size`` is the identity count, for free.
    """
    page = await list_resource("identities", [("page_size", 1), ("include_total_size", "true")])
    return {"ok": True, "auth_mode": auth_mode(), "base": api_base(),
            "identities": page.get("total_size") if isinstance(page, dict) else None}
