"""BeyondTrust Endpoint Privilege Management for Windows (EPM-W) Management API client.

Unlike EPM for Linux (``epml_service``) this is NOT the Pathfinder gateway and NOT a
Personal Access Token. The Management API lives on the customer's own EPM instance:

    https://<tenant>-services.pm.beyondtrustcloud.com/management-api/v3/...

and authenticates with OAuth 2.0 client credentials from an *API account* (Configuration →
Settings → API Settings in the EPM console):

    POST <instance>/oauth/connect/token        grant_type=client_credentials
    Authorization: Bearer <access_token>       expires_in 3600, scope urn:management:api

No PAT and no workload identity exist for it, so there is no install-wide mode here: the
only way to reach a site is a registry tenant of kind ``epmw`` (``Target`` below), and no
function in this module reads the install's own settings. A POV call that quietly fell back
to somewhere else would manage the wrong customer's endpoints, so there is nothing to fall
back to.

Slice 1 of ``docs/design/epm-windows.md`` is the read this module makes for Verify,
``GET /v3/About``. The Policy Editor write and the install play are later slices.

The access token is cached per process. That is a cost optimisation, not state anyone
relies on: ``gunicorn -w 2`` gives each worker its own copy, a miss costs one token call,
and a 401 drops the entry and fetches a fresh one. It is keyed on a digest of the secret
as well as the client id, so rotating the API account's secret cannot keep serving a token
the old one minted.
"""
import hashlib
import logging
import time
from dataclasses import dataclass, field

import httpx

logger = logging.getLogger(__name__)

API_PREFIX = "/management-api"
TOKEN_PATH = "/oauth/connect/token"

# Refetch this long before the token's own expiry so a call that starts a second before it
# lapses does not arrive with a dead one.
_EXPIRY_MARGIN = 60
_DEFAULT_LIFETIME = 3600
_TIMEOUT = 30.0

# (instance, client id, secret digest) -> (token, monotonic expiry)
_TOKENS: dict = {}


class EpmwError(Exception):
    """A refusal carrying the remedy, not just the cause."""


@dataclass(frozen=True)
class Target:
    """One customer's EPM-W instance and the API account that reaches it.

    Both credentials are ``repr=False``: this object is logged and put in tracebacks, and
    a client secret in either is a leak.
    """
    base: str
    client_id: str = field(repr=False)
    client_secret: str = field(repr=False)


def _instance_root(raw: str) -> str:
    """The instance host, with whatever an operator pasted after it taken off.

    The console shows the instance URL; people also paste the Swagger URL or the
    ``/management-api`` path. The token endpoint is on the host root, so trim back to it.
    """
    host = (raw or "").strip().rstrip("/")
    if not host:
        return ""
    if not host.lower().startswith("http"):
        host = f"https://{host}"
    for marker in (API_PREFIX, "/oauth", "/swagger"):
        cut = host.lower().find(marker)
        if cut > host.find("//") + 2:
            host = host[:cut]
    return host.rstrip("/")


def target_from_tenant(tenant) -> Target:
    """A :class:`Target` for a registry tenant of kind ``epmw``, or a refusal naming the field."""
    base = _instance_root(tenant.base_url)
    if not base:
        raise EpmwError(
            f"EPM for Windows tenant {tenant.name!r} has no instance URL. Add the one shown "
            "at the top of Configuration → Settings → API Settings in its EPM console.")
    if not tenant.client_id:
        raise EpmwError(
            f"EPM for Windows tenant {tenant.name!r} has no API account client id. Create an "
            "API account in that console (Configuration → Settings → API Settings).")
    if not tenant.secret:
        raise EpmwError(
            f"EPM for Windows tenant {tenant.name!r} has no API account client secret. It is "
            "shown once when the account is created; regenerate it there if it was lost.")
    return Target(base=base, client_id=tenant.client_id, client_secret=tenant.secret)


def _cache_key(target: Target) -> tuple:
    digest = hashlib.sha256(target.client_secret.encode()).hexdigest()[:16]
    return (target.base, target.client_id, digest)


def _error_text(resp: httpx.Response) -> str:
    """The server's own words for a refusal, bounded, never the request."""
    try:
        data = resp.json()
    except ValueError:
        return ""
    if isinstance(data, dict):
        for key in ("error_description", "error", "detail", "title", "message"):
            val = data.get(key)
            if isinstance(val, str) and val:
                return val[:200]
    return ""


async def _fetch_token(target: Target) -> tuple:
    """``(access_token, lifetime_seconds)`` from the instance's token endpoint."""
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        resp = await client.post(
            f"{target.base}{TOKEN_PATH}",
            data={"grant_type": "client_credentials",
                  "client_id": target.client_id,
                  "client_secret": target.client_secret},
            headers={"Accept": "application/json"})
    if resp.status_code in (400, 401):
        detail = _error_text(resp)
        raise EpmwError(
            "EPM for Windows refused the API account's client id or secret"
            + (f" ({detail})" if detail else "")
            + ". Check them under Configuration → Settings → API Settings; regenerating "
              "the secret there invalidates the old one at once.")
    if resp.status_code == 404:
        raise EpmwError(
            f"{target.base} has no token endpoint. The instance URL should be the host "
            "shown at the top of the API Settings page, with no path.")
    if resp.status_code != 200:
        raise EpmwError(f"EPM for Windows token request failed with HTTP {resp.status_code}.")
    try:
        body = resp.json()
        token = body["access_token"]
    except (ValueError, KeyError, TypeError):
        raise EpmwError("EPM for Windows answered the token request without an access token.") from None
    try:
        lifetime = int(body.get("expires_in") or _DEFAULT_LIFETIME)
    except (TypeError, ValueError):
        lifetime = _DEFAULT_LIFETIME
    return token, lifetime


async def get_token(target: Target, *, fresh: bool = False) -> str:
    """A bearer token for this target, from cache unless ``fresh`` or near expiry."""
    key = _cache_key(target)
    cached = _TOKENS.get(key)
    if cached and not fresh and cached[1] > time.monotonic():
        return cached[0]
    token, lifetime = await _fetch_token(target)
    _TOKENS[key] = (token, time.monotonic() + max(lifetime - _EXPIRY_MARGIN, 0))
    return token


def forget_token(target: Target) -> None:
    _TOKENS.pop(_cache_key(target), None)


def _raise_for_api_error(resp: httpx.Response, action: str) -> None:
    code = resp.status_code
    if 200 <= code < 300:
        return
    detail = _error_text(resp)
    suffix = f" ({detail})" if detail else ""
    if code == 401:
        raise EpmwError(f"EPM for Windows rejected the API account's token for {action}{suffix}.")
    if code == 403:
        raise EpmwError(
            f"The API account is not allowed to {action}{suffix}. Give it the permission "
            "group the call needs (Management for reads; Management and Policy Editor at "
            "Full Access for application changes) under Configuration → Settings → API Settings.")
    if code == 404:
        raise EpmwError(f"EPM for Windows has nothing at {action}{suffix}.")
    if code == 423:
        raise EpmwError(
            f"The policy is locked while someone has it open in the EPM console{suffix}. "
            "Close it there and retry.")
    if code == 429:
        wait = resp.headers.get("Retry-After", "")
        raise EpmwError(
            "EPM for Windows is rate limiting this API account (1,000 requests per 100 "
            "seconds)." + (f" Retry after {wait}s." if wait else " Retry shortly."))
    raise EpmwError(f"EPM for Windows answered HTTP {code} for {action}{suffix}.")


async def request(target: Target, method: str, path: str, *, params: dict | None = None,
                  json_body=None, action: str = "") -> httpx.Response:
    """One authenticated call. A 401 drops the cached token and retries once."""
    label = action or f"{method} {path}"
    url = f"{target.base}{API_PREFIX}{path}"
    resp = None
    for attempt in (0, 1):
        token = await get_token(target, fresh=attempt == 1)
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.request(
                method, url, params=params, json=json_body,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"})
        if resp.status_code != 401:
            break
        forget_token(target)
    _raise_for_api_error(resp, label)
    return resp


async def about(target: Target) -> dict:
    """``GET /v3/About``: a read that proves the instance, the account and the scope.

    Changes nothing, which is the bar ``bt_tenant_service.VERIFIABLE_KINDS`` sets. Its body
    shape was not confirmed against a live instance, so the caller reads it defensively.
    """
    resp = await request(target, "GET", "/v3/About", action="read the instance version")
    try:
        data = resp.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


# ── the read-only lists (slice 2) ─────────────────────────────────────────────

# What the POV tab shows of a computer or a policy. A whitelist, so a field the API adds
# later is not forwarded by accident. Matched case-insensitively because the response
# casing was not confirmed against a live instance (docs/design/epm-windows.md, "what we
# could not confirm"); a key that is absent is simply not shown.
COMPUTER_FIELDS = ("name", "hostName", "domain", "os", "adapterVersion", "agentVersion",
                   "status", "lastConnected", "policyName", "groupName")
POLICY_FIELDS = ("name", "description", "revision", "latestRevision", "lastModified",
                 "isAssigned")
LIST_LIMIT = 50


def _rows(data) -> list:
    """The list inside a response, whether it is bare or wrapped in a paging envelope."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("data", "items", "results", "computers", "policies"):
            if isinstance(data.get(key), list):
                return data[key]
    return []


def _pick(row: dict, fields: tuple) -> dict:
    lowered = {str(k).lower(): v for k, v in row.items()}
    return {f: lowered[f.lower()] for f in fields
            if f.lower() in lowered and isinstance(lowered[f.lower()], (str, int, float, bool, type(None)))}


async def _list(target: Target, path: str, fields: tuple, action: str) -> list:
    resp = await request(target, "GET", path, params={"pageSize": LIST_LIMIT, "pageNumber": 1},
                         action=action)
    try:
        data = resp.json()
    except ValueError:
        return []
    return [_pick(r, fields) for r in _rows(data)[:LIST_LIMIT] if isinstance(r, dict)]


async def list_computers(target: Target) -> list:
    """``GET /v3/Computers``: the endpoints enrolled on this instance. Read-only."""
    return await _list(target, "/v3/Computers", COMPUTER_FIELDS, "list the computers")


async def list_policies(target: Target) -> list:
    """``GET /v3/Policies``: the policies on this instance. Read-only."""
    return await _list(target, "/v3/Policies", POLICY_FIELDS, "list the policies")


# ── enrolling an agent (slice 3) ──────────────────────────────────────────────

# The MSI properties, in the order the console documents them. Property NAMES are the
# agent installer's; the VALUES come from the tenant, never from the request.
_ENROLL = (("TENANTID", "tenant_id"), ("INSTALLATIONID", "installation_id"),
           ("GROUPID", "group_id"))


def enrollment_arguments(tenant) -> tuple[str, str]:
    """``(msiexec arguments, installation key)`` for this tenant, or an :class:`EpmwError`
    naming what is missing.

    The key is returned beside the string so the caller can scrub it: the whole string is
    built here and bound to a play variable at bundle assembly, and neither is ever stored.
    ``/qn`` is appended; whether the agent MSI reboots or needs more switches has not been
    confirmed against a live instance (docs/design/epm-windows.md).
    """
    missing = [label for label, key in _ENROLL if not str(tenant.option(key) or "").strip()]
    if not (getattr(tenant, "install_key", "") or "").strip():
        missing.append("the installation key")
    if missing:
        raise EpmwError(
            f"this tenant is missing {', '.join(missing)}, which the agent installer needs. "
            f"Edit the EPM for Windows tenant under BeyondTrust tenants and fill them in "
            f"(the console shows them under the computer group's installation settings).")
    service = (str(tenant.option("service_uri") or "").strip()
               or _instance_root(tenant.base_url))
    parts = [f"{prop}={str(tenant.option(key)).strip()}" for prop, key in _ENROLL]
    parts.append(f"SERVICEURI={service}")
    key = tenant.install_key.strip()
    parts.append(f"INSTALLATIONKEY={key}")
    parts.append("/qn")
    return " ".join(parts), key


# ── the policy write (slice 4) ────────────────────────────────────────────────

# The application types the Policy Editor API can CREATE (the reference lists `ocx svc appx
# unin dll cont` as readable but not creatable). Closed, so a type the API would refuse is
# refused here with a sentence instead of a 400.
CREATABLE_TYPES = ("bat", "com", "cpl", "exe", "msc", "msi", "ps1", "reg", "rpsc", "rpss",
                   "unex", "wsh")
MAX_FIELD = 256            # the API's cap on a matcher value (DUPLICATE/INVALID otherwise)

# Request field -> matcher name. The matcher NAMES are the API's; the casing of the body
# was not confirmed (PascalCase in the reference's examples, lowercase in its schema), so
# it is built here in one place and pinned by a test rather than spelled at call sites.
_MATCHERS = (("file_name", "FileName"), ("sha256", "FileHashSHA256"),
             ("publisher", "Publisher"), ("product_name", "ProductName"),
             ("command_line", "CommandLine"))


def application_payload(app: dict) -> dict:
    """The application definition for ``Applications.Add``, from an allowlisted request.

    Refuses an unknown type, no matcher at all (an application that matches everything of
    its type would elevate far more than the operator named) and an over-long value.
    """
    kind = str(app.get("type") or "").strip().lower()
    if kind not in CREATABLE_TYPES:
        raise EpmwError(f"{kind or 'no type'!r} cannot be created through the API. "
                        f"Creatable types: {', '.join(CREATABLE_TYPES)}.")
    out = {"Type": kind}
    description = str(app.get("description") or "").strip()
    if description:
        out["Description"] = description[:MAX_FIELD]
    matched = 0
    for field_name, matcher in _MATCHERS:
        value = str(app.get(field_name) or "").strip()
        if not value:
            continue
        if len(value) > MAX_FIELD:
            raise EpmwError(f"{field_name} is longer than the API's {MAX_FIELD}-character limit.")
        out[matcher] = {"Disabled": False, "Value": value, "DoesNotMatch": False,
                        "MatchType": "Exact", "MatchCase": False}
        matched += 1
    if not matched:
        raise EpmwError("name at least one thing the application is matched by (file name, "
                        "SHA-256, publisher, product name or command line): an application "
                        "with no matcher would match everything of its type.")
    return out


async def add_application(target: Target, policy_id: str, application_group_id: str,
                          application: dict) -> dict:
    """``POST .../Policy/{policyId}/Windows/ApplicationGroups/Applications`` (Add one).

    Returns ``{"revision_id", "created"}``. Policy Editor writes need Management and Policy
    Editor at Full Access; a locked policy answers 423 (named by the error mapper).
    """
    body = {"ApplicationGroups": {"Edit": [
        {"Id": application_group_id, "Applications": {"Add": [application_payload(application)]}}]}}
    resp = await request(
        target, "POST",
        f"/PolicyEditor/v3/Policy/{policy_id}/Windows/ApplicationGroups/Applications",
        json_body=body, action="add the application to the policy")
    try:
        data = resp.json()
    except ValueError:
        data = {}
    data = data if isinstance(data, dict) else {}
    lowered = {str(k).lower(): v for k, v in data.items()}
    return {"revision_id": str(lowered.get("revisionid") or ""),
            "created": lowered.get("created") if isinstance(lowered.get("created"), list) else []}


async def assign_revision(target: Target, group_id: str, revision_id: str) -> str:
    """``POST /v3/Groups/{id}/AssignPolicyRevision`` with ``{"policyRevisionId": ...}``.

    The call answers a bare uuid string; whether it is the revision just assigned is not
    stated by the reference, so it is returned for the audit entry and not relied on.
    """
    resp = await request(target, "POST", f"/v3/Groups/{group_id}/AssignPolicyRevision",
                         json_body={"policyRevisionId": revision_id},
                         action="assign the policy revision to the computer group")
    try:
        data = resp.json()
    except ValueError:
        return ""
    return data if isinstance(data, str) else ""


async def list_application_groups(target: Target, policy_id: str) -> list:
    """``GET .../Policy/{policyId}/Windows/ApplicationGroups``: ``[{id, name}]``. Read-only."""
    resp = await request(
        target, "GET", f"/PolicyEditor/v3/Policy/{policy_id}/Windows/ApplicationGroups",
        action="list the policy's application groups")
    try:
        data = resp.json()
    except ValueError:
        return []
    out = []
    for row in _rows(data):
        if isinstance(row, dict):
            low = {str(k).lower(): v for k, v in row.items()}
            if low.get("id"):
                out.append({"id": str(low["id"]), "name": str(low.get("name") or "")})
    return out


async def list_computer_groups(target: Target) -> list:
    """``GET /v3/Groups``: ``[{id, name}]``. Read-only."""
    resp = await request(target, "GET", "/v3/Groups",
                         params={"pageSize": LIST_LIMIT, "pageNumber": 1},
                         action="list the computer groups")
    try:
        data = resp.json()
    except ValueError:
        return []
    out = []
    for row in _rows(data):
        if isinstance(row, dict):
            low = {str(k).lower(): v for k, v in row.items()}
            if low.get("id"):
                out.append({"id": str(low["id"]), "name": str(low.get("name") or "")})
    return out


# ── events (slice 5) ──────────────────────────────────────────────────────────

# `GET /v3/Events/search` takes dotted query names (TimePeriod.StartDate, Pagination.PageSize,
# ...) and returns Elastic-Common-Schema events whose BeyondTrust data sits under EPMWinMac.
# The reference does not list the OperatingSystem values; "Windows" is the obvious one and is
# UNCONFIRMED against a live instance, so it is a named constant, not a literal at the call.
EVENTS_OS = "Windows"
EVENTS_PAGE = 50                         # the reference caps a page at 200
MAX_EVENT_HOURS = 168                    # a week: the tab shows recent activity, not an export

# Where each shown column lives, first match wins. Paths are into the ECS event; the casing
# mix (ECS lowercase, EPMWinMac PascalCase) is the reference's own. Anything not found is
# simply blank, so a path that is wrong shows an empty cell and not an error.
_EVENT_COLUMNS = (
    ("time", (("@timestamp",),)),
    ("computer", (("host", "name"), ("host", "hostname"), ("agent", "name"))),
    ("event", (("EPMWinMac", "Event", "Type"), ("event", "action"))),
    ("action", (("EPMWinMac", "Event", "Action"),)),
    ("application", (("EPMWinMac", "Configuration", "Application", "Description"),
                     ("process", "name"), ("file", "name"))),
    ("user", (("EPMWinMac", "AuthorizingUser", "Name"), ("user", "name"))),
    ("workstyle", (("EPMWinMac", "Configuration", "Name"),)),
)


def _dig(obj, path: tuple):
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def event_row(event: dict) -> dict:
    """One shown row from one ECS event: scalars only, blanks where a path is absent."""
    row = {}
    for column, paths in _EVENT_COLUMNS:
        value = ""
        for path in paths:
            found = _dig(event, path)
            if isinstance(found, (str, int, float, bool)) and str(found).strip():
                value = str(found)[:MAX_FIELD]
                break
        row[column] = value
    return row


def event_window(hours: int, now=None) -> tuple[str, str]:
    """``(start, end)`` UTC ISO strings for the last ``hours`` (1..MAX_EVENT_HOURS)."""
    from datetime import datetime, timedelta, timezone
    hours = max(1, min(int(hours), MAX_EVENT_HOURS))
    end = now or datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    return (end - timedelta(hours=hours)).strftime(fmt), end.strftime(fmt)


async def search_events(target: Target, *, hours: int = 24) -> dict:
    """``GET /v3/Events/search`` for the last ``hours``: ``{"events": [...], "total"}``.

    Read-only. The reference marks the time window and OperatingSystem required and gives
    the paging names as ``Pagination.PageSize`` / ``Pagination.PageNumber``.
    """
    start, end = event_window(hours)
    resp = await request(
        target, "GET", "/v3/Events/search",
        params={"TimePeriod.StartDate": start, "TimePeriod.EndDate": end,
                "OperatingSystem": EVENTS_OS, "Pagination.PageSize": EVENTS_PAGE,
                "Pagination.PageNumber": 1},
        action="search the events")
    try:
        data = resp.json()
    except ValueError:
        return {"events": [], "total": 0}
    if not isinstance(data, dict):
        return {"events": [], "total": 0}
    raw_events = data.get("events")
    events: list = raw_events if isinstance(raw_events, list) else []
    total = data.get("totalRecordsReturned")
    return {"events": [event_row(e) for e in events[:EVENTS_PAGE] if isinstance(e, dict)],
            "total": total if isinstance(total, int) else len(events)}
