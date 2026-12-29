"""
BeyondTrust Password Safe public-API client (REST, httpx).

Complements btapi_service (which wraps the ps-cli binary for secret/credential
RETRIEVAL): ps-cli has no functional-account commands, so the cloud-database
feature talks to the Password Safe public API directly for the few writes it
needs. Reuses the same OAuth client the ps-cli integration is configured with:

  pscli_api_url       - Password Safe URL, e.g. https://tenant.ps.beyondtrustcloud.com
  pscli_client_id     - OAuth2 client-credentials pair
  pscli_client_secret

Tenant prerequisite: the OAuth client's linked BeyondInsight user needs
Password Safe API access plus account-management (functional accounts)
permission — without it these calls return 401/403 and callers log a warning
(everything here is best-effort from the caller's perspective).
"""
import asyncio
import logging

import httpx

logger = logging.getLogger(__name__)


class PSApiError(Exception):
    """Raised when a Password Safe API call fails."""


# Password Safe built-in platform name per dashboard engine, matched case-insensitively
# against GET Platforms. An engine missing here fails with "no Password Safe platform
# mapping" — which the legacy credential staging swallows as non-fatal, so a gap is
# silent: that is how every Oracle provision lost its functional account.
_PLATFORM_BY_ENGINE = {
    "postgres": "PostgreSQL",
    "mysql": "MySQL",
    "sqlserver": "SQL Server",
    "oracle": "Oracle",
    "mongodb": "MongoDB",
}


def _cfg(key: str) -> str:
    try:
        from . import config_service
        val = config_service.get(key)
        if val:
            return val
    except Exception:
        pass
    from ..config import settings
    return getattr(settings, key, "") or ""


def _uses_workload(tenant=None) -> bool:
    """Workload identity auth — only ever for this install's own Password Safe.

    A tenant override is a customer's site with its own trust, so it always keeps
    its client credentials. See services/bt_platform_identity.py.
    """
    if tenant:
        return False
    from . import bt_platform_identity
    return bt_platform_identity.uses_workload("ps")


def configured() -> bool:
    if _uses_workload():
        from . import bt_platform_identity
        return not bt_platform_identity.missing("ps")
    return all(_cfg(k) for k in ("pscli_api_url", "pscli_client_id", "pscli_client_secret"))


#: The config key holding the workgroup Password Safe reads are scoped to. Read through
#: this constant, not as a literal at each call: CodeQL takes ``.get("password...")`` for a
#: password, so every log line the workgroup NAME reached was flagged as leaking one.
WORKGROUP_KEY = "passwordsafe_workgroup"


def configured_workgroup() -> str:
    """The workgroup filter Password Safe reads are scoped to, or "" for all."""
    from . import config_service
    return (config_service.get(WORKGROUP_KEY) or "").strip()


# A per-call override of the Password Safe credentials, for callers that must not use the
# install's singletons. Keyed by the CONFIG names so a caller building one reads the same
# words it would have set in Settings — the same shape
# ``terraform_pra_service.TENANT_KEYS`` uses for PRA.
#
# It exists for the POV feature, where "which Password Safe tenant?" has as many answers as
# there are customers and the singleton is the wrong one by default.
TENANT_KEYS = ("pscli_api_url", "pscli_client_id", "pscli_client_secret")


def tenant_creds(api_url: str, client_id: str, client_secret: str) -> dict:
    """The override dict the functions below accept. A convenience, and one spelling."""
    return {"pscli_api_url": api_url, "pscli_client_id": client_id,
            "pscli_client_secret": client_secret}


def _tcfg(key: str, tenant=None) -> str:
    """One config read, from the tenant override when there is one.

    A **partial** override is refused rather than merged with the singleton: reading one
    customer's URL with another's client id is the silent cross-tenant mistake the whole
    registry exists to prevent, and it would present as an authentication error nobody can
    place.
    """
    if tenant:
        if not all(str(tenant.get(k) or "").strip() for k in TENANT_KEYS):
            raise PSApiError(
                "a Password Safe tenant override was supplied with only part of its "
                "credentials (URL, client id and client secret are all required). "
                "Refusing rather than falling back to the configured tenant.")
        return str(tenant.get(key) or "").strip()
    return _cfg(key)


def api_base(url: str) -> str:
    """Normalize a Password Safe URL to the public-API base. ps-cli configs store
    either the bare host or the full /BeyondTrust/api/public/v3 path, and the tenant
    registry's form asks for a hostname — accept all of them. ``""`` stays ``""``.

    Public and taking its URL as an argument because the REST client is no longer the
    only consumer: ``ps_resource_service`` hands the same value to the
    ``BeyondTrust/passwordsafe`` Terraform provider, which validates it before
    connecting and refuses a URL that is not https. Two copies of this rule would mean a
    tenant the dashboard can read from and Terraform cannot onboard against.
    """
    host = (url or "").strip().rstrip("/")
    if not host:
        return ""
    if not host.lower().startswith("http"):
        host = f"https://{host}"
    if "/beyondtrust/api/public/" not in host.lower():
        host = f"{host}/BeyondTrust/api/public/v3"
    return host


def _base_url(tenant=None) -> str:
    if _uses_workload(tenant):
        from . import bt_platform_identity
        try:
            return api_base(bt_platform_identity.api_url("ps"))
        except bt_platform_identity.IdentityError as exc:
            raise PSApiError(str(exc)) from exc
    host = api_base(_tcfg("pscli_api_url", tenant))
    if not host:
        raise PSApiError("pscli_api_url is not configured")
    return host


def _client(tenant=None) -> httpx.AsyncClient:
    # Trailing slash so relative paths join under .../public/v3/.
    return httpx.AsyncClient(
        base_url=f"{_base_url(tenant)}/",
        headers={"Accept": "application/json"},
        timeout=30.0,
    )


async def _sign_in(client: httpx.AsyncClient, tenant=None) -> None:
    """OAuth2 client credentials → Bearer token, then SignAppIn to establish
    the API session (cookie retained by the client).

    On workload identity auth the token step is replaced by the platform
    identity's bearer + ``X-BT-Service-Name``, and SignAppIn is still attempted,
    because a Password Safe API session normally needs it. **Unverified live:**
    if the gateway answers SignAppIn with 404/405, the bearer is taken as the
    whole session and that is logged once.
    """
    if _uses_workload(tenant):
        from . import bt_platform_identity
        try:
            client.headers.update(bt_platform_identity.headers("ps"))
        except bt_platform_identity.IdentityError as exc:
            raise PSApiError(str(exc)) from exc
        sign = await client.post("Auth/SignAppIn")
        if sign.status_code in (200, 201):
            return
        if sign.status_code in (404, 405):
            global _signappin_skip_logged
            if not _signappin_skip_logged:
                logger.info("Password Safe: SignAppIn answered %s on workload identity "
                            "auth; using the bearer token alone.", sign.status_code)
                _signappin_skip_logged = True
            return
        hint = (bt_platform_identity.rejection_hint("ps")
                if sign.status_code in (401, 403) else "")
        raise PSApiError(f"SignAppIn failed ({sign.status_code}){hint} "
                         f"{sign.text[:300]}")
    token_resp = await client.post(
        "Auth/Connect/Token",
        data={
            "grant_type": "client_credentials",
            "client_id": _tcfg("pscli_client_id", tenant),
            "client_secret": _tcfg("pscli_client_secret", tenant),
        },
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if token_resp.status_code != 200:
        raise PSApiError(
            f"OAuth token request failed ({token_resp.status_code}): {token_resp.text[:400]}")
    token = token_resp.json().get("access_token", "")
    if not token:
        raise PSApiError("OAuth token response contained no access_token")
    client.headers["Authorization"] = f"Bearer {token}"
    sign = await client.post("Auth/SignAppIn")
    if sign.status_code not in (200, 201):
        raise PSApiError(f"SignAppIn failed ({sign.status_code}): {sign.text[:400]}")


_signappin_skip_logged = False


async def _sign_out(client: httpx.AsyncClient) -> None:
    try:
        await client.post("Auth/Signout")
    except Exception:  # best-effort — session expires on its own
        pass


# ── inventory reads (paged) ───────────────────────────────────────────────────
#
# Everything above this line fetches one object, so it opens a client, signs in,
# does one call and signs out. An inventory read is the opposite shape: several
# collections, each of them paged, and repeating that dance per collection would
# be four Token + SignAppIn + Signout round trips for one modal open. So the
# helpers below take an already-signed-in client and the public entry point owns
# the session.

_PAGE_SIZE = 500
# 20 000 rows. A ceiling, not a target — it bounds a tenant that pages forever.
_MAX_PAGES = 40
# Inventory reads dwarf the single-object writes _client()'s 30s was sized for.
_LIST_TIMEOUT_S = 60.0


def _list_client(tenant=None) -> httpx.AsyncClient:
    """Like ``_client`` but with the inventory timeout, and tenant-aware for the same
    reason: a POV carries its own Password Safe tenant, and a paged read that could only
    reach the singleton would report the install's estate for a customer's POV."""
    return httpx.AsyncClient(
        base_url=f"{_base_url(tenant)}/",
        headers={"Accept": "application/json"},
        timeout=_LIST_TIMEOUT_S,
    )


def _page_items(resp: httpx.Response) -> list:
    """Rows out of a list response, accepting both shapes Password Safe returns:
    a bare JSON array, and the ``{"TotalCount": n, "Data": [...]}`` envelope."""
    try:
        body = resp.json()
    except ValueError:
        return []
    if isinstance(body, dict):
        body = body.get("Data") or body.get("data") or []
    return body if isinstance(body, list) else []


def _row_key(item: dict, id_keys):
    for key in id_keys:
        val = item.get(key)
        if val not in (None, ""):
            return str(val)
    return None


async def _get_all(client: httpx.AsyncClient, path: str) -> list:
    """One GET for a collection Password Safe does not page (Platforms, Workgroups)."""
    resp = await client.get(path)
    if resp.status_code != 200:
        raise PSApiError(f"GET {path} failed ({resp.status_code}): {resp.text[:400]}")
    return _page_items(resp)


async def _get_paged(client: httpx.AsyncClient, path: str, *, id_keys,
                     params: dict = None, max_items: int = 20000) -> list:
    """Walk a paged collection with ``limit``/``offset``.

    Three stop conditions, and all three are needed:

    1. a short page — the normal end;
    2. ``max_items`` — the caller's cap;
    3. **a page that contributes no new id.** Some deployments (and some proxies
       in front of them) ignore ``offset`` and re-serve page one. Without this the
       loop runs ``_MAX_PAGES`` times and hands back forty copies of the same rows,
       which downstream reads as a tenant with forty identical databases. Rows are
       appended only when their id is new, so even the page that trips this
       contributes nothing.

    ``_MAX_PAGES`` bounds the walk regardless — including the case where no row
    carries a recognisable id and condition 3 therefore cannot fire.
    """
    out = []
    seen = set()
    for page in range(_MAX_PAGES):
        query = dict(params or {})
        query.update({"limit": _PAGE_SIZE, "offset": page * _PAGE_SIZE})
        resp = await client.get(path, params=query)
        if resp.status_code != 200:
            raise PSApiError(f"GET {path} failed ({resp.status_code}): {resp.text[:400]}")
        items = _page_items(resp)
        if not items:
            break

        added = keyed = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            key = _row_key(item, id_keys)
            if key is not None:
                keyed += 1
                if key in seen:
                    continue
                seen.add(key)
            out.append(item)
            added += 1
            if len(out) >= max_items:
                return out[:max_items]

        if len(items) < _PAGE_SIZE:
            break
        if keyed and not added:
            logger.warning(
                "Password Safe %s returned no new rows at offset %d — the tenant "
                "appears to ignore offset; stopping after %d rows.",
                path, page * _PAGE_SIZE, len(out))
            break
    return out


async def _workgroup_id(client: httpx.AsyncClient, name_or_id: str) -> str:
    """In-session half of :func:`get_workgroup_id`, so a caller that already holds
    a signed-in client does not need a second session."""
    val = (name_or_id or "").strip()
    if not val:
        raise PSApiError("workgroup is not configured")
    if val.isdigit():
        return val
    for wg in await _get_all(client, "Workgroups"):
        if str(wg.get("Name") or "").strip().lower() == val.lower():
            wid = wg.get("ID") or wg.get("Id") or wg.get("OrganizationID")
            if wid is not None:
                return str(wid)
    raise PSApiError(f"workgroup {val!r} not found in Password Safe")


# ── configuration readiness ──────────────────────────────────────────────────
#
# What a POV's Password Safe tenant has been GIVEN, read back. The runbook a POV is driven
# from spends its first ninety minutes on setup steps 5b-11 in the Password Safe console,
# and almost none of that work can be created through the public API: password policies are
# read-only, access policies are read plus a Test, and discovery credentials, discovery
# scans, resource zones and directory queries have no documented endpoint at all. Smart
# Rules can be PROCESSED but only one narrow shape can be created.
#
# So this dashboard does not try to do that work. It answers the question an SE actually
# loses time to -- "did the customer's admin finish step 9?" -- which is a screen-share
# today and a panel afterwards.

# A collection read has THREE outcomes, not two, and the third is the point. A 404 means
# this tenant's API version does not serve the endpoint, which is a fact about Password
# Safe; anything else means the read failed, which is a fact about this credential or that
# request. Reporting the first as a failure sends an operator to check permissions they
# already have; reporting the second as "not available" hides a broken integration.
PROBE_OK = "ok"
PROBE_UNAVAILABLE = "unavailable"
PROBE_ERROR = "error"


async def _probe(client: httpx.AsyncClient, path: str, *, paged: bool = False,
                 id_keys=("ID",)) -> dict:
    """``{"state", "rows", "detail"}`` for one collection. Never raises."""
    try:
        rows = (await _get_paged(client, path, id_keys=id_keys) if paged
                else await _get_all(client, path))
        return {"state": PROBE_OK, "rows": rows, "detail": ""}
    except PSApiError as exc:
        text = str(exc)
        if "(404)" in text or "(405)" in text:
            return {"state": PROBE_UNAVAILABLE, "rows": [],
                    "detail": "this Password Safe version does not serve that endpoint"}
        if "(403)" in text or "(401)" in text:
            return {"state": PROBE_ERROR, "rows": [],
                    "detail": "the API identity is not permitted to read it"}
        # The exception is logged whole and never carried outward: it can quote a response
        # body, which is how a tenant's own data ends up on a dashboard page.
        logger.warning("Password Safe: reading %s failed", path, exc_info=True)
        return {"state": PROBE_ERROR, "rows": [],
                "detail": "the read failed; see the dashboard log"}
    except Exception:  # noqa: BLE001
        logger.warning("Password Safe: reading %s failed", path, exc_info=True)
        return {"state": PROBE_ERROR, "rows": [],
                "detail": "the read failed; see the dashboard log"}


# path -> (result key, paged?, id keys). Ordered as the runbook creates them, so somebody
# reading the panel walks the document rather than an alphabet.
_CONFIG_COLLECTIONS = (
    ("Workgroups", "workgroups", False, ("ID", "WorkgroupID")),
    ("AccessPolicies", "access_policies", False, ("AccessPolicyID", "ID")),
    # The v3 API serves password policies as PasswordRules. PasswordPolicies is kept as a
    # fallback (see _CONFIG_FALLBACKS) so the first 404 does not read as "no API".
    ("PasswordRules", "password_policies", False, ("PasswordRuleID", "ID")),
    ("FunctionalAccounts", "functional_accounts", False, ("FunctionalAccountID", "ID")),
    ("Directories", "directories", False, ("DirectoryID", "ID")),
    ("ManagedSystems", "managed_systems", True,
     ("ManagedSystemID", "SystemId", "SystemID")),
    ("UserGroups", "user_groups", True, ("GroupID", "ID")),
    ("SmartRules", "smart_rules", True, ("SmartRuleID", "ID")),
)

CONFIG_KEYS = tuple(key for _p, key, _g, _i in _CONFIG_COLLECTIONS)

# result key -> alternate path tried only when the primary answers 404/405.
_CONFIG_FALLBACKS = {"password_policies": "PasswordPolicies"}


async def read_config_inventory(tenant=None) -> dict:
    """Every collection the readiness panel needs, in ONE signed-in pass.

    Returns ``{"reachable", "detail", "<key>": {"state", "rows", "detail"}, ...}``. No
    collection is fatal — the panel's whole job is to say which of them answered, and one
    missing endpoint must not cost the seven that worked.

    Same session discipline as :func:`read_database_inventory`: one Token + SignAppIn +
    Signout for the whole pass, because doing it per collection would be eight of each for
    one button.
    """
    out = {}
    async with _list_client(tenant) as client:
        try:
            await _sign_in(client, tenant)
        except Exception:  # noqa: BLE001
            logger.warning("Password Safe: sign-in for the readiness read failed",
                           exc_info=True)
            return {"reachable": False,
                    "detail": "could not sign in to this POV's Password Safe tenant"}
        try:
            for path, key, paged, id_keys in _CONFIG_COLLECTIONS:
                out[key] = await _probe(client, path, paged=paged, id_keys=id_keys)
                alt = _CONFIG_FALLBACKS.get(key)
                if alt and out[key]["state"] == PROBE_UNAVAILABLE:
                    out[key] = await _probe(client, alt, paged=paged, id_keys=id_keys)
        finally:
            await _sign_out(client)
    out["reachable"] = True
    out["detail"] = ""
    return out


# How many objects may have their attributes read in one pass, and how many of those
# reads may be in flight at once. Attributes are a PER-OBJECT call, so without a cap one
# page load is one call per record in the tenant. The cap is applied after matching, so it
# bounds the objects actually on screen rather than the estate; 8-wide because Password
# Safe is one appliance and this is a background warm, not a race.
ATTR_MAX_FETCH = 200
_ATTR_CONCURRENCY = 8


async def _object_attributes(client, sem, kind_path: str, object_id: str) -> dict:
    """One object's attributes, through ``_probe`` so a 404 is a state and not a failure.

    The per-object attribute path is NOT in any table in the researched API docs
    (``docs/beyondtrust/password-safe.md``), so whether this Password Safe version serves
    it is genuinely unknown until it is called. ``_probe`` is what makes that safe to find
    out from a page load.
    """
    async with sem:
        return await _probe(client, f"{kind_path}/{object_id}/Attributes",
                            id_keys=("AttributeID", "ID"))


async def _assets_by_workgroup(client, workgroup_id=None) -> dict:
    """Every asset, gathered one workgroup at a time, in one ``_probe``-shaped envelope.

    There is no flat ``Assets`` collection — it 404s — so the fan-out is not an
    optimisation to undo later, it is the only way to read them. Bounded by the number of
    workgroups, which is an operator-scale number.

    A single workgroup that fails costs that workgroup, not the read: one unreadable
    workgroup in a tenant with six is a permissions gap worth reporting, not a reason to
    show nothing. The envelope is ``unavailable`` only when EVERY workgroup refused,
    because that is the case that means "this version does not serve assets".
    """
    if workgroup_id is not None:
        return await _probe(client, f"Workgroups/{workgroup_id}/Assets",
                            paged=True, id_keys=("AssetID", "ID"))

    try:
        workgroups = await _get_all(client, "Workgroups")
    except Exception:  # noqa: BLE001
        logger.warning("Password Safe: could not list workgroups for the asset read",
                       exc_info=True)
        return {"state": PROBE_ERROR, "rows": [],
                "detail": "the workgroup list could not be read"}

    rows, states, details = [], [], []
    for group in workgroups:
        gid = group.get("ID") or group.get("WorkgroupID") or group.get("OrganizationID")
        if gid in (None, ""):
            continue
        probe = await _probe(client, f"Workgroups/{gid}/Assets",
                             paged=True, id_keys=("AssetID", "ID"))
        states.append(probe["state"])
        if probe["state"] == PROBE_OK:
            rows.extend(probe["rows"])
        elif probe["detail"]:
            details.append(f"{group.get('Name') or gid}: {probe['detail']}")

    if not states:
        return {"state": PROBE_OK, "rows": [], "detail": ""}
    if all(st != PROBE_OK for st in states):
        # Every one refused the same way — report that rather than "no assets", which
        # would read as an empty tenant.
        return {"state": states[0], "rows": [], "detail": "; ".join(details[:3])}
    return {"state": PROBE_OK, "rows": rows, "detail": "; ".join(details[:3])}


async def read_attribute_inventory(*, workgroup: str = "", wanted=None,
                                   tenant=None) -> dict:
    """Assets, managed systems, and the attributes of the objects the caller asked for.

    Returns **raw** rows plus per-collection ``_probe`` envelopes — shaping and matching
    belong to ``ps_attribute_catalog``, which is pure, so the I/O half and the logic half
    stay testable apart. The same split ``read_database_inventory`` keeps.

    ``wanted`` is the set of ``"<kind>:<id>"`` refs whose attributes to read, which the
    caller derives by matching FIRST. That ordering is the whole performance story: an
    estate of 800 records and 60 inventory VMs does 60 attribute reads, not 800.
    Passing ``None`` reads none — a caller that has not matched yet gets the objects and
    can come back, rather than accidentally fetching the tenant.

    One signed-in pass for all of it, like ``read_config_inventory``: doing it per
    collection would be a Token + SignAppIn + Signout for each.
    """
    out = {"assets": {"state": PROBE_ERROR, "rows": [], "detail": ""},
           "managed_systems": {"state": PROBE_ERROR, "rows": [], "detail": ""},
           "attribute_types": {"state": PROBE_ERROR, "rows": [], "detail": ""},
           "attributes": {}, "truncated": False, "reachable": False, "detail": ""}

    async with _list_client(tenant) as client:
        try:
            await _sign_in(client, tenant)
        except Exception:  # noqa: BLE001
            # Logged whole, never carried outward — it can quote a tenant response body.
            logger.warning("Password Safe: sign-in for the attribute read failed",
                           exc_info=True)
            out["detail"] = "could not sign in to Password Safe"
            return out
        try:
            params = {}
            workgroup_id = None
            if (workgroup or "").strip():
                try:
                    workgroup_id = await _workgroup_id(client, workgroup)
                    params["workgroupID"] = workgroup_id
                except Exception:  # noqa: BLE001
                    logger.warning("Password Safe: workgroup %r did not resolve",
                                   workgroup, exc_info=True)

            # Assets are read PER WORKGROUP. Verified against a live tenant 2026-09-23:
            # `GET Assets` answers **404** — there is no flat collection — while
            # `GET Workgroups/{id}/Assets` answers 200. The researched capability table in
            # docs/beyondtrust/password-safe.md only ever listed the workgroup-scoped
            # POST, and the GET turns out to match it.
            out["assets"] = await _assets_by_workgroup(client, workgroup_id)
            out["managed_systems"] = await _probe(
                client, "ManagedSystems", paged=True,
                id_keys=("ManagedSystemID", "SystemId", "SystemID"))
            # The VOCABULARY — `Criticality`, `Business Unit`, `Geography`. An attribute
            # row carries only its AttributeTypeID, so without this every chip would show
            # the value with no idea what it is a value OF, which is also the half a
            # Smart Rule keys on. One unpaged call. (Live 2026-09-23: 200.)
            out["attribute_types"] = await _probe(client, "AttributeTypes",
                                                  id_keys=("AttributeTypeID", "ID"))

            # Re-applied client-side for the same reason read_database_inventory does it:
            # whether v3 honours workgroupID on a collection varies by version, and a
            # filter that silently does nothing is worse than one that costs bandwidth.
            if workgroup_id is not None:
                for key in ("assets", "managed_systems"):
                    out[key]["rows"] = [
                        r for r in out[key]["rows"]
                        if str(r.get("WorkgroupID") or r.get("WorkgroupId") or "")
                        == str(workgroup_id)]

            refs = sorted(wanted or ())
            if len(refs) > ATTR_MAX_FETCH:
                # Sorted, so the SAME objects are read each pass. A shuffling subset would
                # make chips appear and vanish between refreshes, which reads as a bug.
                refs = refs[:ATTR_MAX_FETCH]
                out["truncated"] = True

            sem = asyncio.Semaphore(_ATTR_CONCURRENCY)
            tasks = []
            for ref in refs:
                kind, _, object_id = str(ref).partition(":")
                if not object_id:
                    continue
                path = "Assets" if kind == "asset" else "ManagedSystems"
                tasks.append((ref, _object_attributes(client, sem, path, object_id)))
            if tasks:
                results = await asyncio.gather(*(t for _r, t in tasks))
                for (ref, _t), probe in zip(tasks, results):
                    # One object's 403 costs that object, never the other 199 — which is
                    # why each carries its own state rather than one flag for the batch.
                    out["attributes"][ref] = probe
        finally:
            await _sign_out(client)

    out["reachable"] = True
    return out


async def read_attribute_vocabulary(tenant=None) -> dict:
    """Every attribute TYPE and the values it offers, in one signed-in pass.

    Returns ``{"state", "types", "values_by_type", "detail"}`` raw — shaping is
    ``ps_attribute_catalog.build_vocabulary``.

    An attribute is not free text: a type owns a fixed set of values and assigning one
    means naming its ``AttributeID``. So this IS the editor's picker, and reading it is
    not optional the way a nice-to-have enrichment would be.

    One call per type. That is an operator-scale number (eight in the tenant this was
    built against) and it is the only way to get the values — there is no flat
    ``Attributes`` collection; it 404s.
    """
    out = {"state": PROBE_ERROR, "types": [], "values_by_type": {}, "detail": ""}
    async with _list_client(tenant) as client:
        try:
            await _sign_in(client, tenant)
        except Exception:  # noqa: BLE001
            logger.warning("Password Safe: sign-in for the vocabulary read failed",
                           exc_info=True)
            out["detail"] = "could not sign in to Password Safe"
            return out
        try:
            probe = await _probe(client, "AttributeTypes",
                                 id_keys=("AttributeTypeID", "ID"))
            out["state"], out["detail"] = probe["state"], probe["detail"]
            out["types"] = probe["rows"]
            for row in probe["rows"]:
                type_id = row.get("AttributeTypeID")
                if type_id in (None, ""):
                    continue
                values = await _probe(client, f"AttributeTypes/{type_id}/Attributes",
                                      id_keys=("AttributeID", "ID"))
                # A type whose values cannot be read contributes an empty list rather
                # than failing the whole vocabulary: seven usable pickers beat none.
                out["values_by_type"][str(type_id)] = values["rows"]
        finally:
            await _sign_out(client)
    return out


async def _set_object_attribute(collection: str, object_id, attribute_id, *,
                                assign: bool, tenant=None) -> None:
    """Assign or remove ONE attribute on ONE object. Raises :class:`PSApiError`.

    ``collection`` is the BeyondInsight collection the object lives in — ``Assets`` or
    ``ManagedSystems``. ``POST {collection}/{id}/Attributes/{attributeID}`` to assign,
    ``DELETE`` the same path to remove.

    Deliberately one object per call rather than a batch: there is no batch endpoint, and
    a caller that wants many gets a per-object outcome out of it, which is what lets a
    partial apply be reported honestly instead of as one failure.
    """
    try:
        oid = int(object_id)
        attr = int(attribute_id)
    except (TypeError, ValueError):
        raise PSApiError("an object id and an attribute id are numbers") from None

    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            path = f"{collection}/{oid}/Attributes/{attr}"
            resp = await (client.post(path) if assign else client.delete(path))
            if resp.status_code in (200, 201, 204):
                return
            if not assign and resp.status_code == 404:
                # A DELETE of something already absent answers 404, and that is not a
                # failure — the caller asked for it gone and it is gone. But a Password
                # Safe that does not serve this collection's attribute endpoint at all
                # answers 404 to exactly the same request, and calling THAT a success
                # would report a removal that never happened. One GET separates them:
                # the collection's attribute list answering is what proves the endpoint
                # family exists on this appliance.
                listing = await client.get(f"{collection}/{oid}/Attributes")
                if listing.status_code == 200:
                    return
                raise PSApiError(
                    f"Password Safe did not remove the attribute: it does not serve "
                    f"attributes on {collection} ({listing.status_code})")
            raise PSApiError(
                f"Password Safe refused the attribute change "
                f"({resp.status_code})")
        finally:
            await _sign_out(client)


async def set_asset_attribute(asset_id, attribute_id, *, assign: bool,
                              tenant=None) -> None:
    """One attribute on one ASSET — ``Assets/{assetID}/Attributes/{attributeID}``.

    The shape the capability table's "Attributes and attribute types — POST" refers to,
    and the one verified live against a tenant.
    """
    await _set_object_attribute("Assets", asset_id, attribute_id,
                                assign=assign, tenant=tenant)


async def set_managed_system_attribute(system_id, attribute_id, *, assign: bool,
                                       tenant=None) -> None:
    """One attribute on one MANAGED SYSTEM —
    ``ManagedSystems/{managedSystemID}/Attributes/{attributeID}``.

    The sibling of :func:`set_asset_attribute`, and the one that matters most here:
    everything this dashboard onboards into Password Safe lands as a managed system, so
    without this the inventory page could read a row's attributes and never change them.

    The READ half (``GET ManagedSystems/{id}/Attributes``) is verified; the write half is
    not, which is why :func:`_set_object_attribute` refuses to read a 404 on DELETE as a
    success without proving the endpoint family exists first.
    """
    await _set_object_attribute("ManagedSystems", system_id, attribute_id,
                                assign=assign, tenant=tenant)



class AttributeProbeError(PSApiError):
    """A step of :func:`ensure_managed_system_attribute` was refused. ``calls`` carries
    every call made up to and including the refusal, so the record of what this
    appliance answered survives the failure."""

    def __init__(self, message: str, calls: list):
        super().__init__(message)
        self.calls = calls


def _json_or_empty(resp):
    """A create's JSON body, or {} when it sent none (a 201 may carry no body)."""
    try:
        return resp.json()
    except ValueError:
        return {}


def _id_of(body, *keys):
    if isinstance(body, dict):
        for key in keys:
            if body.get(key) not in (None, ""):
                return body[key]
    return None


def _same(a, b) -> bool:
    return str(a or "").strip().lower() == str(b or "").strip().lower()


async def ensure_managed_system_attribute(system_id, type_name: str, value: str, *,
                                          tenant=None) -> dict:
    """Make ``type_name = value`` an attribute OF ONE MANAGED SYSTEM, creating the type
    and the value when the tenant has neither, and prove it by reading it back.

    Built for the SPIRE lab's attribute probe (``spire_lab_service.run_attr_probe``): the
    SPIFFE plugin takes its configuration from attributes, and whether the gateway hands
    them to a plugin action is the open question the probe exists to answer. Assigning one
    is the probe's SETUP, not a bet on the answer.

    Four of these calls have never been exercised against a tenant from here
    (``POST AttributeTypes``, ``POST AttributeTypes/{id}/Attributes``, and ``POST`` on
    ``ManagedSystems/{id}/Attributes/{id}``; see docs/beyondtrust/
    password-safe.md). So every call's method, path and status is returned in ``calls`` —
    and carried on :class:`AttributeProbeError` when one is refused — which is what turns
    the first live run into the evidence that settles them. A POST answering 200 is not
    taken as done: the read-back must show the attribute on the managed system.

    Returns ``{"type_id", "attribute_id", "created_type", "created_value", "assigned",
    "read_back", "calls"}``. Response bodies are never carried outward (they can quote
    tenant data); a refusal names the call and its status only.
    """
    try:
        sid = int(system_id)
    except (TypeError, ValueError):
        raise PSApiError("a managed system id is a number") from None
    type_name, value = (type_name or "").strip(), (value or "").strip()
    if not type_name or not value:
        raise PSApiError("an attribute type name and a value are both required")

    calls = []
    out = {"type_id": None, "attribute_id": None, "created_type": False,
           "created_value": False, "assigned": False, "read_back": False, "calls": calls}

    async def call(method: str, path: str, ok=(200, 201, 204), **kw):
        resp = await getattr(client, method.lower())(path, **kw)
        calls.append({"method": method, "path": path, "status": resp.status_code})
        if resp.status_code not in ok:
            raise AttributeProbeError(
                f"Password Safe answered {method} {path} with {resp.status_code}", calls)
        if method == "GET":
            return _page_items(resp)
        try:
            return resp.json() if resp.content else None
        except ValueError:
            return None

    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            types = await call("GET", "AttributeTypes", ok=(200,)) or []
            found = next((t for t in types if isinstance(t, dict)
                          and _same(t.get("Name"), type_name)), None)
            if found and found.get("IsReadOnly"):
                raise AttributeProbeError(
                    f"the attribute type {type_name!r} is read-only in this tenant", calls)
            if found:
                type_id = _id_of(found, "AttributeTypeID", "ID")
            else:
                body = await call("POST", "AttributeTypes", json={"Name": type_name})
                type_id = _id_of(body, "AttributeTypeID", "ID")
                out["created_type"] = True
            if type_id in (None, ""):
                raise AttributeProbeError(
                    f"Password Safe returned no id for the attribute type {type_name!r}",
                    calls)
            out["type_id"] = int(type_id)

            values = await call("GET", f"AttributeTypes/{int(type_id)}/Attributes",
                                ok=(200,)) or []
            have = next((v for v in values if isinstance(v, dict)
                         and (_same(v.get("ShortName"), value)
                              or _same(v.get("LongName"), value))), None)
            if have:
                attribute_id = _id_of(have, "AttributeID", "ID")
            else:
                body = await call("POST", f"AttributeTypes/{int(type_id)}/Attributes",
                                  json={"ShortName": value, "LongName": value})
                attribute_id = _id_of(body, "AttributeID", "ID")
                out["created_value"] = True
            if attribute_id in (None, ""):
                raise AttributeProbeError(
                    f"Password Safe returned no id for the value {value!r}", calls)
            out["attribute_id"] = int(attribute_id)

            await call("POST", f"ManagedSystems/{sid}/Attributes/{int(attribute_id)}")
            out["assigned"] = True
            current = await call("GET", f"ManagedSystems/{sid}/Attributes", ok=(200,)) or []
            out["read_back"] = any(
                isinstance(a, dict) and str(_id_of(a, "AttributeID", "ID")) == str(attribute_id)
                for a in current)
            if not out["read_back"]:
                raise AttributeProbeError(
                    f"the assignment answered success, but managed system {sid} does not "
                    f"list {type_name} = {value} when read back", calls)
            return out
        finally:
            await _sign_out(client)

async def process_smart_rule(rule_id, tenant=None, *, queue: bool = True) -> dict:
    """``POST SmartRules/{id}/Process`` — the one runbook action the API does expose.

    Use case 1 of the Password Safe POC runbook is "watch a Smart Rule onboard the
    discovered systems on its own", and use case 18 is that again after two guests and a
    batch of AD users appear. Neither needs a rule CREATED; both need one re-run, in front
    of a customer, repeatedly. This is that call.

    ``queue`` defaults true and is why this needs no job: Password Safe accepts the request
    and processes asynchronously, so the button returns at once and the rule's own
    ``LastProcessedDate`` is what says it finished. Processing synchronously would hold an
    HTTP request open for however long the estate takes.
    """
    try:
        rid = int(rule_id)
    except (TypeError, ValueError):
        raise PSApiError("a Smart Rule id is a number") from None
    if rid <= 0:
        raise PSApiError("a Smart Rule id is a positive number")

    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.post(f"SmartRules/{rid}/Process",
                                     params={"queue": "true" if queue else "false"})
            if resp.status_code not in (200, 201, 202, 204):
                raise PSApiError(
                    f"POST SmartRules/{rid}/Process failed ({resp.status_code}): "
                    f"{resp.text[:400]}")
            return {"smart_rule_id": rid, "queued": bool(queue)}
        finally:
            await _sign_out(client)


# Feature permissions the dashboard's Password Safe flows rely on, other than the one that
# lets the API identity grant the rest. Matched by NAME against GET Permissions, never by
# a hard-coded id, because ids differ between appliance versions. A name this tenant does
# not list comes back as ``unmatched`` and is left for the operator, rather than guessed at
# by prefix and granting the wrong feature. Add a name here when a flow needs one more.
BOOTSTRAP_FEATURE = "User Accounts Management"
REQUIRED_FEATURES = (
    "Password Safe Account Management",
    "Password Safe Domain Management",
    "Password Safe Policy Management",
    "Password Safe Role Management",
    "Password Safe System Management",
    "Smart Rule Management - Asset",
    "Smart Rule Management - Managed Account",
    "Smart Rule Management - Managed System",
)
_FULL_CONTROL = "full control"


def _norm(name) -> str:
    return " ".join(str(name or "").replace("–", "-").replace("—", "-")
                    .casefold().split())


async def grant_required_features(group, tenant=None) -> dict:
    """Give ``group`` every feature in ``REQUIRED_FEATURES`` at Full control.

    The operator grants the API identity's group ONE feature, *User Accounts Management*,
    and this does the rest through ``POST UserGroups/{id}/Permissions``. It is a write into
    a customer's tenant, so it only ever runs from an explicit button.

    **Unverified live:** that User Accounts Management is enough to grant features the
    identity does not hold itself, and that a group may edit its own permissions. Both
    answer 403 if not, and that is reported with the features still missing, so the manual
    list in the docs stays the fallback.

    Idempotent: a feature the group already holds at Full control is left alone, so a
    second press reports ``granted == []``.
    """
    wanted = str(group or "").strip()
    if not wanted:
        raise PSApiError("name the user group the API identity belongs to")
    async with _list_client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            groups = await _get_paged(client, "UserGroups", id_keys=("GroupID", "ID"))
            match = [g for g in groups if isinstance(g, dict) and (
                _norm(g.get("Name") or g.get("GroupName")) == _norm(wanted)
                or str(g.get("GroupID") or g.get("ID") or "") == wanted)]
            if not match:
                raise PSApiError(f"no user group named or numbered {wanted!r} was found")
            if len(match) > 1:
                raise PSApiError(f"{len(match)} user groups match {wanted!r}; use the id")
            gid = match[0].get("GroupID") or match[0].get("ID")
            gname = str(match[0].get("Name") or match[0].get("GroupName") or gid)

            catalog = {_norm(p.get("Name")): p.get("PermissionID")
                       for p in await _get_all(client, "Permissions")
                       if isinstance(p, dict) and p.get("PermissionID") is not None}
            full = next((a.get("AccessLevelID") for a in await _get_all(client, "AccessLevels")
                         if isinstance(a, dict) and _norm(a.get("Name")) == _FULL_CONTROL),
                        None)
            if full is None:
                raise PSApiError("this Password Safe does not list a Full control access level")

            held = {str(p.get("PermissionID")): p.get("AccessLevelID")
                    for p in await _get_all(client, f"UserGroups/{gid}/Permissions")
                    if isinstance(p, dict)}

            todo, already, unmatched = [], [], []
            for name in REQUIRED_FEATURES:
                pid = catalog.get(_norm(name))
                if pid is None:
                    unmatched.append(name)
                elif str(held.get(str(pid))) == str(full):
                    already.append(name)
                else:
                    todo.append((name, pid))

            granted, failed = [], ""
            if todo:
                resp = await client.post(
                    f"UserGroups/{gid}/Permissions",
                    json=[{"PermissionID": pid, "AccessLevelID": full} for _n, pid in todo])
                if resp.status_code in (200, 201, 204):
                    granted = [n for n, _p in todo]
                else:
                    failed = (f"POST UserGroups/{gid}/Permissions failed "
                              f"({resp.status_code}) {resp.text[:300]}")
            return {"group": gname, "group_id": gid, "granted": granted,
                    "already": already, "unmatched": unmatched,
                    "missing": [n for n, _p in todo] if failed else [],
                    "error": failed}
        finally:
            await _sign_out(client)


async def read_database_inventory(*, workgroup: str = "") -> dict:
    """Every collection the database import needs, in ONE signed-in pass.

    Returns the rows **raw** — ``{"platforms", "systems", "databases", "accounts",
    "workgroup_id", "warnings"}``. Shaping, filtering and sanitising belong to
    ``ps_database_catalog``, which is pure, so the I/O half and the logic half stay
    testable apart.

    Accounts come from the flat ``ManagedAccounts`` collection rather than
    per-system ``ManagedSystems/{id}/ManagedAccounts``. That collapses N calls into
    one paged call, and — the reason that matters — it returns the accounts this
    API identity can actually *request*. That is the same permission surface the
    run-time checkout uses, so a missing Requestor role or Smart Rule shows up as a
    greyed-out row at import time instead of a 4031/403 hours later on the first
    playbook run.

    ``Databases`` and ``ManagedAccounts`` each degrade to a warning: losing the
    first costs port/instance enrichment, losing the second makes every row
    ineligible with an actionable reason. Losing ``ManagedSystems`` is fatal —
    there is nothing to show.
    """
    warnings = []
    async with _list_client() as client:
        await _sign_in(client)
        try:
            platforms = await _get_all(client, "Platforms")

            params = {}
            workgroup_id = None
            if (workgroup or "").strip():
                workgroup_id = await _workgroup_id(client, workgroup)
                # Sent as a hint, and applied again below. Whether v3 honours
                # workgroupID on this collection varies by version, and a filter
                # that silently does nothing is worse than one that costs
                # bandwidth — so correctness does not depend on the tenant.
                params["workgroupID"] = workgroup_id

            systems = await _get_paged(
                client, "ManagedSystems", params=params,
                id_keys=("ManagedSystemID", "SystemId", "SystemID"))
            if workgroup_id is not None:
                systems = [s for s in systems
                           if str(s.get("WorkgroupID") or s.get("WorkgroupId") or "")
                           == str(workgroup_id)]

            try:
                databases = await _get_paged(
                    client, "Databases",
                    id_keys=("DatabaseID", "DatabaseId", "ID"))
            except PSApiError as exc:
                logger.warning("Password Safe Databases read failed: %s", exc)
                databases = []
                warnings.append(
                    "Could not read the Databases list from Password Safe — ports "
                    "and instance names fall back to platform defaults.")

            try:
                accounts = await _get_paged(
                    client, "ManagedAccounts",
                    id_keys=("ManagedAccountID", "AccountId", "AccountID"))
            except PSApiError as exc:
                logger.warning("Password Safe ManagedAccounts read failed: %s", exc)
                accounts = []
                warnings.append(
                    "Could not read the requestable accounts from Password Safe, so "
                    "nothing can be imported. The API identity needs the Requestor "
                    "role and an access policy granting View on a Smart Rule "
                    "containing the database accounts.")

            return {"platforms": platforms, "systems": systems,
                    "databases": databases, "accounts": accounts,
                    "workgroup_id": workgroup_id, "warnings": warnings}
        finally:
            await _sign_out(client)


async def read_directory_inventory() -> dict:
    """Every collection the directory import needs, in ONE signed-in pass.

    The directory twin of :func:`read_database_inventory`, and raw for the same reason:
    shaping belongs to the pure ``ps_directory_catalog``. ``Directories`` carries the
    domain name, port and SSL setting of a directory-type managed system; losing it
    degrades to a warning because the platform name alone still identifies the system.
    Losing ``ManagedSystems`` is fatal, and losing ``ManagedAccounts`` makes every row
    ineligible with a reason, exactly as the database read does.
    """
    warnings = []
    async with _list_client() as client:
        await _sign_in(client)
        try:
            platforms = await _get_all(client, "Platforms")
            systems = await _get_paged(
                client, "ManagedSystems",
                id_keys=("ManagedSystemID", "SystemId", "SystemID"))
            try:
                directories = await _get_all(client, "Directories")
            except PSApiError as exc:
                logger.warning("Password Safe Directories read failed: %s", exc)
                directories = []
                warnings.append(
                    "Could not read the Directories list from Password Safe, so domain "
                    "names, ports and SSL settings fall back to the managed system and "
                    "platform defaults.")
            try:
                accounts = await _get_paged(
                    client, "ManagedAccounts",
                    id_keys=("ManagedAccountID", "AccountId", "AccountID"))
            except PSApiError as exc:
                logger.warning("Password Safe ManagedAccounts read failed: %s", exc)
                accounts = []
                warnings.append(
                    "Could not read the requestable accounts from Password Safe, so "
                    "nothing can be imported. The API identity needs the Requestor "
                    "role and an access policy granting View on a Smart Rule "
                    "containing the directory accounts.")
            return {"platforms": platforms, "systems": systems,
                    "directories": directories, "accounts": accounts,
                    "warnings": warnings}
        finally:
            await _sign_out(client)


async def _platform_id_by_name(client: httpx.AsyncClient, platform_name: str) -> int:
    """Resolve a platform display name → PlatformID via GET Platforms. Used for
    both the built-in DB engines and the operator-installed custom plugins
    ("psql SSM Custom Plugin", "PRA Vault Username Password", …)."""
    resp = await client.get("Platforms")
    if resp.status_code != 200:
        raise PSApiError(f"GET Platforms failed ({resp.status_code}): {resp.text[:400]}")
    for p in resp.json():
        name = str(p.get("Name") or p.get("PlatformName") or "").strip()
        if name.lower() == platform_name.strip().lower():
            pid = p.get("PlatformID") or p.get("PlatformId") or p.get("ID")
            if pid is not None:
                return int(pid)
    raise PSApiError(f"platform {platform_name!r} not found in Password Safe")


async def _platform_id(client: httpx.AsyncClient, engine: str) -> int:
    platform_name = _PLATFORM_BY_ENGINE.get(engine)
    if not platform_name:
        raise PSApiError(f"no Password Safe platform mapping for engine {engine!r}")
    return await _platform_id_by_name(client, platform_name)


async def get_platform_id(name_or_id: str, tenant=None) -> int:
    """Resolve a Password Safe platform by display name → id (a numeric value is
    passed through). Public helper for the cloud-DB onboarding, which points at
    operator-installed custom-plugin platforms configured by name.

    ``tenant`` is the per-POV Password Safe tenant when there is one. It is not optional
    in the way it looks: a platform id is only meaningful inside the tenant it was read
    from, so resolving a name against the install's singleton and then using the id in a
    customer's tenant picks whatever platform happens to hold that number there.
    """
    val = (name_or_id or "").strip()
    if not val:
        raise PSApiError("platform name is empty")
    if val.isdigit():
        return int(val)
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            return await _platform_id_by_name(client, val)
        finally:
            await _sign_out(client)


async def _platform_name(client: httpx.AsyncClient, platform_id: int) -> str:
    """Reverse of _platform_id: PlatformID → display name. Best-effort — returns ""
    on any failure so a sanity-check lookup never blocks onboarding."""
    try:
        resp = await client.get("Platforms")
        if resp.status_code == 200:
            for p in resp.json():
                pid = p.get("PlatformID") or p.get("PlatformId") or p.get("ID")
                if pid is not None and int(pid) == int(platform_id):
                    return str(p.get("Name") or p.get("PlatformName") or "").strip()
    except Exception:  # noqa: BLE001
        pass
    return ""


async def get_functional_account(name: str, tenant=None) -> dict:
    """Resolve an EXISTING functional account by name →
    ``{id, platform_id, platform_name, account_name}``.

    The VM Password-Safe registration onboards a managed system against an
    operator-configured functional account (per cloud); the provider has no
    functional-account data source, so we read it over REST. The functional
    account's ``PlatformID`` also drives the managed system's ``platform_id``
    (and thus the management method); ``platform_name`` lets callers sanity-check it
    (e.g. SSM onboarding requires an "AWS Systems Manager" platform — guarding against
    a functional account from a different platform being configured by mistake).

    ``account_name`` is the account's own name in Password Safe, which for the GKE
    functional account IS the service-account email — i.e. the exact subject the
    Kubernetes rotator ClusterRoleBinding needs. Returning it here avoids a config key
    whose only job would be to repeat the functional account's name."""
    target = (name or "").strip()
    if not target:
        raise PSApiError("functional account name is empty")
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.get("FunctionalAccounts")
            if resp.status_code != 200:
                raise PSApiError(
                    f"GET FunctionalAccounts failed ({resp.status_code}): {resp.text[:400]}")
            # Accept a name or a numeric id; match AccountName (case-insensitive).
            for fa in resp.json():
                fa_id = fa.get("FunctionalAccountID") or fa.get("ID") or fa.get("Id")
                acct = str(fa.get("AccountName") or "").strip()
                if acct.lower() == target.lower() or str(fa_id) == target:
                    pid = fa.get("PlatformID") or fa.get("PlatformId")
                    if fa_id is None or pid is None:
                        break
                    return {"id": int(fa_id), "platform_id": int(pid),
                            "platform_name": await _platform_name(client, int(pid)),
                            "account_name": acct}
            raise PSApiError(f"functional account {target!r} not found in Password Safe")
        finally:
            await _sign_out(client)


async def get_workgroup_id(name_or_id: str, tenant=None) -> str:
    """Resolve a workgroup name → id (string). A numeric value is passed through
    unchanged (the managed_system_by_workgroup resource takes workgroup_id as a
    string)."""
    val = (name_or_id or "").strip()
    if not val:
        raise PSApiError("workgroup is not configured")
    if val.isdigit():
        return val
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            return await _workgroup_id(client, val)
        finally:
            await _sign_out(client)


async def change_managed_account_password(account_id: int, tenant=None) -> None:
    """Queue an immediate Password Safe credential change ("Change Password") for a
    managed account.

    Used right after SSM (AWS Systems Manager custom plugin) onboarding to mint the
    first SSH key over SSM — the plugin cannot set the initial private key at creation,
    so the key only materialises on a credential change. Auto-management would rotate it
    on schedule anyway, so the caller treats failure here as non-fatal.

    Endpoint: ``POST ManagedAccounts/{id}/Credentials/Change`` (public API v3, present
    across 21.x–24.x). The body is optional; ``Queue=false`` asks for an immediate change
    rather than queueing behind other pending change operations.
    Verify the exact shape against the tenant's API version during live testing.

    ``tenant`` targets a Password Safe other than the install's own, as the rest of this
    module's tenant-aware calls do. The POV wire-up passes its tenant to rotate an AWS
    Windows guest's Administrator straight after onboarding."""
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.post(
                f"ManagedAccounts/{int(account_id)}/Credentials/Change",
                json={"Queue": False},
            )
            if resp.status_code not in (200, 201, 202, 204):
                # The 400 body here is NOT an error string like every other body in this
                # module — it is the rotation plugin's own multi-line attempt log, and the
                # only place the real reason is ever stated (a denied API-server call, a
                # missing RBAC verb, a subject that matches nothing). The usual 400-char
                # bound cuts it off inside the preamble every single time: the header,
                # cluster, token mode and API-server URL alone spend ~380 characters, so
                # what survives is the part nobody needs. Cost of getting this wrong,
                # measured live: an EKS rotation failed on a missing access entry and the
                # message stopped at "Functional account ma", sending the operator to the
                # Password Safe console to read what the dashboard already had in hand.
                raise PSApiError(
                    f"POST ManagedAccounts/{account_id}/Credentials/Change failed "
                    f"({resp.status_code}): {resp.text[:4000]}")
        finally:
            await _sign_out(client)


# ── managed-account reads + synced accounts ───────────────────────────────────
#
# change_managed_account_password above asks Password Safe to MINT a credential.
# What follows reads an account's change state without touching the credential,
# and links one account to another so Password Safe keeps their credentials
# identical for us.
#
# The dashboard does NOT copy the Kubernetes ServiceAccount token into the PRA
# Vault account. Password Safe does, natively: SyncedAccounts makes the PRA Vault
# account a subscriber of the token account, and "the managed account and all of
# its subscribers always share an identical password". An earlier version of this
# feature polled LastChangeDate and pushed the value itself; that was rebuilding a
# primitive the product already has. See services/ps_k8s_token_service.py.
#
# One consequence worth keeping in mind: because a change to EITHER account
# re-rotates the pair, nothing here may ask Password Safe to rotate on release.
# _checkin below is the enforcement point.

# Which by-id read shape this tenant supports, remembered after the first probe.
# A per-process cache under `gunicorn -w 2` is fine here — it is a hint, not state:
# each process discovers the same answer independently and a wrong guess self-corrects.
_ACCOUNT_READ_SHAPE = ""  # "" unknown | "by_id" | "scan"


def _account_state(item: dict) -> dict:
    """One ManagedAccounts row → the fields callers need, key-shape tolerant.

    ``last_change_date`` is kept as the VERBATIM string. Callers compare it as an
    opaque value and must not parse it: tenants return both ``…123Z`` and
    ``…+00:00``, and a parse that fails either never fires (nothing ever syncs) or
    fires every pass (a checkout and a PRA write every interval, forever).

    ``platform_id`` is present in the request-scoped ``ManagedAccounts`` COLLECTION
    row and absent from the ``ManagedAccounts/{id}`` object — Password Safe hangs the
    PlatformID off the managed SYSTEM, and only the collection denormalises it back
    onto the account. So it is "" on a by-id read of a real tenant, and a caller that
    needs the platform must resolve it through ``system_id`` (see
    ``_platform_id_for_account``). Left in place rather than dropped because the scan
    shape does return it, and one fewer round trip is worth having."""
    return {
        "account_id": _row_key(item, ("ManagedAccountID", "ManagedAccountId",
                                      "AccountId", "AccountID", "ID")),
        "account_name": str(item.get("AccountName") or "").strip(),
        "system_id": _row_key(item, ("ManagedSystemID", "ManagedSystemId",
                                     "SystemId", "SystemID")),
        "platform_id": _row_key(item, ("PlatformID", "PlatformId")),
        "last_change_date": str(item.get("LastChangeDate")
                                or item.get("lastChangeDate") or ""),
        "next_change_date": str(item.get("NextChangeDate")
                                or item.get("nextChangeDate") or ""),
    }


async def _managed_account(client: httpx.AsyncClient, account_id: int) -> dict:
    """One managed account's state, or ``{}`` when the account does not exist.

    Two read shapes exist across versions: ``GET ManagedAccounts/{id}`` on some
    builds, only the collection on others (where ManagedAccounts is request-scoped).
    Probe by id, fall back to filtering the paged collection — the read this repo has
    already proven against a live tenant — and remember which worked.

    ``{}`` means genuinely absent: by-id said no AND the account is not in the
    collection. A caller must not treat that as a transport failure, and must not
    treat a transport failure as absence."""
    global _ACCOUNT_READ_SHAPE
    aid = int(account_id)

    if _ACCOUNT_READ_SHAPE != "scan":
        resp = await client.get(f"ManagedAccounts/{aid}")
        if resp.status_code == 200:
            _ACCOUNT_READ_SHAPE = "by_id"
            body = resp.json()
            return _account_state(body) if isinstance(body, dict) else {}
        if resp.status_code not in (400, 404, 405):
            raise PSApiError(
                f"GET ManagedAccounts/{aid} failed ({resp.status_code}): {resp.text[:400]}")
        # 400/404/405 is either "no such account" or "no such route" — the scan below
        # distinguishes them, and only a scan miss is real absence.
        _ACCOUNT_READ_SHAPE = "scan"

    rows = await _get_paged(
        client, "ManagedAccounts",
        id_keys=("ManagedAccountID", "ManagedAccountId", "AccountId", "AccountID"))
    for item in rows:
        state = _account_state(item)
        if state["account_id"] and int(state["account_id"]) == aid:
            return state
    return {}


async def _system_platform_id(client: httpx.AsyncClient, system_id: int) -> int:
    """The ``PlatformID`` of one managed SYSTEM, or 0 when it cannot be read.

    Two read shapes again, and for the same reason as ``_managed_account``: by id
    where the route exists, else the paged collection this repo has already proven
    against a live tenant (``read_database_inventory`` joins accounts to systems
    exactly this way, and reads the platform off the SYSTEM row).

    Returns 0 rather than raising — the one caller fails closed on 0 with a message
    that names this read, which is more useful than a transport error surfacing as an
    apparent platform mismatch."""
    sid = int(system_id or 0)
    if not sid:
        return 0
    try:
        resp = await client.get(f"ManagedSystems/{sid}")
        if resp.status_code == 200:
            body = resp.json()
            if isinstance(body, dict):
                return int(_row_key(body, ("PlatformID", "PlatformId")) or 0)
        rows = await _get_paged(
            client, "ManagedSystems",
            id_keys=("ManagedSystemID", "ManagedSystemId", "SystemId", "SystemID"))
        for item in rows:
            key = _row_key(item, ("ManagedSystemID", "ManagedSystemId",
                                  "SystemId", "SystemID"))
            if key is not None and str(key) == str(sid):
                return int(_row_key(item, ("PlatformID", "PlatformId")) or 0)
    except Exception as exc:  # noqa: BLE001 — advisory lookup; 0 fails the guard closed
        logger.warning("Password Safe: could not read the platform of managed system "
                       "%s: %s", sid, exc)
    return 0


async def _platform_id_for_account(client: httpx.AsyncClient, state: dict) -> int:
    """The PlatformID behind one ``_account_state``, or 0.

    The account row carries it only in the collection shape (see ``_account_state``),
    so fall back to the owning managed system. Without this fallback a platform guard
    on a by-id tenant reads "" for EVERY account and refuses every link — which is
    exactly how the OT cell deploy failed at 97% with "platform '(unknown)'"."""
    try:
        pid = int(state.get("platform_id") or 0)
    except (TypeError, ValueError):
        pid = 0
    if pid:
        return pid
    return await _system_platform_id(client, int(state.get("system_id") or 0))


async def _system_id_for(client: httpx.AsyncClient, account_id: int) -> int:
    """The managed SYSTEM that owns this account, or 0 when it cannot be read.

    Best-effort on purpose: this only fills in a field, so a read that fails must not
    turn a checkout that would have worked into an error. A 0 reaches the request body
    and the refusal below says the id was unresolved."""
    try:
        return int((await _managed_account(client, int(account_id))).get("system_id") or 0)
    except Exception as exc:  # noqa: BLE001
        logger.debug("could not resolve the managed system for an account: %s", exc)
        return 0


async def _checkout(client: httpx.AsyncClient, account_id: int, *,
                    duration_min: int, reason: str, system_id: int = 0) -> tuple:
    """``(request_id, credential)`` for one managed account.

    ``SystemID`` is a REQUIRED field on ``POST Requests`` and Password Safe authorises
    the *pair*: the account has to be requestable **on that system**. This used to send
    a hard-coded 0, which no managed system owns, so every call 403'd with 4031 — the
    same code an ungranted Requestor role returns, which is why the tenant-side grant
    looked like the cause and fixing it changed nothing. ``btapi_service`` never had the
    bug: the ps-cli path passes ``-s-id``.

    Callers that already hold the id (the k8s registration stores it) pass it in;
    otherwise it is read from the account, which costs one round trip on a path that
    runs once per tunnel provision.

    ``ConflictOption=reuse`` returns an existing active request instead of a 409 —
    the same reason btapi_service passes ``-c-op reuse``, where a 409 body was once
    mis-parsed as a request id. It is also what keeps two passes racing the same
    cluster from failing each other.

    The refusal carries Password Safe's own body because the numeric code in it is the
    only thing that separates the causes: 4031 is the tenant-side grant (or a
    system/account pair that does not match), 4034 an unapproved request, 4035 the
    concurrent-request cap. Naming one of them unconditionally, as this did, turns a
    two-minute fix into an afternoon spent re-granting a role that was never missing."""
    try:
        sid = int(system_id or 0)
    except (TypeError, ValueError):
        sid = 0
    if not sid:
        sid = await _system_id_for(client, account_id)
    resp = await client.post("Requests", json={
        "AccessType": "View", "SystemID": sid, "AccountID": int(account_id),
        "DurationMinutes": int(duration_min), "Reason": reason,
        "ConflictOption": "reuse"})
    if resp.status_code not in (200, 201):
        raise PSApiError(
            f"Password Safe refused the credential request for account {int(account_id)} on "
            f"managed system {sid or 'UNRESOLVED (the account could not be read)'} "
            f"({resp.status_code}): {resp.text[:400]} — the code in that body says which "
            f"cause it is. 4031: the API identity needs the Requestor role and an access "
            f"policy granting View on a Smart Rule containing this account (there is no "
            f"Smart Rule API — an out-of-band prerequisite, see "
            f"docs/beyondtrust/password-safe.md), OR the account is not API-enabled, OR it "
            f"is not requestable on that system. 4034: awaiting approval. 4035: the "
            f"account's concurrent-request cap.")
    body = resp.json()
    request_id = body if isinstance(body, int) else (
        body.get("RequestID") or body.get("RequestId") or body.get("id"))
    if not request_id:
        raise PSApiError("Password Safe returned no request id for the credential request")

    got = await client.get(f"Credentials/{int(request_id)}")
    if got.status_code != 200:
        # Check the request back in before giving up. It was created a line ago and is
        # unusable, but leaving it open held the account's concurrent-request slot for the
        # whole DurationMinutes — so a pending-approval account would trip 4035 on the
        # next attempt and report a cap problem instead of the approval it was waiting on.
        await _checkin(client, int(request_id))
        raise PSApiError(
            f"Password Safe would not release the credential ({got.status_code}) — the "
            f"request may be awaiting approval, or the access policy may not auto-release.")
    credential = got.json()
    if isinstance(credential, dict):
        credential = credential.get("Credentials") or credential.get("Password") or ""
    return int(request_id), str(credential)


async def _checkin(client: httpx.AsyncClient, request_id: int,
                   reason: str = "k8s ServiceAccount token read complete") -> None:
    """Release the request. Best-effort — it expires on its own duration anyway.

    Plain ``Checkin`` ONLY — never the rotate-on-release variant that
    btapi_service.rotate_ps_request_on_checkin flags. Under synced accounts this matters
    more than it used to, not less: a credential change on EITHER member of a synced pair
    re-rotates both, so rotate-on-release here would rotate the real cluster token every
    time the tunnel reads it, with a dead-credential window each time. A static test
    asserts that endpoint is named nowhere in this module."""
    try:
        await client.put(f"Requests/{int(request_id)}/Checkin",
                         json={"Reason": reason})
    except Exception:  # noqa: BLE001 — never log the request id (CodeQL taints it)
        logger.debug("Password Safe credential check-in was refused")


def _platform_matches(actual: str, expected: str) -> bool:
    """Every word of the configured platform name appears in the tenant's.

    Same tolerance as ps_vm_hook._platform_name_ok and for the same reason — a
    Password Safe admin can rename an imported plugin platform, and "Azure VM SSH
    Rotation" once became "Azure Waagent VM SSH Rotation" overnight and silently
    switched onboarding off. Duplicated rather than imported because ps_vm_hook
    imports this module."""
    have = (actual or "").strip().lower()
    want = [w for w in (expected or "").strip().lower().split() if w]
    return bool(have) and bool(want) and all(w in have for w in want)


def _looks_like_sa_token(value: str) -> bool:
    """A Kubernetes ServiceAccount token is a JWT in both LongLived and Bound mode:
    three dot-separated segments, no whitespace.

    This guards the one failure that would put a secret-shaped non-secret into PRA's
    vault: Password Safe can return a soft-failure STRING in the credential position
    ("It was not possible to get a credential for Request ID: 5" — the case
    btapi_service already learned to catch), and provisioning the tunnel with that
    breaks the tunnel while reporting success."""
    return (bool(value) and len(value) >= 40 and value.count(".") == 2
            and not any(c.isspace() for c in value))


async def get_managed_account_states(account_ids: list) -> dict:
    """``{account_id: state}`` for several accounts in ONE signed-in session.

    A credential-free read: it reports LastChangeDate and existence without a request or
    a checkout. Per-account helpers each own a session (Token + SignAppIn + Signout),
    which over N accounts would be 3N round trips — hence the inventory-read shape.

    An account that does not exist maps to ``{}``; the whole call raises on a
    transport or auth failure, because "Password Safe is down" must not look like
    "every account was deleted"."""
    wanted = [int(a) for a in account_ids if str(a or "").strip()]
    if not wanted:
        return {}
    out: dict = {}
    async with _list_client() as client:
        await _sign_in(client)
        try:
            for aid in wanted:
                out[str(aid)] = await _managed_account(client, aid)
        finally:
            await _sign_out(client)
    return out


async def request_cycle(tenant, accounts: list, *, reason: str,
                        duration_min: int = 5) -> list:
    """One request → release → check-in per ``(account_id, system_id)``, in ONE session.

    What a person does when they check a credential out in the Password Safe UI, so the
    tenant's request history and release audit show real activity for a demo. Written for
    ``services/pov_seed``; nothing else should need it.

    **The credential is discarded the moment it is read.** It is fetched because a release
    is what Password Safe audits, and it is never returned, logged or stored. Check-in is
    the plain ``Checkin`` -- the same rule as :func:`_checkin`: a rotate-on-release here
    would rotate the customer's credentials as a side effect of making a demo look busy.

    Returns ``[{"account_id", "ok", "detail"}]``; one refusal does not stop the others.
    """
    out = []
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            for account_id, system_id in accounts:
                try:
                    request_id, credential = await _checkout(
                        client, int(account_id), duration_min=duration_min,
                        reason=reason, system_id=int(system_id or 0))
                    del credential
                    await _checkin(client, request_id, reason=reason)
                    out.append({"account_id": str(account_id), "ok": True, "detail": ""})
                except PSApiError as exc:
                    out.append({"account_id": str(account_id), "ok": False,
                                "detail": str(exc)[:300]})
        finally:
            await _sign_out(client)
    return out


async def checkout_credential(account_id: int, *, duration_min: int = 15,
                              reason: str = "", system_id: int = 0) -> str:
    """Check one managed account's credential out and RETURN it.

    The only function here that hands a plaintext credential back, and it exists for one
    reason: the PRA Vault token account is provisioned by Terraform, so the tunnel
    registration has to hold the value long enough to pass it as a sensitive ``TF_VAR``.
    Nothing else should call it. Keeping the pair in step afterwards needs no checkout at
    all — that is Password Safe's job now (``link_synced_account``).

    ``system_id`` is the managed system that owns the account — required by the request
    API (see ``_checkout``). Pass it when the caller already knows it; it is read from
    the account when omitted.

    Callers must not log it, must not put it in a job result, and must not let it reach
    Terraform state unscrubbed (terraform_pra_service._scrub_tf_state redacts ``token``
    fail-closed, which is what makes the tunnel path safe)."""
    async with _client() as client:
        await _sign_in(client)
        try:
            request_id, credential = await _checkout(
                client, int(account_id), duration_min=duration_min, system_id=system_id,
                reason=reason or "k8s ServiceAccount token read for PRA Vault")
            try:
                if not _looks_like_sa_token(credential):
                    raise PSApiError(
                        f"Password Safe returned a value that is not a ServiceAccount token "
                        f"({len(credential)} chars) — check that account {account_id} is "
                        f"managed by the 'Kubernetes Service Account Token' plugin.")
                return credential
            finally:
                await _checkin(client, request_id)
        finally:
            await _sign_out(client)


_SYNC_GRANT_HINT = (
    "The API identity needs Password Safe Account Management (Full control). If it already "
    "has that, try Role Management (Read/Write) — `ps-cli synced-accounts` documents the "
    "grant that way, which looks like an error in its help but has not been ruled out.")


async def _synced_accounts(client: httpx.AsyncClient, parent_id: int) -> list:
    """``GET ManagedAccounts/{id}/SyncedAccounts`` → the subscriber rows.

    Read-only (needs only *Read*), so this is the cheap way to confirm a link without
    touching a credential."""
    resp = await client.get(f"ManagedAccounts/{int(parent_id)}/SyncedAccounts")
    if resp.status_code == 404:
        return []
    if resp.status_code != 200:
        raise PSApiError(
            f"GET ManagedAccounts/{parent_id}/SyncedAccounts failed "
            f"({resp.status_code}): {resp.text[:400]}")
    body = resp.json()
    return [_account_state(item) for item in body if isinstance(item, dict)] \
        if isinstance(body, list) else []


async def link_synced_account(*, parent_account_id: int, synced_account_id: int,
                              expect_subscriber_platform: str = "") -> dict:
    """Make ``synced`` a subscriber of ``parent``, so Password Safe keeps them identical.

    ``POST ManagedAccounts/{id}/SyncedAccounts/{syncedAccountID}``. From then on Password
    Safe owns the sync — a credential change on the parent propagates to every
    subscriber — which is what replaces the LastChangeDate poll-and-push this module used
    to do.

    **Direction is the one thing to get right, and the API will not catch it.** Both path
    segments are plain managed-account ids, so a swapped pair links happily and then syncs
    backwards, pushing the PRA Vault account's value onto the cluster's token account.
    ``{id}`` is the PARENT ("cannot be a Synced Account"); ``{syncedAccountID}`` is the
    subordinate ("cannot be a parent Managed Account"). ps-cli names the same two
    ``-ma-id`` and ``-sa-id``.

    ``expect_subscriber_platform`` fails the call CLOSED when the subordinate is not on
    that platform — linking the parent's credential (a Kubernetes bearer token here, a
    cell's admin password on the OT path) to an account managed by some other plugin is
    the one failure that puts a secret somewhere it does not belong, so an ambiguous
    target is refused rather than guessed at. The subordinate's platform costs a second
    read: it lives on the managed SYSTEM, not on a by-id account row.

    Returns ``{"linked": True, "confirmed": bool}``. The confirm is a re-read of the
    subscriber list in the same session: a 200 on a POST that did not actually take is
    the one silent failure worth one extra round trip."""
    parent = int(parent_account_id)
    sub = int(synced_account_id)
    if parent == sub:
        raise PSApiError(
            f"refusing to sync managed account {parent} to itself — the parent and the "
            f"subscriber must be different accounts")

    async with _client() as client:
        await _sign_in(client)
        try:
            if expect_subscriber_platform:
                target = await _managed_account(client, sub)
                if not target:
                    raise PSApiError(
                        f"Password Safe managed account {sub} (the PRA Vault Token account) "
                        f"does not exist — re-register the cluster or clear the binding.")
                pid = await _platform_id_for_account(client, target)
                pname = await _platform_name(client, pid) if pid else ""
                if not pname:
                    # UNRESOLVED, not mismatched. Still fails closed, but says so:
                    # the two have different remedies and reporting the first as the
                    # second sends the operator to re-check a platform that is right.
                    raise PSApiError(
                        f"could not read the platform of managed account {sub} "
                        f"(managed system {target.get('system_id') or '?'}) — the API "
                        f"identity needs Read on that managed system. Refusing the sync "
                        f"rather than guess at an unknown plugin.")
                if not _platform_matches(pname, expect_subscriber_platform):
                    raise PSApiError(
                        f"managed account {sub} is on platform {pname!r}, not a "
                        f"{expect_subscriber_platform!r} platform — refusing to sync "
                        f"the parent's credential to it.")

            resp = await client.post(
                f"ManagedAccounts/{parent}/SyncedAccounts/{sub}")
            if resp.status_code not in (200, 201, 204):
                raise PSApiError(
                    f"POST ManagedAccounts/{parent}/SyncedAccounts/{sub} failed "
                    f"({resp.status_code}): {resp.text[:400]}. {_SYNC_GRANT_HINT}")

            confirmed = any(
                str(row.get("account_id") or "") == str(sub)
                for row in await _synced_accounts(client, parent))
        finally:
            await _sign_out(client)
    return {"linked": True, "confirmed": confirmed}


async def unlink_synced_account(*, parent_account_id: int, synced_account_id: int) -> bool:
    """``DELETE ManagedAccounts/{id}/SyncedAccounts/{syncedAccountID}``.

    Tolerant of 404: deregistration runs this before off-boarding either account, and a
    link that is already gone is the desired end state, not an error."""
    parent = int(parent_account_id)
    sub = int(synced_account_id)
    async with _client() as client:
        await _sign_in(client)
        try:
            resp = await client.delete(
                f"ManagedAccounts/{parent}/SyncedAccounts/{sub}")
            if resp.status_code == 404:
                return False
            if resp.status_code not in (200, 201, 204):
                raise PSApiError(
                    f"DELETE ManagedAccounts/{parent}/SyncedAccounts/{sub} failed "
                    f"({resp.status_code}): {resp.text[:400]}. {_SYNC_GRANT_HINT}")
            return True
        finally:
            await _sign_out(client)


async def synced_account_status(*, parent_account_id: int,
                                synced_account_id: int) -> dict:
    """Whether the pair is still linked, plus both change dates — one signed-in session.

    This is what the operator-facing status reads, deliberately live rather than cached:
    an admin can unlink in the Password Safe console at any time, and a dashboard that
    kept asserting "linked" from its own registration record would be reporting a claim
    about the past. Change dates are returned VERBATIM (see ``_account_state``) and are
    for display only — nothing branches on them any more."""
    parent = int(parent_account_id)
    sub = int(synced_account_id)
    async with _client() as client:
        await _sign_in(client)
        try:
            src = await _managed_account(client, parent)
            rows = await _synced_accounts(client, parent)
            match = next((r for r in rows
                          if str(r.get("account_id") or "") == str(sub)), {})
            return {
                "linked": bool(match),
                "parent_exists": bool(src),
                "parent_last_change": src.get("last_change_date") or "",
                "parent_next_change": src.get("next_change_date") or "",
                "subscriber_last_change": match.get("last_change_date") or "",
                "subscriber_count": len(rows),
            }
        finally:
            await _sign_out(client)


async def create_functional_account(
    *, engine: str, account_name: str, display_name: str,
    password: str, description: str = "",
) -> int:
    """Create a Password Safe functional account and return its id.

    The (platform, domain, account name, display name) tuple must be unique
    tenant-side — display_name carries the per-database uniqueness here, since
    account_name is typically the same master username (e.g. ``dbadmin``)
    across dashboard-provisioned databases.
    """
    async with _client() as client:
        await _sign_in(client)
        try:
            pid = await _platform_id(client, engine)
            resp = await client.post("FunctionalAccounts", json={
                "PlatformID": pid,
                "AccountName": account_name,
                "DisplayName": display_name,
                "Password": password,
                "Description": description[:1000],
            })
            if resp.status_code not in (200, 201):
                raise PSApiError(
                    f"POST FunctionalAccounts failed ({resp.status_code}): {resp.text[:400]}")
            body = resp.json()
            fa_id = body.get("FunctionalAccountID") or body.get("ID") or body.get("Id")
            if fa_id is None:
                raise PSApiError(f"FunctionalAccounts response had no id: {str(body)[:400]}")
            return int(fa_id)
        finally:
            await _sign_out(client)


async def _find_functional_account(client, *, platform_id: int, account_name: str,
                                   display_name: str):
    """The id of the functional account matching the create API's uniqueness tuple, or
    None. Signed-in ``client`` is the caller's — this runs inside its session."""
    try:
        resp = await client.get("FunctionalAccounts")
        if resp.status_code != 200:
            return None
        for fa in resp.json():
            if (int(fa.get("PlatformID") or fa.get("PlatformId") or 0) == int(platform_id)
                    and str(fa.get("AccountName") or "").strip().lower()
                        == (account_name or "").strip().lower()
                    and str(fa.get("DisplayName") or "").strip().lower()
                        == (display_name or "").strip().lower()):
                fa_id = fa.get("FunctionalAccountID") or fa.get("ID") or fa.get("Id")
                return int(fa_id) if fa_id is not None else None
    except Exception as exc:                      # noqa: BLE001 — advisory lookup only
        logger.warning("Password Safe: could not list functional accounts to resolve a "
                       "duplicate create: %s", exc)
    return None


async def create_functional_account_on_platform(
    *, platform_id: int, account_name: str, display_name: str,
    password: str, description: str = "", api_key: str = "", api_secret: str = "",
    tenant=None,
) -> int:
    """Create a functional account on an explicit platform id and return its id.

    Used by the cloud-DB Password Safe onboarding for the two custom-plugin
    functional accounts (the "{engine} SSM Custom Plugin" account whose username/
    password bundle the AWS + DB-login credentials, and the "PRA Vault Username
    Password" account holding the PRA OAuth client id/secret). The (platform,
    domain, account name, display name) tuple must be unique tenant-side — the
    caller carries per-database uniqueness in display_name.

    That uniqueness is also what makes a RETRY safe: when onboarding fails after this
    call (the managed-system create is the next step and has failed live more than
    once), the operator's remedy re-runs the whole block, and this POST comes back a
    duplicate. Rather than fail the remedy forever — or mint a second account for the
    same database — the duplicate is resolved back to the account already there, by the
    same unique tuple. If no such account can be found the original error is raised: a
    rejection that is NOT a duplicate must not be swallowed.

    ``tenant`` names the Password Safe tenant to create it in, for the POV wire-up, which
    mints one per POV in a customer's tenant. Defaulting to the install's singleton is
    right for the cloud-DB caller and wrong for that one, and the failure is silent: the
    account appears, in the demo tenant, and the POV's managed system then references an
    id its own tenant does not have.

    ``api_key``/``api_secret`` are a SECOND credential on the same account, sent only when
    both are present. ``ECredentialType`` is a flags enum, so a platform declaring
    ``Password, ApiKey`` carries all four fields at once — which is what lets the
    Certificate plugin hold the certificate authority credential in the name and password
    and a BeyondInsight OAuth client id/secret in the API fields, packing nothing.

    **Both or neither, deliberately.** A consumer of this pair treats half of it as absent
    and falls back to whatever it did before, so sending one alone produces an account that
    looks configured and authenticates as nothing. Callers that cannot supply both should
    supply neither and say so."""
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            payload = {
                "PlatformID": int(platform_id),
                "AccountName": account_name,
                "DisplayName": display_name,
                "Password": password,
                "Description": description[:1000],
            }
            if api_key and api_secret:
                payload["ApiKey"] = api_key
                payload["ApiSecret"] = api_secret
            resp = await client.post("FunctionalAccounts", json=payload)
            if resp.status_code not in (200, 201):
                existing = await _find_functional_account(
                    client, platform_id=int(platform_id), account_name=account_name,
                    display_name=display_name)
                if existing is not None:
                    logger.info(
                        "Password Safe functional account %r (%r) already exists on "
                        "platform %s — reusing id %s instead of creating a second one",
                        display_name, account_name, platform_id, existing)
                    return existing
                raise PSApiError(
                    f"POST FunctionalAccounts failed ({resp.status_code}): {resp.text[:400]}")
            body = resp.json()
            fa_id = body.get("FunctionalAccountID") or body.get("ID") or body.get("Id")
            if fa_id is None:
                raise PSApiError(f"FunctionalAccounts response had no id: {str(body)[:400]}")
            return int(fa_id)
        finally:
            await _sign_out(client)


async def ensure_user_group(name: str, description: str = "", tenant=None) -> dict:
    """Find a BeyondInsight user group by name, creating it if absent.

    Returns ``{"id", "name", "created"}``. Find-before-create, so a second run reports
    ``created: False`` and never mints a duplicate. Group permissions are a separate call
    (:func:`grant_required_features` covers the API identity's own group); a group made
    here is a shell the customer's admin then fills with members.
    """
    wanted = str(name or "").strip()
    if not wanted:
        raise PSApiError("a user group needs a name")
    async with _list_client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            for g in await _get_paged(client, "UserGroups", id_keys=("GroupID", "ID")):
                if isinstance(g, dict) and _norm(g.get("Name") or g.get("GroupName")) \
                        == _norm(wanted):
                    return {"id": g.get("GroupID") or g.get("ID"), "name": wanted,
                            "created": False}
            resp = await client.post("UserGroups", json={
                "GroupType": "BeyondInsight", "GroupName": wanted,
                "Description": description[:500], "IsActive": True})
            if resp.status_code not in (200, 201):
                raise PSApiError(
                    f"POST UserGroups failed ({resp.status_code}): {resp.text[:300]}")
            body = _json_or_empty(resp)
            return {"id": _id_of(body, "GroupID", "ID", "Id"), "name": wanted,
                    "created": True}
        finally:
            await _sign_out(client)


async def ensure_directory(*, workgroup: str, domain: str, functional_account_id: int,
                           port: int = 389, use_ssl: bool = False, tenant=None) -> dict:
    """Find a directory managed system for ``domain``, creating it if absent.

    ``POST Workgroups/{id}/Directories``. The API requires ``PlatformID`` and, for Active
    Directory, ``NetBiosName``; leaving the first out is answered 404 "Platform not found: 0".
    The NetBIOS name is the domain's first label, upper case, cut to fifteen characters,
    which is what ``pov_domain`` promotes a controller with. A rejection is raised with the
    tenant's own words and the runbook's step 8 stays the fallback. Returns
    ``{"id", "domain", "created"}``.
    """
    dom = str(domain or "").strip()
    if not dom:
        raise PSApiError("a directory managed system needs a domain name")
    async with _list_client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            try:
                existing = await _get_all(client, "Directories")
            except PSApiError:
                existing = []
            for d in existing:
                if isinstance(d, dict) and _norm(d.get("DomainName") or d.get("Name")) \
                        == _norm(dom):
                    return {"id": d.get("DirectoryID") or d.get("ID"), "domain": dom,
                            "created": False}
            wid = await _workgroup_id(client, workgroup)
            platform_id = await _platform_id_by_name(client, "Active Directory")
            resp = await client.post(f"Workgroups/{wid}/Directories", json={
                "PlatformID": platform_id,
                "DomainName": dom, "ForestName": dom,
                "NetBiosName": dom.split(".", 1)[0].upper()[:15],
                "FunctionalAccountID": int(functional_account_id),
                "Port": int(port), "UseSSL": bool(use_ssl),
                "Description": "Created by the VM dashboard (runbook step 8)."})
            if resp.status_code not in (200, 201):
                raise PSApiError(
                    f"POST Workgroups/{wid}/Directories failed "
                    f"({resp.status_code}): {resp.text[:300]}")
            body = _json_or_empty(resp)
            return {"id": _id_of(body, "DirectoryID", "ID", "Id"), "domain": dom,
                    "created": True}
        finally:
            await _sign_out(client)


async def delete_functional_account(account_id: int, tenant=None) -> None:
    """Delete a functional account. 404 means it is already gone — fine.
    A 400/409 usually means a managed system still references it (the POV teardown
    off-boards its managed systems first for exactly this reason).

    ``tenant`` names the tenant to delete it from. A delete pointed at the wrong tenant
    is the worst version of this mistake: it either 404s and reports "already gone" for an
    account that is still there, or it deletes an id that means something else."""
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.delete(f"FunctionalAccounts/{int(account_id)}")
            if resp.status_code == 404:
                logger.info("Password Safe functional account %s already gone", account_id)
                return
            if resp.status_code not in (200, 204):
                raise PSApiError(
                    f"DELETE FunctionalAccounts/{account_id} failed "
                    f"({resp.status_code}): {resp.text[:400]}")
        finally:
            await _sign_out(client)


async def create_managed_account(system_id: int, account_name: str, password: str,
                                 tenant=None) -> int:
    """Add one more managed account to an EXISTING managed system. Returns its id.

    The POV wire-up creates a system with its admin account through Terraform (one account
    per system, there). The vendor account lives beside it on the same system, and the
    provider has no way to add a second without a second system, so this goes over REST:
    ``POST ManagedSystems/{id}/ManagedAccounts`` (public API v3). Auto-management is on, so
    the system's functional account rotates it on schedule like the admin account.

    ``tenant`` is required in practice: left blank it targets the install's own Password
    Safe, which on a POV instance is the wrong tenant (see ``get_functional_account``).
    Unverified live: the body is the minimum the endpoint documents. A 4xx carries the
    tenant's own wording, which is surfaced as-is.
    """
    name = (account_name or "").strip()
    if not name or not password:
        raise PSApiError("a managed account needs a name and a password")
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.post(
                f"ManagedSystems/{int(system_id)}/ManagedAccounts",
                json={"AccountName": name, "Password": password,
                      "AutoManagementFlag": True,
                      "Description": "Vendor access account (vm-dashboard)"})
            if resp.status_code not in (200, 201):
                raise PSApiError(
                    f"POST ManagedSystems/{system_id}/ManagedAccounts failed "
                    f"({resp.status_code}): {resp.text[:400]}")
            body = resp.json()
            row = body if isinstance(body, dict) else {}
            new_id = _row_key(row, ("ManagedAccountID", "ManagedAccountId", "AccountId",
                                    "AccountID"))
            if new_id is None:
                # Committed nowhere yet, so say so rather than hand back a falsy id the
                # caller would store: a blank id is how a retry creates a second account.
                raise PSApiError(
                    f"Password Safe created the managed account {name!r} on system "
                    f"{system_id} and returned no id for it, so it cannot be removed from "
                    f"here. Remove it in Password Safe before trying again.")
            return int(new_id)
        finally:
            await _sign_out(client)


async def get_directory(domain: str, tenant=None) -> dict:
    """The directory managed system for ``domain``, or ``{}`` when the tenant has none.

    ``GET Directories``. Returns ``{"id", "managed_system_id", "domain"}``. The managed system
    id is what domain accounts are created on, and it is NOT the directory's own id; the field
    name (``ManagedSystemID``) is unverified live, so a row without one is returned with
    ``managed_system_id`` 0 and the caller refuses with a sentence about it.
    """
    dom = str(domain or "").strip()
    if not dom:
        raise PSApiError("a directory lookup needs a domain name")
    async with _list_client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            for d in await _get_all(client, "Directories"):
                if isinstance(d, dict) and _norm(d.get("DomainName") or d.get("Name")) \
                        == _norm(dom):
                    try:
                        sys_id = int(_row_key(d, ("ManagedSystemID", "ManagedSystemId")) or 0)
                    except ValueError:
                        sys_id = 0
                    return {"id": _row_key(d, ("DirectoryID", "ID")), "domain": dom,
                            "managed_system_id": sys_id}
            return {}
        finally:
            await _sign_out(client)


async def create_directory_account(system_id: int, account_name: str, tenant=None) -> int:
    """Add a domain account to a directory managed system. Returns its managed account id.

    ``POST ManagedSystems/{id}/ManagedAccounts`` with no password: a domain account's password
    is the directory's, and Password Safe resets it through the directory's functional account.
    **Body unverified live.** Auto-management is off, so adding an account a customer already
    uses never changes its password on its own.
    """
    name = (account_name or "").strip()
    if not name:
        raise PSApiError("a directory account needs a name")
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.post(
                f"ManagedSystems/{int(system_id)}/ManagedAccounts",
                json={"AccountName": name, "AutoManagementFlag": False,
                      "Description": "Domain account vaulted by the VM dashboard"})
            if resp.status_code not in (200, 201):
                raise PSApiError(
                    f"POST ManagedSystems/{system_id}/ManagedAccounts failed "
                    f"({resp.status_code}): {resp.text[:400]}")
            body = resp.json()
            new_id = _row_key(body if isinstance(body, dict) else {},
                              ("ManagedAccountID", "ManagedAccountId", "AccountId",
                               "AccountID"))
            if new_id is None:
                raise PSApiError(
                    f"Password Safe created the domain account {name!r} and returned no id "
                    f"for it, so it cannot be removed from here. Remove it in Password Safe "
                    f"before trying again.")
            return int(new_id)
        finally:
            await _sign_out(client)


async def link_account_to_system(account_id: int, system_id: int, tenant=None) -> str:
    """Link a managed account to a managed system, so it can be used on that server.

    ``POST ManagedAccounts/{id}/ManagedSystems/{systemID}``. **Unverified live.** An account
    already linked answers 409 or 400 "already", which is success: returns ``"already"``.
    """
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.post(
                f"ManagedAccounts/{int(account_id)}/ManagedSystems/{int(system_id)}")
            if resp.status_code in (200, 201, 204):
                return "linked"
            if resp.status_code in (400, 409) and "already" in resp.text.lower():
                return "already"
            raise PSApiError(
                f"POST ManagedAccounts/{account_id}/ManagedSystems/{system_id} failed "
                f"({resp.status_code}): {resp.text[:400]}")
        finally:
            await _sign_out(client)


async def delete_managed_account(account_id: int, tenant=None) -> None:
    """Delete one managed account. 404 means it is already gone — fine."""
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.delete(f"ManagedAccounts/{int(account_id)}")
            if resp.status_code == 404:
                logger.info("Password Safe managed account %s already gone", account_id)
                return
            if resp.status_code not in (200, 204):
                raise PSApiError(
                    f"DELETE ManagedAccounts/{account_id} failed "
                    f"({resp.status_code}): {resp.text[:400]}")
        finally:
            await _sign_out(client)


async def delete_directory(directory_id: int, tenant=None) -> None:
    """Delete a directory managed system. 404 means it is already gone — fine.

    ``DELETE Directories/{id}``. **Unverified live.** A 400/409 usually means a managed
    account or a functional account still references it, so the caller deletes the
    accounts first and reports a refusal rather than raising it past a teardown.
    """
    async with _client(tenant) as client:
        await _sign_in(client, tenant)
        try:
            resp = await client.delete(f"Directories/{int(directory_id)}")
            if resp.status_code == 404:
                logger.info("Password Safe directory %s already gone", directory_id)
                return
            if resp.status_code not in (200, 204):
                raise PSApiError(
                    f"DELETE Directories/{directory_id} failed "
                    f"({resp.status_code}): {resp.text[:400]}")
        finally:
            await _sign_out(client)
