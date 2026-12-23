"""Google Workspace through the Admin SDK Directory API (``admin.googleapis.com``).

Reads users and groups, and, when writes are turned on for the directory, adds and
removes group members. Nothing else: no user or group is created, changed or deleted.

Both ways to authenticate use a service account with **domain-wide delegation**: the
dashboard gets a JWT naming the admin it acts as (``sub``) signed for that service
account, and trades it at Google's token endpoint for an access token.

* ``service_account_delegated`` — the row's secret is the service account's JSON key,
  and the dashboard signs the JWT itself (RS256).
* ``dashboard_gcp`` — keyless. No secret on the row: the dashboard's own GCP identity
  (``gcp_service``: a configured key, workload identity federation, or ADC) asks the IAM
  Credentials API to sign the JWT as the service account named in
  ``options.service_account``. That needs Service Account Token Creator
  (``roles/iam.serviceAccountTokenCreator``) for the dashboard's identity on that
  service account, and no key ever leaves Google.

Delegation is powerful — the service account can act as that admin for every scope the
delegation grants — so grant it only the scopes below, and have it act as a dedicated
admin with a role that can do no more:

* ``https://www.googleapis.com/auth/admin.directory.user.readonly``
* ``https://www.googleapis.com/auth/admin.directory.group.readonly`` (groups and members)
* ``https://www.googleapis.com/auth/admin.directory.group.member`` — only if writes are
  on. It is requested only while they are, and Google refuses the whole token request
  when a requested scope is not delegated, so turning writes on without delegating it
  makes sign-in fail loudly rather than half-work.

The row holds:

* ``endpoint`` — the primary domain (``example.com``). It names the tenant on the page and
  for the duplicate check; it is never a host the dashboard calls.
* ``client_id`` — the admin's email address, the delegation subject.

The hosts are fixed — ``oauth2.googleapis.com`` for tokens, ``iamcredentials.googleapis.com``
for keyless signing and ``admin.googleapis.com`` for the API — whatever the key file's
``token_uri`` says, so neither the row nor the key
can aim the dashboard somewhere else. Google pages with an opaque ``pageToken`` rather
than a next URL; it is checked against a token alphabet and only ever sent as a query
parameter to the pinned host.

Tested against a mocked API only: see docs/preview/directories/identity-providers.md.
"""
import asyncio
import json
import re
import time
import uuid

from .base import IdPConnection, IdPError, group_item, page_size, request, user_item

LABEL = "Google Workspace"
TOKEN_URL = "https://oauth2.googleapis.com/token"
API = "https://admin.googleapis.com/admin/directory/v1"
READ_SCOPES = ("https://www.googleapis.com/auth/admin.directory.user.readonly",
               "https://www.googleapis.com/auth/admin.directory.group.readonly")
WRITE_SCOPE = "https://www.googleapis.com/auth/admin.directory.group.member"
# The customer the delegated admin belongs to: one tenant per row, whatever domains it has.
_CUSTOMER = "my_customer"
_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
_ID_RE = re.compile(r"^[0-9A-Za-z]{1,64}$")
_PAGE_TOKEN_RE = re.compile(r"^[0-9A-Za-z_\-.~+/=]{1,2048}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,253}$")
# A Google service account: <name>@<project>.iam.gserviceaccount.com, or a project's
# default compute account, <number>-compute@developer.gserviceaccount.com.
_SA_RE = re.compile(r"^[a-z0-9][a-z0-9-]{4,61}[a-z0-9]@([a-z][a-z0-9-]{4,28}[a-z0-9]"
                    r"\.iam|developer)\.gserviceaccount\.com$")
SIGN_JWT_URL = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{sa}:signJwt"
TOKEN_CREATOR = "roles/iam.serviceAccountTokenCreator"
# A user is in at most this many pages of groups before the list says "and more".
_USER_GROUP_PAGES = 5


def normalize_domain(value: str) -> str:
    """``example.com`` from ``example.com`` / ``https://example.com/``, or ""."""
    raw = (value or "").strip().lower()
    for prefix in ("https://", "http://"):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
    raw = raw.rstrip("/").rstrip(".")
    return raw if _DOMAIN_RE.match(raw) else ""


def valid_admin(email: str) -> bool:
    return bool(_EMAIL_RE.match((email or "").strip()))


def valid_service_account(email: str) -> bool:
    return bool(_SA_RE.match((email or "").strip()))


def _id(value: str, what: str) -> str:
    value = (value or "").strip()
    if not _ID_RE.match(value):
        raise IdPError(f"{LABEL}: that is not a Google {what} id")
    return value


def _page_token(cursor: str) -> str:
    cursor = (cursor or "").strip()
    if cursor and not _PAGE_TOKEN_RE.match(cursor):
        raise IdPError("that page cursor does not belong to this directory — reload the list")
    return cursor


def _key(secret: str) -> dict:
    """The service-account key file, parsed. Never echoes what it was given."""
    try:
        key = json.loads(secret or "")
    except (TypeError, ValueError):
        key = None
    if not isinstance(key, dict) or key.get("type") != "service_account" \
            or not key.get("client_email") or not key.get("private_key"):
        raise IdPError(f"{LABEL}: the credential must be a service account's JSON key "
                       f"(type service_account, with client_email and private_key)")
    return key


def scopes(conn: IdPConnection) -> str:
    want = list(READ_SCOPES)
    if conn.writes_enabled:
        want.append(WRITE_SCOPE)
    return " ".join(want)


def _claims(conn: IdPConnection, issuer: str) -> dict:
    now = int(time.time())
    return {"iss": issuer, "sub": conn.client_id.strip(), "scope": scopes(conn),
            "aud": TOKEN_URL, "iat": now, "exp": now + 3600, "jti": str(uuid.uuid4())}


def _assertion(conn: IdPConnection, key: dict) -> str:
    from .. import jwt_util as jwt
    headers = {"kid": key["private_key_id"]} if key.get("private_key_id") else None
    try:
        return jwt.encode(_claims(conn, key["client_email"]),
                          key["private_key"], algorithm="RS256", headers=headers)
    except Exception as exc:  # noqa: BLE001 — never echo a key parse error
        raise IdPError(f"{LABEL}: the service account key could not sign a token "
                       f"request — download a fresh JSON key") from exc


def _dashboard_token() -> str:
    """A cloud-platform access token for the dashboard's own GCP identity. Synchronous:
    google-auth refreshes over requests. Tests replace it."""
    from .. import gcp_service
    return gcp_service.gke_get_token()


async def _signed_by_iam(conn: IdPConnection) -> str:
    """The delegation JWT, signed by Google as ``options.service_account``."""
    sa = (conn.options.get("service_account") or "").strip().lower()
    if not valid_service_account(sa):
        raise IdPError(f"{LABEL}: the keyless mode needs the delegated service account's "
                       f"email, <name>@<project>.iam.gserviceaccount.com")
    try:
        token = await asyncio.to_thread(_dashboard_token)
    except Exception as exc:  # noqa: BLE001 — a missing identity is an operator message
        raise IdPError(f"{LABEL}: the dashboard has no usable GCP identity to sign with "
                       f"({type(exc).__name__}) — configure GCP access or workload "
                       f"identity federation, or use a JSON key") from exc
    try:
        resp = await request(f"{LABEL} keyless signing", "POST", SIGN_JWT_URL.format(sa=sa),
                             headers={"Authorization": f"Bearer {token}"},
                             json={"payload": json.dumps(_claims(conn, sa))})
    except IdPError as exc:
        if "(HTTP 403)" in str(exc) or "(HTTP 404)" in str(exc):
            raise IdPError(
                f"{LABEL} keyless signing: the dashboard's GCP identity cannot sign as "
                f"{sa} — grant it Service Account Token Creator ({TOKEN_CREATOR}) on "
                f"that service account, and check the IAM Credentials API is enabled") from exc
        raise
    signed = (resp.json() or {}).get("signedJwt") or ""
    if not signed:
        raise IdPError(f"{LABEL} keyless signing: Google returned no signed token")
    return signed


async def auth_header(conn: IdPConnection) -> tuple:
    if conn.auth_mode not in ("service_account_delegated", "dashboard_gcp"):
        raise IdPError(f"{LABEL}: unsupported auth mode {conn.auth_mode!r}")
    if not valid_admin(conn.client_id):
        raise IdPError(f"{LABEL}: the admin to act as must be an email address")
    if conn.auth_mode == "dashboard_gcp":
        assertion = await _signed_by_iam(conn)
    else:
        assertion = _assertion(conn, _key(conn.secret))
    try:
        resp = await request(f"{LABEL} sign-in", "POST", TOKEN_URL,
                             data={"grant_type": _JWT_BEARER, "assertion": assertion})
    except IdPError as exc:
        text = str(exc).lower()
        if "unauthorized" in text or "not authorized" in text:
            raise IdPError(
                f"{LABEL} sign-in: domain-wide delegation is not set up for this service "
                f"account with every scope requested — in the Admin console, Security → "
                f"Access and data control → API controls → Manage domain-wide delegation, "
                f"give its client id {scopes(conn).replace(' ', ', ')}"
                + (" (the last one because writes are on)" if conn.writes_enabled else "")
            ) from exc
        raise
    body = resp.json()
    if not body.get("access_token"):
        raise IdPError(f"{LABEL} sign-in: Google returned no access token")
    ttl = float(body.get("expires_in") or 3600)
    return f"Bearer {body['access_token']}", time.monotonic() + ttl - 60


def _h(header: str) -> dict:
    return {"Authorization": header, "Accept": "application/json"}


def _term(q: str) -> str:
    """A search term safe inside the Directory API query syntax."""
    return re.sub(r"['\"\\*:=<>]", "", (q or "").strip())[:100].strip()


def _user(u: dict) -> dict:
    name = u.get("name") or {}
    display = name.get("fullName") or " ".join(
        x for x in (name.get("givenName"), name.get("familyName")) if x)
    email = u.get("primaryEmail") or ""
    suspended = u.get("suspended")
    return user_item(id=u.get("id"), display_name=display, login=email, email=email,
                     enabled=(not suspended) if suspended is not None else None)


def _member(m: dict) -> dict:
    """A group member. The members API carries an email and a type, not a name."""
    email = m.get("email") or ""
    kind = (m.get("type") or "").upper()
    display = email if kind in ("", "USER") else f"{email or m.get('id', '')} ({kind.lower()})"
    status = m.get("status")
    return user_item(id=m.get("id"), display_name=display, login=email, email=email,
                     enabled=(status == "ACTIVE") if status else None)


def group_editable(g: dict) -> str:
    """The Directory API marks no group as owned elsewhere, so every group is offered; a
    group Google will not change (a dynamic Cloud Identity group) is refused by Google,
    and that refusal is shown as it comes."""
    return ""


def _group(g: dict) -> dict:
    return group_item(id=g.get("id"), name=g.get("name") or g.get("email"),
                      kind="group", description=g.get("description") or g.get("email"),
                      editable_reason=group_editable(g))


async def _get(conn, header, path, params, cursor, label):
    params = dict(params)
    token = _page_token(cursor)
    if token:
        params["pageToken"] = token
    resp = await request(f"{LABEL} {label}", "GET", f"{API}{path}", headers=_h(header),
                         params=params)
    body = resp.json()
    body = body if isinstance(body, dict) else {}
    return body, body.get("nextPageToken") or ""


async def test(conn: IdPConnection, header: str) -> dict:
    await request(f"{LABEL} test", "GET", f"{API}/users", headers=_h(header),
                  params={"customer": _CUSTOMER, "maxResults": "1"})
    await request(f"{LABEL} test", "GET", f"{API}/groups", headers=_h(header),
                  params={"customer": _CUSTOMER, "maxResults": "1"})
    return {"ok": True, "missing": [], "writes_missing": [],
            "detail": (f"Google Workspace answered, acting as {conn.client_id.strip()}."
                       + (" Writes are on: the member-management scope was granted."
                          if conn.writes_enabled else
                          " Turning writes on also needs the admin.directory.group.member "
                          "scope delegated."))}


async def list_users(conn, header, q="", cursor=""):
    params = {"customer": _CUSTOMER, "maxResults": str(page_size(conn)),
              "orderBy": "email", "projection": "basic"}
    term = _term(q)
    if term:
        # A bare term matches the start of a name or an email address.
        params["query"] = f"'{term}'" if " " in term else term
    body, nxt = await _get(conn, header, "/users", params, cursor, "users")
    return {"items": [_user(u) for u in body.get("users") or []], "next": nxt}


async def list_groups(conn, header, q="", cursor=""):
    params = {"customer": _CUSTOMER, "maxResults": str(page_size(conn))}
    term = _term(q)
    if term:
        params["query"] = f"name:'{term}'" if " " in term else f"name:{term}*"
    body, nxt = await _get(conn, header, "/groups", params, cursor, "groups")
    return {"items": [_group(g) for g in body.get("groups") or []], "next": nxt}


async def get_group(conn, header, gid):
    gid = _id(gid, "group")
    resp = await request(f"{LABEL} group", "GET", f"{API}/groups/{gid}", headers=_h(header))
    return _group(resp.json())


async def group_members(conn, header, gid, cursor=""):
    gid = _id(gid, "group")
    body, nxt = await _get(conn, header, f"/groups/{gid}/members",
                           {"maxResults": str(page_size(conn))}, cursor, "members")
    return {"items": [_member(m) for m in body.get("members") or []], "next": nxt}


async def user_groups(conn, header, uid):
    uid = _id(uid, "user")
    items, token = [], ""
    for _ in range(_USER_GROUP_PAGES):
        body, token = await _get(conn, header, "/groups",
                                 {"userKey": uid, "maxResults": "200"}, token, "user groups")
        items.extend(_group(g) for g in body.get("groups") or [])
        if not token:
            break
    return {"items": items, "next": ""}


async def add_member(conn, header, gid, uid) -> dict:
    gid, uid = _id(gid, "group"), _id(uid, "user")
    try:
        await request(f"{LABEL} add member", "POST", f"{API}/groups/{gid}/members",
                      headers=_h(header), json={"id": uid, "role": "MEMBER"})
    except IdPError as exc:
        if "(HTTP 409)" in str(exc):        # "Member already exists."
            return {"changed": False}
        raise
    return {"changed": True}


async def remove_member(conn, header, gid, uid) -> dict:
    gid, uid = _id(gid, "group"), _id(uid, "user")
    try:
        await request(f"{LABEL} remove member", "DELETE",
                      f"{API}/groups/{gid}/members/{uid}", headers=_h(header))
    except IdPError as exc:
        # change_membership read the group first, so a 404 here is the member.
        if "(HTTP 404)" in str(exc):
            return {"changed": False}
        raise
    return {"changed": True}


MAX_REACH_GROUPS = 50
# Members are paged to count them (nested groups expanded by Google); past this many
# pages a group is counted as "at least".
MAX_REACH_PAGES = 10


async def group_reach(conn, header, names) -> dict:
    """How many users each named group reaches, nested groups included
    (``entitle_privileged.reach``): ``members.list`` with ``includeDerivedMembership``,
    counting ``USER`` members. A name matching no group, or more than one, is said so,
    never counted. Read-only."""
    out = {}
    for name in list(dict.fromkeys(n for n in names if n))[:MAX_REACH_GROUPS]:
        if _term(name) != name.strip() or not name.strip():
            out[name] = {"state": "not_counted"}    # characters the query syntax refuses
            continue
        # ``name:`` matches by word, as list_groups uses it; only an exact name counts.
        body, _ = await _get(conn, header, "/groups",
                             {"customer": _CUSTOMER, "query": f"name:'{name.strip()}'",
                              "maxResults": "20"}, "", "find group")
        found = [g for g in body.get("groups") or []
                 if (g.get("name") or "").strip().lower() == name.strip().lower()]
        if len(found) != 1:
            out[name] = {"state": "ambiguous" if found else "not_found"}
            continue
        gid = _id(str(found[0].get("id") or ""), "group")
        count, token, pages = 0, "", 0
        while True:
            body, token = await _get(conn, header, f"/groups/{gid}/members",
                                     {"includeDerivedMembership": "true", "maxResults": "200"},
                                     token, "count members")
            count += sum(1 for m in body.get("members") or []
                         if (m.get("type") or "").upper() == "USER")
            pages += 1
            if not token or pages >= MAX_REACH_PAGES:
                break
        out[name] = {"state": "ok", "id": gid, "count": count, "at_least": bool(token)}
    return out
