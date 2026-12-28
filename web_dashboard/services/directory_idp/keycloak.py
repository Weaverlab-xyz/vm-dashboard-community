"""Keycloak through its Admin REST API (``/admin/realms/{realm}``).

Reads users and groups, and, when writes are turned on for the directory, adds and
removes group members. Nothing else: no user or group is created, changed or deleted.

A confidential client in the realm, with **Service accounts roles** on and **Client
authentication** on, signs in with client credentials. Give its service account the
``realm-management`` client role ``view-users`` (which brings ``query-users`` and
``query-groups``) to browse, and also ``manage-users`` for membership writes. On Keycloak 26.8 and later, also add the built-in
``kc-admin-api`` client scope to the client as a **Default** scope: the Admin API then
checks that a token's audience names it, and only that scope's mapper adds it (seen
against 26.8.3 — without it every Admin API call is a 401 after a good sign-in).

The row holds:

* ``endpoint`` — the server's base URL, ``https://sso.example.com``, plus the legacy
  ``/auth`` context path if the server still has one. HTTPS only, no credentials, query
  or fragment, and never a loopback, link-local or unspecified address: Keycloak is
  self-hosted, so the host cannot be pinned to a vendor domain the way Okta's is, but
  it can be kept off the dashboard's own machine and the cloud metadata address.
* ``tenant_id`` — the realm name, kept as typed (realm names are case-sensitive).
* ``client_id`` — the client's id.

Paging is by offset (``first`` / ``max``). The cursor handed to the browser is the next
offset, digits only, so it cannot carry a URL; every call is built from the row.

Groups are hierarchical. The list shows top-level groups; a search returns matching
groups at any depth, flattened, each named by its path.
"""
import base64
import ipaddress
import json
import re
import time
from urllib.parse import quote, urlsplit

from .base import IdPConnection, IdPError, group_item, page_size, request, user_item

LABEL = "Keycloak"
_REALM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
_ID_RE = re.compile(r"^[0-9A-Za-z-]{1,64}$")
_CURSOR_RE = re.compile(r"^[0-9]{1,7}$")
_PATH_RE = re.compile(r"^(/[A-Za-z0-9._-]+)*$")
_HOST_RE = re.compile(r"^[a-z0-9.-]+$")
_BLOCKED_HOSTS = ("localhost", "localhost.localdomain", "ip6-localhost")
# A user is in at most this many groups before the list stops.
_USER_GROUPS_MAX = 500
READ_ROLE = "view-users"
WRITE_ROLE = "manage-users"
ADMIN_API_SCOPE = "kc-admin-api"


def _host_refusal(host: str) -> str:
    if not host or not _HOST_RE.match(host) or host in _BLOCKED_HOSTS \
            or host.endswith(".localhost"):
        return "not a usable host name"
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return ""
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast \
            or ip.is_reserved:
        return "a loopback, link-local or reserved address"
    return ""


def normalize_endpoint(endpoint: str) -> str:
    """``https://host[:port][/context]`` form, or "" when it is not usable."""
    raw = (endpoint or "").strip().rstrip("/")
    if raw and "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or parts.username or parts.password or parts.query \
            or parts.fragment or not _PATH_RE.match(parts.path or ""):
        return ""
    if _host_refusal(host):
        return ""
    netloc = f"[{host}]" if ":" in host else host
    if port not in (None, 443):
        netloc += f":{port}"
    return f"https://{netloc}{parts.path or ''}"


def valid_realm(realm: str) -> bool:
    return bool(_REALM_RE.match(realm or ""))


def _base(conn: IdPConnection) -> str:
    base = normalize_endpoint(conn.endpoint)
    if not base:
        raise IdPError(f"{LABEL}: {conn.endpoint!r} is not a usable HTTPS server URL")
    if not valid_realm(conn.tenant_id):
        raise IdPError(f"{LABEL}: {conn.tenant_id!r} is not a realm name")
    return base


def _api(conn: IdPConnection) -> str:
    return f"{_base(conn)}/admin/realms/{quote(conn.tenant_id, safe='')}"


def _id(value: str, what: str) -> str:
    value = (value or "").strip()
    if not _ID_RE.match(value):
        raise IdPError(f"{LABEL}: that is not a Keycloak {what} id")
    return value


def _offset(cursor: str) -> int:
    cursor = (cursor or "").strip()
    if not cursor:
        return 0
    if not _CURSOR_RE.match(cursor):
        raise IdPError("that page cursor does not belong to this directory — reload the list")
    return int(cursor)


async def auth_header(conn: IdPConnection) -> tuple:
    if conn.auth_mode != "client_secret":
        raise IdPError(f"{LABEL}: unsupported auth mode {conn.auth_mode!r}")
    url = (f"{_base(conn)}/realms/{quote(conn.tenant_id, safe='')}"
           f"/protocol/openid-connect/token")
    resp = await request(f"{LABEL} sign-in", "POST", url,
                         data={"grant_type": "client_credentials",
                               "client_id": conn.client_id, "client_secret": conn.secret})
    body = resp.json()
    if not body.get("access_token"):
        raise IdPError(f"{LABEL} sign-in: the server returned no access token")
    ttl = float(body.get("expires_in") or 300)
    return f"Bearer {body['access_token']}", time.monotonic() + max(30.0, ttl - 30)


def _h(header: str) -> dict:
    return {"Authorization": header, "Accept": "application/json"}


def _term(q: str) -> str:
    """A prefix search term: Keycloak treats ``*`` and quotes as search syntax."""
    return re.sub(r'["*\\]', "", (q or "").strip())[:100].strip()


def _user(u: dict) -> dict:
    name = " ".join(x for x in (u.get("firstName"), u.get("lastName")) if x)
    return user_item(id=u.get("id"), display_name=name or u.get("username") or "",
                     login=u.get("username"), email=u.get("email"),
                     enabled=u.get("enabled"))


def group_editable(g: dict) -> str:
    """Keycloak's group representation does not say whether a federation mapper owns
    the group, so every group is offered; Keycloak refuses one it will not change, and
    that refusal is shown as it comes."""
    return ""


def _group(g: dict) -> dict:
    return group_item(id=g.get("id"), name=g.get("path") or g.get("name"),
                      kind="group", description=g.get("description") or "",
                      editable_reason=group_editable(g))


def _flatten(groups: list) -> list:
    out = []
    for g in groups or []:
        if not isinstance(g, dict):
            continue
        out.append(g)
        out.extend(_flatten(g.get("subGroups") or []))
    return out


def _refused(exc: IdPError, role: str = READ_ROLE) -> IdPError:
    """Name the fix for the two refusals a working sign-in can still get."""
    if "(HTTP 403)" in str(exc):
        return IdPError(f"{exc} — give the client's service account the realm-management "
                        f"role {role}")
    if "(HTTP 401)" in str(exc):
        # Seen on 26.8: the token is fine but lacks the Admin API audience, which only
        # the built-in kc-admin-api client scope adds. New clients do not get it.
        return IdPError(f"{exc} — on Keycloak 26.8 or later, add the client scope "
                        f"{ADMIN_API_SCOPE} to this client as a Default scope")
    return exc


async def _list(conn, header, path, params, cursor, label):
    first = _offset(cursor)
    size = page_size(conn)
    try:
        resp = await request(f"{LABEL} {label}", "GET", f"{_api(conn)}{path}",
                             headers=_h(header),
                             params={**params, "first": str(first), "max": str(size)})
    except IdPError as exc:
        raise _refused(exc) from exc
    rows = resp.json()
    rows = rows if isinstance(rows, list) else []
    return rows, (str(first + len(rows)) if len(rows) >= size else "")


def _token_roles(header: str):
    """The realm-management roles the access token carries, or None when it does not
    say (a lightweight token, or one that is not a JWT). Read only to explain; the
    server still decides."""
    try:
        payload = header.split(" ", 1)[-1].split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        roles = ((claims.get("resource_access") or {}).get("realm-management") or {}).get("roles")
    except (IndexError, ValueError, AttributeError):
        return None
    return list(roles) if isinstance(roles, list) else None


async def test(conn: IdPConnection, header: str) -> dict:
    api = _api(conn)
    for path in ("/users", "/groups"):
        try:
            await request(f"{LABEL} test", "GET", f"{api}{path}", headers=_h(header),
                          params={"max": "1", "briefRepresentation": "true"})
        except IdPError as exc:
            raise _refused(exc) from exc
    roles = _token_roles(header)
    writes_missing = [WRITE_ROLE] if roles is not None and WRITE_ROLE not in roles else []
    if writes_missing:
        note = (f" Writes need the realm-management role {WRITE_ROLE}, which this client "
                f"does not have.")
    elif roles is None:
        note = f" Writes need the realm-management role {WRITE_ROLE}."
    else:
        note = f" The client has {WRITE_ROLE}, so writes can be turned on."
    return {"ok": True, "missing": [], "writes_missing": writes_missing,
            "detail": f"Keycloak answered for realm {conn.tenant_id}." + note}


async def list_users(conn, header, q="", cursor=""):
    params = {"briefRepresentation": "true"}
    term = _term(q)
    if term:
        params["search"] = term
    rows, nxt = await _list(conn, header, "/users", params, cursor, "users")
    return {"items": [_user(u) for u in rows], "next": nxt}


async def list_groups(conn, header, q="", cursor=""):
    params = {"briefRepresentation": "true"}
    term = _term(q)
    if term:
        params["search"] = term
    rows, nxt = await _list(conn, header, "/groups", params, cursor, "groups")
    if term:
        # A search answers with each match's ancestors, the match nested inside; show
        # only the groups whose own name matches.
        rows = [g for g in _flatten(rows)
                if (g.get("name") or "").lower().startswith(term.lower())]
    return {"items": [_group(g) for g in rows], "next": nxt}


async def get_group(conn, header, gid):
    gid = _id(gid, "group")
    try:
        resp = await request(f"{LABEL} group", "GET", f"{_api(conn)}/groups/{gid}",
                             headers=_h(header))
    except IdPError as exc:
        raise _refused(exc) from exc
    return _group(resp.json())


async def group_members(conn, header, gid, cursor=""):
    gid = _id(gid, "group")
    rows, nxt = await _list(conn, header, f"/groups/{gid}/members",
                            {"briefRepresentation": "true"}, cursor, "members")
    return {"items": [_user(u) for u in rows], "next": nxt}


async def user_groups(conn, header, uid):
    uid = _id(uid, "user")
    try:
        resp = await request(f"{LABEL} user groups", "GET",
                             f"{_api(conn)}/users/{uid}/groups", headers=_h(header),
                             params={"first": "0", "max": str(_USER_GROUPS_MAX),
                                     "briefRepresentation": "true"})
    except IdPError as exc:
        raise _refused(exc) from exc
    rows = resp.json()
    return {"items": [_group(g) for g in (rows if isinstance(rows, list) else [])],
            "next": ""}


async def _is_member(conn, header, gid, uid):
    """True / False from the user's groups, or None when the list may be cut short."""
    groups = (await user_groups(conn, header, uid))["items"]
    if any(g["id"] == gid for g in groups):
        return True
    return None if len(groups) >= _USER_GROUPS_MAX else False


async def _write(conn, header, gid, uid, method, label) -> None:
    try:
        await request(f"{LABEL} {label}", method,
                      f"{_api(conn)}/users/{uid}/groups/{gid}", headers=_h(header))
    except IdPError as exc:
        raise _refused(exc, WRITE_ROLE) from exc


async def add_member(conn, header, gid, uid) -> dict:
    # Keycloak answers 204 whether or not the user was already in the group, so the
    # membership is read first to report what actually changed.
    gid, uid = _id(gid, "group"), _id(uid, "user")
    if await _is_member(conn, header, gid, uid):
        return {"changed": False}
    await _write(conn, header, gid, uid, "PUT", "add member")
    return {"changed": True}


async def remove_member(conn, header, gid, uid) -> dict:
    gid, uid = _id(gid, "group"), _id(uid, "user")
    if await _is_member(conn, header, gid, uid) is False:
        return {"changed": False}
    await _write(conn, header, gid, uid, "DELETE", "remove member")
    return {"changed": True}
