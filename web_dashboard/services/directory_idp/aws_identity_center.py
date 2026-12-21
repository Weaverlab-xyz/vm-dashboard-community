"""AWS IAM Identity Center's identity store, read-only, through the ``identitystore`` API.

Reads users and groups so the Directories page can browse them beside Entra, Okta and the
rest. Nothing is written: membership changes are refused (``directory_service.READ_ONLY_IDPS``)
and ``add_member`` / ``remove_member`` raise. Design:
``docs/design/identity-and-platform-gaps.md`` §3.5 slice 2.

One auth mode, ``dashboard_aws``: no secret on the row. The calls go out under the
dashboard's own AWS identity (``aws_service.aws_client``: a stored key, a Workload
Credentials lease or the SPIFFE federation), which needs ``identitystore:ListUsers``,
``ListGroups``, ``DescribeUser``, ``DescribeGroup``, ``ListGroupMemberships`` and
``ListGroupMembershipsForMember``, in the management or delegated administrator account.

The row holds:

* ``endpoint`` — the region Identity Center lives in (``us-east-1``).
* ``tenant_id`` — the identity store id (``d-1234567890``). When registration leaves it
  blank it is read from ``sso-admin:ListInstances`` in that region, as Entra's keyless mode
  reads its tenant off the token.

The identity store has no free-text search: a query is an **exact** match on a user's
``UserName`` or a group's ``DisplayName``. Paging uses AWS's opaque ``NextToken``, checked
against a token alphabet before it is sent back, and only ever to the pinned region.

Tested against fakes only: see docs/preview/directories/identity-providers.md.
"""
import re

from .base import IdPConnection, IdPError, group_item, page_size, user_item

LABEL = "AWS IAM Identity Center"
READ_ONLY = ("AWS IAM Identity Center is read-only here: change memberships in Identity "
             "Center or in the directory it syncs from")

_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d{1,2}$")
_STORE_RE = re.compile(r"^(d-[0-9a-f]{10}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-"
                       r"[0-9a-f]{12})$")
_ID_RE = re.compile(r"^[0-9A-Za-z-]{1,64}$")
_TOKEN_RE = re.compile(r"^[0-9A-Za-z_\-.~+/=:]{1,65535}$")
_QUERY_MAX = 128
# A user is in at most this many pages of groups before the list says "and more".
_USER_GROUP_PAGES = 5
_DENIED = {"AccessDeniedException", "AccessDenied", "UnrecognizedClientException"}


def valid_region(region: str) -> bool:
    return bool(_REGION_RE.match((region or "").strip()))


def valid_store(store_id: str) -> bool:
    return bool(_STORE_RE.match((store_id or "").strip()))


def _id(value: str, what: str) -> str:
    value = (value or "").strip()
    if not _ID_RE.match(value):
        raise IdPError(f"{LABEL}: that is not a {what} id")
    return value


def _token(cursor: str) -> str:
    cursor = (cursor or "").strip()
    if cursor and not _TOKEN_RE.match(cursor):
        raise IdPError("that page cursor does not belong to this directory — reload the list")
    return cursor


def _code(exc) -> str:
    response = getattr(exc, "response", None)
    return response.get("Error", {}).get("Code", "") if isinstance(response, dict) else ""


# ── the AWS side (blocking; tests replace ``client``) ────────────────────────

def client(service: str, region: str):
    from .. import aws_service
    return aws_service.aws_client(service, region, pinned=True)


async def _run(conn: IdPConnection, what: str, fn):
    """``fn(identitystore_client)`` in AWS's thread pool; AWS errors become IdPError."""
    from .. import aws_service

    def work():
        return fn(client("identitystore", conn.endpoint))

    try:
        return await aws_service._to_thread(work)
    except IdPError:
        raise
    except aws_service.AWSError as exc:
        raise IdPError(f"{LABEL}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - botocore's errors, mapped by code
        code = _code(exc)
        if code in _DENIED:
            raise IdPError(f"{LABEL}: the credential lacks a permission this needs "
                           f"({what} was refused)") from exc
        if code == "ResourceNotFoundException":
            raise IdPError(f"{LABEL}: not found ({what})") from exc
        if code:
            raise IdPError(f"{LABEL}: AWS refused {what} ({code})") from exc
        raise IdPError(f"{LABEL}: could not reach AWS ({type(exc).__name__})") from exc


def discover_sync(region: str) -> list:
    """The identity store ids of the Identity Center instances visible in ``region``."""
    sso = client("sso-admin", region)
    return [i.get("IdentityStoreId", "") for i in
            sso.list_instances().get("Instances") or [] if i.get("IdentityStoreId")]


async def resolve(region: str, store_id: str) -> str:
    """The identity store to register: ``store_id`` checked against the instances in
    ``region``, or the only one there when blank. Refuses an empty answer, which outside
    the management account or region is AWS's way of saying "not here"."""
    from .. import aws_service
    try:
        stores = await aws_service._to_thread(discover_sync, region)
    except aws_service.AWSError as exc:
        raise IdPError(f"{LABEL}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - botocore's errors, mapped by code
        if _code(exc) in _DENIED:
            raise IdPError(f"{LABEL}: the credential lacks a permission this needs "
                           "(sso:ListInstances was refused)") from exc
        raise IdPError(f"{LABEL}: could not list Identity Center instances "
                       f"({_code(exc) or type(exc).__name__})") from exc
    if not stores:
        raise IdPError(f"{LABEL}: no instance is visible in {region}. Identity Center is "
                       "read from the organisation's management account or a delegated "
                       "administrator, in the region it was enabled in.")
    if store_id:
        if store_id not in stores:
            raise IdPError(f"{LABEL}: identity store {store_id} is not an instance in "
                           f"{region} (found {', '.join(stores)})")
        return store_id
    if len(stores) > 1:
        raise IdPError(f"{LABEL}: {region} has {len(stores)} instances; name the identity "
                       f"store ({', '.join(stores)})")
    return stores[0]


# ── the provider contract ────────────────────────────────────────────────────

async def auth_header(conn: IdPConnection) -> tuple:
    """No header: boto3 signs each call with the dashboard's AWS identity. Not cached."""
    return "dashboard_aws", 0


def _user(u: dict) -> dict:
    emails = u.get("Emails") or []
    primary = [e.get("Value", "") for e in emails if e.get("Primary")] or \
        [e.get("Value", "") for e in emails[:1]]
    return user_item(id=u.get("UserId"), display_name=u.get("DisplayName", ""),
                     login=u.get("UserName", ""), email=primary[0] if primary else "",
                     enabled=None)


def group_editable(g: dict) -> str:
    return READ_ONLY


def _group(g: dict) -> dict:
    return group_item(id=g.get("GroupId"), name=g.get("DisplayName", ""), kind="group",
                      description=g.get("Description", ""), editable_reason=READ_ONLY)


def _filters(attribute: str, q: str) -> list:
    q = (q or "").strip()[:_QUERY_MAX]
    return [{"AttributePath": attribute, "AttributeValue": q}] if q else []


def _kwargs(conn, cursor, **extra) -> dict:
    out = {"IdentityStoreId": conn.tenant_id, "MaxResults": min(page_size(conn), 100), **extra}
    token = _token(cursor)
    if token:
        out["NextToken"] = token
    return out


async def test(conn: IdPConnection, header: str) -> dict:
    out = await _run(conn, "identitystore:ListUsers",
                     lambda c: c.list_users(IdentityStoreId=conn.tenant_id, MaxResults=1))
    found = len(out.get("Users") or [])
    return {"ok": True, "missing": [],
            "detail": (f"Read identity store {conn.tenant_id} in {conn.endpoint}"
                       + ("" if found else " (no users yet)") + ". Read-only.")}


async def list_users(conn, header, q="", cursor=""):
    kwargs = _kwargs(conn, cursor, Filters=_filters("UserName", q))
    out = await _run(conn, "identitystore:ListUsers", lambda c: c.list_users(**kwargs))
    return {"items": [_user(u) for u in out.get("Users") or []],
            "next": out.get("NextToken") or ""}


async def list_groups(conn, header, q="", cursor=""):
    kwargs = _kwargs(conn, cursor, Filters=_filters("DisplayName", q))
    out = await _run(conn, "identitystore:ListGroups", lambda c: c.list_groups(**kwargs))
    return {"items": [_group(g) for g in out.get("Groups") or []],
            "next": out.get("NextToken") or ""}


async def get_group(conn, header, gid):
    gid = _id(gid, "group")
    out = await _run(conn, "identitystore:DescribeGroup",
                     lambda c: c.describe_group(IdentityStoreId=conn.tenant_id, GroupId=gid))
    return _group(out)


async def group_members(conn, header, gid, cursor=""):
    gid = _id(gid, "group")
    kwargs = _kwargs(conn, cursor, GroupId=gid)

    def read(c):
        page = c.list_group_memberships(**kwargs)
        users = []
        for m in page.get("GroupMemberships") or []:
            uid = (m.get("MemberId") or {}).get("UserId")
            if uid:
                users.append(c.describe_user(IdentityStoreId=conn.tenant_id, UserId=uid))
        return users, page.get("NextToken") or ""

    users, nxt = await _run(conn, "identitystore:ListGroupMemberships", read)
    return {"items": [_user(u) for u in users], "next": nxt}


async def user_groups(conn, header, uid):
    uid = _id(uid, "user")

    def read(c):
        groups, token = [], ""
        for _ in range(_USER_GROUP_PAGES):
            kwargs = {"IdentityStoreId": conn.tenant_id, "MemberId": {"UserId": uid}}
            if token:
                kwargs["NextToken"] = token
            page = c.list_group_memberships_for_member(**kwargs)
            for m in page.get("GroupMemberships") or []:
                if m.get("GroupId"):
                    groups.append(c.describe_group(IdentityStoreId=conn.tenant_id,
                                                   GroupId=m["GroupId"]))
            token = page.get("NextToken") or ""
            if not token:
                break
        return groups, token

    groups, _more = await _run(conn, "identitystore:ListGroupMembershipsForMember", read)
    return {"items": [_group(g) for g in groups], "next": ""}


async def add_member(conn, header, gid, uid) -> dict:
    raise IdPError(READ_ONLY)


async def remove_member(conn, header, gid, uid) -> dict:
    raise IdPError(READ_ONLY)
