"""Long-lived cloud credentials this dashboard did not create: what a row is, and what it may say.

Pure policy for the row shape, the age buckets and the "is this ours" test, with no SDK and
no clock of its own, so it tests on dicts like ``unmanaged_vms``. The AWS listing at the
bottom is the only part that talks to a cloud; it is read-only.

Design reasoning, the Azure/GCP slices and what is deliberately left out are in
``docs/design/cloud-identity-discovery.md``. Three rules matter to anybody editing this file:

* **A row carries ids, dates and status, never key material.** :data:`ROW_KEYS` is a closed
  allowlist and :func:`shape` copies only those fields, so a new field has to be added on
  purpose. AWS does not return a secret access key after creation anyway; the allowlist
  makes that a property of this code rather than of the provider.
* **No action path.** Nothing here, and nothing in the route that calls it, deletes,
  rotates, deactivates or otherwise changes a key.
* **No data, no permission and a provider error are three different answers.** Reporting
  "0 risky keys" because a call was refused is the one wrong result a discovery demo cannot
  afford, so :func:`listing` always says which of the three it is.
"""
from datetime import datetime, timezone
from typing import Optional

from . import unmanaged_vms

# What a row may contain. Closed on purpose; see the module docstring.
ROW_KEYS = ("cloud", "identity", "identity_kind", "credential_id", "status", "created",
            "expires", "last_used", "last_used_service", "age_days", "risk", "managed")

# Listing outcome, always present on the response.
STATE_OK = "ok"
STATE_NO_PERMISSION = "no_permission"
STATE_ERROR = "error"

# Age thresholds, in days. 90 is the common rotation ceiling in the frameworks an evaluator
# quotes; 365 is "nobody has touched this in a year".
AGING_DAYS = 90
OLD_DAYS = 365

# Users examined per listing. Each costs two further read calls (tags, last use), so an
# uncapped listing on a large account is a slow request and a lot of IAM calls. The response
# says when this bit, rather than quietly showing a partial list as the whole one.
MAX_USERS = 500


def _as_utc(value) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value


def age_days(created, now: datetime) -> Optional[int]:
    made = _as_utc(created)
    current = _as_utc(now)
    if made is None or current is None:
        return None
    return max(0, (current - made).days)


def risk(status: str, age: Optional[int], last_used, last_use_known: bool = True) -> str:
    """One word per key, worst first: ``inactive`` keys are no longer a live credential.

    ``unused`` means active and never used, which is the finding evaluators find most
    persuasive: a standing credential that nothing needs. It is only said when the cloud
    reports last use at all. Azure app credentials and GCP service-account keys carry no
    last-use date in the listing APIs, so for them ``last_use_known`` is False and "never
    used" would be a claim nobody checked; those rows are judged on age alone.
    """
    if (status or "").lower() != "active":
        return "inactive"
    if last_use_known and last_used is None:
        return "unused"
    if age is not None and age >= OLD_DAYS:
        return "old"
    if age is not None and age >= AGING_DAYS:
        return "aging"
    return "ok"


def is_dashboard_managed(tags: dict) -> bool:
    """Whether the identity carries one of this dashboard's own tags.

    Same two pairs ``unmanaged_vms`` accepts, so the clouds and the resource types cannot
    come to disagree about what "ours" means. Exact key and value, as the VM test does.
    """
    tags = {str(k): str(v) for k, v in (tags or {}).items()}
    return any(tags.get(key) == value for key, value in unmanaged_vms.MANAGED_TAGS)


def shape(*, cloud: str, identity: str, kind: str, credential_id: str, status: str,
          created, last_used, last_used_service: str, tags: dict, now: datetime,
          expires=None, last_use_known: bool = True) -> dict:
    """One row, built only from allowlisted fields."""
    age = age_days(created, now)
    row = {
        "cloud": cloud,
        "identity": identity,
        "identity_kind": kind,
        "credential_id": credential_id,
        "status": (status or "").lower(),
        "created": _iso(created),
        "expires": _iso(expires),
        "last_used": _iso(last_used),
        "last_used_service": last_used_service or "",
        "age_days": age,
        "risk": risk(status, age, last_used, last_use_known),
        "managed": is_dashboard_managed(tags),
    }
    return {k: row[k] for k in ROW_KEYS}


def _iso(value) -> Optional[str]:
    moment = _as_utc(value)
    return moment.isoformat() if moment else None


def listing(rows: list, *, state: str = STATE_OK, detail: str = "",
            truncated: bool = False) -> dict:
    """The response body. ``rows`` empty with ``state`` ``ok`` genuinely means none found."""
    order = {"unused": 0, "old": 1, "aging": 2, "ok": 3, "inactive": 4}
    ordered = sorted(rows, key=lambda r: (order.get(r["risk"], 9),
                                          -(r["age_days"] or 0), r["identity"]))
    return {"identities": ordered, "count": len(ordered), "state": state,
            "detail": detail, "truncated": truncated}


# ── AWS ──────────────────────────────────────────────────────────────────────

_DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                 "UnrecognizedClientException", "InvalidClientTokenId"}


def _tag_map(client, user_name: str) -> dict:
    """The user's tags, or ``{}`` if they cannot be read.

    A refused tag read is not a refused listing: the user and its keys are still real, and
    only the "is it ours" answer is lost, which fails towards *unmanaged* — the safe side
    for a tool whose job is to surface what it does not know about.
    """
    try:
        out = client.list_user_tags(UserName=user_name)
    except Exception:  # noqa: BLE001  # silent-ok: an unreadable tag fails towards 'unmanaged'
        return {}
    return {t["Key"]: t["Value"] for t in out.get("Tags", [])}


def list_aws_keys_sync(client, now: datetime) -> dict:
    """Every IAM user's access keys, as :func:`listing` output. Blocking; run in a thread."""
    rows, truncated, seen = [], False, 0
    try:
        for page in client.get_paginator("list_users").paginate():
            for user in page.get("Users", []):
                if seen >= MAX_USERS:
                    truncated = True
                    break
                seen += 1
                name = user["UserName"]
                tags = _tag_map(client, name)
                keys = client.list_access_keys(UserName=name).get("AccessKeyMetadata", [])
                for key in keys:
                    used = {}
                    try:
                        used = client.get_access_key_last_used(
                            AccessKeyId=key["AccessKeyId"]).get("AccessKeyLastUsed", {})
                    except Exception:  # noqa: BLE001  # silent-ok: last use is enrichment, not the finding
                        pass
                    rows.append(shape(
                        cloud="aws", identity=name, kind="iam_user",
                        credential_id=key["AccessKeyId"], status=key.get("Status", ""),
                        created=key.get("CreateDate"), last_used=used.get("LastUsedDate"),
                        last_used_service=used.get("ServiceName", ""), tags=tags, now=now))
            if truncated:
                break
    except Exception as exc:  # noqa: BLE001
        # botocore's ClientError, recognised by its `response` rather than imported, so
        # this module stays importable (and testable) without the AWS SDK installed.
        response = getattr(exc, "response", None)
        if not isinstance(response, dict):
            raise
        code = response.get("Error", {}).get("Code", "")
        if code in _DENIED_CODES:
            return listing([], state=STATE_NO_PERMISSION,
                           detail="The AWS identity this dashboard uses cannot list IAM "
                                  "users and access keys (iam:ListUsers, "
                                  "iam:ListAccessKeys, iam:GetAccessKeyLastUsed).")
        return listing([], state=STATE_ERROR, detail=f"AWS refused the listing: {code}")
    return listing(rows, truncated=truncated)


# ── Azure and GCP ────────────────────────────────────────────────────────────
#
# Both take ``get_json(url) -> (http_status, body_dict)`` rather than an SDK client: the
# services own the token and the HTTP session, this module owns what the answer means, and
# a test hands in a function that returns dicts. Neither listing sees key material: Graph
# returns ``secretText`` null on a read and IAM returns no private half after creation, and
# :func:`shape` would drop it regardless.

MAX_APPS = 500
MAX_ACCOUNTS = 200

_GRAPH_APPS = ("https://graph.microsoft.com/v1.0/applications?$top=100&$select="
               "id,appId,displayName,tags,passwordCredentials,keyCredentials")
_IAM = "https://iam.googleapis.com/v1"


def _tags_from_strings(tag_list) -> dict:
    """Graph application tags are plain strings. ``key=value`` ones become pairs.

    Nothing in this repo writes tags onto an Azure app registration, so in practice every
    Azure row reads as unmanaged. That is the safe direction (see ``_tag_map``) and is said
    in the design note rather than papered over.
    """
    out = {}
    for item in tag_list or []:
        key, sep, value = str(item).partition("=")
        if sep:
            out[key] = value
    return out


def _expired(end, now: datetime) -> bool:
    moment = _as_utc(end)
    current = _as_utc(now)
    return bool(moment and current and moment < current)


def list_azure_secrets_sync(get_json, now: datetime) -> dict:
    """Every app registration's client secrets and certificates, as :func:`listing` output."""
    rows, truncated, apps = [], False, 0
    url = _GRAPH_APPS
    while url:
        status, body = get_json(url)
        if status in (401, 403):
            return listing([], state=STATE_NO_PERMISSION,
                           detail="Microsoft Graph refused the listing. The dashboard's "
                                  "app registration needs the Application.Read.All "
                                  "application permission with admin consent.")
        if status != 200:
            return listing([], state=STATE_ERROR,
                           detail=f"Microsoft Graph returned HTTP {status}")
        for app in body.get("value", []):
            if apps >= MAX_APPS:
                truncated = True
                break
            apps += 1
            name = app.get("displayName") or app.get("appId") or app.get("id") or ""
            tags = _tags_from_strings(app.get("tags"))
            for kind, field in (("app_secret", "passwordCredentials"),
                                ("app_certificate", "keyCredentials")):
                for cred in app.get(field) or []:
                    end = cred.get("endDateTime")
                    rows.append(shape(
                        cloud="azure", identity=name, kind=kind,
                        credential_id=str(cred.get("keyId") or ""),
                        status="expired" if _expired(end, now) else "active",
                        created=cred.get("startDateTime"), expires=end, last_used=None,
                        last_used_service="", tags=tags, now=now, last_use_known=False))
        if truncated:
            break
        url = body.get("@odata.nextLink")
    return listing(rows, truncated=truncated)


def list_gcp_keys_sync(get_json, project: str, now: datetime) -> dict:
    """User-managed keys of every service account in ``project``, as :func:`listing` output.

    One project, the configured one. Listing is per project and "everything the identity
    can reach" would be a surprise, so a wider scope has to be a setting, added on purpose.
    """
    project = (project or "").strip()
    if not project:
        return listing([], state=STATE_ERROR,
                       detail="No GCP project is configured (gcp_project_id).")
    accounts, token = [], ""
    while True:
        url = f"{_IAM}/projects/{project}/serviceAccounts?pageSize=100"
        if token:
            url += f"&pageToken={token}"
        status, body = get_json(url)
        if status in (401, 403):
            return _gcp_denied()
        if status != 200:
            return listing([], state=STATE_ERROR, detail=f"GCP IAM returned HTTP {status}")
        accounts.extend(body.get("accounts", []))
        token = body.get("nextPageToken") or ""
        if not token or len(accounts) >= MAX_ACCOUNTS:
            break
    truncated = len(accounts) > MAX_ACCOUNTS or bool(token)
    rows = []
    for account in accounts[:MAX_ACCOUNTS]:
        email = account.get("email", "")
        status, body = get_json(f"{_IAM}/projects/{project}/serviceAccounts/{email}"
                                "/keys?keyTypes=USER_MANAGED")
        if status in (401, 403):
            return _gcp_denied()
        if status == 404:
            continue  # deleted between the two calls
        if status != 200:
            return listing([], state=STATE_ERROR, detail=f"GCP IAM returned HTTP {status}")
        for key in body.get("keys", []):
            end = key.get("validBeforeTime")
            if account.get("disabled") or key.get("disabled"):
                state = "disabled"
            else:
                state = "expired" if _expired(end, now) else "active"
            rows.append(shape(
                cloud="gcp", identity=email, kind="service_account_key",
                credential_id=str(key.get("name", "")).rsplit("/", 1)[-1], status=state,
                created=key.get("validAfterTime"), expires=end, last_used=None,
                last_used_service="", tags={}, now=now, last_use_known=False))
    return listing(rows, truncated=truncated)


def _gcp_denied() -> dict:
    return listing([], state=STATE_NO_PERMISSION,
                   detail="The GCP identity this dashboard uses cannot list service "
                          "accounts and their keys (iam.serviceAccounts.list, "
                          "iam.serviceAccountKeys.list; roles/iam.securityReviewer has them).")
