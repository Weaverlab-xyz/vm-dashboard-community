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
            "last_used", "last_used_service", "age_days", "risk", "managed")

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


def risk(status: str, age: Optional[int], last_used) -> str:
    """One word per key, worst first: ``inactive`` keys are no longer a live credential.

    ``unused`` means active and never used, which is the finding evaluators find most
    persuasive: a standing credential that nothing needs.
    """
    if (status or "").lower() != "active":
        return "inactive"
    if last_used is None:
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
          created, last_used, last_used_service: str, tags: dict, now: datetime) -> dict:
    """One row, built only from allowlisted fields."""
    age = age_days(created, now)
    row = {
        "cloud": cloud,
        "identity": identity,
        "identity_kind": kind,
        "credential_id": credential_id,
        "status": (status or "").lower(),
        "created": _iso(created),
        "last_used": _iso(last_used),
        "last_used_service": last_used_service or "",
        "age_days": age,
        "risk": risk(status, age, last_used),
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
