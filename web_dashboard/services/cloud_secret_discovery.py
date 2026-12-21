"""Secrets kept in the clouds' own secret stores: what a row is, and what it may say.

The Cloud credentials page lists the *credentials* each cloud holds
(``cloud_identity_discovery``). This lists the *secrets* each cloud's secret store keeps:
AWS Secrets Manager here, Azure Key Vault and GCP Secret Manager in later slices. Design:
``docs/design/identity-and-platform-gaps.md`` §3.7.

Pure policy for the row shape and the age buckets, with no SDK and no clock of its own, then
the AWS listing, which is the only part that talks to a cloud. Three rules carry over from
``cloud_identity_discovery`` and one is new:

* **Names and dates, never a value.** :data:`ROW_KEYS` is a closed allowlist and
  :func:`shape` copies only those fields. The listing calls ``ListSecrets`` and nothing
  else; ``tests/test_cloud_secret_discovery.py`` hands it a client that fails on any other
  call, so reaching for a value cannot pass the tests.
* **No action path.** Nothing here, or in the route that calls it, rotates, deletes,
  restores or changes a secret or its policy.
* **No data, no permission and a provider error are three different answers**, the three
  states :func:`cloud_identity_discovery.listing` uses.
* **Age is from the last change.** A secret rotated last week is fresh however long ago it
  was created, so the clock is ``last_rotated``, else ``last_changed``, else ``created``.
"""
from datetime import datetime
from typing import Optional

from . import cloud_identity_discovery as cid

# What a row may contain. Closed on purpose; see the module docstring.
ROW_KEYS = ("cloud", "location", "name", "secret_id", "created", "last_changed",
            "last_rotated", "last_accessed", "rotation", "rotation_days", "age_days",
            "risk", "managed")

STATE_OK = cid.STATE_OK
STATE_NO_PERMISSION = cid.STATE_NO_PERMISSION
STATE_ERROR = cid.STATE_ERROR

AGING_DAYS = cid.AGING_DAYS
OLD_DAYS = cid.OLD_DAYS
# Secrets examined per listing. ListSecrets returns 100 a page, so this is ten calls.
MAX_SECRETS = 1000

_RISK_ORDER = {"unused": 0, "old": 1, "aging": 2, "ok": 3, "deleting": 4}


def changed_at(created, last_changed, last_rotated):
    """The moment the value last changed, as well as the cloud can say."""
    return last_rotated or last_changed or created


def risk(age: Optional[int], *, accessed: bool, idle_days: Optional[int],
         access_known: bool, deleting: bool, created_age: Optional[int] = None) -> str:
    """One word per secret, worst first.

    ``deleting``: scheduled for deletion, so no longer a live secret. ``unused``: the cloud
    tracks access and nothing has read it in :data:`AGING_DAYS` (a secret younger than that
    is never called unused). ``old`` and ``aging``: the value has not changed in a year, or
    in 90 days. ``access_known`` is False where a cloud's listing reports no last access;
    those secrets are judged on age alone."""
    if deleting:
        return "deleting"
    if access_known and (created_age is None or created_age >= AGING_DAYS):
        if not accessed or (idle_days is not None and idle_days >= AGING_DAYS):
            return "unused"
    if age is not None and age >= OLD_DAYS:
        return "old"
    if age is not None and age >= AGING_DAYS:
        return "aging"
    return "ok"


def shape(*, cloud: str, location: str, name: str, secret_id: str, created,
          last_changed=None, last_rotated=None, last_accessed=None,
          access_known: bool = False, rotation: str = "n/a",
          rotation_days: Optional[int] = None, deleting: bool = False,
          tags: Optional[dict] = None, now: datetime) -> dict:
    """One row, built only from allowlisted fields."""
    age = cid.age_days(changed_at(created, last_changed, last_rotated), now)
    row = {
        "cloud": cloud,
        "location": location,
        "name": name,
        "secret_id": secret_id,
        "created": cid._iso(created),
        "last_changed": cid._iso(last_changed),
        "last_rotated": cid._iso(last_rotated),
        "last_accessed": cid._iso(last_accessed),
        "rotation": rotation,
        "rotation_days": rotation_days,
        "age_days": age,
        "risk": risk(age, accessed=last_accessed is not None,
                     idle_days=cid.age_days(last_accessed, now), access_known=access_known,
                     deleting=deleting, created_age=cid.age_days(created, now)),
        "managed": cid.is_dashboard_managed(tags or {}),
    }
    return {k: row[k] for k in ROW_KEYS}


def listing(rows: list, *, state: str = STATE_OK, detail: str = "",
            truncated: bool = False) -> dict:
    """The response body. ``rows`` empty with ``state`` ``ok`` genuinely means none found."""
    ordered = sorted(rows, key=lambda r: (_RISK_ORDER.get(r["risk"], 9),
                                          -(r["age_days"] or 0), r["name"]))
    return {"secrets": ordered, "count": len(ordered), "state": state,
            "detail": detail, "truncated": truncated}


# ── AWS Secrets Manager ──────────────────────────────────────────────────────

def _code(exc) -> str:
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return ""
    return response.get("Error", {}).get("Code", "")


def list_aws_secrets_sync(client, region: str, now: datetime) -> dict:
    """Every secret in one region's Secrets Manager, as :func:`listing` output. Blocking;
    run in a thread. ``ListSecrets`` only: it returns metadata and never a value."""
    rows, truncated = [], False
    try:
        for page in client.get_paginator("list_secrets").paginate(
                IncludePlannedDeletion=True):
            for s in page.get("SecretList") or []:
                if len(rows) >= MAX_SECRETS:
                    truncated = True
                    break
                enabled = s.get("RotationEnabled")
                rules = s.get("RotationRules") or {}
                rows.append(shape(
                    cloud="aws", location=region, name=s.get("Name", ""),
                    secret_id=s.get("ARN", ""), created=s.get("CreatedDate"),
                    last_changed=s.get("LastChangedDate"),
                    last_rotated=s.get("LastRotatedDate"),
                    last_accessed=s.get("LastAccessedDate"), access_known=True,
                    rotation="on" if enabled else "off",
                    rotation_days=rules.get("AutomaticallyAfterDays") if enabled else None,
                    deleting=bool(s.get("DeletedDate")),
                    tags={t.get("Key"): t.get("Value") for t in s.get("Tags") or []},
                    now=now))
            if truncated:
                break
    except Exception as exc:  # noqa: BLE001
        # botocore's ClientError, recognised by its `response` rather than imported, so
        # this module stays importable (and testable) without the AWS SDK installed.
        code = _code(exc)
        if not code:
            raise
        if code in cid._DENIED_CODES:
            return listing([], state=STATE_NO_PERMISSION,
                           detail="The AWS identity this dashboard uses cannot list Secrets "
                                  f"Manager secrets in {region} (secretsmanager:ListSecrets).")
        return listing([], state=STATE_ERROR, detail=f"AWS refused the listing: {code}")
    return listing(rows, truncated=truncated)
