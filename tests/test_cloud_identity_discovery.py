"""Read-only discovery of AWS IAM access keys: the row shape, the three answers, no action path.

The load-bearing tests, in order of what they would cost if they were wrong:

  * **A refused call is never an empty success.** "0 risky keys" because IAM said no is the
    worst result a discovery demo can give.
  * **No row field is a secret.** The row is a closed allowlist and a fake client that
    returns a secret access key proves it does not leak through.
  * **No action path.** The module and the route only list; nothing deletes, rotates or
    deactivates a key.
  * **The flag ships off and the flag-off route is a 404.**

Run: python tests/test_cloud_identity_discovery.py   (or under pytest)
"""
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="identdisc-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-identity-discovery")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("identdisc")

from web_dashboard.services import cloud_identity_discovery as cid  # noqa: E402

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"


def _row(**kw):
    base = dict(cloud="aws", identity="alice", kind="iam_user", credential_id="AKIA1",
                status="Active", created=NOW - timedelta(days=10), last_used=NOW,
                last_used_service="s3", tags={}, now=NOW)
    base.update(kw)
    return cid.shape(**base)


# ── pure policy ───────────────────────────────────────────────────────────────

def test_risk_buckets():
    assert _row()["risk"] == "ok"
    assert _row(created=NOW - timedelta(days=100))["risk"] == "aging"
    assert _row(created=NOW - timedelta(days=400))["risk"] == "old"
    assert _row(last_used=None)["risk"] == "unused"
    assert _row(status="Inactive", last_used=None)["risk"] == "inactive"


def test_age_is_whole_days_and_never_negative():
    assert _row(created=NOW - timedelta(days=10))["age_days"] == 10
    assert _row(created=NOW + timedelta(days=3))["age_days"] == 0


def test_managed_means_the_dashboards_own_tag_and_nothing_else():
    assert _row(tags={"managed-by": "vm-dashboard"})["managed"] is True
    assert _row(tags={"ManagedBy": "vm-cli-dashboard"})["managed"] is True
    assert _row(tags={"managed-by": "terraform"})["managed"] is False
    assert _row(tags={})["managed"] is False


def test_a_row_has_exactly_the_allowlisted_fields():
    assert tuple(_row().keys()) == cid.ROW_KEYS


def test_listing_puts_the_worst_first():
    rows = [_row(credential_id="ok"), _row(credential_id="unused", last_used=None),
            _row(credential_id="old", created=NOW - timedelta(days=500))]
    got = [r["credential_id"] for r in cid.listing(rows)["identities"]]
    assert got == ["unused", "old", "ok"], got


# ── the AWS lister, against a fake client ─────────────────────────────────────

class _ClientError(Exception):
    """Stands in for botocore's ClientError, which only needs a `.response`."""
    def __init__(self, response):
        super().__init__("client error")
        self.response = response


class _Pager:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self):
        return iter(self._pages)


class _FakeIam:
    def __init__(self, users, denied=None, error=None):
        self.users, self.denied, self.error = users, denied, error
        self.calls = []

    def get_paginator(self, name):
        assert name == "list_users"
        self.calls.append(name)
        if self.denied or self.error:
            code = self.denied or self.error
            raise _ClientError({"Error": {"Code": code, "Message": "x"}})
        return _Pager([{"Users": [{"UserName": u} for u in self.users]}])

    def list_user_tags(self, UserName):
        self.calls.append("list_user_tags")
        return {"Tags": [{"Key": "managed-by", "Value": "vm-dashboard"}]
                if UserName == "ours" else []}

    def list_access_keys(self, UserName):
        self.calls.append("list_access_keys")
        return {"AccessKeyMetadata": [{
            "UserName": UserName, "AccessKeyId": f"AKIA-{UserName}", "Status": "Active",
            "CreateDate": NOW - timedelta(days=200),
            # A real client never returns this; the test proves it cannot reach a row.
            "SecretAccessKey": SECRET}]}

    def get_access_key_last_used(self, AccessKeyId):
        self.calls.append("get_access_key_last_used")
        return {"AccessKeyLastUsed": {"LastUsedDate": NOW - timedelta(days=2),
                                      "ServiceName": "s3", "SecretAccessKey": SECRET}}


def test_the_lister_returns_keys_and_marks_ours():
    out = cid.list_aws_keys_sync(_FakeIam(["ours", "theirs"]), NOW)
    assert out["state"] == "ok" and out["count"] == 2
    by = {r["identity"]: r for r in out["identities"]}
    assert by["ours"]["managed"] is True and by["theirs"]["managed"] is False
    assert by["theirs"]["risk"] == "aging"


def test_no_secret_reaches_a_row():
    out = cid.list_aws_keys_sync(_FakeIam(["theirs"]), NOW)
    assert SECRET not in repr(out)


def test_a_refused_listing_is_no_permission_not_an_empty_success():
    out = cid.list_aws_keys_sync(_FakeIam([], denied="AccessDenied"), NOW)
    assert out["state"] == cid.STATE_NO_PERMISSION
    assert out["count"] == 0 and out["detail"]


def test_a_provider_error_is_its_own_state():
    out = cid.list_aws_keys_sync(_FakeIam([], error="ServiceFailure"), NOW)
    assert out["state"] == cid.STATE_ERROR and "ServiceFailure" in out["detail"]


def test_the_user_cap_is_reported_not_silent():
    saved = cid.MAX_USERS
    cid.MAX_USERS = 2
    try:
        out = cid.list_aws_keys_sync(_FakeIam(["a", "b", "c", "d"]), NOW)
    finally:
        cid.MAX_USERS = saved
    assert out["truncated"] is True and out["count"] == 2


# ── no action path ────────────────────────────────────────────────────────────

def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_nothing_here_changes_a_key():
    banned = re.compile(r"delete_access_key|update_access_key|create_access_key|"
                        r"delete_user|deactivate|rotate", re.I)
    src = _read("web_dashboard", "services", "cloud_identity_discovery.py")
    # Strip the docstring and comments, which are allowed to describe what is absent.
    code = re.sub(r'"""[\s\S]*?"""|#.*', "", src)
    assert not banned.search(code), banned.search(code).group(0)


def test_the_route_is_get_only_and_admin_gated():
    src = _read("web_dashboard", "api", "aws.py")
    block = src.split('@router.get("/identities"', 1)[1].split("@router.get(", 1)[0]
    assert "Depends(require_admin)" in block
    assert not re.search(r"@router\.(post|put|patch|delete)\(\"/identities", src)


# ── the flag ──────────────────────────────────────────────────────────────────

def test_the_flag_ships_off_and_is_served_to_the_ui():
    from web_dashboard.config import settings
    from web_dashboard.services import feature_flags
    assert settings.cloud_identity_discovery_enabled is False
    assert "cloud_identity_discovery_enabled" in feature_flags.flags()
    assert "cloud_identity_discovery" in feature_flags.feature_map()


def test_the_route_exists_and_a_flag_off_answer_is_404():
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/api/aws/identities" in {getattr(r, "path", "") for r in all_routes(app)}
    src = _read("web_dashboard", "api", "aws.py")
    block = src.split('@router.get("/identities"', 1)[1].split("@router.get(", 1)[0]
    assert "status_code=404" in block


if __name__ == "__main__":
    import traceback
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
            traceback.print_exc()
    sys.exit(1 if failures else 0)
