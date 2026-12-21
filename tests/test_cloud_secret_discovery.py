"""Secrets kept in the clouds' secret stores (services/cloud_secret_discovery), AWS slice.

What it pins:

- a row has exactly the allowlisted fields, and a value-shaped field never reaches one;
- the AWS listing calls ``ListSecrets`` and nothing else: the fake client below fails on
  any other attribute, so reaching for ``GetSecretValue`` cannot pass;
- age runs from the last rotation, else the last change, else creation;
- the risk words, including that a young secret is never "unused";
- a refusal is ``no_permission``, another AWS error is ``error``, and the cap is reported;
- the route is 404 with the flag off, 503 on an AWS failure, admin-only and GET-only;
- nothing in the module reads a value or changes a secret.

Run: python tests/test_cloud_secret_discovery.py   (or under pytest)
"""
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="secdisc-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-secret-discovery")

from _schema import build_schema  # noqa: E402

build_schema("secdisc")

from web_dashboard.services import cloud_secret_discovery as csd  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _ago(days):
    return NOW - timedelta(days=days)


class _Denied(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Paginator:
    def __init__(self, pages, fail):
        self.pages, self.fail, self.kwargs = pages, fail, None

    def paginate(self, **kwargs):
        self.kwargs = kwargs
        if self.fail:
            raise self.fail
        yield from self.pages


class _SecretsManager:
    """Only ``get_paginator("list_secrets")`` exists. Any other attribute, such as
    ``get_secret_value`` or ``batch_get_secret_value``, fails the test."""

    def __init__(self, pages, fail=None):
        self._pager = _Paginator(pages, fail)
        self.asked = []

    def get_paginator(self, name):
        self.asked.append(name)
        assert name == "list_secrets", name
        return self._pager

    def __getattr__(self, name):
        raise AssertionError(f"the listing reached for {name}")


def _secret(name, **kw):
    out = {"ARN": f"arn:aws:secretsmanager:us-east-1:111122223333:secret:{name}-AbCdEf",
           "Name": name, "CreatedDate": _ago(kw.pop("created", 400))}
    for key, field in (("changed", "LastChangedDate"), ("rotated", "LastRotatedDate"),
                       ("accessed", "LastAccessedDate"), ("deleted", "DeletedDate")):
        if key in kw:
            out[field] = _ago(kw.pop(key))
    if kw.pop("rotation", False):
        out["RotationEnabled"] = True
        out["RotationRules"] = {"AutomaticallyAfterDays": 30}
    out["Tags"] = [{"Key": k, "Value": v} for k, v in kw.pop("tags", {}).items()]
    # Fields a real answer may carry that must not reach a row.
    out["Description"] = "db password for prod"
    out["SecretString"] = "fake-secret"
    assert not kw, kw
    return out


def _list(*secrets, fail=None):
    client = _SecretsManager([{"SecretList": list(secrets)}], fail)
    return csd.list_aws_secrets_sync(client, "us-east-1", NOW), client


def test_a_row_has_exactly_the_allowlisted_fields_and_no_value():
    out, client = _list(_secret("prod/db", accessed=1, rotated=10, rotation=True))
    row = out["secrets"][0]
    assert tuple(row) == csd.ROW_KEYS
    assert "fake-secret" not in repr(out) and "db password" not in repr(out)
    assert client.asked == ["list_secrets"]
    assert client._pager.kwargs == {"IncludePlannedDeletion": True}
    assert row["location"] == "us-east-1" and row["name"] == "prod/db"
    assert row["rotation"] == "on" and row["rotation_days"] == 30
    assert row["secret_id"].startswith("arn:aws:secretsmanager:")


def test_age_runs_from_the_last_change_of_the_value():
    out, _ = _list(_secret("rotated", created=900, changed=500, rotated=5, accessed=1),
                   _secret("changed", created=900, changed=120, accessed=1),
                   _secret("created", created=30, accessed=1))
    ages = {r["name"]: r["age_days"] for r in out["secrets"]}
    assert ages == {"rotated": 5, "changed": 120, "created": 30}


def test_risk_words_worst_first():
    out, _ = _list(
        _secret("never-read", created=200),
        _secret("idle", created=400, changed=10, accessed=120),
        _secret("young-unread", created=10),
        _secret("old", created=800, accessed=2),
        _secret("aging", created=100, accessed=2),
        _secret("fresh", created=800, rotated=3, accessed=2, rotation=True),
        _secret("going", created=800, accessed=2, deleted=1))
    risks = [(r["name"], r["risk"]) for r in out["secrets"]]
    assert risks == [("never-read", "unused"), ("idle", "unused"), ("old", "old"),
                     ("aging", "aging"), ("young-unread", "ok"), ("fresh", "ok"),
                     ("going", "deleting")], risks
    off = [r for r in out["secrets"] if r["name"] == "old"][0]
    assert off["rotation"] == "off" and off["rotation_days"] is None


def test_risk_without_access_tracking_is_age_alone():
    def risk(age, **kw):
        return csd.risk(age, accessed=False, idle_days=None, deleting=False, **kw)
    assert risk(10, access_known=False) == "ok"
    assert risk(10, access_known=True, created_age=200) == "unused"
    assert risk(400, access_known=False) == "old"
    assert risk(None, access_known=False) == "ok"


def test_managed_is_the_dashboards_own_tag():
    from web_dashboard.services import unmanaged_vms
    key, value = unmanaged_vms.MANAGED_TAGS[0]
    out, _ = _list(_secret("ours", accessed=1, tags={key: value}),
                   _secret("theirs", accessed=1, tags={key: "someone-else"}))
    assert {r["name"]: r["managed"] for r in out["secrets"]} == {"ours": True, "theirs": False}


def test_a_refusal_is_no_permission_not_an_empty_success():
    out, _ = _list(fail=_Denied("AccessDeniedException"))
    assert out["state"] == csd.STATE_NO_PERMISSION and out["secrets"] == []
    assert "secretsmanager:ListSecrets" in out["detail"] and "us-east-1" in out["detail"]


def test_another_aws_error_is_its_own_state_and_a_bare_exception_propagates():
    out, _ = _list(fail=_Denied("ThrottlingException"))
    assert out["state"] == csd.STATE_ERROR and "ThrottlingException" in out["detail"]
    try:
        _list(fail=RuntimeError("no network"))
    except RuntimeError:
        pass
    else:
        raise AssertionError("an unrecognised failure must not become an empty listing")


def test_an_empty_store_is_a_genuine_ok():
    out, _ = _list()
    assert out == {"secrets": [], "count": 0, "state": "ok", "detail": "", "truncated": False}


def test_the_cap_is_reported_not_silent():
    saved = csd.MAX_SECRETS
    csd.MAX_SECRETS = 2
    try:
        client = _SecretsManager([{"SecretList": [_secret("a", accessed=1),
                                                  _secret("b", accessed=1)]},
                                  {"SecretList": [_secret("c", accessed=1)]}])
        out = csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    finally:
        csd.MAX_SECRETS = saved
    assert out["truncated"] and out["count"] == 2


# ── the service wrapper and the route ────────────────────────────────────────

def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_the_wrapper_asks_secrets_manager_in_the_clients_region():
    from web_dashboard.services import aws_service
    made = []

    class _Meta:
        region_name = "eu-west-2"

    class _Client(_SecretsManager):
        meta = _Meta()

    def fake_client(service, *a, **k):
        made.append(service)
        return _Client([{"SecretList": [_secret("x", accessed=1)]}])
    saved = aws_service.aws_client
    aws_service.aws_client = fake_client
    try:
        out = _run(aws_service.list_secrets_inventory())
    finally:
        aws_service.aws_client = saved
    assert made == ["secretsmanager"]
    assert out["state"] == "ok" and out["secrets"][0]["location"] == "eu-west-2"


def test_the_wrapper_turns_an_sdk_failure_into_aws_error():
    from botocore.exceptions import NoCredentialsError
    from web_dashboard.services import aws_service

    def no_creds(*a, **k):
        raise NoCredentialsError()
    saved = aws_service.aws_client
    aws_service.aws_client = no_creds
    try:
        _run(aws_service.list_secrets_inventory())
    except aws_service.AWSError:
        pass
    else:
        raise AssertionError("a missing credential must be AWSError")
    finally:
        aws_service.aws_client = saved


def test_the_route_is_404_off_503_on_error_and_serves_the_listing():
    from fastapi import HTTPException
    from web_dashboard.api import aws
    from web_dashboard.services import aws_service, cache_service, feature_flags
    saved = (feature_flags.flags, cache_service.get_or_refresh,
             aws_service.list_secrets_inventory)

    async def fake_refresh(key, ttl, fetch):
        assert key == "aws_secrets_inventory"
        return await fetch(), "now"
    cache_service.get_or_refresh = fake_refresh
    try:
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": False}
        try:
            _run(aws.aws_secrets(None))
            raise AssertionError("flag off must be a 404")
        except HTTPException as exc:
            assert exc.status_code == 404
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": True}

        async def good():
            return csd.listing([])
        aws_service.list_secrets_inventory = good
        out = _run(aws.aws_secrets(None))
        assert out["state"] == "ok" and out["cached_at"] == "now" and out["cloud"] == "aws"

        async def bad():
            raise aws_service.AWSError("boom")
        aws_service.list_secrets_inventory = bad
        try:
            _run(aws.aws_secrets(None))
            raise AssertionError("an AWS failure must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        (feature_flags.flags, cache_service.get_or_refresh,
         aws_service.list_secrets_inventory) = saved


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_nothing_reads_a_value_or_changes_a_secret():
    banned = re.compile(r"get_secret_value|GetSecretValue|batch_get_secret_value|"
                        r"put_secret_value|update_secret|delete_secret|rotate_secret|"
                        r"restore_secret|put_resource_policy|create_secret", re.I)
    src = _read("web_dashboard", "services", "cloud_secret_discovery.py")
    code = re.sub(r'"""[\s\S]*?"""|#.*', "", src)
    assert not banned.search(code), banned.search(code).group(0)
    svc = _read("web_dashboard", "services", "aws_service.py")
    wrapper = svc.split("async def list_secrets_inventory", 1)[1].split("\nasync def ", 1)[0]
    wrapper = re.sub(r'"""[\s\S]*?"""|#.*', "", wrapper)
    assert not banned.search(wrapper), banned.search(wrapper).group(0)


def test_the_route_is_get_only_admin_gated_and_registered():
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/api/aws/secrets" in {getattr(r, "path", "") for r in all_routes(app)}
    src = _read("web_dashboard", "api", "aws.py")
    block = src.split('@router.get("/secrets"', 1)[1].split("@router.get(", 1)[0]
    assert "Depends(require_admin)" in block and "status_code=404" in block
    assert not re.search(r"@router\.(post|put|patch|delete)\(\"/secrets", src)


def test_the_page_reads_the_secrets_route_and_never_a_value():
    from web_dashboard.main import templates
    templates.env.get_template("identities/index.html")
    src = _read("web_dashboard", "templates", "identities", "index.html")
    assert "'/api/' + c.key + '/secrets'" in src
    assert not re.search(r"SecretString|SecretBinary|secret_value", src, re.I)
    assert not re.search(r"API\.(post|put|patch|delete)\(|\bfetch\(|\bmethod:", src)


if __name__ == "__main__":
    import traceback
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
