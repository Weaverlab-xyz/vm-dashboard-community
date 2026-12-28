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


# ── Azure and GCP ─────────────────────────────────────────────────────────────

def _graph(pages, status=200):
    """A get_json that serves Graph pages in order, or one refusal."""
    calls = []

    def get_json(url):
        calls.append(url)
        if status != 200:
            return status, {}
        return 200, pages[len(calls) - 1]
    get_json.calls = calls
    return get_json


def _app(name, secrets=(), certs=(), tags=()):
    return {"displayName": name, "tags": list(tags),
            "passwordCredentials": list(secrets), "keyCredentials": list(certs)}


def _cred(key_id, start_days, end_days):
    return {"keyId": key_id, "secretText": SECRET,
            "startDateTime": (NOW - timedelta(days=start_days)).isoformat(),
            "endDateTime": (NOW + timedelta(days=end_days)).isoformat()}


def test_azure_secrets_and_certificates_become_rows_with_expiry():
    page = {"value": [_app("billing", [_cred("s1", 400, 30), _cred("s2", 500, -5)],
                           [_cred("c1", 10, 300)])]}
    out = cid.list_azure_secrets_sync(_graph([page]), NOW)
    assert out["state"] == cid.STATE_OK and out["count"] == 3
    by_id = {r["credential_id"]: r for r in out["identities"]}
    assert by_id["s1"]["identity_kind"] == "app_secret" and by_id["s1"]["risk"] == "old"
    assert by_id["s2"]["status"] == "expired" and by_id["s2"]["risk"] == "inactive"
    assert by_id["c1"]["identity_kind"] == "app_certificate" and by_id["c1"]["risk"] == "ok"
    assert by_id["s1"]["expires"]


def test_azure_never_claims_unused_because_graph_has_no_last_use():
    out = cid.list_azure_secrets_sync(_graph([{"value": [_app("a", [_cred("s", 5, 90)])]}]), NOW)
    assert out["identities"][0]["last_used"] is None
    assert out["identities"][0]["risk"] == "ok"


def test_azure_follows_next_link():
    p1 = {"value": [_app("a", [_cred("s1", 1, 9)])], "@odata.nextLink": "https://next"}
    p2 = {"value": [_app("b", [_cred("s2", 1, 9)])]}
    get = _graph([p1, p2])
    out = cid.list_azure_secrets_sync(get, NOW)
    assert out["count"] == 2 and get.calls[1] == "https://next"


def test_azure_refusal_is_no_permission_not_an_empty_list():
    for status in (401, 403):
        out = cid.list_azure_secrets_sync(_graph([], status=status), NOW)
        assert out["state"] == cid.STATE_NO_PERMISSION and out["count"] == 0
        assert "Application.Read.All" in out["detail"]
    out = cid.list_azure_secrets_sync(_graph([], status=500), NOW)
    assert out["state"] == cid.STATE_ERROR and "500" in out["detail"]


def test_azure_empty_tenant_is_a_genuine_ok():
    out = cid.list_azure_secrets_sync(_graph([{"value": []}]), NOW)
    assert out["state"] == cid.STATE_OK and out["count"] == 0


def test_azure_managed_only_from_a_dashboard_tag_string():
    page = {"value": [_app("ours", [_cred("s1", 1, 9)], tags=["managed-by=vm-dashboard"]),
                      _app("theirs", [_cred("s2", 1, 9)], tags=["env=prod"])]}
    rows = {r["identity"]: r for r in cid.list_azure_secrets_sync(_graph([page]), NOW)["identities"]}
    assert rows["ours"]["managed"] is True and rows["theirs"]["managed"] is False


def test_azure_secret_text_never_reaches_a_row():
    out = cid.list_azure_secrets_sync(_graph([{"value": [_app("a", [_cred("s", 1, 9)])]}]), NOW)
    assert SECRET not in repr(out)


def _iam(accounts, keys, account_status=200, key_status=200):
    def get_json(url):
        if "/keys" in url:
            email = url.split("/serviceAccounts/")[1].split("/keys")[0]
            return key_status, {"keys": keys.get(email, [])}
        return account_status, {"accounts": accounts}
    return get_json


def _gkey(key_id, start_days, end_days):
    return {"name": f"projects/p/serviceAccounts/x/keys/{key_id}", "privateKeyData": SECRET,
            "validAfterTime": (NOW - timedelta(days=start_days)).isoformat(),
            "validBeforeTime": (NOW + timedelta(days=end_days)).isoformat()}


def test_gcp_keys_become_rows_with_the_key_id_and_status():
    accounts = [{"email": "a@p.iam"}, {"email": "b@p.iam", "disabled": True}]
    keys = {"a@p.iam": [_gkey("k1", 500, 3000), _gkey("k2", 5, -1)],
            "b@p.iam": [_gkey("k3", 5, 3000)]}
    out = cid.list_gcp_keys_sync(_iam(accounts, keys), "p", NOW)
    by_id = {r["credential_id"]: r for r in out["identities"]}
    assert out["state"] == cid.STATE_OK and out["count"] == 3
    assert by_id["k1"]["risk"] == "old" and by_id["k1"]["cloud"] == "gcp"
    assert by_id["k2"]["status"] == "expired"
    assert by_id["k3"]["status"] == "disabled" and by_id["k3"]["risk"] == "inactive"
    assert all(r["managed"] is False for r in out["identities"])


def test_gcp_refusal_at_either_call_is_no_permission():
    out = cid.list_gcp_keys_sync(_iam([], {}, account_status=403), "p", NOW)
    assert out["state"] == cid.STATE_NO_PERMISSION and out["count"] == 0
    out = cid.list_gcp_keys_sync(_iam([{"email": "a@p.iam"}], {}, key_status=403), "p", NOW)
    assert out["state"] == cid.STATE_NO_PERMISSION


def test_gcp_without_a_project_is_an_error_not_an_empty_success():
    out = cid.list_gcp_keys_sync(_iam([], {}), "  ", NOW)
    assert out["state"] == cid.STATE_ERROR and "gcp_project_id" in out["detail"]


def test_gcp_private_key_data_never_reaches_a_row():
    out = cid.list_gcp_keys_sync(
        _iam([{"email": "a@p.iam"}], {"a@p.iam": [_gkey("k", 1, 9)]}), "p", NOW)
    assert SECRET not in repr(out)


def test_the_app_cap_is_reported_not_silent():
    saved = cid.MAX_APPS
    cid.MAX_APPS = 1
    try:
        page = {"value": [_app("a", [_cred("s1", 1, 9)]), _app("b", [_cred("s2", 1, 9)])]}
        out = cid.list_azure_secrets_sync(_graph([page]), NOW)
    finally:
        cid.MAX_APPS = saved
    assert out["truncated"] is True and out["count"] == 1


def test_gcp_pages_through_accounts_and_reports_odd_statuses():
    seen = []

    def get_json(url):
        seen.append(url)
        if "/keys" in url:
            return 200, {"keys": []}
        if "pageToken=t2" in url:
            return 200, {"accounts": [{"email": "b@p.iam"}]}
        return 200, {"accounts": [{"email": "a@p.iam"}], "nextPageToken": "t2"}
    out = cid.list_gcp_keys_sync(get_json, "p", NOW)
    assert out["state"] == cid.STATE_OK
    assert sum("/keys" in u for u in seen) == 2

    out = cid.list_gcp_keys_sync(_iam([], {}, account_status=500), "p", NOW)
    assert out["state"] == cid.STATE_ERROR and "500" in out["detail"]
    out = cid.list_gcp_keys_sync(_iam([{"email": "a@p.iam"}], {}, key_status=500), "p", NOW)
    assert out["state"] == cid.STATE_ERROR
    # An account deleted between the two calls is skipped, not an error.
    out = cid.list_gcp_keys_sync(_iam([{"email": "a@p.iam"}], {}, key_status=404), "p", NOW)
    assert out["state"] == cid.STATE_OK and out["count"] == 0


# ── the routes and the service wrappers, on stubs ─────────────────────────────

def _run(coro):
    import asyncio
    return asyncio.run(coro)


def _route_case(module, fn_name, svc_attr, error_cls):
    from fastapi import HTTPException
    from web_dashboard.services import cache_service, feature_flags
    route = getattr(module, fn_name)
    saved = (feature_flags.flags, cache_service.get_or_refresh)

    async def fake_refresh(key, ttl, fetch):
        return await fetch(), "now"
    cache_service.get_or_refresh = fake_refresh
    try:
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": False}
        try:
            _run(route(None))
            raise AssertionError("flag off must be a 404")
        except HTTPException as exc:
            assert exc.status_code == 404

        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": True}
        svc = getattr(module, svc_attr)
        fetch_name = {"azure_service": "list_app_credentials",
                      "gcp_service": "list_service_account_keys"}[svc_attr]
        original = getattr(svc, fetch_name)

        async def good():
            return cid.listing([])
        setattr(svc, fetch_name, good)
        out = _run(route(None))
        assert out["state"] == cid.STATE_OK and out["cached_at"] == "now"

        async def bad():
            raise error_cls("boom")
        setattr(svc, fetch_name, bad)
        try:
            _run(route(None))
            raise AssertionError("a provider failure must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
        setattr(svc, fetch_name, original)
    finally:
        feature_flags.flags, cache_service.get_or_refresh = saved


def test_azure_route_is_404_off_503_on_error_and_serves_the_listing():
    from web_dashboard.api import azure
    from web_dashboard.services.azure_service import AzureError
    _route_case(azure, "azure_identities", "azure_service", AzureError)


def test_gcp_route_is_404_off_503_on_error_and_serves_the_listing():
    from web_dashboard.api import gcp
    from web_dashboard.services.gcp_service import GCPError
    _route_case(gcp, "gcp_identities", "gcp_service", GCPError)


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


def test_the_azure_wrapper_asks_graph_with_a_bearer_token_and_reads_the_answer():
    import httpx
    from web_dashboard.services import azure_service
    asked = []

    class _Client:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None):
            asked.append((url, headers))
            if sum(a[0] != "scope" for a in asked) == 1:
                return _Resp(200, {"value": [_app("a", [_cred("s", 1, 9)])]})
            return _Resp(200, None)

    class _Cred:
        def get_token(self, scope):
            asked.append(("scope", scope))
            return type("T", (), {"token": "tok"})()

    async def fake_creds():
        return _Cred(), "sub"
    saved = (httpx.Client, azure_service._ensure_creds)
    httpx.Client, azure_service._ensure_creds = _Client, fake_creds
    try:
        out = _run(azure_service.list_app_credentials())
    finally:
        httpx.Client, azure_service._ensure_creds = saved
    assert out["count"] == 1 and out["identities"][0]["cloud"] == "azure"
    assert any(a[0] == "scope" and a[1].endswith("/.default") for a in asked)
    bearer = [a[1]["Authorization"] for a in asked if a[0] != "scope"]
    assert bearer and bearer[0] == "Bearer tok"


def test_the_gcp_wrapper_lists_the_configured_project_and_survives_a_bodyless_reply():
    from web_dashboard.services import gcp_service
    asked = []

    class _Session:
        def get(self, url, timeout=None):
            asked.append(url)
            if "/keys" in url:
                return _Resp(200, None)  # no JSON body: treated as no keys, not a crash
            return _Resp(200, {"accounts": [{"email": "a@p.iam"}]})
    saved = (gcp_service._authed_session, gcp_service._gcp_project)
    gcp_service._authed_session, gcp_service._gcp_project = (lambda: _Session()), (lambda: "proj-1")
    try:
        out = _run(gcp_service.list_service_account_keys())
    finally:
        gcp_service._authed_session, gcp_service._gcp_project = saved
    assert out["state"] == cid.STATE_OK and out["count"] == 0
    assert asked[0].startswith("https://iam.googleapis.com/v1/projects/proj-1/serviceAccounts")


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


def test_the_routes_are_get_only_and_admin_gated():
    for cloud in ("aws", "azure", "gcp"):
        src = _read("web_dashboard", "api", f"{cloud}.py")
        block = src.split('@router.get("/identities"', 1)[1].split("@router.get(", 1)[0]
        assert "Depends(require_admin)" in block, cloud
        assert not re.search(r"@router\.(post|put|patch|delete)\(\"/identities", src), cloud


# ── the page ──────────────────────────────────────────────────────────────────

def test_the_page_is_flag_gated_in_the_route_and_the_nav():
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/identities" in {getattr(r, "path", "") for r in all_routes(app)}
    main = _read("web_dashboard", "main.py")
    block = main.split('@app.get("/identities"', 1)[1].split("@app.get(", 1)[0]
    assert '_feature_gate("cloud_identity_discovery_enabled")' in main.split(
        'async def identities_page', 1)[0].rsplit('@app.get("/identities"', 1)[1]
    assert "identities/index.html" in block
    nav = _read("web_dashboard", "templates", "_nav_links.html")
    link = nav.split('data-nav="identities"', 1)[0].rsplit("{%", 1)[-1]
    assert "cloud_identity_discovery_enabled" in link
    assert 'x-show="$store.auth.isAdmin" data-nav="identities"' in nav


def test_the_page_handler_renders_its_template():
    from web_dashboard import main
    seen = {}

    class _T:
        def TemplateResponse(self, request, name, ctx):
            seen["name"], seen["ctx"] = name, ctx
            return "rendered"
    saved = main.templates
    main.templates = _T()
    try:
        out = _run(main.identities_page("req"))
    finally:
        main.templates = saved
    assert out == "rendered" and seen["name"] == "identities/index.html"
    assert seen["ctx"]["request"] == "req"


def test_the_page_compiles_and_only_reads():
    from web_dashboard.main import templates
    templates.env.get_template("identities/index.html")
    src = _read("web_dashboard", "templates", "identities", "index.html")
    # Every call goes through API.get: no write verb, and no bare fetch (anonymous here).
    assert "API.get(" in src
    assert not re.search(r"API\.(post|put|patch|delete)\(|\bfetch\(|\bmethod:", src)
    # It names the three clouds' routes and never prints a secret-shaped field.
    assert "'/api/' + c.key + '/identities'" in src
    assert not re.search(r"secretText|privateKeyData|secret_key", src, re.I)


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
    paths = {getattr(r, "path", "") for r in all_routes(app)}
    for cloud in ("aws", "azure", "gcp"):
        assert f"/api/{cloud}/identities" in paths, cloud
        src = _read("web_dashboard", "api", f"{cloud}.py")
        block = src.split('@router.get("/identities"', 1)[1].split("@router.get(", 1)[0]
        assert "status_code=404" in block, cloud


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
