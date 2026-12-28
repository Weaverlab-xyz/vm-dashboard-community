"""AWS IAM Identity Center as a read-only cloud identity provider
(services/directory_idp/aws_identity_center).

Runs against fake ``identitystore`` and ``sso-admin`` clients only. What it pins:

- no secret is stored: the calls go out under the dashboard's own AWS identity, to the
  region on the row, and nothing is cached as a header;
- registration reads the identity store from ``sso-admin:ListInstances``: a blank store id
  takes the only instance, a named one must be among them, and an empty list (not the
  management account, or the wrong region) is refused with that reason;
- the region defaults to the Identity Center page's region, then the AWS region;
- the same store in the same region cannot be registered twice;
- search is an exact-match filter on UserName / DisplayName, paging passes AWS's
  NextToken back only after a format check, and ids are checked before they are sent;
- AWS errors become IdPError messages that name the refused action;
- writes are refused three ways: the registration toggle, the later toggle, and the
  provider's own add/remove.

Run: python tests/test_directory_idp_aws_identity_center.py   (or under pytest)
"""
import asyncio
import json
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="idp-idc-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-idp-idc-tests")

from tests._schema import build_schema  # noqa: E402

build_schema("idp_idc")

from web_dashboard.database import ManagedDirectory, SessionLocal  # noqa: E402
from web_dashboard.services import aws_service, config_service  # noqa: E402
from web_dashboard.services import directory_idp  # noqa: E402
from web_dashboard.services import directory_service as ds  # noqa: E402
from web_dashboard.services.directory_idp import aws_identity_center as idc  # noqa: E402
from web_dashboard.services.directory_idp.base import IdPConnection, IdPError  # noqa: E402

STORE = "d-0123456789"
OTHER = "d-9876543210"
REGION = "us-east-1"


def _run(coro):
    return asyncio.run(coro)


class _AWSFail(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": "no"}}


class _Store:
    """The identitystore API, as far as the provider uses it."""

    def __init__(self):
        self.calls = []
        self.fail = None
        self.users = {
            "u1": {"UserId": "u1", "UserName": "alice", "DisplayName": "Alice A",
                   "Emails": [{"Value": "a2@example.com"},
                              {"Value": "alice@example.com", "Primary": True}]},
            "u2": {"UserId": "u2", "UserName": "bob", "DisplayName": "Bob B",
                   "Emails": [{"Value": "bob@example.com"}]},
            "u3": {"UserId": "u3", "UserName": "carol", "DisplayName": "Carol C"},
        }
        self.groups = {
            "g1": {"GroupId": "g1", "DisplayName": "Admins", "Description": "the admins"},
            "g2": {"GroupId": "g2", "DisplayName": "Readers"},
        }
        self.members = {"g1": ["u1", "u2"], "g2": ["u1"]}

    def _call(self, name, kw):
        self.calls.append((name, kw))
        if self.fail:
            raise self.fail
        assert kw["IdentityStoreId"] == STORE, kw

    @staticmethod
    def _page(items, kw, key):
        size = kw.get("MaxResults", 100)
        start = int(kw.get("NextToken", "0").replace("tok-", "") or 0)
        out = {key: items[start:start + size]}
        if start + size < len(items):
            out["NextToken"] = f"tok-{start + size}"
        return out

    @staticmethod
    def _filtered(items, kw, attr):
        for f in kw.get("Filters") or []:
            assert f["AttributePath"] == attr
            items = [i for i in items if i.get(attr) == f["AttributeValue"]]
        return items

    def list_users(self, **kw):
        self._call("list_users", kw)
        return self._page(self._filtered(list(self.users.values()), kw, "UserName"), kw, "Users")

    def list_groups(self, **kw):
        self._call("list_groups", kw)
        return self._page(self._filtered(list(self.groups.values()), kw, "DisplayName"),
                          kw, "Groups")

    def describe_group(self, **kw):
        self._call("describe_group", kw)
        if kw["GroupId"] not in self.groups:
            raise _AWSFail("ResourceNotFoundException")
        return self.groups[kw["GroupId"]]

    def describe_user(self, **kw):
        self._call("describe_user", kw)
        return self.users[kw["UserId"]]

    def list_group_memberships(self, **kw):
        self._call("list_group_memberships", kw)
        rows = [{"GroupId": kw["GroupId"], "MemberId": {"UserId": u}}
                for u in self.members.get(kw["GroupId"], [])]
        return self._page(rows, kw, "GroupMemberships")

    def list_group_memberships_for_member(self, **kw):
        self._call("list_group_memberships_for_member", kw)
        uid = kw["MemberId"]["UserId"]
        rows = [{"GroupId": g, "MemberId": {"UserId": uid}}
                for g, us in self.members.items() if uid in us]
        kw = dict(kw, MaxResults=1)          # one per page, to walk the pages
        return self._page(rows, kw, "GroupMemberships")


class _SSO:
    def __init__(self, stores):
        self.stores = stores
        self.fail = None

    def list_instances(self):
        if self.fail:
            raise self.fail
        return {"Instances": [{"InstanceArn": f"arn:aws:sso:::instance/ssoins-{s}",
                               "IdentityStoreId": s} for s in self.stores]}


class _Fakes:
    def __init__(self, stores=(STORE,)):
        self.store = _Store()
        self.sso = _SSO(list(stores))
        self.regions = []
        self._orig = idc.client

    def __enter__(self):
        def client(service, region):
            self.regions.append((service, region))
            return {"identitystore": self.store, "sso-admin": self.sso}[service]
        idc.client = client
        return self

    def __exit__(self, *exc):
        idc.client = self._orig


def _conn(**kw):
    base = dict(directory_id="d1", provider="aws_identity_center", endpoint=REGION,
                tenant_id=STORE, client_id="", auth_mode="dashboard_aws", secret="",
                options={}, page_size=2, writes_enabled=False)
    base.update(kw)
    return IdPConnection(**base)


def _refuses(fn, needle, exc=IdPError):
    try:
        fn()
    except exc as e:
        assert needle in str(e), f"{needle!r} not in {e}"
        return str(e)
    raise AssertionError(f"no {exc.__name__} containing {needle!r}")


def _clear():
    db = SessionLocal()
    db.query(ManagedDirectory).delete()
    db.commit()
    db.close()


def test_users_and_groups_read_with_exact_search_and_paging():
    with _Fakes() as f:
        c = _conn()
        page = _run(idc.list_users(c, "dashboard_aws"))
        assert [u["login"] for u in page["items"]] == ["alice", "bob"]
        assert page["items"][0]["email"] == "alice@example.com"     # the primary one
        assert page["items"][1]["email"] == "bob@example.com"       # else the first
        assert page["next"] == "tok-2"
        page = _run(idc.list_users(c, "dashboard_aws", cursor=page["next"]))
        assert [u["login"] for u in page["items"]] == ["carol"] and page["next"] == ""
        assert page["items"][0]["email"] == ""
        page = _run(idc.list_users(c, "dashboard_aws", q=" bob "))
        assert [u["login"] for u in page["items"]] == ["bob"]
        assert f.store.calls[-1][1]["Filters"] == [{"AttributePath": "UserName",
                                                    "AttributeValue": "bob"}]
        assert _run(idc.list_users(c, "dashboard_aws", q="bo"))["items"] == []   # exact only
        groups = _run(idc.list_groups(c, "dashboard_aws", q="Admins"))["items"]
        assert [(g["id"], g["name"], g["description"]) for g in groups] == [
            ("g1", "Admins", "the admins")]
        assert groups[0]["editable_reason"] == idc.READ_ONLY
        assert _run(idc.get_group(c, "dashboard_aws", "g2"))["name"] == "Readers"
        members = _run(idc.group_members(c, "dashboard_aws", "g1"))
        assert [u["id"] for u in members["items"]] == ["u1", "u2"] and members["next"] == ""
        mine = _run(idc.user_groups(c, "dashboard_aws", "u1"))
        assert [g["name"] for g in mine["items"]] == ["Admins", "Readers"]
        assert mine["next"] == ""
        assert idc.group_editable({"id": "g1"}) == idc.READ_ONLY
        # Every call went to the identity store in the row's region.
        assert set(f.regions) == {("identitystore", REGION)}
        assert all(kw["MaxResults"] <= 100 for name, kw in f.store.calls if "MaxResults" in kw)


def test_page_size_is_capped_at_the_api_limit():
    with _Fakes() as f:
        _run(idc.list_groups(_conn(page_size=500), "dashboard_aws"))
        assert f.store.calls[-1][1]["MaxResults"] == 100


def test_ids_and_cursors_are_checked_before_they_are_sent():
    with _Fakes() as f:
        c = _conn()
        _refuses(lambda: _run(idc.get_group(c, "h", "../x")), "not a group id")
        _refuses(lambda: _run(idc.group_members(c, "h", "")), "not a group id")
        _refuses(lambda: _run(idc.user_groups(c, "h", "a b")), "not a user id")
        _refuses(lambda: _run(idc.list_users(c, "h", cursor="tok 1")), "page cursor")
        _refuses(lambda: _run(idc.list_groups(c, "h", cursor="x\ty")), "page cursor")
        assert f.store.calls == []


def test_aws_errors_name_the_refused_action():
    with _Fakes() as f:
        c = _conn()
        f.store.fail = _AWSFail("AccessDeniedException")
        msg = _refuses(lambda: _run(idc.list_users(c, "h")), "lacks a permission")
        assert "identitystore:ListUsers" in msg
        f.store.fail = _AWSFail("ThrottlingException")
        _refuses(lambda: _run(idc.list_groups(c, "h")), "AWS refused identitystore:ListGroups")
        f.store.fail = ConnectionError("down")
        _refuses(lambda: _run(idc.list_groups(c, "h")), "could not reach AWS")
        f.store.fail = aws_service.AWSError("AWS credentials are not configured")
        _refuses(lambda: _run(idc.test(c, "h")), "not configured")
        f.store.fail = None
        _refuses(lambda: _run(idc.get_group(c, "h", "gone")), "not found")


def test_test_reads_one_user_and_says_read_only():
    with _Fakes() as f:
        out = _run(idc.test(_conn(), "h"))
        assert out["ok"] and "Read-only" in out["detail"] and STORE in out["detail"]
        assert f.store.calls[-1][1]["MaxResults"] == 1
        f.store.users = {}
        assert "no users yet" in _run(idc.test(_conn(), "h"))["detail"]


def test_writes_are_refused_by_the_provider():
    _refuses(lambda: _run(idc.add_member(_conn(writes_enabled=True), "h", "g1", "u1")),
             "read-only")
    _refuses(lambda: _run(idc.remove_member(_conn(writes_enabled=True), "h", "g1", "u1")),
             "read-only")


def test_resolve_finds_or_checks_the_identity_store():
    with _Fakes() as f:
        assert _run(idc.resolve(REGION, "")) == STORE
        assert _run(idc.resolve(REGION, STORE)) == STORE
        _refuses(lambda: _run(idc.resolve(REGION, OTHER)), "is not an instance")
        f.sso.stores = [STORE, OTHER]
        _refuses(lambda: _run(idc.resolve(REGION, "")), "name the identity store")
        assert _run(idc.resolve(REGION, OTHER)) == OTHER
        f.sso.stores = []
        _refuses(lambda: _run(idc.resolve(REGION, "")), "no instance is visible")
        f.sso.fail = _AWSFail("AccessDeniedException")
        _refuses(lambda: _run(idc.resolve(REGION, "")), "sso:ListInstances was refused")
        f.sso.fail = _AWSFail("ValidationException")
        _refuses(lambda: _run(idc.resolve(REGION, "")), "ValidationException")
        f.sso.fail = aws_service.AWSError("AWS credentials are not configured")
        _refuses(lambda: _run(idc.resolve(REGION, "")), "not configured")
        assert set(f.regions) == {("sso-admin", REGION)}


def test_no_secret_and_no_cached_header():
    class Row:
        id = "r-idc"
        provider = "aws_identity_center"
        endpoint = REGION
        tenant_id = STORE
        client_id = ""
        auth_mode = "dashboard_aws"
        credentials_ref = None
        options = "{}"
        writes_enabled = False
        workgroup = None
    _module, conn, header = _run(directory_idp.authorize(Row()))
    assert header == "dashboard_aws" and conn.secret == ""
    assert "r-idc" not in directory_idp._cache
    assert directory_idp.credential_kind("", "dashboard_aws") == "dashboard_aws"


def test_registration_resolves_the_store_and_refuses_writes():
    _clear()
    orig = config_service.get
    settings = {"identity_center_region": "", "aws_region": "US-EAST-1"}
    config_service.get = lambda key, *a, **k: settings.get(key, orig(key, *a, **k))
    db = SessionLocal()
    try:
        with _Fakes() as f:
            p = lambda **kw: ds.idp_problem(db, provider="aws_identity_center",  # noqa: E731
                                            auth_mode="dashboard_aws", **kw)
            assert "region" in p(endpoint="nowhere")
            assert "identity store" in p(endpoint=REGION, tenant_id="d-12")
            assert p() == ""                       # the AWS region fills the gap
            _refuses(lambda: _run(ds.register_idp(
                db, provider="aws_identity_center", writes_enabled=True, created_by="alice")),
                "read-only", ds.DirectoryError)
            f.sso.stores = []
            _refuses(lambda: _run(ds.register_idp(
                db, provider="aws_identity_center", created_by="alice")),
                "no instance is visible", ds.DirectoryError)
            f.sso.stores = [STORE]
            settings["identity_center_region"] = REGION      # the page's own region wins
            settings["aws_region"] = "eu-west-1"
            row, result = _run(ds.register_idp(
                db, provider="aws_identity_center", created_by="alice"))
            assert result["ok"]
            assert (row.endpoint, row.tenant_id, row.name) == (
                REGION, STORE, f"Identity Center {STORE} ({REGION})")
            assert row.credentials_ref is None and row.auth_mode == "dashboard_aws"
            assert not row.writes_enabled
            assert ds.to_dict(row)["credential_kind"] == "dashboard_aws"
            assert "already registered" in p(endpoint=REGION, tenant_id=STORE)
            _refuses(lambda: _run(ds.register_idp(
                db, provider="aws_identity_center", endpoint=REGION, created_by="bob")),
                "already registered", ds.DirectoryError)
            # A different store id that is not an instance there is refused, not stored.
            _refuses(lambda: _run(ds.register_idp(
                db, provider="aws_identity_center", tenant_id=OTHER, created_by="bob")),
                "is not an instance", ds.DirectoryError)
            _refuses(lambda: ds.update_idp(db, row, writes_enabled=True), "read-only",
                     ds.DirectoryError)
            assert ds.update_idp(db, row, name="Org SSO").name == "Org SSO"
            _refuses(lambda: _run(ds.change_membership(row, group_id="g1", user_id="u3",
                                                       action="add")),
                     "writes are off", ds.DirectoryError)
            assert json.loads(row.options) == {}
    finally:
        config_service.get = orig
        db.close()
        _clear()


def test_options_endpoint_and_catalog_know_the_provider():
    from web_dashboard.api import directories as api
    from web_dashboard.services import entitle_directory_link, ps_directory_catalog
    out = api.idp_options(user=None)
    assert [x for x in out["providers"] if x["id"] == "aws_identity_center"] == [
        {"id": "aws_identity_center", "label": "AWS IAM Identity Center",
         "auth_modes": ["dashboard_aws"], "options": []}]
    assert "aws_identity_center" in out["read_only_providers"]
    assert ps_directory_catalog.IDP_PROVIDERS == ds.IDP_PROVIDERS
    assert "iam identity center" in entitle_directory_link.APPLICATION_HINTS["aws_identity_center"]


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except Exception:
            failures += 1
            print(f"FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
