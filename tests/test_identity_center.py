"""AWS IAM Identity Center, read-only: what is listed, and what an empty answer means.

The load-bearing test is the empty list. Outside the management account, or in another
region, ``ListInstances`` answers ``[]`` rather than refusing; the module must say which
case it is (``elsewhere``) and never return ``ok`` with nothing in it.

Run: python tests/test_identity_center.py   (or under pytest)
"""
import os
import re
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="idc-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-identity-center")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("idc")

from web_dashboard.services import identity_center as ic  # noqa: E402

INST = "arn:aws:sso:::instance/ssoins-1"
STORE = "d-1234567890"
PS_ADMIN = "arn:aws:sso:::permissionSet/ssoins-1/ps-admin"
PS_READ = "arn:aws:sso:::permissionSet/ssoins-1/ps-read"


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Sso:
    """sso-admin, as far as the module uses it. ``pages`` splits a list into NextToken pages."""
    def __init__(self, instances=None, deny=(), pages=False):
        self.instances = [{"InstanceArn": INST, "IdentityStoreId": STORE, "Name": "org",
                           "OwnerAccountId": "111111111111", "Status": "ACTIVE"}] \
            if instances is None else instances
        self.deny, self.pages, self.calls = set(deny), pages, []
        self.sets = {PS_ADMIN: ("Admin", ["AdministratorAccess"], ["222222222222", "333333333333"]),
                     PS_READ: ("ReadOnly", ["ReadOnlyAccess", "ViewOnlyAccess"], ["222222222222"])}
        self.assign = {("222222222222", PS_ADMIN): [("GROUP", "g-ops")],
                       ("333333333333", PS_ADMIN): [("USER", "u-alice"), ("USER", "u-ghost")],
                       ("222222222222", PS_READ): [("GROUP", "g-dev")]}

    def _page(self, name, field, items, kwargs):
        self.calls.append((name, kwargs))
        if name in self.deny:
            raise _ClientError("AccessDeniedException")
        if not self.pages or len(items) < 2:
            return {field: items}
        if kwargs.get("NextToken"):
            return {field: items[1:]}
        return {field: items[:1], "NextToken": "t"}

    def list_instances(self, **kw):
        return self._page("list_instances", "Instances", self.instances, kw)

    def list_permission_sets(self, **kw):
        return self._page("list_permission_sets", "PermissionSets", list(self.sets), kw)

    def describe_permission_set(self, InstanceArn, PermissionSetArn):
        self.calls.append(("describe_permission_set", PermissionSetArn))
        name = self.sets[PermissionSetArn][0]
        return {"PermissionSet": {"Name": name, "Description": f"{name} access",
                                  "SessionDuration": "PT8H"}}

    def list_managed_policies_in_permission_set(self, PermissionSetArn, **kw):
        return self._page("list_managed_policies", "AttachedManagedPolicies",
                          [{"Name": n} for n in self.sets[PermissionSetArn][1]], kw)

    def list_accounts_for_provisioned_permission_set(self, PermissionSetArn, **kw):
        return self._page("list_accounts", "AccountIds", self.sets[PermissionSetArn][2], kw)

    def list_account_assignments(self, AccountId, PermissionSetArn, **kw):
        rows = [{"PrincipalType": t, "PrincipalId": p}
                for t, p in self.assign.get((AccountId, PermissionSetArn), [])]
        return self._page("list_account_assignments", "AccountAssignments", rows, kw)


class _Store:
    def __init__(self, users=None, groups=None, deny=False):
        self.deny = deny
        self.users = users if users is not None else [
            {"UserId": "u-alice", "UserName": "alice", "DisplayName": "Alice",
             "Emails": [{"Value": "a@x.example", "Primary": False},
                        {"Value": "alice@x.example", "Primary": True}]},
            {"UserId": "u-bob", "UserName": "bob"}]
        self.groups = groups if groups is not None else [
            {"GroupId": "g-ops", "DisplayName": "ops", "Description": "Operations"},
            {"GroupId": "g-dev", "DisplayName": "dev"}]

    def list_users(self, **kw):
        if self.deny:
            raise _ClientError("AccessDeniedException")
        return {"Users": self.users}

    def list_groups(self, **kw):
        return {"Groups": self.groups}


class _Org:
    def __init__(self, management="999999999999", error=None):
        self.management, self.error = management, error

    def describe_organization(self):
        if self.error:
            raise _ClientError(self.error)
        return {"Organization": {"MasterAccountId": self.management}}


class _Sts:
    def __init__(self, account="111111111111", fail=False):
        self.account, self.fail = account, fail

    def get_caller_identity(self):
        if self.fail:
            raise RuntimeError("no network")
        return {"Account": self.account}


def _make(sso=None, store=None, org=None, sts=None):
    clients = {"sso-admin": sso or _Sso(), "identitystore": store or _Store(),
               "organizations": org or _Org(), "sts": sts or _Sts()}
    return lambda service: clients[service]


# ── a full read ───────────────────────────────────────────────────────────────

def test_a_full_read_lists_sets_assignments_users_and_groups():
    out = ic.read_sync(_make(sso=_Sso(pages=True)), "us-east-1")
    assert out["state"] == "ok" and out["region"] == "us-east-1" and not out["truncated"]
    assert out["counts"] == {"instances": 1, "permission_sets": 2, "assignments": 4,
                             "users": 2, "groups": 2}
    (inst,) = out["instances"]
    assert (inst["arn"], inst["identity_store_id"], inst["owner_account"]) == \
        (INST, STORE, "111111111111")
    admin, read = inst["permission_sets"]
    assert admin["name"] == "Admin" and admin["admin"] and admin["accounts"] == 2
    assert admin["session_duration"] == "PT8H" and admin["description"] == "Admin access"
    assert read["managed_policies"] == ["ReadOnlyAccess", "ViewOnlyAccess"] and not read["admin"]
    rows = {(a["account"], a["permission_set"], a["principal_type"], a["principal"], a["admin"])
            for a in inst["assignments"]}
    assert rows == {("222222222222", "Admin", "GROUP", "ops", True),
                    ("333333333333", "Admin", "USER", "alice", True),
                    # an id the principal list did not hold stays an id
                    ("333333333333", "Admin", "USER", "u-ghost", True),
                    ("222222222222", "ReadOnly", "GROUP", "dev", False)}
    alice = inst["users"][0]
    assert alice == {"id": "u-alice", "user_name": "alice", "display_name": "Alice",
                     "email": "alice@x.example"}
    assert inst["users"][1]["email"] == ""
    assert inst["groups"][0]["description"] == "Operations"


def test_iam_full_access_also_reads_as_admin():
    sso = _Sso()
    sso.sets[PS_READ] = ("Iam", ["IAMFullAccess"], ["222222222222"])
    (inst,) = ic.read_sync(_make(sso=sso), "r")["instances"]
    assert all(ps["admin"] for ps in inst["permission_sets"])


# ── the empty list is never "none" ───────────────────────────────────────────

def test_a_member_account_is_told_to_use_the_management_account():
    out = ic.read_sync(_make(sso=_Sso(instances=[])), "us-east-1")
    assert out["state"] == "elsewhere" and out["instances"] == []
    assert out["account"] == "111111111111"
    assert "111111111111" in out["detail"] and "999999999999" in out["detail"]
    assert "delegated administrator" in out["detail"]


def test_the_management_account_in_the_wrong_region_is_told_to_set_the_region():
    out = ic.read_sync(_make(sso=_Sso(instances=[]), org=_Org("111111111111")), "eu-west-1")
    assert out["state"] == "elsewhere"
    assert "eu-west-1" in out["detail"] and "identity_center_region" in out["detail"]


def test_a_standalone_account_and_a_refused_organizations_call_are_named():
    out = ic.read_sync(_make(sso=_Sso(instances=[]),
                             org=_Org(error="AWSOrganizationsNotInUseException")), "r")
    assert out["state"] == "elsewhere" and "not part of an AWS organisation" in out["detail"]
    out = ic.read_sync(_make(sso=_Sso(instances=[]), org=_Org(error="AccessDeniedException"),
                             sts=_Sts(fail=True)), "r")
    assert out["state"] == "elsewhere" and "DescribeOrganization was refused" in out["detail"]
    assert out["account"] == ""


def test_ok_never_comes_back_empty():
    for org in (_Org(), _Org("111111111111"), _Org(error="AccessDeniedException")):
        out = ic.read_sync(_make(sso=_Sso(instances=[]), org=org), "r")
        assert out["state"] != "ok"


# ── refusals and caps ─────────────────────────────────────────────────────────

def test_a_refusal_names_the_action_and_is_not_an_empty_list():
    for denied, action in (("list_instances", "sso:ListInstances"),
                           ("list_permission_sets", "sso:ListPermissionSets"),
                           ("list_account_assignments", "sso:ListAccountAssignments")):
        out = ic.read_sync(_make(sso=_Sso(deny={denied})), "r")
        assert out["state"] == "no_permission" and action in out["detail"], (denied, out)
        assert out["instances"] == []
    out = ic.read_sync(_make(store=_Store(deny=True)), "r")
    assert out["state"] == "no_permission" and "identitystore:ListUsers" in out["detail"]


def test_other_errors_propagate_to_the_caller():
    class Broken(_Sso):
        def list_permission_sets(self, **kw):
            raise _ClientError("ThrottlingException")
    try:
        ic.read_sync(_make(sso=Broken()), "r")
        raise AssertionError("a throttle must reach the route as an error")
    except _ClientError:
        pass


def test_the_caps_say_the_read_was_truncated():
    saved = (ic.MAX_PERMISSION_SETS, ic.MAX_PRINCIPALS, ic.MAX_ASSIGNMENT_CALLS,
             ic.MAX_INSTANCES)
    try:
        ic.MAX_PERMISSION_SETS = 1
        assert ic.read_sync(_make(), "r")["truncated"]
        ic.MAX_PERMISSION_SETS = saved[0]
        ic.MAX_PRINCIPALS = 1
        out = ic.read_sync(_make(), "r")
        assert out["truncated"] and out["counts"]["users"] == 1 and out["counts"]["groups"] == 1
        ic.MAX_PRINCIPALS = saved[1]
        ic.MAX_ASSIGNMENT_CALLS = 1
        out = ic.read_sync(_make(), "r")
        assert out["truncated"] and out["counts"]["assignments"] == 1
        ic.MAX_ASSIGNMENT_CALLS = saved[2]
        ic.MAX_INSTANCES = 1
        two = _Sso()
        two.instances = two.instances * 2
        out = ic.read_sync(_make(sso=two), "r")
        assert out["truncated"] and out["counts"]["instances"] == 1
    finally:
        (ic.MAX_PERMISSION_SETS, ic.MAX_PRINCIPALS, ic.MAX_ASSIGNMENT_CALLS,
         ic.MAX_INSTANCES) = saved


def test_the_module_only_reads():
    src = _read("web_dashboard", "services", "identity_center.py")
    calls = set(re.findall(r"\b(?:sso|store|org|sts)\.([a-z_]+)\b", src))
    writes = {c for c in calls if c.split("_")[0] in
              {"create", "delete", "put", "update", "attach", "detach", "provision", "tag"}}
    assert not writes, writes
    assert calls >= {"list_instances", "list_account_assignments", "list_users"}, calls


# ── the AWS wrapper, the route, the flag ──────────────────────────────────────

def test_the_aws_wrapper_uses_the_identity_center_region_when_set():
    import asyncio
    from web_dashboard.services import aws_service, config_service
    made = []

    class Meta:
        region_name = "us-east-2"

    def aws_client(service, region="", *, pinned=False):
        made.append((service, region, pinned))
        c = _make()(service)
        c.meta = Meta()
        return c

    async def thread(fn, *a):
        return fn(*a)

    saved = (aws_service.aws_client, aws_service._to_thread, config_service.get)
    try:
        aws_service.aws_client, aws_service._to_thread = aws_client, thread
        config_service.get = lambda key, default=None: "eu-west-1" \
            if key == "identity_center_region" else default
        out = asyncio.run(aws_service.read_identity_center())
        assert out["region"] == "eu-west-1" and made[0] == ("sso-admin", "eu-west-1", True)
        made.clear()
        config_service.get = lambda key, default=None: default
        out = asyncio.run(aws_service.read_identity_center())
        assert out["region"] == "us-east-2" and made[0] == ("sso-admin", "", False)
        assert ("identitystore", "", False) in made

        from botocore.exceptions import NoCredentialsError

        def no_creds(service, region="", *, pinned=False):
            raise NoCredentialsError()
        aws_service.aws_client = no_creds
        try:
            asyncio.run(aws_service.read_identity_center())
            raise AssertionError("missing credentials must be AWSError")
        except aws_service.AWSError:
            pass
    finally:
        aws_service.aws_client, aws_service._to_thread, config_service.get = saved


def test_the_route_serves_through_the_cache_and_maps_aws_errors_to_503():
    import asyncio
    from fastapi import HTTPException
    from web_dashboard.api import identity_center as api
    from web_dashboard.services import cache_service

    async def ok(key, ttl, fetch):
        assert key == "identity_center" and ttl == api._TTL
        return {"state": "ok"}, "2026-12-21T00:00:00"

    async def boom(key, ttl, fetch):
        from web_dashboard.services.aws_service import AWSError
        raise AWSError("no creds")
    saved = cache_service.get_or_refresh
    try:
        cache_service.get_or_refresh = ok
        assert asyncio.run(api.read(_=None)) == {"state": "ok", "cached_at": "2026-12-21T00:00:00"}
        cache_service.get_or_refresh = boom
        try:
            asyncio.run(api.read(_=None))
            raise AssertionError("an AWS error must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        cache_service.get_or_refresh = saved


def test_the_router_is_admin_only_get_only_and_mounted_behind_the_flag():
    src = _read("web_dashboard", "api", "identity_center.py")
    assert src.count("@router.") == src.count("@router.get(") == 1
    assert src.count("Depends(require_admin)") == 1
    main = _read("web_dashboard", "main.py")
    assert re.search(r'identity_center_api\.router,\s*dependencies=\[_feature_gate\('
                     r'"identity_center_enabled"\)\]', main)
    assert re.search(r'@app\.get\("/identity-center".*?_feature_gate\("identity_center_enabled"\)',
                     main, re.S)
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/api/identity-center" in {getattr(r, "path", "") for r in all_routes(app)}


def test_the_flag_ships_off_and_is_a_preview_flag_with_a_region_panel():
    from web_dashboard.config import settings
    from web_dashboard.services import feature_flags
    from web_dashboard.api.setup import (_CONFIG_ONLY_FEATURES, _FEATURE_MODELS,
                                         _PREVIEW_FLAG_CONFIG, _PREVIEW_FLAGS)
    assert settings.identity_center_enabled is False and settings.identity_center_region == ""
    assert "identity_center_enabled" in feature_flags.flags()
    assert "identity_center" in feature_flags.feature_map()
    assert "identity_center_enabled" in _PREVIEW_FLAGS
    assert _PREVIEW_FLAG_CONFIG["identity_center_enabled"] == "identity_center"
    assert "identity_center" in _CONFIG_ONLY_FEATURES
    assert list(_FEATURE_MODELS["identity_center"].model_fields) == ["identity_center_region"]
    link = _read("web_dashboard", "templates", "_nav_links.html")
    assert "{% if identity_center_enabled %}" in link and 'href="/identity-center"' in link
    assert '{%- include "settings/panels/identity_center.html" %}' in _read(
        "web_dashboard", "templates", "settings.html")


def test_the_page_reads_through_the_api_helper_and_has_no_action():
    page = _read("web_dashboard", "templates", "identity_center", "index.html")
    assert "API.get('/api/identity-center')" in page
    assert "data.state === 'elsewhere'" in page
    for verb in ("API.post", "API.put", "API.patch", "API.delete", "fetch("):
        assert verb not in page, verb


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
