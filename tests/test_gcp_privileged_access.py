"""GCP privileged access, read-only: project admin, admin service accounts, PAM.

Fakes only: one ``call`` that answers known URLs and fails on any other, so a write (or a
read of a key's material) cannot pass. The load-bearing tests: a time-bound binding (how
PAM grants land) is not standing; who can act as an admin service account includes the
project-wide grants; a refusal is a state that names the permission, never an empty list.

Run: python tests/test_gcp_privileged_access.py   (or under pytest)
"""
import asyncio
import os
import re
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="gcp-pa-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-gcp-privileged-access")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("gcp_pa")

from web_dashboard.services import gcp_privileged_access as gpa  # noqa: E402

P = "proj-1"
ADMIN_SA = f"deployer@{P}.iam.gserviceaccount.com"
QUIET_SA = f"quiet@{P}.iam.gserviceaccount.com"
DEFAULT_SA = "123456-compute@developer.gserviceaccount.com"
GONE_SA = f"gone@{P}.iam.gserviceaccount.com"
OUTSIDE_SA = "ci@other-proj.iam.gserviceaccount.com"
CRM = f"https://cloudresourcemanager.googleapis.com/v1/projects/{P}:getIamPolicy"
IAM = f"https://iam.googleapis.com/v1/projects/{P}/serviceAccounts"
ROLES = f"https://iam.googleapis.com/v1/projects/{P}/roles?view=FULL&pageSize=100"
CUSTOM = f"projects/{P}/roles/deployer"
PAM = (f"https://privilegedaccessmanager.googleapis.com/v1/projects/{P}/locations/global/"
       "entitlements?pageSize=100")


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _policy():
    return {"version": 3, "bindings": [
        {"role": "roles/owner", "members": ["user:alice@example.test", f"serviceAccount:{ADMIN_SA}"]},
        {"role": "roles/editor", "members": [f"serviceAccount:{DEFAULT_SA}",
                                             f"serviceAccount:{GONE_SA}",
                                             f"serviceAccount:{OUTSIDE_SA}"]},
        # How a PAM grant lands: a time condition.
        {"role": "roles/resourcemanager.projectIamAdmin", "members": ["user:bob@example.test"],
         "condition": {"title": "PAM grant", "expression":
                       'request.time < timestamp("2026-12-22T18:00:00Z")'}},
        # Another condition is not an end.
        {"role": "roles/iam.securityAdmin", "members": ["group:ops@example.test"],
         "condition": {"title": "only buckets",
                       "expression": 'resource.name.startsWith("projects/_/buckets/x")'}},
        {"role": "roles/viewer", "members": ["domain:example.test"]},
        # Project-wide impersonation: every service account here.
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:sre@example.test"]},
        {"role": "roles/iam.serviceAccountUser", "members": ["user:temp@example.test"],
         "condition": {"expression": 'request.time < timestamp("2027-01-01T00:00:00Z")'}},
        # One step from admin.
        {"role": "roles/iam.roleAdmin", "members": ["user:rita@example.test",
                                                    "user:alice@example.test"]},
        {"role": CUSTOM, "members": [f"serviceAccount:ci@{P}.iam.gserviceaccount.com"]},
        {"role": f"projects/{P}/roles/runner", "members": ["user:dev@example.test"]},
        {"role": "roles/iam.serviceAccountKeyAdmin", "members": ["user:kim@example.test"],
         "condition": {"expression": 'request.time < timestamp("2027-01-01T00:00:00Z")'}},
    ]}


def _roles():
    return {"roles": [
        {"name": CUSTOM, "includedPermissions": ["storage.buckets.get",
                                                 "resourcemanager.projects.setIamPolicy",
                                                 "iam.serviceAccounts.getAccessToken"]},
        {"name": f"projects/{P}/roles/reader", "includedPermissions": ["storage.objects.get"]},
        {"name": f"projects/{P}/roles/runner", "includedPermissions": ["run.services.create",
                                                                        "iam.serviceAccounts.actAs"]}]}


def _sa_policy(email):
    if email == ADMIN_SA:
        return {"bindings": [
            {"role": "roles/iam.serviceAccountTokenCreator", "members": ["allUsers"]},
            {"role": "roles/iam.serviceAccountUser", "members": ["domain:partner.test"]},
            {"role": "roles/iam.workloadIdentityUser", "members": [
                "principalSet://iam.googleapis.com/projects/9/locations/global/"
                "workloadIdentityPools/gh/attribute.repository/o/r"]},
            {"role": "roles/viewer", "members": ["user:carol@example.test"]}]}
    return {}


def _entitlements():
    return {"entitlements": [{
        "name": f"projects/{P}/locations/global/entitlements/break-fix",
        "state": "AVAILABLE", "maxRequestDuration": "3600s",
        "eligibleUsers": [{"principals": ["group:oncall@example.test"]}],
        "privilegedAccess": {"gcpIamAccess": {"resourceType": "cloudresourcemanager.googleapis.com/Project",
                                              "resource": f"//cloudresourcemanager.googleapis.com/projects/{P}",
                                              "roleBindings": [{"role": "roles/owner"}]}},
        "approvalWorkflow": {"manualApprovals": {"steps": [{"approvalsNeeded": 1}]}}}]}


class _GCP:
    """Answers known URLs; anything else fails the test."""

    def __init__(self, **overrides):
        self.calls = []
        self.over = overrides

    def __call__(self, method, url, body=None):
        self.calls.append((method, url, body))
        if url in self.over:
            return self.over[url]
        if method == "POST" and url == CRM:
            assert body == {"options": {"requestedPolicyVersion": 3}}
            return 200, _policy()
        if method == "GET" and url == f"{IAM}?pageSize=100":
            return 200, {"accounts": [{"email": e, "displayName": e.split("@")[0]}
                                      for e in (ADMIN_SA, QUIET_SA, DEFAULT_SA)]}
        m = re.fullmatch(re.escape(IAM) + r"/([^/:]+):getIamPolicy", url)
        if method == "POST" and m:
            if m.group(1) == GONE_SA:
                return 404, {}      # deleted: GCP answers 404
            return 200, _sa_policy(m.group(1))
        m = re.fullmatch(re.escape(IAM) + r"/([^/:]+)/keys\?keyTypes=USER_MANAGED", url)
        if method == "GET" and m:
            return 200, ({"keys": [{"name": "k1"}, {"name": "k2"}]} if m.group(1) == ADMIN_SA else {})
        if method == "GET" and url == PAM:
            return 200, _entitlements()
        if method == "GET" and url == ROLES:
            return 200, _roles()
        raise AssertionError(f"unexpected call {method} {url}")


def _out(**over):
    return gpa.read_sync(_GCP(**over), P)


def _members(out):
    return {m["member"]: m for m in out["members"]["items"]}


def _found(out):
    return {f["id"]: f for f in out["findings"]}


# ── project admin ──────────────────────────────────────────────────────────────

def test_privileged_members_standing_temporary_and_conditional():
    out = _out()
    assert out["state"] == "ok" and out["project"] == P
    m = _members(out)
    assert "domain:example.test" not in m          # Viewer is not privileged
    assert m["user:alice@example.test"]["standing"] and m["user:alice@example.test"]["kind"] == "person"
    bob = m["user:bob@example.test"]
    assert not bob["standing"] and bob["grants"][0]["until"] == "2026-12-22T18:00:00Z"
    ops = m["group:ops@example.test"]
    assert ops["standing"] and ops["grants"][0]["conditional"] and not ops["grants"][0]["until"]
    assert m[f"serviceAccount:{OUTSIDE_SA}"]["kind"] == "other_project_sa"
    assert m[f"serviceAccount:{DEFAULT_SA}"]["kind"] == "service_account"
    # Standing first.
    assert not out["members"]["items"][-1]["standing"]


def test_until_and_member_kinds():
    assert gpa.until({"expression": "request.time <= timestamp('2027-01-01T00:00:00Z')"}) == \
        "2027-01-01T00:00:00Z"
    assert gpa.until({"expression": "resource.type == 'x'"}) == "" and gpa.until(None) == ""
    k = gpa.member_kind
    assert k("allUsers", P) == k("allAuthenticatedUsers", P) == "anyone"
    assert k("domain:x.test", P) == "domain" and k("deleted:user:x", P) == "other"
    assert k("principal://iam.googleapis.com/x", P) == "federated"
    assert k(f"serviceAccount:{P}@appspot.gserviceaccount.com", P) == "service_account"


# ── service accounts ───────────────────────────────────────────────────────────

def test_admin_service_accounts_and_who_can_act_as_them():
    out = _out()
    accounts = {a["email"]: a for a in out["accounts"]["items"]}
    # Admin and still present: the deployer and the default account. Not the quiet one
    # (no admin), not the deleted one, not the other project's.
    assert set(accounts) == {ADMIN_SA, DEFAULT_SA}
    dep = accounts[ADMIN_SA]
    who = {(i["member"], i["role"], i["scope"]) for i in dep["impersonators"]}
    assert ("allUsers", "Token Creator", "service account") in who
    assert ("group:sre@example.test", "Token Creator", "project") in who
    assert any(i["kind"] == "federated" for i in dep["impersonators"])
    # A time-bound project grant and a Viewer grant on the account do not act as it.
    assert not any(i["member"] in ("user:temp@example.test", "user:carol@example.test")
                   for i in dep["impersonators"])
    assert dep["user_keys"] == 2 and accounts[DEFAULT_SA]["default"]


def test_no_admin_service_account_reads_no_account():
    pol = {"bindings": [{"role": "roles/owner", "members": ["user:a@example.test"]}]}
    g = _GCP(**{CRM: (200, pol)})
    out = gpa.read_sync(g, P)
    assert out["accounts"]["state"] == "ok" and out["accounts"]["items"] == []
    assert not any("serviceAccounts" in c[1] for c in g.calls)


def test_an_account_deleted_mid_read_is_skipped():
    out = _out(**{f"{IAM}/{DEFAULT_SA}:getIamPolicy": (404, {})})
    assert [a["email"] for a in out["accounts"]["items"]] == [ADMIN_SA]


# ── PAM ────────────────────────────────────────────────────────────────────────

def test_entitlements_are_listed_and_pam_off_is_its_own_state():
    e = _out()["entitlements"]
    assert e["state"] == "ok" and e["items"] == [{
        "name": "break-fix", "roles": ["roles/owner"], "eligible": ["group:oncall@example.test"],
        "max_duration": "3600s", "approval": True, "state": "AVAILABLE"}]
    off = {"error": {"code": 403, "details": [{"reason": "SERVICE_DISABLED"}]}}
    assert _out(**{PAM: (403, off)})["entitlements"]["state"] == "not_enabled"
    denied = _out(**{PAM: (403, {"error": {"details": "junk"}})})["entitlements"]
    assert denied["state"] == "no_permission" and "privilegedaccessmanager" in denied["detail"]
    assert _out(**{PAM: (500, {})})["entitlements"]["state"] == "error"


# ── findings ───────────────────────────────────────────────────────────────────

def test_findings():
    out = _out()
    f = _found(out)
    assert [x["id"] for x in out["findings"]] == ["standing_admin_member", "self_grant",
                                                  "admin_sa_public", "admin_sa_keys",
                                                  "default_sa_admin"]
    assert f["standing_admin_member"]["examples"] == [
        "group:ops@example.test — Security Admin (can grant any role) (conditional)",
        "user:alice@example.test — Owner"]
    # Bob's PAM grant has an end: not counted.
    assert not any("bob" in e for e in f["standing_admin_member"]["examples"])
    assert f["admin_sa_public"]["examples"] == [f"{ADMIN_SA} ← allUsers",
                                                f"{ADMIN_SA} ← domain:partner.test"]
    assert f["admin_sa_keys"]["examples"] == [f"{ADMIN_SA} — 2 keys"]
    assert f["default_sa_admin"]["examples"] == [DEFAULT_SA]
    assert f["standing_admin_member"]["severity"] == "high"
    assert out["unchecked"] == []


def test_a_clean_project_has_no_findings():
    pol = {"bindings": [{"role": "roles/owner", "members": ["user:a@example.test"],
                         "condition": {"expression": 'request.time < timestamp("2027-01-01T00:00:00Z")'}}]}
    out = _out(**{CRM: (200, pol), PAM: (200, {})})
    assert out["findings"] == [] and out["unchecked"] == []


# ── can grant itself admin ─────────────────────────────────────────────────────

def test_principals_one_step_from_admin():
    out = _out()
    rows = {r["member"]: r for r in out["self_grant"]["items"]}
    # Alice is Owner already; Kim's grant has an end; temp's too.
    assert set(rows) == {"user:rita@example.test", "group:sre@example.test", "user:dev@example.test",
                         f"serviceAccount:ci@{P}.iam.gserviceaccount.com"}, rows.keys()
    assert [v["permission"] for v in rows["user:dev@example.test"]["via"]] == ["iam.serviceAccounts.actAs"]
    assert rows["user:rita@example.test"]["via"] == [{
        "role": "roles/iam.roleAdmin", "permission": "", "conditional": False,
        "how": gpa.SELF_GRANT_ROLES["roles/iam.roleAdmin"][0]}]
    assert rows["group:sre@example.test"]["via"][0]["role"] == "roles/iam.serviceAccountTokenCreator"
    ci = rows[f"serviceAccount:ci@{P}.iam.gserviceaccount.com"]
    assert [v["permission"] for v in ci["via"]] == ["resourcemanager.projects.setIamPolicy",
                                                     "iam.serviceAccounts.getAccessToken"]
    # People first.
    assert out["self_grant"]["items"][-1]["kind"] == gpa.KIND_SA
    f = _found(out)["self_grant"]
    assert f["severity"] == "high" and f["count"] == 4


def test_service_account_routes_need_an_admin_service_account():
    pol = {"bindings": [
        {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:sre@example.test"]},
        {"role": "roles/iam.roleAdmin", "members": ["user:rita@example.test"]},
        {"role": CUSTOM, "members": ["user:ci@example.test"]}]}
    out = _out(**{CRM: (200, pol)})
    rows = {r["member"]: r for r in out["self_grant"]["items"]}
    assert set(rows) == {"user:rita@example.test", "user:ci@example.test"}
    assert [v["permission"] for v in rows["user:ci@example.test"]["via"]] == [
        "resourcemanager.projects.setIamPolicy"], "no admin account to act as"


def test_a_refused_roles_list_unchecks_only_its_card():
    out = _out(**{ROLES: (403, {})})
    assert out["self_grant"]["state"] == "no_permission" and "iam.roles.list" in out["self_grant"]["detail"]
    assert {u["id"] for u in out["unchecked"]} == {"self_grant"}
    assert "standing_admin_member" in _found(out)
    assert _out(**{ROLES: (500, {})})["self_grant"]["state"] == "error"
    body = _out()
    body.pop("self_grant")
    assert "self_grant" in {u["id"] for u in gpa.findings(body)[1]}, "a cached body unchecks it"


# ── refusals ───────────────────────────────────────────────────────────────────

def test_a_refused_project_policy_names_the_permission_and_checks_nothing():
    out = _out(**{CRM: (403, {})})
    assert out["state"] == "no_permission" and "getIamPolicy" in out["detail"]
    assert out["members"]["items"] == [] and out["findings"] == []
    assert len(out["unchecked"]) == 5


def test_a_refused_account_read_leaves_the_project_part():
    out = _out(**{f"{IAM}?pageSize=100": (403, {})})
    assert out["accounts"]["state"] == "no_permission"
    assert "iam.serviceAccounts.getIamPolicy" in out["accounts"]["detail"]
    assert "standing_admin_member" in _found(out)
    assert {u["id"] for u in out["unchecked"]} == {"admin_sa_public", "admin_sa_keys",
                                                   "default_sa_admin"}
    failed = _out(**{f"{IAM}/{ADMIN_SA}/keys?keyTypes=USER_MANAGED": (500, {})})
    assert failed["accounts"]["state"] == "error"


def test_other_project_errors_raise_and_no_project_is_an_error():
    try:
        _out(**{CRM: (500, {})})
        raise AssertionError("must raise")
    except gpa.Failed as exc:
        assert exc.status == 500
    assert gpa.read_sync(_GCP(), " ")["state"] == "error"


def test_paging_follows_tokens_and_stops_at_the_cap():
    pages = {f"{IAM}?pageSize=100": (200, {"accounts": [{"email": ADMIN_SA}], "nextPageToken": "t"}),
             f"{IAM}?pageSize=100&pageToken=t": (200, {"accounts": [{"email": DEFAULT_SA}]})}
    out = _out(**pages)
    assert {a["email"] for a in out["accounts"]["items"]} == {ADMIN_SA, DEFAULT_SA}
    saved = gpa.MAX_ACCOUNTS
    gpa.MAX_ACCOUNTS = 1
    try:
        out = _out(**pages)
    finally:
        gpa.MAX_ACCOUNTS = saved
    # Capped: the second account was not listed, but is still read, and the part says so.
    assert out["accounts"]["truncated"] and len(out["accounts"]["items"]) == 2


def test_the_module_only_reads():
    src = _read("web_dashboard", "services", "gcp_privileged_access.py")
    posts = re.findall(r'_get\(call, "POST", ([^,]+)', src)
    assert all(":getIamPolicy" in p for p in posts), posts
    # ":setIamPolicy" is the call; the bare name is also a permission the module looks for.
    assert ":setIamPolicy" not in src and '"DELETE"' not in src and '"PATCH"' not in src
    assert set(re.findall(r'_get\(call, "([A-Z]+)"', src)) <= {"GET", "POST"}


# ── wrapper, route, flag, page ─────────────────────────────────────────────────

def test_the_gcp_wrapper_maps_errors():
    from web_dashboard.services import gcp_service

    class _Resp:
        def __init__(self, status, body):
            self.status_code, self._body = status, body

        def json(self):
            if self._body is None:
                raise ValueError("not json")
            return self._body

    class _Session:
        def __init__(self, status=200):
            self.status = status

        def request(self, method, url, json=None, timeout=None):
            if self.status != 200:
                return _Resp(self.status, None)
            return _Resp(*_GCP()(method, url, json))

    async def inline(fn, *a):
        return fn(*a)
    saved = gcp_service._authed_session, gcp_service._to_thread, gcp_service._gcp_project
    try:
        gcp_service._to_thread, gcp_service._gcp_project = inline, lambda: P
        gcp_service._authed_session = _Session
        assert asyncio.run(gcp_service.read_privileged_access())["state"] == "ok"
        gcp_service._authed_session = lambda: _Session(500)
        try:
            asyncio.run(gcp_service.read_privileged_access())
            raise AssertionError("must be GCPError")
        except gcp_service.GCPError as exc:
            assert "HTTP 500" in str(exc)
        import google.auth.exceptions

        def no_creds():
            raise google.auth.exceptions.DefaultCredentialsError("none")
        gcp_service._authed_session = no_creds
        try:
            asyncio.run(gcp_service.read_privileged_access())
            raise AssertionError("must be GCPError")
        except gcp_service.GCPError:
            pass
    finally:
        gcp_service._authed_session, gcp_service._to_thread, gcp_service._gcp_project = saved


def test_the_route_serves_through_the_cache_and_maps_gcp_errors_to_503():
    from fastapi import HTTPException
    from web_dashboard.api import gcp_privileged_access as api
    from web_dashboard.services import cache_service
    from web_dashboard.services.gcp_service import GCPError

    seen = []

    async def ok(key, ttl, fetch):
        seen.append(key)
        assert ttl == api._TTL
        if key == "entitle_live:gcp":
            return {"state": "not_configured", "detail": "off", "integrations": [],
                     "permissions": [], "truncated": False, "matched": 0}, ""
        assert key == "gcp_privileged_access"
        return {"state": "ok"}, "2026-12-22T00:00:00"

    async def boom(key, ttl, fetch):
        raise GCPError("no creds")
    saved = cache_service.get_or_refresh
    try:
        cache_service.get_or_refresh = ok
        got = asyncio.run(api.read(_=None))
        assert seen == ["gcp_privileged_access", "entitle_live:gcp"]
        assert got["state"] == "ok" and got["cached_at"] == "2026-12-22T00:00:00"
        # Entitle's state rides along, and its grant list does not.
        assert got["entitle"]["state"] == "not_configured" and "permissions" not in got["entitle"]
        cache_service.get_or_refresh = boom
        try:
            asyncio.run(api.read(_=None))
            raise AssertionError("a GCP error must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        cache_service.get_or_refresh = saved


def test_the_router_is_admin_only_get_only_and_mounted_behind_the_flag():
    src = _read("web_dashboard", "api", "gcp_privileged_access.py")
    assert src.count("@router.") == src.count("@router.get(") == 1
    assert src.count("Depends(require_admin)") == 1
    main = _read("web_dashboard", "main.py")
    assert re.search(r'gcp_privileged_access_api\.router,\s*dependencies=\[_feature_gate\('
                     r'"gcp_privileged_access_enabled"\)\]', main)
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/api/gcp-privileged-access" in {getattr(r, "path", "") for r in all_routes(app)}


def test_the_flag_ships_off_and_turns_the_shared_page_on():
    from web_dashboard.config import settings
    from web_dashboard.services import feature_flags, personas
    from web_dashboard.api.setup import _PREVIEW_FLAG_CONFIG, _PREVIEW_FLAGS
    assert settings.gcp_privileged_access_enabled is False
    assert "gcp_privileged_access_enabled" in feature_flags.flags()
    assert "gcp_privileged_access" in feature_flags.feature_map()
    assert "roles/iam.securityReviewer" in _PREVIEW_FLAGS["gcp_privileged_access_enabled"][1]
    assert "gcp_privileged_access_enabled" not in _PREVIEW_FLAG_CONFIG
    assert "gcp_privileged_access_enabled" in personas._FLAG_LABELS
    assert "gcp_privileged_access_enabled" in feature_flags._DERIVED["privileged_access_enabled"]


def test_the_page_includes_the_gcp_section_behind_its_flag_and_has_no_action():
    page = _read("web_dashboard", "templates", "privileged_access", "index.html")
    assert '{% if gcp_privileged_access_enabled %}\n{% include "privileged_access/_gcp.html" %}' in page
    gcp = _read("web_dashboard", "templates", "privileged_access", "_gcp.html")
    assert "API.get('/api/gcp-privileged-access')" in gcp
    for verb in ("API.post", "API.put", "API.patch", "API.delete", "fetch("):
        assert verb not in gcp, verb


def test_the_security_persona_card_for_gcp():
    from web_dashboard.services import personas
    card = next(c for c in personas._SECURITY.use_cases if c.id == "security-gcp-standing-admin")
    assert card.target == "/privileged-access" and card.docs == "preview/gcp-privileged-access"
    assert card.requires_flags == ("gcp_privileged_access_enabled",)
    assert card.requires_clouds == ("gcp",)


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
