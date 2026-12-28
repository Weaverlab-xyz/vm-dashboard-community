"""Entra ID privileged access, read-only: PIM role assignments and Conditional Access.

Mocked only: every Graph call goes to an httpx.MockTransport. The load-bearing tests are
the refusals: a 403 names the permission to grant, a licence error says which licence,
and neither is ever an empty list. The module only sends GETs.

Run: python tests/test_entra_governance.py   (or under pytest)
"""
import asyncio
import os
import re
import sys
import tempfile
from urllib.parse import parse_qs, urlparse

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="entra-gov-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-entra-governance")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("entra_gov")

import httpx  # noqa: E402

from web_dashboard.services import entra_governance as eg  # noqa: E402
from web_dashboard.services.directory_idp import base  # noqa: E402

GA = "62e90394-69f5-4237-9190-012177145e10"
READER = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b"
CUSTOM = "aaaaaaaa-0000-0000-0000-000000000001"
ALICE = "11111111-1111-1111-1111-111111111111"
BOB = "22222222-2222-2222-2222-222222222222"
BREAK = "33333333-3333-3333-3333-333333333333"
ADMINS = "44444444-4444-4444-4444-444444444444"
GONE = "55555555-5555-5555-5555-555555555555"
HEADER = "Bearer fake-token"


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _defs():
    return [
        {"id": GA, "templateId": GA, "displayName": "Global Administrator",
         "isBuiltIn": True, "isPrivileged": True},
        {"id": READER, "templateId": READER, "displayName": "Global Reader",
         "isBuiltIn": True, "isPrivileged": False},
        {"id": CUSTOM, "templateId": None, "displayName": "Custom helpdesk",
         "isBuiltIn": False, "isPrivileged": None},
    ]


def _user(oid, name, upn, mail=None):
    return {"@odata.type": "#microsoft.graph.user", "id": oid, "displayName": name,
            "userPrincipalName": upn, "mail": mail}


def _active():
    return [
        {"roleDefinitionId": READER, "directoryScopeId": "/", "memberType": "Direct",
         "assignmentType": "Assigned", "startDateTime": "2026-01-01T00:00:00Z",
         "endDateTime": "2027-01-01T00:00:00Z",
         "principal": _user(BOB, "Bob", "bob@example.test")},
        {"roleDefinitionId": GA, "directoryScopeId": "/", "memberType": "Direct",
         "assignmentType": "Assigned", "startDateTime": "2025-01-01T00:00:00Z",
         "endDateTime": None,
         "principal": _user(ALICE, "Alice", "alice@example.test", "alice.smith@example.test")},
        {"roleDefinitionId": GA, "directoryScopeId": "/", "memberType": "Group",
         "assignmentType": "Activated", "startDateTime": "2026-12-21T08:00:00Z",
         "endDateTime": "2026-12-21T16:00:00Z",
         "principal": {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-1",
                       "displayName": "deploy-bot", "appId": "app-1"}},
    ]


def _eligible():
    return [{"roleDefinitionId": CUSTOM, "directoryScopeId": "/administrativeUnits/au-1",
             "memberType": "Direct", "startDateTime": "2026-01-01T00:00:00Z",
             "endDateTime": None, "principal": _user(BOB, "Bob", "bob@example.test")}]


def _policies():
    return [
        {"id": "p-off", "displayName": "Old rule", "state": "disabled",
         "conditions": {"users": {"includeUsers": ["All"]},
                        "applications": {"includeApplications": ["All"]}},
         "grantControls": {"operator": "OR", "builtInControls": ["block"]}},
        {"id": "p-mfa", "displayName": "Admins need MFA", "state": "enabled",
         "modifiedDateTime": "2026-06-01T00:00:00Z",
         "conditions": {
             "users": {"includeRoles": [GA], "includeGroups": [ADMINS],
                       "excludeUsers": [BREAK], "excludeGroups": [GONE]},
             "applications": {"includeApplications": ["All"],
                              "excludeApplications": ["MicrosoftAdminPortals"]},
             "clientAppTypes": ["all"],
             "locations": {"includeLocations": ["All"], "excludeLocations": ["AllTrusted"]},
             "signInRiskLevels": ["high"]},
         "grantControls": {"operator": "OR", "builtInControls": ["mfa", "compliantDevice"],
                           "authenticationStrength": {"displayName": "Phishing-resistant MFA"}},
         "sessionControls": {"signInFrequency": {"isEnabled": True, "value": 4,
                                                 "type": "hours"},
                             "persistentBrowser": {"isEnabled": True, "mode": "never"}}},
        {"id": "p-ro", "displayName": "Try block legacy", "state":
         "enabledForReportingButNotEnforced",
         "conditions": {"users": {"includeUsers": ["All"], "includeGuestsOrExternalUsers": {
             "guestOrExternalUserTypes": "b2bCollaborationGuest"}},
             "applications": {"includeUserActions": ["urn:user:registersecurityinfo"]},
             "clientAppTypes": ["exchangeActiveSync", "other"]},
         "grantControls": {"operator": "AND", "builtInControls": ["mfa"],
                           "termsOfUse": ["tou-1"]},
         "sessionControls": {"signInFrequency": {"isEnabled": True,
                                                 "frequencyInterval": "everyTime"}}},
    ]


# Graph's own service principal: its app roles, by id, and who holds them.
ROLE_RW, APPROLE_RW, APP_RW, USER_R = "r-rm-rw", "r-ar-rw", "r-app-rw", "r-user-r"


def _graph_sp():
    return [{"id": "graph-sp", "appRoles": [
        {"id": ROLE_RW, "value": "RoleManagement.ReadWrite.Directory"},
        {"id": APPROLE_RW, "value": "AppRoleAssignment.ReadWrite.All"},
        {"id": APP_RW, "value": "Application.ReadWrite.All"},
        {"id": USER_R, "value": "User.Read.All"}]}]


def _holders():
    return [
        {"principalId": "sp-1", "principalDisplayName": "deploy-bot",
         "principalType": "ServicePrincipal", "appRoleId": ROLE_RW,
         "createdDateTime": "2026-03-01T00:00:00Z"},
        {"principalId": "sp-2", "principalDisplayName": "ci-app",
         "principalType": "ServicePrincipal", "appRoleId": APP_RW},
        {"principalId": "sp-2", "principalDisplayName": "ci-app",
         "principalType": "ServicePrincipal", "appRoleId": APPROLE_RW},
        # A read-only permission is not listed.
        {"principalId": "sp-3", "principalDisplayName": "directory-sync",
         "principalType": "ServicePrincipal", "appRoleId": USER_R},
    ]


class _Graph:
    """Graph v1.0, enough of it. ``status`` maps a path suffix to (code, error body)."""

    def __init__(self, **kw):
        self.data = {
            "roleDefinitions": _defs(),
            "roleAssignmentScheduleInstances": _active(),
            "roleEligibilityScheduleInstances": _eligible(),
            "policies": _policies(),
            "servicePrincipals": _graph_sp(),
            "appRoleAssignedTo": _holders(),
        }
        self.data.update(kw.pop("data", {}))
        self.status = kw.pop("status", {})
        self.names = {ALICE: "Alice", BREAK: "Break glass", ADMINS: "Tenant admins"}
        self.page_size = kw.pop("page_size", 0)
        self.calls = []

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append((req.method, str(req.url)))
        assert req.headers["Authorization"] == HEADER
        url = urlparse(str(req.url))
        assert url.netloc == "graph.microsoft.com" and url.path.startswith("/v1.0/")
        path = url.path[len("/v1.0/"):]
        key = path.rsplit("/", 1)[-1]
        for suffix, (code, err) in self.status.items():
            if path.endswith(suffix):
                return httpx.Response(code, json={"error": err})
        if path.startswith(("users/", "groups/")):
            oid = path.split("/", 1)[1]
            if oid not in self.names:
                return httpx.Response(404, json={"error": {"code": "Request_ResourceNotFound",
                                                           "message": "gone"}})
            return httpx.Response(200, json={"id": oid, "displayName": self.names[oid]})
        rows = self.data[key]
        if self.page_size:
            skip = int(parse_qs(url.query).get("$skiptoken", ["0"])[0])
            chunk = rows[skip:skip + self.page_size]
            body = {"value": chunk}
            if skip + self.page_size < len(rows):
                body["@odata.nextLink"] = (f"https://graph.microsoft.com/v1.0/{path}"
                                           f"?$skiptoken={skip + self.page_size}")
            return httpx.Response(200, json=body)
        return httpx.Response(200, json={"value": rows})


def _run(graph):
    base.transport = httpx.MockTransport(graph)
    try:
        return asyncio.run(eg.read(HEADER))
    finally:
        base.transport = None


# ── role assignments ───────────────────────────────────────────────────────────

def test_active_assignments_name_role_principal_and_permanence():
    out = _run(_Graph())
    active = out["active"]
    assert active["state"] == "ok" and active["detail"] == "" and not active["truncated"]
    rows = active["items"]
    # Privileged first, and within it permanent first.
    assert [(r["role"], r["principal"]) for r in rows] == [
        ("Global Administrator", "Alice"), ("Global Administrator", "deploy-bot"),
        ("Global Reader", "Bob")]
    alice, bot, bob = rows
    assert alice["privileged"] is True and alice["permanent"] and alice["end"] == ""
    assert alice["principal_type"] == "user" and alice["principal_login"] == "alice@example.test"
    assert alice["principal_mail"] == "alice.smith@example.test"
    assert bob["principal_mail"] == "" and bot["principal_mail"] == "", "no mail is not a guess"
    assert alice["assignment_type"] == "Assigned" and alice["member_type"] == "Direct"
    assert bot["principal_type"] == "service principal" and bot["principal_login"] == "app-1"
    assert bot["assignment_type"] == "Activated" and bot["member_type"] == "Group"
    assert not bot["permanent"] and bot["end"].startswith("2026-12-21")
    assert bob["privileged"] is False and alice["scope"] == "/"
    assert out["counts"] == {"active": 3, "eligible": 1, "policies": 3, "graph_grants": 3}


def test_eligible_assignments_keep_unknown_privilege_as_none():
    row = _run(_Graph())["eligible"]["items"][0]
    assert row["kind"] == "eligible" and row["assignment_type"] == "Eligible"
    assert row["role"] == "Custom helpdesk" and row["built_in"] is False
    # Graph's null means "not classified", never "not privileged".
    assert row["privileged"] is None
    assert row["scope"] == "/administrativeUnits/au-1" and row["permanent"]


def test_an_unknown_role_id_is_shown_as_its_id():
    g = _Graph(data={"roleAssignmentScheduleInstances": [
        {"roleDefinitionId": "deleted-role", "principal": _user(ALICE, "Alice", "a@x")}]})
    row = _run(g)["active"]["items"][0]
    assert row["role"] == "deleted-role" and row["privileged"] is None


def test_every_page_is_read():
    many = [dict(_active()[0], principal=_user(f"u{i}", f"User {i:02}", "")) for i in range(7)]
    g = _Graph(data={"roleAssignmentScheduleInstances": many}, page_size=3)
    out = _run(g)
    assert len(out["active"]["items"]) == 7 and not out["active"]["truncated"]
    assert sum("roleAssignmentScheduleInstances" in u for _m, u in g.calls) == 3


def test_the_row_cap_says_the_list_was_cut():
    saved = eg.MAX_ROWS
    eg.MAX_ROWS = 2
    try:
        out = _run(_Graph(page_size=2))
    finally:
        eg.MAX_ROWS = saved
    assert out["active"]["state"] == "ok" and out["active"]["truncated"]
    assert len(out["active"]["items"]) == 2


# ── refusals ─────────────────────────────────────────────────────────────────

def test_a_refused_role_read_names_the_permission_on_both_parts():
    g = _Graph(status={"roleDefinitions": (403, {"code": "Authorization_RequestDenied",
                                                 "message": "Insufficient privileges"})})
    out = _run(g)
    for part in ("active", "eligible"):
        assert out[part]["state"] == "no_permission", out[part]
        assert "RoleManagement.Read.Directory" in out[part]["detail"]
        assert out[part]["items"] == []
    # The schedules are not read when the definitions were refused; the policies still are.
    assert not any("ScheduleInstances" in u for _m, u in g.calls)
    assert out["policies"]["state"] == "ok"


def test_no_pim_licence_is_unlicensed_not_empty():
    g = _Graph(status={"roleEligibilityScheduleInstances": (
        400, {"code": "AadPremiumLicenseRequired",
              "message": "The tenant needs an AAD Premium 2 license."})})
    out = _run(g)
    assert out["active"]["state"] == "ok"
    elig = out["eligible"]
    assert elig["state"] == "unlicensed" and "Entra ID P2" in elig["detail"]
    assert "Premium 2" in elig["detail"] and elig["items"] == []


def test_a_refused_policy_read_names_policy_read_all():
    g = _Graph(status={"policies": (403, {"code": "AccessDenied", "message": "nope"})})
    pol = _run(g)["policies"]
    assert pol["state"] == "no_permission" and "Policy.Read.All" in pol["detail"]
    assert pol["items"] == []


def test_no_conditional_access_licence_is_unlicensed():
    g = _Graph(status={"policies": (403, {"code": "Forbidden", "message":
                                          "Tenant is not licensed for Conditional Access"})})
    pol = _run(g)["policies"]
    assert pol["state"] == "unlicensed" and "Entra ID P1" in pol["detail"]


def test_other_errors_are_error_with_graphs_message():
    g = _Graph(status={"roleAssignmentScheduleInstances": (400, {
        "code": "BadRequest", "message": "Invalid $expand"})})
    act = _run(g)["active"]
    assert act["state"] == "error" and "HTTP 400" in act["detail"]
    assert "Invalid $expand" in act["detail"]
    g = _Graph(status={"policies": (500, {"code": "InternalServerError", "message": "x"})})
    assert _run(g)["policies"]["state"] == "error"


def test_a_non_json_refusal_still_names_the_permission():
    class Html(_Graph):
        def __call__(self, req):
            if "policies" in str(req.url):
                self.calls.append((req.method, str(req.url)))
                return httpx.Response(403, text="<html>denied</html>")
            return super().__call__(req)
    pol = _run(Html())["policies"]
    assert pol["state"] == "no_permission" and "Policy.Read.All" in pol["detail"]


def test_a_401_propagates_so_the_caller_signs_in_again():
    from web_dashboard.services.directory_idp.base import IdPError
    g = _Graph(status={"roleDefinitions": (401, {"code": "InvalidAuthenticationToken",
                                                 "message": "expired"})})
    try:
        _run(g)
        raise AssertionError("a 401 must raise")
    except IdPError as exc:
        assert "(HTTP 401)" in str(exc)


def test_a_next_link_to_another_host_is_an_error_not_followed():
    class Evil(_Graph):
        def __call__(self, req):
            if "roleAssignmentScheduleInstances" in str(req.url):
                self.calls.append((req.method, str(req.url)))
                return httpx.Response(200, json={
                    "value": [], "@odata.nextLink": "https://evil.example/v1.0/x"})
            return super().__call__(req)
    g = Evil()
    out = _run(g)
    assert out["active"]["state"] == "error"
    assert not any("evil.example" in u for _m, u in g.calls)


# ── Conditional Access ────────────────────────────────────────────────────────

def test_policies_are_summarised_on_first_then_report_only_then_off():
    pol = _run(_Graph())["policies"]
    assert pol["state"] == "ok"
    assert [p["state"] for p in pol["items"]] == ["on", "report_only", "off"]
    mfa, ro, off = pol["items"]
    assert mfa["name"] == "Admins need MFA" and mfa["modified"].startswith("2026-06")
    assert mfa["users"] == ("Tenant admins, Global Administrator; except Break glass, " + GONE)
    assert mfa["apps"] == "All cloud apps; except Microsoft admin portals"
    assert mfa["conditions"] == "locations: All except 1; sign-in risk: high"
    assert mfa["grant"] == ("Require MFA or Require a compliant device or "
                            "Require authentication strength: Phishing-resistant MFA")
    assert mfa["session"] == "sign-in frequency: 4 hours; persistent browser: never"
    # The ids a finding needs (break-glass exclusions, admin roles) are kept.
    assert mfa["exclude_users"] == [BREAK] and mfa["exclude_groups"] == [GONE]
    assert mfa["include_roles"] == [GA]
    assert mfa["exclude_names"] == ["Break glass", GONE]
    assert ro["users"] == "All users, Guests and external users"
    assert ro["apps"] == "user action: urn:user:registersecurityinfo"
    assert ro["conditions"] == "client apps: exchangeActiveSync, other"
    assert ro["grant"] == "Require MFA and Require terms of use"
    assert ro["session"] == "sign-in frequency: every time"
    assert off["grant"] == "Block access" and off["users"] == "All users"


def test_a_missing_name_is_noted_and_left_as_its_id():
    pol = _run(_Graph())["policies"]
    assert "1 users or groups" in pol["detail"] and "no longer exist" in pol["detail"]


def test_name_lookups_are_capped_and_deduplicated():
    g = _Graph(data={"policies": [
        {"id": f"p{i}", "displayName": f"P{i}", "state": "enabled",
         "conditions": {"users": {"includeUsers": [ALICE, "All"], "excludeUsers": [BREAK],
                                  "includeGroups": [f"g{i}"]}}} for i in range(4)]})
    g.names.update({f"g{i}": f"Group {i}" for i in range(4)})
    saved = eg.MAX_NAME_LOOKUPS
    eg.MAX_NAME_LOOKUPS = 3
    try:
        pol = _run(g)["policies"]
    finally:
        eg.MAX_NAME_LOOKUPS = saved
    lookups = [u for _m, u in g.calls if "/users/" in u or "/groups/" in u]
    assert len(lookups) == 3          # ALICE and BREAK once each, then one group
    assert "3 users and groups in policies are shown by id" in pol["detail"]
    assert pol["items"][0]["users"].startswith("Alice, All users, Group 0")


def test_a_failed_name_lookup_and_the_rarer_conditions():
    class Flaky(_Graph):
        def __call__(self, req):
            if "/groups/" in str(req.url):
                self.calls.append((req.method, str(req.url)))
                return httpx.Response(500, json={"error": {"code": "x", "message": "boom"}})
            return super().__call__(req)
    g = Flaky(data={"policies": [{
        "id": "p1", "displayName": "Devices", "state": "enabled",
        "conditions": {"users": {"includeGroups": [ADMINS],
                                 "excludeGuestsOrExternalUsers": {"x": 1}},
                       "platforms": {"includePlatforms": ["android", "iOS"]}},
        "sessionControls": {"applicationEnforcedRestrictions": {"isEnabled": True},
                            "cloudAppSecurity": {"isEnabled": True}}}]})
    p = _run(g)["policies"]
    item = p["items"][0]
    assert item["users"] == ADMINS + "; except Guests and external users"
    assert item["conditions"] == "platforms: android, iOS"
    assert item["session"] == "app enforced restrictions; app control"
    assert item["grant"] == "" and "1 users or groups" in p["detail"]


def test_a_role_in_a_policy_without_role_names_stays_an_id():
    g = _Graph(status={"roleDefinitions": (403, {"code": "Authorization_RequestDenied"})})
    pol = _run(g)["policies"]
    mfa = next(p for p in pol["items"] if p["id"] == "p-mfa")
    assert mfa["users"].startswith("Tenant admins, " + GA)


def test_the_module_only_sends_gets():
    g = _Graph()
    _run(g)
    assert g.calls and {m for m, _u in g.calls} == {"GET"}
    src = _read("web_dashboard", "services", "entra_governance.py")
    assert not re.search(r'request\([^)]*"(POST|PUT|PATCH|DELETE)"', src)


# ── findings ───────────────────────────────────────────────────────────────────

def _by_id(out):
    return {f["id"]: f for f in out["findings"]}


def test_findings_name_standing_admin_report_only_and_break_glass_exclusions():
    out = _run(_Graph())
    f = _by_id(out)
    assert out["unchecked"] == []
    # Alice holds Global Administrator with no end; the activated bot and the
    # non-privileged reader do not count.
    assert f["permanent_privileged"]["count"] == 1
    assert f["permanent_privileged"]["examples"] == ["Global Administrator — Alice"]
    assert f["permanent_privileged"]["severity"] == "high"
    # Entitle grants look permanent to Graph; the card says so rather than hiding it.
    assert "Entitle" in f["permanent_privileged"]["hint"]
    assert f["report_only"]["examples"] == ["Try block legacy"]
    assert f["report_only"]["severity"] == "medium"
    bg = f["break_glass_excluded"]
    assert bg["severity"] == "info" and bg["examples"] == ["Admins need MFA: Break glass"]
    assert [x["id"] for x in out["findings"]] == ["permanent_privileged", "report_only",
                                                  "self_grant", "break_glass_excluded"]


def test_a_break_glass_account_holding_global_admin_is_not_a_finding():
    rows = _active()
    rows[1]["principal"] = _user(BREAK, "Break Glass 1", "breakglass1@example.test")
    rows.append(dict(rows[1], principal=_user("e-2", "ops", "emergency-access@example.test")))
    out = _run(_Graph(data={"roleAssignmentScheduleInstances": rows}))
    assert "permanent_privileged" not in _by_id(out)


def test_a_pim_activation_with_no_end_is_not_standing_privilege():
    rows = _active()
    rows[1]["assignmentType"] = "Activated"     # Alice activated it through PIM
    out = _run(_Graph(data={"roleAssignmentScheduleInstances": rows}))
    assert "permanent_privileged" not in _by_id(out)


def test_a_disabled_policy_excluding_break_glass_is_not_a_finding():
    pols = _policies()
    pols[1]["state"] = "disabled"
    out = _run(_Graph(data={"policies": pols}))
    assert "break_glass_excluded" not in _by_id(out)


def test_an_unread_part_makes_its_findings_unchecked_not_zero():
    g = _Graph(status={"policies": (403, {"code": "AccessDenied", "message": "nope"})})
    out = _run(g)
    assert set(_by_id(out)) == {"permanent_privileged", "self_grant"}
    assert {u["id"]: u["state"] for u in out["unchecked"]} == {
        "report_only": "no_permission", "break_glass_excluded": "no_permission"}
    g = _Graph(status={"roleDefinitions": (400, {"code": "x", "message": "needs a licence"})})
    out = _run(g)
    assert {u["id"] for u in out["unchecked"]} == {"permanent_privileged"}


# ── Graph permissions that can grant privilege ─────────────────────────────────

def test_graph_grants_list_self_granting_permissions_only():
    g = _Graph()
    part = _run(g)["graph_grants"]
    assert part["state"] == "ok"
    assert [(r["principal"], r["permission"]) for r in part["items"]] == [
        ("ci-app", "AppRoleAssignment.ReadWrite.All"), ("ci-app", "Application.ReadWrite.All"),
        ("deploy-bot", "RoleManagement.ReadWrite.Directory")]
    bot = part["items"][2]
    assert bot["principal_type"] == "service principal" and bot["since"].startswith("2026-03")
    assert "Global Administrator" in bot["why"]
    # The Graph service principal is found by its fixed app id, and only GETs are sent.
    sp_call = next(u for m, u in g.calls if "/servicePrincipals?" in u)
    assert "00000003-0000-0000-c000-000000000000" in sp_call
    assert any("/servicePrincipals/graph-sp/appRoleAssignedTo" in u for _, u in g.calls)
    assert {m for m, _ in g.calls} == {"GET"}


def test_the_self_grant_finding_names_each_app_and_permission():
    f = _by_id(_run(_Graph()))["self_grant"]
    assert f["severity"] == "high" and f["count"] == 3
    assert f["examples"][0] == "ci-app — AppRoleAssignment.ReadWrite.All"
    assert "tenant takeover" in f["hint"]
    none = _run(_Graph(data={"appRoleAssignedTo": _holders()[3:]}))
    assert "self_grant" not in _by_id(none) and none["graph_grants"]["items"] == []


def test_a_refused_graph_grants_read_is_unchecked_and_names_the_permission():
    out = _run(_Graph(status={"servicePrincipals": (403, {"code": "Authorization_RequestDenied",
                                                          "message": "denied"})}))
    part = out["graph_grants"]
    assert part["state"] == "no_permission" and "Application.Read.All" in part["detail"]
    assert {u["id"]: u["state"] for u in out["unchecked"]} == {"self_grant": "no_permission"}
    assert out["active"]["state"] == "ok", "the other parts are still read"
    out = _run(_Graph(status={"appRoleAssignedTo": (403, {"code": "x", "message": "no"})}))
    assert out["graph_grants"]["state"] == "no_permission"
    out = _run(_Graph(data={"servicePrincipals": []}))
    assert out["graph_grants"]["state"] == "error" and "Microsoft Graph" in \
        out["graph_grants"]["detail"]


def test_a_cached_body_without_the_part_leaves_its_finding_unchecked():
    body = _run(_Graph())
    body.pop("graph_grants")
    found, unchecked = eg.findings(body)
    assert "self_grant" not in {f["id"] for f in found}
    assert {"id": "self_grant", "label": "Apps that can grant themselves any role",
            "state": "unchecked"} in unchecked


def test_examples_are_capped_and_the_count_is_not():
    rows = [dict(_active()[1], principal=_user(f"u{i}", f"Admin {i}", "")) for i in range(8)]
    f = _by_id(_run(_Graph(data={"roleAssignmentScheduleInstances": rows})))
    assert f["permanent_privileged"]["count"] == 8
    assert len(f["permanent_privileged"]["examples"]) == eg._EXAMPLES


def test_break_glass_names():
    for name in ("Break Glass 1", "breakglass@contoso.test", "break-glass-admins",
                 "Emergency Access", "EmergencyAdmin", "emergency_account_2"):
        assert eg.is_break_glass(name), name
    for name in ("glass breaker", "bg-admin", "Emergency Room", "", None):
        assert not eg.is_break_glass(name), name


def test_the_security_persona_card_links_to_the_page_behind_both_flags():
    from web_dashboard.services import personas
    card = next(c for c in personas._SECURITY.use_cases
                if c.id == "security-entra-standing-privilege")
    assert card.target == "/privileged-access" and card.docs == "preview/entra-governance"
    assert card.requires_flags == ("entra_governance_enabled", "directories_enabled")


# ── the provider hook, the route, the flag ────────────────────────────────────

def test_the_entra_provider_exposes_governance_for_directory_idp_call():
    from web_dashboard.services.directory_idp import entra
    base.transport = httpx.MockTransport(_Graph())
    try:
        out = asyncio.run(entra.governance(None, HEADER))
    finally:
        base.transport = None
    assert set(out) == {"active", "eligible", "policies", "graph_grants", "counts", "findings",
                        "unchecked"}


class _Row:
    def __init__(self, rid, provider, name="Contoso", tenant="t-1"):
        self.id, self.provider, self.name, self.tenant_id = rid, provider, name, tenant
        self.auth_mode = "client_secret"


def test_the_routes_list_entra_rows_only_and_read_through_the_cache():
    from fastapi import HTTPException
    from web_dashboard.api import entra_governance as api
    from web_dashboard.services import cache_service, directory_service
    from web_dashboard.services.directory_service import DirectoryError

    rows = [_Row("d1", "entra_id"), _Row("d2", "okta", "Okta")]
    seen = {}

    async def cached(key, ttl, fetch):
        seen.setdefault("keys", []).append(key)
        seen["ttl"] = ttl
        return await fetch(), "2026-12-22T00:00:00"

    async def idp_call(row, fn):
        seen["fn"] = (row.id, fn)
        return {"active": {}, "eligible": {}, "policies": {}, "counts": {}}

    saved = (directory_service.list_directories, cache_service.get_or_refresh,
             directory_service.idp_call)
    try:
        directory_service.list_directories = lambda db: rows
        cache_service.get_or_refresh = cached
        directory_service.idp_call = idp_call
        assert api.directories(db=None, _=None) == {"directories": [
            {"id": "d1", "name": "Contoso", "tenant_id": "t-1", "auth_mode": "client_secret"}]}
        out = asyncio.run(api.read("d1", db=None, _=None))
        assert seen == {"keys": ["entra_governance:d1", "entra_entitle:d1:"], "ttl": api._TTL,
                        "fn": ("d1", "governance")}
        # Not linked to Entitle: said so, and nothing else changes.
        assert out["entitle"]["state"] == "not_linked"
        assert out["directory"] == {"id": "d1", "name": "Contoso", "tenant_id": "t-1"}
        assert out["cached_at"] == "2026-12-22T00:00:00"
        for rid in ("d2", "nope"):
            try:
                asyncio.run(api.read(rid, db=None, _=None))
                raise AssertionError("only an Entra row is read")
            except HTTPException as exc:
                assert exc.status_code == 404

        async def refused(row, fn):
            raise DirectoryError("Entra ID sign-in: the credential was rejected (HTTP 401)")
        directory_service.idp_call = refused
        try:
            asyncio.run(api.read("d1", db=None, _=None))
            raise AssertionError("a sign-in failure is a 502")
        except HTTPException as exc:
            assert exc.status_code == 502 and "HTTP 401" in exc.detail
    finally:
        (directory_service.list_directories, cache_service.get_or_refresh,
         directory_service.idp_call) = saved


def test_the_router_is_admin_only_get_only_and_mounted_behind_the_flag():
    src = _read("web_dashboard", "api", "entra_governance.py")
    assert src.count("@router.") == src.count("@router.get(") == 2
    assert src.count("Depends(require_admin)") == 2
    main = _read("web_dashboard", "main.py")
    assert re.search(r'entra_governance_api\.router,\s*dependencies=\[_feature_gate\('
                     r'"entra_governance_enabled"\)\]', main)
    # The old page address redirects to the shared page, under the Entra flag; the shared
    # page is served when either section's flag is on.
    assert re.search(r'@app\.get\("/entra-governance".*?_feature_gate\('
                     r'"entra_governance_enabled"\).*?_Redirect\("/privileged-access"', main, re.S)
    assert re.search(r'@app\.get\("/privileged-access".*?_feature_gate\('
                     r'"privileged_access_enabled"\)', main, re.S)
    from web_dashboard.services.feature_flags import _DERIVED
    assert "entra_governance_enabled" in _DERIVED["privileged_access_enabled"]
    from _routes import all_routes
    from web_dashboard.main import app
    paths = {getattr(r, "path", "") for r in all_routes(app)}
    assert {"/api/entra-governance", "/api/entra-governance/{directory_id}"} <= paths


def test_the_flag_ships_off_and_is_a_preview_flag():
    from web_dashboard.config import settings
    from web_dashboard.services import feature_flags, personas
    from web_dashboard.api.setup import _PREVIEW_FLAG_CONFIG, _PREVIEW_FLAGS
    assert settings.entra_governance_enabled is False
    assert "entra_governance_enabled" in feature_flags.flags()
    assert "entra_governance" in feature_flags.feature_map()
    assert "entra_governance_enabled" in _PREVIEW_FLAGS
    text = _PREVIEW_FLAGS["entra_governance_enabled"][1]
    assert "RoleManagement.Read.Directory" in text and "Policy.Read.All" in text
    assert "entra_governance_enabled" not in _PREVIEW_FLAG_CONFIG
    assert "entra_governance_enabled" in personas._FLAG_LABELS
    link = _read("web_dashboard", "templates", "_nav_links.html")
    assert "{% if privileged_access_enabled %}" in link and 'href="/privileged-access"' in link
    page = _read("web_dashboard", "templates", "privileged_access", "index.html")
    assert "{% if entra_governance_enabled %}" in page


def test_the_page_reads_through_the_api_helper_and_has_no_action():
    page = _read("web_dashboard", "templates", "privileged_access", "index.html")
    assert "API.get('/api/entra-governance')" in page
    assert "API.get('/api/entra-governance/' + encodeURIComponent(d.id))" in page
    assert "d.read.findings" in page and "d.read.unchecked" in page
    for state in ("no_permission", "unlicensed", "error"):
        assert f"=== '{state}'" in page, state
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
