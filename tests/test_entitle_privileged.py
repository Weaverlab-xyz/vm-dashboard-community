"""Privileged access requestable through Entitle, and the via-Entitle labels on AWS and GCP.

Fakes only: an httpx transport that answers Entitle's documented GET paths and fails on any
other method or path, so a request, a revoke or a policy change cannot pass. The
load-bearing tests: only cloud integrations are read; an auto-approving workflow on a
privileged role is a finding, judged by name and said so; a policy granting a privileged
role is a finding; a failed read is a state, never an empty catalogue; a grant Entitle made
in AWS or GCP is labelled and stops being counted as standing, and an unchecked Entitle
leaves the counts as they were.

Run: python tests/test_entitle_privileged.py   (or under pytest)
"""
import asyncio
import os
import sys
import tempfile

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="entitle-pa-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-entitle-privileged")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("entitle_pa")

import httpx  # noqa: E402

from web_dashboard.services import entitle_privileged as ep  # noqa: E402

AWS, GCP, AZ, GH = "int-aws", "int-gcp", "int-az", "int-gh"
INTEGRATIONS = [
    {"id": AWS, "name": "Prod AWS", "application": {"name": "AWS"}, "requestable": True,
     "workflow": {"id": "w1", "name": "Manager approval"}},
    {"id": GCP, "name": "Prod GCP", "application": {"name": "Google Cloud Platform"},
     "requestable": True, "workflow": {"id": "w2", "name": "Auto-approve"}},
    {"id": AZ, "name": "Contoso Entra", "application": {"name": "Azure"}, "requestable": True,
     "workflow": {"id": "w1", "name": "Manager approval"}},
    {"id": GH, "name": "GitHub", "application": {"name": "GitHub"}, "requestable": True,
     "workflow": {"id": "w1", "name": "Manager approval"}},
]


def _role(rid, name, integ, ext="", workflow=None, requestable=True):
    i = next(x for x in INTEGRATIONS if x["id"] == integ)
    return {"id": rid, "name": name, "externalId": ext, "requestable": requestable,
            "workflow": workflow,
            "resource": {"id": "res-" + rid, "name": "res " + name, "type": "Role",
                         "integration": {"id": integ, "name": i["name"],
                                         "application": i["application"]}}}


ROLES = {
    AWS: [_role("a1", "AdministratorAccess", AWS,
                ext="arn:aws:iam::aws:policy/AdministratorAccess"),
          _role("a2", "ReadOnlyAccess", AWS),
          _role("a3", "BreakGlass", AWS, ext="arn:aws:iam::aws:policy/IAMFullAccess",
                workflow={"id": "w9", "name": "No approval needed"})],
    GCP: [_role("g1", "Owner", GCP, ext="roles/owner"),          # inherits Auto-approve
          _role("g2", "Viewer", GCP, ext="roles/viewer")],
    AZ: [_role("z1", "Global Administrator", AZ, ext="62e90394-69f5-4237-9190-012177145e10",
               requestable=False),
         _role("z2", "Reports Reader", AZ)],
    GH: [_role("h1", "Org Owner", GH)],
}


def _perm(email, role_id, role_name, ext="", types=("jit",)):
    return {"permissionId": "p-" + email + role_id, "createdAt": "2026-12-22T08:00:00.000Z",
            "account": {"id": "acc", "name": email.split("@")[0], "email": email, "euid": ""},
            "role": {"id": role_id, "name": role_name, "externalId": ext},
            "types": list(types), "path": "direct"}


PERMS = {
    AWS: [_perm("alice@example.test", "a1", "AdministratorAccess"),
          _perm("bob@example.test", "a1", "AdministratorAccess", types=("external",))],
    GCP: [_perm("carol@example.test", "g1", "Owner", ext="roles/owner")],
    # The account's email in another case than the user's.
    AZ: [_perm("Frank@Example.TEST", "z1", "Global Administrator", types=("policy",))],
}

def _user(email, risk=None, sensitivity=None, given="", family=""):
    return {"id": "u-" + email, "givenName": given, "familyName": family, "email": email,
            "createdAt": "2026-01-01T00:00:00.000Z", "managerIds": [], "risk": risk,
            "sensitivity": sensitivity}


USERS = [
    _user("alice@example.test", 4, 3, "Alice", "Admin"),  # holds AdministratorAccess (jit)
    _user("bob@example.test", 3, 2),                      # holds it only as "external"
    _user("carol@example.test", 2, 4),                    # holds Owner, but not risky
    _user("dave@example.test", 4),                        # risky, holds nothing
    _user("frank@example.test", 3),                       # holds Global Administrator
    _user("erin@example.test"),                           # not assessed
    _user("ALICE.ALT@EXAMPLE.TEST", True),                # a bool is not a rating
]

POLICY = {"result": {
    "id": "pol-1", "number": 7, "sortOrder": 1,
    "inGroups": [{"type": "directory", "id": "grp", "name": "platform-oncall"}],
    "bundles": [{"id": "b", "name": "On-call kit"}],
    "roles": [{"id": "a1", "name": "AdministratorAccess",
               "resource": {"id": "res-a1", "name": "prod",
                            "integration": {"id": AWS, "name": "Prod AWS",
                                            "application": {"name": "AWS"}}}},
              {"id": "h1", "name": "Org Owner",
               "resource": {"id": "res-h1", "name": "org",
                            "integration": {"id": GH, "name": "GitHub",
                                            "application": {"name": "GitHub"}}}}]}}
QUIET_POLICY = {"result": {"id": "pol-2", "number": 8, "inGroups": [], "bundles": [],
                           "roles": [{"id": "h1", "name": "Org Owner",
                                      "resource": {"id": "r", "name": "org",
                                                   "integration": {"id": GH, "name": "GitHub",
                                                                   "application": {"name": "GitHub"}}}}]}}


def _cfg(key):
    return {"entitle_api_url": "https://api.entitle.io/v1",
            "entitle_api_token": "fake-token"}.get(key, "")


class _Entitle:
    def __init__(self, fail=None, users=None):
        self.fail, self.calls = fail or set(), []
        self.users = USERS if users is None else users

    def __call__(self, request):
        assert request.method == "GET", "the Entitle read must be GET only"
        path, params = request.url.path, dict(request.url.params)
        self.calls.append((path, params.get("integrationId", "")))
        for f in self.fail:
            if path.startswith(f):
                return httpx.Response(403, json={"message": "internal detail"})
        if path == "/public/v1/integrations":
            return httpx.Response(200, json={"result": INTEGRATIONS})
        if path == "/public/v1/roles":
            return httpx.Response(200, json={"result": ROLES[params["integrationId"]]})
        if path == "/public/v1/permissions":
            return httpx.Response(200, json={"result": PERMS.get(params["integrationId"], [])})
        if path == "/public/v1/policies":
            return httpx.Response(200, json={"result": [{"id": "pol-1", "number": 7},
                                                        {"id": "pol-2", "number": 8}]})
        if path == "/public/v1/policies/pol-1":
            return httpx.Response(200, json=POLICY)
        if path == "/public/v1/policies/pol-2":
            return httpx.Response(200, json=QUIET_POLICY)
        if path == "/public/v1/users":
            return httpx.Response(200, json={"result": self.users})
        raise AssertionError(f"unexpected Entitle call {path}")


def _read(entitle=None, cfg=_cfg):
    entitle = entitle or _Entitle()
    return asyncio.run(ep.read(cfg=cfg, tp=httpx.MockTransport(entitle))), entitle


def _finding(body, fid):
    return next((f for f in body["findings"] if f["id"] == fid), None)


# ── the catalogue ──────────────────────────────────────────────────────────────

def test_only_cloud_integrations_are_read_and_placed_on_their_cloud():
    body, entitle = _read()
    assert body["state"] == "ok" and body["policies_state"] == "ok"
    assert [(i["name"], i["cloud"]) for i in body["integrations"]] == [
        ("Prod AWS", "aws"), ("Prod GCP", "gcp"), ("Contoso Entra", "azure")]
    assert not any(integ == GH for _p, integ in entitle.calls), "GitHub is not a cloud"
    assert {r["integration"] for r in body["roles"]} == {"Prod AWS", "Prod GCP", "Contoso Entra"}


def test_privileged_by_id_or_name_and_privileged_first():
    body, _ = _read()
    flags = {r["name"]: r["privileged"] for r in body["roles"]}
    assert flags == {"AdministratorAccess": True, "BreakGlass": True, "Owner": True,
                     "Global Administrator": True, "ReadOnlyAccess": False, "Viewer": False,
                     "Reports Reader": False}
    order = [r["privileged"] for r in body["roles"]]
    assert order == sorted(order, reverse=True)


def test_workflow_comes_from_the_role_or_else_its_integration():
    body, _ = _read()
    rows = {r["name"]: r for r in body["roles"]}
    assert rows["Owner"]["workflow"] == "Auto-approve" and rows["Owner"]["workflow_inherited"]
    assert rows["BreakGlass"]["workflow"] == "No approval needed"
    assert not rows["BreakGlass"]["workflow_inherited"]
    assert rows["AdministratorAccess"]["workflow"] == "Manager approval"
    assert not rows["AdministratorAccess"]["auto_approves"]


def test_held_now_counts_every_grant_of_the_role():
    body, _ = _read()
    rows = {r["name"]: r for r in body["roles"]}
    assert rows["AdministratorAccess"]["held_now"] == 2
    assert rows["Owner"]["held_now"] == 1 and rows["Viewer"]["held_now"] == 0


def test_auto_approved_privileged_is_a_finding_and_not_requestable_is_left_out():
    body, _ = _read()
    auto = _finding(body, "auto_approved_privileged")
    assert auto["severity"] == "high" and auto["count"] == 2
    assert auto["examples"] == ["Prod AWS: BreakGlass — No approval needed",
                                "Prod GCP: Owner — Auto-approve"]
    assert "name" in auto["hint"], "the card says it is judged by the workflow's name"
    req = _finding(body, "privileged_requestable")
    # Global Administrator is privileged but not requestable.
    assert req["count"] == 3 and not any("Global" in e for e in req["examples"])


def test_a_policy_granting_privileged_cloud_admin_is_a_finding():
    body, _ = _read()
    assert [p["id"] for p in body["policies"]] == ["pol-1"], "a GitHub-only policy is left out"
    pol = body["policies"][0]
    assert pol["groups"] == ["platform-oncall"] and pol["bundles"] == ["On-call kit"]
    assert [r["name"] for r in pol["roles"]] == ["AdministratorAccess"]
    f = _finding(body, "policy_privileged")
    assert f["count"] == 1 and f["examples"] == ["Prod AWS: AdministratorAccess → platform-oncall"]


def test_failures_are_states_never_an_empty_catalogue():
    off, _ = _read(cfg=lambda k: "")
    assert off["state"] == "not_configured" and off["roles"] == []
    assert {u["id"] for u in off["unchecked"]} == {f[0] for f in ep.FINDINGS}
    refused, _ = _read(_Entitle(fail={"/public/v1/roles"}))
    assert refused["state"] == "error" and refused["detail"] and not refused["findings"]
    assert "internal detail" not in refused["detail"]


def test_a_refused_policy_read_leaves_the_catalogue_and_unchecks_only_its_card():
    body, _ = _read(_Entitle(fail={"/public/v1/policies"}))
    assert body["state"] == "ok" and body["policies_state"] == "error" and body["roles"]
    assert [u["id"] for u in body["unchecked"]] == ["policy_privileged"]
    assert _finding(body, "auto_approved_privileged")


# ── risky users, from Insights through Entitle ────────────────────────────────

def test_risky_users_are_rated_by_insights_and_holders_come_first():
    body, entitle = _read()
    u = body["users"]
    assert u["state"] == "ok" and u["threshold"] == 3 and u["users"] == len(USERS)
    assert u["assessed"] == 5, "five users carry a rating; null and a bool do not"
    # Holders first, then by risk, then by sensitivity: frank (risk 3, a holder) before
    # dave (risk 4, none).
    assert [r["email"] for r in u["risky"]] == ["alice@example.test", "frank@example.test",
                                                "dave@example.test", "bob@example.test"]
    alice, frank, dave, bob = u["risky"]
    assert frank["holds"] == [{"integration": "Contoso Entra", "role": "Global Administrator",
                               "types": ["policy"]}], "matched by email whatever its case"
    assert alice["name"] == "Alice Admin" and alice["risk"] == 4 and alice["sensitivity"] == 3
    assert alice["holds"] == [{"integration": "Prod AWS", "role": "AdministratorAccess",
                               "types": ["jit"]}]
    assert bob["holds"] == [], "a grant Entitle only reports (external) is not Entitle's"
    assert dave["name"] == "dave@example.test" and u["count"] == 4
    assert ("/public/v1/users", "") in entitle.calls


def test_a_risky_user_holding_privileged_access_is_a_finding():
    body, _ = _read()
    f = _finding(body, "risky_privileged")
    assert f["severity"] == "high" and f["count"] == 2
    assert f["examples"] == ["Alice Admin (risk 4): Prod AWS: AdministratorAccess",
                             "frank@example.test (risk 3): Contoso Entra: Global Administrator"]
    quiet, _ = _read(_Entitle(users=[_user("dave@example.test", 4)]))
    assert _finding(quiet, "risky_privileged") is None
    assert quiet["users"]["count"] == 1


def test_no_rating_at_all_says_the_integration_may_be_off():
    body, _ = _read(_Entitle(users=[_user("a@example.test"), _user("b@example.test")]))
    assert body["users"]["state"] == "unassessed" and "feature flag" in body["users"]["detail"]
    assert {u["id"]: u["state"] for u in body["unchecked"]}["risky_privileged"] == "unassessed"
    empty, _ = _read(_Entitle(users=[]))
    assert empty["users"]["state"] == "ok" and empty["users"]["risky"] == []


def test_a_refused_users_read_leaves_the_catalogue_and_unchecks_its_card():
    body, _ = _read(_Entitle(fail={"/public/v1/users"}))
    assert body["state"] == "ok" and body["roles"]
    assert body["users"]["state"] == "error" and "internal detail" not in body["users"]["detail"]
    assert {u["id"] for u in body["unchecked"]} == {"risky_privileged"}
    assert _finding(body, "auto_approved_privileged"), "the other cards still count"
    broken, _ = _read(_Entitle(fail={"/public/v1/integrations"}))
    assert broken["users"]["state"] == "error"


def test_ratings_hold_every_risky_user_by_lowercased_email_uncapped():
    body, _ = _read()
    assert body["users"]["ratings"] == {
        "alice@example.test": {"risk": 4, "sensitivity": 3},
        "frank@example.test": {"risk": 3, "sensitivity": None},
        "dave@example.test": {"risk": 4, "sensitivity": None},
        "bob@example.test": {"risk": 3, "sensitivity": 2}}, "carol (risk 2) is not risky"
    many = [_user(f"U{i}@Example.TEST", 3) for i in range(ep.SHOWN_RISKY + 5)]
    big, _ = _read(_Entitle(users=many))
    assert len(big["users"]["risky"]) == ep.SHOWN_RISKY
    assert len(big["users"]["ratings"]) == ep.SHOWN_RISKY + 5 and "u0@example.test" in \
        big["users"]["ratings"], "the badges see past the table's cap"
    for fail in ({"/public/v1/users"}, {"/public/v1/integrations"}):
        assert _read(_Entitle(fail=fail))[0]["users"]["ratings"] == {}
    none, _ = _read(_Entitle(users=[_user("a@example.test")]))
    assert none["users"]["state"] == "unassessed" and none["users"]["ratings"] == {}


def test_risk_badges_share_one_fetch_and_sit_on_each_sections_people():
    macro = _src("web_dashboard", "templates", "privileged_access", "_entitle_risk.html")
    assert macro.count("{% if entitle_privileged_enabled %}") == 2
    assert "API.get('/api/entitle-privileged')" in macro and "API.post" not in macro
    assert "if (this.state !== 'ok') return null;" in macro, "an unread Entitle badges nothing"
    assert "for (const n of names)" in macro and 'varargs | join(", ")' in macro
    assert "replace(/^user:/i, '')" in macro, "GCP members are matched without user:"
    tpl = _src("web_dashboard", "templates", "privileged_access", "_entitle.html")
    assert "Alpine.store('entitleRisk').fetch(this.loaded)" in tpl
    assert "API.get('/api/entitle-privileged')" not in tpl, "one request, through the store"
    page = _src("web_dashboard", "templates", "privileged_access", "index.html")
    assert '{{ risk("a.principal_login", "a.principal_mail") }}' in page and "{{ risk_store() }}" in page
    aws = _src("web_dashboard", "templates", "privileged_access", "_aws.html")
    gcp = _src("web_dashboard", "templates", "privileged_access", "_gcp.html")
    assert '{{ risk("u.name") }}' in aws and '{{ risk("m.member") }}' in gcp
    for src in (aws, gcp):
        assert 'import risk with context' in src


def test_a_cached_body_without_users_leaves_its_card_unchecked():
    body, _ = _read()
    body.pop("users")
    found, unchecked = ep.findings(body)
    assert "risky_privileged" not in {f["id"] for f in found}
    assert "risky_privileged" in {u["id"] for u in unchecked}


def test_name_judgements():
    assert ep.is_privileged("Project Owner") and ep.is_privileged("x", "roles/editor")
    assert not ep.is_privileged("Viewer", "roles/viewer")
    assert ep.auto_approves("Auto Approve") and ep.auto_approves("no_approval")
    assert not ep.auto_approves("Manager approval")
    assert ep.cloud_of("Amazon Web Services") == "aws" and ep.cloud_of("Google Workspace") == ""


# ── via Entitle on AWS and GCP ─────────────────────────────────────────────────

def _live(cloud, entitle=None, cfg=_cfg):
    entitle = entitle or _Entitle()
    return asyncio.run(ep.live(cloud, cfg=cfg, tp=httpx.MockTransport(entitle))), entitle


def test_live_reads_only_that_clouds_integrations_and_only_entitle_grants():
    out, entitle = _live("aws")
    assert out["state"] == "ok" and out["integrations"] == ["Prod AWS"]
    assert [c for c in entitle.calls if c[0] == "/public/v1/permissions"] == [
        ("/public/v1/permissions", AWS)]
    # bob's grant is external: Entitle is reporting it, it did not make it.
    assert [p["account_email"] for p in out["permissions"]] == ["alice@example.test"]


def _gcp_body():
    from web_dashboard.services import gcp_privileged_access as gpa
    members = gpa.part(items=[
        {"member": "user:carol@example.test", "kind": "person", "standing": True,
         "grants": [{"role": "roles/owner", "why": "Owner", "until": "", "conditional": False}]},
        {"member": "user:dave@example.test", "kind": "person", "standing": True,
         "grants": [{"role": "roles/owner", "why": "Owner", "until": "", "conditional": False}]}])
    return gpa.result(project="p", members=members, accounts=gpa.part(),
                      entitlements=gpa.part())


def test_gcp_grants_entitle_made_are_labelled_and_not_counted_as_standing():
    body = _gcp_body()
    assert next(f for f in body["findings"] if f["id"] == "standing_admin_member")["count"] == 2
    live, _ = _live("gcp")
    out = ep.annotate_gcp(body, live)
    carol, dave = out["members"]["items"]
    assert carol["grants"][0]["entitle"] == ["jit"] and not carol["standing"]
    assert "entitle" not in dave["grants"][0] and dave["standing"]
    f = next(f for f in out["findings"] if f["id"] == "standing_admin_member")
    assert f["count"] == 1 and "dave" in f["examples"][0]
    assert out["entitle"]["matched"] == 1 and "permissions" not in out["entitle"]
    assert body["members"]["items"][0]["standing"], "the cached body is not changed"


def test_an_unchecked_entitle_leaves_the_aws_and_gcp_counts():
    live, _ = _live("gcp", _Entitle(fail={"/public/v1/permissions"}))
    assert live["state"] == "error"
    out = ep.annotate_gcp(_gcp_body(), live)
    assert next(f for f in out["findings"] if f["id"] == "standing_admin_member")["count"] == 2
    assert out["entitle"]["state"] == "error"
    off, _ = _live("aws", cfg=lambda k: "")
    assert off["state"] == "not_configured"


def test_aws_admin_users_entitle_granted_are_labelled_and_not_counted():
    from web_dashboard.services import aws_privileged_access as apa
    users = [{"name": "alice@example.test", "arn": "arn:a", "created": "",
              "admin": ["AdministratorAccess (AWS managed)"], "groups": []},
             {"name": "erin", "arn": "arn:e", "created": "",
              "admin": ["AdministratorAccess (AWS managed)"], "groups": []}]
    body = apa.result(state="ok", account="1", users=users)
    live, _ = _live("aws")
    out = ep.annotate_aws(body, live)
    assert out["users"][0]["entitle"] == ["jit"] and "entitle" not in out["users"][1]
    f = next(f for f in out["findings"] if f["id"] == "standing_admin_user")
    assert f["count"] == 1 and f["examples"][0].startswith("erin")


# ── wiring ─────────────────────────────────────────────────────────────────────

# ── policy reach: people behind each group, from the registered Entra directories ─

class _Dir:
    def __init__(self, name):
        self.name = name


def _reach_body():
    pol = lambda gs, priv=True: {"groups": gs, "roles": [  # noqa: E731
        {"integration": "Prod AWS", "name": "Admin", "privileged": priv}]}
    return {"state": "ok", "policies_state": "ok", "policies": [
        pol(["sre", "Platform"]), pol(["platform", "sre", ""]), pol(["readers"], priv=False)]}


def test_reach_names_are_the_groups_behind_privileged_policies():
    assert ep.reach_names(_reach_body()) == ["Platform", "platform", "sre"]
    assert ep.reach_names({**_reach_body(), "policies_state": "error"}) == []
    assert ep.reach_names({**_reach_body(), "state": "no_permission"}) == []


def test_reach_counts_in_the_first_directory_that_finds_each_group():
    seen = []

    async def call(row, fn, names):
        assert fn == "group_reach"
        seen.append((row.name, list(names)))
        if row.name == "Contoso":
            return {"sre": {"state": "ok", "count": 12}, "platform": {"state": "not_found"},
                    "Platform": {"state": "ambiguous"}}
        return {"platform": {"state": "ok", "count": 3}, "Platform": {"state": "not_found"}}
    out = asyncio.run(ep.reach(_reach_body(), [_Dir("Contoso"), _Dir("Fabrikam"), _Dir("Spare")],
                               call))
    assert seen == [("Contoso", ["Platform", "platform", "sre"]),
                    ("Fabrikam", ["Platform", "platform"]),
                    ("Spare", ["Platform"])], "only what is still uncounted is asked"
    g = out["groups"]
    assert g["sre"] == {"state": "ok", "count": 12, "directory": "Contoso"}
    assert g["platform"] == {"state": "ok", "count": 3, "directory": "Fabrikam"}
    assert g["Platform"] == {"state": "ambiguous", "directory": "Contoso"}, "first answer kept"
    assert out["state"] == "ok" and out["errors"] == []


def test_reach_stops_asking_once_every_group_is_counted():
    asked = []

    async def call(row, fn, names):
        asked.append(row.name)
        return {n: {"state": "ok", "count": 1} for n in names}
    out = asyncio.run(ep.reach(_reach_body(), [_Dir("Contoso"), _Dir("Fabrikam")], call))
    assert asked == ["Contoso"] and {g["directory"] for g in out["groups"].values()} == {"Contoso"}


def test_the_policy_finding_names_each_groups_people_widest_first():
    r = lambda name, priv=True: {"integration": "Prod AWS", "name": name, "privileged": priv}  # noqa: E731
    body = {"policies": [
        {"groups": ["okta-ops"], "roles": [r("Unknown reach")]},
        {"groups": ["sre", "solo"], "roles": [r("AdministratorAccess"), r("ReadOnly", False)]},
        {"groups": ["big"], "roles": [r("Owner")]},
        {"groups": [], "roles": [r("Nobody")]},
        {"groups": ["solo"], "roles": [r("Small")]}]}
    groups = {"sre": {"state": "ok", "count": 12}, "solo": {"state": "ok", "count": 1, "at_least": False},
              "big": {"state": "ok", "count": 40, "at_least": True}, "okta-ops": {"state": "not_found"}}
    assert ep.policy_examples(body, groups) == [
        "Prod AWS: Owner → big (at least 40 people)",
        "Prod AWS: AdministratorAccess → sre (12 people), solo (1 person)",
        "Prod AWS: Small → solo (1 person)",
        "Prod AWS: Unknown reach → okta-ops",          # unknown is not small: last,
        "Prod AWS: Nobody → no group named"]           # in the catalogue's order
    many = {"policies": [{"groups": ["big"], "roles": [r(f"R{i}") for i in range(9)]}]}
    assert len(ep.policy_examples(many, groups)) == ep._EXAMPLES


def test_reach_carries_the_ranked_examples_for_the_card():
    async def call(row, fn, names):
        return {n: {"state": "ok", "count": 2} for n in names}
    out = asyncio.run(ep.reach(_reach_body(), [_Dir("Contoso")], call))
    # Equal reach keeps the catalogue's order; an empty group name is dropped.
    assert out["policy_examples"] == ["Prod AWS: Admin → sre (2 people), Platform (2 people)",
                                      "Prod AWS: Admin → platform (2 people), sre (2 people)"]
    html = _src("web_dashboard", "templates", "privileged_access", "_entitle.html")
    assert "examplesOf(f)" in html and "f.id === 'policy_privileged'" in html


def test_reach_reports_a_failing_directory_never_a_zero():
    async def call(row, fn, names):
        if row.name == "Down":
            from web_dashboard.services.directory_service import DirectoryError
            raise DirectoryError("Entra ID: the credential lacks a permission this needs (HTTP 403)")
        return {"sre": {"state": "ok", "count": 2}}
    out = asyncio.run(ep.reach(_reach_body(), [_Dir("Down"), _Dir("Up")], call))
    assert out["errors"] == ["Down: Entra ID: the credential lacks a permission this needs (HTTP 403)"]
    assert out["groups"]["sre"]["count"] == 2
    assert out["groups"]["platform"] == {"state": "error", "directory": ""}
    found_none = asyncio.run(ep.reach(_reach_body(), [_Dir("Up")], call))
    assert found_none["groups"]["platform"] == {"state": "not_found", "directory": ""}


def test_reach_without_directories_or_groups():
    async def never(*a):
        raise AssertionError("no call")
    none = asyncio.run(ep.reach(_reach_body(), [], never))
    assert none["state"] == "unchecked" and "No Entra ID, Okta or Google Workspace" in none["detail"]
    assert asyncio.run(ep.reach({"state": "ok", "policies_state": "ok", "policies": []},
                                [_Dir("x")], never)) == {
        "state": "ok", "detail": "", "groups": {}, "errors": []}


def test_the_reach_route_reads_the_catalogue_and_entra_directories_through_the_cache():
    from web_dashboard.api import entitle_privileged as api
    from web_dashboard.services import cache_service, directory_service

    class _Row:
        def __init__(self, name, provider):
            self.name, self.provider = name, provider
    keys = []

    async def cached(key, ttl, fetch):
        keys.append(key)
        assert ttl == api._TTL
        if key == "entitle_privileged":
            return _reach_body(), "t0"
        return await fetch(), "t1"

    asked = []

    async def call(row, fn, names):
        asked.append(row.name)
        return {n: {"state": "ok", "count": 1} for n in names if row.name == "Contoso" or n == "sre"}
    saved = cache_service.get_or_refresh, directory_service.list_directories, directory_service.idp_call
    try:
        cache_service.get_or_refresh = cached
        directory_service.list_directories = lambda db: [
            _Row("Workspace", "google_workspace"), _Row("Okta", "okta"), _Row("Ping", "pingone"),
            _Row("Contoso", "entra_id")]
        directory_service.idp_call = call
        out = asyncio.run(api.reach(db=None, _=None))
    finally:
        cache_service.get_or_refresh, directory_service.list_directories, directory_service.idp_call = saved
    assert keys == ["entitle_privileged", "entitle_reach"]
    # Entra, then Okta, then Google; a provider that cannot count is not asked. Contoso
    # counted everything, so no one else was.
    assert asked == ["Contoso"]
    directory_service.list_directories = lambda db: [
        _Row("Workspace", "google_workspace"), _Row("Okta", "okta"), _Row("Ping", "pingone")]
    try:
        cache_service.get_or_refresh, directory_service.idp_call = cached, call
        asked.clear()
        asyncio.run(api.reach(db=None, _=None))
    finally:
        cache_service.get_or_refresh, directory_service.list_directories, directory_service.idp_call = saved
    assert asked == ["Okta", "Workspace"], asked
    assert out["cached_at"] == "t1" and out["groups"]["sre"]["directory"] == "Contoso"


def test_the_page_shows_reach_from_its_own_request():
    html = _src("web_dashboard", "templates", "privileged_access", "_entitle.html")
    assert "API.get('/api/entitle-privileged/reach')" in html and "reachText(g)" in html


def _src(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_the_route_is_admin_only_get_only_and_behind_its_flag():
    src = _src("web_dashboard", "api", "entitle_privileged.py")
    assert src.count("@router.") == src.count("@router.get(") == 2
    assert "Depends(require_admin)" in src
    main = _src("web_dashboard", "main.py")
    assert '_feature_gate("entitle_privileged_enabled")' in main
    svc = _src("web_dashboard", "services", "entitle_privileged.py")
    for verb in ("post(", "put(", "patch(", "delete("):
        assert verb not in svc.lower()


def test_the_route_serves_through_the_cache():
    from web_dashboard.api import entitle_privileged as api
    from web_dashboard.services import cache_service

    async def ok(key, ttl, fetch):
        assert key == "entitle_privileged" and ttl == api._TTL
        return {"state": "ok"}, "t"
    saved = cache_service.get_or_refresh
    try:
        cache_service.get_or_refresh = ok
        assert asyncio.run(api.read(_=None)) == {"state": "ok", "cached_at": "t"}
    finally:
        cache_service.get_or_refresh = saved


def test_the_flag_ships_off_joins_the_page_and_has_a_card():
    from web_dashboard.config import Settings
    from web_dashboard.services import feature_flags, personas
    assert Settings.model_fields["entitle_privileged_enabled"].default is False
    assert "entitle_privileged_enabled" in feature_flags._DERIVED["privileged_access_enabled"]
    card = next(c for c in personas._SECURITY.use_cases if c.id == "security-entitle-requestable")
    assert card.docs == "preview/entitle-requestable" and card.target == "/privileged-access"
    page = _src("web_dashboard", "templates", "privileged_access", "index.html")
    assert "{% if entitle_privileged_enabled %}" in page
    tpl = _src("web_dashboard", "templates", "privileged_access", "_entitle.html")
    assert "/api/entitle-privileged" in tpl and "@click=\"load()\"" in tpl
    assert "API.post" not in tpl and "API.delete" not in tpl
    assert "Risky users (from Insights)" in tpl and "data.users.risky" in tpl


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
