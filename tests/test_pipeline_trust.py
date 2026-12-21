"""CI/CD workload identity discovery: how wide a pipeline trust is, and the three answers.

The load-bearing tests, in order of what they would cost if they were wrong:

  * **A wide trust is never reported as narrow.** The breadth table below is the feature:
    a ``repo:my-org/*`` trust shown as "one repository" is worse than no page at all.
  * **A refused call is never an empty success.** "No pipeline trusts" because IAM said no
    is the wrong answer a discovery page cannot give.
  * **No action path.** The module and the route only read; nothing edits a trust policy.
  * **The flag ships off and the route is mounted behind it.**

Run: python tests/test_pipeline_trust.py   (or under pytest)
"""
import json
import os
import re
import sys
import tempfile
from urllib.parse import quote

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="pipetrust-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-pipeline-trust")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("pipetrust")

from web_dashboard.services import pipeline_trust as pt  # noqa: E402

GH = "token.actions.githubusercontent.com"
GH_ARN = f"arn:aws:iam::111122223333:oidc-provider/{GH}"
GL_ARN = "arn:aws:iam::111122223333:oidc-provider/gitlab.com"
EKS_ARN = ("arn:aws:iam::111122223333:oidc-provider/"
           "oidc.eks.eu-west-1.amazonaws.com/id/ABC")


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


# ── pure policy ───────────────────────────────────────────────────────────────

def test_platform_is_recognised_by_issuer_and_nothing_else():
    assert pt.platform_for(GH) == "github"
    assert pt.platform_for("https://token.actions.githubusercontent.com/") == "github"
    assert pt.platform_for(f"{GH}/my-enterprise") == "github"
    assert pt.platform_for("gitlab.com") == "gitlab"
    assert pt.platform_for("gitlab.com.evil.example") == ""
    assert pt.platform_for("token.actions.githubusercontent.com.evil.example") == ""
    assert pt.platform_for("oidc.eks.eu-west-1.amazonaws.com/id/ABC") == ""
    assert pt.platform_for("") == ""


def test_github_breadth_follows_the_first_wildcard():
    like = {
        "*": "any",
        "repo:*": "any",
        "rep?:my-org/app:*": "any",
        "repo:my-org*": "any",
        "repo:my-*/app:ref:refs/heads/main": "any",
        "repo:my-org/*": "owner",
        "repo:my-org/app*": "owner",
        "repo:my-org/*:ref:refs/heads/main": "owner",
        "repo:my-org/app:*": "repo",
        "repo:my-org/app:ref:refs/heads/*": "repo",
        "repo:my-org/app:ref:refs/heads/main": "narrow",
        "repo:my-org/app:environment:prod": "narrow",
        "repo:my-org/app:pull_request": "narrow",
        "repository_owner_id:42:repository_id:7": "custom",
        "repository_owner_id:42:*": "custom",
    }
    for pattern, want in like.items():
        assert pt.subject_breadth("github", pattern, True) == want, pattern


def test_string_equals_treats_a_star_as_a_character():
    assert pt.subject_breadth("github", "repo:my-org/*", False) == "narrow"
    assert pt.subject_breadth("github", "*", False) == "custom"


def test_gitlab_breadth_reads_groups_and_subgroups():
    like = {
        "project_path:*": "any",
        "project_path:my-gr*": "any",
        "project_path:my-group/*": "owner",
        "project_path:my-group/sub/*": "owner",
        "project_path:my-group/sub/app:*": "repo",
        "project_path:my-group/app:ref_type:branch:ref:*": "repo",
        "project_path:my-group/app:ref_type:branch:ref:main": "narrow",
    }
    for pattern, want in like.items():
        assert pt.subject_breadth("gitlab", pattern, True) == want, pattern


def test_widest_wins_and_none_is_narrow():
    assert pt.widest(["narrow", "repo", "owner"]) == "owner"
    assert pt.widest(["custom", "narrow"]) == "custom"
    assert pt.widest([]) == "narrow"


_PROVIDERS = {GH_ARN: {"issuer": GH, "platform": "github", "audiences": ["sts.amazonaws.com"]},
              GL_ARN: {"issuer": "gitlab.com", "platform": "gitlab",
                       "audiences": ["https://gitlab.com"]}}


def _stmt(cond=None, arn=GH_ARN, effect="Allow", action="sts:AssumeRoleWithWebIdentity"):
    s = {"Effect": effect, "Principal": {"Federated": arn}, "Action": action}
    if cond is not None:
        s["Condition"] = cond
    return s


def _doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _one(doc):
    out = pt.trusts_in_policy(doc, _PROVIDERS)
    assert len(out) == 1, out
    return out[0]


def test_no_sub_condition_is_any_repository():
    t = _one(_doc(_stmt({"StringEquals": {f"{GH}:aud": "sts.amazonaws.com"}})))
    assert t["breadth"] == "any" and t["subjects"] == []
    assert _one(_doc(_stmt()))["breadth"] == "any"


def test_other_claims_without_sub_are_judge_by_hand_and_listed():
    t = _one(_doc(_stmt({"StringEquals": {f"{GH}:repository_owner": "my-org"}})))
    assert t["breadth"] == "custom" and t["other_claims"] == ["repository_owner"]


def test_statements_for_one_provider_merge_to_the_widest():
    t = _one(_doc(
        _stmt({"StringEquals": {f"{GH}:sub": "repo:my-org/app:ref:refs/heads/main"}}),
        _stmt({"StringLike": {f"{GH}:sub": ["repo:my-org/*"]}})))
    assert t["breadth"] == "owner"
    assert sorted(t["subjects"]) == ["repo:my-org/*", "repo:my-org/app:ref:refs/heads/main"]


def test_negative_operators_do_not_narrow_and_ifexists_reads_through():
    t = _one(_doc(_stmt({"StringNotLike": {f"{GH}:sub": "repo:other/*"}})))
    assert t["breadth"] == "any"
    t = _one(_doc(_stmt({"ForAnyValue:StringLikeIfExists": {f"{GH}:sub": "repo:my-org/*"}})))
    assert t["breadth"] == "owner"
    t = _one(_doc(_stmt({"Null": {f"{GH}:sub": "false"}})))
    assert t["breadth"] == "any"
    # An operator that is not a string match (a date, an ARN) says nothing about the subject.
    t = _one(_doc(_stmt({"DateLessThan": {f"{GH}:sub": "2030-01-01T00:00:00Z"},
                         "StringLike": {f"{GH}:sub": "repo:my-org/app:*"}})))
    assert t["breadth"] == "repo" and t["subjects"] == ["repo:my-org/app:*"]


def test_condition_keys_are_matched_case_blind_and_per_issuer():
    t = _one(_doc(_stmt({"StringEquals": {"TOKEN.actions.GithubUserContent.com:SUB":
                                          "repo:my-org/app:environment:prod"}})))
    assert t["breadth"] == "narrow"
    # A gitlab.com key does not constrain the GitHub provider.
    t = _one(_doc(_stmt({"StringEquals": {"gitlab.com:sub": "project_path:g/p:ref_type:branch:ref:main"}})))
    assert t["breadth"] == "any"


def test_deny_notaction_other_actions_and_unknown_providers_grant_nothing():
    cond = {"StringLike": {f"{GH}:sub": "*"}}
    assert pt.trusts_in_policy(_doc(_stmt(cond, effect="Deny")), _PROVIDERS) == []
    na = _stmt(cond)
    na["NotAction"] = na.pop("Action")
    assert pt.trusts_in_policy(_doc(na), _PROVIDERS) == []
    assert pt.trusts_in_policy(_doc(_stmt(cond, action="sts:AssumeRole")), _PROVIDERS) == []
    assert pt.trusts_in_policy(_doc(_stmt(cond, arn=EKS_ARN)), _PROVIDERS) == []
    assert pt.trusts_in_policy(_doc({"Effect": "Allow", "Principal": "*",
                                     "Action": "sts:*"}), _PROVIDERS) == []
    assert pt.trusts_in_policy("not json", _PROVIDERS) == []
    assert pt.trusts_in_policy(_doc("junk"), _PROVIDERS) == []


def test_wildcard_actions_and_url_encoded_documents_count():
    doc = _doc(_stmt({"StringLike": {f"{GH}:sub": "repo:my-org/app:*"}}, action=["sts:*"]))
    assert _one(quote(json.dumps(doc)))["breadth"] == "repo"


def test_one_role_trusting_two_platforms_gives_two_trusts():
    out = pt.trusts_in_policy(_doc(
        _stmt({"StringLike": {f"{GH}:sub": "repo:my-org/*"}}),
        _stmt({"StringLike": {"gitlab.com:sub": "project_path:g/app:*"}}, arn=GL_ARN)),
        _PROVIDERS)
    assert {t["provider"]: t["breadth"] for t in out} == {GH_ARN: "owner", GL_ARN: "repo"}


def test_a_row_has_exactly_the_allowlisted_fields_and_sorts_widest_first():
    rows = [pt.shape(cloud="aws", platform="github", issuer=GH, principal=p,
                     principal_kind="iam_role", provider=GH_ARN, subjects=["b", "a", "a"],
                     audiences=[], other_claims=[], breadth=b, managed=False)
            for p, b in (("r1", "narrow"), ("r2", "any"), ("r3", "repo"))]
    assert tuple(rows[0]) == pt.ROW_KEYS and rows[0]["subjects"] == ["a", "b"]
    out = pt.listing(rows, skipped=["x", "x"])
    assert [r["breadth"] for r in out["trusts"]] == ["any", "repo", "narrow"]
    assert out["skipped_providers"] == ["x"] and out["state"] == "ok"


# ── the AWS lister, on a fake client ──────────────────────────────────────────

class _ClientError(Exception):
    """botocore's ClientError, as far as the lister looks at it."""
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self):
        return iter(self.pages)


class _FakeIam:
    def __init__(self, providers, roles, tags=None, fail=None, tag_fail=False):
        self.providers, self.roles, self.tags = providers, roles, tags or {}
        self.fail, self.tag_fail, self.calls = fail, tag_fail, []

    def _maybe_fail(self, name):
        self.calls.append(name)
        if self.fail and self.fail[0] == name:
            raise self.fail[1]

    def list_open_id_connect_providers(self):
        self._maybe_fail("list_open_id_connect_providers")
        return {"OpenIDConnectProviderList": [{"Arn": a} for a in self.providers]}

    def get_open_id_connect_provider(self, OpenIDConnectProviderArn):
        self._maybe_fail("get_open_id_connect_provider")
        return {"ClientIDList": self.providers[OpenIDConnectProviderArn],
                "Url": OpenIDConnectProviderArn.split("oidc-provider/")[1]}

    def get_paginator(self, name):
        assert name == "list_roles"
        self._maybe_fail("list_roles")
        return _Pager([{"Roles": self.roles[i:i + 2]} for i in range(0, len(self.roles), 2)])

    def list_role_tags(self, RoleName):
        self.calls.append("list_role_tags")
        if self.tag_fail:
            raise _ClientError("AccessDenied")
        return {"Tags": [{"Key": k, "Value": v} for k, v in self.tags.get(RoleName, {}).items()]}


def _role(name, *statements):
    return {"RoleName": name, "Arn": f"arn:aws:iam::111122223333:role/{name}",
            "AssumeRolePolicyDocument": _doc(*statements)}


def _estate(**kw):
    managed_key, managed_value = next(iter(__import__(
        "web_dashboard.services.unmanaged_vms", fromlist=["MANAGED_TAGS"]).MANAGED_TAGS))
    roles = [
        _role("deploy-prod", _stmt({"StringEquals": {
            f"{GH}:sub": "repo:my-org/app:environment:prod"}})),
        _role("ci-everything", _stmt({"StringLike": {f"{GH}:sub": "repo:my-org/*"}})),
        _role("ec2-instance", {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                               "Action": "sts:AssumeRole"}),
        _role("gitlab-anything", _stmt(arn=GL_ARN)),
        _role("dash-built", _stmt({"StringEquals": {
            f"{GH}:sub": "repo:my-org/app:ref:refs/heads/main"}})),
    ]
    return _FakeIam({GH_ARN: ["sts.amazonaws.com"], GL_ARN: ["https://gitlab.com"],
                     EKS_ARN: ["sts.amazonaws.com"]}, roles,
                    tags={"dash-built": {managed_key: managed_value}}, **kw)


def test_the_lister_judges_each_trusting_role_and_names_skipped_providers():
    iam = _estate()
    out = pt.list_aws_sync(iam)
    assert out["state"] == "ok" and out["count"] == 4 and not out["truncated"]
    by = {r["principal"].rsplit("/", 1)[1]: r for r in out["trusts"]}
    assert set(by) == {"deploy-prod", "ci-everything", "gitlab-anything", "dash-built"}
    assert by["gitlab-anything"]["breadth"] == "any"
    assert by["gitlab-anything"]["platform"] == "gitlab"
    assert by["ci-everything"]["breadth"] == "owner"
    assert by["deploy-prod"]["breadth"] == "narrow"
    assert by["deploy-prod"]["audiences"] == ["sts.amazonaws.com"]
    assert by["dash-built"]["managed"] and not by["deploy-prod"]["managed"]
    assert [r["breadth"] for r in out["trusts"]][:2] == ["any", "owner"]
    assert out["skipped_providers"] == ["oidc.eks.eu-west-1.amazonaws.com/id/ABC"]
    # Tags are read only for roles that trust a pipeline.
    assert iam.calls.count("list_role_tags") == 4


def test_no_pipeline_provider_is_a_genuine_empty_answer_without_listing_roles():
    iam = _FakeIam({EKS_ARN: []}, [])
    out = pt.list_aws_sync(iam)
    assert out["state"] == "ok" and out["count"] == 0
    assert out["skipped_providers"] == ["oidc.eks.eu-west-1.amazonaws.com/id/ABC"]
    assert "list_roles" not in iam.calls and "get_open_id_connect_provider" not in iam.calls


def test_a_refusal_at_any_call_is_no_permission_not_an_empty_list():
    for call in ("list_open_id_connect_providers", "get_open_id_connect_provider",
                 "list_roles"):
        out = pt.list_aws_sync(_estate(fail=(call, _ClientError("AccessDenied"))))
        assert out["state"] == "no_permission", call
        assert out["count"] == 0 and "iam:ListRoles" in out["detail"]


def test_a_provider_error_is_its_own_state_and_a_bug_is_not_swallowed():
    out = pt.list_aws_sync(_estate(fail=("list_roles", _ClientError("Throttling"))))
    assert out["state"] == "error" and "Throttling" in out["detail"]
    try:
        pt.list_aws_sync(_estate(fail=("list_roles", KeyError("bug"))))
        raise AssertionError("a non-AWS exception must propagate")
    except KeyError:
        pass


def test_an_unreadable_tag_fails_towards_unmanaged():
    out = pt.list_aws_sync(_estate(tag_fail=True))
    assert out["state"] == "ok" and not any(r["managed"] for r in out["trusts"])


def test_the_role_cap_is_reported_not_silent():
    saved = pt.MAX_ROLES
    pt.MAX_ROLES = 2
    try:
        out = pt.list_aws_sync(_estate())
    finally:
        pt.MAX_ROLES = saved
    assert out["truncated"] and out["count"] == 2


def test_the_module_has_no_write_call():
    src = _read("web_dashboard", "services", "pipeline_trust.py")
    calls = set(re.findall(r"client\.([a-z_]+)\(", src))
    assert calls == {"list_open_id_connect_providers", "get_open_id_connect_provider",
                     "get_paginator", "list_role_tags"}, calls


# ── the route, the wrapper and the wiring ─────────────────────────────────────

def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_the_route_serves_the_listing_and_a_provider_failure_is_503():
    from fastapi import HTTPException
    from web_dashboard.api import pipeline_trust as api
    from web_dashboard.services import aws_service, cache_service
    saved = (cache_service.get_or_refresh, aws_service.list_pipeline_trusts)

    async def fake_refresh(key, ttl, fetch):
        assert key == "pipeline_trust_aws" and ttl == 60
        return await fetch(), "now"

    async def good():
        return pt.listing([])

    async def bad():
        raise aws_service.AWSError("boom")
    cache_service.get_or_refresh = fake_refresh
    try:
        aws_service.list_pipeline_trusts = good
        out = _run(api.aws_trusts(None))
        assert out["state"] == "ok" and out["cloud"] == "aws" and out["cached_at"] == "now"
        aws_service.list_pipeline_trusts = bad
        try:
            _run(api.aws_trusts(None))
            raise AssertionError("a provider failure must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        cache_service.get_or_refresh, aws_service.list_pipeline_trusts = saved


def test_the_wrapper_reads_iam_and_turns_sdk_errors_into_awserror():
    from web_dashboard.services import aws_service
    saved = (aws_service.aws_client, pt.list_aws_sync)
    seen = []
    aws_service.aws_client = lambda name, *a, **k: seen.append(name) or "client"
    try:
        pt.list_aws_sync = lambda client: {"client": client}
        assert _run(aws_service.list_pipeline_trusts()) == {"client": "client"}
        assert seen == ["iam"]

        def boom(client):
            raise aws_service.NoCredentialsError()
        pt.list_aws_sync = boom
        try:
            _run(aws_service.list_pipeline_trusts())
            raise AssertionError("an SDK error must become AWSError")
        except aws_service.AWSError:
            pass
    finally:
        aws_service.aws_client, pt.list_aws_sync = saved


def test_the_router_is_admin_only_and_mounted_behind_the_flag():
    src = _read("web_dashboard", "api", "pipeline_trust.py")
    # Discovery is read-only; the one write pair is the built-role create and delete.
    assert src.count("@router.") == 7 and src.count("@router.get(") == 5
    assert re.findall(r"@router\.(post|delete)\(\"([^\"]+)\"", src) == [
        ("post", "/aws/roles"), ("delete", "/aws/roles/{row_id}")]
    assert src.count("Depends(require_admin)") == 7
    main = _read("web_dashboard", "main.py")
    assert re.search(r'pipeline_trust_api\.router,\s*dependencies=\[_feature_gate\('
                     r'"pipeline_trust_enabled"\)\]', main)
    assert re.search(r'@app\.get\("/pipeline-trust".*?_feature_gate\("pipeline_trust_enabled"\)',
                     main, re.S)
    from _routes import all_routes
    from web_dashboard.main import app
    paths = {getattr(r, "path", "") for r in all_routes(app)}
    for leaf in ("aws", "azure-apps", "azure-identities", "gcp"):
        assert f"/api/pipeline-trust/{leaf}" in paths, leaf


def test_the_flag_ships_off_and_is_a_preview_flag():
    from web_dashboard.config import settings
    from web_dashboard.services import feature_flags
    from web_dashboard.api.setup import _PREVIEW_FLAGS
    assert settings.pipeline_trust_enabled is False
    assert "pipeline_trust_enabled" in feature_flags.flags()
    assert "pipeline_trust" in feature_flags.feature_map()
    assert "pipeline_trust_enabled" in _PREVIEW_FLAGS
    link = _read("web_dashboard", "templates", "_nav_links.html")
    assert "{% if pipeline_trust_enabled %}" in link and 'href="/pipeline-trust"' in link


def test_the_page_reads_through_the_api_helper_and_writes_only_built_roles():
    page = _read("web_dashboard", "templates", "pipeline_trust", "index.html")
    assert "API.get('/api/pipeline-trust/'" in page
    for leaf in ("aws", "azure-apps", "azure-identities", "gcp"):
        assert f"blank('{leaf}'" in page, leaf
    for verb in ("API.put", "API.patch", "fetch("):
        assert verb not in page, verb
    writes = re.findall(r"API\.(post|delete)\('([^']+)'", page)
    assert writes == [("post", "/api/pipeline-trust/aws/roles"),
                      ("delete", "/api/pipeline-trust/aws/roles/")], writes
    assert 'x-show="built.writes"' in page


# ── Azure ─────────────────────────────────────────────────────────────────────

GH_URL = f"https://{GH}"


def _fic(name, subject=None, issuer=GH_URL, expression=None):
    f = {"name": name, "issuer": issuer, "audiences": ["api://AzureADTokenExchange"]}
    if subject is not None:
        f["subject"] = subject
    if expression is not None:
        f["claimsMatchingExpression"] = {"value": expression, "languageVersion": 1}
    return f


def test_an_exact_azure_subject_is_narrow_and_a_flexible_one_is_judged():
    assert pt.fic_trust(_fic("a", "repo:my-org/app:environment:prod"))["breadth"] == "narrow"
    assert pt.fic_trust(_fic("a", "repo:my-org/*"))["breadth"] == "narrow"  # literal
    assert pt.fic_trust(_fic("a", "repository_owner_id:1"))["breadth"] == "custom"
    t = pt.fic_trust(_fic("a", expression="claims['sub'] matches 'repo:my-org/*'"))
    assert t["breadth"] == "owner" and t["subjects"] == ["repo:my-org/*"]
    t = pt.fic_trust(_fic("a", expression="claims['sub'] matches 'repo:my-org/app:*' and "
                                          "claims['x'] eq 'y'"))
    assert t["breadth"] == "custom" and len(t["subjects"]) == 1
    assert pt.fic_trust({"name": "x", "issuer": GH_URL})["breadth"] == "custom"
    assert pt.fic_trust(_fic("a", "system:serviceaccount:ns:sa",
                             issuer="https://oidc.prod-aks.azure.com/x/")) is None
    gl = pt.fic_trust(_fic("g", "project_path:grp/app:ref_type:branch:ref:main",
                           issuer="https://gitlab.com"))
    assert gl["platform"] == "gitlab" and gl["breadth"] == "narrow"


def _graph(apps, fics, list_status=200, fic_status=None):
    """``apps``: pages of applications. ``fics``: app id → list of FICs."""
    asked = []

    def get_json(url):
        asked.append(url)
        if "/federatedIdentityCredentials" in url:
            app_id = url.split("/applications/")[1].split("/")[0]
            status = (fic_status or {}).get(app_id, 200)
            return status, {"value": fics.get(app_id, [])}
        page = int(url.split("page=")[1]) if "page=" in url else 0
        body = {"value": apps[page] if apps else []}
        if page + 1 < len(apps):
            body["@odata.nextLink"] = f"https://graph.microsoft.com/v1.0/applications?page={page + 1}"
        return list_status, body
    return get_json, asked


def _gapp(app_id, name, tags=()):
    return {"id": app_id, "appId": f"app-{app_id}", "displayName": name, "tags": list(tags)}


def test_azure_apps_become_rows_across_pages_with_skipped_issuers():
    key, value = next(iter(__import__("web_dashboard.services.unmanaged_vms",
                                      fromlist=["MANAGED_TAGS"]).MANAGED_TAGS))
    get_json, asked = _graph(
        [[_gapp("1", "deployer"), _gapp("2", "aks-app")], [_gapp("3", "ours", [f"{key}={value}"])]],
        {"1": [_fic("main", "repo:my-org/app:ref:refs/heads/main"),
               _fic("flex", expression="claims['sub'] matches 'repo:*'")],
         "2": [_fic("k8s", "system:serviceaccount:a:b", issuer="https://oidc.aks.example/x")],
         "3": [_fic("prod", "repo:my-org/app:environment:prod")]})
    out = pt.list_azure_apps_sync(get_json)
    assert out["state"] == "ok" and out["count"] == 3
    assert [r["breadth"] for r in out["trusts"]] == ["any", "narrow", "narrow"]
    by = {r["provider"]: r for r in out["trusts"]}
    assert by["main"]["principal"] == "deployer" and by["main"]["principal_kind"] == "app_registration"
    assert by["main"]["audiences"] == ["api://AzureADTokenExchange"]
    assert by["prod"]["managed"] and not by["main"]["managed"]
    assert out["skipped_providers"] == ["https://oidc.aks.example/x"]
    assert sum("/federatedIdentityCredentials" in u for u in asked) == 3


def test_azure_apps_refusal_at_either_call_is_no_permission():
    get_json, _ = _graph([[_gapp("1", "a")]], {}, list_status=403)
    assert pt.list_azure_apps_sync(get_json)["state"] == "no_permission"
    get_json, _ = _graph([[_gapp("1", "a")]], {}, fic_status={"1": 401})
    out = pt.list_azure_apps_sync(get_json)
    assert out["state"] == "no_permission" and "Application.Read.All" in out["detail"]


def test_azure_apps_errors_deleted_apps_and_the_cap():
    get_json, _ = _graph([[_gapp("1", "a")]], {}, list_status=500)
    assert pt.list_azure_apps_sync(get_json)["state"] == "error"
    get_json, _ = _graph([[_gapp("1", "a")]], {}, fic_status={"1": 502})
    assert pt.list_azure_apps_sync(get_json)["state"] == "error"
    get_json, _ = _graph([[_gapp("1", "a"), _gapp("2", "b")]],
                         {"2": [_fic("x", "repo:o/r:pull_request")]}, fic_status={"1": 404})
    out = pt.list_azure_apps_sync(get_json)
    assert out["state"] == "ok" and out["count"] == 1
    saved = pt.MAX_APPS
    pt.MAX_APPS = 1
    try:
        get_json, _ = _graph([[_gapp("1", "a"), _gapp("2", "b")]], {})
        assert pt.list_azure_apps_sync(get_json)["truncated"]
    finally:
        pt.MAX_APPS = saved


def _arm(identities, fics, list_status=200, fic_status=None):
    def get_json(url):
        if "/federatedIdentityCredentials" in url:
            name = url.split("/userAssignedIdentities/")[1].split("/")[0]
            status = (fic_status or {}).get(name, 200)
            return status, {"value": [{"name": n, "properties": p} for n, p in fics.get(name, [])]}
        page = int(url.split("page=")[1]) if "page=" in url else 0
        body = {"value": identities[page]}
        if page + 1 < len(identities):
            body["nextLink"] = f"https://management.azure.com/next?page={page + 1}"
        return list_status, body
    return get_json


def _mi(name, tags=None):
    return {"name": name, "tags": tags or {},
            "id": f"/subscriptions/s1/resourceGroups/rg/providers/Microsoft.ManagedIdentity/"
                  f"userAssignedIdentities/{name}"}


def test_azure_managed_identities_flatten_arm_properties():
    get_json = _arm([[_mi("gh-deploy")], [_mi("gl-deploy")]],
                    {"gh-deploy": [("main", {"issuer": GH_URL,
                                             "subject": "repo:my-org/app:ref:refs/heads/main",
                                             "audiences": ["api://AzureADTokenExchange"]})],
                     "gl-deploy": [("any", {"issuer": "https://gitlab.com",
                                            "claimsMatchingExpression": {
                                                "value": "claims['sub'] matches 'project_path:grp/*'"}})]})
    out = pt.list_azure_identities_sync(get_json, "s1")
    assert out["state"] == "ok" and out["count"] == 2
    first, second = out["trusts"]
    assert (first["principal"], first["breadth"], first["provider"]) == ("gl-deploy", "owner", "any")
    assert second["principal_kind"] == "managed_identity" and second["breadth"] == "narrow"


def test_azure_managed_identities_three_states_and_no_subscription():
    assert pt.list_azure_identities_sync(_arm([[]], {}), "")["state"] == "error"
    assert pt.list_azure_identities_sync(_arm([[_mi("a")]], {}, list_status=403),
                                         "s1")["state"] == "no_permission"
    assert pt.list_azure_identities_sync(_arm([[_mi("a")]], {}, fic_status={"a": 403}),
                                         "s1")["state"] == "no_permission"
    assert pt.list_azure_identities_sync(_arm([[_mi("a")]], {}, list_status=500),
                                         "s1")["state"] == "error"
    assert pt.list_azure_identities_sync(_arm([[_mi("a")]], {}, fic_status={"a": 500}),
                                         "s1")["state"] == "error"
    out = pt.list_azure_identities_sync(_arm([[_mi("a"), _mi("b")]], {}, fic_status={"a": 404}),
                                        "s1")
    assert out["state"] == "ok" and out["count"] == 0
    saved = pt.MAX_IDENTITIES
    pt.MAX_IDENTITIES = 1
    try:
        assert pt.list_azure_identities_sync(_arm([[_mi("a"), _mi("b")]], {}), "s1")["truncated"]
    finally:
        pt.MAX_IDENTITIES = saved


# ── GCP ───────────────────────────────────────────────────────────────────────

POOL = "projects/123/locations/global/workloadIdentityPools/ci"
MAPPING = {"google.subject": "assertion.sub", "attribute.repository": "assertion.repository",
           "attribute.repository_owner": "assertion.repository_owner",
           "attribute.weird": "assertion.repository + '/x'"}


def test_a_provider_condition_is_judged_by_the_claims_it_pins():
    like = {
        "": "any",
        "assertion.repository_owner == 'my-org'": "owner",
        "assertion.repository_owner_id == \"42\"": "owner",
        "assertion.repository == 'my-org/app'": "repo",
        "assertion.repository == 'my-org/app' && assertion.ref == 'refs/heads/main'": "narrow",
        "(assertion.repository == 'my-org/app') && (assertion.environment == 'prod')": "narrow",
        "assertion.sub == 'repo:my-org/app:environment:prod'": "narrow",
        "assertion.ref == 'refs/heads/main'": "custom",
        "assertion.repository_owner == 'a' || assertion.repository_owner == 'b'": "custom",
        "assertion.repository.startsWith('my-org/')": "custom",
    }
    for condition, want in like.items():
        assert pt.condition_breadth("github", condition) == want, condition
    assert pt.condition_breadth("gitlab", "assertion.namespace_path == 'grp'") == "owner"
    assert pt.condition_breadth("gitlab", "assertion.project_path == 'grp/app'") == "repo"


def test_a_member_is_judged_through_the_provider_attribute_mapping():
    p = f"principalSet://iam.googleapis.com/{POOL}"
    like = {
        f"{p}/*": "any",
        f"{p}/attribute.repository/my-org/app": "repo",
        f"{p}/attribute.repository_owner/my-org": "owner",
        f"principal://iam.googleapis.com/{POOL}/subject/repo:my-org/app:ref:refs/heads/main": "narrow",
        f"{p}/attribute.weird/x": "custom",
        f"{p}/attribute.unmapped/x": "custom",
        f"{p}/group/admins": "custom",
    }
    for member, want in like.items():
        assert pt.member_breadth("github", member, POOL, MAPPING) == want, member
    assert pt.member_breadth("github", f"principal://iam.googleapis.com/{POOL}/subject/x",
                             POOL, {}) == "custom"
    other = "principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/cix/*"
    assert pt.member_breadth("github", other, POOL, MAPPING) is None
    assert pt.member_breadth("github", "serviceAccount:a@p.iam", POOL, MAPPING) is None


def test_narrowest_is_the_tighter_gate_and_custom_beside_any_stays_custom():
    assert pt.narrowest("owner", "repo") == "repo"
    assert pt.narrowest("any", "narrow") == "narrow"
    assert pt.narrowest("custom", "owner") == "owner"
    assert pt.narrowest("custom", "any") == "custom"
    assert pt.narrowest("custom", "custom") == "custom"


def _gcp_estate(fail=None, policies=None, providers=None, accounts=None):
    providers = providers if providers is not None else [
        {"name": f"{POOL}/providers/github", "attributeMapping": MAPPING,
         "attributeCondition": "assertion.repository_owner == 'my-org'",
         "oidc": {"issuerUri": GH_URL}},
        {"name": f"{POOL}/providers/off", "disabled": True, "attributeMapping": MAPPING,
         "oidc": {"issuerUri": GH_URL}},
        {"name": f"{POOL}/providers/tfc", "oidc": {"issuerUri": "https://app.terraform.io"}},
    ]
    accounts = accounts if accounts is not None else [
        {"email": "deploy@p.iam"}, {"email": "wide@p.iam"}, {"email": "none@p.iam"},
        {"email": "gone@p.iam"}]
    wiu = "roles/iam.workloadIdentityUser"
    p = f"principalSet://iam.googleapis.com/{POOL}"
    policies = policies if policies is not None else {
        "deploy@p.iam": {"bindings": [{"role": wiu, "members": [
            f"{p}/attribute.repository/my-org/app"]}]},
        "wide@p.iam": {"bindings": [{"role": "roles/iam.serviceAccountTokenCreator",
                                     "members": [f"{p}/*", "user:a@example.com"]}]},
        "none@p.iam": {"bindings": [{"role": "roles/viewer", "members": [f"{p}/*"]}]},
    }
    asked = []

    def call(method, url):
        asked.append((method, url))
        for needle, status in (fail or {}).items():
            if needle in url:
                return status, {}
        if url.endswith(":getIamPolicy"):
            email = url.split("/serviceAccounts/")[1].split(":")[0]
            if email not in policies:
                return 404, {}
            return 200, policies[email]
        if "/serviceAccounts" in url:
            if "pageToken=t2" in url:
                return 200, {"accounts": accounts[2:]}
            return 200, {"accounts": accounts[:2], "nextPageToken": "t2"}
        if "/providers" in url:
            return 200, {"workloadIdentityPoolProviders": providers}
        return 200, {"workloadIdentityPools": [{"name": POOL}]}
    return call, asked


def test_gcp_lists_providers_and_the_accounts_they_can_act_as():
    call, asked = _gcp_estate()
    out = pt.list_gcp_sync(call, "proj-1")
    assert out["state"] == "ok", out
    by = {(r["principal_kind"], r["principal"]): r for r in out["trusts"]}
    prov = by[("pool_provider", f"{POOL}/providers/github")]
    assert prov["breadth"] == "owner"
    assert prov["subjects"] == ["assertion.repository_owner == 'my-org'"]
    # Narrower of the provider (owner) and the binding (repo).
    assert by[("service_account", "deploy@p.iam")]["breadth"] == "repo"
    # The whole pool, bounded by the provider's condition.
    assert by[("service_account", "wide@p.iam")]["breadth"] == "owner"
    assert ("service_account", "none@p.iam") not in by
    assert out["count"] == 3
    assert out["skipped_providers"] == ["https://app.terraform.io"]
    assert ("POST", "https://iam.googleapis.com/v1/projects/proj-1/serviceAccounts/"
                    "deploy@p.iam:getIamPolicy") in asked


def test_gcp_without_providers_reads_no_account_policies():
    call, asked = _gcp_estate(providers=[])
    out = pt.list_gcp_sync(call, "proj-1")
    assert out["state"] == "ok" and out["count"] == 0
    assert not any("serviceAccounts" in u for _m, u in asked)


def test_gcp_refusals_errors_and_a_missing_project():
    assert pt.list_gcp_sync(_gcp_estate()[0], "")["state"] == "error"
    for needle in ("workloadIdentityPools?", "/providers", "serviceAccounts?", ":getIamPolicy"):
        out = pt.list_gcp_sync(_gcp_estate(fail={needle: 403})[0], "proj-1")
        assert out["state"] == "no_permission", needle
        assert "roles/iam.securityReviewer" in out["detail"]
        out = pt.list_gcp_sync(_gcp_estate(fail={needle: 500})[0], "proj-1")
        assert out["state"] == "error" and "500" in out["detail"], needle


def test_gcp_account_cap_is_reported():
    saved = pt.MAX_ACCOUNTS
    pt.MAX_ACCOUNTS = 1
    try:
        out = pt.list_gcp_sync(_gcp_estate()[0], "proj-1")
    finally:
        pt.MAX_ACCOUNTS = saved
    assert out["truncated"] and out["state"] == "ok"


# ── the Azure and GCP wrappers and routes ─────────────────────────────────────

class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if self._body is None:
            raise ValueError("no body")
        return self._body


def _azure_wrapper(fn_name, answer):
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
            return answer(url)

    class _Cred:
        def get_token(self, scope):
            asked.append(("scope", scope))
            return type("T", (), {"token": "tok"})()

    async def fake_creds():
        return _Cred(), "sub-1"
    saved = (httpx.Client, azure_service._ensure_creds)
    httpx.Client, azure_service._ensure_creds = _Client, fake_creds
    try:
        return _run(getattr(azure_service, fn_name)()), asked
    finally:
        httpx.Client, azure_service._ensure_creds = saved


def test_the_azure_wrappers_ask_graph_and_arm_with_their_own_tokens():
    out, asked = _azure_wrapper("list_pipeline_trusts_apps", lambda url: _Resp(
        200, {"value": [_fic("m", "repo:o/r:pull_request")]} if "federated" in url
        else {"value": [_gapp("1", "a")]}))
    assert out["count"] == 1 and ("scope", "https://graph.microsoft.com/.default") in asked
    assert asked[1][1]["Authorization"] == "Bearer tok"
    out, asked = _azure_wrapper("list_pipeline_trusts_identities", lambda url: _Resp(200, None))
    assert out["state"] == "ok" and out["count"] == 0
    assert ("scope", "https://management.azure.com/.default") in asked
    assert "/subscriptions/sub-1/providers/Microsoft.ManagedIdentity/" in asked[1][0]


def test_the_gcp_wrapper_gets_lists_and_posts_policy_reads():
    from web_dashboard.services import gcp_service
    asked = []

    class _Session:
        def get(self, url, timeout=None):
            asked.append(("GET", url))
            if "/providers" in url:
                return _Resp(200, {"workloadIdentityPoolProviders": [{
                    "name": f"{POOL}/providers/gh", "oidc": {"issuerUri": GH_URL}}]})
            if "/serviceAccounts" in url:
                return _Resp(200, {"accounts": [{"email": "a@p.iam"}]})
            return _Resp(200, {"workloadIdentityPools": [{"name": POOL}]})

        def post(self, url, json=None, timeout=None):
            asked.append(("POST", url, json))
            return _Resp(200, None)
    saved = (gcp_service._authed_session, gcp_service._gcp_project)
    gcp_service._authed_session, gcp_service._gcp_project = (lambda: _Session()), (lambda: "proj-1")
    try:
        out = _run(gcp_service.list_pipeline_trusts())
    finally:
        gcp_service._authed_session, gcp_service._gcp_project = saved
    assert out["state"] == "ok" and out["count"] == 1  # the provider; no policy body
    assert asked[0][1].startswith("https://iam.googleapis.com/v1/projects/proj-1/locations/global/")
    assert asked[-1] == ("POST", "https://iam.googleapis.com/v1/projects/proj-1/serviceAccounts/"
                                 "a@p.iam:getIamPolicy", {})


def test_the_azure_and_gcp_routes_serve_and_turn_sdk_errors_into_503():
    from fastapi import HTTPException
    from web_dashboard.api import pipeline_trust as api
    from web_dashboard.services import azure_service, cache_service, gcp_service
    cases = ((api.azure_app_trusts, azure_service, "list_pipeline_trusts_apps",
              azure_service.AzureError, "azure"),
             (api.azure_identity_trusts, azure_service, "list_pipeline_trusts_identities",
              azure_service.AzureError, "azure"),
             (api.gcp_trusts, gcp_service, "list_pipeline_trusts", gcp_service.GCPError, "gcp"))
    saved = cache_service.get_or_refresh

    async def fake_refresh(key, ttl, fetch):
        return await fetch(), "now"
    cache_service.get_or_refresh = fake_refresh
    try:
        for route, svc, name, err, cloud in cases:
            original = getattr(svc, name)

            async def good():
                return pt.listing([])

            async def bad():
                raise err("boom")
            try:
                setattr(svc, name, good)
                assert _run(route(None))["cloud"] == cloud
                setattr(svc, name, bad)
                try:
                    _run(route(None))
                    raise AssertionError(f"{name}: a cloud failure must be a 503")
                except HTTPException as exc:
                    assert exc.status_code == 503
            finally:
                setattr(svc, name, original)
    finally:
        cache_service.get_or_refresh = saved


def test_the_gcp_policy_read_is_the_only_post_and_nothing_writes():
    src = _read("web_dashboard", "services", "pipeline_trust.py")
    assert re.findall(r'call\("POST", [^)]*\)', src.replace("\n", " ").replace("  ", "")) and \
        src.count('call("POST"') == 1
    assert ":getIamPolicy" in src and ":setIamPolicy" not in src
    for verb in ("client.put(", "client.post(", "client.patch(", "client.delete("):
        assert verb not in src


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
