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


def test_the_router_is_admin_only_get_only_and_mounted_behind_the_flag():
    src = _read("web_dashboard", "api", "pipeline_trust.py")
    assert src.count("@router.") == src.count("@router.get(") == 1
    assert src.count("Depends(require_admin)") == 1
    main = _read("web_dashboard", "main.py")
    assert re.search(r'pipeline_trust_api\.router,\s*dependencies=\[_feature_gate\('
                     r'"pipeline_trust_enabled"\)\]', main)
    assert re.search(r'@app\.get\("/pipeline-trust".*?_feature_gate\("pipeline_trust_enabled"\)',
                     main, re.S)
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/api/pipeline-trust/aws" in {getattr(r, "path", "") for r in all_routes(app)}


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


def test_the_page_reads_the_route_through_the_api_helper_and_has_no_action():
    page = _read("web_dashboard", "templates", "pipeline_trust", "index.html")
    assert "API.get('/api/pipeline-trust/'" in page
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
