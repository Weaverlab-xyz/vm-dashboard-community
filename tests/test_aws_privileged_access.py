"""AWS privileged access, read-only: admin roles, who can assume them, admin users.

Fakes only. The load-bearing tests: an AWS-managed, customer-managed, inline or group
admin policy is recognised and a narrower one is not; a trust policy's principals are
classified (anyone, another account, this account, a pipeline, a service) with MFA read
correctly; a refusal names the permission and is never an empty account.

Run: python tests/test_aws_privileged_access.py   (or under pytest)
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
_TMPDB = os.path.join(tempfile.mkdtemp(prefix="aws-pa-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-aws-privileged-access")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("aws_pa")

from web_dashboard.services import aws_privileged_access as pa  # noqa: E402

ME = "111111111111"
OTHER = "222222222222"
ADMIN = {"PolicyName": "AdministratorAccess",
         "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}
READONLY = {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
LOCAL_ADMIN_ARN = f"arn:aws:iam::{ME}:policy/everything"
LOCAL_NARROW_ARN = f"arn:aws:iam::{ME}:policy/s3-only"


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _trust(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _allow(principal, condition=None, action="sts:AssumeRole"):
    st = {"Effect": "Allow", "Principal": principal, "Action": action}
    if condition:
        st["Condition"] = condition
    return st


MFA = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


def _role(name, trust, attached=(), inline=(), path="/", used=None):
    r = {"RoleName": name, "Arn": f"arn:aws:iam::{ME}:role{path}{name}", "Path": path,
         "CreateDate": "2025-01-01T00:00:00+00:00", "AssumeRolePolicyDocument": trust,
         "AttachedManagedPolicies": list(attached), "RolePolicyList": list(inline)}
    if used:
        r["RoleLastUsed"] = {"LastUsedDate": used, "Region": "us-east-1"}
    return r


def _inline(name, action, resource="*", condition=None):
    st = {"Effect": "Allow", "Action": action, "Resource": resource}
    if condition:
        st["Condition"] = condition
    return {"PolicyName": name, "PolicyDocument": {"Statement": [st]}}


def _details():
    return {
        "RoleDetailList": [
            _role("Admin-NoMfa", _trust(_allow({"AWS": f"arn:aws:iam::{ME}:root"})), [ADMIN],
                  used="2026-12-01T00:00:00+00:00"),
            _role("Admin-Mfa", _trust(_allow({"AWS": f"arn:aws:iam::{ME}:user/alice"}, MFA)),
                  [ADMIN]),
            _role("Admin-Partner", _trust(_allow({"AWS": OTHER},
                                                 {"StringEquals": {"sts:ExternalId": "x"}})),
                  [{"PolicyName": "everything", "PolicyArn": LOCAL_ADMIN_ARN}]),
            _role("Admin-Anyone", _trust(_allow("*")),
                  inline=[_inline("iam-all", "iam:*")]),
            _role("Admin-Ec2", _trust(_allow({"Service": "ec2.amazonaws.com"})), [ADMIN]),
            _role("Admin-Pipeline", _trust(_allow(
                {"Federated": f"arn:aws:iam::{ME}:oidc-provider/token.actions.githubusercontent.com"},
                {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:o/r:*"}},
                action="sts:AssumeRoleWithWebIdentity")), [ADMIN]),
            _role("Readonly", _trust(_allow({"AWS": OTHER})), [READONLY],
                  inline=[_inline("s3", "s3:*")]),
            _role("Narrowed", _trust(_allow({"AWS": OTHER})),
                  [{"PolicyName": "s3-only", "PolicyArn": LOCAL_NARROW_ARN}]),
            _role("Conditional-Admin", _trust(_allow({"AWS": OTHER})),
                  inline=[_inline("cond", "*", condition={"Bool": {"aws:SecureTransport": "true"}})]),
            _role("AWSServiceRoleForSupport", _trust(_allow({"Service": "support.amazonaws.com"})),
                  [ADMIN], path="/aws-service-role/support.amazonaws.com/"),
        ],
        "UserDetailList": [
            {"UserName": "bob", "Arn": f"arn:aws:iam::{ME}:user/bob",
             "CreateDate": "2020-01-01T00:00:00+00:00", "AttachedManagedPolicies": [ADMIN],
             "UserPolicyList": [], "GroupList": []},
            {"UserName": "carol", "Arn": f"arn:aws:iam::{ME}:user/carol",
             "CreateDate": "2021-01-01T00:00:00+00:00", "AttachedManagedPolicies": [],
             "UserPolicyList": [], "GroupList": ["Admins", "Readers"]},
            {"UserName": "dave", "Arn": f"arn:aws:iam::{ME}:user/dave",
             "CreateDate": "2022-01-01T00:00:00+00:00", "AttachedManagedPolicies": [READONLY],
             "UserPolicyList": [_inline("narrow", ["s3:GetObject"])], "GroupList": ["Readers"]},
        ],
        "GroupDetailList": [
            {"GroupName": "Admins", "AttachedManagedPolicies": [
                {"PolicyName": "IAMFullAccess", "PolicyArn": "arn:aws:iam::aws:policy/IAMFullAccess"}],
             "GroupPolicyList": []},
            {"GroupName": "Readers", "AttachedManagedPolicies": [READONLY], "GroupPolicyList": []},
        ],
        "Policies": [
            {"PolicyName": "everything", "Arn": LOCAL_ADMIN_ARN, "PolicyVersionList": [
                {"VersionId": "v1", "IsDefaultVersion": False,
                 "Document": {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}},
                {"VersionId": "v2", "IsDefaultVersion": True,
                 "Document": quote(json.dumps({"Statement": [
                     {"Effect": "Allow", "Action": "*", "Resource": "*"}]}))}]},
            {"PolicyName": "s3-only", "Arn": LOCAL_NARROW_ARN, "PolicyVersionList": [
                # An old version allowed everything; only the default counts.
                {"VersionId": "v0", "IsDefaultVersion": False,
                 "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}},
                {"VersionId": "v1", "IsDefaultVersion": True,
                 "Document": {"Statement": [{"Effect": "Allow", "Action": "*",
                                             "Resource": "arn:aws:s3:::bucket/*"}]}}]},
        ],
    }


class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Paginator:
    def __init__(self, pages, calls):
        self.pages, self.calls = pages, calls

    def paginate(self, **kw):
        self.calls.append(kw)
        for p in self.pages:
            if isinstance(p, Exception):
                raise p
            yield p


class _IAM:
    def __init__(self, pages=None, fail=None):
        self.pages = pages if pages is not None else [_details()]
        if fail:
            self.pages = [_ClientError(fail)]
        self.calls = []

    def get_paginator(self, name):
        assert name == "get_account_authorization_details", name
        return _Paginator(self.pages, self.calls)

    def __getattr__(self, name):
        raise AssertionError(f"unexpected IAM call {name}")


class _STS:
    def __init__(self, fail=False):
        self.fail = fail

    def get_caller_identity(self):
        if self.fail:
            raise _ClientError("ExpiredToken")
        return {"Account": ME}


def _out(**kw):
    return pa.read_sync(_IAM(**kw), _STS())


def _roles(out):
    return {r["name"]: r for r in out["roles"]}


# ── admin-equivalent ───────────────────────────────────────────────────────────

def test_admin_roles_are_recognised_by_managed_customer_and_inline_policy():
    out = _out()
    assert out["state"] == "ok" and out["account"] == ME and not out["truncated"]
    roles = _roles(out)
    assert set(roles) == {"Admin-NoMfa", "Admin-Mfa", "Admin-Partner", "Admin-Anyone",
                          "Admin-Ec2", "Admin-Pipeline"}
    assert roles["Admin-NoMfa"]["admin"] == ["AdministratorAccess (AWS managed)"]
    # The default version decides, and a URL-encoded document is read.
    assert roles["Admin-Partner"]["admin"] == ["everything (customer managed) allows * on *"]
    assert roles["Admin-Anyone"]["admin"] == ["iam-all (inline) allows iam:* on *"]
    assert roles["Admin-NoMfa"]["last_used"].startswith("2026-12-01")
    assert roles["Admin-Mfa"]["last_used"] == ""
    assert out["examined"] == {"roles": 10, "users": 3}


def test_narrow_conditional_and_service_linked_roles_are_left_out():
    roles = _roles(_out())
    # s3:* is not admin; a conditional * is not counted; nor is a service-linked role.
    for name in ("Readonly", "Narrowed", "Conditional-Admin", "AWSServiceRoleForSupport"):
        assert name not in roles, name


def test_admin_users_directly_and_through_a_group():
    users = {u["name"]: u for u in _out()["users"]}
    assert set(users) == {"bob", "carol"}
    assert users["bob"]["admin"] == ["AdministratorAccess (AWS managed)"]
    assert users["carol"]["admin"] == ["IAMFullAccess (AWS managed), through group Admins"]
    assert users["carol"]["groups"] == ["Admins", "Readers"]


def test_document_is_admin_edges():
    assert pa.document_is_admin({"Statement": {"Effect": "Allow", "Action": "*:*",
                                               "Resource": ["*"]}}) == "*:*"
    assert pa.document_is_admin({"Statement": [{"Effect": "Deny", "Action": "*",
                                                "Resource": "*"}]}) == ""
    assert pa.document_is_admin({"Statement": [{"Effect": "Allow", "NotAction": "s3:*",
                                                "Resource": "*"}]}) == ""
    assert pa.document_is_admin("not json") == "" and pa.document_is_admin("[1]") == ""
    assert pa.document_is_admin({"Statement": ["junk"]}) == ""


# ── trust policies ─────────────────────────────────────────────────────────────

def test_trust_principals_are_classified():
    roles = _roles(_out())
    kinds = {n: [(e["kind"], e["who"]) for e in r["trust"]] for n, r in roles.items()}
    assert kinds["Admin-NoMfa"] == [("this_account", f"arn:aws:iam::{ME}:root")]
    assert kinds["Admin-Partner"] == [("other_account", OTHER)]
    assert kinds["Admin-Anyone"] == [("anyone", "*")]
    assert kinds["Admin-Ec2"] == [("service", "ec2.amazonaws.com")]
    assert kinds["Admin-Pipeline"][0][0] == "pipeline" and roles["Admin-Pipeline"]["pipeline"]
    assert roles["Admin-Partner"]["trust"][0]["conditional"] is True
    assert roles["Admin-NoMfa"]["trust"][0]["mfa"] is False
    assert roles["Admin-Mfa"]["trust"][0]["mfa"] is True
    # Widest first: anyone and other accounts sort ahead of this account.
    assert [r["name"] for r in _out()["roles"]][:2] == ["Admin-Anyone", "Admin-Partner"]


def test_mfa_conditions_are_read_both_ways():
    def mfa(cond):
        return pa.trust_entries(_trust(_allow({"AWS": ME}, cond)), ME)[0]["mfa"]
    assert mfa({"Bool": {"aws:MultiFactorAuthPresent": "true"}})
    assert mfa({"BoolIfExists": {"aws:MultiFactorAuthPresent": ["true"]}})
    assert mfa({"NumericLessThan": {"aws:MultiFactorAuthAge": "3600"}})
    assert not mfa({"Bool": {"aws:MultiFactorAuthPresent": "false"}})
    assert not mfa(None)
    e = pa.trust_entries(_trust(_allow({"AWS": ME}, MFA)), ME)[0]
    assert e["conditional"] is False      # MFA alone is not "conditional"


def test_other_trust_shapes():
    t = pa.trust_entries
    saml = t(_trust(_allow({"Federated": f"arn:aws:iam::{ME}:saml-provider/Okta"},
                           action="sts:AssumeRoleWithSAML")), ME)
    assert saml[0]["kind"] == "federated"
    other_oidc = t(_trust(_allow({"Federated": f"arn:aws:iam::{ME}:oidc-provider/accounts.google.com"},
                                 action="sts:AssumeRoleWithWebIdentity")), ME)
    assert other_oidc[0]["kind"] == "federated"
    np = t(_trust({"Effect": "Allow", "NotPrincipal": {"AWS": OTHER}, "Action": "sts:AssumeRole"}), ME)
    assert np[0]["kind"] == "check"
    assert t(_trust(_allow({"CanonicalUser": "abc"})), ME)[0]["kind"] == "check"
    # Not an assume action, a Deny, or a non-dict principal: nothing.
    assert t(_trust(_allow({"AWS": OTHER}, action="sts:GetCallerIdentity")), ME) == []
    assert t(_trust({"Effect": "Deny", "Principal": {"AWS": OTHER}, "Action": "sts:*"}), ME) == []
    assert t(_trust(_allow(["x"])), ME) == []
    # A specific principal in this account, and the account root by bare id.
    assert t(_trust(_allow({"AWS": [f"arn:aws:iam::{ME}:role/x", ME]})), ME)[0]["kind"] == "this_account"
    assert t(_trust(_allow({"AWS": "AIDAEXAMPLE"})), ME)[0]["kind"] == "other_account"


def test_without_a_caller_identity_every_account_principal_reads_as_another():
    out = pa.read_sync(_IAM(), _STS(fail=True))
    assert out["account"] == ""
    assert _roles(out)["Admin-NoMfa"]["trust"][0]["kind"] == "other_account"


# ── findings ───────────────────────────────────────────────────────────────────

def test_findings_name_admin_users_external_roles_and_roles_without_mfa():
    out = _out()
    f = {x["id"]: x for x in out["findings"]}
    assert [x["id"] for x in out["findings"]] == ["standing_admin_user", "admin_role_external",
                                                  "admin_role_no_mfa"]
    assert f["standing_admin_user"]["examples"] == [
        "bob — AdministratorAccess (AWS managed)",
        "carol — IAMFullAccess (AWS managed), through group Admins"]
    assert f["admin_role_external"]["examples"] == ["Admin-Anyone ← *",
                                                    f"Admin-Partner ← {OTHER} (conditional)"]
    assert f["admin_role_no_mfa"]["examples"] == [f"Admin-NoMfa ← arn:aws:iam::{ME}:root"]
    assert f["standing_admin_user"]["severity"] == "high"
    assert f["admin_role_no_mfa"]["severity"] == "medium"
    assert out["unchecked"] == []


def test_no_findings_on_a_clean_account():
    clean = {"RoleDetailList": [_role("Admin-Mfa", _trust(_allow({"AWS": ME}, MFA)), [ADMIN])],
             "UserDetailList": [], "GroupDetailList": [], "Policies": []}
    out = _out(pages=[clean])
    assert out["findings"] == [] and len(out["roles"]) == 1


# ── can grant itself admin ─────────────────────────────────────────────────────

OPS_ARN = f"arn:aws:iam::{ME}:policy/ops"


def _user(name, attached=(), inline=(), groups=()):
    return {"UserName": name, "Arn": f"arn:aws:iam::{ME}:user/{name}",
            "CreateDate": "2024-01-01T00:00:00+00:00", "AttachedManagedPolicies": list(attached),
            "UserPolicyList": list(inline), "GroupList": list(groups)}


def _grant_details():
    return {
        "UserDetailList": [
            _user("erin", inline=[_inline("self", "iam:PutUserPolicy")]),
            _user("frank", groups=["Operators"]),
            _user("gina", inline=[_inline("cond", "iam:AttachUserPolicy",
                                          condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}})]),
            _user("hal", inline=[_inline("own-keys", "iam:CreateAccessKey",
                                         resource=f"arn:aws:iam::{ME}:user/hal")]),
            # Admin already: listed as admin, not again here.
            _user("bob", [ADMIN], inline=[_inline("self", "iam:PutUserPolicy")]),
        ],
        "GroupDetailList": [
            {"GroupName": "Operators", "AttachedManagedPolicies": [
                {"PolicyName": "ops", "PolicyArn": OPS_ARN}], "GroupPolicyList": []}],
        "RoleDetailList": [
            _role("Deployer", _trust(_allow({"AWS": f"arn:aws:iam::{ME}:root"})),
                  inline=[_inline("versions", ["iam:CreatePolicyVersion", "s3:PutObject"],
                                  resource=f"arn:aws:iam::{ME}:policy/*")]),
            _role("Scoped", _trust(_allow({"Service": "lambda.amazonaws.com"})),
                  inline=[_inline("app", "iam:PutRolePolicy",
                                  resource=f"arn:aws:iam::{ME}:role/app-*")]),
            _role("AWSServiceRoleForX", _trust(_allow({"Service": "x.amazonaws.com"})),
                  inline=[_inline("all", "iam:Put*")], path="/aws-service-role/x/"),
        ],
        "Policies": [
            {"PolicyName": "ops", "Arn": OPS_ARN, "PolicyVersionList": [
                {"VersionId": "v2", "IsDefaultVersion": True,
                 "Document": quote(json.dumps({"Statement": [
                     {"Effect": "Allow", "Action": ["iam:Attach*", "ec2:*"], "Resource": "*"}]}))},
                # An old version, listed after the default: only the default counts.
                {"VersionId": "v1", "IsDefaultVersion": False,
                 "Document": {"Statement": [{"Effect": "Allow", "Action": "iam:PutUserPolicy",
                                             "Resource": "*"}]}}]}],
    }


def test_users_and_roles_that_can_grant_themselves_admin():
    out = _out(pages=[_grant_details()])
    rows = {r["name"]: r for r in out["self_grant"]}
    assert set(rows) == {"erin", "frank", "Deployer"}, rows.keys()
    assert [(r["kind"], r["name"]) for r in out["self_grant"]] == [
        ("role", "Deployer"), ("user", "erin"), ("user", "frank")]
    assert rows["erin"]["via"] == [{"action": "iam:putuserpolicy",
                                    "how": pa.SELF_GRANT["iam:putuserpolicy"],
                                    "policy": "self (inline)"}]
    # A wildcard in a customer managed policy, through a group; only the default version.
    assert [v["action"] for v in rows["frank"]["via"]] == [
        "iam:attachuserpolicy", "iam:attachgrouppolicy", "iam:attachrolepolicy"]
    assert rows["frank"]["via"][0]["policy"] == "ops (customer managed), through group Operators"
    # Every policy in the account is broad enough; and a role shows who can assume it.
    assert [v["action"] for v in rows["Deployer"]["via"]] == ["iam:createpolicyversion"]
    assert rows["Deployer"]["trust"][0]["kind"] == pa.KIND_ACCOUNT
    assert "trust" not in rows["erin"]


def test_scoped_conditional_admin_and_service_linked_are_left_out():
    rows = {r["name"] for r in _out(pages=[_grant_details()])["self_grant"]}
    # Scoped to app-* roles; conditional; scoped to its own user; admin already; service-linked.
    assert not rows & {"Scoped", "gina", "hal", "bob", "AWSServiceRoleForX"}


def test_self_grant_is_a_high_finding():
    out = _out(pages=[_grant_details()])
    f = next(x for x in out["findings"] if x["id"] == "self_grant")
    assert f["severity"] == "high" and f["count"] == 3
    assert f["examples"][0] == "role Deployer — iam:createpolicyversion (versions (inline))"
    clean = _out()
    assert clean["self_grant"] == [] and "self_grant" not in {x["id"] for x in clean["findings"]}


def test_self_grant_edges():
    assert pa._grant_actions(["*", "iam:*", "s3:*"]) == []
    assert pa._grant_actions("IAM:put*Policy") == [
        "iam:putuserpolicy", "iam:putgrouppolicy", "iam:putrolepolicy"]
    assert pa._broad(["arn:aws:iam::*:*"]) and pa._broad("arn:aws-us-gov:iam::111111111111:user/*")
    assert not pa._broad("arn:aws:iam::111111111111:user/ops/*")
    assert not pa._broad("arn:aws:s3:::*")
    assert pa.document_self_grants({"Statement": {"Effect": "Deny", "Action": "iam:*Policy",
                                                  "Resource": "*"}}) == []
    assert pa.document_self_grants("not json") == []


# ── refusals and limits ────────────────────────────────────────────────────────

def test_a_refusal_names_the_permission_and_leaves_findings_unchecked():
    out = _out(fail="AccessDenied")
    assert out["state"] == "no_permission" and pa.ACTION in out["detail"]
    assert out["roles"] == [] and out["findings"] == []
    assert {u["id"] for u in out["unchecked"]} == {"standing_admin_user", "self_grant",
                                                    "admin_role_external", "admin_role_no_mfa"}
    assert all(u["state"] == "no_permission" for u in out["unchecked"])


def test_other_errors_propagate():
    try:
        _out(fail="ThrottlingException")
        raise AssertionError("must raise")
    except _ClientError as exc:
        assert exc.response["Error"]["Code"] == "ThrottlingException"


def test_pages_are_combined_and_the_cap_says_truncated():
    d = _details()
    second = {"RoleDetailList": d["RoleDetailList"][4:], "UserDetailList": [],
              "GroupDetailList": [], "Policies": []}
    first = dict(d, RoleDetailList=d["RoleDetailList"][:4])
    iam = _IAM(pages=[first, second])
    out = pa.read_sync(iam, _STS())
    assert len(out["roles"]) == 6 and not out["truncated"]
    assert iam.calls == [{"Filter": ["User", "Group", "Role", "LocalManagedPolicy"]}]
    saved = pa.MAX_PAGES
    pa.MAX_PAGES = 1
    try:
        out = pa.read_sync(_IAM(pages=[first, second]), _STS())
    finally:
        pa.MAX_PAGES = saved
    assert out["truncated"] and len(out["roles"]) == 4


def test_the_module_only_reads():
    src = _read("web_dashboard", "services", "aws_privileged_access.py")
    calls = set(re.findall(r"\b(?:iam|sts)\.(\w+)\(", src))
    assert calls == {"get_caller_identity", "get_paginator"}, calls


# ── the AWS wrapper, the route, the flag, the page ─────────────────────────────

def test_the_aws_wrapper_maps_errors_to_aws_error():
    import asyncio
    from web_dashboard.services import aws_service
    made = []

    def fake_client(service, *a, **k):
        made.append(service)
        return _IAM() if service == "iam" else _STS()

    async def inline(fn, *a):
        return fn(*a)
    saved = aws_service.aws_client, aws_service._to_thread
    try:
        aws_service.aws_client, aws_service._to_thread = fake_client, inline
        out = asyncio.run(aws_service.read_privileged_access())
        assert out["state"] == "ok" and made == ["iam", "sts"]
        from botocore.exceptions import ClientError, NoCredentialsError

        def throttled(service, *a, **k):
            class Bad:
                def get_paginator(self, name):
                    raise ClientError({"Error": {"Code": "Throttling"}}, "GetAccountAuthorizationDetails")
            return Bad() if service == "iam" else _STS()
        aws_service.aws_client = throttled
        for client in (throttled, lambda *a, **k: (_ for _ in ()).throw(NoCredentialsError())):
            aws_service.aws_client = client
            try:
                asyncio.run(aws_service.read_privileged_access())
                raise AssertionError("must be AWSError")
            except aws_service.AWSError:
                pass
    finally:
        aws_service.aws_client, aws_service._to_thread = saved


def test_the_route_serves_through_the_cache_and_maps_aws_errors_to_503():
    import asyncio
    from fastapi import HTTPException
    from web_dashboard.api import aws_privileged_access as api
    from web_dashboard.services import cache_service
    from web_dashboard.services.aws_service import AWSError

    seen = []

    async def ok(key, ttl, fetch):
        seen.append(key)
        assert ttl == api._TTL
        if key == "entitle_live:aws":
            return {"state": "not_configured", "detail": "off", "integrations": [],
                     "permissions": [], "truncated": False, "matched": 0}, ""
        assert key == "aws_privileged_access"
        return {"state": "ok"}, "2026-12-22T00:00:00"

    async def boom(key, ttl, fetch):
        raise AWSError("no creds")
    saved = cache_service.get_or_refresh
    try:
        cache_service.get_or_refresh = ok
        got = asyncio.run(api.read(_=None))
        assert seen == ["aws_privileged_access", "entitle_live:aws"]
        assert got["state"] == "ok" and got["cached_at"] == "2026-12-22T00:00:00"
        # Entitle's state rides along, and its grant list does not.
        assert got["entitle"]["state"] == "not_configured" and "permissions" not in got["entitle"]
        cache_service.get_or_refresh = boom
        try:
            asyncio.run(api.read(_=None))
            raise AssertionError("an AWS error must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        cache_service.get_or_refresh = saved


def test_the_router_is_admin_only_get_only_and_mounted_behind_the_flag():
    src = _read("web_dashboard", "api", "aws_privileged_access.py")
    assert src.count("@router.") == src.count("@router.get(") == 1
    assert src.count("Depends(require_admin)") == 1
    main = _read("web_dashboard", "main.py")
    assert re.search(r'aws_privileged_access_api\.router,\s*dependencies=\[_feature_gate\('
                     r'"aws_privileged_access_enabled"\)\]', main)
    from _routes import all_routes
    from web_dashboard.main import app
    assert "/api/aws-privileged-access" in {getattr(r, "path", "") for r in all_routes(app)}


def test_the_flag_ships_off_and_turns_the_shared_page_on():
    from web_dashboard.config import settings
    from web_dashboard.services import feature_flags, personas
    from web_dashboard.api.setup import _PREVIEW_FLAG_CONFIG, _PREVIEW_FLAGS
    assert settings.aws_privileged_access_enabled is False
    assert "aws_privileged_access_enabled" in feature_flags.flags()
    assert "privileged_access_enabled" in feature_flags.flags()
    assert "aws_privileged_access" in feature_flags.feature_map()
    assert "aws_privileged_access_enabled" in _PREVIEW_FLAGS
    assert pa.ACTION in _PREVIEW_FLAGS["aws_privileged_access_enabled"][1]
    assert "aws_privileged_access_enabled" not in _PREVIEW_FLAG_CONFIG
    assert "aws_privileged_access_enabled" in personas._FLAG_LABELS
    assert feature_flags._DERIVED["privileged_access_enabled"] == (
        "entra_governance_enabled", "aws_privileged_access_enabled",
        "gcp_privileged_access_enabled", "entitle_privileged_enabled")


def test_the_page_includes_the_aws_section_behind_its_flag_and_has_no_action():
    page = _read("web_dashboard", "templates", "privileged_access", "index.html")
    assert '{% if aws_privileged_access_enabled %}\n{% include "privileged_access/_aws.html" %}' in page
    aws = _read("web_dashboard", "templates", "privileged_access", "_aws.html")
    assert "API.get('/api/aws-privileged-access')" in aws
    assert "data.state === 'no_permission'" in aws
    for verb in ("API.post", "API.put", "API.patch", "API.delete", "fetch("):
        assert verb not in aws, verb


def test_the_security_persona_card_for_aws():
    from web_dashboard.services import personas
    card = next(c for c in personas._SECURITY.use_cases if c.id == "security-aws-standing-admin")
    assert card.target == "/privileged-access" and card.docs == "preview/aws-privileged-access"
    assert card.requires_flags == ("aws_privileged_access_enabled",)
    assert card.requires_clouds == ("aws",)


# ── iam:PassRole: launch something that runs as an admin role ─────────────────

BUILD_ARN = f"arn:aws:iam::{ME}:policy/build"


def _two(name, a, b, ra="*", rb="*", condition=None):
    """An inline policy with two statements, the first optionally conditional."""
    first = {"Effect": "Allow", "Action": a, "Resource": ra}
    if condition:
        first["Condition"] = condition
    return {"PolicyName": name, "PolicyDocument": {"Statement": [
        first, {"Effect": "Allow", "Action": b, "Resource": rb}]}}


def _pass_details():
    return {
        "UserDetailList": [
            _user("lena", inline=[_two("deploy", "iam:PassRole", "lambda:CreateFunction")]),
            # The pass in one policy, the launch through a group's customer managed one.
            _user("omar", inline=[_inline("pass", "iam:PassRole",
                                          resource=f"arn:aws:iam::{ME}:role/Ec2*")],
                  groups=["Builders"]),
            _user("pat", inline=[_two("apps", "iam:PassRole", "lambda:*",
                                      ra=f"arn:aws:iam::{ME}:role/app-*")]),
            _user("quin", inline=[_two("cond", "iam:PassRole", "lambda:CreateFunction",
                                       condition={"StringEquals": {"iam:PassedToService": "x"}})]),
            _user("rae", inline=[_inline("fn", "lambda:CreateFunction")]),
            # CloudFormation can launch, but no admin role trusts it.
            _user("sam", inline=[_two("cfn", "iam:Pass*", "cloudformation:*")]),
        ],
        "GroupDetailList": [{"GroupName": "Builders", "GroupPolicyList": [],
                             "AttachedManagedPolicies": [{"PolicyName": "build", "PolicyArn": BUILD_ARN}]}],
        "RoleDetailList": [
            _role("LambdaAdmin", _trust(_allow({"Service": "lambda.amazonaws.com"})), [ADMIN]),
            _role("Ec2Admin", _trust(_allow({"Service": ["ec2.amazonaws.com"]}),
                                     _allow({"AWS": f"arn:aws:iam::{ME}:root"})), [ADMIN]),
            _role("HumanAdmin", _trust(_allow({"AWS": f"arn:aws:iam::{ME}:root"})), [ADMIN]),
            _role("TaskAdmin", _trust(_allow({"Service": "ecs-tasks.amazonaws.com"})), [ADMIN]),
            _role("CI", _trust(_allow({"Federated": f"arn:aws:iam::{ME}:oidc-provider/token.actions.githubusercontent.com"})),
                  inline=[_two("ci", "iam:PassRole", ["ecs:RunTask", "s3:*"])]),
        ],
        "Policies": [{"PolicyName": "build", "Arn": BUILD_ARN, "PolicyVersionList": [
            {"VersionId": "v1", "IsDefaultVersion": True,
             "Document": {"Statement": [{"Effect": "Allow", "Action": "ec2:Run*", "Resource": "*"}]}}]}],
    }


def test_passrole_with_a_launch_the_admin_role_trusts_is_a_self_grant():
    out = _out(pages=[_pass_details()])
    rows = {r["name"]: r for r in out["self_grant"]}
    assert set(rows) == {"lena", "omar", "CI"}, sorted(rows)
    assert rows["lena"]["via"] == [{
        "action": "iam:passrole + lambda:createfunction", "policy": "deploy (inline)",
        "how": "create a Lambda function that runs as admin role LambdaAdmin"}]
    # Ec2Admin only: its name matches role/Ec2*, and it alone trusts EC2.
    assert rows["omar"]["via"] == [{
        "action": "iam:passrole + ec2:runinstances",
        "policy": "pass (inline), build (customer managed), through group Builders",
        "how": "start an EC2 instance that runs as admin role Ec2Admin"}]
    assert [v["how"] for v in rows["CI"]["via"]] == [
        "run an ECS task that runs as admin role TaskAdmin"]
    assert rows["CI"]["trust"][0]["kind"] == pa.KIND_PIPELINE
    f = next(x for x in out["findings"] if x["id"] == "self_grant")
    assert f["count"] == 3


def test_pass_launch_reads_wildcards_and_skips_conditions_and_star():
    doc = {"Statement": [
        {"Effect": "Allow", "Action": ["iam:Pass*", "Lambda:Create*", "ec2:RunInstances"],
         "Resource": ["arn:aws:iam::1:role/a", "*"]},
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::1:role/b",
         "Condition": {"Bool": {"x": "true"}}},
        {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "arn:aws:iam::1:role/c"},
        {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:iam::1:role/d"}]}
    assert pa.document_pass_launch(doc) == (["arn:aws:iam::1:role/a", "*"],
                                            ["lambda:createfunction", "ec2:runinstances"])
    assert pa.document_pass_launch("not json") == ([], [])
    role = {"name": "R", "arn": "arn:aws:iam::1:role/R", "services": {"lambda.amazonaws.com"}}
    assert pa.passrole_reasons([("p", ["arn:aws:iam::1:role/*"], ["lambda:createfunction"])], [role])
    assert not pa.passrole_reasons([("p", ["arn:aws:iam::1:role/r"], ["lambda:createfunction"])], [role]), \
        "ARNs match case-sensitively"
    assert not pa.passrole_reasons([("p", ["*"], [])], [role])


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
