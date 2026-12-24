"""AWS privileged access, read-only: admin-equivalent IAM roles and who can assume them,
and IAM users who hold admin all the time.

AWS has no PIM. The nearest equivalents, and what this reads for each:

* **Standing privilege** — an IAM user with an admin-equivalent policy attached to it or
  to a group it is in. It is always on.
* **Activation** — assuming an admin-equivalent IAM role. The role's **trust policy**
  says who may (a principal in this account, another account, anyone, an AWS service, a
  federated provider), and whether a person must have signed in with MFA.

One read-only call, ``iam:GetAccountAuthorizationDetails``, paged: every role's trust
policy, attached and inline policies and last-used date; every user's and group's
policies; and the customer managed policies' default versions. It returns configuration
only: no secret, key or password. Nothing here writes.

**Admin-equivalent** means one of: the AWS managed ``AdministratorAccess`` or
``IAMFullAccess`` (IAM full access can grant itself anything); or an inline or customer
managed policy with an unconditional ``Allow`` of ``*`` or ``iam:*`` on resource ``*``.
Permission boundaries, SCPs and session policies are not applied, so this lists what the
policies grant, not what an evaluation would allow.

**Can grant itself admin** means a user or role that is not admin-equivalent but has an
unconditional ``Allow``, on a broad IAM resource, of an action that raises its own rights:
attaching or writing a policy, rewriting or rolling back a policy version, joining a group,
widening a role's trust, or signing in as another user. Wildcards such as ``iam:Put*``
count. Judged from inline and customer managed policies; AWS managed policies other than
the two above are not read (their documents are not in this call's filter).

**Can assume** is what the role's trust policy allows. A principal in the same account
usually also needs its own policy to allow ``sts:AssumeRole``; that half is not
evaluated. Service-linked roles (path ``/aws-service-role/``) are left out: no person
can assume one.

Design: ``docs/design/identity-and-platform-gaps.md`` §3.6 (AWS).
"""
import fnmatch
import json
import logging
import re
from urllib.parse import unquote

logger = logging.getLogger(__name__)

ADMIN_MANAGED = frozenset({"AdministratorAccess", "IAMFullAccess"})
_AWS_MANAGED_PREFIX = "arn:aws:iam::aws:policy/"
_SERVICE_LINKED = "/aws-service-role/"
ACTION = "iam:GetAccountAuthorizationDetails"

MAX_PAGES = 50          # GetAccountAuthorizationDetails pages at up to 1000 entries
_EXAMPLES = 5

_DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
           "UnrecognizedClientException"}
_ACCOUNT_RE = re.compile(r"^\d{12}$")
_ARN_ACCOUNT_RE = re.compile(r"^arn:aws[\w-]*:(?:iam|sts)::(\d{12}):")

# Trust entry kinds, widest first.
KIND_ANYONE = "anyone"
KIND_OTHER = "other_account"
KIND_ACCOUNT = "this_account"
KIND_PIPELINE = "pipeline"
KIND_FEDERATED = "federated"
KIND_SERVICE = "service"
KIND_CHECK = "check"        # NotPrincipal: judge by hand
_KIND_ORDER = (KIND_ANYONE, KIND_OTHER, KIND_CHECK, KIND_ACCOUNT, KIND_PIPELINE,
               KIND_FEDERATED, KIND_SERVICE)
_PERSON_KINDS = (KIND_ANYONE, KIND_OTHER, KIND_ACCOUNT)


def _code(exc) -> str:
    response = getattr(exc, "response", None)
    return response.get("Error", {}).get("Code", "") if isinstance(response, dict) else ""


def _as_list(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _doc(document) -> dict:
    """A policy document as a dict. boto3 decodes it; the raw API URL-encodes the JSON."""
    if isinstance(document, dict):
        return document
    try:
        out = json.loads(unquote(document or ""))
    except (TypeError, ValueError):
        return {}
    return out if isinstance(out, dict) else {}


def _iso(value) -> str:
    return value.isoformat() if hasattr(value, "isoformat") else str(value or "")


# ── admin-equivalent ───────────────────────────────────────────────────────────

def _admin_actions(actions) -> str:
    """The admin-equivalent action a statement allows, or ""."""
    for a in _as_list(actions):
        low = str(a).lower()
        if low in ("*", "*:*", "iam:*"):
            return str(a)
    return ""


def document_is_admin(document) -> str:
    """The action (``*`` or ``iam:*``) an unconditional Allow on ``*`` grants, or ""."""
    for st in _as_list(_doc(document).get("Statement")):
        if not isinstance(st, dict) or st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        if "*" not in [str(r) for r in _as_list(st.get("Resource"))]:
            continue
        found = _admin_actions(st.get("Action"))
        if found:
            return found
    return ""


def _local_policies(policies: list) -> dict:
    """Customer managed policy ARN → the action its default version grants admin by."""
    out = {}
    for p in policies:
        for v in p.get("PolicyVersionList") or []:
            if v.get("IsDefaultVersion"):
                found = document_is_admin(v.get("Document"))
                if found:
                    out[p.get("Arn") or ""] = found
    return out


def admin_reasons(attached: list, inline: list, local: dict) -> list:
    """Why a principal is admin-equivalent, one reason per policy."""
    reasons = []
    for a in attached or []:
        arn, name = a.get("PolicyArn") or "", a.get("PolicyName") or ""
        if arn.startswith(_AWS_MANAGED_PREFIX) and name in ADMIN_MANAGED:
            reasons.append(f"{name} (AWS managed)")
        elif arn in local:
            reasons.append(f"{name} (customer managed) allows {local[arn]} on *")
    for p in inline or []:
        found = document_is_admin(p.get("PolicyDocument"))
        if found:
            reasons.append(f"{p.get('PolicyName') or 'inline'} (inline) allows {found} on *")
    return reasons


# ── can grant itself admin ─────────────────────────────────────────────────────

# IAM actions (lowercased) that let an identity raise its own rights, each with how.
SELF_GRANT = {
    "iam:attachuserpolicy": "attach any managed policy, AdministratorAccess included, to a user",
    "iam:attachgrouppolicy": "attach any managed policy to a group",
    "iam:attachrolepolicy": "attach any managed policy to a role",
    "iam:putuserpolicy": "write an inline policy allowing anything on a user",
    "iam:putgrouppolicy": "write an inline policy allowing anything on a group",
    "iam:putrolepolicy": "write an inline policy allowing anything on a role",
    "iam:createpolicyversion": "rewrite a customer managed policy to allow anything",
    "iam:setdefaultpolicyversion": "switch a policy back to an older, wider version",
    "iam:addusertogroup": "join a group that holds admin",
    "iam:updateassumerolepolicy": "let itself assume an admin role",
    "iam:createaccesskey": "create keys for another user, an admin included",
    "iam:createloginprofile": "set a console password for another user",
    "iam:updateloginprofile": "change another user's console password",
}
# Resources broad enough to include the identity itself, or an admin one: everything, or
# every IAM user, group, role or policy in an account.
_BROAD_IAM_RE = re.compile(r"^arn:aws[\w-]*:iam::(\*|\d{12}):(\*|(user|group|role|policy)/\*)$")


def _broad(resources) -> bool:
    return any(str(r) == "*" or _BROAD_IAM_RE.match(str(r)) for r in _as_list(resources))


def _grant_actions(actions) -> list:
    """The SELF_GRANT actions a statement's actions match, wildcards included. ``*`` and
    ``iam:*`` are admin-equivalent already and listed as admin, not here."""
    out = []
    for a in _as_list(actions):
        low = str(a).lower()
        if low in ("*", "*:*", "iam:*") or not low.startswith("iam:"):
            continue
        out += [act for act in SELF_GRANT if fnmatch.fnmatchcase(act, low)]
    return out


def document_self_grants(document) -> list:
    """The SELF_GRANT actions an unconditional Allow on a broad IAM resource grants."""
    found: list = []
    for st in _as_list(_doc(document).get("Statement")):
        if not isinstance(st, dict) or st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        if _broad(st.get("Resource")):
            found += [a for a in _grant_actions(st.get("Action")) if a not in found]
    return found


def _local_grants(policies: list) -> dict:
    """Customer managed policy ARN → the SELF_GRANT actions its default version allows."""
    out = {}
    for p in policies:
        for v in p.get("PolicyVersionList") or []:
            if v.get("IsDefaultVersion"):
                found = document_self_grants(v.get("Document"))
                if found:
                    out[p.get("Arn") or ""] = found
    return out


def grant_reasons(attached: list, inline: list, local: dict) -> list:
    """``[{action, how, policy}]``: each way a principal's policies let it raise itself."""
    out = []
    for a in attached or []:
        for act in local.get(a.get("PolicyArn") or "", []):
            out.append({"action": act, "how": SELF_GRANT[act],
                        "policy": f"{a.get('PolicyName') or ''} (customer managed)"})
    for p in inline or []:
        for act in document_self_grants(p.get("PolicyDocument")):
            out.append({"action": act, "how": SELF_GRANT[act],
                        "policy": f"{p.get('PolicyName') or 'inline'} (inline)"})
    return out


# ── iam:PassRole: launch something that runs as an admin role ─────────────────
# An action that starts compute running as a role it is passed, with the service that role
# must trust for it, and what it does. With iam:PassRole on an admin role that trusts that
# service, the identity runs its own code as admin.
LAUNCH = {
    "lambda:createfunction": ("lambda.amazonaws.com", "create a Lambda function"),
    "ec2:runinstances": ("ec2.amazonaws.com", "start an EC2 instance"),
    "ecs:runtask": ("ecs-tasks.amazonaws.com", "run an ECS task"),
    "cloudformation:createstack": ("cloudformation.amazonaws.com",
                                   "create a CloudFormation stack"),
    "codebuild:createproject": ("codebuild.amazonaws.com", "create a CodeBuild project"),
    "glue:createdevendpoint": ("glue.amazonaws.com", "create a Glue development endpoint"),
    "sagemaker:createnotebookinstance": ("sagemaker.amazonaws.com",
                                         "create a SageMaker notebook"),
}


def _matches(actions, wanted) -> list:
    """The ``wanted`` actions a statement's actions match, wildcards included, never
    ``*`` itself (admin already)."""
    out = []
    for a in _as_list(actions):
        low = str(a).lower()
        if low in ("*", "*:*"):
            continue
        out += [w for w in wanted if fnmatch.fnmatchcase(w, low) and w not in out]
    return out


def document_pass_launch(document) -> tuple:
    """``(pass_resources, launch_actions)`` an unconditional Allow grants: the role ARN
    patterns ``iam:PassRole`` is allowed on, and the LAUNCH actions allowed."""
    passes, launches = [], []
    for st in _as_list(_doc(document).get("Statement")):
        if not isinstance(st, dict) or st.get("Effect") != "Allow" or st.get("Condition"):
            continue
        if _matches(st.get("Action"), ("iam:passrole",)):
            passes += [str(r) for r in _as_list(st.get("Resource")) if str(r) not in passes]
        launches += [a for a in _matches(st.get("Action"), LAUNCH) if a not in launches]
    return passes, launches


def _local_pass(policies: list) -> dict:
    """Customer managed policy ARN → what its default version allows of the above."""
    out = {}
    for p in policies:
        for v in p.get("PolicyVersionList") or []:
            if v.get("IsDefaultVersion"):
                passes, launches = document_pass_launch(v.get("Document"))
                if passes or launches:
                    out[p.get("Arn") or ""] = (passes, launches)
    return out


def pass_facts(attached: list, inline: list, local: dict) -> list:
    """``[(policy label, pass_resources, launch_actions)]`` for one principal or group."""
    out = []
    for a in attached or []:
        got = local.get(a.get("PolicyArn") or "")
        if got:
            out.append((f"{a.get('PolicyName') or ''} (customer managed)", *got))
    for p in inline or []:
        passes, launches = document_pass_launch(p.get("PolicyDocument"))
        if passes or launches:
            out.append((f"{p.get('PolicyName') or 'inline'} (inline)", passes, launches))
    return out


def passrole_reasons(facts: list, admin_roles: list) -> list:
    """``[{action, how, policy}]``: each admin role this principal can pass to a service
    it can launch, where the role trusts that service. The pass and the launch may come
    from different policies; both are named."""
    out = []
    for role in admin_roles:
        passers = [label for label, passes, _l in facts
                   if any(p == "*" or fnmatch.fnmatchcase(role["arn"], p) for p in passes)]
        if not passers:
            continue
        for act, (service, what) in LAUNCH.items():
            if service not in role["services"]:
                continue
            launchers = [label for label, _p, launches in facts if act in launches]
            if launchers:
                policy = ", ".join(dict.fromkeys(passers + launchers))
                out.append({"action": f"iam:passrole + {act}", "policy": policy,
                            "how": f"{what} that runs as admin role {role['name']}"})
    return out


# ── trust policies ─────────────────────────────────────────────────────────────

def _assume_action(actions) -> bool:
    for a in _as_list(actions):
        low = str(a).lower()
        if low in ("*", "sts:*") or low.startswith("sts:assumerole"):
            return True
    return False


def _mfa(condition) -> bool:
    for op, block in (condition or {}).items():
        if not isinstance(block, dict):
            continue
        for key, value in block.items():
            low = key.lower()
            if low == "aws:multifactorauthage":
                return True
            if low == "aws:multifactorauthpresent" and "bool" in op.lower() and \
                    [str(v).lower() for v in _as_list(value)] == ["true"]:
                return True
    return False


def _other_conditions(condition) -> bool:
    """Any condition key besides the MFA ones: an external id, an org id, a source."""
    for _op, block in (condition or {}).items():
        if isinstance(block, dict):
            for key in block:
                if key.lower() not in ("aws:multifactorauthpresent", "aws:multifactorauthage"):
                    return True
    return False


def _aws_kind(value: str, account: str) -> str:
    if value == "*":
        return KIND_ANYONE
    if _ACCOUNT_RE.match(value):
        owner = value
    else:
        m = _ARN_ACCOUNT_RE.match(value)
        owner = m.group(1) if m else ""
    return KIND_ACCOUNT if owner and owner == account else KIND_OTHER


def _federated_kind(value: str) -> str:
    from .pipeline_trust import platform_for
    issuer = value.split(":oidc-provider/", 1)[1] if ":oidc-provider/" in value else ""
    return KIND_PIPELINE if issuer and platform_for(issuer) else KIND_FEDERATED


def trust_entries(document, account: str) -> list:
    """Who a role's trust policy lets assume it: ``[{kind, who, mfa, conditional}]``."""
    out = []
    for st in _as_list(_doc(document).get("Statement")):
        if not isinstance(st, dict) or st.get("Effect") != "Allow":
            continue
        if not _assume_action(st.get("Action")):
            continue
        cond = st.get("Condition") or {}
        mfa, conditional = _mfa(cond), _other_conditions(cond)
        if "NotPrincipal" in st:
            out.append({"kind": KIND_CHECK, "who": "NotPrincipal: everyone but those named",
                        "mfa": mfa, "conditional": conditional})
            continue
        principal = st.get("Principal")
        if principal == "*":
            principal = {"AWS": "*"}
        if not isinstance(principal, dict):
            continue
        for kind_key, values in principal.items():
            for value in _as_list(values):
                value = str(value)
                if kind_key == "AWS":
                    kind = _aws_kind(value, account)
                elif kind_key == "Service":
                    kind = KIND_SERVICE
                elif kind_key == "Federated":
                    kind = _federated_kind(value)
                else:
                    kind = KIND_CHECK
                out.append({"kind": kind, "who": value, "mfa": mfa, "conditional": conditional})
    out.sort(key=lambda e: (_KIND_ORDER.index(e["kind"]), e["who"]))
    return out


# ── the read ───────────────────────────────────────────────────────────────────

def _role_row(r: dict, local: dict, account: str):
    reasons = admin_reasons(r.get("AttachedManagedPolicies"), r.get("RolePolicyList"), local)
    if not reasons:
        return None
    trust = trust_entries(r.get("AssumeRolePolicyDocument"), account)
    used = r.get("RoleLastUsed") or {}
    return {"name": r.get("RoleName") or "", "arn": r.get("Arn") or "",
            "path": r.get("Path") or "/", "created": _iso(r.get("CreateDate")),
            "admin": reasons, "trust": trust,
            "last_used": _iso(used.get("LastUsedDate")),
            "last_used_region": used.get("Region") or "",
            "pipeline": any(e["kind"] == KIND_PIPELINE for e in trust)}


def _user_row(u: dict, groups: dict, local: dict):
    reasons = admin_reasons(u.get("AttachedManagedPolicies"), u.get("UserPolicyList"), local)
    for g in u.get("GroupList") or []:
        reasons += [f"{why}, through group {g}" for why in groups.get(g, [])]
    if not reasons:
        return None
    return {"name": u.get("UserName") or "", "arn": u.get("Arn") or "",
            "created": _iso(u.get("CreateDate")), "admin": reasons,
            "groups": list(u.get("GroupList") or [])}


def _grant_row(kind: str, item: dict, attached_key: str, inline_key: str, local: dict,
               groups: dict, account: str, passing=None):
    """A user or role that can raise its own rights; None when it cannot. ``passing`` is
    ``(local pass facts, group pass facts, admin roles)``, for iam:PassRole."""
    via = grant_reasons(item.get(attached_key), item.get(inline_key), local)
    for g in item.get("GroupList") or []:
        via += [dict(r, policy=f"{r['policy']}, through group {g}") for r in groups.get(g, [])]
    if passing:
        local_pass, group_pass, admin_roles = passing
        facts = pass_facts(item.get(attached_key), item.get(inline_key), local_pass)
        for g in item.get("GroupList") or []:
            facts += [(f"{label}, through group {g}", p, la) for label, p, la in group_pass.get(g, [])]
        via += passrole_reasons(facts, admin_roles)
    if not via:
        return None
    name = item.get("UserName" if kind == "user" else "RoleName") or ""
    row = {"kind": kind, "name": name, "arn": item.get("Arn") or "", "via": via}
    if kind == "role":
        row["trust"] = trust_entries(item.get("AssumeRolePolicyDocument"), account)
    return row


def _role_order(row: dict) -> tuple:
    kinds = [e["kind"] for e in row["trust"]]
    first = min((_KIND_ORDER.index(k) for k in kinds), default=len(_KIND_ORDER))
    return (first, row["name"].lower())


def read_sync(iam, sts) -> dict:
    """The whole read, for a thread. A refusal is ``no_permission`` naming the action;
    any other AWS error propagates to the caller."""
    try:
        account = (sts.get_caller_identity() or {}).get("Account") or ""
    except Exception as exc:  # noqa: BLE001 - only used to tell this account from others
        logger.info("AWS privileged access: no caller identity (%s); every account "
                    "principal reads as another account", type(exc).__name__)
        account = ""
    users, groups, roles, policies = [], [], [], []
    truncated = False
    try:
        pages = iam.get_paginator("get_account_authorization_details").paginate(
            Filter=["User", "Group", "Role", "LocalManagedPolicy"])
        for n, page in enumerate(pages):
            if n >= MAX_PAGES:
                truncated = True
                break
            users += page.get("UserDetailList") or []
            groups += page.get("GroupDetailList") or []
            roles += page.get("RoleDetailList") or []
            policies += page.get("Policies") or []
    except Exception as exc:  # noqa: BLE001 - botocore's ClientError, read by its code
        if _code(exc) in _DENIED:
            return result(state="no_permission", account=account, detail=(
                f"AWS refused {ACTION}. Grant it to the dashboard's AWS identity "
                "(the SecurityAudit managed policy has it). It reads IAM configuration "
                "only: no secret, key or password."))
        raise
    local = _local_policies(policies)
    group_admin = {g.get("GroupName") or "": admin_reasons(
        g.get("AttachedManagedPolicies"), g.get("GroupPolicyList"), local) for g in groups}
    role_rows = [row for r in roles if _SERVICE_LINKED not in (r.get("Path") or "")
                 for row in [_role_row(r, local, account)] if row]
    user_rows = [row for u in users for row in [_user_row(u, group_admin, local)] if row]
    # Who can raise their own rights, among those not already admin-equivalent.
    grants = _local_grants(policies)
    group_grants = {g.get("GroupName") or "": grant_reasons(
        g.get("AttachedManagedPolicies"), g.get("GroupPolicyList"), grants) for g in groups}
    admins = {r["arn"] for r in role_rows} | {u["arn"] for u in user_rows}
    local_pass = _local_pass(policies)
    passing = (local_pass,
               {g.get("GroupName") or "": pass_facts(g.get("AttachedManagedPolicies"),
                                                     g.get("GroupPolicyList"), local_pass)
                for g in groups},
               [{"name": r["name"], "arn": r["arn"],
                 "services": {e["who"] for e in r["trust"] if e["kind"] == KIND_SERVICE}}
                for r in role_rows])
    self_grant = [row for kind, items, attached, inline in (
        ("user", users, "AttachedManagedPolicies", "UserPolicyList"),
        ("role", [r for r in roles if _SERVICE_LINKED not in (r.get("Path") or "")],
         "AttachedManagedPolicies", "RolePolicyList"))
        for item in items if (item.get("Arn") or "") not in admins
        for row in [_grant_row(kind, item, attached, inline, grants, group_grants, account,
                               passing)]
        if row]
    return result(state="ok", account=account, truncated=truncated,
                  roles=sorted(role_rows, key=_role_order),
                  users=sorted(user_rows, key=lambda u: u["name"].lower()),
                  self_grant=sorted(self_grant, key=lambda r: (r["kind"], r["name"].lower())),
                  examined={"roles": len(roles), "users": len(users)})


# ── findings ───────────────────────────────────────────────────────────────────

FINDINGS = (
    ("standing_admin_user", "high", "IAM users holding admin all the time",
     "An IAM user's admin is always on. Move the person to a role they assume (with MFA), "
     "or to IAM Identity Center, and remove the policy."),
    ("self_grant", "high", "Users and roles that can grant themselves admin",
     "Each can attach or write a policy, rewrite a policy version, join a group, widen a "
     "trust policy or sign in as another user, on every IAM resource: one step from admin. "
     "Scope the action to the resources it is for, or add a condition."),
    ("admin_role_external", "high",
     "Admin roles another AWS account, or anyone, can assume",
     "Check each account is one you own and expect. A wildcard principal with no condition "
     "lets any AWS account in."),
    ("admin_role_no_mfa", "medium",
     "Admin roles people in this account can assume without MFA",
     "Add a condition on aws:MultiFactorAuthPresent to the trust policy, so the role is "
     "assumed only after an MFA sign-in."),
)


def _label(e: dict) -> str:
    return e["who"] + (" (conditional)" if e["conditional"] else "")


def _hits(fid: str, body: dict) -> list:
    if fid == "standing_admin_user":
        return [f"{u['name']} — {u['admin'][0]}" for u in body["users"]
                if not u.get("entitle")]
    if fid == "self_grant":
        return [f"{r['kind']} {r['name']} — {r['via'][0]['action']} ({r['via'][0]['policy']})"
                for r in body.get("self_grant") or []]
    out = []
    for r in body["roles"]:
        if fid == "admin_role_external":
            named = [_label(e) for e in r["trust"] if e["kind"] in (KIND_ANYONE, KIND_OTHER)]
        else:
            named = [_label(e) for e in r["trust"] if e["kind"] == KIND_ACCOUNT and not e["mfa"]]
        if named:
            out.append(f"{r['name']} ← {', '.join(named)}")
    return out


def findings(body: dict) -> tuple:
    if body["state"] != "ok":
        return [], [{"id": fid, "label": label, "state": body["state"]}
                    for fid, _sev, label, _hint in FINDINGS]
    found = []
    for fid, severity, label, hint in FINDINGS:
        hit = _hits(fid, body)
        if hit:
            found.append({"id": fid, "label": label, "severity": severity, "hint": hint,
                          "count": len(hit), "examples": hit[:_EXAMPLES]})
    return found, []


def result(*, state: str, account: str = "", detail: str = "", truncated: bool = False,
           roles=None, users=None, examined=None, self_grant=None) -> dict:
    body = {"state": state, "detail": detail, "account": account, "truncated": truncated,
            "roles": roles or [], "users": users or [], "self_grant": self_grant or [],
            "examined": examined or {"roles": 0, "users": 0}}
    body["findings"], body["unchecked"] = findings(body)
    return body
