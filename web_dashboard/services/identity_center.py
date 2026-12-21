"""AWS IAM Identity Center, read-only (preview).

Who can sign in to which AWS account, and with what: the Identity Center instances the
dashboard's AWS identity can see, their permission sets (with the managed policies each
carries), the account assignments that join a user or group to a permission set in an
account, and the identity store's users and groups. Design:
``docs/design/identity-and-platform-gaps.md`` §3.5 slice 1.

**The trap this module is built around.** Identity Center is per organisation and per
region, and is administered from the management account or a delegated administrator.
Asked from anywhere else, or in another region, ``sso-admin:ListInstances`` does not refuse:
it answers with an empty list. So an empty list is never shown as "no Identity Center". This
reads ``organizations:DescribeOrganization`` and ``sts:GetCallerIdentity`` to say which case
it is: not the management account, not this region, or not part of an organisation. The
answer is the listing's ``state``:

* ``ok`` — read, and the counts are real.
* ``elsewhere`` — no instance is visible from here, and ``detail`` says where to look.
* ``no_permission`` — AWS refused a call; ``detail`` names it.
* ``error`` — anything else.

Every call is a read. Nothing here creates or changes an assignment.
"""
import logging

from . import cloud_identity_discovery as cid

logger = logging.getLogger(__name__)

STATE_OK = cid.STATE_OK
STATE_NO_PERMISSION = cid.STATE_NO_PERMISSION
STATE_ERROR = cid.STATE_ERROR
STATE_ELSEWHERE = "elsewhere"

# Caps, each reported through ``truncated`` when it bites. Assignments cost one call per
# (permission set, account) pair, so that cap is on calls, not rows.
MAX_INSTANCES = 5
MAX_PERMISSION_SETS = 200
MAX_ASSIGNMENT_CALLS = 1000
MAX_PRINCIPALS = 2000

# Managed policies that make a permission set administrator-equivalent in the accounts it
# is assigned to. Flagged on the page, because that is the question an assignment review asks.
ADMIN_POLICIES = frozenset({"AdministratorAccess", "IAMFullAccess"})

_DENIED = {"AccessDeniedException", "AccessDenied", "UnauthorizedOperation",
           "UnrecognizedClientException"}


class _Denied(Exception):
    def __init__(self, action: str):
        super().__init__(action)
        self.action = action


def _code(exc) -> str:
    response = getattr(exc, "response", None)
    return response.get("Error", {}).get("Code", "") if isinstance(response, dict) else ""


def _call(action: str, fn, **kwargs):
    """One AWS call; a refusal becomes :class:`_Denied` naming the IAM action."""
    try:
        return fn(**kwargs)
    except Exception as exc:  # noqa: BLE001 - botocore's ClientError, read by its code
        if _code(exc) in _DENIED:
            raise _Denied(action) from None
        raise


def _pages(action: str, fn, field: str, **kwargs):
    """Every item of a NextToken-paged list call."""
    token = None
    while True:
        page = _call(action, fn, **({**kwargs, "NextToken": token} if token else kwargs))
        yield from page.get(field) or []
        token = page.get("NextToken")
        if not token:
            return


def result(*, state: str = STATE_OK, detail: str = "", instances=None, region: str = "",
           account: str = "", truncated: bool = False) -> dict:
    """The response body. ``instances`` empty with ``state`` ``ok`` cannot happen: no
    instance is always ``elsewhere``."""
    instances = instances or []
    return {"state": state, "detail": detail, "region": region, "account": account,
            "instances": instances, "truncated": truncated,
            "counts": {
                "instances": len(instances),
                "permission_sets": sum(len(i["permission_sets"]) for i in instances),
                "assignments": sum(len(i["assignments"]) for i in instances),
                "users": sum(len(i["users"]) for i in instances),
                "groups": sum(len(i["groups"]) for i in instances),
            }}


def _where(org, sts, region: str) -> tuple:
    """``(caller account, detail)`` saying why no instance is visible from here."""
    account = ""
    try:
        account = str(sts.get_caller_identity().get("Account") or "")
    except Exception as exc:  # noqa: BLE001 - only sharpens the message; logged
        logger.info("identity-center: get_caller_identity failed: %s", exc)
    try:
        organization = org.describe_organization().get("Organization") or {}
    except Exception as exc:  # noqa: BLE001 - read by its code
        code = _code(exc)
        if code == "AWSOrganizationsNotInUseException":
            return account, (f"No IAM Identity Center instance is visible in {region}, and "
                             f"account {account or 'this account'} is not part of an AWS "
                             "organisation. An account instance would still be listed here; "
                             "check that Identity Center is enabled, and in this region.")
        logger.info("identity-center: describe_organization failed: %s", exc)
        return account, (f"No IAM Identity Center instance is visible in {region}. "
                         "Identity Center is administered from the organisation's management "
                         "account or a delegated administrator, in the one region it was "
                         "enabled in. Could not tell which case this is: "
                         "organizations:DescribeOrganization was refused.")
    management = str(organization.get("MasterAccountId") or "")
    if account and management and account != management:
        return account, (f"No IAM Identity Center instance is visible from account {account}. "
                         f"It is administered from the management account ({management}) or "
                         "a delegated administrator account. Point the dashboard's AWS "
                         "identity at one of those, or register this account as the delegated "
                         "administrator.")
    return account, (f"No IAM Identity Center instance is visible in {region} from the "
                     f"management account ({management or account}). Identity Center lives "
                     "in the one region it was enabled in: set identity_center_region to "
                     "that region.")


def _permission_set(sso, instance_arn: str, arn: str) -> dict:
    described = _call("sso:DescribePermissionSet", sso.describe_permission_set,
                      InstanceArn=instance_arn, PermissionSetArn=arn).get("PermissionSet") or {}
    policies = [p.get("Name", "") for p in _pages(
        "sso:ListManagedPoliciesInPermissionSet", sso.list_managed_policies_in_permission_set,
        "AttachedManagedPolicies", InstanceArn=instance_arn, PermissionSetArn=arn)]
    return {"arn": arn, "name": described.get("Name", ""),
            "description": described.get("Description", ""),
            "session_duration": described.get("SessionDuration", ""),
            "managed_policies": policies,
            "admin": any(p in ADMIN_POLICIES for p in policies)}


def _principals(store, store_id: str) -> tuple:
    """``(users, groups, truncated)`` of one identity store, capped."""
    users, groups, truncated = [], [], False
    for user in _pages("identitystore:ListUsers", store.list_users, "Users",
                       IdentityStoreId=store_id):
        if len(users) >= MAX_PRINCIPALS:
            truncated = True
            break
        emails = [e.get("Value", "") for e in user.get("Emails") or [] if e.get("Primary")]
        users.append({"id": user.get("UserId", ""), "user_name": user.get("UserName", ""),
                      "display_name": user.get("DisplayName", ""),
                      "email": emails[0] if emails else ""})
    for group in _pages("identitystore:ListGroups", store.list_groups, "Groups",
                        IdentityStoreId=store_id):
        if len(groups) >= MAX_PRINCIPALS:
            truncated = True
            break
        groups.append({"id": group.get("GroupId", ""),
                       "display_name": group.get("DisplayName", ""),
                       "description": group.get("Description", "")})
    return users, groups, truncated


def _instance(sso, store, raw: dict, budget: list) -> tuple:
    """One instance, read whole. ``budget`` is the shared assignment-call allowance."""
    arn, store_id = raw.get("InstanceArn", ""), raw.get("IdentityStoreId", "")
    truncated = False
    sets = []
    for ps_arn in _pages("sso:ListPermissionSets", sso.list_permission_sets, "PermissionSets",
                         InstanceArn=arn):
        if len(sets) >= MAX_PERMISSION_SETS:
            truncated = True
            break
        sets.append(_permission_set(sso, arn, ps_arn))
    users, groups, capped = _principals(store, store_id)
    truncated = truncated or capped
    names = {("USER", u["id"]): u["user_name"] or u["display_name"] for u in users}
    names.update({("GROUP", g["id"]): g["display_name"] for g in groups})
    assignments = []
    for ps in sets:
        accounts = list(_pages("sso:ListAccountsForProvisionedPermissionSet",
                               sso.list_accounts_for_provisioned_permission_set, "AccountIds",
                               InstanceArn=arn, PermissionSetArn=ps["arn"]))
        ps["accounts"] = len(accounts)
        for account in accounts:
            if budget[0] <= 0:
                truncated = True
                break
            budget[0] -= 1
            for a in _pages("sso:ListAccountAssignments", sso.list_account_assignments,
                            "AccountAssignments", InstanceArn=arn, AccountId=account,
                            PermissionSetArn=ps["arn"]):
                kind, pid = a.get("PrincipalType", ""), a.get("PrincipalId", "")
                assignments.append({
                    "account": account, "permission_set": ps["name"],
                    "permission_set_arn": ps["arn"], "admin": ps["admin"],
                    "principal_type": kind, "principal_id": pid,
                    # An id the capped principal list did not reach stays an id.
                    "principal": names.get((kind, pid), pid)})
    return {"arn": arn, "identity_store_id": store_id, "name": raw.get("Name", ""),
            "owner_account": raw.get("OwnerAccountId", ""), "status": raw.get("Status", ""),
            "permission_sets": sets, "assignments": assignments,
            "users": users, "groups": groups}, truncated


def read_sync(make, region: str) -> dict:
    """Everything Identity Center shows from here, as :func:`result` output.

    ``make(service) -> boto3 client`` for ``sso-admin``, ``identitystore``,
    ``organizations`` and ``sts``, so this stays testable without AWS.
    """
    sso = make("sso-admin")
    try:
        raw = list(_pages("sso:ListInstances", sso.list_instances, "Instances"))
        if not raw:
            account, detail = _where(make("organizations"), make("sts"), region)
            return result(state=STATE_ELSEWHERE, detail=detail, region=region, account=account)
        store = make("identitystore")
        budget = [MAX_ASSIGNMENT_CALLS]
        instances, truncated = [], len(raw) > MAX_INSTANCES
        for item in raw[:MAX_INSTANCES]:
            inst, capped = _instance(sso, store, item, budget)
            instances.append(inst)
            truncated = truncated or capped
    except _Denied as exc:
        return result(state=STATE_NO_PERMISSION, region=region, detail=(
            f"AWS refused {exc.action}. The dashboard's AWS identity needs sso:ListInstances, "
            "sso:ListPermissionSets, sso:DescribePermissionSet, "
            "sso:ListManagedPoliciesInPermissionSet, "
            "sso:ListAccountsForProvisionedPermissionSet, sso:ListAccountAssignments, "
            "identitystore:ListUsers and identitystore:ListGroups, in the management or "
            "delegated administrator account."))
    return result(instances=instances, region=region, truncated=truncated)
