"""GCP privileged access, read-only: who holds admin on the project, who can act as an
admin service account, and what Privileged Access Manager makes eligible.

The third section of the Privileged access page, beside Entra PIM and AWS
(``aws_privileged_access``). GCP's equivalents:

* **standing privilege** is a project IAM binding of a privileged role with no time
  condition;
* **temporary privilege** is the same binding with a ``request.time < timestamp(...)``
  condition. That is how Privileged Access Manager (PAM) grants land in the policy, so an
  active PAM grant is never counted as standing, and no cross-check like Entitle's is needed;
* **assuming a role** is impersonating a service account that holds admin, through
  Token Creator, Service Account User or Workload Identity User on that account, or on the
  whole project;
* **eligible** is a PAM entitlement.

Read-only. The calls: ``projects.getIamPolicy`` (policy version 3, so conditions come
back), ``serviceAccounts.list``, ``serviceAccounts.getIamPolicy`` and
``serviceAccounts.keys.list`` for the admin accounts only, and PAM's
``entitlements.list``. ``roles/iam.securityReviewer`` covers all but the last, which wants
``roles/privilegedaccessmanager.viewer``. No call returns a key or a secret.

**Can grant itself admin** is a principal that is not privileged here but holds, without
an end, a role one step from it: Role Administrator (it can add any permission to a custom
role it holds), or, when the project has an admin service account to reach, Service Account
Admin, Service Account Key Admin, or Token Creator, Service Account User or Workload
Identity User on the whole project. Custom roles count by their permissions
(``resourcemanager.projects.setIamPolicy``, ``iam.roles.update``, and the service-account
ones), read with ``projects.roles.list``, which ``roles/iam.securityReviewer`` also covers.

**The project only.** Admin granted on a parent folder or the organisation is not read, and
the page says so.
"""
import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

_CRM = "https://cloudresourcemanager.googleapis.com/v1"
_IAM = "https://iam.googleapis.com/v1"
_PAM = "https://privilegedaccessmanager.googleapis.com/v1"

# A privileged role on the project, and why. Owner and the two IAM admin roles can grant
# themselves anything; Editor can change nearly every resource and act as most service
# accounts, which is why Google calls the basic roles too broad for production.
PRIVILEGED = {
    "roles/owner": "Owner",
    "roles/editor": "Editor (basic role)",
    "roles/resourcemanager.projectIamAdmin": "Project IAM Admin (can grant any role)",
    "roles/iam.securityAdmin": "Security Admin (can grant any role)",
}
# Holding one of these on a service account (or on the project, which covers every
# account in it) lets a principal act as that account.
IMPERSONATE = {
    "roles/iam.serviceAccountTokenCreator": "Token Creator",
    "roles/iam.serviceAccountUser": "Service Account User",
    "roles/iam.workloadIdentityUser": "Workload Identity User",
}

# Predefined roles one step from admin. ``needs_sa``: only a path when the project has an
# admin service account to reach.
SELF_GRANT_ROLES = {
    "roles/iam.roleAdmin": ("Role Administrator: can add any permission to a custom role "
                            "it holds", False),
    "roles/iam.serviceAccountAdmin": ("Service Account Admin: can let itself act as any "
                                      "service account, an admin one included", True),
    "roles/iam.serviceAccountKeyAdmin": ("Service Account Key Admin: can create a key for "
                                         "any service account, an admin one included", True),
    **{role: (f"{name} on the whole project: can act as every service account, an admin "
              "one included", True) for role, name in IMPERSONATE.items()},
}
# The same, as permissions in a custom role.
SELF_GRANT_PERMISSIONS = {
    "resourcemanager.projects.setIamPolicy": ("can grant any role on the project", False),
    "iam.roles.update": ("can add any permission to a custom role it holds", False),
    "iam.serviceAccounts.setIamPolicy": ("can let itself act as any service account", True),
    "iam.serviceAccounts.getAccessToken": ("can act as any service account", True),
    "iam.serviceAccounts.signJwt": ("can act as any service account", True),
    "iam.serviceAccounts.signBlob": ("can act as any service account", True),
    "iam.serviceAccounts.implicitDelegation": ("can act as any service account", True),
    # Attach any service account to code it deploys (Cloud Run, Compute, Functions), which
    # then runs as it: Service Account User's permission.
    "iam.serviceAccounts.actAs": ("can deploy code that runs as any service account", True),
    "iam.serviceAccountKeys.create": ("can create a key for any service account", True),
}

MAX_ACCOUNTS = 500
MAX_PAGES = 20
_EXAMPLES = 5

KIND_ANYONE, KIND_DOMAIN, KIND_PERSON = "anyone", "domain", "person"
KIND_SA, KIND_OTHER_SA, KIND_FEDERATED, KIND_OTHER = (
    "service_account", "other_project_sa", "federated", "other")

_UNTIL = re.compile(r"request\.time\s*<=?\s*timestamp\(\s*[\"']([^\"']+)[\"']\s*\)")


class Denied(Exception):
    pass


class Failed(Exception):
    def __init__(self, status):
        super().__init__(status)
        self.status = status


def _code(status: int, body) -> str:
    """``SERVICE_DISABLED`` when the API is off in the project, else ``""``."""
    err = body.get("error") if isinstance(body, dict) else None
    details = err.get("details") if isinstance(err, dict) else None
    for d in details if isinstance(details, list) else []:
        if isinstance(d, dict) and d.get("reason") == "SERVICE_DISABLED":
            return "SERVICE_DISABLED"
    return ""


def until(condition) -> str:
    """The end of a time-bound condition, ``""`` if the condition is not one."""
    expr = (condition or {}).get("expression") if isinstance(condition, dict) else ""
    m = _UNTIL.search(expr or "")
    return m.group(1) if m else ""


def member_kind(member: str, project: str) -> str:
    if member in ("allUsers", "allAuthenticatedUsers"):
        return KIND_ANYONE
    prefix, _, rest = member.partition(":")
    if prefix == "domain":
        return KIND_DOMAIN
    if prefix in ("user", "group"):
        return KIND_PERSON
    if prefix == "serviceAccount":
        return KIND_SA if rest.endswith(f"@{project}.iam.gserviceaccount.com") or \
            is_default_sa(rest, project) else KIND_OTHER_SA
    if member.startswith(("principal://", "principalSet://")):
        return KIND_FEDERATED
    return KIND_OTHER


def is_default_sa(email: str, project: str) -> bool:
    """The Compute Engine or App Engine default service account."""
    return email.endswith("-compute@developer.gserviceaccount.com") or \
        email == f"{project}@appspot.gserviceaccount.com"


def _bindings(policy) -> list:
    out = []
    for b in (policy or {}).get("bindings") or []:
        if isinstance(b, dict) and isinstance(b.get("members"), list):
            out.append(b)
    return out


def part(state="ok", detail="", items=None, truncated=False) -> dict:
    return {"state": state, "detail": detail, "items": items or [], "truncated": truncated}


# ── reading ────────────────────────────────────────────────────────────────────

def _get(call, method, url, body=None):
    status, data = call(method, url, body)
    if status in (401, 403):
        raise Denied(_code(status, data))
    if status != 200:
        raise Failed(status)
    return data if isinstance(data, dict) else {}


def _paged(call, url: str, field: str):
    token, pages = "", 0
    while True:
        sep = "&" if "?" in url else "?"
        body = _get(call, "GET", url + (f"{sep}pageToken={token}" if token else ""))
        yield from (x for x in body.get(field) or [] if isinstance(x, dict))
        token = body.get("nextPageToken") or ""
        pages += 1
        if not token or pages >= MAX_PAGES:
            return


def members_part(policy: dict, project: str) -> dict:
    """Every principal holding a privileged role on the project, with its grants."""
    rows: dict = {}
    for b in _bindings(policy):
        role = b.get("role") or ""
        if role not in PRIVILEGED:
            continue
        end = until(b.get("condition"))
        for m in b["members"]:
            m = str(m)
            row = rows.setdefault(m, {"member": m, "kind": member_kind(m, project), "grants": []})
            row["grants"].append({"role": role, "why": PRIVILEGED[role], "until": end,
                                  "conditional": bool(b.get("condition")) and not end})
    for row in rows.values():
        row["standing"] = any(not g["until"] for g in row["grants"])
    items = sorted(rows.values(), key=lambda r: (not r["standing"], r["kind"] != KIND_PERSON,
                                                 r["member"].lower()))
    return part(items=items)


def project_impersonators(policy: dict, project: str) -> list:
    """Principals who can act as every service account in the project."""
    out = []
    for b in _bindings(policy):
        role = b.get("role") or ""
        if role in IMPERSONATE and not until(b.get("condition")):
            out += [{"member": str(m), "kind": member_kind(str(m), project),
                     "role": IMPERSONATE[role], "scope": "project",
                     "conditional": bool(b.get("condition"))} for m in b["members"]]
    return out


def custom_roles(call, project: str) -> dict:
    """Project custom role name → its permissions that are one step from admin."""
    out = {}
    for r in _paged(call, f"{_IAM}/projects/{project}/roles?view=FULL&pageSize=100", "roles"):
        perms = [p for p in r.get("includedPermissions") or [] if p in SELF_GRANT_PERMISSIONS]
        if perms:
            out[str(r.get("name") or "")] = perms
    return out


def self_grant_part(policy: dict, project: str, members: list, roles: dict) -> dict:
    """Principals not privileged here who hold, with no end, a role one step from admin."""
    privileged = {r["member"] for r in members}
    admin_sa = any(r["kind"] == KIND_SA and r["standing"] for r in members)
    rows: dict = {}
    for b in _bindings(policy):
        role = b.get("role") or ""
        if until(b.get("condition")):
            continue    # temporary: a PAM grant, or one with an end
        ways = []
        if role in SELF_GRANT_ROLES:
            how, needs_sa = SELF_GRANT_ROLES[role]
            if admin_sa or not needs_sa:
                ways.append({"role": role, "how": how, "permission": ""})
        for perm in roles.get(role, []):
            how, needs_sa = SELF_GRANT_PERMISSIONS[perm]
            if admin_sa or not needs_sa:
                ways.append({"role": role, "how": how, "permission": perm})
        for m in b["members"]:
            m = str(m)
            if not ways or m in privileged:
                continue
            row = rows.setdefault(m, {"member": m, "kind": member_kind(m, project), "via": []})
            row["via"] += [dict(w, conditional=bool(b.get("condition"))) for w in ways]
    items = sorted(rows.values(), key=lambda r: (r["kind"] != KIND_PERSON, r["member"].lower()))
    return part(items=items)


def accounts_part(call, project: str, members: list, everywhere: list) -> dict:
    """The project's own service accounts that hold admin, who can act as each, and
    whether each has a downloaded key."""
    admins = {r["member"].split(":", 1)[1]: r for r in members
              if r["kind"] == KIND_SA and r["standing"]}
    if not admins:
        return part()
    known, truncated = {}, False
    for a in _paged(call, f"{_IAM}/projects/{project}/serviceAccounts?pageSize=100", "accounts"):
        if len(known) >= MAX_ACCOUNTS:
            truncated = True
            break
        known[a.get("email") or ""] = a
    items = []
    for email, row in sorted(admins.items()):
        account = known.get(email)
        if account is None and not truncated:
            continue    # granted on the project but deleted since: nothing can act as it
        base = f"{_IAM}/projects/{project}/serviceAccounts/{email}"
        try:
            policy = _get(call, "POST", f"{base}:getIamPolicy", {})
        except Failed as exc:
            if exc.status == 404:
                continue    # deleted between the list and this read
            raise
        who = []
        for b in _bindings(policy):
            role = b.get("role") or ""
            if role in IMPERSONATE and not until(b.get("condition")):
                who += [{"member": str(m), "kind": member_kind(str(m), project),
                         "role": IMPERSONATE[role], "scope": "service account",
                         "conditional": bool(b.get("condition"))} for m in b["members"]]
        keys = _get(call, "GET", f"{base}/keys?keyTypes=USER_MANAGED").get("keys") or []
        items.append({"email": email, "display_name": (account or {}).get("displayName") or "",
                      "disabled": bool((account or {}).get("disabled")),
                      "default": is_default_sa(email, project),
                      "grants": row["grants"], "impersonators": who + everywhere,
                      "user_keys": len(keys)})
    return part(items=items, truncated=truncated)


def entitlements_part(call, project: str) -> dict:
    """PAM entitlements in the project: the eligible side. Off is a state of its own."""
    url = f"{_PAM}/projects/{project}/locations/global/entitlements?pageSize=100"
    try:
        items = []
        for e in _paged(call, url, "entitlements"):
            access = ((e.get("privilegedAccess") or {}).get("gcpIamAccess") or {})
            steps = (((e.get("approvalWorkflow") or {}).get("manualApprovals") or {})
                     .get("steps") or [])
            eligible = [str(p) for u in e.get("eligibleUsers") or [] if isinstance(u, dict)
                        for p in u.get("principals") or []]
            items.append({
                "name": str(e.get("name") or "").rsplit("/", 1)[-1],
                "roles": [str(r.get("role") or "") for r in access.get("roleBindings") or []
                          if isinstance(r, dict)],
                "eligible": eligible, "max_duration": e.get("maxRequestDuration") or "",
                "approval": bool(steps), "state": e.get("state") or ""})
    except Denied as exc:
        if str(exc) == "SERVICE_DISABLED":
            return part("not_enabled", "Privileged Access Manager is not enabled in this "
                        "project, so nothing is eligible through it.")
        return part("no_permission", "The dashboard's GCP identity cannot list PAM "
                    "entitlements (privilegedaccessmanager.entitlements.list; "
                    "roles/privilegedaccessmanager.viewer has it).")
    except Failed as exc:
        return part("error", f"Privileged Access Manager returned HTTP {exc.status}.")
    return part(items=items)


def read_sync(call, project: str) -> dict:
    """``call(method, url, body) -> (status, json)``. A refused project policy is
    ``no_permission``; any other HTTP error on it raises :class:`Failed`. The service
    accounts and PAM each have a state of their own, so one failing leaves the rest."""
    project = (project or "").strip()
    if not project:
        return result(state="error", detail="No GCP project is configured (gcp_project_id).")
    try:
        policy = _get(call, "POST", f"{_CRM}/projects/{project}:getIamPolicy",
                      {"options": {"requestedPolicyVersion": 3}})
    except Denied:
        return result(state="no_permission", project=project, detail=(
            "The dashboard's GCP identity cannot read the project's IAM policy "
            "(resourcemanager.projects.getIamPolicy; roles/iam.securityReviewer has it)."))
    members = members_part(policy, project)
    try:
        accounts = accounts_part(call, project, members["items"],
                                 project_impersonators(policy, project))
    except Denied:
        accounts = part("no_permission", "The dashboard's GCP identity cannot read service "
                        "accounts' policies and keys (iam.serviceAccounts.list, "
                        "iam.serviceAccounts.getIamPolicy, iam.serviceAccountKeys.list; "
                        "roles/iam.securityReviewer has them).")
    except Failed as exc:
        accounts = part("error", f"GCP IAM returned HTTP {exc.status} reading service accounts.")
    try:
        grants = self_grant_part(policy, project, members["items"], custom_roles(call, project))
    except Denied:
        grants = part("no_permission", "The dashboard's GCP identity cannot list the project's "
                      "custom roles (iam.roles.list; roles/iam.securityReviewer has it), so who "
                      "can grant themselves admin was not checked.")
    except Failed as exc:
        grants = part("error", f"GCP IAM returned HTTP {exc.status} listing custom roles.")
    return result(project=project, members=members, accounts=accounts,
                  entitlements=entitlements_part(call, project), self_grant=grants)


# ── findings ───────────────────────────────────────────────────────────────────

# (id, part it needs, severity, label, what to do)
FINDINGS = (
    ("standing_admin_member", "members", "high",
     "People and groups holding admin on the project all the time",
     "Remove the standing grant and make the role an eligible Privileged Access Manager "
     "entitlement, or give it a time condition. A grant PAM made has an end and is not "
     "counted."),
    ("self_grant", "self_grant", "high",
     "Principals that can grant themselves admin",
     "Each holds a role one step from admin: it can grant roles, widen a custom role, or act "
     "as an admin service account. Grant it on the resources it is for, through Privileged "
     "Access Manager, or with a time condition."),
    ("admin_sa_public", "accounts", "high",
     "Admin service accounts anyone, or a whole domain, can act as",
     "Remove allUsers, allAuthenticatedUsers or domain: from the account's Token Creator, "
     "Service Account User and Workload Identity User grants, and from the project's."),
    ("admin_sa_keys", "accounts", "medium",
     "Admin service accounts with a downloaded key",
     "A key is a standing credential for the account's admin rights. Delete it and use "
     "impersonation or workload identity federation instead. Cloud credentials lists it."),
    ("default_sa_admin", "accounts", "medium",
     "Default service accounts holding Editor or Owner",
     "The Compute Engine and App Engine default accounts get Editor when the API is "
     "enabled, and every VM or app using them inherits it. Grant them only what they need."),
)


def _hits(fid: str, body: dict) -> list:
    if fid == "standing_admin_member":
        return [f"{r['member']} — {', '.join(sorted({g['why'] for g in r['grants'] if not g['until'] and not g.get('entitle')}))}"
                + (" (conditional)" if any(g["conditional"] for g in r["grants"]) else "")
                for r in body["members"]["items"]
                if r["standing"] and r["kind"] in (KIND_PERSON, KIND_DOMAIN, KIND_ANYONE)]
    if fid == "self_grant":
        return [f"{r['member']} — {r['via'][0]['how']}" for r in body["self_grant"]["items"]]
    accounts = body["accounts"]["items"]
    if fid == "admin_sa_public":
        return [f"{a['email']} ← {i['member']}" for a in accounts for i in a["impersonators"]
                if i["kind"] in (KIND_ANYONE, KIND_DOMAIN)]
    if fid == "admin_sa_keys":
        return [f"{a['email']} — {a['user_keys']} key{'s' if a['user_keys'] != 1 else ''}"
                for a in accounts if a["user_keys"]]
    return [a["email"] for a in accounts if a["default"]
            and any(g["role"] in ("roles/editor", "roles/owner") and not g["until"]
                    for g in a["grants"])]


def findings(body: dict) -> tuple:
    found, unchecked = [], []
    for fid, need, severity, label, hint in FINDINGS:
        have = body.get(need) or part("unchecked")
        if body["state"] != "ok" or have["state"] != "ok":
            state = body["state"] if body["state"] != "ok" else have["state"]
            unchecked.append({"id": fid, "label": label, "state": state})
            continue
        hit = _hits(fid, body)
        if hit:
            found.append({"id": fid, "label": label, "severity": severity, "hint": hint,
                          "count": len(hit), "examples": hit[:_EXAMPLES]})
    return found, unchecked


def result(*, state: str = "ok", detail: str = "", project: str = "",
           members: Optional[dict] = None, accounts: Optional[dict] = None,
           entitlements: Optional[dict] = None, self_grant: Optional[dict] = None) -> dict:
    empty = part(state if state != "ok" else "ok", "")
    body = {"state": state, "detail": detail, "project": project,
            "members": members or empty, "accounts": accounts or empty,
            "entitlements": entitlements or empty, "self_grant": self_grant or empty}
    body["findings"], body["unchecked"] = findings(body)
    return body
