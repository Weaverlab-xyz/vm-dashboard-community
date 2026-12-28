"""Which CI/CD pipelines a cloud trusts, and how broadly: read-only discovery.

A GitHub Actions or GitLab job can sign in to a cloud with no stored key: the platform
issues the job an OIDC token, and the cloud exchanges it for a credential if a trust it
holds accepts that token's claims. The finding customers do not have is a trust whose
``sub`` condition is wider than they think: ``repo:my-org/*`` lets every repository in the
organisation in, and a role with no ``sub`` condition at all lets in any repository on
github.com.

Pure policy at the top (issuer recognition, subject breadth, the row shape), with no SDK
and no clock, so it tests on dicts. The AWS, Azure and GCP listers below take a client or a
``get_json``/``call`` function from their cloud's service module and only read; the one POST
is GCP's ``getIamPolicy``, which reads a policy. Design: ``docs/design/identity-and-platform-gaps.md``
§3.4. Rules that carry over from ``cloud_identity_discovery``:

* **A row carries names, patterns and verdicts, never a credential.** :data:`ROW_KEYS` is a
  closed allowlist and :func:`shape` copies only those fields.
* **No action path.** Nothing here, or in the route that calls it, edits a trust policy.
* **No data, no permission and a provider error are three different answers**, the same
  three states :func:`cloud_identity_discovery.listing` uses.

Only the ``sub`` claim is judged. A trust may also check other claims (``repository_owner``,
``job_workflow_ref``), which can narrow it; the row lists those keys so a reader can judge
them, and a trust that checks other claims but not ``sub`` is ``custom``, not ``any``.
"""
import json
import re
from typing import Optional
from urllib.parse import unquote

from . import cloud_identity_discovery as cid

# What a row may contain. Closed on purpose; see the module docstring.
ROW_KEYS = ("cloud", "platform", "issuer", "principal", "principal_kind", "provider",
            "subjects", "audiences", "other_claims", "breadth", "managed")

PLATFORM_GITHUB = "github"
PLATFORM_GITLAB = "gitlab"

# Issuers, as an AWS OIDC provider names them: host and path, no scheme. GitHub Enterprise
# Cloud with a custom issuer adds "/<enterprise>" to the first, hence a prefix match.
# GitHub Enterprise Server and self-managed GitLab are not recognised yet; their providers
# are reported as skipped, by URL, rather than judged with the wrong subject format.
_ISSUERS = (
    ("token.actions.githubusercontent.com", PLATFORM_GITHUB),
    ("gitlab.com", PLATFORM_GITLAB),
)

# The prefix every default subject starts with, per platform.
#   GitHub: repo:<owner>/<repo>:ref:refs/heads/<branch> | :environment:<name> | :pull_request
#   GitLab: project_path:<group>[/<subgroup>...]/<project>:ref_type:branch:ref:<branch>
_SUBJECT_PREFIX = {PLATFORM_GITHUB: "repo:", PLATFORM_GITLAB: "project_path:"}

# Breadth, widest first. The order is the listing's sort order.
BREADTH_ANY = "any"          # any repository on the platform
BREADTH_OWNER = "owner"      # any repository of one organisation or group
BREADTH_REPO = "repo"        # any branch, tag, environment or PR of one repository
BREADTH_CUSTOM = "custom"    # a customised subject, or other claims only: judge by hand
BREADTH_NARROW = "narrow"    # one branch, tag, environment or event of one repository
BREADTH_ORDER = (BREADTH_ANY, BREADTH_OWNER, BREADTH_REPO, BREADTH_CUSTOM, BREADTH_NARROW)

_WILDCARDS = "*?"


def platform_for(issuer: str) -> str:
    """``github``, ``gitlab`` or "" for an issuer this module does not judge."""
    host = (issuer or "").strip().lower()
    for prefix in ("https://", "http://"):
        if host.startswith(prefix):
            host = host[len(prefix):]
    host = host.rstrip("/")
    for known, platform in _ISSUERS:
        if host == known or host.startswith(known + "/"):
            return platform
    return ""


def subject_breadth(platform: str, pattern: str, wildcards: bool) -> str:
    """How many pipelines one accepted ``sub`` value lets in.

    ``wildcards`` is whether the condition operator treats ``*`` and ``?`` as wildcards
    (AWS ``StringLike``); under ``StringEquals`` they are literal characters, so the value
    matches exactly one subject.

    The rule is where the first wildcard falls: in the owner (the first path component, or
    before it), the pattern accepts any owner; elsewhere in the path, any repository of that
    owner; after the path, any ref of that one repository. A pattern without the platform's
    prefix is a customised subject template, which this cannot read.
    """
    pattern = pattern or ""
    prefix = _SUBJECT_PREFIX.get(platform, "")
    first = min((i for i, ch in enumerate(pattern) if ch in _WILDCARDS),
                default=-1) if wildcards else -1
    if first == -1 and not pattern.startswith(prefix):
        return BREADTH_CUSTOM
    if first != -1 and first < len(prefix):
        # "*", "repo*", "r?po:...": the wildcard is in or before the prefix, so the value
        # matches subjects of every shape, including every repository's default one.
        return BREADTH_ANY
    if first == -1:
        return BREADTH_NARROW
    if not pattern.startswith(prefix):
        return BREADTH_CUSTOM
    rest = pattern[len(prefix):]
    at = first - len(prefix)
    path_end = rest.find(":")
    path_end = len(rest) if path_end == -1 else path_end
    owner_end = rest.find("/")
    owner_end = path_end if owner_end == -1 or owner_end > path_end else owner_end
    if at <= owner_end:
        return BREADTH_ANY
    if at < path_end:
        return BREADTH_OWNER
    return BREADTH_REPO


def widest(breadths) -> str:
    """The widest of several breadths; ``narrow`` for none."""
    found = [b for b in breadths if b in BREADTH_ORDER]
    return min(found, key=BREADTH_ORDER.index) if found else BREADTH_NARROW


def shape(*, cloud: str, platform: str, issuer: str, principal: str, principal_kind: str,
          provider: str, subjects: list, audiences: list, other_claims: list,
          breadth: str, managed: bool) -> dict:
    """One row, built only from allowlisted fields."""
    row = {
        "cloud": cloud, "platform": platform, "issuer": issuer, "principal": principal,
        "principal_kind": principal_kind, "provider": provider,
        "subjects": sorted(set(subjects)), "audiences": sorted(set(audiences)),
        "other_claims": sorted(set(other_claims)), "breadth": breadth,
        "managed": bool(managed),
    }
    return {k: row[k] for k in ROW_KEYS}


def listing(rows: list, *, state: str = cid.STATE_OK, detail: str = "",
            truncated: bool = False, skipped: Optional[list] = None) -> dict:
    """The response body. ``rows`` empty with ``state`` ``ok`` genuinely means none found.

    ``skipped`` names the OIDC providers that were seen but not judged (an issuer this
    module does not know, such as an EKS cluster or a self-hosted GitLab), so a reader can
    tell "no pipeline trusts" from "trusts this does not understand".
    """
    ordered = sorted(rows, key=lambda r: (BREADTH_ORDER.index(r["breadth"]),
                                          r["principal"]))
    return {"trusts": ordered, "count": len(ordered), "state": state, "detail": detail,
            "truncated": truncated, "skipped_providers": sorted(set(skipped or []))}


# ── AWS ──────────────────────────────────────────────────────────────────────

# Roles examined per listing. ListRoles carries each role's trust policy, so this costs one
# call per hundred roles, plus one tag read per role that trusts a pipeline.
MAX_ROLES = 2000

_WEB_IDENTITY_ACTIONS = {"sts:assumerolewithwebidentity", "sts:*", "*"}


def _as_list(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _policy(document) -> dict:
    """A trust policy as a dict. boto3 decodes it; the raw API URL-encodes the JSON."""
    if isinstance(document, dict):
        return document
    try:
        return json.loads(unquote(document or ""))
    except (TypeError, ValueError):
        return {}


def _allows_web_identity(statement: dict) -> bool:
    if statement.get("Effect") != "Allow" or "NotAction" in statement:
        return False
    return any(str(a).lower() in _WEB_IDENTITY_ACTIONS
               for a in _as_list(statement.get("Action")))


def _claims(statement: dict, issuer: str) -> tuple:
    """``(subject conditions, other claim keys)`` for one statement and one issuer.

    A subject condition is ``(value, wildcards)``. Negative operators (``StringNotLike``)
    and ``Null`` are skipped: they exclude, never admit, so they cannot narrow what the
    positive conditions allow. ``ForAnyValue:`` and ``ForAllValues:`` are set qualifiers
    on the same operators and are read through.
    """
    subjects, others = [], []
    key_prefix = issuer.lower() + ":"
    for operator, block in (statement.get("Condition") or {}).items():
        op = str(operator).split(":")[-1].lower()
        if op.endswith("ifexists"):
            # A GitHub or GitLab token always carries the claim, so IfExists changes nothing.
            op = op[:-len("ifexists")]
        if op.startswith("stringnot") or op == "null" or not isinstance(block, dict):
            continue
        if op not in ("stringequals", "stringlike", "stringequalsignorecase"):
            continue
        for key, value in block.items():
            key_l = str(key).lower()
            if not key_l.startswith(key_prefix):
                continue
            claim = key_l[len(key_prefix):]
            if claim == "sub":
                subjects.extend((str(v), op == "stringlike") for v in _as_list(value))
            elif claim != "aud":
                others.append(claim)
    return subjects, others


def trusts_in_policy(document, providers: dict) -> list:
    """The pipeline trusts one role's trust policy grants, one per recognised provider.

    ``providers`` maps provider ARN to ``{"issuer", "platform", "audiences"}``. Returns
    ``[{"provider", "subjects", "other_claims", "breadth"}]``. Statements for the same
    provider are merged: IAM grants if any one allows, so the role is as wide as its widest.
    """
    found = {}
    for statement in _as_list(_policy(document).get("Statement")):
        if not isinstance(statement, dict) or not _allows_web_identity(statement):
            continue
        principal = statement.get("Principal") or {}
        federated = _as_list(principal.get("Federated")) if isinstance(principal, dict) else []
        for arn in federated:
            info = providers.get(arn)
            if not info:
                continue
            subjects, others = _claims(statement, info["issuer"])
            if subjects:
                breadth = widest(subject_breadth(info["platform"], v, w) for v, w in subjects)
            else:
                # No sub condition: every pipeline on the platform. Other claims may narrow
                # that, and this does not read them, so it says "judge by hand" instead.
                breadth = BREADTH_CUSTOM if others else BREADTH_ANY
            entry = found.setdefault(arn, {"provider": arn, "subjects": [],
                                           "other_claims": [], "breadth": BREADTH_NARROW})
            entry["subjects"].extend(v for v, _w in subjects)
            entry["other_claims"].extend(others)
            entry["breadth"] = widest((entry["breadth"], breadth))
    return list(found.values())


def _issuer_from_arn(arn: str) -> str:
    """``arn:aws:iam::123:oidc-provider/token.actions.githubusercontent.com`` → the issuer."""
    return arn.split(":oidc-provider/", 1)[1] if ":oidc-provider/" in arn else ""


def _role_tags(client, name: str) -> dict:
    """The role's tags, or ``{}``: an unreadable tag fails towards *unmanaged*, as
    ``cloud_identity_discovery._tag_map`` does for users."""
    try:
        out = client.list_role_tags(RoleName=name)
    except Exception:  # noqa: BLE001  # silent-ok: an unreadable tag fails towards 'unmanaged'
        return {}
    return {t["Key"]: t["Value"] for t in out.get("Tags", [])}


def list_aws_sync(client) -> dict:
    """Every IAM role a GitHub Actions or GitLab OIDC provider can assume, as :func:`listing`.

    Blocking; run in a thread. ``client`` is a boto3 IAM client.
    """
    try:
        providers, skipped = {}, []
        for entry in client.list_open_id_connect_providers().get("OpenIDConnectProviderList", []):
            arn = entry.get("Arn", "")
            issuer = _issuer_from_arn(arn)
            platform = platform_for(issuer)
            if not platform:
                skipped.append(issuer or arn)
                continue
            detail = client.get_open_id_connect_provider(OpenIDConnectProviderArn=arn)
            providers[arn] = {"issuer": issuer, "platform": platform,
                              "audiences": list(detail.get("ClientIDList") or [])}
        if not providers:
            return listing([], skipped=skipped)
        rows, seen, truncated = [], 0, False
        for page in client.get_paginator("list_roles").paginate():
            for role in page.get("Roles", []):
                if seen >= MAX_ROLES:
                    truncated = True
                    break
                seen += 1
                trusts = trusts_in_policy(role.get("AssumeRolePolicyDocument"), providers)
                if not trusts:
                    continue
                tags = _role_tags(client, role["RoleName"])
                for trust in trusts:
                    info = providers[trust["provider"]]
                    rows.append(shape(
                        cloud="aws", platform=info["platform"], issuer=info["issuer"],
                        principal=role.get("Arn") or role["RoleName"],
                        principal_kind="iam_role", provider=trust["provider"],
                        subjects=trust["subjects"], audiences=info["audiences"],
                        other_claims=trust["other_claims"], breadth=trust["breadth"],
                        managed=cid.is_dashboard_managed(tags)))
            if truncated:
                break
    except Exception as exc:  # noqa: BLE001
        # botocore's ClientError, recognised by its `response` rather than imported, so this
        # module stays importable (and testable) without the AWS SDK installed.
        response = getattr(exc, "response", None)
        if not isinstance(response, dict):
            raise
        code = response.get("Error", {}).get("Code", "")
        if code in cid._DENIED_CODES:
            return listing([], state=cid.STATE_NO_PERMISSION,
                           detail="The AWS identity this dashboard uses cannot read OIDC "
                                  "providers and role trust policies "
                                  "(iam:ListOpenIDConnectProviders, "
                                  "iam:GetOpenIDConnectProvider, iam:ListRoles).")
        return listing([], state=cid.STATE_ERROR, detail=f"AWS refused the listing: {code}")
    return listing(rows, truncated=truncated, skipped=skipped)


# ── Azure ────────────────────────────────────────────────────────────────────
#
# A federated identity credential (FIC) on an app registration or a user-assigned managed
# identity names one issuer and one exact subject: Entra ID has no wildcard there, so an
# ordinary FIC is narrow by construction, and the value of listing them is the inventory.
# A *flexible* FIC replaces the subject with a ``claimsMatchingExpression``; the simple
# ``claims['sub'] matches '<pattern>'`` form is judged like StringLike, anything else is
# ``custom``. Both listers take ``get_json(url) -> (status, body)`` like the credential
# listings in ``cloud_identity_discovery``.

MAX_APPS = 500
MAX_IDENTITIES = 500

_GRAPH_APPS = ("https://graph.microsoft.com/v1.0/applications?$top=100&$select="
               "id,appId,displayName,tags")
_GRAPH_FICS = "https://graph.microsoft.com/v1.0/applications/{id}/federatedIdentityCredentials"
_ARM = "https://management.azure.com"
_MI_API = "api-version=2023-01-31"


def _flexible_subject(expression: str) -> Optional[str]:
    """The pattern of ``claims['sub'] matches '<pattern>'``, or None for any other form."""
    m = re.fullmatch(r"\s*claims\[\s*['\"]sub['\"]\s*\]\s+matches\s+'([^']*)'\s*",
                     expression or "")
    return m.group(1) if m else None


def fic_trust(fic: dict) -> Optional[dict]:
    """``{"platform", "issuer", "subjects", "breadth"}`` for one FIC, or None when its
    issuer is not GitHub Actions or gitlab.com (an AKS cluster, Terraform Cloud...)."""
    issuer = str(fic.get("issuer") or "")
    platform = platform_for(issuer)
    if not platform:
        return None
    subject = fic.get("subject")
    expression = (fic.get("claimsMatchingExpression") or {}).get("value") \
        if isinstance(fic.get("claimsMatchingExpression"), dict) else None
    if subject:
        return {"platform": platform, "issuer": issuer, "subjects": [str(subject)],
                "breadth": subject_breadth(platform, str(subject), False)}
    pattern = _flexible_subject(expression or "")
    if pattern is not None:
        return {"platform": platform, "issuer": issuer, "subjects": [pattern],
                "breadth": subject_breadth(platform, pattern, True)}
    return {"platform": platform, "issuer": issuer,
            "subjects": [expression] if expression else [], "breadth": BREADTH_CUSTOM}


def _fic_rows(fics: list, *, principal: str, kind: str, managed: bool,
              skipped: list) -> list:
    rows = []
    for fic in fics:
        trust = fic_trust(fic)
        if trust is None:
            skipped.append(str(fic.get("issuer") or ""))
            continue
        rows.append(shape(
            cloud="azure", platform=trust["platform"], issuer=trust["issuer"],
            principal=principal, principal_kind=kind, provider=str(fic.get("name") or ""),
            subjects=trust["subjects"], audiences=list(fic.get("audiences") or []),
            other_claims=[], breadth=trust["breadth"], managed=managed))
    return rows


def list_azure_apps_sync(get_json) -> dict:
    """Federated credentials on every app registration, as :func:`listing` output.

    One Graph call per page of applications and one per application; ``MAX_APPS`` caps the
    second, and the response says when it bit.
    """
    denied = listing([], state=cid.STATE_NO_PERMISSION,
                     detail="Microsoft Graph refused the listing. The dashboard's app "
                            "registration needs the Application.Read.All application "
                            "permission with admin consent.")
    rows, skipped, truncated, apps, url = [], [], False, 0, _GRAPH_APPS
    while url:
        status, body = get_json(url)
        if status in (401, 403):
            return denied
        if status != 200:
            return listing([], state=cid.STATE_ERROR,
                           detail=f"Microsoft Graph returned HTTP {status}")
        for app in body.get("value", []):
            if apps >= MAX_APPS:
                truncated = True
                break
            apps += 1
            status, fics = get_json(_GRAPH_FICS.format(id=app.get("id", "")))
            if status in (401, 403):
                return denied
            if status == 404:
                continue  # deleted between the two calls
            if status != 200:
                return listing([], state=cid.STATE_ERROR,
                               detail=f"Microsoft Graph returned HTTP {status}")
            name = app.get("displayName") or app.get("appId") or app.get("id") or ""
            rows += _fic_rows(fics.get("value", []), principal=name,
                              kind="app_registration",
                              managed=cid.is_dashboard_managed(
                                  cid._tags_from_strings(app.get("tags"))),
                              skipped=skipped)
        if truncated:
            break
        url = body.get("@odata.nextLink")
    return listing(rows, truncated=truncated, skipped=skipped)


def list_azure_identities_sync(get_json, subscription: str) -> dict:
    """Federated credentials on every user-assigned managed identity in the subscription."""
    subscription = (subscription or "").strip()
    if not subscription:
        return listing([], state=cid.STATE_ERROR,
                       detail="No Azure subscription is configured (azure_subscription_id).")
    denied = listing([], state=cid.STATE_NO_PERMISSION,
                     detail="Azure refused the listing. The dashboard's identity needs "
                            "Microsoft.ManagedIdentity/userAssignedIdentities/read and "
                            ".../federatedIdentityCredentials/read on the subscription "
                            "(Reader has both).")
    rows, skipped, truncated, seen = [], [], False, 0
    url = (f"{_ARM}/subscriptions/{subscription}/providers/"
           f"Microsoft.ManagedIdentity/userAssignedIdentities?{_MI_API}")
    while url:
        status, body = get_json(url)
        if status in (401, 403):
            return denied
        if status != 200:
            return listing([], state=cid.STATE_ERROR, detail=f"Azure returned HTTP {status}")
        for identity in body.get("value", []):
            if seen >= MAX_IDENTITIES:
                truncated = True
                break
            seen += 1
            rid = identity.get("id", "")
            status, fics = get_json(f"{_ARM}{rid}/federatedIdentityCredentials?{_MI_API}")
            if status in (401, 403):
                return denied
            if status == 404:
                continue
            if status != 200:
                return listing([], state=cid.STATE_ERROR,
                               detail=f"Azure returned HTTP {status}")
            # ARM nests the FIC fields under "properties" and the name at the top.
            flat = [{**(f.get("properties") or {}), "name": f.get("name", "")}
                    for f in fics.get("value", [])]
            rows += _fic_rows(flat, principal=identity.get("name") or rid,
                              kind="managed_identity",
                              managed=cid.is_dashboard_managed(identity.get("tags") or {}),
                              skipped=skipped)
        if truncated:
            break
        url = body.get("nextLink")
    return listing(rows, truncated=truncated, skipped=skipped)


# ── GCP ──────────────────────────────────────────────────────────────────────
#
# Two gates, both of which a token must pass. A workload identity pool *provider* admits a
# token if its ``attributeCondition`` (CEL) holds; a service account then lets a pool
# principal impersonate it if its IAM policy grants ``roles/iam.workloadIdentityUser`` to a
# member naming that principal. So a provider row says who can get a federated token at all,
# and a service-account row says who can act as that account: the narrower of the two gates.
#
# The CEL reader is deliberately small: conjunctions (``&&``) of ``assertion.<claim> ==
# '<value>'``. Anything else (``||``, ``in``, ``startsWith``, a function) is ``custom``. Only
# impersonation of service accounts in the configured project is read; a pool principal
# granted a role directly on a resource is not.

MAX_ACCOUNTS = 200

_IAM = "https://iam.googleapis.com/v1"
_IMPERSONATION_ROLES = {"roles/iam.workloadIdentityUser",
                        "roles/iam.serviceAccountTokenCreator"}

# The claims that pin a token to an owner or to one repository, per platform. A condition
# on one of the "where" claims (a branch, an environment) narrows a repository to one ref.
_OWNER_CLAIMS = {PLATFORM_GITHUB: {"repository_owner", "repository_owner_id"},
                 PLATFORM_GITLAB: {"namespace_path", "namespace_id"}}
_REPO_CLAIMS = {PLATFORM_GITHUB: {"repository", "repository_id"},
                PLATFORM_GITLAB: {"project_path", "project_id"}}
_WHERE_CLAIMS = {PLATFORM_GITHUB: {"ref", "environment", "job_workflow_ref", "workflow_ref"},
                 PLATFORM_GITLAB: {"ref", "ref_path", "environment"}}


def _claims_breadth(platform: str, pinned: dict) -> str:
    """Breadth of a set of claims each pinned to one exact value."""
    if "sub" in pinned:
        return subject_breadth(platform, pinned["sub"], False)
    names = set(pinned)
    if names & _REPO_CLAIMS[platform]:
        return BREADTH_NARROW if names & _WHERE_CLAIMS[platform] else BREADTH_REPO
    if names & _OWNER_CLAIMS[platform]:
        return BREADTH_OWNER
    return BREADTH_CUSTOM if names else BREADTH_ANY


def condition_breadth(platform: str, condition: str) -> str:
    """Breadth of a provider's ``attributeCondition``; ``any`` when there is none."""
    condition = (condition or "").strip()
    if not condition:
        return BREADTH_ANY
    pinned = {}
    for part in condition.split("&&"):
        m = re.fullmatch(r"\s*\(?\s*assertion\.([a-z_]+)\s*==\s*['\"]([^'\"]*)['\"]\s*\)?\s*",
                         part)
        if not m or "||" in part:
            return BREADTH_CUSTOM
        pinned[m.group(1)] = m.group(2)
    return _claims_breadth(platform, pinned)


def _mapped_claim(mapping: dict, attribute: str) -> str:
    """The assertion claim an attribute is mapped from, or "" if it is not a plain one."""
    m = re.fullmatch(r"\s*assertion\.([a-z_]+)\s*", str((mapping or {}).get(attribute, "")))
    return m.group(1) if m else ""


def member_breadth(platform: str, member: str, pool: str, mapping: dict) -> Optional[str]:
    """Breadth of one IAM member that names a principal of ``pool``; None if it does not."""
    for scheme in ("principalSet://iam.googleapis.com/", "principal://iam.googleapis.com/"):
        if member.startswith(scheme + pool + "/"):
            rest = member[len(scheme + pool + "/"):]
            break
    else:
        return None
    if rest == "*":
        return BREADTH_ANY
    if rest.startswith("subject/"):
        claim = _mapped_claim(mapping, "google.subject")
        return _claims_breadth(platform, {claim: rest[len("subject/"):]}) if claim \
            else BREADTH_CUSTOM
    if rest.startswith("attribute."):
        name, _, value = rest[len("attribute."):].partition("/")
        claim = _mapped_claim(mapping, f"attribute.{name}")
        return _claims_breadth(platform, {claim: value}) if claim else BREADTH_CUSTOM
    return BREADTH_CUSTOM  # group/..., or a form this does not read


def narrowest(*breadths) -> str:
    """The narrower of gates that must all pass. ``custom`` gives way to a known bound,
    except that a known ``any`` beside a ``custom`` stays ``custom``: the custom gate may
    narrow it, and nothing here can say by how much."""
    known = [b for b in breadths if b in BREADTH_ORDER and b != BREADTH_CUSTOM]
    if not known:
        return BREADTH_CUSTOM
    found = max(known, key=BREADTH_ORDER.index)
    return BREADTH_CUSTOM if found == BREADTH_ANY and BREADTH_CUSTOM in breadths else found


def list_gcp_sync(call, project: str) -> dict:
    """Pipeline trusts in ``project``: each GitHub or GitLab pool provider, and each service
    account a principal of one can impersonate. ``call(method, url) -> (status, body)``."""
    project = (project or "").strip()
    if not project:
        return listing([], state=cid.STATE_ERROR,
                       detail="No GCP project is configured (gcp_project_id).")
    denied = listing([], state=cid.STATE_NO_PERMISSION,
                     detail="The GCP identity this dashboard uses cannot read workload "
                            "identity pools and service account policies "
                            "(iam.workloadIdentityPools.list, "
                            "iam.workloadIdentityPoolProviders.list, "
                            "iam.serviceAccounts.list, iam.serviceAccounts.getIamPolicy; "
                            "roles/iam.securityReviewer has them).")

    def get(url):
        status, body = call("GET", url)
        if status in (401, 403):
            raise _Denied()
        if status != 200:
            raise _Failed(status)
        return body

    rows, skipped, providers, truncated = [], [], [], False
    try:
        for pool in _paged(get, f"{_IAM}/projects/{project}/locations/global/"
                                "workloadIdentityPools?pageSize=100", "workloadIdentityPools"):
            pool_name = pool.get("name", "")
            for prov in _paged(get, f"{_IAM}/{pool_name}/providers?pageSize=100", "workloadIdentityPoolProviders"):
                issuer = str((prov.get("oidc") or {}).get("issuerUri") or "")
                platform = platform_for(issuer)
                if not platform:
                    skipped.append(issuer or prov.get("name", ""))
                    continue
                if prov.get("disabled") or pool.get("disabled"):
                    continue  # admits nothing while disabled
                breadth = condition_breadth(platform, prov.get("attributeCondition", ""))
                providers.append({"pool": pool_name, "name": prov.get("name", ""),
                                  "platform": platform, "issuer": issuer,
                                  "mapping": prov.get("attributeMapping") or {},
                                  "breadth": breadth,
                                  "condition": prov.get("attributeCondition", "")})
                rows.append(shape(
                    cloud="gcp", platform=platform, issuer=issuer,
                    principal=prov.get("name", ""), principal_kind="pool_provider",
                    provider=prov.get("name", ""),
                    subjects=[prov["attributeCondition"]] if prov.get("attributeCondition") else [],
                    audiences=list((prov.get("oidc") or {}).get("allowedAudiences") or []),
                    other_claims=[], breadth=breadth, managed=False))
        if providers:
            accounts = []
            for account in _paged(get, f"{_IAM}/projects/{project}/serviceAccounts?pageSize=100",
                                  "accounts"):
                if len(accounts) >= MAX_ACCOUNTS:
                    truncated = True
                    break
                accounts.append(account)
            for account in accounts:
                email = account.get("email", "")
                status, policy = call("POST", f"{_IAM}/projects/{project}/serviceAccounts/"
                                              f"{email}:getIamPolicy")
                if status in (401, 403):
                    raise _Denied()
                if status == 404:
                    continue
                if status != 200:
                    raise _Failed(status)
                rows += _account_rows(email, policy, providers)
    except _Denied:
        return denied
    except _Failed as exc:
        return listing([], state=cid.STATE_ERROR, detail=f"GCP IAM returned HTTP {exc.status}")
    return listing(rows, truncated=truncated, skipped=skipped)


class _Denied(Exception):
    pass


class _Failed(Exception):
    def __init__(self, status):
        super().__init__(status)
        self.status = status


def _paged(get, url: str, field: str):
    token = ""
    while True:
        body = get(url + (f"&pageToken={token}" if token else ""))
        yield from body.get(field, [])
        token = body.get("nextPageToken") or ""
        if not token:
            return


def _account_rows(email: str, policy: dict, providers: list) -> list:
    """One row per provider whose principals may impersonate ``email``."""
    rows = []
    members = [m for b in (policy or {}).get("bindings", [])
               if b.get("role") in _IMPERSONATION_ROLES for m in b.get("members", [])]
    for prov in providers:
        matched = [(m, member_breadth(prov["platform"], m, prov["pool"], prov["mapping"]))
                   for m in members]
        matched = [(m, b) for m, b in matched if b is not None]
        if not matched:
            continue
        rows.append(shape(
            cloud="gcp", platform=prov["platform"], issuer=prov["issuer"], principal=email,
            principal_kind="service_account", provider=prov["name"],
            subjects=[m for m, _b in matched], audiences=[], other_claims=[],
            breadth=widest(narrowest(prov["breadth"], b) for _m, b in matched),
            managed=False))
    return rows
