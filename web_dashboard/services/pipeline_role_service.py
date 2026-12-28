"""Build a narrow trust for one CI/CD pipeline, and take it down again (preview).

The write half of ``/pipeline-trust``. Discovery shows trusts that admit more pipelines than
intended; this builds the one shape that admits exactly one GitHub Actions or GitLab
subject, for one repository and one branch (or, on GitHub, one environment):

* **AWS:** an IAM role whose trust policy accepts that subject, with one managed policy.
* **Azure:** a federated identity credential with that subject, on an existing user-assigned
  managed identity. The pipeline gets whatever the identity's role assignments give it.
* **GCP:** a provider in an existing workload identity pool whose attribute condition pins
  that subject, plus ``roles/iam.workloadIdentityUser`` on an existing service account for
  that one principal.

Design: ``docs/design/identity-and-platform-gaps.md`` §3.4 slice 2.

Rules, each of them a test:

* **Opt-in.** ``pipeline_trust_writes_enabled`` is off by default, separately from the
  preview flag that shows the page.
* **Narrow by construction, and checked.** The subject is assembled from validated parts,
  never from a pattern, under ``StringEquals``; and the finished trust policy is run
  through ``pipeline_trust.trusts_in_policy``, the same test the discovery page uses, and
  refused unless it reads ``narrow``.
* **No silent tenant side effects.** The account's OIDC provider is shared by everything in
  it, so it is used as it is and never created or changed: a missing provider, or one whose
  audience list lacks the platform's audience, is refused with what to do. Nor are an Azure
  identity, a GCP pool or a service account ever created. A role, credential or provider
  name that already exists, or a GCP grant already present, is refused, never adopted.
* **Not without a timer.** A role is refused when the auto-delete timer would stamp nothing
  on it, because a standing trust is the thing this feature exists to avoid. The reaper
  tears it down through :func:`start_decommission`, the same path as the Delete button.
* **Only ours is deleted.** Teardown reads the role's tags first and refuses a role that
  does not carry this row's id, so a recycled name cannot make it delete someone else's.
  A federated credential has no tags, so it must still hold this row's issuer and subject;
  a GCP provider must carry this row's id in its description, and only the one principal
  this row granted is removed from the service account.
* **No admin-equivalent policy.** ``AdministratorAccess`` and ``IAMFullAccess`` are refused:
  a pipeline holding either can grant itself anything, which defeats a narrow trust.
"""
import json
import logging
import re
from typing import Optional

from sqlalchemy.orm import Session

from ..database import PipelineRole
from ..utils.clock import utcnow
from . import pipeline_trust as pt

logger = logging.getLogger(__name__)

JOB_TYPE = "pipeline_role"
INVENTORY_KIND = "pipelinerole"
VALID_ACTIONS = ("create", "destroy")

# The issuer each platform's provider must have, and the audience its tokens carry by
# default: GitHub's aws-actions/configure-aws-credentials asks for sts.amazonaws.com, and
# GitLab's documented id_tokens example uses the instance URL.
_PLATFORMS = {
    pt.PLATFORM_GITHUB: {"issuer": "token.actions.githubusercontent.com",
                         "audience": "sts.amazonaws.com"},
    pt.PLATFORM_GITLAB: {"issuer": "gitlab.com", "audience": "https://gitlab.com"},
}
# GitLab's subject has no environment part; an environment there is a separate claim, which
# IAM does not offer as a condition key. So GitLab is branch-only.
_REF_KINDS = {pt.PLATFORM_GITHUB: ("branch", "environment"),
              pt.PLATFORM_GITLAB: ("branch",)}

_NAME_PART = r"[A-Za-z0-9_.-]+"
_GITHUB_REPO = re.compile(rf"{_NAME_PART}/{_NAME_PART}")
_GITLAB_PROJECT = re.compile(rf"{_NAME_PART}(/{_NAME_PART})+")
_BRANCH = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_./-]*")
_ENVIRONMENT = re.compile(r"[A-Za-z0-9_.-]+")
_POLICY_ARN = re.compile(r"arn:aws[a-z-]*:iam::(aws|\d{12}):policy/[A-Za-z0-9+=,.@_/-]+")
_REFUSED_POLICIES = ("AdministratorAccess", "IAMFullAccess")

CLOUDS = ("aws", "azure", "gcp")

# The issuer URL Azure and GCP name (AWS names the provider by host, above), and the audience
# Azure requires on the token: the one value Entra ID accepts for a federated credential.
_ISSUER_URLS = {pt.PLATFORM_GITHUB: "https://token.actions.githubusercontent.com",
                pt.PLATFORM_GITLAB: "https://gitlab.com"}
AZURE_AUDIENCE = "api://AzureADTokenExchange"
_MI_API = "api-version=2023-01-31"
_ARM = "https://management.azure.com"
_IAM = "https://iam.googleapis.com/v1"
_GCP_ROLE = "roles/iam.workloadIdentityUser"

_RESOURCE_GROUP = re.compile(r"[-\w.()]{0,89}[-\w()]")
_AZURE_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{2,127}")
_SERVICE_ACCOUNT = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]"
                              r"\.iam\.gserviceaccount\.com")
_POOL_ID = re.compile(r"[a-z0-9][a-z0-9-]{2,30}[a-z0-9]")
# google.subject is capped at 127 bytes; a longer one is refused by GCP at token exchange.
_GCP_SUBJECT_MAX = 127

# A pipeline's session. One hour is the IAM default and the longest a CI job should hold.
MAX_SESSION_SECONDS = 3600

# The tag that proves a role is this row's. Teardown refuses a role without it.
ROW_TAG = "dashboard-pipeline-role"


class PipelineRoleError(Exception):
    """A refusal or failure, with a message an operator can act on."""


def _cfg_bool(key: str, default: bool = False) -> bool:
    from . import config_service
    return config_service.get_bool(key, default)


def writes_enabled() -> bool:
    return _cfg_bool("pipeline_trust_writes_enabled", False)


# ── pure: validation and the trust policy ────────────────────────────────────

def subject_for(platform: str, repository: str, ref_kind: str, ref_name: str) -> str:
    """The one ``sub`` value the role will accept, or a :class:`PipelineRoleError`."""
    platform = (platform or "").strip().lower()
    repository = (repository or "").strip()
    ref_kind = (ref_kind or "").strip().lower()
    ref_name = (ref_name or "").strip()
    if platform not in _PLATFORMS:
        raise PipelineRoleError("platform must be github or gitlab")
    if ref_kind not in _REF_KINDS[platform]:
        raise PipelineRoleError(
            f"{platform} supports {' or '.join(_REF_KINDS[platform])} here, not {ref_kind!r}"
            + (" (a GitLab environment is not part of its subject)"
               if platform == pt.PLATFORM_GITLAB and ref_kind == "environment" else ""))
    shape = _GITHUB_REPO if platform == pt.PLATFORM_GITHUB else _GITLAB_PROJECT
    if not shape.fullmatch(repository):
        raise PipelineRoleError(
            "the repository must be owner/name" if platform == pt.PLATFORM_GITHUB
            else "the project must be group/[subgroup/...]/name")
    pattern = _BRANCH if ref_kind == "branch" else _ENVIRONMENT
    if not pattern.fullmatch(ref_name) or ".." in ref_name or ref_name.endswith("/"):
        raise PipelineRoleError(f"{ref_name!r} is not a {ref_kind} name this accepts "
                                "(letters, digits, . _ - and, for a branch, /)")
    if platform == pt.PLATFORM_GITHUB:
        ref = (f"ref:refs/heads/{ref_name}" if ref_kind == "branch"
               else f"environment:{ref_name}")
        return f"repo:{repository}:{ref}"
    return f"project_path:{repository}:ref_type:branch:ref:{ref_name}"


def check_policy_arn(policy_arn: str) -> str:
    arn = (policy_arn or "").strip()
    if not _POLICY_ARN.fullmatch(arn):
        raise PipelineRoleError(
            "the policy must be a managed policy ARN, such as "
            "arn:aws:iam::aws:policy/ReadOnlyAccess or arn:aws:iam::<account>:policy/<name>")
    if arn.rsplit("/", 1)[-1] in _REFUSED_POLICIES:
        raise PipelineRoleError(
            f"{arn.rsplit('/', 1)[-1]} is refused: a pipeline holding it can grant itself "
            "anything, which undoes the narrow trust. Attach a policy scoped to the job.")
    return arn


def trust_policy(platform: str, provider_arn: str, subject: str) -> dict:
    """The role's trust policy: one provider, one exact subject, the platform's audience."""
    issuer = _PLATFORMS[platform]["issuer"]
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": provider_arn},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {
                f"{issuer}:sub": subject,
                f"{issuer}:aud": _PLATFORMS[platform]["audience"],
            }},
        }],
    }


def assert_narrow(platform: str, provider_arn: str, policy: dict) -> None:
    """Refuse unless the discovery page would call this trust ``narrow``."""
    providers = {provider_arn: {"issuer": _PLATFORMS[platform]["issuer"],
                                "platform": platform, "audiences": []}}
    trusts = pt.trusts_in_policy(policy, providers)
    if len(trusts) != 1 or trusts[0]["breadth"] != pt.BREADTH_NARROW:
        raise PipelineRoleError("the trust policy did not read as narrow; nothing was created")


def role_name_for(repository: str, row_id: str) -> str:
    """``ci-<repository>-<8 of the row id>``, in IAM's character set and 64 characters."""
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", repository).strip("-")
    suffix = f"-{row_id[:8]}"
    return ("ci-" + slug)[:64 - len(suffix)] + suffix


def name_for(cloud: str, repository: str, row_id: str) -> str:
    """The name of what is built, in each cloud's character set: an IAM role (64), a
    federated credential (letters, digits, - and _; kept to 64), or a pool provider id
    (4-32 of a-z, 0-9 and -)."""
    suffix = f"-{row_id[:8].lower()}"
    if cloud == "azure":
        slug = re.sub(r"[^A-Za-z0-9_-]+", "-", repository).strip("-")
        return ("ci-" + slug)[:64 - len(suffix)].rstrip("-_") + suffix
    if cloud == "gcp":
        slug = re.sub(r"[^a-z0-9-]+", "-", repository.lower()).strip("-")
        return ("ci-" + slug)[:32 - len(suffix)].rstrip("-") + suffix
    return role_name_for(repository, row_id)


def check_azure_target(resource_group: str, identity: str) -> str:
    """``<resource group>/<identity>``, validated."""
    rg, name = (resource_group or "").strip(), (identity or "").strip()
    if not _RESOURCE_GROUP.fullmatch(rg):
        raise PipelineRoleError("the resource group must be 1-90 letters, digits, - _ . ( ), "
                                "not ending in a period")
    if not _AZURE_IDENTITY.fullmatch(name):
        raise PipelineRoleError("the managed identity name must be 3-128 letters, digits, "
                                "- and _, starting with a letter or digit")
    return f"{rg}/{name}"


def check_gcp_target(service_account: str, pool: str, subject: str) -> tuple:
    """``(service account email, pool id)``, validated, with the subject's length checked."""
    email, pool = (service_account or "").strip().lower(), (pool or "").strip()
    if not _SERVICE_ACCOUNT.fullmatch(email):
        raise PipelineRoleError("the service account must be a user-managed one, "
                                "<name>@<project>.iam.gserviceaccount.com")
    if not _POOL_ID.fullmatch(pool) or pool.startswith("gcp-"):
        raise PipelineRoleError("the pool must be a workload identity pool id: 4-32 of "
                                "a-z, 0-9 and -, not starting with gcp-")
    if len(subject.encode()) > _GCP_SUBJECT_MAX:
        raise PipelineRoleError(f"the subject {subject!r} is longer than the "
                                f"{_GCP_SUBJECT_MAX} bytes GCP allows for google.subject; "
                                "use a shorter branch or environment name")
    return email, pool


def azure_credential_body(platform: str, subject: str) -> dict:
    """The ARM body of the federated credential: one issuer, one exact subject."""
    return {"properties": {"issuer": _ISSUER_URLS[platform], "subject": subject,
                           "audiences": [AZURE_AUDIENCE]}}


def assert_narrow_azure(body: dict) -> None:
    trust = pt.fic_trust(body["properties"])
    if trust is None or trust["breadth"] != pt.BREADTH_NARROW:
        raise PipelineRoleError("the federated credential did not read as narrow; "
                                "nothing was created")


def gcp_provider_body(platform: str, subject: str, row_id: str) -> dict:
    """The pool provider: its condition pins the one subject, and its description names
    the row, which teardown checks before deleting it."""
    return {"displayName": "CI " + subject.split(":")[1][-29:],
            "description": f"{ROW_TAG} {row_id}: built by the dashboard for {subject}"[:256],
            "attributeMapping": {"google.subject": "assertion.sub"},
            "attributeCondition": f"assertion.sub == '{subject}'",
            "oidc": {"issuerUri": _ISSUER_URLS[platform]}}


def gcp_member(pool_name: str, subject: str) -> str:
    """The one principal granted on the service account: the pool's subject, exactly."""
    return f"principal://iam.googleapis.com/{pool_name}/subject/{subject}"


def assert_narrow_gcp(platform: str, provider: dict, pool_name: str, member: str) -> None:
    gates = (pt.condition_breadth(platform, provider["attributeCondition"]),
             pt.member_breadth(platform, member, pool_name, provider["attributeMapping"]))
    if any(g != pt.BREADTH_NARROW for g in gates):
        raise PipelineRoleError("the provider or the grant did not read as narrow; "
                                "nothing was created")


# ── rows ─────────────────────────────────────────────────────────────────────

def job_ids(row: PipelineRole) -> list:
    try:
        return json.loads(row.job_ids or "[]")
    except ValueError:
        return []


def list_rows(db: Session) -> list:
    return (db.query(PipelineRole).filter(PipelineRole.status != "deleted")
            .order_by(PipelineRole.created_at.desc()).all())


def get_row(db: Session, row_id: str) -> Optional[PipelineRole]:
    return db.query(PipelineRole).filter(PipelineRole.id == row_id).first()


def describe(row: PipelineRole) -> dict:
    return {"id": row.id, "cloud": row.cloud, "platform": row.platform,
            "repository": row.repository, "ref_kind": row.ref_kind, "ref_name": row.ref_name,
            "subject": row.subject, "policy_arn": row.policy_arn or "",
            "target": row.target or "", "pool": row.pool or "", "role_name": row.role_name,
            "role_arn": row.role_arn or "", "status": row.status,
            "error_message": row.error_message or "",
            "created_by": row.created_by or "",
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            "job_ids": job_ids(row)}


def register(db: Session, *, platform: str, repository: str, ref_kind: str, ref_name: str,
             created_by: str, cloud: str = "aws", policy_arn: str = "",
             resource_group: str = "", identity: str = "", service_account: str = "",
             pool: str = "") -> dict:
    """Validate, record and enqueue one trust. Refuses rather than half-creates."""
    if not writes_enabled():
        raise PipelineRoleError("creating roles is off: turn on pipeline_trust_writes_enabled "
                                "in Settings → CI/CD workload identity")
    if cloud not in CLOUDS:
        raise PipelineRoleError(f"cloud must be one of {', '.join(CLOUDS)}")
    subject = subject_for(platform, repository, ref_kind, ref_name)
    arn, target, pool_id = "", None, None
    if cloud == "aws":
        arn = check_policy_arn(policy_arn)
    elif cloud == "azure":
        target = check_azure_target(resource_group, identity)
    else:
        target, pool_id = check_gcp_target(service_account, pool, subject)
    from . import expiry_policy
    expires_at = expiry_policy.default_expiry_for_kind(INVENTORY_KIND)
    if expires_at is None:
        raise PipelineRoleError(
            "this instance would stamp no auto-delete timer on the role, so nothing here "
            "would ever take it down. Turn on resource_expiry_enabled with a non-zero "
            "resource_expiry_default_hours first.")
    row = PipelineRole(cloud=cloud, platform=platform.strip().lower(),
                       repository=repository.strip(), ref_kind=ref_kind.strip().lower(),
                       ref_name=ref_name.strip(), subject=subject, policy_arn=arn,
                       target=target, pool=pool_id,
                       role_name="", status="creating", created_by=created_by,
                       expires_at=expires_at)
    db.add(row)
    db.flush()
    row.role_name = name_for(cloud, row.repository, row.id)
    return _enqueue(db, row, "create", created_by)


def start_decommission(db: Session, *, row_id: str, created_by: str) -> dict:
    """Enqueue teardown. Also the reaper's entry point (``expiry_reaper._reap_row``)."""
    row = get_row(db, row_id)
    if row is None:
        raise PipelineRoleError(f"pipeline role {row_id} not found")
    if row.status in ("creating", "deleting", "deleted"):
        raise PipelineRoleError(f"{row.role_name or row_id} is {row.status}")
    row.status = "deleting"
    return _enqueue(db, row, "destroy", created_by)


def _enqueue(db: Session, row: PipelineRole, action: str, created_by: str) -> dict:
    from . import job_service
    job = job_service.create_job(db, JOB_TYPE, created_by, workgroup=row.workgroup,
                                 metadata={"row_id": row.id, "action": action})
    row.job_ids = json.dumps(job_ids(row) + [job.id])
    row.updated_at = utcnow()
    db.commit()
    return {"id": row.id, "job_id": job.id, "action": action}


# ── the IAM calls (blocking; run in AWS's pool) ──────────────────────────────

def _code(exc) -> str:
    response = getattr(exc, "response", None)
    return response.get("Error", {}).get("Code", "") if isinstance(response, dict) else ""


def _provider(client, platform: str) -> str:
    """The account's provider for ``platform``, used as it is. Refuses if absent or if its
    audience list lacks the platform's audience: both are account-wide changes to make in
    IAM, not here."""
    want = _PLATFORMS[platform]
    for entry in client.list_open_id_connect_providers().get("OpenIDConnectProviderList", []):
        arn = entry.get("Arn", "")
        if pt._issuer_from_arn(arn) != want["issuer"]:
            continue
        audiences = client.get_open_id_connect_provider(
            OpenIDConnectProviderArn=arn).get("ClientIDList") or []
        if want["audience"] not in audiences:
            raise PipelineRoleError(
                f"the account's {want['issuer']} provider does not list the audience "
                f"{want['audience']} (it lists {', '.join(audiences) or 'none'}). Add it in "
                "IAM; this dashboard does not change a provider the whole account shares.")
        return arn
    raise PipelineRoleError(
        f"this account has no IAM OIDC provider for {want['issuer']}. Create it once in "
        "IAM (Identity providers → Add provider → OpenID Connect); this dashboard does not, "
        "because every role in the account shares it.")


def create_sync(client, row: PipelineRole) -> dict:
    """Create the role and attach its policy. Rolls the role back if the attach fails."""
    from . import unmanaged_vms
    provider_arn = _provider(client, row.platform)
    policy = trust_policy(row.platform, provider_arn, row.subject)
    assert_narrow(row.platform, provider_arn, policy)
    key, value = unmanaged_vms.MANAGED_TAGS[0]
    try:
        out = client.create_role(
            RoleName=row.role_name, AssumeRolePolicyDocument=json.dumps(policy),
            Description=f"CI/CD role for {row.subject}, built by the dashboard"[:1000],
            MaxSessionDuration=MAX_SESSION_SECONDS,
            Tags=[{"Key": key, "Value": value}, {"Key": ROW_TAG, "Value": row.id}])
    except Exception as exc:  # noqa: BLE001 - botocore's ClientError, read by its code
        if _code(exc) == "EntityAlreadyExists":
            raise PipelineRoleError(f"a role named {row.role_name} already exists; it was "
                                    "left alone rather than adopted") from None
        raise
    try:
        client.attach_role_policy(RoleName=row.role_name, PolicyArn=row.policy_arn)
    except Exception:
        logger.warning("pipeline-role: attach failed for %s; removing the role",
                       row.role_name)
        client.delete_role(RoleName=row.role_name)
        raise
    return {"role_arn": out["Role"]["Arn"], "provider_arn": provider_arn}


def destroy_sync(client, row: PipelineRole) -> str:
    """Delete the role if, and only if, it carries this row's tag. Returns what happened."""
    try:
        tags = client.list_role_tags(RoleName=row.role_name).get("Tags", [])
    except Exception as exc:  # noqa: BLE001 - botocore's ClientError, read by its code
        if _code(exc) == "NoSuchEntity":
            return "the role was already gone"
        raise
    if {"Key": ROW_TAG, "Value": row.id} not in tags:
        raise PipelineRoleError(f"{row.role_name} does not carry this row's {ROW_TAG} tag, "
                                "so it was left alone")
    for page in client.get_paginator("list_attached_role_policies").paginate(
            RoleName=row.role_name):
        for attached in page.get("AttachedPolicies", []):
            client.detach_role_policy(RoleName=row.role_name,
                                      PolicyArn=attached["PolicyArn"])
    for page in client.get_paginator("list_role_policies").paginate(RoleName=row.role_name):
        for name in page.get("PolicyNames", []):
            client.delete_role_policy(RoleName=row.role_name, PolicyName=name)
    for page in client.get_paginator("list_instance_profiles_for_role").paginate(
            RoleName=row.role_name):
        for profile in page.get("InstanceProfiles", []):
            client.remove_role_from_instance_profile(
                InstanceProfileName=profile["InstanceProfileName"], RoleName=row.role_name)
    client.delete_role(RoleName=row.role_name)
    return "the role was deleted"


# ── Azure: a federated credential on a managed identity (blocking) ───────────
#
# ``call(method, url, body=None) -> (status, json)`` over an ARM token; the caller supplies
# it (``azure_service.arm_call``) so these stay testable without Azure.

def _http_error(what: str, status: int, body) -> PipelineRoleError:
    detail = ""
    if isinstance(body, dict):
        err = body.get("error")
        detail = (err.get("message") if isinstance(err, dict) else "") or ""
    return PipelineRoleError(f"{what} returned HTTP {status}" + (f": {detail}" if detail else ""))


def _azure_urls(subscription: str, row: PipelineRole) -> tuple:
    if not (subscription or "").strip():
        raise PipelineRoleError("no Azure subscription is configured (azure_subscription_id)")
    rg, name = (row.target or "/").split("/", 1)
    identity = (f"{_ARM}/subscriptions/{subscription.strip()}/resourceGroups/{rg}/providers/"
                f"Microsoft.ManagedIdentity/userAssignedIdentities/{name}")
    return identity, f"{identity}/federatedIdentityCredentials/{row.role_name}"


def create_azure_sync(call, subscription: str, row: PipelineRole) -> dict:
    """Add the credential. Refuses a missing identity and an existing credential name."""
    identity, fic = _azure_urls(subscription, row)
    body = azure_credential_body(row.platform, row.subject)
    assert_narrow_azure(body)
    status, got = call("GET", f"{identity}?{_MI_API}")
    if status == 404:
        raise PipelineRoleError(f"the managed identity {row.target} does not exist in the "
                                "configured subscription; this dashboard does not create one")
    if status != 200:
        raise _http_error("reading the managed identity", status, got)
    status, got = call("GET", f"{fic}?{_MI_API}")
    if status == 200:
        raise PipelineRoleError(f"a federated credential named {row.role_name} already exists "
                                f"on {row.target}; it was left alone rather than adopted")
    if status != 404:
        raise _http_error("reading the federated credential", status, got)
    status, got = call("PUT", f"{fic}?{_MI_API}", body)
    if status not in (200, 201):
        raise _http_error("creating the federated credential", status, got)
    return {"role_arn": (got or {}).get("id") or fic[len(_ARM):],
            "provider_arn": _ISSUER_URLS[row.platform]}


def destroy_azure_sync(call, subscription: str, row: PipelineRole) -> str:
    """Delete the credential if it still holds this row's issuer and subject."""
    if not row.role_arn:
        # The create failed before PUT succeeded, so the name may be someone else's.
        return "nothing had been created"
    _identity, fic = _azure_urls(subscription, row)
    status, got = call("GET", f"{fic}?{_MI_API}")
    if status == 404:
        return "the federated credential was already gone"
    if status != 200:
        raise _http_error("reading the federated credential", status, got)
    props = (got or {}).get("properties") or {}
    if (props.get("issuer"), props.get("subject")) != (_ISSUER_URLS[row.platform], row.subject):
        raise PipelineRoleError(f"{row.role_name} on {row.target} no longer holds this row's "
                                "issuer and subject, so it was left alone")
    status, got = call("DELETE", f"{fic}?{_MI_API}")
    if status not in (200, 204, 404):
        raise _http_error("deleting the federated credential", status, got)
    return "the federated credential was deleted"


# ── GCP: a pool provider plus one service account grant (blocking) ───────────
#
# ``call(method, url, body=None) -> (status, json)`` over the dashboard's GCP session
# (``gcp_service.iam_call``). The grant names the pool's subject exactly, so it is narrow
# whichever provider in the pool minted the token; the provider's own condition is the
# second gate.

def _sa_url(email: str) -> str:
    return f"{_IAM}/projects/-/serviceAccounts/{email}"


def _get_sa_policy(call, email: str) -> dict:
    status, policy = call("POST", f"{_sa_url(email)}:getIamPolicy",
                          {"options": {"requestedPolicyVersion": 3}})
    if status == 404:
        raise PipelineRoleError(f"the service account {email} does not exist; this dashboard "
                                "does not create one")
    if status != 200:
        raise _http_error("reading the service account's IAM policy", status, policy)
    return policy or {}


def _granted(policy: dict, member: str) -> bool:
    return any(b.get("role") == _GCP_ROLE and member in (b.get("members") or [])
               for b in policy.get("bindings") or [])


def _set_sa_policy(call, email: str, policy: dict) -> None:
    status, got = call("POST", f"{_sa_url(email)}:setIamPolicy", {"policy": policy})
    if status != 200:
        raise _http_error("updating the service account's IAM policy", status, got)


def _pool_name(call, project: str, pool: str) -> str:
    """The pool's full name (with the project number the member needs). Refuses a missing
    or deleted pool."""
    status, got = call("GET", f"{_IAM}/projects/{project}/locations/global/"
                              f"workloadIdentityPools/{pool}")
    if status == 404 or (status == 200 and (got or {}).get("state") == "DELETED"):
        raise PipelineRoleError(f"the workload identity pool {pool} does not exist in "
                                f"{project}; this dashboard does not create one")
    if status != 200:
        raise _http_error("reading the workload identity pool", status, got)
    if got.get("disabled"):
        raise PipelineRoleError(f"the workload identity pool {pool} is disabled")
    return got["name"]


def create_gcp_sync(call, project: str, row: PipelineRole) -> dict:
    """Create the provider, then grant the one principal. Removes the provider if the grant
    fails; refuses a grant that is already there, which would otherwise be removed later."""
    if not (project or "").strip():
        raise PipelineRoleError("no GCP project is configured (gcp_project_id)")
    pool_name = _pool_name(call, project.strip(), row.pool)
    provider = gcp_provider_body(row.platform, row.subject, row.id)
    member = gcp_member(pool_name, row.subject)
    assert_narrow_gcp(row.platform, provider, pool_name, member)
    policy = _get_sa_policy(call, row.target)
    if _granted(policy, member):
        raise PipelineRoleError(f"{row.target} already grants {_GCP_ROLE} to {member}; it "
                                "was left alone rather than adopted")
    status, got = call("POST", f"{_IAM}/{pool_name}/providers?workloadIdentityPoolProviderId="
                               f"{row.role_name}", provider)
    if status == 409:
        raise PipelineRoleError(f"a provider {row.role_name} already exists in {row.pool} "
                                "(or was deleted in the last 30 days); it was left alone")
    if status != 200:
        raise _http_error("creating the pool provider", status, got)
    provider_name = f"{pool_name}/providers/{row.role_name}"
    try:
        for binding in policy.setdefault("bindings", []):
            if binding.get("role") == _GCP_ROLE and not binding.get("condition"):
                binding.setdefault("members", []).append(member)
                break
        else:
            policy["bindings"].append({"role": _GCP_ROLE, "members": [member]})
        _set_sa_policy(call, row.target, policy)
    except Exception:
        logger.warning("pipeline-role: grant failed for %s; removing provider %s",
                       row.target, provider_name)
        call("DELETE", f"{_IAM}/{provider_name}")
        raise
    return {"role_arn": provider_name, "provider_arn": _ISSUER_URLS[row.platform]}


def destroy_gcp_sync(call, project: str, row: PipelineRole) -> str:
    """Remove this row's principal from the service account, then delete the provider if it
    carries this row's id. A provider without it is left alone, and so is its grant."""
    if not row.role_arn:
        # Created nothing: the create failed before the provider existed.
        return "nothing had been created"
    status, got = call("GET", f"{_IAM}/{row.role_arn}")
    provider_gone = status == 404 or (status == 200 and (got or {}).get("state") == "DELETED")
    if status not in (200, 404):
        raise _http_error("reading the pool provider", status, got)
    if not provider_gone and row.id not in str((got or {}).get("description") or ""):
        raise PipelineRoleError(f"{row.role_arn} does not carry this row's id, so it and "
                                "its grant were left alone")
    member = gcp_member(row.role_arn.split("/providers/")[0], row.subject)
    try:
        policy = _get_sa_policy(call, row.target)
    except PipelineRoleError as exc:
        if "does not exist" not in str(exc):
            raise
        policy = None  # the account is gone, and its grants with it
    if policy is not None and _granted(policy, member):
        kept = []
        for binding in policy.get("bindings") or []:
            if binding.get("role") == _GCP_ROLE:
                binding["members"] = [m for m in binding.get("members") or [] if m != member]
                if not binding["members"]:
                    continue
            kept.append(binding)
        policy["bindings"] = kept
        _set_sa_policy(call, row.target, policy)
    if provider_gone:
        return "the grant was removed; the provider was already gone"
    status, got = call("DELETE", f"{_IAM}/{row.role_arn}")
    if status not in (200, 404):
        raise _http_error("deleting the pool provider", status, got)
    return "the grant was removed and the provider deleted"


# ── the worker ───────────────────────────────────────────────────────────────

async def run(db: Session, *, row_id: str, job_id: str, action: str) -> None:
    """Worker entry point for ``pipeline_role``."""
    from . import job_service
    if action not in VALID_ACTIONS:
        raise PipelineRoleError(f"unknown action {action!r}")
    row = get_row(db, row_id)
    if row is None:
        logger.warning("pipeline-role: row %s vanished before the %s", row_id, action)
        return
    job_service.set_running(db, job_id)
    try:
        if action == "create":
            out = await _dispatch(row, create_sync, create_azure_sync, create_gcp_sync)
            row.role_arn, row.provider_arn = out["role_arn"], out["provider_arn"]
            row.status, row.error_message = "active", None
            result = {"id": row.id, "role_arn": row.role_arn}
        else:
            note = await _dispatch(row, destroy_sync, destroy_azure_sync, destroy_gcp_sync)
            row.status, row.error_message, row.expires_at = "deleted", None, None
            result = {"id": row.id, "note": note}
        row.updated_at = utcnow()
        db.commit()
        job_service.set_completed(db, job_id, result=result)
    except Exception as exc:  # noqa: BLE001 - recorded on the row and the job, then logged
        # The message only, never a traceback: it reaches a browser through the row.
        row.error_message = str(exc)[:2000]
        row.status = "failed"
        row.updated_at = utcnow()
        db.commit()
        logger.error("pipeline-role: %s failed for %s: %s", action, row_id, exc)
        job_service.set_failed(db, job_id, str(exc))


async def _dispatch(row: PipelineRole, aws_fn, azure_fn, gcp_fn):
    """Run the blocking call for the row's cloud in that cloud's thread pool."""
    if row.cloud == "azure":
        from . import azure_service
        return await azure_service.arm_call(azure_fn, row)
    if row.cloud == "gcp":
        from . import gcp_service
        return await gcp_service.iam_call(gcp_fn, row)
    from . import aws_service
    return await aws_service._to_thread(aws_fn, aws_service.aws_client("iam"), row)
