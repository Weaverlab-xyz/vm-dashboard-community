"""Secrets kept in the clouds' own secret stores: what a row is, and what it may say.

The Cloud credentials page lists the *credentials* each cloud holds
(``cloud_identity_discovery``). This lists the *secrets* each cloud's secret store keeps:
AWS Secrets Manager, Azure Key Vault and GCP Secret Manager. Design:
``docs/design/identity-and-platform-gaps.md`` §3.7.

Pure policy for the row shape and the age buckets, with no SDK and no clock of its own, then
one listing per cloud, which are the only parts that talk to one. Three rules carry over from
``cloud_identity_discovery`` and one is new:

* **Names and dates, never a value.** :data:`ROW_KEYS` is a closed allowlist and
  :func:`shape` copies only those fields. Each listing calls a metadata endpoint and
  nothing else: ``ListSecrets`` on AWS, ``GET {vault}/secrets`` on Key Vault (which returns
  ids and attributes, never a value), ``secrets.list`` and ``versions.list`` on GCP (never
  ``versions:access``). ``tests/test_cloud_secret_discovery.py`` hands each one a client
  that fails on any other call or URL, so reaching for a value cannot pass the tests.
* **No action path.** Nothing here, or in the route that calls it, rotates, deletes,
  restores or changes a secret or its policy.
* **No data, no permission and a provider error are three different answers**, the three
  states :func:`cloud_identity_discovery.listing` uses.
* **Age is from the last change.** A secret rotated last week is fresh however long ago it
  was created, so the clock is ``last_rotated``, else ``last_changed``, else ``created``.
"""
import re
from datetime import datetime
from typing import Optional

from . import cloud_identity_discovery as cid

# What a row may contain. Closed on purpose; see the module docstring.
ROW_KEYS = ("cloud", "location", "name", "secret_id", "created", "last_changed",
            "last_rotated", "last_accessed", "rotation", "rotation_days", "age_days",
            "risk", "managed", "public")

STATE_OK = cid.STATE_OK
STATE_NO_PERMISSION = cid.STATE_NO_PERMISSION
STATE_ERROR = cid.STATE_ERROR

AGING_DAYS = cid.AGING_DAYS
OLD_DAYS = cid.OLD_DAYS
# Secrets examined per listing. ListSecrets returns 100 a page, so this is ten calls.
MAX_SECRETS = 1000

_RISK_ORDER = {"unused": 0, "old": 1, "aging": 2, "ok": 3, "disabled": 4, "deleting": 5}


def changed_at(created, last_changed, last_rotated):
    """The moment the value last changed, as well as the cloud can say."""
    return last_rotated or last_changed or created


def risk(age: Optional[int], *, accessed: bool, idle_days: Optional[int],
         access_known: bool, deleting: bool, created_age: Optional[int] = None,
         disabled: bool = False) -> str:
    """One word per secret, worst first.

    ``deleting``: scheduled for deletion, so no longer a live secret; ``disabled``: the
    store will not serve it (Key Vault's ``enabled: false``, a GCP secret with no enabled
    version). ``unused``: the cloud
    tracks access and nothing has read it in :data:`AGING_DAYS` (a secret younger than that
    is never called unused). ``old`` and ``aging``: the value has not changed in a year, or
    in 90 days. ``access_known`` is False where a cloud's listing reports no last access;
    those secrets are judged on age alone."""
    if deleting:
        return "deleting"
    if disabled:
        return "disabled"
    if access_known and (created_age is None or created_age >= AGING_DAYS):
        if not accessed or (idle_days is not None and idle_days >= AGING_DAYS):
            return "unused"
    if age is not None and age >= OLD_DAYS:
        return "old"
    if age is not None and age >= AGING_DAYS:
        return "aging"
    return "ok"


def shape(*, cloud: str, location: str, name: str, secret_id: str, created,
          last_changed=None, last_rotated=None, last_accessed=None,
          access_known: bool = False, rotation: str = "n/a",
          rotation_days: Optional[int] = None, deleting: bool = False,
          disabled: bool = False, tags: Optional[dict] = None,
          public: Optional[str] = None, now: datetime) -> dict:
    """One row, built only from allowlisted fields."""
    age = cid.age_days(changed_at(created, last_changed, last_rotated), now)
    row = {
        "cloud": cloud,
        "location": location,
        "name": name,
        "secret_id": secret_id,
        "created": cid._iso(created),
        "last_changed": cid._iso(last_changed),
        "last_rotated": cid._iso(last_rotated),
        "last_accessed": cid._iso(last_accessed),
        "rotation": rotation,
        "rotation_days": rotation_days,
        "age_days": age,
        "risk": risk(age, accessed=last_accessed is not None,
                     idle_days=cid.age_days(last_accessed, now), access_known=access_known,
                     deleting=deleting, created_age=cid.age_days(created, now),
                     disabled=disabled),
        "managed": cid.is_dashboard_managed(tags or {}),
        "public": public,
    }
    return {k: row[k] for k in ROW_KEYS}


def listing(rows: list, *, state: str = STATE_OK, detail: str = "",
            truncated: bool = False) -> dict:
    """The response body. ``rows`` empty with ``state`` ``ok`` genuinely means none found."""
    ordered = sorted(rows, key=lambda r: (_RISK_ORDER.get(r["risk"], 9),
                                          -(r["age_days"] or 0), r["name"]))
    return {"secrets": ordered, "count": len(ordered), "state": state,
            "detail": detail, "truncated": truncated, "findings": findings(ordered)}


# ── Findings ─────────────────────────────────────────────────────────────────
#
# Three questions an evaluator asks of a secret store, answered from the rows alone. A
# finding counts live secrets only: one scheduled for deletion or disabled is not a risk
# any more. "Readable by anyone" is only ever said from a policy that was read; a secret
# whose policy was not read (``public`` None) is never counted as safe or unsafe.

FINDINGS = (
    ("unrotated", "Value unchanged for a year or more",
     lambda r: r["age_days"] is not None and r["age_days"] >= OLD_DAYS),
    ("rotation_off", "Rotation is off",
     lambda r: r["rotation"] == "off"),
    ("public", "Readable by anyone",
     lambda r: r["public"] == "yes"),
    ("public_check", "Open to anyone under a condition: check by hand",
     lambda r: r["public"] == "check"),
)
_EXAMPLES = 5


def findings(rows: list) -> list:
    """``[{id, label, count, examples}]`` for each finding with at least one secret."""
    live = [r for r in rows if r["risk"] not in ("deleting", "disabled")]
    out = []
    for fid, label, test in FINDINGS:
        hit = [r for r in live if test(r)]
        if hit:
            out.append({"id": fid, "label": label, "count": len(hit),
                        "examples": [f"{r['location']}/{r['name']}" for r in hit[:_EXAMPLES]]})
    return out


# ── Readable by anyone ───────────────────────────────────────────────────────

_VALUE_ACTION = "secretsmanager:getsecretvalue"
# Roles on a GCP secret that let the member read its value.
GCP_VALUE_ROLES = frozenset({"roles/secretmanager.secretaccessor", "roles/secretmanager.admin",
                             "roles/owner", "roles/editor"})
GCP_PUBLIC_MEMBERS = frozenset({"allusers", "allauthenticatedusers"})


def _as_list(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _wildcard_principal(principal) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        return any(p == "*" for p in _as_list(principal.get("AWS")))
    return False


def aws_policy_public(policy) -> str:
    """``yes`` / ``check`` / ``no`` for a Secrets Manager resource policy (a JSON string,
    a dict, or empty). ``yes``: an Allow to any principal that covers GetSecretValue, with
    no condition. ``check``: the same with a condition, or with ``NotPrincipal`` (everyone
    but someone), which only a person can judge."""
    import fnmatch
    import json
    if not policy:
        return "no"
    if isinstance(policy, str):
        try:
            policy = json.loads(policy)
        except ValueError:
            return "check"
    if not isinstance(policy, dict):
        return "check"
    verdict = "no"
    for st in _as_list(policy.get("Statement")):
        if not isinstance(st, dict) or str(st.get("Effect", "")).lower() != "allow":
            continue
        actions = [str(a).lower() for a in _as_list(st.get("Action"))]
        if not any(fnmatch.fnmatchcase(_VALUE_ACTION, a) for a in actions):
            continue
        if "NotPrincipal" in st:
            verdict = "check"
            continue
        if not _wildcard_principal(st.get("Principal")):
            continue
        if st.get("Condition"):
            verdict = "check"
            continue
        return "yes"
    return verdict


def gcp_policy_public(policy: dict) -> str:
    """``yes`` / ``check`` / ``no`` for a GCP secret's IAM policy. ``yes``: ``allUsers`` or
    ``allAuthenticatedUsers`` holds a role that reads the value, unconditionally.
    ``check``: such a member holds a custom role, or a binding with a condition."""
    verdict = "no"
    for b in (policy or {}).get("bindings") or []:
        members = {str(m).lower() for m in b.get("members") or []}
        if not members & GCP_PUBLIC_MEMBERS:
            continue
        role = str(b.get("role") or "").lower()
        builtin = role.startswith("roles/")
        if builtin and role not in GCP_VALUE_ROLES:
            continue                          # e.g. viewer: metadata only, not the value
        if b.get("condition") or not builtin:
            verdict = "check"
            continue
        return "yes"
    return verdict


# Policy reads per listing: one call per secret, so capped, and the cap is said.
MAX_POLICY_READS = 200


# ── Secrets the dashboard itself points at ───────────────────────────────────

def mark_referenced(result: dict, refs) -> dict:
    """``result`` with ``managed`` set on every row the dashboard holds a reference to.
    ``refs`` is a set of :func:`row_key` tuples. Findings are unchanged: a secret the
    dashboard uses is still worth rotating."""
    rows = []
    for row in result.get("secrets") or []:
        if not row["managed"] and row_key(row) in refs:
            row = {**row, "managed": True}
        rows.append(row)
    return {**result, "secrets": rows}


def row_key(row: dict) -> tuple:
    """How a row is matched to a reference: ``(cloud, vault, name)``. ``vault`` is the Key
    Vault's name (its host's first label, unique per cloud) and empty for AWS and GCP."""
    if row["cloud"] == "azure":
        return ("azure", row["location"].lower(), row["name"].lower())
    return (row["cloud"], "", row["name"])


def _vault_label(host: str) -> str:
    return host.split("://", 1)[-1].split(".", 1)[0].lower() if host else ""


def ref_keys(raw: str, *, vault_hosts: dict, default_kv_host: str) -> list:
    """The :func:`row_key` tuples one stored reference can name. ``vault_hosts`` maps a
    registered vault id to its Key Vault host; ``default_kv_host`` is the single-vault
    setting's host. Pure: the caller reads the config."""
    raw = (raw or "").strip()
    out = []
    if raw.startswith("aws_sm://"):
        ref = raw[len("aws_sm://"):]
        first, _, rest = ref.partition("/")
        for name in {ref, rest} if rest and first in vault_hosts else {ref}:
            out.append(("aws", "", name))
            if name.startswith("arn:aws"):
                # An ARN ends in ``secret:<name>-<6 random chars>``.
                tail = name.split(":secret:", 1)[-1]
                out.append(("aws", "", tail.rsplit("-", 1)[0] if "-" in tail else tail))
    elif raw.startswith("azure_kv://"):
        ref = raw[len("azure_kv://"):]
        first, _, rest = ref.partition("/")
        host, name = (vault_hosts.get(first), rest) if rest and first in vault_hosts \
            else (default_kv_host, ref)
        name = name.split("/", 1)[0]
        if host and name:
            out.append(("azure", _vault_label(host), name.lower()))
    elif raw.startswith("gcp_sm://"):
        ref = raw[len("gcp_sm://"):]
        if "/secrets/" in ref:
            ref = ref.split("/secrets/", 1)[1]
        else:
            first, _, rest = ref.partition("/")
            ref = rest if rest and first in vault_hosts else ref
        name = ref.split("/", 1)[0]
        if name:
            out.append(("gcp", "", name))
    return out


def with_references(result: dict) -> dict:
    """:func:`mark_referenced` against the live settings; the listing unchanged if the
    settings cannot be read, since "managed" is enrichment and not the finding."""
    try:
        refs = referenced_secrets()
    except Exception:  # noqa: BLE001  # silent-ok: a failed join leaves 'managed' as tagged
        return result
    return mark_referenced(result, refs)


def referenced_secrets() -> set:
    """Every :func:`row_key` the dashboard's own settings point at: each credential setting
    (``secret_hygiene.SECRET_KEYS``) whose stored value is an ``aws_sm://``,
    ``azure_kv://`` or ``gcp_sm://`` reference. Reads config and the vault registry; never
    resolves a reference, so no value is fetched."""
    from . import config_service as cs
    from . import secret_hygiene
    from ..database import SecretVault, SessionLocal
    hosts = {}
    db = SessionLocal()
    try:
        for v in db.query(SecretVault).all():
            hosts[v.id] = vault_host(v.endpoint or "") if v.backend == "azure_kv" else ""
    except Exception:  # noqa: BLE001  # silent-ok: no registry means single-vault refs only
        hosts = {}
    finally:
        db.close()
    default_kv = vault_host(cs.get("secrets_azure_kv_url", "") or "")
    out = set()
    for key in sorted(secret_hygiene.SECRET_KEYS):
        try:
            raw = cs.get_raw(key) or ""
        except Exception:  # noqa: BLE001  # silent-ok: an unreadable setting names nothing
            continue
        out.update(ref_keys(raw, vault_hosts=hosts, default_kv_host=default_kv))
    return out


class _PolicyReader:
    """Reads at most ``cap`` policies, stops at the first refusal, and says what it skipped.
    A policy it did not read leaves ``public`` None, which no finding counts either way."""

    def __init__(self, cap: int, action: str):
        self.cap, self.action = cap, action
        self.done = 0
        self.denied = False
        self.skipped = 0
        self.failed = 0

    def read(self, fn, *, skip: bool = False) -> Optional[str]:
        if skip:
            return None
        if self.denied or self.done >= self.cap:
            self.skipped += 1
            return None
        self.done += 1
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001
            code = _code(exc)
            if not code:
                raise
            if code in cid._DENIED_CODES:
                self.denied = True
                self.skipped += 1
            elif code != "ResourceNotFoundException":
                self.failed += 1
            return None

    def note(self) -> str:
        parts = []
        if self.denied:
            parts.append(f"Whether anyone may read a secret was not checked: {self.action} "
                         "was refused.")
        elif self.skipped:
            parts.append(f"Whether anyone may read a secret was checked for the first "
                         f"{self.cap} only.")
        if self.failed:
            parts.append(f"{self.failed} policy reads failed.")
        return " ".join(parts)


class _HTTPDenied(Exception):
    def __init__(self, status):
        super().__init__(status)
        code = "AccessDenied" if status in (401, 403) else f"HTTP {status}"
        self.response = {"Error": {"Code": code}}


# ── AWS Secrets Manager ──────────────────────────────────────────────────────

def _code(exc) -> str:
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return ""
    return response.get("Error", {}).get("Code", "")


def list_aws_secrets_sync(client, region: str, now: datetime) -> dict:
    """Every secret in one region's Secrets Manager, as :func:`listing` output. Blocking;
    run in a thread. ``ListSecrets``, and ``GetResourcePolicy`` for whether anyone may read
    a secret: both return metadata and never a value."""
    rows, truncated = [], False
    policy = _PolicyReader(MAX_POLICY_READS, "secretsmanager:GetResourcePolicy")
    try:
        for page in client.get_paginator("list_secrets").paginate(
                IncludePlannedDeletion=True):
            for s in page.get("SecretList") or []:
                if len(rows) >= MAX_SECRETS:
                    truncated = True
                    break
                enabled = s.get("RotationEnabled")
                rules = s.get("RotationRules") or {}
                rows.append(shape(
                    cloud="aws", location=region, name=s.get("Name", ""),
                    secret_id=s.get("ARN", ""), created=s.get("CreatedDate"),
                    last_changed=s.get("LastChangedDate"),
                    last_rotated=s.get("LastRotatedDate"),
                    last_accessed=s.get("LastAccessedDate"), access_known=True,
                    rotation="on" if enabled else "off",
                    rotation_days=rules.get("AutomaticallyAfterDays") if enabled else None,
                    deleting=bool(s.get("DeletedDate")),
                    tags={t.get("Key"): t.get("Value") for t in s.get("Tags") or []},
                    public=policy.read(lambda arn=s.get("ARN", ""): aws_policy_public(
                        client.get_resource_policy(SecretId=arn).get("ResourcePolicy")),
                        skip=bool(s.get("DeletedDate"))),
                    now=now))
            if truncated:
                break
    except Exception as exc:  # noqa: BLE001
        # botocore's ClientError, recognised by its `response` rather than imported, so
        # this module stays importable (and testable) without the AWS SDK installed.
        code = _code(exc)
        if not code:
            raise
        if code in cid._DENIED_CODES:
            return listing([], state=STATE_NO_PERMISSION,
                           detail="The AWS identity this dashboard uses cannot list Secrets "
                                  f"Manager secrets in {region} (secretsmanager:ListSecrets).")
        return listing([], state=STATE_ERROR, detail=f"AWS refused the listing: {code}")
    return listing(rows, truncated=truncated, detail=policy.note())


# ── Azure Key Vault ──────────────────────────────────────────────────────────
#
# Two planes. ARM lists the vaults in the subscription; each vault's own data plane lists
# its secrets. Both take ``get_json(url) -> (status, body)`` so the services own the tokens
# and a test hands in dicts. A data-plane token is only ever sent to a vault host ARM named,
# and only if that host is a Key Vault domain: a vault URI is data from the cloud, and the
# token must not follow it anywhere else.

ARM = "https://management.azure.com"
_ARM_VAULTS = "/providers/Microsoft.KeyVault/vaults?api-version=2023-07-01"
_KV_API = "api-version=7.4"
KEY_VAULT_SUFFIXES = (".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net",
                      ".vault.microsoftazure.de")
MAX_VAULTS = 50
_VAULT_NAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{1,22}[a-z0-9])$")


def vault_host(uri: str) -> str:
    """``https://<name>.vault.azure.net`` from a vault URI, or "" if it is anything else:
    HTTPS, the default port, no user info, and one vault-name label under a Key Vault
    domain."""
    from urllib.parse import urlsplit
    try:
        parts = urlsplit((uri or "").strip())
        port = parts.port
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or port not in (None, 443) or parts.username:
        return ""
    for suffix in KEY_VAULT_SUFFIXES:
        if host.endswith(suffix) and _VAULT_NAME_RE.match(host[:-len(suffix)]):
            return f"https://{host}"
    return ""


def _same_host(url: str, base: str) -> bool:
    return bool(url) and (url == base or url.startswith(base + "/"))


def _unix(value):
    from datetime import timezone
    if value in (None, ""):
        return None
    try:
        return datetime.fromtimestamp(int(value), tz=timezone.utc)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _azure_denied(detail: str) -> dict:
    return listing([], state=STATE_NO_PERMISSION, detail=detail)


def list_azure_vaults_sync(arm_get, subscription: str) -> tuple:
    """``(vaults, truncated, problem)``: ``[(name, host)]`` from ARM, or a listing body
    in ``problem`` when ARM refused or failed."""
    if not (subscription or "").strip():
        return [], False, listing([], state=STATE_ERROR,
                                  detail="No Azure subscription is configured.")
    url = f"{ARM}/subscriptions/{subscription}{_ARM_VAULTS}"
    vaults, truncated = [], False
    while url:
        status, body = arm_get(url)
        if status in (401, 403):
            return [], False, _azure_denied(
                "The Azure identity this dashboard uses cannot list key vaults in the "
                "subscription (Microsoft.KeyVault/vaults/read; the Reader role has it).")
        if status != 200:
            return [], False, listing([], state=STATE_ERROR,
                                      detail=f"Azure Resource Manager returned HTTP {status}")
        for v in body.get("value") or []:
            if len(vaults) >= MAX_VAULTS:
                truncated = True
                break
            host = vault_host((v.get("properties") or {}).get("vaultUri", ""))
            if host:
                vaults.append((v.get("name") or host, host))
        nxt = body.get("nextLink") or ""
        url = nxt if not truncated and _same_host(nxt, ARM) else ""
    return vaults, truncated, None


def list_azure_secrets_sync(arm_get, vault_get, subscription: str, now: datetime) -> dict:
    """Every secret's attributes in every key vault of the subscription, as :func:`listing`
    output. A vault that refuses its data plane is named in ``detail`` and the rest are
    still listed; only if every vault refuses is the state ``no_permission``."""
    vaults, truncated, problem = list_azure_vaults_sync(arm_get, subscription)
    if problem:
        return problem
    rows, refused, failed = [], [], []
    for name, host in vaults:
        url = f"{host}/secrets?maxresults=25&{_KV_API}"
        while url:
            if len(rows) >= MAX_SECRETS:
                truncated = True
                break
            status, body = vault_get(url)
            if status in (401, 403):
                refused.append(name)
                break
            if status != 200:
                failed.append(f"{name} (HTTP {status})")
                break
            for item in body.get("value") or []:
                attrs = item.get("attributes") or {}
                sid = str(item.get("id") or "")
                rows.append(shape(
                    cloud="azure", location=name,
                    name=sid.rstrip("/").rsplit("/", 1)[-1], secret_id=sid,
                    created=_unix(attrs.get("created")),
                    last_changed=_unix(attrs.get("updated")),
                    rotation="n/a", disabled=attrs.get("enabled") is False,
                    tags=item.get("tags") or {}, now=now))
            nxt = body.get("nextLink") or ""
            url = nxt if _same_host(nxt, host) else ""
        if truncated:
            break
    if vaults and len(refused) == len(vaults):
        return _azure_denied(
            "Every key vault refused its secret listing. The dashboard's identity needs to "
            "list secrets on each vault: the Key Vault Reader role (RBAC vaults), or the "
            "List permission on secrets and not Get (access-policy vaults). Neither can read "
            "a secret's value. A vault behind a firewall also refuses.")
    notes = []
    if refused:
        notes.append("Not permitted to list secrets in: " + ", ".join(refused) + ".")
    if failed:
        notes.append("Could not list: " + ", ".join(failed) + ".")
    return listing(rows, detail=" ".join(notes), truncated=truncated)


# ── GCP Secret Manager ───────────────────────────────────────────────────────

SECRET_MANAGER = "https://secretmanager.googleapis.com/v1"
_GCP_PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
_PAGE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-=.]{1,1024}$")


def _period_days(period) -> Optional[int]:
    text = str(period or "").strip()
    if not text.endswith("s"):
        return None
    try:
        return max(1, round(float(text[:-1]) / 86400))
    except ValueError:
        return None


def list_gcp_secrets_sync(get_json, project: str, now: datetime) -> dict:
    """Every secret in ``project``'s Secret Manager, as :func:`listing` output: the secret's
    own metadata, plus its newest enabled version's create time as the last change. One
    project, the configured one, as the key listing does."""
    from urllib.parse import quote
    project = (project or "").strip()
    if not project:
        return listing([], state=STATE_ERROR,
                       detail="No GCP project is configured (gcp_project_id).")
    if not _GCP_PROJECT_RE.match(project):
        return listing([], state=STATE_ERROR, detail="The configured GCP project id is not valid.")
    secrets, token, truncated = [], "", False
    while True:
        url = f"{SECRET_MANAGER}/projects/{project}/secrets?pageSize=100"
        if token:
            url += f"&pageToken={quote(token)}"
        status, body = get_json(url)
        if status in (401, 403):
            return listing([], state=STATE_NO_PERMISSION,
                           detail="The GCP identity this dashboard uses cannot list Secret "
                                  f"Manager secrets in {project} (secretmanager.secrets.list; "
                                  "roles/secretmanager.viewer has it).")
        if status != 200:
            return listing([], state=STATE_ERROR,
                           detail=f"Secret Manager returned HTTP {status}")
        secrets.extend(body.get("secrets") or [])
        token = body.get("nextPageToken") or ""
        if len(secrets) >= MAX_SECRETS:
            truncated = len(secrets) > MAX_SECRETS or bool(token)
            break
        if not token:
            break
        if not _PAGE_TOKEN_RE.match(token):
            truncated = True          # an odd token is not followed, and the cut is said
            break
    rows = []
    policy = _PolicyReader(MAX_POLICY_READS, "secretmanager.secrets.getIamPolicy")

    def iam(name):
        status, body = get_json(f"{SECRET_MANAGER}/{name}:getIamPolicy")
        if status != 200:
            raise _HTTPDenied(status)
        return gcp_policy_public(body)

    for s in secrets[:MAX_SECRETS]:
        name = str(s.get("name") or "")
        short = name.rsplit("/", 1)[-1]
        changed, enabled = None, None
        if name.startswith("projects/") and "/secrets/" in name:
            status, body = get_json(f"{SECRET_MANAGER}/{name}/versions?pageSize=1"
                                    "&filter=state%3AENABLED")
            if status == 200:
                newest = (body.get("versions") or [None])[0]
                enabled = newest is not None
                changed = newest.get("createTime") if newest else None
            # A refused or failed version read loses the last-change date only.
        rotation = s.get("rotation") or {}
        on = bool(rotation.get("rotationPeriod") or rotation.get("nextRotationTime"))
        rows.append(shape(
            cloud="gcp", location=project, name=short, secret_id=name,
            created=s.get("createTime"), last_changed=changed,
            rotation="on" if on else "off",
            rotation_days=_period_days(rotation.get("rotationPeriod")) if on else None,
            disabled=enabled is False, tags=s.get("labels") or {},
            public=policy.read(lambda n=name: iam(n),
                               skip=not (name.startswith("projects/") and "/secrets/" in name)),
            now=now))
    return listing(rows, truncated=truncated, detail=policy.note())
