"""Secrets kept in the clouds' secret stores (services/cloud_secret_discovery).

What it pins:

- a row has exactly the allowlisted fields, and a value-shaped field never reaches one;
- the AWS listing calls ``ListSecrets`` and nothing else: the fake client below fails on
  any other attribute, so reaching for ``GetSecretValue`` cannot pass;
- age runs from the last rotation, else the last change, else creation;
- the risk words, including that a young secret is never "unused";
- a refusal is ``no_permission``, another AWS error is ``error``, and the cap is reported;
- Key Vault: ARM names the vaults, a data-plane token goes only to a checked vault host,
  only ``GET {vault}/secrets`` is called, a refusing vault is named while the rest still
  list, and every vault refusing is ``no_permission``;
- GCP: only ``secrets.list`` and ``versions.list`` are called (never ``:access``), the newest
  enabled version dates the last change, rotation is read from the schedule;
- "anyone can read" from AWS resource policies and GCP IAM policies, the cap and refusal on
  those reads, the findings and what they skip, and the join that marks a secret the
  dashboard's own settings point at as managed;
- each route is 404 with the flag off, 503 on a provider failure, admin-only and GET-only;
- nothing in the module reads a value or changes a secret.

Run: python tests/test_cloud_secret_discovery.py   (or under pytest)
"""
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta, timezone

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="secdisc-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-secret-discovery")

from _schema import build_schema  # noqa: E402

build_schema("secdisc")

from web_dashboard.services import cloud_secret_discovery as csd  # noqa: E402

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _ago(days):
    return NOW - timedelta(days=days)


class _Denied(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Paginator:
    def __init__(self, pages, fail):
        self.pages, self.fail, self.kwargs = pages, fail, None

    def paginate(self, **kwargs):
        self.kwargs = kwargs
        if self.fail:
            raise self.fail
        yield from self.pages


class _SecretsManager:
    """Only ``get_paginator("list_secrets")`` and ``get_resource_policy`` exist. Any other
    attribute, such as ``get_secret_value`` or ``batch_get_secret_value``, fails the test."""

    def __init__(self, pages, fail=None, policies=None, policy_fail=None):
        self._pager = _Paginator(pages, fail)
        self.asked = []
        self.policies = policies or {}
        self.policy_fail = policy_fail
        self.policy_reads = []

    def get_resource_policy(self, SecretId):
        self.policy_reads.append(SecretId)
        if self.policy_fail:
            raise self.policy_fail
        name = SecretId.split(":secret:", 1)[1].rsplit("-", 1)[0]
        out = {"ARN": SecretId, "Name": name}
        if name in self.policies:
            out["ResourcePolicy"] = self.policies[name]
        return out

    def get_paginator(self, name):
        self.asked.append(name)
        assert name == "list_secrets", name
        return self._pager

    def __getattr__(self, name):
        raise AssertionError(f"the listing reached for {name}")


def _secret(name, **kw):
    out = {"ARN": f"arn:aws:secretsmanager:us-east-1:111122223333:secret:{name}-AbCdEf",
           "Name": name, "CreatedDate": _ago(kw.pop("created", 400))}
    for key, field in (("changed", "LastChangedDate"), ("rotated", "LastRotatedDate"),
                       ("accessed", "LastAccessedDate"), ("deleted", "DeletedDate")):
        if key in kw:
            out[field] = _ago(kw.pop(key))
    if kw.pop("rotation", False):
        out["RotationEnabled"] = True
        out["RotationRules"] = {"AutomaticallyAfterDays": 30}
    out["Tags"] = [{"Key": k, "Value": v} for k, v in kw.pop("tags", {}).items()]
    # Fields a real answer may carry that must not reach a row.
    out["Description"] = "db password for prod"
    out["SecretString"] = "fake-secret"
    assert not kw, kw
    return out


def _list(*secrets, fail=None, policies=None):
    client = _SecretsManager([{"SecretList": list(secrets)}], fail, policies=policies)
    return csd.list_aws_secrets_sync(client, "us-east-1", NOW), client


def test_a_row_has_exactly_the_allowlisted_fields_and_no_value():
    out, client = _list(_secret("prod/db", accessed=1, rotated=10, rotation=True))
    row = out["secrets"][0]
    assert tuple(row) == csd.ROW_KEYS
    assert "fake-secret" not in repr(out) and "db password" not in repr(out)
    assert client.asked == ["list_secrets"]
    assert client._pager.kwargs == {"IncludePlannedDeletion": True}
    assert row["location"] == "us-east-1" and row["name"] == "prod/db"
    assert row["rotation"] == "on" and row["rotation_days"] == 30
    assert row["secret_id"].startswith("arn:aws:secretsmanager:")


def test_age_runs_from_the_last_change_of_the_value():
    out, _ = _list(_secret("rotated", created=900, changed=500, rotated=5, accessed=1),
                   _secret("changed", created=900, changed=120, accessed=1),
                   _secret("created", created=30, accessed=1))
    ages = {r["name"]: r["age_days"] for r in out["secrets"]}
    assert ages == {"rotated": 5, "changed": 120, "created": 30}


def test_risk_words_worst_first():
    out, _ = _list(
        _secret("never-read", created=200),
        _secret("idle", created=400, changed=10, accessed=120),
        _secret("young-unread", created=10),
        _secret("old", created=800, accessed=2),
        _secret("aging", created=100, accessed=2),
        _secret("fresh", created=800, rotated=3, accessed=2, rotation=True),
        _secret("going", created=800, accessed=2, deleted=1))
    risks = [(r["name"], r["risk"]) for r in out["secrets"]]
    assert risks == [("never-read", "unused"), ("idle", "unused"), ("old", "old"),
                     ("aging", "aging"), ("young-unread", "ok"), ("fresh", "ok"),
                     ("going", "deleting")], risks
    off = [r for r in out["secrets"] if r["name"] == "old"][0]
    assert off["rotation"] == "off" and off["rotation_days"] is None


def test_risk_without_access_tracking_is_age_alone():
    def risk(age, **kw):
        return csd.risk(age, accessed=False, idle_days=None, deleting=False, **kw)
    assert risk(10, access_known=False) == "ok"
    assert risk(10, access_known=True, created_age=200) == "unused"
    assert risk(400, access_known=False) == "old"
    assert risk(None, access_known=False) == "ok"


def test_managed_is_the_dashboards_own_tag():
    from web_dashboard.services import unmanaged_vms
    key, value = unmanaged_vms.MANAGED_TAGS[0]
    out, _ = _list(_secret("ours", accessed=1, tags={key: value}),
                   _secret("theirs", accessed=1, tags={key: "someone-else"}))
    assert {r["name"]: r["managed"] for r in out["secrets"]} == {"ours": True, "theirs": False}


def test_a_refusal_is_no_permission_not_an_empty_success():
    out, _ = _list(fail=_Denied("AccessDeniedException"))
    assert out["state"] == csd.STATE_NO_PERMISSION and out["secrets"] == []
    assert "secretsmanager:ListSecrets" in out["detail"] and "us-east-1" in out["detail"]


def test_another_aws_error_is_its_own_state_and_a_bare_exception_propagates():
    out, _ = _list(fail=_Denied("ThrottlingException"))
    assert out["state"] == csd.STATE_ERROR and "ThrottlingException" in out["detail"]
    try:
        _list(fail=RuntimeError("no network"))
    except RuntimeError:
        pass
    else:
        raise AssertionError("an unrecognised failure must not become an empty listing")


def test_an_empty_store_is_a_genuine_ok():
    out, _ = _list()
    assert out == {"secrets": [], "count": 0, "state": "ok", "detail": "", "truncated": False,
                   "findings": []}


def test_the_cap_is_reported_not_silent():
    saved = csd.MAX_SECRETS
    csd.MAX_SECRETS = 2
    try:
        client = _SecretsManager([{"SecretList": [_secret("a", accessed=1),
                                                  _secret("b", accessed=1)]},
                                  {"SecretList": [_secret("c", accessed=1)]}])
        out = csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    finally:
        csd.MAX_SECRETS = saved
    assert out["truncated"] and out["count"] == 2


# ── Azure Key Vault ──────────────────────────────────────────────────────────

SUB = "00000000-0000-0000-0000-000000000001"
_KV_ID = "https://{v}.vault.azure.net/secrets/{n}"


def _ts(days):
    return int(_ago(days).timestamp())


class _Azure:
    """ARM and two vaults' data planes. Any URL outside the vault list, a vault's
    ``/secrets`` listing or its nextLink fails the test, so ``GET /secrets/{name}`` (which
    returns a value) cannot be reached."""

    def __init__(self):
        self.arm_urls, self.kv_urls = [], []
        self.vaults = [
            {"name": "kv-prod", "properties": {"vaultUri": "https://kv-prod.vault.azure.net/"}},
            {"name": "kv-dev", "properties": {"vaultUri": "https://kv-dev.vault.azure.net/"}},
            {"name": "sneaky", "properties": {"vaultUri": "https://evil.example.com/"}},
        ]
        self.arm_status = 200
        self.kv_status = {"kv-prod": 200, "kv-dev": 200}
        self.kv_pages = {
            "kv-prod": [
                {"value": [{"id": _KV_ID.format(v="kv-prod", n="db-password"),
                            "attributes": {"enabled": True, "created": _ts(500),
                                           "updated": _ts(400)},
                            "tags": {}, "value": "fake-secret"}],
                 "nextLink": "https://kv-prod.vault.azure.net/secrets?$skiptoken=2"},
                {"value": [{"id": _KV_ID.format(v="kv-prod", n="off"),
                            "attributes": {"enabled": False, "created": _ts(10),
                                           "updated": _ts(10)}}],
                 "nextLink": "https://evil.example.com/secrets?steal=1"},
            ],
            "kv-dev": [{"value": [{"id": _KV_ID.format(v="kv-dev", n="api-key"),
                                   "attributes": {"enabled": True, "created": _ts(30),
                                                  "updated": _ts(30)}}]}],
        }

    def arm(self, url):
        self.arm_urls.append(url)
        assert url.startswith("https://management.azure.com/subscriptions/" + SUB
                              + "/providers/Microsoft.KeyVault/vaults?"), url
        return self.arm_status, {"value": self.vaults}

    def kv(self, url):
        self.kv_urls.append(url)
        host, _, rest = url.partition(".vault.azure.net/")
        name = host.replace("https://", "")
        assert name in self.kv_status, url
        assert rest.startswith("secrets?"), url        # the listing, never /secrets/{name}
        if self.kv_status[name] != 200:
            return self.kv_status[name], {"error": {"code": "Forbidden"}}
        page = 1 if "skiptoken" in rest else 0
        return 200, self.kv_pages[name][page]


def _azure(az=None):
    az = az or _Azure()
    return csd.list_azure_secrets_sync(az.arm, az.kv, SUB, NOW), az


def test_key_vault_lists_attributes_only_from_checked_hosts():
    out, az = _azure()
    assert out["state"] == "ok" and out["detail"] == ""
    names = {(r["location"], r["name"]): r for r in out["secrets"]}
    assert set(names) == {("kv-prod", "db-password"), ("kv-prod", "off"),
                          ("kv-dev", "api-key")}
    assert "fake-secret" not in repr(out)
    prod = names[("kv-prod", "db-password")]
    assert prod["age_days"] == 400 and prod["risk"] == "old"       # from 'updated'
    assert prod["rotation"] == "n/a" and prod["last_accessed"] is None
    assert names[("kv-prod", "off")]["risk"] == "disabled"
    assert names[("kv-dev", "api-key")]["risk"] == "ok"           # never 'unused'
    # The token went to the two real vaults only, and the off-domain nextLink was dropped.
    assert all(u.startswith(("https://kv-prod.vault.azure.net/",
                             "https://kv-dev.vault.azure.net/")) for u in az.kv_urls)
    assert len(az.kv_urls) == 3


def test_a_refusing_vault_is_named_and_the_rest_still_list():
    az = _Azure()
    az.kv_status["kv-dev"] = 403
    out, _ = _azure(az)
    assert out["state"] == "ok" and "kv-dev" in out["detail"]
    assert {r["location"] for r in out["secrets"]} == {"kv-prod"}
    az = _Azure()
    az.kv_status["kv-dev"] = 500
    out, _ = _azure(az)
    assert "kv-dev (HTTP 500)" in out["detail"]


def test_every_vault_refusing_is_no_permission():
    az = _Azure()
    az.kv_status = {"kv-prod": 403, "kv-dev": 401}
    out, _ = _azure(az)
    assert out["state"] == csd.STATE_NO_PERMISSION and out["secrets"] == []
    assert "Key Vault Reader" in out["detail"]
    # Never advise a role that can read a value.
    for role in ("Secrets User", "Secrets Officer", "Administrator"):
        assert role not in out["detail"], out["detail"]


def test_arm_refusal_error_and_no_subscription():
    az = _Azure()
    az.arm_status = 403
    out, _ = _azure(az)
    assert out["state"] == csd.STATE_NO_PERMISSION and "Microsoft.KeyVault/vaults/read" in out["detail"]
    az = _Azure()
    az.arm_status = 500
    out, _ = _azure(az)
    assert out["state"] == csd.STATE_ERROR
    out = csd.list_azure_secrets_sync(az.arm, az.kv, "", NOW)
    assert out["state"] == csd.STATE_ERROR and "subscription" in out["detail"]
    az = _Azure()
    az.vaults = []
    out, _ = _azure(az)
    assert out["state"] == "ok" and out["secrets"] == []         # no vaults is a real answer


def test_vault_host_accepts_only_a_key_vault_domain():
    ok = csd.vault_host
    assert ok("https://kv-prod.vault.azure.net/") == "https://kv-prod.vault.azure.net"
    assert ok("https://kv1.vault.usgovcloudapi.net") == "https://kv1.vault.usgovcloudapi.net"
    for bad in ("https://evil.example.com/", "http://kv.vault.azure.net/",
                "https://a.b.vault.azure.net/", "https://kv.vault.azure.net:8443/",
                "https://user@kv.vault.azure.net/", "https://kv.vault.azure.net.evil.com/",
                "", None, "https://[::1/"):
        assert ok(bad) == "", bad


def test_the_vault_and_secret_caps_are_reported():
    saved = csd.MAX_VAULTS, csd.MAX_SECRETS
    csd.MAX_VAULTS = 1
    try:
        out, az = _azure()
        assert out["truncated"] and {r["location"] for r in out["secrets"]} == {"kv-prod"}
        csd.MAX_VAULTS, csd.MAX_SECRETS = 50, 1
        out, az = _azure()
        assert out["truncated"] and out["count"] == 1
    finally:
        csd.MAX_VAULTS, csd.MAX_SECRETS = saved


# ── GCP Secret Manager ───────────────────────────────────────────────────────

PROJECT = "demo-project-1"
_SM = "https://secretmanager.googleapis.com/v1"


class _GCP:
    """Secret Manager's list and versions-list. ``:access`` or any other URL fails."""

    def __init__(self):
        self.urls = []
        self.status = 200
        self.version_status = 200
        self.pages = [
            {"secrets": [
                {"name": "projects/123/secrets/db", "createTime": _ago(800).isoformat(),
                 "labels": {}, "rotation": {"rotationPeriod": "2592000s",
                                            "nextRotationTime": _ago(-5).isoformat()}},
                {"name": "projects/123/secrets/stale", "createTime": _ago(700).isoformat()},
            ], "nextPageToken": "tok-2"},
            {"secrets": [{"name": "projects/123/secrets/empty",
                          "createTime": _ago(5).isoformat()}]},
        ]
        self.versions = {"db": _ago(20), "stale": _ago(400), "empty": None}
        self.iam, self.iam_status = {}, 200

    def __call__(self, url):
        self.urls.append(url)
        assert url.startswith(_SM + "/projects/"), url
        assert ":access" not in url, url
        if url.endswith(":getIamPolicy"):
            name = url.split("/secrets/", 1)[1].split(":", 1)[0]
            if self.iam_status != 200:
                return self.iam_status, {}
            return 200, self.iam.get(name, {})
        if "/versions?" in url:
            assert "pageSize=1" in url and "filter=state%3AENABLED" in url, url
            if self.version_status != 200:
                return self.version_status, {}
            name = url.split("/secrets/", 1)[1].split("/", 1)[0]
            when = self.versions[name]
            return 200, ({"versions": [{"name": "v", "createTime": when.isoformat(),
                                        "payload": {"data": "ZmFrZS1zZWNyZXQ="}}]}
                         if when else {})
        assert url.startswith(f"{_SM}/projects/{PROJECT}/secrets?pageSize=100"), url
        if self.status != 200:
            return self.status, {}
        return 200, self.pages[1 if "pageToken=tok-2" in url else 0]


def _gcp(g=None, project=PROJECT):
    g = g or _GCP()
    return csd.list_gcp_secrets_sync(g, project, NOW), g


def test_gcp_lists_secrets_with_the_newest_enabled_version_as_the_last_change():
    out, g = _gcp()
    assert out["state"] == "ok"
    rows = {r["name"]: r for r in out["secrets"]}
    assert set(rows) == {"db", "stale", "empty"}
    assert "ZmFrZS1zZWNyZXQ=" not in repr(out)
    assert rows["db"]["age_days"] == 20 and rows["db"]["risk"] == "ok"
    assert rows["db"]["rotation"] == "on" and rows["db"]["rotation_days"] == 30
    assert rows["stale"]["age_days"] == 400 and rows["stale"]["risk"] == "old"
    assert rows["stale"]["rotation"] == "off"
    assert rows["empty"]["risk"] == "disabled"           # no enabled version
    assert all(r["last_accessed"] is None and r["location"] == PROJECT for r in rows.values())
    assert rows["db"]["secret_id"] == "projects/123/secrets/db"


def test_gcp_refusal_error_and_project_checks():
    g = _GCP()
    g.status = 403
    out, _ = _gcp(g)
    assert out["state"] == csd.STATE_NO_PERMISSION and "secretmanager.secrets.list" in out["detail"]
    g = _GCP()
    g.status = 500
    assert _gcp(g)[0]["state"] == csd.STATE_ERROR
    assert "No GCP project" in _gcp(project="")[0]["detail"]
    out, g = _gcp(project="Bad/Project")
    assert out["state"] == csd.STATE_ERROR and g.urls == []


def test_gcp_a_refused_version_read_loses_only_the_date():
    g = _GCP()
    g.version_status = 403
    out, _ = _gcp(g)
    assert out["state"] == "ok" and out["count"] == 3
    rows = {r["name"]: r for r in out["secrets"]}
    assert rows["db"]["age_days"] == 800 and rows["empty"]["risk"] != "disabled"


def test_gcp_an_odd_page_token_is_not_followed_and_the_cut_is_said():
    g = _GCP()
    g.pages[0]["nextPageToken"] = "tok 2&x=1"
    out, _ = _gcp(g)
    assert out["truncated"] and out["count"] == 2


def test_gcp_the_cap_is_reported():
    saved = csd.MAX_SECRETS
    csd.MAX_SECRETS = 2
    try:
        out, _ = _gcp()
    finally:
        csd.MAX_SECRETS = saved
    assert out["truncated"] and out["count"] == 2


def test_gcp_period_parsing():
    assert csd._period_days("86400s") == 1 and csd._period_days("7776000s") == 90
    assert csd._period_days("") is None and csd._period_days("xs") is None
    assert csd._period_days("90d") is None


# ── anyone can read, findings, references ────────────────────────────────────

import json as _json  # noqa: E402

_OPEN = _json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue",
     "Resource": "*"}]})


def test_aws_policy_verdicts():
    p = csd.aws_policy_public
    assert p(None) == "no" and p("") == "no"
    assert p(_OPEN) == "yes"
    assert p({"Statement": {"Effect": "Allow", "Principal": {"AWS": ["*"]},
                            "Action": ["secretsmanager:Get*"]}}) == "yes"
    assert p({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"},
                             "Action": "*"}]}) == "yes"
    assert p({"Statement": [{"Effect": "Allow", "Principal": "*",
                             "Action": "secretsmanager:DescribeSecret"}]}) == "no"
    assert p({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "*"}]}) == "no"
    assert p({"Statement": [{"Effect": "Allow",
                             "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                             "Action": "secretsmanager:GetSecretValue"}]}) == "no"
    assert p({"Statement": [{"Effect": "Allow", "Principal": "*",
                             "Action": "secretsmanager:GetSecretValue",
                             "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}}]}) == "check"
    assert p({"Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": "arn:x"},
                             "Action": "secretsmanager:*"}]}) == "check"
    assert p("{not json") == "check" and p(["odd"]) == "check"
    # A conditional statement does not hide an unconditional one after it.
    assert p({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "*", "Condition": {"x": {}}},
        {"Effect": "Allow", "Principal": "*", "Action": "*"}]}) == "yes"


def test_gcp_policy_verdicts():
    p = csd.gcp_policy_public
    assert p({}) == "no" and p(None) == "no"
    assert p({"bindings": [{"role": "roles/secretmanager.secretAccessor",
                            "members": ["allUsers"]}]}) == "yes"
    assert p({"bindings": [{"role": "roles/owner",
                            "members": ["allAuthenticatedUsers"]}]}) == "yes"
    assert p({"bindings": [{"role": "roles/secretmanager.viewer",
                            "members": ["allUsers"]}]}) == "no"     # metadata, not value
    assert p({"bindings": [{"role": "roles/secretmanager.secretAccessor",
                            "members": ["user:a@example.com"]}]}) == "no"
    assert p({"bindings": [{"role": "roles/secretmanager.secretAccessor",
                            "members": ["allUsers"], "condition": {"expression": "x"}}]}) == "check"
    assert p({"bindings": [{"role": "projects/p/roles/custom",
                            "members": ["allUsers"]}]}) == "check"


def test_aws_listing_reads_policies_and_reports_them():
    client = _SecretsManager([{"SecretList": [_secret("open", accessed=1),
                                              _secret("closed", accessed=1),
                                              _secret("gone", accessed=1, deleted=1)]}],
                             policies={"open": _OPEN})
    out = csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    rows = {r["name"]: r["public"] for r in out["secrets"]}
    assert rows == {"open": "yes", "closed": "no", "gone": None}
    assert len(client.policy_reads) == 2                 # not for one being deleted
    assert {f["id"]: f["count"] for f in out["findings"]}["public"] == 1
    assert out["detail"] == ""


def test_a_refused_policy_read_stops_reading_and_says_so():
    client = _SecretsManager([{"SecretList": [_secret("a", accessed=1), _secret("b", accessed=1)]}],
                             policy_fail=_Denied("AccessDeniedException"))
    out = csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    assert out["state"] == "ok" and out["count"] == 2
    assert all(r["public"] is None for r in out["secrets"])
    assert len(client.policy_reads) == 1
    assert "secretsmanager:GetResourcePolicy" in out["detail"]
    assert "public" not in {f["id"] for f in out["findings"]}
    client = _SecretsManager([{"SecretList": [_secret("a", accessed=1)]}],
                             policy_fail=_Denied("InternalServiceError"))
    out = csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    assert "1 policy reads failed" in out["detail"]
    client = _SecretsManager([{"SecretList": [_secret("a", accessed=1)]}],
                             policy_fail=RuntimeError("socket"))
    try:
        csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    except RuntimeError:
        pass
    else:
        raise AssertionError("an unrecognised failure must not be swallowed")


def test_the_policy_cap_is_said():
    saved = csd.MAX_POLICY_READS
    csd.MAX_POLICY_READS = 1
    try:
        client = _SecretsManager([{"SecretList": [_secret("a", accessed=1),
                                                  _secret("b", accessed=1)]}])
        out = csd.list_aws_secrets_sync(client, "us-east-1", NOW)
    finally:
        csd.MAX_POLICY_READS = saved
    assert len(client.policy_reads) == 1 and "first 1 only" in out["detail"]


def test_gcp_listing_reads_iam_policies():
    g = _GCP()
    g.iam = {"db": {"bindings": [{"role": "roles/secretmanager.secretAccessor",
                                  "members": ["allUsers"]}]}}
    out, _ = _gcp(g)
    rows = {r["name"]: r["public"] for r in out["secrets"]}
    assert rows == {"db": "yes", "stale": "no", "empty": "no"}
    g = _GCP()
    g.iam_status = 403
    out, _ = _gcp(g)
    assert all(r["public"] is None for r in out["secrets"])
    assert "secretmanager.secrets.getIamPolicy" in out["detail"]


def test_key_vault_rows_never_claim_a_public_answer():
    out, _ = _azure()
    assert all(r["public"] is None for r in out["secrets"])
    assert "rotation_off" not in {f["id"] for f in out["findings"]}


def test_findings_count_live_secrets_only():
    out, _ = _list(_secret("old-a", created=800, accessed=2),
                   _secret("old-b", created=900, accessed=2, rotation=True),
                   _secret("old-gone", created=900, accessed=2, deleted=1),
                   _secret("fresh", created=10, accessed=1),
                   policies={"fresh": _json.dumps({"Statement": [
                       {"Effect": "Allow", "Principal": "*", "Action": "*",
                        "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]})})
    f = {x["id"]: x for x in out["findings"]}
    assert f["unrotated"]["count"] == 2
    assert f["unrotated"]["examples"] == ["us-east-1/old-b", "us-east-1/old-a"]
    assert f["rotation_off"]["count"] == 2                   # old-a and fresh, not the deleted one
    assert f["public_check"]["count"] == 1 and "public" not in f
    saved = csd._EXAMPLES
    csd._EXAMPLES = 1
    try:
        assert len(csd.findings(out["secrets"])[0]["examples"]) == 1
    finally:
        csd._EXAMPLES = saved


def test_ref_keys_for_each_backend():
    k = lambda raw, hosts=None, default="": csd.ref_keys(  # noqa: E731
        raw, vault_hosts=hosts or {}, default_kv_host=default)
    assert k("aws_sm://dashboard/aws_secret") == [("aws", "", "dashboard/aws_secret")]
    arn = "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod/db-AbCdEf"
    assert k("aws_sm://" + arn) == [("aws", "", arn), ("aws", "", "prod/db")]
    assert set(k("aws_sm://v1/prod/db", {"v1": ""})) == {("aws", "", "v1/prod/db"),
                                                         ("aws", "", "prod/db")}
    assert k("azure_kv://db-pass", default="https://kv-prod.vault.azure.net") == [
        ("azure", "kv-prod", "db-pass")]
    assert k("azure_kv://kvid/Db-Pass", {"kvid": "https://kv-dev.vault.azure.net"}) == [
        ("azure", "kv-dev", "db-pass")]
    assert k("azure_kv://db-pass") == []                   # no vault known: no match
    assert k("gcp_sm://api-key") == [("gcp", "", "api-key")]
    assert k("gcp_sm://projects/p/secrets/api-key/versions/latest") == [("gcp", "", "api-key")]
    assert k("gcp_sm://g1/api-key", {"g1": ""}) == [("gcp", "", "api-key")]
    assert k("bt_safe://x/y") == [] and k("plain-value") == [] and k("") == []


def test_mark_referenced_sets_managed_on_matches_only():
    out, _ = _list(_secret("prod/db", accessed=1), _secret("other", accessed=1))
    marked = csd.mark_referenced(out, {("aws", "", "prod/db")})
    assert {r["name"]: r["managed"] for r in marked["secrets"]} == {"prod/db": True,
                                                                    "other": False}
    assert marked["findings"] == out["findings"]
    assert {r["name"]: r["managed"] for r in out["secrets"]} == {"prod/db": False,
                                                                 "other": False}
    az, _ = _azure()
    marked = csd.mark_referenced(az, {("azure", "kv-prod", "db-password")})
    assert [r["name"] for r in marked["secrets"] if r["managed"]] == ["db-password"]


def test_referenced_secrets_reads_the_credential_settings():
    from web_dashboard.services import config_service as cs
    saved = cs.get_raw, cs.get
    raw = {"aws_secret_access_key": "aws_sm://dashboard/aws_secret",
           "azure_client_secret": "azure_kv://sp-secret",
           "gcp_service_account_json": "gcp_sm://sa-key",
           "vault_token": "plain"}
    cs.get_raw = lambda key, *a, **k: raw.get(key, "")
    cs.get = lambda key, default="", *a, **k: (
        "https://kv-prod.vault.azure.net/" if key == "secrets_azure_kv_url" else default)
    try:
        refs = csd.referenced_secrets()
    finally:
        cs.get_raw, cs.get = saved
    assert refs == {("aws", "", "dashboard/aws_secret"), ("azure", "kv-prod", "sp-secret"),
                    ("gcp", "", "sa-key")}


def test_referenced_secrets_uses_registered_vaults_and_skips_unreadable_settings():
    from web_dashboard.database import SecretVault, SessionLocal
    from web_dashboard.services import config_service as cs
    db = SessionLocal()
    db.add(SecretVault(id="kv-eu", backend="azure_kv",
                       endpoint="https://kv-eu.vault.azure.net/"))
    db.add(SecretVault(id="sm-1", backend="aws_sm", endpoint="us-east-1"))
    db.commit()
    db.close()
    saved = cs.get_raw, cs.get

    def get_raw(key, *a, **k):
        if key == "azure_client_secret":
            return "azure_kv://kv-eu/sp-secret"
        if key == "aws_secret_access_key":
            return "aws_sm://sm-1/prod/key"
        if key == "vault_token":
            raise RuntimeError("cannot decrypt")
        return ""
    cs.get_raw = get_raw
    cs.get = lambda key, default="", *a, **k: default
    try:
        refs = csd.referenced_secrets()
    finally:
        cs.get_raw, cs.get = saved
        db = SessionLocal()
        db.query(SecretVault).delete()
        db.commit()
        db.close()
    assert ("azure", "kv-eu", "sp-secret") in refs
    assert ("aws", "", "prod/key") in refs and ("aws", "", "sm-1/prod/key") in refs


def test_policy_helpers_on_odd_shapes():
    assert csd._as_list(None) == [] and csd._as_list("a") == ["a"]
    assert csd._wildcard_principal(["*"]) is False
    assert csd._wildcard_principal({"Service": "*"}) is False


def test_with_references_survives_an_unreadable_config():
    out, _ = _list(_secret("x", accessed=1))
    saved = csd.referenced_secrets

    def boom():
        raise RuntimeError("db down")
    csd.referenced_secrets = boom
    try:
        assert csd.with_references(out) == out
    finally:
        csd.referenced_secrets = saved
    csd.referenced_secrets = lambda: {("aws", "", "x")}
    try:
        assert csd.with_references(out)["secrets"][0]["managed"] is True
    finally:
        csd.referenced_secrets = saved


# ── the service wrapper and the route ────────────────────────────────────────

def _run(coro):
    import asyncio
    return asyncio.run(coro)


def test_the_wrapper_asks_secrets_manager_in_the_clients_region():
    from web_dashboard.services import aws_service
    made = []

    class _Meta:
        region_name = "eu-west-2"

    class _Client(_SecretsManager):
        meta = _Meta()

    def fake_client(service, *a, **k):
        made.append(service)
        return _Client([{"SecretList": [_secret("x", accessed=1)]}])
    saved = aws_service.aws_client
    aws_service.aws_client = fake_client
    try:
        out = _run(aws_service.list_secrets_inventory())
    finally:
        aws_service.aws_client = saved
    assert made == ["secretsmanager"]
    assert out["state"] == "ok" and out["secrets"][0]["location"] == "eu-west-2"


def test_the_wrapper_turns_an_sdk_failure_into_aws_error():
    from botocore.exceptions import NoCredentialsError
    from web_dashboard.services import aws_service

    def no_creds(*a, **k):
        raise NoCredentialsError()
    saved = aws_service.aws_client
    aws_service.aws_client = no_creds
    try:
        _run(aws_service.list_secrets_inventory())
    except aws_service.AWSError:
        pass
    else:
        raise AssertionError("a missing credential must be AWSError")
    finally:
        aws_service.aws_client = saved


def test_the_route_is_404_off_503_on_error_and_serves_the_listing():
    from fastapi import HTTPException
    from web_dashboard.api import aws
    from web_dashboard.services import aws_service, cache_service, feature_flags
    saved = (feature_flags.flags, cache_service.get_or_refresh,
             aws_service.list_secrets_inventory)

    async def fake_refresh(key, ttl, fetch):
        assert key == "aws_secrets_inventory"
        return await fetch(), "now"
    cache_service.get_or_refresh = fake_refresh
    try:
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": False}
        try:
            _run(aws.aws_secrets(None))
            raise AssertionError("flag off must be a 404")
        except HTTPException as exc:
            assert exc.status_code == 404
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": True}

        async def good():
            return csd.listing([])
        aws_service.list_secrets_inventory = good
        out = _run(aws.aws_secrets(None))
        assert out["state"] == "ok" and out["cached_at"] == "now" and out["cloud"] == "aws"

        async def bad():
            raise aws_service.AWSError("boom")
        aws_service.list_secrets_inventory = bad
        try:
            _run(aws.aws_secrets(None))
            raise AssertionError("an AWS failure must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        (feature_flags.flags, cache_service.get_or_refresh,
         aws_service.list_secrets_inventory) = saved


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def test_nothing_reads_a_value_or_changes_a_secret():
    # Calls, not names: the policy checker has to match the GetSecretValue action string.
    banned = re.compile(r"\.(get_secret_value|batch_get_secret_value|put_secret_value|"
                        r"update_secret|delete_secret|rotate_secret|restore_secret|"
                        r"put_resource_policy|delete_resource_policy|create_secret|"
                        r"set_secret|purge_deleted_secret|post|put|delete|patch)\(|"
                        r":access|/versions/[^?]", re.I)
    src = _read("web_dashboard", "services", "cloud_secret_discovery.py")
    code = re.sub(r'"""[\s\S]*?"""|#.*', "", src)
    assert not banned.search(code), banned.search(code).group(0)
    for module, fn in (("aws_service", "async def list_secrets_inventory"),
                       ("azure_service", "async def list_key_vault_secrets"),
                       ("gcp_service", "def _list_secret_manager_secrets_sync")):
        svc = _read("web_dashboard", "services", f"{module}.py")
        wrapper = svc.split(fn, 1)[1].split("\nasync def ", 1)[0].split("\ndef ", 1)[0]
        wrapper = re.sub(r'"""[\s\S]*?"""|#.*', "", wrapper)
        assert not banned.search(wrapper), (module, banned.search(wrapper).group(0))
        assert ":access" not in wrapper and "getSecret" not in wrapper, module


def test_the_routes_are_get_only_admin_gated_and_registered():
    from _routes import all_routes
    from web_dashboard.main import app
    paths = {getattr(r, "path", "") for r in all_routes(app)}
    for cloud in ("aws", "azure", "gcp"):
        assert f"/api/{cloud}/secrets" in paths, cloud
        src = _read("web_dashboard", "api", f"{cloud}.py")
        block = src.split('@router.get("/secrets"', 1)[1].split("@router.get(", 1)[0]
        assert "Depends(require_admin)" in block and "status_code=404" in block, cloud
        assert "csd.with_references(result)" in block, cloud
        assert not re.search(r"@router\.(post|put|patch|delete)\(\"/secrets", src), cloud


def _route(module, fn_name, svc, fetch_name, error_cls, cloud):
    from fastapi import HTTPException
    from web_dashboard.services import cache_service, feature_flags
    route = getattr(module, fn_name)
    saved = (feature_flags.flags, cache_service.get_or_refresh, getattr(svc, fetch_name))

    async def fake_refresh(key, ttl, fetch):
        assert key == f"{cloud}_secrets_inventory"
        return await fetch(), "now"
    cache_service.get_or_refresh = fake_refresh
    try:
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": False}
        try:
            _run(route(None))
            raise AssertionError("flag off must be a 404")
        except HTTPException as exc:
            assert exc.status_code == 404
        feature_flags.flags = lambda: {"cloud_identity_discovery_enabled": True}

        async def good():
            return csd.listing([])
        setattr(svc, fetch_name, good)
        joined = []
        real_join = csd.with_references
        csd.with_references = lambda r: joined.append(cloud) or {**r, "joined": True}
        try:
            out = _run(route(None))
        finally:
            csd.with_references = real_join
        assert out["state"] == "ok" and out["cloud"] == cloud and out["joined"]
        assert joined == [cloud]

        async def bad():
            raise error_cls("boom")
        setattr(svc, fetch_name, bad)
        try:
            _run(route(None))
            raise AssertionError("a provider failure must be a 503")
        except HTTPException as exc:
            assert exc.status_code == 503
    finally:
        feature_flags.flags, cache_service.get_or_refresh = saved[:2]
        setattr(svc, fetch_name, saved[2])


def test_the_azure_and_gcp_routes():
    from web_dashboard.api import azure, gcp
    from web_dashboard.services import azure_service, gcp_service
    _route(azure, "azure_secrets", azure_service, "list_key_vault_secrets",
           azure_service.AzureError, "azure")
    _route(gcp, "gcp_secrets", gcp_service, "list_secret_manager_secrets",
           gcp_service.GCPError, "gcp")


def test_the_azure_wrapper_sends_each_token_to_its_own_plane():
    import httpx
    from web_dashboard.services import azure_service
    sent = []

    class _Tok:
        def __init__(self, t):
            self.token = t

    class _Cred:
        def get_token(self, scope):
            return _Tok({"https://management.azure.com/.default": "arm-tok",
                         "https://vault.azure.net/.default": "kv-tok"}[scope])

    async def creds():
        return _Cred(), SUB

    def handler(request):
        sent.append((request.url.host, request.headers["Authorization"]))
        if request.url.host == "management.azure.com":
            return httpx.Response(200, json={"value": [
                {"name": "kv-prod", "properties": {"vaultUri": "https://kv-prod.vault.azure.net/"}}]})
        return httpx.Response(200, json={"value": [
            {"id": _KV_ID.format(v="kv-prod", n="a"), "attributes": {"created": _ts(1)}}]})
    real = httpx.Client
    saved = azure_service._ensure_creds, httpx.Client
    azure_service._ensure_creds = creds
    httpx.Client = lambda **kw: real(transport=httpx.MockTransport(handler), **kw)
    try:
        out = _run(azure_service.list_key_vault_secrets())
    finally:
        azure_service._ensure_creds, httpx.Client = saved
    assert out["count"] == 1
    assert sent == [("management.azure.com", "Bearer arm-tok"),
                    ("kv-prod.vault.azure.net", "Bearer kv-tok")]


def test_the_gcp_wrapper_lists_the_configured_project():
    from web_dashboard.services import gcp_service

    class _Resp:
        status_code = 200

        def json(self):
            raise ValueError("no body")

    class _Session:
        def get(self, url, timeout=None):
            assert url.startswith(_SM + "/projects/" + PROJECT + "/secrets?"), url
            return _Resp()
    saved = gcp_service._authed_session, gcp_service._gcp_project
    gcp_service._authed_session = lambda: _Session()
    gcp_service._gcp_project = lambda: PROJECT
    try:
        out = _run(gcp_service.list_secret_manager_secrets())
    finally:
        gcp_service._authed_session, gcp_service._gcp_project = saved
    assert out["state"] == "ok" and out["secrets"] == []


def test_the_docs_advise_only_roles_that_cannot_read_a_value():
    doc = _read("docs", "clouds", "cloud-credentials.md")
    rows = [line for line in doc.splitlines() if line.startswith("| Azure Key Vault |")]
    assert rows and "Key Vault Reader" in rows[0] and "Secrets User" not in rows[0]
    least = doc.split("## Least privilege", 1)[1].split("\n## ", 1)[0]
    for line in least.splitlines():
        if line.startswith("| AWS |") or line.startswith("| Azure |") or line.startswith("| GCP |"):
            grant = line.split("|")[2]
            assert not re.search(r"GetSecretValue|Secrets User|Secrets Officer|secretAccessor|"
                                 r"secretmanager\.admin|Key Vault Administrator", grant), line


def test_the_page_reads_the_secrets_route_and_never_a_value():
    from web_dashboard.main import templates
    templates.env.get_template("identities/index.html")
    src = _read("web_dashboard", "templates", "identities", "index.html")
    assert "'/api/' + c.key + '/secrets'" in src
    assert not re.search(r"SecretString|SecretBinary|secret_value", src, re.I)
    assert not re.search(r"API\.(post|put|patch|delete)\(|\bfetch\(|\bmethod:", src)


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
