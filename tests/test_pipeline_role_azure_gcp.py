"""Narrow pipeline trusts on Azure and GCP: what is built, what is refused, what is deleted.

The AWS half is ``test_pipeline_role.py``. The same promises, kept per cloud:

  * **Narrow, and checked.** An Azure credential is one exact subject; a GCP provider's
    condition pins the subject and the grant names that one principal. Each is run through
    the discovery page's own breadth test before anything is sent.
  * **Nothing shared is created, nothing is adopted.** A missing identity, pool or service
    account is refused; an existing credential, provider or grant is refused.
  * **Only ours is deleted.** An Azure credential must still hold this row's issuer and
    subject; a GCP provider must carry this row's id; only this row's principal is removed.

Run: python tests/test_pipeline_role_azure_gcp.py   (or under pytest)
"""
import copy
import os
import sys
import tempfile
from datetime import datetime

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="piperole-ag-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-pipeline-role-ag")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("piperole_ag")

from web_dashboard.database import PipelineRole, SessionLocal  # noqa: E402
from web_dashboard.services import pipeline_role_service as prs  # noqa: E402
from web_dashboard.services import pipeline_trust as pt  # noqa: E402

SUB = "repo:my-org/app:ref:refs/heads/main"
GH = "https://token.actions.githubusercontent.com"
SA = "deploy-app@my-project.iam.gserviceaccount.com"
POOL = "projects/123456/locations/global/workloadIdentityPools/ci-pool"
MEMBER = f"principal://iam.googleapis.com/{POOL}/subject/{SUB}"
ARM = "https://management.azure.com/subscriptions/sub-1/resourceGroups/rg-ci/providers/" \
      "Microsoft.ManagedIdentity/userAssignedIdentities/deployer"
IAM = "https://iam.googleapis.com/v1"


def _read(*parts):
    with open(os.path.join(_ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


def _refused(fn, *args, contains="", **kw):
    try:
        fn(*args, **kw)
    except prs.PipelineRoleError as exc:
        assert contains in str(exc), (contains, str(exc))
        return str(exc)
    raise AssertionError(f"{fn.__name__}{args} was not refused")


def _row(cloud, rid="row-12345678", **kw):
    fields = dict(id=rid, cloud=cloud, platform="github", repository="my-org/app",
                  ref_kind="branch", ref_name="main", subject=SUB, policy_arn="",
                  status="creating")
    if cloud == "azure":
        fields.update(target="rg-ci/deployer", role_name=prs.name_for("azure", "my-org/app", rid))
    else:
        fields.update(target=SA, pool="ci-pool", role_name=prs.name_for("gcp", "my-org/app", rid))
    fields.update(kw)
    return PipelineRole(**fields)


# ── pure ──────────────────────────────────────────────────────────────────────

def test_names_fit_each_clouds_rules():
    import re
    rid = "ABCDEF12-rest"
    az = prs.name_for("azure", "my.org/app", rid)
    assert az == "ci-my-org-app-abcdef12" and re.fullmatch(r"[A-Za-z0-9][\w-]{2,119}", az)
    assert len(prs.name_for("azure", "o/" + "x" * 200, rid)) == 64
    g = prs.name_for("gcp", "My_Org/App.Svc", rid)
    assert g == "ci-my-org-app-svc-abcdef12" and re.fullmatch(r"[a-z0-9-]{4,32}", g)
    long = prs.name_for("gcp", "o/" + "y" * 100, rid)
    assert len(long) == 32 and not long.startswith("gcp-")
    assert prs.name_for("aws", "my-org/app", rid) == prs.role_name_for("my-org/app", rid)


def test_azure_and_gcp_targets_are_validated():
    assert prs.check_azure_target(" rg-ci ", "deployer") == "rg-ci/deployer"
    _refused(prs.check_azure_target, "rg.", "deployer", contains="resource group")
    _refused(prs.check_azure_target, "rg/x", "deployer", contains="resource group")
    _refused(prs.check_azure_target, "rg", "d", contains="managed identity name")
    _refused(prs.check_azure_target, "rg", "-dep", contains="managed identity name")
    assert prs.check_gcp_target(SA.upper(), "ci-pool", SUB) == (SA, "ci-pool")
    for bad in ("123@developer.gserviceaccount.com", "deploy@my-project.iam.gserviceaccount.co",
                "x@my-project.iam.gserviceaccount.com", "a/b@c.iam.gserviceaccount.com"):
        _refused(prs.check_gcp_target, bad, "ci-pool", SUB, contains="user-managed")
    for bad in ("gcp-pool", "Pool", "ab", "a" * 33, "pool-"):
        _refused(prs.check_gcp_target, SA, bad, SUB, contains="pool id")
    _refused(prs.check_gcp_target, SA, "ci-pool", "repo:o/a:ref:refs/heads/" + "b" * 120,
             contains="127 bytes")


def test_the_azure_credential_is_one_exact_subject_and_reads_narrow():
    body = prs.azure_credential_body("github", SUB)
    assert body == {"properties": {"issuer": GH, "subject": SUB,
                                   "audiences": ["api://AzureADTokenExchange"]}}
    prs.assert_narrow_azure(body)
    gl = prs.azure_credential_body("gitlab", "project_path:g/a:ref_type:branch:ref:main")
    assert gl["properties"]["issuer"] == "https://gitlab.com"
    prs.assert_narrow_azure(gl)
    wide = {"properties": {"issuer": GH, "claimsMatchingExpression": {
        "value": "claims['sub'] matches 'repo:my-org/*'"}}}
    _refused(prs.assert_narrow_azure, wide, contains="nothing was created")
    _refused(prs.assert_narrow_azure, {"properties": {"issuer": "https://other", "subject": SUB}})


def test_the_gcp_provider_and_grant_both_read_narrow():
    prov = prs.gcp_provider_body("github", SUB, "row-1")
    assert prov["attributeCondition"] == f"assertion.sub == '{SUB}'"
    assert prov["attributeMapping"] == {"google.subject": "assertion.sub"}
    assert prov["oidc"] == {"issuerUri": GH}
    assert "row-1" in prov["description"] and len(prov["displayName"]) <= 32
    assert prs.gcp_member(POOL, SUB) == MEMBER
    prs.assert_narrow_gcp("github", prov, POOL, MEMBER)
    # Either gate wide is refused.
    wide = dict(prov, attributeCondition="assertion.repository_owner == 'my-org'")
    _refused(prs.assert_narrow_gcp, "github", wide, POOL, MEMBER, contains="nothing was created")
    _refused(prs.assert_narrow_gcp, "github", prov, POOL,
             f"principalSet://iam.googleapis.com/{POOL}/*")
    # The breadth test is the discovery page's own.
    assert pt.condition_breadth("github", prov["attributeCondition"]) == pt.BREADTH_NARROW


# ── register ──────────────────────────────────────────────────────────────────

class _Patched:
    def __init__(self, *triples):
        self.triples, self.saved = triples, []

    def __enter__(self):
        for obj, name, value in self.triples:
            self.saved.append((obj, name, getattr(obj, name)))
            setattr(obj, name, value)
        return self

    def __exit__(self, *a):
        for obj, name, value in reversed(self.saved):
            setattr(obj, name, value)


def _env():
    from web_dashboard.services import config_service, expiry_policy, job_service
    created = []

    def create_job(db, job_type, created_by, workgroup=None, metadata=None):
        created.append(metadata)
        return type("J", (), {"id": f"job-{len(created)}"})()
    return created, (
        (config_service, "get_bool", lambda key, default=False: True),
        (expiry_policy, "default_expiry_for_kind", lambda kind, **kw: datetime(2027, 1, 1)),
        (job_service, "create_job", create_job),
        (job_service, "set_running", lambda db, jid: None),
        (job_service, "set_completed", lambda db, jid, result=None: None),
        (job_service, "set_failed", lambda db, jid, error: None))


def test_register_records_azure_and_gcp_rows():
    created, patches = _env()
    db = SessionLocal()
    base = dict(platform="github", repository="my-org/app", ref_kind="branch",
                ref_name="main", created_by="alice")
    try:
        with _Patched(*patches):
            az = prs.register(db, cloud="azure", resource_group="rg-ci", identity="deployer",
                              **base)
            gc = prs.register(db, cloud="gcp", service_account=SA, pool="ci-pool", **base)
            _refused(prs.register, db, cloud="oci", **base, contains="cloud must be")
            _refused(prs.register, db, cloud="azure", resource_group="", identity="deployer",
                     **base, contains="resource group")
            _refused(prs.register, db, cloud="gcp", service_account=SA, pool="gcp-x", **base,
                     contains="pool id")
        a, g = prs.get_row(db, az["id"]), prs.get_row(db, gc["id"])
        assert (a.cloud, a.target, a.pool, a.policy_arn) == ("azure", "rg-ci/deployer", None, "")
        assert a.role_name == prs.name_for("azure", "my-org/app", a.id)
        assert (g.cloud, g.target, g.pool) == ("gcp", SA, "ci-pool")
        assert g.role_name == prs.name_for("gcp", "my-org/app", g.id)
        assert [m["action"] for m in created] == ["create", "create"]
        d = prs.describe(g)
        assert d["target"] == SA and d["pool"] == "ci-pool" and d["policy_arn"] == ""
    finally:
        db.query(PipelineRole).delete()
        db.commit()
        db.close()


# ── Azure, on a fake ARM ──────────────────────────────────────────────────────

class _FakeArm:
    """ARM as far as the module uses it: the identity, and credentials keyed by URL."""
    def __init__(self, identity=True, fics=None, fail=None):
        self.identity, self.fics, self.fail, self.calls = identity, dict(fics or {}), fail or {}, []

    def __call__(self, method, url, body=None):
        self.calls.append((method, url.split("?")[0], body))
        path = url.split("?")[0]
        if (method, "fic" if "/federatedIdentityCredentials/" in path else "id") in self.fail:
            return self.fail[(method, "fic" if "/federatedIdentityCredentials/" in path else "id")]
        if "/federatedIdentityCredentials/" not in path:
            return (200, {"id": path}) if self.identity else (404, {})
        if method == "GET":
            return (200, self.fics[path]) if path in self.fics else (404, {})
        if method == "PUT":
            self.fics[path] = body
            return 201, {"id": path[len("https://management.azure.com"):], **body}
        if method == "DELETE":
            self.fics.pop(path, None)
            return 200, {}
        raise AssertionError(method)

    def methods(self):
        return [m for m, _u, _b in self.calls]


def _fic_url(row):
    return f"{ARM}/federatedIdentityCredentials/{row.role_name}"


def test_azure_create_adds_one_credential_to_an_existing_identity():
    row = _row("azure")
    arm = _FakeArm()
    out = prs.create_azure_sync(arm, "sub-1", row)
    assert out["provider_arn"] == GH and out["role_arn"].endswith(row.role_name)
    assert arm.methods() == ["GET", "GET", "PUT"]
    (_m, url, body), = [c for c in arm.calls if c[0] == "PUT"]
    assert url == _fic_url(row) and body["properties"]["subject"] == SUB


def test_azure_create_refuses_a_missing_identity_or_existing_credential():
    row = _row("azure")
    _refused(prs.create_azure_sync, _FakeArm(identity=False), "sub-1", row,
             contains="does not create one")
    arm = _FakeArm(fics={_fic_url(row): {"properties": {}}})
    _refused(prs.create_azure_sync, arm, "sub-1", row, contains="left alone rather than adopted")
    assert "PUT" not in arm.methods()
    _refused(prs.create_azure_sync, _FakeArm(), "", row, contains="azure_subscription_id")
    arm = _FakeArm(fail={("PUT", "fic"): (409, {"error": {"message": "concurrent write"}})})
    assert "concurrent write" in _refused(prs.create_azure_sync, arm, "sub-1", row,
                                          contains="HTTP 409")
    _refused(prs.create_azure_sync, _FakeArm(fail={("GET", "id"): (403, {})}), "sub-1", row,
             contains="reading the managed identity returned HTTP 403")
    _refused(prs.create_azure_sync, _FakeArm(fail={("GET", "fic"): (500, "x")}), "sub-1", row,
             contains="HTTP 500")


def test_azure_destroy_deletes_only_a_credential_still_holding_this_subject():
    row = _row("azure", role_arn="/created")
    ours = {"properties": {"issuer": GH, "subject": SUB}}
    arm = _FakeArm(fics={_fic_url(row): ours})
    assert prs.destroy_azure_sync(arm, "sub-1", row) == "the federated credential was deleted"
    assert arm.methods() == ["GET", "DELETE"]
    arm = _FakeArm(fics={_fic_url(row): {"properties": {"issuer": GH, "subject": "repo:x/y:*"}}})
    _refused(prs.destroy_azure_sync, arm, "sub-1", row, contains="left alone")
    assert "DELETE" not in arm.methods()
    assert prs.destroy_azure_sync(_FakeArm(), "sub-1", row) == \
        "the federated credential was already gone"
    # A create that never succeeded touches nothing: the name may be someone else's.
    arm = _FakeArm(fics={_fic_url(row): ours})
    assert prs.destroy_azure_sync(arm, "sub-1", _row("azure")) == "nothing had been created"
    assert arm.calls == []
    _refused(prs.destroy_azure_sync, _FakeArm(fail={("GET", "fic"): (403, {})}), "sub-1", row,
             contains="HTTP 403")
    arm = _FakeArm(fics={_fic_url(row): ours}, fail={("DELETE", "fic"): (409, {})})
    _refused(prs.destroy_azure_sync, arm, "sub-1", row, contains="deleting")


# ── GCP, on a fake IAM ────────────────────────────────────────────────────────

class _FakeGcp:
    def __init__(self, pool=True, policy=None, providers=None, fail=None, sa=True):
        self.pool, self.sa, self.fail, self.calls = pool, sa, fail or {}, []
        self.policy = policy if policy is not None else {
            "version": 1, "etag": "e1",
            "bindings": [{"role": "roles/iam.workloadIdentityUser",
                          "members": ["serviceAccount:other@x.iam.gserviceaccount.com"]}]}
        self.providers = dict(providers or {})

    def __call__(self, method, url, body=None):
        self.calls.append((method, url, copy.deepcopy(body)))
        for (m, part), answer in self.fail.items():
            if m == method and part in url:
                return answer
        if url.endswith("/workloadIdentityPools/ci-pool"):
            return (200, {"name": POOL}) if self.pool is True else \
                (200, self.pool) if self.pool else (404, {})
        if ":getIamPolicy" in url:
            return (200, copy.deepcopy(self.policy)) if self.sa else (404, {})
        if ":setIamPolicy" in url:
            self.policy = body["policy"]
            return 200, self.policy
        if "/providers?workloadIdentityPoolProviderId=" in url:
            pid = url.rsplit("=", 1)[1]
            self.providers[f"{POOL}/providers/{pid}"] = body
            return 200, {"name": "operations/x", "done": False}
        if "/providers/" in url:
            name = url[len(IAM) + 1:]
            if method == "GET":
                return (200, self.providers[name]) if name in self.providers else (404, {})
            if method == "DELETE":
                self.providers.pop(name, None)
                return 200, {}
        raise AssertionError((method, url))

    def members(self):
        return [m for b in self.policy.get("bindings", [])
                if b["role"] == "roles/iam.workloadIdentityUser" for m in b["members"]]


def test_gcp_create_adds_a_provider_and_grants_one_principal():
    row = _row("gcp")
    gcp = _FakeGcp()
    out = prs.create_gcp_sync(gcp, "my-project", row)
    assert out == {"role_arn": f"{POOL}/providers/{row.role_name}", "provider_arn": GH}
    assert gcp.members() == ["serviceAccount:other@x.iam.gserviceaccount.com", MEMBER]
    assert gcp.providers[out["role_arn"]]["attributeCondition"] == f"assertion.sub == '{SUB}'"
    (_m, _u, sent), = [c for c in gcp.calls if ":getIamPolicy" in c[1]]
    assert sent == {"options": {"requestedPolicyVersion": 3}}
    # With no unconditioned binding for the role, a new one is added beside the condition.
    cond = {"version": 3, "bindings": [{"role": "roles/iam.workloadIdentityUser",
                                        "members": ["user:a@b.c"], "condition": {"title": "t"}}]}
    gcp = _FakeGcp(policy=cond)
    prs.create_gcp_sync(gcp, "my-project", _row("gcp", rid="row-2"))
    assert gcp.policy["version"] == 3 and len(gcp.policy["bindings"]) == 2
    assert gcp.policy["bindings"][0]["members"] == ["user:a@b.c"]
    gcp = _FakeGcp(policy={})
    prs.create_gcp_sync(gcp, "my-project", _row("gcp", rid="row-3"))
    assert gcp.members() == [MEMBER]


def test_gcp_create_refuses_what_is_missing_or_already_there():
    row = _row("gcp")
    _refused(prs.create_gcp_sync, _FakeGcp(), " ", row, contains="gcp_project_id")
    _refused(prs.create_gcp_sync, _FakeGcp(pool=None), "my-project", row,
             contains="does not create one")
    _refused(prs.create_gcp_sync, _FakeGcp(pool={"name": POOL, "state": "DELETED"}),
             "my-project", row, contains="does not create one")
    _refused(prs.create_gcp_sync, _FakeGcp(pool={"name": POOL, "disabled": True}),
             "my-project", row, contains="disabled")
    _refused(prs.create_gcp_sync, _FakeGcp(fail={("GET", "ci-pool"): (403, {})}),
             "my-project", row, contains="HTTP 403")
    _refused(prs.create_gcp_sync, _FakeGcp(sa=False), "my-project", row,
             contains="service account")
    _refused(prs.create_gcp_sync, _FakeGcp(fail={("POST", ":getIamPolicy"): (403, {})}),
             "my-project", row, contains="HTTP 403")
    held = {"bindings": [{"role": "roles/iam.workloadIdentityUser", "members": [MEMBER]}]}
    gcp = _FakeGcp(policy=held)
    _refused(prs.create_gcp_sync, gcp, "my-project", row, contains="rather than adopted")
    assert not gcp.providers
    gcp = _FakeGcp(fail={("POST", "workloadIdentityPoolProviderId"): (409, {})})
    _refused(prs.create_gcp_sync, gcp, "my-project", row, contains="already exists")
    gcp = _FakeGcp(fail={("POST", "workloadIdentityPoolProviderId"): (400, {})})
    _refused(prs.create_gcp_sync, gcp, "my-project", row, contains="creating the pool provider")


def test_gcp_a_failed_grant_removes_the_new_provider():
    row = _row("gcp")
    gcp = _FakeGcp(fail={("POST", ":setIamPolicy"): (409, {"error": {"message": "etag"}})})
    _refused(prs.create_gcp_sync, gcp, "my-project", row, contains="etag")
    assert gcp.calls[-1][0] == "DELETE" and not gcp.providers


def test_gcp_destroy_removes_only_this_principal_then_the_provider():
    row = _row("gcp", role_arn=f"{POOL}/providers/ci-x")
    others = ["serviceAccount:other@x.iam.gserviceaccount.com"]
    policy = {"bindings": [{"role": "roles/iam.workloadIdentityUser", "members": others + [MEMBER]},
                           {"role": "roles/viewer", "members": [MEMBER]}]}
    mine = {f"{POOL}/providers/ci-x": {"description": f"dashboard-pipeline-role {row.id}"}}
    gcp = _FakeGcp(policy=policy, providers=mine)
    assert prs.destroy_gcp_sync(gcp, "p", row) == "the grant was removed and the provider deleted"
    assert gcp.members() == others and not gcp.providers
    # A role this row did not grant is not touched.
    assert {"role": "roles/viewer", "members": [MEMBER]} in gcp.policy["bindings"]
    # A binding left empty is dropped.
    gcp = _FakeGcp(policy={"bindings": [{"role": "roles/iam.workloadIdentityUser",
                                         "members": [MEMBER]}]}, providers=mine)
    prs.destroy_gcp_sync(gcp, "p", row)
    assert gcp.policy["bindings"] == []


def test_gcp_destroy_leaves_a_provider_that_is_not_ours_and_copes_with_gone():
    row = _row("gcp", role_arn=f"{POOL}/providers/ci-x")
    held = {"bindings": [{"role": "roles/iam.workloadIdentityUser", "members": [MEMBER]}]}
    theirs = {f"{POOL}/providers/ci-x": {"description": "someone else's"}}
    gcp = _FakeGcp(policy=copy.deepcopy(held), providers=theirs)
    _refused(prs.destroy_gcp_sync, gcp, "p", row, contains="left alone")
    assert gcp.members() == [MEMBER] and gcp.providers
    # Provider already gone: the grant is still removed.
    gcp = _FakeGcp(policy=copy.deepcopy(held))
    assert "already gone" in prs.destroy_gcp_sync(gcp, "p", row) and gcp.members() == []
    gone = {f"{POOL}/providers/ci-x": {"state": "DELETED"}}
    assert "already gone" in prs.destroy_gcp_sync(_FakeGcp(providers=gone), "p", row)
    # Service account gone: its grants went with it; the provider is still deleted.
    mine = {f"{POOL}/providers/ci-x": {"description": f"x {row.id}"}}
    gcp = _FakeGcp(sa=False, providers=mine)
    assert prs.destroy_gcp_sync(gcp, "p", row).endswith("provider deleted") and not gcp.providers
    # Nothing created: nothing touched.
    gcp = _FakeGcp()
    assert prs.destroy_gcp_sync(gcp, "p", _row("gcp")) == "nothing had been created"
    assert gcp.calls == []
    _refused(prs.destroy_gcp_sync, _FakeGcp(fail={("GET", "/providers/"): (500, {})}), "p", row,
             contains="HTTP 500")
    _refused(prs.destroy_gcp_sync, _FakeGcp(fail={("POST", ":getIamPolicy"): (403, {})},
                                            providers=mine), "p", row, contains="HTTP 403")
    _refused(prs.destroy_gcp_sync, _FakeGcp(fail={("DELETE", "/providers/"): (403, {})},
                                            providers=mine), "p", row, contains="deleting")


# ── the worker dispatches by cloud ────────────────────────────────────────────

def test_the_worker_runs_each_cloud_in_its_own_pool():
    import asyncio
    from web_dashboard.services import azure_service, gcp_service
    _created, patches = _env()
    arm, gcp = _FakeArm(), _FakeGcp()

    async def arm_call(fn, *args):
        return fn(arm, "sub-1", *args)

    async def iam_call(fn, *args):
        return fn(gcp, "my-project", *args)
    db = SessionLocal()
    try:
        a, g = _row("azure", rid="w-az"), _row("gcp", rid="w-gcp")
        a.expires_at = g.expires_at = datetime(2027, 1, 1)
        db.add_all([a, g])
        db.commit()
        with _Patched(*patches, (azure_service, "arm_call", arm_call),
                      (gcp_service, "iam_call", iam_call)):
            asyncio.run(prs.run(db, row_id="w-az", job_id="j", action="create"))
            asyncio.run(prs.run(db, row_id="w-gcp", job_id="j", action="create"))
            db.refresh(a)
            db.refresh(g)
            assert a.status == g.status == "active"
            assert a.provider_arn == GH and g.role_arn.startswith(POOL)
            a.status = g.status = "deleting"
            db.commit()
            asyncio.run(prs.run(db, row_id="w-az", job_id="j", action="destroy"))
            asyncio.run(prs.run(db, row_id="w-gcp", job_id="j", action="destroy"))
        db.refresh(a)
        db.refresh(g)
        assert a.status == g.status == "deleted" and a.expires_at is None
        assert not arm.fics and not gcp.providers and MEMBER not in gcp.members()
    finally:
        db.query(PipelineRole).delete()
        db.commit()
        db.close()


def test_the_cloud_callers_pass_a_json_call():
    """``azure_service._json_caller`` and ``gcp_service._iam_call_sync`` wrap one HTTP client."""
    from web_dashboard.services import azure_service, gcp_service

    class Resp:
        def __init__(self, status, body):
            self.status_code, self._body = status, body

        def json(self):
            if self._body is None:
                raise ValueError("not json")
            return self._body

    class Client:
        def __init__(self):
            self.sent = []

        def request(self, method, url, json=None, headers=None, timeout=None):
            self.sent.append((method, url, json, headers))
            return Resp(200, {"ok": 1}) if method == "GET" else Resp(204, None)

    c = Client()
    call = azure_service._json_caller(c, "tok")
    assert call("GET", "u") == (200, {"ok": 1})
    assert call("DELETE", "u", {"a": 1}) == (204, {})
    assert c.sent[0][3] == {"Authorization": "Bearer tok"}
    session = Client()
    with _Patched((gcp_service, "_authed_session", lambda: session),
                  (gcp_service, "_gcp_project", lambda: "my-project")):
        out = gcp_service._iam_call_sync(lambda call, project, x: (call("GET", "v"), project, x), 7)
    assert out == ((200, {"ok": 1}), "my-project", 7)


def test_the_migration_and_docs_name_the_new_columns():
    from web_dashboard import schema_migrations as sm
    names = [m.name for m in sm.MIGRATIONS]
    assert "0024_pipeline_role_targets" in names
    doc = _read("docs", "preview", "pipeline-trust.md")
    assert "## Creating a narrow trust on Azure" in doc and "## Creating a narrow trust on GCP" in doc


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
