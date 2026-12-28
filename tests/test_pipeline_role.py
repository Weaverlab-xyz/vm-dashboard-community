"""Building a narrow IAM role for one CI/CD pipeline, and taking it down.

The load-bearing tests, in order of what they would cost if they were wrong:

  * **Only a narrow trust is ever sent.** The subject is assembled from validated parts, a
    wildcard anywhere is refused, and the finished policy must read ``narrow`` to the same
    test the discovery page uses.
  * **Nothing shared is created or changed, and nothing is adopted.** A missing OIDC
    provider or audience is refused; an existing role name is refused.
  * **Only ours is deleted.** A role without this row's tag is left alone.
  * **Opt-in, and never without a timer.** Writes off refuses; no auto-delete timer refuses.
  * **The reaper can reach it**, through the same teardown as the Delete button.

Run: python tests/test_pipeline_role.py   (or under pytest)
"""
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timedelta

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

_TMPDB = os.path.join(tempfile.mkdtemp(prefix="piperole-"), "test.db")
os.environ["DATABASE_URL"] = f"sqlite:///{_TMPDB}"
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-for-pipeline-role")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from _schema import build_schema  # noqa: E402

build_schema("piperole")

from web_dashboard.database import PipelineRole, SessionLocal  # noqa: E402
from web_dashboard.services import pipeline_role_service as prs  # noqa: E402

GH = "token.actions.githubusercontent.com"
GH_ARN = f"arn:aws:iam::111122223333:oidc-provider/{GH}"
GL_ARN = "arn:aws:iam::111122223333:oidc-provider/gitlab.com"
READONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"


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


# ── pure: the subject, the policy ARN, the trust policy ──────────────────────

def test_subjects_are_assembled_exactly():
    assert prs.subject_for("github", "my-org/app", "branch", "main") == \
        "repo:my-org/app:ref:refs/heads/main"
    assert prs.subject_for("GitHub ", " my-org/app", "environment", "prod") == \
        "repo:my-org/app:environment:prod"
    assert prs.subject_for("github", "my-org/app", "branch", "release/2.1") == \
        "repo:my-org/app:ref:refs/heads/release/2.1"
    assert prs.subject_for("gitlab", "grp/sub/app", "branch", "main") == \
        "project_path:grp/sub/app:ref_type:branch:ref:main"


def test_anything_that_could_widen_the_subject_is_refused():
    cases = [
        ("bitbucket", "a/b", "branch", "main", "platform"),
        ("github", "my-org/*", "branch", "main", "owner/name"),
        ("github", "my-org/app/extra", "branch", "main", "owner/name"),
        ("github", "my-org", "branch", "main", "owner/name"),
        ("gitlab", "app", "branch", "main", "group/"),
        ("github", "my-org/app", "branch", "main*", "branch name"),
        ("github", "my-org/app", "branch", "ma?n", "branch name"),
        ("github", "my-org/app", "branch", "../main", "branch name"),
        ("github", "my-org/app", "branch", "feature/", "branch name"),
        ("github", "my-org/app", "branch", "", "branch name"),
        ("github", "my-org/app", "environment", "prod/eu", "environment name"),
        ("github", "my-org/app", "tag", "v1", "not 'tag'"),
        ("gitlab", "grp/app", "environment", "prod", "not part of its subject"),
    ]
    for platform, repo, kind, ref, why in cases:
        _refused(prs.subject_for, platform, repo, kind, ref, contains=why)


def test_policy_arns_are_checked_and_admin_equivalents_refused():
    assert prs.check_policy_arn(f" {READONLY} ") == READONLY
    assert prs.check_policy_arn("arn:aws:iam::111122223333:policy/team/deploy-app")
    assert prs.check_policy_arn("arn:aws-us-gov:iam::aws:policy/ReadOnlyAccess")
    _refused(prs.check_policy_arn, "arn:aws:iam::aws:policy/AdministratorAccess",
             contains="grant itself anything")
    _refused(prs.check_policy_arn, "arn:aws:iam::111122223333:policy/x/IAMFullAccess",
             contains="refused")
    for bad in ("ReadOnlyAccess", "arn:aws:iam::12:policy/x", "arn:aws:s3:::bucket",
                f"{READONLY} extra", ""):
        _refused(prs.check_policy_arn, bad, contains="managed policy ARN")


def test_the_trust_policy_is_one_exact_subject_and_reads_narrow():
    sub = prs.subject_for("github", "my-org/app", "branch", "main")
    doc = prs.trust_policy("github", GH_ARN, sub)
    (st,) = doc["Statement"]
    assert st["Principal"] == {"Federated": GH_ARN}
    assert st["Action"] == "sts:AssumeRoleWithWebIdentity"
    assert st["Condition"] == {"StringEquals": {f"{GH}:sub": sub, f"{GH}:aud": "sts.amazonaws.com"}}
    prs.assert_narrow("github", GH_ARN, doc)
    gl = prs.trust_policy("gitlab", GL_ARN, "project_path:g/a:ref_type:branch:ref:main")
    assert gl["Statement"][0]["Condition"]["StringEquals"]["gitlab.com:aud"] == "https://gitlab.com"
    prs.assert_narrow("gitlab", GL_ARN, gl)


def test_a_wide_policy_would_be_caught_by_the_self_check():
    doc = prs.trust_policy("github", GH_ARN, "repo:my-org/app:ref:refs/heads/main")
    doc["Statement"][0]["Condition"] = {"StringLike": {f"{GH}:sub": "repo:my-org/*"}}
    _refused(prs.assert_narrow, "github", GH_ARN, doc, contains="nothing was created")
    doc["Statement"][0].pop("Condition")
    _refused(prs.assert_narrow, "github", GH_ARN, doc)


def test_role_names_fit_iam():
    rid = "0123456789abcdef-rest"
    assert prs.role_name_for("my-org/app", rid) == "ci-my-org-app-01234567"
    long = prs.role_name_for("g/" + "x" * 200, rid)
    assert len(long) == 64 and long.endswith("-01234567")
    assert re.fullmatch(r"[\w+=,.@-]+", prs.role_name_for("grp/sub group/a", rid))


# ── rows, opt-in and the timer ────────────────────────────────────────────────

class _Patched:
    """Swap attributes for the length of a with-block."""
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


class _Jobs:
    """job_service, as far as the module uses it."""
    def __init__(self):
        self.created, self.running, self.completed, self.failed = [], [], [], []

    def create_job(self, db, job_type, created_by, workgroup=None, metadata=None):
        job = type("J", (), {"id": f"job-{len(self.created) + 1}"})()
        self.created.append((job_type, created_by, metadata))
        return job

    def patches(self):
        from web_dashboard.services import job_service
        return ((job_service, "create_job", self.create_job),
                (job_service, "set_running", lambda db, jid: self.running.append(jid)),
                (job_service, "set_completed",
                 lambda db, jid, result=None: self.completed.append((jid, result))),
                (job_service, "set_failed",
                 lambda db, jid, error: self.failed.append((jid, error))))


def _setup(writes=True, expiry=True):
    from web_dashboard.services import config_service, expiry_policy
    when = datetime(2027, 1, 1) if expiry else None
    return ((config_service, "get_bool",
             lambda key, default=False: writes if key == "pipeline_trust_writes_enabled"
             else default),
            (expiry_policy, "default_expiry_for_kind",
             lambda kind, **kw: when if kind == "pipelinerole" else None))


def _register(db, **kw):
    args = dict(platform="github", repository="my-org/app", ref_kind="branch",
                ref_name="main", policy_arn=READONLY, created_by="alice")
    args.update(kw)
    return prs.register(db, **args)


def test_register_is_opt_in_and_needs_a_timer():
    jobs = _Jobs()
    db = SessionLocal()
    try:
        with _Patched(*_setup(writes=False), *jobs.patches()):
            _refused(_register, db, contains="pipeline_trust_writes_enabled")
        with _Patched(*_setup(expiry=False), *jobs.patches()):
            _refused(_register, db, contains="resource_expiry_enabled")
        with _Patched(*_setup(), *jobs.patches()):
            _refused(_register, db, repository="my-org/*", contains="owner/name")
            _refused(_register, db, policy_arn="arn:aws:iam::aws:policy/AdministratorAccess")
        assert jobs.created == []
        assert db.query(PipelineRole).count() == 0
    finally:
        db.close()


def test_register_records_the_row_with_its_timer_and_enqueues_create():
    jobs = _Jobs()
    db = SessionLocal()
    try:
        with _Patched(*_setup(), *jobs.patches()):
            out = _register(db)
        row = prs.get_row(db, out["id"])
        assert out["action"] == "create" and out["job_id"] == "job-1"
        assert jobs.created == [("pipeline_role", "alice", {"row_id": row.id, "action": "create"})]
        assert row.status == "creating" and row.subject == "repo:my-org/app:ref:refs/heads/main"
        assert row.expires_at == datetime(2027, 1, 1)
        assert row.role_name == prs.role_name_for("my-org/app", row.id)
        assert prs.job_ids(row) == ["job-1"]
        d = prs.describe(row)
        assert d["role_arn"] == "" and d["expires_at"].startswith("2027-01-01")
        assert [r.id for r in prs.list_rows(db)] == [row.id]

        # Teardown: not while creating; then once; not twice.
        with _Patched(*jobs.patches()):
            _refused(prs.start_decommission, db, row_id=row.id, created_by="bob",
                     contains="creating")
            row.status = "active"
            db.commit()
            out = prs.start_decommission(db, row_id=row.id, created_by="bob")
            assert out["action"] == "destroy" and row.status == "deleting"
            _refused(prs.start_decommission, db, row_id=row.id, created_by="bob",
                     contains="deleting")
            _refused(prs.start_decommission, db, row_id="nope", created_by="bob",
                     contains="not found")
        assert prs.job_ids(row) == ["job-1", "job-2"]
        row.job_ids = "not json"
        assert prs.job_ids(row) == []
    finally:
        db.query(PipelineRole).delete()
        db.commit()
        db.close()


# ── the IAM calls, on a fake client ───────────────────────────────────────────

class _ClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Pager:
    def __init__(self, pages):
        self.pages = pages

    def paginate(self, **kw):
        return iter(self.pages)


class _FakeIam:
    def __init__(self, providers=None, fail=None, tags=None, attached=(), inline=(),
                 profiles=()):
        self.providers = providers if providers is not None else {
            GH_ARN: ["sts.amazonaws.com"], GL_ARN: ["https://gitlab.com"]}
        self.fail, self.calls = fail or {}, []
        self.tags, self.attached, self.inline, self.profiles = tags, attached, inline, profiles

    def _call(self, name, **kw):
        self.calls.append((name, kw))
        if name in self.fail:
            raise self.fail[name]

    def list_open_id_connect_providers(self):
        self._call("list_open_id_connect_providers")
        return {"OpenIDConnectProviderList": [{"Arn": a} for a in self.providers]}

    def get_open_id_connect_provider(self, OpenIDConnectProviderArn):
        self._call("get_open_id_connect_provider", arn=OpenIDConnectProviderArn)
        return {"ClientIDList": self.providers[OpenIDConnectProviderArn]}

    def create_role(self, **kw):
        self._call("create_role", **kw)
        return {"Role": {"Arn": f"arn:aws:iam::111122223333:role/{kw['RoleName']}"}}

    def attach_role_policy(self, **kw):
        self._call("attach_role_policy", **kw)

    def delete_role(self, **kw):
        self._call("delete_role", **kw)

    def list_role_tags(self, **kw):
        self._call("list_role_tags", **kw)
        return {"Tags": self.tags or []}

    def get_paginator(self, name):
        pages = {"list_attached_role_policies": [{"AttachedPolicies": [
                     {"PolicyArn": a} for a in self.attached]}],
                 "list_role_policies": [{"PolicyNames": list(self.inline)}],
                 "list_instance_profiles_for_role": [{"InstanceProfiles": [
                     {"InstanceProfileName": p} for p in self.profiles]}]}
        return _Pager(pages[name])

    def detach_role_policy(self, **kw):
        self._call("detach_role_policy", **kw)

    def delete_role_policy(self, **kw):
        self._call("delete_role_policy", **kw)

    def remove_role_from_instance_profile(self, **kw):
        self._call("remove_role_from_instance_profile", **kw)

    def names(self):
        return [n for n, _kw in self.calls]


def _row(platform="github", subject="repo:my-org/app:ref:refs/heads/main", rid="row-1"):
    return PipelineRole(id=rid, cloud="aws", platform=platform, repository="my-org/app",
                        ref_kind="branch", ref_name="main", subject=subject,
                        policy_arn=READONLY, role_name="ci-my-org-app-row-1", status="creating")


def test_create_uses_the_existing_provider_and_tags_the_role():
    iam = _FakeIam()
    out = prs.create_sync(iam, _row())
    assert out == {"role_arn": "arn:aws:iam::111122223333:role/ci-my-org-app-row-1",
                   "provider_arn": GH_ARN}
    (_, create), = [c for c in iam.calls if c[0] == "create_role"]
    trust = json.loads(create["AssumeRolePolicyDocument"])
    assert trust["Statement"][0]["Condition"]["StringEquals"][f"{GH}:sub"] == \
        "repo:my-org/app:ref:refs/heads/main"
    assert create["MaxSessionDuration"] == 3600
    assert {"Key": "dashboard-pipeline-role", "Value": "row-1"} in create["Tags"]
    assert {"Key": "managed-by", "Value": "vm-dashboard"} in create["Tags"]
    assert ("attach_role_policy", {"RoleName": "ci-my-org-app-row-1", "PolicyArn": READONLY}) \
        in iam.calls
    assert "create_open_id_connect_provider" not in iam.names()


def test_a_missing_provider_or_audience_is_refused_not_created():
    iam = _FakeIam(providers={})
    _refused(prs.create_sync, iam, _row(), contains="has no IAM OIDC provider")
    iam = _FakeIam(providers={GH_ARN: ["something-else"]})
    _refused(prs.create_sync, iam, _row(), contains="does not list the audience sts.amazonaws.com")
    assert "create_role" not in iam.names()
    # A GitLab role uses the GitLab provider, and only that one.
    iam = _FakeIam(providers={GH_ARN: ["sts.amazonaws.com"]})
    _refused(prs.create_sync, iam,
             _row("gitlab", "project_path:g/a:ref_type:branch:ref:main"), contains="gitlab.com")


def test_an_existing_role_name_is_refused_not_adopted():
    iam = _FakeIam(fail={"create_role": _ClientError("EntityAlreadyExists")})
    _refused(prs.create_sync, iam, _row(), contains="left alone rather than adopted")
    assert "attach_role_policy" not in iam.names()
    iam = _FakeIam(fail={"create_role": _ClientError("AccessDenied")})
    try:
        prs.create_sync(iam, _row())
        raise AssertionError("an AWS refusal must propagate to the job")
    except _ClientError:
        pass


def test_a_failed_attach_removes_the_half_built_role():
    iam = _FakeIam(fail={"attach_role_policy": _ClientError("NoSuchEntity")})
    try:
        prs.create_sync(iam, _row())
        raise AssertionError("the attach failure must propagate")
    except _ClientError:
        pass
    assert iam.names()[-1] == "delete_role"


def test_destroy_deletes_only_a_role_carrying_this_rows_tag():
    tag = [{"Key": "dashboard-pipeline-role", "Value": "row-1"}]
    iam = _FakeIam(tags=tag, attached=[READONLY], inline=["extra"], profiles=["p1"])
    assert prs.destroy_sync(iam, _row()) == "the role was deleted"
    assert iam.names() == ["list_role_tags", "detach_role_policy", "delete_role_policy",
                           "remove_role_from_instance_profile", "delete_role"]

    iam = _FakeIam(tags=[{"Key": "dashboard-pipeline-role", "Value": "someone-else"}])
    _refused(prs.destroy_sync, iam, _row(), contains="left alone")
    assert "delete_role" not in iam.names()

    iam = _FakeIam(fail={"list_role_tags": _ClientError("NoSuchEntity")})
    assert prs.destroy_sync(iam, _row()) == "the role was already gone"
    iam = _FakeIam(fail={"list_role_tags": _ClientError("AccessDenied")})
    try:
        prs.destroy_sync(iam, _row())
        raise AssertionError("an AWS refusal must propagate")
    except _ClientError:
        pass


# ── the worker ────────────────────────────────────────────────────────────────

def _run(coro):
    import asyncio
    return asyncio.run(coro)


def _worker(action, iam, status="creating", rid=None):
    from web_dashboard.services import aws_service
    jobs = _Jobs()
    db = SessionLocal()
    row = _row(rid=rid or f"w-{action}-{status}")
    row.status = status
    row.expires_at = datetime(2027, 1, 1)
    db.add(row)
    db.commit()

    async def thread(fn, *a):
        return fn(*a)
    try:
        with _Patched((aws_service, "aws_client", lambda name: iam),
                      (aws_service, "_to_thread", thread), *jobs.patches()):
            _run(prs.run(db, row_id=row.id, job_id="j1", action=action))
        db.refresh(row)
        return row, jobs
    finally:
        db.close()


def test_the_worker_creates_destroys_and_records_failures():
    row, jobs = _worker("create", _FakeIam())
    assert row.status == "active" and row.role_arn.endswith(row.role_name)
    assert row.provider_arn == GH_ARN and jobs.completed[0][0] == "j1"

    tag = [{"Key": "dashboard-pipeline-role", "Value": "w-destroy-deleting"}]
    row, jobs = _worker("destroy", _FakeIam(tags=tag), status="deleting")
    assert row.status == "deleted" and row.expires_at is None
    assert jobs.completed[0][1]["note"] == "the role was deleted"

    row, jobs = _worker("create", _FakeIam(providers={}), rid="w-fail")
    assert row.status == "failed" and "no IAM OIDC provider" in row.error_message
    assert jobs.failed and jobs.running == ["j1"]


def test_the_worker_refuses_unknown_actions_and_tolerates_a_vanished_row():
    try:
        _run(prs.run(None, row_id="x", job_id="j", action="adopt"))
        raise AssertionError("an unknown action must be refused")
    except prs.PipelineRoleError:
        pass
    db = SessionLocal()
    try:
        assert _run(prs.run(db, row_id="gone", job_id="j", action="create")) is None
    finally:
        db.close()


# ── the routes ────────────────────────────────────────────────────────────────

def test_the_routes_gate_validate_and_answer_404_for_strangers():
    from fastapi import HTTPException
    from web_dashboard.api import pipeline_trust as api
    user = type("U", (), {"username": "alice"})()
    req = api.RoleRequest(platform="github", repository="my-org/app", ref_name="main",
                          policy_arn=READONLY)
    jobs = _Jobs()
    db = SessionLocal()

    def status_of(fn, *a, **kw):
        try:
            fn(*a, **kw)
        except HTTPException as exc:
            return exc.status_code
        return 200
    try:
        with _Patched(*_setup(writes=False), *jobs.patches()):
            assert api.list_roles(db=db, _=user) == {"writes_enabled": False, "roles": []}
            assert status_of(api.create_role, req, db=db, user=user) == 403
        with _Patched(*_setup(), *jobs.patches()):
            bad = api.RoleRequest(platform="github", repository="my-org/*", ref_name="main",
                                  policy_arn=READONLY)
            assert status_of(api.create_role, bad, db=db, user=user) == 400
            out = api.create_role(req, db=db, user=user)
            assert out["action"] == "create"
            listed = api.list_roles(db=db, _=user)
            assert listed["writes_enabled"] and listed["roles"][0]["id"] == out["id"]
            assert status_of(api.delete_role, "nope", db=db, user=user) == 404
            assert status_of(api.delete_role, out["id"], db=db, user=user) == 409  # creating
            prs.get_row(db, out["id"]).status = "active"
            db.commit()
        # Delete stays available with writes off: turning creation off strands nothing.
        with _Patched(*_setup(writes=False), *jobs.patches()):
            assert api.delete_role(out["id"], db=db, user=user)["action"] == "destroy"
    finally:
        db.query(PipelineRole).delete()
        db.commit()
        db.close()


# ── the reaper, inventory and the wiring ──────────────────────────────────────

def test_the_reaper_tears_down_through_the_delete_path_and_clears_the_timer():
    from web_dashboard.services import expiry_policy, expiry_reaper
    assert "pipelinerole" in expiry_policy.REAPABLE_KINDS
    assert expiry_policy._REAPABLE_STATES["pipelinerole"] == frozenset({"active"})
    jobs = _Jobs()
    db = SessionLocal()
    try:
        row = _row(rid="reap-1")
        row.status, row.expires_at = "active", datetime(2020, 1, 1)
        db.add(row)
        db.commit()
        with _Patched(*jobs.patches()):
            jid = expiry_reaper._reap_row(db, {"kind": "pipelinerole", "id": "pipelinerole:reap-1"})
            assert jid == "job-1" and jobs.created[0][1] == expiry_reaper.REAPER_ACTOR
            db.refresh(row)
            assert row.status == "deleting" and row.expires_at is None
            try:
                expiry_reaper._reap_row(db, {"kind": "pipelinerole", "id": "pipelinerole:reap-1"})
                raise AssertionError("a second reap of a deleting role must be refused")
            except expiry_reaper.ReapRefused:
                pass
        found = expiry_reaper._resolve_row(db, "pipelinerole:reap-1")
        assert found and found[0].id == "reap-1"
    finally:
        db.query(PipelineRole).delete()
        db.commit()
        db.close()


def test_inventory_lists_built_roles_until_deleted():
    from web_dashboard.services import inventory_service
    row = _row(rid="inv-1")
    row.status, row.created_at = "active", datetime(2026, 12, 1)
    row.expires_at = datetime(2026, 12, 1) + timedelta(hours=8)
    item = inventory_service._pipelinerole_item(row)
    assert item["id"] == "pipelinerole:inv-1" and item["kind"] == "pipelinerole"
    assert row.subject in item["name"] and item["detail_href"] == "/pipeline-trust"
    assert item["source"] == "provisioned" and item["expires_at"]
    src = _read("web_dashboard", "services", "inventory_service.py")
    assert 'PipelineRole.status != "deleted"' in src


def test_the_job_type_settings_and_labels_are_wired():
    worker = _read("web_dashboard", "jobs_worker.py")
    assert worker.count('"pipeline_role"') == 3
    assert "pipeline_role_service.run(" in worker
    from web_dashboard.api.setup import (_CONFIG_ONLY_FEATURES, _FEATURE_MODELS,
                                         _PREVIEW_FLAG_CONFIG)
    assert _PREVIEW_FLAG_CONFIG["pipeline_trust_enabled"] == "pipeline_trust"
    assert "pipeline_trust" in _CONFIG_ONLY_FEATURES
    assert list(_FEATURE_MODELS["pipeline_trust"].model_fields) == ["pipeline_trust_writes_enabled"]
    from web_dashboard.config import settings
    assert settings.pipeline_trust_writes_enabled is False
    assert '{%- include "settings/panels/pipeline_trust.html" %}' in _read(
        "web_dashboard", "templates", "settings.html")
    assert "panelCfg.pipeline_trust_writes_enabled" in _read(
        "web_dashboard", "templates", "settings", "panels", "pipeline_trust.html")
    assert "pipelinerole:" in _read("web_dashboard", "templates", "inventory", "list.html")
    assert '"pipelinerole"' in _read("web_dashboard", "services", "health", "collectors",
                                     "resources.py")


def test_the_module_never_creates_or_changes_an_oidc_provider():
    src = _read("web_dashboard", "services", "pipeline_role_service.py")
    calls = set(re.findall(r"client\.([a-z_]+)\(", src))
    assert not {c for c in calls if "open_id_connect_provider" in c} - {
        "list_open_id_connect_providers", "get_open_id_connect_provider"}, calls
    assert "update_assume_role_policy" not in calls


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
