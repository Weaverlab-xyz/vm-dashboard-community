"""Unit tests for clouddb_provision: what a database provision does around the apply.

Split out of cloud_database_service. test_clouddb_provision_job_meta runs
``run_provision_apply`` and test_clouddb_atlas pins the Atlas variables. This file covers
the helpers nothing exercised:

* ``provision``'s refusals, all BEFORE a row exists (a failure past that point would
  leave a row stuck in "provisioning"): an unknown engine or cloud, no region, an
  engine/cloud pair not implemented, and an Atlas database with no organisation or no
  Atlas region for the cloud region;
* the PRA Gateway node check: an ECS task already live is left alone, none is started
  when the deploy key (or a FARGATE network) is missing, and a failed list or launch is
  logged, never raised;
* the deploy key: the direct setting, then the Password Safe title, then nothing;
* the PRA tunnel: brokered with the dedicated managed user when onboarding passes one,
  its state recorded on the provisioning job for teardown, and never fatal (a DB that is
  up with no tunnel can be retried; a failed provision cannot);
* the adapter pairing: queued as a dry run, and a failure to queue is not fatal;
* the Password Safe credential stash: skipped when ps-cli is not configured, the
  functional account and the Secrets Safe document each best effort, and whatever
  succeeded recorded on the provisioning job.

Config reads are replaced on **cloud_database_service** (``_cfg``, ``_atlas_env``,
``_pscli_configured``), which keeps them, so the tests also prove the moved code still
reaches them through ``_az``. Against the real models on SQLite.

Runs under pytest, or standalone:  python tests/test_clouddb_provision.py
"""
import asyncio
import json
import os
import sys
from types import SimpleNamespace

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from _schema import build_schema  # noqa: E402

build_schema("clouddb-provision")

from web_dashboard.database import Job, SessionLocal  # noqa: E402
from web_dashboard.services import (  # noqa: E402
    aws_service, btapi_service, cloud_db_adapter_service, jumpoint_host_service,
    ps_api_service, secrets_backend_service, terraform_pra_service)
from web_dashboard.services import cloud_database_service as cds  # noqa: E402
from web_dashboard.services import clouddb_provision as prov  # noqa: E402


class _Patch:
    """Replace attributes for the length of a ``with`` block."""

    def __init__(self, *triples):
        self.triples = triples

    def __enter__(self):
        self.saved = [(o, a, getattr(o, a)) for o, a, _ in self.triples]
        for o, a, v in self.triples:
            setattr(o, a, v)
        return self

    def __exit__(self, *exc):
        for o, a, v in self.saved:
            setattr(o, a, v)


def _cfg(values):
    return (cds, "_cfg", lambda key: values.get(key, ""))


def _raises(fn, exc_type=cds.CloudDatabaseError):
    try:
        fn()
    except exc_type as exc:
        return str(exc)
    raise AssertionError(f"expected {exc_type.__name__}")


def _run(coro):
    return asyncio.run(coro)


# ── provision: refusals before a row exists ──────────────────────────────────────

def _provision(**kw):
    args = dict(engine="postgres", cloud="aws", region="us-east-1", name="orders",
                created_by="alice")
    args.update(kw)
    return lambda: prov.provision(None, **args)   # no db: every refusal comes first


def test_provision_refuses_bad_input():
    assert "unknown engine 'db2'" in _raises(_provision(engine="db2"))
    assert "unknown cloud 'mars'" in _raises(_provision(cloud="mars"))
    assert "region is required" in _raises(_provision(region=""))
    assert "not available yet" in _raises(_provision(engine="oracle", cloud="gcp"),
                                          NotImplementedError)


def test_an_atlas_database_needs_an_organisation_and_a_known_region():
    with _Patch(_cfg({})):
        msg = _raises(_provision(engine="mongodb", cloud="gcp", region="us-central1"))
    assert "organization ID" in msg
    env_calls = []
    with _Patch(_cfg({"atlas_org_id": "org-1"}),
                (cds, "_atlas_env", lambda: env_calls.append(1) or {})):
        msg = _raises(_provision(engine="mongodb", cloud="gcp", region="nowhere-9"))
    assert env_calls == [1], "the Atlas credentials are checked too"
    assert "no Atlas region name" in msg


# ── the PRA Gateway node ─────────────────────────────────────────────────────────

_GATEWAY = {"bt_ecs_cluster": "gw", "bt_ecs_task_family": "jumpoint",
            "aws_ecs_docker_deploy_key": "dk-1"}


class _Ecs:
    def __init__(self, tasks=(), list_fails=False, run_fails=False):
        self.tasks, self.list_fails, self.run_fails = list(tasks), list_fails, run_fails
        self.launched = []

    async def list_tasks(self, region, cluster):
        if self.list_fails:
            raise RuntimeError("AccessDenied")
        return self.tasks

    async def run(self, **kw):
        self.launched.append(kw)
        if self.run_fails:
            raise RuntimeError("no capacity")
        return "arn:aws:ecs:us-east-1:1:task/gw/abc123"

    def patches(self):
        return ((aws_service, "list_ecs_tasks", self.list_tasks),
                (aws_service, "run_ecs_jumpoint_task", self.run))


def _ensure(ecs, cfg):
    with _Patch(_cfg(cfg), *ecs.patches()):
        _run(prov._ensure_jumpoint_node("us-east-1"))


def test_a_live_gateway_node_is_left_alone():
    ecs = _Ecs(tasks=[{"lastStatus": "RUNNING",
                       "taskDefinitionArn": "arn:…:task-definition/jumpoint:7"}])
    _ensure(ecs, _GATEWAY)
    assert ecs.launched == []


def test_a_missing_node_is_started_with_the_configured_launch():
    # A task of another family does not count as a Gateway node.
    ecs = _Ecs(tasks=[{"lastStatus": "RUNNING", "taskDefinitionArn": "task-definition/other:1"}])
    _ensure(ecs, {**_GATEWAY, "bt_ecs_image": "img:1"})
    (kw,) = ecs.launched
    assert (kw["cluster"], kw["task_family"], kw["deploy_key"]) == ("gw", "jumpoint", "dk-1")
    assert (kw["launch_type"], kw["image"]) == ("EC2", "img:1")


def test_no_node_is_started_without_a_deploy_key_or_a_fargate_network():
    ecs = _Ecs()
    _ensure(ecs, {"bt_ecs_cluster": "gw", "bt_ecs_task_family": "jumpoint"})
    _ensure(ecs, {**_GATEWAY, "bt_ecs_launch_type": "fargate"})   # no subnet / SG
    assert ecs.launched == []
    _ensure(ecs, {**_GATEWAY, "bt_ecs_launch_type": "fargate",
                  "bt_ecs_jumpoint_subnet_id": "subnet-1",
                  "bt_ecs_jumpoint_security_group_id": "sg-1, sg-2"})
    assert ecs.launched[0]["security_group_ids"] == ["sg-1", "sg-2"]


def test_a_failed_list_or_launch_is_never_raised():
    ecs = _Ecs(list_fails=True)
    _ensure(ecs, _GATEWAY)
    assert ecs.launched == []
    ecs = _Ecs(run_fails=True)
    _ensure(ecs, _GATEWAY)
    assert len(ecs.launched) == 1


# ── the Gateway deploy key ───────────────────────────────────────────────────────

def test_the_deploy_key_prefers_the_setting_then_the_password_safe_title():
    fetched = []

    async def get_ps_secret(title):
        fetched.append(title)
        if title == "broken":
            raise RuntimeError("401")
        return "dk-from-ps"
    with _Patch((btapi_service, "get_ps_secret", get_ps_secret)):
        with _Patch(_cfg({"aws_ecs_docker_deploy_key": "dk", "bt_ps_deploy_key_title": "t"})):
            assert _run(prov._resolve_ecs_deploy_key()) == "dk"
        with _Patch(_cfg({"bt_ps_deploy_key_title": "t"})):
            assert _run(prov._resolve_ecs_deploy_key()) == "dk-from-ps"
        with _Patch(_cfg({"bt_ps_deploy_key_title": "broken"})):
            assert _run(prov._resolve_ecs_deploy_key()) == ""
        with _Patch(_cfg({})):
            assert _run(prov._resolve_ecs_deploy_key()) == ""
    assert fetched == ["t", "broken"]


# ── the PRA tunnel ───────────────────────────────────────────────────────────────

def _broker(job_id, *, tunnel_fails=False, host_fails=False, **kw):
    seen = {}

    async def ensure_host(cloud, region):
        seen["host"] = (cloud, region)
        if host_fails:
            raise RuntimeError("no gateway AMI")

    async def provision_db_tunnel(**args):
        seen["tunnel"] = args
        if tunnel_fails:
            raise RuntimeError("sra provider: 409")
        return {"tunnel_jump_id": 4242, "tf_state_json": "{}", "vault_account_id": 99}
    row = _row(jump_group="", jumpoint_name="", pra_credential_ref=None, region="us-east-1",
               jump_item_id=None)
    db = SessionLocal()
    try:
        with _Patch(_cfg({"bt_jump_group_name": "dbs", "bt_jumpoint_name": "gw"}),
                    (jumpoint_host_service, "ensure_jumpoint_host", ensure_host),
                    (terraform_pra_service, "provision_db_tunnel", provision_db_tunnel)):
            _run(prov._broker_tunnel(db, row=row, job_id=job_id, engine="postgres",
                                     tf_variables={"identifier": "orders",
                                                   "master_username": "dbadmin",
                                                   "master_password": "pw"}, **kw))
    finally:
        db.close()
    return seen, row


def test_the_tunnel_uses_the_managed_user_and_is_recorded_for_teardown():
    db = SessionLocal()
    try:
        job = Job(job_type="clouddb_provision", created_by="alice", status="running")
        job.metadata_dict = {"db_id": "db-1", "vault_account_group_id": 12}
        db.add(job)
        db.commit()
        jid = job.id
    finally:
        db.close()
    # The Gateway host check failing is not fatal either: the tunnel is still brokered.
    seen, row = _broker(jid, host_fails=True, override_cred=("psmanaged_db", "rotating-pw"))
    args = seen["tunnel"]
    assert (args["username"], args["admin_password"]) == ("psmanaged_db", "rotating-pw")
    assert (args["jump_group_name"], args["jumpoint_name"]) == ("dbs", "gw")
    assert (args["name"], args["vault_account_name"]) == ("orders", "orders-admin")
    assert args["vault_account_group_id"] == 12 and args["port"] == 5432
    assert row.jump_item_id == 4242
    meta = _meta(jid)
    assert (meta["tunnel_tf_state"], meta["vault_account_id"]) == ("{}", 99)
    assert meta["vault_account_name"] == "orders-admin"


def test_a_failed_tunnel_leaves_the_database_up():
    jid = _job()
    seen, row = _broker(jid, tunnel_fails=True)
    assert seen["tunnel"]["username"] == "dbadmin", "the admin credential without onboarding"
    assert row.jump_item_id is None
    assert _meta(jid) == {"db_id": "db-1"}


# ── adapter pairing ──────────────────────────────────────────────────────────────

def test_the_adapter_pairing_is_queued_as_a_dry_run_and_never_fatal():
    calls = []

    def start_pairing(db, *, row, created_by, dry_run):
        calls.append((row.id, created_by, dry_run))
        if row.id == "bad":
            raise RuntimeError("no adapter for this flavor")
        return {"job_id": "pair-1"}
    with _Patch((cloud_db_adapter_service, "start_pairing", start_pairing),
                (cloud_db_adapter_service, "adapter_required", lambda engine: "native gap")):
        _run(prov._pair_adapter(None, row=SimpleNamespace(id="db-1"), engine="sqlserver", job_id="j"))
        _run(prov._pair_adapter(None, row=SimpleNamespace(id="bad"), engine="sqlserver", job_id="j"))
    assert calls == [("db-1", "clouddb-provision", True), ("bad", "clouddb-provision", True)]


# ── the Password Safe credential stash ───────────────────────────────────────────

def _job():
    db = SessionLocal()
    try:
        job = Job(job_type="clouddb_provision", created_by="alice", status="running")
        job.metadata_dict = {"db_id": "db-1"}
        db.add(job)
        db.commit()
        return job.id
    finally:
        db.close()


def _meta(job_id):
    db = SessionLocal()
    try:
        return db.query(Job).filter(Job.id == job_id).first().metadata_dict
    finally:
        db.close()


def _row(**kw):
    fields = dict(id="db-12345678", engine="postgres", private_host="10.0.0.5", port=5432,
                  db_name="app", cloud="aws", provider="rds")
    fields.update(kw)
    return SimpleNamespace(**fields)


def _stash(job_id, *, configured=True, fa_fails=False, secret_fails=False, tf=None):
    seen = {}

    async def create_fa(**kw):
        seen["fa"] = kw
        if fa_fails:
            raise RuntimeError("409 exists")
        return 77

    def write_secret(name, doc):
        seen["secret"] = (name, json.loads(doc))
        if secret_fails:
            raise RuntimeError("Secrets Safe down")
        return "bt://folder/" + name
    tf_variables = tf if tf is not None else {
        "identifier": "orders", "master_username": "dbadmin", "master_password": "pw",
        "db_name": "app"}
    db = SessionLocal()
    try:
        with _Patch((cds, "_pscli_configured", lambda: configured),
                    (ps_api_service, "create_functional_account", create_fa),
                    (secrets_backend_service, "write_bt_secrets_safe", write_secret)):
            _run(prov._store_ps_credentials(db, row=_row(), job_id=job_id,
                                            tf_variables=tf_variables))
    finally:
        db.close()
    return seen


def test_the_stash_is_skipped_without_ps_cli():
    jid = _job()
    assert _stash(jid, configured=False) == {}
    assert _meta(jid) == {"db_id": "db-1"}


def test_the_functional_account_and_the_secret_are_recorded_on_the_job():
    jid = _job()
    seen = _stash(jid)
    assert seen["fa"]["account_name"] == "dbadmin" and seen["fa"]["display_name"] == "orders-admin"
    name, doc = seen["secret"]
    assert name == "orders-admin"
    assert (doc["username"], doc["password"], doc["host"]) == ("dbadmin", "pw", "10.0.0.5")
    meta = _meta(jid)
    assert meta["ps_functional_account_id"] == 77
    assert meta["ps_functional_account_name"] == "orders-admin"
    assert meta["bt_secret_ref"] == "bt://folder/orders-admin"


def test_each_half_of_the_stash_is_best_effort():
    jid = _job()
    _stash(jid, fa_fails=True)
    meta = _meta(jid)
    assert "ps_functional_account_id" not in meta and meta["bt_secret_ref"]
    jid = _job()
    _stash(jid, secret_fails=True)
    meta = _meta(jid)
    assert meta["ps_functional_account_id"] == 77 and "bt_secret_ref" not in meta
    jid = _job()
    _stash(jid, fa_fails=True, secret_fails=True)
    assert _meta(jid) == {"db_id": "db-1"}, "nothing succeeded, so nothing is recorded"


def test_an_azure_credential_is_read_from_its_own_variable_names():
    jid = _job()
    seen = _stash(jid, tf={"identifier": "orders", "administrator_login": "azadmin",
                           "administrator_password": "azpw"})
    assert seen["fa"]["account_name"] == "azadmin" and seen["fa"]["password"] == "azpw"


if __name__ == "__main__":
    fns = [v for name, v in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e!r}")
    sys.exit(1 if failures else 0)
