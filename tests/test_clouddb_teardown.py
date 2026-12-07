"""Unit tests for clouddb_teardown: decommissioning a cloud database.

Split out of cloud_database_service. test_clouddb_adapter_secret_retirement,
test_clouddb_gcp_destroy_after_sweep and test_clouddb_ps_registration pin parts of
``run_decommission`` by reading its source; test_clouddb_power pins the power hand-off.
Nothing RAN it. This file does, on SQLite, with every external step replaced:

* ``start_decommission``: an unknown database, a stop/start in flight refused, a teardown
  already in flight returned rather than duplicated, and a row left at
  ``decommissioning`` by a cancelled job given a fresh one;
* ``run_decommission`` end to end: the PRA tunnel and Vault account, the Entitle
  integration, the forwarder, the Password Safe functional account and Secrets Safe
  secret, ``terraform destroy`` with the deploy dir and module of the provisioning job,
  the adapter function then its credential, the minted credentials retired from the
  config store, and the idle Gateway host and SSM endpoints reclaimed;
* every real failure ACCUMULATED so the row ends ``failed`` and the job says why, while
  the non-fatal steps are warnings; the minted credentials are kept on failure;
* the GCP orphan sweep: a destroy that failed is retried once the sweep proves the
  instance gone, its child resources forgotten first; a sweep error fails the job;
* a database with no provisioning job, and an unknown database.

The shared helpers are replaced on **cloud_database_service** (``_build_tf_variables``,
``_tf_env``), which keeps them, so this also proves the moved code reaches them through
``_az``.

Runs under pytest, or standalone:  python tests/test_clouddb_teardown.py
"""
import asyncio
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from _schema import build_schema  # noqa: E402

build_schema("clouddb-teardown")

from web_dashboard.database import CloudDatabase, Job, SessionLocal  # noqa: E402
from web_dashboard.services import (  # noqa: E402
    cloud_db_adapter_service, clouddb_power, config_service, entitle_db_proxy_service,
    entitle_registration_service, gcp_service, jumpoint_host_service, ps_api_service,
    secrets_backend_service, ssm_endpoint_service, terraform, terraform_pra_service)
from web_dashboard.services import cloud_database_service as cds  # noqa: E402
from web_dashboard.services import clouddb_teardown as td  # noqa: E402


def _raises(fn, exc_type=cds.CloudDatabaseError):
    try:
        fn()
    except exc_type as exc:
        return str(exc)
    raise AssertionError(f"expected {exc_type.__name__}")


def _seed(*, cloud="aws", provider="rds", status="decommissioning", deploy=True, meta=None):
    """A database, its provisioning job (unless ``deploy`` is False) and a pending
    decommission job, as plain ids."""
    db = SessionLocal()
    try:
        row = CloudDatabase(engine="postgres", provider=provider, cloud=cloud,
                            region="us-east-1", db_name="orders",
                            source="provisioned", status=status, created_by="alice")
        db.add(row)
        db.commit()
        if deploy:
            prov = Job(job_type="clouddb_provision", created_by="alice", status="completed")
            prov.metadata_dict = {"db_id": row.id, "name": "orders", **(meta or {})}
            db.add(prov)
            db.commit()
        job = Job(job_type="clouddb_decommission", created_by="alice", status="pending")
        job.metadata_dict = {"db_id": row.id}
        db.add(job)
        db.commit()
        return row.id, job.id
    finally:
        db.close()


class _World:
    """Every external step of a teardown replaced by a recorder; ``fail`` names the ones
    that raise."""

    def __init__(self, fail=(), sweep="not-found", power_warning=None):
        self.fail, self.sweep, self.power_warning = set(fail), sweep, power_warning
        self.calls, self.conf_deleted = [], []
        self.destroys = 0

    def __enter__(self):
        rec = self.calls.append

        def step(name, result=None):
            async def fn(*a, **kw):
                rec((name, a, kw))
                if name in self.fail:
                    raise RuntimeError(f"{name} failed")
                return result
            return fn

        async def destroy(deploy_dir, **kw):
            self.destroys += 1
            rec(("destroy", deploy_dir, kw))
            # "destroy_once": only the first destroy fails (the sweep then clears state).
            if "destroy" in self.fail or ("destroy_once" in self.fail and self.destroys == 1):
                raise RuntimeError("Error: database is being accessed by other users")

        async def forget(deploy_dir, types, env=None):
            rec(("forget", tuple(types)))
            return list(types)

        async def sweep(project, name, db_id):
            rec(("sweep", name))
            if "sweep" in self.fail:
                raise RuntimeError("403 on instances.get")
            return self.sweep

        async def ensure_running(db, row, job_id):
            return self.power_warning

        def retire_secret(row):
            rec(("retire_admin_secret",))
            if "retire_admin_secret" in self.fail:
                raise RuntimeError("the adapter credential projects/p/secrets/x is still there")
            return "projects/p/secrets/x"

        def delete_secret(ref):
            rec(("delete_bt_secret", ref))
            if "delete_bt_secret" in self.fail:
                raise RuntimeError("Secrets Safe down")

        self.patches = [
            (terraform_pra_service, "remove_db_tunnel", step("remove_tunnel")),
            (entitle_registration_service, "deregister", step("entitle_deregister")),
            (entitle_db_proxy_service, "teardown_db_forwarder", step("forwarder")),
            (ps_api_service, "delete_functional_account", step("delete_fa")),
            (secrets_backend_service, "delete_bt_secrets_safe", delete_secret),
            (clouddb_power, "ensure_running_for_teardown", ensure_running),
            (terraform, "destroy", destroy),
            (terraform, "forget_resource_types", forget),
            (gcp_service, "sweep_orphan_sql_instance", sweep),
            (cloud_db_adapter_service, "retire_adapter", step("retire_adapter", "fn-1")),
            (cloud_db_adapter_service, "retire_admin_secret", retire_secret),
            (jumpoint_host_service, "teardown_jumpoint_host_if_idle", step("gateway_reclaim")),
            (ssm_endpoint_service, "reclaim_ssm_endpoints", step("ssm_reclaim")),
            (config_service, "get", lambda key, *a, **kw: "pw" if key.endswith("/admin") else ""),
            (config_service, "delete", lambda key: self.conf_deleted.append(key)),
            (cds, "_build_tf_variables", lambda **kw: {"identifier": "orders"}),
            (cds, "_tf_env", lambda row: {"CLOUD": row.cloud}),
        ]
        self.saved = [(o, a, getattr(o, a)) for o, a, _ in self.patches]
        for o, a, v in self.patches:
            setattr(o, a, v)
        return self

    def __exit__(self, *exc):
        for o, a, v in self.saved:
            setattr(o, a, v)

    def names(self):
        return [c[0] for c in self.calls]


def _decommission(db_id, job_id):
    db = SessionLocal()
    try:
        asyncio.run(td.run_decommission(db, db_id=db_id, job_id=job_id))
    finally:
        db.close()
    db = SessionLocal()
    try:
        row = db.query(CloudDatabase).filter(CloudDatabase.id == db_id).first()
        job = db.query(Job).filter(Job.id == job_id).first()
        return {"row": row.status if row else None, "job": job.status,
                "error": job.error_message or "", "meta": job.metadata_dict or {}}
    finally:
        db.close()


_FULL = {"tunnel_tf_state": "{tun}", "entitle_registration_tf_state": "{ent}",
         "ps_functional_account_id": "42", "bt_secret_ref": "bt://orders-admin"}


# ── start_decommission ───────────────────────────────────────────────────────────

def test_start_decommission_refuses_an_unknown_or_busy_database():
    db = SessionLocal()
    try:
        assert "not found" in _raises(lambda: td.start_decommission(db, "nope"))
    finally:
        db.close()
    busy = sorted(clouddb_power.TRANSITIONAL)[0]
    db_id, _ = _seed(status=busy)
    db = SessionLocal()
    try:
        msg = _raises(lambda: td.start_decommission(db, db_id), clouddb_power.PowerRefused)
        assert busy in msg
    finally:
        db.close()


def test_start_decommission_returns_the_teardown_in_flight():
    db_id, live = _seed()
    db = SessionLocal()
    try:
        db.query(Job).filter(Job.id == live).first().status = "running"
        db.commit()
        assert td.start_decommission(db, db_id)["job_id"] == live
    finally:
        db.close()


def test_start_decommission_replaces_a_cancelled_teardown():
    db_id, dead = _seed()
    db = SessionLocal()
    try:
        db.query(Job).filter(Job.id == dead).first().status = "cancelled"
        db.commit()
        out = td.start_decommission(db, db_id, created_by="bob")
        assert out["job_id"] != dead
        job = db.query(Job).filter(Job.id == out["job_id"]).first()
        assert (job.job_type, job.created_by) == ("clouddb_decommission", "bob")
        assert job.metadata_dict["db_id"] == db_id
    finally:
        db.close()


# ── run_decommission ─────────────────────────────────────────────────────────────

def test_a_clean_teardown_removes_everything_and_retires_the_credentials():
    db_id, jid = _seed(meta=_FULL)
    with _World(power_warning="started the stopped instance first") as w:
        out = _decommission(db_id, jid)
    assert out["row"] == "decommissioned" and out["job"] == "completed"
    assert out["meta"]["warnings"] == ["started the stopped instance first"]
    names = w.names()
    for step in ("remove_tunnel", "entitle_deregister", "forwarder", "delete_fa",
                 "delete_bt_secret", "destroy", "retire_adapter", "retire_admin_secret",
                 "gateway_reclaim", "ssm_reclaim"):
        assert step in names, step
    assert names.index("remove_tunnel") < names.index("destroy")
    assert names.index("retire_adapter") < names.index("retire_admin_secret"), \
        "the function goes before the credential it reads"
    assert "sweep" not in names, "the orphan sweep is GCP-only"
    (_, deploy_dir, kw), = [c for c in w.calls if c[0] == "destroy"]
    assert "terraform" in deploy_dir and kw["env"] == {"CLOUD": "aws"}
    assert kw["variables"] == {"identifier": "orders"}
    assert w.conf_deleted == [f"clouddb/{db_id}/admin", f"clouddb/{db_id}/psfa"]


def test_every_real_failure_is_accumulated_and_the_credentials_kept():
    db_id, jid = _seed(meta=_FULL)
    with _World(fail={"remove_tunnel", "delete_fa", "delete_bt_secret", "destroy",
                      "retire_admin_secret", "entitle_deregister", "forwarder",
                      "retire_adapter"}) as w:
        out = _decommission(db_id, jid)
    assert out["row"] == "failed" and out["job"] == "failed"
    err = out["error"]
    assert err.startswith("DB destroy:"), "the destroy error leads"
    for part in ("PRA tunnel/Vault removal: remove_tunnel failed",
                 "Password Safe functional account: delete_fa failed",
                 "Secrets Safe secret: Secrets Safe down",
                 "projects/p/secrets/x is still there",
                 # The non-fatal steps ride along as warnings.
                 "Entitle integration removal", "Entitle DB forwarder teardown",
                 "JIT adapter teardown"):
        assert part in err, (part, err)
    assert w.conf_deleted == [], "the minted credentials stay until a clean teardown"
    assert "gateway_reclaim" not in w.names()


def test_warnings_alone_do_not_fail_the_teardown():
    db_id, jid = _seed(meta=_FULL)
    with _World(fail={"entitle_deregister", "forwarder", "retire_adapter", "gateway_reclaim",
                      "ssm_reclaim"}):
        out = _decommission(db_id, jid)
    assert out["row"] == "decommissioned" and out["job"] == "completed"
    assert len(out["meta"]["warnings"]) == 5


def test_a_leftover_adapter_credential_alone_fails_the_teardown():
    db_id, jid = _seed(meta=_FULL)
    with _World(fail={"retire_admin_secret"}) as w:
        out = _decommission(db_id, jid)
    assert out["row"] == "failed", "a credential left behind is not a warning"
    assert "projects/p/secrets/x is still there" in out["error"]
    assert w.conf_deleted == []


def test_a_gcp_destroy_that_failed_is_retried_once_the_sweep_proves_the_instance_gone():
    db_id, jid = _seed(cloud="gcp", provider="cloudsql")
    with _World(fail={"destroy_once"}, sweep="deleted") as w:
        out = _decommission(db_id, jid)
    assert out["row"] == "decommissioned" and out["job"] == "completed"
    names = w.names()
    assert names.count("destroy") == 2
    assert names.index("sweep") < names.index("forget") < len(names) - names[::-1].index("destroy")
    assert ("forget", tuple(cds._GCP_SQL_CHILD_TYPES)) in w.calls
    assert ("sweep", f"clouddb-{db_id[:8]}") in w.calls
    assert "ssm_reclaim" not in names, "the SSM endpoints are AWS-only"


def test_a_failed_gcp_sweep_fails_the_teardown():
    db_id, jid = _seed(cloud="gcp", provider="cloudsql")
    with _World(fail={"sweep"}):
        out = _decommission(db_id, jid)
    assert out["row"] == "failed" and "GCP orphan sweep: 403" in out["error"]


def test_a_database_with_no_provisioning_job_needs_manual_termination():
    db_id, jid = _seed(deploy=False)
    with _World() as w:
        out = _decommission(db_id, jid)
    assert out["row"] == "failed" and "manual termination" in out["error"]
    assert "destroy" not in w.names()


def test_an_unknown_database_fails_the_job():
    db = SessionLocal()
    try:
        job = Job(job_type="clouddb_decommission", created_by="alice", status="pending")
        db.add(job)
        db.commit()
        jid = job.id
    finally:
        db.close()
    with _World() as w:
        out = _decommission("nope", jid)
    assert out["job"] == "failed" and "not found" in out["error"]
    assert w.calls == []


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
