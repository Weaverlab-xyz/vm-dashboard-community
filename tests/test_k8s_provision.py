"""Unit tests for k8s_provision: creating, decommissioning and deleting clusters.

Split out of k8s_service. test_k8s_provision_rollback, test_k8s_power and the GKE/EKS
variable tests pin the apply, power and Terraform-variable halves. This file covers what
nothing exercised:

* ``create_cluster``'s refusals: no name, an unknown cloud, a cloud provisioning does not
  implement, no region, and a name already registered;
* ``start_decommission``: an unknown cluster, a teardown already in flight is returned
  rather than duplicated, and a row wedged at ``decommissioning`` by a cancelled job gets
  a fresh one;
* ``run_decommission`` end to end: every tunnel / Entitle / Rancher step, ``terraform
  destroy`` with the provisioning job's variables, then the record and its stored config
  dropped; every failure ACCUMULATED so the row ends ``failed`` and stays visible; a
  shared agent token that integrations still use is kept and reported, not a failure;
  an unknown cluster and a cluster with no provisioning job;
* ``delete_cluster``: the record and its stored kubeconfig go; an unknown cluster.

Against the real models on SQLite. The cloud, Terraform and Entitle calls are replaced,
and so is config_service's storage (a dict), which k8s_service._cfg also reads. The
deregister steps are replaced on **k8s_service**, the module tests patch, which also
proves the moved code still reaches them through ``_az``.

Runs under pytest, or standalone:  python tests/test_k8s_provision.py
"""
import asyncio
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
from _schema import build_schema  # noqa: E402

build_schema("k8s-provision")

from web_dashboard.database import Job, K8sCluster, SessionLocal  # noqa: E402
from web_dashboard.services import (  # noqa: E402
    config_service, entitle_registration_service, k8s_power, ps_k8s_token_service,
    rancher_node_service, rancher_service, terraform, terraform_provider_env)
from web_dashboard.services import k8s_provision as kp  # noqa: E402
from web_dashboard.services import k8s_service as k  # noqa: E402


def _raises(fn, exc_type=k.K8sError):
    try:
        fn()
    except exc_type as exc:
        return str(exc)
    raise AssertionError(f"expected {exc_type.__name__}")


def _cluster(db, *, deploy=True, **kw):
    deploy_id = None
    if deploy:
        job = Job(job_type="k8s_provision", created_by="alice", status="completed")
        job.metadata_dict = {"tf_variables": {"cluster_name": "k8s-demo",
                                              "master_cidr": "172.16.0.32/28"}}
        db.add(job)
        db.commit()
        deploy_id = job.id
    fields = dict(cloud="aws", name=f"demo-{os.urandom(3).hex()}", status="decommissioning",
                  source="provisioned", region="us-east-1", deploy_job_id=deploy_id,
                  created_by="alice", kubeconfig_ref="k8s_kubeconfig_x")
    fields.update(kw)
    row = K8sCluster(**fields)
    db.add(row)
    db.commit()
    return row


def _job(db, status="running", cluster_id=""):
    job = Job(job_type="k8s_decommission", created_by="alice", status=status)
    job.metadata_dict = {"cluster_id": cluster_id}
    db.add(job)
    db.commit()
    return job


class _Teardown:
    """config_service as a dict, and every external step of a teardown replaced by a
    recorder that fails on request."""

    def __init__(self, conf=None, fail=(), destroyed="minted-by-the-stub"):
        self.conf = dict(conf or {})
        self.fail, self.destroyed = set(fail), destroyed
        self.calls = []

    def __enter__(self):
        self.saved = [(m, a, getattr(m, a)) for m, a in (
            (config_service, "get"), (config_service, "set"), (k, "deregister_pra_tunnel"),
            (k, "deregister_api_tunnel"), (k, "unbind_entra_group"),
            (k, "disable_entra_federation"), (k, "register_cluster_in_entitle"),
            (ps_k8s_token_service, "deregister"), (k8s_power, "ensure_running_for_teardown"),
            (entitle_registration_service, "destroy_agent_token"), (terraform, "destroy"),
            (terraform_provider_env, "provider_env"), (rancher_service, "delete_cluster_direct"),
            (rancher_node_service, "refresh_rancher_firewall"))]
        rec = self.calls.append

        def step(name):
            async def fn(*a, **kw):
                rec((name, a, kw))
                if name in self.fail:
                    raise RuntimeError(f"{name} failed")
            return fn

        config_service.get = lambda key, *a, **kw: self.conf.get(key, "")

        def cset(key, val, *a, **kw):
            rec(("set", key, val))
            if "set" in self.fail:
                raise RuntimeError("secrets backend down")
            self.conf[key] = val
        config_service.set = cset
        for name in ("deregister_pra_tunnel", "deregister_api_tunnel", "unbind_entra_group",
                     "disable_entra_federation"):
            setattr(k, name, step(name))
        ps_k8s_token_service.deregister = step("ps_deregister")
        rancher_service.delete_cluster_direct = step("rancher_delete")
        rancher_node_service.refresh_rancher_firewall = step("firewall")

        async def register(cid, action="register"):
            rec(("entitle", action))
            if "entitle" in self.fail:
                raise RuntimeError("entitle failed")
        k.register_cluster_in_entitle = register

        async def ensure_running(db, row, job_id):
            return "the cluster was stopped; started it" if "power_warning" in self.fail else None
        k8s_power.ensure_running_for_teardown = ensure_running

        async def destroy_token():
            rec(("destroy_token",))
            if "token_in_use" in self.fail:
                raise RuntimeError("token is used by integrations: [i-1]")
            if "token" in self.fail:
                raise RuntimeError("403 from Entitle")
            return self.destroyed
        entitle_registration_service.destroy_agent_token = destroy_token

        async def tf_destroy(deploy_dir, env=None, **kw):
            rec(("tf_destroy", deploy_dir, kw))
            if "tf" in self.fail:
                raise RuntimeError("terraform destroy failed")
        terraform.destroy = tf_destroy
        terraform_provider_env.provider_env = lambda cloud: {"CLOUD": cloud}
        return self

    def __exit__(self, *exc):
        for m, a, v in self.saved:
            setattr(m, a, v)

    def names(self):
        return [c[0] for c in self.calls]


def _seed(**kw):
    """A cluster to tear down and its pending decommission job, as plain ids (the rows
    themselves would be detached once this session closes)."""
    db = SessionLocal()
    try:
        row = _cluster(db, **kw)
        ids = (row.id, row.deploy_job_id, row.kubeconfig_ref)
        return ids + (_job(db, "pending", row.id).id,)
    finally:
        db.close()


def _decommission(row_id, job_id):
    """Run the teardown in its own session, then read the outcome back in a fresh one:
    the row's status (None once dropped), and the job's status, error and metadata."""
    db = SessionLocal()
    try:
        asyncio.run(kp.run_decommission(db, cluster_id=row_id, job_id=job_id))
    finally:
        db.close()
    db = SessionLocal()
    try:
        row = db.query(K8sCluster).filter(K8sCluster.id == row_id).first()
        job = db.query(Job).filter(Job.id == job_id).first()
        return {"row": row.status if row else None, "job": job.status,
                "error": job.error_message or "", "meta": job.metadata_dict or {}}
    finally:
        db.close()


# ── create_cluster: refusals ─────────────────────────────────────────────────────

def test_create_refuses_bad_input_before_writing_anything():
    db = SessionLocal()
    try:
        taken = _cluster(db, status="registered")
        before = db.query(K8sCluster).count()
        kw = dict(cloud="aws", name="new", region="us-east-1", created_by="alice")
        assert "name is required" in _raises(lambda: kp.create_cluster(db, **{**kw, "name": "  "}))
        assert "unknown cloud 'mars'" in _raises(lambda: kp.create_cluster(db, **{**kw, "cloud": "mars"}))
        assert "not supported" in _raises(lambda: kp.create_cluster(db, **{**kw, "cloud": "local"}),
                                          NotImplementedError)
        assert "region is required" in _raises(lambda: kp.create_cluster(db, **{**kw, "region": ""}))
        assert "already registered" in _raises(lambda: kp.create_cluster(db, **{**kw, "name": taken.name}))
        assert db.query(K8sCluster).count() == before
    finally:
        db.close()


# ── start_decommission ───────────────────────────────────────────────────────────

def test_start_decommission_unknown_cluster():
    db = SessionLocal()
    try:
        assert "not found" in _raises(lambda: kp.start_decommission(db, "nope"))
    finally:
        db.close()


def test_start_decommission_returns_the_teardown_in_flight():
    db = SessionLocal()
    try:
        row = _cluster(db)
        live = _job(db, "running", row.id)
        _job(db, "running", "another-cluster")
        assert kp.start_decommission(db, row.id)["job_id"] == live.id
    finally:
        db.close()


def test_start_decommission_replaces_a_cancelled_teardown():
    db = SessionLocal()
    try:
        row = _cluster(db, workgroup="team-a")
        dead = _job(db, "cancelled", row.id)
        out = kp.start_decommission(db, row.id, created_by="bob")
        assert out["job_id"] != dead.id
        job = db.query(Job).filter(Job.id == out["job_id"]).first()
        assert (job.job_type, job.created_by, job.workgroup) == ("k8s_decommission", "bob", "team-a")
        assert job.metadata_dict["cluster_id"] == row.id
    finally:
        db.close()


# ── run_decommission ─────────────────────────────────────────────────────────────

def test_a_clean_teardown_runs_every_step_and_drops_the_record():
    # GKE, so the destroy's variables carry the control-plane /28 to check.
    rid, deploy_id, ref, jid = _seed(cloud="gcp", region="us-central1")
    conf = {f"entitle_k8s_integration_id_{rid}": "int-1", "entitle_agent_cluster_id": rid,
            f"rancher_cluster_id_{rid}": "c-abc", "rancher_server_url": "https://r",
            "rancher_api_token": "x", ref: "kubeconfig", "gcp_project": "proj-1"}
    with _Teardown(conf) as t:
        out = _decommission(rid, jid)
    assert out["row"] is None, "the record is dropped"
    assert out["job"] == "completed" and out["meta"]["deregistered"].startswith("demo-")
    assert "entitle_agent_token_kept" not in out["meta"]
    names = t.names()
    # The Password Safe registration goes first, then every tunnel and the Entra wiring.
    assert names[:5] == ["ps_deregister", "deregister_pra_tunnel", "deregister_api_tunnel",
                         "unbind_entra_group", "disable_entra_federation"]
    assert ("entitle", "deregister") in t.calls and "destroy_token" in names
    assert "rancher_delete" in names and "firewall" in names
    (_, deploy_dir, kw), = [c for c in t.calls if c[0] == "tf_destroy"]
    assert deploy_dir.endswith(deploy_id)
    assert kw["variables"]["master_cidr"] == "172.16.0.32/28", "the provisioning job's /28 is reused"
    assert t.conf["entitle_agent_cluster_id"] == "" and t.conf[ref] == ""
    assert t.conf[f"rancher_cluster_id_{rid}"] == ""


def test_every_failure_is_accumulated_and_the_row_stays_visible():
    rid, _, _, jid = _seed()
    conf = {f"entitle_k8s_tfstate_{rid}": "state", "entitle_agent_cluster_id": rid}
    with _Teardown(conf, fail={"deregister_pra_tunnel", "entitle", "token", "tf",
                               "power_warning"}) as t:
        out = _decommission(rid, jid)
    assert out["row"] == "failed" and out["job"] == "failed"
    for part in ("PRA tunnel removal: deregister_pra_tunnel failed",
                 "Entitle k8s integration deregister: entitle failed",
                 "Entitle agent token destroy: 403 from Entitle",
                 "cluster destroy: terraform destroy failed"):
        assert part in out["error"], (part, out["error"])
    assert t.conf["entitle_agent_cluster_id"] == rid, "kept so a retry destroys the token"


def test_a_token_integrations_still_use_is_kept_and_reported():
    rid, _, _, jid = _seed(kubeconfig_ref=None)
    with _Teardown({"entitle_agent_cluster_id": rid}, fail={"token_in_use"}) as t:
        out = _decommission(rid, jid)
    assert out["row"] is None and out["job"] == "completed"
    assert t.conf["entitle_agent_cluster_id"] == "", "this cluster no longer hosts the agent"
    assert "used by integrations" in out["meta"]["entitle_agent_token_kept"]


def test_best_effort_cleanup_failures_do_not_fail_the_teardown():
    rid, _, _, jid = _seed()
    # Rancher's API is down and the config writes fail: logged, never fatal.
    with _Teardown({f"rancher_cluster_id_{rid}": "c-abc", "rancher_server_url": "https://r",
                    "rancher_api_token": "x"}, fail={"rancher_delete", "set", "firewall"}):
        out = _decommission(rid, jid)
    assert out["row"] is None and out["job"] == "completed"


def test_a_cluster_with_no_provisioning_job_needs_manual_teardown():
    rid, _, _, jid = _seed(deploy=False)
    with _Teardown() as t:
        out = _decommission(rid, jid)
    assert out["row"] == "failed" and "manual teardown" in out["error"]
    assert "tf_destroy" not in t.names()


def test_an_unknown_cluster_fails_the_job():
    db = SessionLocal()
    jid = _job(db, "pending", "nope").id
    db.close()
    with _Teardown() as t:
        out = _decommission("nope", jid)
    assert out["job"] == "failed" and "not found" in out["error"]
    assert t.calls == []


# ── delete_cluster ───────────────────────────────────────────────────────────────

def test_delete_drops_the_record_and_its_kubeconfig():
    db = SessionLocal()
    try:
        row = _cluster(db, status="registered", source="registered")
        rid, ref, name = row.id, row.kubeconfig_ref, row.name
        with _Teardown({ref: "kubeconfig"}) as t:
            assert kp.delete_cluster(db, rid) == {"ok": True, "deregistered": name}
        assert t.conf[ref] == ""
        assert db.query(K8sCluster).filter(K8sCluster.id == rid).first() is None
        assert "not found" in _raises(lambda: kp.delete_cluster(db, rid))
    finally:
        db.close()


def test_delete_survives_a_failed_kubeconfig_clear():
    db = SessionLocal()
    try:
        row = _cluster(db, status="registered", source="registered")
        rid = row.id
        with _Teardown(fail={"set"}):
            kp.delete_cluster(db, rid)
        assert db.query(K8sCluster).filter(K8sCluster.id == rid).first() is None
    finally:
        db.close()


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
