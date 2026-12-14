"""The Cloud Run job listing and the explicit reap, driven end to end.

``test_cloud_run_job_reaper`` covers the guards one function at a time. This file
runs the two entry points that walk the regions — ``list_cloud_run_jobs`` and
``reap_stranded_cloud_run_jobs`` — against a fake ``google.cloud.run_v2`` client.
Every shared helper (``_cfg``, ``_gcp_region``, ``_gcp_creds``, ``_require_run``,
``_to_thread``) is patched ON ``gcp_service``, as the callers' tests do, so a patch
that stopped reaching the moved code in ``gcp_cloud_run_jobs`` fails here.

Runs under pytest, or standalone:  python tests/test_cloud_run_jobs_sweep.py
"""
import asyncio
import os
import sys
import types
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from web_dashboard.services import config_service, gcp_service  # noqa: E402

PROJECT = "proj-1"
HOUR = 3600.0


def _ago(seconds):
    return datetime.now(timezone.utc) - timedelta(seconds=seconds)


class _Exec:
    def __init__(self, finished_ago):
        self.completion_time = _ago(finished_ago) if finished_ago is not None else None

    def HasField(self, name):
        return name == "completion_time" and self.completion_time is not None


class _PB:
    def __init__(self, execution):
        self.latest_created_execution = execution

    def HasField(self, name):
        return name == "latest_created_execution" and self.latest_created_execution is not None


class _Job:
    """A run_v2.Job: running (finished_ago=None) or finished that long ago."""

    def __init__(self, name, region, *, finished_ago=None, created_ago=2 * HOUR,
                 owner="vm-dashboard", image="runner:1"):
        self.name = f"projects/{PROJECT}/locations/{region}/jobs/{name}"
        self.labels = {"managed-by": owner, "purpose": "k8s-runner"}
        self.create_time = _ago(created_ago)
        self._pb = _PB(_Exec(finished_ago))
        container = types.SimpleNamespace(image=image)
        self.template = types.SimpleNamespace(
            template=types.SimpleNamespace(containers=[container]))


class _Client:
    """JobsClient: serves list_jobs per region (an Exception value raises) and
    records delete_job; names in ``fail_delete`` raise."""

    def __init__(self, by_region, fail_delete=()):
        self.by_region = by_region
        self.fail_delete = set(fail_delete)
        self.deleted = []
        self.listed = []

    def list_jobs(self, parent):
        region = parent.rsplit("/", 1)[-1]
        self.listed.append(region)
        jobs = self.by_region.get(region, [])
        if isinstance(jobs, Exception):
            raise jobs
        return list(jobs)

    def delete_job(self, name):
        if name.rsplit("/", 1)[-1] in self.fail_delete:
            raise RuntimeError("403 run.jobs.delete denied")
        self.deleted.append(name.rsplit("/", 1)[-1])


def _run(client, fn, *args, regions=("test-east1", "test-west1"), reap_enabled=True,
         **kwargs):
    """Call ``fn`` with the fake client installed and the shared helpers patched on
    gcp_service. Restores everything afterwards."""
    run_v2 = types.ModuleType("google.cloud.run_v2")
    run_v2.JobsClient = lambda credentials=None: client
    cloud = types.ModuleType("google.cloud")
    cloud.run_v2 = run_v2
    google = types.ModuleType("google")
    google.cloud = cloud
    fakes = {"google": google, "google.cloud": cloud, "google.cloud.run_v2": run_v2}
    saved_mods = {k: sys.modules.get(k) for k in fakes}

    # The first region comes ONLY from the patched _gcp_region, the second only from
    # _cfg, so a helper bound at import time lists the wrong regions and fails here.
    cfg = {"gcp_ansible_cloud_run_region": regions[1] if len(regions) > 1 else "",
           "promote_runner_gcp_region": "",
           "gcp_cloud_run_job_reap_age_minutes": "60"}
    patches = {
        "_cfg": lambda key: cfg.get(key, ""),
        "_gcp_region": lambda: regions[0],
        "_gcp_creds": lambda: "creds",
        "_require_run": lambda: None,
    }
    saved = {k: getattr(gcp_service, k) for k in patches}
    saved_bool = config_service.get_bool
    config_service.get_bool = lambda key, default=False: (
        reap_enabled if key == "gcp_cloud_run_job_reap_enabled" else default)
    sys.modules.update(fakes)
    for k, v in patches.items():
        setattr(gcp_service, k, v)
    try:
        return fn(*args, **kwargs)
    finally:
        for k, v in saved.items():
            setattr(gcp_service, k, v)
        config_service.get_bool = saved_bool
        for k, v in saved_mods.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


# ── The listing ──────────────────────────────────────────────────────────────────

def test_the_listing_shows_only_in_flight_jobs_newest_first_and_reaps_old_debris():
    client = _Client({
        "test-east1": [_Job("old-run", "test-east1", created_ago=3 * HOUR),
                        _Job("stranded", "test-east1", finished_ago=5 * HOUR, created_ago=6 * HOUR),
                        _Job("foreign", "test-east1", owner="someone-else")],
        "test-west1": [_Job("new-run", "test-west1", created_ago=HOUR),
                         _Job("just-done", "test-west1", finished_ago=60)],
    })
    rows = _run(client, gcp_service._list_cloud_run_jobs_sync, PROJECT)
    assert [r["name"] for r in rows] == ["new-run", "old-run"]
    assert rows[0] == {"name": "new-run", "region": "test-west1", "purpose": "k8s-runner",
                       "image": "runner:1", "status": "RUNNING",
                       "created_at": rows[0]["created_at"]}
    # Only the old finished runner goes; the fresh one is left for its own runner.
    assert client.deleted == ["stranded"]
    assert client.listed == ["test-east1", "test-west1"]


def test_the_listing_caps_its_result_and_skips_the_reap_when_disabled():
    client = _Client({"test-east1": [_Job(f"r{i}", "test-east1", created_ago=HOUR + i)
                                      for i in range(5)]
                      + [_Job("stranded", "test-east1", finished_ago=5 * HOUR)]})
    rows = _run(client, gcp_service._list_cloud_run_jobs_sync, PROJECT, 3,
                regions=("test-east1",), reap_enabled=False)
    assert [r["name"] for r in rows] == ["r0", "r1", "r2"]
    assert client.deleted == []


def test_one_bad_region_does_not_blank_the_panel_but_every_region_failing_raises():
    client = _Client({"test-east1": RuntimeError("Cloud Run API disabled"),
                      "test-west1": [_Job("ok", "test-west1")]})
    rows = _run(client, gcp_service._list_cloud_run_jobs_sync, PROJECT)
    assert [r["name"] for r in rows] == ["ok"]

    client = _Client({"test-east1": RuntimeError("denied"), "test-west1": RuntimeError("off")})
    try:
        _run(client, gcp_service._list_cloud_run_jobs_sync, PROJECT)
    except gcp_service.GCPError as e:
        assert "test-east1: denied" in str(e) and "test-west1: off" in str(e)
    else:
        raise AssertionError("expected GCPError when every region fails")


def test_a_failed_opportunistic_reap_never_fails_the_listing():
    client = _Client({"test-east1": [_Job("run", "test-east1"),
                                      _Job("stranded", "test-east1", finished_ago=5 * HOUR)]})
    original = gcp_service._reap_cloud_run_jobs
    from web_dashboard.services import gcp_cloud_run_jobs

    def boom(_client, _targets):
        raise RuntimeError("reaper crashed")
    gcp_cloud_run_jobs._reap_cloud_run_jobs = boom
    try:
        rows = _run(client, gcp_service._list_cloud_run_jobs_sync, PROJECT,
                    regions=("test-east1",))
    finally:
        gcp_cloud_run_jobs._reap_cloud_run_jobs = original
    assert [r["name"] for r in rows] == ["run"]


# ── The explicit reap ────────────────────────────────────────────────────────────

def test_the_explicit_reap_reports_what_it_deleted_and_what_it_could_not():
    client = _Client({
        "test-east1": [_Job("a", "test-east1", finished_ago=5 * HOUR),
                        _Job("b", "test-east1", finished_ago=5 * HOUR),
                        _Job("live", "test-east1")],
        "test-west1": RuntimeError("quota"),
    }, fail_delete={"b"})
    out = _run(client, gcp_service._reap_stranded_cloud_run_jobs_sync, PROJECT)
    assert [t["name"] for t in out["reaped"]] == ["a"]
    assert out["failed"] == 1
    assert out["regions"] == ["test-east1", "test-west1"]
    assert out["errors"] == ["test-west1: quota"]


def test_the_explicit_reap_honours_an_age_override_and_raises_when_nothing_listed():
    client = _Client({"test-east1": [_Job("recent", "test-east1", finished_ago=600)]})
    out = _run(client, gcp_service._reap_stranded_cloud_run_jobs_sync, PROJECT,
               regions=("test-east1",), min_age_s=60)
    assert [t["name"] for t in out["reaped"]] == ["recent"]

    client = _Client({"test-east1": RuntimeError("denied")})
    try:
        _run(client, gcp_service._reap_stranded_cloud_run_jobs_sync, PROJECT,
             regions=("test-east1",))
    except gcp_service.GCPError as e:
        assert "denied" in str(e)
    else:
        raise AssertionError("expected GCPError when every region fails")


# ── The async entry points go through gcp_service._to_thread ─────────────────────

def test_the_async_entry_points_use_the_patched_to_thread_and_wrap_errors():
    seen = []

    async def inline(fn, /, *args, **kwargs):
        seen.append(fn.__name__)
        return fn(*args, **kwargs)

    client = _Client({"test-east1": [_Job("run", "test-east1")]})
    saved = gcp_service._to_thread
    gcp_service._to_thread = inline
    try:
        rows = _run(client, asyncio.run, gcp_service.list_cloud_run_jobs(PROJECT),
                    regions=("test-east1",))
        out = _run(client, asyncio.run, gcp_service.reap_stranded_cloud_run_jobs(PROJECT),
                   regions=("test-east1",))

        async def broken(fn, /, *args, **kwargs):
            raise ValueError("thread pool gone")
        gcp_service._to_thread = broken
        for coro, what in ((gcp_service.list_cloud_run_jobs(PROJECT), "list"),
                           (gcp_service.reap_stranded_cloud_run_jobs(PROJECT), "reap")):
            try:
                asyncio.run(coro)
            except gcp_service.GCPError as e:
                assert "thread pool gone" in str(e), what
            else:
                raise AssertionError(f"expected GCPError from {what}")
    finally:
        gcp_service._to_thread = saved
    assert [r["name"] for r in rows] == ["run"] and out["failed"] == 0
    assert seen == ["_list_cloud_run_jobs_sync", "_reap_stranded_cloud_run_jobs_sync"]


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {type(e).__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
