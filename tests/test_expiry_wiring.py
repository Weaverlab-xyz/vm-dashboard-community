"""Structural invariants for the auto-delete timer's wiring.

Everything here is a property no unit test can observe, because each one is about how the
pieces are CONNECTED rather than what a function returns:

  * the app-side loop must only ENQUEUE. The app runs `gunicorn -w 2`, so a loop that
    called sweep_once directly would run two concurrent sweeps forever — and both would
    look correct in isolation;
  * that loop must actually be launched in `lifespan`. A sweeper nobody starts is the
    silent version of the feature not existing;
  * the enqueue advisory-lock id must differ from init_db's and the audit chain's, or a
    sweep deadlocks schema init or every audit append;
  * this release must contain NO code that enqueues a destroy. That is the difference
    between "observe-only by configuration" and "observe-only by construction", and only
    a source-level check can tell them apart.

Static and stdlib-only, like tests/test_worker_dispatch.py, so it runs without fastapi or
sqlalchemy installed.

Run: python tests/test_expiry_wiring.py   (or under pytest)
"""
import ast
import os
import re
import sys
from _database_src import database_source

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MAIN = os.path.join(_ROOT, "web_dashboard", "main.py")
_WORKER = os.path.join(_ROOT, "web_dashboard", "jobs_worker.py")
_REAPER = os.path.join(_ROOT, "web_dashboard", "services", "expiry_reaper.py")
_POLICY = os.path.join(_ROOT, "web_dashboard", "services", "expiry_policy.py")
_JOBSVC = os.path.join(_ROOT, "web_dashboard", "services", "job_service.py")


def _src(path):
    return open(path, encoding="utf-8").read()


def _fn(path, name):
    """One function's AST node, by name."""
    for node in ast.walk(ast.parse(_src(path))):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return node
    raise AssertionError(f"{name} not found in {os.path.basename(path)}")


def _names(fn):
    """Every identifier a function references, whether called or merely named.

    References, not just ast.Call: the loops in this codebase hand a sync function to
    ``asyncio.to_thread(fn, db)`` rather than calling it (see _ci_sweeper_loop), so a
    call-only walk would miss the very thing being asserted. Naming a function is also
    the property that matters here — passing sweep_once to to_thread runs it just as
    surely as calling it would.
    """
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Attribute):
            out.add(n.attr)
        elif isinstance(n, ast.Name):
            out.add(n.id)
    return out


# ── single-flight: the loop enqueues, the worker executes ─────────────────────

def test_the_sweeper_loop_only_enqueues():
    """THE invariant. With `gunicorn -w 2` every lifespan task runs twice, so a loop
    that swept directly would run two passes concurrently — each enqueueing destroys for
    the same overdue resources. Handing the pass to the queue makes _claim_one's rowcount
    lock the arbiter instead."""
    refs = _names(_fn(_MAIN, "_expiry_sweeper_loop"))
    assert "enqueue_sweep_if_due" in refs, (
        "_expiry_sweeper_loop must call expiry_reaper.enqueue_sweep_if_due")
    assert "sweep_once" not in refs, (
        "_expiry_sweeper_loop calls sweep_once directly — with two gunicorn workers "
        "that is two concurrent sweeps. It must only enqueue.")


def test_the_sweeper_loop_is_actually_launched():
    """A loop defined and never started fails silently and completely."""
    lifespan = _src(_MAIN)
    assert "_expiry_sweeper_loop()" in lifespan, (
        "_expiry_sweeper_loop is never invoked — nothing schedules a sweep")
    assert re.search(r'create_task\(\s*_expiry_sweeper_loop\(\)', lifespan), (
        "_expiry_sweeper_loop is not started as a lifespan task")


def test_the_sweep_job_type_is_claimable_and_routed():
    """Covered generally by test_worker_dispatch, asserted by name here so a rename
    fails with a readable message instead of as a set difference."""
    worker = _src(_WORKER)
    assert '"expiry_sweep"' in worker
    assert 'job_type == "expiry_sweep"' in worker, (
        "no dispatch branch for expiry_sweep — the job would be claimed and dropped")
    assert "expiry_reaper" in worker


def test_the_enqueue_guard_checks_for_an_active_pass():
    """The advisory lock only serializes callers; this check is what actually stops a
    second pass. On SQLite it is the only protection there is."""
    fn = _fn(_REAPER, "enqueue_sweep_if_due")
    src = ast.unparse(fn)
    assert "ACTIVE_STATUSES" in src, (
        "enqueue_sweep_if_due does not check for an already-active sweep")
    assert "SWEEP_JOB_TYPE" in src or "expiry_sweep" in src


def test_the_enqueue_guard_also_checks_recency():
    """The active-pass check is NOT sufficient on its own, and this is the property that
    says so in the source rather than in a comment.

    ``ACTIVE_STATUSES`` is a liveness test. A sweep with nothing to reap completes in well
    under a second, and with three worker replicas polling every 2s the first row is
    frequently already ``completed`` by the time the second gunicorn worker looks — so the
    liveness check passes and a duplicate is created. Measured on the live install before
    the recency term existed: 5 of 55 rows were pairs 0.13–0.4s apart. Harmless while a
    pass only reports; under enforce it is two destroy enqueues for one resource.

    **A liveness-based dedupe cannot hold when the work is instantaneous.** Worth reading
    before writing the next "is one already running?" check anywhere in this codebase.
    """
    fn = _fn(_REAPER, "enqueue_sweep_if_due")
    src = ast.unparse(fn)
    assert "min_gap_seconds" in src, (
        "enqueue_sweep_if_due has no recency window — two app workers on one timer will "
        "produce two sweep rows per tick whenever a pass finishes inside the tick")
    assert "created_at" in src, (
        "the recency window does not look at Job.created_at, so it cannot be measuring "
        "how long ago the last pass was enqueued")


# ── sweep-history retention: what a prune may and may not delete ──────────────

def test_the_prune_is_scoped_to_the_sweep_job_type():
    """THE safety property of prune_sweep_history, and why it is not a general
    "prune old jobs" helper.

    A cloud VM has no inventory table: its deploy Job row IS its record of existence,
    which is why `job:<id>` is already its inventory id and why `expires_at` rides on that
    row. Deleting job rows by age alone would therefore delete VMs from the inventory while
    leaving them running and billing — the exact orphan this whole feature exists to
    prevent. A sweep row is the one job type referencing no resource at all.
    """
    fn = _fn(_REAPER, "prune_sweep_history")
    src = ast.unparse(fn)
    assert "SWEEP_JOB_TYPE" in src, (
        "prune_sweep_history is not scoped to expiry_sweep rows — it can delete the deploy "
        "job rows that ARE the VM inventory")
    assert "'completed'" in src or '"completed"' in src, (
        "prune_sweep_history is not restricted to completed rows — a failed pass is "
        "evidence and must not be swept away before an operator has seen it")
    assert "JobLog" in src, (
        "prune_sweep_history deletes jobs but not their job_logs; JobLog has no foreign "
        "key to jobs, so nothing cascades and the log rows become unreachable orphans")


def test_only_the_prune_deletes_rows():
    """Nothing else in the reaper may issue a delete. Its whole design is that teardown is
    handed to the queue and the only mutation it makes itself is to `expires_at` — a
    `.delete()` anywhere else would be a resource *record* being removed instead of a
    resource being destroyed, which is how an orphan is born."""
    offenders = set()
    for node in ast.walk(ast.parse(_src(_REAPER))):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.name == "prune_sweep_history":
            continue
        for inner in ast.walk(node):
            if isinstance(inner, ast.Call) and isinstance(inner.func, ast.Attribute) \
                    and inner.func.attr == "delete":
                offenders.add(node.name)
    assert not offenders, (
        f"expiry_reaper deletes rows outside prune_sweep_history: {sorted(offenders)}")


def test_the_sweep_prunes_its_own_history():
    """No second timer: the pass that writes the rows prunes them, the same shape as
    notification_service's drain loop. A prune nobody calls is retention that silently
    isn't happening."""
    refs = _names(_fn(_REAPER, "run"))
    assert "prune_sweep_history" in refs, (
        "run() never prunes — the jobs table grows at 48 sweep rows/day forever")


def test_the_hidden_set_and_the_pruned_set_cannot_diverge():
    """/jobs hides completed routine rows; the reaper deletes completed sweep rows. If the
    two ever disagreed a row would be either permanently invisible yet kept forever, or
    visible right up to the moment it silently vanished."""
    jobsvc = _src(_JOBSVC)
    m = re.search(r"ROUTINE_JOB_TYPES\s*=\s*\(([^)]*)\)", jobsvc)
    assert m, "job_service.ROUTINE_JOB_TYPES is gone — /jobs has no way to hide the sweep"
    assert "expiry_sweep" in m.group(1), (
        "expiry_sweep is not in ROUTINE_JOB_TYPES, so 48 rows/day are hidden from nobody")
    assert '"completed"' in jobsvc, (
        "the routine filter does not restrict itself to completed rows — a FAILED sweep "
        "would be hidden from the dashboard's failed-jobs panel")


# ── advisory-lock id collision ────────────────────────────────────────────────

def _lock_ids_in(text):
    return set(re.findall(r"pg_advisory_xact_lock\((\d+)\)", text)) | set(
        re.findall(r"_LOCK_ID\s*=\s*(\d+)", text))


def _lock_ids(path):
    return _lock_ids_in(_src(path))


def test_the_enqueue_lock_id_is_unique():
    """20260101 is init_db's DDL lock and 20260102 the audit chain's. Reusing either
    would make a sweep block schema init or every audit append — a deadlock that only
    shows up under concurrency."""
    reaper_ids = _lock_ids(_REAPER)
    assert reaper_ids, "expiry_reaper declares no advisory-lock id"
    taken = _lock_ids_in(database_source()) | _lock_ids(_JOBSVC)
    assert taken, "could not read the existing lock ids — the regex may have drifted"
    clash = reaper_ids & taken
    assert not clash, f"expiry_reaper reuses an advisory-lock id already in use: {clash}"


# ── dependency direction ──────────────────────────────────────────────────────

def test_the_reaper_imports_nothing_from_the_api_package():
    """Same rule test_worker_dispatch enforces on the worker: the reaper runs in the
    worker process, so reaching into request-handling code inverts the dependency."""
    offenders = [
        line.strip() for line in _src(_REAPER).splitlines()
        if re.match(r"\s*from \.\.api[. ]|\s*from \.\.api import", line)
    ]
    assert not offenders, "expiry_reaper imports from api: " + "; ".join(offenders)


def test_the_policy_module_stays_pure():
    """expiry_policy is loaded by file path in the unit tests, which only works while it
    imports nothing but stdlib, config_service and config.settings."""
    tree = ast.parse(_src(_POLICY))
    allowed = {"config_service", "settings", "json"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                assert alias.name in allowed or node.module in ("datetime", "typing"), (
                    f"expiry_policy imports {alias.name} from {node.module} — it must "
                    "stay loadable by file path with no app deps")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name in ("logging", "json"), (
                    f"expiry_policy imports {alias.name}; keep it stdlib-only")


# ── deletion reuses the endpoints' own job types ──────────────────────────────
#
# PR 1's test_this_release_cannot_enqueue_a_deletion lived here and asserted the ABSENCE
# of every destroy path. Deletion has now landed deliberately, so that test is gone and
# these took its place: the point is no longer "can't delete" but "deletes only through
# the paths a human's Destroy button already uses".

def test_the_reaper_does_not_reimplement_teardown():
    """The reaper must enqueue jobs and call start_decommission — never drive Terraform,
    a cloud SDK, or a PRA/vault cleanup itself. A second teardown implementation would
    drift from the endpoint's and leak exactly the resources this feature exists to stop
    leaking."""
    src = _src(_REAPER)
    for forbidden in ("terraform", "boto3", "ec2_client", "compute_v1",
                      "run_destroy", "run_decommission", "delete_instance"):
        assert forbidden not in src, (
            f"expiry_reaper references {forbidden} — teardown belongs to the service the "
            "destroy job dispatches to, not to the reaper")


def test_the_reaper_derives_destroy_metadata_from_the_deploy_job():
    """Never from current config. Each DELETE endpoint resolves and PERSISTS region /
    resource_group / project_id at deploy time precisely so the runner doesn't re-resolve
    them later — api/gcp.py calls a destroy aimed at the wrong project "the worst version
    of this bug"."""
    src = ast.unparse(_fn(_POLICY, "build_destroy_metadata"))
    assert "deploy_meta" in src
    for reresolved in ("config_service", "settings", "_aws_region", "_rg", "_gcp_project"):
        assert reresolved not in src, (
            f"build_destroy_metadata reads {reresolved} — it must use only what the "
            "deploy job recorded, and refuse when a key is missing")


def test_every_reapable_kind_has_a_reap_path():
    """A kind that reap_target can return but _reap_one can't act on would be reported as
    due every pass and never resolved."""
    reap = ast.unparse(_fn(_REAPER, "_reap_one"))
    assert '"vm"' in reap or "'vm'" in reap
    row = ast.unparse(_fn(_REAPER, "_reap_row"))
    for kind in ("database", "k8s"):
        assert f'"{kind}"' in row or f"'{kind}'" in row, f"_reap_row ignores {kind}"


def test_every_reapable_kind_can_also_be_postponed():
    """The other half of a reapable kind, and it failed SILENTLY for two of them.

    ``ttl_capable`` gates on ``kind in REAPABLE_KINDS``, and that is what makes the
    inventory page RENDER the Extend control. But ``set_expiry`` writes through
    ``_resolve_row``, which is a separate prefix map — so a kind in one and not the other
    is a resource the sweep will destroy on schedule and an operator cannot postpone: the
    write just lands in ``failed``. ``certlab`` and ``spirelab`` were both in exactly
    that state.

    Derived from REAPABLE_KINDS rather than listed, so the next kind added cannot repeat
    it.
    """
    policy = _src(_POLICY)
    kinds = re.search(r"REAPABLE_KINDS = \(([^)]*)\)", policy).group(1)
    kinds = re.findall(r'"(\w+)"', kinds)
    assert "spirelab" in kinds and "certlab" in kinds, kinds

    resolve = ast.unparse(_fn(_REAPER, "_resolve_row"))
    # `vm` is the one kind whose inventory id is not its kind: a VM's timer lives on the
    # deploy Job row, so inventory_service emits `job:<id>`.
    prefixes = {"vm": "job", "database": "clouddb"}
    for kind in kinds:
        prefix = prefixes.get(kind, kind)
        assert f'"{prefix}"' in resolve or f"'{prefix}'" in resolve, (
            f"_resolve_row has no {prefix!r} branch, so a {kind} timer cannot be "
            f"extended even though the page offers the control")


def test_at_most_once_is_a_write_not_a_hope():
    """Enqueueing a destroy must clear expires_at in the same commit. Without that the
    next pass sees the same overdue resource and enqueues a second destroy — the failure
    mode that turns one expiry into N teardowns of the same thing."""
    for fn_name in ("_reap_vm", "_reap_row"):
        src = ast.unparse(_fn(_REAPER, fn_name))
        assert "expires_at = None" in src, (
            f"{fn_name} does not clear expires_at — a second sweep would re-enqueue")
        assert "commit" in src, f"{fn_name} does not commit its at-most-once write"


def test_reap_one_never_raises():
    """One bad resource — a 403, a missing region, a teardown already running — must not
    abandon the rest of the pass. Mirrors _reap_cloud_run_jobs, which counts a failed
    delete and moves on."""
    fn = _fn(_REAPER, "_reap_one")
    handlers = [n for n in ast.walk(fn) if isinstance(n, ast.ExceptHandler)]
    assert handlers, "_reap_one has no exception handling"
    caught = {ast.unparse(h.type) for h in handlers if h.type is not None}
    assert any("Exception" in c for c in caught), (
        "_reap_one does not catch bare Exception — an unexpected error would kill the pass")
    assert not any(isinstance(n, ast.Raise) and n.exc is not None
                   for n in ast.walk(fn)), "_reap_one raises; it must report instead"


def test_the_per_pass_cap_counts_deletions_not_attempts():
    """A resource that always refuses must not starve the cap.

    Found in an end-to-end run: a VM whose deploy job recorded no region refuses on every
    pass, and it sorts oldest-first forever, so charging a refusal against the cap let ONE
    un-reapable resource consume a deletion slot indefinitely. With cap=1 nothing else
    would ever be reaped — the feature would silently stop working, and the report would
    look busy while doing nothing.

    The fix is that the budget is spent on successful reaps only; refusals are attempted
    (they're a metadata read, no cloud call) and reported. Asserted structurally because
    the bug is in the loop's control flow, which no return value exposes.
    """
    src = ast.unparse(_fn(_REAPER, "sweep_once"))
    assert "reaped >= cap" in src, (
        "the cap is not checked against the successful-reap count — a refusal that "
        "consumes a slot lets one bad resource starve every pass")
    # And the pre-loop truncation that used to do this must be gone, or the loop check is
    # dead code and the starvation is back.
    assert "targets[:cap]" not in src, (
        "targets are still truncated before the loop; refusals inside the truncated "
        "window would consume deletion budget again")


def test_the_report_counts_everything_overdue_not_just_this_pass():
    """"due 2" while 40 resources are overdue would tell an operator the opposite of the
    truth."""
    src = ast.unparse(_fn(_REAPER, "sweep_once"))
    assert "due_total" in src, (
        "sweep_once reports len(targets) after capping rather than the true overdue count")


def test_deletion_is_gated_on_both_arming_clocks():
    """Turning report-only off must not act on a backlog accumulated while it was on."""
    src = ast.unparse(_fn(_REAPER, "sweep_once"))
    assert "deletion_active" in src, "sweep_once does not consult deletion_active"
    assert "may_delete" in src
    pol = ast.unparse(_fn(_POLICY, "deletion_active"))
    assert "ARM_DELAY_MINUTES" in pol, "deletion_active has no arming delay"
    assert "dry_run" in pol and "enforce" in pol, (
        "deletion_active must require both flags, not just one")


def test_the_reaper_actor_is_not_a_login_name():
    """created_by on a destroy job and username in the audit log both have to read
    unambiguously as machine action, and stay separable in an audit query."""
    assert "-" in reaper_actor() or reaper_actor().islower()
    assert reaper_actor() not in ("system", "admin", ""), (
        "the reaper's actor should be distinguishable from the generic system actor")


def reaper_actor() -> str:
    for node in ast.walk(ast.parse(_src(_REAPER))):
        if isinstance(node, ast.Assign) and any(
                getattr(t, "id", None) == "REAPER_ACTOR" for t in node.targets):
            return node.value.value
    raise AssertionError("REAPER_ACTOR not found")


# ── the stamp seam ────────────────────────────────────────────────────────────

def test_create_job_stamps_the_default_expiry():
    """One funnel covers every cloud VM deploy — single, count fan-out and bulk child.
    If this stamp moves into the API layer instead, a new provider silently gets no
    timer."""
    fn = _fn(_JOBSVC, "create_job")
    src = ast.unparse(fn)
    assert "expires_at" in src, "create_job does not accept/set expires_at"
    assert "default_expiry_for" in src, (
        "create_job does not consult expiry_policy.default_expiry_for — a per-provider "
        "stamp would have to be repeated for every cloud")
    # An explicit argument must win over the default, or a per-deploy override is
    # impossible to add later.
    assert any(a.arg == "expires_at" for a in fn.args.kwonlyargs + fn.args.args), (
        "create_job has no expires_at parameter for callers to override with")


def test_registered_resources_are_not_stamped_at_their_register_seam():
    """Deleting a registered database/cluster only deregisters it, so stamping one would
    eventually make the dashboard forget somebody else's production resource. Only the
    provision paths may stamp.

    Each service is read with every module split out of it (tests/_service_src.py):
    register_pra_tunnel and its siblings already live in k8s_tunnels.py, where a scan of
    k8s_service.py alone would never look."""
    from _service_src import service_files
    paths = [p for stem in ("cloud_database_service", "k8s_service") for p in service_files(stem)]
    assert any(p.endswith("k8s_tunnels.py") for p in paths), paths
    for path in paths:
        name = os.path.basename(path)
        tree = ast.parse(_src(path))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not node.name.startswith("register_"):
                continue
            src = ast.unparse(node)
            assert "default_expiry_for" not in src, (
                f"{name}:{node.name} stamps an auto-delete timer on a REGISTERED "
                "resource — deleting one only drops the dashboard's own record")


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
