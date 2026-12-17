# Splitting the next large modules

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you want to know how `cloud_database_service.py`, `k8s_service.py` and the remote agent were split, or are about to split another large module.

Azure, AWS and GCP service modules have each been split with `scripts/split_module.py` (see
CONTRIBUTING.md, "Splitting a large service module"). This note began as the analysis for
the three that remained: a proposed map for each, the risks the call graph and the tests
exposed, and the order to do them in. It now also records how each slice went.

**Status (2026-12-17):** all five are done; each section ends with its progress notes.
- `cloud_database_service.py`: 5,404 → 1,216 lines, in two rounds.
- `k8s_service.py`: 4,904 → 1,569.
- The remote agent: `runners/agent/agent.py`, 6,936 lines, became the `dashboard_agent`
  package once its prerequisites were met. Ten slices took `__init__.py` to 2,111 lines.
- `gcp_service.py`: 4,889 → 2,489, in six slices mapped on 2026-12-14. Each slice that
  moved code no test ran added a test file that runs it.
- `aws_service.py`: 3,859 → 1,712, in six slices mapped on 2026-12-16. Every slice added a
  test file that runs the code it moved.

## How the maps were found

Section banners mislead; call graphs do not. Each module's top-level names became nodes,
an edge means "A's body mentions B", and:

1. **Hubs come out first.** A name called from many places (the logger, the config reader,
   the error class, the thread shim) is shared infrastructure. It stays in the original
   module as the **core**, and moved code reaches it as `_az.NAME` at call time.
2. **Louvain on the rest** gives the candidate modules.
3. **A map is judged by**: lines moved, calls that cross a boundary (each one becomes an
   `_az.` hop), test files that touch each part, and the **patch inventory**.

**What actually breaks a test patch.** Only this: a name tests *set*, defined in a moved
block, and *called from inside the same moved block*. After the move that call resolves
in the new module's own globals, so a patch on the original no longer reaches it. A call
from another module is safe either way. (An earlier version of the analysis had this
inverted; the corrected rule is what the numbers below use.)

The hub threshold matters: 12 callers for `cloud_database_service`, 6 for `k8s_service`
(its core is tiny at 12, which glues unrelated families together).

## `cloud_database_service.py` — split (5,404 lines)

Core: 4 names, 50 lines (`logger`, `_cfg`, `CloudDatabaseError`, `connection_db_name`).
18% of call weight crosses a community boundary.

| New module | Lines | Names | Test files | Notes |
|---|---|---|---|---|
| `clouddb_ps_onboarding` | 1,435 | 36 | 8 | Password Safe managed-system and account onboarding. Largest slice; do last. |
| `clouddb_fa_sql` | 680 | 14 | 4 | Functional-account SQL. Calls `ps_onboarding` 7 times, so it follows it. |
| `clouddb_tf_inputs` | 398 | 10 | 3 | Terraform variable building. No patched names; the easy first slice. |
| `clouddb_entitle` | 380 | 12 | 2 | Entitle registration. Internal danger: `_provision_job_for`. |
| `clouddb_views` | 193 | 12 | 3 | Read-side shaping for pages. |
| `clouddb_jump_prep` | 109 | 5 | 2 | Small; fold into `clouddb_entitle` or leave if it stays under the bar. |
| *stays* | 1,737 | 60 | 14 | Orchestration, power, decommission, the public facade. |

Calls between two moved modules: 17. Moved → staying: 156.

**Patch inventory** (names tests might set; over-inclusive): `_provision_job_for` (2 files),
`start_decommission` (2), and nine single-file names (`_create_db_managed_user`,
`_stash_on_job`, `_onboard_ps_managed_systems`, `register_database`, `run_power`,
`start_power`, `_cfg`, `_to_thread`, `VALID_PS_DB_ACTIONS`).

Internal-danger names, where a test sets the name and the same new module calls it:

- `_provision_job_for` (entitle), `_stash_on_job` (ps_onboarding), `_create_db_managed_user`.

Two ways out, per name: **retarget the test** to patch the new module, or **keep the name
in the core** so every caller reaches it as `_az.NAME`. Prefer keeping it in the core when
several tests patch it; retarget when exactly one does. A `--late` option on the tool
(rewrite same-module calls to `_az.NAME` too) is possible, but it would make a moved block
read differently from its neighbours, so only add it if the retarget list grows.

Order: `tf_inputs` → `views` → `entitle` → `fa_sql` → `ps_onboarding`. One PR each.

**Progress (2026-12-03): all five slices are done.** The file went from 5,404 lines to 2,530.

- `tf_inputs` (2026-12-02): 431 lines, the per-engine Terraform variable builders and the
  Oracle, Atlas, AWS and GCP helpers. `split_module.py` learned to refuse a block that binds
  `_az`. The structural test learned to allow Python 3.14's `__conditional_annotations__` global.
- `views` (2026-12-02): 212 lines, `list_databases`, `get_database`, `_serialize`, and the
  Entitle and Password Safe eligibility checks with their tables. `split_module.py` gained
  `--direct=` for names used at definition time that are not stdlib (`CloudDatabase`,
  `Session`). Four source-scanning tests moved to `service_source()`.
- `entitle` (2026-12-03): 399 lines, Entitle register and deregister, `connection_info` and
  `ansible_connection_vars`. `_provision_job_for`, the internal danger named above, and
  `connection_db_name` stayed in the core, so a patch on the original still reaches the moved
  callers.
- `fa_sql` (2026-12-03): 720 lines, the grant and login statement builders, Secret Manager
  staging and `_create_db_managed_user_gcp`. No test patched a moved name.
- `ps_onboarding` (2026-12-03): 1,212 lines and 24 names, from functional-account resolution
  to `run_ps_register`. `_stash_on_job` stayed in the core because a test replaces it and the
  moved onboarding calls it. Two pyright baseline entries moved with the code.

`jump_prep` was not split: the map left it optional, and `_ensure_jumpoint_node` and
`_broker_tunnel` are still in the core. `_create_db_managed_user` and its Azure variant also
stayed, because tests replace them there.

What remains is about 800 lines more than the 1,737 the map predicted. Provisioning
(`provision`, `run_provision_apply`) and teardown (`start_decommission`, `run_decommission`,
`_teardown_ps_onboarding`) account for most of it.

### Second round (proposed 2026-12-07)

Two more slices, mapped by hand this time from the call graph of the 2,530-line remainder:
each function's callers inside the file, and the test files that set each name.

| New module | Lines | Names | Test files | Contents |
|---|---|---|---|---|
| `clouddb_provision` | ~810 | 14 | 26 | `provision`, `run_provision_apply`, the PRA jump-host and tunnel setup (`_pra_configured`, `_resolve_ecs_deploy_key`, `_ensure_jumpoint_node`, `_broker_tunnel`), adapter pairing, the Password Safe credential stash, `_DB_MILESTONES` and `_job_stream`, the GCP SQL instance reclaim and the provision-failure summary. |
| `clouddb_teardown` | ~540 | 9 | 8 | `start_decommission`, `run_decommission`, `_teardown_ps_onboarding` and its step tables, and the `start_power` / `run_power` wrappers. |
| *stays* | ~1,230 | | | The core, the shared helpers below, Password Safe onboarding eligibility, `_create_db_managed_user` and its jump-prep commands, `_stash_on_job`, `register_database`, `deregister_database`, `managed_account_ref`, `backfill_provisioned_db_names`, and the re-export blocks. |

**What the patch rule says.** Five names that tests set are called by code in these slices:

- `_create_db_managed_user` (set by `test_clouddb_provision_job_meta`, called by
  `run_provision_apply`) stays in the core, as it did in the first round. The moved caller
  reaches it as `_az._create_db_managed_user`, so the patch still lands.
- `_tf_env` (set by `test_ps_native_db`, called by both slices) and `_to_thread` (called by
  `run_decommission`) live in the core section and stay.
- `_stash_on_job` (called by `_teardown_ps_onboarding`) already stays, from the first round.
- `start_power` and `start_decommission` are set by tests but called by no moved code; their
  callers look them up on `cloud_database_service`, so they can move.

`_pscli_configured` stays in the core although only provisioning and onboarding eligibility
read it, because eligibility stays. `_job_stream` moves with provisioning and teardown reaches
it through `_az`, the one call between the two new modules.

`test_clouddb_provision_job_meta` already runs `run_provision_apply`. Nothing runs
`run_decommission`: three tests (`test_clouddb_adapter_secret_retirement`,
`test_clouddb_gcp_destroy_after_sweep`, `test_clouddb_ps_registration`) only read its source
out of `cloud_database_service.py`, so the teardown slice moves them to `service_source()` and
adds a test that runs it, the way `k8s_provision` did: SQLite, with the cloud, Terraform and
Password Safe calls replaced. Each PR also gets a diff-coverage check and a planted-bug check.

Order: `provision` → `teardown`. One PR each.

`provision` (2026-12-07): 807 lines and 14 names in five ranges, moved to `clouddb_provision.py`
as mapped. `cloud_database_service.py` is now 1,742 lines. The patch rule held: no test lost a
patch, and both pyright baseline entries stayed in the core. Four tests read
`run_provision_apply` as text. Two parsed `cloud_database_service.py` alone and now read
`_clouddb_source()`. Two matched call text that the move rewrote to `_az.NAME`, and now spell
the `_az.` form, as earlier slices' tests do. `split_module.py` learned that a function-local
`from . import X`, matching the source's own top-level one, is the same module.
`test_clouddb_provision` covers the helpers nothing ran: `provision`'s refusals, the Gateway
node check and deploy key, the tunnel, the adapter pairing and the credential stash.

`teardown` (2026-12-07): 541 lines and 9 names in one range, moved to `clouddb_teardown.py` as
mapped. `cloud_database_service.py` is now 1,216 lines. No test lost a patch. One pyright
baseline entry (two `deploy_job.id` reads on an Optional) moved with `run_decommission`. Four tests
read `run_decommission` as text. Two now find it with `ast` across `service_files()`, two with
`inspect.getsource`. One of those had matched an 862-line window that spanned other functions.
`job_service` and `terraform` stay imported in the core, unused there, because the split
modules reach them through `_az` and tests patch them there. `test_clouddb_teardown` runs
`run_decommission` end to end on SQLite for the first time: the clean path, accumulated
failures, warnings only, a leftover adapter credential, the GCP sweep and retry, and the
`start_decommission` refusals. That completes the second round.

## `k8s_service.py` — split (4,904 lines)

At 12 hubs the core is almost empty and everything glues together; at **6** it is 8 names,
125 lines (`logger`, `K8sError`, `_cfg`, `resolve_kubeconfig`, `_to_thread`,
`_runner_kubeconfig`, `_on_agent`, `K8S_OIDC_PROVIDERS`). 19% crossing.

| New module | Lines | Names | Test files | Notes |
|---|---|---|---|---|
| `k8s_provision` | 943 | 27 | 7 | Create/register/decommission, Terraform milestones, rollback. The big one; 8 app files import from it. |
| `k8s_runner_ops` | 603 | 17 | 1 | Applying and deleting manifests via the runner; agent-brokered installs. |
| `k8s_tunnels` | 466 | 14 | 1 | PRA/API tunnel and console registration. |
| `k8s_impersonation` | 348 | 18 | 1 | Entitle impersonator RBAC, EKS group mapping, federated provider. |
| `k8s_kubeconfigs` | 347 | 19 | 4 | OIDC, Entra, Dex, tunnel kubeconfig builders. Internal danger: `stored_kubeconfig`. |
| `k8s_sa_tokens` | 250 | 10 | 2 | ServiceAccount token minting. |
| `k8s_eso` | 157 | 7 | 1 | External Secrets Operator delivery. |
| *stays* | 1,188 | 73 | 13 | Core plus the facade and what nothing owns. |

Calls between two moved modules: 25. Moved → staying: 334, so the staying module is the
hub and each move is mostly `_az.` hops into it — the same shape as the Azure splits.

**Patch inventory** (17 names tests might set): `_cfg` (6 files), `resolve_kubeconfig`
(6), `_runner_kubeconfig` (2), `apply_ps_rotator_rbac` (2), `start_decommission` (2),
`stored_kubeconfig` (2), and 11 single-file names. `_cfg`, `resolve_kubeconfig` and
`_runner_kubeconfig` are core, so they stay put and moved code reaches them late-bound.

Order: `eso` → `sa_tokens` → `tunnels` → `impersonation` → `runner_ops` → `kubeconfigs`
→ `provision`. `provision` last because it is the most imported and carries the most tests.

**Progress (2026-12-05):** `eso`, `sa_tokens`, `tunnels` and `impersonation` are done.
`impersonation` moved 359 lines and 20 names (lines 3299–3657 of the pre-split file). `K8S_OIDC_PROVIDERS` and
`_OIDC_GRANT_TYPES` stayed in the core with their banner, as planned. No test patched a moved name.
The slice also fixed `split_module.py`, which stopped on an assertion when a line had a
non-ASCII character before the name (`ast` column offsets are UTF-8 bytes, not characters). It also pointed
`test_ps_k8s_rotator_rbac`'s namespace-default scan at `service_source()`, because two of its three
reads had already left in the `sa_tokens` and `tunnels` slices.

`runner_ops` (2026-12-06) is smaller than the map: 252 lines, 10 names, from three ranges.
It covers the worker transport (`_run_cluster_command`, `_run_sync`, `_write_kubeconfig`,
`_helm_env`), the agent helm step and the apply/delete/helm wrappers, and the YAML helpers
they share. Three things stay behind in the core:
- `_runner_kubeconfig`, which tests replace.
- `_on_agent` and its helpers.
- the Rancher import and management-plane launch. A test replaces `_apply_manifest_via_runner`,
  and `_import_into_rancher` calls it, so moving the caller beside it would hide the patch.

One pyright baseline entry (`cluster.name` in `_helm_via_runner`) moved with the code. The
Entitle agent install (`setup_entitle_agent` and its manifest builders, about 470 lines) has no
patched names and makes a clean slice of its own. Next: `kubeconfigs`, then that.

`kubeconfigs` (2026-12-06): 308 lines and 13 names in two ranges, moved to `k8s_kubeconfigs.py`.
It holds the API-tunnel download and its stored-credential refusal, the on-prem Dex download,
and `build_entra_oidc_kubeconfig` with its EKS, AKS and GKE builders. `stored_kubeconfig`, the
internal danger this map named, stayed in the core with `resolve_kubeconfig`, which calls it,
so the two tests that replace it still reach the moved builders through `_az`. Federation
enable/disable, `_oidc_settings` and the dashboard's SPIFFE identity also stayed.

`test_expiry_wiring`'s register-seam guard had been reading `k8s_service.py` alone since the
`tunnels` slice, so it no longer saw `register_pra_tunnel` and its siblings. It now reads
each split family through `service_files()`.

`entitle_agent` (2026-12-07): 465 lines and 12 names, moved to `k8s_entitle_agent.py`. It
holds `setup_entitle_agent` (install and remove, on the cluster's agent, in-process or as one
cloud-runner task), `run_entitle_agent`, and the manifest and one-shot command builders. The
runner transport, `_on_agent`, `_helm_step`, `register_cluster_in_entitle` and the config
readers stayed in the core, so tests that replace them still reach the moved code. Before the
move nothing ran `setup_entitle_agent`; `test_k8s_entitle_agent` now runs every transport and
both token outcomes on remove.

`test_entitle_agent_token_lifecycle` read the function's source from `k8s_service.py` alone. It
now searches `service_files()`.

`provision` (2026-12-07): 1,201 lines and 36 names in two ranges, moved to `k8s_provision.py`.
It holds `create_cluster` and `run_provision_apply`, the per-cloud Terraform variables and the
GKE control-plane CIDR allocator, the provision-form pickers, the kubeconfig assembled from the
apply's outputs, the milestones and rollback, power, decommission and `delete_cluster`.
`register_cluster` stayed with the reads and writes it sits among. `_cfg_list` stayed too: it
is shared with the Entitle agent install, and a test replaces it on `k8s_service`.
`start_power` and `start_decommission` moved although tests replace them, because no moved
code calls them: their callers look them up on `k8s_service`, so the replacement still lands.
`region_catalog` is now imported by the new module itself, not reached through `_az`, so
`k8s_service` lost that import and `os`.

Before the move nothing ran `run_decommission`, `delete_cluster` or `create_cluster`'s
refusals. `test_k8s_provision` runs them on SQLite with the cloud, Terraform and Entitle
calls replaced. `test_k8s_power` read `run_decommission` out of `k8s_service.py`; it now uses
`inspect.getsource`. `split_module.py` and `test_service_split` both treated `__file__` as an
unknown global; they now accept the module attributes every module has.

**The `k8s_service.py` plan is done.** The file went from 4,904 lines to 1,569. What is left is
the core this map predicted (errors, config readers, `resolve_kubeconfig`, `_to_thread`,
`_runner_kubeconfig`, `_on_agent`), plus registration, the Rancher management plane, Entitle
integration registration, the Password Safe rotator, the dashboard's SPIFFE identity and Entra
federation, with the re-export blocks.

## `runners/agent/agent.py` — split (6,936 lines)

The call graph would split it. Three things stood in the way. Re-checked on 2026-12-07,
before planning the prerequisites, two turned out smaller than first written.

- **Module identity: the real obstacle.** 32 test files reach the agent by its path. 25 load
  it with `spec_from_file_location`, almost each under a private name of its own
  (`agent_runner_seal`, `agent_ctl`, …). They do it for a reason: the agent reads 15
  settings from the environment at import time (`DASHBOARD_URL`, `STATE_DIR`, …), so each
  test sets its variables and then loads a fresh copy. 13 of them then replace
  attributes on that copy, 35 times in `test_agent_local_seal` alone. If the agent were
  several files, a fresh load of the entry file would still share sibling modules cached
  from the first test that loaded them, with the first test's settings, and a patch on
  the entry module would not reach code that moved into a sibling. The other 7 read the
  source as text.
- **Shipping: smaller than first written.** The agent ships only as the
  `chrweav/dashboard-agent` image. `runners/agent/Dockerfile` does `COPY agent.py` and
  `ENTRYPOINT ["python", "/app/agent.py"]`, and `publish-images.yml` reads `AGENT_VERSION`
  from the file with `sed`. The updater (`runners/agent-updater`) does not replace a file:
  it swaps the whole container for a newer signed image, so it needs no change. There is
  no non-Docker install; the Windows path runs the same Linux image under Docker Desktop.
- **Vendored canonicalization: smaller than first written.** `test_agent_runner_contract`
  checks that the agent's vendored `serialize`, `canonical_request` and sealing code
  produce *output* identical to the dashboard's. It compares bytes the code returns, not
  the source, so moving the code breaks nothing as long as the names stay reachable.
- **A risk not listed before: gates that parse one file.** Three checks in
  `test_agent_runner_contract` parse `agent.py` with `ast`: the dependency allowlist
  (`test_the_agent_depends_on_almost_nothing`), the header names, and "the agent never
  writes a reply key to disk". After a split each would keep passing while no longer
  seeing the code that moved. That silently weakens a security gate, so each has to
  read every file of the agent before any code moves.

### Prerequisites (proposed 2026-12-07)

Three PRs, in order. None moves agent code between modules, and each is useful even if the
split never happens.

1. **One loader for the tests.** Add `tests/_agent_src.py`, like `_service_src.py`:
   - `load_agent(name, **env)` sets the variables and returns a fresh copy, loaded by
     path as today;
   - `agent_source()` returns the agent's source text;
   - `agent_files()` lists its files, for `ast` checks.

   Move the 25 loaders and 7 readers onto it. The three single-file gates use
   `agent_files()`. The agent, the Dockerfile and CI do not change. Afterwards how the
   agent is found is decided in one file, so the next step changes the tests in one place.
   Done when no test outside the helper names `runners/agent/agent.py`.
2. **Make the agent a package.** `git mv runners/agent/agent.py
   runners/agent/dashboard_agent/__init__.py` (history kept), with a two-line
   `__main__.py`. The Dockerfile copies the package and runs `python -m dashboard_agent`;
   the release workflow's `sed` reads the new path. `load_agent` drops every
   `dashboard_agent*` entry from `sys.modules`, then imports the package by name, so every
   module of the agent is fresh together and test isolation stays as it is. Comments in 11
   dashboard files and 8 `agent.py:LINE` references in docs name the old path; they move in
   the same PR. Checks:
   - the image builds, starts, enrols and leases against a local dashboard;
   - the image's version label still matches `AGENT_VERSION`;
   - the updater's rollback still recognises the new image.
3. **Map the split.** Re-run the clustering on the package and write the map here for
   approval, as for the two service modules. Expect a different map from one drawn today:
   with a package, a shared core can be a real module that tests patch, instead of
   `_az` indirection.

Risks:
- An image built before step 2 and one built after differ only in layout and entrypoint.
  The updater swaps whole images, so mixed versions in a fleet are fine. A pinned old
  digest keeps its own entrypoint.
- A test that held two copies of the agent at once would break under step 2's shared
  `sys.modules`. None of the 25 loaders does that today; step 1's helper refuses it, so
  none can start before step 2.

**Step 1 (2026-12-08):** `tests/_agent_src.py` added, with `load_agent`, `agent_source`,
`agent_tree` and `agent_files`. `agent_tree` was not in the plan: it merges every file's top
level into one module. 7 of the 16 files that read the source walk its syntax tree, look
up a function by name or read a module-level literal, and one merged tree covers them all
without rewriting each check. The 29 files that loaded or read the agent now reach it through the helper; the other 3
of the 32 only name its path in prose. The 25 loaders
and the source reads are converted, and the same 405 tests pass before and after. The three
contract gates, plus the import scans in `test_agent_probes` and `test_agent_sibling_runner`,
read every agent file. A planted sibling file that imports `subprocess` and `docker` now
fails all three files; on the old single-file reads it would have passed. The reply-key gate
now unparses `job_secret` from the merged tree instead of cutting it out of one file's text.
Prose in docstrings and assertion messages still names `runners/agent/agent.py`; step 2
renames the path and updates them with it.

**Step 2 (2026-12-09):** the agent is the `dashboard_agent` package. `agent.py` moved to
`runners/agent/dashboard_agent/__init__.py` with `git mv`, so its history follows, and only its
`if __name__ == "__main__"` block left, for a two-line `__main__.py`. One change from the plan:
the entrypoint did **not** change. A three-line `runners/agent/agent.py` stays beside the
package and starts it with `runpy`, and the image still runs `python /app/agent.py`. The plan
assumed the updater always gives a new container the new image's entrypoint. It does when it
can inspect the old image (`successor_body` drops settings the old image supplied), but when
that inspect fails it keeps the old container's `Entrypoint` as it was. Old entrypoints, that
fallback and any entrypoint an operator pinned by hand all keep working, and the starter
imports only `runpy`, which the dependency allowlist already accepts.

- **Build and release:** the Dockerfile copies the package beside the starter, a
  `.dockerignore` keeps local bytecode out, and the release workflow reads `AGENT_VERSION`
  from `__init__.py`.
- **Test loader:** `load_agent` drops every `dashboard_agent*` module from `sys.modules` and
  imports the package by name. `agent_files` lists the package directory, so a new module is
  covered when it is created. A planted module importing `subprocess` and `docker` failed
  the same three gates as in step 1.
- **Old path:** 24 references in code comments, test prose and two docs now name the
  package. Seven `agent.py:LINE` references in two docs were already stale, `HANDLERS` by
  173 lines, and now point at the current lines; one bare `agent.py` names the package too.

Checked by building the image locally. The sandbox's network policy blocks Debian's mirror,
so that one OS-package upgrade layer was left out; every other layer was as committed. The
image:
- holds `/app/agent.py` and `/app/dashboard_agent/` only, with the version label and the
  unchanged entrypoint;
- starts as uid 10001 on a read-only root, both as `python /app/agent.py` and as
  `python -m dashboard_agent`;
- against a local dashboard, enrolled and completed 9 signed leases.

An image built from the old single-file layout enrolled a second agent. That container was
then replaced by the new image on the same state volume, keeping the old `Entrypoint`. The
new image resumed from the saved identity without enrolling again and completed 6 signed
leases.

### Split map (proposed 2026-12-09)

Step 3, drawn on the package as merged in #1437, with the method above: top-level names as
nodes, hubs out first, Louvain on the rest, judged by lines, crossings, test files and the
patch inventory. 286 top-level names. The graph splits cleanly: at every hub threshold
tried (6 to 12) about 10% of edges cross a boundary, against 19% for `k8s_service`.

**The core is decided by the tests, not by callers alone.** In the services, a patch broke
only when a moved function called a patched function beside it. In the agent, most of the
26 names tests set are module-level *settings and state*:
- `POLICY`, `STATE_DIR`, `MODE`, `CONTROL_DIR`, `SLOTS`, `SHARES_FILE`, `ENROLLMENT_CODE`,
  `SPIFFE_JWT_FILE`, `SEAL_EPHEMERAL_OK`, `_LOCAL_KEY_FILE`, `_LOCAL_KEY_CACHE`, `_MOUNTINFO`;
- and functions such as `_run_ansible_sibling`, `_state_dir_is_ephemeral` and `_resolve_all`.

Moved code that reads one of those as a bare global would stop seeing the test's value. So
all 26 stay in the core with the 11 hubs (8 or more callers: `log`, `PolicyRefusal`,
`AgentFatal`, `_check_endpoint`, `_secret_for`, `_hv_request`, `_engine`, …). That makes a
core of 30 names in about 715 lines, and with it pinned no slice below has a patch at risk.

| New module | Lines | Names | Test files | Crossings out | Holds |
|---|---|---|---|---|---|
| `probes` | ~330 | 27 | 2 | 0 | `probe_hypervisor`, `_identify`, `_https_probe`; the LDAP rootDSE probe (`probe_directory`, BER helpers). |
| `storage` | ~300 | 16 | 4 | 0 | `run_storage`, `FileShares`, `JobSecrets`, the share path and SMB helpers. |
| `hypervisor_sync` | ~350 | 15 | 2 | 0 | The per-platform inventory syncs (`_sync_vsphere`, `_sync_proxmox`, …) and `_vmrest`. |
| `hypervisor_actions` | ~450 | 26 | 3 | 2 | Power, snapshot and tag verbs per platform, `_run_verb`, `_run_sibling`, `sweep_orphans`. |
| `ansible_k8s` | ~580 | 33 | 6 | 2 | `run_ansible`, `run_k8s` and their argv/scope builders, the sibling HostConfig and CPU sizing. |
| `local_secrets` | ~640 | 30 | 6 | 1 | `PasswordSafe`, the local sealing key, `local_unseal`, the `seal` subcommand, the enrolment-code reader. |
| `handlers` | ~440 | 16 | 9 | 9 | The closed `HANDLERS` table, `JobSlots`, `run_gateway`, `run_ui_robot`, `run_hypervisor`, `HypervisorConnections`. |
| `policy` | ~860 | 18 | 15 | 3 | `Policy` and its strict loader, the `parse_*` sections, `_DEFAULT_DENY`, `run_discovery`. |

About 3,950 lines move. `__init__.py` keeps about 3,000: the core, the Dashboard client
(`Dashboard`, signing, sealed-response opening, SVID reading), the supervisor (`main`,
`execute`, `Identity`, `Reporter`, control files, the updater handshake), the vendored
canonicalization, and the module docstring and comments, which are long. **The Dashboard
client and the supervisor are left out on purpose.** They are the one unstable part of the
graph: across Louvain seeds they merge into one 1,100-line group or trade members, because
they call each other constantly. After the slices above, re-run the clustering and decide
on them then.

Order, fewest tests first: `probes` → `storage` → `hypervisor_sync` → `hypervisor_actions`
→ `ansible_k8s` → `local_secrets` → `handlers` → `policy`. One PR each. `policy` goes last
because 15 test files touch it.

What is different from the service splits, all in the first slice:
- **Binding `_az`.** `split_module.py` writes `from . import <source> as _az`. With the
  source an `__init__.py`, that line would import a *second copy* of the agent as
  `dashboard_agent.__init__`, with its own settings, and patches would miss it. New modules
  bind `import dashboard_agent as _az` instead, and the tool needs a package mode for that
  and for the re-export block in `__init__.py`.
- **The dependency gate.** `test_the_agent_depends_on_almost_nothing` would report that
  `import dashboard_agent` is a new third-party dependency. It must treat the package's own
  name as first-party, and only that name.
- **`test_service_split`** pins its invariants (every moved name re-exported as the same
  object, no stray globals) for `web_dashboard/services` only. It gets a case for the agent.
- **The image.** The Dockerfile already copies the whole package and the starter is
  unchanged. The first slice runs the image once more against a local dashboard, to show
  `_az` resolves in the real container, started through `runpy`.

**Progress (2026-12-09): `probes` moved.**
- **The slice.** 380 lines and 27 names moved to `dashboard_agent/probes.py`. `__init__.py`
  went from 6,936 to 6,586 lines; the 30 lines that stay are the re-export block.
- **No `_az` in this one.** The probes read nothing from the core: the tool found no shared
  names, so `probes.py` imports only `re`, `socket`, `ssl` and `typing`, and nothing from the
  package. The tool used to write the `_az` line anyway, which ruff reports as an unused
  import. It now writes `_az` only when it rewrote something, and the re-export comment says
  the module reads nothing back. So `_az` in the real container is still to be shown; the
  next slice, `storage`, is the first that needs it.
- **The tool.** `split_module.py` takes a package's `__init__.py` as the source and binds
  `import <package> as _az`.
- **The dependency gate.** It allows `dashboard_agent` as first-party, and only that name:
  checked with `import dashboard_agent_x` and `import ansible`, both still refused.
- **`test_service_split`.** It has an agent section with three checks: every moved name is
  the package's own object, nothing is defined in both places, and no stray globals. The
  first runs in fresh processes, importing the package first and then the submodule first.
  The section also refuses `from . import __init__`, and it caught each of five planted faults.
- **Tests.** The 36 agent test files pass 470 of 470, the same as before the move.
- **The image,** built locally without the apt layer (its host is blocked here):
  - enrolled against a local dashboard, as uid 10001 on a read-only root;
  - kept its identity across a restart;
  - ran an `agent_discover` job against a stand-in Proxmox endpoint, which reported
    `proxmox` (confirmed) with the certificate's CN read by the moved `_cert_cn`.
  - Loopback stayed refused, as `_DEFAULT_DENY` says, so the stand-in endpoint listened on
    the host's own address.

**Progress (2026-12-10): `storage` moved.**
- **The slice.** 277 lines and 14 names moved to `dashboard_agent/storage.py`: `FileShares`
  and the Storage section (`run_storage`, the `_share_*` helpers, the two constants).
  `__init__.py` is down to 6,328 lines.
- **Two names stayed, against the map.** The map put `JobSecrets` and `_held` in this group
  because clustering takes the hubs out first, and the hub that uses them most, `_secret_for`,
  was out. They are the core's credential context: `_secret_for` calls `_held` on every path,
  and `run_ansible` builds a `JobSecrets` too. Moving them would make the core depend on a
  slice for its own secret handling, so they stay, and `storage` reaches them through `_az`.
  `SHARES_FILE` stays too, because tests set it.
- **`_az`, shown.** Six core names are read as `_az.NAME`: `log`, `AgentFatal`,
  `PolicyRefusal`, `SHARES_FILE`, `JobSecrets` and `_held`. A new check in
  `test_service_split` sets `dashboard_agent.SHARES_FILE` in a fresh process and shows the
  moved `FileShares.load` reads it, and that its errors are the package's own classes. It
  fails if `load` stops reading the package's value.
- **The tool.** It now rewrites a string annotation naming a source global
  (`secrets: "JobSecrets"`) to `"_az.JobSecrets"`. It used to leave the bare name, which
  ruff reports as undefined in the new file.
- **Tests.** The 36 agent test files pass 470 of 470; the full suite passes 7,019 of 7,019.
- **The image.** Built locally as before (without the apt layer), it enrolled against a local
  dashboard and ran `agent_storage` jobs on a mounted share:
  - list, upload, fetch and delete all did what they said;
  - a share the policy grants but `shares.yaml` lacks was refused with the moved
    `FileShares.get` message. The core's executor caught it as its own `PolicyRefusal`, so
    `_az` resolves to the live package in the real container.

**Progress (2026-12-10): `hypervisor_sync` moved.**
- **The slice.** 419 lines and 15 names moved to `dashboard_agent/hypervisor_sync.py`. It is
  one contiguous run: the Inventory section (the per-platform `_sync_*` and their helpers)
  and the Workstation section (`_vmrest`, `_power_workstation`), through the `_SYNC` table.
  This is the map's group exactly. `__init__.py` is down to 5,930 lines.
- **`_power_workstation` moved with vmrest, not with the power verbs.** The core's power
  table (`_POWER_FN`) still lists it. That table is built at import time but after the
  re-export, so it holds the same object.
- **Through `_az`:** `_hv_request`, `_secret_for`, `_conn_endpoint`, `_check_endpoint`,
  `PolicyRefusal`, and the `_urlrequest` / `_urlerror` aliases. The aliases stay on the
  package because the tool imports only plain `import X` modules directly. Nothing is lost:
  the test that fakes `urlopen` patches the `urllib.request` module object itself.
- **No new behaviour test was needed.** `test_hypervisor_tag_sync` already patches
  `_hv_request` on the package and calls the moved syncs. With `_hv_request` bound at
  import in the moved code instead, two of its tests fail, and so does the static check.
- **Tests.** The 36 agent test files pass 470 of 470; the full suite passes 7,019 of 7,019.
  No image run for this slice: `_az` in the container was shown with `storage`, and nothing
  about that path changes here.

**Progress (2026-12-10): `hypervisor_actions` moved.**
- **The slice.** 513 lines and 26 names moved to `dashboard_agent/hypervisor_actions.py`,
  the map's group exactly. They come from five ranges:
  - the power, snapshot and tag verbs with their tables, through `_SIBLING_KINDS`;
  - `SIBLING_LABEL`;
  - the sibling runner (`_demux*`, `sweep_orphans`, `_run_sibling`);
  - `_sibling_env` and `_via_sibling`;
  - `_run_verb`.

  `__init__.py` is down to 5,441 lines.
- **The Docker client stays in the core.** `DOCKER_SOCKET`, `_UnixHTTP` and `_engine` sit in
  the same section but stay: the Ansible sibling uses them too, and tests patch `_UnixHTTP`.
  `run_hypervisor` and `_kind_matches` stay for the `handlers` slice.
- **One import at load time.** `_POWER_IMPL` lists `_power_workstation`, which lives in
  `hypervisor_sync`, and the dict is built at import, so the new module imports it directly
  (`--direct`). Nothing changes for patching: the dict always captured the function when it
  was built.
- **The tool.** Removing a range that is not the first left four blank lines where the file
  has two. The tool now drops the extras, and the one the `storage` split left before
  `HANDLERS` is gone.
- **Tests.** The 36 agent test files pass 474 of 474, the same as main at the branch point
  (main gained four since `hypervisor_sync`); the full suite passes 7,023 of 7,023.
- **A planted fault is caught.** With the real `_engine` captured at import in the moved
  code, the sibling-runner tests fail: their fake engine no longer reaches `_run_sibling`.

**Progress (2026-12-10): `ansible_k8s` moved.**
- **The slice.** 599 lines and 29 names moved to `dashboard_agent/ansible_k8s.py`, from four
  ranges:
  - the Config Management section: `run_ansible`, `_ansible_argv`, `_vm_inventory`, the
    pin and scope checks, `_k8s_env`;
  - the Kubernetes constants and validators;
  - `_k8s_step_argv`, `k8s_command` and `run_k8s`;
  - `_shell_quote`.

  `__init__.py` is down to 4,871 lines.
- **CPU sizing stayed, against the map.** The map's 33 names included `_ANSIBLE_CPUS`,
  `_ANSIBLE_CPUS_FALLBACK`, `_host_ncpu` and `_ansible_nano_cpus`. `_host_ncpu` is the only
  writer of `_host_ncpu_cached` (`global`), which tests set on the package. Moving it would
  leave it writing a variable of its own that no test sees, so the four stay together in the
  core, beside `_run_ansible_sibling`, which tests also patch.
- **Through `_az`:** `_run_ansible_sibling`, `_resolve_all`, `MODE`, `_JOB_DIR`,
  `PolicyRefusal` and `RunFailure`.
- **Tests.** The 36 agent test files pass 474 of 474, the same as main; the full suite passes
  7,023 of 7,023.
- **A planted fault is caught.** With the real `_run_ansible_sibling` captured at import in
  the moved code, seven tests fail, in `test_agent_k8s_run` and others: the fake sibling they
  set on the package no longer reaches `run_k8s` or `run_ansible`.

**Progress (2026-12-10): `local_secrets` moved.**
- **The slice.** 619 lines and 28 names moved to `dashboard_agent/local_secrets.py`, from
  eleven ranges:
  - the local seal: `local_seal`, `local_unseal`, the AAD and ref helpers, `LocalSealError`
    and their constants;
  - `PasswordSafe`;
  - the secret-file readers and `enrollment_code()`;
  - `_refuse_sealed_in_the_wrong_place`;
  - the `seal` subcommand.

  `__init__.py` is down to 4,275 lines.
- **Two names stayed, against the map.**
  - `local_key` is the only writer of `_LOCAL_KEY_CACHE` (`global`), which tests set on the
    package, so it stays with the key's state, as `_host_ncpu` did.
  - `ENROLLMENT_CODE_FILE` is an environment setting and stays in the Configuration section;
    the moved `enrollment_code()` reads it through `_az`.
- **The section comment stays in the core.** The design comment on the local seal stays above
  the key it describes, with a line saying the sealing and opening moved.
- **Imports.** `getpass` left the core, which no longer uses it. The `cryptography` primitives
  are imported directly (`--direct`).
- **Through `_az`:** `local_key`, `_LOCAL_KEY_FILE`, `SEAL_EPHEMERAL_OK`, `STATE_DIR`,
  `ENROLLMENT_CODE`, `ENROLLMENT_CODE_FILE`, `_state_dir_is_ephemeral`, `serialize`,
  `AgentFatal`, `PolicyRefusal` and `log`.
- **Tests.** The 36 agent test files pass 474 of 474; the full suite passes 7,023 of 7,023.
- **A planted fault is caught, by one test.** With `_LOCAL_KEY_FILE` copied into the moved
  code at import instead of read through `_az`, `test_the_ephemeral_refusal_has_a_lab_override`
  fails: the key went to the wrong file.
- **The image.** Built locally as before, it ran `seal --host` through its normal entrypoint
  on a read-only root. The moved `_seal_command` reached the core's `local_key`, which
  created the key in the state volume.
  - A second container on that volume opened the token.
  - The same token presented for another host was refused with `LocalSealError`.

**Progress (2026-12-10): `handlers` moved.**
- **The slice.** 434 lines and 10 names moved to `dashboard_agent/handlers.py`:
  - `HypervisorConnections` with `CONNECTIONS_FILE`;
  - `run_hypervisor` with `_kind_matches`;
  - `run_ui_robot`;
  - the Gateway: `GATEWAY_CONTAINER`, `_gateway_container_id`, `_remove_gateway`,
    `run_gateway`;
  - `JobSlots`.

  `__init__.py` is down to 3,850 lines.
- **Scoped from the map's row, not from a re-run of the clustering.** The map script reads
  only `__init__.py`, so calls from the modules already split out are invisible to it. Its
  idea of a hub has drifted (`_JOB_DIR` no longer counts as one), and its current grouping
  pulls in names that belong elsewhere. Several things the clustering now groups here stay:
  - `HANDLERS` is built at import from every module's handlers, the not-yet-moved
    `run_discovery` among them. The supervisor dispatches through it.
  - `_JOB_DIR` and the sibling HostConfigs and memory limits belong to the core's
    `_run_ansible_sibling`.
  - `GATEWAY_SEAL_REF` and `UI_ROBOT_SEAL_REF` are read by `Dashboard`.
  - The job-type constants (`CONCURRENT_JOB_TYPE`, `ROBOT_JOB_TYPE`, `CONTROL_JOB_TYPES`)
    stay in their sections.
  - `JobSecrets`, `_held` and `_checkin_all` stay as the credential context, as in `storage`.
- **The tool.** The agent has `from __future__ import annotations`, so its annotations are
  never evaluated. The tool now repeats that line in the new module and no longer counts an
  annotation as an import-time read in that case. Without that, `policy: Policy` on
  `run_hypervisor` stopped the split.
- **A test that read source by position.** `test_the_gateway_envelope_carries_the_action_the_agent_reads`
  sliced the text from `def run_gateway(` to `\nHANDLERS`, so it depended on the two being
  adjacent in one file. It now finds `run_gateway` with `ast` in whichever agent file defines
  it, and still fails when the agent reads a renamed key.
- **Tests.** The 36 agent test files pass 476 of 476, the same as main at the branch point;
  the full suite passes 7,025 of 7,025.
- **A planted fault is caught.** With `POLICY` copied into the moved code at import, five
  tests in `test_agent_concurrent_runs` and `test_agent_control_jobs` fail. Capturing
  `_engine` the same way is not caught, and need not be: no test replaces `_engine`, because
  they patch the pinned `_UnixHTTP` under it.
- **The image.** It enrolled against a local dashboard and leased through the moved `JobSlots`.
  It ran an `agent_discover` job against a stand-in Proxmox endpoint, and the dashboard
  stored the finding.

**Progress (2026-12-11): `policy` moved, the last slice of the map.**
- **The slice.** 881 lines and 15 names moved to `dashboard_agent/policy.py`, from six
  ranges:
  - the loader: `_policy_unreadable`, `_DuplicatePolicyKey`, `_PolicyLoader`;
  - `Policy`, `ANSIBLE_MAX_CONCURRENT_CEILING` and `_DEFAULT_DENY`;
  - discovery: `_expand` and `run_discovery`;
  - the section parsers: `parse_ui_robot` with `_UI_ROBOT_VOLUME`, `parse_k8s`,
    `parse_upgrades` with `_REPO_RE`, `parse_verify`, `k8s_verify_key`.

  `__init__.py` is down to 2,980 lines, from 6,936 before the first slice.
- **What stays.** `_in_docker_desktop_vm` and `_resolve_all` are pinned (tests set them), so
  they stay in the Policy section of the core and the moved code reads them through `_az`.
  So do `MODE`, `log`, `AgentFatal`, `PolicyRefusal` and `k8s_signature_state`. The
  discovery defaults (`_PORT_DEFAULTS`, `_HYPERVISOR_FAMILIES`, `_MAX_FINDINGS`) stay in the
  Configuration block, where `_PORT_DEFAULTS` is documented against its server-side twin.
  `HANDLERS` keeps `run_discovery` through the re-export, which runs before the table is
  built. `stat` and `ThreadPoolExecutor` left the core's imports with the code that used them.
- **The tool.** Ranges were joined with one blank line between them, or none, so a
  function could follow the end of another with a single blank line. Seven earlier modules
  have such joins. The tool now puts two blank lines between ranges, and this slice adds the
  missing blank lines to those modules; nothing else in them changes.
- **A gap in the tests, closed.** The agent's own tests set `_resolve_all` and `MODE` only
  for the Ansible and Kubernetes paths. A private copy of `_resolve_all` in `policy.py`, or
  `MODE` read from the environment at import, failed none of the 36 agent test files. The
  split checks caught the first statically, but not the second.
  `test_a_patch_on_the_agent_package_reaches_the_moved_policy_code` now loads a policy with
  an `fqdn:` target and runs discovery in audit and normal modes, all with the package's
  names patched. It fails on all three planted faults: the resolver copy, `MODE` at import,
  and the probe imported directly.
- **Tests.** The 36 agent test files pass 476 of 476, the same as main at the branch point.
  The split checks pass 24 of 24, with one new test. The full suite passes 7,026 of 7,026.
- **The image.** It loaded a policy whose only target is an `fqdn:`, resolved through the
  package inside the container, and enrolled. An `agent_discover` job by hostname found the
  stand-in Proxmox endpoint, and the dashboard stored the finding.
- **Next.** The Dashboard client and the supervisor were left out of the map on purpose.
  The clustering is re-run on what remains, now that the slices are out of the graph.

**The clustering, re-run (2026-12-11).** 80 runs on what `__init__.py` still holds: Louvain
seeds 0 to 19 at hub thresholds 6, 8, 10 and 12. Calls from the split-out modules now count
toward a name's callers; the first map read only `__init__.py` and could not see them. The
groups that would not settle in the first map now do:

| Group | Together in | Holds |
|---|---|---|
| Dashboard client | 99–100% of runs | `Dashboard`, keypairs and SPIRE/JWT-SVID reading; request signing and sealed-response opening beside it |
| Run loop | 100% | `execute` and `Reporter` with `HANDLERS`; separately `main`, `Identity`, `maybe_reattest` and `_preflight` |
| Lifecycle control | 81% (`run_control` with `finish_pending_control`) | the control jobs, their checks and the control files |

The client never shares a group with the supervisor. Decided: two more slices, `control` and
then `client`. The run loop stays in `__init__.py`: it is the package's entry point, it reads
28 core names, and the pinned `POLICY` is declared in the middle of it.

**Progress (2026-12-11): `control` moved.**
- **The slice.** 184 lines and 15 names moved to `dashboard_agent/control.py`: the job types
  (`CONTROL_JOB_TYPES`), `HandedOff`, `check_control_request` and its patterns,
  `k8s_signature_state`, the control-file helpers, `updater_present`, `run_control` and
  `finish_pending_control`. `__init__.py` is down to 2,816 lines.
- **What stays.** The pinned `SLOTS` declaration sat inside the section; it stays in the
  core, after the re-export. The moved code reads only five core names through `_az`:
  `AGENT_VERSION`, `CONTROL_DIR`, `SLOTS`, `PolicyRefusal` and `RunFailure`. `re` left the
  core's imports with the code that used it.
- **Tests.** The 36 agent test files pass 476 of 476, the same as main at the branch point,
  and the split checks pass 24 of 24. The full suite passes 7,026 of 7,026.
- **Planted faults are caught.** With `CONTROL_DIR` read from the environment at import in
  the moved code, nine tests in `test_agent_control_jobs` and `test_k8s_image_signature`
  fail. With a module-level `SLOTS` instead of the package's,
  `test_a_docker_stop_hands_the_job_off_without_completing_it` fails.
- **The image.** It enrolled against a local dashboard and leased seven times, each lease
  reporting `updater_present` and `k8s_signature_state` from the moved code, and ran an
  `agent_discover` job.

**Progress (2026-12-11): `client` moved, the last agent slice.**
- **The slice.** 729 lines and 27 names moved to `dashboard_agent/client.py`, from two
  ranges:
  - the vendored signing block (`HEADER_*`, `serialize`, `canonical_request`) and sealing
    block (`SEAL_*`, `SealError`, `seal_aad`, `generate_reply_keypair`, `open_sealed`), still
    pinned byte-for-byte to the dashboard's by `test_agent_runner_contract`;
  - keys and SPIRE attestation (`_new_keypair`, `read_jwt_svid` and its helpers) and the
    Dashboard client (`_HELD_LOCK`, `_JOB_CONTEXT`, `Dashboard`).

  `__init__.py` is down to 2,111 lines, from 6,936 before the first slice. What it holds is
  the plan's core: the settings and state tests set, the credential context and endpoint
  helpers, the Docker client and Ansible sibling runner, `Identity`, and the run loop.
- **Third-party imports moved with the code.** `requests` and the cryptography classes the
  client uses are imported by `client.py` itself, not read through `_az`: no test sets them
  on the package. The core keeps only `Ed25519PrivateKey` and `Ed25519PublicKey`, for
  `Identity`, and drops `hashlib` with them.
- **The moved code reads 22 core names through `_az`**, most of them on the lease, which
  reports the agent's state: `POLICY`, `HANDLERS`, `Identity`, `SPIFFE_JWT_FILE`,
  `updater_present`, `k8s_signature_state`, the seal refs, `log` and the errors.
- **Tests.** The 36 agent test files pass 476 of 476, the same as main at the branch point,
  and the split checks pass 24 of 24. The full suite passes 7,026 of 7,026.
- **Planted faults are caught.** A module-level `POLICY` in the moved code, in place of the
  package's, fails nine tests across the attestation, lease and concurrency files.
  `SPIFFE_JWT_FILE` read from the environment at import fails
  `test_off_means_never_scheduled_and_the_lease_reports_the_interval`. Reading `POLICY`
  from `_az` at import fails the package's own import: it is declared after the re-export.
- **The image.** Every request it makes now goes through the moved `Dashboard` and is signed
  by the moved `canonical_request`. Against a local dashboard it enrolled, leased seven
  times and ran an `agent_discover` job, sending a heartbeat, its logs and the result; the
  dashboard accepted all eleven requests and stored the finding.

## `gcp_service.py` — split (4,889 lines)

### Split map (proposed 2026-12-14)

4,889 lines and 209 top-level names. Two sections are already out
(`gcp_cloud_run_runners`, `gcp_image_promote`), and the file has grown since.

**How it was mapped.** Same as the agent's re-run: hubs (8 or more callers) and every name
tests set are pinned to the core, Louvain clusters the rest, and calls from the sibling
modules through `_az` count toward a name's callers. 80 runs (seeds 0 to 19 at hub
thresholds 6, 8, 10 and 12), compared against the file's own section banners. Every slice
below was dry-run with `split_module.py`: none stops on an import-time read.

**What the patch rule says.** Tests set 21 names. Seventeen are the shared helpers and stay
(`_cfg`, `_gcp_creds`, `_gcp_project`, `_authed_session`, `_to_thread`, `_require_compute`,
`_insert_instance_with_retry`, the impersonation gate, …). The other four move:
`list_cloud_run_jobs`, `list_gce_portainer`, `list_gce_jumpoints` and `list_gce_compose`.
Nothing in their own slice calls them, so a patch on `gcp_service` still reaches every
caller. No slice has a patch at risk.

**The banners do not match what is under them.** Shared helpers stay in the core even where
they sit inside a slice's section, and the slice takes the ranges around them:
- the zone fallback (`_external_ip_of`, `_find_instance_zone_in_region`, `_internal_ip_of`,
  `_is_zone_capacity_error`, `_should_try_next_zone`, `_rancher_candidate_zones`), in the
  Rancher section. The gateway and Portainer launchers and instance launch use it too;
- the generic startup-node launcher (`run_gce_startup_node`), in the Portainer section.
  `agent_host_service` uses it;
- the firewall primitives (`ensure_firewall_rule`, `ensure_segmentation_rule`,
  `delete_firewall_rule`), in the TCP-forwarder section. `ot_service`, `aws_service`,
  `entitle_db_proxy_service`, `gcp_nat_service` and `gcp_vm_service` call them;
- `subnetwork_network` and `_subnetwork_cidr_sync`, in the gateway section
  (`agent_host_service`), and `_container_image_from_metadata`, in the egress section.

| # | New module | Lines | Names | Reads through `_az` | Together in | Holds |
|---|---|---|---|---|---|---|
| 1 | `gcp_cloudsql` | 531 | 26 | 4 | 100% (rotation and SQL); the orphan sweep 50% | The Cloud SQL orphan sweep, rotation prerequisites, control-plane SQL and users, and the regional Secret Manager `executeSql` uses. |
| 2 | `gcp_cloud_run_jobs` | 337 | 14 | 7 | 100% | Cloud Run job listing and the stranded-runner reaper. |
| 3 | `gcp_portainer` | 579 | 17 | 11 | its own group | Portainer CE on COS-on-GCE, its data disk and firewall. |
| 4 | `gcp_rancher` | 409 | 12 | 11 | its own group once the zone helpers are core | The Rancher node on COS-on-GCE and its firewalls. |
| 5 | `gcp_jumpoint` | 335 | 7 | 14 | its own group once the zone helpers are core | The SRA gateway on COS-on-GCE and its listing. |
| 6 | `gcp_cos_compose` | 323 | 12 | 10 | 100% | The on-demand TCP forwarder and generic Docker Compose on COS. |

About 2,500 lines move. `gcp_service.py` keeps about 2,400: credentials, the GKE fleet and
impersonation gate, images, network options, Secret Manager, instance launch, Windows,
power, egress, the firewall primitives, the shared COS and zone helpers, service-account
keys and inbound rules.

**Tests that read the source as text.** Three read `gcp_service.py` directly and look at
code a slice moves. They switch to `tests/_service_src.service_source()` in that slice:
- `gcp_portainer`: `test_portainer_node_service`, which reads the Portainer launcher and
  the signature of `stop_gce_portainer`;
- `gcp_jumpoint`: `test_gateway_registry`, which reads `_run_gce_jumpoint_sync`, and
  `test_ot_purdue_firewall`, which reads the `_JUMPOINT_LABEL` literal.

The others read code that stays (`_gcp_creds`, `_power_instance_sync`, the firewall
helpers) or already use `service_source()`.

**Order, cleanest first:** `gcp_cloudsql` → `gcp_cloud_run_jobs` → `gcp_portainer` →
`gcp_rancher` → `gcp_jumpoint` → `gcp_cos_compose`. One PR each, the same protocol as the
earlier slices: the tests that touch the module before and after, the full suite, a planted
fault, `ruff` and the gates.

**Progress (2026-12-14): `gcp_cloudsql` moved.**
- **The slice.** 531 lines and 26 names moved to `services/gcp_cloudsql.py`, from one range:
  the orphan sweep and the wait for RUNNABLE, the rotation prerequisites, the Cloud SQL
  user calls, `execute_cloudsql_sql`, and the regional Secret Manager write and delete.
  `gcp_service.py` is down to 4,390 lines and re-exports every moved name.
- **Every caller is in another module.** Nothing left in `gcp_service.py` calls the moved
  code; `clouddb_fa_sql`, `clouddb_provision`, `clouddb_power`, `clouddb_teardown`,
  `cloud_database_service` and `ps_resource_service` reach it through `gcp_service`.
- **The moved code reads 4 core names through `_az`:** `_authed_session`, `_to_thread`,
  `GCPError` and `logger`. It imports `time` itself; `base64` stays a local import in the
  one function that uses it.
- **Tests.** The 55 test files that touch `gcp_service` pass 656 of 656, the same as main
  at the branch point, and the split checks pass 24 of 24.
- **A new test file, `test_gcp_cloudsql`.** Before the split, the callers' tests replaced
  these functions whole, so most of the moved bodies never ran: diff coverage of the
  rewritten `_az.` lines was 14%. The new file's 22 tests drive every function through a
  fake sqladmin session patched on `gcp_service`: the sweep, the wait for RUNNABLE, the
  user calls, executeSql's positive confirmation, the regional secrets and the async
  wrappers. Coverage of the rewritten lines is now 84%.
- **The full suite passes 7,081 of 7,081**, the 22 new tests included.
- **Planted faults are caught.** Binding `_authed_session` at import time fails the split
  check, five tests in `test_gcp_cloudsql_iam_flag` and 21 of the 22 new tests, whose
  patch no longer reaches the moved code. Dropping `write_regional_secret` from the
  re-export fails the split check.

**Progress (2026-12-14): `gcp_cloud_run_jobs` moved.**
- **The slice.** 337 lines and 14 names moved to `services/gcp_cloud_run_jobs.py`, from one
  range: the Cloud Run job listing and the stranded-runner reaper with its age guard.
  `gcp_service.py` is down to 4,073 lines and re-exports every moved name.
- **Every caller is in another module.** `api/containers` and `dashboard_collect` reach the
  listing and the reaper through `gcp_service`. `list_cloud_run_jobs` is one of the four
  names tests set; nothing in the slice calls it, so the patch still reaches every caller.
- **The moved code reads 7 core names through `_az`:** `_cfg`, `_gcp_creds`, `_gcp_region`,
  `_require_run`, `_to_thread`, `GCPError` and `logger`. It imports `datetime`,
  `timedelta` and `timezone` itself; the core keeps `datetime` and `timezone`.
- **The silent-handler baseline moved with the code:** five of `gcp_service.py`'s seven
  `except Exception` handlers are the reaper's, so the baseline now lists 5 and 2. The
  total is unchanged.
- **Tests.** The 60 test files that touch the slice pass 815 of 815, the same as main at
  the branch point, and the split checks pass 24 of 24.
- **A new test file, `test_cloud_run_jobs_sweep`.** The reaper's tests covered its guards
  one function at a time, but nothing ran the two entry points that walk the regions:
  diff coverage of the rewritten `_az.` lines was 32%. The new file's 7 tests run the
  listing and the explicit reap against a fake `run_v2` client, with every shared helper
  patched on `gcp_service`: in-flight rows newest first, the cap, the opportunistic reap
  and its off switch, one region failing and every region failing, a reap that crashes,
  delete failures counted, and the async wrappers. Coverage of the rewritten lines is now
  100%.
- **The full suite passes 7,088 of 7,088**, the 7 new tests included.
- **Planted faults are caught.** Binding `_cfg` at import time fails the split check, both
  of the reaper's age-guard tests (they set `gcp_service._cfg`) and 3 of the 7 new tests.
  Binding `_gcp_region` or `_gcp_creds` fails all 7 new tests; binding `_require_run`
  breaks the import. The tool's first draft imported the `datetime` module where the
  code uses the class; nine reaper tests failed on it before it was fixed.

**Progress (2026-12-14): `gcp_portainer` moved.**
- **The slice.** 579 lines and 17 names moved to `services/gcp_portainer.py`, from two
  ranges either side of the generic startup-node launcher, which stays: the container
  spec, the firewall, the data disk, the launcher, the teardown and the listing.
  `gcp_service.py` is down to 3,515 lines and re-exports every moved name.
- **Every caller is in another module.** `portainer_node_service`, `portainer_edge_service`
  and `managed_node_service` reach the moved code through `gcp_service`.
  `list_gce_portainer` is one of the four names tests set; nothing in the slice calls it.
- **The moved code reads 11 core names through `_az`,** the zone fallback
  (`_rancher_candidate_zones`, `_should_try_next_zone`), the IP readers,
  `_terminate_instance_sync` and `_container_image_from_metadata` among them.
- **One source reader switched.** `test_portainer_node_service` read `gcp_service.py` for
  the launcher's disk and zone rules and the teardown's signature; it now reads
  `service_source("gcp_service")`.
- **Tests.** The 104 test files that touch `gcp_service` or Portainer pass 1,156 of
  1,156, the same as main at the branch point, and the split checks pass 24 of 24.
- **A new test file, `test_gcp_portainer_launch`.** The existing Portainer tests read
  the launcher as text, so none ran it: diff coverage of the rewritten `_az.` lines was
  6%, and a planted import-time binding was caught only by the split check. The new
  file's 14 tests run the firewall, the data disk, the launcher (fresh, a capacity
  fallback that removes the disk it made, a zone pinned by an existing disk, a stopped
  node restarted), the teardown and the listing against fake Compute clients, using the
  real `compute_v1` types. Coverage of the rewritten lines is now 85%.
- **The full suite passes 7,138 of 7,138**, the 14 new tests included.
- **Planted faults are caught.** Binding any of `_gcp_creds`, `_require_compute`,
  `_rancher_candidate_zones`, `_external_ip_of`, `_terminate_instance_sync` or
  `_container_image_from_metadata` at import time fails the split check and between 1
  and 13 of the 14 new tests.

**Progress (2026-12-15): `gcp_rancher` moved.**
- **The slice.** 409 lines and 12 names moved to `services/gcp_rancher.py`, from two
  ranges either side of the zone-fallback helpers, which stay: the container spec, the
  management firewall and the ACME HTTP-01 rule beside it, the launcher, the teardown and
  the listing. `gcp_service.py` is down to 3,122 lines and re-exports every moved name.
- **Every caller is in another module.** `rancher_node_service`, `rancher_service`,
  `k8s_service` and `managed_node_service` reach the moved code through `gcp_service`. No
  test sets a Rancher name, and no test reads the Rancher code as text.
- **The moved code reads 11 core names through `_az`:** the same set as Portainer's, the
  zone fallback, the IP readers, `_terminate_instance_sync` and
  `_container_image_from_metadata` among them.
- **Tests.** The 86 test files that touch `gcp_service` or Rancher pass 962 of 962, the
  same as main at the branch point, and the split checks pass 24 of 24.
- **A new test file, `test_gcp_rancher_launch`.** The existing Rancher tests stub
  `gcp_service` out or cover the shared zone helpers, so none ran the moved code. The new
  file's 12 tests run the container spec, both firewall rules (created, patched, closed,
  ACME on and off), the launcher (too small a machine, a fresh launch, a capacity
  fallback, a stopped node restarted), the teardown and the listing against fake Compute
  clients, with the same harness as `test_gcp_portainer_launch`. Diff coverage of the
  rewritten `_az.` lines is 90%.
- **The full suite passes 7,153 of 7,153**, the 12 new tests included.
- **Planted faults are caught.** Binding `_gcp_creds` or `_require_compute` at import time
  fails the split check and 9 of the 12 new tests; `_terminate_instance_sync` or
  `_container_image_from_metadata`, the split check and one. Binding
  `_rancher_candidate_zones`, `_should_try_next_zone` or `_external_ip_of` breaks the
  import: they are defined after the re-export.

**Progress (2026-12-15): `gcp_jumpoint` moved.**
- **The slice.** 335 lines and 7 names moved to `services/gcp_jumpoint.py`, from three
  ranges: the gateway's container spec and network tag (`_JUMPOINT_LABEL`), the launcher
  and teardown, and the listing. The subnetwork helpers between the first two ranges stay
  (`agent_host_service` uses them). `gcp_service.py` is down to 2,796 lines and
  re-exports every moved name.
- **Every caller is in another module,** `jumpoint_host_service`, `gcp_vm_service`,
  `ot_service`, `dashboard_collect` and `api/containers` among them.
  `list_gce_jumpoints` is one of the four names tests set; nothing in the slice calls it.
  The TCP forwarder still in the core reads `_JUMPOINT_LABEL` at call time, through the
  re-export.
- **The moved code reads 14 core names through `_az`,** the most of any slice: the
  regional instance lookup, the zone fallback, both network qualifiers and the subnetwork
  CIDR lookup on top of the set the Portainer and Rancher launchers share.
- **Three source readers switched to `service_source("gcp_service")`:**
  `test_gateway_registry` and `test_gcp_jumpoint_tunnel_pool`, which read the launcher,
  and `test_ot_purdue_firewall`, which checks the network tag against `ot_service`'s.
- **Tests.** The 183 test files that touch `gcp_service` or the gateway pass 2,394 of
  2,394, the same as main at the branch point, and the split checks pass 24 of 24.
- **A new test file, `test_gcp_gateway_launch`.** The existing gateway tests read the
  launcher as text, so none ran it. The new file's 11 tests run the container spec, the
  launcher (a fresh launch with the derived tunnel pool, a paired gateway with the pool
  off, a capacity fallback, a lost create race, a stopped gateway found elsewhere in the
  region and restarted, an old gateway reported without a tunnel pool), the teardown and
  the listing against a fake Compute client. Diff coverage of the rewritten `_az.` lines
  is 97%.
- **The full suite passes 7,167 of 7,167**, the 11 new tests included.
- **Planted faults are caught.** Binding `_gcp_creds` or `_require_compute` at import time
  fails the split check and 8 of the 11 new tests; `_qualify_subnetwork`,
  `_qualify_network` or `_terminate_instance_sync`, the split check and one. The five
  other helpers tried break the import: they are defined after the re-export.

**Progress (2026-12-15): `gcp_cos_compose` moved, the last slice of the map.**
- **The slice.** 323 lines and 12 names moved to `services/gcp_cos_compose.py`, from two
  ranges either side of the firewall and egress primitives, which stay: the on-demand TCP
  forwarder for Entitle database reachability, and the generic Docker Compose deploy and
  its listing. `gcp_service.py` is down to 2,489 lines, from 4,889 before the first slice.
  What it keeps is the map's core: credentials and the shared helpers tests set, the GKE
  fleet and impersonation gate, images, network options, Secret Manager, instance launch,
  Windows, power, the firewall and egress primitives, the shared COS and zone helpers,
  service-account keys and inbound rules.
- **Every caller is in another module:** `entitle_db_proxy_service`, `dashboard_collect`
  and `api/containers`. `list_gce_compose` is the last of the four names tests set;
  nothing in the slice calls it.
- **The moved code reads 10 core names through `_az`,** among them the gateway's network
  tag, `_JUMPOINT_LABEL`, which the forwarder carries. That name now lives in
  `gcp_jumpoint`, so the read goes through `gcp_service`'s re-export of it.
- **Tests.** The 98 test files that touch `gcp_service`, the forwarder or compose pass
  1,146 of 1,146, the same as main at the branch point, and the split checks pass 24 of 24.
- **A new test file, `test_gcp_cos_compose`.** The other tests that name this code stub
  `gcp_service` out or replace the listing whole. The new file's 8 tests run the socat
  spec, the forwarder (fresh, reused, restarted, on a plain network, torn down), the
  compose spec, the deploy (and its refusal of a name in use) and the listing against a
  fake Compute client. Diff coverage of the rewritten `_az.` lines is 100%.
- **The full suite passes 7,175 of 7,175**, the 8 new tests included.
- **Planted faults are caught.** Binding `_gcp_creds` or `_require_compute` at import time
  fails the split check and 5 of the 8 new tests; `_qualify_subnetwork` or
  `_qualify_network`, the split check and two; `_terminate_instance_sync` or
  `_JUMPOINT_LABEL`, the split check and one. Binding `_container_image_from_metadata`
  breaks the import.

## `aws_service.py` — split (3,859 lines)

### Split map (proposed 2026-12-16)

3,859 lines and 211 top-level names. Two sections are already out (`aws_image_promote`,
`aws_ecs_runners`). `aws_vm_service` is a separate service, not a split.

**How it was mapped, and why Louvain did not decide it.** The same pass as `gcp_service`:
hubs (8 or more callers) and every name tests set are pinned to the core, and calls from the
sibling modules through `_az` count toward a name's callers. It does not settle into slices
here. Almost every name is a pair: a `_x_sync` function that makes one boto3 call through
`_get_ec2` or `aws_client`, and an `async def x` that runs it through `_to_thread`. Once the
hubs are out, only 4 of 128 remaining call edges cross between groups, and Louvain returns
about 60 small groups, most of them one pair. So the slices below are grouped by the
modules that call them, and checked against the call graph: no name left in the core calls
into any slice, and no slice calls into another.

**What the patch rule says.** Tests set 26 names. Twenty are the shared helpers and stay
(`_get_ec2`, `_get_ec2_pinned`, `_get_ecs`, `aws_client`, `_aws_kwargs`, `_to_thread`,
`_root_bdm_sync`, `launch_instance`, `terminate_instance`, `describe_instances`, …). The
other six move: `get_ssm_parameter_sync`, `ssm_send_document`,
`subnet_auto_assigns_public_ips`, `delete_default_route`, `list_ecs_tasks` and `list_amis`.
Nothing in their own slice calls them, so a patch on `aws_service` still reaches every
caller. No slice has a patch at risk.

**The banners match what is under them less than in `gcp_service`.**
- "Managed container nodes on EC2" runs 577 lines. Only the first 270 are the nodes. The
  rest is subnet, ENI, route and NAT security-group primitives (`aws_vpc`). It also holds
  the root-volume helpers (`_root_device_name_sync`, `_root_bdm_sync`, `_volume_tag_spec`),
  which instance launch, the NAT instance, the gateway host and the nodes all use. Those
  stay in the core.
- "Durable data volume for a managed node" holds the data volume (`aws_container_nodes`)
  and the security-group lookup (`aws_security_groups`). It also holds the SSM endpoint
  lifecycle (`aws_ssm`) and the tag writers for workgroups and desktop pools, which stay.
- "SSM interface VPC-endpoint primitives" holds only the endpoint's security group. The
  rest of it is the managed nodes' security groups.
- The gateway host section opens with the SSM parameter and Run Command calls (`aws_ssm`).
  It ends with the instance lookups by tag, which `nat_instance_service` and `ot_service`
  use too, so those stay in the core.
- "NAT instance primitives" holds `AMI_FAMILIES` and the Packer source-AMI lookup
  (`aws_images`).
- `_NODE_MANAGED_TAG` is read by both the node and the security-group slices, so it stays
  in the core.

| # | New module | Lines | Names | Reads through `_az` | Callers | Holds |
|---|---|---|---|---|---|---|
| 1 | `aws_jumpoint` | 304 | 11 | 10 | 3 | The gateway's ECS container instance, its task definition, task run, stop and listing. |
| 2 | `aws_container_nodes` | 318 | 20 | 10 | 5 | Portainer and Rancher server nodes on EC2: user data, launch, listing, readiness, and the durable data volume. |
| 3 | `aws_vpc` | 382 | 27 | 9 | 5 | Subnet lookups, secondary IPs, source/dest check, ENI and default routes, the NAT instance, its AMI and security group. |
| 4 | `aws_images` | 472 | 25 | 6 | 4 | AMI listing, the Packer family map, community AMI search, copy, status, describe, deregister, re-register with ENA, and image from instance. |
| 5 | `aws_ssm` | 335 | 21 | 8 | 9 | SSM parameters, Run Command and documents, the online wait, and the interface-endpoint lifecycle (endpoints, their security group, the VPC Lambda count). |
| 6 | `aws_security_groups` | 476 | 21 | 8 | 7 | Managed-node and OT Purdue-zone security groups, the group lookup, instance group assignment, and the inbound rule for an instance the dashboard launched. |

Lines are the source ranges the tool moves, comments included. The `_az` reads include the
three botocore error classes most slices catch. "Callers" counts the modules
that call into the slice through `aws_service`. All six were dry-run with `split_module.py`,
and none stops on an import-time read.

About 2,290 lines move. `aws_service.py` keeps about 1,600 lines and 86 names:
- credentials, the lease-backed session and the clients;
- EKS tokens, access entries and the OIDC provider;
- Secrets Manager;
- power and instance listing;
- instance launch and terminate, and the Windows password;
- the instance lookups by tag and the root-volume helpers;
- the tag writers;
- budgets;
- the network and RDS options for the deploy forms;
- `rds_subnet_ranges` and `instance_network`.

**Tests that read the source as text.** Four read `aws_service.py` directly and look at code
a slice moves. They switch to `tests/_service_src.service_source()` in that slice:
- `aws_images`: `test_pov_image_builder`, which looks for the Windows family in
  `AMI_FAMILIES`;
- `aws_ssm`: `test_managed_by_tag_values`. Its allowance for the endpoint security group's
  sandbox tag is keyed by file name, so the key moves to `aws_ssm.py`, and it reads
  `_create_ssm_endpoint_sync`;
- `aws_security_groups`: `test_ot_multicloud_zones`, which reads the OT zone group and
  `set_instance_security_groups`, and `test_spire_lab_wiring`, which reads
  `ensure_instance_inbound_rule` and its sync body.

The others read code that stays (`_aws_kwargs`, `_power_instance_sync`, the budgets, the
launch hint) or already use `service_source()`.

**Expect a new test file per slice.** Only one to three test files call into each slice by
name, and most of those replace the functions whole. As with `gcp_service`, the
diff-coverage check will likely find the rewritten `_az.` lines unrun. Each slice then adds
a test file that runs its code against a fake boto3 client patched on `aws_service`, with
the same planted-fault check.

**Order, cleanest first:** `aws_jumpoint` → `aws_container_nodes` → `aws_vpc` →
`aws_images` → `aws_ssm` → `aws_security_groups`. The first three have no source readers;
the last two have the most callers and readers. One PR each, the same protocol as the
`gcp_service` slices.

**Progress (2026-12-16): `aws_jumpoint` moved.**
- **The slice.** 304 lines and 11 names moved to `services/aws_jumpoint.py`, from two
  ranges: the gateway's ECS container instance, and the task definition, task run, stop and
  listings. `aws_service.py` is down to 3,570 lines and re-exports every moved name. The
  ECS client, `_get_ecs`, stays in the core: `aws_ecs_runners` and `aws_image_promote`
  use it too. Its banner now says so.
- **Every caller is in another module:** `jumpoint_host_service`, `clouddb_provision`,
  `dashboard_collect` and `api/containers`. `list_ecs_tasks` is one of the six names tests
  set that move; nothing in the slice calls it.
- **The moved code reads 10 core names through `_az`:** the EC2 and ECS clients,
  `aws_client`, the root-volume helpers, `_to_thread`, `AWSError` and the three botocore
  errors.
- **Tests.** The 97 test files that touch `aws_service` or the slice's callers pass the
  same before and after (1,194 of 1,194 in the files that print a tally), and the split
  checks pass 24 of 24.
- **A new test file, `test_aws_jumpoint`.** The existing tests replace this code whole.
  The new file's 12 tests run it against fake EC2, ECS and IAM clients patched on
  `aws_service`:
  - the container instance's public IP, instance profile and tagged volumes;
  - the EC2 task definition with its tunnel capabilities, pinned to its host, and the
    Fargate one;
  - reuse and replacement of an existing definition;
  - a task that does not start, and an IAM refusal;
  - stop, the listings and their errors.

  Diff coverage of the rewritten `_az.` lines is 76%.
- **A dead branch, left as it is.** `NoCredentialsError` subclasses `BotoCoreError`. Every
  `except (ClientError, BotoCoreError)` followed by `except NoCredentialsError` therefore
  takes missing credentials in the first clause, and the "AWS credentials not configured."
  message never appears. The error still names the cause ("Unable to locate
  credentials"). `aws_service.py` has 56 such pairs. The unrun lines are those branches;
  a move does not change them.
- **The full suite passes 7,199 of 7,199**, the 12 new tests included.
- **Planted faults are caught.** Binding `_get_ec2`, `aws_client` or `_to_thread` at
  import time fails the split check and one to four of the new tests. `_get_ecs` and the
  root-volume helpers break the import: they are defined after the re-export. `AWSError`
  and `ClientError` bound early are the same objects, so only the split check catches
  them.

**Progress (2026-12-16): `aws_container_nodes` moved.**
- **The slice.** 318 lines and 20 names moved to `services/aws_container_nodes.py`, from
  three ranges: the node constants and user data, then launch, listing and the readiness
  wait, then the durable data volume. `aws_service.py` is down to 3,274 lines and
  re-exports every moved name.
- **What stays.** `_NODE_MANAGED_TAG` stays, because the security groups use it too. So
  do the root-volume helpers, which sit between the first two ranges. The section's long
  banner, which explains why the nodes run `docker run` from user data with no instance
  profile, moved into the new module's docstring. A short banner in the core says what
  stayed and why.
- **Every caller is in another module:** `portainer_node_service`,
  `rancher_node_service`, `managed_node_service`, `agent_host_service` and
  `jumpoint_host_service`. No test sets a moved name.
- **One in-slice call to watch.** `await_container_node` calls `list_ec2_container_nodes`
  in its own module. No test patches the listing today. A future test that patches it on
  `aws_service` would not reach the wait. The wait's timing constants are also the new
  module's own, so a test that shortens them patches `aws_container_nodes`.
- **The moved code reads 10 core names through `_az`:** the EC2 client, the managed-by
  value, the root-volume helpers, `_to_thread`, `logger`, `AWSError` and the botocore
  errors.
- **Tests.** The 96 test files that touch `aws_service` or the node services pass the
  same before and after (1,237 of 1,237 in the files that print a tally). The split
  checks pass 24 of 24.
- **A new test file, `test_aws_container_nodes`.** `test_node_aws` covers the user data;
  the node services' tests replace the rest. The new file's 13 tests run it against a
  fake EC2 client patched on `aws_service`:
  - launch with the managed tag, a sized root and tagged volumes, with and without a
    public IP;
  - the listing in the UI's shape, for both node types;
  - the readiness wait, both returning a ready node and timing out;
  - the data volume found, created, attached and pinned against termination, left alone
    when already attached, and deleted after an unclean detach;
  - every error path.

  Diff coverage of the rewritten `_az.` lines is 70%. Every unrun line is one of the dead
  credential branches noted above.
- **The full suite passes 7,218 of 7,218**, the 13 new tests included.
- **Planted faults are caught.** Binding `_get_ec2`, `_NODE_MANAGED_TAG`,
  `_root_bdm_sync`, `_volume_tag_spec`, `_to_thread` or `logger` at import time fails the
  split check and 1 to 11 of the new tests. `AWSError`, the same object either way, fails
  only the split check.

**Progress (2026-12-16): `aws_vpc` moved.**
- **The slice.** 382 lines and 27 names moved to `services/aws_vpc.py`, from three ranges:
  - the NAT AMI lookup;
  - the NAT instance launch;
  - the subnet, secondary-IP, source/dest-check, primary-ENI, default-route and NAT
    security-group primitives.

  `aws_service.py` is down to 2,906 lines and re-exports every moved name. `AMI_FAMILIES`
  and the Packer family lookup sit between the first two ranges and stay for
  `aws_images`.
- **Every caller is in another module:** `nat_instance_service`, `jumpoint_host_service`,
  `ot_service`, `portainer_node_service`, `agent_host_service` and, for `subnet_network`,
  `gcp_service`. Tests set three moved names: `subnet_auto_assigns_public_ips`,
  `delete_default_route` and `subnet_network`. Nothing in the slice calls them.
- **A source reader the map missed.** `test_ot_multicloud_zones` checked that the bare
  name `subnet_vpc_id` appears in `aws_service.py`. The re-export would have kept that
  passing even with the function gone. It now looks for `async def subnet_vpc_id(` in
  `service_source("aws_service")`. Its other reads, of the OT zone group, are for
  `aws_security_groups`.
- **The moved code reads 9 core names through `_az`:** the EC2 client, the root-volume
  helpers, `_to_thread`, `logger`, `AWSError` and the botocore errors. The primary-ENI
  wait keeps its local `import time`.
- **Tests.** The 111 test files that touch `aws_service` or the slice's callers pass the
  same before and after (1,360 of 1,360 in the files that print a tally). The split
  checks pass 24 of 24.
- **A new test file, `test_aws_vpc`.** The callers' tests replace this code whole. The new
  file's 14 tests run it against a fake EC2 client patched on `aws_service`:
  - the NAT AMI choice;
  - the NAT instance's user data, public IP and tagged volumes;
  - the NAT security group, reused or created;
  - the public-IP check's three answers;
  - each subnet lookup, and `subnet_network`'s associated VPC CIDRs;
  - secondary IPs assigned only when missing, and their failure logged, never raised;
  - the source/dest check;
  - the primary-ENI wait through a not-yet-visible instance;
  - the default route created, replaced or left alone, and its delete tolerating
    "not found".

  Diff coverage of the rewritten `_az.` lines is 78%. Every unrun line is a dead
  credential branch.
- **The full suite passes 7,237 of 7,237**, the 14 new tests included.
- **Planted faults are caught.** Binding `_get_ec2`, `_to_thread` or `logger` at import
  time fails the split check and 1 to 13 of the new tests. The root-volume helpers break
  the import: they are defined after the re-export. `AWSError` fails only the split check.

**Progress (2026-12-16): `aws_images` moved.**
- **The slice.** 25 names moved to `services/aws_images.py` (497 lines with its header),
  from five ranges:
  - the account's AMI list and its UI shape;
  - `AMI_FAMILIES` and the Packer family lookup;
  - community search, copy, status and describe;
  - deregister with its snapshot clean-up;
  - the ENA re-register and image-from-instance.

  `aws_service.py` is down to 2,457 lines and re-exports every moved name.
  `describe_instance_detail`, which sat between two ranges, stays in the core.
- **Every caller is in another module:** the AWS and MCP routes, the Packer model and
  build service, `aws_vm_service` and `aws_image_promote`. `aws_image_promote` reads the
  register helpers and `_deregister_ami_sync` through the re-export. Tests set one moved
  name, `list_amis`. Nothing in the slice calls it.
- **A source reader.** `test_pov_image_builder` checked the Windows family in the text of
  `aws_service.py`. It now reads `service_source("aws_service")`.
- **The moved code reads 6 core names through `_az`:** the EC2 client, `_to_thread`,
  `AWSError` and the three botocore errors.
- **Tests.** The 95 test files that touch `aws_service` or the slice's callers pass the
  same before and after (1,049 of 1,049 in the files that print a tally). The split
  checks pass 24 of 24.
- **A new test file, `test_aws_images`.** Its 12 tests run the moved code against a fake
  EC2 client patched on `aws_service`:
  - the AMI list, newest first, in the UI shape;
  - a Packer family resolved to its newest AMI and login user, and an unknown family, an
    empty one and a read error as `AWSError`;
  - community search across every source or one;
  - a copy tagged with its source, and a long name cut to fit;
  - the status of an AMI and of one that is gone, and `describe_ami` falling back to the
    ID without raising;
  - deregister deleting the snapshots it may, skipping a refused one and keeping those it
    is told to keep, and a missing AMI or a refusal as `AWSError`;
  - the ENA re-register from the same snapshots with the root device pinned;
  - an image from an instance with no reboot.

  Diff coverage of the rewritten `_az.` lines is 73%. Every unrun line is a dead
  credential branch.
- **The full suite passes 7,249 of 7,249**, the 12 new tests included.
- **Planted faults are caught.** Binding `_get_ec2` or `_to_thread` at import time fails
  the split check and 1 to 12 of the new tests. The four error classes fail only the split
  check.

**Progress (2026-12-16): `aws_ssm` moved.**
- **The slice.** 335 lines and 21 names moved to `services/aws_ssm.py`, from three ranges:
  - Parameter Store reads, Run Command and documents, and the online wait;
  - the endpoint security group;
  - endpoint find, create and delete, the VPC Lambda count and the security-group delete.

  `aws_service.py` is down to 2,163 lines and re-exports every moved name. The gateway-host
  banner that headed the first range also covers `_find_instances_by_tag_sync`, which
  stays, so the banner stays in the core above that function. The moved code has its own
  banner.
- **Every caller is in another module:** `ssm_endpoint_service`, `jumpoint_host_service`,
  `cloud_database_service`, `cloud_db_sql_service`, `domain_join_service`,
  `agent_host_service`, `portainer_node_service`, `rancher_node_service`,
  `windows_server_hook` and `pov_cloud_cost`. Tests set two moved names:
  `get_ssm_parameter_sync` and `ssm_send_document`. Nothing in the slice calls them.
- **A source reader, as the map said.** `test_managed_by_tag_values` keys its one allowed
  `dashboard-sandbox` tag by file name. The key moves to `aws_ssm.py`. Its check that the
  endpoint itself is tagged `vm-dashboard` now reads `service_source("aws_service")`.
- **The moved code reads 8 core names through `_az`:** the EC2 client, `aws_client`,
  `_require_boto3`, `_to_thread`, `AWSError` and the botocore errors. The polling loops
  keep their local `import time` and `import asyncio`.
- **Tests.** The 141 test files that touch `aws_service` or the slice's callers pass the
  same before and after (1,786 of 1,786 in the files that print a tally). The split
  checks pass 24 of 24.
- **A new test file, `test_aws_ssm`.** The callers' tests replace this code whole. The new
  file's 13 tests run it against fake EC2, SSM and Lambda clients patched on
  `aws_service`, with the clock faked so the poll loops finish at once:
  - a parameter read from async and sync callers, and a read error;
  - a shell command through the invocation race, a failed command returned rather than
    raised, a send error, and a command that never finishes;
  - a document's parameters and its 100-character comment, and a poll error;
  - the online wait polling to `Online`, and naming the last status at the deadline;
  - the endpoint security group reused, or created with the sandbox tag and HTTPS from
    the VPC;
  - endpoints found by service and created as dashboard-owned;
  - only the VPC's own Lambdas counted, across pages;
  - the endpoint delete waiting for them to clear, and skipping an empty list;
  - the security-group delete retrying a dependency, tolerating "not found", giving up
    after six tries, and not retrying other errors.

  Diff coverage of the rewritten `_az.` lines is 73%. Every unrun line is a dead
  credential branch.
- **The full suite passes 7,272 of 7,272**, the 13 new tests included.
- **Planted faults are caught.** Binding `_get_ec2`, `aws_client`, `_require_boto3` or
  `_to_thread` at import time fails the split check and 1 to 8 of the new tests. The four
  error classes fail only the split check.

**Progress (2026-12-17): `aws_security_groups` moved. The `aws_service` split is done.**
- **The slice.** 478 lines and 21 names moved to `services/aws_security_groups.py`, from
  two ranges:
  - the managed node's group, the OT demo cell's Purdue-zone groups, instance group
    assignment and the lookup by name;
  - the inbound rule for an instance the dashboard already launched.

  `aws_service.py` is down to 1,712 lines, from 3,859 when it was mapped, and re-exports
  every moved name.
- **Every caller is in another module:** `managed_node_service`, `ot_service`,
  `portainer_node_service`, `rancher_node_service`, `spire_lab_service`,
  `ssm_endpoint_service` and `aws_vm_service`. Tests name three moved functions
  (`ensure_node_security_group`, `release_node_security_group`,
  `set_instance_security_groups`), only to read their source.
- **One call now stays inside the new module.** `delete_ot_zone_security_group` calls
  `release_node_security_group`. Both moved, so a patch of the release on `aws_service`
  no longer reaches the delete. No test patches it; the one caller, `aws_vm_service`,
  calls the delete itself.
- **The two source readers from the map.** `test_ot_multicloud_zones` parsed the zone
  group and `set_instance_security_groups` out of `aws_service.py`. Its `_AWS` is now every
  file `service_files("aws_service")` lists, and its AST helpers search each in turn.
  `test_spire_lab_wiring` read `ensure_instance_inbound_rule` and its sync body from
  `aws_service.py`. Both reads now go through `service_source()`, for all three clouds.
- **The moved code reads 8 core names through `_az`:** the EC2 client, `_to_thread`,
  `logger`, `_NODE_MANAGED_TAG`, `AWSError` and the botocore errors. The release retry
  keeps its local `import time`.
- **Tests.** The 116 test files that touch `aws_service` or the slice's callers pass the
  same before and after (1,432 of 1,432 in the files that print a tally). The split
  checks pass 24 of 24.
- **A new test file, `test_aws_security_groups`.** Its 13 tests run the moved code against
  a fake EC2 client patched on `aws_service`:
  - a node group not created just to hold nothing; a new one tagged and opened one entry
    per port, with ACME on 80;
  - an existing node group diffed on its own ports only, and emptied rather than deleted
    on an empty source set;
  - a failed tag logged, and an API error as `AWSError`;
  - the release retrying a lingering ENI, giving up with a warning after twelve tries, and
    never raising an API error, which the OT zone delete shares;
  - a new zone group taking its ingress (CIDRs and groups) and revoking AWS's default
    egress, and its tagging failure logged;
  - an existing zone converging, with drift on ports it does not name removed;
  - an instance's groups replaced and the old set returned, an empty set refused before
    any call, and an unknown instance left untouched;
  - the lookup by name in its VPC;
  - the inbound rule going to the group that already holds one, closing on every attached
    group, passing a lookup error through and wrapping an API error.

  Diff coverage of the rewritten `_az.` lines is 78%. Every unrun line is a dead
  credential branch.
- **The full suite passes 7,285 of 7,285**, the 13 new tests included.
- **Planted faults are caught.** Binding `_get_ec2`, `_to_thread`, `logger` or
  `_NODE_MANAGED_TAG` at import time fails the split check and 2 to 13 of the new tests.
  The four error classes fail only the split check.

## Process commitments

- **One slice per PR**, always targeting `main`, even if a predecessor is unmerged.
- Each slice runs the same protocol as the earlier splits: tests touching the module
  before and after, the full per-file sweep compared with clean `main` by failing test
  names, a planted-bug check that a patch still reaches moved code, `ruff` repo-wide.
- Add each new module to `_SPLITS` in `tests/test_service_split.py`, and move any
  pyright-baseline entries and silent-except baseline entries with the code.
- Annotations in moved code are not evaluated at definition time on Python 3.14 but are
  on 3.12; a `_az.X` inside an annotation would break the 3.12 image. Settled:
  `split_module.py` stops when moved code reads a shared name at definition time (an
  annotation, default, decorator or base class); the new module imports such names itself
  with `--direct`. The clouddb `teardown` slice needed it for `Job`.

## Verification

The maps came from static analysis of Python 3.14 syntax trees, and when this note was
written nothing had run on Python 3.12, the production runtime, and pyright had not run
locally. Both have since been checked on every slice. CI runs the tests and the pyright
ratchet on 3.12, the version of the Dockerfile's base image. Pyright also ran locally
before the clouddb second-round slices were pushed.
