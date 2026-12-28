# Keeping a POV true, and reaping it

> **Audience:** operator · **Profile:** `pov` · **Read this when:** a POV's view has drifted from the platform, or you want POVs to clean themselves up.

Part of [A POV Instance](README.md). Reconciling against the platform, and the auto-delete timer.

## Before a demo

The POV page's **Overview** tab opens with **Ready for demo**. It is one row per thing a
demo leans on, and the worst row sets the badge, which also shows in the page header on
**Setup** and **Overview**.

| Row | Shown when | Not ready (red) | Needs attention (amber) |
|---|---|---|---|
| Environment | always | failed, destroying | still provisioning |
| Power | always | gone from the platform | suspended or stopped. Start it before the call |
| Setup | always | | a setup step is still to do |
| Guest wiring | a guest has a wiring error | any guest with a wiring error | |
| PRA tenant, Password Safe tenant | the POV uses it | its credential no longer gets a token | |
| Entitle | the POV uses it and Health has rows | the sweep or an applied bundle failed | |
| EPM for Linux | the site is configured | the site refuses or does not answer | no agent packages built |
| PRA Gateway | the POV names one | missing, or no node connected | |
| PRA sees Password Safe | both tenants are set | | PRA sees none of the accounts, or some are not linked to a Jump Item |
| Share link | one is published | expired | expires before the demo ends |
| Auto-delete | the POV has a timer | the deadline passed | deletes itself before the demo ends |
| Spend cap | the POV has a cap | the cap was hit | past the warning percentage |
| Instance integrations | after a full check | a configured integration did not answer | |

**Opening the tab makes no calls.** Every row is read from what is already stored:
- the reconcile's last runstate
- the [Health](../../admin/health.md) page's rows for this POV's tenants
- the last PRA to Password Safe count
- the last full check

A row nobody has checked yet reads *not checked*, which is grey and never outranks a real
answer.

**Check now** runs a job (`pov_env_ready_check`) that refreshes those inputs:
- this platform's reconcile
- the BeyondTrust tenants, PRA Gateways, Password Safe, Entitle and EPM-L health areas
- the PRA to Password Safe check
- PRA's live answer about the Gateway
- the instance preflight

It only reads. It writes nothing to a tenant, and the preflight never sends a test
notification. A step that fails is named under the list and does not stop the rest. It can
run once a minute.

**Demo at** moves the window the share link and auto-delete date are judged against. Set
it to the call's start time, and anything due to lapse before the call ends, two hours
after the start, turns amber.

## Warming a POV up for a demo

A suspended lab can take several minutes to resume. If you press **Start** when the
customer joins, the first five minutes of the call are spent waiting for it. Use the
**Sleeps** column on the POV list instead: its **warm up** control books a one-off start.

You give it two things:

- **When the demo starts**, as `YYYY-MM-DD HH:MM` in your browser's own timezone, so it
  matches your calendar invite. The timezone is sent along with the time.
- **How many minutes before to start it.** The default is 20, and the maximum is 240.

The booking shows as `warm-up Thu 22 Oct 13:40` in the same column and on the POV page.
**change warm-up** moves it, and a blank time cancels it.

It is a booking, not a schedule. That makes a few things different from the
[recurring suspend schedule](public-cloud/suspend-schedule.md):

- **It only ever starts a lab.** That is why it also works on Skytap, which refuses a
  recurring schedule because of its own idle timer: a single start has nothing to fight
  the timer over. Nothing is suspended afterwards. The platform's idle timer, the
  schedule or a person does that, exactly as after a press of **Start**.
- **It fires at most once.** The first reconcile pass at or after the start time clears
  it, whatever it found. That might be:
  - it started the lab
  - the lab was already running
  - a power job was already in flight
  - the demo started more than an hour ago, so nothing was started for a call that has
    ended
- **It is as precise as the reconcile pass**, which runs every ten minutes by default. A
  20-minute lead therefore really means 10 to 20 minutes.

The start is the same `pov_env_power` job **Start** creates, attributed to `pov-warmup`, so
the `/jobs` row says why the lab woke up.

It also books a [ready check](#before-a-demo) for **five minutes before the demo**, so the
badge you open the POV to is current. The check never runs sooner than five minutes after
the start, which gives the lab time to resume. It is booked when the lab was started and
also when it was already running, and the **Ready for demo** panel shows it as
`next check …`. **Check now** stays available meanwhile.

Booking it warns you, without refusing, when the lab may not stay up for the whole call:

- the lead is shorter than the reconcile interval
- the platform's idle timer is shorter than the lead, so the lab could suspend itself again
  before you connect
- the POV's recurring schedule suspends it during the call or within two hours of its start

## Keeping the view true

A POV's `runstate` is a **remembered** value, and for most of this feature's life it was
only ever written when this dashboard changed it. Two things change it that this dashboard
does not: the platform's own `suspend_on_idle` timer, and anybody with a Skytap login.

So a reconcile sweep runs every ten minutes — one collection read per configured platform —
and writes back what the platform says: runstate, the rate-limit flag, and the idle timer's
current value. **Re-check platform** on the POV page runs the same pass on demand.

Three properties are worth knowing, because each is a way this could do more harm than the
staleness it fixes:

**The row is the only source, and it says how old it is.** Each row reports
`confirmed 8m ago` or `not confirmed`, because a remembered value presented as a current
one is the whole bug.

The page used to prefer a live read: opening `/pov` read every environment on the platform
for the read-only table anyway, so the managed table showed that and labelled it `live`.
That stopped being true when the read-only table became a cache. Both the listing and
these rows are now written by the same sweep, so the listing is not fresher — it just has
no per-row timestamp, which would have made `live` a label on a reading up to a sweep
interval old. It also fed the staleness test that gates the power buttons, so a remembered
`running` would have hidden Start from a POV the platform had already suspended: the
failure the next property exists to prevent, reintroduced by the thing meant to make the
page cheaper.

**Guest rows follow the environment.** A whole-environment Start or Suspend re-reads each guest
row when it finishes, and the sweep does the same for a POV already suspended whose guests still
read `running`. The environment's settled state stays authoritative; the guest read is best
effort. A single guest can also be started or suspended from the **Power** column on the **VMs**
tab. It rides the same `pov_env_power` job, so the one-job-per-POV rule applies, and it leaves
Password Safe power attributes alone because they follow the whole environment.

**Both power buttons show while a reading is stale.** Gating Start on a remembered runstate
is what hid it from every POV the platform had suspended: the cost feature working exactly
as designed removed the control needed to undo it.

**A missing environment is flagged, never reaped.** Absence from the listing is not proof of
deletion — the listing is project-scoped, so an environment outside the configured project
is invisible and perfectly alive — so the sweep confirms with a direct read and only a 404
sets the flag. Even then it only flags: the row holds the only record of which PRA, Password
Safe and Entitle tenants that POV was wired into, and the manifest for reaping them. Use
**Destroy** to close one out; it is idempotent on a 404. The flag clears by itself if the
environment becomes visible again.

---


## The auto-delete timer

A POV is the resource the auto-delete feature was most obviously missing. It bills for
every VM inside it, it sits on `suspend_on_idle` for months after the evaluation ends, and
until this release nothing in the codebase ever noticed it was finished.

This is **not** a second sweeper. A POV is a new *kind* in the one that already exists, so
every gate — the arming delay, report-only, the enforcement gate, the per-pass cap, the
exempt workstreams — is the same code that guards a cloud VM. The only thing POV-specific is
the default lifetime and the shape of the warnings.

### Turning it on

Two settings, both defaulting to off, and both needed:

| | |
|---|---|
| `resource_expiry_enabled` | the master switch, shared with every other kind |
| `pov_expiry_default_hours` | `0` (the default) means new POVs are not stamped at all |

`pov_expiry_default_hours` is deliberately separate from `resource_expiry_default_hours`.
The two describe different things: a cloud VM's default is a working-day sort of number,
and a POV is an evaluation that runs for weeks with a customer inside it. Sharing one
number would force a wrong default on one of them, and reaping a customer's lab is much the
worse half of that trade.

Note `resource_expiry_max_total_hours` (30 days, counted from creation) still caps the
total lifetime. If your evaluations run longer than a month, raise it — otherwise an
Extend will be clamped.

### Nothing that already exists is ever selected

`expires_at` NULL means **never**, and every POV that predates this release is NULL. So
turning the feature on acts on nothing; only POVs created afterwards, with a default
configured, carry a timer. This is the same property the rest of the feature has and it is
worth restating, because the failure it prevents is the loud one.

Past that, the same four gates stand between overdue and destroyed: the feature enabled, a
stamped expiry, the feature armed for an hour with a sweep report on disk, and enforcement
armed with report-only off.

### The warning ladder

Everything else in the feature warns **once**, `resource_expiry_warn_hours` before expiry.
For a VM that is right: one message, one owner, one decision.

A POV is not that. It has been running for weeks, whoever created it has moved on to the
next evaluation, and a single mail the day before a customer's lab disappears is a mail
that gets read afterwards. So a POV warns on a ladder:

**7 days → 3 days → 24 hours → 4 hours → 1 hour**

Each rung fires at most once. That is what `warned_stage_minutes` is for: `expiry_warned_at`
alone is a boolean latch, so the first rung would burn it and the other four would never
fire. The column records the *tightest rung already sent*.

Two consequences worth knowing:

- **A missed rung does not fire late.** The sweep runs every 30 minutes and a deadline can
  cross two rungs between passes. You get the tightest one crossed — "expires in about 4h",
  not a stale "expires in about 3 days" followed by a burst of four more.
- **Extending re-opens the whole ladder.** Both latches are cleared, so the new deadline
  gets its own full set of warnings rather than being permanently silenced by a rung
  crossed against a deadline that no longer exists.

### Extending

The **Expires** column on the POV page has an `edit` control: a number of hours to add, or
`never` to clear the timer outright. `never` needs `resource_expiry_allow_never`, exactly
as it does on `/inventory`, and a clamp against `max_total_hours` is reported rather than
applied silently.

It routes through the same `expiry_reaper.set_expiry` the inventory page uses, so a POV can
never end up with looser rules than a cloud VM.

### What reaping actually does

It enqueues the identical `pov_env_destroy` job the Destroy button creates. The reaper
never learns the teardown order — the share link, then the Entitle integrations, then the
Password Safe managed systems, then the PRA jump items, then the Gateway, then the control
node's agent, then the environment. That ordering lives in one place and this feature cannot get
it wrong.

A POV is only ever reaped from `active` or `failed` — the same pair
`pov_env_service._ACTIONABLE` allows a human to destroy. `failed` is in that set
deliberately: a POV that died halfway through provisioning is the one that most needs
reaping, because whatever it did create is still billing. Anything mid-provision or
mid-destroy is refused, and an unrecognised status is refused too, so a state added later
can only ever make the reaper do less.

Clearing `expires_at` in the same commit is what makes it at-most-once.

---


## Failure modes

**No POV ever gets an auto-delete timer.** Both switches are needed:
`resource_expiry_enabled` AND `pov_expiry_default_hours` (0, the default, means don't
stamp). Environments created before both were set stay NULL forever — that is deliberate,
and the fix is the Expires column's `edit`, not a backfill.

**A POV is stuck in `provisioning` or `destroying`.** Usually an app restart killed the
job behind it. The stale-job sweep (`job_service.reconcile_stale_jobs`, at startup and every
minute in the job runner) flips any POV in either state with no pending or running
`pov_env_provision`/`pov_env_destroy` job to `failed`, with a reason in its error, once the
row is older than the stale cutoff (10 minutes). From `failed`, Destroy is offered again.

**Where Destroy is for a failed POV.** On the /pov list, at the end of the row. A failed POV's
own page (`/pov/<id>`, the name link on the dashboard card) also shows its error and a
Destroy button in the header, because the list's row is out of reach on a phone.

**A POV expired but was not destroyed.** Read the sweep's job log on /jobs; it reports the
full target list whichever gate is shut. Most often the feature or enforcement has not been
armed for its hour yet, or `resource_expiry_dry_run` is still on.

**An Extend was shorter than I asked for.** `resource_expiry_max_total_hours` caps the
total lifetime from creation, and it defaults to 30 days. The response says `clamped`.
