# The Password Safe Cloud POC runbook, on a POV

> **Audience:** operator · **Profile:** `pov` · **Read this when:** you are running the Password Safe Cloud POC against a POV instance.

BeyondTrust's canonical procedure for a customer-facing Password Safe Cloud POC is the SE
Lab step-by-step: **Confluence SELab page 870514897, "Using Skytap for a Password Safe
Cloud POC: Step-by-Step"**, rev 7.0 (2026-09-02), validated by its author against PWS SaaS
26.2.0.1427. It is 75 pages, and it runs as roughly two 90-minute working sessions.

This page is about how that document and this dashboard fit together. The POV detail
page's **Use cases** tab lists the runbook's use cases as tickable cards under the
**Password Safe** heading, after the product's own cards and in the document's own numbering — so a POC that runs across several sessions and more than one
person knows where it got to.

## What the cards are, and are not

There are **fourteen cards**: use cases 1–10, 11A, 11B, 18 and 20. Two kinds of thing in
the runbook deliberately have no card.

**Its setup steps.** Steps 1–11 — the tenant, the Skytap environment, the resource zone and
broker, policies, functional accounts, discovery credentials, the scan, the directory
credentials and the user groups — are a precondition for every use case, they happen once,
and an SE who has not finished them has nothing to tick.

**Its seven unfinished use cases**, listed below. A card is a demo an SE can actually give;
one pointing at a procedure the document never wrote is a checkbox nobody can honestly
tick, and it would sit unticked on every POV reading either as a gap in this dashboard or,
worse, as a demo somebody promises and then cannot show.

Progress is per POV and records who ticked each card and in what capacity, so a prospect
ticking one through the accessor page is distinguishable from the SE doing it. `skipped` is
a real answer, deliberately different from never having got to it.

## The seven use cases with no card

The document has holes. They are recorded here rather than as cards, so an SE who goes
looking for use case 15 finds out why it is absent instead of wondering. **When the runbook
fills one in, it gets a card.**

| Use case | State in the runbook |
| --- | --- |
| 12 — SSMS application session | Work in progress; needs SQL Server and SSMS on App01, which its own step 3 leaves unwritten |
| 13 — Web application (AWS/Gmail) | Not QA'd since Q4 2022; needs shared AWS and Gmail accounts that do not exist |
| 14 — Bring your own tool | Never written up. PuTTY ships on the workstation, so it is demonstrable, just not scripted |
| 15 — DR via Password Safe Cache | Personal notes only. The `BtPocCache01` guest it needs is not in template Part 1, though the VMs tab can now copy one in from Appendix 1's template |
| 16 — API access via the Resource Kit | Unwritten; the document notes it overlaps use case 15's API setup |
| 17 — Workforce Passwords | Outline only, though short |
| 19 — SSH key management | Points at another repository instead of documenting it; needs a key-based Linux account seeded in the template |

Several are close. 16 overlaps 15's API-registration setup, and 17 is short. If you work one
of them out on a real POC, that is worth taking back to the document — and the card follows.

## Use case 20 does have a card, but it is not what the wire-up does

Password Safe / PRA integration is new in rev 7.0 and marked work-in-progress by its author,
so it sits on the line drawn above. It keeps its card because, unlike the seven, the document
does lay out the whole sequence — its own words are "documents very closely what needs to
happen".

Worth being clear about what it is: it discovers Password Safe accounts *inside PRA* so a
user works from the PRA console and off VPN, and it needs Builder to enable tunnel and web
jump, a Gateway on the **Windows** broker, and Jump Clients on the guests. The dashboard's
slice 6a creates Shell Jump and RDP jump items pinned to the POV's own Gateway on the
**Linux** control node. That is a real and useful thing the runbook does not do, and it is not a
substitute for use case 20.

## What the dashboard automates, and what stays manual

Automated, from the POV page:

- the Skytap environment (deploy, name, power, the customer share link with a generated
  password and a hard expiry), which is the runbook's step 2;
- the in-environment control node agent;
- the **Password Safe Resource Broker** install on the named Windows guest — the runbook's
  step 5, minus creating the resource zone and fetching the install key, which stay in the
  Password Safe console;
- **running a staged file on any guest you allow** — the runbook's step 3 (the RDS role and
  the SQL Server / SSMS install on `BtPocApp01`) and use case 18's `SetupMoreUsers.ps1` on
  the domain controller. See below;
- **adding VMs from a template to a live POV** — use case 18's `BtPocApp02` and
  `BtPocLin02` from template Part 2, and use case 15's `BtPocCache01`. On the VMs tab;
- per-VM PRA jump items and Password Safe managed systems and accounts;
- the auto-delete timer, sleep schedule and spend cap, which the runbook has no equivalent
  for.

Manual, and correctly so:

- **step 1**, provisioning the customer's Password Safe Cloud tenant — a Salesforce
  Evaluation Request and cs.cloudops, across two systems this dashboard holds no credential
  for;
- **step 4**, the customer's first login and admin password reset — the whole point is that
  the customer holds the tenant;
- **steps 5b–11 and use cases 1–10**, which are Site Options, password and access
  policies, discovery credentials, discovery scans, directory queries, user groups and
  Smart Rules. None of that exists in `ps_api_service` today, and Smart Rules are the
  engine of most of the use cases.

## Running a step on a guest

The POV detail page's **VMs** tab has a Configure column and a "Run a step on a guest"
panel. Tick a guest, choose a file you have uploaded on the Storage page, press Run. A
`.ps1` runs on a Windows guest, a `.sh` on a Linux one, a `.yml` playbook on either, and an
`.exe`/`.msi` installs — the only one of the four that takes arguments, because it is the
only play shape with a variable for them.

There is no login field. The credential comes from the lab platform's own stored
credentials, read per run, which is also why nothing goes stale when a template password
changes.

**Two things will trip you up.**

The guest must be **ticked first**. The control node's agent is granted a closed list of `/32`
addresses, so a run at a guest outside that list is refused up front — it would otherwise
reach the agent and fail as a connection timeout, which reads as a firewall problem.

The grant is written when the agent is **enrolled**, so a guest ticked since then is not
granted yet. The page says so in amber, and the run is refused with the remedy: press
**Rebuild control node** on the POV list to rewrite the policy. This is the one step in the sequence that
is not obvious, and it is why the refusal exists instead of a timeout.

What this deliberately is *not*: a way to run arbitrary commands. The file is one you
staged, the guest is one you ticked, and both are recorded on the job.

## Checking what the admin actually finished

Setup steps 5b–11 are clicked into the Password Safe console by the customer's own
administrator, and the twenty use cases assume it was done right. The question that costs
an SE time is not "how do I do step 9" — it is **"did they finish step 9?"**, which today
is a screen-share and a lot of "can you click Configuration for me".

The POV detail page's **Readiness** tab has a **Password Safe readiness** panel. Press Check
and it reads the tenant back, one signed-in pass, and reports each collection against the
runbook step that creates it:

| Reported | Meaning |
| --- | --- |
| `N found` | the step is done |
| `N of M` | the step is half done — one access policy where the runbook wants two |
| `none` | the step has not been started |
| `no API` | this Password Safe version does not serve that endpoint |
| `unreadable` | the read failed, usually the API identity's permissions |

Readiness is a **count**, never a name match. The runbook's names are per-customer —
`btpoc.upm.academy`, `PSDirBrowser`, `ServiceDesk_Users` — and a POV that renamed them has
still done the step.

Four steps have **no endpoint to read at all**, and the panel lists them anyway rather than
leaving them out: the Resource Broker and its zone (step 5), discovery credentials (step 9),
the discovery scan (step 10) and directory queries (step 11). A step absent from a checklist
reads as a step nobody thought about.

### Setting the tenant up from the Setup tab

The Setup tab and the readiness list are one flow, not two. The **Password Safe tenant set up**
step creates the functional accounts and user groups the API allows; **Domain for this POV**
registers the directory; **VMs wired** creates the managed systems. When a step finishes, the
matching readiness rows tick themselves and read **done by Setup**, and each row names the Setup
step that owns it with a link to the tab. Rows that only the console can do stay in a second group
and keep their checkboxes.

The domain rows are optional. When the Setup tab skips them, or you press **Not needed**, the
readiness rows read **not needed**, show greyed, and are left out of the "N of M done" count.

### The numbered setup ladder

The same panel opens with a progress bar and a numbered list of the setup steps, in the order an
SE works through them, with a "N of M done · K skipped · next: step K" line. It is built from the
same read, so it adds no calls. The old flat list of counts is folded into it, and **Set up
missing items** now sits under **Advanced**.

| Shown | Meaning |
| --- | --- |
| `done` | the tenant holds enough of it |
| `can create` | missing, and **Re-run** can create it (functional accounts, directory, user groups) |
| `console` | missing, and only the Password Safe console can create it |
| `unknown` | the read failed or the endpoint is not served — not the same as missing |
| `ticked` | no API can check it, so you ticked it yourself |

Steps with no endpoint (Resource Broker install, discovery accounts, the discovery scan,
roles, directory query) have a checkbox. Ticking one records that *you* did it — the
dashboard never shows a green tick it did not earn. **Re-run** opens the usual preview with
only that item chosen, so nothing is written until you press Create, and a repeat press
reports `exists` rather than making a duplicate.

## Password Safe credentials in PRA

The wire-up puts each guest into **both** products, as a PRA jump item and as a Password
Safe managed system with an admin account plus a **vendor account** (`povvendor`, created on
the guest and vaulted by the wire-up; see [Wiring](wiring.md#the-vendor-account-vaulted-in-password-safe-injected-by-pra)),
but it does not connect the two. PRA's **Password Safe integration** does that, so that a
session started from a jump item is offered the vendor credential. Nothing is vaulted directly
in the PRA Vault, and the guest's admin account is never offered to a vendor. **The PRA Configuration API has no endpoint that creates that
integration**, so the customer's PRA admin configures it in PRA `/login`. Everything after
that, the dashboard does.

The **Readiness** tab has a **Password Safe credentials in PRA** panel, shown when the POV
names both a PRA and a Password Safe tenant:

1. **Check** asks PRA which Password Safe accounts it can see, and matches the **vendor
   account** to this POV's managed systems by name (`<pov name>-<vm name>`, the name the
   wire-up gives each one). Only the `povvendor` account counts; the admin account on the
   same system is ignored. When nothing matches, Check says which kind of nothing it is: it prints how many
   Password Safe accounts PRA lists in total, the system names it was looking for and the
   ones PRA actually lists, so "PRA has none" (a sync or Application User access problem)
   is not mistaken for "PRA has some under other names". If PRA sees none, press **Create integration**: the UI robot signs in as the shared
   robot account and makes, in this POV's Password Safe tenant, an API Access Policy
   registration `playwright-app` with an Application User of the same name (added to the
   group named after the tenant, which is what authorizes it) and an API Key Policy
   registration `playwright-key`. It then creates two PRA connections: **Password Safe**
   (Shadow Access, for vendors using Password Safe-managed credentials) and **Password Safe
   (Direct)** (Direct User Access, for internal users with credentials stored in Password
   Safe). PRA calls Password Safe from more than one address, so the robot learns them from
   Password Safe's User Audits after PRA's first attempt is refused, admits them on both
   registrations and retries; this can take a few minutes because a rule edit is slow to take
   effect. A connection PRA already lists enabled is left alone.

   The robot then does two more things, whether or not it just made the connections. It gives
   the Password Safe group (named after the tenant) read access to the **All Managed Accounts**
   Smart Group and the **Requestor** role on it, under the **Default Auto-Approve Access
   Policy**. Without that the connections are enabled and PRA lists no accounts, because the
   Application User is authorised through its group. And it runs a **Vault > Discovery** job in
   PRA and imports the **Local Accounts** it finds. It leaves the Managed Systems tab alone:
   importing one opens the asset settings, and the wire-up has already made every jump item. A failed discovery does
   not fail the step; the connections stay and the robot says so. Press **Create integration**
   again after the wire-up to import the vendor accounts it vaulted.

   If you would rather not use the robot, the panel shows the checklist for the PRA admin:
   - a PRA admin opens `/login` > **Vault** > **Connections** > **Add**. This is a one-time
     step per PRA site. It cannot be automated: the API has no endpoint for it, and a
     vendor account cannot open `/login`;
   - set **Name** and **Password Safe Host** (this POV's Password Safe tenant), choose
     **Enable Shadow Access** and **Authentication mode: Application User**;
   - enter the **Client ID** and **Client Secret** of a Password Safe API registration that
     can see this POV's managed accounts, leave **Disabled** unticked, and **Save**;
   - wait for PRA to sync the accounts, then press **Check** again.
2. **Link** does two things for each vendor account PRA sees:
   - grants it to the POV's vendor Group Policy with the **inject** role. It never grants
     check-out, because a vendor who can check a credential out can take it away from the
     session;
   - associates it with that guest's jump item.

   Re-running **Link** is safe: an account already granted or already associated is left
   alone. An account a PRA admin has set to **no jump items** is left that way, and the
   panel says so.

If the vendor group does not exist yet, Link associates the accounts but makes no Group
Policy grant. Create the vendor group and press **Link** again.

The setup ladder shows this as **Password Safe credentials in PRA**, after the wire-up. It
goes green only when at least one account is linked. A check that found nothing shows as
blocked, with the reason, and is never reported as done.

## Re-running a Smart Rule

Use case 1 is watching a Smart Rule onboard the discovered systems on its own. Use case 18
is that again, after two guests and a batch of AD users arrive. Neither needs a rule
*created* — both need one **re-run**, in front of a customer, repeatedly.

The same tab has a rule picker and a Process button. It is queued tenant-side, so the
button returns before Password Safe finishes; Re-check, or the rule's own last-processed
date, is what says it landed.

The readiness read and Process never write anything the customer's admin did not make: the
read is a read, and Process re-runs their rule.

## Setting up a bare tenant

On a fresh tenant most rows read `none`. **Set up missing items**, under the readiness
rows, previews and then creates what the public API allows: user groups (step 11),
functional accounts per guest OS (step 7) and the AD directory managed system (step 8,
which needs the domain, its workgroup and the AD login (username or UPN and password) typed in; the AD functional account is created from that login, or reused if it already exists). It is
find-before-create, so pressing it again reports `exists` and mints nothing, and it is
never run automatically. The directory body is documented but not yet verified live; if
Password Safe rejects it, the message is shown and step 8 stays a console task.

Still console-only: resource zone and broker, access and password policies, discovery
credentials and scans, directory queries and account Smart Rules.

Password policies are read from `PasswordRules` (the older `PasswordPolicies` path is tried
only on a 404); earlier builds showed them as `no API` on tenants that do serve them.

## Why the dashboard does not just configure the tenant

Because the API does not let it. This is worth stating plainly so nobody plans around it:

| Runbook item | Public API |
| --- | --- |
| Step 5 — resource zones, resource brokers | no documented endpoint at all |
| Step 6 — password policies | read-only |
| Step 6 — access policies | read, plus `POST AccessPolicies/Test` |
| Step 9 — discovery credentials | no documented endpoint |
| Step 10 — discovery scans | no documented endpoint; run from the console |
| Step 11 — directory queries | no documented endpoint |
| Use cases 1–10 — Smart Rules | create is `POST SmartRules/FilterAssetAttribute` alone, which is not the runbook's account rules with actions |
| Use cases 12–13 — applications | read-only |

What *is* creatable — user groups with their permissions and Smart Group access (step 11),
a directory managed system (step 8), an API registration (use cases 15 and 16), workgroups
and assets — is not built yet, and would be writing to a customer's tenant on objects this
dashboard did not previously own. See `docs/beyondtrust/password-safe.md`.

## One thing worth knowing about reachability

Password Safe reaches these private guests through the Resource Broker, and what arranges
that is the broker's **resource zone** and the workgroup mapped to it — the runbook's step
5 creates the zone, adds the workgroup to it, and installs the broker into that zone. It
never mentions an "application host" anywhere.

`ps_application_host_id` on a POV is therefore an optional override, not the routing
mechanism, and the wire-up sends `0` when it is unset. If a rotation fails to reach a guest
days after onboarding, check the zone-to-workgroup mapping first. See
[`docs/profiles/pov/design/resource-broker.md`](design/resource-broker.md) §6.

## A caution about the shared template

The runbook is written against `Btpoc.upm.academy POC Template`, whose AD forest is
`btpoc.upm.academy`. It **must not** be pointed at a Password Safe instance that has
already seen it — the document warns that doing so conflicts with the previously-tested
domain and generates mass email to every SE. Use a freshly provisioned customer tenant, or
build a custom environment per the runbook's Appendix 1.
