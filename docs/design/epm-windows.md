# Design — EPM for Windows: install the agent, and manage what it may run

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are about to build EPM for Windows (EPM-WM) into the dashboard, or deciding whether a Windows endpoint story needs its own tenant kind, play or API client.

> **Status:** Plan, v2: decisions D1, D2, D4 and D6 are answered (§10). **Slices 1 to 4 are built and have never run against a live EPM-W instance;** slice 5 (the `itops` persona card) is built through the demo-profile preview (see [Demo-profile preview](#demo-profile-preview)); slice 6 is not. It was written from the public API
> reference and the dashboard's own code, not from a live EPM for Windows tenant, so every
> claim about the product is marked **confirmed** (a page was read) or **unconfirmed**.
> Where the two disagree with what [EPM for Linux](../beyondtrust/epml.md) taught us, this
> page says so first, because **EPM-W is not EPM-L with a different package.**
> **Depends on:** [EPM for Linux](../beyondtrust/epml.md) (the pattern), [The demo cells we
> do not have](next-demo-cells.md) (Candidate C, the Windows endpoint cell) and [PAM
> coverage recommendations](pam-coverage-recommendations.md) (item 1).

## 1. What is different from EPM-L

Reading the reference changed the shape of the work. The EPM-L integration is a PAT, a
Pathfinder site id, a package list and a per-run installation token. None of that carries
over.

| | EPM for Linux (built) | EPM for Windows / Mac (**confirmed** unless marked) |
|---|---|---|
| Gateway | `api.beyondtrust.io/site/<id>/epm/linux` | `https://<tenant>-services.pm.beyondtrustcloud.com/management-api/v3/...`. An `api.beyondtrust.io` route for it is **unconfirmed**, and no page mentions one. |
| Credential | Pathfinder Personal Access Token, or workload identity | **OAuth 2.0 client credentials** from an *API account* (Configuration → Settings → API Settings). Token endpoint `POST <instance>/oauth/connect/token`, scope `urn:management:api`, `expires_in` 3600. **No PAT and no workload identity were found.** |
| Permissions | the PAT's | per API account: Audit, Insight, Management, Reporting, SCIM and JIT, each None / Read Only / Full Access. Policy Editor writes need **Management and Policy Editor at Full Access**. |
| Agent delivery | list and build packages by API, pre-signed links | **no API download.** The installer comes from the console's Adapter Installation page. |
| Enrollment | a short-lived **installation token**, minted per run | **no token API found.** `msiexec` properties `TENANTID`, `INSTALLATIONID`, `INSTALLATIONKEY`, `SERVICEURI`, optional `GROUPID`. The installation key is a console-issued, long-lived value. |
| Rate limit | undocumented | 1,000 requests per 100 seconds; `429` |

Two consequences drive everything below:

1. **It needs its own tenant kind and its own client.** `epml_service` cannot be widened:
   a different host, a different auth flow, and a token that must be fetched and cached.
2. **The enrollment secret is long-lived**, unlike EPM-L's. The "mint it at bundle fetch,
   never store it" decision that makes the Linux activation safe has no Windows equivalent;
   see §5.

## 2. What already exists and does most of the install

The user's decision (the API cannot hand out the MSI, so the user uploads it) is cheaper
than it sounds, because **the dashboard already installs an uploaded `.msi` over WinRM**:

- `.exe` and `.msi` are an asset type, `winpkg` (`storage_service._ASSET_EXTENSIONS`,
  `ansible_local_service._EXT_TYPE`).
- `ansible_local_service` generates the install play: download to the guest (`win_get_url`
  from a presigned URL), `ansible.windows.win_package` with an `installer_arguments`
  variable, the installer's own log read back on failure, `3010` read as success, and the
  download removed from an `always`.
- A guest step (`pov_guest_step`) queues it on a POV's control node over WinRM, with the
  guest's login injected at bundle assembly. The asset type is checked against the guest
  family before the job exists.
- Large installers go by presigned URL rather than through the 256 KB job envelope, and the
  chunked upload on `/storage` lifts the 64 MB inline cap on the four object stores.

So the plain case, **upload the MSI, run it on a Windows guest with arguments**, works
today with no code. What is missing is only what makes it safe and specific for EPM-W: the
secret in those arguments, the tenant it belongs to, and the policy work.

### The upload

- **Reuse `/storage` and its chunked lane.** An EPM client MSI is tens of MB, so it may sit
  under the inline cap or over it; the form already picks the lane.
- **The two traps stay closed by not touching them.** The chunked handle is a Fernet token
  the browser holds, and `config_service.decrypt_value` returns its input when it cannot
  decrypt, which would let a hand-written string name the destination. `decrypt_value_strict`
  exists for exactly that. Any new upload route must use `storage_chunked`, never a new
  handle format.
- **Tenant scoping is the open question (decision D3).** The storage backend is
  install-wide, so an MSI uploaded for one POV is visible to every POV that can list assets.
  The MSI itself is not a secret, but it is **configured for one customer's site**
  (`TENANTID`/`INSTALLATIONKEY` ride in the arguments, not the file), so that is acceptable.
  The thing to scope is the *arguments*, and §5 does that.

## 3. The tenant model

**A new kind, `epmw`** (Endpoint Privilege Management for Windows), in
`bt_tenant_service.VALID_KINDS`, alongside `epml`. It is *not* a reuse of `epml`: the
host, the credential and the options differ.

| Field | Holds |
|---|---|
| `base_url` | the **instance URL** shown at the top of API Settings (`https://<tenant>-services.pm.beyondtrustcloud.com`) |
| `client_id` | the API account's client id (the field PRA already uses this way) |
| `secret` | the API account's **client secret**, encrypted by the existing path |
| options | `tenant_id`, `installation_id`, `group_id` (non-secret GUIDs) |
| **installation key** | a **second encrypted column** (D2, decided), bound by variable name at bundle time |

A tenant of kind `epmw` is **verifiable** the cheap way: `POST /oauth/connect/token`, then
`GET /v3/About` (listed, read-only). That proves the instance URL, the client id and secret
and the scope in one read and changes nothing, which is the bar `VERIFIABLE_KINDS` sets.

A POV gets it as a **sixth product**, built the same way as Insights and EPM-L: a
`pov_environments.epmw_tenant_id` column (numbered migration, **with the foreign key inline**
so the Postgres schema test's upgrade-versus-fresh comparison holds), an `epmw_ready`
artifact, and `POV_PRODUCTS` gaining `"epmw"`. A POV call **never falls back to the
install's own settings**: there is no install-wide `epmw_*` setting at all in the first
slice, which makes the fall-back impossible rather than merely forbidden.

## 4. The application-definition write surface

**What the API actually does (confirmed).** The Policy Editor API creates and deletes
Windows application definitions, and reads them:

```
GET  /management-api/PolicyEditor/v3/Policy/{policyId}/Windows/ApplicationGroups
POST /management-api/PolicyEditor/v3/Policy/{policyId}/Windows/ApplicationGroups/Applications
```

The POST body is `applicationData.ApplicationGroups.Edit[]` of `{Id: <group GUID>,
Applications: {Add: [...], Delete: [<application GUIDs>]}}`. Responses: `201`
(`revisionId`, `created[]`, `deleted[]`), `400` with `MISSING_FIELD`,
`INVALID_VALUE_PROVIDED` (a bad SHA-256), `DUPLICATE_ITEM_FOUND`, `409` (conflict saving
the policy), `423` (**policy is locked**), `429`.

An application carries a type (creatable: `bat com cpl exe msc msi ps1 reg rpsc rpss unex
wsh`; **not** `dll`, `svc`, `appx`, `ocx`, `cont`, `unin`) and matchers. The ones a
presenter needs, each `{Disabled, Value, DoesNotMatch, MatchType, MatchCase}`:

| Matcher | Why a demo wants it |
|---|---|
| `FileName` | "this one tool" |
| `FileHashSHA256` | pin to the exact binary; the safe default |
| `Publisher` | trust anything signed by a vendor |
| `ProductName`, `CommandLine`, `SourceURL` | narrow it, or bind it to a download origin |

Backslashes in strings must be escaped, and a value is capped at 256 characters.

### What "allow list" and "block list" mean here

**The API has no allow or block concept.** An *application group* is a neutral container.
Whether its members are allowed, blocked or elevated is decided by the **Workstyle rule
that references the group**, and **no endpoint to edit Workstyle rules was found**.

So the honest write surface is **"add this application to the group"**, not "allow it":

1. The SE (or a one-time setup) builds a policy with Workstyles that already allow, block
   and elevate groups named for the demo, for example *Dashboard — elevate* and *Dashboard
   — block*. This is console work and the design cannot do it for them.
2. The dashboard lists the policy's application groups (`GET .../ApplicationGroups`) and
   the SE picks the group a new application goes into. The group's name tells the audience
   what it does; the dashboard states that it cannot see the rule.
3. The dashboard adds (and can delete) application definitions in that group.

There is **no update**: the reference says to delete and re-create. The UI offers add and
remove only.

### Unconfirmed, and decisive

- **Does the change take effect on its own? Decided (D4): no.** A Policy Editor edit
  produces a new revision, and **the latest revision must be assigned to a computer group**;
  a group stays on its prior revision until then. So "add an application" is two writes:
  the application definition, then `POST /v3/Groups/{id}/AssignPolicyRevision` for the
  revision the first returned (`revisionId`). That is a larger write against the customer's
  endpoints, so it is **one confirmed action naming the policy, the application group and
  the computer group**, never two separate buttons, and its audit entry records both
  steps. **The assign call, read from the API reference:** `POST /management-api/v3/Groups/{id}/AssignPolicyRevision`, `{id}` a group uuid, body `{"policyRevisionId": "<uuid>"}` (the only property; the spec marks nothing required), `200` returns a bare uuid string, `404` and `423` return ProblemDetails (no `401` or `400` is listed). Still unconfirmed: whether the edit's `revisionId` is the value to send, whether the edit makes a revision on its own or leaves a draft that needs publishing (the reference has `DiscardDraft` and `Upload ... AutoAssignToGroup` but no prose on either), and whether a locked policy (`423`) can be assigned. The edit body's casing is PascalCase in the examples but lowercase in the schema; send what a live call accepts.
- The full application schema (the page was truncated) and which fields are required.
- **PascalCase versus camelCase** in the body: the examples and the schema summary
  disagreed. Test with a real call.

### How the write is gated

This is a **write against a customer's endpoint policy**, which the project treats as a
permission decision of its own. **No RBAC scope is added** (adding one silently revokes it
from every explicitly-permissioned user until backfilled). Instead:

- **POV only.** The route lives on the POV router, so the `pov:read` floor and the per-POV
  instance gate (404 for a POV the user was not granted) apply. There is no install-wide
  route in the first slice.
- **Write-own.** It depends on `_POV_WRITE_OWN`, the dependency the EPM-L activate route
  uses, so a read-only grant cannot change policy.
- **A confirmation that names the target.** The request carries the policy id and group id,
  and the response echoes the policy and group *names* it resolved. A POV with no
  `epmw` tenant is a 409.
- **An audit entry per change** (`epmw_application_added` / `..._removed`) recording the
  POV, tenant, policy, group, the application's matchers and the returned `revisionId`.
  `log_audit` commits mid-request, so the call goes last, after the API answered.
- **Bounded (D6, decided).** The write requires a **dedicated API account with Policy Editor
  access to one policy**, documented as the setup. The dashboard cannot enforce the scope,
  but the assign step adds a second guard: the group chosen must be one the tenant has
  been told it may assign (an allow-list of group ids on the tenant), so a wrong id cannot
  move a production group onto a demo revision.
- **Refusal text carries the remedy**, like every other refusal here: a `423` reads "the
  policy is locked (someone has it open in the console); close it and retry".

## 5. The install play and the enrollment secret

The play is the existing `winpkg` install plus enrollment properties:

```
msiexec /i <package>.msi /qn TENANTID=... INSTALLATIONID=... INSTALLATIONKEY=...
        SERVICEURI=https://<tenant>-services.pm.beyondtrustcloud.com GROUPID=...
```

**Confirmed:** those properties and the property names, from the adapter install guide.
**Unconfirmed:** `/qn` and reboot behaviour (standard `msiexec`, not documented on that
page). **Decided (D1): one MSI.** The package-manager installer is a single service that
pulls down the endpoint client and the adapter itself, so the customer uploads one file and
the play installs one package. The earlier worry that the adapter and the client were two
uploads is closed; what the service downloads, and from where (so egress must allow it), is
unconfirmed and belongs in the guest-egress note of the docs page.

### The secret

`INSTALLATIONKEY` enrolls any host against the customer's tenant, and unlike EPM-L's token
it **does not expire in hours**. That inverts the Linux design:

- It **cannot be minted at bundle time**, because there is no API to mint it.
- Typing it into the guest step's `arguments` field is **refused**: `pov_guest_step` stores
  `arguments` on the job row, and `winpkg` arguments are not scrubbed.
- So it is **stored on the tenant, encrypted**, and bound at **bundle assembly** by the same
  channel as EPM-L's token: the job carries only a *variable name*
  (`epmw_enrollment_var`), `agent_ansible_bundle` resolves it from **this POV's** tenant,
  adds the value to the scrub set, and every task that touches it is `no_log`. This is the
  `epml_token_var` mechanism with a stored value instead of a minted one.
- **Stored where (D2, decided): a second encrypted column on the tenant**, because the one
  `secret` is the OAuth client secret. The cost is a migration (with its foreign-key
  and nullable-column rules) and a second field in the tenant form.

Windows `msiexec` also puts the command line in the process list and the Windows event log
for the install's duration. That is a property of the product's own documented install, not
something this design can remove, and the page says so rather than implying otherwise.

## 6. Cards, persona and a Windows endpoint cell

**POV cards** (new group `epmw`, five at most, each gated on `requires_products=("epmw",)`):

| Card | Real now? |
|---|---|
| The computers and policies on this customer's instance (read) | built (slice 2) |
| Install the agent on a lab Windows guest | built (slice 3) |
| Elevate one application by adding it to a group | built (slice 4; never run live) |
| Block one application by adding it to a group | same |
| What the endpoint did: elevation and block events (`GET /v3/Events/search`) | built (read-only; `OperatingSystem=Windows` and the event field paths are unconfirmed) |

A card never narrates a console step the dashboard cannot show; where the story depends on
a Workstyle the SE must have built, the card says so.

**Demo persona — resolved by the demo-profile preview (see [below](#demo-profile-preview)).** The blocker was this: a demo persona card is gated on
an install-wide feature flag (the EPM-L cards require `epml_enabled`), and EPM-W
deliberately has **no install-wide settings**: the only way to reach an instance is a registry
tenant, so a demo card would need either a new flag plus a *default* tenant it may use (the
fall-back this design refuses for POVs) or a card that only links to the docs. Decide which
before building it. The text below is the original plan. `itops` already has the EPM-L cards. Add **one** Windows card, "Remove
local admin from a Windows server and elevate per application", targeting the same Config
Management page. It is the card [Candidate C](next-demo-cells.md#5-candidate-c--a-windows-endpoint-cell)
named; it needs no cell.

**A Windows endpoint cell** (a role-bundled Windows VM with the agent baked) is **not
warranted yet.** `bt-ready-windows.ps1` and `bt-ready-windows11-vdi.ps1` could bake the
adapter, but the install then needs a live enrollment key at first boot, and the deploy
paths have **no user-data hook**. Bake the MSI, activate after, exactly as EPM-L does. Defer
until a presenter asks for a managed image.

## 7. Windows servers, not only a lab

The dashboard manages Windows servers (the `ansible-winrm` runner is the default image, and
WinRM runs reach any managed Windows guest). The install and the policy write are both
**guest-and-tenant** operations, not lab-only: the install is a Config Management run with
a Windows target, and the application write needs only a tenant and a policy. So the
slicing builds the **Config Management** path first and the POV tab on top of it, and the
tenant kind is the same for both.

## 8. Testing, and what cannot be verified

Testable without a live site (standalone `python tests/<file>.py`, fresh `DATABASE_URL`):

- The OAuth client against `httpx.MockTransport`: token fetch, cache until near expiry,
  re-fetch on `401`, the scope, the `429` message.
- `target_from_tenant` for `epmw`: refuses a tenant missing its instance URL or credentials,
  never reads install settings, and `Target` does not repr the secret.
- The application payload builder: type whitelist (refusing `dll`, `svc` and the rest with
  the reason), the SHA-256 shape, the 256-character cap, backslash escaping, add and delete
  never in one entry.
- The tenant kind registered, verifiable, validated in `validate_selection`; the migration
  with its foreign key; the card states walking out of scope → needs wiring → ready.
- The generated play parsed as YAML (the existing tests round-trip it), every enrollment
  task `no_log`, and the key present in the scrub set and absent from the job row.
- The route's refusals: 404, 409 for no tenant, 423 mapped to words, and the audit entry
  written last.

**Cannot be verified without a live EPM-W tenant:** the host and token flow, the real field
names (PascalCase or not) and required fields, whether an edit publishes or drafts, the
Workstyle behaviour of a group, `/qn` and reboot behaviour, which MSI enrolls, and whether
the console auto-approves a new computer or waits for `POST /v3/Computers/authorise`. The
first live run is the real test of slices 2 to 4, and the plan says so.

## 9. Proposed slicing

Each slice is separately mergeable, ordered by risk and by what a live tenant would
settle.

1. **Tenant kind and Verify** (small). `epmw`, the OAuth client, Verify via `GET /v3/About`,
   the tenant form, the docs page [EPM for Windows](../beyondtrust/epmw.md). No POV column yet. *Proves the
   host, the flow and the scope.*
2. **POV product and read-only tab** (medium) — **built.** The sixth product, migration
   0020 with its FK, a POV tab that lists computers and policies, and one read card. Same
   shape as the Insights and EPM-L work. Application groups and events are not read yet: both
   need a policy id the SE has not chosen, so they arrive with slice 4's group picker.
3. **Install the agent** (medium) — **built.** The tenant's second encrypted column (migration 0021), enrollment options, `epmw_enrollment_var`, `pov_epmw_agent` and `POST .../epmw/install`; it reuses the generated `win_package` play, so there is no new built-in play. The `epmw_enrollment_var` binding, a built-in play, the
   second encrypted column, and the Windows guest-step route. One MSI (D1) and the second
   column (D2) are decided, so this is unblocked.
4. **Add an application to a group and assign the revision** (medium to large) — **built, add only, never run live** (no delete yet). The write
   route (definition, then assign, as one confirmed action), its payload builder, the tenant's
   assignable-group allow-list and the audit entry; the policy card (`pov-epmw-elevate`). Delete is not built.
   Unblocked by D4's answer and the assign body above, but **one live edit-then-assign
   call must confirm the revision hand-off and the edit casing before it is presented**.
5. **Persona card and docs sweep** (small): the `itops` Windows card.
6. *(Later, only if asked)* a baked-image Windows endpoint cell.

Slices 1 and 2 are safe to build before a live tenant exists. 3 and 4 are built against the
reference but should be exercised once against a live tenant before they are presented.

## 10. Decisions

Answered by the user:

- **D1: one MSI.** The package-manager installer is one service that pulls the client and the
  adapter down itself. One upload, one install.
- **D2: a second encrypted column** on the tenant for the installation key.
- **D4: an edit needs an assign step.** The latest revision must be assigned to a computer
  group, which otherwise stays on its prior revision. §4 builds that in as one confirmed
  action.
- **D6: a dedicated API account scoped to one policy is required** for the application write.

Taken as the recommended default, not yet confirmed by the user, and cheap to reverse:

- **D3: install-wide storage, per-POV arguments.** The MSI is not a secret; the enrollment
  values ride per run and are scoped by the tenant.
- **D5: the SE builds the Workstyles and application groups in the console**, because no API
  edits a rule.

Still open, for a live tenant rather than a decision: whether the edit's `revisionId` is what the assign takes (its body is `{"policyRevisionId"}`), whether a
console auto-approves a new computer, `/qn` and reboot behaviour, and the application
payload's casing.

## Demo-profile preview

The demo profile reaches EPM-W through the `epmw_enabled` preview flag, which resolves the blocker on the `itops` persona card: a demo card gates on an install-wide flag. The install's own settings are read only by `epmw_demo`, never by `epmw_service`, so a POV still reaches its own tenant alone. The preview also does the two writes, reusing the POV code: the policy write is `pov_epmw_policy` run against `epmw_demo`'s tenant-shaped settings, and the install queues a Config-Management agent run whose enrollment arguments `agent_ansible_bundle` builds from those settings (only while the flag is on, and only for a run naming no POV). See [EPM for Windows preview](../preview/epmw.md).
