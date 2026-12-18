# BeyondTrust EPM for Windows (EPM-W)

> **Audience:** operator · **Profile:** `pov` · **Read this when:** you are registering a customer's Endpoint Privilege Management for Windows instance so the dashboard can reach its Management API.

> **Status:** **Read, install and add an application.** You can register an EPM for Windows
> tenant, press **Verify**, choose it on a POV, read the instance's computers and policies on
> the POV's **EPM-W** tab, install the agent on a Windows guest enrolled in that instance, and
> add one application to the tenant's policy and assign the new revision. The plan is
> [EPM for Windows](../design/epm-windows.md). **Nothing here has been run against a live
> EPM-W instance**: the list shapes are read defensively, the installer's switches and reboot
> behaviour are unconfirmed, and the policy write's body casing and revision hand-off are
> unconfirmed. Try it on a lab instance first.

## How this differs from EPM for Linux

[EPM for Linux](epml.md) is addressed through the Pathfinder gateway with a Personal Access
Token. **EPM for Windows is not.** Its Management API is on the customer's own EPM
instance, and it authenticates with an **API account** (OAuth 2.0 client credentials):

```
https://<tenant>-services.pm.beyondtrustcloud.com/management-api/v3/...
POST <instance>/oauth/connect/token      grant_type=client_credentials
```

There is no PAT and no workload identity for it, so there is **no install-wide setting**:
the only way the dashboard reaches an EPM-W site is a tenant in the BeyondTrust tenant
registry. A tenant is also the only thing a POV can ever use, which is deliberate, so a
customer's evaluation never touches another customer's endpoints.

## Step 1 — Create an API account in the EPM console

1. Sign in to the customer's EPM console and open **Configuration → Settings → API
   Settings**.
2. Note the **instance URL** shown at the top of the page.
3. **Create an API account.** Give it the permission groups the dashboard will need.
   Reading needs **Management** (Read Only). The later application-definition write needs
   **Management** and **Policy Editor** at **Full Access**; give that to a **dedicated
   account scoped to one policy**, not a general one.
4. Copy the **client id** and **client secret**. The secret is shown once; regenerating it
   invalidates the old secret and every token it minted at once.

## Step 2 — Register the tenant

On the **POV** page, open **Tenants** and add one of kind **Endpoint Privilege Management
for Windows**:

| Field | Value |
|---|---|
| **URL / hostname** | the instance URL from step 1, for example `acme-services.pm.beyondtrustcloud.com`. A pasted `/management-api` or Swagger path is trimmed back to the host. |
| **API account client id** | from step 1 |
| **API account client secret** | from step 1, stored encrypted (or a vault reference instead) |

## Step 3 — Verify

**Verify** fetches a token and then calls `GET /management-api/v3/About`, a read that
changes nothing. It proves the instance URL, the client id and secret, and the
`urn:management:api` scope in one go. A refusal names the likely cause: a bad client id or
secret, a URL with a path on it, or a rate limit (1,000 requests per 100 seconds).

## Step 4 — Install the agent on a lab guest

The EPM API cannot hand out the installer, so you provide it:

1. In the customer's console, download the agent installer (one `.msi`; the installed service
   pulls down its own client and adapter) and **upload it on the Storage page**.
2. Edit the tenant and fill in the **installation key**, **tenant ID**, **installation ID**
   and **computer group ID** from the group's installation settings. The key is a second
   credential: encrypted at rest, never shown again, blank keeps the stored one.
3. Open the Windows guest for configuration on the POV (the guest-step list) and press
   **Rebuild control node** if it asks.
4. On the **EPM-W** tab choose the guest and the `.msi`, then **Install**.

The dashboard runs `msiexec` over WinRM with `TENANTID`, `INSTALLATIONID`, `GROUPID`,
`SERVICEURI` (the instance URL unless you set one), `INSTALLATIONKEY` and `/qn`. The key is
long-lived and there is no API to mint one, so it is never stored on the job: the job names
only the variable, the arguments are built when the control-node agent fetches the run, and
they are redacted from the output. Whether the console approves a new computer on its own is
unconfirmed; check the console's computers list afterwards.

## Step 5 — Add an application to the policy

This is the one step that **changes what a customer's endpoints may run**, so it is off until
you turn it on per tenant:

1. Create a **dedicated API account** whose Policy Editor access is scoped to the one policy
   (Management and Policy Editor at Full Access). Use it as the tenant's API account.
2. Edit the tenant and set **Policy ID** (that one policy) and **Assignable computer group
   IDs** (the groups a revision may be assigned to; use a lab group). Blank for either turns
   the write off.
3. In the console, build the Workstyle and application group the rule needs. The API adds an
   application to an *existing* group; it cannot create a rule.
4. On the **EPM-W** tab choose the application group, the computer group, the type and at
   least one matcher (file name, SHA-256, publisher, product name or command line), tick the
   confirmation, and press **Add and assign**.

It makes two calls: the Policy Editor edit, then `AssignPolicyRevision` with the revision the
edit returned, because a computer group stays on its prior revision until the latest is
assigned. If the second call fails the application **was** added and the message says so. The
action is written to the audit log either way. The API has no update, so changing an
application means deleting it in the console first; this dashboard has no delete.

## Reading the endpoint's events

The **EPM-W** tab's **Recent events** table reads `GET /v3/Events/search` for the last hour,
day or week (up to 50 rows) and shows time, computer, event, action, application, user and
Workstyle. Nothing is changed. The events are Elastic-Common-Schema objects with the
BeyondTrust data under `EPMWinMac`; the dashboard picks the columns out of them, and a column
it cannot find is blank. The `OperatingSystem` value (`Windows`) and the field paths are
unconfirmed against a live instance, so an empty table on a busy instance means check those
first.

## Limits

- **Read-only on a POV.** Choose the tenant on the POV's Setup tab and the **EPM-W** tab
  lists up to 50 computers and 50 policies from `GET /v3/Computers` and `GET /v3/Policies`.
  Two cards use it.
- **A tenant is not required.** A POV without an EPM-W tenant simply does not include the
  product, and its tab says how to add one.
- **Windows only here.** The same API covers macOS, but this dashboard targets Windows.
- **One account's token is cached per process** and refreshed a minute before it expires,
  or on a `401`.
- **The demo profile has its own page.** The [EPM for Windows preview](../preview/epmw.md) reads, installs the agent on and edits the policy of this install's own instance from Settings, separate from any tenant a POV uses.
