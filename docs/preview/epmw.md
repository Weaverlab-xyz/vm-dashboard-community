# EPM for Windows (preview)

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want an estate instance to read, install an agent for, and add applications to, a BeyondTrust Endpoint Privilege Management for Windows instance.

**Preview.** Off by default (`epmw_enabled`); turn it on under Settings → Preview features →
*EPM for Windows*, then **Configure** it. Nothing here has run against a live instance yet: the
list shapes and the event fields are read defensively, so an empty column means a field path
the dashboard guessed wrong, not a failure.

This is the **demo** half. A POV reaches a *customer's* EPM for Windows instance through a
registry tenant; see [EPM for Windows](../beyondtrust/epmw.md). The settings below are never
used by a POV, and a POV's tenant is never used here.

## Set it up

1. In the EPM console open **Configuration → Settings → API Settings** and note the instance
   URL (`https://<tenant>-services.pm.beyondtrustcloud.com`).
2. **Create an API account.** **Management** at **Read Only** is enough to read. Adding an
   application also needs the Policy Editor permission, scoped to the one policy below. Copy
   its client ID and client secret; the secret is shown once.
3. In Settings → Preview features → *EPM for Windows* → **Configure**, enter the instance URL,
   the client ID and the client secret. The secret is stored encrypted and is never shown
   again; leave it blank to keep the stored one.
4. Optional, to install the agent: fill in the tenant ID, installation ID, computer group ID
   and the installation key from the console's installation settings. The key is stored
   encrypted, never shown again, and treated like a password.
5. Optional, to edit policy: set the policy ID (the one the API account is scoped to) and the
   computer group IDs a revision may be assigned to. Nothing else is offered or accepted.
6. Turn the toggle on. **Preview → EPM for Windows** appears for administrators.

This is an OAuth API account (client credentials), not a Personal Access Token and not
workload identity.

## The page

**Preview → EPM for Windows** (`/epmw`, administrators only):

| Tab | Shows |
|---|---|
| Computers | the enrolled computers (up to 50) |
| Policies | the policies (up to 50) |
| Events | recent endpoint events for the last hour, day or week (up to 50): time, computer, event, action, application, user and Workstyle |
| Add application | adds one application to the configured policy, then assigns the new revision to one allowed computer group. You name both groups and tick a confirmation first; the action is audited, success or failure, and only adds (there is no delete) |
| Install agent | queues the agent installer (an `.msi` uploaded on the Storage page) on one synced Windows VM through its agent; the installation key is built at dispatch and is never in the browser, the job or a log |

**Test connection** fetches a token and calls `GET /management-api/v3/About`, and says which
of the instance URL, the account or its scope is wrong.

## Limits

- **The two writes are off until configured.** Add application needs the policy ID and the assignable groups; Install agent needs the enrollment values.
- **Unconfirmed against a live instance:** the edit body's casing, whether an edit makes a revision by itself, and the installer's `/qn` and reboot behaviour (see the design note).
- **Administrators only**, with no new RBAC scope.
- **Demo only.** The flag is masked on a POV instance, which uses a tenant instead.
- The `OperatingSystem=Windows` filter and the event field paths are unconfirmed against a
  live instance.
- The API allows 1,000 requests per 100 seconds; a `429` is reported with that remedy.
