# EPM for Windows (preview)

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want an estate instance to read the computers, policies and events of a BeyondTrust Endpoint Privilege Management for Windows instance.

**Preview.** Off by default (`epmw_enabled`); turn it on under Settings → Preview features →
*EPM for Windows*, then **Configure** it. Nothing here has run against a live instance yet: the
list shapes and the event fields are read defensively, so an empty column means a field path
the dashboard guessed wrong, not a failure.

This is the **demo** half. A POV reaches a *customer's* EPM for Windows instance through a
registry tenant, with the agent install and a policy write; see
[EPM for Windows](../beyondtrust/epmw.md). The settings below are never used by a POV.

## Set it up

1. In the EPM console open **Configuration → Settings → API Settings** and note the instance
   URL (`https://<tenant>-services.pm.beyondtrustcloud.com`).
2. **Create an API account** with **Management** at **Read Only** (this feature reads and
   changes nothing). Copy its client ID and client secret; the secret is shown once.
3. In Settings → Preview features → *EPM for Windows* → **Configure**, enter the instance URL,
   the client ID and the client secret. The secret is stored encrypted and is never shown
   again; leave it blank to keep the stored one.
4. Turn the toggle on. **Preview → EPM for Windows** appears for administrators.

This is an OAuth API account (client credentials), not a Personal Access Token and not
workload identity.

## The page

**Preview → EPM for Windows** (`/epmw`, administrators only):

| Tab | Shows |
|---|---|
| Computers | the enrolled computers (up to 50) |
| Policies | the policies (up to 50) |
| Events | recent endpoint events for the last hour, day or week (up to 50): time, computer, event, action, application, user and Workstyle |

**Test connection** fetches a token and calls `GET /management-api/v3/About`, and says which
of the instance URL, the account or its scope is wrong.

## Limits

- **Read-only.** Installing the agent and editing a policy are POV features.
- **Administrators only**, with no new RBAC scope.
- **Demo only.** The flag is masked on a POV instance, which uses a tenant instead.
- The `OperatingSystem=Windows` filter and the event field paths are unconfirmed against a
  live instance.
- The API allows 1,000 requests per 100 seconds; a `429` is reported with that remedy.
