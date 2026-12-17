# BeyondTrust EPM for Windows (EPM-W)

> **Audience:** operator · **Profile:** `pov` · **Read this when:** you are registering a customer's Endpoint Privilege Management for Windows instance so the dashboard can reach its Management API.

> **Status:** **Read-only.** You can register an EPM for Windows tenant, press **Verify**,
> choose it on a POV and read the instance's computers and policies on the POV's **EPM-W**
> tab. There is no install play and no policy write yet; the plan for those is
> [EPM for Windows](../design/epm-windows.md). Nothing here has been run against a live
> EPM-W instance, so the computer and policy list shapes are read defensively.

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

## Limits

- **Read-only on a POV.** Choose the tenant on the POV's Setup tab and the **EPM-W** tab
  lists up to 50 computers and 50 policies from `GET /v3/Computers` and `GET /v3/Policies`.
  One card uses it. Installing the agent and editing application groups are later slices.
- **A tenant is not required.** A POV without an EPM-W tenant simply does not include the
  product, and its tab says how to add one.
- **Windows only here.** The same API covers macOS, but this dashboard targets Windows.
- **One account's token is cached per process** and refreshed a minute before it expires,
  or on a `401`.
