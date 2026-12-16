# BeyondTrust EPM for Linux (EPM-L)

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you are rolling Endpoint Privilege Management for Linux onto provisioned hosts.

## What is it?

**BeyondTrust Endpoint Privilege Management for Linux (EPM-L)** is a SaaS
product that manages privilege elevation on Linux endpoints. The dashboard
integrates with the EPM-L public API on the BeyondTrust Pathfinder gateway to:

- **List and build agent packages** — view available `.rpm` / `.deb` client
  packages and trigger a build when none are ready yet
- **Sync packages to asset storage** — download agent packages from
  BeyondTrust and upload them to your Ansible asset backend with one API call
- **Issue installation tokens** — generate short-lived tokens used to
  register new endpoints with EPM-L (passed as an Ansible extra var)

The EPM-L routes (`/api/epml/*`) are gated behind `epml_enabled` — enable
**EPM for Linux** under Settings → Integrations to activate them. This is one of three
independently-gated BeyondTrust products, so EPM-L can be on with Password Safe and PRA
off, or the other way round; see [BeyondTrust Integrations](../beyondtrust.md).

### How the API is addressed

The EPM-L OpenAPI spec writes endpoint paths as `/api/<rest>` with an empty
`servers` block. On the deployed gateway, that `/api` prefix is **replaced**
by a site- and product-scoped base:

```
spec /api/<rest>   →   https://api.beyondtrust.io/site/<site-id>/epm/linux/<rest>
```

Authentication is a Pathfinder **Personal Access Token** sent as a standard
Bearer header (`Authorization: Bearer PAT_...`) — no token exchange. Note
that `app.beyondtrust.io` is the *browser portal only*: it authenticates
with session cookies and returns 401 for every Bearer request.

---

## Prerequisites

| Requirement | Notes |
|---|---|
| BeyondTrust EPM for Linux subscription | EPM-L enabled on your Pathfinder site |
| Personal Access Token (PAT) | Created in Pathfinder (see Step 1). PAT support may require org-level enablement by BeyondTrust. |
| Your Pathfinder Site ID | A UUID — see Step 2 |
| **For package sync:** Ansible asset storage | Any one of S3, Azure Blob Storage, or GCS configured — the sync uses whichever backend is active. See [docs/platform/remote-worker.md](../platform/remote-worker.md) Step 1 for storage setup. |

---

## Step 1 — Create a Personal Access Token

1. Sign in to your Pathfinder site at `app.beyondtrust.io`
2. Click the **profile icon** in the header and select **Manage Profile**
3. Scroll to the **Personal Access Tokens** section
4. Choose an expiry, then click **Create Token**
5. Click **Copy Token** — the value (it starts with `PAT_`) is shown only once

Two things to know about PATs:

- They are **bound to the site that is active when you create them** and
  cover the products available to you on that site. Multi-site orgs: use the
  site selector in the top navigation to switch to your EPM-L site *first*.
- If the Personal Access Tokens section is missing, the feature may need to
  be enabled for your organization — contact your BeyondTrust representative.

## Step 2 — Find your Site ID

While signed in to Pathfinder, open this URL in the same browser tab and
copy the **`site_id`** field from the JSON response:

```
https://app.beyondtrust.io/api/platform/currentSite
```

## Step 3 — Configure the dashboard

**Settings → Integrations → EPM for Linux**

Paste the **Site ID** (`epml_site_id`) and the **Personal Access Token** (`epml_pat`) and save. The PAT is
encrypted with AES-256 and stored in the database — it never touches disk in
plaintext.

`.env` equivalents (used as fallbacks when the DB values are unset):

```bash
EPML_SITE_ID=xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
EPML_PAT=PAT_...
# Advanced — gateway host only; the dashboard appends /site/<id>/epm/linux:
EPML_BASE_URL=https://api.beyondtrust.io
```

---

## Syncing packages to asset storage

**In the GUI:** open **Storage** → **BeyondTrust EPM-L packages**. *Check BeyondTrust*
lists what's built (with a *Build packages* button when there's nothing yet), and
*Sync to storage* queues the download-and-upload as a job you're taken straight to.
The section only appears when the EPM-L integration is enabled (`epml_enabled`).

The packages land as ordinary assets in the active backend — `.rpm` and `.deb` are
already accepted asset types — so they show up in the asset list beside your playbooks.

**Via the API:** `POST /api/epml/sync-packages` (optionally `{"backend": "s3"}`) queues
the same job and returns `{"job_id": …}`. It runs a job rather than blocking the
request because the packages are large and BeyondTrust's download links expire about
30 minutes after listing. The job:

1. Calls `GET …/epml/clientpkg` to list available packages
2. If no packages are available, triggers a build and polls
   `GET …/epml/clientpkg/status` every 10 seconds until it reports
   `{"building": false}` *and* packages appear (up to 15 minutes)
3. Downloads each `.rpm` and `.deb` package
4. Uploads them to your configured asset storage backend — the same backend
   that Ansible uses for all other assets (S3, Azure Blob Storage, or GCS)

```bash
curl -X POST -H "Authorization: Bearer $DASHBOARD_JWT" \
     http://localhost:8001/api/epml/sync-packages
# → {"job_id": "...", "status": "queued"} — watch progress at /jobs/<job_id>
```

The package list response looks like:

```json
{
  "clientpkg": [
    {
      "file": "epml-client.x86_64.rpm",
      "version": "26.1.1-04",
      "release": "1",
      "arch": "x86_64",
      "created": "2026-06-10 21:08:17 +0000 UTC",
      "link": "https://epml-client-packages.s3.us-east-1.amazonaws.com/..."
    }
  ]
}
```

`link` values are **pre-signed S3 URLs valid for about 30 minutes**, and the
download is made *without* the Authorization header (S3 rejects requests
that carry both a pre-signed signature and a Bearer header). If your egress
is filtered, allow `*.s3.amazonaws.com` /
`epml-client-packages.s3.us-east-1.amazonaws.com` in addition to
`api.beyondtrust.io`.

After the sync job completes, the packages appear in the Config Mgmt asset
list and can be selected as Ansible targets. Re-run the sync whenever
BeyondTrust releases a new agent version.

---

## Installing the package at image-build time

On the AWS / Azure / GCP **Build Image** pages, **Install EPM-L** selects the package
family (`.deb` / `.rpm`) and **EPM-L package from** selects where it comes from:

| Source | Behavior |
|---|---|
| **BeyondTrust** (default) | A fresh download link resolved at build launch. Always current; needs BeyondTrust reachable from the build. |
| **Asset storage** | The copy you synced above, presigned from your storage backend. Pins the version you tested and doesn't depend on BeyondTrust at build time — but goes stale until you re-sync. Not offered on local-filesystem storage, which has no presignable URL and which a cloud builder couldn't reach anyway. |

Either way the URL arrives as `BT_EPML_URL` and the `bt-ready` provisioner installs the
package. It does **not** activate it — see below.

## Getting an installation token

Installation tokens register a new Linux endpoint with EPM-L (the agent is
activated with `pbactivate -t <token>`). The API returns `{"token": "<JWT>"}`.

### In a Config Management run (recommended)

Because the package is installed at build time but activation can't be — a token
expires hours after issue, so one baked into an image is already dead — activation is a
post-deploy step, and the run form does the token handling for you.

On **Configuration**, set **EPM-L installation token → variable** to a variable name
(e.g. `epml_installation_token`). The run mints a fresh token **server-side at execution
time**, binds it to that variable, and scrubs it from the job output. The token never
reaches the browser, and the job stores only the variable *name* — not the token — so
nothing expired or sensitive is left behind in the job record.

[`examples/playbooks/linux/epml-activate.yml`](../../examples/playbooks/linux/epml-activate.yml)
is the matching playbook: it checks the agent is installed, refuses with an actionable
message if no token was bound, and skips `pbactivate` when the host is already
activated.

**Via the dashboard API:** needs `epml:write`, and each call is recorded in the audit log
(`epml_installation_token_issued`, with the lifetime).

```bash
# Default expiry: 480 minutes (8 hours)
curl -H "Authorization: Bearer $DASHBOARD_JWT" \
     http://localhost:8001/api/epml/token

# Custom expiry (minutes, 30 – 1440; longer requests are capped at 1440)
curl -H "Authorization: Bearer $DASHBOARD_JWT" \
     "http://localhost:8001/api/epml/token?expiry_minutes=1440"
```

**As an Ansible extra var:**

In the Config Mgmt **Run** dialog, set:

```json
{ "epml_token": "<paste token here>" }
```

Your install playbook would then reference `{{ epml_token }}`:

```yaml
- hosts: all
  become: yes
  tasks:
    - name: Install EPM-L agent
      ansible.builtin.package:
        name: /tmp/epml-client.x86_64.rpm
        state: present
    - name: Register endpoint
      ansible.builtin.command:
        cmd: "pbactivate -t {{ epml_token }}"
```

---

## On a POV: the customer's own site

A POV reads the **customer's** EPM for Linux site, not this install's, through a tenant of
kind `epml` in the BeyondTrust tenant registry: the Pathfinder site ID plus a Personal Access
Token. There is no workload identity here, because the customer's site does not trust this
install. Choose the tenant on the POV's Setup tab; **Verify** lists the agent packages, so a
green check proves the site, the token and the product.

The POV's **Endpoint** tab lists the packages that site has built (file, version,
architecture, build date) through `/api/pov/managed/<id>/epml/packages`. That read never
triggers a build and never offers a download link. A request never falls back to this
install's own EPM-L settings, and this install's PAT is never offered as a tenant.

### Activating the agent on a guest

Pick a Linux guest on the Endpoint tab and press **Activate**
(`POST /api/pov/managed/<id>/epml/activate`, body `{"vm_name": "..."}`). It queues a built-in
play (`pov-epml-activate`) on the POV's control-node agent, which registers the agent with the
customer's site.

- **The token is minted per run, on the server.** The job row names only the variable the token
  will be bound to. The value is minted from *this POV's* tenant at the moment the agent fetches
  the run, lives 30 minutes (the shortest the API allows), is scrubbed from the output, and is
  never in a request, a response, the database or a browser.
- **There is no fall-back to this install's site.** A POV run with no EPM for Linux tenant is
  refused with that reason; it never mints from the install's own settings, which would register
  the customer's host against your demo site and report success.
- **Installing the package is opt-in.** By default the play activates an agent that is already
  on the guest and refuses, naming the remedy, when `/opt/pbul/bin/pbactivate` is missing. Tick
  *Install the package from this site first* (`"install": true`) and, when the agent is missing,
  the run also downloads the matching `.rpm` or `.deb` from the customer's site and installs it
  with `dnf`, `yum` or `apt`. The guest picks the file: the play reads its package manager and
  architecture, so the dashboard does not guess. Other package managers (zypper, for example)
  are refused with that reason. If the site has no installable package built, the run is refused
  before it starts, telling you to build one on the customer's site.
- **Package URLs are handled like the token.** The site's download links are pre-signed and good
  for about 30 minutes. They are fetched from this POV's tenant when the agent fetches the run,
  scrubbed from the output, and never stored, returned or shown; the job row names only the
  variable they are bound to. Package signatures are not checked at install (the file comes
  straight from the customer's own site over TLS).
- **The guest must be on the POV's guest-step list**, the same opt-in the other guest runs use.
  A guest outside it, or one added since the control node was last built, is refused with
  *Rebuild control node* as the remedy rather than failing as a connection timeout.
- Linux only. EPM for Windows is a separate product and is not covered.

A second card, *Activate the agent against the customer's own site*, opens the tab.

## Manual build trigger

If packages are stale or a new version exists, trigger a fresh build:

```bash
curl -X POST -H "Authorization: Bearer $DASHBOARD_JWT" \
     http://localhost:8001/api/epml/trigger-build
```

Check build progress (`{"building": true|false}`):

```bash
curl -H "Authorization: Bearer $DASHBOARD_JWT" \
     http://localhost:8001/api/epml/build-status
```

---

## Workload identity

Instead of a Personal Access Token, the dashboard's REST calls to EPM-L can present the dashboard's
own workload identity: set **Authentication → Workload identity** on this panel, after
setting up the shared identity and adding EPM-L to its Pathfinder registration's
**Product Scopes**. The PAT is then not used at all; the site ID falls back to the shared one when blank. Not yet verified live — see
[BeyondTrust platform identity](platform-identity.md).

## Troubleshooting

The dashboard maps the gateway's error responses to actionable messages.
What they mean:

| Gateway response | Meaning | Fix |
|---|---|---|
| `EPM-L Site ID is not configured` | No site id in Settings or `.env` | Set it (Step 2 / Step 3) |
| 401 `Access denied for this site` | The site id is wrong, **or** the PAT was created while a different site was active | Verify the Site ID; if correct, recreate the PAT on the right site (Step 1) |
| 401 `Token could not be decoded` | The PAT is malformed or truncated | Re-paste the full `PAT_...` value |
| 401 `Personal access token not found` | A just-created PAT hasn't propagated yet (~seconds), or it was revoked | Retry shortly; recreate if it persists |
| HTTP 421 (empty body) | The request path is wrong for the gateway — usually a bad base URL | `EPML_BASE_URL` should be `https://api.beyondtrust.io` (host only) |
| 403 mentioning SHA-256 / `key=value` | The request hit an AWS-IAM-signed endpoint — wrong base URL for PAT auth | Same fix as above |
| HTTP 403 on a package download | The pre-signed link expired (~30 min) | Re-run the sync — it lists fresh links |

**Sync job reports "no new packages uploaded"** — either no packages are
ready yet (check build status) or both `rpm_uploaded` and `deb_uploaded`
came back `False` because nothing matched. Check
`GET /api/epml/build-status` to see if a build is in progress.

**Build poll times out (15 minutes)** — BeyondTrust builds can take longer
during high-demand periods. Re-run the sync job; it resumes where the build
left off.

**"No asset storage configured"** — the sync requires at least one Ansible
storage backend. Set `ANSIBLE_S3_BUCKET`, `ANSIBLE_AZURE_STORAGE_ACCOUNT`, or
`ANSIBLE_GCS_BUCKET` in Settings → Integrations → Ansible before running the
sync. See [docs/platform/remote-worker.md](../platform/remote-worker.md) Step 1 for setup instructions.

**Packages appear in the list but are wrong architecture** — EPM-L builds
`.rpm` (x86_64) and `.deb` (amd64) variants of both the standard and the
cached client. Confirm the correct package is selected in the Config Mgmt
target picker based on your target OS family.
