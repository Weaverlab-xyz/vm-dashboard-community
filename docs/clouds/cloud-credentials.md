# Cloud credentials

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to show which long-lived credentials sit in your AWS, Azure and GCP accounts, how old they are and whether anything uses them.

Part of [Cloud](../clouds.md).

A read-only inventory of the **standing credentials** in your clouds: AWS IAM access keys,
Azure app-registration client secrets and certificates, and GCP service-account keys. It
answers "find what we do not know about" for cloud identities, the way
[unmanaged VM discovery](vms/power.md) does for machines. Nothing on the page, or behind it,
rotates, disables, deletes or onboards anything, and no key material is ever shown.

## Turn it on

Settings → Integrations → **Discover cloud access keys** (`cloud_identity_discovery_enabled`,
off by default). Administrators then get **Cloud credentials** in the nav, at `/identities`;
with the flag off the page and its three routes answer 404. The routes are administrator-only.
It reads **this install's own** cloud credentials, so it is meant for an estate instance; unlike
most estate-only features the flag is not masked on a POV instance.

## What each cloud lists

| Cloud | Lists | The dashboard's identity needs |
|---|---|---|
| AWS | IAM users' access keys, with the date each was last used | `iam:ListUsers`, `iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed` (tags via `iam:ListUserTags` are optional) |
| Azure | App-registration client secrets and certificates, with their expiry | Microsoft Graph `Application.Read.All`, an **application** permission with admin consent |
| GCP | `USER_MANAGED` service-account keys, with their expiry, in the one configured project (`gcp_project_id`) | `iam.serviceAccounts.list` and `iam.serviceAccountKeys.list` (`roles/iam.securityReviewer` has both) |

Each cloud's card shows one of three states, and they are different on purpose: **listed**,
**no permission** (the message names what to grant) and **error**. A refusal is never shown
as an empty list, because "we cannot see" and "there is nothing" are different answers.

## Reading a row

Each row is one credential: the cloud, the identity, its kind, the credential's id, status,
created, expiry, last used, age in days, a risk word and **managed**.

- **Risk**, worst first: `inactive` (no longer live), `unused` (active and never used),
  `old` (a year or more), `aging` (90 days or more), `ok`.
- **Azure and GCP have no `unused`.** Neither listing API reports last use, so those rows
  are judged on age alone. Saying "unused" about them would be a claim nobody checked.
- **Managed** means the dashboard created it, by its own tag or naming. It reads *no* for
  most Azure and GCP rows, because nothing here marks an app registration, and the dashboard
  mints GCP keys without a marker. That includes the keys it mints for Cloud SQL functional
  accounts, which therefore show as findings. That is a known false positive, not a leak.
- Results are cached for 60 seconds per cloud.

## What it does not do

- No onboarding into Password Safe. That needs a platform that can verify and rotate the
  key, and none is confirmed in the tenants this targets.
- No card tells this story yet; the design waits for a real run. See
  [the design note](../design/cloud-identity-discovery.md).
- **Unverified:** the Graph and IAM calls follow the providers' documentation and are tested
  on sample data only. Nothing has run against a real account, and the page has not been
  checked in a browser.
