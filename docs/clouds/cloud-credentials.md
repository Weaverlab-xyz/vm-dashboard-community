# Cloud credentials

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to show which long-lived credentials sit in your AWS, Azure and GCP accounts, how old they are and whether anything uses them, or which secrets your clouds' secret stores keep.

Part of [Cloud](../clouds.md).

A read-only inventory of the **standing credentials** in your clouds: AWS IAM access keys,
Azure app-registration client secrets and certificates, and GCP service-account keys. It
answers "find what we do not know about" for cloud identities, the way
[unmanaged VM discovery](vms/power.md) does for machines. Nothing on the page, or behind it,
rotates, disables, deletes or onboards anything, and no key material is ever shown.

## Turn it on

Settings → Integrations → **Discover cloud access keys** (`cloud_identity_discovery_enabled`,
off by default). Administrators then get **Cloud credentials** in the nav, at `/identities`;
with the flag off the page and its routes answer 404. The routes are administrator-only.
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

## Secrets

Below the credentials, the page lists what each cloud's **secret store** keeps. So far that
is **AWS Secrets Manager**, in the configured AWS region (`GET /api/aws/secrets`, same flag,
administrator-only, cached for 60 seconds). Azure Key Vault and GCP Secret Manager follow.

**Names and dates only.** The listing calls `secretsmanager:ListSecrets`, which returns a
secret's metadata, and nothing else. It never calls `GetSecretValue`, so the dashboard's
identity needs only `secretsmanager:ListSecrets` and the page cannot show a value even by
mistake. A refusal is **Not permitted**, naming that action, as for credentials.

Each row is the secret's name and region, its risk, how long its value has gone unchanged,
whether rotation is on (and every how many days), when it was last read, when it was
created, and **managed**.

- **Unchanged** counts from the last rotation, else the last change, else creation, so a
  secret rotated last week is fresh however old it is.
- **Risk**, worst first: `unused` (nothing has read it in 90 days, or ever; a secret younger
  than 90 days is never called unused), `old` (unchanged for a year or more), `aging` (90
  days or more), `ok`, and `deleting` (scheduled for deletion, so no longer live).
- AWS records **last access** to the day, not the minute.
- **Managed** means the secret carries the dashboard's own tag. Secrets the dashboard only
  *points at*, through a vault reference in its settings, are not marked yet.
- At most 1,000 secrets are read; past that the card says the listing was capped.

## What it does not do

- No onboarding into Password Safe. That needs a platform that can verify and rotate the
  key, and none is confirmed in the tenants this targets.
- No card tells this story yet; the design waits for a real run. See
  [the design note](../design/cloud-identity-discovery.md).
- It does not read a secret's value, rotate it, or change its resource policy.
- **Unverified:** the Graph, IAM and Secrets Manager calls follow the providers' documentation and are tested
  on sample data only. Nothing has run against a real account, and the page has not been
  checked in a browser.
