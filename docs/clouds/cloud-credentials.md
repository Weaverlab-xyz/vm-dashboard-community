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

Below the credentials, the page lists what each cloud's **secret store** keeps
(`GET /api/{aws,azure,gcp}/secrets`, same flag, administrator-only, cached for 60 seconds).

**Names and dates only.** Each listing calls a metadata endpoint and nothing else, so the
dashboard's identity needs no permission to read a value and the page cannot show one even
by mistake. A refusal is **Not permitted**, naming what to grant, as for credentials.

| Store | Lists | Calls | The dashboard's identity needs |
|---|---|---|---|
| AWS Secrets Manager | Secrets in the configured AWS region | `ListSecrets` and `GetResourcePolicy`, never `GetSecretValue` | `secretsmanager:ListSecrets`; `secretsmanager:GetResourcePolicy` for **Anyone can read** |
| Azure Key Vault | Secrets in every key vault in the configured subscription (up to 50 vaults) | ARM's vault list, then each vault's `GET /secrets`, which returns ids and attributes; never `GET /secrets/{name}` | `Microsoft.KeyVault/vaults/read` (Reader), and on each vault **Key Vault Secrets User** or **Key Vault Reader** (RBAC vaults) or a *List* permission on secrets (access-policy vaults) |
| GCP Secret Manager | Secrets in the configured project (`gcp_project_id`) | `secrets.list`, `versions.list` for the newest enabled version's date, and `getIamPolicy`; never `versions:access` | `secretmanager.secrets.list`, `secretmanager.versions.list` and `secretmanager.secrets.getIamPolicy` (`roles/secretmanager.viewer` has all three) |

Key Vault's permission is per vault. A vault that refuses (no role, or a firewall that does
not admit the dashboard) is named on the card as **Partly listed**, and the other vaults are
still shown. Only when every vault refuses is the card **Not permitted**. The data-plane
token is sent only to a `*.vault.azure.net` host (or a sovereign cloud's Key Vault domain)
that ARM itself returned.

Each row is the secret's name and region, its risk, how long its value has gone unchanged,
whether rotation is on (and every how many days), when it was last read, when it was
created, and **managed**.

- **Unchanged** counts from the last rotation, else the last change, else creation, so a
  secret rotated last week is fresh however old it is.
- **Risk**, worst first: `unused` (nothing has read it in 90 days, or ever; a secret younger
  than 90 days is never called unused), `old` (unchanged for a year or more), `aging` (90
  days or more), `ok`, `disabled` (Key Vault's *enabled* is off, or a GCP secret has no
  enabled version) and `deleting` (scheduled for deletion, so no longer live).
- **Only AWS reports last access**, to the day. Key Vault and Secret Manager do not, so their
  rows have no `unused` and read **Not reported**: they are judged on age alone.
- **Rotation.** Key Vault has no rotation setting for secrets (only for keys), so its rows
  read `—`. A GCP rotation schedule only publishes a notification for something else to act
  on; it is shown as **On**, but does not itself change the value.
- **Unchanged** on GCP counts from the newest enabled version; on Key Vault from the
  secret's *updated* time, which also moves when only its attributes or tags change.
- **Managed** means the secret carries the dashboard's own tag, or one of the dashboard's
  credential settings holds a reference to it (`aws_sm://`, `azure_kv://` or `gcp_sm://`).
  The match is by name, and for Key Vault by vault too. References are read from the
  settings on each request, never resolved, so no value is fetched to make the match.
- **Anyone can read** is read from each secret's own policy: `Yes` when an AWS resource
  policy allows `GetSecretValue` to `*` with no condition, or a GCP secret grants
  `allUsers` or `allAuthenticatedUsers` a role that reads the value; **Check by hand** for
  the same with a condition, a custom role, or an AWS `NotPrincipal`. `—` means the policy
  was not read: Key Vault has no such policy (access is by role or access policy on the
  vault), the read was refused, or the listing passed the 200-policy limit, which the card
  says.
- At most 1,000 secrets per store are read; past that the card says the listing was capped.

### Findings

Each store's card leads with what is worth acting on, counting live secrets only (not
`disabled` or `deleting` ones), with up to five names each:

| Finding | Counts |
|---|---|
| Value unchanged for a year or more | **Unchanged** of 365 days or more |
| Rotation is off | AWS and GCP secrets with no rotation schedule (Key Vault has no setting, so it is never counted) |
| Readable by anyone | **Anyone can read** is `Yes` |
| Open to anyone under a condition: check by hand | **Anyone can read** is `Check by hand` |

A secret the dashboard uses is still counted: it is still worth rotating.

## What it does not do

- No onboarding into Password Safe. That needs a platform that can verify and rotate the
  key, and none is confirmed in the tenants this targets.
- No persona card tells this story yet; the design waits for a real run. See
  [the design note](../design/cloud-identity-discovery.md).
- It does not read a secret's value, rotate it, or change its resource policy.
- **Unverified:** the Graph, IAM, Secrets Manager, Key Vault and Secret Manager calls follow the providers' documentation and are tested
  on sample data only. Nothing has run against a real account, and the page has not been
  checked in a browser.
