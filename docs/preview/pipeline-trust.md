# CI/CD workload identity (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to see which GitHub Actions and GitLab pipelines can sign in to your AWS, Azure or GCP account with no stored key, and whether any trust lets in more pipelines than it should.

**Preview.** Off by default (`pipeline_trust_enabled`). Turn it on under Settings → Preview
features → *CI/CD workload identity*. Administrators then get **CI/CD trust** in the Preview
menu, at `/pipeline-trust`. With the flag off, the page and its route answer 404.

A GitHub Actions or GitLab job can sign in to a cloud without a stored key. The platform gives
the job a signed OIDC token, and the cloud swaps it for a short-lived credential if a trust it
holds accepts the token. Which jobs get in is decided by the trust's condition on the token's
`sub` (subject) claim. A condition that is wider than intended is easy to write and hard to
spot: `repo:my-org/*` lets in every repository in the organisation, and a role with no `sub`
condition lets in any repository on github.com.

This page lists those trusts and how wide each one is. It is read-only: nothing on the page,
or behind it, changes a trust policy.

## What it lists

| Card | Lists | The dashboard's identity needs |
|---|---|---|
| AWS: IAM roles | Roles whose trust policy lets a GitHub Actions or GitLab OIDC provider call `sts:AssumeRoleWithWebIdentity` | `iam:ListOpenIDConnectProviders`, `iam:GetOpenIDConnectProvider`, `iam:ListRoles` (`iam:ListRoleTags` is optional) |
| Azure: app registrations | Federated identity credentials on every app registration | Microsoft Graph `Application.Read.All`, an **application** permission with admin consent |
| Azure: managed identities | Federated identity credentials on every user-assigned managed identity in the configured subscription (`azure_subscription_id`) | `Microsoft.ManagedIdentity/userAssignedIdentities/read` and `.../federatedIdentityCredentials/read` (Reader has both) |
| GCP: workload identity pools | Every pool provider in the configured project (`gcp_project_id`), and every service account there that a pool principal can impersonate | `iam.workloadIdentityPools.list`, `iam.workloadIdentityPoolProviders.list`, `iam.serviceAccounts.list`, `iam.serviceAccounts.getIamPolicy` (`roles/iam.securityReviewer` has them) |

The recognised issuers are `token.actions.githubusercontent.com` (including GitHub Enterprise
Cloud's `token.actions.githubusercontent.com/<enterprise>`) and `gitlab.com`. Any other
issuer, such as an EKS or AKS cluster, Terraform Cloud, a GitHub Enterprise Server or a
self-managed GitLab, is named under its card as *not judged*, so its absence from the table
is never read as "no trusts".

Like [Cloud credentials](../clouds/cloud-credentials.md), each card shows one of three states:
**listed**, **no permission** (the message names what to grant) and **error**. A refusal is
never shown as an empty list.

## Reading a row

Each row is one identity and one trust: the identity (a role, an app registration, a managed
identity, a pool provider or a service account), the platform and issuer, how wide the trust
is, the subject patterns or conditions it accepts and whether the dashboard made it.

| Who can sign in | Means | Example `sub` condition |
|---|---|---|
| **Any repository** | Any pipeline on the platform, in anyone's account | none, `*`, `repo:*`, `repo:my-org*` |
| **Whole organisation** | Any repository of one organisation or GitLab group | `repo:my-org/*`, `project_path:my-group/*` |
| **Any branch** | Any branch, tag, pull request or environment of one repository | `repo:my-org/app:*` |
| **Judge by hand** | A customised subject, or a trust that checks other claims but not `sub` | `repository_owner_id:123…` |
| **One branch or environment** | Exactly the pipelines named | `repo:my-org/app:ref:refs/heads/main`, `repo:my-org/app:environment:prod` |

How it decides:
- **Where the first wildcard falls.** Under `StringLike`, `*` and `?` are wildcards. A wildcard
  in the owner name accepts any owner; one later in the repository path accepts any repository
  of that owner; one after the path accepts any ref of that one repository. Under
  `StringEquals` they are ordinary characters, so the value matches one subject.
- **The widest statement wins.** IAM admits a token if any statement allows it, so a role with
  one narrow and one wide statement is wide.
- **Only `sub` is judged.** A condition on another claim, such as `repository_owner` or
  `job_workflow_ref`, may narrow the trust. The row lists those claims under *Also checks*,
  and a trust that checks other claims but not `sub` reads *Judge by hand*, not *Any
  repository*.
- **Excluding conditions are ignored.** `StringNotLike`, `StringNotEquals` and `Null` remove
  pipelines and never add any, so they cannot make a trust narrower than its positive
  conditions.
- **Audience.** AWS checks the token's audience against the provider's client ID list, so the
  role's own `aud` condition is not needed for safety and is not judged.
- **Managed** means the identity carries this dashboard's own tag. Pool providers and service
  accounts have no tags, so on GCP it always reads *No*.

### Azure

A federated identity credential names one issuer and one **exact** subject: Entra ID has no
wildcard there, so an ordinary credential is *One branch or environment* (or *Judge by hand*
for a customised subject) by construction. The card is mainly an inventory. A *flexible*
federated credential replaces the subject with a claims-matching expression; the simple form
`claims['sub'] matches '<pattern>'` is judged like an AWS `StringLike`, and any other
expression reads *Judge by hand*.

### GCP

A token must pass two gates, and the card shows both:
- **The pool provider's attribute condition** decides who gets a federated token at all. A
  provider row is judged from it: no condition is *Any repository*; `assertion.repository_owner
  == 'my-org'` is *Whole organisation*; `assertion.repository == 'my-org/app'` is *Any branch*;
  that plus `assertion.ref` or `assertion.environment` is *One branch or environment*. Only
  conditions joined by `&&` of `assertion.<claim> == '<value>'` are read; `||`, `startsWith`
  and other functions read *Judge by hand*.
- **The service account's IAM policy** decides who can act as it. A service account row lists
  the pool members granted `roles/iam.workloadIdentityUser` or
  `roles/iam.serviceAccountTokenCreator`, and is the narrower of the two gates:
  `principalSet://…/<pool>/*` is bounded by the provider's condition, and
  `principalSet://…/<pool>/attribute.repository/my-org/app` is at most *Any branch*. An
  attribute is read through the provider's attribute mapping, so one mapped from anything but
  a plain `assertion.<claim>` reads *Judge by hand*.

Only impersonation of service accounts in the configured project is read. A pool principal
granted a role directly on a resource, with no service account between, is not listed.
Disabled providers are left out: they admit nothing.

Results are cached for 60 seconds per card. At most 2,000 AWS roles, 500 app registrations,
500 managed identities and 200 GCP service accounts are read; past that the card says the
listing was capped. The app registration and managed identity cards cost one call per
identity.

## What it does not do

- It does not change, narrow or delete a trust. Creating a narrow trust is a later slice,
  behind its own opt-in.
- It does not read what a role can do once assumed, only who can assume it.
- **Unverified:** the AWS, Microsoft Graph, ARM and GCP IAM calls and response shapes follow
  the providers' documentation and are tested on sample data only. Nothing has run against a
  real account.
