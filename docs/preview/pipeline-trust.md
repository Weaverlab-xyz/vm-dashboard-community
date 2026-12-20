# CI/CD workload identity (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to see which GitHub Actions and GitLab pipelines can sign in to your AWS account with no stored key, and whether any trust lets in more pipelines than it should.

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

**AWS only, for now.** Azure federated credentials and GCP workload identity pools come next.

| Cloud | Lists | The dashboard's identity needs |
|---|---|---|
| AWS | IAM roles whose trust policy lets a GitHub Actions or GitLab OIDC provider call `sts:AssumeRoleWithWebIdentity` | `iam:ListOpenIDConnectProviders`, `iam:GetOpenIDConnectProvider`, `iam:ListRoles` (`iam:ListRoleTags` is optional) |

The recognised issuers are `token.actions.githubusercontent.com` (including GitHub Enterprise
Cloud's `token.actions.githubusercontent.com/<enterprise>`) and `gitlab.com`. Any other OIDC
provider in the account, such as an EKS cluster's, a GitHub Enterprise Server or a
self-managed GitLab, is named under the table as *not judged*, so its absence from the table
is never read as "no trusts".

Like [Cloud credentials](../clouds/cloud-credentials.md), the card shows one of three states:
**listed**, **no permission** (the message names what to grant) and **error**. A refusal is
never shown as an empty list.

## Reading a row

Each row is one role and one provider: the role's ARN, the platform and issuer, how wide the
trust is, the subject patterns it accepts and whether the dashboard made it.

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
- **Managed** means the role carries this dashboard's own tag.

Results are cached for 60 seconds. At most 2,000 roles are read; past that the card says the
listing was capped.

## What it does not do

- It does not change, narrow or delete a trust. Creating a narrow trust is a later slice,
  behind its own opt-in.
- It does not read what a role can do once assumed, only who can assume it.
- **Unverified:** the IAM calls and trust policy shapes follow AWS's documentation and are
  tested on sample data only. Nothing has run against a real account.
