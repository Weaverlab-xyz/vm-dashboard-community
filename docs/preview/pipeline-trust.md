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

This page lists those trusts and how wide each one is. Discovery is read-only: nothing on the
page, or behind it, changes a trust policy that already exists. A second, separate opt-in lets
administrators create a narrow trust for one pipeline: an
[AWS role](#creating-a-narrow-aws-role), an
[Azure federated credential](#creating-a-narrow-trust-on-azure) or a
[GCP pool provider and grant](#creating-a-narrow-trust-on-gcp).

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

## Creating a narrow AWS role

**Off by default** (`pipeline_trust_writes_enabled`), separately from the page itself. Turn it
on under Settings → *CI/CD workload identity*. The section *Narrow trusts built here* then
shows a **Create a trust** form; pick the cloud first. The rules in this section about the
repository, the branch or environment, the auto-delete timer and running as a background job
hold for all three clouds.

A role built here trusts **one repository and one branch**, or one repository and one GitHub
environment, and nothing wider. It holds the one managed policy you name. The form asks for:

| Field | Accepts |
|---|---|
| Platform | GitHub Actions or GitLab (gitlab.com) |
| Repository | `owner/name` on GitHub; `group/project` or `group/subgroup/project` on GitLab |
| Branch or environment | A branch name, such as `main` or `release/2.1`; or, on GitHub only, an environment name, such as `prod` |
| Policy ARN | A managed policy ARN, such as `arn:aws:iam::aws:policy/ReadOnlyAccess` or one of your own |

The trust policy matches the subject with `StringEquals`, so no character in it is a wildcard:

```json
{"Version": "2012-10-17", "Statement": [{
  "Effect": "Allow",
  "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
  "Action": "sts:AssumeRoleWithWebIdentity",
  "Condition": {"StringEquals": {
    "token.actions.githubusercontent.com:sub": "repo:my-org/app:ref:refs/heads/main",
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}}]}
```

A GitLab role's subject is `project_path:group/project:ref_type:branch:ref:main` and its
audience is `https://gitlab.com`. The role's maximum session is one hour. The workflow then
assumes the role ARN the table shows, for example with `aws-actions/configure-aws-credentials`
and `role-to-assume`.

What it refuses, before anything is sent to AWS:
- A wildcard (`*`, `?`), `..` or a trailing `/` anywhere in the repository or branch, or a
  repository that is not exactly `owner/name` (on GitLab, at least `group/project`).
- `AdministratorAccess` and `IAMFullAccess`: a pipeline that can rewrite IAM can grant itself
  anything, which defeats a narrow trust.
- Creating anything when this instance would stamp no auto-delete timer. The role is an
  inventory resource (kind *CI/CD Pipeline Role*) and the
  [auto-delete reaper](../profiles/pov/lifecycle.md#the-auto-delete-timer) deletes it when it
  expires, so `resource_expiry_enabled` must be on with a non-zero
  `resource_expiry_default_hours`.

And in AWS:
- **It never creates or changes the OIDC provider.** Every role in the account shares it, so
  the role is refused if the account has no provider for the issuer, or the provider does not
  list the audience (`sts.amazonaws.com` for GitHub, `https://gitlab.com` for GitLab). Create
  or fix it once in IAM (Identity providers).
- **It never adopts.** The role is named `ci-<repository>-<id>`. If a role of that name
  already exists, the job fails and leaves it alone.
- **It checks its own work.** The finished trust policy must read *One branch or environment*
  to the same test the discovery card uses, or nothing is created.
- If attaching the policy fails, the half-built role is deleted.

Every role carries the dashboard's `managed-by` tag and a `dashboard-pipeline-role` tag naming
its row. **Delete** (and the reaper) removes only a role carrying that row's tag: a role of
the same name without it is left alone. Deleting detaches its policies, deletes inline
policies and removes it from instance profiles first. Delete stays available with creation
turned off, so turning it off strands nothing.

Create and delete run as background jobs (type `pipeline_role`) and show on the Jobs page.
A failed create leaves the row as *failed* with the reason, and Delete still works on it.

The dashboard's AWS identity needs, besides the read permissions above:

| For | Permissions |
|---|---|
| Create | `iam:CreateRole`, `iam:TagRole`, `iam:AttachRolePolicy`, `iam:DeleteRole` (to undo a failed attach) |
| Delete | `iam:ListRoleTags`, `iam:ListAttachedRolePolicies`, `iam:DetachRolePolicy`, `iam:ListRolePolicies`, `iam:DeleteRolePolicy`, `iam:ListInstanceProfilesForRole`, `iam:RemoveRoleFromInstanceProfile`, `iam:DeleteRole` |

To keep the dashboard from building roles that can do more than you intend, scope its
`iam:AttachRolePolicy` with an `iam:PolicyARN` condition and its `iam:CreateRole` to
`arn:aws:iam::<account>:role/ci-*`.

## Creating a narrow trust on Azure

Choose **Azure** and name an existing **user-assigned managed identity**: its resource group
and name, in the configured subscription (`azure_subscription_id`). The dashboard adds one
federated identity credential to it:

```json
{"properties": {
  "issuer": "https://token.actions.githubusercontent.com",
  "subject": "repo:my-org/app:ref:refs/heads/main",
  "audiences": ["api://AzureADTokenExchange"]}}
```

Entra ID matches the subject exactly, so the credential admits that one pipeline. GitLab's
issuer is `https://gitlab.com`. The pipeline then signs in as the identity, for example with
`azure/login` and the identity's client id, and **gets whatever the identity's role
assignments give it**. The dashboard does not create the identity or assign it a role, so
choose, or make, an identity that holds only what the job needs.

It refuses a missing identity and a credential of the same name (`ci-<repository>-<id>`),
and checks the credential reads *One branch or environment* to the discovery test first. An
identity takes at most 20 federated credentials, and Azure refuses two credential writes on
one identity at once; either comes back as the job's error.

**Delete** removes the credential only while it still holds this row's issuer and subject. A
credential has no tags, so that is the ownership check: one edited since is left alone. A
create that failed before the credential was written deletes nothing.

The dashboard's Azure identity needs
`Microsoft.ManagedIdentity/userAssignedIdentities/read`,
`.../federatedIdentityCredentials/read`, `.../write` and `.../delete` on the identity (Managed
Identity Contributor has them).

## Creating a narrow trust on GCP

Choose **GCP** and name an existing **workload identity pool** in the configured project
(`gcp_project_id`), by its id, and an existing user-managed **service account**. The dashboard
adds two things:

- **A provider in the pool**, id `ci-<repository>-<id>`, whose attribute condition pins the
  one subject and whose description carries this row's id:

  ```json
  {"attributeMapping": {"google.subject": "assertion.sub"},
   "attributeCondition": "assertion.sub == 'repo:my-org/app:ref:refs/heads/main'",
   "oidc": {"issuerUri": "https://token.actions.githubusercontent.com"}}
  ```

- **`roles/iam.workloadIdentityUser` on the service account** for that one principal,
  `principal://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/subject/<subject>`.

Both gates must read *One branch or environment* to the discovery test, or nothing is sent.
The pipeline then authenticates with `google-github-actions/auth`, naming the provider and
the service account, and gets what the service account holds.

It refuses a missing or disabled pool, a missing service account, a provider id that exists
(GCP also keeps a deleted provider's id for 30 days) and a grant that is already there: the
dashboard would otherwise remove a grant it did not add. If the grant fails, the new provider
is deleted. GCP caps `google.subject` at 127 bytes, so a longer subject is refused.

The grant names the pool's subject, which every provider in the pool maps the same way. Keep
the pool to providers you trust: one that let any issuer mint a token with that `sub` would
reach the service account too.

**Delete** removes this row's principal from the service account, keeping every other member
and role, then deletes the provider, but only if the provider's description carries this row's
id. A provider without it is left alone, and so is the grant. A provider already gone still
has the grant removed.

The dashboard's GCP identity needs `iam.workloadIdentityPools.get`,
`iam.workloadIdentityPoolProviders.create`, `.get` and `.delete` on the project
(`roles/iam.workloadIdentityPoolAdmin` has them), and `iam.serviceAccounts.getIamPolicy` and
`.setIamPolicy` on the service account.

## What it does not do

- It does not change, narrow or delete a trust it did not build.
- It does not create an Azure identity or role assignment, or a GCP pool or service account.
- It does not read what a role can do once assumed, only who can assume it.
- **Unverified:** the AWS, Microsoft Graph, ARM and GCP IAM calls and response shapes follow
  the providers' documentation and are tested on sample data and fake clients only. Nothing
  has run against a real account, including creating and deleting trusts.
