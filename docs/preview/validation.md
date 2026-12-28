# Trying the identity previews against a real account

> **Audience:** operator · **Profile:** `both` · **Read this when:** you have a real tenant, account or project to hand and want to check that an identity preview reads it correctly before relying on it, or before proposing it leaves preview.

Every preview on this page was built from the vendor's API reference and tested against fakes.
**None has read a real tenant, account or project yet.** This is the checklist for doing that
once per preview, so that what the page shows is compared with what the vendor's own console
shows. [HashiCorp Vault](vault.md) is not on it: its doc lists the checks that already ran
against a real server.

Each check is read-only unless it says otherwise. Use a test tenant or a non-production account
where you can. Nothing here asks for an identity that can read a secret's value.

## How to run a check

1. Turn the preview on under **Settings → Preview features** (or the setting named).
2. Grant the dashboard's identity **only** the permissions listed. A check that passes only
   with more is a finding in itself.
   For the Privileged access sections, `scripts/validation/Test-PrivilegedAccess.ps1`
   then shows in one run what each section could read and which permission each refusal
   needs. It makes the page's own read-only calls, with an administrator's personal
   access token (Settings → API Tokens), which it asks for, and exits 1 if anything was
   refused or failed:

   ```powershell
   ./scripts/validation/Test-PrivilegedAccess.ps1 -Url https://dashboard.example.com
   ```
3. Make the account say something known (the *Set up* line), so there is an answer to compare.
   For the AWS, GCP and Entra ID sections of Privileged access, the Terraform in
   [`terraform/validation`](../../terraform/validation/README.md) makes the test identities,
   and its `expect` output says what the page should show.
4. Open the page and compare it with the vendor's console.
5. Then take one permission away and reload. The page must say **Not permitted** (or *no
   permission*) and name what is missing. It must never show an empty list instead.
6. Write down the result (see [Recording a result](#recording-a-result)).

## Directories: Google Workspace and Keycloak

**Turn on:** *Directories*. **Doc:** [Identity providers](directories/identity-providers.md).

| | Google Workspace | Keycloak |
|---|---|---|
| Grant | Domain-wide delegation of `admin.directory.user.readonly` and `admin.directory.group.readonly`; the admin it acts as can read users and groups | The client's service account has `realm-management` `view-users` (and the `kc-admin-api` default scope on 26.8 or later) |
| Set up | Two users, a group holding one of them | Two users, a group holding one of them, in a non-master realm |
| Expect | Register the provider, **Test** passes, search finds both users, the group lists its one member | The same |
| Then writes | Delegate `admin.directory.group.member`, turn writes on, add and remove the second user | Assign `manage-users`, turn writes on, add and remove the second user |
| Broken if | Search misses a user the Admin console shows, or a refused scope reads as no results | The same, or **Test** passes on a client without `view-users` |

## CI/CD workload identity

**Turn on:** *CI/CD workload identity*, at `/pipeline-trust`. **Doc:** [CI/CD workload identity](pipeline-trust.md).

- **Grant:** the read permissions in the doc's *What it lists* table for each cloud you try.
- **Set up:** one GitHub Actions trust per cloud you have:
  - AWS: a role trusting `token.actions.githubusercontent.com`, one narrow (`repo:org/repo:ref:refs/heads/main`), one wide (`repo:org/*`);
  - Azure: a federated credential on an app registration;
  - GCP: a pool provider with an attribute condition, and a service account the pool can impersonate.
- **Expect:** each trust is listed with its repository and branch, the wide one is flagged, and the GCP service account is shown as reachable from the pool.
- **Then writes (opt-in, `pipeline_trust_writes_enabled`):** create one narrow trust per cloud from the page, confirm it in the console, then delete it there.
- **Broken if:** a trust the console shows is missing, the wide one is not flagged, or a created trust is wider than asked.

## IAM Identity Center

**Turn on:** *IAM Identity Center*, at `/identity-center`. **Doc:** [IAM Identity Center](identity-center.md).

- **Grant:** the actions in the doc's *Permissions* table, on the **management account** (or a delegated administrator).
- **Set up:** a permission set with `AdministratorAccess`, assigned to a group in one account, and one user in that group.
- **Expect:** the instance, the permission set flagged as admin, the assignment, and the user and group.
- **Then:** run the same from a **member** account. The page must say the instance is elsewhere and why, not show an empty list.
- **As a directory:** register *AWS IAM Identity Center* under Directories. Search finds the user by exact name, and adding a member is refused because it is read-only.
- **Broken if:** an assignment the console shows is missing, or the member-account case reads as empty.

## Cloud credentials: secrets

**Turn on:** *Discover cloud access keys* (Settings → Integrations), at `/identities`. **Doc:** [Cloud credentials → Secrets](../clouds/cloud-credentials.md#secrets).

- **Grant:** the metadata-only permissions in the doc's [least-privilege table](../clouds/cloud-credentials.md#least-privilege-no-access-to-any-value). On Azure that is **Key Vault Reader**, never *Key Vault Secrets User*.
- **Set up:** per cloud, one secret with rotation on, one without, and on AWS or GCP one whose policy lets `*` / `allUsers` read it. Point one dashboard setting at a secret by reference (`aws_sm://`, `azure_kv://` or `gcp_sm://`).
- **Expect:** every secret listed with its dates. Rotation shows on and off correctly. The public one is counted under *Readable by anyone*. The referenced one is marked **managed**.
- **Check the least privilege:** in the cloud's audit log (CloudTrail, Azure Activity log / Key Vault logs, GCP Data Access logs), the dashboard's identity made **no** `GetSecretValue`, `GET /secrets/{name}` or `versions:access` call.
- **Broken if:** any value-reading call appears in the log, or a refusal reads as an empty store.

## Privileged access: Entra ID

**Turn on:** *Entra privileged access* and *Directories*, at `/privileged-access`. **Doc:** [Entra privileged access](entra-governance.md).

- **Grant:** `RoleManagement.Read.Directory`, `Policy.Read.All` and `Application.Read.All` (application permissions, admin-consented) on the directory's app.
- **Set up:**
  - a user with a permanent Global Administrator assignment;
  - a user eligible for one role through PIM, who then activates it;
  - a break-glass account named as one;
  - one Conditional Access policy in report-only mode, and one enforced that excludes the break-glass account;
  - a throwaway app registration with `RoleManagement.ReadWrite.Directory` (application, admin-consented), and no credential on it.
- **Expect:**
  - the permanent assignment is counted under *Privileged roles held permanently*;
  - the activation shows as *Activated* with its end, and is not counted;
  - the break-glass account is not counted there, and is listed under the exclusion card;
  - the report-only policy is counted;
  - the throwaway app is listed under *Graph permissions that can grant privilege* and counted under *Apps that can grant themselves any role*. Delete it afterwards.
- **Then:** in a tenant without Entra ID P2, the role section must say **Unlicensed**.
- **Broken if:** an assignment the Entra admin center shows is missing, or an activation is counted as permanent.

### With Entitle

- **Grant:** an Entitle API token belonging to an **administrator** (Entitle documents the permissions list as admin-only). Pin the directory to its Entitle integration under Directories.
- **Set up:** through Entitle's *Microsoft 365 admin center* integration, request and approve a privileged role for a user with no standing one.
- **Expect:**
  - the line under the directory names the integrations checked, **including** the Microsoft 365 admin center one;
  - the assignment shows **via Entitle** and is not counted as permanent;
  - after the grant ends, it is gone.
- **Write down** what Entitle returned as `account.euid` and `role.externalId` (the docs do not say).
- **Broken if:** the Microsoft 365 integration is not among those checked (its application name did not match), or the grant is still counted.

## Privileged access: the summary at the top

**Doc:** [The summary at the top](aws-privileged-access.md#the-summary-at-the-top).

- **Expect:** one cell per section that is on, and one per Entra directory. Each cell's high
  count is the number of red finding cards in its section; clicking it scrolls there.
- **Then:** with Entitle on and a risky user holding standing admin in Entra or GCP, that
  cell counts them. Turn Entitle's token off: the risky lines disappear, the rest stays.
- **Broken if:** a section that failed to read shows *No high-severity findings*.

## Privileged access: Entitle

**Turn on:** *Entitle requestable access*, at `/privileged-access`. **Doc:** [Entitle requestable access](entitle-requestable.md).

- **Grant:** an Entitle API token belonging to an **administrator**.
- **Set up:** in Entitle, with an AWS, an Azure and a GCP integration:
  - a privileged role on each, requestable through a workflow with an approver;
  - one privileged role through a workflow **named** "Auto-approve";
  - a policy granting a privileged role to a test group.
- **Expect:**
  - the three integrations named on their cloud, and no other kind of integration read;
  - each role with its workflow (its own, or *from the integration*);
  - the auto-approve role counted under its card, and the policy under its own card with the
    group named.
- **Then, AWS and GCP labels:** request and approve, through Entitle, a privileged GCP role for
  a user with none, and AWS admin for an IAM user. Reload.
  - GCP: the grant shows **via Entitle**, and is not counted as standing. Write down whether
    the binding also has a time condition, and its exact form.
  - AWS: write down **what Entitle created**: an IAM user policy, a group membership, a role
    or an IAM Identity Center assignment. Only the first two can be labelled on this section.
  - Both sections' Entitle line counts the grant, and *Held now* goes up by one.
- **Then, risky users:** with Entitle's Insights integration on, find a user Entitle shows as
  *Risky* in Pathfinder, and grant them a privileged role through Entitle. Expect them under
  **Risky users (from Insights)** with the same risk and sensitivity Entitle shows, the role
  listed, and the *Risky users holding privileged access* card counting them. Write down
  whether `risk` and `sensitivity` came back on `GET /public/v1/users` with an API token, or
  only through Pathfinder.
  - The same user is badged **Risky** on their Entra role row (matched by UPN or mail) and
    their GCP `user:` member row. Include a guest with an admin role: matched by mail. Write down any risky user with a row who is not
    badged, and what that row shows instead of their Entitle email.
- **Then, policy reach:** register the Entra directory the policy's test group lives in
  (Settings → Directories), with a nested group inside the test group. Reload. Expect the
  group shown as **N people (that directory)**, N counting the nested group's users. Write
  down whether Entitle's group name matches the Entra display name exactly; if it does not,
  the page says *not in a registered directory*.
  - With Okta or Google Workspace synced into Entitle: register that directory too, and
    expect its group counted under its name. For Google, put a nested group inside the test
    group: its users are counted. Write down whether Entitle's name for a Google group is
    its name or its email; only the name is matched.
- **Then:** revoke the token's admin rights. The section says **Not read**, not empty, and the
  AWS and GCP sections say Entitle was not checked.
- **Broken if:** an integration is missing because its application name did not match (write
  down the name Entitle returned), or a grant Entitle made is still counted.

## Privileged access: AWS

**Turn on:** *AWS privileged access*, at `/privileged-access`. **Doc:** [AWS privileged access](aws-privileged-access.md).

- **Grant:** `iam:GetAccountAuthorizationDetails` (or the `SecurityAudit` managed policy).
- **Set up:**
  - an IAM user with `AdministratorAccess`, and one that gets `IAMFullAccess` through a group;
  - an admin role trusting the account root with no MFA condition, and one requiring MFA;
  - an admin role trusting another account with an external id;
  - a role with a conditional `Allow *`.
- **Expect:**
  - both users under *IAM users holding admin*, the group one saying *through group*;
  - the no-MFA role under *without MFA*, and the MFA one not;
  - the cross-account role under *another account*, marked conditional;
  - the conditional `Allow *` role not listed;
  - service-linked roles absent.
- **Then, can grant themselves admin:** give a test user an inline policy allowing
  `iam:PutUserPolicy` on `*`, and a test role a customer managed policy allowing `iam:Attach*`
  on `*`. Expect both under *Can grant themselves admin* with the action and policy, and the
  *Users and roles that can grant themselves admin* card counting them. Scope one to
  `arn:aws:iam::<account>:role/app-*`: it drops off.
  - Then give a test user `iam:PassRole` on `*` and `lambda:CreateFunction`, with an admin
    role trusting `lambda.amazonaws.com`. Expect the user listed with
    `iam:passrole + lambda:createfunction` naming that role. Add an `iam:PassedToService`
    condition to the pass: it drops off.
- **Broken if:** a role or user the IAM console shows as admin is missing, or the account id is wrong (the page then calls this account's own principals *another account*).

## Privileged access: GCP

**Turn on:** *GCP privileged access*, at `/privileged-access`. **Doc:** [GCP privileged access](gcp-privileged-access.md).

- **Grant:** `roles/iam.securityReviewer` on the project (`gcp_project_id`). For the
  entitlements, also `roles/privilegedaccessmanager.viewer`.
- **Set up:**
  - a user with Owner on the project, and a group with Editor;
  - a service account with Owner, one user-managed key, and Token Creator for a group;
  - `allUsers` given Service Account User on that account. Use a test project, and remove it
    straight after;
  - the Compute Engine default service account left with Editor (it has it when the API is
    first enabled);
  - Privileged Access Manager enabled, and one entitlement for Project IAM Admin with an
    approver.
- **Expect:**
  - the user and the group listed as *Standing*, and counted under *People and groups holding
    admin*;
  - the admin service account listed with the group and `allUsers` as able to act as it,
    `1 downloaded` key, and counted under both service-account cards;
  - the default account marked *default* and counted;
  - the entitlement listed with its role, who may request it, its longest grant and
    *Approval: Required*.
- **Then, the load-bearing check:** request the entitlement and have it approved. Reload. The
  grant must appear under *Privileged roles on the project* **with its end time**, and not be
  counted as standing. In the console, write down the binding's condition **exactly**: the
  page assumes it is `request.time < timestamp("…")`.
- **Then:** disable the Privileged Access Manager API. The entitlements part must say it is
  not enabled, not *Not permitted* and not empty.
- **Then, can grant themselves admin:** give a test user Role Administrator on the project,
  and a test group a custom role with `resourcemanager.projects.setIamPolicy`. Expect both
  under *Can grant themselves admin*, the custom role's permission named. With the admin
  service account above, the Token Creator group is listed too, and so is a user with a
  custom role carrying `iam.serviceAccounts.actAs`.
- **Broken if:** a binding the console shows is missing; a PAM grant is counted as standing
  (its condition is in another form); or a group that the console shows can impersonate the
  account is missing.

## Insights on Privileged access

**Turn on:** *Insights on Privileged access*, with at least one of the Entra, AWS or GCP sections. **Doc:** [Insights on Privileged access](insights-privileged.md).

- **Grant:** Insights configured, with the `insights_ai` feature on the site for Explain.
- **Set up:** in the AWS account, an IAM user with `iam:UpdateAssumeRolePolicy` on an admin
  role, and no trust in that role. Wait for Insights to scan.
- **Expect:**
  - the section's Insights line: most rows matched by name, and the rest listed;
  - the admin role shows *Insights: N · escalation*, and opening it lists a path from that
    user, with a step naming the permission.
- **Also set up:** a second admin role that no IAM user is listed for, which the same IAM
  user can reach through `iam:PassRole`. Expect it under **Escalation paths into admin
  (from Insights)** on the AWS section, not as a badge.
- **Then:** press **Explain**. The explanation appears under the path. Press it again after
  a reload: it says *saved earlier* (no budget spent).
- **Write down**, for one node of each cloud, the `properties` keys Insights returns
  (`GET /v1/nodes/{id}`): which holds the ARN, the GCP member and the Entra object id.
  That lets rows match by id instead of by name.
- **With Entitle requestable access on too:** offer `AdministratorAccess` on the same
  account through Entitle, with an approval workflow. Expect **Standing paths into admin
  that Entitle could make just-in-time** on the AWS section, with the role listed and the
  paths from both cards counted. Then grant the IAM user that role through Entitle: its row
  turns *via Entitle*, and its paths leave the count.
- **Then:** turn off the site's `insights_ai`. Explain says why, and the paths still show.
- **Broken if:** a row Insights has under the same name is *not found* (write down both
  names), or its cloud's provider is not found (write down the ids `/v1/node-providers`
  returns).

## BeyondTrust products on the platform identity

Not a preview, but the same kind of check: which BeyondTrust products accept the
dashboard's workload identity on a real Pathfinder site. The steps and the table to fill
in are in [Which products accept it](../beyondtrust/platform-identity.md#which-products-accept-it-still-to-check).

## Recording a result

One line per check, kept with the PR that changes the preview or in the issue tracker:

```text
<preview> | <date> | <vendor and version, region or edition> | pass / fail | <what differed>
```

Write down anything the vendor returned that the docs did not say: a field's real format, an
error code, a licence message. Those are what the next change needs.

## Taking a preview out of preview

A preview is a candidate to leave preview when:

- every check above for it passed on at least one real tenant, account or project;
- the permission refusals each named what was missing;
- what the vendor actually returned is written into its doc, replacing "follows the API
  reference" and the *unconfirmed* notes;
- nothing in its doc's *Limits* surprised the person who ran it.

Leaving preview is a separate change: it moves the flag out of `_PREVIEW_FLAGS`, and it is a
decision for the maintainers, not something this checklist makes.
