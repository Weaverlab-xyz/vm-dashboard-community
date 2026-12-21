# AWS IAM Identity Center (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to see who can sign in to which AWS account through IAM Identity Center, with which permission set, and which of those permission sets are administrator-equivalent.

**Preview.** Off by default (`identity_center_enabled`). Turn it on under Settings → Preview
features → *IAM Identity Center*. Administrators then get **IAM Identity Center** in the
Preview menu, at `/identity-center`. With the flag off, the page and its route answer 404.

IAM Identity Center (formerly AWS SSO) gives people in your directory access to AWS accounts.
An **account assignment** joins a user or a group to a **permission set** in one account, and
the permission set decides what they can do there. This page lists those, read-only: nothing on
it, or behind it, creates or changes an assignment.

## What it lists

- **Instances.** Normally one: the organisation's instance. An account instance is listed too.
- **Permission sets.** Name, description, session length, the AWS managed policies attached
  and how many accounts each is provisioned to. A set carrying `AdministratorAccess` or
  `IAMFullAccess` is marked **Admin**.
- **Account assignments.** One row per account, permission set and user or group. *Admin only*
  narrows the table to administrator-equivalent assignments.
- **Users and groups** of the instance's identity store.

Inline policies, customer managed policy references and permission boundaries are not read,
so a set without an AWS managed admin policy can still grant more than **Admin** suggests.
Group membership is not expanded: a group assignment reads as the group.

## Where it reads from

Identity Center is **per organisation and per region**, and is administered from the
organisation's **management account** or a **delegated administrator** account. Asked from
another account, or in another region, AWS does not refuse: it answers with an empty list. So
the page never shows an empty list as "no Identity Center". When no instance is visible it
says why, from `organizations:DescribeOrganization` and `sts:GetCallerIdentity`:

| The page says | Means | Do |
|---|---|---|
| *Not visible from account X; administered from the management account (Y)* | The dashboard's AWS identity is in a member account | Point it at the management account, or register its account as the delegated administrator for Identity Center |
| *Not visible in region R from the management account* | Identity Center was enabled in another region | Set **Identity Center region** in Settings → *IAM Identity Center* |
| *Not part of an AWS organisation* | A standalone account with no account instance in this region | Check Identity Center is enabled, and in which region |
| *Could not tell which case this is* | `organizations:DescribeOrganization` was refused | Grant it, or check the two cases above by hand |

The region is **Identity Center region** when set, else the dashboard's `aws_region`.

## Permissions

The dashboard's AWS identity needs:

| For | Actions |
|---|---|
| The listing | `sso:ListInstances`, `sso:ListPermissionSets`, `sso:DescribePermissionSet`, `sso:ListManagedPoliciesInPermissionSet`, `sso:ListAccountsForProvisionedPermissionSet`, `sso:ListAccountAssignments` |
| Users and groups | `identitystore:ListUsers`, `identitystore:ListGroups` |
| Saying why nothing is visible (optional) | `organizations:DescribeOrganization`, `sts:GetCallerIdentity` |

A refused call is shown as **Not permitted**, naming the action, never as an empty list.

## Limits

The read is cached for two minutes. At most 5 instances, 200 permission sets per instance
and 2,000 users and 2,000 groups per identity store are read, and at most 1,000
(permission set, account) pairs are asked for their assignments; past any of these the page
says the read was capped. Assignments cost one call per permission set and account pair, so
a large organisation takes a while on the first load.

## What it does not do

- It does not create, change or delete an assignment, a permission set or a user.
- It does not expand group membership or read inline policies. To browse group
  membership, register the identity store under
  [Directories → Identity providers](directories/identity-providers.md#aws-iam-identity-center),
  where it is read-only.
- **Unverified:** the `sso-admin`, `identitystore` and `organizations` calls follow AWS's
  documentation and are tested against fakes. Nothing has run against a real organisation.
