# AWS privileged access (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to see which IAM roles in the dashboard's AWS account grant admin, who each role's trust policy lets assume it and whether MFA is required, and which IAM users hold admin all the time.

**Preview.** Off by default (`aws_privileged_access_enabled`). Turn it on under Settings →
Preview features → *AWS privileged access*. Administrators then get **Privileged access** in
the Preview menu, at `/privileged-access`, with an **AWS** section. The page also carries the
[Entra privileged access](entra-governance.md) and [GCP privileged access](gcp-privileged-access.md)
sections when their flags are on. With all three off, the page answers 404, and with this one
off, its route does. The page itself is gated on `privileged_access_enabled`, which is not a
toggle of its own: it is on when any section's flag is.

It reads the **dashboard's own AWS account**, with the dashboard's AWS identity. Nothing on
the page, or behind it, changes a role, a policy or a user.

## The summary at the top

Above the sections, one cell per section that is on. Each links to its section and shows:

- its **high-severity findings**, or **Not read** with the reason;
- how many of its findings were **not checked**;
- with [Entitle requestable access](entitle-requestable.md) on and read, how many of its
  **standing admins** Insights rates risky, matched by email as the
  [risk badges](entitle-requestable.md#on-the-other-sections-rows) are.

*Standing* is each section's own rule:

| Section | Standing admins |
|---|---|
| Entra ID | Permanent, privileged assignments that are not an activation and not Entitle's: the ones the permanent-privilege finding counts |
| AWS | Users with admin that Entitle did not grant |
| GCP | Members the section marks standing |
| Entitle | None: its grants are requested or by policy |

The strip reads nothing of its own; each section fills its cell once it has read. Each Entra
directory has its own cell.

## AWS has no PIM: what this shows instead

| Entra PIM | AWS | Shown here as |
|---|---|---|
| A permanent active assignment | An IAM user with an admin policy on it, or on a group it is in | **IAM users holding admin** |
| An eligible assignment, activated when needed | An admin role someone can assume (`sts:AssumeRole`) | **Admin-equivalent roles**, with who can assume each |
| Activation requires MFA | A trust policy condition on `aws:MultiFactorAuthPresent` or `aws:MultiFactorAuthAge` | *MFA required* or *no MFA condition* on each principal |

Permission sets assigned through IAM Identity Center are on the
[IAM Identity Center](identity-center.md) page, and roles that GitHub Actions or GitLab
pipelines sign in to are on [CI/CD workload identity](pipeline-trust.md). A pipeline role
that is also admin is listed here too, with a link there.

If Entitle grants AWS access, the roles it can grant are under **Requestable through
Entitle**, and an admin IAM user whose admin Entitle granted is labelled **via Entitle** here
and not counted ([Entitle requestable access](entitle-requestable.md#labels-on-the-other-sections)).

## What it lists

- **Admin-equivalent roles.** A role is admin-equivalent when one of its policies is:
  - the AWS managed `AdministratorAccess` or `IAMFullAccess` (full IAM can grant itself
    anything);
  - a customer managed policy whose **default version** has an unconditional `Allow` of `*`
    or `iam:*` on resource `*`;
  - an inline policy with the same.

  For each: why it is admin, who its trust policy lets assume it, and when it was last used.
  Service-linked roles (path `/aws-service-role/`) are left out: no person can assume one.
- **Who can assume it**, from the role's trust policy, widest first:

  | Shown | Means |
  |---|---|
  | **Anyone** | Principal `*` |
  | **Another account** | An account id or ARN of an account other than this one |
  | **Check by hand** | `NotPrincipal`, or a principal type this does not judge |
  | **This account** | The account root, or a user or role in this account |
  | **A pipeline** | A GitHub Actions or gitlab.com OIDC provider |
  | **Federated sign-in** | Another OIDC provider, or SAML |
  | **An AWS service** | For example `ec2.amazonaws.com` |

  *Conditional* means the statement has a condition besides MFA, such as an external id or
  an organisation id: read the trust policy to see how far it narrows.
- **IAM users holding admin**, through a policy on the user or on a group.
- **Can grant themselves admin.** Users and roles that are not admin-equivalent, but whose
  inline or customer managed policies have an unconditional `Allow`, on every IAM resource
  (`*`, or every user, group, role or policy in an account), of an action that raises their
  own rights. Wildcards such as `iam:Put*` or `iam:Attach*` count:

  | Action | What it allows |
  |---|---|
  | `iam:AttachUserPolicy`, `iam:AttachGroupPolicy`, `iam:AttachRolePolicy` | Attach any managed policy, AdministratorAccess included |
  | `iam:PutUserPolicy`, `iam:PutGroupPolicy`, `iam:PutRolePolicy` | Write an inline policy allowing anything |
  | `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion` | Rewrite a policy it holds, or roll it back to a wider version |
  | `iam:AddUserToGroup` | Join a group that holds admin |
  | `iam:UpdateAssumeRolePolicy` | Let itself assume an admin role |
  | `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile` | Sign in as another user, an admin included |

  **Or through `iam:PassRole`:** allowed to pass an admin role (by `*` or a pattern its ARN
  matches) and to launch something that runs as that role, where the role's trust policy
  lets that service assume it. The identity then runs its own code as admin:

  | Launch action | Service the admin role must trust |
  |---|---|
  | `lambda:CreateFunction` | `lambda.amazonaws.com` |
  | `ec2:RunInstances` | `ec2.amazonaws.com` |
  | `ecs:RunTask` | `ecs-tasks.amazonaws.com` |
  | `cloudformation:CreateStack` | `cloudformation.amazonaws.com` |
  | `codebuild:CreateProject` | `codebuild.amazonaws.com` |
  | `glue:CreateDevEndpoint` | `glue.amazonaws.com` |
  | `sagemaker:CreateNotebookInstance` | `sagemaker.amazonaws.com` |

  The pass and the launch may come from different policies, or a group; both are named.
  Shown as, for example, `iam:passrole + lambda:createfunction`: *create a Lambda function
  that runs as admin role LambdaAdmin*.

  For each: the actions, the policy (and group) they come from, and, for a role, who can
  assume it. A statement scoped to named resources, such as `role/app-*` or the user's own
  ARN, or with any condition (including `iam:PassedToService`), is not counted.

## Findings

| Finding | Counted when | Severity |
|---|---|---|
| **IAM users holding admin all the time** | An IAM user is admin-equivalent, directly or through a group | High |
| **Users and roles that can grant themselves admin** | A user or role that is not admin can raise its own rights, as above | High |
| **Admin roles another AWS account, or anyone, can assume** | An admin role trusts another account or `*` | High |
| **Admin roles people in this account can assume without MFA** | An admin role trusts a principal in this account with no MFA condition | Medium |

If the read is refused, the section says **Not permitted** and which findings were not
checked. It never shows an empty account.

## Permissions

One read-only IAM permission on the dashboard's AWS identity:
`iam:GetAccountAuthorizationDetails`. The AWS managed `SecurityAudit` policy includes it. It
returns IAM configuration (roles, trust policies, users, groups and policy documents) and no
secret: no access key, password or secret value. It is one paged call in place of
`ListRoles`, `GetRole`, `ListAttachedRolePolicies`, `ListRolePolicies` / `GetRolePolicy`,
`ListAttachedUserPolicies`, `ListGroupsForUser` and the group and policy reads.

`sts:GetCallerIdentity`, which needs no permission, tells this account from others. If it
fails, every account principal reads as *another account*.

## Repair what it finds

The page never changes AWS. `scripts/posture/Repair-AwsPosture.ps1` does, from your own
machine. It needs PowerShell 7 and the AWS CLI v2, and works on any one account your AWS
profile reaches, not only the dashboard's.

1. **Report.** This changes nothing:

   ```powershell
   ./scripts/posture/Repair-AwsPosture.ps1 -ExpectedAccountId 111122223333 -AwsProfile demo
   ```

   It lists IAM users who hold admin or can grant themselves more access, active access keys
   90 days old or more, and roles that GitHub Actions can assume too broadly.
2. **Name what to change.** It prints the changes without making them:

   | Parameter | Does |
   |---|---|
   | `-DisableAccessKey KEYID` | Makes an access key inactive. You can make it active again |
   | `-DetachUserPolicy user:policy-arn` | Detaches a managed policy from a user |
   | `-GitHubRole role -GitHubSubject repo:acme/app:ref:refs/heads/main` | Narrows the role's trust to one repository and one branch, tag or environment. The old trust policy is saved to a file first |

3. **Add `-Apply`** to make them.

The old policy is saved in `posture-backups` in your home folder, or in `-BackupPath`. It names
real accounts, so keep it out of any repository.

Every run stops if the credentials are for an account other than `-ExpectedAccountId`. Changes
are refused in the organization's **management account** and to the user the script signs in
as. If any requested change is refused, none is made. Inline policies are reported, never
deleted.

Give it a separate identity rather than widening the dashboard's own. The permissions it needs
are listed at the top of the script. Config Management cannot run it: an AWS account is not
one of its targets.

## Risky users, from Entitle

With [Entitle requestable access](entitle-requestable.md) on too, a person Insights rates
risky is badged on their row. See
[On the other sections' rows](entitle-requestable.md#on-the-other-sections-rows).

## Limits

- **Can assume** is what the trust policy allows. A principal in the same account usually
  also needs its own policy to allow `sts:AssumeRole`; that half is not evaluated.
- Permission boundaries, SCPs and session policies are not applied: this lists what the
  policies grant, not what AWS would allow after them. A conditional `Allow *` is not
  counted as admin.
- **Can grant themselves admin** reads inline and customer managed policies only: AWS
  managed policy documents are not in the read. Of the paths through another service, only
  `iam:PassRole` with the launch actions above is judged; others (an existing Lambda's code
  updated, an SSM command on an instance with an admin profile, and so on) are not, and
  Insights' escalation paths cover those where it is on. A role passed to EC2 also needs an
  instance profile holding it; that is not checked.
- Only the dashboard's own account. Other accounts in the organisation are not read.
- At most 50 pages. A larger account says the read was capped.
- Results are cached for two minutes.
