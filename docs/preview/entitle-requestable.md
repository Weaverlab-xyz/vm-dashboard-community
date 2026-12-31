# Entitle requestable access (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you use Entitle for just-in-time access to AWS, Azure or GCP and want to see which privileged roles can be requested, who approves each, and what Entitle grants without a request.

**Preview.** Off by default (`entitle_privileged_enabled`). Turn it on under Settings →
Preview features → *Entitle requestable access*. Administrators then get **Privileged access**
in the Preview menu, at `/privileged-access`, with a **Requestable through Entitle** section
below the [Entra](entra-governance.md), [AWS](aws-privileged-access.md) and
[GCP](gcp-privileged-access.md) ones when theirs are on.

It reads Entitle's public API with the dashboard's Entitle connection (Settings →
Integrations → Entitle). Nothing on the page, or behind it, makes a request, approves one,
changes a policy or revokes a grant.

## Where it fits

| Entra PIM | Entitle | Shown here as |
|---|---|---|
| An eligible assignment | A requestable role, approved by a workflow | **Roles**, with the workflow |
| A permanent active assignment | A role an Entitle **policy** grants to a group, with no request | **Granted automatically, by policy** |
| An activated assignment | A grant Entitle made on request | **Held now**, and **via Entitle** on the cloud's own section |

## What it lists

- **Cloud integrations.** Each Entitle integration whose application is AWS, Azure (Entra or
  Microsoft 365) or GCP. Others, such as GitHub or a database, are not read.
- **Roles.** For each integration, its roles with their resource, whether they can be
  requested, the **workflow** that approves a request (the role's own, or else the
  integration's), and how many people hold each now. *Privileged only* is on by default.
  The table shows 50 roles a page (or 100, 150 or 200), and each column has its own filter:
  text for the role and for the resource or its integration, a list for the cloud and the
  workflow, and held or not held. Filters apply to the whole list, not only the page shown.
- **Granted automatically, by policy.** Each Entitle policy that grants a cloud role: the
  groups it grants to, the roles, and any bundles. Beside each group behind a privileged
  role: **how many people it reaches**, from the registered Entra directories (below).
- **Risky users (from Insights).** Each Entitle user whose Insights **risk** is 3 or 4
  (Entitle's *Risky*), with their **sensitivity** and the privileged cloud roles they hold
  through Entitle now. Those holding one come first.

## How many people a policy reaches

Entitle names a policy's groups, not their members. For each group behind a policy that
grants a privileged role, the page asks the registered directories (Settings → Directories)
for a group of that **name**: Entra ID first, then Okta, then Google Workspace. The first
directory that finds the group counts it, and its name is shown beside the count.

| Directory | How a group is counted | Nested groups |
|---|---|---|
| Entra ID | Graph `transitiveMembers/microsoft.graph.user/$count` | Counted through |
| Okta | The group's `usersCount` (`GET /api/v1/groups?expand=stats`) | Okta groups do not nest |
| Google Workspace | `members.list` with `includeDerivedMembership`, counting `USER` members | Counted through; past 2,000 members (10 pages), **at least** |

| Shown | Means |
|---|---|
| **12 people (Contoso)** | One group of that name in Contoso, reaching 12 users |
| **at least 2000 people (Workspace)** | A Google group larger than the 10 pages counted |
| **not in a registered directory** | No registered Entra ID, Okta or Google Workspace directory has a group of that name |
| **more than one group has this name** | Not counted: a name does not tell which |
| **not counted** | The directory answered without a count, the name has characters its search refuses, or the directory failed (named above the table) |

Once the counts are in, the **Privileged roles Entitle grants automatically, by policy**
card names each group's people too, widest grant first: "Prod AWS: Owner → big (40
people)". A grant whose groups were not counted goes last, since unknown is not small. If
the count fails, the card keeps its examples as read.

This is its own request, after the catalogue: a slow or refused directory never holds up
the section. It needs nothing beyond what browsing each directory already needs: Entra
`Group.Read.All` or `GroupMember.Read.All`; Okta `okta.groups.read` (or an API token's admin
role); Google Workspace's delegated group read scope. Up to 50 groups per directory are
counted. Other directory kinds (PingOne, Keycloak, IAM Identity Center) are not asked.

## Risky users

Entitle's `GET /public/v1/users` carries two ratings that Entitle takes from Identity
Security Insights, each 1 to 4, or empty for none or not assessed:

- **Risk**: the highest severity among the user's open Insights detections.
- **Sensitivity**: how privileged the user's access is, across all their accounts.

They are what Entitle shows as risk and sensitivity on its user nodes, and a feature of
its Insights integration: Entitle and Insights on the same Pathfinder organization, and a
feature flag Entitle turns on. If no user carries either rating, the part says so instead of
showing *no risky users*.

### On the other sections' rows

The same ratings mark people on the rest of the page. A row whose person Insights rates
risk 3 or 4 gets a **Risky · 3** or **Risky · 4** badge (4 in red), with the sensitivity on
hover:

| Section | Matched on |
|---|---|
| Entra ID, active and eligible roles | The user's UPN, or else their mail address |
| GCP, members | A `user:` member's email |
| AWS, users with admin | The IAM user's name, only when it is an email address |

Matching is by email, ignoring case. An Entra user whose UPN is not their address, a guest
(`alice_example.com#EXT#@tenant`) for one, is matched by their mail. One whose UPN and mail
both differ from Entitle's email is not matched, and most AWS IAM users have no email, so a row without a badge is not a
statement that the person is safe. Groups, roles, apps and service accounts are never
badged. With Entitle unread or unassessed, nothing is badged, and the Entitle section says
why. The page fetches Entitle once for the section and the badges.

A risky user's held roles come from the permissions already read for *Held now*, matched by
email, and count only roles Entitle granted (`jit` or `policy`). A grant Entitle reports
but did not make (`external`) is not listed. The page shows up to 50 risky users and reads
up to 5,000 users.

## Labels on the other sections

When Entitle is configured, the AWS and GCP sections also ask Entitle which grants it made
there, as the [Entra section does](entra-governance.md):

- **GCP.** A privileged project grant made by Entitle (same person by email, same role by id
  or title) shows **via Entitle**, ends *When the Entitle grant ends*, and is not counted as
  standing.
- **AWS.** An admin IAM user whose admin Entitle granted (same user, and a role named as one
  of the user's groups or admin policies) shows **via Entitle** and is not counted. The match
  is narrow on purpose: an unmatched user stays a finding.

Each section says how many it labelled, or why Entitle was not checked. An unchecked Entitle
leaves the counts as they were.

## Beside Insights' paths

With [Insights on Privileged access](insights-privileged.md) on too, each cloud section
shows which of Insights' standing paths into admin a role listed here could replace. See
[Paths Entitle could make just-in-time](insights-privileged.md#paths-entitle-could-make-just-in-time).

## Findings

| Finding | Counted when | Severity |
|---|---|---|
| **Privileged roles that can be requested with an auto-approving workflow** | A privileged, requestable role's workflow is named as auto-approving | High |
| **Privileged roles Entitle grants automatically, by policy** | A policy grants a privileged cloud role | High |
| **Risky users holding privileged access through Entitle** | A user Insights rates risk 3 or 4 holds a privileged cloud role that Entitle granted | High |
| **Privileged roles that can be requested** | A privileged role can be requested | Info |

If the policies or the users are not read, their card is listed as **not checked**, and the
rest stays.

## Two judgements by name

Entitle's API does not say which roles are privileged, and does not return a workflow's
steps. So:

- **Privileged** means the role's external id is a known admin role (AWS
  `AdministratorAccess` or `IAMFullAccess`; GCP Owner, Editor, Project IAM Admin or Security
  Admin; Entra Global Administrator or Privileged Role Administrator), or its name contains
  *admin*, *owner*, *superuser* or *root*, or is *Editor*.
- **Auto-approving** means the workflow's name says *auto-approve*, *no approval*,
  *automatic* or *self-approve*.

Every name is on the page, so a person can judge both. A workflow that auto-approves under
another name is not caught: check it in Entitle.

## Permissions

An Entitle API token belonging to an **administrator**: Entitle documents the integrations,
roles, permissions and policies lists as admin-only. The users list is read with the same
token. All calls are `GET`.

## Limits

- Who may **request** a role is not shown: the roles list names the workflow, not who is
  eligible.
- A policy's reach is matched by group **name**. Entitle's directory groups list
  (`GET /public/v1/directoryGroups`) has an email and an origin but no directory's own
  group id, so a group renamed after Entitle synced it is not found. Two directories with a
  group of the same name: the first asked (Entra ID, then Okta, then Google) counts it.
- Up to 2,000 roles per integration and 50 policies are read; a larger tenant says the lists
  were capped.
- Nothing has run against a real Entitle tenant. The calls follow Entitle's API reference and
  are tested against fakes; how Entitle's AWS and GCP grants appear in the cloud is checked in
  the [validation checklist](validation.md#privileged-access-entitle).
- Results are cached for five minutes; the labels on AWS and GCP for two.
