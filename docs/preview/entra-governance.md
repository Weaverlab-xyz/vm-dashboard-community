# Entra privileged access (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to see who holds an Entra ID directory role, who can activate one through Privileged Identity Management (PIM), and what each Conditional Access policy covers, for an Entra directory you have registered.

**Preview.** Off by default (`entra_governance_enabled`). Turn it on under Settings → Preview
features → *Entra privileged access*. Administrators then get **Privileged access** in the
Preview menu, at `/privileged-access`, with an **Entra ID** section. The page also carries the
[AWS privileged access](aws-privileged-access.md) section when that flag is on. The old address,
`/entra-governance`, redirects there. With both flags off, the page answers 404, and with this
one off, its routes do.

It reads each **Entra ID directory registered under Directories** (see
[Directories](directories.md)), with that directory's own Graph sign-in: its app
registration's client secret, or the dashboard's Azure identity. Register the directory
first. Nothing on this page, or behind it, changes a role or a policy: every Graph call is a
`GET`.

## What it lists

For each registered Entra directory, four sections:

- **Active role assignments.** Who holds a directory role now: the role (marked
  **privileged** when Entra classifies it so), the user, group or service principal, how
  they hold it (*Assigned* or *Activated* through PIM, directly or through a group), the
  scope (the tenant, or an administrative unit), and when it ends. **Permanent** means the
  assignment has no end date.
- **Eligible role assignments (PIM).** Who may activate a role through PIM, with the same
  columns.
- **Conditional Access policies.** Each policy's name, state (**On**, **Report-only** or
  **Off**), the users and apps it includes and excludes, its other conditions (client apps,
  platforms, locations, risk levels), and what it requires (MFA, a compliant device, an
  authentication strength, a block) and any session controls.

- **Graph permissions that can grant privilege.** Each app or service principal that holds
  one of the Microsoft Graph *application* permissions below, with what it allows and since
  when. Each lets the app make any principal privileged, Global Administrator included,
  with no person involved:

  | Permission | Allows |
  |---|---|
  | `RoleManagement.ReadWrite.Directory` | assigning any directory role |
  | `AppRoleAssignment.ReadWrite.All` | granting any app any Graph permission, the ones here included |
  | `Application.ReadWrite.All` | adding a credential to any app, then signing in as it |
  | `RoleAssignmentSchedule.ReadWrite.Directory` | creating active PIM role assignments |
  | `RoleEligibilitySchedule.ReadWrite.Directory` | making any principal eligible for any role |

  Delegated permissions are not listed: they act with the signed-in user's own rights.

Privileged roles come first, and permanent assignments come first among them. Policies that
are on come first, then report-only, then off.

The users and groups a policy names are shown by display name, looked up one at a time up to
100. Past that, or when a lookup fails, the id is shown and the section says so.

## Findings

Above each directory's lists, a card for each finding that has at least one hit:

| Finding | Counted when | Severity |
|---|---|---|
| **Privileged roles held permanently, not through PIM** | An active assignment of a role Entra marks privileged, *Assigned* (not activated through PIM) and with no end date | High |
| **Conditional Access policies in report-only mode** | A policy's state is report-only: it logs and enforces nothing | Medium |
| **Apps that can grant themselves any role** | An app or service principal holds one of the Graph application permissions above. A leaked secret or certificate of that app is a tenant takeover | High |
| **Enforced policies that exclude a break-glass account** | A policy that is on excludes a user or group whose name looks like an emergency account | Info |

**Break-glass accounts** are recognised by name, because Entra has no property for them:
*break glass* (with or without a space, hyphen or underscore) or *emergency access*, *admin*
or *account*. Microsoft's guidance is that these hold Global Administrator permanently and
are excluded from Conditional Access, so they are **not** counted as permanent privileged
roles, and an exclusion of one is listed for you to confirm rather than flagged as a fault.
Name yours to match, or they will show up as permanent privileged roles.

**If Entitle grants Entra roles instead of PIM.** Entitle's Microsoft 365 admin center
integration (see [Entra administrative roles through Entitle](../beyondtrust/entitle/entra-admin-roles.md))
assigns the role directly when a request is approved and removes it when the grant ends. Graph
shows that as an *Assigned* role with no end date, because the end date is known only to
Entitle.

So the page asks Entitle, when the directory is **linked to its Entitle integration** (the
pin on [Directories](directories.md#linking-a-directory-to-its-entitle-integration)) and
Entitle's API is set up under Settings → Integrations → Entitle:

- It reads `GET /public/v1/permissions` for the pinned integration and for any other
  integration whose application looks like Entra ID or Microsoft 365 (at most five). The
  *Microsoft 365 admin center* integration is the one that assigns the roles. Entitle
  documents the permissions list as administrator-only, so the dashboard's Entitle token or
  identity needs that.
- An active assignment is **Entitle's** when Entitle has a permission for the same person
  (Entra object id, user principal name, or the user's mail address) and the same role (role id or name) of type
  `jit` (an approved request) or `policy` (an automatic policy). Type `external` alone means
  Entitle only synced what Entra already has, so it is not counted as Entitle's.
- An Entitle assignment is labelled **via Entitle**. Its end shows as *When the Entitle
  grant ends*, because Entitle's permission carries no end date. It is not counted in
  *Privileged roles held permanently*.
- A line under the directory says which integrations were checked and how many assignments
  matched. If the directory is not linked, Entitle is not set up, or Entitle refuses, the
  line says so and nothing is taken out of the finding.

A finding is worked out only from a section that was read. If the role or policy read is
refused or unlicensed, the page says which findings were **not checked** instead of showing
none. The security persona's card *Find the standing admin rights in Entra* opens this page.

## Permissions

Grant these Graph **application** permissions to the directory's app registration (or to
the dashboard's Azure identity, for a directory using it), and grant admin consent:

| Permission | For | Why this one |
|---|---|---|
| `RoleManagement.Read.Directory` | Role names, active and eligible assignments | The least-privileged permission that reads role definitions. The narrower `RoleAssignmentSchedule.Read.Directory` and `RoleEligibilitySchedule.Read.Directory` read the schedules but not the role names, so this one covers all three. Read-only. |
| `Policy.Read.All` | Conditional Access policies | The only application permission that lists Conditional Access policies. Read-only, and it also reads the tenant's other policies. |
| `Application.Read.All` | Graph permissions that can grant privilege | Reads the Microsoft Graph service principal's `appRoleAssignedTo`, which lists who holds each Graph application permission. Read-only. Without it, that section says **Not permitted** and its finding is not checked; the other sections are unaffected. |

A registered directory already has `User.Read.All` and `Group.Read.All`, which the name
lookups use. Do **not** grant `RoleManagement.ReadWrite.Directory`,
`Policy.ReadWrite.ConditionalAccess` or `Directory.ReadWrite.All` for this page: it never
writes.

## When a section is empty or refused

Each section has its own state, and a refusal is never shown as an empty list:

| Shown | Means |
|---|---|
| **None.** | Graph answered and there is nothing to list. |
| **Not permitted.** | Graph refused with HTTP 403. The message names the permission to grant. |
| **Not licensed.** | The tenant has no licence for the feature. PIM needs Entra ID P2 (or ID Governance); Conditional Access needs Entra ID P1. |
| **Read failed.** | Anything else, with Graph's own short message. |

If the role definitions are refused, both role sections show that refusal and the schedules
are not read. The policies are still read. If the directory's sign-in itself fails (a
rejected secret, an expired consent), its card shows **Read failed** and the other
directories still load.

## In the summary at the top

The page's summary has a cell for this section: its high-severity findings, and how many of
its standing admins Insights rates risky. See
[The summary at the top](aws-privileged-access.md#the-summary-at-the-top).

## Risky users, from Entitle

With [Entitle requestable access](entitle-requestable.md) on too, a person Insights rates
risky is badged on their row. See
[On the other sections' rows](entitle-requestable.md#on-the-other-sections-rows).

## Limits

- At most 2,000 rows per section. A section past that shows `(capped)`.
- Group membership is not expanded: a role held through a group shows the group.
- A policy's named locations, authentication contexts and applications are shown by id.
- Results are cached for two minutes. **Reload** reads them again after that.
- Graph permissions are checked on Microsoft Graph only. The same kind of permission on
  another API (an Exchange or SharePoint app role) is not listed.
