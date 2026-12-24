# GCP privileged access (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want to see who holds admin on the dashboard's GCP project all the time and who only for a while, which admin service accounts can be acted as and by whom, and what Privileged Access Manager makes eligible.

**Preview.** Off by default (`gcp_privileged_access_enabled`). Turn it on under Settings →
Preview features → *GCP privileged access*. Administrators then get **Privileged access** in the
Preview menu, at `/privileged-access`, with a **GCP** section beside the
[Entra](entra-governance.md) and [AWS](aws-privileged-access.md) ones when theirs are on. With
all three off, the page answers 404, and with this one off, its route does.

It reads the **dashboard's own GCP project** (`gcp_project_id`) with the dashboard's GCP
identity. Nothing on the page, or behind it, changes a binding, a service account or an
entitlement.

## How GCP maps to PIM

| Entra PIM | GCP | Shown here as |
|---|---|---|
| A permanent active assignment | A project IAM binding of a privileged role with no time condition | **Standing** |
| An activated assignment, with an end | The same binding with a `request.time < timestamp(...)` condition, which is how Privileged Access Manager (PAM) grants land | Its end date, not counted |
| An eligible assignment | A PAM entitlement | **Eligible through Privileged Access Manager** |
| Assuming a role | Acting as a service account that holds admin | **Admin service accounts, and who can act as them** |

A PAM grant is in the IAM policy with its end, so no cross-check is needed to keep it out of
the standing count. A grant **Entitle** made may have no end in the policy: when Entitle is
configured, the section asks it, and labels those **via Entitle**
([Entitle requestable access](entitle-requestable.md#labels-on-the-other-sections)).

## What it lists

- **Privileged roles on the project.** Each principal holding one of these, with when it ends:

  | Role | Why it counts |
  |---|---|
  | Owner | Everything, including granting itself anything |
  | Editor | Changes nearly every resource and can act as most service accounts. Google calls the basic roles too broad for production |
  | Project IAM Admin | Can grant any role on the project |
  | Security Admin | Can grant any role it can see |

  A binding with a condition other than an end time is marked *conditional*: read the
  condition to see how far it narrows.
- **Admin service accounts, and who can act as them.** Service accounts of this project that
  hold one of those roles all the time. For each:
  - who holds **Token Creator**, **Service Account User** or **Workload Identity User** on it,
    or on the whole project (which covers every account in it);
  - how many **downloaded keys** it has (user-managed keys; Cloud credentials lists them);
  - whether it is a **default** account (Compute Engine or App Engine).

  A project Owner can act as any account without a grant; the page says so where no one else
  is granted.
- **Can grant themselves admin.** Principals that hold none of those roles but hold, with no
  end, a role one step from them:

  | Role, or permission in a custom role | What it allows | Counted |
  |---|---|---|
  | Role Administrator (`iam.roles.update`) | Add any permission to a custom role it holds | Always |
  | `resourcemanager.projects.setIamPolicy` in a custom role | Grant any role on the project | Always |
  | Service Account Admin (`iam.serviceAccounts.setIamPolicy`) | Let itself act as any service account | When an admin service account exists |
  | Service Account Key Admin (`iam.serviceAccountKeys.create`) | Create a key for any service account | When an admin service account exists |
  | Token Creator, Service Account User or Workload Identity User on the whole project (`getAccessToken`, `signJwt`, `signBlob`, `implicitDelegation`, `actAs`) | Act as every service account in the project, or deploy code that runs as one | When an admin service account exists |

  Custom roles are judged by their permissions. A time-bound grant is not counted; another
  condition is shown as *conditional*.
- **Eligible through Privileged Access Manager.** Each entitlement: the roles it grants, who
  may request it, the longest grant and whether approval is required. If PAM is not enabled in
  the project, the section says so.

## Findings

| Finding | Counted when | Severity |
|---|---|---|
| **People and groups holding admin on the project all the time** | A user, group or domain holds a privileged role with no end | High |
| **Principals that can grant themselves admin** | A principal holds a role or permission one step from admin, as above | High |
| **Admin service accounts anyone, or a whole domain, can act as** | `allUsers`, `allAuthenticatedUsers` or `domain:` can act as an admin service account | High |
| **Admin service accounts with a downloaded key** | An admin service account has a user-managed key | Medium |
| **Default service accounts holding Editor or Owner** | The Compute Engine or App Engine default account holds Editor or Owner | Medium |

If a part is refused, its findings are listed as **not checked**, never as zero.

## Permissions

| For | Permissions | Role that has them |
|---|---|---|
| The project's policy | `resourcemanager.projects.getIamPolicy` | `roles/iam.securityReviewer` |
| Admin service accounts | `iam.serviceAccounts.list`, `iam.serviceAccounts.getIamPolicy`, `iam.serviceAccountKeys.list` | `roles/iam.securityReviewer` |
| Custom roles, for *Can grant themselves admin* | `iam.roles.list` | `roles/iam.securityReviewer` |
| Entitlements (optional) | `privilegedaccessmanager.entitlements.list` | `roles/privilegedaccessmanager.viewer` |

All are read-only. Listing keys returns their ids and dates, never key material. Without the
project policy nothing is shown and the section says **Not permitted**; without the other two,
only their part says so.

## Repair what it finds

The page never changes Google Cloud. `scripts/posture/Repair-GcpPosture.ps1` does, from your
own machine. It needs PowerShell 7 and the gcloud CLI, and works on any one project your
gcloud account reaches, not only the dashboard's.

1. **Report.** This changes nothing:

   ```powershell
   ./scripts/posture/Repair-GcpPosture.ps1 -ProjectId my-demo-project
   ```

   It lists who holds an admin role with no end date, who can act as every service account,
   service accounts that hold admin, and enabled downloaded keys with their age.
2. **Name what to change.** It prints the changes without making them:

   | Parameter | Does |
   |---|---|
   | `-DisableKey email:key-id` | Disables a downloaded service account key. You can enable it again |
   | `-RemoveBinding role=member` | Removes a role from a member on the project. The old project policy is saved to a file first |

3. **Add `-Apply`** to make them.

The old policy is saved in `posture-backups` in your home folder, or in `-BackupPath`. It names
real accounts, so keep it out of any repository.

Changes are refused to the identity the script signs in as, to service agents Google manages,
to bindings with a condition, and when no user or group would be left as Owner. If any
requested change is refused, none is made. Access the script's identity holds through a group
is not recognised as its own, so check the groups you name.

Give it a separate identity rather than widening the dashboard's own. The permissions it needs
are listed at the top of the script. Config Management cannot run it: a Google Cloud project
is not one of its targets. The script is tested against a fake gcloud, not a real project.

## In the summary at the top

The page's summary has a cell for this section: its high-severity findings, and how many of
its standing admins Insights rates risky. See
[The summary at the top](aws-privileged-access.md#the-summary-at-the-top).

## Risky users, from Entitle

With [Entitle requestable access](entitle-requestable.md) on too, a person Insights rates
risky is badged on their row. See
[On the other sections' rows](entitle-requestable.md#on-the-other-sections-rows).

## Limits

- **The project only.** Admin granted on a parent folder or on the organisation is inherited
  but not read. The section says so on every load.
- Custom roles are never counted as privileged: only the four roles above are. A custom
  role's permissions are read only for *Can grant themselves admin*.
- Deploying code that runs as a service account (`iam.serviceAccounts.actAs`, which Service
  Account User or a custom role carries) is counted without checking that the principal can
  also deploy (Cloud Run, Compute, Functions): it may list someone who cannot use it. Other
  paths through a service are not judged; Insights' escalation paths cover those where it
  is on.
- A conditional binding's condition is shown, not evaluated.
- Up to 500 service accounts are listed; a larger project says the list was capped.
- Nothing has run against a real project. The calls follow Google's discovery documents for
  Resource Manager, IAM and Privileged Access Manager, and are tested against fakes.
- Results are cached for two minutes.
