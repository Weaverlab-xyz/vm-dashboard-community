# Security Analyst

> **Audience:** presenter · **Profile:** `demo` · **Read this when:** you are presenting to whoever has to answer who had access to what, and prove it.

Does not own the infrastructure. Owns the **question**: who can reach what, with which
privilege, and what did they do with it. Everyone else on this list is a source of answers,
and the answers usually disagree.

Their access problem is not access at all — it is **evidence**. They are asked to attest to a
control they do not operate, using data produced by teams with no incentive to make it
legible.

## Why they care

The recurring failure is not that controls are missing. It is that demonstrating them costs
weeks: one export from the vault, another from the directory, a spreadsheet reconciling them,
and a finding that the reconciliation was already stale when it was produced.

What changes that is a single place where privileged access is *granted*, so the record is a
by-product of the grant rather than an archaeology exercise afterwards.

## The four layers, for this role

| layer | what it does here |
|---|---|
| **Provisioning** | Every resource carries an owner, a creator and an expiry, so inventory is a fact rather than a survey. |
| **PRA** | Sessions are recorded, which turns "who had access" into "here is what they did". |
| **Password Safe** | Credentials have a custodian and a rotation history. |
| **Entitle** | Grants have a requester, an approver and an end time — the four fields an audit actually asks for. |

## Use cases

### Who has access to what, right now

Every privileged path into the estate in one view, with the job trail that created each one.
This is the question an auditor opens with, and most organisations answer it with a
spreadsheet.

### Find the credentials somebody committed

Scan the estate for secrets sitting in configuration. It always turns something up, which is
the point — a control that finds nothing is indistinguishable from one that is not running.

**Guide:** [Secrets Management](../../../admin/secrets-management.md)

### Refuse the deploy that would have been a finding

Policy turns down a non-compliant request before anything is built, with a reason the requester
can act on. Prevention rather than a quarterly report.

**Guide:** [Policy Guardrails](../../../operations/scheduling/policy-guardrails.md)

### Push the events somewhere that gets read

Stream privileged-access events to Slack, Teams or a signed webhook, so the record lives in the
tool the team already watches rather than one somebody has to remember to open.

**Guide:** [Notifications](../../../admin/notifications.md)

### Send the audit trail to the SIEM

Forward selected audit entries to a signed webhook as they are written. Each carries its
sequence number and hash, so the SIEM can recheck the chain from its own copy instead of
taking the stream on trust. Pick the families with `notify_audit_forward_prefixes` and list
`audit.event` on the SIEM's endpoint only.

**Guide:** [Sending audit entries to a SIEM](../../../admin/notifications.md#sending-audit-entries-to-a-siem)

### Raise a ticket when a change needs approval

A change that cannot run until a second person approves it posts to the customer's ticket
queue, with the job in the payload, and closing the ticket can release the change through a signed
callback that names the approver and the ticket.

**Guide:** [Routing change approvals to a ticket queue](../../../admin/notifications.md#routing-change-approvals-to-a-ticket-queue)

### Nothing privileged outlives its purpose

Every resource carries an expiry, and the ones that pass it are removed. The antidote to an
estate nobody can account for.

**Guide:** [Auto-delete Timer](../../../operations/auto-delete-timer.md)

### Identity threats, in one queue

Open **Insights → Detections**. The detections BeyondTrust Insights has raised against the site's
identities, ordered by the privilege of the identity involved, so the one that matters most is
first. Each carries its status. This is the ITDR view an analyst triages from, in place of one
console per directory.

**Guide:** [Identity Security Insights](../../../preview/insights.md)

### Ask why a finding matters, in plain language

Open **Insights → Recommendations**, pick one and press **Explain**. Insights writes what is wrong,
who it affects and what to change, and the text arrives as it is generated. Needs AI explanations
enabled on the Insights site; if they are off, the page says so rather than failing quietly.

**Guide:** [Identity Security Insights](../../../preview/insights.md)

### Watch a session live, then end it

Open a session onto a machine the dashboard built, then switch to the PRA console, watch it as it
happens and terminate it from there. This is narrated in the PRA console: the dashboard creates the
jump item and does not read or control live sessions.

**Guide:** [Privileged Remote Access](../../../beyondtrust/privileged-remote-access.md)

### Find the one thing that was run, in the recording

Start from a change on a machine and work back to the session and the point in its recording where
it happened. Narrated in the PRA console, on a session run earlier in the demo. Needs **Privileged
Remote Access** enabled.

**Guide:** [Privileged Remote Access](../../../beyondtrust/privileged-remote-access.md)

### Let one blocked application run, with a record

Open **Preview → EPM for Windows → Add application**. Add the application the agent just
stopped to the one configured policy, then assign the new revision to a computer group. You
choose and confirm both groups first, only the groups listed in settings are offered, nothing is
ever deleted, and the audit trail records the change whether or not it succeeds. Needs the policy
ID and assignable groups in the feature's settings.

**Guide:** [EPM for Windows (preview)](../../../preview/epmw.md)

### Find the standing admin rights in Entra

Open **Preview → Privileged access**. In its Entra ID section, for each Entra directory
registered under Directories, three cards sit above the lists: privileged roles held permanently rather than
through PIM, Conditional Access policies that only report, and enforced policies that leave
out a break-glass account. Break-glass accounts holding Global Administrator are expected and
not counted. If the directory is linked to Entitle, a role Entitle granted is labelled
*via Entitle* and not counted either. A section the directory's app cannot read is shown as not checked, never as
zero. Read-only. Needs the Graph permissions `RoleManagement.Read.Directory` and
`Policy.Read.All` on the directory's app.

**Guide:** [Entra privileged access (preview)](../../../preview/entra-governance.md)

### Find who can become an AWS administrator

Open **Preview → Privileged access**. Its AWS section lists the IAM roles in the dashboard's
AWS account that grant admin, who each role's trust policy lets assume it (this account,
another account, anyone, a pipeline, a service) and whether MFA is required, and the IAM
users who hold admin all the time. Three cards sit above the lists: IAM users holding admin,
admin roles another account or anyone can assume, and admin roles people in this account can
assume without MFA. AWS has no PIM, so this is the nearest view: standing admin against
admin you have to assume. Read-only. Needs `iam:GetAccountAuthorizationDetails` (in the
`SecurityAudit` managed policy).

**Guide:** [AWS privileged access (preview)](../../../preview/aws-privileged-access.md)

### Find who can become a GCP project administrator

Open **Preview → Privileged access**. Its GCP section lists who holds Owner, Editor, Project
IAM Admin or Security Admin on the dashboard's GCP project, all the time or until a set end
(how Privileged Access Manager grants), which of the project's service accounts hold admin and
who can act as each, and the Privileged Access Manager entitlements that make admin eligible.
Four cards sit above the lists: people and groups holding admin all the time, admin service
accounts anyone or a whole domain can act as, admin service accounts with a downloaded key,
and default service accounts with Editor or Owner. Read-only. Needs
`roles/iam.securityReviewer`, and `roles/privilegedaccessmanager.viewer` for the entitlements.

**Guide:** [GCP privileged access (preview)](../../../preview/gcp-privileged-access.md)

### See what cloud admin can be requested through Entitle

Open **Preview → Privileged access**. Its **Requestable through Entitle** section lists, for
each Entitle integration on AWS, Azure or GCP, the roles people can request, the workflow
that approves each and how many hold it now, and the Entitle policies that grant cloud roles
with no request. Three cards sit above the lists: privileged roles with an auto-approving
workflow, privileged roles a policy grants automatically, and every privileged role that can
be requested. Privileged and auto-approving are judged by name, and the section says so. The
AWS and GCP sections also label what Entitle granted. Read-only. Needs an administrator
Entitle API token.

**Guide:** [Entitle requestable access (preview)](../../../preview/entitle-requestable.md)

## What to enable

**Notifications**, **Admission control** and the **Auto-delete timer** — all three default off,
and the cards that need them will say so. Add **Secrets scanning** for the discovery card.

The two Insights cards need **Identity Security Insights** under Preview features, and a
workload identity (or a PAT) set up as the [guide](../../../preview/insights.md) describes. They
are estate-only, unlike the other cards.

The two session cards (watch a live session and end it, and find the one command in a recording)
need **Privileged Remote Access**.

The EPM for Windows card needs **EPM for Windows** under Preview features, configured as the
[guide](../../../preview/epmw.md) describes.

Nine of the twelve cards are profile-neutral and work the same on an estate instance and a
[POV instance](../../pov/README.md). The two Insights cards and the EPM for Windows card are estate-only: on a POV the
equivalent cards read the customer's own Insights site instead (see
[Identity Security Insights](../../../preview/insights.md#on-a-pov-the-fourth-product)).

Read [Auto-delete Timer](../../../operations/auto-delete-timer.md) before switching it on. It deletes
infrastructure, and it has its own second gate for exactly that reason.

## Talking to this buyer

They are the one persona who is not impressed by provisioning speed, and showing it wastes
their time. Lead with the record: what a grant looks like after the fact, who approved it, when
it ended. If they ask "how would I prove this to an auditor", you have found the demo.
