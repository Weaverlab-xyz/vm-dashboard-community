# Insights on Privileged access (preview)

> **Audience:** operator · **Profile:** `both` · **Read this when:** you use Identity Security Insights and want the paths to privilege it found shown beside each row of the Privileged access page, with its AI explanation of a path when you ask.

**Preview.** Off by default (`insights_privileged_enabled`). Turn it on under Settings →
Preview features → *Insights on Privileged access*. It needs [Insights](insights.md)
configured, and adds to the [Entra](entra-governance.md), [AWS](aws-privileged-access.md)
and [GCP](gcp-privileged-access.md) sections when theirs are on.

Each section reads one cloud's own grants: who a trust policy names, who holds a binding,
who is assigned a role. Insights finds paths those reads do not show, such as a user who
can edit a role's trust policy, pass a role to a service, or reach AWS admin from an Entra
group through single sign-on.

## What it shows

- **On a row:** *Insights: N* when Insights found paths to it, red with *escalation* when one
  of them is a privilege escalation. A row with no paths shows nothing.
- **Under each section:** how many rows matched an Insights node, how many were not found,
  any name matching more than one node, and whether Insights' lists were capped. If Insights
  was not checked (not configured, refused, no provider for that cloud), it says why, never
  "no paths".
- **Opening the badge:** the paths to that row, highest privilege first (up to 20). Each
  path shows:
  - its source and privilege (0–10);
  - *escalation*, *lateral* and *cross-provider* tags;
  - its steps: each edge, the role behind it, its main permissions, and whether it crosses
    a security boundary.

  Each path has an **Explain** button.

## Paths into the scope that are not rows

Each section also shows a card, **Escalation paths into admin (from Insights)**, for paths
that lead into the section's scope but to something that is not one of its rows. These
are what the section's own read cannot see at all, such as a secrets-admin role no trust
policy names, or an Entra group that signs in to AWS.

A path is counted when it meets all of these:

- its privilege is **8 or more**;
- it is a **privilege escalation**, a **lateral movement** or **cross-provider**;
- it is in the section's own provider, or across providers;
- it ends at a node of that provider, in the section's scope;
- that node is **not one of the section's rows** (those paths are already on the row).

"In the section's scope" means the node's scope or properties name the AWS account, the GCP
project or the Entra tenant. Where all of the provider's nodes are in one workspace scope,
every one counts. Paths to nodes Insights puts in another scope are counted under the
card, and left out.

The card lists the first five as *source → destination (privilege)*. **Show** opens them
in the same drawer, up to 50, highest privilege first, each with its steps and **Explain**.
If this part is not read, the section says so, and its rows' badges stay.

## Paths Entitle could make just-in-time

With [Entitle requestable access](entitle-requestable.md) on as well, each section adds a
second card, **Standing paths into admin that Entitle could make just-in-time**. It puts
two things side by side for the section's scope:

- the **standing paths into admin**: every path of privilege 8 or more to a row, plus the
  paths on the card above, counted once each. A row the section marks *via Entitle* holds
  admin through an Entitle grant, so its paths are left out;
- the **privileged roles Entitle offers here on request**, with the workflow that approves
  each. A workflow whose name says it approves itself is listed first and in red: moving
  access there adds no approval.

Each path is access someone has now. Each role is a way to get the same scope's admin for a
while, approved. Grant the access through Entitle, then remove the standing access the
path relies on. **Show the paths** opens them in the drawer, with **Explain**.

A role counts for the scope when its resource, external id or integration names the AWS
account, the GCP project or the Entra tenant. When nothing names it and the cloud has
exactly one Entitle integration, that integration's roles are taken as the scope's, and
the card says so. Neither tool says which role a path's destination holds, so this is a
match by scope, not by role.

With paths but no such role, the section says the paths have no just-in-time
replacement yet. A failed Entitle read is a line of its own. The card makes no call of its
own: it reuses the Entitle section's cached catalogue.

## The AI explanation

**Explain** asks Insights' AI to explain that one path. It is shown under the path,
labelled *AI explanation from Insights*, beside the steps it explains, so you can check it.
No count on the page comes from an explanation.

An explanation spends your Insights AI budget (120 per site per user, refilled at one every
30 seconds), so it is made only when you ask. The dashboard keeps it by the path's version:
asking again costs nothing until Insights finds the path changed.

## How rows match Insights

A path's nodes carry only an Insights id. So each section lists its cloud's Insights nodes
and matches rows **by name**, ignoring case and a GCP member's `user:` style prefix:

| Section | Row | Scope used to tell same-named nodes apart |
|---|---|---|
| AWS | admin role, admin IAM user | the account id |
| GCP | principal holding a privileged role, admin service account | the project id |
| Entra | assignment principal | the tenant id |

If several nodes share a name, the one whose scope or properties name the section's scope
is used. If none or more than one does, the row is listed as matching more than one node,
and gets no badge.

## Calls

All `GET`, except the explanation:

| For | Insights call |
|---|---|
| The cloud's provider id | `GET /v1/node-providers` |
| The cloud's nodes | `GET /v1/nodes?provider[eq]=…` (up to 2,000) |
| Paths to the matched rows | `GET /v1/paths?destination_id[in]=…`, 50 rows a call |
| Path ids for the card | `GET /v1/path-providers` |
| Paths into the scope | `GET /v1/paths?provider[eq]=…&privilege[gte]=8`, for the cloud's provider and `cross_domain` |
| Names of sources from other providers | `GET /v1/nodes?id[in]=…` |
| An explanation | `POST /v1/ai-explanations` with the `path_id` |

Insights allows 120 requests per minute per user. Results are cached for ten minutes per
section and set of rows.

## Limits

- **Matching by name** may miss a row whose Insights name differs, or confuse two that share
  one. The [validation checklist](validation.md#insights-on-privileged-access) records which
  node property holds each cloud's id, so a later change can match by id instead.
- Insights' provider ids are not documented; the cloud's provider is the one whose id
  contains `aws`, `gcp` or `google_cloud`, or `entra`, `azure` or `aad`.
- "Into admin" is Insights' privilege of 8 or more, not a judgement of the destination's
  role.
- Nothing has run against a real Insights site. The calls follow Insights' API reference and
  are tested against fakes.
