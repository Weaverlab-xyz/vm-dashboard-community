# Identity Security Insights

> **Audience:** operator · **Profile:** `both` · **Read this when:** you want the dashboard to read what BeyondTrust Insights reports about your identities and their privilege, or a POV to read a customer's own Insights site.

**Preview.** Off by default (`insights_enabled`); turn it on under Settings → Preview
features → *Identity Security Insights*. It follows the public API reference, and nothing here has run against a live site yet.

## The page

**Preview → Insights** (`/insights`, administrators only) shows the data in four tabs:
**Identities**, **Recommendations**, **Detections** and **Paths to privilege**. Recommendations,
detections and paths each have an **Explain** button, which streams the AI explanation into a
panel. The page changes nothing on the Insights site.

Persona cards that open it: the Security analyst's *Identity threats, in one queue* and *Ask why a
finding matters*, the IAM engineer's *Who holds more privilege than they were ever granted* and
*The path to privilege nobody drew*, and the Identity architect's *Posture recommendations*.

## What it does today

A read-only client for the Insights public API, and eight administrator-only routes:

| Route | Upstream | Does |
|---|---|---|
| `GET /api/insights/status` | — | Auth mode, the resolved base URL, and what is still missing. Never returns a credential. |
| `POST /api/insights/test` | `GET /v1/identities` | One real call with `page_size=1`. Proves the site, the credential **and** that Pathfinder accepts the identity for Insights, and reports the identity count. |
| `GET /api/insights/features` | `GET /v1/site/features` | The features enabled on the site. Read this first when a call answers 403 `feature_disabled`. |
| `GET /api/insights/identities` | `GET /v1/identities` | Identities, with `true_privilege` and `direct_privilege` (0–10) and their categories. |
| `GET /api/insights/recommendations` | `GET /v1/recommendations` | **Posture-management** findings: instances with status, severity and theme filters. |
| `GET /api/insights/detections` | `GET /v1/detections` | **ITDR** findings, same shape and filters as recommendations. |
| `GET /api/insights/paths` | `GET /v1/paths` | **Paths to privilege**: source, destination, privilege, lateral-movement and escalation flags, and a `subgraph` of nodes and edges. |
| `POST /api/insights/explain` | `POST /v1/ai-explanations` | A **built-in AI explanation** of one detection, recommendation or path, streamed as NDJSON (`text` events, then one `end` or `error`). |

The list routes forward your query string after checking each parameter name against that
resource's allowlist. Filters are `name[op]=value` (`status[in]=open,in_progress`).

- Paging is `page_size` (1–100, default 10) and `page_token`. There is **no `limit`**; an
  unknown parameter is a 400 upstream.
- The **page names in the reference are not the paths**: *list_recommendation_instances*
  serves `/v1/recommendations` and *list_detection_instances* serves `/v1/detections`.
- `total_size` is null unless you send `include_total_size=true`.
- Rate limit: 120 requests per user per site, refilled at one a second and shared across
  tokens. A 429 carries `Retry-After`. AI explanations have their own budget of 120 per
  site per user, refilled at one every 30 seconds.
- AI explanations need the `insights_ai` feature on the site; without it, or on an
  Embedded Insights site, the answer is a 403 that names the reason.

Its paths to privilege are also shown on the Privileged access page, beside the rows they
lead to: see [Insights on Privileged access](insights-privileged.md).

Not built, deliberately: changing the status of findings (the API takes up to 100 per
request). It is a write against your own findings and needs its own permission decision
first. Also not built: a detail route for one path (`/v1/paths/{id}`), and any use of the
data by the health page.

**Read-only caveat on the reference.** The `/v1/paths` page was truncated when it was read,
so a few of its filters (`provider`, `type`, `privilege_escalation`) came from a summary.
The upstream validates every parameter and names the one it rejects.

## Authentication

Two modes, as for [EPM-L](../beyondtrust/epml.md) and Workload Credentials:

- **Workload identity (default).** This dashboard's own identity token plus
  `X-BT-Service-Name`, through the shared [BeyondTrust platform
  identity](../beyondtrust/platform-identity.md). Nothing is stored. Add **Insights** to the
  registration's **Product Scopes** in Pathfinder; a product missing from them is a flat 401.
- **Personal Access Token (fallback).** Pathfinder → Manage Profile → Personal Access
  Tokens. A PAT acts as the user who created it, expires after 30, 60, 90 days or a custom
  period, and is stored encrypted.

The **Site ID** is the Pathfinder site UUID (Insights → Insights Configuration → API). Leave
it blank to use the platform identity's site.

## Address

```
https://api.beyondtrust.io/sites/<site-id>/insights/v1/<resource>
```

Note `sites/`: EPM-L's gateway path is `site/<id>/epm/linux`.

## Estate instances only

The `insights_enabled` flag is masked on a POV instance. The page reads one site through
this install's own identity, and showing it beside a customer's POV is the cross-tenant
mistake the [profile gate](../profiles/README.md#the-gate) exists to prevent.

## On a POV: the fourth product

A POV reads the **customer's** Insights site instead, through a tenant of kind `insights`
in the BeyondTrust tenant registry (Pathfinder site ID plus a Personal Access Token; there
is no workload identity here, because the customer's site does not trust this install).
Choose it on the POV's Setup tab. The POV's **Insights** tab then lists identities,
recommendations, detections and paths to privilege, with the same AI explanation, through
`/api/pov/managed/<id>/insights/...`. It is read-only, and a request never falls back to this
install's own settings. Five POV cards, under the security persona, open that tab; without
an Insights tenant they read as out of scope, and with one but no verified artifact as
needing wiring. The install's own PAT is never copied into a tenant.

## Limits

- Administrators only. No new RBAC scope was added, because adding one silently revokes it
  from every explicitly-permissioned user until it is backfilled.
- Rate limits and pagination are not documented upstream; a `429` is reported as such.
- Five demo persona cards use it, and five POV cards use it through a POV's own tenant.
