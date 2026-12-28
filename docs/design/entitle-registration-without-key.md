# Entitle registration without a stored API key — design

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are retiring the Entitle API key from this install, or changing how resource registration talks to Entitle. A plan; nothing in it is built.

## Where things stand

The dashboard talks to Entitle in two ways, and only one of them can drop the key today.

| Path | What it does | Auth today |
|---|---|---|
| REST (`entitle_public_api`, `entitle_service`) | access requests, the directory link, virtual-app and persona reads, the Privileged access Entitle section, the Entra cross-check | `entitle_api_token`, **or** the BeyondTrust platform identity when `entitle_auth_mode = workload` |
| Terraform (`entitle_registration_service`) | registers built VMs, databases, clusters, REST apps, virtual apps and bundles as Entitle integrations; mints the Entitle agent token | `entitle_api_key`, falling back to `entitle_api_token`, passed as `TF_VAR_entitle_api_key` |

Workload mode is wired but has **not** run against a live tenant; see
[BeyondTrust platform identity](../beyondtrust/platform-identity.md). So an install that
uses registration has to keep the key, whatever its REST auth is. This note is about
removing that last use.

## What Entitle's API offers

Read from Entitle's API reference (`docs.beyondtrust.com/entitle/reference`) on
2026-12-22. Every write the Terraform path makes has a REST equivalent:

| Terraform resource | REST |
|---|---|
| `entitle_integration` | `POST /public/v1/integrations`, `PUT /…/{id}`, `DELETE /…/{id}` |
| `entitle_resource` | `POST /public/v1/resources`, `PUT`, `DELETE` |
| `entitle_role` | `POST /public/v1/roles`, `PUT`, `DELETE` |
| `entitle_bundle` | `POST /public/v1/bundles`, `PUT`, `DELETE` |
| `entitle_agent_token` | `POST /public/v1/agentTokens` (the value is returned once), `/{id}/rotate`, `DELETE` |
| `entitle_applications` data source | `GET /public/v1/applications` |

Points that shape the design:

- **Bearer only.** Each write operation declares `bearer` security, which overrides the
  spec's global `csrf-token` scheme, so a bearer token alone should do. API tokens and user
  tokens are both accepted everywhere except `/permissions/{id}/revoke`, which the
  dashboard does not call.
- **Create is strict.** `POST /integrations` requires 13 fields, among them `owner`,
  `workflow`, `maintainers`, `prerequisitePermissions`, `application`, `agentToken`,
  `readonly`, `allowCreatingAccounts` and `allowChangingAccountPermissions`. The provider
  fills defaults for most of them. REST has to send each one explicitly, and the values
  must match the provider's defaults, or a registration changes behaviour silently.
- **`connection_json` goes in the request body.** The target's credentials (an SSH key,
  a database password) reach Entitle over TLS and are never written to disk. Terraform
  passed them as `TF_VAR_*`, and the dashboard scrubbed them from the state it stored.
  REST removes that disk exposure.
- **Agent tokens.** `POST /agentTokens` returns the value once, as the provider does. The
  agent token is the Entitle agent's own credential and stays stored, with the same
  mint-once-then-keep handling as now. This note does not retire it, only the key used to
  create it.

## The gap the API does not close: the platform identity

Nothing in BeyondTrust's docs says yet that Entitle accepts a Pathfinder workload
identity:

- [Workload identities](https://docs.beyondtrust.com/bt-docs/docs/workload-identities)
  describes the flow. The workload presents its OIDC token and an `X-BT-Service-Name`,
  then receives a scoped BeyondTrust access token, for the products picked per site.
  The product list "shows only the products available on that site", and the page does
  not name them.
- [Pathfinder 26.2](https://docs.beyondtrust.com/bt-docs/changelog/pathfinder-26-2)
  adds OIDC service-to-service sign-in "at the edge" for Pathfinder services.
- Entitle's own token page lists only API tokens and user tokens.

So the first step is the live check below, not code. If the **Entitle** product is not
offered for the site, or the gateway forwards only reads, none of this removes the key.

## Options

**A. Hand the platform token to the Terraform provider.** The provider takes `api_key`
and sends it as `Authorization: Bearer`, so a short-lived platform token and the gateway
URL could be passed in. The smallest change, but it is blocked: the gateway wants
`X-BT-Service-Name` as well, and the provider cannot send an extra header. It would work
only if Pathfinder offers a token exchange whose result is accepted on its own, and
nothing documents that. Left alone unless the live check shows a bare bearer is accepted.

**B. Register through REST (recommended).** Move each registration to
`entitle_public_api` writes, which already choose the token or the platform identity.
The key goes, the Terraform workdir and its state go, and so do the provider binary's
part in the image and the scrubbing of state. The cost is matching the provider's
defaults field by field, and a second way to deregister what is already registered.

**C. A loopback proxy that adds the headers.** Point the provider at `127.0.0.1` and add
`Authorization` and `X-BT-Service-Name` on the way out. It works with any provider, but it
keeps Terraform, adds a listener holding a live credential, and the provider may refuse a
non-HTTPS endpoint. Rejected.

## Option B in detail

### Writes in `entitle_public_api`

Add `post`, `put` and `delete` next to `get_paged`, with the same `auth()`, the same
fixed operator errors and the same `cfg`/`tp` test seams. A customer tenant passes its own
`cfg` and keeps its own token, as reads already do. A 409 or an "already exists" answer is
its own error, so the agent-token remedies in `ensure_agent_token` still apply.

### What a registration stores

Today a VM or database row holds `entitle_tf_state` (scrubbed Terraform state). A REST
registration stores a small JSON record in the **same column**:

```json
{"via": "api", "integration_id": "…", "resource_ids": [], "role_ids": [], "bundle_ids": []}
```

`deregister()` reads the column:

- `"via": "api"`: delete the bundles, roles, resources, then the integration, by id.
- Terraform state: take the ids out of `resources[].instances[].attributes.id` and
  delete them the same way. No `terraform destroy`, so **existing registrations
  deregister without the key too**.

A 404 on delete counts as already gone, as `terraform destroy` does today.

### A switch, per install

`entitle_registration_via = terraform | api`, default `terraform`. Each registration
function builds one body. In `terraform` mode it renders HCL as now; in `api` mode it
POSTs the body. The two stay side by side until the API path has registered one of each
kind on a live tenant. Then the default flips, and a later PR removes the HCL generators
and the provider from the image.

### Matching the provider's defaults

One function builds the integration body and fills every required field from today's
`_common_attrs_hcl`:

- `owner`, `workflow` and `allowedDurations` from settings;
- `agentToken` only for a private target, and `null` otherwise;
- `allowCreatingAccounts` and `allowChangingAccountPermissions` exactly as each kind
  sets them now. SSH passes `false`, and Kubernetes leaves it unset, so the open question
  below decides what to send;
- `maintainers: []`, `prerequisitePermissions: []`, `readonly: false`,
  `notifyAboutExternalPermissionChanges: false`, and both `autoAssignRecommended*`
  set to `false`.

A test pins the body for each kind (SSH, the three databases, REST, Kubernetes, Rancher,
Grafana, Atlas, virtual app) against the HCL the same inputs render today. A drift between
the two paths then fails in CI rather than on a tenant.

## Slices

1. **Live check, no code.** Register a Pathfinder workload identity with Entitle under
   Product Scopes, set `entitle_auth_mode = workload`, and open the Privileged access
   Entitle section. Then create and delete one throwaway agent token through the gateway
   from a shell. This settles whether reads and writes both pass. The result is recorded
   in the validation checklist.
2. **REST writes and the agent token.** `post` / `put` / `delete` in `entitle_public_api`,
   `ensure_agent_token` through the API behind the switch, and deregistering from either
   stored shape.
3. **Integrations.** SSH, databases, REST apps, Kubernetes, Rancher, Grafana and Atlas
   through the API, with the pinned-body tests.
4. **Virtual apps and bundles.** Resources, roles and bundles, created in order and
   removed in reverse. A failure part-way deletes what was created, the job that
   Terraform's state did before.
5. **Flip and remove.** Default to `api`. Drop the HCL generators, the provider mirror
   from the image, `entitle_api_key` and the Settings field. With workload mode on, the
   Entitle panel then holds no secret for this install.

## Out of scope

- **Customer POV tenants** keep their own API keys. A different tenant has a different
  trust, as in [BeyondTrust platform identity](../beyondtrust/platform-identity.md). The
  REST path serves them as well, with their key, so slice 5 can still drop Terraform for
  them.
- **The Entitle agent token** remains the agent's own credential (see above).

## Open questions

1. Does the Pathfinder site list **Entitle** under a workload identity's Product Scopes,
   and at which access level are integration writes allowed?
2. Is `https://api.beyondtrust.io/site/{site}/entitle` the right gateway path, and does it
   forward `POST`, `PUT` and `DELETE`, or only `GET`?
3. Does `POST /integrations` accept `agentToken: null` for a public target, and leaving
   `allowChangingAccountPermissions` out where the provider leaves it unset (Kubernetes)?
   The spec marks both required.
4. Does REST take the application's display name (`SSH Ephemeral Accounts`) or only the
   lowercased form the provider insists on?
