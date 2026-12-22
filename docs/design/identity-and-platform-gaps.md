# Design — the cloud and identity infrastructure the dashboard does not cover

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are deciding which identity provider, secrets store, CI/CD identity or platform to add next, or someone asks "does the dashboard cover X?" and X is not a BeyondTrust product.

> **Status:** Plan, v1. **Wave 1's two directories are built** (Google Workspace, §3.1, and
> Keycloak, §3.3, slices 1 and 2 of each, in PRs #1541–#1545), and so is **all of Wave 2**:
> **Vault** (§3.2, slices 1 and 2, in PRs #1547–#1550), **CI/CD workload identity** (§3.4,
> slices 1 and 2, in PRs #1552–#1554 and #1558) and **AWS IAM Identity Center** (§3.5,
> slices 1 and 2, in PRs #1560 and #1561). **Wave 3 is built too**: cloud secrets discovery
> (§3.7, slices 1 to 3, in PRs #1563–#1566) and Entra PIM and Conditional Access (§3.6,
> slices 1 and 2, in PRs #1567 and #1568), with two additions agreed in review, AWS
> privileged access and an Entitle cross-check (§3.6, PRs #1569 and #1570). Everything else
> is still a plan.
> Auth0 and JumpCloud (§3.10) wait for a named request, as planned. It lists the gaps found by comparing what
> the dashboard drives today with what customers and competitors commonly run, ranks them,
> and slices each one against the extension point that already exists. The inventory of what
> is covered comes from the repo's own registries (`PROVIDERS`, `VALID_KINDS`,
> `_EXT_PREFIXES`) and design notes; **no vendor API in this note has been checked against a
> live tenant**, and every vendor-side claim is marked *unconfirmed* until a slice reads the
> vendor's own docs. Every new feature ships as a **preview feature** (see
> [Preview rule](#the-preview-rule)).
> **Depends on:** nothing. The overlap with notes that already exist is spelled out in
> [Overlaps](#overlaps-with-notes-that-already-exist).

## 1. What is covered, so the gaps are measured against something

| Area | Covered today | Where the extension point is |
|---|---|---|
| Clouds | AWS, Azure, GCP, OCI, Skytap | per-cloud `*_service.py` modules; no shared registry |
| On-prem hypervisors | VMware (vSphere, Workstation), Proxmox, Hyper-V, Nutanix, XCP-ng | `hypervisor_connection_service.VALID_KINDS` |
| Kubernetes | EKS, AKS, GKE, OKE, k3s; Rancher / Argo CD / Headlamp as management planes | `k8s_service.VALID_MGMT_KINDS`, `k8s_provision` |
| Directories | AD, LDAP; Entra ID, Okta, PingOne | `services/directory_idp.PROVIDERS` |
| Secrets stores | the database, AWS Secrets Manager, Azure Key Vault, GCP Secret Manager, Password Safe, Workload Credentials | `config_service._EXT_PREFIXES`, `secrets_backend_service` |
| Workload identity | SPIFFE / SPIRE, Workload Credentials, the dashboard's own SVID federated into AWS, Azure and GCP | `services/cloud_federation`, `workload_credentials_service` |
| BeyondTrust products | Password Safe, PRA, EPM-L, EPM-W, Entitle, Insights | one service module each |

## 2. The gaps, ranked

Ranked by how often the gap comes up in a customer conversation, divided by the work to close
it given the extension point. *Fit* is how well the gap matches an existing registry: **A**
is one more entry in a registry, **B** is a new module beside an existing one, **C** is a new
subsystem.

| # | Gap | Fit | Why it matters | Slices |
|---|---|---|---|---|
| 1 | Google Workspace / Cloud Identity as a directory | A | GCP customers use it as their directory; the registry already has three siblings | §3.1 |
| 2 | HashiCorp Vault as a secrets backend and a credential source | B | The most common companion or competitor to Password Safe in a POV | §3.2 |
| 3 | Keycloak as a directory (and a demo cell) | A | The usual open-source IdP in a lab, and it can run on a VM the dashboard builds | §3.3 |
| 4 | CI/CD workload identity (GitHub Actions, GitLab OIDC) | B | Machine identity without a stored key, matching the SPIFFE and WLC story | §3.4 |
| 5 | AWS IAM Identity Center | B | The front door of most AWS organisations | §3.5 |
| 6 | Entra PIM and Conditional Access (read) | B | Eligible roles and policies are what the Entitle and JIT stories are *about* | §3.6 |
| 7 | Cloud-native secrets, discovered not just used | B | Find what a customer already keeps in AWS SM, Key Vault, GCP SM | §3.7 |
| 8 | Red Hat OpenShift | C | The largest Kubernetes gap in regulated customers | §3.8 |
| 9 | Hybrid stacks: Azure Local, VMware Cloud on AWS, Azure VMware Solution | B | The real on-prem-to-cloud bridge | §3.9 |
| 10 | Auth0 and JumpCloud | A | Common in mid-market POVs | §3.10 |
| 11 | AD FS and FreeIPA | B | Legacy federation and Linux identity | §3.11 |
| 12 | IBM Cloud, Alibaba Cloud, OpenStack | C | Only when a named customer needs one | §3.12 |

The first three are the recommended start. Each is Fit A or B, each reuses code that has
already been through review, and together they answer most "do you support X?" questions.

## 3. The gaps, one at a time

Each section gives the extension point, the slices, what must be decided first, and what
cannot be tested without a live tenant. Slices are written so each one merges on its own and
leaves the app working.

### 3.1 Google Workspace / Cloud Identity

**Extension point.** `services/directory_idp/`. A provider module with the functions the other
three have (`base.py` names them), registered in `PROVIDERS`, `AUTH_MODES` and `OPTION_KEYS`.
The "no credential on the row but a pointer" rule applies unchanged.

**Slices.**
1. Read-only provider: list users and groups, group members, over the Admin SDK Directory
   API. Auth mode `service_account_delegated` (a service account with domain-wide delegation
   impersonating an admin) with the key behind a vault reference or `psmanaged:`; a second
   mode, `dashboard_gcp`, that reuses the dashboard's own GCP identity the way Entra's
   `dashboard_azure` does, if delegation can be granted to it.
2. Opt-in writes (`writes_enabled`): add and remove a group member only.
3. Registration from the Directories page, with the preview text updated.

**Decide first.**
- Domain-wide delegation is a powerful grant. The page must say so, and the endpoint and
  scopes must be pinned the way Okta's host list is (an SSRF and over-grant guard).
- Whether Cloud Identity Free tenants (no Workspace licence) expose the same Directory API.
  *Unconfirmed.*

**Untestable without a tenant.** Delegation, token exchange, paging. Ship with
`MockTransport` tests like the existing three and say so on the page.

**Built** (#1541, #1542, #1543). Slices 1 to 3 shipped as `directory_idp/google_workspace.py`,
behind the existing Directories preview rather than a flag of its own:
- **Read-only first:** the read scopes are `admin.directory.user.readonly` and
  `admin.directory.group.readonly`. The write scope, `admin.directory.group.member`, is
  requested only when writes are on.
- **Both auth modes:** `service_account_delegated` (a key behind a pointer) and
  `dashboard_gcp`, keyless, which signs the delegation JWT with IAM Credentials `signJwt` and
  names `roles/iam.serviceAccountTokenCreator` when that is refused.
- **Pinned hosts:** `oauth2`, `iamcredentials` and `admin.googleapis.com`.

It has run against mocks only; the page says so. The Cloud Identity Free question above is still
*unconfirmed*. See [Identity providers](../preview/directories/identity-providers.md).

### 3.2 HashiCorp Vault

Two different jobs; do them as two slice groups so the first is not blocked on the second.

**Extension points.** `config_service._EXT_PREFIXES` (add `vault://`), a `vault` adapter in
`secrets_backend_service` with the same `test` / `write` / `read` triple; and for the second
job, a source in `workload_credentials_service` or a sibling.

**Slices.**
1. **Secrets backend.** KV v2 read and write, token and AppRole auth, namespace support. A
   `vault://` reference resolves through the existing vault-allow rules (`_vault_allows`).
2. **Dynamic credentials.** Read from Vault's AWS, Azure and GCP secrets engines as a lease
   source, shaped like `workload_credential_lease` so call sites do not change.
3. **Vault as a Password Safe comparison card** for the demo profile: the same credential
   fetched both ways, with the audit trail shown side by side.

**Decide first.**
- Which auth methods. AppRole and token are simple; Kubernetes and JWT/OIDC auth would let
  the dashboard authenticate with its own SVID and store nothing, which is the better demo and
  the harder build.
- Whether Vault is a *target* (store the dashboard's secrets in it) or only a *source*
  (read what customers keep in it). The `_EXT_PREFIXES` scheme assumes the former.
- Vault's licence and the OSS-versus-Enterprise namespace difference. *Unconfirmed.*

**Trap to design against.** `config_service` resolves a reference on every read. A dynamic
engine behind a `vault://` reference would mint, and bill, a credential on each read. The
Workload Credentials design already refuses this for `wlc.generate`
(`tests/test_workload_credentials.py`); the same assertion belongs on Vault's dynamic path.

**Built** (#1547, #1548, #1549, #1550). Slices 1 and 2 shipped as `vault_service.py`, behind
a preview flag of its own (`vault_enabled`). The decisions above went this way:
- **Both target and source.** `vault://` references read KV version 1 and 2 (#1547), and Vault
  is a writable secrets backend and a migration target on the Secrets page (#1548). Only KV
  mounts are read or written; a reference to any other engine is refused, which is the trap
  above closed at the reference.
- **Token and AppRole, then JWT.** Token and AppRole came first; JWT sign-in (#1549) uses the
  dashboard's own SPIFFE identity, `vault.jwt`, so nothing is stored. On token or AppRole a
  migration to Vault leaves the sign-in secret in the database (it would be the key to Vault
  stored in Vault); on JWT there is none, and everything migrates.
- **Dynamic credentials as an issuer, not a reference** (#1550). The AWS and Azure secrets
  engines issue through `workload_credential_lease`, so the call sites did not change. Each
  cloud has one issuer, Workload Credentials or Vault. An AWS role must return an STS
  credential; an `iam_user` one is revoked and refused. GCP was left out.
- **Slice 3, the comparison card, was deferred.**

Token, AppRole, JWT, reads, writes and lease revocation ran against a real Vault 2.2.2 dev
server. The JWT was signed by a test key in the dashboard's shape rather than by the real SPIRE
server; the cloud engines ran against mocks only; namespaces and OpenBao have not been run.
The licence question above is answered on the page: Vault is BSL since 1.14, and OpenBao is the
open-source fork. See [HashiCorp Vault](../preview/vault.md).

### 3.3 Keycloak

**Extension point.** `directory_idp.PROVIDERS` for the read side, and the demo-cell pattern
([OT](../profiles/demo/ot-demo-cell.md) and [Network](../profiles/demo/net-demo-cell.md)) for
a Keycloak the dashboard builds.

**Slices.**
1. Provider: users, groups, realm roles over the Admin REST API; client-credentials auth.
2. Opt-in group membership writes.
3. A Keycloak cell: one VM or container with a seeded realm, reachable only through PRA, so
   a presenter has an IdP to point SSO and Entitle at without a customer tenant.

**Decide first.** Whether slice 3 is worth its maintenance. A cell is the only way to demo
IdP-side changes without touching a customer directory, but it adds an image to bake and
patch. Do 1 and 2 first and judge from use.

**Built** (#1544, #1545). Slices 1 and 2 shipped as `directory_idp/keycloak.py`, and both ran
against a live Keycloak 26.8.3. Four findings from that run shaped the code:
- **Users and groups only.** Realm roles were left out of slice 1; add them if a request names
  them.
- **The Admin API audience.** On 26.8, a token for the Admin API must carry the Admin API
  audience. A new confidential client gets it only from the built-in `kc-admin-api` client
  scope, so without that scope every read is a 401. The setup steps and the 401 message both
  say so.
- **Writes answer 204 whether or not anything changed,** so the provider reads the user's
  groups before each add or remove to report `changed` honestly.
- **Roles:** reads need `view-users` and writes need `manage-users`; Test reads the second
  from the token.

Slice 3, the cell, is not built, and the call on it still waits for use.

### 3.4 CI/CD workload identity (GitHub Actions, GitLab)

**Extension point.** `services/oidc_service.py` and `services/cloud_federation.py`. The
dashboard already federates *its own* SVID into three clouds; this is the other direction,
showing and governing *a pipeline's* federation.

**Slices.**
1. **Read.** For each cloud, list the identity providers and federated credentials that
   trust `token.actions.githubusercontent.com` or a GitLab issuer, and the subject claims
   they accept. This is the finding customers do not have: a trust policy that accepts any
   branch of any repo.
2. **Create.** Build the federated credential for a named repo and branch, narrow by
   default, with the same TTL and teardown discipline as other built resources.
3. **Demo cell.** A pipeline run that authenticates with no stored key, and a second run
   from a branch the policy rejects.

**Decide first.** Whether this is discovery only, as in
[cloud identity discovery](cloud-identity-discovery.md), or also provisioning. Provisioning
writes trust policy in the customer's cloud, so it falls under
[no silent tenant side effects](#guard-rails-every-slice-carries) with no exceptions.

**Built** (#1552, #1553, #1554, #1558). Slices 1 and 2 shipped as `pipeline_trust.py` (read)
and `pipeline_role_service.py` (create), behind a preview flag of their own
(`pipeline_trust_enabled`) at `/pipeline-trust`. The decision above went this way:
- **Discovery, then create.** Reads came first: AWS roles trusting a GitHub Actions or
  gitlab.com OIDC provider (#1552), then Azure federated credentials on app registrations and
  managed identities, and GCP pool providers with the service accounts their principals can
  impersonate (#1553). Each trust is judged on one scale, from *any repository* through *whole
  organisation* and *any branch* to *one branch or environment*, with *judge by hand* for what
  the reader cannot bound. A refusal is a state on the card, never an empty list.
- **Create is a second opt-in** (`pipeline_trust_writes_enabled`, off), and builds one shape
  only: one repository plus one branch or GitHub environment. On AWS it is a new IAM role with
  one managed policy (#1554); on Azure a federated credential on an existing user-assigned
  managed identity, and on GCP a provider in an existing pool plus a grant on an existing
  service account (#1558). The subject is assembled from validated parts, and the result must
  read *one branch or environment* to the discovery reader before anything is sent.
- **No silent tenant side effects.** Nothing shared is created or changed: not the AWS OIDC
  provider, nor an Azure identity or role assignment, nor a GCP pool or service account. A
  name, credential or grant that already exists is refused rather than adopted, and deletion
  touches only what carries this row's tag, subject or id.
- **The same TTL discipline.** A trust is refused when no auto-delete timer would be stamped
  on it, and the reaper tears it down through the same path as the Delete button.
- **Slice 3, the demo cell, was deferred.**

Nothing has run against a real cloud: the AWS, Microsoft Graph, ARM and GCP IAM calls follow
the providers' documentation and are tested against sample data and fakes. One risk is
documented rather than closed: a GCP grant names the pool's subject, so another provider in
the same pool that maps `google.subject` the same way reaches the service account too. See
[CI/CD workload identity](../preview/pipeline-trust.md).

### 3.5 AWS IAM Identity Center

**Extension point.** A module beside `aws_service`; the dashboard already holds AWS
credentials. If IAM Identity Center is exposed as an identity-store directory, it could also
register in `directory_idp` for the user and group browse.

**Slices.**
1. Read: instances, permission sets, account assignments, the identity store's users and
   groups.
2. Optional: register it as a directory provider so the browse UI is shared.
3. Opt-in: create and delete an assignment, for the JIT story.

**Decide first.** IAM Identity Center is **per organisation and per region, and is managed
from the management account**. The dashboard's AWS role may sit in a member account. Detect
that and fail with a plain message; do not return an empty list, which is the failure
recorded for Azure (a listing with no role returns an empty 200, not a 403).

**Built** (#1560, #1561). Slice 1 shipped as `identity_center.py`, behind a preview flag of
its own (`identity_center_enabled`) at `/identity-center`, and slice 2 as
`directory_idp/aws_identity_center.py`. The decision above went this way:
- **Read first** (#1560). One admin-only page lists the instances, permission sets (with a
  flag on `AdministratorAccess` and `IAMFullAccess`), account assignments and the identity
  store's users and groups, from the region the page is pinned to or else the dashboard's AWS
  region. Every read is capped (5 instances, 200 permission sets, 1,000 assignment calls,
  2,000 users and groups), and the page says when a cap was hit.
- **An empty list is never "nothing here".** No instance is a state of its own, *elsewhere*,
  and the page says why when it can: `organizations:DescribeOrganization` and
  `sts:GetCallerIdentity` tell a member account from the management one. A refused call is
  *Not permitted*, naming the action.
- **The identity store is a directory provider, read-only** (#1561). It registers under
  Directories beside Entra, Okta, PingOne, Google Workspace and Keycloak, signs with the
  dashboard's own AWS identity (`dashboard_aws`, no stored secret), and reads its store id
  from `sso-admin:ListInstances`, refusing registration when none is visible. It is the first
  permanent user of `READ_ONLY_IDPS`: writes cannot be turned on, and add and remove raise.
  Search is an exact match on a user or group name, because the Identity Store API offers
  nothing wider.
- **Slice 3, create and delete an assignment for JIT, was deferred.** It is the first write
  to an organisation's access, and wants the same TTL and tag discipline as §3.4 before it
  starts.

Nothing has run against a real organisation: the `sso-admin`, `identitystore` and
`organizations` calls follow AWS's documentation and are tested against fakes. See
[IAM Identity Center](../preview/identity-center.md) and
[Identity providers](../preview/directories/identity-providers.md#aws-iam-identity-center).

### 3.6 Entra PIM and Conditional Access

**Extension point.** `directory_idp/entra.py` already authenticates to Graph. This adds read
endpoints beside the users and groups it lists.

**Slices.**
1. Read: eligible and active role assignments, role-assignment schedules, and Conditional
   Access policies (names, state, conditions summary).
2. Cards for the security persona: privileged roles that are permanent rather than eligible,
   policies in report-only mode, exclusions that name a break-glass group.

**Decide first.** Graph permissions. `RoleManagement.Read.Directory` and
`Policy.Read.All` are both broad. Document the least-privilege pair and make a missing
consent a clear refusal. The existing note that Graph consent is not assumed
(`azure_service.service_principal_object_id`) applies.

**Built** (#1567, #1568, then #1569 and #1570). Slices 1 and 2 shipped as
`entra_governance.py`, behind a preview flag of its own (`entra_governance_enabled`). The
page is now **Privileged access**, at `/privileged-access`, which `/entra-governance`
redirects to. The decisions went this way:
- **Read first** (#1567). For each Entra directory registered under Directories, with that
  directory's own Graph sign-in: role definitions (with `isPrivileged`), active and eligible
  assignments from the schedule *instances* (so an activated PIM role reads as *Activated*,
  with its end), and Conditional Access policies summarised as who, which apps, conditions
  and controls. The least-privilege pair is `RoleManagement.Read.Directory` and
  `Policy.Read.All`, both read-only. A refusal names the permission, and a tenant without
  the P2 or P1 licence is *Unlicensed*, never an empty list.
- **Cards for the security persona** (#1568): privileged roles held permanently rather than
  through PIM (high), policies in report-only mode (medium), and enforced policies that
  exclude a break-glass account (info, for a person to confirm). Break-glass accounts are
  found by name, because Graph has no property for them, and are not counted as standing
  privilege. A finding whose section was not read is *unchecked*, never zero.
- **AWS has no PIM, so it gets its nearest equivalent** (#1569), as a second section of the
  same page under its own flag (`aws_privileged_access_enabled`). One read-only call,
  `iam:GetAccountAuthorizationDetails` (in `SecurityAudit`), lists the roles that grant
  admin-equivalent access and who each trust policy lets assume them, with MFA, and the IAM
  users who hold admin all the time. Cards: IAM users holding admin, admin roles another
  account or anyone can assume, and admin roles assumable in this account without MFA. The
  trust policy is the whole test: the caller's own policy, boundaries and SCPs are not
  evaluated, and the page says so. `services/aws_privileged_access.py`.
- **Entitle instead of PIM** (#1570). Entitle's Microsoft 365 admin center integration
  assigns a role directly and removes it when the grant ends, so Graph shows a live grant as
  permanent. For a directory pinned to its Entitle integration, `entra_entitle.py` reads
  Entitle's `GET /public/v1/permissions` for the pin and any Entra or Microsoft 365
  integration. A role held by the same person under an Entitle permission of type `jit` or
  `policy` is labelled *via Entitle* and not counted. Entitle's permission has no end date,
  so none is shown.

Nothing has run against a real tenant, account or Entitle instance: Graph, IAM and Entitle
calls follow each vendor's API reference and are tested against fakes. See
[Entra privileged access](../preview/entra-governance.md) and
[AWS privileged access](../preview/aws-privileged-access.md).

**Next: Insights' paths to privilege on the same page.** Each section above sees one
cloud's own grants: who a trust policy names, who holds a binding, who is assigned a role.
[Identity Security Insights](../preview/insights.md) already finds the paths that do not
show there, such as a user who can edit a role's trust policy, pass a role to a service, or
reach AWS admin from an Entra group through single sign-on. It also explains each path in
plain words with its AI. The dashboard has an Insights page that lists paths and streams
an explanation, but nothing ties a path to a row on Privileged access. Two slices:

1. **Insights on each row.** For each section, look its rows up as Insights nodes, then
   show **"Insights: N paths to this"** on each matched row, with the highest privilege and
   an *escalation* or *lateral* tag. Opening it lists the paths with their steps, each with
   an **Explain** button.
2. **Insights' paths the section does not show.** Escalation or lateral paths of
   privilege 8 or more into the section's scope (the AWS account, the GCP project, the
   Entra tenant) whose destination is not a row, cross-provider paths among them. A
   high-severity card: *Escalation paths into admin (from Insights)*.

What the Insights API gives, from its reference (read 2026-12-22, full pages):

| Need | Call | What it has |
|---|---|---|
| A row's node | `GET /v1/nodes?provider[eq]=&workspace_id[eq]=` | `id`, `display_name`, `provider`, `type`, `workspace_scope` (the AWS account or Azure subscription), `true_privilege`, `risk_score` (0–100), `properties` |
| Paths to those nodes | `GET /v1/paths?destination_id[in]=<ids>` | source, destination, `privilege` (0–10), `lateral_movement`, `privilege_escalation`, `cross_provider`, `truncated`, and a `subgraph` |
| A path's steps | in the path's `subgraph.edges` | each edge's `display_name`, `role_name`, `top_primitives` (its main permissions), `crosses_security_boundary` |
| Its explanation | `POST /v1/ai-explanations` with `{"path_id": …}` | NDJSON `text` events, then `end` or `error` |

**Decide first.**
- **How a row becomes a node.** A path's nodes carry only an Insights id, provider and
  type, with no ARN, email or object id; `/v1/nodes` has a `display_name` and a scope, and
  filters by name only one at a time. So a section lists its scope's nodes (paged, 100 a
  page) and matches each row by **provider, scope and display name**. The reference does
  not say which `properties` key holds an ARN, member or object id per provider. Matching
  by name is stated on the page, an unmatched row says *not found in Insights* rather than
  *no paths*, and the first validation check records the keys so an exact id replaces the
  name where one exists.
- **Explanations spend a budget.** 120 per user per site, refilled at one every 30
  seconds, on top of the 120-requests-a-minute limit for every call. So an explanation is
  made **only when a person asks** for one path, never for every row on load; it is
  cached by path id and the path's `current_version_timestamp`, so a repeat costs nothing
  until the path changes; and a 429 says when to retry.
- **An explanation is not evidence.** It is shown beside the path's own steps (edge, role,
  main permissions), labelled *AI explanation from Insights*, so a reader can check it.
  No finding is counted from explanation text: cards count paths, never sentences.
- **Calls per load.** One nodes listing per section (capped, with a *capped* note) and one
  `destination_id[in]` paths call per page of 100 matched nodes. The node index is cached
  for longer than the rows (ten minutes), because Insights re-scans on its own schedule.
- **Gating.** Behind its own preview flag, and only when Insights is configured. Reads
  only; the explanation is the one POST, and changes nothing. Insights' own status changes
  stay unbuilt, as on the Insights page.
- **Failure.** Insights unreachable, refused or without the `insights_ai` feature is a
  state on the section ("Insights not checked: …"), never zero paths, and never fails the
  section's own read.

**Built** (#1577, then this). Behind `insights_privileged_enabled`, in
`services/insights_privileged.py`. Slice 1 matches each row of the Entra, AWS and GCP sections
to an Insights node by provider, scope and name. Several nodes of one name are narrowed by
scope, or else reported as ambiguous. It then reads `destination_id[in]` in batches of 50.
A row with paths shows *Insights: N*, and the drawer shows each path's steps and **Explain**.
Explanations are cached by path id and version, and an error is never cached. Slice 2 reads
paths of privilege 8 or more in the section's provider and `cross_domain`. It keeps those
that escalate, move laterally or cross providers, into a node of the scope that is not a
row, and shows them on the card. A part that fails is a state of its own. Nothing has run
against a real Insights site. See [Insights on Privileged access](../preview/insights-privileged.md).

### 3.7 Cloud-native secrets, discovered

The dashboard reads and writes these three stores as *backends*. It does not *inventory*
them.

**Extension point.** The slice sequence in [cloud identity discovery](cloud-identity-discovery.md)
is the closest design; this extends its inventory to secrets. Names and ages only, never
values.

**Slices.**
1. List secrets in AWS SM, Key Vault and GCP SM: name, created, last rotated, last accessed
   where the cloud exposes it, and whether rotation is configured.
2. Join against `services/secret_hygiene.py`, so a secret the dashboard itself wrote is
   marked managed.
3. Cards: unrotated for a year, rotation off, readable by a wildcard principal.

**Decide first.** The dashboard must never read a value. Test that the listing code never
calls the value-reading endpoint, the way the workload-credential test asserts `generate`
is unreachable.

**Built** (#1563, #1564, #1565, #1566). The three slices shipped as
`cloud_secret_discovery.py`, as a **Secrets** section of the existing Cloud credentials page
rather than a page of its own. The decisions went this way:
- **Names and dates, never a value.** Each listing calls one metadata endpoint: `ListSecrets`
  on AWS (#1563), `GET {vault}/secrets` on Key Vault and `secrets.list` / `versions.list` on
  GCP (#1564). A row is a closed allowlist of fields. The tests hand each listing a client
  that fails on any other call or URL, so reaching for a value cannot pass.
- **Least privilege is metadata-only** (#1566), and the docs say which role grants exactly
  that: on Azure, *Key Vault Reader* (or a custom role with list and no get), not *Key Vault
  Secrets User*, which reads values. The dashboard's identity never needs read access to a
  secret.
- **Managed, two ways** (#1565). A secret is *managed* when it carries the dashboard's tag,
  or when a dashboard setting holds a reference to it (`aws_sm://`, `azure_kv://`,
  `gcp_sm://`). A failed join leaves the tag's answer, because *managed* is enrichment, not a
  finding.
- **Cards** (#1565): value unchanged for a year or more, rotation off, readable by anyone, and
  open to anyone under a condition (to check by hand). The age clock is the last rotation,
  else the last change, else creation. *Readable by anyone* reads the resource policy (AWS)
  or IAM policy (GCP). Key Vault is judged on neither rotation nor exposure: it has no
  rotation setting to read, and its access is not read, so neither card counts it.

Nothing has run against a real account: the listings follow each cloud's API reference and
are tested against fakes. See [Cloud credentials → Secrets](../clouds/cloud-credentials.md#secrets).

### 3.8 Red Hat OpenShift

**Extension point.** `k8s_service` and `k8s_provision`. This is a new cluster kind, not a
new registry entry: OpenShift has its own auth (OAuth server and SCCs, not plain RBAC and
PSA), its own console, and ROSA, ARO and self-managed variants with different lifecycles.

**Slices.**
1. **Register only.** Add an existing OpenShift cluster by API URL and token. Reuse the
   Kubernetes workflows that do not depend on the distribution. Do not provision.
2. Identity: map OpenShift's OAuth identity providers and Security Context Constraints into
   the existing k8s identity view.
3. Provisioning: ROSA and ARO only, as they are managed services with an API. Self-managed
   OpenShift is out of scope; the installer is a project of its own.

**Decide first.** Whether register-only is enough. It probably is, for POVs.
Cost: ROSA and ARO bill from creation and have minimum sizes that dwarf the other cluster
kinds, so slice 3 needs the existing cloud cost guardrails applied before it is reachable.

### 3.9 Hybrid stacks

Azure Local, VMware Cloud on AWS and Azure VMware Solution are VMware or Hyper-V underneath
with a cloud control plane on top, so most of what is needed exists.

**Slices.**
1. VMware Cloud on AWS and Azure VMware Solution register as a `vsphere` hypervisor
   connection with a label; the work is documentation, the private-link or ExpressRoute
   reachability, and a connection kind note so the page does not claim it is a public cloud.
2. Azure Local: read cluster and VM inventory through Azure Resource Manager and
   Azure Arc. It is not a `hyperv` connection, because the control plane is Azure's.
3. Power operations only after slice 1 and 2 have run against a real instance.

**Decide first.** Whether the existing `vsphere` kind is accurate enough. Check whether any
code assumes a vCenter is reachable from a remote agent, since these are reached over a
private link from the cloud side.

### 3.10 Auth0 and JumpCloud

Fit A, like the first three, but smaller demand.

- **Auth0:** Management API, machine-to-machine client credentials, users and roles. Tenant
  domain pinned to `auth0.com` variants.
- **JumpCloud:** v1 and v2 APIs, an API key. Directory insights is a separate surface and
  not in scope.

Build each only on a named customer request. The pattern is established by §3.1 and §3.3,
so the cost is low when it is needed.

### 3.11 AD FS and FreeIPA

- **AD FS** is federation, not a directory: it is configured, not browsed. The useful
  read is the relying-party trust list and claim rules from a domain controller, over the
  existing remote agent. It fits the Windows and Entra-hybrid notes
  (the Entra-for-AWS/GCP-Windows work: Arc or hybrid join, never direct join).
- **FreeIPA** is an LDAP directory with Kerberos and its own CLI. The existing `ldap`
  vendor field is the right start (as was done for PingDirectory), with the host-based access
  control rules read over the same path.

### 3.12 IBM Cloud, Alibaba Cloud, OpenStack

A new cloud is not a registry entry. Each existing cloud has about a dozen service modules
(VMs, images, networking, run command, listing, cost, NAT, security groups, and others) and
none shares an interface. Adding one means choosing whether to build the interface first.

**Recommendation.** Do not build these speculatively. If a named customer needs one:
1. Start read-only: list VMs and networks, feed the unmanaged-discovery path.
2. Provision only through Terraform, which already supports all three, so the dashboard
   owns less provider-specific code.
3. Treat OpenStack as a hypervisor kind (`VALID_KINDS`) before treating it as a cloud, since
   private OpenStack looks like one to this dashboard.

## 4. Order of work

```
Wave 1 (small, same pattern, parallelisable)   §3.1 Google Workspace  §3.3 Keycloak  §3.10 Auth0/JumpCloud
Wave 2 (new module beside a known one)         §3.2 Vault  §3.4 CI/CD identity  §3.5 IAM Identity Center
Wave 3 (read-only inventories)                 §3.6 PIM / CA (+ AWS, Entitle)  §3.7 cloud secrets discovery
Wave 4 (only on request)                       §3.8 OpenShift  §3.9 hybrid  §3.11 AD FS / FreeIPA  §3.12 other clouds
```

Wave 1 touches `directory_idp/` and so cannot run as parallel branches without conflicts in
`PROVIDERS`, `AUTH_MODES` and `OPTION_KEYS`. Land them one after another, or put the
registry edit in its own first commit. (They landed one after another, in five PRs. The
temporary `READ_ONLY_IDPS` gate in `directory_service` let a provider ship reads before
writes. It emptied once Keycloak's writes landed, and now holds IAM Identity Center (§3.5),
which stays read-only by design.)

## 5. Rules every slice carries

### The preview rule

Each feature is a **preview feature** until it has run against a real tenant. Add it to
`_PREVIEW_FLAGS` in `web_dashboard/api/setup.py`. The five places the Directories conversion
touched (`_PREVIEW_FLAGS`, `_PREVIEW_FLAG_CONFIG`, `_CONFIG_ONLY_FEATURES`, the wizard pairs
and the Settings integrations list) are the checklist, and graduation reverses them. Several
tests pin the list's contents (`test_cert_lab_wiring`, `test_spire_lab_wiring`,
`test_settings_integrations`); read them before editing it. A preview nav section must not
appear in `_NAV_SCOPE` (`tests/test_permission_catalog.py`).

### Guard rails every slice carries

- **No credential on a row but a pointer.** A vault ref or `psmanaged:`, never a value.
- **Writes are opt-in per connection**, off by default, as `writes_enabled` is on directories.
- **No silent tenant side effects.** When something already exists, fail loudly; never
  adopt, overwrite or "fix" it. Read-only discovery must not create anything to read with.
- **Endpoints are pinned** to the vendor's documented hosts, and a pagination cursor is
  re-validated against the API base before the bearer token follows it.
- **Ownership guards answer 404**, not 403.
- **Mocked-only is stated on the page.** A page that has only run against mocks says so.
- **A new config field needs a model field**, or the value is discarded on save; and
  removing one later crashes startup on a leftover `.env` key.
- **Docs.** A new page under `docs/` carries the audience line, is linked from its folder
  index, and a moved page breaks five surfaces (`tests/test_docs_*`).

### Overlaps with notes that already exist

- **IAM users, service principals, service accounts and their keys** are
  [cloud identity discovery](cloud-identity-discovery.md) (slices 1 and 2 built, 3 and 4
  not). Do not rebuild them here; §3.4 and §3.7 extend its inventory.
- **Entitle integrations** are [expanding the Entitle footprint](entitle-integration-expansion.md).
  A new IdP in this note should be checked against its coverage matrix first, because an
  IdP Entitle can already govern changes what the dashboard needs to show.
- **Further demo cells** are [the demo cells we do not have](next-demo-cells.md); the
  Keycloak cell (§3.3) and a CI/CD cell (§3.4) belong in its candidate list when built.
- **PAM use-case coverage** is [PAM coverage recommendations](pam-coverage-recommendations.md).

## 6. Open questions

1. **Priorities.** The ranking is mine. Customer conversations may move OpenShift above the
   directories. Which gaps have a named customer or an upcoming POV behind them?
2. **Vault as target or source** (§3.2). *Answered:* both. `vault://` is a reference and
   Vault is a writable backend; its dynamic engines are a lease issuer rather than a reference.
3. **Delegated access for Google Workspace** (§3.1): is domain-wide delegation acceptable
   to the customers asking for it, or is a read-only app password flow needed? *Partly
   answered:* both delegated modes shipped, the keyless one storing no key, with read-only
   scopes unless writes are on. Whether customers accept delegation at all is still open.
4. **Live access.** Which of these have a lab tenant available? A gap with no lab tenant
   stays preview indefinitely. *So far:* Keycloak has been run against a throwaway 26.8.3
   server, and Vault against a Vault 2.2.2 dev server (its cloud engines against mocks).
   Google Workspace has not yet been run against a tenant, CI/CD workload identity not
   against any cloud account, and IAM Identity Center not against any organisation.
5. **Whether the cloud gaps belong in this dashboard at all.** IBM, Alibaba and OpenStack
   may be better served by pointing the customer at Terraform and the remote agent.
6. **Insights node ids** (§3.6, next). Which `properties` key holds the ARN, GCP member and
   Entra object id for each provider, so rows match nodes by id rather than by name? Only a
   real Insights site can answer.
