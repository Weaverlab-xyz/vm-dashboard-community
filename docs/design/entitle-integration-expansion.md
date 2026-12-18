# Design — Expanding the Entitle footprint

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are deciding which Entitle integration the dashboard should register, link or demo next, or someone asks "does the dashboard cover Entitle's X integration?".

> **Status:** Plan, v1. **Nothing here is built.** It inventories what Entitle lists,
> compares that with what the dashboard drives today, and ranks the gaps by demo and POV
> value against effort and risk. Every Entitle-side fact is marked **confirmed** (read on
> the integration's own docs page) or **unconfirmed**. Nothing has run against a live
> Entitle tenant for this note. It ends with a slicing and the decisions needed before any
> slice starts. **v2:** slice 1 (read the unread pages) is done; §1.3 and §4 now carry what
> those pages say, and the ranking changed because of it. **v3:** the remaining pages are
> read (§1.4) and the BeyondTrust-product integrations (E1) are **demoted to last** at the
> user's direction; §4 opens with the new order.
> **Depends on:** [Entitle resource registration](entitle-resource-registration.md),
> [Entitle user-based JIT](entitle-user-jit.md) and the operator pages under
> [Entitle](../beyondtrust/entitle.md).

## 1. What Entitle lists

The index page, [About Entitle integrations](https://docs.beyondtrust.com/entitle/docs/about-entitle-integrations),
is a two-paragraph intro with no list and no links (updated 2026-05-07). The inventory
below comes from each integration's own page, found through the docs sitemap. **77 pages
were read (30 in v1, 27 in v2, 20 in v3); only the sub-guides named in §1.4 remain.** §1.3 lists both groups so nobody mistakes "not listed" for "not supported".

Two kinds of integration share the catalog, and the difference decides everything later:

- **Governed-resource integrations** grant access to something: groups, roles, accounts,
  permission sets. These are what the dashboard registers.
- **Workflow integrations** feed Entitle itself: on-call schedules (PagerDuty, Splunk
  On-Call), ticketing, notification and audit streaming. They grant nothing.

### 1.1 Governed-resource integrations (confirmed from their pages)

| Category | Integration | Governs | Setup needs | Agent |
|---|---|---|---|---|
| Cloud | AWS | Identity Center groups and permission sets, IAM groups/roles/policies, S3, EC2, Secrets; EKS and Aurora MySQL. Three methods (Basic, Temporary permission set, IAM) | per sub-guide (not read) | unconfirmed |
| Cloud | Azure | Admin roles, static groups, SSO apps, management groups, subscriptions, resource groups, AI resources | Entra app registration, client secret or federated credential, Graph application permissions, a custom `entitle-role` at management-group or subscription scope, admin consent | unconfirmed |
| Cloud | GCP | Organizations, folders, projects, BigQuery, buckets, GCE, Cloud Functions, Cloud SQL, Secret Manager, service accounts, groups, Vertex AI | a setup script creates the service account and role; key or Workload Identity Federation; domain-wide delegation for groups (optional) | optional |
| Identity | Entra ID | Static groups only | Entra app, secret or federated credential, Graph `GroupMember.ReadWrite.All` and read scopes, admin consent | not stated |
| Identity | Okta | Overview only: four sub-integrations (app access, directory sync, SAML login, webhooks) | unconfirmed | unconfirmed |
| Identity | Active Directory | Groups; optionally local admin and RDP on computers through Group Policy over SMB | service account (Domain\User), base DN, delegated control on OUs, SMB open | "might need" |
| Identity | Google Workspace | Groups and admin roles | integrator script, service-account key, domain-wide delegation | optional |
| Kubernetes | Kubernetes (incl. EKS) | Roles and cluster roles, optionally a list of resource types | external: a cluster-admin ServiceAccount token, CA cert, host (EKS also needs an `aws-auth` mapping); in-cluster: `entitle-agent-sa` | no for the token method |
| Kubernetes | GKE | Clusters and namespaces | integrator script, Admin SDK, domain-wide delegation | optional |
| Kubernetes | Rancher | Global permissions, clusters, projects | access key, secret key, API URL, Entitle Admin role; temporary users when emails do not map 1:1 | optional |
| Data | Snowflake | Roles, databases, schemas, tables, warehouses | a `SECURITYADMIN` user with an RSA key pair, a warehouse, account id | optional |
| Data | Databricks | Jobs, workspaces, clusters | admin PAT, workspace URL | optional |
| Data | MongoDB Atlas | Projects, clusters, databases, collections | Atlas API key | unconfirmed |
| Database | PostgreSQL | Databases, clusters, schemas, tables | superuser (or `rds_superuser`), host, port | only if the DB is in a VPC |
| Database | MySQL | Servers, schemas, roles (8.0+), views, tables | admin user with listed GRANTs, host, port, version; host-based grants unsupported | not stated |
| Database | SQL Server | Server and database roles | a non-`sa` login with `sysadmin`, mixed-mode auth, 1433, **2017 and 2019 only** | not stated |
| Database | Oracle | Roles and privileges, **pluggable databases only** | `SYSDBA` or DBA user, tcp/tcps or mutual TLS, service name must be a PDB | yes |
| Server | SSH ephemeral accounts | Temporary Linux users, regular or sudo, deleted afterwards. **Windows not supported** | root or NOPASSWD sudo for a listed command set, SSH key | optional |
| Server | SSH standing accounts | Existing users, via `sshd_config` `AllowUsers` | as above | optional |
| SaaS | Salesforce | Profiles, permission sets, roles | admin user, password, security token | optional |
| SaaS | Slack | Channels, user groups, workspace roles (Enterprise Grid) | app from a manifest, user OAuth token | optional |
| SaaS | Microsoft Teams | Channels and teams | Entra connection plus Graph application permissions | not stated |
| SaaS | ServiceNow | Groups, global and application roles | integration user (admin, least-privilege role or ACL update set), OAuth or password | unconfirmed |
| SaaS | Atlassian (Jira, Confluence) | Spaces, groups, Jira projects | personal API token, site admin | optional |
| Source | GitHub | Repo collaborators, teams, organization | GitHub App (recommended) or PAT; sub-pages not read | unconfirmed |
| Custom | **REST API** | Whatever your HTTP server implements: actors, assets, permissions, give/revoke, standing or ephemeral | your server, OAuth client credentials or bearer | optional; needed for private IPs |

### 1.2 Workflow and tooling pages (confirmed)

| Page | What it is |
|---|---|
| PagerDuty, Splunk On-Call | On-call data for birthright policies and approval workflows. Grants nothing. Syncs on a schedule. |
| Datadog | Credentials page only; what it governs is not stated. |
| [Terraform provider](https://docs.beyondtrust.com/entitle/docs/entitle-terraform-provider) | Manages Entitle itself: integrations, workflows, resources, roles, policies, permissions, bundles, agent tokens. Default endpoint `https://api.entitle.io`. **This is what the dashboard already drives.** |

### 1.3 Read in v2 (confirmed from their pages)

| Integration | Governs | Setup needs | Agent |
|---|---|---|---|
| **Password Safe** | Managed Accounts (and application-type accounts). Access starts as an SSH link, an RDP file or a copied password | **Password Safe Cloud only; not on-prem. Version 24.3 or later.** Each managed account must have *API Enabled* = Yes or it is invisible. An API Registration with an API Access Policy that has at least one authentication rule (an IP range). An Application User (client id and secret). A delegation group (the app user and the requester must share one). Group feature permissions, Read Only: Password Safe Account Management, Password Safe System Management, User Account Management. A smart group with the Requestor and Approver roles and the Active session reviewer role. Connection fields `url` (must include `/BeyondTrust/api/public/v3`), `client_id`, `client_secret`. **Slack or Teams must already be integrated with Entitle** | no (Entitle cloud or a hosted agent) |
| **Privileged Remote Access** | Asset groups (the integration's own name for them is older), group policies, vault accounts, vault account groups, teams | An administrator user with an API account: **Command API Full Access; Configuration API Allow Access plus Manage Vault Accounts**; OAuth client id and secret. PRA 24.3.1 or later is *recommended*. `host` (no scheme), `client_id`, `client_secret`, optional `options.exclude_asset_types` | no |
| **Remote Support** | The same five asset types as PRA | The same as PRA (the page still says "Privileged Remote Access user" in places) | no |
| Active Directory (v1) with the page's GPO detail | Groups; optionally **local admin and RDP on computers**, applied through Group Policy over SMB | service account, base DN, delegated OU control, SMB | "might need" |
| **Intune** | **Remote Desktop and Administrator permissions on PCs** | Entra app with a client secret (federated credentials unsupported); Graph `DeviceManagementConfiguration.ReadWrite.All`, `DeviceManagementManagedDevices.Read.All`, `Directory.ReadWrite.All`, `Group.ReadWrite.All`; sync every 8 h unless the optional privileged-operations scope is granted | optional |
| Jamf Pro | Policies, users, computers, mobile devices, Mac and mobile apps | basic auth, or OAuth client credentials on Jamf Pro 10.49+ | optional |
| Okta access management | Groups, custom and administrative roles, application assignment | API Services app, public/private key, scopes `okta.users.read`, `okta.groups.manage`, `okta.groups.read` (+ `okta.roles.*`, `okta.apps.*`); **full function needs Super Administrator**, partial mode cannot give or revoke | no |
| Okta directory connection | **A source-of-truth sync, not a grant:** groups, users, managers | same app, `Group Membership Administrator` only | no |
| Okta webhooks | Event hooks so Entitle sees changes at once | **the URL and the authentication secret are provided by Entitle on request**, so this step cannot be automated | n/a |
| PingOne | Groups, optional built-in and custom admin roles | environment id, region, a Worker app with Identity Data Admin | no (cloud service) |
| JumpCloud, OneLogin | Groups (JumpCloud); admins, roles, groups, users (OneLogin) | an API key (JumpCloud); API credentials with *Manage all* (OneLogin) | no |
| GitHub App (recommended) | Repository collaborators, org and team members | a GitHub App with Administration and Members read-write; installation id, app id, private key | no |
| GitLab | Groups; projects on self-managed only | a personal access token with `api` | unconfirmed |
| Terraform Cloud | Teams | an organization token | unconfirmed |
| AWS, three methods | **Basic:** SSO groups and permission-set assignees. **Multi-account:** temporary permission sets named `entitle-<String>` plus IAM, S3, EC2 and Secrets Manager. **IAM single account:** EC2, S3, IAM roles | **an IAM role that trusts Entitle's role ARN with an `sts:ExternalId` condition** (named `EntitleBasicIntegrationRole` for Basic), plus inline policies; multi-account adds a same-named role in every sub-account | optional |
| Oracle Cloud Infrastructure | Membership of OCI groups only | an admin-group user, a service account, a four-statement policy, an API key pair | optional |
| GCP PostgreSQL | Databases, schemas, servers, tables on Cloud SQL | **agent required**; a service account with Cloud SQL Admin and Project IAM Admin; domain-wide delegation; a `cloudsqlsuperuser` role | **yes** |
| MongoDB Atlas (key page) | Projects, clusters, collections, databases | **an API key with Organization Owner**; an IP access list entry; options `connect_to_clusters`, `read_only`, `use_privatelink_endpoint` | unconfirmed |
| Teleport, HashiCorp Boundary | Teleport role scopes; Boundary roles and groups | an identity file (Teleport); admin password plus auth-method id (Boundary) | unconfirmed |

Workflow pages read in v2:

| Page | What it is |
|---|---|
| **Audit-log streaming**, Microsoft Sentinel | An **outbound webhook from Entitle** (Org settings, Audit logs) carrying tenant changes and permissions granted and revoked. Entitle **disables the webhook automatically after repeated delivery failures**, and while it is disabled new approval steps for that webhook escalate to Entitle administrators. Sentinel's guide uses a Logic App and a Log Analytics custom log. Authentication is defined per SIEM guide (unconfirmed). |
| **Jira Service Management** | Links an open or in-progress ticket to an Entitle request; the permission is revoked when the ticket moves to Done. A personal API token against a subdomain. |
| ServiceNow On-Call, Opsgenie | **Read-only** on-call sync (HH:05 and HH:35) so a workflow can restrict approvers to whoever is on call. ServiceNow needs Washington DC (2024) or newer and an OAuth client-credentials grant. |

**Entitle's source IPs, from the pages above:** EU 34.243.199.171, 54.216.133.226; US
52.45.229.219, 54.88.235.213, 3.224.15.134; CA 35.182.218.208, 15.156.179.153. Any target
that restricts API access by source address (Password Safe's API Access Policy, the Atlas
access list) must allow the region of the Entitle tenant.

**Not read in v2** (all read in v3, §1.4): Bitbucket, Azure DevOps, Jenkins, Cloudflare,
SharePoint, Microsoft 365 admin center, Google Drive, 1Password, Marketo, NetSuite, Tableau,
Zendesk, Twingate, DocuSign, Elasticsearch, Grafana, JumpCloud admin, Coralogix, Sumo Logic
and Chronicle.

### 1.4 Read in v3 (confirmed from their pages)

Governed resources:

| Integration | Governs | Setup needs | Agent |
|---|---|---|---|
| **Grafana** | Teams (Admins, Members); organizations (Admins, Editors, Viewers). **Self-hosted supported** | a user with *Grafana Admin* and *Organization Admin* on every org; `host`, `port` (usually 3000), `username`, `password`. No token | optional |
| **Jenkins** | Global, node and item roles | an admin user, the *Role-based Authorization Strategy* plugin, `host`, `port`, `username`, `api_token`, `ssl` flag. (The page says port "433", probably 443.) | optional |
| Elasticsearch | Roles in **Elastic Cloud** (self-managed not mentioned) | an Elastic Cloud admin; `cloud_id` plus basic auth or a Personal API Key | optional |
| Bitbucket | Repository permissions in workspaces; has a *Readonly* option | an Atlassian API token with seven Bitbucket scopes; `email`, `app_token` | optional |
| Azure DevOps | Projects, project groups, repositories. **Only allow-access requests supported** | a PAT with Code Read, Graph Read & manage, Identity Read, Project and Team Read, Security Manage; `access_token`, `organization_name` | optional |
| Cloudflare | **Unclear.** Two sections, "admin" and "ZeroTrust", with different token permissions and no statement of what each governs | `token`, `account_id` | unconfirmed |
| Twingate | "Group management features" (no resource list) | a Read & Write API token, `url`, `token` | optional |
| JumpCloud Admin | Admin roles; **ephemeral accounts supported** | an API key, no scopes named | optional |
| Microsoft 365 admin center | Admin roles | an Entra app with `RoleManagement.ReadWrite.Directory` and `User.ReadWrite.All`; **can reuse the Entra ID integration's app**; a new secret means a new integration | optional |
| Microsoft SharePoint | Groups | an Entra app with a *certificate* (no federated credentials) and `Sites.FullControl.All`, a high-privilege permission | optional |
| Google Drive | Files and folders, plus groups and users; `options.read_only` | the integrator script, domain-wide delegation, scopes including `drive` | optional |
| 1Password | Vault permissions only. **User and group management not supported** | a Manager in the Owners group, secret key, email, password | optional |
| Tableau | Groups (Member), sites (five roles). Written for Tableau Cloud | a personal access token from a site admin, `site_id`, `server_url` | optional |
| NetSuite | Roles | the heaviest setup read: two custom roles, two access tokens, an integration record, token auth and SuiteAnalytics enabled | optional |
| DocuSign | Groups, signing groups, permission profiles | a **developer** account, JWT consent, **20 API calls and a Go-Live review before it can be promoted to production** | optional |
| Marketo, Zendesk | **Unconfirmed** (thin pages: credentials only) | Marketo: client id and secret, org URL. Zendesk: email, API token, base URL | unconfirmed |

Audit-log webhooks:

| Receiver | How Entitle authenticates to it |
|---|---|
| Coralogix, Sumo Logic | **The URL is the credential.** The receiver generates it and Entitle's form takes only a name and that URL. |
| Chronicle | Two static API-key headers (`X-Webhook-Access-Key`, `X-goog-api-key`). The Entitle form described has only name and URL, so **how the headers are supplied is unconfirmed.** |

None of these pages mentions a signature. Entitle's form takes a name and a URL, so a
dashboard receiver should expect **a secret in the URL path**, not a signed body.

**Still not found after 77 pages:** AKS as its own integration (the Kubernetes page covers
EKS and no page mentions AKS), a Windows server or endpoint integration other than Active
Directory (GPO local admin and RDP) and Intune (PCs), a standalone Redshift or BigQuery
integration, and any statement on the Entitle API or Terraform provider on a per-integration
page. **The source of Entitle's role ARN and external id** (needed for every AWS method) is
shown in the console's setup flow; whether the API or the provider returns it is
**unconfirmed**, and it decides whether E2 can be scripted.

## 2. What the dashboard does today

Read from the code and the operator pages, not from memory.

| Dashboard capability | Entitle integration it creates or uses | Where |
|---|---|---|
| Linux VM build (AWS, Azure, GCP, on-prem agent hosts) | SSH ephemeral accounts | `entitle_registration_service.register_ssh_host` |
| Cloud database build | PostgreSQL, MySQL, Oracle (PDB service name), and **MongoDB Atlas** (`register_atlas`) | `register_database`, `clouddb_entitle` |
| SQL Server | **Gated off** for every managed flavor (needs `sysadmin`) | `_ENTITLE_VIABLE_SQLSERVER_PROVIDERS` is empty |
| Kubernetes (EKS, AKS, GKE, Rancher-managed) | Kubernetes; the agent is Helm-installed once per environment | `register_kubernetes`, `k8s_entitle_agent` |
| Rancher | Rancher | `register_rancher` |
| Portainer | **REST API**, ephemeral mode, served by the `portainer_access` Cloud Function (Portainer has no connector) | `register_rest`, `docs/cloud-services/portainer/entitle.md` |
| Cloud Functions (`db_grant`, `azure_role_grant`, `portainer_access`) | **REST API** adapters, so a private target gets a grant | `cloud_function_service`, `docs/cloud-services/functions/entitle-rest.md` |
| OT demo cell, POV accessor | REST API adapters | `ot_faas_service`, `pov_ot_adapter`, `pov_accessor_entitle` |
| Directories (AD, Entra, Okta, PingOne, LDAP) | **Linked, not registered:** the operator connects the directory in Entitle and the dashboard pins that integration (`entitle_directory_link`) | `APPLICATION_HINTS` |
| Virtual applications | Friendly roles over a linked directory's groups, with three approval tiers | `entitle_virtual_app_service` |
| Persona bundles | One bundle per job function per cloud or AD, over the directory group, the **cloud's own Entitle integration (operator-created, pinned)** and the dashboard's own groups | `entitle_persona_bundles` |
| Machine-identity JIT | The dashboard's own cloud writes, as access requests | `entitle_service.request_target` |
| Dashboard permissions | Entitle grants the dashboard's own groups (REST, or Entra groups) | `entitle_user_grants` |
| POV | A per-POV Entitle tenant, agent (single-node k3s), and the same registrations | `pov_entitle_agent`, `pov_cards._ENTITLE_CARDS` |

Cards today: six POV cards (`pov-cloudops-jit-vm`, `pov-devops-ephemeral-ssh`,
`pov-itops-ask-for-elevation`, `pov-dba-jit-grant`, `pov-security-no-standing-access`,
`pov-sre-incident-access`) plus the OT card `pov-ot-jit-hmi-access`, and demo cards across
the Cloud Ops, DevOps, DBA, IT Ops, Security and OT personas gated on `entitle_enabled`.

## 3. Coverage matrix

Columns: **Prov** = the dashboard can build the target. **Reg** = it can create the Entitle
integration for it. **Demo** and **POV** = a card exists. **Doc** = a page exists.
*link* means the dashboard only pins an integration the operator made.

| Entitle integration | Prov | Reg | Demo | POV | Doc | Note |
|---|---|---|---|---|---|---|
| SSH ephemeral | yes | **yes** | yes | yes | yes | the anchor use case |
| SSH standing | yes | no | no | no | no | same VMs, different mode |
| PostgreSQL | yes | **yes** | yes | yes | yes | |
| MySQL | yes | **yes** | yes | yes | yes | |
| SQL Server | yes | gated off | no | no | yes | `sysadmin` is unobtainable on managed flavors; whether a self-hosted SQL Server on a VM can be built was **not checked** |
| Oracle | yes | **yes** | yes | yes | yes | PDB only |
| MongoDB Atlas | yes | **yes** | yes | yes | partial | |
| Kubernetes | yes | **yes** | yes | partial | yes | AKS page unconfirmed |
| Rancher | yes | **yes** | yes | no | yes | |
| REST (Portainer, functions, OT) | yes | **yes** | yes | yes | yes | |
| Active Directory | yes | *link* | yes | no | yes | virtual apps and AD bundles |
| Entra ID, Okta, PingOne, LDAP | yes (directories) | *link* | yes | no | yes | |
| **AWS** | yes | **no** (operator-made) | yes (bundles) | no | yes | |
| **Azure** | yes | **no** | yes | no | yes | |
| **GCP** | yes | **no** | yes | no | yes | |
| Google Workspace | no | no | no | no | no | |
| **Grafana, Jenkins** | **could be stood up in a container** | no | no | no | no | self-hosted supported (Grafana); see E10 |
| Elasticsearch | no | no | no | no | no | Elastic Cloud only |
| Bitbucket, Azure DevOps, GitLab, Twingate, Cloudflare | no | no | no | no | no | SaaS the dashboard does not build |
| Microsoft 365 admin center (Entra admin roles) | partial (Entra directories) | no | no | no | no | E11 |
| GKE | yes | no (covered by Kubernetes) | no | no | no | |
| Snowflake, Databricks | no | no | no | no | no | no provisioning at all |
| GitHub, GitLab, Bitbucket | no | no | no | no | no | |
| Salesforce, Slack, Teams, Jira, ServiceNow, Zendesk | no | no | no | no | no | |
| PagerDuty, Splunk On-Call, Opsgenie | no | no | no | no | no | workflow, not grants |
| **Password Safe, PRA, Remote Support** | yes (all three) | **no** | no | no | no | pages now read (§1.3); PS is Cloud-only, 24.3+ |
| SIEM and audit streaming | partial (webhook sink) | no | no | no | no | |

The demo and POV columns come from a keyword search of `personas.py` and `pov_cards.py`, so a *no* means "no card found", not a proof; re-check before building a card.

Reading it: **the dashboard registers everything it builds that Entitle has a connector for**
(except SQL Server). The gaps are targets it does not build, and the three clouds and
directories where it relies on the operator creating the Entitle side by hand.

## 4. Recommendations, ranked

Ranking is demo and POV value first, then effort, then risk. A **write** here means a
write against the customer's Entitle tenant, which needs a deliberate permission decision.
**No RBAC scope is added by any item below**: adding one silently revokes it from every
explicitly-permissioned user. Each write is gated by the existing Entitle flags plus an
explicit per-action confirmation instead (§5).

### Priority order (v3)

The BeyondTrust-product integrations (E1) are **last**: the user wants other footprint
first. The order is by demo and POV value against effort, using only what the dashboard
already builds or can stand up:

1. **E3** cards and docs for what is already registered (no new target).
2. **E9** local admin on a Windows server through Active Directory (no new target, and it
   pairs with the EPM-for-Windows work).
3. **E10** a self-hosted app that Entitle governs (Grafana or Jenkins in a container). **Grafana built** (PR #1519).
4. **E2 and E5** guided cloud and directory setup with read-back (unblocks bundles).
5. **E11** Entra admin roles (the Entitle half of the PAM note's Entra-role gap).
6. **E4** self-hosted SQL Server.
7. **E6, E7** guidance and one reference page (E7 is now complete: §1 is the full list).
8. **E8** the Entitle audit feed (adds an inbound endpoint).
9. **E1** BeyondTrust products as Entitle integrations (demoted, but its measurement is done).
10. **E12** authenticate to Entitle with a Pathfinder workload identity (REST half already built; the Terraform provider is the open half; see E12).

### E1. Register the dashboard's own BeyondTrust products as Entitle integrations (demoted to last in v3; requirements confirmed)

**Demoted in v3**: kept because the requirements and the measurement below are already
done, but it is the last item to build. Entitle lists **Password Safe, Privileged Remote
Access and Remote Support**, and the pages are read (§1.3). The dashboard builds PRA and Password Safe tenants for every POV and
demo, so "Entitle grants a PRA asset group, a vault account or a Password Safe account" is
the cleanest one-platform story available, with no new target to build.

What the pages settle:
- **Neither PRA nor Remote Support needs an agent.** The credential is an OAuth client
  (client id and secret) on an API account with *Command API: Full Access* and
  *Configuration API: Allow Access + Manage Vault Accounts*. The dashboard already drives
  PRA's Configuration API through its tenant credentials, so **check whether the account
  it holds has Command API Full Access**: if not, a second API account is needed.
- **Password Safe is Cloud only, version 24.3 or later.** That is a hard limit. Any POV or
  demo whose Password Safe is self-hosted or older **cannot** use it, and the card must say
  so rather than fail at registration. Which of the dashboard's Password Safe tenants are
  cloud is not recorded in this note.
- **Password Safe needs seven things on the Password Safe side** (§1.3): API Registration
  with an IP-range access policy, an application user, a delegation group, three Read Only
  feature permissions, a smart group with Requestor and Approver, and *API Enabled* on every
  managed account. Missing the last one makes accounts invisible with no error. The
  dashboard's Password Safe onboarding does some of this; **which of the seven it already
  does is the first thing to measure.**
- **Entitle's source IPs must be allowed** by Password Safe's API Access Policy (§1.3). A
  tenant restricted to the dashboard's own address will register green and sync nothing.
- **Slack or Teams must be integrated with Entitle first** for Password Safe (the page's
  stated prerequisite for file sharing). A POV Entitle tenant without one cannot use it.
- Both PRA and Remote Support pages recommend **24.3.1 or later** for real-time console
  updates (a recommendation, not a stated minimum).

Calls and cost: one `entitle_integration` through the existing Terraform path, with
`exclude_asset_types` to limit what Entitle sees (a cheap way to keep a POV's integration
to asset groups only; the option's literal value is `jump-group`). Teardown destroys it with the POV. **Write:** yes, one integration per
tenant, plus a client secret stored for it. **Cannot verify without a live tenant:**
whether an approved request actually changes an asset group's membership or releases a
password.

Recommended order: PRA first (no agent, no version wall, fewest prerequisites), then
Remote Support (same code, different `application`), then Password Safe (most setup, the
cloud-only limit).

#### E1 measured against the code (slice 1a)

Read from `runners/ui-robot/robot/flows.py`, `services/ps_api_service.py`,
`services/ps_resource_service.py`, `services/pov_ps_config.py`,
`services/bt_tenant_verify.py` and the POV tenant docs. No tenant was queried.

| E1 prerequisite | Today | Result |
|---|---|---|
| PRA API account with Command API Full Access, Configuration API Allow Access, Manage Vault Accounts | The tenant robot makes it exactly that (`_ensure_pra_api_account`), and the manual path in `standing-one-up.md` says the same | **Met on a POV tenant by construction.** The install-wide PRA account is only documented as a Configuration API pair, so **not recorded** there |
| PS: API Registration with an API Access Policy admitting Entitle | The robot makes one named `playwright-app` and admits **PRA's egress addresses**, capped at 10 (`MAX_TENANT_IPS`) | **Gap.** Entitle's addresses are not admitted. They are two to three per region, so they fit, but it is a change to the robot |
| PS: Application User | The robot makes one named after the tenant | Met |
| PS: delegation group shared with the requesting user | A group named after the tenant holds the app user | **Unknown.** Entitle's condition is that the app user and *the user requesting* share a group; the requesters are the customer's users, which the dashboard does not choose |
| PS: Read Only on Account Management, System Management, User Account Management | The group has **Full control** on eleven features, which include the first two and *User Accounts Management* | Met as a superset. The page writes "User Account Management" and the dashboard "User Accounts Management"; assumed the same feature, **unconfirmed** |
| PS: a smart group with Requestor, Approver and Active session reviewer | The runbook lists "requestor and approver groups" as a step (Step 11) and smart rules as "created in the console"; the public API note says smart rules have **one creatable shape only** | **Not automated.** Treat as manual, and the Active session reviewer role was not found anywhere |
| PS: *API Enabled* on every managed account | Both account-creating Terraform blocks set `api_enabled = true` (`ps_resource_service`) | **Met for what the dashboard onboards.** An account added by hand is invisible to Entitle |
| PS: Cloud, 24.3 or later | `_verify_password_safe` checks the token and `SignAppIn`, and reads no version. The operator doc says Password Safe is "hosted or on-prem" | **Unrecorded.** No field, no check. This is the hardest wall: it cannot be worked around |
| Entitle: Slack or Teams already integrated | The dashboard lists a tenant's Entitle integrations for directory linking (`entitle_directory_link`, `/public/v1/integrations`) | **Checkable with a read.** The same call could report "no Slack or Teams integration" before registering; whether the Slack or Teams `application` name matches is unconfirmed |

Reading it: **PRA is ready to build** on a POV tenant, and its Verify can be the same
Configuration API read the dashboard already does. **Password Safe is three changes away**
(admit Entitle's addresses, a version and cloud check, and a guard for the missing smart
group and chat link) and one unknown (the delegation group). Build PRA, then Remote
Support, and give Password Safe a *preflight* that names each missing item instead of
registering and failing silently.

### E2. Register the three clouds as Entitle integrations, so a bundle's "cloud" component is no longer hand-made

Persona bundles need the AWS, Azure and GCP integrations, which the operator creates and pins
today. The dashboard holds a cloud identity for each. Registering them is the largest
**effort** here, because Entitle needs powerful roles (Azure: Graph `Group.ReadWrite.All`
and a custom role; GCP: an org-level role; AWS: Identity Center). That is a new standing
credential in the customer's tenant, so it is **not recommended as automatic**. Recommend
instead a **guided, read-back path**: show the exact setup script and permissions per cloud,
let the operator run it, then verify the integration exists and has synced. Value: removes
the manual step that blocks bundles. Risk: low (read-only verification).

What the AWS pages add: **all three methods use an IAM role that trusts Entitle's own role
ARN with an `sts:ExternalId` condition**, and multi-account adds a same-named role in every
sub-account. Both values come from the console's setup flow. **If the Entitle API or the
Terraform provider does not return them, the dashboard cannot script the AWS side at all**,
which is another reason to keep it guided. In the dashboard's *own* sandbox account the
trust is the dashboard's to write; the open question is only where Entitle's ARN comes from.

### E3. Close the card gaps for what is already registered (small, no new infrastructure) — **partly built**

**Correction after reading the code (v3):** the first draft proposed Rancher and Kubernetes
*POV* cards. A POV does not provision Kubernetes, Rancher or Portainer (its only cluster is
the single-node k3s that hosts the Entitle agent), so a POV card for them would describe
something the POV does not have. They are **estate-only**, and the persona cards already had a Kubernetes
card (`sre-k8s-jit-rbac`).

Built on `claude/entitle-cards-k8s-ad`, **uncommitted to any PR at the time of writing**:
- `sre-rancher-jit` and `sre-portainer-jit` (demo, SRE persona): both integrations were already
  registered and documented, and neither had a card. Portainer's goes through the
  `portainer_access` Cloud Function adapter, so it also needs **Cloud functions**.
- `itops-windows-local-admin` (E9): see E9.

Still open: an **SSH standing versus ephemeral** card, which needs a second registration mode
per VM and is therefore code, not a card; the MongoDB Atlas doc; and bundles and virtual apps
on a POV that has a directory and a cloud.
Effort: small. Risk: none new.

### E4. Self-hosted SQL Server on a VM (unblocks a gated-off connector)

Managed SQL Server cannot grant `sysadmin`, so the connector is gated off everywhere. A
SQL Server on a dashboard-built Windows VM (or Linux container) **can**. The connector
supports 2017 and 2019 only (confirmed), which constrains the image. Value: Windows and
SQL Server are a common customer estate. Effort: medium (a VM build option plus the
existing `register_database` path). Cannot verify without a live SQL Server and tenant.

### E5. Directory-side registration for Entra and Okta (medium, mostly read; Okta now read)

Today the operator connects the directory in Entitle and the dashboard pins it. Entra ID
needs a Graph app and admin consent. Okta is now confirmed to be **two separate things**: the
*directory connection* (a source-of-truth sync of groups, users and managers, needing only
`Group Membership Administrator`) and *access management* (grants; **full function needs Super
Administrator, and partial mode cannot give or revoke**). Okta's webhooks need a URL and a
secret **that Entitle provides on request**, so they cannot be set up by the dashboard at
all. Offer the guided read-back of E2 rather than creating an app registration or an Okta
service app with admin scopes in a customer tenant. PingOne is the easy one (a Worker app
with Identity Data Admin, no agent) and the dashboard already links it.

### E6. Workflow integrations: on-call, ticketing, SIEM (read; mostly guidance) — **guidance written**

Written into `docs/beyondtrust/entitle/supported-integrations.md`; nothing to build.

- **Jira Service Management** is the one that matters: a request can be tied to an open
  ticket and **revoked when the ticket moves to Done**. That is a ticket-driven revoke the
  dashboard's own ticket callback does not do. Decide which owns approval per use case
  rather than running both on one request (decision 5).
- **On-call (PagerDuty, Splunk On-Call, Opsgenie, ServiceNow On-Call)** is read-only and
  lets a workflow restrict approvers to whoever is on call. It needs the customer's
  on-call tool; the dashboard has none to build. Document, do not build.

### E7. Targets the dashboard does not build (decline, or document) — **reference page written**

`docs/beyondtrust/entitle/supported-integrations.md`.

Snowflake, Databricks, GitHub, Salesforce, Slack, Teams, Jira: the dashboard builds none, so
registering one would mean standing up a SaaS tenant or pointing at the customer's. That is
the customer's Entitle console, not the dashboard's job. Recommend a **single reference
page** listing what Entitle supports beyond the dashboard, linking each integration's page.
No code. §1 is now the complete list, so the page can be written from it. Notable
limits to carry over: 1Password cannot manage users and groups, Azure DevOps supports
allow-access requests only, DocuSign needs a developer account and a Go-Live review, and
Elasticsearch means Elastic Cloud.

### E8. Entitle audit-log streaming into the dashboard (read; a possible closeout input) — **built**

Built: a secret-URL receiver, a stored feed and an "Entitle" section in the POV evidence report
(`docs/beyondtrust/entitle/audit-feed.md`). The event shape and the request id's placement in it are
unconfirmed against a live tenant.

Entitle can **post its audit log to a webhook** (tenant changes, permissions granted and
revoked). That would let the POV closeout's access-evidence report include **what Entitle
granted, to whom and when**, beside what the dashboard already records. It needs a new
**inbound, credentialed endpoint** on the dashboard (the same class of risk as the ticket
callback, with the same throttle), and **Entitle disables a webhook after repeated delivery
failures**, so a dashboard outage silently stops the feed and escalates approvals to
Entitle administrators. **Read in v3:** for Coralogix and Sumo Logic the URL is the credential
(the form takes only a name and a URL), and Chronicle uses two API-key headers of which the
supply path is unconfirmed. So the receiver should be a secret URL path, not a signed body. Defer until E1 and E3 are done; it is the one item that adds an inbound
surface.

### E9. Windows endpoints and servers through Active Directory and Intune (new) — **card built**

The demo card `itops-windows-local-admin` and the operator page
`beyondtrust/entitle/windows-local-admin.md` are on `claude/entitle-cards-k8s-ad`. The dashboard
registers nothing for it: the Entitle integration and its computer-access option are made in
the Entitle console, and the card says so. Unrun against a live domain.


No Windows-specific Entitle integration exists, but two cover it: **Active Directory can
grant local administrator and RDP on computers through Group Policy over SMB**, and
**Intune grants Remote Desktop and Administrator on managed PCs**. The dashboard already
registers AD directories and builds Windows servers (and EPM for Windows is in flight). A
card that grants "local admin on this Windows server for an hour" through an AD group is
the Windows counterpart to the SSH card, with no new target. Needs the AD integration's
optional GPO feature enabled and SMB open to the domain controller; whether the agent is
required is "might need" on the page. Intune is for PCs, not servers, so it fits a laptop
story, not the lab. Cannot be verified without a live domain and tenant.

### E10. A self-hosted app that Entitle governs (new in v3) — **Grafana built**

Built in PR #1519: a Grafana stack deployed on a Portainer environment and registered as an Entitle
Grafana integration with a generated admin login; retire removes both. Jenkins is not built. The
application name and connection keys are unconfirmed against a live tenant.

Two integrations can be pointed at software the dashboard can stand up itself:
**Grafana** (teams and organization roles; the page says self-hosted is supported; a
username and password, no token) and **Jenkins** (global, node and item roles; needs the
Role-based Authorization Strategy plugin and an API token). The dashboard already runs
containers (Portainer, Kubernetes, k3s), so a lab could deploy one with an admin it
controls and register it, showing Entitle governing an *application's* roles rather than
infrastructure. That is a different story from SSH and databases and needs no customer
SaaS. Effort is medium: a deploy path, a registration function in the style of
`register_kubernetes`, a teardown, a card, a doc. **Reachability is the catch:** Entitle's
cloud must reach the app, or the Entitle agent must, which is the same "agent-brokered
reach" trap as every private target. Entitle's page says nothing about Grafana version
limits. Pick one app first; **Grafana is simpler** (one admin login, no plugin). Cannot be
verified without a live Entitle tenant and a reachable instance.

### E11. Entra administrative roles (new in v3) — **guided page and card built**

Built: `docs/beyondtrust/entitle/entra-admin-roles.md` and the IAM operator card
`iamops-entra-admin-role-jit`. Guided only: the dashboard creates nothing. Not run against a tenant.

Entitle's Azure integration lists admin roles, and the **Microsoft 365 admin center** page
governs Entra admin roles directly (`RoleManagement.ReadWrite.Directory`), reusing the Entra
ID integration's app. The PAM coverage note's gap 6 asks for an Entra role-elevation story.
The dashboard already registers Entra as a directory and uses Entra groups for user JIT, so
a card "an hour of *Security Reader* in Entra" is mostly doc and wiring, and **the
permission is a standing high-privilege one on the customer's Entra** (the app can assign
directory roles). Treat it as guided setup, never automatic, like E2.

### E12. Authenticate to Entitle with a Pathfinder workload identity (new, from the user) — **REST half already built**

The user notes that the Entitle API can use workload identity on Pathfinder. **The dashboard
already does this for its own REST calls:** `entitle_public_api` honours `entitle_auth_mode =
workload` through `bt_platform_identity` (the Entitle gateway path is a guess, a panel field, and
unverified against a live tenant; see `docs/beyondtrust/platform-identity.md`). Customer tenants stay
on their own token by design.

**What it does not cover is the Terraform provider.** Every registration this plan discusses
(`register_*` in `entitle_registration_service`) goes through the `entitleio/entitle` provider,
which `bt_platform_identity` documents as accepting only a key. So the stored `entitle_api_key`
is still needed for registration even with workload auth on.

Open, and the only real E12 work: whether the provider can be given a token minted from the identity
(or a short-lived key), and what Entitle's documentation says. Until then, nothing to build.

## 5. Constraints that apply to every slice

- **Write permission, no new scope.** Gate on `entitle_enabled` plus
  `entitle_registration_enabled` and an explicit confirm in the request body, as the current
  registration routes do. Adding a scope silently revokes it from explicitly-permissioned users.
- **No silent tenant side effects.** On "already exists", fail loudly and name the
  integration; never adopt or overwrite. Registration stays non-fatal to the build, and
  teardown is wired to the resource's own teardown.
- **Never seed a secret into the registry from the install's own settings** (the same
  rule the Insights tenant followed).
- **Known Entitle traps recorded in the repo:** the API URL is **regional**; `permissions`
  is a **map**, not a list (an array fails on one route while assets and actors sync
  green); the **Terraform Provider API Key outranks the API Token**, so a 401 means rotate
  both; AKS needs the right `kmsType`; for a private target Entitle reaches it **through
  the agent**, so a green registration can still fail at login; and an **agent pairing can
  look green while it is not**. A new integration type inherits all of them.
- **Tests:** `test_entitle_viability` pins the SQL Server truth table. Any change to
  registration touches `entitle_registration_service`, which is 1,590 lines: add a module
  rather than growing it (see the module-splits note).

## 6. What cannot be verified without a live tenant

Everything in §4. The pages describe what each integration needs; none of it was tried.
Whether the dashboard's existing PRA and Password Safe credentials meet those needs is a
code-and-record check (slice 1a), not a tenant check. Whether a registered integration
**syncs** and a request **grants** is observable only in Entitle's audit log, and whether
Entitle's role ARN and external id are available to a script is unconfirmed.

## 7. Proposed slicing

1. ~~**Read the unread pages (no code).**~~ **Done in v2.** It settled E1's requirements,
   E5's Okta split, E6 and E8, and added E9.
1a. ~~**Measure before E1 (no code).**~~ **Done** (the table under E1). PRA is met on a POV
   tenant; Password Safe has three gaps and one unknown. No tenant record was read, so which
   real tenants are Cloud 24.3+ is still unknown.
2. **Cards and docs for what is already registered (E3, small).** Rancher and Kubernetes POV
   cards, an SSH standing versus ephemeral card, a Mongo Atlas doc, the E7 reference page.
3. **Guided cloud and directory setup with read-back (E2, E5).** A page per cloud showing the
   exact script and permissions, a Verify that confirms the integration exists and synced.
   Read-only against Entitle.
4. **Self-hosted app (E10)**, one of Grafana or Jenkins; then **Entra admin roles (E11)** as guided setup.
5. **Self-hosted SQL Server (E4)** if Windows demand is real.
6. **Workflow guidance (E6)** as a doc, then decide on code.
7. **Windows local admin through Active Directory (E9)** as one card, after the EPM-W work lands.
8. **Entitle audit-log feed (E8)**, because it adds an inbound endpoint.
9. **BeyondTrust products as Entitle integrations (E1)**, last by decision: PRA first (unblocked), then Remote Support, then a Password Safe **preflight** that names each missing prerequisite, then Password Safe itself.

Slices 1 and 2 need no write against a customer tenant and can start immediately.

## 8. Decisions needed

1. ~~Is E1 the priority?~~ **Decided: no, last.** Open instead: is E10 (a Grafana or Jenkins lab) the right first *new* target, or would you rather start with the cards (E3) and E9?
2. **E2 and E5: guided with read-back, or automatic?** Automatic means the dashboard holds
   a standing, high-privilege credential in each customer cloud and directory. Recommended: guided.
3. **A second SSH mode (standing accounts):** acceptable as a per-VM option?
4. **SQL Server on a VM (E4):** worth a build option, given 2017 and 2019 only?
5. **Approval ownership (E6):** Entitle workflows (with Jira Service Management's ticket-driven revoke) or the dashboard's ticket callback, per use case?
6. **E8:** is an inbound Entitle audit feed worth a new credentialed endpoint, or is the dashboard's own audit enough?
