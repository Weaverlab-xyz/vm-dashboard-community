# What Entitle can govern beyond what the dashboard builds

> **Audience:** operator · **Profile:** `both` · **Read this when:** a customer asks whether Entitle covers a tool the dashboard does not build, or you need the limits of a connector before promising it.

Part of [Entitle Integration](../entitle.md).

The dashboard registers what it builds: Linux VMs, databases, clusters, Rancher and the other targets
in [registering resources](resource-registration.md). Entitle covers far more. Everything below is
**the customer's own Entitle console**, not something the dashboard stands up or registers, so there
is nothing to click here. This page exists so you can answer "does it do X?" accurately.

All of it comes from each integration's own page in Entitle's documentation. None of it has been run
from this dashboard, and where your tenant's *Add Integration* form differs, the form wins.

## Two kinds of integration

- **Governed resources** grant access to something: groups, roles, accounts, permission sets.
- **Workflow integrations** feed Entitle itself (on-call schedules, ticketing, audit streaming). They
  grant nothing.

## Governed resources the dashboard does not build

| Area | Integration | What it governs | Limits worth knowing |
|---|---|---|---|
| Data | Snowflake | Roles, databases, schemas, tables, warehouses | Needs a `SECURITYADMIN` user with an RSA key pair |
| Data | Databricks | Jobs, workspaces, clusters | Admin personal access token |
| Data | Elasticsearch | Roles in **Elastic Cloud** | Self-managed is not mentioned |
| Source | GitHub | Repository collaborators, teams, organization | A GitHub App is recommended over a token |
| Source | GitLab | Groups; projects on self-managed only | Personal access token with `api` |
| Source | Bitbucket | Repository permissions in workspaces | Has a read-only option; seven API scopes |
| Source | Azure DevOps | Projects, project groups, repositories | **Allow-access requests only** |
| Source | Terraform Cloud | Teams | Organization token |
| SaaS | Salesforce | Profiles, permission sets, roles | Admin user plus security token |
| SaaS | Slack | Channels, user groups, workspace roles | Workspace roles need Enterprise Grid |
| SaaS | Microsoft Teams | Channels and teams | Entra connection plus Graph permissions |
| SaaS | ServiceNow | Groups, global and application roles | Integration user; OAuth or password |
| SaaS | Atlassian (Jira, Confluence) | Spaces, groups, Jira projects | Personal API token, site admin |
| SaaS | Tableau, Zendesk, Marketo | Groups and sites (Tableau); thin pages for the others | Zendesk and Marketo: what they govern is unconfirmed |
| SaaS | DocuSign | Groups, signing groups, permission profiles | Needs a **developer** account, 20 API calls and a Go-Live review before production |
| SaaS | 1Password | Vault permissions | **Cannot manage users and groups** |
| SaaS | NetSuite | Roles | The heaviest setup: two custom roles, two access tokens, an integration record |
| Identity | Google Workspace, JumpCloud, OneLogin | Groups and admin roles | JumpCloud admin supports ephemeral accounts |
| Identity | Jamf Pro | Policies, users, computers, devices, apps | Basic auth, or OAuth on Jamf Pro 10.49+ |
| Network | Twingate | Group management | Read and write API token |
| Network | Cloudflare | **Unclear:** two sections, "admin" and "ZeroTrust" | The page does not say what each governs |
| Access tooling | Teleport, HashiCorp Boundary | Teleport role scopes; Boundary roles and groups | Identity file (Teleport); admin password and auth-method id (Boundary) |
| Cloud | Oracle Cloud Infrastructure | **Membership of OCI groups only** | Needs an admin-group user and a four-statement policy |
| Cloud | GCP PostgreSQL | Databases, schemas, tables on Cloud SQL | **Agent required** |
| Files | Google Drive, SharePoint | Files and folders; groups | SharePoint needs a certificate (no federated credentials) and `Sites.FullControl.All` |

## BeyondTrust products

Entitle can also govern **Password Safe**, **Privileged Remote Access** and **Remote Support**. The
dashboard does not register its own instances of them: see the measurement in the
[expansion plan](../../design/entitle-integration-expansion.md). Two limits matter before you promise
it: Password Safe is **Cloud only, version 24.3 or later**, and every managed account must have *API
Enabled* set or Entitle cannot see it.

## Workflow integrations

### Jira Service Management

Entitle can tie a request to an **open or in-progress ticket** and **revoke the permission when the
ticket moves to Done**. The dashboard's own ticket callback does not revoke on a ticket closing, so
the two overlap. **Decide which one owns approval for a use case and use only that one**: running
both on a single request means two systems each believing they decide.

### On-call tools

PagerDuty, Splunk On-Call, Opsgenie and ServiceNow On-Call are **read-only** to Entitle. They let a
workflow restrict approvers to whoever is on call, and they grant nothing. They need the customer's own
on-call tool; the dashboard has none to build, so this is configuration in Entitle only.

### Audit-log streaming

Entitle can send tenant changes and grants to Microsoft Sentinel, Coralogix, Sumo Logic or Chronicle by
webhook. For Coralogix and Sumo Logic the URL itself is the credential. Entitle **disables the webhook
automatically after repeated delivery failures**, and approvals that needed it then escalate, so watch
the receiver. The dashboard does not receive this feed today.

## What is not covered

- **AKS** does not appear as its own integration; the Kubernetes page covers EKS.
- **Windows servers** are covered through [Active Directory](windows-local-admin.md) and, for PCs,
  Intune. Entitle's SSH ephemeral accounts do **not** support Windows.
- **Standalone Redshift or BigQuery** integrations were not found.

## Next

- [Setting up the Entitle side](guided-setup.md): the clouds and directories the dashboard does pin
- [Registering resources](resource-registration.md): what the dashboard registers for you
