# Setting up the Entitle side: what to create, and how to check it

> **Audience:** operator · **Profile:** `demo` · **Read this when:** persona bundles or a directory need an Entitle integration that does not exist yet, or you want to check the ones you pinned.

Part of [Entitle Integration](../entitle.md).

The dashboard pins an Entitle integration for each cloud and each directory, but **you create those
integrations in Entitle**. That is deliberate: each one needs a powerful standing credential in your
cloud or identity tenant, and the dashboard will not mint one for you. This page lists what each
needs, then explains the check that confirms what you pinned.

## What each integration needs

These come from Entitle's published integration pages. They have **not** been tried against a live
tenant, and where your tenant's *Add Integration* form differs, the form wins.

| Integration | What you create | Standing power you are granting |
|---|---|---|
| **AWS** (three methods) | An IAM role that trusts Entitle's role ARN with an `sts:ExternalId` condition (`EntitleBasicIntegrationRole` for Basic), plus inline policies. Multi-account adds a same-named role in every sub-account. | Group, permission-set and IAM changes in the account |
| **Azure** | An Entra app registration (secret or federated credential), Graph application permissions with admin consent, and a custom `entitle-role` at management-group or subscription scope. | Directory and role assignment in your tenant |
| **GCP** | Entitle's setup script, which creates the service account and role; a key or Workload Identity Federation; domain-wide delegation only if you want groups. | An organization-level role |
| **Oracle Cloud** | An admin-group user, a service account, a four-statement policy and an API key pair. Membership of OCI groups only. | OCI group membership |
| **Entra ID** | An Entra app (secret or federated credential) with Graph `GroupMember.ReadWrite.All` plus read scopes, and admin consent. Static groups only. | Group membership across your tenant |
| **Okta** | Two separate things: the **directory connection** (groups, users and managers synced in; needs only `Group Membership Administrator`) and **access management** (grants; full function needs **Super Administrator**, and partial mode cannot give or revoke). Webhooks need a URL and secret that **Entitle gives you on request**. | Super Administrator, for grants |
| **PingOne** | The environment id, region, and a Worker app with Identity Data Admin. | Identity data admin |
| **Active Directory** | Connect the directory in Entitle, then pin that integration on the directory's row on **Directories**. | Group changes in the directory |

Two honest gaps. Where **Entitle's own role ARN and external id** come from for AWS is unconfirmed, so
the AWS role cannot be scripted from here and stays a console step. And nothing in this list is
created for you.

## Checking what you pinned

**Settings → Integrations → Entitle → Persona access bundles → Setup check** reads your tenant's
integration list and reports, for each cloud and each directory:

| Result | Meaning |
|---|---|
| Found in Entitle | Pinned, present in the tenant, and the application name looks right |
| Not pinned | Nothing pinned. A cloud you do not use stays here, harmlessly |
| Not in this tenant | Pinned, but the id is not in the tenant's list: the integration was deleted, or this is another tenant's id |
| Found, unexpected application | Present, but its application is not what that target usually is. A hint, not an error: you can pin anything |

The check only reads. It creates nothing and changes no pin, and it **does not say whether an
integration has synced**: whether the list returns that is unconfirmed, so it is not claimed. A green
row means "it exists and looks right", not "it works". To prove one works, run a bundle
**Preview** or request access in Entitle.

The same read is `GET /api/entitle/persona-bundles/readiness`, administrator only.

## Next

- [Persona bundles](persona-bundles.md): what the pinned integrations are used for
- [Troubleshooting Entitle](troubleshooting.md)
