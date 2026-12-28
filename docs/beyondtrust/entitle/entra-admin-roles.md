# Entra administrative roles through Entitle

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to show an engineer holding an Entra administrative role such as Security Reader for an hour, with no standing assignment.

Part of [Entitle Integration](../entitle.md).

Entra directory roles (Security Reader, User Administrator and the rest) are some of the most
powerful standing assignments in a Microsoft tenant, and most are held permanently by people who use
them a few times a month. Entitle's **Microsoft 365 admin center** integration governs those roles:
someone requests a role, it is assigned when approved and removed when the grant ends.

## What the dashboard does, and does not do

The dashboard **registers nothing here.** It already links your Entra ID directory to its Entitle
integration (see [Directories](../../preview/directories.md) and
[setting up the Entitle side](guided-setup.md)). The Microsoft 365 admin center integration is made
in your Entitle console, as with the clouds and directories in
[persona bundles](persona-bundles.md): the dashboard links, the operator creates.

This is guided setup on purpose, never automatic. The integration's Entra app can **assign directory
roles in your tenant**, which is a standing high-privilege permission, and no dashboard should
create that for you.

## Before you present it

These come from Entitle's own Microsoft 365 admin center page. None of it has been run against a live
tenant from this dashboard.

1. In Entitle, create the **Microsoft 365 admin center** integration. It needs an Entra app with the
   Graph application permissions `RoleManagement.ReadWrite.Directory` and `User.ReadWrite.All`, with
   admin consent.
2. That app **can reuse the Entra ID integration's app**. If you give it a new client secret, Entitle
   treats that as a new integration, so pick one deliberately.
3. Wait for the integration to sync, then check the roles you want to offer appear as resources.
4. Put the roles behind an approval workflow that fits them. Security Reader and Global Administrator
   should not share one.

The dashboard's **Setup check** (Settings → Integrations → Entitle) shows whether the *Entra ID*
integration you pinned is present in your tenant. It does not cover this one, and it does not report
sync.

## The demonstration

1. In Entitle, request **Security Reader** for an hour as an engineer with no standing assignment.
2. Approve it. In the Entra admin center, show the role assigned.
3. Let it expire, or revoke it, and show it gone.

The point to make is the difference from group membership: this is a *role on the directory itself*,
not access to an application the directory serves.

## Things that will go wrong

- **No role appears.** The integration has not synced, or its app lacks admin consent.
- **A grant succeeds in Entitle and nothing changes in Entra.** Check the app's Graph permissions in
  the Entra portal first; a missing consent reads like a working integration.
- **Roles that ought to be restricted are requestable.** The roles on offer are whatever the
  integration syncs. Decide which to leave out before you present.

This needs an estate instance, because it uses the Directories page. It is not available on a
[POV instance](../../profiles/pov/README.md).
