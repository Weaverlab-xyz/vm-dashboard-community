# Local administrator on a Windows server through Entitle

> **Audience:** operator · **Profile:** `demo` · **Read this when:** you want to show local administrator or RDP access on a domain-joined Windows server that exists only for the length of an Entitle grant.

Part of [Entitle Integration](../entitle.md).

Entitle's **Active Directory** integration can do more than grant membership of a group. It
can also give a user **local administrator** or **RDP access on a computer**, applied with Group
Policy over SMB, and take it back when the grant ends. That is the Windows counterpart to
[SSH ephemeral accounts](resource-registration.md) on Linux.

## What the dashboard does, and does not do

The dashboard **registers nothing here.** It builds the Windows server and joins it to the domain
(see [Directories](../../preview/directories.md)) and it pins the Entitle integration that grants
access to that directory. The integration itself, and its computer-access option, are made in
your Entitle console. This is the same split as the clouds and directories in
[the persona bundles](persona-bundles.md): the dashboard links, the operator creates.

## Before you present it

Everything below comes from Entitle's own
[Active Directory integration page](https://docs.beyondtrust.com/entitle/docs/entitle-integration-active_directory);
none of it has been run against a live domain from this dashboard.

1. In Entitle, create the **Active Directory** integration with a service account in
   `Domain\Username` form and a password, and the base DN.
2. Give that account **delegated control** on the OUs it manages. Administrator groups need
   **Domain Admins**.
3. Turn on the integration's **computer access** option (local administrator and RDP) and make
   **SMB** reachable from wherever the integration runs. The page says you might need the
   Entitle agent installed; a domain controller in a private network usually means yes.
4. On the dashboard's **Directories** page, pin that integration to the directory.

## The presentation

1. Show the server with no standing local administrator for the demo user.
2. Request local administrator on that server in Entitle for one hour and approve it.
3. Show the user able to administer the server, then show the grant expire and the access go.

## What is not confirmed

- That the computer-access option works against a server this dashboard built. The page
  describes the mechanism; nothing here exercised it.
- How long Group Policy takes to apply and to remove access. Group Policy refreshes on a
  schedule, so expect a delay in both directions and allow for it when timing the demo.
- Whether the agent is required in your network.

## Not the same as

- **Rotating a local-admin password** ([Password Safe](../password-safe.md)): that keeps a
  standing account and changes its secret. This removes the standing access.
- **Endpoint privilege management** ([EPM for Windows](../epmw.md) or [Linux](../epml.md)): that
  elevates a single application for a user who already has an account, with no administrator
  group involved.
