# IT Engineer

> **Audience:** presenter · **Profile:** `demo` · **Read this when:** you are presenting to whoever fields the day-to-day access requests.

Owns endpoints and the people using them: workstations, virtual desktops, the local
administrator account, and the support call that arrives when something breaks. Their estate
is the largest by count and the least uniform by configuration.

Their access problem has two halves that pull in opposite directions. Users need enough
privilege to do their jobs, and support needs enough reach to help them — but the traditional
answers to both are *make them a local admin* and *give support a standing route to every
machine*.

## Why they care

Local administrator rights are the most common finding in any endpoint audit, and the reason
they persist is practical: one application needs elevation, so the user gets admin, and now
every application has it. Meanwhile the support path is often a VPN plus a shared local
account with the same password on every machine imaged from the same source.

Both are solvable without making anyone's day slower, which is the only version of this story
an IT engineer will accept.

## The four layers, for this role

| layer | what it does here |
|---|---|
| **Provisioning** | Virtual desktops on demand, so a support scenario has somewhere to happen. |
| **PRA** | Reaching a workstation that is not on the corporate network, and joining a user's session with it recorded. |
| **Password Safe** | Owns the local administrator credential and makes it *different on every machine*. |
| **Endpoint Privilege Management** | Elevates the command rather than the person. |

## Use cases

### Least privilege on a Linux endpoint

Let a user run the one command that needs elevation and nothing else — no sudoers entry, no
local admin group, and a record of what ran.

**Guide:** [EPM for Linux](../../../beyondtrust/epml.md)

### Activate the endpoint agent across a fleet with a fresh token

Roll Endpoint Privilege Management onto a set of hosts in one run. A short-lived installation
token is minted when the run starts, handed to the playbook and scrubbed from the output, so
nothing expired is baked into an image and nothing usable is left in the job record.

**Guide:** [EPM for Linux](../../../beyondtrust/epml.md#getting-an-installation-token)

### Serve the endpoint agent from your own storage

Pull the current agent packages from BeyondTrust into your own asset store with one call, so
hosts that cannot reach the internet still install the version you approved.

**Guide:** [EPM for Linux](../../../beyondtrust/epml.md#syncing-packages-to-asset-storage)

### Support a user on a virtual desktop, recorded

Stand up a virtual desktop and join the user's session to help them, with the session recorded
and no credential shared.

**Guide:** [Privileged Remote Access](../../../beyondtrust/privileged-remote-access.md)

### Rotate a workstation local-admin password

The shared local administrator password every workstation has had since imaging, brought under
management and made unique per machine. This is the card that turns one compromised endpoint
into one compromised endpoint rather than all of them.

**Guide:** [Password Safe](../../../beyondtrust/password-safe.md)

### Local administrator on a Windows server, for an hour

Request local administrator or RDP on a domain-joined server through Entitle's Active Directory
integration, which applies it with Group Policy and takes it back when the grant ends. No
standing admin group on the server. The integration and its computer-access option are made in
Entitle; the dashboard links the directory.

**Guide:** [Local administrator on a Windows server through Entitle](../../../beyondtrust/entitle/windows-local-admin.md)

### Power a workstation on and off without RDP

Start, stop and reboot a machine through the agent — an operator who can manage the endpoint
without any standing access to it.

**Guide:** [Remote Agents](../../../platform/spiffe/remote-agents.md)

### Remote support with no VPN

Reach a workstation that is not on the corporate network at all, through an outbound-only
broker.

**Guide:** [Privileged Remote Access](../../../beyondtrust/privileged-remote-access.md)

### See the Windows endpoint estate and what the agent just did

Open **Preview → EPM for Windows**. The **Computers** and **Policies** tabs list what the
configured instance holds, and **Events** shows what its agents recently allowed or stopped,
with the application, user and Workstyle behind each. Nothing is changed. Start the local-admin
conversation from real endpoints rather than a slide.

**Guide:** [EPM for Windows (preview)](../../../preview/epmw.md)

### Put the endpoint agent on a Windows machine, enrolled

Open **Preview → EPM for Windows → Install agent**, choose a synced Windows VM and the agent
`.msi` from Storage, and queue the install. The installation key is applied when the job
dispatches and never appears in the browser, the job or its output; the machine shows under
**Computers** once it enrolls. Needs the enrollment values in the feature's settings, and
**Configuration Management** enabled.

**Guide:** [EPM for Windows (preview)](../../../preview/epmw.md)

## What to enable

**Endpoint Privilege Management for Linux**, **Privileged Remote Access** and **Virtual
desktops**. **EPM for Windows** (Preview features) adds the Windows estate and agent-install cards. **Configuration Management** is also needed for the fleet-activation card. Add **Password Safe** for the local-admin rotation card, **Remote agents** for
the power-control card, and **Directories** and **Entitle** for the Windows local-administrator card.

The workstation and virtual-desktop features are estate-owned, so this focus is
thinner on a [POV instance](../../pov/README.md) — though the EPM and PRA halves are
profile-neutral and work on either.

## Talking to this buyer

Their instinct is that security controls generate tickets, and they are usually right. Every
card here should be presented in terms of tickets it *removes*: no password-reset call for the
shared admin account, no VPN troubleshooting before a support session, no elevation request
that needs a human to approve a whole account.
