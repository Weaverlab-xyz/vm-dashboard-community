# Design notes

> **Audience:** contributor · **Profile:** `both` · **Read this when:** you are about to change a subsystem and want the reasoning that is not recoverable from its code.

These are not user guides. Each one records why a subsystem is shaped the way it is — the
constraint that forced the shape, the alternatives that were rejected, and the failure the
current design avoids. That is the part a diff cannot tell you, and the part most likely to
be undone by someone who reads only the code.

They are deliberately **not** on the `/docs` index in the app. An operator following a
Settings panel's instruction should land on a guide, not a design argument; these are
reachable by path, and from here.

| Page | Read this when |
|---|---|
| [Machine-identity JIT cloud access](cloud-identity-jit.md) | you are changing how the dashboard's own cloud writes are authorised. |
| [Entitle user-based JIT (Entra)](entitle-user-jit.md) | you are wiring the dashboard into an existing Entra ID and Entitle deployment, or migrating off that path. |
| [Entitle resource registration](entitle-resource-registration.md) | you are changing how built resources register themselves as Entitle integrations. |
| [Entitle registration without a stored API key](entitle-registration-without-key.md) | you are retiring the Entitle API key from this install, or changing how resource registration talks to Entitle. A plan to register through Entitle's REST API on the platform identity; nothing in it is built. |
| [Cloud Functions](cloud-functions.md) | you are extending Cloud Functions or its workload catalog. |
| [k8s ServiceAccount token rotation](k8s-sa-token-rotation.md) | you are touching ServiceAccount token rotation and need the reasoning that is not in the code. |
| [A workload reaching Kubernetes with a short-lived token](workload-k8s-short-lived-token.md) | you are changing how a SPIRE lab reaches a k3s cluster with a JWT-SVID, or deciding whether a SPIFFE identity should authenticate to a cluster at all. Built (the lab's **Kubernetes** action), never run against a live pair. |
| [SPIRE for agents, Dex for people](agent-and-human-identity.md) | you are giving the remote agent a SPIFFE identity, putting Dex in front of SSO or an on-prem cluster's API server, or wondering why the Ed25519 agent path was kept. Dex for managed clusters is paused. |
| [How far a remote agent can replace the remote worker](remote-worker-and-agent.md) | you are deciding whether remote work should run on the one-shot remote worker or a SPIFFE-attested agent, or moving a workload between them. A phased recommendation; all three phases built. |
| [The dashboard as a SPIFFE workload](dashboard-workload-identity.md) | you are retiring one of the dashboard's stored cloud keys, moving a Workload Lab demo off the lab's SPIRE server, or deciding whether something else should use a SPIFFE token. Built except L3, which waits on the lab's attribute probe; nothing has run against a live cloud. |
| [PRA's session-issuing CA](pra-session-ca.md) | you are making Password Safe the issuer and rotator of the CA that PRA Vault uses to mint session certificates. The plugin half is built; the delivery into PRA is not. |
| [Oracle and MongoDB engines](oracle-mongodb-engines.md) | you are adding Oracle or MongoDB to a database layer, or swapping their tcp tunnels for PRA 26.3's dedicated ones. All five slices are built; live validation and PRA 26.3's dedicated tunnels remain. |
| [The dashboard deploys `bt-dbops`](ps-dbops-cloud-run.md) | you are working on the in-VPC service the Cloud SQL rotation plugin calls. |
| [The demo cells we do not have](next-demo-cells.md) | you are deciding what to build after the network cell, or wondering why a role you expected to find has no page. Nothing in it is built. |
| [Discovering cloud identities and keys](cloud-identity-discovery.md) | you are deciding whether to build read-only discovery of IAM users, service principals, service accounts and their long-lived keys, or wondering why unmanaged-VM discovery does not cover it. A scope; nothing in it is built. |
| [Expanding the Entitle footprint](entitle-integration-expansion.md) | you are deciding which Entitle integration the dashboard should register, link or demo next. An inventory of what Entitle lists, a coverage matrix and a ranked plan. Nothing in it is built. |
| [PAM coverage recommendations](pam-coverage-recommendations.md) | you are deciding which privileged-access use case to build a card, cell or runbook for next. EPM for Windows is the largest gap. Nothing in it is built. |
| [EPM for Windows](epm-windows.md) | you are about to build EPM for Windows into the dashboard: its own tenant kind, an MSI install play, and adding application definitions to a policy's groups. A plan; nothing in it is built. |
| [Cloud and identity gaps](identity-and-platform-gaps.md) | you are deciding which identity provider, secrets store, CI/CD identity or platform to add next, or someone asks whether the dashboard covers a non-BeyondTrust system. Twelve ranked gaps, each sliced against its extension point. Nothing in it is built. |
| [Post-quantum readiness](post-quantum.md) | you are changing how a secret is sealed, signed or encrypted, or someone asks whether the dashboard is ready for quantum computers. Phases 1 to 3 of four are built, and agent signatures from phase 4. |
| [Splitting the next large modules](module-splits.md) | you are about to split `cloud_database_service.py`, `k8s_service.py` or the remote agent, or want to know why the agent is not being split yet. A spike: proposed maps and patch inventory, nothing moved. |

Two more design notes sit with the profile they belong to, in
[profiles/pov/design/](../profiles/pov/design/README.md).

The procedures that prove a design's phases actually landed are in
[runbooks/](../runbooks/README.md); several of them are numbered against the phases in
[cloud-identity-jit.md](cloud-identity-jit.md).
