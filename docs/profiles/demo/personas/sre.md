# Platform / SRE

> **Audience:** presenter · **Profile:** `demo` · **Read this when:** you are presenting to whoever owns the clusters and the services on them.

Owns the platform other teams build on: Kubernetes clusters, the container runtime, the
management plane. Their privilege is unusual in shape — broad rather than deep. Cluster-admin
on one cluster is not especially dangerous; cluster-admin on all of them, permanently, is.

Their access problem is **the incident**. During one, an engineer needs real privilege
immediately, and any process that adds minutes will be bypassed. So the privilege gets granted
permanently, "for next time", and next time never audits it.

## Why they care

Kubernetes RBAC is expressive and nobody's is tidy. Bindings accumulate, service accounts
outlive the workloads that needed them, and the cluster has no way to say "this binding was for
an incident in April". Meanwhile the tokens those service accounts hold do not expire either.

The version of this story that lands is not tighter RBAC. It is RBAC that **removes itself**,
so tightening it does not cost anyone an outage.

## The four layers, for this role

| layer | what it does here |
|---|---|
| **Provisioning** | Clusters and container platforms, and the management plane that reaches them. |
| **PRA** | A tunnel to a private API server, so "no public endpoint" does not mean a bastion nobody patches. |
| **Password Safe** | Owns and rotates the ServiceAccount token — the non-human credential nobody else will touch. |
| **Entitle** | The binding that names the requester and expires with the incident. |

## Use cases

### kubectl that expires

An engineer requests cluster access for the length of an incident and gets an RBAC binding named
after them, which removes itself afterwards. No permanent cluster-admin group.

**Guide:** [Kubernetes federation: Entra ID](../../../platform/oidc/k8s-federation/entra.md)

### Reach a private cluster API server

Run kubectl against a cluster with no public endpoint, through a brokered tunnel.

**Guide:** [Kubernetes](../../../cloud-services/kubernetes.md)

### Rotate a ServiceAccount token

The long-lived token in a CI system or a sidecar, rotated on a schedule with the consumer
picking up the new value.

**Guide:** [ServiceAccount token rotation](../../../design/k8s-sa-token-rotation.md)

### One group, every cluster

Federate cluster access to the corporate directory, so joining a team grants the right access
everywhere and leaving revokes it — instead of per-cluster identity nobody deprovisions.

**Guide:** [Kubernetes federation: Entra ID](../../../platform/oidc/k8s-federation/entra.md)

### A container platform with a vaulted admin

Stand up a Portainer or Rancher node and reach its UI by Web Jump with the admin credential
injected — the platform console that usually has a shared login.

**Guide:** [Rancher](../../../cloud-services/rancher.md) · [Portainer](../../../cloud-services/portainer.md)

### Rancher access that is gone when the grant is

Request access to the Rancher console through Entitle and get an account for the length of the
grant, removed on revoke — the management plane for every cluster, with nobody holding it
permanently.

**Guide:** [Rancher: just-in-time access through Entitle](../../../cloud-services/rancher/entitle.md)

### A Portainer account that exists only for the grant

Portainer has no Entitle connector, so a deployed adapter mints a team membership when access is
approved and removes it on revoke — the way to put a tool with no integration under
just-in-time access.

**Guide:** [Portainer: just-in-time access through Entitle](../../../cloud-services/portainer/entitle.md)

### Grafana deployed for Entitle to govern

One click deploys Grafana on a Portainer host and registers it in Entitle with a generated admin
login, so access to dashboards is requested and approved there and removed with the grant.

**Guide:** [Grafana governed by Entitle](../../../beyondtrust/entitle/grafana.md)

## What to enable

**Kubernetes**, **Entitle** and **Privileged Remote Access**. Add **Password Safe** for the
token-rotation card and **Portainer** for the container-platform card. The Entitle cards
need **Entitle resource registration**, and the Portainer account card also needs **Cloud functions**.

Kubernetes is estate-owned, so this focus **needs an estate instance**; on a
[POV instance](../../pov/README.md) its cards report as unavailable by design.

## Talking to this buyer

They will test whether you understand that an expired binding must not interrupt a running
workload — human access and workload identity are different problems, and conflating them is the
fastest way to lose them. Be explicit that the JIT story is about *people*, and that the
service-account story is rotation with a consumer that picks up the new value.
