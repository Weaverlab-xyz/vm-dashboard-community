# Clouds

> **Audience:** operator · **Profile:** `both` · **Read this when:** you are putting workloads on AWS, Azure, GCP or OCI and want to know which page covers which part.

Building in a public cloud: how a deploy works underneath, a place to run it, and the VMs
it builds. The pages behind the app's **Clouds** menu (AWS, Azure, GCP, OCI).

| Page | Read it when |
|---|---|
| [Infrastructure as Code](clouds/infrastructure-as-code.md) | you are about to deploy your first cloud resource and want to know what is actually running underneath |
| [Cloud Sandbox](clouds/sandbox.md) | you want an isolated cloud account for the dashboard's labs, bootstrapped rather than hand-built |
| [Cloud VMs](clouds/vms.md) | you are deploying cloud VMs, or want the dashboard to see and power ones it did not deploy |
| [Cloud credentials](clouds/cloud-credentials.md) | you want a read-only list of the long-lived access keys and secrets in your AWS, Azure and GCP accounts, with their age and last use |
| [Windows servers](clouds/windows-servers.md) | you are deploying a Windows server on AWS, Azure or GCP: its administrator password, PRA jumps, and joining Entra ID or Active Directory |

Related:
- [Cloud services](cloud-services.md): containers, databases, Kubernetes and functions in the same clouds;
- [Operations](operations.md): images, storage and what it all costs;
- [Getting started](getting-started.md): giving the dashboard its credentials for each cloud.
