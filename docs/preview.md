# Preview

> **Audience:** operator · **Profile:** `both` · **Read this when:** you are trying a feature the app lists under Preview: virtual desktops, directories, EPM for Windows, HashiCorp Vault, Identity Security Insights, CI/CD workload identity, IAM Identity Center, Privileged access (Entra, AWS, GCP and Entitle) or the Workload Lab.

Features the app marks as preview: they work, and their shape may still change. Each is
behind a flag in Settings → Preview features, and the app's **Preview** menu shows the
ones that are on.

| Page | Read it when |
|---|---|
| [Virtual Desktops](preview/virtual-desktops.md) | you need a pool of private desktop VMs that reps reach through the PRA Gateway instead of over the open internet |
| [Directories](preview/directories.md) | you want servers joined to Active Directory, to manage an on-premises AD or LDAP directory, or to manage groups in Entra ID, Okta or PingOne |
| [EPM for Windows](preview/epmw.md) | you want to read a BeyondTrust Endpoint Privilege Management for Windows instance's computers, policies and events, install its agent and add an application to a policy |
| [HashiCorp Vault](preview/vault.md) | you keep secrets in HashiCorp Vault and want the dashboard to read them through `vault://` references, or to store its own secrets there |
| [Identity Security Insights](preview/insights.md) | you want a read-only view of what BeyondTrust Insights reports about your identities, over its public API |
| [CI/CD workload identity](preview/pipeline-trust.md) | you want to see which GitHub Actions and GitLab pipelines can sign in to your AWS, Azure or GCP account with no stored key, and how broadly |
| [IAM Identity Center](preview/identity-center.md) | you want to see who can sign in to which AWS account through IAM Identity Center, and with which permission set |
| [AWS privileged access](preview/aws-privileged-access.md) | you want to see which IAM roles grant admin, who can assume each and whether MFA is required, and which IAM users hold admin all the time |
| [Entitle requestable access](preview/entitle-requestable.md) | you use Entitle for just-in-time access to AWS, Azure or GCP and want to see which privileged roles can be requested, who approves each, and what Entitle grants without a request |
| [Insights on Privileged access](preview/insights-privileged.md) | you use Identity Security Insights and want the paths to privilege it found shown beside each Privileged access row, explained on request |
| [GCP privileged access](preview/gcp-privileged-access.md) | you want to see who holds admin on the GCP project all the time, which admin service accounts can be acted as and by whom, and what Privileged Access Manager makes eligible |
| [Entra privileged access](preview/entra-governance.md) | you want to see who holds or can activate an Entra ID directory role, and what each Conditional Access policy covers, for a directory registered under Directories |
| [Trying the identity previews against a real account](preview/validation.md) | you have a real tenant, account or project and want to check an identity preview against it before relying on it |
| [Workload Lab](preview/workload-lab.md) | something that is not a person needs a credential, and you want to pick the mechanism before reading any one guide |
