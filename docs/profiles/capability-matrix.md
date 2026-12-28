# PAM capability matrix

> **Audience:** operator · **Profile:** `both` · **Read this when:** a customer or a colleague asks "do we cover X?" for a privileged-access capability, and you want to find the card or cell that tells it.

Each row is a privileged-access capability. The two columns list the cards that tell it on
a **demo** (estate) instance and on a **POV** instance, by card id, so the id is also what
you search for in the app. A blank means there is no card, not that the product cannot do
it. The right-hand column says what is missing and, where it is not obvious, why.

Cards that need a product or a feature flag you have not turned on show as *needs wiring*
rather than disappearing; see [the POV use-case checklist](pov/design/use-cases.md) and
[the demo personas](demo/personas/README.md).

| Capability | Demo cards | POV cards | Gap |
|---|---|---|---|
| **Vault and onboarding** | `hypervisor-rotate-root`, `itops-rotate-local-admin`, `cloudops-agentless-onboard`, `dba-provision-and-onboard`, `dba-import-discovered-databases` | `pov-cloudops-agentless-onboard`, `pov-hypervisor-rotate-root`, `pov-itops-rotate-local-admin`, `pov-dba-onboard-db-account` | None known. |
| **Rotation** | `dba-rotate-no-outage`, `dba-service-account-token`, `sre-sa-token-rotation`, `iamops-domain-admin-nobody-knows` | `pov-dba-rotate-no-outage`, `pov-sre-token-rotation` | Password Safe DR and cache (runbook UC15) and SSH key management (UC19) have no card; both are blocked on the runbook. |
| **Discovery** | `hypervisor-agent-discovery`, `iamops-import-from-password-safe`, `finops-unmanaged` | `pov-itops-discover-and-onboard` | Cloud credentials (AWS access keys, Azure app secrets, GCP service-account keys) have a read-only page, [Cloud credentials](../clouds/cloud-credentials.md), but no card yet; onboarding a discovered key into Password Safe is not built. |
| **Brokered sessions** | `hypervisor-web-jump-console`, `hypervisor-shell-jump-guest`, `itops-remote-support-no-vpn`, `dba-private-db-tunnel`, `sre-private-cluster-api`, `netadmin-no-inbound-rule`, `ot-kubectl-brokered` | `pov-devops-no-inbound`, `pov-hypervisor-web-jump-console`, `pov-hypervisor-shell-jump-guest`, `pov-dba-private-tunnel`, `pov-sre-private-api`, `pov-ot-tunnel-to-device`, `pov-ot-plc-protocol-tunnel` | None known. |
| **Session oversight** | `security-live-terminate`, `security-find-the-command`, `itops-vdi-support`, `netadmin-what-changed` | `pov-security-session-record`, `pov-security-live-terminate`, `pov-security-find-the-command`, `pov-security-limit-vendor-session`, `pov-itops-recorded-support` | None known. |
| **Just-in-time access** | `cloudops-console-jit`, `devops-ephemeral-ssh`, `dba-jit-grant`, `sre-k8s-jit-rbac`, `ot-vendor-jit`, `netadmin-window-closes`, `idarch-machine-identity-jit`, `itops-windows-local-admin`, `sre-rancher-jit`, `sre-portainer-jit`, `dba-sqlserver-sysadmin-jit` | `pov-cloudops-jit-vm`, `pov-devops-ephemeral-ssh`, `pov-itops-ask-for-elevation`, `pov-dba-jit-grant`, `pov-security-no-standing-access`, `pov-sre-incident-access`, `pov-ot-vendor-jit`, `pov-ot-jit-hmi-access` | No Entra PIM comparison; Entitle is the JIT story on every cloud. |
| **Application and pipeline credentials** | `devops-secretless-ansible`, `devops-workload-credentials`, `devops-pipeline-certificate`, `devops-workload-cluster-token`, `devops-dynamic-cloud-credential`, `devops-credential-gateway`, `devops-function-secret` | `pov-devops-secretless-run`, `pov-devops-pipeline-injection`, `pov-security-committed-credential`, `pov-devops-broker-path`, `pov-ot-credential-injection` | A guest calling a POV's Password Safe with no stored secret is not offered: workload identity is accepted only for the install's own site, so a guest would need a stored key. |
| **Workload identity** | `devops-workload-identity-governed` | | Demo only, for the same reason. |
| **Endpoint privilege** | `itops-epm-least-privilege`, `itops-epm-activate-fleet`, `itops-epm-package-sync`, `itops-epmw-endpoint-estate`, `itops-epmw-install-agent`, `security-epmw-allow-an-application` | `pov-endpoint-agent-packages`, `pov-endpoint-activate-agent`, `pov-epmw-instance`, `pov-epmw-events`, `pov-epmw-install`, `pov-epmw-elevate` | EPM for Windows on a POV is read from the customer's own instance, and the agent MSI you upload can be installed on a Windows guest; there are four POV cards (read the estate, read what the endpoint did, install the agent, add one application to a policy group; never run live) and no Windows endpoint cell yet. See [the EPM for Windows design](../design/epm-windows.md). |
| **Identity analytics** (preview) | `security-identity-threats`, `security-explain-the-finding`, `iamops-privilege-gap`, `iamops-path-to-privilege`, `idarch-posture` | `pov-security-privilege-gap`, `pov-security-paths-to-privilege`, `pov-security-identity-posture`, `pov-security-identity-threats`, `pov-security-explain-finding` | Preview; see [Identity Security Insights](../preview/insights.md). |
| **Workflow and compliance** | `security-siem-audit-forward`, `security-event-stream`, `security-change-approval-ticket`, `security-who-has-access`, `security-no-orphans`, `idarch-prove-it` | `pov-security-who-has-access`, `pov-security-teardown-proof` | POV has no SIEM or ticket card; its closeout evidence is a report, not a card. |
| **Directory and AD identity** | `iamops-is-every-directory-answering`, `iamops-audit-through-the-agent`, `iamops-membership-on-the-record`, `iamops-no-standing-directory-admin`, `idarch-every-directory`, `idarch-hybrid-without-a-cloud-dc` | | None on a POV. AD bridging for Linux appears nowhere. |
| **Cloud governance** | `cloudops-three-layers`, `cloudops-guardrails`, `finops-spend-cap`, `finops-standing-admin` | `pov-cloudops-three-layers`, `pov-cloudops-reap`, `pov-security-teardown-proof` | None known. |
| **AI agent identity** | `aiops-revoke-mid-task`, `aiops-earned-identity`, `aiops-blast-radius`, `aiops-what-it-did`, `aiops-not-a-secret` | | None on a POV. |

## Gaps the matrix does not show

These have no card on either profile, so they have no row to put in:

- **Break-glass** with real emergency access, check-in and rotation.
- **MFA and step-up** on credential checkout.
- **AD bridging for Linux.**
- **Password Safe DR and cache** (runbook UC15) and **SSH key management** (UC19).

## Keeping it true

`tests/test_pam_capability_matrix.py` fails if a card id in this table no longer exists in
the demo personas or the POV card registry, so renaming a card cannot leave this page
pointing at nothing. It cannot tell you a new card is missing: when you add one, add its id
to the row it belongs to.
