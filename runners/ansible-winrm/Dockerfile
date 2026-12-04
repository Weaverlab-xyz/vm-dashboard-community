# The dashboard's DEFAULT Ansible config-management runner image.
#
# It is upstream `willhallonline/ansible:latest` + `pywinrm` and the NTLM auth
# backend the sample Windows playbooks use — so Windows / WinRM targets work out of
# the box while Linux / SSH runs behave exactly as on the upstream image (it's a
# strict superset). Used by every runner the dashboard drives (local Docker sibling,
# AWS ECS, Azure ACI, GCP Cloud Run); each defaults to `chrweav/ansible-winrm:latest`
# and can be overridden per runner (ANSIBLE_LOCAL_IMAGE / ansible_ecs_image /
# ansible_aci_image / gcp_ansible_image) — but an override that lacks pywinrm breaks
# Windows targets.
#
# Published (public Docker Hub): chrweav/ansible-winrm:latest
# Build + push:
#   docker build -t chrweav/ansible-winrm:latest runners/ansible-winrm
#   docker push  chrweav/ansible-winrm:latest
# Multi-arch (amd64 + arm64), recommended so it runs on Fargate/Cloud Run/ACI and
# Apple-silicon dev hosts alike:
#   docker buildx build --platform linux/amd64,linux/arm64 \
#     -t chrweav/ansible-winrm:latest --push runners/ansible-winrm
# Pinned by DIGEST, not :latest. Upstream moved :latest to a non-root default user
# (User=ansible) between v26.8.10 and v26.9.0, which broke the collection install below
# with "Permission denied: /usr/share/ansible" -- a release build failing with nothing
# changed in this repo. The digest is an OCI image index covering linux/amd64 +
# linux/arm64, so both buildx legs resolve. Bumping it is a deliberate act: re-pull
# willhallonline/ansible:latest, confirm the build still passes, and update both the
# digest and the date below.
# Dependabot (.github/dependabot.yml) now proposes the bump; the Images workflow builds it
# and Trivy scans it, which is the "confirm the build still passes" step. The 2026-08-24
# digest carried 44 fixable HIGH/CRITICAL findings (OpenSSL, expat, python3, rsync,
# ansible-core); this one has none.
#   willhallonline/ansible:latest as of 2026-10-26
FROM willhallonline/ansible:latest@sha256:15e4e6d50d35e9ae5fa6e89487ec4e2289c8b67ed648265abc168660434bfa30

# The upstream image now defaults to the unprivileged `ansible` user. Both RUN layers
# below write to system paths, and every runner that consumes this image ran as root for
# its whole life before that upstream change -- so root is restored here deliberately,
# to fix the build without also changing the runtime user out from under the
# config-management runs. Hardening the runtime user is a separate, testable change.
USER root

# Fixes published after the pinned digest was cut. The nightly Images scan failed on them
# (2026-10-29: python3 CVE-2026-115557; 2026-11-07: openssh CVE-2026-123158, rsync
# CVE-2026-119741; 2026-11-27: git CVE-2026-105437, CVE-2026-111760, CVE-2026-114466;
# 2026-12-04: busybox CVE-2026-140044, openssl CVE-2026-107494 and CVE-2026-124709)
# with nothing changed in this repo. The floors make
# the build fail loudly rather than silently install an older copy; drop a line once the
# base digest carries that version. The 2026-10-26 digest above already carries the
# earlier floors (expat, sudo, brotli, libcurl; certifi, black, filelock), so they went
# with the bump. Dependabot proposes the next digest weekly (.github/dependabot.yml).
RUN apk add --no-cache --upgrade \
        "python3>=3.14.10-r0" "python3-pyc>=3.14.10-r0" "pyc>=3.14.10-r0" \
        "openssh-client-common>=10.3_p1-r2" "openssh-client-default>=10.3_p1-r2" \
        "openssh-keygen>=10.3_p1-r2" \
        "rsync>=3.5.2-r0" \
        "git>=2.54.1-r0" "git-init-template>=2.54.1-r0" \
        "busybox>=1.37.0-r32" "busybox-binsh>=1.37.0-r32" "ssl_client>=1.37.0-r32" \
        "openssl>=3.5.10-r0" "libcrypto3>=3.5.10-r0" "libssl3>=3.5.10-r0"

# Upstream installs ansible itself with pip into the system Python, and the libraries its
# modules import (pywinrm, paramiko, the BeyondTrust library) have to live in that same
# interpreter; a virtualenv would be invisible to ansible. Newer Alpine py3-pip marks the
# system Python as externally managed (PEP 668) and refuses that, so it is allowed
# explicitly here, for this image only.
ENV PIP_BREAK_SYSTEM_PACKAGES=1

# pywinrm + requests-ntlm cover the NTLM transport the sample Windows plays default
# to (ansible_winrm_transport: ntlm). Add pywinrm[credssp] if you use CredSSP.
# cryptography/pyspnego publish musllinux wheels, so no build toolchain is needed on
# the Alpine base; the final line fails the build early if the import doesn't work.
RUN pip install --no-cache-dir \
        "pywinrm>=0.4.3" \
        "requests-ntlm>=1.2.0" \
 && python -c "import winrm, requests_ntlm; print('pywinrm', winrm.__version__, 'OK')"

# paramiko is the SSH backend ansible.netcommon.network_cli needs for network devices --
# the VyOS plays (examples/playbooks/network/, and the VyOS site link's builtin peer
# play). The upstream image ships vyos.vyos and ansible.netcommon but neither paramiko
# nor ansible-pylibssh, so every network_cli play failed to connect. Pure Python, and
# its dependencies publish musllinux wheels.
RUN pip install --no-cache-dir "paramiko>=3.4" \
 && python -c "import paramiko; print('paramiko', paramiko.__version__, 'OK')"

# BeyondTrust Password Safe Ansible collections — back the in-playbook secret/managed-account
# lookup + management examples (examples/playbooks/password-safe/). The lookup plugin runs on
# the Ansible controller (this runner), so it lives here even for SSH/WinRM VM plays. The
# dashboard auto-injects PASSWORD_SAFE_* env at run time (see docs/platform/remote-worker.md).
# beyondtrust-bips-library pulls requests/urllib3/cryptography/Cerberus — all publish
# musllinux wheels, so no build toolchain is needed on Alpine. Install collections to a
# system path so any container user resolves them. The final line fails the build early if
# the lookup can't be resolved.
RUN pip install --no-cache-dir "beyondtrust-bips-library>=3.0.0,<4.0.0" \
 && ansible-galaxy collection install \
        beyondtrust.secrets_safe \
        beyondtrust.password_safe \
        -p /usr/share/ansible/collections \
 && ansible-doc beyondtrust.secrets_safe.secrets_safe_lookup >/dev/null \
 && echo "beyondtrust collections OK"
