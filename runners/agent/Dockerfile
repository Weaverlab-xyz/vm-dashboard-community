# Remote on-prem agent — a long-lived supervisor that runs inside a customer's
# private network, polls the dashboard for work, and reports back.
#
# Deliberately NOT built FROM chrweav/ansible-cloud. That is the *payload* image, and
# merging a persistent process with a code-execution runtime is exactly what
# docs/operations/config-management.md argues against. This image carries no ansible, no kubectl,
# no helm and no container client, so it is structurally incapable of running
# operator-supplied code — a property tests/test_agent_runner_contract.py asserts
# rather than trusts. When agent-executed Ansible lands it will spawn a one-shot
# sibling container; the supervisor itself stays inert.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# zlib1g: Debian security update DSA-6613-1 (CVE-2026-76844, CVE-2026-85091, both
# HIGH), fixed in trixie-security as 1:1.3.dfsg+really1.3.1-1+deb13u1. The pinned base
# still ships the vulnerable 1:1.3.dfsg+really1.3.1-1+b1 and so fails the Trivy gate in
# scripts/ci/trivy_image.sh. Bumping the digest does not help — the tag's current image
# is built from the same Debian snapshot; see the root Dockerfile for the full note.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade zlib1g libzstd1 zstd libssl3t64 openssl openssl-provider-legacy libc6 libc-bin login.defs passwd \
    && rm -rf /var/lib/apt/lists/*

# Four dependencies, all auditable:
#   requests      — the HTTPS client (trust_env picks up corporate proxy + CA settings)
#   PyYAML        — reads policy.yaml, shares.yaml and any mounted kubeconfig
#   cryptography  — Ed25519 request signing, opening sealed credentials (48 is the first
#                   whose wheels do ML-KEM) and reading a probed TLS certificate
#   smbprotocol   — reads and writes a granted UNC share for the storage backend
# The database and Kubernetes probes are stdlib sockets: no driver can be tricked into
# completing a handshake that a hand-written pre-auth probe cannot.
#
# smbprotocol is a pure-Python SMB2/3 client, and it is a different kind of dependency
# from the ones this image refuses. The rule below it is not "few packages" but "nothing
# that can execute operator-supplied code" — ansible, kubectl, helm and a docker client
# all can. An SMB client opens a file on a share the customer named in their own
# shares.yaml and granted in their own policy.yaml. The alternative was to require the
# operator to bind-mount the share into this container, which is still supported (a
# non-UNC path takes the plain filesystem branch) but puts a mount and a credential in
# the host's docker configuration instead of in a file the agent reads read-only.
RUN pip install --no-cache-dir \
        "requests>=2.31.0" \
        "PyYAML>=6.0" \
        "cryptography>=48.0" \
        "smbprotocol>=1.12.0"

# The agent is the dashboard_agent package. agent.py beside it only starts the package, so
# the entrypoint stays `python /app/agent.py` and a container created from an older image's
# settings still starts this one.
COPY agent.py /app/agent.py
COPY dashboard_agent/ /app/dashboard_agent/

# The agent version this image runs (AGENT_VERSION in agent.py), as a label: the updater
# (runners/agent-updater) checks it before swapping, so a digest cannot pass for a version
# it is not. Set by the release workflow; a local build without it is labelled "dev".
ARG AGENT_VERSION=dev
LABEL dashboard-agent.version=$AGENT_VERSION

# A fixed high UID with no shell and no home. The state directory is created here so
# the container works with a read-only root filesystem and a mounted volume; 0700
# because it holds the agent's Ed25519 private key.
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin agent \
 && mkdir -p /var/lib/dashboard-agent /etc/dashboard-agent /var/lib/dashboard-agent-control \
 && chown -R 10001:10001 /var/lib/dashboard-agent /var/lib/dashboard-agent-control \
 && chmod 700 /var/lib/dashboard-agent

USER 10001:10001

ENV AGENT_STATE_DIR=/var/lib/dashboard-agent \
    AGENT_POLICY_FILE=/etc/dashboard-agent/policy.yaml \
    PYTHONUNBUFFERED=1

# No EXPOSE and no HEALTHCHECK that opens a port: this container never listens on
# anything. Liveness is visible from the other end — the dashboard's Agents page shows
# the agent offline within ~90s of it stopping polling.

ENTRYPOINT ["python", "/app/agent.py"]
