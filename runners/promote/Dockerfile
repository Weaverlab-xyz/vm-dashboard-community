# ── Build stage: Google Compute Engine guest agent ───────────────────────────
# Foreign images promoted to GCP (e.g. an AWS AMI) don't carry
# google-guest-agent, so `ssh-keys` metadata is never applied inside the guest
# (see install_gcp_guest_agent in entrypoint.py). Upstream releases ship no
# prebuilt binary, so we build it from source for BOTH guest arches and bake it
# in offline (the launcher picks the right one at guest boot). CGO off → a
# static binary that runs on any Linux guest.
#
# The builder's Go must satisfy the pinned guest-agent's go.mod `go` directive,
# which Google bumps aggressively — 20260529.00 needs Go >= 1.26. The official
# golang image pins GOTOOLCHAIN=local (won't fetch a newer toolchain), so a base
# that trails the requirement hard-fails the build ("go.mod requires go >= 1.26
# (running go 1.23.x; GOTOOLCHAIN=local)"). That failure silently shipped a
# runner image WITHOUT --install-gcp-guest-agent, breaking every GCP promote
# with argparse exit 2. Keep the base current AND set GOTOOLCHAIN=auto so a
# future version bump fetches the toolchain go.mod asks for instead of breaking
# another release.
FROM golang:1.27-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS gcp-guest-agent
ENV GOTOOLCHAIN=auto
ARG GUEST_AGENT_VERSION=20260529.00
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch "${GUEST_AGENT_VERSION}" \
      https://github.com/GoogleCloudPlatform/guest-agent /src
WORKDIR /src
# Pre-fetch the modules (and, via GOTOOLCHAIN=auto, the toolchain) in a retried
# step BEFORE the build. proxy.golang.org intermittently returns a transient
# HTTP/2 "stream error: INTERNAL_ERROR; received from peer" mid-download, which
# failed a release build (v26.5.4) and left the runner image unpublished —
# blocking every Azure/GCP promote. Isolating the network step and retrying it
# keeps a proxy hiccup from breaking a release; the build then runs from the
# warm module cache and needs no network.
RUN for i in 1 2 3 4 5; do \
      go mod download && exit 0; \
      echo "go mod download attempt $i/5 failed; retrying in 10s" >&2; \
      sleep 10; \
    done; \
    echo "go mod download failed after 5 attempts" >&2; exit 1
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
      -o /out/amd64/google_guest_agent ./google_guest_agent \
 && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
      -o /out/arm64/google_guest_agent ./google_guest_agent

# Promote-runner image — transient task that converts and uploads a VM
# disk image between cloud storage backends as part of cross-cloud
# image promotion. Launched as an ECS Fargate task / Azure ACI container
# / GCP Cloud Run job by the dashboard. Stays slim so cold-start is
# fast and the runtime footprint is bounded.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

# libguestfs (virt-customize) offline-edits the disk image so an Azure-target
# promotion can inject the Azure Linux Agent (waagent) into a foreign Linux
# image (see install_linux_agent in entrypoint.py). It runs its own qemu
# appliance in userspace, so it needs a kernel package and works in an
# unprivileged container (no /dev/kvm) via the TCG "direct" backend.
# linux-image is arch-matched so the multi-arch (amd64 + arm64) build works.
#
# The --only-upgrade of zlib1g is Debian security update DSA-6613-1 (CVE-2026-76844,
# CVE-2026-85091, both HIGH), fixed in trixie-security as
# 1:1.3.dfsg+really1.3.1-1+deb13u1. The pinned base still ships the vulnerable
# 1:1.3.dfsg+really1.3.1-1+b1 and so fails scripts/ci/trivy_image.sh; bumping the digest
# does not help, because the tag's current image is built from the same Debian snapshot.
# See the root Dockerfile for the full note.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade zlib1g libzstd1 zstd libssl3t64 openssl openssl-provider-legacy libc6 libc-bin login.defs passwd \
    && apt-get install -y --no-install-recommends \
         qemu-utils \
         ca-certificates \
         curl \
         libguestfs-tools \
         "linux-image-$(dpkg --print-architecture)" \
    && rm -rf /var/lib/apt/lists/*

# No /dev/kvm in ECS Fargate / ACI / Cloud Run — force libguestfs to run its
# appliance directly under software-emulated qemu instead of trying to talk to
# libvirt (which isn't present).
ENV LIBGUESTFS_BACKEND=direct

# Bundle the WALinuxAgent source so the guest install is distro-agnostic and
# needs NO guest network or package repo — it installs via the guest's own
# Python. This matters because foreign images (e.g. an Amazon-Linux AMI) often
# don't carry waagent in any configured repo. Pin to a stable release tag.
# Vendor two deps into _vendor/ (rides along in the --copy-in, always exposed via
# PYTHONPATH — see entrypoint.install_linux_agent):
#   * setuptools<80: WALinuxAgent's setup.py does `import setuptools`, missing on
#     minimal images (e.g. Debian 13). Pin <80 — setuptools 80 removed the
#     `setup.py install` command --register-service uses (and prepending pins it
#     over any newer copy the guest ships).
#   * distro: WALinuxAgent's future.py falls back to `import distro` on Python
#     >= 3.8 because platform.linux_distribution()/platform._supported_dists were
#     removed. A guest whose Python lacks it (e.g. Rocky/RHEL 9 minimal, py3.9)
#     dies at setup.py import with "NameError: name 'distro' is not defined".
# --retry/--retry-all-errors: the tarball is served by github.com, which
# intermittently returns a transient 5xx mid-release (observed as
# `curl: (22) The requested URL returned error: 504` during a GitHub blip,
# which failed release v26.6.5 and left this runner image unpublished —
# blocking every Azure/GCP promote). A bare curl has no retry, so a single
# 504 kills the build; retrying on all errors survives the blip the same way
# the go-mod-download and terraform-init steps already do.
ARG WALINUXAGENT_VERSION=2.15.0.1
# SHA256 of the GitHub source tarball for that tag (GitHub archives are byte-stable). Taken
# from this image's CI build; bumping the version means updating it in the same change.
ARG WALINUXAGENT_SHA256=f405cb90179dbe582a1c71a36af8016072c0defeb969aeee7861d5aab10499d8
RUN curl -fsSL --retry 5 --retry-delay 5 --retry-all-errors \
      "https://github.com/Azure/WALinuxAgent/archive/refs/tags/v${WALINUXAGENT_VERSION}.tar.gz" \
      -o /tmp/waagent.tar.gz \
    && echo "${WALINUXAGENT_SHA256}  /tmp/waagent.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/walinuxagent-src \
    && tar -xzf /tmp/waagent.tar.gz -C /opt/walinuxagent-src --strip-components=1 \
    && rm /tmp/waagent.tar.gz \
    && pip install --no-cache-dir --target /opt/walinuxagent-src/_vendor "setuptools<80" "distro==1.9.0"

# Bundle the GCE guest agent (built in the stage above) + our arch-selecting
# launcher + the systemd unit, so the GCS-target promote can inject it offline
# into a foreign Linux image. See install_gcp_guest_agent in entrypoint.py.
COPY --from=gcp-guest-agent /out/amd64/google_guest_agent /opt/gcp-guest-agent/amd64/google_guest_agent
COPY --from=gcp-guest-agent /out/arm64/google_guest_agent /opt/gcp-guest-agent/arm64/google_guest_agent
COPY gcp-guest-agent/launch.sh /opt/gcp-guest-agent/google_guest_agent
COPY gcp-guest-agent/google-guest-agent.service /opt/gcp-guest-agent/google-guest-agent.service

# Cloud SDKs cover all four targets so a single image works for AWS / Azure / GCP / OCI.
RUN pip install --no-cache-dir \
        "boto3>=1.34" \
        "azure-identity>=1.15" \
        "azure-storage-blob>=12.19" \
        "google-cloud-storage>=2.14" \
        "oci>=2.120"

COPY entrypoint.py /entrypoint.py
RUN chmod +x /entrypoint.py

ENTRYPOINT ["python", "/entrypoint.py"]
