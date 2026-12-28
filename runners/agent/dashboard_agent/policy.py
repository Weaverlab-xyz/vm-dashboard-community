"""The customer's allow-list and everything that reads policy.yaml: the strict loader, the
`Policy` class and its section parsers (`k8s:`, `ui_robot:`, `upgrades:`, cosign `verify:`
blocks), the unconditional deny list, and discovery, which is a sweep intersected with it.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`_resolve_all`, `_in_docker_desktop_vm`, `PolicyRefusal`, `AgentFatal`,
`log`, ...) it reads THROUGH the package (`_az.NAME`) at call time, so a test that patches
one on the package still reaches this code.

The loaded policy itself, `POLICY`, stays in the core: tests set it, and the supervisor and
every handler read it there."""
from __future__ import annotations

import errno
import hashlib
import ipaddress
import json
import os
import re
import stat
import yaml
from concurrent.futures import ThreadPoolExecutor


def _policy_unreadable(path: str, exc: OSError) -> str:
    """Explain an unreadable policy file in terms of its most likely actual cause.

    Worth the effort because this is the least diagnosable failure in the whole system.
    The agent refuses to start without a policy, and it loads it *before* the first
    network call — so nothing reaches the dashboard at all: no request, no 4xx, nothing in
    the app or ingress logs, and an agent row that sits at ``enrolling`` with no source IP
    and no policy hash. Every symptom visible from the dashboard says "DNS or TLS", and
    the container log is the only place the truth exists.

    The interesting case is ``EACCES`` on a file whose mode is already world-readable. On
    an SELinux-enforcing host — Fedora, RHEL, CentOS, Rocky, Alma, which is a large share
    of on-prem Linux and therefore of agent hosts — a bind mount keeps its host label, and
    ``container_t`` may not read the ``user_home_t`` of a file in the operator's home
    directory whatever its mode says. Mode bits are only half of "readable" there, so the
    stock advice about uid 10001 sends the reader down the wrong path. This function is the
    one place that can see both halves of the evidence, so it says which one is wrong.

    That label advice is **Linux-only**, and unqualified it is worse than saying nothing at
    all: a Windows or macOS agent host runs this image in a Docker Desktop VM that has no
    SELinux to relabel in, so ``chcon`` and ``ls -lZ`` cannot be followed even in
    principle, while the real cause — Docker Desktop file sharing — goes unmentioned.
    :func:`_in_docker_desktop_vm` is what lets the message pick, and it is the runtime
    counterpart of the Linux-only qualification on the same rows in
    ``docs/platform/spiffe/remote-agents.md``.
    """
    base = (f"Cannot read the policy file at {path}: {exc}. The agent refuses all "
            f"work without one — mount it read-only and restart.")
    if getattr(exc, "errno", None) != errno.EACCES:
        return base
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        # Even stat was refused, so the file's own mode is not what is being enforced:
        # either the label, or a parent directory this uid cannot search.
        where = ("check that every parent directory is searchable, and that Docker "
                 "Desktop shares this drive (Settings → Resources → File sharing)"
                 if _az._in_docker_desktop_vm() else
                 "on a Linux host check its SELinux label (`ls -lZ` on the host, and "
                 "mount it `:ro,Z`), and check that every parent directory is searchable")
        return (f"{base} Permission was denied without the file's mode even being "
                f"readable, which points at the mount rather than at the file: {where}.")
    if mode & stat.S_IROTH:
        if _az._in_docker_desktop_vm():
            # The SELinux message below is the single most misleading thing this process can
            # say on a Windows or macOS host. The label advice there is not merely wrong, it
            # is unfollowable — there is no SELinux in the VM to relabel anything in — and an
            # operator who trusts it spends the afternoon on `chcon`.
            return (
                f"Cannot read the policy file at {path}: {exc}. Its mode is {mode:04o}, so "
                f"it is world-readable and the mode is not the problem. This container is "
                f"running in a Docker Desktop / WSL2 Linux VM, which has no SELinux — so "
                f"the relabelling advice written for a RHEL-family host cannot be what is "
                f"wrong here, whatever you may have read, and there is nothing on this host "
                f"to relabel. The cause is file sharing: check that Settings → Resources → "
                f"File sharing covers the drive, and note that a UNC path (\\\\server\\share) "
                f"or a mapped network drive cannot be bind-mounted at all. On the Hyper-V "
                f"backend a bind source Docker Desktop cannot reach is materialised as an "
                f"empty directory inside the container rather than failing outright, so the "
                f"path can look perfectly present from the host — keep policy.yaml under "
                f"your user profile and this does not arise. The agent refuses all work "
                f"without a readable policy, but it has not contacted the dashboard yet, "
                f"so your enrolment code is still unspent.")
        return (
            f"Cannot read the policy file at {path}: {exc}. Its mode is {mode:04o}, so it "
            f"is world-readable and the mode is not the problem — on an SELinux-enforcing "
            f"host (Fedora, RHEL, CentOS, Rocky, Alma) a bind-mounted file keeps its host "
            f"label, and this container may not read a file labelled user_home_t no matter "
            f"how permissive its mode is. Add the relabel flag to the mount — "
            f'-v "$PWD/policy.yaml:{path}:ro,Z" — or relabel the host file in place with '
            f"`chcon -t container_file_t policy.yaml`; confirm with `ls -lZ policy.yaml` "
            f"and `ausearch -m avc -ts recent`. The agent refuses all work without a "
            f"readable policy, but it has not contacted the dashboard yet, so your "
            f"enrolment code is still unspent — fix the mount and start again.")
    return (f"Cannot read the policy file at {path}: {exc}. Its mode is {mode:04o} and "
            f"this container runs as uid {os.getuid()}, so a file readable only by its "
            f"owner on the host is unreadable here — make it world-readable (`chmod 644`) "
            f"and restart. The agent refuses all work without a readable policy.")


class _DuplicatePolicyKey(yaml.constructor.ConstructorError):
    """A key written twice in policy.yaml. Carries its own finished message."""


class _PolicyLoader(yaml.SafeLoader):
    """``yaml.SafeLoader``, except that a repeated key is an error.

    PyYAML's default is last-wins, silently: an operator who writes two ``targets:``
    blocks — or, having been told to add a range, adds a second ``cidr:`` line to an
    entry that already had one — keeps only the second, with nothing logged and no
    shape error to notice afterwards. Everywhere else that is a merge conflict waiting
    to happen; in the file that IS the security boundary it is a grant the operator
    wrote, believes they have, and does not have.
    """

    def construct_mapping(self, node, deep=False):
        # Checked BEFORE flatten_mapping, so the keys compared are the ones actually
        # typed in the file: a mapping merged in with `<<:` is *meant* to be overridden
        # by the keys beside it, and that is not the mistake being caught here.
        seen = {}
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                continue
            try:
                key = self.construct_object(key_node, deep=deep)
                first = seen.get(key)
            except TypeError:
                continue        # unhashable key; SafeConstructor refuses it below
            if first is not None:
                # A duplicate whose key begins with a dash is not really a duplicate:
                # it is the same missing space after the dash, twice, and telling that
                # operator to merge the two would send them the wrong way entirely.
                fix = (f"Merge them into a single `{key}:` with every entry under it."
                       if not str(key).startswith("-") else
                       f"A key beginning with `-` is a missing space after the dash: "
                       f"`{key}: ...` is a key named `{key}`, while "
                       f"`{str(key)[0]} {str(key)[1:]}: ...` is a list entry. Add the "
                       f"space to each of them.")
                raise _DuplicatePolicyKey(
                    None, None,
                    f"policy.yaml: `{key}` is written twice in the same block (line "
                    f"{first}, and again at line {key_node.start_mark.line + 1}). YAML "
                    f"keeps only the LAST one, so everything under the earlier copy is "
                    f"discarded without a word. {fix}", None)
            seen[key] = key_node.start_mark.line + 1
        return super().construct_mapping(node, deep=deep)


# The most Config-Management runs one agent will hold at once, however policy.yaml is set.
# Each is a sibling container capped at 1 GiB, and each sends Live Output and a heartbeat
# every two seconds; past this, run a second agent rather than a bigger one.
ANSIBLE_MAX_CONCURRENT_CEILING = 8


class Policy:
    """The customer's allow-list. Fails closed, always.

    Matching happens on the **resolved IP** at connect time, not on the hostname the
    dashboard asked for. A hostname check alone is defeated by DNS rebinding: the name
    resolves inside the allowed range when validated and somewhere else when connected.
    """

    # Kubernetes work (2.12), off unless a `k8s:` block turns it on — see parse_k8s. Class
    # defaults so a Policy built without one (every test fixture before 2.12) has it off.
    k8s_enabled = False
    k8s_image_name = ""
    # 2.13: who must have signed k8s.image ({} = digest only) and the key the updater's
    # verification result must carry (k8s_verify_key).
    k8s_verify: dict = {}
    k8s_verify_key = ""
    k8s_allow: list = []
    k8s_network = "bridge"
    k8s_max_runtime_minutes = 20
    # The browser robot (2.18), off unless a `ui_robot:` block turns it on. See parse_ui_robot.
    ui_robot_enabled = False
    ui_robot_image_name = ""
    ui_robot_svid_volume = ""
    ui_robot_network = "bridge"
    ui_robot_max_runtime_minutes = 30

    def __init__(self, allow: list, deny: list, job_types: set, limits: dict,
                 digest: str, connection_verbs: dict = None, sibling: dict = None,
                 loopback_connections: set = None, ansible: dict = None,
                 ansible_allow: list = None, gateway: dict = None,
                 storage: dict = None):
        self.allow = allow            # [(network, {ports} or None)]
        self.deny = deny              # [network]
        self.job_types = job_types
        self.limits = limits
        self.digest = digest
        self.connection_verbs = connection_verbs or {}   # {connection name: {verb}}
        # Config Management, off unless the customer turns it on AND names an image.
        #
        # This has its own block and its own target list rather than riding `targets:` and
        # `sibling:`, and the separation is the point: "may be TCP-probed for a management
        # endpoint" and "may have an arbitrary playbook applied to it as root" are different
        # grants, and an operator who widened the first to run a discovery sweep has not
        # agreed to the second. Reusing one list would silently conflate them.
        #
        # Both images come from HERE and never from a job. A job says only which KIND of run
        # it is (`vm` / `database`, a closed enum), and that selects between these two.
        ansible = ansible or {}
        self.ansible_enabled = bool(ansible.get("enabled"))
        self.ansible_vm_image = str(ansible.get("vm_image") or "")
        self.ansible_db_image = str(ansible.get("db_image") or "")
        # A directory run needs python-ldap and the microsoft.ad collection. Blank falls
        # back to db_image: the shipped localhost image carries both, so an operator who
        # already runs database plays has nothing new to pull.
        self.ansible_directory_image = str(ansible.get("directory_image") or "")
        # Defaults to the sibling network so an operator who already configured one does not
        # have to say it twice; `none` is refused before create because it makes every run
        # fail with an unreachable host and no explanation.
        self.ansible_network = str(ansible.get("network")
                                   or (sibling or {}).get("network") or "bridge")
        try:
            self.ansible_max_runtime_minutes = int(ansible.get("max_runtime_minutes") or 30)
        except (TypeError, ValueError):
            self.ansible_max_runtime_minutes = 30
        # How many Config-Management runs this agent executes at once: one sibling
        # container each, so size the host at about 1 GiB per slot. 1 — the default — is
        # the serial agent every earlier build was. Only `agent_ansible` runs share these
        # slots; every other job type keeps one slot of its own and stays in order, because
        # discovery, hypervisor pages, the Gateway and storage touch shared host state.
        # Fatal rather than clamped when it is not a whole number in range: a silently
        # clamped 50 is a host the operator sized for fifty runs and got eight.
        raw_slots = ansible.get("max_concurrent", 1)
        if (isinstance(raw_slots, bool) or not isinstance(raw_slots, int)
                or not 1 <= raw_slots <= ANSIBLE_MAX_CONCURRENT_CEILING):
            raise _az.AgentFatal(
                f"policy.yaml: `ansible.max_concurrent` must be a whole number from 1 to "
                f"{ANSIBLE_MAX_CONCURRENT_CEILING} (got {raw_slots!r}).")
        self.ansible_max_concurrent = raw_slots
        # Empty means "nothing may be configured", which is the correct fail-closed reading
        # of an `ansible:` block with no targets — not "fall back to the discovery list".
        self.ansible_allow = ansible_allow or []
        # The BeyondTrust Gateway, off unless the customer turns it on AND names an image.
        #
        # Its own block rather than a third `ansible.*_image`, because what it grants is
        # different in kind: not "run a playbook and exit" but "run a LONG-LIVED container,
        # privileged, that brokers sessions into this network". `privileged` is the whole
        # reason it is spelled out here — a Gateway needs NET_ADMIN, NET_RAW, IPC_LOCK and
        # /dev/net/tun for protocol tunnelling, and without them it registers online and
        # then times out on tunnel data, which reads as a firewall problem for days.
        #
        # A JOB CANNOT ASK FOR ANY OF THIS. There is no image field, no privileged field
        # and no network field in an agent_gateway envelope — the same property
        # `_run_sibling` documents. The customer opts in here or it does not happen.
        gateway = gateway or {}
        self.gateway_enabled = bool(gateway.get("enabled"))
        self.gateway_image_name = str(gateway.get("image") or "")
        # Default FALSE. An operator who enables the block without reading has granted a
        # container, not a privileged one, and gets a Gateway that registers and cannot
        # tunnel — which the refusal below names, rather than leaving them to find it.
        self.gateway_privileged = bool(gateway.get("privileged"))
        self.gateway_network = str(gateway.get("network")
                                   or (sibling or {}).get("network") or "bridge")

        # File shares this agent may read or write on the dashboard's behalf. Off unless
        # the customer turns it on AND names a share.
        #
        # Its own block, and its own grant, for the reason `ansible:` has one: "may be
        # TCP-probed" and "may have files read out of it and written into it" are different
        # things, and an operator who widened `targets:` to run a discovery sweep has not
        # agreed to the second. There is no fallback to any other list.
        #
        # READ AND WRITE ARE SEPARATE, and write defaults to FALSE. The common case is a
        # corporate share somebody else populates and the dashboard only reads; an operator
        # who enables this block without reading gets that, not a writable share.
        #
        # THE PATHS ARE NOT HERE EITHER. They live in shares.yaml alongside the SMB
        # credential, exactly as hypervisor endpoints live in connections.yaml — this file
        # stays credential-free, and a job names a share the customer already wrote down.
        storage = storage or {}
        self.storage_enabled = bool(storage.get("enabled"))
        self.storage_shares = {}          # {share name: {"read": bool, "write": bool}}
        for entry in storage.get("shares") or []:
            if isinstance(entry, dict) and entry.get("name"):
                self.storage_shares[str(entry["name"])] = {
                    # Read is implied by naming the share at all — granting a share you
                    # may not read would mean nothing. Write is the opt-in.
                    "read": True,
                    "write": bool(entry.get("write")),
                }

        # The sibling runner is off unless the customer turns it on AND names an image.
        # The image comes from here and never from a job, so a compromised dashboard
        # cannot choose what gets run on the host.
        sibling = sibling or {}
        self.sibling_enabled = bool(sibling.get("enabled"))
        self.sibling_image = str(sibling.get("image") or "")
        self.sibling_network = str(sibling.get("network") or "bridge")
        # Connections allowed to reach a LOOPBACK endpoint. Opt-in, per connection, and
        # deliberately NOT a way to edit the deny list: `check()` still refuses
        # 127.0.0.0/8 unconditionally, which is what keeps a discovery sweep from
        # probing the agent's own container or a cloud metadata service. The exception
        # applies only on the named-connection path (`_check_endpoint`), where the
        # operator already wrote the name, the host and the port in their own files.
        #
        # It exists for one real case: VMware Workstation's `vmrest` binds 127.0.0.1,
        # so a genuinely co-located agent cannot reach it any other way.
        self.loopback_connections = loopback_connections or set()

    def allows_loopback(self, connection_ref: str) -> bool:
        return bool(connection_ref) and connection_ref in self.loopback_connections

    def check_verb(self, connection_ref: str, verb: str) -> None:
        """Raise :class:`PolicyRefusal` unless policy.yaml grants this verb here.

        Names the file and the line to add, because the operator seeing this message
        is looking at Live Output on a dashboard that cannot fix it for them.
        """
        granted = self.connection_verbs.get(connection_ref)
        if granted is None:
            raise _az.PolicyRefusal(
                f"policy.yaml grants no verbs for connection {connection_ref!r}. Add it "
                f"under `connections:` with a `verbs:` list and restart the agent.")
        if verb not in granted:
            raise _az.PolicyRefusal(
                f"policy.yaml does not grant {verb!r} on {connection_ref!r} "
                f"(granted: {', '.join(sorted(granted)) or 'none'}). Add it to that "
                f"connection's `verbs:` list and restart the agent.")

    def check_share(self, share: str, write: bool) -> None:
        """Raise :class:`PolicyRefusal` unless policy.yaml grants this access here.

        Three distinct refusals rather than one, because they have three different
        remedies and the operator reading this in Live Output is looking at a dashboard
        that cannot fix any of them.
        """
        if not self.storage_enabled:
            raise _az.PolicyRefusal(
                "policy.yaml has no `storage:` block, so this agent brokers no file "
                "shares. Add one with `enabled: true` and a `shares:` list, and restart "
                "the agent.")
        granted = self.storage_shares.get(share)
        if granted is None:
            raise _az.PolicyRefusal(
                f"policy.yaml grants no access to share {share!r}. Add it under "
                f"`storage.shares:` and restart the agent. The name must also match a "
                f"`name:` in shares.yaml, which is where its path lives.")
        if write and not granted.get("write"):
            raise _az.PolicyRefusal(
                f"policy.yaml grants {share!r} read-only. Add `write: true` to that "
                f"share and restart the agent if the dashboard should be able to change "
                f"its contents.")

    def ansible_image(self, run_kind: str) -> str:
        """The sibling image for this kind of run, or raise :class:`PolicyRefusal`.

        A closed dict rather than a lookup on the wire string, for the same reason
        ``HANDLERS`` is: the job selects between two values the CUSTOMER wrote down, and can
        never name an image of its own.
        """
        if not self.ansible_enabled:
            raise _az.PolicyRefusal(
                "this agent's policy.yaml does not enable Config Management. Add an "
                "`ansible:` block with `enabled: true`, the image(s) for the kinds of run "
                "you want, and a `targets:` list — see "
                "docs/platform/spiffe/remote-agents/config-runs.md#agent-executed-config-management. Note this is a separate "
                "grant from `targets:` and `sibling:` on purpose: it allows a playbook to "
                "be applied to a host, not merely a port to be probed.")
        images = {"vm": ("vm_image", self.ansible_vm_image),
                  "database": ("db_image", self.ansible_db_image),
                  "directory": (("directory_image" if self.ansible_directory_image
                                 else "directory_image (or db_image)"),
                                self.ansible_directory_image or self.ansible_db_image)}
        if run_kind not in images:
            raise _az.PolicyRefusal(
                f"{run_kind!r} is not a kind of Config-Management run this agent build "
                f"knows (known: {', '.join(sorted(images))}).")
        key, image = images[run_kind]
        if not image:
            raise _az.PolicyRefusal(
                f"policy.yaml enables Config Management but names no `ansible.{key}`, "
                f"which is the image a {run_kind!r} run needs. Add it and pull it — the "
                f"agent will not pull an image for you.")
        return image

    def k8s_image(self) -> str:
        """The Kubernetes image (by digest), or raise :class:`PolicyRefusal`."""
        if not self.k8s_enabled:
            raise _az.PolicyRefusal(
                "this agent's policy.yaml does not enable Kubernetes work. Only an agent the "
                "dashboard deployed gets a `k8s:` block, written by the dashboard at start; "
                "turn on Allow Kubernetes work for its host and restart it.")
        if not self.k8s_image_name:
            raise _az.PolicyRefusal("policy.yaml enables Kubernetes work but names no "
                                "`k8s.image`.")
        state = _az.k8s_signature_state(self)
        if state not in ("verified", "unchecked"):
            raise _az.PolicyRefusal(
                f"the Kubernetes image's cosign signature is not verified ({state}). The "
                f"updater beside this agent checks it against `k8s.verify`; until it "
                f"passes, this agent runs no Kubernetes work.")
        return self.k8s_image_name

    def check_k8s(self, ip: str, port: int) -> None:
        """Raise :class:`PolicyRefusal` unless a cluster API at this endpoint may be used.

        Its own allow list, `k8s.targets`, with the shared deny list in front: loopback and
        cloud metadata stay unreachable however the block is written."""
        if not self.k8s_enabled:
            raise _az.PolicyRefusal("this agent's policy.yaml does not enable Kubernetes work.")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise _az.PolicyRefusal(f"{ip} is not an IP address")
        for net in self.deny:
            if addr in net:
                raise _az.PolicyRefusal(f"{ip} is in a denied range ({net})")
        for net, ports in self.k8s_allow:
            if addr in net and (ports is None or port in ports):
                return
        raise _az.PolicyRefusal(f"policy.yaml does not allow a Kubernetes API at {ip}:{port} "
                            f"(`k8s.targets`).")

    def ui_robot_image(self) -> str:
        """The UI robot image, or raise :class:`PolicyRefusal` naming what is missing."""
        if not self.ui_robot_enabled:
            raise _az.PolicyRefusal(
                "this agent's policy.yaml does not enable the UI robot. Add a `ui_robot:` "
                "block with `enabled: true` and the image. On a POV control node, press "
                "Rebuild control node on the POV: the dashboard writes that file.")
        if not self.ui_robot_image_name:
            raise _az.PolicyRefusal(
                "policy.yaml enables the UI robot but names no `ui_robot.image`. Add it and "
                "pull it; the agent will not pull an image for you.")
        return self.ui_robot_image_name

    def gateway_image(self) -> str:
        """The Gateway image, or raise :class:`PolicyRefusal` naming what is missing.

        Three separate refusals rather than one, because they have three different fixes
        and the operator reading this is looking at Live Output on a dashboard that cannot
        edit their file for them.
        """
        if not self.gateway_enabled:
            raise _az.PolicyRefusal(
                "this agent's policy.yaml does not enable the BeyondTrust Gateway. Add a "
                "`gateway:` block with `enabled: true`, the image, and "
                "`privileged: true` — see docs/platform/spiffe/remote-agents/enrolment.md#the-beyondtrust-gateway. "
                "It needs the Docker socket, like the other runners.")
        if not self.gateway_image_name:
            raise _az.PolicyRefusal(
                "policy.yaml enables the Gateway but names no `gateway.image`. Add it and "
                "pull it — the agent will not pull an image for you.")
        if not self.gateway_privileged:
            raise _az.PolicyRefusal(
                "policy.yaml enables the Gateway but does not set "
                "`gateway.privileged: true`. A Gateway needs NET_ADMIN, NET_RAW, IPC_LOCK "
                "and /dev/net/tun to carry protocol tunnels; without them it registers "
                "online and every tunnel silently times out, which looks like a firewall "
                "for a long time. This agent will not start one it knows cannot work.")
        return self.gateway_image_name

    def check_ansible(self, ip: str, port: int) -> None:
        """Raise :class:`PolicyRefusal` unless a playbook may be run against this endpoint.

        Deliberately NOT :meth:`check`. The deny list is shared — loopback and
        cloud-metadata are never reachable however the policy is written — but the allow
        list is `ansible.targets`, which the customer writes separately from `targets`.
        Falling back to `targets` when `ansible.targets` is empty would turn "I widened the
        scan range" into "I authorised root on that subnet", which is the whole reason these
        are two lists.
        """
        # Re-checked here rather than assumed from the caller having already asked for an
        # image. Two gates that are each independently sufficient beat two that are only
        # sufficient in the right order — the ordering is exactly what a later caller breaks.
        if not self.ansible_enabled:
            raise _az.PolicyRefusal(
                "this agent's policy.yaml does not enable Config Management "
                "(`ansible: {enabled: true}`), so no endpoint may be configured.")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise _az.PolicyRefusal(f"{ip} is not an IP address")
        for net in self.deny:
            if addr in net:
                raise _az.PolicyRefusal(f"{ip} is in a denied range ({net})")
        for net, ports in self.ansible_allow:
            if addr in net and (ports is None or port in ports):
                return
        raise _az.PolicyRefusal(
            f"policy.yaml does not allow Config Management against {ip}:{port}. Add it "
            f"under `ansible.targets:` — with the port ({port}) named — and restart the "
            f"agent. The `targets:` list above it does NOT grant this: that one allows a "
            f"port probe, this one allows a playbook to run as root on that host.")

    @classmethod
    def _parse_targets(cls, entries, where: str) -> list:
        """``[(network, {ports} or None)]`` from a list of ``cidr``/``fqdn`` entries.

        One parser for both ``targets:`` and ``ansible.targets:``. They are separate
        *grants* and must never share a list, but they have the same shape — and two
        parsers is how one of them would quietly stop pinning resolved addresses.

        Every shape that is not a target is fatal rather than skipped. A skipped entry
        is the worst failure this file has: the YAML parses, the agent starts, the
        digest matches, and the grant the operator wrote is simply not there — so the
        refusal they eventually read points at a line they can see is correct.
        """
        out = []
        if entries is None:
            return out
        if not isinstance(entries, (list, tuple)):
            found = ""
            if isinstance(entries, dict):
                keys = ", ".join(f"`{k}`" for k in list(entries)[:6])
                found = (f" It parsed as a mapping with the key(s): {keys}, which is what "
                         f"a missing space after the dash does — `-cidr: 10.0.0.0/24` is "
                         f"valid YAML for a key NAMED `-cidr`, not a list entry.")
            raise _az.AgentFatal(
                f"policy.yaml: `{where}` must be a list of `- cidr:` / `- fqdn:` entries "
                f"(a {type(entries).__name__} was written instead).{found} Write "
                f"`- cidr: 10.0.0.0/24`, with the dash, a space, then the key.")
        for entry in entries:
            if not isinstance(entry, dict):
                raise _az.AgentFatal(
                    f"policy.yaml: `{where}` contains {entry!r}, which is not a target. "
                    f"Every item is a mapping naming `cidr:` or `fqdn:` — write "
                    f"`- cidr: {entry}` rather than a bare value.")
            ports = entry.get("ports")
            if ports is None:
                pass                      # omitted means any port in the range
            elif isinstance(ports, (list, tuple)):
                try:
                    ports = {int(p) for p in ports}
                except (TypeError, ValueError):
                    raise _az.AgentFatal(f"policy.yaml: `ports: {list(ports)}` under "
                                     f"`{where}` must be numbers, e.g. `ports: [22, 5985]`.")
            else:
                # Not merely ignored: an unrecognised `ports` used to mean "no ports
                # named", which means EVERY port in the range. The typo widened the
                # grant instead of narrowing it, which is the one direction this file
                # must never fail in.
                raise _az.AgentFatal(
                    f"policy.yaml: `ports: {ports!r}` under `{where}` must be a list — "
                    f"write `ports: [{ports}]`. A bare value would be read as no ports "
                    f"named at all, which allows EVERY port in that range.")
            if entry.get("cidr"):
                try:
                    out.append((ipaddress.ip_network(str(entry["cidr"]), strict=False), ports))
                except ValueError as exc:
                    raise _az.AgentFatal(f"policy.yaml: bad cidr {entry['cidr']!r} "
                                     f"under `{where}`: {exc}")
            elif entry.get("fqdn"):
                # Resolved once at load and pinned to the resulting addresses, so the
                # allow-list is always expressed in IPs by the time it is consulted.
                for addr in _az._resolve_all(str(entry["fqdn"])):
                    out.append((ipaddress.ip_network(addr + "/32" if ":" not in addr
                                                     else addr + "/128"), ports))
            else:
                keys = ", ".join(f"`{k}`" for k in list(entry)[:6]) or "none"
                raise _az.AgentFatal(
                    f"policy.yaml: an entry under `{where}` names neither `cidr:` nor "
                    f"`fqdn:` (it has: {keys}). One of the two is what makes it a target; "
                    f"an entry with only `ports:` matches no host at all.")
        return out

    @classmethod
    def load(cls, path: str) -> "Policy":
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError as exc:
            raise _az.AgentFatal(_policy_unreadable(path, exc))
        try:
            doc = yaml.load(raw, _PolicyLoader) or {}
        except _DuplicatePolicyKey as exc:
            raise _az.AgentFatal(str(exc))
        except yaml.YAMLError as exc:
            raise _az.AgentFatal(f"policy.yaml is not valid YAML: {exc}")
        if not isinstance(doc, dict):
            raise _az.AgentFatal("policy.yaml must be a mapping at the top level.")

        allow = cls._parse_targets(doc.get("targets"), "targets")
        if not allow:
            raise _az.AgentFatal(
                "policy.yaml declares no targets, so the agent can reach nothing. Add a "
                "`targets:` list with at least one cidr or fqdn.")

        deny = []
        for cidr in doc.get("deny") or _DEFAULT_DENY:
            try:
                deny.append(ipaddress.ip_network(str(cidr), strict=False))
            except ValueError as exc:
                raise _az.AgentFatal(f"policy.yaml: bad deny entry {cidr!r}: {exc}")
        # The link-local and loopback denies are not optional. An operator who omits
        # them is not opting into cloud-metadata access, they just forgot.
        for mandatory in _DEFAULT_DENY:
            net = ipaddress.ip_network(mandatory)
            if net not in deny:
                deny.append(net)

        job_types = set(doc.get("job_types") or ["agent_discover"])
        limits = doc.get("limits") if isinstance(doc.get("limits"), dict) else {}
        # Per-connection verb grants. The CUSTOMER decides what may be done to each
        # target, not the dashboard: a connection absent from this list, or present
        # without a verb, is refused however the job was signed.
        sibling = doc.get("sibling") if isinstance(doc.get("sibling"), dict) else {}
        verbs = {}
        loopback = set()
        for entry in doc.get("connections") or []:
            if isinstance(entry, dict) and entry.get("name"):
                name = str(entry["name"])
                verbs[name] = {str(v) for v in (entry.get("verbs") or [])}
                if entry.get("allow_loopback"):
                    loopback.add(name)
        ansible = doc.get("ansible") if isinstance(doc.get("ansible"), dict) else {}
        ansible_allow = cls._parse_targets(ansible.get("targets"), "ansible.targets")
        gateway = doc.get("gateway") if isinstance(doc.get("gateway"), dict) else {}
        storage = cls._parse_storage(doc.get("storage"))
        pol = cls(allow, deny, job_types, limits,
                  hashlib.sha256(raw).hexdigest(), verbs, sibling, loopback,
                  ansible, ansible_allow, gateway, storage)
        pol.upgrades = parse_upgrades(doc.get("upgrades"))
        parse_k8s(pol, doc.get("k8s"), cls._parse_targets)
        parse_ui_robot(pol, doc.get("ui_robot"))
        return pol

    @staticmethod
    def _parse_storage(value):
        """Validate the `storage:` block, or raise :class:`AgentFatal`.

        Fatal rather than skipped, like every other block in this file. A share entry that
        is silently dropped for being the wrong shape is a share the dashboard then reports
        as ungranted — which sends the operator to add a grant that is already there.
        """
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise _az.AgentFatal("policy.yaml: `storage:` must be a mapping.")
        shares = value.get("shares")
        if shares is None:
            return value
        if not isinstance(shares, list):
            raise _az.AgentFatal("policy.yaml: `storage.shares` must be a list of entries "
                             "with a `name:`.")
        for entry in shares:
            if not isinstance(entry, dict):
                raise _az.AgentFatal(f"policy.yaml: bad `storage.shares` entry {entry!r} — "
                                 f"each one must be a mapping with a `name:`.")
            if not entry.get("name"):
                raise _az.AgentFatal("policy.yaml: a `storage.shares` entry has no `name:`. "
                                 "It must match a `name:` in shares.yaml.")
            write = entry.get("write")
            # A scalar that is not a bool is refused rather than coerced. `write: "false"`
            # is truthy in Python, so accepting it would grant the opposite of what it says.
            if write is not None and not isinstance(write, bool):
                raise _az.AgentFatal(
                    f"policy.yaml: `write:` on share {entry['name']!r} must be true or "
                    f"false, not {write!r}.")
        return value

    def check(self, ip: str, port: int) -> None:
        """Raise :class:`PolicyRefusal` unless this exact address:port is allowed."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise _az.PolicyRefusal(f"{ip} is not an IP address")
        for net in self.deny:
            if addr in net:
                raise _az.PolicyRefusal(f"{ip} is in a denied range ({net})")
        for net, ports in self.allow:
            if addr in net and (ports is None or port in ports):
                return
        raise _az.PolicyRefusal(f"{ip}:{port} is not in any allowed target range")

    def allows(self, ip: str, port: int) -> bool:
        try:
            self.check(ip, port)
            return True
        except _az.PolicyRefusal:
            return False

    def allowed_networks(self) -> list:
        return [net for net, _ports in self.allow]

    def limit(self, name: str, default: int) -> int:
        try:
            return int(self.limits.get(name, default))
        except (TypeError, ValueError):
            return default


# Cloud instance metadata, loopback, and the IPv6 equivalents. Denied unconditionally.
_DEFAULT_DENY = ["169.254.0.0/16", "127.0.0.0/8", "::1/128", "fe80::/10"]


# ── Discovery ─────────────────────────────────────────────────────────────────

def _expand(payload: dict, policy: Policy, emit) -> list:
    """Resolve the requested scope into concrete IPs, intersected with policy.

    Intersected, not merely validated: a request naming a network the policy does not
    cover yields the empty set for that network and a logged refusal, rather than
    failing the whole job. The operator sees exactly what was skipped and why.
    """
    max_hosts = min(int(payload.get("max_hosts") or 1024),
                    policy.limit("max_hosts", 4096))
    targets = []

    requested = list(payload.get("cidrs") or [])
    if not requested and not payload.get("hostnames"):
        # No scope given: use what the policy allows, which is the only safe default.
        requested = [str(net) for net in policy.allowed_networks()]
        emit(f"No networks specified — using the {len(requested)} range(s) from policy.yaml")

    for entry in requested:
        try:
            network = ipaddress.ip_network(str(entry), strict=False)
        except ValueError:
            emit(f"REFUSED {entry}: not a valid CIDR")
            continue
        hosts = list(network.hosts()) if network.num_addresses > 2 else list(network)
        if len(hosts) > max_hosts:
            emit(f"{network} has {len(hosts)} hosts; scanning the first {max_hosts}")
            hosts = hosts[:max_hosts]
        targets.extend(str(h) for h in hosts)

    for name in payload.get("hostnames") or []:
        resolved = _az._resolve_all(str(name))
        if not resolved:
            emit(f"SKIPPED {name}: does not resolve")
            continue
        targets.extend(resolved)

    return targets[:max_hosts]


def run_discovery(payload: dict, policy: Policy, emit, cancelled, job_id: str = "",
                  dashboard=None) -> dict:
    """Sweep the requested scope with unauthenticated probes and return findings."""
    scan_kind = payload.get("scan_kind") or "all"
    timeout = float(payload.get("timeout_s") or 3)
    ports = payload.get("ports") or {}
    workers = max(1, min(int(payload.get("concurrency") or 32),
                         policy.limit("max_concurrency", 128)))

    families = [scan_kind] if scan_kind in _az._PORT_DEFAULTS else list(_az._HYPERVISOR_FAMILIES)
    probe = _az.probe_directory if scan_kind == "directory" else _az.probe_hypervisor
    wanted = []
    for family in families:
        wanted += list(ports.get(family) or _az._PORT_DEFAULTS[family])

    hosts = _expand(payload, policy, emit)
    # De-duplicate (host, port): vSphere and XCP-ng share 443, and probing it twice
    # would double the work and produce two findings for one endpoint.
    checks = []
    seen = set()
    for host in hosts:
        for port in wanted:
            if (host, port) not in seen:
                seen.add((host, port))
                checks.append((host, port))

    allowed, refused = [], 0
    for host, port in checks:
        if policy.allows(host, port):
            allowed.append((host, port))
        else:
            refused += 1
    if refused:
        emit(f"Policy refused {refused} of {len(checks)} host:port combinations")
    emit(f"Probing {len(allowed)} endpoint(s) across {len(hosts)} host(s) "
         f"with {workers} workers")

    def _one(item):
        host, port = item
        if cancelled():
            return None
        if _az.MODE == "audit":
            _az.log.info("AUDIT would probe %s:%s", host, port)
            return None
        return probe(host, port, timeout)

    findings = []
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for found in pool.map(_one, allowed):
            done += 1
            if done % 64 == 0:
                emit(f"…{done}/{len(allowed)} probed")
            if found and len(findings) < _az._MAX_FINDINGS:
                emit(f"FOUND {found['product']} at {found['host']}:{found['port']} "
                     f"{found.get('server_version') or ''} "
                     f"({found.get('confidence')})".replace("  ", " "))
                findings.append(found)

    return {"findings": findings, "scanned": len(allowed),
            "hosts": len(hosts), "refused": refused,
            "truncated": len(findings) >= _az._MAX_FINDINGS}


_UI_ROBOT_VOLUME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


def parse_ui_robot(policy: "Policy", value) -> None:
    """The ``ui_robot:`` policy block. Absent leaves the robot off. A bad shape is fatal, like
    every block here: a silently ignored key is how an operator believes a grant is narrower
    than it is. ``svid_volume`` is a volume NAME, mounted read-only into the robot; it is
    checked here so no path or option can ride in on it."""
    if value is None:
        return
    if not isinstance(value, dict):
        raise _az.AgentFatal("policy.yaml: `ui_robot:` must be a mapping.")
    volume = str(value.get("svid_volume") or "")
    if volume and not _UI_ROBOT_VOLUME.match(volume):
        raise _az.AgentFatal("policy.yaml: `ui_robot.svid_volume` must be a Docker volume name.")
    try:
        runtime = int(value.get("max_runtime_minutes") or 30)
    except (TypeError, ValueError):
        raise _az.AgentFatal("policy.yaml: `ui_robot.max_runtime_minutes` must be a whole number.")
    policy.ui_robot_enabled = bool(value.get("enabled"))
    policy.ui_robot_image_name = str(value.get("image") or "")
    policy.ui_robot_svid_volume = volume
    policy.ui_robot_network = str(value.get("network") or "bridge")
    policy.ui_robot_max_runtime_minutes = max(1, runtime)


def parse_k8s(policy: "Policy", value, parse_targets) -> None:
    """The ``k8s:`` policy block. Absent leaves Kubernetes work off. Any bad shape is fatal:
    a silently ignored key is how an operator believes a grant is narrower than it is."""
    if value is None:
        return
    if not isinstance(value, dict):
        raise _az.AgentFatal("policy.yaml: `k8s:` must be a mapping.")
    enabled = bool(value.get("enabled"))
    image = str(value.get("image") or "")
    if enabled and not re.match(r"^[a-z0-9./_-]+@sha256:[0-9a-f]{64}$", image):
        raise _az.AgentFatal(
            "policy.yaml: `k8s.image` must be pinned by digest (repo@sha256:…). This image "
            "runs with a cluster-admin kubeconfig; a tag would let a registry change it.")
    try:
        runtime = int(value.get("max_runtime_minutes") or 20)
    except (TypeError, ValueError):
        raise _az.AgentFatal("policy.yaml: `k8s.max_runtime_minutes` must be a whole number.")
    verify = value.get("verify")
    policy.k8s_verify = {} if verify is None else parse_verify(verify, "k8s.verify")
    policy.k8s_verify_key = (k8s_verify_key(image, policy.k8s_verify)
                             if policy.k8s_verify else "")
    policy.k8s_enabled = enabled
    policy.k8s_image_name = image
    policy.k8s_allow = parse_targets(value.get("targets"), "k8s.targets")
    policy.k8s_network = str(value.get("network") or policy.ansible_network or "bridge")
    policy.k8s_max_runtime_minutes = max(1, runtime)


# An image name with an optional registry host[:port]: lower-case path components only,
# never a tag or digest (those come from the request, checked separately).
_REPO_RE = re.compile(
    r"^(?:[a-z0-9.-]+(?::\d{1,5})?/)?[a-z0-9]+(?:[._-][a-z0-9]+)*(?:/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$")


def parse_upgrades(value) -> dict:
    """Validate the `upgrades:` block. ``{}`` means lifecycle control is off.

    Fatal on a wrong shape, like every other block: an operator who wrote the block meant
    it, and silently ignoring a typo would leave them believing the host is managed."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise _az.AgentFatal("policy.yaml: `upgrades:` must be a mapping.")
    if value.get("enabled") is not True:
        return {}
    repo = str(value.get("repository") or "").strip()
    if not _REPO_RE.match(repo):
        raise _az.AgentFatal(
            "policy.yaml: `upgrades.repository` must be a plain image name such as "
            "chrweav/dashboard-agent (a registry host is allowed; no tag or digest).")
    verify = parse_verify(value.get("verify"), "upgrades.verify")
    timeout = value.get("ready_timeout_s", 480)
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not 60 <= timeout <= 540:
        raise _az.AgentFatal(
            "policy.yaml: `upgrades.ready_timeout_s` must be a whole number of seconds "
            "from 60 to 540 — under the dashboard's 10-minute stale-job limit.")
    return {"repository": repo, "verify": verify,
            "allow_downgrade": value.get("allow_downgrade") is True,
            "ready_timeout_s": timeout}


def parse_verify(verify, where: str) -> dict:
    """A cosign signer block (`upgrades.verify`, `k8s.verify`): exactly one of
    ``keyless: {identity, issuer}`` or ``public_key: /abs/path``. Fatal otherwise."""
    if not isinstance(verify, dict) or len(verify) != 1 or not (
            set(verify) <= {"keyless", "public_key"}):
        raise _az.AgentFatal(
            f"policy.yaml: `{where}` must name exactly one of `keyless:` "
            f"(identity + issuer) or `public_key:` (a path to a cosign public key).")
    if "keyless" in verify:
        kl = verify["keyless"]
        if not (isinstance(kl, dict) and str(kl.get("identity") or "").strip()
                and str(kl.get("issuer") or "").strip()):
            raise _az.AgentFatal(
                f"policy.yaml: `{where}.keyless` needs both `identity` (a regular "
                f"expression for the signing workflow) and `issuer`.")
        return {"keyless": {"identity": str(kl["identity"]).strip(),
                            "issuer": str(kl["issuer"]).strip()}}
    key = str(verify.get("public_key") or "").strip()
    if not key.startswith("/"):
        raise _az.AgentFatal(f"policy.yaml: `{where}.public_key` must be an "
                         f"absolute path to a cosign public key.")
    return {"public_key": key}


def k8s_verify_key(image: str, verify: dict) -> str:
    """What the updater's `k8s-image.json` must carry to count for THIS image and signer
    (runners/agent-updater/updater.py computes the same): a result for another digest, or
    for the same digest checked against another signer, is not this policy's."""
    canon = json.dumps(verify, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(f"{image}\n{canon}".encode("utf-8")).hexdigest()


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
