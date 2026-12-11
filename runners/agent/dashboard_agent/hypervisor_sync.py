"""Hypervisor inventory: one read-only sync per platform, and VMware Workstation via vmrest.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves, and what this module
needs from the core (`_hv_request`, `_secret_for`, `_conn_endpoint`, `_check_endpoint`, ...)
it reads THROUGH the package (`_az.NAME`) at call time, so a test that patches one on the
package still reaches this code.

Every `_sync_*` returns `enumerated: True` only when the platform's API returned a list;
see the section comment below."""
import base64
import ipaddress
import json
import re
import ssl


# ── Inventory, and the `enumerated` flag every one of these sets ──────────────
#
# `enumerated: True` says one thing: this list is what the product's API returned, not
# what was left over after something went wrong. The dashboard needs it because an empty
# `vms` is otherwise unreadable — a zero-VM pass prunes the whole cached inventory for
# the connection, which is how a DELETED VM stops being listed, so a host the agent
# could not read looked exactly like a host with nothing on it and emptied a good cache
# with the sync recorded as a success.
#
# Every function below can set it honestly because every one of them parses a structured
# document and raises when it cannot: a list from vCenter, `data` from Proxmox,
# `entities` from Prism, `get_all_records` from XAPI, a JSON array from vmrest. It is
# NOT a claim that the credential could see everything — nothing here can know that —
# only that an enumeration came back rather than nothing at all.
#
# Absent, it reads as False on the dashboard, which then refuses to empty a populated
# cache. So a new `_sync_*` that forgets it costs an operator stale rows and a stated
# reason, never a silently wiped page — and
# tests/test_hyperv_inventory_envelope.py sweeps every producer here for it.

def _sync_vsphere(conn, payload, policy, emit, checkins=None):
    """vCenter inventory via the vSphere Automation REST API (7.0U2+).

    vCenter, not bare ESXi: ESXi serves only the SOAP API, so an ESXi connection has to
    stay dashboard-direct. The connection form says so.
    """
    host, port = _az._conn_endpoint(conn, 443)
    _az._check_endpoint(policy, host, port)
    base = f"https://{host}:{port}"
    user = str(conn.get("username") or "")
    basic = base64.b64encode(f"{user}:{_az._secret_for(conn, checkins)}".encode()).decode()
    session = _az._hv_request(conn, "POST", f"{base}/api/session",
                          headers={"Authorization": f"Basic {basic}"})
    token = session if isinstance(session, str) else str(session.get("value") or session)
    emit(f"authenticated to vCenter at {host}")
    vms = _az._hv_request(conn, "GET", f"{base}/api/vcenter/vm",
                      headers={"vmware-api-session-id": token})
    rows = vms if isinstance(vms, list) else (vms.get("value") or [])
    # Guest details are opt-in per connection: /api/vcenter/vm lists everything in one call,
    # but the guest's ADDRESS needs a second call per VM, and a 500-VM vCenter should not pay
    # that on every 30-minute sync unless those guests are Config-Management targets.
    opts = conn.get("options") if isinstance(conn.get("options"), dict) else conn
    want_guest = bool(opts.get("sync_guest_details"))
    out = []
    for vm in rows:
        row = {"vm_id": vm.get("vm"), "name": vm.get("name"),
               "power_state": vm.get("power_state"),
               "vcpus": vm.get("cpu_count"), "mem_mib": vm.get("memory_size_MiB"),
               "vm_type": "vm"}
        # Only for a running VM: the guest endpoints answer 503 on a powered-off one, and
        # asking anyway would turn a normal inventory into one error per stopped VM.
        if want_guest and str(vm.get("power_state") or "").upper() == "POWERED_ON":
            ident = _vsphere_guest_identity(conn, base, token, vm.get("vm"))
            if ident.get("ip"):
                row["ip_addresses"] = [ident["ip"]]
            if ident.get("family"):
                row["guest_os"] = ident["family"][:64]
        out.append(row)
    return {"vms": out, "next_cursor": "", "complete": True, "scanned": len(out),
            "enumerated": True}


def _vsphere_guest_identity(conn, base: str, token: str, vm_id: str) -> dict:
    """``{ip, family}`` for one running VM, or ``{}``.

    Needs VMware Tools in the guest. Every failure is swallowed to ``{}`` deliberately: a
    VM without Tools, one still booting, and one whose Tools are wedged all answer
    differently, and none of them is a reason to fail the inventory of the whole vCenter —
    a sync that fails is a sync that cannot prune, and a sync that returns nothing empties
    the dashboard's cache. Absent keys leave the last known address in place.
    """
    try:
        ident = _az._hv_request(conn, "GET", f"{base}/api/vcenter/vm/{vm_id}/guest/identity",
                            headers={"vmware-api-session-id": token})
    except Exception:  # noqa: BLE001
        return {}
    if not isinstance(ident, dict):
        return {}
    ident = ident.get("value") if isinstance(ident.get("value"), dict) else ident
    return {"ip": str(ident.get("ip_address") or "").strip(),
            "family": str(ident.get("family") or "").strip()}


def _sync_proxmox(conn, payload, policy, emit, checkins=None):
    """Proxmox inventory via /api2/json/cluster/resources.

    API-token auth only here. A password login would mean posting credentials to
    /access/ticket and holding a CSRF token, which is more surface for no gain — the
    dashboard's own connection form already prefers a token.
    """
    host, port = _az._conn_endpoint(conn, 8006)
    _az._check_endpoint(policy, host, port)
    token_id = str(conn.get("token_id") or "")
    if not token_id:
        raise _az.PolicyRefusal(
            f"connection {conn.get('name')!r} needs `token_id` — the agent uses Proxmox "
            f"API-token auth, not a password login.")
    user = str(conn.get("username") or "root@pam")
    header = {"Authorization": f"PVEAPIToken={user}!{token_id}={_az._secret_for(conn, checkins)}"}
    body = _az._hv_request(conn, "GET",
                       f"https://{host}:{port}/api2/json/cluster/resources?type=vm",
                       headers=header)
    # Opt-in per connection, as on the other kinds: cluster/resources lists everything in one
    # call, but a guest's address is one guest-agent call per VM.
    opts = conn.get("options") if isinstance(conn.get("options"), dict) else conn
    want_guest = bool(opts.get("sync_guest_details"))
    out = []
    for vm in body.get("data") or []:
        row = {"vm_id": str(vm.get("vmid")), "name": vm.get("name"),
               "power_state": vm.get("status"), "vcpus": vm.get("maxcpu"),
               "mem_mib": int((vm.get("maxmem") or 0) / (1024 * 1024)),
               "scope": vm.get("node"), "vm_type": vm.get("type"),
               # ALWAYS present, even empty. The dashboard computes a `set_tags` edit as
               # the complete desired set from this field, and a row without it is how it
               # tells an agent too old to report tags from a guest that has none — a row
               # that left it out made every edit overwrite the guest's existing tags.
               "tags": _proxmox_tag_list(vm.get("tags"))}
        # QEMU guests only, and only running ones: the guest agent is a qemu feature, so an
        # LXC container has no such endpoint and a stopped VM's answers 500.
        if (want_guest and vm.get("type") == "qemu"
                and str(vm.get("status") or "") == "running"):
            ips = _proxmox_guest_ips(conn, host, port, header,
                                     vm.get("node"), vm.get("vmid"))
            if ips:
                row["ip_addresses"] = ips
        out.append(row)
    emit(f"read {len(out)} guest(s) from Proxmox at {host}")
    return {"vms": out, "next_cursor": "", "complete": True, "scanned": len(out),
            "enumerated": True}


def _proxmox_tag_list(raw) -> list:
    """Proxmox's tag field as a list. The API joins with `;`; a hand-edited config may
    use `,` or spaces, which PVE also accepts."""
    if isinstance(raw, (list, tuple)):
        return [str(t).strip() for t in raw if str(t).strip()]
    return [t for t in re.split(r"[;,\s]+", str(raw or "")) if t]


def _proxmox_guest_ips(conn, host: str, port: int, header: dict, node, vmid) -> list:
    """A running QEMU guest's non-loopback addresses, or ``[]``.

    Needs `qemu-guest-agent` in the guest and `agent: 1` on the VM. Without either, Proxmox
    answers 500 — swallowed to ``[]`` rather than raised, because that is the common case on
    a real cluster and it is not a reason to fail the whole inventory. Loopback is filtered
    because it is never how the agent would reach the guest, and an inventory whose first
    address is 127.0.0.1 would be refused by policy for a confusing reason.
    """
    try:
        body = _az._hv_request(
            conn, "GET",
            f"https://{host}:{port}/api2/json/nodes/{node}/qemu/{vmid}/agent/"
            f"network-get-interfaces", headers=header)
    except Exception:  # noqa: BLE001
        return []
    out = []
    data = (body or {}).get("data") or {}
    for iface in (data.get("result") if isinstance(data, dict) else data) or []:
        if not isinstance(iface, dict):
            continue
        for addr in iface.get("ip-addresses") or []:
            ip = str((addr or {}).get("ip-address") or "").strip()
            if not ip:
                continue
            try:
                parsed = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if parsed.is_loopback or parsed.is_link_local:
                continue
            if ip not in out:
                out.append(ip)
    return out[:16]          # matches the dashboard's own MAX_IPS cap


def _sync_nutanix(conn, payload, policy, emit, checkins=None):
    """Prism Central v3 inventory. Genuinely paged, so this is where the cursor earns
    its place: the offset rides back to the dashboard and returns on the next job."""
    host, port = _az._conn_endpoint(conn, 9440)
    _az._check_endpoint(policy, host, port)
    user = str(conn.get("username") or "admin")
    basic = base64.b64encode(f"{user}:{_az._secret_for(conn, checkins)}".encode()).decode()
    page = int(payload.get("page_size") or 250)
    try:
        offset = int(payload.get("cursor") or 0)
    except ValueError:
        offset = 0
    body = _az._hv_request(conn, "POST",
                       f"https://{host}:{port}/api/nutanix/v3/vms/list",
                       headers={"Authorization": f"Basic {basic}"},
                       body={"kind": "vm", "length": page, "offset": offset})
    entities = body.get("entities") or []
    total = ((body.get("metadata") or {}).get("total_matches")
             or (offset + len(entities)))
    out = []
    for vm in entities:
        status = vm.get("status") or {}
        resources = status.get("resources") or {}
        out.append({"vm_id": (vm.get("metadata") or {}).get("uuid"),
                    "name": status.get("name"),
                    "power_state": resources.get("power_state"),
                    "vcpus": resources.get("num_sockets"),
                    "mem_mib": resources.get("memory_size_mib"),
                    "scope": ((status.get("cluster_reference") or {}).get("uuid")),
                    "vm_type": "vm"})
    nxt = offset + len(entities)
    complete = nxt >= int(total or 0) or not entities
    emit(f"read {len(out)} VM(s) from Prism at {host} (offset {offset})")
    return {"vms": out, "next_cursor": "" if complete else str(nxt),
            "complete": complete, "scanned": len(out), "enumerated": True}


def _sync_xcpng(conn, payload, policy, emit, checkins=None):
    """XCP-ng inventory over XAPI. stdlib xmlrpc.client, same as the dashboard uses."""
    import xmlrpc.client

    host, port = _az._conn_endpoint(conn, 443)
    _az._check_endpoint(policy, host, port)
    context = ssl.create_default_context()
    if not conn.get("verify_ssl"):
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    server = xmlrpc.client.ServerProxy(
        f"https://{host}:{port}/",
        transport=xmlrpc.client.SafeTransport(context=context))
    result = server.session.login_with_password(
        str(conn.get("username") or "root"), _az._secret_for(conn, checkins), "2.0", "dashboard-agent")
    if result.get("Status") != "Success":
        raise _az.PolicyRefusal(f"XAPI login refused at {host}")
    session = result["Value"]
    try:
        records = server.VM.get_all_records(session).get("Value") or {}
    finally:
        try:
            server.session.logout(session)
        except Exception:  # noqa: BLE001
            pass
    out = []
    for _ref, vm in records.items():
        if vm.get("is_a_template") or vm.get("is_control_domain"):
            continue
        out.append({"vm_id": vm.get("uuid"), "name": vm.get("name_label"),
                    "power_state": vm.get("power_state"),
                    "vcpus": vm.get("VCPUs_max"),
                    "mem_mib": int(int(vm.get("memory_static_max") or 0) / (1024 * 1024)),
                    "vm_type": "vm"})
    emit(f"read {len(out)} VM(s) from XCP-ng at {host}")
    return {"vms": out, "next_cursor": "", "complete": True, "scanned": len(out),
            "enumerated": True}


# ── VMware Workstation Pro, via vmrest ────────────────────────────────────────
#
# Workstation was written off twice as unreachable, on the grounds that it is driven by
# `vmrun` against local VMX paths. That was true of vmrun and wrong overall: Workstation
# Pro ships `vmrest`, a REST daemon that is plain JSON over HTTP. So this needs no new
# dependency and no sibling container — it is an ordinary connection that happens to be
# on the same host as the agent.
#
# Three quirks will otherwise cost a debugging round:
#   * vmrest REJECTS `application/json`. Accept and Content-Type must both be its own
#     vendor type.
#   * the power endpoint takes a BARE STRING body ("on"), not a JSON object.
#   * GET /api/vms returns only `id` and `path` — no name. The display name is a
#     separate per-VM call.
#
# vmrest binds 127.0.0.1 by default, which the agent's mandatory deny would refuse, so a
# co-located connection needs `allow_loopback: true` in policy.yaml. See _check_endpoint.

_VMREST_MEDIA = "application/vnd.vmware.vmw.rest-v1+json"

# vmrest's power actions. `restart`/`power_reset`/`snapshot` are deliberately absent:
# vmrest has no reset, no reboot and no snapshot API, and mapping `restart` onto
# `shutdown` would quietly do something other than what the operator asked for.
_VMREST_POWER = {"power_on": "on", "power_off": "off"}


def _vmrest(conn: dict, method: str, path: str, *, body=None, checkins=None,
            timeout: float = 30.0):
    """One vmrest call. Returns the decoded JSON, or None when the call failed."""
    host, port = _az._conn_endpoint(conn, 8697)
    scheme = "https" if conn.get("verify_ssl") or conn.get("use_https") else "http"
    url = f"{scheme}://{host}:{port}/api{path}"
    user = str(conn.get("username") or "")
    basic = base64.b64encode(f"{user}:{_az._secret_for(conn, checkins)}".encode()).decode()
    headers = {"Authorization": f"Basic {basic}",
               "Accept": _VMREST_MEDIA, "Content-Type": _VMREST_MEDIA}

    # A bare string body, not JSON — vmrest's power endpoint wants `on`, not `"on"`.
    payload = body.encode() if isinstance(body, str) else (
        json.dumps(body).encode() if body is not None else None)
    request = _az._urlrequest.Request(url, data=payload, method=method)
    for key, value in headers.items():
        request.add_header(key, value)
    context = None
    if scheme == "https":
        context = ssl.create_default_context()
        if not conn.get("verify_ssl"):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
    try:
        with _az._urlrequest.urlopen(request, timeout=timeout, context=context) as resp:
            raw = resp.read()
    except _az._urlerror.HTTPError as exc:
        if exc.code in (401, 403):
            raise _az.PolicyRefusal(
                f"vmrest rejected the credential for {conn.get('name')!r} ({exc.code}). "
                f"Set it with `vmrest -C` and check the username in connections.yaml.")
        return None
    except (OSError, ssl.SSLError) as exc:
        raise _az.PolicyRefusal(
            f"could not reach vmrest at {host}:{port}: {exc}. Is `vmrest` running, and "
            f"does policy.yaml allow this connection to reach it? Note that vmrest does "
            f"NOT restart with this container — it dies with its console window and does "
            f"not come back after a reboot, and this agent cannot start it. See "
            f"docs/hypervisors/vmware.md#1a-keep-it-running-reboots-logouts-closed-windows")
    try:
        return json.loads(raw.decode("utf-8", "replace")) if raw else {}
    except ValueError:
        return None


def _vmrest_name(conn, vm_id, path, checkins):
    """displayName, falling back to the VMX filename.

    /api/vms gives only an id and a path, so a name costs one more call per VM. When
    that call fails the basename is a perfectly good name — far better than a blank
    cell, and it is what the file is actually called on disk.
    """
    got = _vmrest(conn, "GET", f"/vms/{vm_id}/params/displayName", checkins=checkins)
    name = (got or {}).get("value") if isinstance(got, dict) else ""
    if name:
        return str(name)
    base = str(path or "").replace("\\", "/").rsplit("/", 1)[-1]
    return base[:-4] if base.lower().endswith(".vmx") else base


def _vmrest_guest_os(conn, vm_id, checkins):
    """The VMX `guestOS` code (e.g. `windows9-64`), or "" when vmrest will not say.

    The RAW code, deliberately: the dashboard owns the label table
    (hypervisor_view_service.guest_os_label). An agent is upgraded separately and lags
    whatever the dashboard runs, so a label shipped from here would freeze at the build
    the host last pulled — and correcting a display string would then need an agent
    rebuild. Same reason every other value in a sync row is an id or an enum.
    """
    got = _vmrest(conn, "GET", f"/vms/{vm_id}/params/guestOS", checkins=checkins)
    value = (got or {}).get("value") if isinstance(got, dict) else ""
    return str(value or "")


def _sync_workstation(conn, payload, policy, emit, checkins=None):
    host, port = _az._conn_endpoint(conn, 8697)
    _az._check_endpoint(policy, host, port, str(payload.get("connection_ref") or ""))

    listing = _vmrest(conn, "GET", "/vms", checkins=checkins)
    if not isinstance(listing, list):
        raise _az.PolicyRefusal(
            "vmrest did not return a VM list — check that `vmrest` is running and that "
            "its credentials were set with `vmrest -C`.")

    limit = max(1, int(payload.get("page_size") or 250))
    out = []
    for entry in listing[:limit]:
        vm_id = str(entry.get("id") or "")
        if not vm_id:
            continue
        settings_doc = _vmrest(conn, "GET", f"/vms/{vm_id}", checkins=checkins) or {}
        power = _vmrest(conn, "GET", f"/vms/{vm_id}/power", checkins=checkins) or {}
        state = str(power.get("power_state") or "")
        row = {
            "vm_id": vm_id,
            "name": _vmrest_name(conn, vm_id, entry.get("path"), checkins),
            "power_state": state,
            "vcpus": (settings_doc.get("cpu") or {}).get("processors"),
            "mem_mib": settings_doc.get("memory"),
            # The VMX path rides in `scope`, which is the generic cache's per-kind
            # column. It is display-only: identity is vmrest's opaque id.
            "scope": str(entry.get("path") or ""),
            "vm_type": "vm",
            # A fifth call per VM, on top of /vms/{id}, /power, /params/displayName and
            # (when running) /ip. Affordable: this is a desktop hypervisor with tens of
            # VMs and no cursor, and the OS column is blank without it.
            "guest_os": _vmrest_guest_os(conn, vm_id, checkins),
        }
        # Only a powered-on VM has an address, and only with tools installed. Asking a
        # stopped VM costs a call per VM to learn nothing.
        if state.lower() in ("poweredon", "powered_on", "on"):
            ip = _vmrest(conn, "GET", f"/vms/{vm_id}/ip", checkins=checkins) or {}
            if ip.get("ip"):
                row["ip_addresses"] = [str(ip["ip"])]
        out.append(row)

    emit(f"read {len(out)} VM(s) from Workstation at {host}")
    # One page: a desktop hypervisor does not have 10 000 VMs, and vmrest has no cursor.
    return {"vms": out, "next_cursor": "", "complete": True, "scanned": len(out),
            "enumerated": True}


def _power_workstation(conn, payload, policy, emit, verb, checkins=None):
    action = _VMREST_POWER.get(verb)
    if action is None:
        raise _az.PolicyRefusal(
            f"vmrest has no {verb!r} operation — Workstation supports power_on and "
            f"power_off only (its API offers on/off/shutdown/suspend/pause/unpause, "
            f"with no reset, reboot or snapshot).")
    vm_id = str(payload.get("target_id") or "")
    if not vm_id:
        raise _az.PolicyRefusal("a Workstation power verb needs target_id (the vmrest VM id)")
    host, port = _az._conn_endpoint(conn, 8697)
    _az._check_endpoint(policy, host, port, str(payload.get("connection_ref") or ""))
    _vmrest(conn, "PUT", f"/vms/{vm_id}/power", body=action, checkins=checkins)
    emit(f"{verb} issued for {vm_id}")
    return {"verb": verb, "target_id": vm_id, "ok": True}


_SYNC = {"vsphere": _sync_vsphere, "proxmox": _sync_proxmox,
         "nutanix": _sync_nutanix, "xcpng": _sync_xcpng,
         "workstation": _sync_workstation}


# Bound LAST on purpose. `_az` is only used at call time, and binding it here, after
# every name above exists, is what lets either module be imported first without a
# half-built partner (see the module docstring).
import dashboard_agent as _az  # noqa: E402
