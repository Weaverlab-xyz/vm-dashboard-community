"""Discovery probes: identify a hypervisor, or read a directory's rootDSE, without authenticating.

Split out of dashboard_agent (runners/agent/dashboard_agent/__init__.py) by
scripts/split_module.py; see docs/design/module-splits.md, "Split map". Every name here is
re-exported from the package, so `dashboard_agent.NAME` still resolves. This module reads
nothing from the package, so it does not import it; a test that patches a name used here
patches it on this module.

Nothing here sends a credential. The hypervisor probe reads what a server tells any client
(a TLS certificate, an HTTP banner); the directory probe is an anonymous LDAP rootDSE read,
with the BER built by hand rather than adding an LDAP library to the image."""
import re
import socket
import ssl
from typing import Optional


# ── Probes — never authenticate ───────────────────────────────────────────────

def _connect(ip: str, port: int, timeout: float) -> Optional[socket.socket]:
    try:
        return socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None


def _https_probe(ip: str, port: int, timeout: float,
                 path: str = "/") -> Optional[tuple]:
    """One TLS connect and one plain GET. Returns ``(raw_response, peer_cert_der)``.

    Verification is off and the TLS floor is pinned back to 1.2, for the same two
    reasons the Kubernetes probe had: the certificate is read as EVIDENCE about an
    unknown host, never trusted for anything, and dropping verification also drops the
    context's security level enough to negotiate TLS 1.0/1.1 — a probe should not be
    the one thing in the estate still willing to speak a deprecated protocol.

    Everything network-facing lives here, so :func:`_identify` stays pure and the whole
    identification table can be tested against captured bytes with no socket at all.
    """
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    sock = _connect(ip, port, timeout)
    if sock is None:
        return None
    try:
        sock.settimeout(timeout)
        with context.wrap_socket(sock, server_hostname=None) as tls:
            der = tls.getpeercert(binary_form=True)
            tls.sendall(f"GET {path} HTTP/1.1\r\nHost: ".encode() + ip.encode() +
                        b"\r\nAccept: */*\r\nConnection: close\r\n\r\n")
            chunks, total = [], 0
            while total < 65536:
                block = tls.recv(8192)
                if not block:
                    break
                chunks.append(block)
                total += len(block)
            return b"".join(chunks), der
    except (OSError, ssl.SSLError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _header(raw: str, name: str) -> str:
    """One HTTP response header value, case-insensitively, or ""."""
    needle = f"\n{name.lower()}:"
    lowered = raw.lower()
    idx = lowered.find(needle)
    if idx < 0:
        return ""
    line_end = raw.find("\r\n", idx + 1)
    if line_end < 0:
        line_end = len(raw)
    return raw[idx + len(needle):line_end].strip()


def _status(raw: str) -> str:
    return raw.split(" ")[1] if raw.startswith("HTTP/") and " " in raw else ""


def _group(pattern, raw: str) -> str:
    """First capture group, or "". Keeps _identify from searching twice per field."""
    match = pattern.search(raw)
    return match.group(1).strip() if match else ""


_VMWARE_FULLNAME = re.compile(r"<fullName>([^<]+)</fullName>")
_VMWARE_APITYPE = re.compile(r"<apiType>([^<]+)</apiType>")
_VMWARE_APIVERSION = re.compile(r"<apiVersion>([^<]+)</apiVersion>")
_VMWARE_BUILD = re.compile(r"<build>([^<]+)</build>")
_XAPI_SERVER = re.compile(r"xapi/?([0-9][0-9.]*)", re.I)
_PVE_SERVER = re.compile(r"pve-api-daemon/?([0-9][0-9.]*)?", re.I)


def _identify(raw_bytes: bytes, der: Optional[bytes], ip: str, port: int) -> Optional[dict]:
    """What answered, from a response and a certificate. Pure — no sockets.

    Returns None for anything not positively identified. That matters: Proxmox Backup
    Server (8007) and oVirt/RHV both answer on ports we probe, and mislabelling them
    would be worse than missing them.
    """
    raw = raw_bytes.decode("utf-8", "replace")
    server = _header(raw, "Server")
    cn = _cert_cn(der)
    issuer = _cert_issuer(der)
    base = {"kind": "hypervisor", "host": ip, "port": port,
            "endpoint": f"https://{ip}:{port}",
            "tls_cn": cn, "tls_issuer": issuer, "source": "probe"}

    # ── VMware: vCenter vs standalone ESXi, with a version. The best of the five. ──
    full = _group(_VMWARE_FULLNAME, raw)
    api_type = _group(_VMWARE_APITYPE, raw)
    if "vim25" in raw or "vimServiceVersions" in raw or full or api_type:
        # apiType separates them: "VirtualCenter" is vCenter, "HostAgent" a bare ESXi.
        # It matters for more than labelling — the agent transport needs vCenter's
        # Automation REST API, which ESXi does not serve at all. Fall back to the
        # product name when apiType is absent (the service-descriptor document has no
        # apiType, only the SOAP response does).
        if api_type:
            product = "esxi" if api_type == "HostAgent" else "vsphere"
        elif "esx" in full.lower() and "vcenter" not in full.lower():
            product = "esxi"
        else:
            product = "vsphere"
        return {**base, "product": product,
                "server_version": full or _group(_VMWARE_APIVERSION, raw),
                "build": _group(_VMWARE_BUILD, raw), "confidence": "confirmed",
                "suggested_name": f"{product}-{ip.replace('.', '-')}"}

    # ── XCP-ng / XenServer: the Server header carries the XAPI version. ──
    match = _XAPI_SERVER.search(server)
    if match or "xenserver" in cn.lower() or "xcp-ng" in raw.lower():
        return {**base, "product": "xcpng",
                "server_version": match.group(1) if match else "",
                "confidence": "confirmed",
                "suggested_name": f"xcpng-{ip.replace('.', '-')}"}

    # ── Proxmox VE: product yes, version no — /api2/json/version needs auth. ──
    if _PVE_SERVER.search(server) or "proxmox virtual environment" in raw.lower():
        return {**base, "product": "proxmox", "server_version": "",
                "confidence": "confirmed",
                "suggested_name": f"pve-{ip.replace('.', '-')}"}

    # ── Nutanix Prism: a 401 from the v3 API, plus the cert. No AOS version is
    #    available anonymously, so we do not invent one. ──
    if port == 9440 and (_status(raw) == "401" or "nutanix" in raw.lower()
                         or "nutanix" in cn.lower() or "nutanix" in issuer.lower()):
        return {**base, "product": "nutanix", "server_version": "",
                "confidence": "confirmed",
                "suggested_name": f"prism-{ip.replace('.', '-')}"}

    # ── WinRM. This identifies WinRM ON WINDOWS, not Hyper-V: nearly every
    #    domain-joined Windows Server has WinRM enabled and the overwhelming majority
    #    are not hypervisors. Reported as `possible` and labelled as such in the UI.
    #
    #    There IS a way to get the OS build, NetBIOS name and DNS domain anonymously —
    #    send an NTLM type-1 negotiate token (which carries no credential) and read the
    #    AV pairs out of the type-2 challenge. We deliberately do NOT: it initiates an
    #    authentication exchange and lands in the Windows Security log as a logon
    #    event, and "probes never authenticate, not once" is the sentence this whole
    #    feature is sold on. test_agent_probes pins that decision. ──
    if "microsoft-httpapi" in server.lower() and _status(raw) in ("401", "404", "405"):
        return {**base, "product": "winrm", "server_version": "",
                "confidence": "possible",
                "suggested_name": f"hyperv-{ip.replace('.', '-')}"}

    return None


def probe_hypervisor(ip: str, port: int, timeout: float) -> Optional[dict]:
    """Identify a hypervisor management endpoint. Never authenticates.

    Port 443 is shared by vSphere and XCP-ng, so this asks the ONE question that can
    tell them apart rather than running a probe per product: fetch the VMware service
    descriptor, and fall back to the root document, classifying whichever answered.
    """
    if port == 443:
        got = _https_probe(ip, port, timeout, "/sdk/vimServiceVersions.xml")
        if got:
            found = _identify(got[0], got[1], ip, port)
            if found:
                return found
    path = "/api/nutanix/v3/clusters/list" if port == 9440 else (
        "/wsman" if port in (5985, 5986) else "/")
    got = _https_probe(ip, port, timeout, path)
    if not got:
        return None
    return _identify(got[0], got[1], ip, port)


# ── Directory probe: an anonymous LDAP rootDSE read ───────────────────────────
#
# The rootDSE is the one object every LDAPv3 server will describe to an anonymous client:
# what naming contexts it serves, and — for Active Directory — its domain, its DNS name and
# its functional level. Reading it needs no bind and no credential, so like the hypervisor
# probe this never authenticates. The BER is built by hand (a SearchRequest is ~60 bytes)
# rather than adding an LDAP library to the agent image for one read.

_ROOTDSE_ATTRS = ("defaultNamingContext", "rootDomainNamingContext", "dnsHostName",
                  "ldapServiceName", "domainControllerFunctionality",
                  "forestFunctionality", "namingContexts", "vendorName", "vendorVersion",
                  "supportedLDAPVersion")
_AD_LEVELS = {"0": "2000", "1": "2003 interim", "2": "2003", "3": "2008", "4": "2008 R2",
              "5": "2012", "6": "2012 R2", "7": "2016", "10": "2025"}


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _ber(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(content)) + content


def _ber_int(value: int, tag: int = 0x02) -> bytes:
    return _ber(tag, value.to_bytes(max(1, (value.bit_length() + 8) // 8), "big", signed=True))


def rootdse_request(message_id: int = 1) -> bytes:
    """An LDAPMessage carrying a base-scope SearchRequest for "" (the rootDSE)."""
    attrs = b"".join(_ber(0x04, a.encode()) for a in _ROOTDSE_ATTRS)
    search = _ber(0x63, b"".join([
        _ber(0x04, b""),                 # baseObject: the rootDSE
        _ber_int(0, 0x0A),               # scope: baseObject
        _ber_int(0, 0x0A),               # derefAliases: never
        _ber_int(0),                     # sizeLimit
        _ber_int(5),                     # timeLimit (s)
        _ber(0x01, b"\x00"),             # typesOnly: FALSE
        _ber(0x87, b"objectClass"),      # filter: (objectClass=*)
        _ber(0x30, attrs),
    ]))
    return _ber(0x30, _ber_int(message_id) + search)


def _ber_read(buf: bytes, pos: int):
    """(tag, content, next_pos) for the TLV at ``pos``. Raises ValueError if short."""
    if pos + 2 > len(buf):
        raise ValueError("short")
    tag = buf[pos]
    first = buf[pos + 1]
    pos += 2
    if first & 0x80:
        n = first & 0x7F
        if n == 0 or n > 4 or pos + n > len(buf):
            raise ValueError("bad length")
        length = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    else:
        length = first
    if pos + length > len(buf):
        raise ValueError("short")
    return tag, buf[pos:pos + length], pos + length


def parse_rootdse_response(buf: bytes) -> Optional[dict]:
    """Attributes from the SearchResultEntry in ``buf``, or None if there is none yet.
    Values are decoded as UTF-8 with replacement and capped, since the target chose them."""
    pos = 0
    while pos < len(buf):
        try:
            tag, msg, pos = _ber_read(buf, pos)
        except ValueError:
            return None
        if tag != 0x30:
            return None
        _t, _id, inner = _ber_read(msg, 0)
        op_tag, op, _ = _ber_read(msg, inner)
        if op_tag == 0x65:                          # SearchResultDone with no entry
            return {}
        if op_tag != 0x64:                          # not a SearchResultEntry
            continue
        _t, _dn, apos = _ber_read(op, 0)
        _t, attrs, _ = _ber_read(op, apos)
        out = {}
        p = 0
        while p < len(attrs):
            _t, pair, p = _ber_read(attrs, p)
            _t, name, vpos = _ber_read(pair, 0)
            _t, vals, _ = _ber_read(pair, vpos)
            values, q = [], 0
            while q < len(vals) and len(values) < 32:
                _t, v, q = _ber_read(vals, q)
                values.append(v.decode("utf-8", "replace")[:256])
            out[name.decode("utf-8", "replace")] = values
        return out
    return None


def _dn_to_domain(dn: str) -> str:
    parts = [p.split("=", 1)[1] for p in (dn or "").split(",")
             if p.strip().lower().startswith("dc=") and "=" in p]
    return ".".join(parts).lower()


def classify_rootdse(attrs: dict, ip: str, port: int) -> Optional[dict]:
    """A finding from rootDSE attributes, or None if it does not look like a directory."""
    if not attrs:
        return None
    first = lambda k: (attrs.get(k) or [""])[0]  # noqa: E731
    base_dn = first("defaultNamingContext") or first("rootDomainNamingContext") \
        or first("namingContexts")
    if not base_dn and not attrs.get("supportedLDAPVersion"):
        return None
    is_ad = bool(first("domainControllerFunctionality") or first("ldapServiceName"))
    domain = _dn_to_domain(base_dn)
    level = first("domainControllerFunctionality")
    vendor = (first("vendorName") + " " + first("vendorVersion")).strip()
    product = "active_directory" if is_ad else (
        "openldap" if "openldap" in vendor.lower() else "ldap")
    return {
        "kind": "directory", "product": product, "host": ip, "port": port,
        "endpoint": f"{'ldaps' if port == 636 else 'ldap'}://{ip}:{port}",
        "domain": domain, "base_dn": base_dn,
        "dc_hostname": first("dnsHostName"),
        "functional_level": (f"Windows Server {_AD_LEVELS.get(level, level)}"
                             if is_ad and level else ""),
        "vendor": "Microsoft Active Directory" if is_ad else vendor,
        "server_version": "", "source": "probe",
        "confidence": "confirmed" if (is_ad and domain) or base_dn else "possible",
        "suggested_name": domain or f"ldap-{ip.replace('.', '-')}",
    }


def probe_directory(ip: str, port: int, timeout: float) -> Optional[dict]:
    """Identify an AD domain controller or LDAP server. Never binds.

    636 is LDAPS; certificate verification is off for the same reason the hypervisor
    probe's is — this asks what a host IS, and a DC's certificate is usually issued by a
    private CA the agent does not trust."""
    import socket
    import ssl
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        if port == 636:
            ctx = ssl.create_default_context()
            # The same floor as every other TLS client in this agent. A DC that offers only
            # TLS 1.0/1.1 is reported as "not a directory" on 636; 389 still finds it.
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=ip)
        sock.sendall(rootdse_request())
        buf = b""
        while len(buf) < 65536:
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += chunk
            attrs = parse_rootdse_response(buf)
            if attrs is not None:
                return classify_rootdse(attrs, ip, port)
        return None
    except (OSError, ValueError):
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _cert_cn(der: Optional[bytes]) -> str:
    return _cert_name(der, "subject")


def _cert_issuer(der: Optional[bytes]) -> str:
    return _cert_name(der, "issuer")


def _cert_name(der: Optional[bytes], which: str) -> str:
    if not der:
        return ""
    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        cert = x509.load_der_x509_certificate(der)
        source = cert.subject if which == "subject" else cert.issuer
        attrs = source.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not attrs:
            attrs = source.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
        return attrs[0].value if attrs else ""
    except Exception:  # noqa: BLE001 — a cert we cannot parse is not an error
        return ""
