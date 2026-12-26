"""The opt-in SPIRE compose overlays: the dashboard's server, and the remote agent's sidecar.

Neither overlay has attested a real agent yet (the agent code that uses the socket is
Phase 2 of docs/design/agent-and-human-identity.md). These pin what decides whether they
CAN work and whether they stay additive: the server config cannot drift from the SPIRE
lab's, the images are the lab's pinned ones, everything runs locked down, and nothing in
either overlay changes how an existing service runs.

Run: python tests/test_spire_overlay.py   (or under pytest)
"""
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

try:
    import yaml
except ModuleNotFoundError as exc:  # pragma: no cover -- app deps missing
    try:
        import pytest
        pytest.skip(f"PyYAML unavailable: {exc}", allow_module_level=True)
    except ModuleNotFoundError:
        print(f"SKIP: {exc}")
        sys.exit(0)


def _path(*parts):
    return os.path.join(_ROOT, *parts)


def _yaml(*parts):
    return yaml.safe_load(open(_path(*parts), encoding="utf-8").read())


def _text(*parts):
    return open(_path(*parts), encoding="utf-8").read()


def _hcl_value(conf, key):
    """`key = "value"` (or `key = value`) from a SPIRE HCL config; None when absent."""
    m = re.search(r'^\s*%s\s*=\s*"?([^"\n]+?)"?\s*$' % re.escape(key), conf, re.M)
    return m.group(1) if m else None


def _active_plugins(conf):
    """`(type, name)` of every plugin block that is not commented out."""
    lines = [ln for ln in conf.splitlines() if not ln.lstrip().startswith("#")]
    return set(re.findall(r'^\s*(\w+)\s+"(\w+)"\s*\{', "\n".join(lines), re.M))


_LAB_PLAY = ("examples", "playbooks", "spire", "spire-docker-server.yml")
_SERVER_CONF = ("examples", "spire-server", "server.conf")
_DASH_OVERLAY = ("docker-compose.spire.yml",)
_AGENT_OVERLAY = ("examples", "remote-agent", "docker-compose.spire.yml")
_AGENT_CONFS = {
    "join": ("examples", "remote-agent", "spire", "agent-join-token.conf"),
    "cloud": ("examples", "remote-agent", "spire", "agent-cloud.conf"),
}


def _lab():
    return _yaml(*_LAB_PLAY)[0]


# ── the server config cannot drift from the lab's ───────────────────────────

def test_the_dashboard_server_config_matches_the_lab():
    """Everything downstream (the dashboard's SVID verification, the 5-minute assertion
    lifetime it assumes, the join-token flow) is written against the lab's settings."""
    lab = _lab()["vars"]
    conf = _text(*_SERVER_CONF)
    assert _hcl_value(conf, "bind_port") == str(lab["bind_port"])
    assert _hcl_value(conf, "ca_ttl") == lab["ca_ttl"]
    assert _hcl_value(conf, "default_x509_svid_ttl") == lab["default_x509_svid_ttl"]
    assert _hcl_value(conf, "default_jwt_svid_ttl") == lab["default_jwt_svid_ttl"]
    assert _hcl_value(conf, "database_type") == "sqlite3"
    plugins = _active_plugins(conf)
    assert ("NodeAttestor", "join_token") in plugins
    assert ("KeyManager", "disk") in plugins
    assert _hcl_value(conf, "trust_domain") == "${SPIRE_TRUST_DOMAIN}", (
        "the trust domain must come from the environment (the server runs with -expandEnv)")


def test_requiring_a_post_quantum_exchange_is_opt_in_and_parses():
    """SPIRE refuses to start on a quoted or an empty value here, so both files expand it
    bare and both callers must supply a default."""
    for parts in (_SERVER_CONF, ("examples", "cloud-spire", "server.conf")):
        assert re.search(r"^\s*require_pq_kem = \$\{SPIRE_REQUIRE_PQ_KEM\}$",
                         _text(*parts), re.M), parts
    env = _yaml(*_DASH_OVERLAY)["services"]["spire-server"]["environment"]
    assert env["SPIRE_REQUIRE_PQ_KEM"] == "${SPIRE_REQUIRE_PQ_KEM:-false}"
    assert 'SPIRE_REQUIRE_PQ_KEM="${SPIRE_REQUIRE_PQ_KEM:-false}"' in _text(
        "examples", "cloud-spire", "entrypoint.sh")


def test_a_join_token_agent_survives_a_night_offline():
    """A join-token agent cannot re-attest (the token is single-use), so its node SVID
    must outlive the host being off. Left unset, agent_ttl falls back to
    default_x509_svid_ttl (1h), and weaver-pc was locked out by one overnight shutdown."""
    conf = _text(*_SERVER_CONF)
    raw = _hcl_value(conf, "agent_ttl")
    assert raw and raw.endswith("h"), "agent_ttl must be set, in hours"
    assert int(raw[:-1]) >= 72, raw
    assert int(raw[:-1]) <= int(_hcl_value(conf, "ca_ttl")[:-1]), (
        "SPIRE caps it at the CA's life anyway; a longer value only misleads")


def test_the_server_image_is_the_labs_pinned_digest():
    lab = _lab()["vars"]
    version = lab["spire_version"]
    want = f"ghcr.io/spiffe/spire-server:{version}@{lab['spire_image_digests'][version]['server']}"
    got = _yaml(*_DASH_OVERLAY)["services"]["spire-server"]["image"]
    assert got == want, f"the overlay runs {got!r}; the lab pins {want!r}"
    assert "-expandEnv" in _yaml(*_DASH_OVERLAY)["services"]["spire-server"]["command"]


def test_the_agent_sidecar_runs_the_same_spire_release_by_digest():
    version = _lab()["vars"]["spire_version"]
    image = _yaml(*_AGENT_OVERLAY)["services"]["spire-agent"]["image"]
    assert image.startswith(f"ghcr.io/spiffe/spire-agent:{version}@sha256:"), (
        f"the sidecar runs {image!r}: it must be SPIRE {version}, pinned by digest")


# ── locked down ─────────────────────────────────────────────────────────────

def _locked(name, svc):
    assert svc["read_only"] is True, f"{name}: root filesystem must be read-only"
    assert svc["cap_drop"] == ["ALL"], f"{name}: every capability must be dropped"
    assert "no-new-privileges:true" in svc["security_opt"], name
    assert not str(svc["user"]).startswith("0"), f"{name} runs as root"


def test_the_spire_containers_run_unprivileged_and_locked_down():
    _locked("spire-server", _yaml(*_DASH_OVERLAY)["services"]["spire-server"])
    _locked("spire-agent", _yaml(*_AGENT_OVERLAY)["services"]["spire-agent"])
    _locked("spiffe-helper", _yaml(*_AGENT_OVERLAY)["services"]["spiffe-helper"])


def test_the_volume_init_containers_can_only_chown():
    """They run as root because a named volume starts root-owned. That is all they may do:
    no network, no capability beyond ownership, and a pinned image."""
    for overlay in (_DASH_OVERLAY, _AGENT_OVERLAY):
        init = _yaml(*overlay)["services"]["spire-volumes-init"]
        assert init["network_mode"] == "none"
        assert init["cap_drop"] == ["ALL"]
        assert set(init["cap_add"]) <= {"CHOWN", "FOWNER"}
        assert "@sha256:" in init["image"], "the init image is not pinned by digest"
        assert init["restart"] == "no"


def test_nothing_mounts_the_docker_socket():
    """The workload attestor is `unix` over a shared PID namespace precisely so that no
    container on an agent host gets /var/run/docker.sock — which is root on the host."""
    for overlay in (_DASH_OVERLAY, _AGENT_OVERLAY):
        assert "docker.sock" not in _text(*overlay), f"{overlay[-1]} mounts the Docker socket"


# ── additive ────────────────────────────────────────────────────────────────
# compose merges an overlay's keys into the base service. An overlay that set image,
# command, user, ports or environment that the base relies on would change how an
# existing install runs — the opposite of opt-in.

_ADDITIVE_KEYS = {"volumes", "pid", "environment", "depends_on"}


def test_the_dashboard_overlay_only_adds_mounts_to_existing_services():
    services = _yaml(*_DASH_OVERLAY)["services"]
    base = _yaml("docker-compose.yml")["services"]
    for name in ("app", "worker"):
        assert name in base
        assert set(services[name]) == {"volumes"}, (
            f"the overlay changes {sorted(set(services[name]) - {'volumes'})} on {name}")
        admin = [str(v) for v in services[name]["volumes"] if str(v).startswith("spire_admin:")]
        assert admin and all(v.endswith(":ro") for v in admin), (
            f"{name} gets the SPIRE admin socket writable")
        others = [str(v) for v in services[name]["volumes"]
                  if not str(v).startswith(("spire_admin:", "spiffe_tokens:"))]
        assert not others, f"the overlay mounts {others} into {name}"


def test_only_the_app_writes_the_dashboards_token_files():
    """One writer (services/dashboard_identity.refresh, run by the app's token loop),
    readers elsewhere; and the files live in memory, never on the host disk."""
    overlay = _yaml(*_DASH_OVERLAY)
    services = overlay["services"]
    mounts = {name: [str(v) for v in services[name]["volumes"]
                     if str(v).startswith("spiffe_tokens:")] for name in ("app", "worker")}
    assert mounts["app"] == ["spiffe_tokens:/run/spiffe-tokens"]
    assert mounts["worker"] == ["spiffe_tokens:/run/spiffe-tokens:ro"]
    opts = overlay["volumes"]["spiffe_tokens"]["driver_opts"]
    assert opts["type"] == "tmpfs" and "mode=0700" in opts["o"]


def test_the_issuer_is_optional_and_comes_from_the_environment():
    conf = _text(*_SERVER_CONF)
    assert 'jwt_issuer = "${SPIRE_JWT_ISSUER}"' in conf
    env = _yaml(*_DASH_OVERLAY)["services"]["spire-server"]["environment"]
    assert env["SPIRE_JWT_ISSUER"] == "${SPIRE_JWT_ISSUER:-}", (
        "an agent-only install must not have to set an issuer")


def test_the_agent_overlay_only_adds_to_the_agent():
    services = _yaml(*_AGENT_OVERLAY)["services"]
    agent = services["agent"]
    assert set(agent) <= _ADDITIVE_KEYS, (
        f"the overlay changes {sorted(set(agent) - _ADDITIVE_KEYS)} on the agent")
    assert set(agent["environment"]) == {"AGENT_SPIFFE_JWT_FILE"}
    assert "pid" not in agent, (
        "the agent itself no longer needs SPIRE's PID namespace — the helper is the workload")
    assert all(str(v).endswith(":ro") for v in agent["volumes"]), (
        "the agent only reads the token; it must not be able to write it")
    base = _yaml("examples", "remote-agent", "docker-compose.yml")["services"]["agent"]
    assert "AGENT_SPIFFE_JWT_FILE" not in (base.get("environment") or {}), (
        "the BASE agent compose must not opt in to SPIRE — only the overlay does")
    assert any("agent_state" in str(v) for v in base["volumes"]), (
        "agent_state must stay: it holds sealing.key, which SPIRE does not replace")


# ── the agent's attestation actually matches the agent ──────────────────────

def test_the_workload_is_identified_by_the_agent_images_uid():
    """The entry the dashboard creates selects `unix:uid:10001`. If the agent image ever
    changes its uid, the sidecar silently stops issuing it anything."""
    dockerfile = _text("runners", "agent", "Dockerfile")
    assert re.search(r"^USER 10001:10001$", dockerfile, re.M), "the agent image's uid moved"
    overlay = _yaml(*_AGENT_OVERLAY)["services"]
    helper = overlay["spiffe-helper"]
    assert helper["user"] == "10001:10001", (
        "spiffe-helper is the process the Workload API sees; it must run as the uid the "
        "entry selects")
    assert helper["pid"] == "service:spire-agent", (
        "without a shared PID namespace the unix attestor cannot see the helper's process")
    design = _text("docs", "design", "agent-and-human-identity.md")
    assert "uid:10001" in design


def test_each_agent_config_matches_what_it_promises_about_keys_at_rest():
    join, cloud = (_text(*_AGENT_CONFS[k]) for k in ("join", "cloud"))
    assert ("KeyManager", "disk") in _active_plugins(join), (
        "join_token cannot re-attest after a restart, so its key must persist")
    assert ("KeyManager", "disk") in _active_plugins(cloud), (
        "aws_iid, azure_imds and gcp_iit are trust-on-first-use: a node attests once, so "
        "a memory key would strand the host after a restart")
    for name, conf in (("join", join), ("cloud", cloud)):
        plugins = _active_plugins(conf)
        assert ("WorkloadAttestor", "unix") in plugins, name
        assert len([p for p in plugins if p[0] == "NodeAttestor"]) == 1, (
            f"{name}: exactly one node attestor may be active")
        assert _hcl_value(conf, "trust_bundle_path"), f"{name}: no bootstrap trust bundle"
        active = "\n".join(ln for ln in conf.splitlines() if not ln.lstrip().startswith("#"))
        assert "insecure_bootstrap" not in active, (
            f"{name}: insecure_bootstrap trusts whoever answers the first connection")
        assert _hcl_value(conf, "socket_path") == "/run/spire/sockets/agent.sock"
    init = " ".join(_yaml(*_AGENT_OVERLAY)["services"]["spire-volumes-init"]["command"])
    assert 'agent_address = "/run/spire/sockets/agent.sock"' in init, (
        "the helper is pointed at a socket the spire-agent config does not serve")


def test_the_helper_writes_the_token_the_agent_reads_for_the_route_the_server_checks():
    """Three spellings of one contract — the helper's cert_dir + file name, the agent's
    AGENT_SPIFFE_JWT_FILE, and the audience path the dashboard verifies. Any drift and
    the agent waits for a token that never appears, or presents one the server refuses."""
    services = _yaml(*_AGENT_OVERLAY)["services"]
    init = " ".join(services["spire-volumes-init"]["command"])
    cert_dir = re.search(r'cert_dir = "([^"]+)"', init).group(1)
    name = re.search(r'jwt_svid_file_name=\\?"([^"\\]+)', init).group(1)
    assert services["agent"]["environment"]["AGENT_SPIFFE_JWT_FILE"] == f"{cert_dir}/{name}"
    api = _text("web_dashboard", "api", "agent.py")
    route = re.search(r'^ATTEST_PATH = "([^"]+)"', api, re.M).group(1)
    assert f"/api/agent/attest" == route and route in init, (
        "the helper's audience does not end in the route the dashboard checks")
    mounts = [str(v) for v in services["spiffe-helper"]["volumes"]]
    assert any(m.endswith(f":{cert_dir}") for m in mounts), "the helper cannot write cert_dir"


def test_the_helper_can_renew_the_token_it_wrote():
    """spiffe-helper renews the token with os.WriteFile, which applies the mode only when
    it creates the file. A mode without the owner-write bit is therefore written once and
    refused on every renewal ("permission denied" each minute in the helper's log), while
    the agent runs happily on its first token — until a restart, when it presents an
    expired one and is refused for good. Live on a Docker Desktop agent host, 2026-10-14.

    Both places that render the helper's config are held to it, and the overlay's init must
    repair a token file an older config already created: the new mode would never reach it.
    """
    init = " ".join(_yaml(*_AGENT_OVERLAY)["services"]["spire-volumes-init"]["command"])
    broker = _text("web_dashboard", "services", "pov_broker.py")
    for name, src in (("agent overlay", init), ("pov_broker", broker)):
        modes = re.findall(r"jwt_svid_file_mode = (0[0-7]{3})", src)
        assert modes, f"{name}: no jwt_svid_file_mode — spiffe-helper's default is 0600, say so"
        for mode in modes:
            assert int(mode, 8) & 0o200, (
                f"{name}: jwt_svid_file_mode = {mode} has no owner-write bit, so the "
                f"helper can never renew the token")
    assert "chmod 0600 /jwt/attest.jwt" in init, (
        "the init does not repair a token file left read-only by an older config")
    mounts = [str(v) for v in _yaml(*_AGENT_OVERLAY)["services"]["spire-volumes-init"]["volumes"]]
    assert "spiffe_jwt:/jwt" in mounts, "the init repairs /jwt but does not mount the token volume"


def test_the_server_enables_every_attestor_an_agent_config_can_use():
    """An agent attesting with a plugin the server does not run is refused at the first
    connection, with an error that reads like a network fault."""
    server = _active_plugins(_text(*_SERVER_CONF))
    join = {p for p in _active_plugins(_text(*_AGENT_CONFS["join"])) if p[0] == "NodeAttestor"}
    assert join <= server, f"the server does not enable {join - server}"


# ── L5: the two servers' settings in line ────────────────────────────────────

def test_the_lab_server_sets_an_issuer_too():
    """The dashboard's server signs with ${SPIRE_JWT_ISSUER}; the lab's with its OIDC
    provider's URL. Neither may lose the line."""
    lab = _lab()
    conf = next(t["ansible.builtin.copy"]["content"] for t in lab["tasks"]
                if str((t.get("ansible.builtin.copy") or {}).get("dest", "")).endswith(
                    "server.conf"))
    assert 'jwt_issuer = "{{ jwt_issuer }}"' in conf
    assert _hcl_value(_text(*_SERVER_CONF), "jwt_issuer") == "${SPIRE_JWT_ISSUER}"


def test_disk_stays_the_key_manager_and_each_kms_is_one_uncomment_away():
    conf = _text(*_SERVER_CONF)
    keymanagers = {name for kind, name in _active_plugins(conf) if kind == "KeyManager"}
    assert keymanagers == {"disk"}, "exactly one KeyManager may be active"
    commented = "\n".join(ln.lstrip()[1:] for ln in conf.splitlines()
                          if ln.lstrip().startswith("#"))
    for kms in ("aws_kms", "azure_key_vault", "gcp_kms"):
        assert f'KeyManager "{kms}"' in commented, kms
    assert "Protect the SPIRE server's CA key" in conf, "the comment must point at the doc"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as e:  # noqa: BLE001
            failures += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failures}/{len(fns)} passed")
    sys.exit(1 if failures else 0)
