"""What the remote-agent vhost actually publishes, checked against what it claims to.

``docker-compose.agent.yml`` puts Caddy in front of the dashboard and splits it in two:
one hostname reachable from wherever the agents live, serving the agent protocol, and
one internal hostname serving everything else. The gateway selects by path prefix, so
the split exists only insofar as the prefix says so.

That is two copies of one rule — the matcher in ``examples/remote-agent/Caddyfile`` and
the prefixes in ``web_dashboard/api/agent.py`` — and they drifted. The matcher read
``/api/agent*``, with no slash, which is a prefix match on the raw string; the operator
console's routes sat on the same ``/api/agent`` prefix; so ``POST
/api/agent/{id}/enrollment-code`` and ``DELETE /api/agent/{id}`` were published on the
internet-facing vhost while both files' comments stated in plain words that they were
not. Bearer-gated, so never an open door — but minting enrolment codes and revoking
agents are not operations to leave on the hostile side of a wall you built on purpose,
and a comment that is wrong is worse than no comment.

So this test holds one copy of the rule: it **parses the matcher out of the real
Caddyfile** and checks it against the app's real route table.

  * Nothing reachable through that matcher may require a human permission. A route that
    takes ``require_permission``/``require_explicit_permission`` is an operator route by
    construction — there is no operator on an agent poll.
  * Everything the agent protocol needs must still be reachable through it, or the split
    stops being a security property and starts being an outage.
  * No OTHER router may creep under the matcher either. ``/api/agentcell`` is the live
    example of how easily that happens: it never shared a router with any of this, and
    the old no-slash matcher published all of it.

Imports the whole app, because the question is about the whole app's surface and not
about one module's routers. Skips only when the third-party deps are absent. Runs under
pytest, or standalone:
    python tests/test_agent_vhost_surface.py
"""
import os
import re
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

os.environ.setdefault("JWT_SECRET_KEY", "test-secret-agent-vhost-surface")

_CADDYFILE = os.path.join(_ROOT, "examples", "remote-agent", "Caddyfile")
# The managed-runtime gateway sidecar (ACA / Cloud Run / ECS). Same rule, a second copy:
# it carried the no-slash matcher long after the Compose file was fixed, and it is the
# one the live ACA installs run. Only its `handle @agent { ... }` block is the agent
# vhost — the rest of the file is the UI vhost.
_CLOUD_CADDYFILE = os.path.join(_ROOT, "examples", "cloud-gateway", "Caddyfile")
_GATEWAYS = (_CADDYFILE, _CLOUD_CADDYFILE)
_COMPOSE = os.path.join(_ROOT, "docker-compose.agent.yml")

# Probe the optional third-party packages by name, then import the app UNGUARDED. A
# wider guard here would turn "web_dashboard.main is broken" into a silent skip, and this
# file's whole job is to notice things that are silently not what they claim to be.
try:
    import fastapi  # noqa: F401
    import pydantic  # noqa: F401
    import sqlalchemy  # noqa: F401
except ModuleNotFoundError as exc:  # pragma: no cover — bare interpreter
    try:
        import pytest
        pytest.skip(f"app deps unavailable: {exc}", allow_module_level=True)
    except ModuleNotFoundError:
        print(f"SKIP: {exc}")
        sys.exit(0)

from web_dashboard.main import app  # noqa: E402


# ── reading the gateway config ────────────────────────────────────────────────

def _agent_vhost_lines(caddyfile):
    """The lines of the agent vhost, comments stripped.

    The Compose gateway's file IS the agent vhost. The cloud gateway serves both vhosts
    from one site block, so only the body of its ``handle @agent {`` block counts.
    Deliberately ignores comment lines: the Caddyfiles' comments have to be able to name
    the wrong matcher in order to explain why it is wrong, and a parser that read them
    would fail this test on its own documentation.
    """
    lines = [raw.split("#", 1)[0].strip() for raw in open(caddyfile, encoding="utf-8")]
    lines = [ln for ln in lines if ln]
    if caddyfile != _CLOUD_CADDYFILE:
        return lines
    start = lines.index("handle @agent {")
    depth, body = 0, []
    for line in lines[start:]:
        depth += line.count("{") - line.count("}")
        body.append(line)
        if depth <= 0:
            break
    return body[1:-1]


def _proxied_matchers(caddyfile=_CADDYFILE):
    """Every path matcher on a `handle` block of the agent vhost that proxies to the app."""
    matchers, pending, depth = [], None, 0
    for line in _agent_vhost_lines(caddyfile):
        # `handle /path/* {` — capture the matchers, then look for a reverse_proxy
        # inside the block before deciding it is proxied to the app at all.
        m = re.match(r"handle\s+(.*?)\s*\{$", line)
        if m and m.group(1):
            pending, depth = m.group(1).split(), 1
            continue
        if pending is None:
            continue
        depth += line.count("{") - line.count("}")
        if line.startswith("reverse_proxy"):
            matchers.extend(pending)
        if depth <= 0:
            pending = None
    return matchers


def _matches(matcher, path):
    """Caddy path matcher semantics, for the two forms this file uses.

    A trailing ``*`` is a prefix match on the raw path; anything else is exact (Caddy
    also treats a bare prefix as matching the path with a trailing slash, which does not
    change any answer here). Notably ``/api/agent*`` matches ``/api/agents`` — that is
    the entire bug this module exists to stop coming back.
    """
    if matcher.endswith("*"):
        return path.startswith(matcher[:-1])
    return path == matcher


def _api_routes():
    from _routes import api_routes
    return api_routes(app)


def _permission_gates(route):
    """The human-permission dependencies guarding a route, as ``scope:level`` strings.

    Reads the tags ``api/auth._tag`` attaches to both permission factories, rather than
    a function name — both factories return a closure called ``_check``.
    """
    gates = []
    for dep in route.dependant.dependencies:
        fn = dep.call
        scope = getattr(fn, "permission_scope", None)
        if scope:
            gates.append(f"{scope}:{getattr(fn, 'permission_level', '?')}")
    return gates


def _proxied_routes(caddyfile=_CADDYFILE):
    matchers = _proxied_matchers(caddyfile)
    return [r for r in _api_routes()
            if any(_matches(m, r.path) for m in matchers)], matchers


# ── the invariants ────────────────────────────────────────────────────────────

def test_the_caddyfile_still_proxies_something():
    """A guard on the parser itself: every assertion below is vacuously true if this
    file stops finding the matcher, which is exactly what a Caddyfile reformat would
    do."""
    for caddyfile in _GATEWAYS:
        matchers = _proxied_matchers(caddyfile)
        assert matchers, f"no proxied `handle` matcher found in {caddyfile}"
        assert matchers == ["/api/agent/*", "/spiffe/*"], (
            f"the agent vhost in {caddyfile} proxies {matchers}. If that is deliberate, "
            f"the comments in the Caddyfiles and docker-compose.agent.yml describe the "
            f"old set and need updating too — they are the reason this test exists.")


def test_no_route_needing_a_human_permission_is_published_on_the_agent_vhost():
    """The property the vhost split is FOR.

    A route with a permission dependency is an operator route: there is no operator
    session on an agent poll, so the only callers it can have are humans on the console
    — which is the side of the wall it belongs on. Minting an enrolment code and
    revoking an agent are the two that were on the wrong side.
    """
    for caddyfile in _GATEWAYS:
        routes, matchers = _proxied_routes(caddyfile)
        offenders = [f"{sorted(r.methods)} {r.path} ({', '.join(_permission_gates(r))})"
                     for r in routes if _permission_gates(r)]
        assert not offenders, (
            f"{caddyfile}: {matchers} publishes {len(offenders)} route(s) that require "
            f"a human permission, on the vhost reachable from wherever the agents "
            f"live:\n  " + "\n  ".join(offenders)
            + "\nMove them to a prefix the matcher does not reach (the operator half of "
              "api/agent.py lives on /api/agents), or narrow the matcher.")


def test_the_agent_protocol_is_still_reachable():
    """The other direction. A matcher narrow enough to publish nothing would pass the
    test above and break every agent in the field, with the failure showing up as
    enrolment hanging rather than as anything that names a proxy."""
    for caddyfile in _GATEWAYS:
        _assert_agent_protocol_reachable(caddyfile)


def _assert_agent_protocol_reachable(caddyfile):
    routes, matchers = _proxied_routes(caddyfile)
    published = {r.path for r in routes}
    required = {"/api/agent/enroll", "/api/agent/lease",
                "/api/agent/jobs/{job_id}/heartbeat",
                "/api/agent/jobs/{job_id}/logs",
                "/api/agent/jobs/{job_id}/complete",
                "/api/agent/jobs/{job_id}/secret",
                "/api/agent/jobs/{job_id}/gateway-key",
                "/api/agent/jobs/{job_id}/ansible-bundle"}
    missing = sorted(required - published)
    assert not missing, (
        f"{caddyfile}: {matchers} does not reach {missing}. The agent calls these — see "
        f"runners/agent/dashboard_agent/__init__.py — so an agent behind this gateway would get the "
        f"vhost's catch-all 404 instead.")


def test_only_the_agent_protocol_router_is_published():
    """Nothing else may drift under the matcher.

    /api/agentcell is the worked example: a different feature, a different router, a
    console API with no signature scheme anywhere in it — and `/api/agent*` published
    every route on it, because prefix matching does not care about word boundaries.
    """
    for caddyfile in _GATEWAYS:
        routes, matchers = _proxied_routes(caddyfile)
        strays = sorted({r.path for r in routes
                         if not r.path.startswith(("/api/agent/", "/spiffe/"))})
        assert not strays, f"{caddyfile}: {matchers} also publishes {strays}"


def test_the_spiffe_issuer_publishes_discovery_and_keys_and_nothing_else():
    """/spiffe/* is on the vhost for one reason: a cloud's STS fetching the dashboard's
    own issuer documents. Exactly those two, both GET, neither behind a session."""
    for caddyfile in _GATEWAYS:
        routes, _ = _proxied_routes(caddyfile)
        spiffe = {(r.path, tuple(sorted(r.methods))) for r in routes
                  if r.path.startswith("/spiffe/")}
        assert spiffe == {("/spiffe/.well-known/openid-configuration", ("GET",)),
                          ("/spiffe/keys", ("GET",))}, (caddyfile, spiffe)


def test_the_operator_half_is_off_the_vhost_and_still_gated():
    """The routes this split moved, pinned by name.

    Both halves of the fix have to hold. Off the vhost is not a substitute for the
    permission check — an internal hostname is a smaller blast radius, not a closed
    door — so this asserts they kept their gates as well as their new prefix.
    """
    matchers = [m for c in _GATEWAYS for m in _proxied_matchers(c)]
    moved = {"/api/agents", "/api/agents/audience", "/api/agents/{agent_id}",
             "/api/agents/{agent_id}/enrollment-code",
             "/api/agents/{agent_id}/discover",
             "/api/agents/{agent_id}/record"}
    by_path = {}
    for r in _api_routes():
        by_path.setdefault(r.path, []).append(r)

    for path in sorted(moved):
        assert path in by_path, f"{path} is not routed — did the operator half move again?"
        assert not any(_matches(m, path) for m in matchers), (
            f"{path} is reachable through {matchers} on the agent vhost")
        for route in by_path[path]:
            gates = _permission_gates(route)
            assert gates, f"{sorted(route.methods)} {path} has no permission gate"
            assert all(g.startswith("agents:") for g in gates), (
                f"{sorted(route.methods)} {path} is gated on {gates}, not agents:*")


def test_the_config_files_do_not_claim_the_old_matcher():
    """The comments are half the deliverable here — the original report was that the
    code was defensible and the prose was not. Both files must name the matcher that is
    actually in force.
    """
    for path in (*_GATEWAYS, _COMPOSE):
        text = open(path, encoding="utf-8").read()
        assert "/api/agent/*" in text, (
            f"{os.path.basename(path)} never names the matcher it documents")
        # The no-slash form may still APPEAR — both files explain why it is wrong — but
        # only ever as prose about the trap, never as the directive itself.
        for line in text.splitlines():
            code = line.split("#", 1)[0]
            assert "/api/agent*" not in code, (
                f"{os.path.basename(path)} uses the no-slash matcher in a directive: "
                f"{line.strip()}")


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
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
