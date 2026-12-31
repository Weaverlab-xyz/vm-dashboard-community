"""Static invariants for the remote-agent lease.

The dangerous failure here is silent. If an agent job type ever became claimable by
the local job runner, both would execute the same row — the worker in the dashboard's
network, the agent in the customer's — and neither would notice. Nothing would error;
the work would just happen twice, in two places, against two different sets of targets.

So these assertions are structural and read the source rather than the behaviour:

  * ``AGENT_JOB_TYPES`` and ``jobs_worker.HANDLED_TYPES`` are disjoint;
  * ``lease_one`` claims ``queued``, never ``pending``;
  * ``create_job`` forces ``queued`` when ``agent_id`` is set, so the invariant lives
    in the one funnel every job row passes through rather than in each call site;
  * no call site anywhere passes ``agent_id`` with a contradicting ``status``;
  * the agent API never reaches for ``require_permission``, whose empty-permissions
    fallback means *unrestricted*;
  * the protocol half and the operator half stay on separate routers, because the
    remote-agent gateway publishes one prefix and not the other — see
    ``tests/test_agent_vhost_surface.py`` for the same rule checked against the
    gateway config itself;
  * every type in ``AGENT_JOB_TYPES`` has its own branch in ``_envelope_payload``, and
    the chain ends in a raise rather than a default — a default does not error, it
    projects one type's metadata through another type's allowlist and lets the agent
    run its own fallback.

Pure: parses the modules with ``ast`` rather than importing them, so it runs with no
FastAPI, no SQLAlchemy and no database. Runs under pytest, or standalone:
    python tests/test_agent_lease_invariants.py
"""
import ast
import os
import re
import sys
from _agent_src import agent_files  # noqa: E402

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_WEB = os.path.join(_ROOT, "web_dashboard")
_WORKER = os.path.join(_WEB, "jobs_worker.py")
_AGENT_SERVICE = os.path.join(_WEB, "services", "agent_service.py")
_JOB_SERVICE = os.path.join(_WEB, "services", "job_service.py")
_AGENT_API = os.path.join(_WEB, "api", "agent.py")


def _read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _tuple_constant(path, name):
    """Read a module-level tuple/list of string literals via ast, so the module never
    has to be imported (jobs_worker pulls in SQLAlchemy)."""
    tree = ast.parse(_read(path))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id == name:
                if not isinstance(node.value, (ast.Tuple, ast.List)):
                    raise AssertionError(f"{name} is not a literal tuple/list")
                return {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
    raise AssertionError(f"{name} not found in {os.path.basename(path)}")


def _function_source(path, name):
    tree = ast.parse(_read(path))
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            return ast.get_source_segment(_read(path), node)
    raise AssertionError(f"{name}() not found in {os.path.basename(path)}")


# ── the race ──────────────────────────────────────────────────────────────────

def test_agent_job_types_are_disjoint_from_the_worker():
    """THE invariant. An overlap means both executors claim the same row."""
    agent = _tuple_constant(_AGENT_SERVICE, "AGENT_JOB_TYPES")
    worker = _tuple_constant(_WORKER, "HANDLED_TYPES")
    overlap = agent & worker
    assert not overlap, (
        f"job type(s) claimable by BOTH the local runner and a remote agent: "
        f"{sorted(overlap)} — they would execute twice, in two different networks")


def test_agent_job_types_is_not_empty():
    """Guard the guard: an empty tuple would make the disjointness test vacuous."""
    assert _tuple_constant(_AGENT_SERVICE, "AGENT_JOB_TYPES")


def test_lease_claims_queued_and_never_pending():
    """jobs_worker._claim_one owns 'pending'. If lease_one drifted onto it, an agent
    would start stealing the local runner's work."""
    src = _function_source(_AGENT_SERVICE, "lease_one")
    assert 'Job.status == "queued"' in src, "lease_one must claim status='queued'"
    assert 'Job.status == "pending"' not in src, (
        "lease_one must never claim 'pending' — that is the local runner's queue")


def test_lease_is_scoped_to_the_calling_agent():
    """The IDOR guard. Without the agent_id filter, any enrolled agent leases any
    other agent's work — the highest-severity bug this API could have."""
    src = _function_source(_AGENT_SERVICE, "lease_one")
    assert src.count("Job.agent_id == agent.id") >= 2, (
        "lease_one must filter on agent_id in BOTH the select and the claiming update")


def test_the_claim_is_a_conditional_update_not_a_read_then_write():
    """The rowcount IS the lock, exactly as in jobs_worker._claim_one. A select
    followed by an unconditional write would let two pollers both win."""
    src = _function_source(_AGENT_SERVICE, "lease_one")
    assert ".update(" in src and "claimed == 1" in src, (
        "lease_one must claim with a conditional UPDATE and check its rowcount")


def test_ownership_check_exists_for_per_job_endpoints():
    src = _function_source(_AGENT_SERVICE, "owned_job")
    assert "job.agent_id != agent.id" in src, (
        "owned_job must reject a job belonging to another agent")


# ── the funnel ────────────────────────────────────────────────────────────────

def test_create_job_forces_queued_for_agent_rows():
    """Forced in create_job, not requested by callers: a caller that forgot would
    create a 'pending' row that the local runner happily claims."""
    src = _function_source(_JOB_SERVICE, "create_job")
    assert re.search(r"if\s+agent_id:\s*\n\s*status\s*=\s*[\"']queued[\"']", src), (
        "create_job must force status='queued' whenever agent_id is set")


def test_no_call_site_passes_agent_id_with_a_conflicting_status():
    """Belt and braces on the funnel: even though create_job overrides it, a call site
    that passes status='pending' alongside agent_id is expressing a misunderstanding
    worth failing on."""
    offenders = []
    for dirpath, _dirs, files in os.walk(_WEB):
        for fname in files:
            if not fname.endswith(".py"):
                continue
            path = os.path.join(dirpath, fname)
            try:
                tree = ast.parse(_read(path))
            except SyntaxError:                      # pragma: no cover
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                fn = node.func
                name = getattr(fn, "attr", getattr(fn, "id", ""))
                if name != "create_job":
                    continue
                kw = {k.arg: k.value for k in node.keywords if k.arg}
                if "agent_id" not in kw or "status" not in kw:
                    continue
                value = kw["status"]
                if not (isinstance(value, ast.Constant) and value.value == "queued"):
                    offenders.append(f"{os.path.relpath(path, _ROOT)}:{node.lineno}")
    assert not offenders, (
        f"create_job(agent_id=…) called with a non-'queued' status at: {offenders}")


def test_queued_is_cancellable():
    """A job waiting on an agent that never came back is exactly the row an operator
    reaches for Cancel on; it used to 409."""
    assert '"queued", "pending", "running"' in _function_source(_JOB_SERVICE, "set_cancelled")
    api = _read(os.path.join(_WEB, "api", "jobs.py"))
    assert '("queued", "pending", "running")' in api, (
        "api/jobs.py cancel gate must accept 'queued'")


# ── authorization ─────────────────────────────────────────────────────────────

def test_agent_routes_never_use_require_permission():
    """require_permission treats an empty permission dict as UNRESTRICTED (a
    backward-compat rule for pre-OIDC humans). A machine principal must never touch
    that code path.

    Checked over the AST, not the raw text: the module docstring explains at length
    why this dependency is avoided, and prose about a rule must not read as a
    violation of it.
    """
    tree = ast.parse(_read(_AGENT_API))
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    used |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            used |= {a.name for a in node.names}
    assert "require_permission" not in used, (
        "api/agent.py must not use require_permission — agents authorize against "
        "AGENT_JOB_TYPES and job ownership, not user permission scopes")


def test_the_agent_dependency_returns_an_agent_not_a_user():
    """The type difference is the guarantee: nothing downstream can mistake an agent
    for a user with permissions attached."""
    src = _function_source(_AGENT_API, "signed_agent")
    assert "-> RemoteAgent" in src.split("\n")[0] or "RemoteAgent:" in src.split(":")[0] + ":", \
        "signed_agent must be annotated as returning RemoteAgent"
    assert "agent_service.authenticate" in src


def test_the_operator_half_is_admin_only():
    """Every route that is not part of the agent protocol must require an admin."""
    src = _read(_AGENT_API)
    tree = ast.parse(src)
    # `job_secret` joins the protocol half deliberately, and it is the one addition worth
    # pausing over: it is the only agent route that hands *out* a credential. It is not
    # admin-gated because no admin is present on an agent poll — it is gated instead by a
    # signature, by `owned_job` proving the job is this agent's, by the connection row
    # naming this agent, and by deriving the connection from the job rather than the
    # request. See `job_secret`'s docstring. If a future route lands here without that
    # much, this list is the wrong place to silence it.
    #
    # `job_ansible_bundle` clears the same bar and then some, which is the only reason it is
    # allowed to be here: it hands out MORE than a credential — a playbook, an SSH key and a
    # become password — so it carries every gate `job_secret` does (signature, `owned_job`,
    # `statuses=("running",)`, everything derived from the job row rather than the request,
    # a reply key checked before any credential is obtained) plus an AAD bound to the target
    # endpoint and a size cap. There is deliberately nothing in its request body to select
    # with. If a third route wants in, it needs that list, not this one.
    #
    # `job_gateway_key` is the third, and it is here because it clears `job_secret`'s bar
    # item for item — a signature, `owned_job`, `statuses=("running",)`, a reply key
    # checked before the secret is read, and the POV derived from the job row so the body
    # has nothing to select with. It hands out LESS than either of the other two: one
    # deploy key and no playbook. What is genuinely different is the secret's lifetime — a
    # PRA deploy key is neither single-use nor short-lived — which is an argument for the
    # sealed channel it uses, not against this route.
    # `job_ui_robot_bundle` is the fourth, with the same gates as `job_gateway_key`: a signature,
    # `owned_job`, `statuses=("running",)`, a reply key checked before anything is read, and
    # the POV derived from the job row. It hands out the robot's UI logins, sealed under their
    # own AAD ref, and nothing in the body selects them.
    # attest_agent is enroll_agent's SPIRE twin: unsigned (there is no key on file yet),
    # authenticated by a single-use JWT-SVID instead of a single-use code, and off unless
    # spire_attest_enabled is set.
    #
    # runner_credential is the fourth credential-out route, and it is here because the
    # caller is not an enrolled agent at all but a one-shot ECS / Cloud Run Ansible task,
    # and the agent vhost is the one the dashboard publishes for exactly that kind of
    # caller. It clears the bar differently and no lower: a single-use, ten-minute token
    # burnt before anything else (only its hash stored), a reply key checked before the
    # credential is decrypted, and the caller's OWN cloud identity proven and bound to the
    # token — a presigned STS GetCallerIdentity sent only to a regional STS host, or a
    # Google-signed ID token — matched against the configured runner. Nothing in the body
    # selects the credential; the grant does. See services/runner_credential.
    #
    # tenant_robot_result is the fifth and the only one that takes credentials IN: the one-shot
    # ACI tenant robot posts the two it made. ACI has no platform identity to prove (ECS and
    # Cloud Run do), so it clears the bar with the token alone: 256 bits, stored only as a hash,
    # burnt before anything else, thirty minutes, bound to the job and to the name and URLs the
    # dashboard froze when it queued the job, and refused unless that job is running. The body
    # selects nothing: it carries only the two credentials. See services/tenant_robot_service.
    # exchange_signing_keys is signed twice: by the key on file, and by the one it binds.
    agent_half = {"enroll_agent", "attest_agent", "lease_job", "heartbeat", "push_logs",
                  "exchange_signing_keys",
                  "complete", "job_secret", "job_ansible_bundle", "job_gateway_key",
                  "job_k8s_bundle", "job_ui_robot_bundle", "runner_credential",
                  "tenant_robot_result"}

    # The list above and the router each function is decorated with are two spellings of
    # the same membership, and the second one is the one that decides what the agent
    # gateway publishes. Pin them together, or a route added to `router` without being
    # named here would be skipped by the loop below *and* land on the public vhost.
    on_protocol_router = set()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for d in node.decorator_list:
            if (isinstance(d, ast.Call) and getattr(d.func, "attr", "") in
                    ("get", "post", "delete", "patch")
                    and getattr(d.func.value, "id", "") == "router"):
                on_protocol_router.add(node.name)
    assert on_protocol_router == agent_half, (
        f"the agent protocol half is {sorted(on_protocol_router)} by router but "
        f"{sorted(agent_half)} by this list. Anything on `router` is published on the "
        f"agent vhost — see docker-compose.agent.yml.")

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        decorated = any(isinstance(d, ast.Call) and getattr(d.func, "attr", "") in
                        ("get", "post", "delete", "patch") for d in node.decorator_list)
        if not decorated or node.name in agent_half:
            continue
        body = ast.get_source_segment(src, node) or ""
        # Either gate satisfies the property this test is about: the operator half must
        # not be reachable by an agent signature or by nobody at all.
        # require_explicit_permission("agents", ...) is "administrator, OR somebody an
        # administrator explicitly named" -- deliberately NOT the plain
        # require_permission, which treats an empty permission map as unrestricted and
        # would therefore hand these routes to every legacy NULL-permission account.
        gated = ("require_admin" in body
                 or 'require_explicit_permission("agents"' in body)
        assert gated, f"{node.name} is not gated for an operator"
        assert 'require_permission("agents"' not in body, (
            f"{node.name} uses the permissive form: an empty permission map reads as "
            "unrestricted, so this route would be open to every pre-OIDC user")


def _routes(decorator):
    """Paths decorated by one named router, in declaration order."""
    return re.findall(r'@%s\.(?:get|post|delete|patch)\("([^"]*)"' % decorator,
                      _read(_AGENT_API))


def test_the_protocol_router_carries_no_operator_shaped_route():
    """The halves are split by router, not by ordering, and that split is a security
    boundary — ``router``'s prefix is the one the remote-agent gateway publishes to the
    network the agents live on (see docker-compose.agent.yml). An operator route landing
    back on ``router`` republishes it there, silently.

    ``/{agent_id}`` is the shape to catch: it is every operator route except the two
    collection ones, and it used to share this router, which is exactly how
    ``POST /api/agent/{id}/enrollment-code`` ended up on the public vhost.

    tests/test_agent_vhost_surface.py asserts the same property against the live route
    table and the actual Caddyfile; this one fails at the diff, with no app to import.
    """
    protocol = _routes("router")
    assert protocol, "no agent-protocol routes found — did they get renamed?"
    # /runner-credential: a cloud Ansible runner task's one-shot collect — see the list in
    # test_the_operator_half_is_admin_only for why it belongs on the published router.
    top = ("/enroll", "/attest", "/signing-keys", "/lease", "/runner-credential", "/tenant-robot/result")
    assert all(p in top or p.startswith("/jobs/") for p in protocol), (
        f"the agent-protocol router declares a route that is not part of the protocol: "
        f"{[p for p in protocol if not (p in top or p.startswith('/jobs/'))]}")
    assert not any("{agent_id}" in p for p in protocol), (
        "a /{agent_id} route is on the protocol router — it would be published on the "
        "agent vhost, and it would bind agent_id='lease'")


def test_the_audience_routes_precede_the_agent_id_routes():
    """'audience' is a single path segment, so declared after /{agent_id} on the same
    router it would bind agent_id='audience' and answer 404 — 'Agent not found' for a
    route that has nothing to do with an agent id. FastAPI matches in declaration
    order, and both live on admin_router."""
    routes = _routes("admin_router")
    first_param = next((i for i, p in enumerate(routes) if "{agent_id}" in p), len(routes))
    audience = [i for i, p in enumerate(routes) if p == "/audience"]
    assert len(audience) == 2, f"expected GET + DELETE /audience, found {len(audience)}"
    assert all(i < first_param for i in audience), (
        "an /audience route is declared after a /{agent_id} route and will 404")


# ── the signing audience ──────────────────────────────────────────────────────
# Pinning the audience is write-once on purpose: the first stranger to reach
# /api/agent/lease with a forged Host must not be able to pin a value they control, which
# is the one thing that would make a signature captured against their host replayable
# here. Making the pin visible and resettable (api/agent.py /audience) must not weaken
# that, and none of it is observable from a single request — hence static.
# The behaviour those endpoints actually exhibit is in tests/test_agent_audience.py.

def test_only_the_two_intended_callers_may_pin_the_audience():
    """``persist=True`` is the write, so its call sites ARE the boundary: an authenticated
    admin minting a code, and an enrolment redeeming a valid single-use code. A third one
    on the signature path would hand the pin to an unauthenticated caller."""
    tree = ast.parse(_read(_AGENT_API))
    pinning = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(fn):
            if not (isinstance(node, ast.Call)
                    and getattr(node.func, "id", "") == "_resolve_audience"):
                continue
            if any(k.arg == "persist" and isinstance(k.value, ast.Constant)
                   and k.value.value is True for k in node.keywords):
                pinning.add(fn.name)
    assert sorted(pinning) == ["_install_hint", "enroll_agent"], (
        f"_resolve_audience(persist=True) is called from {sorted(pinning)}. Only the admin "
        f"mint (_install_hint) and a redeemed enrolment code (enroll_agent) may pin the "
        f"audience — see _resolve_audience for what a third caller would cost.")


def test_the_audience_reset_takes_no_value_from_the_caller():
    """Reset must clear the key, never set it. An endpoint that accepted an audience would
    be the write-once rule with extra steps — and a way in for a forged Host."""
    src = _read(_AGENT_API)
    tree = ast.parse(src)
    fn = next((f for f in ast.walk(tree)
               if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
               and f.name == "reset_audience"), None)
    assert fn is not None, "reset_audience() not found in api/agent.py"
    assert not [n for n in ast.walk(fn)
                if isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "set"], \
        "reset_audience must not call config_service.set — it may only delete the key"
    assert any(isinstance(n, ast.Call) and getattr(n.func, "attr", "") == "delete"
               for n in ast.walk(fn)), "reset_audience must delete the pin"
    # No request body: a payload argument here would be a value channel into the key.
    assert set(a.arg for a in fn.args.args) <= {"request", "current_user", "db"}, \
        f"reset_audience takes {[a.arg for a in fn.args.args]} — it must not accept a payload"


def test_the_mint_guard_runs_before_anything_is_mutated():
    """Refusing a mint after ``create_agent`` leaves a row squatting its name holding a code
    nobody saw; after ``reissue_enroll_code`` it clears a working agent's key and returns an
    error instead of a replacement code. The ordering IS the correctness of the guard."""
    src = _read(_AGENT_API)
    tree = ast.parse(src)
    for handler, mutator in (("create_agent", "create_agent"),
                             ("reissue_code", "reissue_enroll_code")):
        fn = next(f for f in ast.walk(tree)
                  if isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and f.name == handler)
        body = ast.get_source_segment(src, fn) or ""
        assert "_audience_guard(" in body, f"{handler} does not check the audience"
        assert body.index("_audience_guard(") < body.index(f"agent_service.{mutator}("), (
            f"{handler} calls agent_service.{mutator} before _audience_guard — a refusal "
            f"would then leave the mutation behind")


# ── signature freshness ───────────────────────────────────────────────────────

def test_the_nonce_is_recorded_only_after_the_signature_verifies():
    """Order matters: recording first would let an unauthenticated caller who guesses
    an agent id burn that agent's nonces and lock it out of its own queue."""
    src = _function_source(_AGENT_SERVICE, "authenticate")
    verify_at = src.index("verify_request")
    nonce_at = src.index("_consume_nonce")
    assert verify_at < nonce_at, (
        "authenticate() must verify the signature before consuming the nonce")


def test_replay_protection_relies_on_the_unique_constraint():
    """A SELECT-then-INSERT leaves a window in which two copies of one captured
    request both pass."""
    src = _function_source(_AGENT_SERVICE, "_consume_nonce")
    assert "IntegrityError" in src, (
        "_consume_nonce must detect a replay via the unique constraint, not a lookup")


# ── the lease envelope ────────────────────────────────────────────────────────

def _envelope_branch_types():
    """The job types ``api.agent._envelope_payload`` dispatches on, read structurally.

    Matches ``if job_type == "<literal>"`` and the ``in ("a", "b")`` form, so the shape
    of the chain can change without this test going quietly vacuous.
    """
    tree = ast.parse(_read(_AGENT_API))
    fn = next((n for n in ast.walk(tree)
               if isinstance(n, ast.FunctionDef) and n.name == "_envelope_payload"), None)
    assert fn is not None, "_envelope_payload() not found in api/agent.py"

    found = set()
    for node in ast.walk(fn):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        if not (isinstance(node.left, ast.Name) and node.left.id == "job_type"):
            continue
        op, comp = node.ops[0], node.comparators[0]
        if isinstance(op, ast.Eq) and isinstance(comp, ast.Constant):
            found.add(comp.value)
        elif isinstance(op, ast.In) and isinstance(comp, (ast.Tuple, ast.List, ast.Set)):
            found.update(e.value for e in comp.elts if isinstance(e, ast.Constant))
    return fn, found


def test_every_agent_job_type_has_an_envelope_branch():
    """Each leasable type must project its metadata through its OWN allowlist.

    The failure this pins is not an error. A type with no branch used to fall through to
    the discovery allowlist, which drops every key discovery does not declare and
    substitutes discovery's defaults for the rest — so the agent's handler receives a
    payload missing the fields it reads and runs whatever it defaults to. That is what
    happened to ``agent_gateway``: ``gateway_action`` never crossed the wire, the agent
    defaulted to ``install``, and a POV teardown asking to REMOVE a Gateway installed one
    and reported success. Nothing anywhere logged a problem.

    So this asserts equality, not containment: an unused branch is dead code worth
    knowing about too.
    """
    _fn, branches = _envelope_branch_types()
    types = _tuple_constant(_AGENT_SERVICE, "AGENT_JOB_TYPES")
    missing = types - branches
    assert not missing, (
        f"_envelope_payload has no branch for {sorted(missing)} — those jobs would be "
        f"leased with another type's payload, which fails silently rather than loudly")
    extra = branches - types
    assert not extra, (
        f"_envelope_payload branches on {sorted(extra)}, which no agent can be leased")


def test_the_envelope_dispatch_has_no_fall_through_default():
    """Guard the guard. A trailing ``return <some>_kwargs(meta)`` makes the test above
    pass forever while a new job type silently borrows that builder — the exact shape of
    the original bug. The chain must end by raising."""
    fn, _branches = _envelope_branch_types()
    assert isinstance(fn.body[-1], ast.Raise), (
        "_envelope_payload must end in a raise, not a default return — a default is how "
        "a job type with no branch gets another type's allowlist instead of an error")
    # And no `else:` doing the same job one level in.
    for node in ast.walk(fn):
        if isinstance(node, ast.If) and node.orelse:
            assert not any(isinstance(n, ast.Return) for n in node.orelse
                           if not isinstance(n, ast.If)), (
                "an `else: return ...` is a fall-through default wearing a different hat")


def _agent_function_source(name):
    """One top-level function's source, from whichever agent file defines it. Found with
    ast rather than by slicing up to the next definition, so it does not depend on what
    sits after the function or on which module of the package holds it."""
    found = []
    for path in agent_files():
        text = _read(path)
        for node in ast.parse(text).body:
            if isinstance(node, ast.FunctionDef) and node.name == name:
                found.append(ast.get_source_segment(text, node))
    assert len(found) == 1, f"expected one {name} in the agent, found {len(found)}"
    return found[0]


def test_the_gateway_envelope_carries_the_action_the_agent_reads():
    """The two sides of one wire, pinned together.

    ``envelope_payload`` builds the keys and ``run_gateway`` reads them, in two files
    that ship as two different images. A rename on either side does not raise — it makes
    the agent fall back to ``install``, which is the destructive direction for a removal.
    """
    meta_src = _read(os.path.join(_WEB, "services", "agent_gateway_meta.py"))
    keys = _tuple_constant(os.path.join(_WEB, "services", "agent_gateway_meta.py"),
                           "GATEWAY_META_KEYS")
    assert "gateway_action" in keys, "the envelope must carry the action"

    handler = _agent_function_source("run_gateway")
    for key in keys:
        assert f'payload.get("{key}")' in handler, (
            f"agent_gateway_meta sends {key!r} but run_gateway never reads it")

    # The decoy that caused this: a second builder whose key names differ from the ones
    # the agent reads, sitting under the `*_kwargs` name the other branches use.
    assert "def gateway_kwargs" not in meta_src, (
        "gateway_kwargs returned {'action': ...}, a key run_gateway does not read")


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
