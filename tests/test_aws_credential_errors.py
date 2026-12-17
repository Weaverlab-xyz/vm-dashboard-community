"""Missing AWS credentials surface as "AWS credentials not configured", not botocore's text.

``NoCredentialsError`` subclasses ``BotoCoreError``. A handler for it placed AFTER
``except (ClientError, BotoCoreError)`` never runs: the generic handler takes the error first
and reports botocore's "Unable to locate credentials" wrapped in an operation message. 68 such
handlers sat dead across the AWS service modules until they were reordered (or, where the
generic handler deliberately swallows the error, removed).

Two checks:

* **Structural.** No ``try`` anywhere in ``web_dashboard`` may catch ``NoCredentialsError``
  after a handler that already catches ``BotoCoreError``. A new function written in the old
  order fails here rather than shipping a dead branch.
* **Behavioural.** Every async AWS service function with its own credentials handler is called with
  ``aws_service._to_thread`` raising ``NoCredentialsError``, and must raise ``AWSError("AWS
  credentials not configured...")``. The two best-effort functions whose generic handler
  swallows errors (``describe_ami``, ``release_node_security_group``) must keep doing so.

Runs under pytest, or standalone:  python tests/test_aws_credential_errors.py
"""
import ast
import asyncio
import glob
import importlib
import inspect
import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from botocore.exceptions import NoCredentialsError  # noqa: E402

from web_dashboard.services import aws_service  # noqa: E402

_SERVICES = os.path.join(_ROOT, "web_dashboard", "services")

# Their generic handler swallows the error on purpose; a credentials error must not change that.
_BEST_EFFORT = {"describe_ami", "release_node_security_group"}


def _handler_names(h):
    return ast.unparse(h.type) if h.type is not None else ""


def _dead_credential_handlers(path):
    """``[(lineno, function)]`` of every credentials handler that follows a BotoCoreError one."""
    src = open(path, encoding="utf-8").read()
    if "NoCredentialsError" not in src:
        return []
    tree = ast.parse(src)
    owner = {}
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for n in ast.walk(fn):
                owner.setdefault(id(n), fn.name)
    dead = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            seen_boto = False
            for h in node.handlers:
                names = _handler_names(h)
                if "NoCredentialsError" in names and seen_boto:
                    dead.append((h.lineno, owner.get(id(node), "?")))
                if "BotoCoreError" in names:
                    seen_boto = True
    return dead


def _is_credentials_only(h):
    """A handler for ``NoCredentialsError`` alone. A handler that lists it in a tuple with
    the other botocore errors is a deliberate single path (an "AWS error: ..." message, or a
    best-effort call that never raises) and is not what this file is about."""
    return h.type is not None and ast.unparse(h.type).split(".")[-1] == "NoCredentialsError"


def _aws_functions_with_credential_handlers():
    """``[(module, function name)]`` for every async function in an AWS service module with
    its own ``except NoCredentialsError:`` handler."""
    out = []
    for path in sorted(glob.glob(os.path.join(_SERVICES, "aws_*.py"))):
        src = open(path, encoding="utf-8").read()
        if "NoCredentialsError" not in src:
            continue
        mod = os.path.basename(path)[:-3]
        for fn in ast.parse(src).body:
            if not isinstance(fn, ast.AsyncFunctionDef):
                continue
            if any(isinstance(n, ast.ExceptHandler) and _is_credentials_only(n)
                   for n in ast.walk(fn)):
                out.append((mod, fn.name))
    return out


def _dummy_args(fn):
    """A string for every required parameter: the call fails at the patched thread shim,
    before any of them is used for real."""
    args, kwargs = [], {}
    for p in inspect.signature(fn).parameters.values():
        if p.default is not inspect.Parameter.empty or p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        if p.kind == p.KEYWORD_ONLY:
            kwargs[p.name] = "x"
        else:
            args.append("x")
    return args, kwargs


def _with_no_credentials(coro_fn, *args, **kwargs):
    """Run ``coro_fn`` with every way into AWS raising ``NoCredentialsError``."""
    async def no_creds_thread(*_a, **_k):
        raise NoCredentialsError()

    def no_creds(*_a, **_k):
        raise NoCredentialsError()

    patched = {"_to_thread": no_creds_thread, "_get_ec2": no_creds, "aws_client": no_creds}
    saved = {n: getattr(aws_service, n) for n in patched}
    for n, v in patched.items():
        setattr(aws_service, n, v)
    try:
        return asyncio.run(coro_fn(*args, **kwargs))
    finally:
        for n, v in saved.items():
            setattr(aws_service, n, v)


# ── structural ───────────────────────────────────────────────────────────────

def test_no_credentials_handler_sits_behind_a_botocore_handler():
    dead = {}
    for path in sorted(glob.glob(os.path.join(_ROOT, "web_dashboard", "**", "*.py"), recursive=True)):
        found = _dead_credential_handlers(path)
        if found:
            dead[os.path.relpath(path, _ROOT)] = found
    assert not dead, (
        "`except NoCredentialsError` after a handler that catches BotoCoreError never runs "
        "(NoCredentialsError subclasses BotoCoreError). Put it first: " + repr(dead))


def test_the_structural_check_sees_the_old_order():
    """Guard the guard: the scan must flag a handler in the order this test forbids."""
    import tempfile
    src = (
        "async def f():\n"
        "    try:\n"
        "        pass\n"
        "    except (ClientError, BotoCoreError) as e:\n"
        "        raise AWSError(str(e))\n"
        "    except NoCredentialsError:\n"
        "        raise AWSError('AWS credentials not configured.')\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
        fh.write(src)
    try:
        assert _dead_credential_handlers(fh.name) == [(6, "f")]
    finally:
        os.unlink(fh.name)


# ── behavioural ──────────────────────────────────────────────────────────────

def test_every_aws_function_reports_missing_credentials_plainly():
    targets = _aws_functions_with_credential_handlers()
    assert len(targets) >= 60, f"the sweep found only {len(targets)} functions: {targets}"
    wrong = []
    for mod_name, name in targets:
        if name in _BEST_EFFORT:
            continue
        mod = importlib.import_module(f"web_dashboard.services.{mod_name}")
        fn = getattr(mod, name)
        assert getattr(aws_service, name) is fn, f"aws_service does not re-export {mod_name}.{name}"
        args, kwargs = _dummy_args(fn)
        try:
            _with_no_credentials(fn, *args, **kwargs)
        except aws_service.AWSError as e:
            if "AWS credentials not configured" not in str(e):
                wrong.append(f"{mod_name}.{name}: {e}")
        except Exception as e:  # noqa: BLE001 — collected and reported together below
            wrong.append(f"{mod_name}.{name}: {type(e).__name__}: {e}")
        else:
            wrong.append(f"{mod_name}.{name}: returned instead of raising")
    assert not wrong, "missing credentials not reported plainly:\n  " + "\n  ".join(wrong)


def test_the_best_effort_calls_still_swallow_missing_credentials():
    assert _with_no_credentials(aws_service.describe_ami, "r", "ami-1") == {
        "name": "ami-1", "description": ""}
    assert _with_no_credentials(aws_service.release_node_security_group, "r",
                                vpc_id="vpc-1", name="sg") is False


if __name__ == "__main__":
    tests = sorted((n, f) for n, f in globals().items() if n.startswith("test_") and callable(f))
    passed = 0
    for name, fn in tests:
        try:
            fn()
            passed += 1
            print(f"ok   {name}")
        except Exception as exc:  # noqa: BLE001 — report and carry on
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
    print(f"\n{passed}/{len(tests)} passed")
    raise SystemExit(0 if passed == len(tests) else 1)
