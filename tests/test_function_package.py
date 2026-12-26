"""Cloud Functions: the deterministic packager.

Byte-stability is the load-bearing property. If a timestamp or a walk order leaks
into the zip, the content hash changes on every apply and every function redeploys
forever — 60-120 s of Cloud Build each time on GCP.

Runs with nothing installed; the Azure vendoring assertions skip cleanly when
azure-functions is absent (it is in requirements.txt, so CI exercises them).
"""
import io
import os
import sys
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from web_dashboard.services import cloud_function_package as pkg


def _names(blob: bytes) -> list:
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        return sorted(archive.namelist())


def _azure_available() -> bool:
    try:
        import azure.functions  # noqa: F401
        return True
    except ImportError:
        return False


# ── Determinism ───────────────────────────────────────────────────────────────

def test_two_builds_are_byte_identical():
    first, hex_a, b64_a = pkg.build(cloud="aws", workload="echo_diag")
    second, hex_b, b64_b = pkg.build(cloud="aws", workload="echo_diag")
    assert first == second, "package is not reproducible — terraform will redeploy forever"
    assert hex_a == hex_b and b64_a == b64_b


def test_every_entry_uses_the_fixed_timestamp_and_mode():
    blob, _hex, _b64 = pkg.build(cloud="aws", workload="echo_diag")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for info in archive.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0), info.filename
            assert info.external_attr == (0o644 << 16), info.filename
            assert info.create_system == 3, info.filename


def test_entries_are_sorted():
    blob, _hex, _b64 = pkg.build(cloud="aws", workload="echo_diag")
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        listed = archive.namelist()
    assert listed == sorted(listed), "insertion order is not deterministic"


def test_hashes_agree_with_the_bytes():
    import base64
    import hashlib
    blob, hex_digest, b64_digest = pkg.build(cloud="aws", workload="echo_diag")
    digest = hashlib.sha256(blob).digest()
    assert hex_digest == digest.hex()
    assert b64_digest == base64.b64encode(digest).decode("ascii")


def test_different_workloads_hash_differently():
    _a, hex_a, _ = pkg.build(cloud="aws", workload="echo_diag")
    _b, hex_b, _ = pkg.build(cloud="aws", workload="entitle_webhook_echo")
    assert hex_a != hex_b


# ── Per-cloud layout ──────────────────────────────────────────────────────────

def test_aws_layout():
    names = _names(pkg.build(cloud="aws", workload="echo_diag")[0])
    assert "aws_entry.py" in names
    assert "workload.py" in names
    assert "fnruntime/contract.py" in names
    assert "requirements.txt" not in names, "AWS needs no dependencies"


def test_gcp_entry_must_be_main_py():
    """The GCP Python buildpack looks for that exact filename; nothing in the
    Terraform module can point elsewhere."""
    names = _names(pkg.build(cloud="gcp", workload="echo_diag")[0])
    assert "main.py" in names
    assert "requirements.txt" in names
    assert "gcp_entry.py" not in names, "must be renamed, not copied verbatim"


def test_azure_entry_must_be_function_app_py():
    if not _azure_available():
        print("SKIP: azure-functions not installed")
        return
    names = _names(pkg.build(cloud="azure", workload="echo_diag")[0])
    assert "function_app.py" in names
    assert "host.json" in names
    assert any(n.startswith(".python_packages/lib/site-packages/azure/functions/")
               for n in names), "azure-functions was not vendored"


def test_azure_vendor_tree_contains_no_compiled_artifacts():
    """The dashboard image is multi-arch — a .so vendored out of site-packages can
    be built for the wrong architecture and fail at import time, in the cloud. This
    assertion is what stops someone later vendoring psycopg2-binary the same way.

    It covers the SITE-PACKAGES path only. db_grant deliberately ships compiled
    wheels, but from the Dockerfile's arch-pinned FN_VENDOR_DIR, which is built for
    the function's platform rather than the build host's — see
    test_vendored_drivers_come_only_from_the_arch_pinned_dir."""
    if not _azure_available():
        print("SKIP: azure-functions not installed")
        return
    names = _names(pkg.build(cloud="azure", workload="echo_diag")[0])
    bad = [n for n in names if n.endswith((".so", ".pyd", ".dll", ".dylib"))]
    assert not bad, f"compiled artifacts in the package: {bad}"


def test_stdlib_only_workloads_vendor_nothing():
    """The contract that keeps a package ~30 KB and needs no build step."""
    for workload in ("echo_diag", "entitle_webhook_echo"):
        assert not pkg._WORKLOAD_VENDOR.get(workload), workload
        names = _names(pkg.build(cloud="aws", workload=workload)[0])
        assert all(n.startswith(("fnruntime/", "workload.py", "aws_entry.py"))
                   for n in names), names


import contextlib
import tempfile


@contextlib.contextmanager
def _fake_vendor_dir():
    """A stand-in for the Dockerfile's FN_VENDOR_DIR.

    The real one only exists inside the built image, and CI runs the suite on a
    bare runner — so without synthesizing one here the entire db_grant packaging
    path (the only path that ships compiled artifacts) would never be exercised
    anywhere before a real deploy.
    """
    original = pkg._VENDOR_DIR
    with tempfile.TemporaryDirectory() as tmp:
        for package in ("pymysql", "pytds", "OpenSSL", "cryptography", "cffi"):
            os.makedirs(os.path.join(tmp, package))
            with open(os.path.join(tmp, package, "__init__.py"), "w",
                      encoding="utf-8") as handle:
                handle.write(f"# fake {package}\n")
        # cryptography really does carry compiled objects; include one so the
        # allowance is genuinely exercised rather than assumed.
        with open(os.path.join(tmp, "cryptography", "_rust.abi3.so"), "wb") as handle:
            handle.write(b"\x7fELF fake")
        with open(os.path.join(tmp, "typing_extensions.py"), "w", encoding="utf-8") as handle:
            handle.write("# fake typing_extensions\n")
        # A bare top-level compiled module, matched by prefix rather than name.
        with open(os.path.join(tmp, "_cffi_backend.cpython-312-x86_64-linux-gnu.so"), "wb") as handle:
            handle.write(b"\x7fELF fake")
        pkg._VENDOR_DIR = tmp
        try:
            yield tmp
        finally:
            pkg._VENDOR_DIR = original


def test_db_grant_build_fails_loudly_without_the_vendor_dir():
    """A missing vendor dir must not silently produce a package that imports fine
    locally and dies on first invocation in the cloud."""
    if "db_grant" not in pkg.available_workloads():
        print("SKIP: db_grant workload not present yet")
        return
    original = pkg._VENDOR_DIR
    pkg._VENDOR_DIR = os.path.join(tempfile.gettempdir(), "definitely-not-here-xyz")
    try:
        pkg.build(cloud="aws", workload="db_grant")
    except pkg.CloudFunctionPackageError as exc:
        assert "does not exist" in str(exc) and "Dockerfile" in str(exc), str(exc)
    else:
        raise AssertionError("db_grant built with no vendor dir present")
    finally:
        pkg._VENDOR_DIR = original


def test_vendored_drivers_come_only_from_the_arch_pinned_dir():
    """db_grant is the one workload allowed compiled artifacts, and only because
    the Dockerfile fetches them for the FUNCTION's platform rather than the build
    host's. Everything else must still be binary-free."""
    if "db_grant" not in pkg.available_workloads():
        print("SKIP: db_grant workload not present yet")
        return
    with _fake_vendor_dir():
        names = _names(pkg.build(cloud="aws", workload="db_grant")[0])
    assert any(n.startswith("pymysql/") for n in names), "PyMySQL not vendored"
    assert any(n.startswith("pytds/") for n in names), "python-tds not vendored"
    assert any(n.startswith("OpenSSL/") for n in names), \
        "pyOpenSSL not vendored — python-tds cannot do the TLS Azure SQL requires"
    assert "typing_extensions.py" in names, \
        "pyOpenSSL imports typing_extensions before Python 3.13, or every connection fails"
    assert "sqlplan.py" in names, "the SQL builders were not shipped"
    # The compiled artifacts are present, and only from the vendor dir.
    binaries = [n for n in names if n.endswith((".so", ".pyd", ".dll", ".dylib"))]
    assert binaries, "the arch-pinned allowance is not being exercised"
    assert all(n.split("/")[0] in ("cryptography", "pymysql", "pytds", "OpenSSL", "cffi")
               or n.startswith("_cffi_backend.") for n in binaries), binaries


def test_azure_puts_vendored_drivers_where_run_from_package_looks():
    """AWS and GCP put the zip root on sys.path; Azure only searches
    .python_packages, so a root-level package is invisible there."""
    if "db_grant" not in pkg.available_workloads() or not _azure_available():
        print("SKIP: db_grant or azure-functions unavailable")
        return
    with _fake_vendor_dir():
        names = _names(pkg.build(cloud="azure", workload="db_grant")[0])
    assert any(n.startswith(".python_packages/lib/site-packages/pymysql/") for n in names)
    assert not any(n.startswith("pymysql/") for n in names), \
        "a root-level package is not importable under run-from-package"
    # The workload's own modules stay at the root — they are imported by the
    # handler, not resolved by the platform's dependency loader.
    assert "sqlplan.py" in names and "workload.py" in names


def test_db_grant_packages_are_still_deterministic():
    """Vendoring must not reintroduce non-determinism — a changing hash would
    redeploy every function on every apply."""
    if "db_grant" not in pkg.available_workloads():
        print("SKIP: db_grant workload not present yet")
        return
    with _fake_vendor_dir():
        first = pkg.build(cloud="aws", workload="db_grant")[1]
        second = pkg.build(cloud="aws", workload="db_grant")[1]
    assert first == second


def test_azure_build_fails_loudly_without_the_vendor_dependency():
    """A silent skip would produce an app that boots, serves the default landing
    page and registers zero functions."""
    if _azure_available():
        print("SKIP: azure-functions is installed; the failure path can't be exercised")
        return
    try:
        pkg.build(cloud="azure", workload="echo_diag")
    except pkg.CloudFunctionPackageError as exc:
        assert "azure-functions" in str(exc)
    else:
        raise AssertionError("expected CloudFunctionPackageError")


# ── Hygiene ───────────────────────────────────────────────────────────────────

def test_no_bytecode_or_cache_is_packaged():
    for cloud in ("aws", "gcp"):
        for name in _names(pkg.build(cloud=cloud, workload="echo_diag")[0]):
            assert "__pycache__" not in name, name
            assert not name.endswith((".pyc", ".pyo")), name


def test_the_runtime_is_complete():
    names = _names(pkg.build(cloud="aws", workload="echo_diag")[0])
    for module in ("contract", "adapters", "auth", "logs", "dispatch", "__init__"):
        assert f"fnruntime/{module}.py" in names, module


def test_handlers_agree_with_the_packaged_entry_filenames():
    """HANDLERS is what Terraform declares; a drift here deploys a function whose
    handler points at a file that isn't in the zip."""
    assert pkg.HANDLERS["aws"].split(".")[0] + ".py" == pkg._LAYOUT["aws"]["entry"][1]
    assert pkg._LAYOUT["gcp"]["entry"][1] == "main.py"
    assert pkg.HANDLERS["gcp"] == "main"
    # Self-hosted has no Terraform, so HANDLERS names the MODULE the baked loader
    # runs — but it must still agree with the filename in the zip, for the same
    # reason: a mismatch is a pod that starts and then exits.
    assert pkg.HANDLERS["openfaas"] + ".py" == pkg._LAYOUT["openfaas"]["entry"][1]


# ── The self-hosted target ────────────────────────────────────────────────────

def test_openfaas_is_a_target_not_a_cloud():
    """It must be buildable and NOT offerable.

    ``openfaas`` reaches no Terraform module and no object store — the container is
    put on a cluster by an Ansible run instead. So it has to be absent from the
    tuples the Cloud Functions UI and deploy path iterate, or the page grows a
    fourth Deploy option with nothing behind it. Both tuples are checked, and they
    are deliberately separate objects in the two modules: this is the test that
    fails if someone later derives one from ``_LAYOUT``.
    """
    from web_dashboard.services import cloud_function_service as svc

    assert "openfaas" in pkg._LAYOUT, "the self-hosted layout row is gone"
    assert "openfaas" not in pkg.VALID_CLOUDS, pkg.VALID_CLOUDS
    assert "openfaas" not in svc.VALID_CLOUDS, svc.VALID_CLOUDS


def test_openfaas_layout_carries_the_runtime_and_the_workload():
    names = _names(pkg.build(cloud="openfaas", workload="echo_diag")[0])
    assert "openfaas_entry.py" in names, names
    assert "workload.py" in names, names
    for module in ("contract", "adapters", "auth", "logs", "dispatch", "secretref"):
        assert f"fnruntime/{module}.py" in names, module
    # No requirements.txt and no host.json: nothing on the other side reads either,
    # and a stray file in the zip is a file the loader has to be told to ignore.
    assert not [n for n in names if n in ("requirements.txt", "host.json")], names


def test_openfaas_packages_are_deterministic_and_within_the_wiring_budget():
    """The package travels to the plant as base64 inside ``--extra-vars``.

    Linux caps a single argv element at MAX_ARG_STRLEN (131072 bytes), and the whole
    JSON blob is one element — so this is not a style limit, it is the point at
    which the wiring run fails with an unhelpful E2BIG. The 90 KB figure is the
    dashboard's own refusal threshold, well inside the kernel's, so that a workload
    which grows past it is refused at the click with a remedy instead of at the
    play.
    """
    import base64

    blob, hexd, _b64 = pkg.build(cloud="openfaas", workload="echo_diag")
    again, hex_again, _ = pkg.build(cloud="openfaas", workload="echo_diag")
    assert blob == again and hexd == hex_again, "self-hosted builds are not reproducible"
    encoded = len(base64.b64encode(blob))
    assert encoded < 90_000, (
        f"the base64 package is {encoded} bytes, past the 90000-byte refusal "
        f"threshold; it must be delivered by a mounted Secret instead of extra_vars")
    assert encoded < 131_072, f"{encoded} bytes exceeds MAX_ARG_STRLEN outright"


# ── Errors + helpers ──────────────────────────────────────────────────────────

def test_unknown_workload_and_cloud_raise():
    for kwargs in ({"cloud": "aws", "workload": "nope"},
                   {"cloud": "digitalocean", "workload": "echo_diag"}):
        try:
            pkg.build(**kwargs)
        except pkg.CloudFunctionPackageError:
            pass
        else:
            raise AssertionError(f"expected an error for {kwargs}")


def test_workload_name_cannot_traverse_the_filesystem():
    for evil in ("../../etc/passwd", "..\\secrets", "/etc/passwd", ".hidden", ""):
        try:
            pkg.workload_source_path(evil)
        except pkg.CloudFunctionPackageError:
            pass
        else:
            raise AssertionError(f"path traversal accepted: {evil!r}")


def test_available_workloads_finds_the_catalog():
    found = pkg.available_workloads()
    assert "echo_diag" in found and "entitle_webhook_echo" in found
    assert not any(name.startswith("_") for name in found)


def test_object_key_embeds_the_hash():
    """Azure's WEBSITE_RUN_FROM_PACKAGE is a plain string setting: a fixed blob
    name would leave terraform seeing no diff while serving stale code."""
    key = pkg.object_key("fn-123", "abc123")
    assert key == "function-packages/fn-123/abc123.zip"


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failures = 0
    for fn in fns:
        try:
            fn()
            print(f"ok   {fn.__name__}")
        except Exception as exc:
            failures += 1
            print(f"FAIL {fn.__name__}: {exc}")
    sys.exit(1 if failures else 0)
