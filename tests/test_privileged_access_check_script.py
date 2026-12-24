"""scripts/validation/Test-PrivilegedAccess.ps1 reports every part's state and fails on refusals.

The script is run for real under PowerShell 7 against a local HTTP server that answers
the Privileged access routes. The answers are built with the dashboard's own result
functions, so a change to their shape that the script cannot read fails here. Where
``pwsh`` is not installed, only the text checks run.

Run: python tests/test_privileged_access_check_script.py   (or under pytest)
"""
import json
import os
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)
_SCRIPT = os.path.join(_ROOT, "scripts", "validation", "Test-PrivilegedAccess.ps1")
_TOKEN = "fake-token"

from web_dashboard.services import aws_privileged_access as aws  # noqa: E402
from web_dashboard.services import entitle_privileged as ent  # noqa: E402
from web_dashboard.services import entra_governance as entra  # noqa: E402
from web_dashboard.services import gcp_privileged_access as gcp  # noqa: E402
from web_dashboard.services import insights_privileged as ins  # noqa: E402


def _entra(row=None, **parts):
    body = {"active": entra._part(), "eligible": entra._part(), "policies": entra._part(),
            "graph_grants": entra._part()}
    body.update(parts)
    body["findings"], body["unchecked"] = entra.findings(body)
    if row:
        body["policies"]["items"].append(row)
    return {**body, "directory": {"id": "d1", "name": "Contoso"}, "cached_at": 0}


def _answers():
    """path → (status, body): one of every state the script must tell apart."""
    gcp_body = gcp.result(project="vmdv-test", members=gcp.part(),
                          accounts=gcp.part("no_permission", "cannot read service accounts' "
                                            "policies and keys (iam.serviceAccounts.list)"),
                          entitlements=gcp.part("not_enabled", "PAM is not enabled"),
                          self_grant=gcp.part())
    return {
        "/api/aws-privileged-access": (200, aws.result(
            state="no_permission", account="111111111111",
            detail="AWS refused iam:GetAccountAuthorizationDetails.")),
        "/api/gcp-privileged-access": (200, gcp_body),
        "/api/entra-governance": (200, {"directories": [
            {"id": "d1", "name": "Contoso", "tenant_id": "t1"},
            {"id": "d/2", "name": "Fabrikam", "tenant_id": "t2"}]}),
        # A row with a state and a detail of its own, as a policy row could have: it is
        # data, not a part.
        "/api/entra-governance/d1": (200, _entra(
            row={"name": "MFA", "state": "report-only", "detail": "x"},
            eligible=entra._part("unlicensed", "Entra ID P2 is needed for PIM."))),
        "/api/entra-governance/d%2F2": (502, {"detail": "Graph token request failed"}),
        "/api/entitle-privileged": (200, ent.result(
            integrations=[{"id": "i1", "state": "error"}], policies_state="no_permission")),
        "/api/entitle-privileged/reach": (200, {
            "state": "ok", "detail": "", "errors": [],
            "groups": {"ops": {"state": "not_found", "directory": ""}}}),
        "/api/insights-privileged": (200, ins.result(state="not_configured",
                                                     detail="Insights is not configured.")),
    }


class _Server:
    def __init__(self, answers, require_token=_TOKEN):
        self.seen = []
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.seen.append((self.path, self.headers.get("Authorization")))
                if self.headers.get("Authorization") != f"Bearer {require_token}":
                    return self._send(401, {"detail": "Not authenticated"})
                status, body = answers.get(urlparse(self.path).path, (404, {"detail": "Not Found"}))
                self._send(status, body)

            def do_POST(self):
                outer.seen.append(("POST " + self.path, None))
                self._send(405, {})

            def _send(self, status, body):
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _run(args, answers=None, token=_TOKEN, require_token=_TOKEN):
    """(exit code, output, requests seen) or None without PowerShell."""
    pwsh = os.environ.get("PWSH") or shutil.which("pwsh")
    if not pwsh:
        print("SKIP: pwsh is not installed")
        return None
    srv = _Server(_answers() if answers is None else answers, require_token)
    try:
        env = dict(os.environ, VMDASH_TOKEN=token, NO_COLOR="1",
                   DOTNET_SYSTEM_GLOBALIZATION_INVARIANT="1")
        url = args.pop(0) if args and args[0].startswith("URL=") else f"URL={srv.url}"
        p = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-File", _SCRIPT,
                            "-Url", url[4:], *args], env=env, text=True,
                           capture_output=True, timeout=120)
        return p.returncode, p.stdout + p.stderr, srv.seen
    finally:
        srv.close()


def _rows(out):
    return {(r["Section"], r["Part"]): r for r in json.loads(out)}


def test_the_script_is_read_only_and_documents_itself():
    text = open(_SCRIPT, encoding="utf-8").read()
    assert "#Requires -Version 7.0" in text
    assert "Method             = 'Get'" in text and "/explain" not in text
    for p in (".SYNOPSIS", ".PARAMETER Url", ".PARAMETER Token", ".PARAMETER AllowHttp"):
        assert p in text, p


def test_every_part_is_reported_with_its_state_and_detail():
    r = _run(["-AllowHttp"])
    if r is None:
        return
    code, out, seen = r
    assert code == 1, out                      # refusals and failures fail the run
    assert "not permitted" in out and "iam:GetAccountAuthorizationDetails" in out, out
    # The same run as objects, to check each row exactly.
    pwsh = shutil.which("pwsh") or os.environ.get("PWSH")
    srv = _Server(_answers())
    try:
        p = subprocess.run([pwsh, "-NoProfile", "-NonInteractive", "-Command",
                            f"& '{_SCRIPT}' -Url {srv.url} -AllowHttp -PassThru | ConvertTo-Json -Depth 3"],
                           env=dict(os.environ, VMDASH_TOKEN=_TOKEN), text=True,
                           capture_output=True, timeout=120)
    finally:
        srv.close()
    rows = _rows(p.stdout)
    states = {k: v["State"] for k, v in rows.items()}
    assert states[("aws", "(read)")] == "no_permission"
    assert "iam:GetAccountAuthorizationDetails" in rows[("aws", "(read)")]["Detail"]
    assert states[("gcp", "accounts")] == "no_permission"
    assert "iam.serviceAccounts.list" in rows[("gcp", "accounts")]["Detail"]
    assert states[("gcp", "entitlements")] == "not_enabled"
    assert states[("gcp", "members")] == "ok" and states[("gcp", "(read)")] == "ok"
    assert states[("entra:Contoso", "eligible")] == "unlicensed"
    assert states[("entra:Contoso", "active")] == "ok"
    assert states[("entra:Fabrikam", "(read)")] == "error"
    assert "HTTP 502" in rows[("entra:Fabrikam", "(read)")]["Detail"]
    assert "Graph token request failed" in rows[("entra:Fabrikam", "(read)")]["Detail"]
    assert states[("entitle", "policies")] == "no_permission"
    assert states[("entitle", "users")] == "unchecked"
    assert states[("entitle", "reach")] == "ok"
    # Rows are not parts: an integration's state, a group's entry in reach.
    assert not [k for k in rows if "integrations" in k[1] or "groups" in k[1]
                or "items" in k[1]], rows.keys()
    for s in ("aws", "gcp", "entra"):
        assert states[(f"insights:{s}", "(read)")] == "not_configured"
    # The scopes come from what was read; the directory id is escaped; GET only.
    paths = [p for p, _a in srv.seen]
    assert "/api/insights-privileged?section=gcp&scope=vmdv-test" in paths, paths
    assert "/api/insights-privileged?section=entra&scope=t1" in paths, paths
    assert "/api/entra-governance/d%2F2" in paths, paths
    assert not [p for p in paths if p.startswith("POST")], paths


def test_all_ok_exits_zero_and_off_sections_do_not_fail():
    answers = {
        "/api/aws-privileged-access": (200, aws.result(state="ok", account="111111111111")),
        "/api/entra-governance": (200, {"directories": []}),
        "/api/entitle-privileged": (200, ent.result("not_configured", "Entitle is not configured.")),
    }   # GCP and Insights answer 404: their previews are off
    r = _run(["-AllowHttp"], answers=answers)
    if r is None:
        return
    code, out, seen = r
    assert code == 0, out
    assert "off" in out and "No Entra ID directory is registered" in out, out
    assert "not_configured" in out, out
    paths = [p for p, _a in seen]
    # Reach is asked only of a catalogue that was read; Insights stops at its first 404.
    assert "/api/entitle-privileged/reach" not in paths, paths
    assert len([p for p in paths if p.startswith("/api/insights-privileged")]) == 1, paths


def test_a_failure_alone_fails_the_run():
    r = _run(["-AllowHttp", "-Section", "aws"],
             answers={"/api/aws-privileged-access": (503, {"detail": "AWS is not configured"})})
    if r is None:
        return
    code, out, _seen = r
    assert code == 1 and "HTTP 503: AWS is not configured" in out, out
    assert "0 not permitted, 1 failed" in out, out


def test_sections_can_be_chosen():
    r = _run(["-AllowHttp", "-Section", "aws"])
    if r is None:
        return
    _code, _out, seen = r
    assert [p for p, _a in seen] == ["/api/aws-privileged-access"], seen


def test_a_refused_token_stops_the_run():
    r = _run(["-AllowHttp"], token="wrong")
    if r is None:
        return
    code, out, seen = r
    assert code == 2 and "refused the token" in out, out
    assert len(seen) == 1, seen
    assert seen[0][1] == "Bearer wrong"


def test_a_non_admin_token_is_named():
    r = _run(["-AllowHttp"], answers={"/api/aws-privileged-access": (403, {"detail": "Admin access required"})},
             require_token=_TOKEN)
    if r is None:
        return
    # The stub answers 403 only past the token check, as the dashboard does.
    code, out, _seen = r
    assert code == 2 and "not an administrator" in out, out


def test_http_needs_allow_http_and_an_unreachable_dashboard_is_exit_2():
    r = _run([])
    if r is None:
        return
    code, out, seen = r
    assert code == 2 and "-AllowHttp" in out and seen == [], (code, out, seen)
    code, out, _seen = _run(["URL=http://127.0.0.1:9", "-AllowHttp", "-Section", "aws"])
    assert code == 2 and "Could not reach" in out, out
    code, out, _seen = _run(["URL=ftp://x"])
    assert code == 2 and "must start with https://" in out, out


if __name__ == "__main__":
    failed = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"ok   {name}")
            except Exception as exc:  # noqa: BLE001
                failed += 1
                print(f"FAIL {name}: {exc!r}")
    sys.exit(1 if failed else 0)
