"""CLI entry point.

  python -m robot installer   # PS: download RB installer + key, upload via the dashboard
  python -m robot integration # PRA: create the Password Safe integration
  python -m robot brokers     # PS: list the Resource Brokers and their health (read-only)

All inputs are environment variables so no secret appears in `ps` or the image.
"""
import json
import os
import stat
import sys

from playwright.sync_api import sync_playwright

from . import flows
from .storage_client import DashboardStorage


def load_bundle() -> None:
    """Fill the environment from the sealed bundle the agent wrote, when there is one.

    On a control node the agent hands logins over as a file, not as environment variables,
    because an environment variable is visible to `docker inspect` for the container's life.
    Anything already set explicitly wins, so running by hand is unchanged.
    """
    path = os.environ.get("ROBOT_BUNDLE_FILE", "")
    if not path:
        return
    with open(path, encoding="utf-8") as fh:
        for key, value in json.load(fh).items():
            os.environ.setdefault(str(key), str(value))


def env(name: str, required: bool = True) -> str:
    value = os.environ.get(name, "")
    if required and not value:
        sys.exit(f"Missing required environment variable {name}")
    return value


def _page(p):
    browser = p.chromium.launch(headless=os.environ.get("ROBOT_HEADED") != "1",
                                slow_mo=int(os.environ.get("ROBOT_SLOWMO_MS", "0") or 0))
    return browser, browser.new_context(accept_downloads=True).new_page()


def _diagnose(page, task: str) -> None:
    """On a failure, say where the browser was and keep a picture of it.

    The URL has its query string dropped (a sign-in return URL can carry state), and the
    screenshot is written to the download directory. It can show a half-filled form, so it
    stays on the machine and is never uploaded.
    """
    try:
        url = page.url.split("?", 1)[0]
        path = os.path.join(os.environ.get("ROBOT_DOWNLOAD_DIR", "/work"), f"{task}-failed.png")
        page.screenshot(path=path)
        print(f"Stopped at {url}. Screenshot: {path}", file=sys.stderr)
    except Exception:  # noqa: BLE001 — a diagnosis must never hide the real error
        pass


def _dashboard() -> DashboardStorage:
    """A client id and secret when the bundle carries them, else a SPIFFE JWT-SVID.

    The dashboard hands a control node's robot a per-job client, because the SVID the node holds
    is the agent's own identity and no OAuth client may be bound to it. The agent still sets
    DASHBOARD_SPIFFE_JWT_FILE, so the secret has to be checked first or the SVID would win.
    """
    url = env("DASHBOARD_URL")
    verify = os.environ.get("DASHBOARD_CA_BUNDLE") or True
    scope = os.environ.get("DASHBOARD_SCOPE", "")
    if os.environ.get("DASHBOARD_CLIENT_SECRET"):
        return DashboardStorage.from_client_credentials(
            url, env("DASHBOARD_CLIENT_ID"), env("DASHBOARD_CLIENT_SECRET"), verify, scope)
    svid_file = os.environ.get("DASHBOARD_SPIFFE_JWT_FILE", "")
    if svid_file:
        return DashboardStorage.from_spiffe_svid(
            url, svid_file, os.environ.get("DASHBOARD_CLIENT_ID", ""), verify, scope)
    return DashboardStorage.from_client_credentials(
        url, env("DASHBOARD_CLIENT_ID"), env("DASHBOARD_CLIENT_SECRET"), verify, scope)


def run_installer():
    # Fail on the cheap checks before driving a browser for ten minutes.
    storage = _dashboard()
    backend = storage.active_backend()
    print(f"Active storage backend: {backend['label']}")
    env_id = os.environ.get("POV_ENV_ID", "")
    key_file = "" if env_id else env("INSTALLER_KEY_FILE")
    with sync_playwright() as p:
        browser, page = _page(p)
        try:
            path, key = flows.fetch_resource_broker_installer(
                page, env("PRA_URL"), env("PS_URL"), env("PRA_USER"), env("PRA_PASSWORD"),
                env("PRA_TOTP_SECRET", required=False), env("ROBOT_DOWNLOAD_DIR"))
        finally:
            browser.close()
    name = storage.upload(path)
    print(f"Uploaded {name} to the active storage backend")
    if env_id:
        # Straight to the POV's config store; the key is never printed or written to disk.
        storage.stage_resource_broker(env_id, name, key)
        print(f"Staged {name} and the installer key on POV {env_id}")
    else:
        # Standalone: owner-only file, never printed.
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "w") as fh:
            fh.write(key)
        print(f"Installer key written to {key_file}")


def run_brokers():
    """Print the Resource Brokers Password Safe lists, one line each. Read-only."""
    with sync_playwright() as p:
        browser, page = _page(p)
        try:
            brokers = flows.list_resource_brokers(
                page, env("PRA_URL"), env("PRA_USER"), env("PRA_PASSWORD"),
                env("PRA_TOTP_SECRET", required=False))
        except BaseException:
            _diagnose(page, "brokers")
            raise
        finally:
            browser.close()
    print(f"Resource Brokers listed by Password Safe: {len(brokers)}")
    for b in brokers:
        newer = f", update to {b['update']} offered" if b["update"] and b["update"] != b["version"] else ""
        print(f"  {b['name']}  zone {b['zone']}  {b['address']}  v{b['version']}{newer}  | {b['status']}")


def run_integration():
    with sync_playwright() as p:
        browser, page = _page(p)
        try:
            group = env("PS_GROUP", required=False)
            if group:
                # Hands-off: the robot makes the Password Safe credentials itself.
                created = flows.integrate_pra_ps(
                    page, env("PRA_URL"), env("PRA_USER"), env("PRA_PASSWORD"),
                    env("PRA_TOTP_SECRET", required=False), env("PS_URL"), group,
                    env("PRA_PS_CONNECTION_NAME", required=False) or "Password Safe",
                    env("PRA_PS_DIRECT_CONNECTION_NAME", required=False),
                    [ip.strip() for ip in env("PRA_EGRESS_IPS", required=False).split(",")
                     if ip.strip()])
                print("Created: " + (", ".join(created) if created else "nothing, both already exist"))
            else:
                flows.create_pra_ps_integration(
                    page, env("PRA_URL"), env("PRA_USER"), env("PRA_PASSWORD"),
                    env("PRA_TOTP_SECRET", required=False),
                    env("PS_URL"), env("PRA_PS_CONNECTION_NAME", required=False) or "Password Safe",
                    # Trimmed: a pasted secret with a stray space is refused as "Invalid client secret".
                    client_id=env("PS_CLIENT_ID", required=False).strip(),
                    client_secret=env("PS_CLIENT_SECRET", required=False).strip(),
                    api_key=env("PS_API_KEY", required=False),
                    runas_user=env("PS_RUNAS_USER", required=False),
                    runas_password=env("PS_RUNAS_PASSWORD", required=False),
                    direct_api_key=env("PS_DIRECT_API_KEY", required=False).strip(),
                    direct_name=env("PRA_PS_DIRECT_CONNECTION_NAME", required=False))
        except BaseException:
            _diagnose(page, "integration")
            raise
        finally:
            browser.close()
    print("PRA <-> Password Safe integration done")


COMMANDS = {"installer": run_installer, "integration": run_integration, "brokers": run_brokers}

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit(f"usage: python -m robot [{'|'.join(COMMANDS)}]")
    load_bundle()
    os.makedirs(os.environ.get("ROBOT_DOWNLOAD_DIR", "/work"), exist_ok=True)
    COMMANDS[sys.argv[1]]()
