"""The tenant robot: onboard one customer tenant, then exit.

  python -m robot.tenant

Launched by the dashboard as a one-shot container and deleted when it exits. It does the console
work an SE otherwise does by hand (a PRA API account; a Password Safe group, API registration
and Application User) and hands the two credentials back to the dashboard in ONE request to a
single-use URL. It holds no dashboard login, uploads nothing and touches no POV.

Everything arrives as environment variables, none of which is printed. A credential is never
written to stdout: the dashboard reads this container's log into the job.
"""
import os
import sys

import requests
from playwright.sync_api import sync_playwright

from . import flows


def env(name: str, required: bool = True) -> str:
    value = os.environ.get(name, "")
    if required and not value:
        sys.exit(f"Missing required environment variable {name}")
    return value


def _diagnose(page) -> None:
    """Say where the browser was. The query string is dropped (a sign-in return URL can carry
    state) and no screenshot is kept: this container is deleted when it exits."""
    try:
        print(f"Stopped at {page.url.split('?', 1)[0]}", file=sys.stderr)
    except Exception:  # noqa: BLE001 -- a diagnosis must never hide the real error
        pass


def post_result(url: str, token: str, result: dict) -> None:
    """Hand the credentials to the dashboard. The reply is a short sentence the dashboard wrote;
    it never contains a credential, so it is safe to print."""
    verify = os.environ.get("DASHBOARD_CA_BUNDLE") or True
    resp = requests.post(url, json={"token": token, **result}, timeout=60, verify=verify)
    try:
        detail = str(resp.json().get("detail") or "")
    except ValueError:
        detail = ""
    if resp.status_code != 200:
        sys.exit(f"The dashboard refused the result ({resp.status_code}): {detail[:400]}")
    print(detail or "The dashboard registered the tenant.")


def main() -> None:
    name = env("TENANT_NAME")
    ips = [ip.strip() for ip in env("ADMIT_IPS").split(",") if ip.strip()]
    result_url, token = env("RESULT_URL"), env("RESULT_TOKEN")
    with sync_playwright() as p:
        # ACI gives a container a small /dev/shm and no way to enlarge it.
        browser = p.chromium.launch(headless=True, args=["--disable-dev-shm-usage"])
        page = browser.new_context().new_page()
        try:
            result = flows.onboard_tenant(
                page, env("PRA_URL"), env("PRA_USER"), env("PRA_PASSWORD"),
                env("PRA_TOTP_SECRET", required=False), name, ips)
        except BaseException:
            _diagnose(page)
            raise
        finally:
            browser.close()
    post_result(result_url, token, result)


if __name__ == "__main__":
    main()
