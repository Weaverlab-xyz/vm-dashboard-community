"""The two browser flows. Everything else is done through the PS / PRA / dashboard APIs.

Credentials come from the caller (env vars in __main__); nothing here logs a secret.
"""
import os
import re
from datetime import datetime

import pyotp

from .selectors import PRA, PS, need


def _pra_login(page, url, user, password, totp_secret=""):
    """Sign in to ONE PRA tenant, chosen by its hostname, as the shared Pathfinder account.

    https://<tenant-host>/login is the tenant's own page; Pathfinder is its default, and Log In
    hands off to login.beyondtrust.io (email, Next, [local account], password) and back. That
    is why the robot never touches a tenant switcher: the host IS the tenant.

    Only a local account works. If the email is federated the platform page shows a provider
    picker and no password field until "Continue with a local account" is chosen. An account
    with no local password fails at the password field, and the message says so rather than
    hanging.
    """
    base = url.rstrip("/")
    page.goto(f"{base}/login")
    # A browser that has used the tenant before lands on its own page and asks which method
    # to authenticate with; a fresh one is sent straight to the platform sign-in. Either way
    # the platform's email field is where this ends up, so wait for whichever came first.
    page.locator(f'{need(PRA, "tenant_auth_mech")}, {need(PRA, "login_user")}').first.wait_for(
        timeout=30_000)
    if page.locator(need(PRA, "tenant_auth_mech")).count():
        page.select_option(need(PRA, "tenant_auth_mech"), "oidc")
        page.click(need(PRA, "tenant_log_in"))
    page.fill(need(PRA, "login_user"), user)
    page.click(need(PRA, "login_next"))
    # Offered only to an email whose domain is federated; a plain local account goes
    # straight to the password, so its absence is normal.
    try:
        page.locator(need(PRA, "login_local_account")).click(timeout=5_000)
    except Exception:  # noqa: BLE001 — not offered
        pass
    try:
        page.fill(need(PRA, "login_password"), password, timeout=15_000)
    except Exception as exc:
        raise RuntimeError(
            "PRA offered no password field for this user. The account probably signs in "
            "through an identity provider; the robot needs a local account.") from exc
    page.click(need(PRA, "login_submit"))
    if totp_secret:
        page.fill(need(PRA, "login_totp"), pyotp.TOTP(totp_secret).now())
        page.keyboard.press("Enter")
    # Signed in means off the platform's sign-in page. It does NOT come back to the tenant's own
    # host: the admin UI is served from the app host (app.beyondtrust.io/pra/login/...), so the
    # URL says nothing about which tenant this session is in. Ask the tenant instead.
    page.wait_for_url(lambda u: "login.beyondtrust.io" not in u, timeout=30_000)
    page.wait_for_load_state("networkidle")
    return _confirm_tenant(page, base.split("://", 1)[-1].split("/", 1)[0])


def _confirm_tenant(page, host: str) -> str:
    """Refuse to go on unless this session is in the tenant whose hostname we were given.

    The Status page lists the site's Primary Hostname. A session that landed in another tenant
    (say, the account's last used one) would otherwise get the connection created there.
    """
    app = page.url.split("/login", 1)[0]
    page.goto(f"{app}/login/status")
    try:
        page.get_by_text(host, exact=True).first.wait_for(timeout=20_000)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"Signed in, but this session is not in the tenant {host}. Its Status page does not "
            f"show that hostname. Nothing was changed in PRA.") from exc
    return app


def fetch_resource_broker_installer(page, url, ps_url, user, password, totp_secret, download_dir):
    """Download the Resource Broker installer and read its install key from Password Safe.

    Both live on Configuration > Resource Zones. The robot signs in once through Pathfinder (the
    PRA tenant `url`; the session carries into Password Safe) and goes straight to that page.
    Returns (installer_path, installer_key). The key is returned, never logged.
    """
    app = _pra_login(page, url, user, password, totp_secret)
    _ps_goto(page, app, "/trident/configuration/resource-zones", need(PS, "installer_download"))
    with page.expect_download(timeout=10 * 60 * 1000) as dl:
        page.click(need(PS, "installer_download"))
    download = dl.value
    path = os.path.join(download_dir, download.suggested_filename)
    download.save_as(path)
    page.click(need(PS, "installer_show_key"))
    key_box = page.locator(need(PS, "installer_key"))
    key_box.wait_for(timeout=15_000)
    key = key_box.input_value().strip()
    page.click(need(PS, "installer_key_close"))
    if not key:
        raise RuntimeError("The Install Key dialog showed no key.")
    return path, key


def list_resource_brokers(page, url, user, password, totp_secret):
    """Read the Resource Brokers Password Safe lists on Configuration > Resource Zones > Brokers.

    Read-only: nothing is clicked except the tab. Returns one dict per broker: name, zone,
    address, version, update (the newest version offered, or ""), status (the console's own
    sentence for the broker's health). Password Safe's public API has no broker endpoint, so the
    console page is the only place this is shown.
    """
    app = _pra_login(page, url, user, password, totp_secret)
    _ps_goto(page, app, "/trident/configuration/resource-zones", need(PS, "installer_download"))
    page.click(need(PS, "brokers_tab"))
    page.locator(need(PS, "brokers_heading")).first.wait_for(timeout=15_000)
    rows = page.locator(need(PS, "brokers_row"))
    try:
        rows.first.wait_for(timeout=10_000)
    except Exception:  # noqa: BLE001 -- the heading rendered, so no rows means no brokers
        return []
    out = []
    for i in range(rows.count()):
        row = rows.nth(i)
        cells = [" ".join(c.inner_text().split()) for c in row.locator("td").all()]
        cells += [""] * (7 - len(cells))
        icon = row.locator(need(PS, "brokers_status_icon")).first
        status = (icon.get_attribute("title") if icon.count() else "") or cells[6]
        update = cells[4].replace("(Release Notes)", "").replace("link clickable", "").strip()
        out.append({"name": cells[0], "zone": cells[1], "address": cells[2],
                    "version": cells[3], "update": update, "status": status})
    return out


def _origin(app: str) -> str:
    """https://app.beyondtrust.io from https://app.beyondtrust.io/pra."""
    scheme, rest = app.split("://", 1)
    return f"{scheme}://{rest.split('/', 1)[0]}"


def _fill_shadow(page, client_id, client_secret, api_key="", runas_user="", runas_password=""):
    _pick(page, need(PRA, "access_shadow"))
    if client_id and client_secret:
        _pick(page, need(PRA, "auth_app_user"))
        page.fill(need(PRA, "field_client_id"), client_id)
        page.fill(need(PRA, "field_client_secret"), client_secret)
    else:
        _pick(page, need(PRA, "auth_api_key"))
        page.fill(need(PRA, "field_api_key_shadow"), api_key)
        page.fill(need(PRA, "field_impersonate_user"), runas_user)
        page.fill(need(PRA, "field_impersonate_password"), runas_password)


def _fill_direct(page, api_key):
    _pick(page, need(PRA, "access_direct"))
    page.fill(need(PRA, "field_api_key_direct"), api_key)


def create_pra_ps_integration(page, url, user, password, totp_secret,
                              ps_url, name="Password Safe",
                              client_id="", client_secret="",
                              api_key="", runas_user="", runas_password="",
                              direct_api_key="", direct_name=""):
    """Log into PRA and create the Password Safe connections (Vault > Connections), from
    credentials the caller already holds. See integrate_pra_ps() for the hands-off version.

    Up to two connections to the same Password Safe host:
      * Shadow Access (`name`): lets vendors reach Password Safe-managed credentials. With a
        client id and secret it picks "Application User" (the OAuth client of a Password Safe
        Application User); otherwise "API Key", which PRA ties to an impersonating user and
        that user's password.
      * Direct User Access (`direct_name`, default "<name> (Direct)"): internal users sign in
        with their own credentials stored in Password Safe. It takes an API key, from an
        API Key Policy registration, and nothing else.
    Each is skipped when a connection of that name already exists (and is checked enabled).
    """
    shadow = bool(client_id and client_secret) or bool(api_key and runas_user and runas_password)
    if not shadow and not direct_api_key:
        raise RuntimeError(
            "Need a client id and secret (or an API key with the impersonating user's name "
            "and password) for Shadow Access, and/or an API key for Direct User Access. "
            "Nothing was changed in PRA.")
    app = _pra_login(page, url, user, password, totp_secret)
    # The field is labelled "Password Safe Host": give it a hostname, not a URL.
    ps_host = ps_url.split("://", 1)[-1].split("/", 1)[0]
    if shadow:
        _ensure_connection(page, app, name, ps_host, lambda: _fill_shadow(
            page, client_id, client_secret, api_key, runas_user, runas_password))
    if direct_api_key:
        _ensure_connection(page, app, direct_name or f"{name} (Direct)", ps_host,
                           lambda: _fill_direct(page, direct_api_key))


def _pick(page, radio: str) -> None:
    """Choose a PRA radio. PRA's radios are PrimeNG widgets: the real <input> is a 0x0 hidden
    node, so page.check() waits forever on "element is not visible" (the preselected ones only
    pass because check() returns early when already on). Click the visible wrapper."""
    page.locator("div.p-radiobutton").filter(has=page.locator(radio)).click()
    if not page.locator(radio).is_checked():
        raise RuntimeError(f"PRA did not select the option {radio}.")


def _connections_page(page, app):
    # Straight to the page, not through the menu: at the default window size the side menu is
    # collapsed behind a hamburger and its links are not clickable. `app` was read from the
    # live URL, so a site's own path prefix (/pra) is not guessed.
    page.goto(f"{app}/login/vault_password_safe_connection")


def _create_connection(page, app, name, ps_host, fill) -> None:
    """Add one connection and wait for it to appear in the list. Does NOT check it is enabled."""
    _connections_page(page, app)
    page.click(need(PRA, "add_connection"))
    page.fill(need(PRA, "field_name"), name)
    page.fill(need(PRA, "field_ps_host"), ps_host)
    fill()
    page.click(need(PRA, "save"))
    # A saved connection returns to the list with the new name in it. A validation error
    # leaves the form (and its Save button) on screen, so wait on the row, not on the click.
    page.get_by_role("cell", name=name, exact=True).wait_for(timeout=30_000)


def _ensure_connection(page, app, name, ps_host, fill):
    """Create one connection unless a connection of this name is already listed."""
    _connections_page(page, app)
    existing = _connection_row(page, name)
    if existing is not None:
        _require_enabled(existing, name)
        return
    _create_connection(page, app, name, ps_host, fill)
    # A row is not a working connection. PRA tests the connection as it saves and switches it
    # off when it cannot reach Password Safe (observed: Disabled = Yes, "Connection to host
    # failed"), so a green save with a disabled row is a failure.
    row = _connection_row(page, name)
    if row is None:
        raise RuntimeError(f"PRA saved the connection {name!r} but it is not in the list.")
    _require_enabled(row, name)


def _delete_connection(page, app, name) -> None:
    _connections_page(page, app)
    row = _connection_row(page, name)
    if row is None:
        return
    row.locator('button[id^="connection-delete-"]').click()
    page.locator(".p-dialog").get_by_role("button", name="Yes").click()
    page.get_by_role("cell", name=name, exact=True).wait_for(state="detached", timeout=30_000)


def _connection_row(page, name: str):
    """The Vault > Connections row whose Name cell is exactly `name`, or None."""
    page.wait_for_load_state("networkidle")
    row = page.get_by_role("row").filter(
        has=page.get_by_role("cell", name=name, exact=True))
    return row.first if row.count() else None


def _is_disabled(row) -> bool:
    # Columns: Name, Hostname, Disabled, Authentication Mode, ... so the third cell is Yes/No.
    return row.get_by_role("cell").nth(2).inner_text().strip().lower() != "no"


def _require_enabled(row, name: str) -> None:
    """Yes means PRA could not reach Password Safe and turned the connection off."""
    if _is_disabled(row):
        raise RuntimeError(
            f"PRA has the connection {name!r} but it is DISABLED, which means PRA could not "
            f"connect to Password Safe. Check the API registration's IP rules allow ALL of "
            f"PRA's addresses (it calls from more than one) and that the credentials are "
            f"right, then enable it in Vault > Connections or delete it and run again.")


# ---- Password Safe side: the robot makes its own credentials -----------------------------------
# Named for what made them, so a presenter can tell them from hand-made ones and the robot can
# find them again. The Application User carries the registration's name.
PS_APP_NAME = "playwright-app"   # API Access Policy registration + its Application User
PS_KEY_NAME = "playwright-key"   # API Key Policy registration (Direct User Access)
# RFC 5737 documentation address: a registration needs one IP rule to be active, and this one
# is never anybody's real address, so it admits nobody until PRA's real addresses are learned.
_PLACEHOLDER_IP = "192.0.2.1"
_AUDIT_GRID = "/grid?definition=616A776B-72CA-4549-AD16-258ECCCFF960"   # Configuration > User Audits
_MAX_LEARNED_IPS = 4


def _ps_goto(page, app, path: str, ready: str) -> None:
    """Open a Password Safe console page and wait for a control that proves it rendered. A deep
    link into a session that has never been in Password Safe can render blank."""
    page.goto(f"{_origin(app)}/password-safe/webconsole{path}")
    try:
        page.locator(ready).first.wait_for(timeout=30_000)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"Password Safe did not render {path}. Open Password Safe once in this account "
            f"(Pathfinder Home > Password Safe) and run again. Nothing was changed there."
        ) from exc


def _add_ips(page, ips) -> None:
    present = page.inner_text("body")
    for ip in ips:
        if ip in present:
            continue
        # The panel is slow to open on an existing registration; click again if it did not.
        for _ in range(3):
            page.click(need(PS, "reg_add_rule"))
            try:
                page.locator(need(PS, "rule_ip")).wait_for(timeout=5_000)
                break
            except Exception:  # noqa: BLE001
                continue
        page.fill(need(PS, "rule_ip"), ip)
        page.click(need(PS, "rule_create"))
        page.locator(need(PS, "rule_ip")).wait_for(state="detached", timeout=15_000)


def _ensure_registration(page, app, name: str, kind: str, ips) -> None:
    """Create the API registration `name` (kind "app" = API Access Policy, "key" = API Key
    Policy) if it is missing, and make sure it admits every address in `ips`."""
    ips = list(ips) or [_PLACEHOLDER_IP]
    _ps_goto(page, app, "/app/configuration/api-registration", need(PS, "reg_create"))
    # The list loads after the page does. Counting early reads "no such registration" and the
    # robot would try to create a duplicate, so wait for entries (a tenant always has the one
    # the dashboard made, but tolerate an empty list) and let the rest of them arrive.
    try:
        page.locator(need(PS, "reg_item")).first.wait_for(timeout=10_000)
        page.wait_for_timeout(1_500)
    except Exception:  # noqa: BLE001
        pass
    item = page.locator(need(PS, "reg_item")).filter(has_text=name)
    if item.count():
        item.first.click()
        page.locator(need(PS, "reg_update")).wait_for(timeout=15_000)
        _add_ips(page, ips)
        page.click(need(PS, "reg_update"))
        page.get_by_text("has been updated").first.wait_for(timeout=15_000)
        return
    page.click(need(PS, "reg_create"))
    if kind == "key":
        page.click(need(PS, "reg_menu_key"))
    else:
        page.click(need(PS, "reg_menu_access"))
    page.fill(need(PS, "reg_name"), name)
    _add_ips(page, ips)
    page.click(need(PS, "reg_submit"))
    page.get_by_text("has been created").first.wait_for(timeout=15_000)
    print(f"Created Password Safe API registration {name}")


def _user_row(page, name: str):
    row = page.locator(need(PS, "grid_row")).filter(has=page.get_by_text(name, exact=True))
    return row.first if row.count() else None


def _create_app_user(page, app, name: str, group: str):
    """Make sure the Application User `name` exists on the registration of the same name and is
    in `group`, and return (client_id, client_secret). A secret is only readable while it is
    being set, so a new user's is read off the create form, and an existing user's (a re-run)
    is recycled and read the same way. It is never printed or stored."""
    _ps_goto(page, app, "/app/configuration/user-management?grid=users", need(PS, "user_new"))
    page.locator(need(PS, "grid_row")).first.wait_for(timeout=15_000)
    existing = _user_row(page, name)
    if existing is not None:
        existing.locator(need(PS, "row_menu")).click()
        page.click(need(PS, "user_menu_edit"))
        page.click(need(PS, "user_recycle"))
        page.click(need(PS, "user_recycle_confirm"))
    else:
        page.click(need(PS, "user_new"))
        page.click(need(PS, "user_menu_app"))
        page.fill(need(PS, "user_name"), name)
        page.click(need(PS, "user_policy"))
        page.locator(need(PS, "reg_item")).filter(has_text=name).first.click()
    page.click(need(PS, "user_reveal"))
    client_id = page.input_value(need(PS, "user_client_id")).strip()
    client_secret = page.input_value(need(PS, "user_secret")).strip()
    if not client_id or not client_secret:
        raise RuntimeError("The Application User form showed no client id or secret.")
    if existing is not None:
        page.click(need(PS, "user_update"))
        page.locator(need(PS, "user_update")).wait_for(state="detached", timeout=15_000)
        # Back to the user's own page, where the group is handled.
        _ps_goto(page, app, "/app/configuration/user-management?grid=users", need(PS, "user_new"))
        page.locator(need(PS, "grid_row")).first.wait_for(timeout=15_000)
        _user_row(page, name).locator(need(PS, "row_menu")).click()
        page.click(need(PS, "user_menu_view"))
        page.wait_for_url(re.compile(r"/user\?id=\d+"), timeout=20_000)
    else:
        page.click(need(PS, "user_submit"))
        try:
            page.wait_for_url(re.compile(r"/user\?id=\d+"), timeout=20_000)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                f"Password Safe did not create the Application User {name!r}.") from exc
    _assign_group(page, group)
    return client_id, client_secret


def _assign_group(page, group: str) -> None:
    """On the user's Groups tab: the group is what grants authorization, not the user."""
    # Land on the Groups tab whichever way we got here: a new user's page opens on it, but "View
    # User Details" opens on Details, where the "Show" dropdown does not exist.
    user_id = re.search(r"[?&]id=(\d+)", page.url).group(1)
    page.goto(page.url.split("?", 1)[0] + f"?id={user_id}&tab=groups")
    # A new user has no groups, so the grid is empty and has no row to wait for: wait on the
    # "Show" dropdown, which is there either way.
    page.locator(need(PS, "group_show")).wait_for(timeout=20_000)
    page.wait_for_timeout(1_500)
    if page.locator(need(PS, "grid_row")).filter(has=page.get_by_text(group, exact=True)).count():
        return   # the default view lists assigned groups only: already a member
    page.click(need(PS, "group_show"))
    page.get_by_role("option", name="All Groups").click()
    row = page.locator(need(PS, "grid_row")).filter(
        has=page.get_by_text(group, exact=True))
    try:
        row.first.wait_for(timeout=15_000)
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"Password Safe has no group named {group!r}. The group is named after the "
            f"tenant; create it (or fix PS_GROUP) and add the user to it by hand.") from exc
    row.first.locator(need(PS, "row_menu")).click()
    page.click(need(PS, "row_assign_group"))
    page.get_by_text("successfully assigned").first.wait_for(timeout=15_000)


def _read_key(page, app, name: str) -> str:
    _ps_goto(page, app, "/app/configuration/api-registration", need(PS, "reg_create"))
    page.locator(need(PS, "reg_item")).filter(has_text=name).first.click()
    page.click(need(PS, "reg_show_key"))
    key = page.input_value(need(PS, "reg_key_text")).strip()
    if not key:
        raise RuntimeError(f"Password Safe showed no key for the registration {name!r}.")
    return key


def provision_ps_credentials(page, app, group: str, ips, want_app: bool, want_key: bool) -> dict:
    """Make the credentials the PRA connections need. Returns a dict with client_id,
    client_secret and/or api_key; nothing is printed."""
    out = {}
    if want_app:
        _ensure_registration(page, app, PS_APP_NAME, "app", ips)
        out["client_id"], out["client_secret"] = _create_app_user(page, app, PS_APP_NAME, group)
        print(f"Created Password Safe Application User {PS_APP_NAME} in group {group}")
    if want_key:
        _ensure_registration(page, app, PS_KEY_NAME, "key", ips)
        out["api_key"] = _read_key(page, app, PS_KEY_NAME)
    return out


def learn_rejected_ips(page, app, since: datetime) -> list:
    """PRA's egress addresses, learned from Password Safe's User Audits: a call from an address
    the registration does not admit is logged under an "Authentication Rule" section with that
    address. Only rows newer than `since` count, so what the robot just provoked is what it
    reads, and no more than _MAX_LEARNED_IPS are accepted. An address on an allow-list is a
    grant of access; the robot prints each one it adds."""
    _ps_goto(page, app, _AUDIT_GRID, need(PS, "grid_row"))
    page.wait_for_timeout(2_000)
    found = []
    for text in page.locator(need(PS, "grid_row")).all_inner_texts():
        if "Authentication Rule" not in text:
            continue
        when = re.search(r"[A-Z][a-z]{2} \d{2}, \d{4}, \d{1,2}:\d{2} [AP]M", text)
        ip = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text)
        if not (when and ip):
            continue
        stamp = datetime.strptime(when.group(0), "%b %d, %Y, %I:%M %p")
        if stamp >= since.replace(second=0, microsecond=0) and ip.group(0) not in found:
            found.append(ip.group(0))
    if len(found) > _MAX_LEARNED_IPS:
        raise RuntimeError(
            f"Password Safe logged {len(found)} rejected addresses during the attempt "
            f"({', '.join(found)}); the robot will not allow-list that many. Add PRA's "
            f"addresses by hand.")
    return found


def _after_connections(page, app: str, group: str) -> None:
    """What makes the connections USEFUL, run whether or not they were just created.

    The group's role is required: its absence is the failure where PRA's connections are enabled
    and list nothing. It stops the run if it cannot be set. The discovery import is best-effort
    and never fails the integration: its screens are the least certain part, and a connection
    that exists is worth keeping. Both are safe to repeat, so re-running Create integration after
    the wire-up is how newly vaulted accounts are imported."""
    ensure_requestor_role(page, app, group)
    try:
        discover_and_import(page, app)
    except Exception as exc:  # noqa: BLE001
        print(f"PRA discovery import did not complete ({type(exc).__name__}: {exc}). The "
              f"integration is in place; run Vault > Discovery by hand, or run this again.")


def integrate_pra_ps(page, url, user, password, totp_secret, ps_url, group,
                     name="Password Safe", direct_name="", ips=()):
    """The whole integration with nothing pasted in: Shadow Access + Direct User Access.

    A connection PRA already lists (and shows enabled) is left alone, and nothing is made in
    Password Safe for it. For the rest the robot makes the Password Safe credentials itself
    (provision_ps_credentials), creates the connections, and if PRA disables one because
    Password Safe refused its address, reads that address from User Audits, admits it on both
    registrations and tries again.
    """
    app = _pra_login(page, url, user, password, totp_secret)
    ps_host = ps_url.split("://", 1)[-1].split("/", 1)[0]
    direct_name = direct_name or f"{name} (Direct)"
    _connections_page(page, app)
    todo = []
    for conn in (name, direct_name):
        row = _connection_row(page, conn)
        if row is None:
            todo.append(conn)
        elif _is_disabled(row):
            # A leftover of an earlier attempt that PRA switched off (typically because Password
            # Safe refused one of its addresses). Redo it; the credentials are made again.
            _delete_connection(page, app, conn)
            todo.append(conn)
    if not todo:
        _after_connections(page, app, group)
        return []
    ips = list(ips)
    creds = provision_ps_credentials(page, app, group, ips, name in todo, direct_name in todo)
    for attempt in range(_MAX_LEARNED_IPS + 1):
        started = datetime.now()
        for conn in todo:
            if conn == name:
                _create_connection(page, app, conn, ps_host, lambda: _fill_shadow(
                    page, creds["client_id"], creds["client_secret"]))
            else:
                _create_connection(page, app, conn, ps_host, lambda: _fill_direct(
                    page, creds["api_key"]))
        _connections_page(page, app)
        bad = [c for c in todo if _is_disabled(_connection_row(page, c))]
        if not bad:
            _after_connections(page, app, group)
            return todo
        if attempt == _MAX_LEARNED_IPS:
            break
        learned = learn_rejected_ips(page, app, started)
        new = [ip for ip in learned if ip not in ips]
        if new:
            print(f"Password Safe refused PRA's address(es) {', '.join(new)}; admitting them")
            ips += new
            _ensure_registration(page, app, PS_APP_NAME, "app", ips)
            _ensure_registration(page, app, PS_KEY_NAME, "key", ips)
        elif learned:
            # Refused although already admitted: a rule edit takes a while to reach the API
            # (observed: still refused a minute after the edit). Give it time, then try again.
            print(f"Password Safe still refuses {', '.join(learned)} though it is admitted; "
                  f"waiting for the rule to take effect")
            page.wait_for_timeout(90_000)
        else:
            break
        for conn in bad:
            _delete_connection(page, app, conn)
        todo = bad
    raise RuntimeError(
        f"PRA disabled {', '.join(bad)} and no further address could be learned from Password "
        f"Safe's User Audits. Look at the audit rows from the last few minutes.")


# ---------------------------------------------------------------------------------------------
# What PRA needs from the Password Safe group before it can see anything, and the discovery that
# turns what it sees into Vault accounts.
# ---------------------------------------------------------------------------------------------

# The Smart Group the integration's group must be a Requestor on. Without it PRA's connection
# authenticates and lists NOTHING: the Application User is authorised through its group, and a
# group with no role on any managed account has no accounts to offer. Found 2026-12-14 on a live
# POV: the connections were enabled and PRA showed no Password Safe accounts until this was added
# by hand.
INTEGRATION_SMART_GROUP = "All Managed Accounts"
INTEGRATION_ROLE = "Requestor"
INTEGRATION_ACCESS_POLICY = "Default Auto-Approve Access Policy"


def _open_group(page, app: str, group: str) -> None:
    _ps_goto(page, app, "/app/configuration/user-management?grid=groups", need(PS, "group_new"))
    page.locator(need(PS, "grid_row")).first.wait_for(timeout=15_000)
    row = _group_row(page, group)
    if row is None:
        raise RuntimeError(
            f"Password Safe has no group named {group!r}, so it cannot be given a role on "
            f"{INTEGRATION_SMART_GROUP}. The group is named after the tenant; create it (or fix "
            f"PS_GROUP).")
    row.click()
    page.wait_for_url(re.compile(r"/group\?id=\d+"), timeout=20_000)


def ensure_requestor_role(page, app: str, group: str) -> bool:
    """Give the Password Safe group `group` read access to All Managed Accounts and the Requestor
    role on it, under the Default Auto-Approve Access Policy. Returns True when it changed
    something, False when the role was already there. Idempotent: it reads the panel first."""
    _open_group(page, app, group)
    page.click(need(PS, "group_tab_smart_groups"))
    page.locator(need(PS, "smart_show")).wait_for(timeout=20_000)
    page.wait_for_timeout(1_500)

    def row():
        return page.locator(need(PS, "grid_row")).filter(has_text=INTEGRATION_SMART_GROUP)

    changed = False
    if not row().count():
        # The default view lists the Smart Groups the group already has; widen it, then grant.
        page.click(need(PS, "smart_show"))
        page.get_by_role("option", name="All Smart Groups").click()
        try:
            row().first.wait_for(timeout=15_000)
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                f"Password Safe lists no Smart Group named {INTEGRATION_SMART_GROUP!r} for "
                f"{group!r}.") from exc
        row().first.locator(need(PS, "row_menu")).click()
        page.click(need(PS, "smart_assign_read"))
        page.wait_for_timeout(1_500)
        changed = True

    row().first.locator(need(PS, "row_menu")).click()
    page.click(need(PS, "smart_roles_menu"))
    box = page.get_by_role("checkbox", name=INTEGRATION_ROLE, exact=True)
    box.wait_for(timeout=15_000)
    if box.is_checked():
        return changed
    box.check()
    page.get_by_text(INTEGRATION_ACCESS_POLICY).first.wait_for(timeout=10_000)
    page.click(need(PS, "roles_save"))
    page.get_by_text(re.compile(r"(saved|updated|successfully)", re.I)).first.wait_for(
        timeout=15_000)
    print(f"Gave Password Safe group {group} the {INTEGRATION_ROLE} role on "
          f"{INTEGRATION_SMART_GROUP}")
    return True


def discover_and_import(page, app: str) -> dict:
    """Run a PRA Vault discovery and import every Password Safe item it finds. Returns
    {"managed_systems": n, "local_accounts": n} counting what was selected for import.

    Starting the job and the page after Import Selected were never seen by the author, so those
    two steps match buttons by their words and stop with a screenshot when none fits. An empty
    result ("No new items are available for import") is a success: everything is already in."""
    page.goto(f"{app}/login/vault_password_safe_connection")
    page.locator(need(PRA, "vault_discovery_tab")).first.click()
    page.wait_for_load_state("networkidle")
    start = page.get_by_role("button", name=re.compile(r"^(Run|Start|Add|New|Create)", re.I))
    if start.count():
        start.first.click()
        confirm = page.get_by_role("button", name=re.compile(r"^(Run|Start|Save|OK|Create)", re.I))
        if confirm.count():
            confirm.last.click()
    # A job takes a while, then its results page offers the import.
    results = page.get_by_text("Discovery Results").first
    results.wait_for(timeout=300_000)
    if page.get_by_text("No new items are available for import").count():
        print("PRA discovery found nothing new to import")
        return {"managed_systems": 0, "local_accounts": 0}
    counts = {}
    for key, tab in (("managed_systems", "Managed Systems"), ("local_accounts", "Local Accounts")):
        page.get_by_role("tab", name=re.compile(rf"^{tab}", re.I)).click()
        page.wait_for_timeout(1_000)
        header = page.locator(need(PRA, "discovery_select_all")).first
        if not header.count():
            counts[key] = 0
            continue
        header.check()
        found = re.search(r"(\d+) available for import", page.inner_text("body"))
        counts[key] = int(found.group(1)) if found else 0
    page.click(need(PRA, "discovery_import"))
    # Managed Systems go through a settings page before they are imported.
    finish = page.get_by_role("button", name=re.compile(r"^(Import|Save|Finish|Done)", re.I))
    try:
        finish.last.wait_for(timeout=10_000)
        finish.last.click()
    except Exception:  # noqa: BLE001 - nothing to configure
        pass
    page.wait_for_load_state("networkidle")
    print(f"PRA discovery imported {counts['managed_systems']} managed system(s) and "
          f"{counts['local_accounts']} local account(s)")
    return counts


# ---------------------------------------------------------------------------------------------
# Tenant onboarding: what an SE otherwise builds by hand in two consoles before a customer's
# Password Safe and PRA can be registered on the POV Tenants tab. The tenant robot's one job.
# ---------------------------------------------------------------------------------------------

# The features the tenant's group is given at Full control. Read off the group's Features tab
# on a tenant built by hand, where several names are cut off by the grid; the cut-off ones are
# written out in full here and matched as substrings, so a name that differs only after the cut
# still matches. A feature the console does not list stops the run and is named.
TENANT_GROUP_FEATURES = (
    "Asset Management",
    "Password Safe Account Management",
    "Password Safe Configuration Management",
    "Password Safe Domain Management",
    "Password Safe Policy Management",
    "Password Safe Role Management",
    "Password Safe System Management",
    "Smart Rule Management - Asset",
    "Smart Rule Management - Managed Account",
    "Smart Rule Management - Managed System",
    "User Accounts Management",
)

# A registration admitting more addresses than this is not one anyone typed. Refused rather
# than clicked through: every address is a grant of API access to the tenant.
MAX_TENANT_IPS = 10


def _ensure_pra_api_account(page, app: str, name: str) -> dict:
    """Make the PRA API account `name` (Command API Full Access, Configuration API with Manage
    Vault Accounts) and return {client_id, client_secret}.

    A new account's form already shows a generated id and secret, read before saving. An existing
    account is reused: its permissions are set again and a new secret is generated, because a
    secret is only readable when it is made (so a re-run replaces an earlier run's secret).
    """
    page.goto(f"{app}/login/api_account")
    page.locator(need(PRA, "api_add")).wait_for(timeout=20_000)
    page.locator(need(PRA, "api_row")).first.wait_for(timeout=20_000)
    row = page.locator(need(PRA, "api_row")).filter(has_text=name)
    # Exact match: "proof" must not open "proofofvalue-1".
    row = next((row.nth(i) for i in range(row.count())
                if row.nth(i).locator("td").first.inner_text().strip() == name), None)
    if row is not None:
        row.locator(need(PRA, "api_row_edit")).click()
        page.locator(need(PRA, "api_save")).wait_for(timeout=20_000)
        page.click(need(PRA, "api_new_secret"))
        page.wait_for_timeout(1_500)
    else:
        page.click(need(PRA, "api_add"))
        page.locator(need(PRA, "api_name")).wait_for(timeout=20_000)
        page.fill(need(PRA, "api_name"), name)
    page.locator(need(PRA, "api_command_full")).check()
    page.locator(need(PRA, "api_config_allow")).check()
    page.locator(need(PRA, "api_config_vault")).check()
    client_id = page.input_value(need(PRA, "api_client_id")).strip()
    secret = page.input_value(need(PRA, "api_secret_text")).strip()
    if not client_id or not secret:
        raise RuntimeError(f"PRA showed no OAuth client id or secret for the API account {name!r}.")
    page.click(need(PRA, "api_save"))
    page.wait_for_url(lambda u: not u.rstrip("/").endswith(("/create", "/edit")), timeout=20_000)
    return {"client_id": client_id, "client_secret": secret}


def _group_row(page, name: str):
    row = page.locator(need(PS, "grid_row")).filter(has=page.get_by_text(name, exact=True))
    return row.first if row.count() else None


def _ensure_ps_group(page, app: str, name: str) -> None:
    """Make the Password Safe group `name` and give it every feature in TENANT_GROUP_FEATURES at
    Full control. A group that exists is reused; a feature already at Full control is left."""
    _ps_goto(page, app, "/app/configuration/user-management?grid=groups", need(PS, "group_new"))
    page.locator(need(PS, "grid_row")).first.wait_for(timeout=15_000)
    existing = _group_row(page, name)
    if existing is not None:
        existing.click()
    else:
        page.click(need(PS, "group_new"))
        page.click(need(PS, "group_menu_new"))
        page.fill(need(PS, "group_name"), name)
        page.click(need(PS, "group_submit"))
    page.wait_for_url(re.compile(r"/group\?id=\d+"), timeout=20_000)
    page.click(need(PS, "group_tab_features"))
    page.locator(need(PS, "feature_show")).wait_for(timeout=20_000)
    page.click(need(PS, "feature_show"))
    page.get_by_role("option", name="All Features").click()
    page.wait_for_timeout(1_500)
    for feature in TENANT_GROUP_FEATURES:
        row = page.locator(need(PS, "grid_row")).filter(has_text=feature)
        if not row.count():
            raise RuntimeError(
                f"Password Safe lists no feature matching {feature!r} for the group {name!r}. "
                f"Nothing past this feature was changed.")
        row = row.first
        if "Full control" in row.inner_text():
            continue
        row.locator(need(PS, "row_menu")).click()
        page.click(need(PS, "feature_assign"))   # applies at once; no dialog follows
        page.wait_for_timeout(1_000)


def onboard_tenant(page, pra_url, user, password, totp_secret, name, ips) -> dict:
    """Everything a tenant's registration needs, made in the tenant's own consoles.

    Returns {"pra": {client_id, client_secret}, "ps": {client_id, client_secret}}. Nothing is
    printed. Both Password Safe items are named `name`, as the hand-built tenants are: the group,
    the API Access Policy registration and the Application User.
    """
    ips = [ip for ip in ips if ip]
    if not ips:
        raise RuntimeError("No address was given for the Password Safe registration to admit.")
    if len(ips) > MAX_TENANT_IPS:
        raise RuntimeError(
            f"{len(ips)} addresses were given for the Password Safe registration to admit; the "
            f"robot will not admit more than {MAX_TENANT_IPS}.")
    app = _pra_login(page, pra_url, user, password, totp_secret)
    pra = _ensure_pra_api_account(page, app, name)
    print(f"PRA API account {name} is ready")
    _ensure_ps_group(page, app, name)
    print(f"Password Safe group {name} is ready")
    _ensure_registration(page, app, name, "app", ips)
    client_id, client_secret = _create_app_user(page, app, name, name)
    print(f"Password Safe Application User {name} is ready")
    ensure_requestor_role(page, app, name)
    return {"pra": pra, "ps": {"client_id": client_id, "client_secret": client_secret}}
