"""Every UI locator the flows use, in one place.

All values start as TODO. Record each flow once by hand with
`playwright codegen <url>` (see README.md) and paste the selectors here. A flow that hits
a TODO stops with the name of the locator, instead of clicking at random.
"""

TODO = "TODO"

PS = {
    # Configuration > Privileged Access Management Agents > Resource Zones, recorded 2026-12-10.
    # No sign-in keys: the robot signs in once through Pathfinder (the PRA flow) and the session
    # carries into Password Safe. Control ids on this page are GUIDs, so match by text.
    "installer_download": 'button:has-text("Download Installer")',   # starts the download
    "installer_show_key": 'button:has-text("Show Install Key")',     # opens the Install Key dialog
    "installer_key":     'sh-modal input[title="Install Key"]',      # read-only input; value is the key
    "installer_key_close": 'sh-modal button:has-text("Close")',
    # The Brokers tab of the same page, recorded 2026-12-11. One tr.grid__row per broker; the cells
    # are, in order: DNS name, zone, IP, version, update available, (a link icon), status.
    "brokers_tab":       '[role="tab"]:has-text("Brokers")',
    "brokers_heading":   'text=Resource Brokers in this environment',   # proves the tab rendered
    "brokers_row":       'tr.grid__row',
    "brokers_status_icon": 'sh-icon[title]',    # its title is the status sentence
    # Password Safe web console, recorded 2026-12-09 on a live tenant. Angular app: deep links to
    # /password-safe/webconsole/app/... work once the session has been in Password Safe.
    # Configuration > API Registrations
    "reg_create":        'button:has-text("Create API Registration")',
    "reg_menu_key":      'li[role="menuitem"][aria-label="API Key Policy"]',
    "reg_menu_access":   'li[role="menuitem"][aria-label="API Access Policy"]',
    "reg_item":          'li[role="option"]',          # list entry; also the policy picker's options
    "reg_name":          'input[name="apiName"]',
    "reg_add_rule":      'button:has-text("Add Authentication Rule")',
    "rule_ip":           'input[name="ipAddress.ipAddress"]',
    "rule_create":       'button:has-text("Create Rule")',
    "reg_submit":        'button:has-text("Create Registration")',
    "reg_update":        'button:has-text("Update Registration")',
    "reg_show_key":      'button[aria-label="Show Key"]',
    "reg_key_text":      'textarea[name="apiKeyField"]',
    # Configuration > User Management > Users > Create New User > Add an Application User
    "user_new":          'button:has-text("Create New User")',
    "user_menu_app":     'li[role="menuitem"][aria-label="Add an Application User..."]',
    "user_name":         'input[name="usernameTextbox"]',
    "user_policy":       'input[name="accessPolicyPicker"]',
    "user_client_id":    'input[name="OAuthClientId"]',
    "user_reveal":       'button[aria-label="Reveal"]',
    "user_secret":       'input[name="oauthClientSecretTextBox"]',
    "user_submit":       'button:has-text("Create User")',
    # An existing Application User: row menu > Edit User Details, Recycle (a confirm dialog
    # whose button also says Recycle), then the same Reveal as on the create form.
    "user_menu_edit":    'li[role="menuitem"][aria-label="Edit User Details..."]',
    "user_menu_view":    'li[role="menuitem"][aria-label="View User Details..."]',
    "user_recycle":      'button[aria-label="Recycle"]',
    "user_recycle_confirm": 'button:has-text("Recycle")',
    "user_update":       'button:has-text("Update User")',
    # The user's Groups tab. Default view is assigned groups only; a member's row menu offers
    # "Remove Group", a non-member's (under All Groups) offers "Assign Group".
    "group_show":        'input[name="ShowAssignedGroupsOnly"]',
    "grid_row":          '[role="row"]',
    # The cell, not the "Row action menu" button inside it: that button is covered by its
    # cell, which takes the click.
    "row_menu":          'td[data-column-id="RowContextMenu"]',
    "row_assign_group":  'li[role="menuitem"][aria-label="Assign Group"]',
    # Configuration > User Management > Groups, recorded 2026-12-14 on a live tenant (read-only
    # inspection; nothing was saved). "Create New Group" is a menu button; its first entry opens a
    # side panel with a Name box and a Create Group button. A group's page lists its features in a
    # grid whose row menu has "Assign Permissions Full Control" directly: no dialog follows.
    # NOT confirmed: where the browser lands after Create Group, and the "All Features" option.
    "group_new":         'button:has-text("Create New Group")',
    "group_menu_new":    'li[role="menuitem"][aria-label="Create a New Group..."]',
    "group_name":        'input[name="groupNameTextbox"]',
    "group_submit":      'button:has-text("Create Group")',
    "group_tab_features": 'li[role="option"]:has-text("Features")',   # left menu of a group's page
    "feature_show":      'input[name="ShowEnabledFeaturesOnly"]',     # "Show" dropdown on the grid
    "feature_assign":    'li[role="menuitem"][aria-label="Assign Permissions Full Control"]',
    # A group's Smart Groups tab and the Password Safe Roles panel beside it. NOT recorded with
    # codegen: read off screenshots of a hand-built group on 2026-12-14 (the tab "Smart Groups
    # (2)", the "Show" dropdown, a Permission column, a "Password Safe Roles" count, and a side
    # panel with Requestor, an access policy and Save Roles), with the names taken by analogy
    # with the Features tab above. A wrong guess stops the run with the screenshot, naming the key.
    "group_tab_smart_groups": 'li[role="option"]:has-text("Smart Groups")',
    "smart_show":        'input[name^="Show"]',                          # "Enabled Smart Groups" dropdown
    "smart_assign_read": 'li[role="menuitem"][aria-label*="Read Only"]',  # row menu: grant the group read access
    "smart_roles_menu":  'li[role="menuitem"][aria-label*="Roles"]',      # row menu: open the roles panel
    "roles_save":        'button:has-text("Save Roles")',
}

# PRA admin UI (/login), read from a live 26.x site on 2026-12-08: Vault > Connections > Add.
# Login, recorded 2026-12-09. A tenant is chosen by its HOSTNAME: https://<host>/login is that
# tenant's own page ("Authenticate Using": Pathfinder / Vendor FIDO2), and Log In hands off to
# login.beyondtrust.io (Pathfinder Platform), which returns to the same host. The platform
# page's input ids are generated per load (k-<uuid>), so they are matched by type. An account
# whose email domain is federated shows a provider picker after Next; "Continue with a local
# account" goes to a password field. Only the local path is driveable -- a SAML account is not.
# The step after the password (TOTP, if the account has MFA) was NOT reached: login_totp is TODO.
# The robot goes to the connections page by URL (the side menu is collapsed at the default window
# size), with the app base read from the live URL so a site's "/pra" prefix is not guessed.
PRA = {
    "tenant_auth_mech":  "#auth_mech",      # <select>; value "oidc" is Pathfinder
    "tenant_log_in":     "#login",
    "login_user":        'input[type="text"]',
    "login_next":        'button[type="submit"]',
    "login_local_account": 'button:has-text("Continue with a local account")',
    "login_password":    'input[type="password"]',
    "login_submit":      'button[type="submit"]',
    "login_totp":        TODO,
    "add_connection":    "#addConnectionButton",
    "field_name":        "#connection-name",
    "field_ps_host":     "#connection-hostname",
    # Access Type. Shadow is the one that lets PRA list accounts. Direct User Access (#access-type-direct,
    # one API key field, #connection-client-key) is not driven.
    "access_shadow":     "#access-type-shadow",
    "access_direct":     "#access-type-direct",
    # Shadow + Application User (OAuth client from a Password Safe API registration)
    "auth_app_user":     "#auth-mode-application-user",
    "field_client_id":   "#connection-requestor-username",
    "field_client_secret": "#connection-requestor-password",
    # Shadow + API Key (impersonating a Password Safe user)
    "auth_api_key":      "#auth-mode-api-key",
    "field_api_key_shadow": "#connection-client-key-shadow",
    "field_api_key_direct": "#connection-client-key",
    "field_impersonate_user": "#connection-requestor-username",
    "field_impersonate_password": "#connection-requestor-password",
    "save":              "#crud-save-button",
    # Management > API Configuration, recorded 2026-12-14 (read-only; nothing was saved). The list
    # is /login/api_account; its Add button opens /login/api_account/create, whose form already
    # shows a generated OAuth client id and secret (read-only inputs). An existing account's page
    # is /login/api_account/<id>/edit, opened by the Edit button in its row, and has a
    # "Generate New Client Secret" button instead of a secret box.
    "api_add":           "#account-add",
    "api_row":           "tr.ng-star-inserted",
    "api_row_edit":      'button[aria-label="Edit"]',
    "api_name":          "#api-account-name",
    "api_command_full":  "#account-perm_command_-2",
    "api_config_allow":  "#account-perm_configuration",
    "api_config_vault":  "#account-perm_configuration_vault_account",
    "api_save":          "#crud-save-button",
    "api_client_id":     "#client-id",
    "api_new_secret":    "#generateClientSecretButton",
    "api_secret_text":   "#client-secret",
    # Vault > Discovery, from screenshots of a live 26.x site on 2026-12-14; NOT recorded with
    # codegen. The Discovery Results page has tabs (Managed Systems, Local Accounts, ...), a
    # header checkbox, and Import Selected. Starting a job, and the form after Import Selected
    # on the Managed Systems tab, were not seen: those are matched by button text.
    "vault_discovery_tab": 'a:has-text("Discovery"), [role="tab"]:has-text("Discovery"), li:has-text("Discovery")',
    "discovery_import":  'button:has-text("Import Selected")',
    "discovery_select_all": 'thead input[type="checkbox"], [role="columnheader"] input[type="checkbox"]',
}


def need(table: dict, key: str) -> str:
    value = table[key]
    if value == TODO:
        raise RuntimeError(
            f"Selector '{key}' has not been recorded yet. Run `playwright codegen` against "
            f"the real UI and fill it in robot/selectors.py.")
    return value
