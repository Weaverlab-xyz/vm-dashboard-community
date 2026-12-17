// The POV Environments page (templates/pov/index.html): the povPage() Alpine component.
// Moved out of the template so it can be linted and read as the program it is. The one
// value Jinja used to fill in, the POV types, now arrives as window.__povUseCasePresets
// from a one-line inline script in the template (autoescape is right for that, and
// would not be for a script body).
function povPage(tabSlugs) {
  return {
    // The shared tab contract: select(), pickTab(), tabSlugs, activeTab (static/js/app.js).
    ...tabState(tabSlugs),
    loading: true,
    creating: false,
    showCreate: false,
    // The "How a POV goes" panel above the Build form. Starts closed and is opened once,
    // after the first load, for somebody who owns no POV yet -- so a returning presenter
    // never sees it pop open and collapse again, and whatever either of them does with it
    // then holds for the rest of the session.
    howOpen: false,
    // The blueprint strip: the name, the chosen card, and the tenants it builds with.
    // `<kind>_field` keys for the same reason as `form`'s. Its own object so picking a
    // card never touches the by-hand form, and the reverse.
    quickName: '',
    quick: { blueprint_id: '', products: [], pra_field: '', password_safe_field: '',
             entitle_field: '', insights_field: '', epml_field: '', epmw_field: '' },
    savingBlueprint: false,
    error: '',
    notice: '',
    notConfigured: false,
    // Set from GET /api/pov/platforms. Starts false so nothing write-shaped is drawn
    // before the server has said it may be: the wrong way round would flash a New POV
    // button at a stakeholder and then take it away.
    canProvision: false,
    // Separate from canProvision on purpose. A POV Presenter may CREATE (pov_own:write) but
    // may not list or reconcile every environment on the platform account, which stays
    // pov:write -- so "Re-check platform" and the platform-wide table follow this one.
    canManagePlatform: false,
    canSaveBlueprints: false,
    platform: '',
    listPlatform: '',
    cloudPlatforms: [],
    platforms: [],
    managed: [],
    archive: [],
    archiveTruncated: false,
    environments: [],
    // Per-list freshness, filled by `fetchList`. `{note, as_of, stale}` per list key.
    meta: {},
    // The one-line caption under "All environments on the platform", or "" when the
    // listing is current. A getter rather than a field so it cannot drift from `meta`.
    get envNote() {
      return (this.meta.environments || {}).note || '';
    },
    // The create form's template picker. NOT filled by `load()` -- a full platform
    // template listing on every page load, for a picker behind a button most loads never
    // press, was the page's second platform read and every SE paid it. `templatesLoaded`
    // is the "we have asked" flag, so opening the form twice is one read and an empty
    // catalogue does not re-ask on every open; `load()` clears it, which is what makes
    // Re-check and a platform switch refetch.
    templates: [],
    templatesLoaded: false,
    templatesLoading: false,
    // `<kind>_field` rather than the API's `<kind>_tenant_id`, because the kinds come
    // from the server and building the key from one of them keeps the picker loop
    // generic — a fourth product is then a registry entry, not more markup.
    form: { template_id: '', name: '', workgroup: '', project_id: '',
            broker_vm_name: '', pra_field: '', password_safe_field: '',
            entitle_field: '', insights_field: '', epml_field: '', epmw_field: '', suspend_on_idle_seconds: 3600,
            use_case_products: [] },
    // The POV types, from services/pov_use_case_scope.PRESETS via a template global.
    useCasePresets: window.__povUseCasePresets || [],
    tenants: [],
    tenantKinds: [],
    blueprints: [],
    selectedBlueprint: '',
    rechecking: false,
    savingTenant: false,
    // The tenant robot (services/tenant_robot_service): `available`/`block` come from the server's
    // own preflight, so the button can never disagree with what the route will accept.
    tenantRobot: { available: false, block: '', busy: false, jobId: '', status: '',
                   form: { name: '', ps_url: '', pra_url: '' } },
    _robotPoll: null,
    editingTenants: '',
    tenantEdit: {},
    editingGateway: '',
    gatewayEdit: { name: '', deploy_key: '', has_key: false, manual: false },
    gatewayBusy: false,
    editingBroker: '',
    brokerEdit: { vm_name: '' },
    editingRb: '',
    rbEdit: { vm_name: '', asset: '', zone: '', installer_key: '', has_key: false },
    // Only the Windows installers. The asset list carries every uploaded playbook and
    // script too, and offering a .yml here would let someone stage a file the preflight
    // then refuses — better not to offer it.
    winAssets: [],
    // The other two reasons the picker can be empty. See loadWinAssets().
    winAssetsElsewhere: [],
    winAssetsError: '',
    activeBackendLabel: '',
    // Keyed by environment id and NOT persisted across a load(): a live appliance read is
    // true at the moment it was made, and showing yesterday's answer next to today's row
    // is the "still reads connected three weeks later" problem this page avoids.
    gatewayCheck: {},
    tenantForm: { kind: 'pra', name: '', base_url: '', client_id: '', secret: '',
                  secret_ref: '', install_key: '', options: {}, is_default: false },
    // The row being edited and the values it had when Edit was pressed, so Save can send
    // only what changed — see saveTenant.
    editingTenantId: '',
    tenantOriginal: null,
    _poll: null,

    get current() {
      return this.platforms.find(p => p.name === this.platform) || {};
    },

    // How old a confirmed runstate may be before the page stops trusting it to hide a
    // button. Deliberately looser than the sweep's own interval: a pass that ran a little
    // late must not make every row read as stale, and the cost of being wrong here is one
    // extra button, not a wrong one.
    STALE_AFTER_MS: 30 * 60 * 1000,

    // THE ROW, not the platform listing below, and that changed when the listing became
    // a cache.
    //
    // This used to cross-reference `this.environments` and treat a hit as a live reading:
    // `load()` fetched every environment on the platform anyway, so the freshest possible
    // answer really was already on the page, and `seenAgo` said `live` for it. That
    // premise is gone. The listing is now served from `pov_platform_cache` and written by
    // the same reconcile pass that writes these rows, so it is neither fresher than
    // `runstate` nor accompanied by a per-row timestamp — and labelling a ten-minute-old
    // reading `live` is exactly the failure this column exists to prevent. Worse, it fed
    // `staleRunstate`, which gates the power buttons: a remembered `running` would have
    // hidden Start from a POV the platform had already suspended, which is the incident
    // docs/profiles/pov/lifecycle.md records.
    //
    // So there is one source for "what state is this POV in" — the reconciled row, which
    // carries `platform_seen_at` and says how old it is. It is also the better one during
    // the window that matters: after a power action the page polls /api/pov/managed every
    // five seconds, and that is the row.
    runstateOf(e) {
      return e.runstate || '';
    },

    // A runstate nobody has confirmed, or confirmed too long ago to gate a control on.
    // `platform_seen_at` is empty for every row that predates the reconcile sweep, which
    // is exactly the estate whose runstate is least trustworthy.
    staleRunstate(e) {
      if (!e.platform_seen_at) return true;
      const seen = Date.parse(e.platform_seen_at + 'Z');
      if (Number.isNaN(seen)) return true;
      return (Date.now() - seen) > this.STALE_AFTER_MS;
    },

    seenAgo(e) {
      if (!e.platform_seen_at) return 'not confirmed';
      const seen = Date.parse(e.platform_seen_at + 'Z');
      if (Number.isNaN(seen)) return 'not confirmed';
      const mins = Math.max(0, Math.round((Date.now() - seen) / 60000));
      if (mins < 1) return 'confirmed just now';
      if (mins < 60) return `confirmed ${mins}m ago`;
      const hrs = Math.round(mins / 60);
      return hrs < 24 ? `confirmed ${hrs}h ago` : `confirmed ${Math.round(hrs / 24)}d ago`;
    },

    rateLimited(e) {
      return !!e.rate_limited;
    },

    // The API column name for a kind. One place, because the picker, the row and the
    // save all need it and three spellings of the same mapping is how one of them stops
    // matching the server.
    tenantField(kind) {
      return (kind === 'password_safe' ? 'ps' : kind) + '_tenant_id';
    },

    // Fill only what the operator has not already typed. A blueprint is a set of defaults,
    // and somebody who typed a broker VM name before picking a recipe meant it -- the same
    // precedence the server applies in pov_blueprint_service.apply_to.
    applyBlueprint() {
      const b = this.blueprints.find(x => x.id === this.selectedBlueprint);
      if (!b) return;
      if (!this.form.template_id) this.form.template_id = b.template_id || '';
      if (!this.form.project_id) this.form.project_id = b.project_id || '';
      if (!this.form.broker_vm_name) this.form.broker_vm_name = b.broker_vm_name || '';
      if (b.suspend_on_idle_seconds) {
        this.form.suspend_on_idle_seconds = b.suspend_on_idle_seconds;
      }
      // No tenants: a blueprint holds none, they are this build's choice.
      const scope = b.use_case_scope || {};
      if (!this.form.use_case_products.length && scope.products) {
        this.form.use_case_products = [...scope.products];
      }
    },

    // ── which use cases the new POV tests ──
    // `use_case_products` is the stored choice; a preset is only a name for one set.
    pickUseCasePreset(p) {
      this.form.use_case_products = this.useCasePresetActive(p) ? [] : [...p.products];
    },

    useCasePresetActive(p) {
      const chosen = this.form.use_case_products;
      return chosen.length === p.products.length
          && p.products.every(x => chosen.includes(x));
    },

    toggleUseCaseProduct(kind) {
      const chosen = this.form.use_case_products;
      this.form.use_case_products = chosen.includes(kind)
          ? chosen.filter(x => x !== kind)
          : this.povKinds.map(k => k.kind).filter(x => x === kind || chosen.includes(x));
    },

    // `strict` for the checkbox: nothing chosen ticks nothing. Without it, nothing chosen
    // means every tenant picker shows, as it did before POV types existed.
    useCaseProductChosen(kind, strict = false) {
      const chosen = this.form.use_case_products;
      if (!chosen.length) return !strict;
      return chosen.includes(kind);
    },

    tenantsOfKind(kind) {
      return this.tenants.filter(t => t.kind === kind && t.is_active);
    },

    tenantName(env, kind) {
      const id = env[this.tenantField(kind)];
      if (!id) return '';
      const found = this.tenants.find(t => t.id === id);
      // A name we cannot resolve is still better than blank: blank reads as "none
      // chosen", which is a different and much more comfortable thing than "chosen, and
      // the row is gone".
      return found ? found.name : '(unknown)';
    },

    // The kinds a POV can hold a tenant of. `tenantKinds` also carries registry-only kinds
    // (registered and verified, no POV column yet), which belong on the register form and
    // nowhere else: choosing one in a picker would silently do nothing.
    get povKinds() {
      return this.tenantKinds.filter(k => k.pov_product !== false);
    },

    optionKeysFor(kind) {
      return (this.tenantKinds.find(k => k.kind === kind) || {}).option_keys || [];
    },

    // "" for the kinds whose URL is the customer's own appliance. From the server, so
    // an install on a non-standard Entitle region prefills ITS URL — a constant baked
    // into this template would silently be the wrong one there.
    defaultBaseUrl(kind) {
      return (this.tenantKinds.find(k => k.kind === kind) || {}).default_base_url || '';
    },

    // From the server, like the default itself. A list of regions hardcoded in this
    // template is one that goes stale the week BeyondTrust adds a region.
    get entitleRegions() {
      return (this.tenantKinds.find(k => k.kind === 'entitle') || {}).known_regions || [];
    },

    // Whether the field still holds what we put there. Drives the warning, because the
    // value nobody looked at is the one worth asking about — once an SE has typed a
    // region, restating that Entitle is regional is noise.
    baseUrlIsDefault() {
      return (this.tenantForm.base_url || '').trim()
             === this.defaultBaseUrl(this.tenantForm.kind);
    },

    // Switching product resets the options — they are a different set per kind — and
    // re-prefills the URL. A value the operator TYPED is kept: only a blank field or the
    // previous kind's own default is replaced, so this cannot eat an appliance hostname
    // somebody pasted before noticing the product picker was wrong.
    onTenantKindChange() {
      const typed = (this.tenantForm.base_url || '').trim();
      const wasDefault = !typed || this.tenantKinds.some(
        k => k.default_base_url && k.default_base_url === typed);
      this.tenantForm.options = {};
      if (wasDefault) this.tenantForm.base_url = this.defaultBaseUrl(this.tenantForm.kind);
    },

    // From the server, never derived from the key. `jumpoint_name` is a persisted
    // identifier whose product name BeyondTrust changed to Gateway years ago, and a label
    // built by de-underscoring the key is exactly how the retired term reappears in front
    // of a user.
    optionLabel(kind, key) {
      const k = this.tenantKinds.find(x => x.kind === kind) || {};
      return (k.option_labels || {})[key] || key.replace(/_/g, ' ');
    },

    // What a blank field means, for the options where blank is a choice. From the server
    // for the same reason the labels are: the answer belongs to the code that acts on the
    // value. '' for a key with no hint, which x-show reads as "render nothing".
    optionHint(kind, key) {
      const k = this.tenantKinds.find(x => x.kind === kind) || {};
      return (k.option_hints || {})[key] || '';
    },

    // "never checked" is not "checked and fine". The three states stay distinct.
    tenantCheckLabel(t) {
      if (t.last_error) return 'last check failed';
      if (t.last_ok_at) return 'checked ok';
      return t.verifiable ? 'never checked' : '';
    },

    // Mirrors pov_env_service.may_act_on: an unrecognised status is NOT actionable, so a
    // state added server-side can only ever make the UI offer less.
    actionable(e) {
      return e.status === 'active' || e.status === 'failed';
    },

    // Both live in static/js/app.js: the home dashboard's POV band renders the same
    // ladder, and one colour map is what stops the two surfaces disagreeing about what
    // a state means.
    stepClass: povStepClass,
    stepMark: povStepMark,

    // The two gated tabs, in the same terms as their `show` in the tabs list. A fragment
    // can name one this visitor may not see (#all as a stakeholder) or one with nothing
    // in it (#past before any POV was destroyed); either would be a page with its tab
    // hidden and its panel empty, so fall back to Mine once the load has said which.
    ensureTab() {
      const hidden = (this.activeTab === 'past' && !this.archive.length)
        || (this.activeTab === 'build' && !this.canProvision)
        || (this.activeTab === 'all' && !(this.canManagePlatform && !this.notConfigured));
      if (hidden) this.select('mine', false);
    },

    // The platform behind a row, as the registry labels it ("AWS", "Skytap"). A platform
    // the registry no longer lists falls back to its stored name rather than to blank.
    platformLabel(name) {
      const p = this.platforms.find(x => x.name === name);
      return (p && p.label) || name || '—';
    },

    // The Mine / Past filter. NOT `platform`: that one is the Build tab's toggle and
    // only chooses which blueprints a new POV is built from.
    get listPlatforms() {
      const seen = new Set();
      for (const r of this.managed.concat(this.archive)) if (r.platform) seen.add(r.platform);
      return Array.from(seen).sort();
    },
    // A saved choice that no row carries any more shows everything rather than an empty list.
    get activeListPlatform() {
      return this.listPlatforms.includes(this.listPlatform) ? this.listPlatform : '';
    },
    get filteredManaged() {
      const p = this.activeListPlatform;
      return p ? this.managed.filter(e => e.platform === p) : this.managed;
    },
    get filteredArchive() {
      const p = this.activeListPlatform;
      return p ? this.archive.filter(a => a.platform === p) : this.archive;
    },
    saveListPlatform() {
      try { localStorage.setItem('pov.listPlatform', this.listPlatform || ''); } catch (e) { /* storage may be blocked */ }
    },

    async init() {
      // Pick the tab before any load so the page never renders with no panel.
      // #bt-tenants is the older anchor -- the Blueprints form on /pov/templates links
      // it -- so it still opens the Tenants tab.
      this.pickTab(window.location.hash === '#bt-tenants' ? 'tenants' : 'mine');
      try { this.listPlatform = localStorage.getItem('pov.listPlatform') || ''; } catch (e) { /* storage may be blocked */ }
      try {
        const res = await this.apiFetch('/api/pov/platforms');
        if (!res.ok) { this.error = 'Could not read the lab platform registry.'; this.loading = false; return; }
        const data = await res.json();
        this.platforms = data.platforms || [];
        this.cloudPlatforms = data.selected_clouds
          || (data.selected_cloud ? [data.selected_cloud] : []);
        this.platform = data.default || (this.platforms[0] || {}).name || '';
        // May this user create a POV? Everything the platform read feeds -- the create
        // form, its two pickers, the live "all environments" table, Re-check -- is
        // pov:write, so a read-only stakeholder must not be shown it or made to fetch
        // it. The server decides; this only draws what it was told.
        this.canProvision = !!data.can_provision;
        this.canManagePlatform = !!data.can_manage_platform;
        // A separate permission -- see the endpoint's own note.
        this.canSaveBlueprints = !!data.can_save_blueprints;
      } catch (e) {
        this.error = 'Could not reach the dashboard API.';
        this.loading = false;
        return;
      }
      await this.load();
      this.ensureTab();
      // A first visit with nothing to list opens on Build; a bookmark's fragment wins.
      if (!window.location.hash && this.canProvision && !this.managed.length) this.select('build', false);
      // Same condition, one decision later: the presenter who has built nothing is the
      // one the orientation panel is for, so it starts open for them and closed for
      // everybody else. Set once, here, and never re-seeded by a later load().
      this.howOpen = this.canProvision && !this.managed.length;
      // /pov?edit=rb&env=<id> is where the POV detail page's Setup tab sends the Resource
      // Broker step: that form (installer picker, zone, key) lives here, so open it.
      const q = new URLSearchParams(window.location.search);
      if (q.get('edit') === 'rb') {
        const row = (this.managed || []).find(e => e.id === q.get('env'));
        if (row) this.startEditRb(row);
      }
    },

    async load() {
      this.loading = true;
      this.error = '';
      this.notConfigured = !(this.current.configured);
      // Before the managed list, because that list renders tenant NAMES resolved out of
      // this one — loading them the other way round paints '(unknown)' on every row for
      // one frame.
      await this.loadTenants();
      await this.loadBlueprints();
      this.managed = await this.fetchList('/api/pov/managed', 'environments', true);
      await this.loadArchive();
      if (this.notConfigured) { this.environments = []; this.resetTemplates(); this.loading = false; return; }
      // Both of these are pov:write. For a stakeholder they are not merely empty, they
      // are refused -- and fetchList reports a refusal as "Could not load environments
      // (403)" across the top of a page that is otherwise fine. Their only consumers are
      // the create form and the live platform table, both hidden below without write.
      if (!this.canProvision) { this.environments = []; this.resetTemplates(); this.loading = false; return; }
      if (!this.canManagePlatform) {
        // A presenter: the create form (templates, behind its button) is theirs, the
        // platform-wide listing below is not, and asking for it would only be a 403.
        this.environments = []; this.resetTemplates(); this.loading = false; this.schedulePoll(); return;
      }
      // The template listing used to be fetched here alongside this one. It is not any
      // more: its only consumer is the create form's picker, which is behind a button,
      // and the two reads together were a paged platform GET each -- against ONE
      // instance-wide credential shared by every SE on the install. This one stays
      // because "All environments on the platform" renders unconditionally on its tab.
      this.resetTemplates();
      this.environments = await this.fetchList('/api/pov/environments', 'environments');
      this.loading = false;
      this.schedulePoll();
    },

    resetTemplates() {
      this.templates = [];
      this.templatesLoaded = false;
    },

    // Opening the form is what asks the platform for its templates. Closing it does not
    // discard them -- the read is the expensive part, and a form reopened to correct one
    // field should not pay for it twice.
    async toggleCreate() {
      this.showCreate = !this.showCreate;
      if (this.showCreate) await this.loadTemplates();
    },

    async loadTemplates() {
      if (this.templatesLoaded || this.templatesLoading) return;
      this.templatesLoading = true;
      try {
        this.templates = await this.fetchList('/api/pov/templates', 'templates');
        // Set even when the list came back empty or the read failed: `fetchList` has
        // already surfaced a failure through `error`, and retrying it on every open
        // would put a rate-limited platform back under the load that rate-limited it.
        this.templatesLoaded = true;
      } finally {
        this.templatesLoading = false;
      }
    },

    // Only poll while something is mid-flight. A POV lives for weeks; polling a settled
    // list forever would be pure noise — and on a platform with an idle timer, traffic
    // we would rather not generate.
    schedulePoll() {
      if (this._poll) { clearTimeout(this._poll); this._poll = null; }
      // `enrolling` is a busy state too: the badge flips when the agent redeems its
      // code, which happens without this row's status ever changing.
      const busy = this.managed.some(e => ['provisioning', 'destroying'].includes(e.status)
                                          || e.broker_status === 'enrolling');
      if (!busy) return;
      this._poll = setTimeout(async () => {
        this.managed = await this.fetchList('/api/pov/managed', 'environments', true);
        this.schedulePoll();
      }, 5000);
    },

    // Every /api/ route authenticates off the Authorization header -- the dashboard sets
    // no cookie anywhere, so a bare fetch() from a page is an ANONYMOUS request and comes
    // back 401 "Not authenticated" whatever the integration behind the route is doing.
    // That is what made a Skytap credential which passes Settings -> Verify read on this
    // page as "Could not read the lab platform registry": /api/pov/platforms never
    // reaches the registry at all. Same shape as window.API and the raw fetches in
    // k8s/index.html; a 401 is a dead session rather than a page error, so it logs out
    // the way window.API does instead of being rendered as one.
    async apiFetch(url, opts) {
      const token = Alpine.store('auth').token;
      const o = opts || {};
      const res = await fetch(url, {
        ...o,
        headers: { ...(o.headers || {}), ...(token ? { 'Authorization': `Bearer ${token}` } : {}) },
      });
      if (res.status === 401) Alpine.store('auth').logout();
      return res;
    },

    // Before the notConfigured return above, deliberately: a lab platform whose token has
    // been removed does not un-happen the evaluations already run, and the record of them
    // is the one thing on this page that does not need the platform to be reachable.
    async loadArchive() {
      try {
        const res = await this.apiFetch('/api/pov/managed/archive');
        if (!res.ok) return;
        const data = await res.json();
        this.archive = data.environments || [];
        this.archiveTruncated = !!data.truncated;
      } catch (e) {
        // A missing archive is not worth an error beside a page that loaded.
      }
    },

    async fetchList(url, key, quiet) {
      try {
        const q = url.includes('/managed') ? '' : `?platform=${encodeURIComponent(this.platform)}`;
        const res = await this.apiFetch(url + q);
        if (res.status === 409) { if (!quiet) this.notConfigured = true; return []; }
        if (!res.ok) {
          const body = await res.json().catch(() => ({}));
          if (!quiet) this.error = body.detail || `Could not load ${key} (${res.status}).`;
          return [];
        }
        const body = await res.json();
        // Kept beside the list rather than merged into it: the two cached platform
        // listings carry an `as_of` and a `note`, and a cache that cannot say how old it
        // is would be the bug it exists to avoid. Keyed by `key`, so the environments
        // read and the templates read do not overwrite each other's caption.
        this.meta[key] = {note: body.note || '', as_of: body.as_of || null,
                          stale: !!body.stale};
        return body[key] || [];
      } catch (e) {
        if (!quiet) this.error = `Could not load ${key}.`;
        return [];
      }
    },

    async post(url, body, method) {
      const res = await this.apiFetch(url, {
        method: method || 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: body ? JSON.stringify(body) : undefined,
      });
      // A 204 (DELETE) has no body at all, and .json() on one throws — caught here so a
      // successful delete does not surface as a parse error.
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        // Carry the server's own words through — a 409 "already exists" and a 502
        // "platform is rate-limited" are both "it didn't work" without them.
        throw new Error(data.detail || `${res.status}`);
      }
      return data;
    },

    async create() {
      this.creating = true;
      this.error = '';
      this.notice = '';
      try {
        const data = await this.post('/api/pov/managed', {
          platform: this.platform,
          template_id: this.form.template_id,
          name: this.form.name,
          workgroup: this.form.workgroup,
          project_id: this.form.project_id,
          broker_vm_name: this.form.broker_vm_name,
          // A tenant whose picker is hidden is not sent: the SE said this POV does not
          // test that product, and a tenant left over from an earlier choice would wire
          // it in anyway.
          pra_tenant_id: this.useCaseProductChosen('pra') ? this.form.pra_field : '',
          ps_tenant_id: this.useCaseProductChosen('password_safe')
                        ? this.form.password_safe_field : '',
          entitle_tenant_id: this.useCaseProductChosen('entitle') ? this.form.entitle_field : '',
          insights_tenant_id: this.useCaseProductChosen('insights') ? this.form.insights_field : '',
          epml_tenant_id: this.useCaseProductChosen('epml') ? this.form.epml_field : '',
          epmw_tenant_id: this.useCaseProductChosen('epmw') ? this.form.epmw_field : '',
          suspend_on_idle_seconds: this.form.suspend_on_idle_seconds,
          blueprint_id: this.selectedBlueprint,
          use_case_products: this.form.use_case_products.length
                             ? this.form.use_case_products : null,
        });
        this.notice = `Creating ${this.form.name}. Watch its job for progress.`;
        this.showCreate = false;
        this.form.template_id = '';
        this.form.name = '';
        this.form.use_case_products = [];
        await this.load();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.creating = false;
      }
    },

    // The blueprints for the toggled platform. A row predating the platform column was a
    // Skytap one -- nothing else had blueprints then.
    get platformBlueprints() {
      return this.blueprints.filter(b => (b.platform || 'skytap') === this.platform);
    },

    get quickBlueprintRow() {
      return this.platformBlueprints.find(b => b.id === this.quick.blueprint_id) || null;
    },

    // Picking a card seeds what the POV tests from the recipe, and keeps the tenants
    // already picked: an SE comparing two cards should not have to choose them twice.
    pickQuickBlueprint(b) {
      this.quick.blueprint_id = b.id;
      const scope = b.use_case_scope || {};
      this.quick.products = scope.products ? [...scope.products] : [];
    },

    toggleQuickProduct(kind) {
      const chosen = this.quick.products;
      this.quick.products = chosen.includes(kind)
          ? chosen.filter(x => x !== kind)
          : this.povKinds.map(k => k.kind).filter(x => x === kind || chosen.includes(x));
    },

    // The kinds a picker shows for. Nothing ticked means every product's use cases show,
    // so every product needs its tenant -- the same reading the server gives it.
    get quickKinds() {
      const chosen = this.quick.products;
      return this.povKinds.filter(k => !chosen.length || chosen.includes(k.kind));
    },

    // Labels of the products still without a tenant. Mirrors
    // bt_tenant_service.missing_for_build: a kind with nothing registered is never
    // missing, because the build then uses the Settings set.
    missingTenants(kinds, fields) {
      return kinds
        .filter(k => !fields[k.kind + '_field'] && this.tenantsOfKind(k.kind).length)
        .map(k => k.label);
    },

    get quickMissingTenants() {
      return this.missingTenants(this.quickKinds, this.quick);
    },

    // The by-hand form only has to pick tenants when it builds from a blueprint.
    get formMissingTenants() {
      if (!this.selectedBlueprint) return [];
      return this.missingTenants(
        this.tenantKinds.filter(k => this.useCaseProductChosen(k.kind)), this.form);
    },

    get quickReady() {
      return !!(this.quickBlueprintRow && this.quickName && !this.quickMissingTenants.length);
    },

    get quickHint() {
      if (!this.quickName) return 'Name the POV first.';
      if (this.quickMissingTenants.length) {
        return 'Choose a tenant for ' + this.quickMissingTenants.join(', ') + '.';
      }
      return '';
    },

    // What a recipe tests, for the card. Never a tenant: it holds none.
    blueprintProducts(b) {
      if (b.use_case_scope && b.use_case_scope.label) return b.use_case_scope.label;
      return 'products chosen at build';
    },

    // The blueprint build. The same call create() makes, with the recipe's fields left
    // out for the server's own blueprint defaults to fill -- so there is still exactly one
    // provision path and one set of refusals. Only the shown products' tenants are sent.
    async quickBuild() {
      const b = this.quickBlueprintRow;
      if (!b || !this.quickReady || this.creating) return;
      const kinds = this.quickKinds.map(k => k.kind);
      const pick = kind => kinds.includes(kind) ? this.quick[kind + '_field'] : '';
      this.creating = true;
      this.error = ''; this.notice = '';
      try {
        await this.post('/api/pov/managed', {
          platform: b.platform || this.platform,
          blueprint_id: b.id,
          name: this.quickName,
          pra_tenant_id: pick('pra'),
          ps_tenant_id: pick('password_safe'),
          entitle_tenant_id: pick('entitle'),
          insights_tenant_id: pick('insights'),
          epml_tenant_id: pick('epml'),
          epmw_tenant_id: pick('epmw'),
          use_case_products: this.quick.products.length ? this.quick.products : null,
        });
        this.notice = `Building ${this.quickName} from ${b.name}. `
                    + 'Its setup ladder below says what comes next.';
        this.quickName = '';
        await this.load();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.creating = false;
      }
    },

    // Save an existing POV's settings as a blueprint, so the next one is one press.
    //
    // `rb_vm_name_stored` and `broker_vm_name` are both the TYPED values, never the
    // defaulted readers: copying a default into a recipe would pin it and switch the
    // auto-detection off for every POV built from it.
    async saveAsBlueprint(env) {
      const name = window.prompt(
        'Name for this recipe (lowercase letters, digits and hyphens) — not a customer name',
        '');
      if (!name) return;
      this.savingBlueprint = true;
      this.error = ''; this.notice = '';
      const sched = env.schedule || {};
      try {
        await this.post('/api/pov/blueprints', {
          platform: env.platform,
          name: name,
          template_id: env.template_id,
          template_name: env.template_name,
          project_id: env.project_id,
          broker_vm_name: env.broker_vm_name,
          suspend_on_idle_seconds: env.suspend_on_idle_seconds || 0,
          gateway_name: env.gateway_name,
          rb_windows_vm_name: env.rb_vm_name_stored || '',
          rb_zone: env.rb_zone,
          rb_asset: env.rb_asset,
          suspend_at_local: sched.suspend_at_local || '',
          resume_at_local: sched.resume_at_local || '',
          schedule_timezone: sched.schedule_timezone || '',
          schedule_days: sched.schedule_days || '',
          use_case_products: (env.use_case_scope || {}).products || null,
          use_case_excluded: (env.use_case_scope || {}).excluded || [],
        });
        this.notice = `Saved ${name}. It is in the Build a POV strip above.`;
        await this.loadBlueprints();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.savingBlueprint = false;
      }
    },

    async power(env, runstate) {
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/managed/${env.id}/power`, { runstate });
        this.notice = `${env.name}: requested ${runstate}.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // Read every managed environment back off the platform and persist what it says.
    // Unlike the rest of load(), this one REPORTS its failures: the operator pressed a
    // button and is waiting, so a silent no-op would read as "checked, all fine".
    async recheck() {
      this.rechecking = true;
      this.error = ''; this.notice = '';
      try {
        const res = await this.apiFetch(
          `/api/pov/managed/reconcile?platform=${encodeURIComponent(this.platform)}`,
          { method: 'POST' });
        const body = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(body.detail || `Re-check failed (${res.status}).`);
        const r = body.reconciled || {};
        const bits = [`checked ${r.checked || 0}`];
        if (r.updated) bits.push(`updated ${r.updated}`);
        if (r.missing) bits.push(`${r.missing} gone from the platform`);
        if (r.recovered) bits.push(`${r.recovered} back`);
        this.notice = bits.join(', ') + '.';
        await this.load();
      } catch (e) {
        this.error = e.message;
      } finally {
        this.rechecking = false;
      }
    },

    // Best-effort: blueprints are a convenience on this page, so a failed read leaves the
    // form working by hand rather than showing an error for something nobody asked for.
    async loadBlueprints() {
      try {
        const res = await this.apiFetch('/api/pov/blueprints');
        if (!res.ok) { this.blueprints = []; return; }
        this.blueprints = (await res.json()).blueprints || [];
      } catch (e) { this.blueprints = []; }
      // load() runs on a platform switch too, and a choice of the other platform's
      // blueprint must not survive it: it is no longer on screen, and building it would
      // build on the platform the toggle just left.
      const shown = this.platformBlueprints;
      if (!shown.some(b => b.id === this.selectedBlueprint)) this.selectedBlueprint = '';
      if (!shown.some(b => b.id === this.quick.blueprint_id)) {
        this.quick.blueprint_id = '';
        // One recipe is not a choice, so it is picked for the SE.
        if (shown.length === 1) this.pickQuickBlueprint(shown[0]);
      }
    },

    async loadTenants() {
      try {
        const res = await this.apiFetch('/api/pov/tenants');
        if (!res.ok) { this.tenants = []; return; }
        const data = await res.json();
        this.tenants = data.tenants || [];
        this.tenantKinds = (data.kinds || []).map(k => ({
          ...k,
          // A short label for the per-row summary, where three full product names would
          // not fit. Derived from the server's list so a new kind needs no markup.
          short: { pra: 'PRA', password_safe: 'PS', entitle: 'Entitle' }[k.kind] || k.kind,
        }));
        if (!this.tenantForm.kind && this.tenantKinds.length) {
          this.tenantForm.kind = this.tenantKinds[0].kind;
        }
        // The kinds arrive after the form's initial state, so the first prefill happens
        // here rather than in the initialiser.
        if (!this.tenantForm.base_url) {
          this.tenantForm.base_url = this.defaultBaseUrl(this.tenantForm.kind);
        }
      } catch (e) { this.tenants = []; }
      await this.loadTenantRobot();
    },

    async loadTenantRobot() {
      try {
        const res = await this.apiFetch('/api/pov/tenants/robot');
        if (!res.ok) return;
        const d = await res.json();
        this.tenantRobot.available = !!d.available;
        this.tenantRobot.block = d.block || '';
        // A run started from another tab or by someone else: pick it up rather than let a
        // second press be refused.
        if (d.job_id && !this.tenantRobot.busy) {
          this.tenantRobot.busy = true; this.tenantRobot.jobId = d.job_id;
          this.tenantRobot.status = `Robot is already running for ${d.job_tenant || 'a tenant'}.`;
          this.pollTenantRobot();
        }
      } catch (e) { /* the button stays disabled; the manual form is unaffected */ }
    },

    async runTenantRobot() {
      this.error = ''; this.notice = '';
      this.tenantRobot.busy = true; this.tenantRobot.status = 'Queuing…';
      try {
        const f = this.tenantRobot.form;
        const d = await this.post('/api/pov/tenants/robot',
                                  { name: f.name, ps_url: f.ps_url, pra_url: f.pra_url });
        this.tenantRobot.jobId = d.job_id;
        this.tenantRobot.status = 'Queued. A run takes a few minutes.';
        this.pollTenantRobot();
      } catch (e) {
        this.error = e.message;
        this.tenantRobot.busy = false; this.tenantRobot.status = '';
      }
    },

    pollTenantRobot() {
      if (this._robotPoll) { clearTimeout(this._robotPoll); this._robotPoll = null; }
      this._robotPoll = setTimeout(async () => {
        try {
          const res = await this.apiFetch(`/api/jobs/${this.tenantRobot.jobId}`);
          const j = res.ok ? await res.json() : null;
          if (j && ['completed', 'failed', 'cancelled'].includes(j.status)) {
            this.tenantRobot.busy = false;
            this.tenantRobot.status = '';
            if (j.status === 'completed') {
              this.notice = `Registered ${this.tenantRobot.form.name}. Press Verify on each row.`;
              this.tenantRobot.form = { name: '', ps_url: '', pra_url: '' };
              await this.loadTenants();
            } else {
              this.error = j.error_message || `The tenant robot ${j.status}.`;
            }
            return;
          }
          if (j && j.progress_message) this.tenantRobot.status = j.progress_message;
        } catch (e) { /* keep polling: a blip is not a failed run */ }
        this.pollTenantRobot();
      }, 5000);
    },

    async createTenant() {
      this.savingTenant = true; this.error = ''; this.notice = '';
      try {
        await this.post('/api/pov/tenants', {
          kind: this.tenantForm.kind,
          name: this.tenantForm.name,
          base_url: this.tenantForm.base_url,
          client_id: this.tenantForm.client_id,
          secret: this.tenantForm.secret,
          secret_ref: this.tenantForm.secret_ref,
          install_key: this.tenantForm.install_key,
          options: this.tenantForm.options,
          is_default: this.tenantForm.is_default,
        });
        this.notice = `Registered ${this.tenantForm.name}.`;
        this.tenantForm = this.blankTenantForm(this.tenantForm.kind);
        await this.loadTenants();
      } catch (e) { this.error = e.message; }
      finally { this.savingTenant = false; }
    },

    blankTenantForm(kind) {
      return { kind, name: '', base_url: this.defaultBaseUrl(kind), client_id: '',
               secret: '', secret_ref: '', install_key: '', options: {}, is_default: false };
    },

    startEditTenant(t) {
      this.error = ''; this.notice = '';
      // The secret starts blank whatever is stored: the API never sends it, and blank is
      // what `update` reads as "keep".
      this.tenantForm = { kind: t.kind, name: t.name, base_url: t.base_url,
                          client_id: t.client_id, secret: '', secret_ref: t.secret_ref || '',
                          install_key: '',
                          options: { ...(t.options || {}) }, is_default: false };
      this.tenantOriginal = { ...t, options: { ...(t.options || {}) } };
      this.editingTenantId = t.id;
      this.$nextTick(() => this.$refs.tenantFormPanel?.scrollIntoView(
        { behavior: 'smooth', block: 'center' }));
    },

    cancelEditTenant() {
      const kind = this.tenantForm.kind;
      this.editingTenantId = '';
      this.tenantOriginal = null;
      this.tenantForm = this.blankTenantForm(kind);
    },

    async saveTenant() {
      const orig = this.tenantOriginal || {};
      const f = this.tenantForm;
      // Only what changed. `update` resets Verify's verdict whenever `base_url` or
      // `client_id` is merely PRESENT, so resending unchanged values would turn a rename
      // or an option fix into "not checked" on a tenant that still works.
      const body = {};
      for (const key of ['name', 'base_url', 'client_id', 'secret_ref']) {
        if ((f[key] || '').trim() !== (orig[key] || '')) body[key] = (f[key] || '').trim();
      }
      const kept = o => JSON.stringify(Object.fromEntries(
        Object.entries(o || {}).map(([k, v]) => [k, String(v ?? '').trim()])
                               .filter(([, v]) => v).sort()));
      if (kept(f.options) !== kept(orig.options)) body.options = f.options;
      if (f.secret) body.secret = f.secret;
      if (f.install_key) body.install_key = f.install_key;
      if (!Object.keys(body).length) { this.notice = 'Nothing to change.'; return; }

      this.savingTenant = true; this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/tenants/${this.editingTenantId}`, body, 'PATCH');
        const saved = (data && data.tenant) || { ...orig, name: body.name || orig.name };
        this.notice = `Saved ${saved.name}.`;
        this.cancelEditTenant();
        await this.loadTenants();
        // A new credential or target is the usual reason to be here, so prove it in the
        // same click rather than leaving the row at "not checked".
        const credChanged = ['secret', 'secret_ref', 'base_url', 'client_id']
          .some(k => k in body);
        if (credChanged && saved.verifiable && (saved.has_secret || saved.secret_ref)) {
          await this.verifyTenant(saved);
        }
      } catch (e) { this.error = e.message; }
      finally { this.savingTenant = false; }
    },

    async tenantAction(t, action) {
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/tenants/${t.id}/${action}`, null);
        await this.loadTenants();
      } catch (e) { this.error = e.message; }
    },

    async toggleTenant(t) {
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/tenants/${t.id}`, { is_active: !t.is_active }, 'PATCH');
        await this.loadTenants();
      } catch (e) { this.error = e.message; }
    },

    async verifyTenant(t) {
      this.error = ''; this.notice = `Checking ${t.name}…`;
      try {
        const data = await this.post(`/api/pov/tenants/${t.id}/verify`, null);
        // The endpoint answers 200 either way and puts the outcome in the body: a
        // credential that does not work is an answer, not a transport failure.
        if (data.ok) { this.notice = `${t.name}: ${data.detail}`; }
        else { this.notice = ''; this.error = `${t.name}: ${data.detail}`; }
        await this.loadTenants();
      } catch (e) { this.notice = ''; this.error = e.message; }
    },

    async deleteTenant(t) {
      if (!confirm(`Delete the tenant ${t.name}? POVs already wired into it are not changed.`)) return;
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/tenants/${t.id}`, null, 'DELETE');
        if (t.id === this.editingTenantId) this.cancelEditTenant();
        await this.loadTenants();
      } catch (e) { this.error = e.message; }
    },

    startEditTenants(env) {
      this.tenantEdit = {};
      for (const k of this.tenantKinds) {
        this.tenantEdit[k.kind + '_field'] = env[this.tenantField(k.kind)] || '';
      }
      this.editingTenants = env.id;
    },

    async saveTenants(env) {
      this.error = ''; this.notice = '';
      const body = {};
      for (const k of this.tenantKinds) {
        body[this.tenantField(k.kind)] = this.tenantEdit[k.kind + '_field'] || '';
      }
      try {
        await this.post(`/api/pov/managed/${env.id}/tenants`, body);
        this.editingTenants = '';
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // Why this is not `e.broker_vm_name || 'broker'`: a blank field now MEANS
    // auto-detect, so naming a default here would tell the operator the POV is looking
    // for a VM called `broker` when it is not looking for a name at all.
    brokerTitle(env) {
      if (env.broker_agent_name) return env.broker_agent_name;
      if (env.broker_vm_name) return 'expected VM: ' + env.broker_vm_name;
      if (env.broker_vm_id) return 'auto-detected VM: ' + env.broker_vm_id;
      return 'auto-detect: the only Linux VM in the template';
    },

    startEditBroker(env) {
      this.brokerEdit = { vm_name: env.broker_vm_name || '' };
      this.editingBroker = env.id;
    },

    async saveBroker(env, install) {
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/broker`, {
          vm_name: this.brokerEdit.vm_name,
          install: !!install,
        });
        this.editingBroker = '';
        this.notice = install
          ? `${env.name}: installing the control node's agent — watch job ${data.job_id}.`
          : `${env.name}: control node VM name saved.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    startEditGateway(env) {
      this.gatewayEdit = { name: env.gateway_name || '', deploy_key: '',
                           has_key: !!env.gateway_has_key, manual: false };
      this.editingGateway = env.id;
    },

    async createGateway(env) {
      this.error = ''; this.notice = '';
      this.gatewayBusy = true;
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/gateway/create`, {
          name: this.gatewayEdit.name,
          install: true,
        });
        this.editingGateway = '';
        const gw = data.gateway || {};
        this.notice = `${env.name}: ${gw.reused ? 'reusing' : 'created'} Gateway `
          + `${gw.gateway_name} in PRA and installing it on the control node — watch job ${data.job_id}.`;
        await this.load();
      } catch (e) {
        this.error = e.message;
        // A refusal can come after PRA created the Gateway, so the row may have changed.
        await this.load();
      } finally { this.gatewayBusy = false; }
    },

    async saveGateway(env, install) {
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/gateway`, {
          name: this.gatewayEdit.name,
          deploy_key: this.gatewayEdit.deploy_key,
          install: !!install,
        });
        this.editingGateway = '';
        this.notice = install
          ? `${env.name}: installing the Gateway on the control node — watch job ${data.job_id}.`
          : `${env.name}: Gateway settings saved.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async checkGateway(env) {
      this.error = ''; this.notice = '';
      try {
        const res = await this.apiFetch(`/api/pov/managed/${env.id}/gateway`);
        const data = await res.json().catch(() => ({}));
        if (!res.ok) { this.error = data.detail || `Could not check (${res.status}).`; return; }
        // The detail carries the remedy, so it goes in front of the operator rather than
        // being collapsed into the one-word badge.
        this.gatewayCheck[env.id] = data.gateway || {};
        this.notice = `${env.name}: ${(data.gateway || {}).detail || ''}`;
      } catch (e) { this.error = 'Could not reach the dashboard API.'; }
    },

    // The staged Windows installers, for the Resource Broker asset picker. Read from
    // /api/storage/list-all and NOT from /api/config-mgmt/assets: the two serve the same
    // rows, but the config-mgmt router is mounted behind _feature_gate("ansible_enabled")
    // (main.py), so with Configuration Management toggled off the request 404s, this list
    // soft-failed to empty, and the field then told an SE that no installer was staged
    // while the .exe was sitting on the Storage page in front of them. The storage router
    // is ungated, and is the right dependency anyway -- whether an installer is staged is
    // a storage question, not an Ansible one.
    //
    // Only assets on the ACTIVE backend may be offered: the install job is queued with
    // asset_backend=active_backend() (pov_resource_broker.queue), so an .exe on any other
    // backend is a run that fails when the agent fetches the bundle. Those are collected
    // separately rather than dropped, so the field can name the backend and point at Move
    // instead of claiming nothing is staged. Same call, same filter and same three-way
    // message in the blueprint form on pov/templates.html, deliberately: the two fields
    // write the same storage key, and the one place they disagreed was the bug.
    async loadWinAssets() {
      this.winAssetsError = '';
      this.winAssetsElsewhere = [];
      try {
        const [listRes, bkRes] = await Promise.all([
          this.apiFetch('/api/storage/list-all'),
          this.apiFetch('/api/storage/backends'),
        ]);
        if (!listRes.ok || !bkRes.ok) {
          this.winAssets = [];
          this.winAssetsError = 'Could not read the staged assets from Storage ' +
            `(HTTP ${listRes.ok ? bkRes.status : listRes.status}).`;
          return;
        }
        const data = await listRes.json();
        const bk = await bkRes.json();
        const active = bk.active || '';
        const labels = {};
        for (const b of (bk.backends || [])) labels[b.id] = b.label || b.id;
        this.activeBackendLabel = labels[active] || active || 'no active backend';
        // /api/storage/list-all answers {items: [...]}; tolerate the bare list and
        // {assets: [...]} shapes the same data has been served in elsewhere.
        const rows = data.items || data.assets || data || [];
        const wins = rows
          .map(a => (typeof a === 'string'
                       ? { name: a, backend: active }
                       : { name: a.name || a.key || '', backend: a.backend || '' }))
          .filter(a => /\.(exe|msi)$/i.test(a.name));
        // With no active backend there is nothing to compare against, so filtering would
        // empty the picker for the wrong reason -- offer everything and let preflight talk.
        const onActive = wins.filter(a => !active || !a.backend || a.backend === active);
        this.winAssets = [...new Set(onActive.map(a => a.name))];
        this.winAssetsElsewhere = [...new Set(wins
          .filter(a => !this.winAssets.includes(a.name))
          .map(a => `${a.name} (on ${labels[a.backend] || a.backend})`))];
      } catch (e) {
        this.winAssets = [];
        this.winAssetsError = 'Could not read the staged assets from Storage.';
      }
    },

    startEditRb(env) {
      this.rbEdit = { vm_name: env.rb_vm_name || '', asset: env.rb_asset || '',
                      zone: env.rb_zone || '', installer_key: '',
                      application_host_id: env.ps_application_host_id || '',
                      has_key: !!env.rb_has_key };
      this.editingRb = env.id;
      this.loadWinAssets();
    },

    async saveRb(env, install) {
      this.error = ''; this.notice = '';
      try {
        // Separate endpoint, and sent first so an install that follows already sees it.
        // Only when it CHANGED: this write is the column's only writer, and posting a
        // blank box on every save would silently clear an id somebody typed earlier.
        const host = String(this.rbEdit.application_host_id ?? '').trim();
        const before = String(env.ps_application_host_id || '');
        if (host !== before) {
          await this.post(`/api/pov/managed/${env.id}/application-host`,
                          { application_host_id: Number(host || 0) });
        }
        const data = await this.post(`/api/pov/managed/${env.id}/resource-broker`, {
          vm_name: this.rbEdit.vm_name,
          asset: this.rbEdit.asset,
          zone: this.rbEdit.zone,
          installer_key: this.rbEdit.installer_key,
          install: !!install,
        });
        this.editingRb = '';
        this.notice = install
          ? `${env.name}: installing the Resource Broker — watch job ${data.job_id}. ` +
            `The bundle installs .NET and the VC++ runtimes first, so this takes minutes.`
          : `${env.name}: Resource Broker settings saved.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // The POV whose Entitle agent is being installed, so the button can say so. A single
    // id rather than a set: this is one click at a time and a set would outlive the row.
    busyAgent: '',

    // Which Entitle tenant this POV names, whatever the field is called. Read through the
    // same tenantKinds list the column renders from, so a kind added server-side needs no
    // markup here.
    entitleTenantId(env) {
      return (env || {}).entitle_tenant_id || '';
    },

    async installEntitleAgent(env) {
      this.error = ''; this.notice = '';
      // Named rather than implied. The host defaults to a VM called "entitle" and the
      // refusal that follows names what it found, so a wrong guess costs one 409 rather
      // than an install on the wrong guest.
      const vm = window.prompt(
        'Which Linux VM should host the Entitle agent? It installs single-node k3s there.',
        env.entitle_agent_vm_name || 'entitle');
      if (vm === null) return;
      this.busyAgent = env.id;
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/entitle-agent`, {
          vm_name: vm, install: true,
        });
        this.notice =
          `${env.name}: installing the Entitle agent — watch job ${data.job_id}. ` +
          `It installs k3s and pulls the agent image, so this takes minutes.`;
        await this.load();
      } catch (e) { this.error = e.message; }
      finally { this.busyAgent = ''; }
    },

    async setEntitleKey(env) {
      // A PEM is multi-line, so a prompt() is the wrong shape — but it is also the only
      // thing that does not need a modal, and this is a per-POV one-off. Paste-friendly:
      // the value is sent verbatim.
      const pem = window.prompt(
        'Paste the PRIVATE key Entitle should authenticate with (blank clears it):', '');
      if (pem === null) return;
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/managed/${env.id}/entitle-key`, { private_key: pem });
        this.notice = pem.trim()
          ? `${env.name}: Entitle SSH key stored.`
          : `${env.name}: Entitle SSH key cleared.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    expiryClass(env) {
      if (!env.expires_at) return 'text-gray-300';
      // Inside the ladder's last day is the point at which someone should look. Derived
      // here rather than sent by the server so it stays right between polls.
      const left = new Date(env.expires_at + 'Z') - Date.now();
      if (left <= 0) return 'text-red-700';
      return left < 86400000 ? 'text-amber-700' : 'text-gray-600';
    },

    // The suspend schedule. Prompts rather than a modal, matching setExpiry() above: this
    // page has no modal machinery, and inventing some for four fields an SE touches once
    // per POV would be more surface than the feature is worth.
    async setSchedule(env) {
      const cur = env.schedule || {};
      // A platform with its own idle timer (Skytap) suspends itself: only ask for a start.
      const startOnly = env.idle_suspend_by === 'platform';
      const suspend = startOnly ? '' : window.prompt(
        'Suspend this POV at what local time each day? 24-hour HH:MM.\n' +
        'Leave blank for a start-only schedule (or to remove the schedule).',
        cur.suspend_at_local || '19:00');
      if (suspend === null) return;
      let resume = '', tz = '', days = '';
      if (startOnly) {
        resume = window.prompt(
          'Start this POV at what local time? 24-hour HH:MM. Leave blank to remove the schedule.',
          cur.resume_at_local || '08:00');
        if (resume === null) return;
      } else if (suspend.trim()) {
        resume = window.prompt(
          'Resume it at what time? Blank means it stays down until you start it.',
          cur.resume_at_local || '08:00');
        if (resume === null) return;
      } else {
        resume = window.prompt(
          'Start this POV at what local time? 24-hour HH:MM. Leave blank to remove the schedule.',
          cur.resume_at_local || '08:00');
        if (resume === null) return;
      }
      if (suspend.trim() || resume.trim()) {
        tz = window.prompt(
          'Which timezone? An IANA name, e.g. Europe/London. Blank means UTC.',
          cur.schedule_timezone || 'UTC');
        if (tz === null) return;
        days = window.prompt(
          'Which days? Seven characters of 0 or 1, Monday first.\n' +
          '1111100 is Mon-Fri, 1111111 is every day.',
          cur.schedule_days || '1111100');
        if (days === null) return;
      }
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/schedule`, {
          suspend_at_local: suspend.trim(),
          resume_at_local: (resume || '').trim(),
          schedule_timezone: (tz || '').trim(),
          schedule_days: (days || '').trim(),
        });
        this.notice = `${env.name}: ` + (data.schedule.scheduled
          ? data.schedule.summary
          : 'schedule removed — it now runs until somebody suspends it');
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // The dashboard's idle timer on a cloud POV. A prompt, like setSchedule() above.
    async setIdleSuspend(env) {
      const cur = env.suspend_on_idle_seconds ? Math.round(env.suspend_on_idle_seconds / 60) : 60;
      const raw = window.prompt(
        'Stop this POV after how many minutes with every VM idle (CPU and network quiet)?\n' +
        '30 to 1440. 0 turns idle suspend off.',
        String(cur));
      if (raw === null) return;
      const minutes = parseInt(raw.trim() || '0', 10);
      if (Number.isNaN(minutes) || minutes < 0) {
        this.error = `${raw} is not a number of minutes`;
        return;
      }
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/idle-suspend`,
                                     { seconds: minutes * 60 });
        this.notice = `${env.name}: ` + (data.suspend_on_idle_seconds
          ? `stops after ${minutes} minutes idle`
          : 'idle suspend off');
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // The customer-engagement cell. Grey until they have done something, green once
    // they ticked a use case themselves -- the one signal that is evidence.
    engagementLabel(g) {
      return { active: 'active', signed_in: 'signed in', not_signed_in: 'never signed in',
               no_login: 'no login' }[(g || {}).state] || '—';
    },

    engagementClass(g) {
      const s = (g || {}).state;
      if (s === 'active') return 'text-green-700';
      if (s === 'not_signed_in') return 'text-amber-700';
      if (s === 'signed_in') return 'text-gray-600';
      return 'text-gray-300';
    },

    engagementTitle(g) {
      const e = g || {};
      if (!e.logins_issued) return 'No customer login has been issued for this POV';
      return `${e.logins_used} of ${e.logins_issued} login(s) used` +
             (e.customer_ticks ? ` · ${e.customer_ticks} use case(s) ticked by the customer` : '');
    },

    engagementAgo(g) {
      const d = (g || {}).idle_days;
      if (d === null || d === undefined) return '';
      return d === 0 ? 'today' : (d === 1 ? '1 day ago' : d + ' days ago');
    },

    // The one-off warm-up. Prompts, like setSchedule() above. The time is typed in the
    // browser's own timezone, which is sent with it, so "14:00" means 14:00 where the SE
    // is sitting -- the time on their calendar invite.
    async setWake(env) {
      const cur = env.wake || {};
      const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
      const pad = n => String(n).padStart(2, '0');
      const local = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
                         `${pad(d.getHours())}:${pad(d.getMinutes())}`;
      let suggested;
      if (cur.booked && cur.demo_at) {
        suggested = local(new Date(cur.demo_at));
      } else {
        const t = new Date(Date.now() + 24 * 3600 * 1000);
        t.setHours(14, 0, 0, 0);
        suggested = local(t);
      }
      const when = window.prompt(
        `When does the demo start? YYYY-MM-DD HH:MM, in your timezone (${tz}).\n` +
        (cur.booked ? 'Leave blank to cancel the booked warm-up.' : 'Leave blank to cancel.'),
        suggested);
      if (when === null) return;
      let lead = null;
      if (when.trim()) {
        const answer = window.prompt(
          'Start it how many minutes before? A suspended lab can take several minutes ' +
          'to resume.', String(cur.lead_minutes || 20));
        if (answer === null) return;
        lead = answer.trim() ? Number(answer.trim()) : null;
        if (lead !== null && !Number.isInteger(lead)) {
          this.error = 'Minutes must be a whole number.';
          return;
        }
      } else if (!cur.booked) {
        return;
      }
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/wake-at`, {
          demo_at_local: when.trim().replace(' ', 'T'),
          timezone: tz,
          lead_minutes: lead,
        });
        const w = data.wake || {};
        this.notice = `${env.name}: ` + (w.booked
          ? `starts ${this.wakeWhen(w.wake_at)} for a demo at ${this.wakeWhen(w.demo_at)}`
          : 'warm-up cancelled') +
          ((data.warnings || []).length ? '. Note: ' + data.warnings.join(' ') : '');
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // A booking's time, in the browser's zone: "Thu 22 Oct 13:40".
    wakeWhen(iso) {
      const t = iso ? new Date(iso) : null;
      if (!t || Number.isNaN(t.getTime())) return '—';
      return t.toLocaleString(undefined, { weekday: 'short', day: 'numeric', month: 'short',
                                           hour: '2-digit', minute: '2-digit' });
    },

    // Red once over the cap, amber past the warning threshold, plain otherwise. Grey when
    // there is no cap at all — the figure is still worth showing, it just is not measured
    // against anything.
    spendClass(env) {
      const s = env.spend || {};
      if (!s.capped) return 'text-gray-400';
      if (s.over) return 'text-red-600 font-medium';
      if (s.percent >= s.warn_percent) return 'text-amber-600';
      return 'text-gray-600';
    },

    // A prompt, matching setExpiry() and setSchedule() beside it: this page has no modal
    // machinery, and a one-field form does not justify inventing some.
    async setSpendCap(env) {
      const s = env.spend || {};
      const answer = window.prompt(
        `Cap this POV's estimated spend at how many US dollars?\n` +
        `It has accrued about $${(s.spent_usd || 0).toFixed(2)} so far. ` +
        `Blank clears the cap.\n\n` +
        `This is a LIST-PRICE estimate, not a bill — no discounts, credits or free tier.`,
        s.cap_usd ? String(s.cap_usd) : '');
      if (answer === null) return;
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/spend-cap`,
                                     { cap_usd: answer.trim() ? Number(answer) : null });
        this.notice = `${env.name}: ${data.spend.summary}`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    // A prompt, like setSpendCap() above. The server refuses anyone who could not then
    // open the POV (wrong workgroup, a picker that hides it, no POV role), so the only
    // thing worth saying up front is what the CURRENT owner loses.
    async handOff(env) {
      const answer = window.prompt(
        `Hand ${env.name} to which user? Enter their dashboard username.

` +
        `They become its owner. ${env.created_by || 'The current owner'} keeps access ` +
        `only through a POV role that reaches every POV, or their POV access picker.`,
        '');
      if (answer === null || !answer.trim()) return;
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/owner`,
                                     { username: answer.trim() });
        this.notice = `${env.name}: now owned by ${data.environment.created_by}`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async setExpiry(env) {
      const answer = window.prompt(
        'Auto-delete this POV in how many hours from now? ' +
        'Blank cancels. "never" clears the timer (needs the never permission).',
        '');
      if (answer === null || !answer.trim()) return;
      const raw = answer.trim();
      const body = raw.toLowerCase() === 'never'
        ? { never: true }
        : { extend_hours: Number(raw) };
      if (!body.never && !Number.isInteger(body.extend_hours)) {
        this.error = 'Hours must be a whole number, or "never".';
        return;
      }
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/expiry`, body);
        const exp = data.expiry && data.expiry.expires_at;
        // A clamp is reported rather than hidden: the server may have shortened this
        // against max_total_hours, and finding that out later is worse.
        this.notice = `${env.name}: ` +
          (exp ? `auto-deletes ${exp.slice(0, 16).replace('T', ' ')}` : 'timer cleared') +
          (data.expiry && data.expiry.clamped ? ' (clamped by policy)' : '');
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async share(env) {
      if (env.share_url &&
          !confirm(`${env.name} already has a live link. Re-sharing publishes a NEW URL ` +
                   `and password and stops the current one working. Continue?`)) return;
      // Blank means "decide for me" — the POV's own auto-delete date if it has one,
      // otherwise the server default. There is no "never", by design.
      const answer = window.prompt(
        'How many days should the link last? (blank = default)', '');
      if (answer === null) return;
      const days = answer.trim() ? Number(answer.trim()) : null;
      if (days !== null && !Number.isInteger(days)) {
        this.error = 'Days must be a whole number.';
        return;
      }
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/share`, { days });
        // The password is returned exactly once, here. Shown rather than stored in the
        // page state so it does not survive the next re-render — and it is re-readable
        // from the reveal button afterwards, so nothing is lost by that.
        this.notice = `${env.name}: shared until ` +
                      `${(data.share.share_expires_at || '').slice(0, 10)}. ` +
                      `Password: ${data.share.password}`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async unshare(env) {
      if (!confirm(`Revoke the share link for ${env.name}? The customer's URL stops working immediately.`)) return;
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/managed/${env.id}/share`, null, 'DELETE');
        this.notice = `${env.name}: share link revoked.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async revealShare(env) {
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/share/reveal`, null);
        this.notice = `${env.name} share password: ${data.password}`;
      } catch (e) { this.error = e.message; }
    },

    async copyShare(env) {
      try {
        await navigator.clipboard.writeText(env.share_url);
        this.notice = `${env.name}: link copied.`;
      } catch (e) {
        // The clipboard API needs a secure context, and a dashboard reached over plain
        // http has none. Showing the URL beats a silent no-op.
        this.notice = `${env.name}: ${env.share_url}`;
      }
    },

    async wireup(env) {
      this.error = ''; this.notice = '';
      try {
        const data = await this.post(`/api/pov/managed/${env.id}/wireup`, null);
        const also = [env.ps_onboard_ready ? 'Password Safe' : '',
                      env.entitle_ready ? 'Entitle' : ''].filter(Boolean);
        this.notice = `${env.name}: wiring ${env.vm_count || 0} VM(s) into PRA` +
                      (also.length ? ' and ' + also.join(' and ') : '') +
                      ` — watch job ${data.job_id}. A VM already wired is skipped, not doubled.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async brokerRun(env) {
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/managed/${env.id}/broker`, null);
        // No duration here: the wait is derived server-side from the enrolment code's
        // TTL, and a number typed into the UI is one that drifts the moment that changes.
        this.notice = `${env.name}: installing the control node's agent. It waits for the agent ` +
                      `to enrol — watch the job for progress.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },

    async destroy(env) {
      if (!confirm(`Destroy ${env.name}? This deletes the environment and everything in it on the platform. It cannot be undone.`)) return;
      this.error = ''; this.notice = '';
      try {
        await this.post(`/api/pov/managed/${env.id}`, null, 'DELETE');
        this.notice = `${env.name}: destroying.`;
        await this.load();
      } catch (e) { this.error = e.message; }
    },
  };
}
