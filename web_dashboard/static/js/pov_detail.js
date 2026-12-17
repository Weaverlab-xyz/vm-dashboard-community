// The POV detail page (templates/pov/detail.html): the povDetail() Alpine component.
// Moved out of the template so it can be linted and read as the program it is. The one
// value Jinja used to fill in, the POV types, now arrives as window.__povUseCasePresets
// from a one-line inline script in the template (autoescape is right for that, and
// would not be for a script body).
  function povDetail(envId) {
    return {
      envId: envId,
      loading: true,
      error: '',
      // The guest-step form. Kept flat rather than an object so a half-filled form
      // survives a reload of `env` -- which happens on every save.
      stepVm: '',
      stepAsset: '',
      stepArgs: '',
      stepAssets: [],
      // Add-VMs. `addPicked` is bound by x-model on checkboxes, so it must start as an
      // array or the first tick replaces it with a scalar.
      addTemplate: '',
      addTemplates: [],
      addVmChoices: [],
      addPicked: [],
      addPowerOn: true,
      // Password Safe readiness. `psConfig` is null until somebody presses Check, which
      // is what the button's own label reads off.
      psConfig: null,
      // "Set up missing items": the plan the server returned, the operator's picks, and
      // what the last apply reported. Nothing is written until applyPsBootstrap().
      psPlan: null,
      psPick: {},
      psOpts: { domain: '', workgroup: '', ad_username: '', ad_password: '', groups: '' },
      psBootResult: null,
      psRules: [],
      psRule: '',
      psBusy: false,
      praPsBusy: false,
      praPsResult: null,
      adForm: { domain: '', dc_vm: '', entries: '', loaded: false },
      adBusy: false,
      dbDomain: '',
      dbBusy: false,
      busy: '',
      notice: '',
      env: null,
      // The tenant registry, only so the Setup tab can name a tenant rather than say "set".
      tenants: [],
      groups: [],
      products: {},
      summary: { done: 0, skipped: 0, total: 0, cards: 0 },
      accessors: [],
      summary_: null,
      accessorForm: { email: '', full_name: '', days: null },
      minting: false,
      registering: false,
      // The one password this page ever holds, and only until the next render of anything
      // else. Never fetched, never re-fetched: it exists in the create response and
      // nowhere on the server in readable form.
      minted: null,
      // The PRA vendor card. `vendorMinted` is the same one-render-only contract as
      // `minted` above, for a credential into the customer's NETWORK rather than into
      // this dashboard — nothing on the server can serve it again.
      vendorForm: { days: null, network_restrictions: '' },
      vendorInvite: { email: '', full_name: '' },
      vendorBusy: false,
      vendorMinted: null,
      tab: 'overview',
      // The step whose button was just pressed, so only that row says "Working…".
      stepBusy: '',
      // The "Use cases chosen" step's picker. `scopeGroups` is the whole catalog
      // (use-cases?all=1); `scopeDraft` is unsaved until Save.
      useCasePresets: window.__povUseCasePresets || [],
      scopeProducts: [
        { key: 'pra', label: 'PRA', tenant: 'pra_tenant_id' },
        { key: 'password_safe', label: 'Password Safe', tenant: 'ps_tenant_id' },
        { key: 'entitle', label: 'Entitle', tenant: 'entitle_tenant_id' },
        { key: 'insights', label: 'Insights', tenant: 'insights_tenant_id' },
        { key: 'epml', label: 'EPM-L', tenant: 'epml_tenant_id' },
        { key: 'epmw', label: 'EPM-W', tenant: 'epmw_tenant_id' },
      ],
      scopeOpen: false,
      scopeSaving: false,
      scopeGroups: [],
      scopeDraft: { products: [], excluded: [] },
      _stepPoll: null,
      // Every tab the page can show. The product tabs (Insights, Endpoint, EPM-W) belong to
      // a tenant this POV may not have: they appear only once one is chosen on Setup.
      _tabs: [
        { id: 'setup',     label: 'Setup' },
        { id: 'overview',  label: 'Overview' },
        { id: 'vms',       label: 'VMs' },
        { id: 'wired',     label: 'Readiness' },
        { id: 'share',     label: 'Share' },
        { id: 'use-cases', label: 'Use cases' },
        { id: 'insights',  label: 'Insights', tenant: 'insights_tenant_id' },
        { id: 'endpoint',  label: 'Endpoint', tenant: 'epml_tenant_id' },
        { id: 'epmw',      label: 'EPM-W', tenant: 'epmw_tenant_id' },
        { id: 'access',    label: 'Access' },
        { id: 'summary',   label: 'Summary' },
      ],
      get tabs() {
        return this._tabs.filter(t => !t.tenant || (this.env && this.env[t.tenant]));
      },

      async init() {
        requireAuth();
        // The deep link is the whole reason a card's target is a fragment: a ready card on
        // this page links to /pov/<id>#wired, and landing on Overview instead would make
        // every card on the page point at the same screen.
        const hash = window.location.hash.slice(1);
        if (this._tabs.some(t => t.id === hash)) this.tab = hash;
        await Promise.all([this.loadEnv(), this.loadUseCases(), this.loadAccessors(),
                           this.loadSummary(), this.loadStepAssets(), this.loadTenants(),
                           this.readyLoad(), this.seedLoad()]);
        if (this.ready && this.ready.running) this.readyWatch();
        // After loadEnv, not beside it: the template list is only fetched for a platform
        // that can merge one, and that answer arrives with the environment.
        await this.loadTemplates();
        // A POV still being set up opens on the guided ladder; a finished one on Overview.
        // A deep link always wins.
        if (!this._tabs.some(t => t.id === hash) && this.env && this.env.setup
            && !this.env.setup.complete) this.tab = 'setup';
        // A deep link to a product tab this POV has no tenant for lands on Overview.
        if (!this.tabs.some(t => t.id === this.tab)) this.tab = 'overview';
        this.watchSetup();
        this.loading = false;
      },

      // ── Setup ladder ------------------------------------------------------
      //
      // Every handler is HERE, on this component, rather than borrowed from the POV list
      // page: a method called across components is a dead button (see the Alpine mixin
      // note in static/js/app.js). Steps that need a form the list page already owns —
      // the Resource Broker's installer, zone and key — link to it with the editor open.

      // ── The list row's columns, on the ladder ------------------------------
      //
      // Each returns [{text, tone}] built from fields the row already carries, mirroring
      // what the POV list's columns render. Read-only: the editors stay on the list page.

      async loadTenants() {
        try {
          const res = await this.apiFetch('/api/pov/tenants');
          this.tenants = res.ok ? ((await res.json()).tenants || []) : [];
        } catch (e) { this.tenants = []; }
      },

      tenantName(kind) {
        const id = this.env[(kind === 'password_safe' ? 'ps' : kind) + '_tenant_id'];
        if (!id) return '';
        const found = this.tenants.find(t => t.id === id);
        return found ? found.name : '(unknown)';
      },

      toneClass(tone) {
        return { ok: 'text-green-700', warn: 'text-amber-700', bad: 'text-red-600',
                 muted: 'text-gray-400' }[tone] || 'text-gray-600';
      },

      // ── Ready for demo ----------------------------------------------------
      //
      // `ready` is GET .../ready: stored results only. readyRun() queues the job that
      // refreshes them and readyWatch() re-reads until it is no longer running.
      ready: null,
      readyBusy: false,
      readyDemoAt: '',
      _readyPoll: null,

      async readyLoad() {
        try {
          let url = `/api/pov/managed/${this.envId}/ready`;
          if (this.readyDemoAt) {
            const when = new Date(this.readyDemoAt);
            if (!Number.isNaN(when.getTime())) url += '?demo_at=' + encodeURIComponent(when.toISOString());
          }
          const res = await this.apiFetch(url);
          if (res.ok) this.ready = (await res.json()).ready;
        } catch (e) { /* the panel stays as it was; the rest of the page is unaffected */ }
      },

      async readyRun() {
        this.error = ''; this.notice = '';
        this.readyBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/ready/run`, { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not start the check (${res.status}).`);
          await this.readyLoad();
          this.readyWatch();
        } catch (e) {
          this.error = e.message;
        } finally {
          this.readyBusy = false;
        }
      },

      // Every 3s for up to three minutes. The env is re-read when it ends too: the check
      // refreshes the runstate and the PRA->PS counts the rest of the page shows.
      readyWatch() {
        if (this._readyPoll) clearInterval(this._readyPoll);
        let left = 60;
        this._readyPoll = setInterval(async () => {
          await this.readyLoad();
          left -= 1;
          if (left <= 0 || !(this.ready && this.ready.running)) {
            clearInterval(this._readyPoll);
            this._readyPoll = null;
            await this.loadEnv();
          }
        }, 3000);
      },

      readyLabel(status) {
        return { ok: 'Ready', warn: 'Needs attention', fail: 'Not ready',
                 unknown: 'Not checked' }[status] || 'Not checked';
      },

      readyBadgeClass(status) {
        return { ok: 'bg-green-50 text-green-800 border-green-200',
                 warn: 'bg-amber-50 text-amber-800 border-amber-200',
                 fail: 'bg-red-50 text-red-700 border-red-200' }[status]
               || 'bg-gray-50 text-gray-600 border-gray-200';
      },

      readyDotClass(status) {
        return { ok: 'bg-green-500', warn: 'bg-amber-500', fail: 'bg-red-500' }[status]
               || 'bg-gray-300';
      },

      readyAgo(iso) {
        const t = Date.parse(iso);
        if (Number.isNaN(t)) return '';
        const mins = Math.round((Date.now() - t) / 60000);
        if (mins < 1) return 'just now';
        if (mins < 90) return mins + ' min ago';
        const hrs = Math.round(mins / 60);
        return hrs < 48 ? hrs + ' h ago' : Math.round(hrs / 24) + ' days ago';
      },

      readyRanAt() {
        const at = this.ready && this.ready.last_run && this.ready.last_run.finished_at;
        let line = at ? 'last full check ' + this.readyAgo(at) : 'never fully checked';
        // A check a booked warm-up queued for just before the demo.
        const booked = this.ready && this.ready.booked_for;
        if (booked) {
          const t = new Date(booked);
          if (!Number.isNaN(t.getTime())) {
            line += ' · next check ' + t.toLocaleString(undefined,
              { weekday: 'short', hour: '2-digit', minute: '2-digit' });
          }
        }
        return line;
      },

      // ── Sample activity ---------------------------------------------------
      //
      // GET .../seeds is stored state only; seedRun() queues the job and seedWatch()
      // re-reads until it ends.
      seeds: [],
      seedRunning: '',
      seedBusy: '',
      _seedPoll: null,

      async seedLoad() {
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/seeds`);
          if (!res.ok) return;
          const data = await res.json();
          this.seeds = data.seeds || [];
          this.seedRunning = data.running || '';
        } catch (e) { /* the card stays as it was */ }
      },

      async seedRun(sd) {
        if (!confirm(`${sd.label}: this writes ${sd.writes} into this POV's own tenant. ` +
                     `It cannot be removed from the tenant's history afterwards. Continue?`)) return;
        this.error = ''; this.notice = '';
        this.seedBusy = sd.id;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/seeds/${sd.id}`,
                                          { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not start it (${res.status}).`);
          this.notice = `${sd.label}: running — job ${data.job_id}.`;
          this.seedRunning = data.job_id;
          this.seedWatch();
        } catch (e) {
          this.error = e.message;
        } finally {
          this.seedBusy = '';
        }
      },

      seedWatch() {
        if (this._seedPoll) clearInterval(this._seedPoll);
        let left = 40;
        this._seedPoll = setInterval(async () => {
          await this.seedLoad();
          left -= 1;
          if (left <= 0 || !this.seedRunning) {
            clearInterval(this._seedPoll);
            this._seedPoll = null;
          }
        }, 3000);
      },

      seedLastLine(sd) {
        const l = sd.last || {};
        const when = l.at ? new Date(l.at + (/Z$/.test(l.at) ? '' : 'Z')).toLocaleString() : '';
        const tail = l.failed ? `, ${l.failed} refused${l.error ? ': ' + l.error : ''}` : '';
        return `Last run ${when}: ${l.ok || 0} done${tail}`;
      },

      // ── Power, on Setup and Overview -------------------------------------
      //
      // The list page's Start / Suspend, here so an SE working down the ladder does not
      // leave the POV to wake it. Same rules as the list: actionable only on an active (or
      // failed) POV, and BOTH buttons while the runstate is stale or unconfirmed -- gating
      // on a remembered value is what once hid Start from every POV the platform had
      // suspended on its idle timer.
      powerBusy: '',
      _powerPoll: null,
      STALE_AFTER_MS: 30 * 60 * 1000,

      powerActionable() {
        const s = (this.env || {}).status;
        return s === 'active' || s === 'failed';
      },

      staleRunstate() {
        const at = (this.env || {}).platform_seen_at;
        const seen = at ? Date.parse(at + 'Z') : NaN;
        return Number.isNaN(seen) || (Date.now() - seen) > this.STALE_AFTER_MS;
      },

      showStart() {
        return (this.env || {}).runstate !== 'running' || this.staleRunstate();
      },

      showSuspend() {
        return (this.env || {}).runstate === 'running' || this.staleRunstate();
      },

      async power(runstate) {
        this.error = ''; this.notice = '';
        this.powerBusy = runstate;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/power`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ runstate }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not change the power state (${res.status}).`);
          this.notice = `${this.env.name}: requested ${runstate} — job ${data.job_id}.`;
          this.watchPower(runstate);
        } catch (e) {
          this.error = e.message;
        } finally {
          this.powerBusy = '';
        }
      },

      // ── Power, one guest (VMs tab) ----------------------------------------
      //
      // Same gating as the header pair, per row: both buttons while the POV's runstate is
      // stale, otherwise the one that does something. Disabled while ANY power change is
      // in flight on this page, because the server refuses a second one on a POV anyway
      // and a refusal after a click is worse than a button that waits.
      vmPowerBusy: '',
      _vmPowerPoll: null,

      vmTransitional(vm) {
        return (vm.runstate || '') === 'busy';
      },

      showVmStart(vm) {
        return (vm.runstate || '') !== 'running' || this.staleRunstate();
      },

      showVmSuspend(vm) {
        return (vm.runstate || '') === 'running' || this.staleRunstate();
      },

      vmPowerEnabled(vm) {
        return this.powerActionable() && !this.powerBusy && !this.vmPowerBusy
          && !this.vmTransitional(vm);
      },

      vmPowerTitle(vm, verb) {
        if (!this.powerActionable()) return `Only an active POV can have a guest ${verb.toLowerCase()}ed`;
        if (this.vmTransitional(vm)) return 'This guest is changing state already';
        return `${verb} ${vm.name || vm.id} only. The Start and Suspend at the top act on the whole POV.`;
      },

      async powerVm(vm, runstate) {
        this.error = ''; this.notice = '';
        this.vmPowerBusy = vm.id + ':' + runstate;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/vms/${encodeURIComponent(vm.id)}/power`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ runstate }),
            });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not change the power state (${res.status}).`);
          this.notice = `${vm.name || vm.id}: requested ${runstate} — job ${data.job_id}.`;
          this.watchVmPower(vm.id, runstate);
        } catch (e) {
          this.error = e.message;
          this.vmPowerBusy = '';
        }
      },

      // Re-read the environment until THIS guest shows the state asked for, or five
      // minutes pass. A cloud has no suspend, so a suspended guest there reads "stopped".
      // The buttons stay locked until then: the job is one per POV.
      watchVmPower(vmId, runstate) {
        if (this._vmPowerPoll) clearInterval(this._vmPowerPoll);
        const want = runstate === 'running' ? ['running'] : ['suspended', 'stopped', 'halted'];
        let left = 60;
        this._vmPowerPoll = setInterval(async () => {
          await this.loadEnv();
          left -= 1;
          const vm = ((this.env || {}).vms || []).find(v => v.id === vmId);
          if (left <= 0 || !vm || want.includes(vm.runstate)) {
            clearInterval(this._vmPowerPoll);
            this._vmPowerPoll = null;
            this.vmPowerBusy = '';
          }
        }, 5000);
      },

      // The run schedule: when this POV starts (and, off Skytap, suspends) each day. Prompts,
      // matching the POV list page's editor; Skytap suspends itself, so it is only asked
      // for a start.
      async setSchedule() {
        const e = this.env || {};
        const cur = e.schedule || {};
        const startOnly = e.idle_suspend_by === 'platform';
        let suspend = '';
        if (!startOnly) {
          suspend = window.prompt('Suspend this POV at what local time each day? 24-hour HH:MM. ' +
            'Leave blank for a start-only schedule.', cur.suspend_at_local || '');
          if (suspend === null) return;
        }
        const resume = window.prompt('Start this POV at what local time each day? 24-hour HH:MM. ' +
          'Leave blank to remove the schedule.', cur.resume_at_local || '08:00');
        if (resume === null) return;
        let tz = '', days = '';
        if (suspend.trim() || resume.trim()) {
          tz = window.prompt('Which timezone? An IANA name, e.g. Europe/London. Blank means UTC.',
            cur.schedule_timezone || 'UTC');
          if (tz === null) return;
          days = window.prompt('Which days? Seven characters of 0 or 1, Monday first. ' +
            '1111100 is Mon-Fri, 1111111 is every day.', cur.schedule_days || '1111100');
          if (days === null) return;
        }
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/schedule`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              suspend_at_local: suspend.trim(), resume_at_local: resume.trim(),
              schedule_timezone: tz.trim(), schedule_days: days.trim(),
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not save the schedule (${res.status}).`);
          this.notice = data.schedule.scheduled ? data.schedule.summary : 'Run schedule removed.';
          await this.loadEnv();
        } catch (err) {
          this.error = err.message;
        }
      },

      destroyBusy: false,

      async destroy() {
        const e = this.env || {};
        if (!confirm(`Destroy ${e.name}? This deletes the environment and everything in it on the platform. It cannot be undone.`)) return;
        this.error = ''; this.notice = '';
        this.destroyBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}`, { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not destroy this POV (${res.status}).`);
          this.notice = `${e.name}: destroying — job ${data.job_id}.`;
          await this.loadEnv();
        } catch (err) {
          this.error = err.message;
        } finally {
          this.destroyBusy = false;
        }
      },

      // Re-read the row until the reconcile reports the state asked for, or two minutes
      // pass. The row, not the platform: it is what every other reader of this POV sees.
      watchPower(runstate) {
        if (this._powerPoll) clearInterval(this._powerPoll);
        let left = 24;
        this._powerPoll = setInterval(async () => {
          await this.loadEnv();
          left -= 1;
          if (left <= 0 || (this.env && this.env.runstate === runstate)) {
            clearInterval(this._powerPoll);
            this._powerPoll = null;
          }
        }, 5000);
      },

      seenAgo() {
        const at = this.env.platform_seen_at;
        const seen = at ? Date.parse(at + 'Z') : NaN;
        if (Number.isNaN(seen)) return 'not confirmed';
        const mins = Math.max(0, Math.round((Date.now() - seen) / 60000));
        if (mins < 1) return 'confirmed just now';
        if (mins < 60) return `confirmed ${mins}m ago`;
        const hrs = Math.round(mins / 60);
        return hrs < 24 ? `confirmed ${hrs}h ago` : `confirmed ${Math.round(hrs / 24)}d ago`;
      },

      get glanceFacts() {
        const e = this.env || {};
        const vms = e.vm_count || 0;
        const uc = e.use_cases || {};
        const power = [{ text: e.runstate || '—' }, { text: this.seenAgo(), tone: 'muted' }];
        if (e.rate_limited) power.push({ text: 'rate-limited', tone: 'warn' });
        if (e.platform_missing) power.push({ text: 'gone from the platform', tone: 'bad' });
        const tenants = [['pra', 'PRA'], ['password_safe', 'PS'], ['entitle', 'Entitle'], ['insights', 'Insights'], ['epml', 'EPM-L'], ['epmw', 'EPM-W']]
          .map(([k, short]) => {
            const name = this.tenantName(k);
            return { text: short + ': ' + (name || '—'), tone: name ? '' : 'muted' };
          });
        let sleeps;
        if (e.suspend_on_idle_seconds && e.idle_suspend_by !== 'dashboard') {
          sleeps = [{ text: Math.round(e.suspend_on_idle_seconds / 60) + ' min idle' }];
          // The platform suspends itself; the dashboard's schedule only starts it.
          if (e.schedule && e.schedule.scheduled) {
            sleeps.push({ text: 'starts ' + e.schedule.resume_at_local + ' (' + e.schedule.schedule_timezone + ')' });
          }
        } else if (e.schedule && e.schedule.scheduled) {
          sleeps = [{ text: e.schedule.suspend_at_local
                            ? e.schedule.suspend_at_local
                              + (e.schedule.resume_at_local ? '–' + e.schedule.resume_at_local : '')
                            : 'starts ' + e.schedule.resume_at_local }];
        } else if (!e.suspend_on_idle_seconds) {
          sleeps = [{ text: 'always on', tone: 'muted' }];
        } else {
          sleeps = [];
        }
        // A cloud's idle timer runs beside its schedule: both are the dashboard's.
        if (e.suspend_on_idle_seconds && e.idle_suspend_by === 'dashboard') {
          sleeps.push({ text: Math.round(e.suspend_on_idle_seconds / 60) + ' min idle' });
        }
        // A booked warm-up, set from the POV list's Sleeps column.
        if (e.wake && e.wake.booked) {
          const at = new Date(e.wake.wake_at);
          if (!Number.isNaN(at.getTime())) {
            sleeps.push({ text: 'warm-up ' + at.toLocaleString(undefined,
              { weekday: 'short', hour: '2-digit', minute: '2-digit' }) });
          }
        }
        let spend = [{ text: '—', tone: 'muted' }];
        if (e.spend_priced) {
          const s = e.spend || {};
          spend = [{ text: s.capped
            ? '$' + (s.spent_usd || 0).toFixed(0) + ' / $' + (s.cap_usd || 0).toFixed(0)
            : '$' + (s.spent_usd || 0).toFixed(0) }];
        }
        return [
          { label: 'Power', lines: power },
          { label: 'VMs', lines: [{ text: vms + ' in the environment' }] },
          { label: 'Tenants', lines: tenants },
          { label: 'Use cases', lines: [{ text: (uc.done || 0) + ' / ' + (uc.total || 0) + ' done' }]
              .concat(uc.skipped ? [{ text: uc.skipped + ' skipped', tone: 'muted' }] : []) },
          { label: 'Expires', lines: [!e.expiry_enabled
              ? { text: 'off', tone: 'muted' }
              : { text: e.expires_at ? e.expires_at.slice(0, 10) : 'never' }] },
          { label: 'Sleeps', lines: sleeps },
          { label: 'Spend', lines: spend },
          { label: 'Template', lines: [{ text: e.template_name || e.template_id || '—' }] },
          { label: 'Created by', lines: [{ text: e.created_by || '—' }] },
          { label: 'Customer', lines: this.engagementLines(e.engagement) },
        ];
      },

      // services/pov_engagement, as the glance row reads it. A login USED, not just
      // issued, and ticks the customer made themselves.
      engagementLines(g) {
        const e = g || {};
        if (!e.logins_issued) return [{ text: 'no login issued', tone: 'muted' }];
        const head = { active: { text: 'active', tone: 'ok' },
                       signed_in: { text: 'signed in, nothing ticked' },
                       not_signed_in: { text: 'never signed in', tone: 'warn' } }[e.state]
                     || { text: '—', tone: 'muted' };
        const out = [head, { text: e.logins_used + ' of ' + e.logins_issued + ' login(s) used', tone: 'muted' }];
        if (e.idle_days !== null && e.idle_days !== undefined) {
          out.push({ text: 'last seen ' + (e.idle_days === 0 ? 'today' : e.idle_days + 'd ago'),
                     tone: e.idle_days >= 7 ? 'warn' : 'muted' });
        }
        return out;
      },

      stepFacts(s) {
        const e = this.env || {};
        const vms = e.vm_count || 0;
        const out = [];
        if (s.key === 'use_cases') {
          const unticked = ((e.use_case_scope || {}).excluded || []).length;
          if (unticked) out.push({ text: unticked + ' use case' + (unticked === 1 ? '' : 's') + ' unticked', tone: 'muted' });
        } else if (s.key === 'environment') {
          out.push({ text: 'status ' + (e.status || '—') });
          if (e.provision_job_id) out.push({ text: 'provision job ' + e.provision_job_id, tone: 'muted' });
        } else if (s.key === 'guest_os') {
          out.push({ text: vms + ' VMs' });
          if (e.os_unknown_count) out.push({ text: e.os_unknown_count + ' with no OS', tone: 'warn' });
        } else if (s.key === 'broker') {
          const st = e.broker_status || 'none';
          out.push({ text: 'agent ' + st,
                     tone: st === 'online' ? 'ok' : st === 'revoked' ? 'bad' : st === 'none' ? 'muted' : 'warn' });
          if (e.broker_auth) out.push({ text: e.broker_auth === 'spiffe' ? 'SPIRE' : 'Ed25519' });
          out.push({ text: 'VM ' + (e.broker_vm_name || 'auto-detect'), tone: e.broker_vm_name ? '' : 'muted' });
        } else if (s.key === 'gateway') {
          out.push({ text: e.gateway_name ? 'Gateway ' + e.gateway_name : 'no Gateway named',
                     tone: e.gateway_name ? '' : 'muted' });
          if (e.gateway_name && !e.gateway_has_key) out.push({ text: 'no deploy key', tone: 'warn' });
          if (e.gateway_created) out.push({ text: 'created here', tone: 'muted' });
        } else if (s.key === 'rb_installer') {
          out.push(e.rb_asset ? { text: 'installer ' + e.rb_asset } : { text: 'no installer', tone: 'muted' });
          out.push(e.rb_has_key ? { text: 'key stored' } : { text: 'no key', tone: 'muted' });
        } else if (s.key === 'resource_broker') {
          out.push({ text: e.rb_asset ? 'installer ' + e.rb_asset : 'no installer chosen',
                     tone: e.rb_asset ? '' : 'muted' });
          out.push(e.rb_zone ? { text: 'zone ' + e.rb_zone } : { text: 'no zone', tone: 'warn' });
          out.push(e.rb_has_key ? { text: 'installer key stored' } : { text: 'no installer key', tone: 'warn' });
          if (e.ps_application_host_id) out.push({ text: 'app host ' + e.ps_application_host_id });
        } else if (s.key === 'entitle_agent' && e.entitle_tenant_id) {
          out.push(e.entitle_agent_token_name
            ? { text: 'agent ' + e.entitle_agent_token_name, tone: 'ok' }
            : { text: 'no agent', tone: 'warn' });
        } else if (s.key === 'wireup') {
          out.push({ text: 'PRA ' + (e.wired_count || 0) + ' / ' + vms });
          if (e.ps_onboard_ready) out.push({ text: 'PS ' + (e.onboarded_count || 0) + ' / ' + vms });
          if (e.entitle_ready) out.push({ text: 'Entitle ' + (e.entitle_count || 0) + ' / ' + vms });
          if (e.wiring_error_count) out.push({ text: e.wiring_error_count + ' with errors', tone: 'warn' });
          if (e.entitle_tenant_id) out.push(e.entitle_has_key
            ? { text: 'Entitle ssh key stored' } : { text: 'no Entitle ssh key', tone: 'warn' });
        } else if (s.key === 'pra_ps' && e.pra_tenant_id && e.ps_tenant_id) {
          out.push({ text: (e.pra_ps_linked_count || 0) + ' linked' });
          out.push({ text: (e.pra_ps_matched_count || 0) + ' seen by PRA' });
        } else if (s.key === 'share' && e.shareable) {
          if (e.share_url && !e.share_expired) out.push({ text: 'shared', tone: 'ok' });
          else if (e.share_expired) out.push({ text: 'expired', tone: 'warn' });
          else out.push({ text: 'not shared', tone: 'muted' });
          if (e.share_expires_at) out.push({ text: 'until ' + e.share_expires_at.slice(0, 10), tone: 'muted' });
        }
        return out;
      },

      stepActionLabel(s) {
        // The use-case choice stays changeable once made: a POV that starts as Password
        // Safe only can grow into Total PASM.
        if (s.key === 'use_cases' && s.state === 'done') return 'Change';
        // The OT adapter is the one step with something left to press once it is done: it
        // deploys in dry run, and going live is a second press.
        if (s.key === 'ot_adapter' && s.state === 'done') {
          return this.env.ot_adapter_dry_run ? 'Go live' : '';
        }
        if (s.state === 'done' || s.state === 'skipped') return '';
        if (s.key === 'pra_ps') return this.env.pra_ps_matched_count ? 'Link' : 'Check';
        const labels = {
          use_cases: 'Choose', vms: 'Set guest OS', broker: 'Install control node', gateway: 'Create & install',
          ui_robot_installer: 'Fetch installer',
          resource_broker: 'Configure', entitle_agent: 'Install agent', wireup: 'Wire up',
          share: 'Share', ot_adapter: 'Deploy adapter',
          ps_tenant: 'Set up', domain_build: 'Build the domain', domain_register: 'Add directory',
          ad_accounts: 'Create, vault and link',
        };
        if (s.state === 'configured') return s.key === 'gateway' ? 'Check' : '';
        return labels[s.action] || '';
      },

      async stepPost(url, body) {
        const res = await this.apiFetch(url, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: body ? JSON.stringify(body) : undefined,
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || `Request failed (${res.status}).`);
        return data;
      },

      async runStep(s) {
        const base = `/api/pov/managed/${this.envId}`;
        this.error = ''; this.notice = '';
        if (s.action === 'vms') { this.select('vms'); return; }
        if (s.action === 'resource_broker') {
          window.location.href = `/pov?edit=rb&env=${encodeURIComponent(this.envId)}`;
          return;
        }
        if (s.key === 'use_cases') { await this.openScope(); return; }
        if (s.action === 'ui_robot_installer') { await this.runRobot('installer'); return; }
        if (s.action === 'domain_register') { await this.openDomainRegister(); return; }
        if (s.action === 'ad_accounts') { await this.adAccountsStep(); return; }
        if (s.key === 'pra_ps') { await this.praPs(this.env.pra_ps_matched_count ? 'link' : 'check'); return; }
        this.stepBusy = s.key;
        try {
          if (s.key === 'gateway' && s.state === 'configured') {
            const res = await this.apiFetch(`${base}/gateway`);
            const data = await res.json().catch(() => ({}));
            this.notice = (data.gateway || {}).detail || data.detail || '';
          } else if (s.action === 'broker') {
            await this.stepPost(`${base}/broker`, null);
            this.notice = 'Installing the agent on the control node. It waits for the agent to enrol.';
          } else if (s.action === 'gateway') {
            const data = await this.stepPost(`${base}/gateway/create`, { name: '', install: true });
            this.notice = `Created Gateway ${(data.gateway || {}).gateway_name} in PRA; installing it on the control node.`;
          } else if (s.action === 'entitle_agent') {
            const vm = window.prompt(
              'Which Linux VM should host the Entitle agent? It installs single-node k3s there.',
              this.env.entitle_agent_vm_name || 'entitle');
            if (vm === null) return;
            await this.stepPost(`${base}/entitle-agent`, { vm_name: vm, install: true });
            this.notice = 'Installing the Entitle agent. This takes minutes.';
          } else if (s.key === 'ot_adapter') {
            // First press deploys in dry run, the adapter's own default; `Go live` on a done
            // step redeploys with real HMI grants, after saying what that means.
            const live = s.state === 'done';
            if (live && !window.confirm(
                'Let Entitle grants create real users on the HMI? Until now each grant has '
                + 'only reported what it would do.')) return;
            const data = await this.stepPost(`${base}/ot-adapter`, { dry_run: !live });
            this.notice = data.note || 'Deploying the HMI adapter.';
          } else if (s.action === 'ps_tenant') {
            // The tenant items the API lets this dashboard create. Goes through the same
            // endpoint as "Set up missing items", which audits it and records what it made.
            const data = await this.stepPost(`${base}/ps-config/bootstrap`,
              { keys: ['functional_accounts', 'user_groups'], options: {} });
            const rows = data.results || [];
            const bad = rows.filter(r => r.status === 'failed');
            if (bad.length) {
              this.error = 'Not everything could be created: '
                + bad.map(r => `${r.key} — ${r.detail}`).join('; ');
            } else {
              this.notice = `Password Safe tenant set up: ${rows.filter(r => r.status === 'created').length} created, `
                + `${rows.filter(r => r.status === 'exists').length} already there.`;
            }
          } else if (s.action === 'domain_build') {
            const data = await this.stepPost(`${base}/domain/build`, { domain: '' });
            this.notice = `Building ${data.domain} — job ${data.job_id}. The controller reboots, so this takes several minutes.`;
          } else if (s.action === 'wireup') {
            await this.stepPost(`${base}/wireup`, null);
            this.notice = 'Wiring the VMs. A VM already wired is skipped, not doubled.';
          } else if (s.action === 'share') {
            const answer = window.prompt('How many days should the link last? (blank = default)', '');
            if (answer === null) return;
            const days = answer.trim() ? Number(answer.trim()) : null;
            if (days !== null && !Number.isInteger(days)) { this.error = 'Days must be a whole number.'; return; }
            const data = await this.stepPost(`${base}/share`, { days });
            this.notice = `Shared until ${(data.share.share_expires_at || '').slice(0, 10)}. `
                        + `Password: ${data.share.password}`;
          }
        } catch (e) {
          this.error = e.message;
        } finally {
          this.stepBusy = '';
          await this.loadEnv();
          this.watchSetup();
        }
      },

      // Which robot task a step owns, or '' for a step with no robot behind it.
      robotTask(s) {
        if (!this.env.ui_robot_wanted) return '';
        if (s.key === 'rb_installer') return 'installer';
        return (s.key === 'pra_ps' && this.env.pra_tenant_id) ? 'integration' : '';
      },

      async runRobot(task) {
        this.stepBusy = 'robot'; this.error = ''; this.notice = '';
        try {
          const data = await this.stepPost('/api/pov/managed/' + this.envId + '/ui-robot', { task });
          this.notice = 'UI robot queued (job ' + data.job_id + '). Watch it on the Jobs page.';
        } catch (e) {
          this.error = e.message;
        } finally {
          this.stepBusy = '';
          await this.loadEnv();
          this.watchSetup();
        }
      },

      // Re-read the row while a step is in flight, so the ladder advances on its own.
      // Stops itself the moment nothing is running.
      watchSetup() {
        if (this._stepPoll || !(this.env && this.env.setup && this.env.setup.busy)) return;
        this._stepPoll = setInterval(async () => {
          await this.loadEnv();
          if (!(this.env && this.env.setup && this.env.setup.busy)) {
            clearInterval(this._stepPoll);
            this._stepPoll = null;
          }
        }, 5000);
      },

      // Same reason every other page carries its own: /api/ authenticates off the
      // Authorization header and the dashboard sets no cookie, so a bare fetch() is an
      // anonymous request. A 401 is a dead session, not a page error.
      async apiFetch(url, opts) {
        const o = opts || {};
        const token = Alpine.store('auth').token;
        const res = await fetch(url, {
          ...o,
          headers: { ...(o.headers || {}), ...(token ? { 'Authorization': `Bearer ${token}` } : {}) },
        });
        if (res.status === 401) Alpine.store('auth').logout();
        return res;
      },

      async loadEnv() {
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}`);
          if (!res.ok) {
            this.error = res.status === 404
              ? 'No such POV environment.'
              : `Could not load this POV (${res.status}).`;
            return;
          }
          this.env = (await res.json()).environment;
        } catch (e) {
          this.error = 'Could not load this POV.';
        }
      },

      // -- Password Safe readiness ------------------------------------------
      //
      // Both of these are LIVE reads against a customer's tenant, so they sit behind a
      // button rather than on init: the readiness read is eight collections, and doing it
      // on page load would charge every visit for something most visits do not look at.

      // The Setup tab's "Add directory": a POV that brings its own domain only needs its
      // directory in Password Safe, which is typed on the Readiness tab. Opens that form with the
      // one item chosen, through the usual preview-then-Create gate.
      async openDomainRegister() {
        this.select('wired');
        await this.loadPsConfig();
        await this.planPsBootstrap();
        if (!this.psPlan) return;
        if (this.$refs.psAdvanced) this.$refs.psAdvanced.open = true;
        Object.keys(this.psPick).forEach(k => { this.psPick[k] = (k === 'directories'); });
        this.notice = 'Name the domain, its workgroup and an admin login under Set up missing items, then Create.';
      },

      // The Setup tab's "Create, vault and link" for the domain's accounts. Needs the domain
      // and its controller saved first, which is a form on the Readiness tab.
      async adAccountsStep() {
        this.error = ''; this.notice = '';
        if (this.env.ad_accounts && this.env.ad_accounts.configured) {
          await this.adAccounts('run');
          return;
        }
        this.select('wired');
        this.notice = 'Name the domain and its controller under Domain accounts, then press Create, vault and link.';
      },

      // Tell the POV it does, or does not, need an optional step (a POV with no domain).
      async stepNeeded(s, needed) {
        this.error = ''; this.notice = '';
        try {
          const data = await this.stepPost(
            `/api/pov/managed/${this.envId}/setup/${s.key}/needed`, { needed });
          if (data.environment) Object.assign(this.env, data.environment);
        } catch (e) {
          this.error = e.message;
        }
      },

      // The items an operator can act on. `ok` needs no remedy, and showing one for it
      // would bury the four that matter under eight that do not.
      get psUnready() {
        if (!this.psConfig || !this.psConfig.reachable) return [];
        return this.psConfig.items.filter(i => i.state !== 'ok');
      },

      async loadPsConfig() {
        this.error = ''; this.notice = ''; this.psBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/ps-config`);
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            this.error = data.detail || `Could not read the tenant (${res.status}).`;
            return;
          }
          this.psConfig = data;
        } catch (e) {
          this.error = 'Could not read this POV\'s Password Safe tenant.';
        } finally {
          this.psBusy = false;
        }
      },

      // Tick or untick a setup step that has no API to check. Records the SE's word only.
      async tickPsStep(step, done) {
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/ps-setup/${step.key}/tick`,
            { method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ done }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not save the tick (${res.status}).`; return; }
        } catch (e) {
          this.error = 'Could not save the tick.';
          return;
        }
        await this.loadPsConfig();
      },

      // Re-run one creatable step: open the usual preview with only that item chosen, so
      // the write still goes through the plan-then-Create gate.
      async rerunPsStep(step) {
        await this.planPsBootstrap();
        if (!this.psPlan) return;
        Object.keys(this.psPick).forEach(k => { this.psPick[k] = (k === step.rerun); });
      },

      async planPsBootstrap() {
        this.error = ''; this.notice = ''; this.psBusy = true; this.psBootResult = null;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/ps-config/plan`, { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            this.error = data.detail || `Could not plan the setup (${res.status}).`;
            return;
          }
          this.psPlan = data;
          this.psPick = {};
          data.items.forEach(i => { this.psPick[i.key] = !!i.needed; });
        } catch (e) {
          this.error = 'Could not plan the Password Safe setup.';
        } finally {
          this.psBusy = false;
        }
      },

      async applyPsBootstrap() {
        const keys = Object.keys(this.psPick).filter(k => this.psPick[k]);
        if (!keys.length) { this.error = 'Choose at least one item to create.'; return; }
        this.error = ''; this.notice = ''; this.psBusy = true;
        try {
          const o = this.psOpts;
          const options = {
            domain: o.domain, workgroup: o.workgroup,
            ad_username: o.ad_username, ad_password: o.ad_password,
            groups: o.groups ? o.groups.split(',').map(s => s.trim()).filter(Boolean) : [],
          };
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/ps-config/bootstrap`,
            { method: 'POST', headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ keys, options }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            this.error = data.detail || `Could not set up the tenant (${res.status}).`;
            return;
          }
          this.psBootResult = data.results || [];
          this.psPlan = null;
          this.psOpts.ad_password = '';   // never kept in the page once sent
        } catch (e) {
          this.error = 'Could not set up this POV\'s Password Safe tenant.';
        } finally {
          this.psBusy = false;
        }
        await this.loadPsConfig();
      },

      // `which` is 'check' or 'link'. Both answer with the refreshed row, so the counts the
      // setup ladder reads move with the button rather than on the next reload.
      async praPs(which) {
        this.error = ''; this.notice = ''; this.praPsBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/pra-ps/${which}`,
                                          { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not ${which} (${res.status}).`; return; }
          if (data.environment) Object.assign(this.env, data.environment);
          this.praPsResult = data;
          this.notice = data.detail || (which === 'link'
            ? `Linked ${data.linked} of ${data.matched} account(s).` : '');
        } catch (e) {
          this.error = 'Could not reach the dashboard API.';
        } finally {
          this.praPsBusy = false;
        }
      },

      // Domain accounts: `save` stores the domain, controller and listed accounts; `run`
      // starts the job that creates, vaults and links them. The form fills from the saved
      // values once, so typing is never overwritten by a refresh.
      adFill() {
        const a = (this.env && this.env.ad_accounts) || {};
        if (this.adForm.loaded || !this.env) return;
        this.adForm = { domain: a.domain || '', dc_vm: a.dc_vm || '',
                        entries: a.entries_text || '', loaded: true };
      },

      async adAccounts(which) {
        this.error = ''; this.notice = ''; this.adBusy = true;
        try {
          let res;
          if (which === 'save') {
            res = await this.apiFetch(`/api/pov/managed/${this.envId}/ad-accounts`, {
              method: 'PUT',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ domain: this.adForm.domain, dc_vm: this.adForm.dc_vm,
                                     entries: this.adForm.entries }),
            });
          } else {
            res = await this.apiFetch(`/api/pov/managed/${this.envId}/ad-accounts/run`,
                                      { method: 'POST' });
          }
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not ${which} (${res.status}).`; return; }
          if (data.environment) Object.assign(this.env, data.environment);
          this.notice = which === 'save' ? 'Saved.'
            : `Creating, vaulting and linking the domain accounts — job ${data.job_id}.`;
        } catch (e) {
          this.error = 'Could not reach the dashboard API.';
        } finally {
          this.adBusy = false;
        }
      },

      // Build this POV's own domain on its domain-controller guest. A job; blank domain
      // means the default name. Re-runnable: it only does what is missing.
      async domainBuild() {
        this.error = ''; this.notice = ''; this.dbBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/domain/build`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain: this.dbDomain }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not build the domain (${res.status}).`; return; }
          this.notice = `Building ${data.domain} — job ${data.job_id}. It takes several minutes; `
            + 'the controller reboots.';
        } catch (e) {
          this.error = 'Could not reach the dashboard API.';
        } finally {
          this.dbBusy = false;
        }
      },

      async loadPsRules() {
        this.error = ''; this.notice = ''; this.psBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/ps-smart-rules`);
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            this.error = data.detail || `Could not read the Smart Rules (${res.status}).`;
            return;
          }
          this.psRules = data.rules || [];
          if (!this.psRules.length) this.notice = 'That tenant has no Smart Rules yet.';
        } catch (e) {
          this.error = 'Could not read the Smart Rules.';
        } finally {
          this.psBusy = false;
        }
      },

      async processPsRule() {
        this.error = ''; this.notice = ''; this.psBusy = true;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/ps-smart-rules/${this.psRule}/process`,
            { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            this.error = data.detail || `Could not process the rule (${res.status}).`;
            return;
          }
          const rule = this.psRules.find(r => String(r.id) === String(this.psRule));
          this.notice = `Queued ${rule ? rule.title : 'the rule'} in Password Safe. `
                      + `It processes tenant-side — re-check to see it land.`;
        } catch (e) {
          this.error = 'Could not process that Smart Rule.';
        } finally {
          this.psBusy = false;
        }
      },

      // -- adding VMs -------------------------------------------------------

      async loadTemplates() {
        // Only for a platform that can merge one into a live environment; on a cloud POV
        // the panel is hidden and this would be a call with nowhere to put its answer.
        if (!this.env.vm_add) { this.addTemplates = []; return; }
        try {
          const res = await this.apiFetch(
            `/api/pov/templates?platform=${encodeURIComponent(this.env.platform || '')}`);
          if (!res.ok) { this.addTemplates = []; return; }
          this.addTemplates = (await res.json()).templates || [];
        } catch (e) { this.addTemplates = []; }
      },

      async loadTemplateVms() {
        // Cleared on every change: a selection carried over from the previous template
        // would post ids that do not belong to the one now named.
        this.addPicked = [];
        this.addVmChoices = [];
        if (!this.addTemplate) return;
        try {
          const res = await this.apiFetch(
            `/api/pov/templates/${encodeURIComponent(this.addTemplate)}/vms`
            + `?platform=${encodeURIComponent(this.env.platform || '')}`);
          if (!res.ok) return;
          this.addVmChoices = (await res.json()).vms || [];
        } catch (e) { /* the picker stays empty and the button stays disabled */ }
      },

      async addVms() {
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/vms`,
            { method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ template_id: this.addTemplate,
                                     vm_ids: this.addPicked,
                                     power_on: !!this.addPowerOn }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not add VMs (${res.status}).`; return; }
          this.notice = `Copying ${this.addPicked.length} VM(s) — watch job ${data.job_id}. `
                      + `Press Rebuild control node afterwards to grant them.`;
          this.addPicked = [];
          await this.loadEnv();
        } catch (e) { this.error = 'Could not queue the VM copy.'; }
      },

      // -- guest steps ------------------------------------------------------
      //
      // The opt-in list is what widens the broker agent's policy.yaml grant, so ticking a
      // box here is a permission change and is treated as one: it posts immediately rather
      // than batching into the Run click, so an operator can tick and press Broker without
      // having chosen a file yet.

      isOptedIn(vm) {
        const name = (vm.name || '').toLowerCase();
        return (this.env.guest_step_vms || []).some(n => String(n).toLowerCase() === name);
      },

      async toggleOptIn(vm) {
        const name = vm.name || '';
        if (!name) return;
        const current = (this.env.guest_step_vms || []).map(String);
        const next = this.isOptedIn(vm)
          ? current.filter(n => n.toLowerCase() !== name.toLowerCase())
          : current.concat([name]);
        await this.saveSteps(next);
      },

      // What the empty box means for THIS guest, spelled out rather than left as "by OS":
      // an operator looking at the column should not have to know the rule to trust it.
      loginPlaceholder(vm) {
        if (!this.env.stored_credentials) return 'username';
        if (vm.os_family === 'windows') return 'administrator';
        if (vm.os_family === 'linux') return 'root';
        return 'by guest OS';
      },

      // Which stored credential a guest's runs use, when its box holds several the
      // guest-OS rule cannot separate. Posted on blur rather than batched into a Run
      // click, for the same reason the opt-in checkbox is: it is configuration the next
      // run reads, and an operator who typed it and walked away should not find it gone.
      //
      // The password goes only when its own box changed: omitted, the server keeps the
      // stored one, so renaming the account does not demand retyping it.
      async saveVmLogin(vm, withPassword = false) {
        this.error = ''; this.notice = '';
        const body = { login_username: vm.login_username || '' };
        if (withPassword) body.login_password = vm.login_password_new || '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/vms/${encodeURIComponent(vm.id)}/login`,
            { method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(body) });
          vm.login_password_new = '';
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not save (${res.status}).`; return; }
          this.env = data.environment || this.env;
          this.notice = data.note || '';
        } catch (e) {
          this.error = 'Could not reach the dashboard to save that login.';
        }
      },

      // Why the empty option shows the platform's own answer rather than a dash: the
      // control has to say what it is overriding, or clearing it looks like erasing the
      // OS rather than handing the question back.
      osTitle(vm) {
        if (vm.os_family_override) {
          return 'Set by an operator. The platform reported '
                 + (vm.os_family_reported || 'nothing') + '.';
        }
        if (vm.os_family_reported) return 'Reported by the lab platform.';
        return 'The lab platform did not report an OS for this guest, so the wire-up '
             + 'skips it and control node auto-detection will not consider it. Set it here.';
      },

      // What this guest runs, when the platform would not say. Posted on change for the
      // same reason the login box is: it is configuration the next run reads, and an
      // operator who set it and walked away should not find it gone.
      async saveVmOs(vm) {
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/vms/${encodeURIComponent(vm.id)}/os`,
            { method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ os_family: vm.os_family_override || '' }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not save (${res.status}).`; return; }
          this.env = data.environment || this.env;
          this.notice = data.note || '';
        } catch (e) {
          this.error = 'Could not reach the dashboard to save that OS.';
        }
      },

      // What the role adds, and how much of it the last Wire up built. Counts only -- the
      // items' Terraform state never leaves the server.
      cellRoleTitle(vm) {
        if (!vm.cell_role) {
          return 'An ordinary target. Pick a cell role when this guest runs the OT '
               + 'simulator or VyOS image, then press Wire up.';
        }
        const label = vm.cell_label || vm.cell_role;
        if (!vm.cell_items) return label + '. Adds no PRA items of its own.';
        return label + ': ' + (vm.cell_wired || 0) + ' of ' + vm.cell_items
             + ' extra PRA items built.';
      },

      async saveVmCellRole(vm) {
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/vms/${encodeURIComponent(vm.id)}/cell-role`,
            { method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ cell_role: vm.cell_role || '' }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            this.error = data.detail || `Could not save (${res.status}).`;
            // Re-read so the select shows what is actually stored, not the refused pick.
            await this.loadEnv();
            return;
          }
          this.env = data.environment || this.env;
          this.notice = data.note || '';
        } catch (e) {
          this.error = 'Could not reach the dashboard to save that cell role.';
        }
      },

      async saveSteps(vmNames) {
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/guest-step`,
            { method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ vm_names: vmNames, run: false }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not save (${res.status}).`; return; }
          this.env = data.environment || this.env;
        } catch (e) { this.error = 'Could not save the guest list.'; }
      },

      async loadStepAssets() {
        try {
          const res = await this.apiFetch('/api/config-mgmt/assets');
          if (!res.ok) { this.stepAssets = []; return; }
          const data = await res.json();
          const rows = data.assets || data || [];
          this.stepAssets = rows
            .map(a => (typeof a === 'string' ? a : (a.name || a.key || '')))
            .filter(n => n);
        } catch (e) { this.stepAssets = []; }
      },

      async runGuestStep() {
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/guest-step`,
            { method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ vm_name: this.stepVm, asset: this.stepAsset,
                                     arguments: this.stepArgs, run: true }) });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            // Every refusal from this endpoint names the remedy, so it is shown verbatim
            // rather than replaced with a status code.
            this.error = data.detail || `Could not run the step (${res.status}).`;
            return;
          }
          this.env = data.environment || this.env;
          this.notice = `Running ${this.stepAsset} on ${this.stepVm} — watch job ${data.job_id}.`;
        } catch (e) { this.error = 'Could not queue the step.'; }
      },

      // ── the "Use cases chosen" picker ──
      async openScope() {
        if (this.scopeOpen) { this.scopeOpen = false; return; }
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/use-cases?all=1`);
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not load the use cases (${res.status}).`);
          this.scopeGroups = data.groups || [];
          const scope = data.scope || {};
          this.scopeDraft = { products: [...(scope.products || [])],
                              excluded: [...(scope.excluded || [])] };
          this.scopeOpen = true;
        } catch (e) {
          this.error = e.message;
        }
      },

      scopePickPreset(p) {
        // A preset re-ticks every use case of its products: picking "Total PASM" means
        // the whole of it, whatever was unticked under the previous choice.
        this.scopeDraft = { products: [...p.products], excluded: [] };
      },

      scopePresetActive(p) {
        const chosen = this.scopeDraft.products;
        return chosen.length === p.products.length && p.products.every(x => chosen.includes(x));
      },

      scopeToggleProduct(key) {
        const chosen = this.scopeDraft.products;
        this.scopeDraft.products = chosen.includes(key)
          ? chosen.filter(x => x !== key)
          : this.scopeProducts.map(k => k.key).filter(x => x === key || chosen.includes(x));
      },

      // Every product the card names is chosen. A card naming none is about the
      // environment itself and is always offered.
      scopeCardSelectable(c) {
        return (c.products || []).every(p => this.scopeDraft.products.includes(p));
      },

      scopeToggleCard(c) {
        const ex = this.scopeDraft.excluded;
        this.scopeDraft.excluded = ex.includes(c.id) ? ex.filter(x => x !== c.id) : [...ex, c.id];
      },

      // 'all', 'some' or 'none' of the group's offered use cases ticked.
      scopeGroupState(g) {
        const offered = g.use_cases.filter(c => this.scopeCardSelectable(c));
        const ticked = offered.filter(c => !this.scopeDraft.excluded.includes(c.id)).length;
        if (!offered.length || ticked === 0) return 'none';
        return ticked === offered.length ? 'all' : 'some';
      },

      // All ticked unticks the whole heading; anything less ticks the whole heading.
      scopeToggleGroup(g) {
        const ids = g.use_cases.filter(c => this.scopeCardSelectable(c)).map(c => c.id);
        const rest = this.scopeDraft.excluded.filter(x => !ids.includes(x));
        this.scopeDraft.excluded = this.scopeGroupState(g) === 'all' ? [...rest, ...ids] : rest;
      },

      scopeSelectedCount() {
        let n = 0;
        for (const g of this.scopeGroups) {
          if (g.presenter) continue;
          for (const c of g.use_cases) {
            if (this.scopeCardSelectable(c) && !this.scopeDraft.excluded.includes(c.id)) n += 1;
          }
        }
        return n;
      },

      async saveScope() {
        this.scopeSaving = true;
        this.error = ''; this.notice = '';
        try {
          // Only unticks that are still visible are kept: a card hidden because its
          // product was dropped is out anyway, and storing it would silently hide it
          // again the day that product comes back.
          const visible = new Set(this.scopeGroups.flatMap(g => g.use_cases)
                                    .filter(c => this.scopeCardSelectable(c)).map(c => c.id));
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/use-case-scope`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ products: this.scopeDraft.products,
                                   excluded: this.scopeDraft.excluded.filter(id => visible.has(id)) }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not save the use cases (${res.status}).`);
          this.notice = `This POV now tests ${(data.scope || {}).label || 'the chosen use cases'}.`;
          this.scopeOpen = false;
          await Promise.all([this.loadEnv(), this.loadUseCases(), this.loadSummary()]);
        } catch (e) {
          this.error = e.message;
        } finally {
          this.scopeSaving = false;
        }
      },

      async loadUseCases() {
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/use-cases`);
          if (!res.ok) return;
          const data = await res.json();
          this.groups = data.groups || [];
          this.products = data.products || {};
          this.summary = data.summary || this.summary;
        } catch (e) {
          // Left silent on purpose: the environment above is the page, and a checklist
          // that failed to load must not replace it with an error.
        }
      },

      async loadSummary() {
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/summary`);
          if (!res.ok) return;
          this.summary_ = await res.json();
        } catch (e) {
          // Silent, like the others: the environment is the page.
        }
      },

      // Built in the browser from what is already loaded, and copied rather than
      // downloaded: the thing an SE does with this is paste it into a renewal note or a
      // CRM, and a file on disk is one more step to the same place.
      summaryMarkdown() {
        const s = this.summary_;
        if (!s) return '';
        const e = s.environment;
        const lines = [
          `# ${e.name}`,
          '',
          `- Ran on: ${e.platform}${e.template ? ' · ' + e.template : ''}`,
          `- Started: ${e.created_at ? e.created_at.slice(0, 10) : 'unknown'}`,
          `- Wired into: ${e.products.length ? e.products.join(', ') : 'nothing yet'}`,
          `- Covered: ${s.coverage.done} of ${s.coverage.total} in scope` +
            (s.coverage.skipped ? ` · ${s.coverage.skipped} skipped` : ''),
        ];
        if (s.customer.took_part) {
          lines.push(`- The customer worked the checklist themselves ` +
                     `(${s.customer.accessors_issued} login(s) issued)`);
        }
        const section = (title, rows) => {
          if (!rows.length) return;
          lines.push('', `## ${title}`, '');
          rows.forEach(r => {
            lines.push(`- **${r.title}** — ${r.group_label}` +
                       (r.by_kind === 'accessor' ? ' · marked by the customer' : ''));
            if (r.note) lines.push(`  > ${r.note.replace(/\n/g, ' ')}`);
          });
        };
        section('Covered', s.covered);
        section('Skipped', s.skipped);
        const orphans = s.notes.filter(
          n => !s.covered.some(c => c.id === n.id) && !s.skipped.some(k => k.id === n.id));
        section('Commented on, no verdict', orphans);
        return lines.join('\n');
      },

      signoffBusy: false,

      async signOff() {
        this.error = ''; this.notice = '';
        this.signoffBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/signoff`, { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not sign off (${res.status}).`);
          await this.loadSummary();
          this.notice = 'Signed off.';
        } catch (e) {
          this.error = e.message;
        } finally {
          this.signoffBusy = false;
        }
      },

      async withdrawSignoff(o) {
        if (!confirm('Withdraw this sign-off? It stays on the record, marked withdrawn.')) return;
        this.error = ''; this.notice = '';
        this.signoffBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/signoff/${o.id}`,
                                          { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.detail || `Could not withdraw it (${res.status}).`);
          await this.loadSummary();
        } catch (e) {
          this.error = e.message;
        } finally {
          this.signoffBusy = false;
        }
      },

      // A bare <a href> would be anonymous: the API takes a bearer header, no cookie.
      async downloadEvidence(fmt) {
        this.error = '';
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/evidence?fmt=${fmt}`);
          if (!res.ok) throw new Error(`Could not build the evidence report (${res.status}).`);
          const url = URL.createObjectURL(await res.blob());
          const a = document.createElement('a');
          a.href = url; a.download = `evidence-${this.envId.slice(0, 8)}.${fmt}`;
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        } catch (e) {
          this.error = e.message;
        }
      },

      copySummary() {
        this.copy(this.summaryMarkdown());
        this.notice = 'Summary copied.';
        setTimeout(() => { this.notice = ''; }, 2500);
      },

      async loadAccessors() {
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/accessors`);
          if (!res.ok) return;
          this.accessors = (await res.json()).accessors || [];
        } catch (e) {
          // Silent, like loadUseCases: the environment is the page, and a list that
          // failed to load must not replace it with an error.
        }
      },

      async registerIntegration() {
        this.registering = true;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/accessor-integration`, { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not register (${res.status}).`; return; }
          Object.assign(this.env, data);
        } catch (e) {
          this.error = 'Could not register the integration.';
        } finally {
          this.registering = false;
        }
      },

      async removeIntegration() {
        if (!confirm("Remove this POV's Entitle integration? Logins that already exist keep working.")) return;
        this.registering = true;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/accessor-integration`, { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not remove (${res.status}).`; return; }
          Object.assign(this.env, data);
        } catch (e) {
          this.error = 'Could not remove the integration.';
        } finally {
          this.registering = false;
        }
      },

      async mintAccessor() {
        this.minting = true;
        this.minted = null;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/accessors`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              email: this.accessorForm.email,
              full_name: this.accessorForm.full_name,
              days: this.accessorForm.days ? Number(this.accessorForm.days) : null,
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not create (${res.status}).`; return; }
          this.minted = { username: data.accessor.username, password: data.password };
          this.accessors = data.accessors || [];
          this.accessorForm = { email: '', full_name: '', days: null };
        } catch (e) {
          this.error = 'Could not create that accessor.';
        } finally {
          this.minting = false;
        }
      },

      async revokeAccessor(a) {
        if (!confirm(`Revoke ${a.username}? Their login stops working immediately.`)) return;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/accessors/${encodeURIComponent(a.id)}`,
            { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not revoke (${res.status}).`; return; }
          this.accessors = data.accessors || [];
          if (this.minted && this.minted.username === a.username) this.minted = null;
        } catch (e) {
          this.error = 'Could not revoke that accessor.';
        }
      },

      // -- the PRA vendor group ---------------------------------------------
      //
      // There is no loadVendor(): the service's describe() is merged into the POV row
      // payload, so loadEnv() already carries every vendor_* key. Every call below answers
      // with that same shape, which is why one Object.assign updates the whole card.

      // The remedy for a POV wired before per-POV Asset Groups: its items are rebuilt in a
      // group of its own so a vendor policy can name one POV. A job rather than a live
      // call — one terraform destroy and one apply per VM — so this reloads the row and
      // points at the job log instead of claiming a result it cannot see yet.
      async moveJumpGroup() {
        if (!confirm("Move this POV's jump items into an Asset Group of its own?\n\n"
                     + "Each item is destroyed and rebuilt, so nobody can launch a "
                     + "session on this POV until the job finishes.")) return;
        this.vendorBusy = true;
        this.error = ''; this.notice = '';
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/jump-group/move`, { method: 'POST' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not queue the move (${res.status}).`; return; }
          this.notice = `Moving this POV's jump items into pov-${this.env.name} — watch `
                      + `job ${data.job_id}. The vendor group can be created once it `
                      + `finishes.`;
          await this.loadEnv();
        } catch (e) {
          this.error = 'Could not queue the Asset Group move.';
        } finally {
          this.vendorBusy = false;
        }
      },

      async registerVendor() {
        this.vendorBusy = true;
        try {
          const prefixes = (this.vendorForm.network_restrictions || '')
            .split(',').map(s => s.trim()).filter(Boolean);
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/vendor`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              days: this.vendorForm.days ? Number(this.vendorForm.days) : null,
              network_restrictions: prefixes,
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not create the vendor group (${res.status}).`; return; }
          Object.assign(this.env, data);
        } catch (e) {
          this.error = 'Could not create the vendor group.';
        } finally {
          this.vendorBusy = false;
        }
      },

      async setVendorTotp(box) {
        // A refusal leaves the box where PRA actually is, not where the click put it.
        const enabled = !!box.checked;
        this.vendorBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/vendor/totp`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { box.checked = !enabled; this.error = data.detail || `Could not change the TOTP setting (${res.status}).`; return; }
          Object.assign(this.env, data);
        } catch (e) {
          box.checked = !enabled;
          this.error = 'Could not change the TOTP setting.';
        } finally {
          this.vendorBusy = false;
        }
      },

      async removeVendor() {
        if (!confirm("Remove this POV's PRA vendor group? Every vendor login in it stops working immediately.")) return;
        this.vendorBusy = true;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/vendor`,
                                          { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not remove (${res.status}).`; return; }
          Object.assign(this.env, data);
          this.vendorMinted = null;
        } catch (e) {
          this.error = 'Could not remove the vendor group.';
        } finally {
          this.vendorBusy = false;
        }
      },

      async mintVendorUser() {
        // PRA's VendorUser schema makes email_address required; without this the appliance
        // answers "Validation Failed" and names no field.
        if (!this.vendorInvite.email.trim()) {
          this.error = "PRA needs the vendor's email address on the account.";
          return;
        }
        this.vendorBusy = true;
        this.vendorMinted = null;
        try {
          const res = await this.apiFetch(`/api/pov/managed/${this.envId}/vendor/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              email: this.vendorInvite.email,
              full_name: this.vendorInvite.full_name,
            }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not create (${res.status}).`; return; }
          this.vendorMinted = { username: data.user.username, password: data.password };
          // The list only, never the whole body. A blanket Object.assign here would copy
          // `password` onto env, where a live credential would sit for the rest of the
          // page's life — vendorMinted above is the one place it belongs, and it is
          // cleared by the next action.
          this.env.vendor_users = data.vendor_users || [];
          this.env.vendor_user_count = data.vendor_user_count || 0;
          this.vendorInvite = { email: '', full_name: '' };
        } catch (e) {
          this.error = 'Could not create that vendor login.';
        } finally {
          this.vendorBusy = false;
        }
      },

      async revokeVendorUser(v) {
        if (!confirm(`Revoke ${v.username}? Their PRA login stops working immediately.`)) return;
        try {
          const res = await this.apiFetch(
            `/api/pov/managed/${this.envId}/vendor/users/${encodeURIComponent(v.id)}`,
            { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not revoke (${res.status}).`; return; }
          Object.assign(this.env, data);
          if (this.vendorMinted && this.vendorMinted.username === v.username) this.vendorMinted = null;
        } catch (e) {
          this.error = 'Could not revoke that vendor login.';
        }
      },

      // The Refresh button beside the tabs. Re-reads the STORED state the page loads on
      // init (never the live tenant reads, which stay behind their own buttons) so a tab
      // can be brought current without a reload. The product tabs are their own Alpine
      // components, so they are reached by an event, not a method call: each listener
      // pushes its promise onto `jobs` and the spinner waits for all of them.
      refreshing: false,
      async refreshTab() {
        if (this.refreshing) return;
        this.refreshing = true;
        try {
          const jobs = [this.loadEnv(), this.loadUseCases(), this.loadSummary(),
                        this.loadAccessors(), this.readyLoad(), this.seedLoad()];
          // Only if it was already read: it is a live call into the customer's tenant.
          if (this.tab === 'wired' && this.psConfig) jobs.push(this.loadPsConfig());
          window.dispatchEvent(new CustomEvent('pov-refresh', { detail: { tab: this.tab, jobs } }));
          await Promise.all(jobs);
        } finally {
          this.refreshing = false;
        }
      },

      select(id) {
        this.tab = id;
        // Written so a card's link is copyable and a reload lands where you were.
        history.replaceState(null, '', `#${id}`);
      },

      get productRows() {
        const p = this.products || {};
        return [
          { key: 'pra',           label: 'Privileged Remote Access', tenant: !!p.pra,           wired: !!p.wired },
          { key: 'password_safe', label: 'Password Safe',            tenant: !!p.password_safe, wired: !!p.onboarded },
          { key: 'entitle',       label: 'Entitle',                  tenant: !!p.entitle,       wired: !!p.entitle_wired },
          // Nothing is wired for Insights: the tenant is the whole of it.
          { key: 'insights',      label: 'Identity Security Insights', tenant: !!p.insights,    wired: !!p.insights_ready },
          { key: 'epml',          label: 'EPM for Linux',            tenant: !!p.epml,        wired: !!p.epml_ready },
          { key: 'epmw',          label: 'EPM for Windows',          tenant: !!p.epmw,        wired: !!p.epmw_ready },
        ];
      },

      // What this POV can actually run. A card with no tenant behind it is dropped rather
      // than stated: this page is the SE's working checklist, and the products an
      // evaluation does not include are already spelled out on the Overview tab — a wall
      // of rows nobody can tick only makes the list longer to read past.
      //
      // Same name and same body as the customer's page and the /use-cases lead, which is
      // now the one rule across all three surfaces rather than two of them.
      inScope(g) {
        return (g.use_cases || []).filter(c => c.state !== 'out_of_scope');
      },

      // The presenter's to-do list, drawn at the end of the Setup tab and nowhere else.
      get presenterGroups() {
        return this.groups.filter(g => g.presenter);
      },

      // The box is the source of truth for what the operator ASKED for; the server is the
      // source of truth for what happened. `change` gives us the former, `mark` gets the
      // latter, and the last line reconciles them — so a write that fails visibly reverts
      // rather than leaving a tick nothing recorded.
      async toggleDone(card, el) {
        await this.mark(card, el.checked ? 'done' : '');
        el.checked = card.progress.state === 'done';
      },

      // The reference format makes the whole row a click target, and on a dense list that
      // is the difference between a checklist and a form. Its rows hold nothing but prose,
      // though, and ours hold a title anchor, a Skip button and a Guide link — so this
      // refuses to hijack a click that already had a destination. Kept in JS rather than
      // inlined into @click so the guard is reviewable.
      rowClick(card, event) {
        if (event.target.closest('a, button, input, textarea, select, label')) return;
        this.mark(card, card.progress.state === 'done' ? '' : 'done');
      },

      // An empty `state` un-ticks. One handler for both buttons so the toggle can never
      // get into a state where a card is both done and skipped.
      async mark(card, state) {
        this.busy = card.id;
        const url = `/api/pov/managed/${this.envId}/use-cases/${encodeURIComponent(card.id)}`;
        try {
          const res = state
            ? await this.apiFetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ state: state }),
              })
            : await this.apiFetch(url, { method: 'DELETE' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) { this.error = data.detail || `Could not save (${res.status}).`; return; }
          card.progress = data.progress || { state: '', note: '', by: '', by_kind: '', at: '' };
          this.summary = data.summary || this.summary;
        } catch (e) {
          this.error = 'Could not save that.';
        } finally {
          this.busy = '';
        }
      },

      get origin() {
        return window.location.origin;
      },

      copy(text) {
        navigator.clipboard && navigator.clipboard.writeText(text);
      },
    };
  }
