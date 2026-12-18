/**
 * Infrastructure Management Dashboard - Alpine.js global store and utilities
 */

// ── Auth store ────────────────────────────────────────────────────────────────
document.addEventListener('alpine:init', () => {
    Alpine.store('auth', {
        token: localStorage.getItem('vm_cli_token') || null,
        username: localStorage.getItem('vm_cli_username') || null,
        workgroups: JSON.parse(localStorage.getItem('vm_cli_workgroups') || '[]'),
        isAdmin: localStorage.getItem('vm_cli_is_admin') === 'true',
        // A POV accessor: a prospect's ephemeral login, bound to one POV environment.
        // Held here ONLY so requireAuth can send them to their own page instead of a
        // dashboard that would refuse every call on it. It is not what confines them —
        // localStorage is editable by whoever holds it, and the real control is the path
        // allowlist in api/auth.get_current_user, which consults nothing the client sends.
        accessorEnvId: localStorage.getItem('vm_cli_accessor_env') || '',
        // The caller's EFFECTIVE permission map, as /api/auth/me reports it (role, own grid,
        // group mappings and Entitle grants already merged). Held so the UI can show what a
        // scope grants instead of hiding every scoped page behind isAdmin -- the APIs were
        // granting `pov_templates`, `agents`, `audit`... to non-admins whom the nav never
        // offered the page. DISPLAY ONLY, like isAdmin: it is editable localStorage, and
        // every route enforces its own require_permission whatever this says.
        permissions: (() => {
            try { return JSON.parse(localStorage.getItem('vm_cli_permissions') || '{}') || {}; }
            catch (e) { return {}; }
        })(),

        // Does the viewer hold `level` on `scope`? An administrator holds everything. An
        // empty map holds nothing -- the server's rule since empty stopped meaning
        // unrestricted (docs/admin/permissions.md) -- so a stale or missing copy hides a
        // link rather than showing one.
        can(scope, level) {
            if (this.isAdmin) return true;
            const levels = (this.permissions || {})[scope];
            return Array.isArray(levels) && levels.includes(level);
        },

        // Record what /api/auth/me said. One writer for both login paths and the refresh
        // below, so isAdmin and the map can never come from two different answers.
        applyProfile(me) {
            if (!me) return;
            this.isAdmin = !!me.is_admin;
            this.permissions = (me.permissions && typeof me.permissions === 'object') ? me.permissions : {};
            localStorage.setItem('vm_cli_is_admin', this.isAdmin ? 'true' : 'false');
            localStorage.setItem('vm_cli_permissions', JSON.stringify(this.permissions));
            localStorage.setItem('vm_cli_profile_at', String(Date.now()));
        },

        get isAccessor() {
            return !!this.accessorEnvId;
        },

        get isLoggedIn() {
            return !!this.token;
        },

        login(token, username, workgroups, isAdmin = false, accessorEnvId = '') {
            this.token = token;
            this.username = username;
            this.workgroups = workgroups;
            this.isAdmin = isAdmin;
            this.accessorEnvId = accessorEnvId || '';
            localStorage.setItem('vm_cli_token', token);
            localStorage.setItem('vm_cli_username', username);
            localStorage.setItem('vm_cli_workgroups', JSON.stringify(workgroups));
            localStorage.setItem('vm_cli_is_admin', isAdmin ? 'true' : 'false');
            localStorage.setItem('vm_cli_accessor_env', accessorEnvId || '');
        },

        logout() {
            this.token = null;
            this.username = null;
            this.workgroups = [];
            this.isAdmin = false;
            this.permissions = {};
            this.accessorEnvId = '';
            localStorage.removeItem('vm_cli_token');
            localStorage.removeItem('vm_cli_username');
            localStorage.removeItem('vm_cli_workgroups');
            localStorage.removeItem('vm_cli_is_admin');
            localStorage.removeItem('vm_cli_permissions');
            localStorage.removeItem('vm_cli_profile_at');
            localStorage.removeItem('vm_cli_accessor_env');
            // Per-page UI preferences, for the same reason as the persona cookies below:
            // per-BROWSER, so the next person to log in here would otherwise inherit this
            // user's hidden inventory columns and see a table missing data they never
            // chose to hide.
            localStorage.removeItem('vm_cli_inventory_cols');
            localStorage.removeItem('vm_cli_width');
            // Both persona cookies, not just the assigned one. These are per-BROWSER and
            // the next person to log in here would otherwise inherit this user's focus --
            // harmless (a persona grants nothing) but baffling, and it would make an
            // assignment look broken on any shared machine.
            window.clearPersonaCookies();
            window.location.href = '/login';
        },

        hasWorkgroup(wg) {
            return this.workgroups.includes(wg);
        }
    });
});

// ── API helper ────────────────────────────────────────────────────────────────
// ── Assigned persona ────────────────────────────────────────────────────────────
// The focus assigned to a user or their OIDC group, cached where the SERVER can read it.
//
// An HTML page load carries no identity in this app -- the token lives in localStorage and
// only rides /api/* XHR as a Bearer header -- so services/personas.resolve cannot ask who
// is asking. /api/auth/me can, and both login paths already call it for is_admin. This
// writes its answer into a cookie the nav's own server-side render then reads.
//
// A cookie rather than localStorage precisely BECAUSE the server has to see it. That is
// only acceptable while a persona cannot gate anything: the worst a forged value achieves
// is reordering your own nav. The day a persona can hide a page, this is wrong.
function setAssignedPersona(u) {
    const key = (u && u.persona) || '';
    const src = (u && u.persona_source) || '';
    // Written on every login, or CLEARED -- never merely left alone. An admin removing an
    // assignment has to actually take effect, and a stale cookie would outlive it.
    if (key && (src === 'user' || src === 'group')) {
        document.cookie = 'persona_assigned=' + encodeURIComponent(src + ':' + key)
                        + '; path=/; max-age=31536000; samesite=lax';
    } else {
        document.cookie = 'persona_assigned=; path=/; max-age=0; samesite=lax';
    }
}
window.setAssignedPersona = setAssignedPersona;

function clearPersonaCookies() {
    document.cookie = 'persona_assigned=; path=/; max-age=0; samesite=lax';
    document.cookie = 'persona=; path=/; max-age=0; samesite=lax';
}
window.clearPersonaCookies = clearPersonaCookies;

window.API = {
    async request(method, path, body = null, extraHeaders = {}) {
        const token = Alpine.store('auth').token;
        const opts = {
            method,
            headers: {
                'Content-Type': 'application/json',
                ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
                ...extraHeaders,
            },
        };
        if (body) opts.body = JSON.stringify(body);

        const resp = await fetch(path, opts);

        if (resp.status === 401) {
            Alpine.store('auth').logout();
            return null;
        }

        if (resp.status === 202) {
            // Accepted — e.g. a provision/decommission returning {ok, job_id, ...}.
            return await resp.json().catch(() => ({}));
        }

        if (!resp.ok) {
            const err = await resp.json().catch(() => ({ detail: resp.statusText }));
            const detail = err.detail;
            const message = typeof detail === 'string'
                ? detail
                // `reasons` before the HTTP fallback: the admission guardrail answers
                // {error, reasons: [...]} with no `message`, so every policy denial in
                // the product used to surface as a bare "HTTP 403" and the operator was
                // never told WHICH rule refused them. The reasons are already
                // human-readable strings written for exactly this.
                : (detail && detail.message)
                  || (detail && Array.isArray(detail.reasons) && detail.reasons.length
                        ? detail.reasons.join('; ')
                        : null)
                  || `HTTP ${resp.status}`;
            const e = new Error(message);
            // Entitle user-JIT Phase 4: expose request_access_url + missing
            // scope/level on the Error so callers can render a deep link.
            if (detail && typeof detail === 'object') {
                if (detail.code)               e.code             = detail.code;
                if (detail.request_access_url) e.requestAccessUrl = detail.request_access_url;
                if (detail.missing_scope)      e.missingScope     = detail.missing_scope;
                if (detail.missing_level)      e.missingLevel     = detail.missing_level;
                if (detail.error)              e.policyError      = detail.error;
                if (Array.isArray(detail.reasons)) e.reasons       = detail.reasons;
                // A change-window refusal carries the next occurrence so the caller can
                // offer "book it instead" rather than leaving the operator at a dead end.
                if (detail.schedule)           e.schedule         = detail.schedule;
            }
            // Hand the Error to toast() out of band, because no call site does: all
            // ~142 of them pass a STRING built from it (`toast(e.message, 'error')`,
            // `toast('Deploy failed: ' + e.message, 'error')`), which drops
            // requestAccessUrl one hop before the renderer. base.html's toast()
            // re-attaches the link from here — see the adoption rules there. Nulled
            // on a failure without a link so the stash always reflects the most
            // recent one. Pinned end to end in tests/toast_request_access_check.js.
            window.__lastApiError = e.requestAccessUrl ? { error: e, at: Date.now() } : null;
            throw e;
        }

        return resp.json();
    },

    // Send a Blob as the request body, unencoded. For the chunked-upload lane on
    // /storage: `request()` JSON.stringifies its body, and a 8 MiB slice through
    // JSON.stringify + base64 is the allocation the chunked lane exists to avoid.
    //
    // Not a bare fetch() at the call site, and that is the point of it living here: a
    // fetch() without this Authorization header is an ANONYMOUS request, which reads as a
    // 401 on a page the user is plainly logged into.
    async sendBlob(method, path, blob, extraHeaders = {}) {
        const token = Alpine.store('auth').token;
        const resp = await fetch(path, {
            method,
            headers: {
                'Content-Type': 'application/octet-stream',
                ...(token ? { 'Authorization': `Bearer ${token}` } : {}),
                ...extraHeaders,
            },
            body: blob,
        });
        if (resp.status === 401) {
            Alpine.store('auth').logout();
            return null;
        }
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({ detail: resp.statusText }));
            const detail = err.detail;
            // Same `reasons` fallback as `request` above, and for the same reason: an
            // upload refused by policy must say which rule refused it. Kept in step
            // with that one — tests/test_api_error_reasons.js pins both.
            throw new Error(typeof detail === 'string'
                ? detail
                : (detail && detail.message)
                  || (detail && Array.isArray(detail.reasons) && detail.reasons.length
                        ? detail.reasons.join('; ')
                        : null)
                  || `HTTP ${resp.status}`);
        }
        return resp.json();
    },

    get:    (path)        => API.request('GET',    path),
    post:   (path, body)  => API.request('POST',   path, body),
    put:    (path, body)  => API.request('PUT',    path, body),
    patch:  (path, body)  => API.request('PATCH',  path, body),
    del:    (path)        => API.request('DELETE', path),
    delete: (path)        => API.request('DELETE', path),  // alias — some templates use API.delete
    putBlob: (path, blob, headers) => API.sendBlob('PUT', path, blob, headers),
};

// ── File -> base64, for the JSON upload lanes ─────────────────────────────────
// Every upload in this app is base64-in-JSON rather than multipart (see the note on
// api/containers' import endpoint for why), and there are now two callers: the storage
// page's inline lane and the Appearance card's logo.
//
// Chunked rather than a per-byte loop, and NOT FileReader.readAsDataURL: a per-byte loop
// over a large file blocks the UI thread long enough to look like a hung page, and a data
// URL would have to be sliced apart again to get at the payload. CHUNK stays below the
// argument-count limit of Function.apply.
window.fileToBase64 = async function (file) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const CHUNK = 0x8000;
    const parts = [];
    for (let i = 0; i < bytes.length; i += CHUNK) {
        parts.push(String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK)));
    }
    return btoa(parts.join(''));
};

// ── Reusable secret picker ────────────────────────────────────────────────────
// Spread into any Alpine page component (`...secretPickerState()`), call
// `loadSecretBackends()` once (e.g. in init), and render the picker with the
// `secret_picker` Jinja macro (templates/partials/secret_picker.html). The macro
// stores a transient backend id on `<obj>.<backend_field>` and the composed
// reference string (e.g. `aws_sm://dashboard/foo`) on `<obj>.<ref_field>`, which
// the deploy request sends; the backend resolves it via
// config_service.resolve_reference() with the per-cloud config as the fallback.
window.secretPickerState = function () {
    return {
        // Only the external backends produce resolvable references; the
        // database backend stores the value inline (not a ref), so it's omitted.
        secretPrefix: { aws_sm: 'aws_sm://', azure_kv: 'azure_kv://', gcp_sm: 'gcp_sm://', bt_secrets_safe: 'bt_safe://' },
        secretBackends: [],
        secretItems: {},        // backend id → [{name, ref, description}]
        secretItemsLoading: {}, // backend id → bool

        async loadSecretBackends() {
            try {
                const all = await API.get('/api/secrets/backends');
                this.secretBackends = (all || []).filter(b => this.secretPrefix[b.id]);
            } catch (e) {
                this.secretBackends = [];
            }
        },

        async loadSecretItems(backend) {
            if (!backend || !this.secretPrefix[backend]) return;
            this.secretItemsLoading[backend] = true;
            try {
                const r = await API.get(`/api/secrets/items?backend=${encodeURIComponent(backend)}`);
                this.secretItems[backend] = (r && r.items) || [];
            } catch (e) {
                this.secretItems[backend] = [];
            } finally {
                this.secretItemsLoading[backend] = false;
            }
        },

        composeSecretRef(backend, ref) {
            if (!backend || !ref) return '';
            return (this.secretPrefix[backend] || '') + ref;
        },
    };
};

// ── Tabbed pages ──────────────────────────────────────────────────────────────
// Spread into a page component (`...tabState(slugs)`) and render the bar with the
// `tab_bar` Jinja macro (templates/partials/tab_bar.html). One contract for every
// tabbed page, so a fix to it lands once:
//
//   - A SLUG THIS PAGE DOES NOT HAVE IS IGNORED. Tabs render behind feature flags, so a
//     cross-link or a bookmark can name one that is switched off here; setting
//     activeTab to a slug with no panel shows the header and nothing else, which reads
//     as a broken page rather than a feature being off.
//   - replaceState, not pushState: Back leaves the page rather than walking the tabs.
//   - The initial pick (pickTab) never rewrites the URL, so a query string the page is
//     about to read (/connections?add=1) is left alone.
//
// `tabSlugs` is the list this VIEWER has; a page may narrow it in init() before calling
// pickTab() (rbac drops the admin-only tabs for a non-admin).
// ── Workstream deploy defaults on a deploy form ──────────────────────────────
//
// Spread into a cloud page component (`...workstreamDefaultsState('deployForm')`) and
// call applyWorkstreamDefaults() when the form opens and when its workstream changes.
// Copies the picked workstream's defaults (GET /api/workgroups/{name}/profile) onto the
// fields this form has; a default the workstream leaves unset (null) is not touched, so
// the page's own default stands. The server applies the same defaults again to a
// request that leaves `enable_pra` out, so the form is a preview, not the authority.
window.workstreamDefaultsState = function (formName, cloud) {
    // Network defaults (GET /api/workgroups/{name}/network-defaults) are per cloud and
    // region: which form field holds the region, and which field each default fills.
    const NET = {
        aws:   { region: f => f.region || '',
                 fields: { subnet_id: 'subnet_id', security_group_ids: 'security_group_ids' } },
        azure: { region: f => f.location || '',
                 fields: { subnet_id: 'subnetId', nsg_ids: 'nsgIds' } },
        // A GCP subnetwork is regional; the form picks a zone.
        gcp:   { region: f => (f.zone || '').replace(/-[a-z]$/, ''),
                 fields: { subnetwork: 'subnetwork' } },
        oci:   { region: () => 'default', fields: { subnet_ocid: 'subnet_ocid' } },
    }[cloud];
    const same = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
    const FIELDS = {
        pra_enabled: 'enable_pra',
        register_in_entitle: 'register_in_entitle',
        register_in_passwordsafe: 'register_in_passwordsafe',
        enable_rdp: 'enable_rdp',
        entra_join_mode: 'entra_join_mode',
    };
    return {
        wsProfiles: {},
        wsBindings: {},
        // The secret references bound to the picked workstream, for this cloud: shown
        // in Advanced, and the reason a non-admin's override control is disabled. The
        // server fills a blank override from the binding and refuses a different one.
        wsBound: { ssh: '', pra: '' },
        // The picked workstream's post-deploy runs, shown above Advanced with a skip box.
        wsRunsByWg: {},
        wsRuns: [],
        wsNetByWg: {},
        // What applyNetworkDefaults (or the page's own server default, via
        // markNetworkAutoFilled) last put in each field. A field still holding it is
        // not the operator's choice, so a later default may replace it.
        wsNetFilled: {},
        wsNetSaving: false,

        async applyWorkstreamDefaults() {
            const form = this[formName];
            const wg = form && form.workgroup;
            if (!wg) return;
            let p = this.wsProfiles[wg];
            if (p === undefined) {
                try {
                    p = await API.get('/api/workgroups/' + encodeURIComponent(wg) + '/profile');
                } catch (e) {
                    p = {};   // not readable by this user: the page defaults stand
                }
                this.wsProfiles[wg] = p;
            }
            let b = this.wsBindings[wg];
            if (b === undefined) {
                try {
                    b = await API.get('/api/workgroups/' + encodeURIComponent(wg) + '/secret-bindings');
                } catch (e) {
                    b = {};
                }
                this.wsBindings[wg] = b;
            }
            let runs = this.wsRunsByWg[wg];
            if (runs === undefined) {
                try {
                    runs = ((await API.get('/api/workgroups/' + encodeURIComponent(wg)
                                           + '/post-deploy-runs')) || {}).runs || [];
                } catch (e) {
                    runs = [];
                }
                this.wsRunsByWg[wg] = runs;
            }
            // The operator may have switched workstreams while the requests were out.
            if (this[formName] !== form || form.workgroup !== wg) return;
            this.wsRuns = runs;
            this.wsBound = {
                ssh: ((b.ssh_key_secret || {})[cloud]) || '',
                pra: b.pra_credential_ref || '',
            };
            // The page's SSH-key box previews the key a deploy will use, which is the
            // bound one when there is one (the endpoint takes ?workgroup=).
            if (typeof this.refreshKeyPreview === 'function') this.refreshKeyPreview();
            for (const [key, field] of Object.entries(FIELDS)) {
                if (p[key] !== null && p[key] !== undefined && field in form) form[field] = p[key];
            }
            await this.loadNetworkDefaults(wg);
            this.applyNetworkDefaults();
        },

        async loadNetworkDefaults(wg) {
            if (!NET || !wg || this.wsNetByWg[wg] !== undefined) return;
            try {
                this.wsNetByWg[wg] = (await API.get('/api/workgroups/' + encodeURIComponent(wg)
                                                    + '/network-defaults')) || {};
            } catch (e) {
                this.wsNetByWg[wg] = {};
            }
        },

        // Fill the network fields from the picked workstream's defaults for the form's
        // current region. Only a field that is empty, or still holds what was filled in
        // automatically, is changed — never one the operator picked. Pages call this
        // after a region change has cleared the fields and reloaded the options.
        applyNetworkDefaults() {
            const form = this[formName];
            if (!NET || !form || !form.workgroup) return;
            const d = ((this.wsNetByWg[form.workgroup] || {})[cloud] || {})[NET.region(form)] || {};
            for (const [key, field] of Object.entries(NET.fields)) {
                const v = d[key];
                if (v === undefined || !(field in form)) continue;
                const cur = form[field];
                const empty = cur === null || cur === undefined || cur === ''
                              || (Array.isArray(cur) && cur.length === 0);
                if (empty || same(cur, this.wsNetFilled[field])) {
                    form[field] = Array.isArray(v) ? [...v] : v;
                    this.wsNetFilled[field] = form[field];
                }
            }
        },

        // The page filled a field from its own server default (AWS's sandbox subnet):
        // record it, so a workstream default may still replace it.
        markNetworkAutoFilled(field, value) {
            this.wsNetFilled[field] = value;
        },

        // "Save as this workstream's default": the form's current network for its region.
        async saveNetworkDefault() {
            const form = this[formName];
            if (!NET || !form || !form.workgroup) return;
            const values = {};
            for (const [key, field] of Object.entries(NET.fields)) values[key] = form[field];
            this.wsNetSaving = true;
            try {
                this.wsNetByWg[form.workgroup] = await API.put(
                    '/api/workgroups/' + encodeURIComponent(form.workgroup) + '/network-defaults',
                    { cloud, region: NET.region(form), values });
                toast('Saved as ' + form.workgroup + "'s network for " + NET.region(form));
            } catch (e) {
                toast(e.message || 'Could not save the network default', 'error');
            } finally {
                this.wsNetSaving = false;
            }
        },
    };
};

// The PRA opt-in a workstream's deploys default to (its profile's pra_enabled, else on),
// for the bulk deploy forms, which carry their own state rather than the single form's
// workstreamDefaultsState. Never rejects: an unreadable profile means the default, on.
window.workstreamPraDefault = async function (wg) {
    if (!wg) return true;
    try {
        const p = await API.get('/api/workgroups/' + encodeURIComponent(wg) + '/profile');
        return p.pra_enabled === false ? false : true;
    } catch (e) {
        return true;
    }
};

// ── Post-deploy PRA access on a cloud VM row ─────────────────────────────────
//
// Spread into a cloud page component (`...vmPraState('aws')`, after
// `...secretPickerState()`) and render with the `vm_pra_modal` Jinja macro
// (templates/partials/vm_pra_modal.html). `key` is whatever that cloud's
// /instances/pra endpoint keys a row by — EC2 id, Azure VM name, GCE name, OCI OCID.
window.vmPraState = function (cloud) {
    return {
        showVmPra: false,
        vmPraBusy: false,
        vmPraTarget: null,
        vmPraForm: { jump_group: '', jumpoint_name: '', vmPraCredBackend: '', pra_credential_ref: '' },
        vmPraOpts: { configured: true, jump_groups: [], gateways: [] },

        async openVmPra(key, label, jumpId) {
            this.vmPraTarget = { key, label: label || key, jumpId: jumpId || null };
            this.vmPraForm = { jump_group: '', jumpoint_name: '', vmPraCredBackend: '', pra_credential_ref: '' };
            this.vmPraOpts = { configured: true, jump_groups: [], gateways: [] };
            this.showVmPra = true;
            if (!this.secretBackends.length) this.loadSecretBackends();
            try {
                const r = await API.get('/api/pra/pickers');
                this.vmPraOpts = {
                    configured: !!r.configured,
                    jump_groups: r.jump_groups || [],
                    gateways: r.jumpoints || [],
                };
            } catch (e) {
                toast(e.message || 'Could not load PRA options.', 'error');
            }
        },

        async submitVmPra(action) {
            const t = this.vmPraTarget;
            if (!t) return;
            if (action === 'remove'
                && !confirm(`Remove "${t.label}" from PRA? This deletes its Shell Jump.`)) return;
            this.vmPraBusy = true;
            try {
                const r = await API.post(`/api/${cloud}/instances/pra`, {
                    instance: t.key,
                    action,
                    jump_group: this.vmPraForm.jump_group || null,
                    jumpoint_name: this.vmPraForm.jumpoint_name || null,
                    pra_credential_ref: this.vmPraForm.pra_credential_ref || null,
                });
                this.showVmPra = false;
                toast(action === 'remove' ? 'PRA removal queued — opening the job…'
                                          : 'PRA access queued — opening the job…', 'success');
                if (r && r.job_id) window.location.href = '/jobs/' + r.job_id;
            } catch (e) {
                toast(e.message || 'PRA request failed.', 'error');
            } finally {
                this.vmPraBusy = false;
            }
        },
    };
};

window.tabState = function (slugs) {
    return {
        tabSlugs: slugs,
        activeTab: '',

        // The contract itself. Returns whether the tab changed, so a page that overrides
        // select() to do more on a switch calls this and acts only when it says true.
        selectTab(slug, push = true) {
            if (!this.tabSlugs.includes(slug)) return false;
            this.activeTab = slug;
            if (push) window.history.replaceState(null, '', '#' + slug);
            return true;
        },

        // What the tab bar and cross-links call. Override it, not selectTab.
        select(slug, push = true) {
            return this.selectTab(slug, push);
        },

        // Precedence: the fragment (what a bookmark or cross-link carries), then
        // `initial` (what the ROUTE decided, e.g. /groups opening on its own tab), then
        // the first tab. Call it before any load so the page never renders with no panel.
        pickTab(initial = '') {
            const want = (window.location.hash || '').replace(/^#/, '');
            const pick = [want, initial].find(s => s && this.tabSlugs.includes(s));
            this.select(pick || this.tabSlugs[0], false);
        },
    };
};

// ── Deploy count / auto-numbered names ────────────────────────────────────────
// Every cloud deploy form takes a Count; the server expands the base name into a
// numbered series and returns the names it used. These helpers only PREVIEW that
// expansion — services/vm_naming.py is authoritative, and the fixtures both sides
// must agree on live in tests/test_vm_naming.py and tests/template_helpers_check.js.

// Must match MAX_DEPLOY_COUNT in services/vm_naming.py, or the form lets through a 422.
window.DEPLOY_COUNT_MAX = 20;

// The length the EXPANDED name must fit in, per provider. Mirrors vm_naming._LIMITS.
//   aws / oci  255  tag value / display name; effectively unbounded for real names
//   azure       15  NOT the 64-char ARM limit — azure_service derives the in-guest
//                   hostname as vm_name[:15], so a series that only differs past
//                   character 15 gives two VMs the same hostname
//   gcp         63  RFC1035
window.NAME_LIMITS = { aws: 255, azure: 15, gcp: 63, oci: 255 };

// Spread into a page component (`...deployNameState()`) to get the Count ceiling and
// the name preview.
window.deployNameState = function () {
    return {
        countMax: window.DEPLOY_COUNT_MAX,

        // ("web", 3, 63) -> ["web-01","web-02","web-03"]; count <= 1 -> ["web"].
        // The base is trimmed so base+suffix fits `limit` — never the suffix, which is
        // what keeps the series unique at Azure's 15 characters.
        nameSeries(base, count, limit, opts) {
            const o = opts || {};
            const cap = limit || 255;
            const n = Math.max(1, Math.min(parseInt(count, 10) || 1, window.DEPLOY_COUNT_MAX));
            let b = String(base || '').trim();
            if (o.lower) b = b.toLowerCase();
            if (n === 1) return [b];
            const width = Math.max(2, String(n).length);
            const stem = b.slice(0, Math.max(1, cap - width - 1)).replace(/[-.]+$/, '');
            return Array.from({ length: n },
                (_, i) => stem + '-' + String(i + 1).padStart(width, '0'));
        },

        // Render-ready preview. `truncated` drives the amber styling.
        namePreview(base, count, limit, opts) {
            const names = this.nameSeries(base, count, limit, opts);
            const n = names.length;
            if (!String(base || '').trim() || n <= 1) {
                return { names: names, text: '', truncated: false };
            }
            const width = Math.max(2, String(n).length);
            const stemLen = names[0].length - width - 1;
            const truncated = String(base).trim().length > stemLen;
            const text = n <= 4
                ? 'will create: ' + names.join(', ')
                : 'will create: ' + names.slice(0, 3).join(', ') + ' … ' + names[n - 1]
                  + ' (' + n + ' total)';
            return { names: names, text: text, truncated: truncated };
        },
    };
};

// Deploy endpoints return either a single job ({job_id, …}) or a batch
// ({batch_id, count, …}). A batch lands on the /jobs rollup, which already polls,
// counts failures and is bookmarkable.
//
// Returns false when there is no batch_id, so each caller keeps its existing
// single-job path verbatim — that is what makes count == 1 a zero-risk change, and it
// lets the front end ship before or after the server.
//
// `unit` names what was queued ('instance' by default, 'VM' for a bulk power op) and
// `message` replaces the composed sentence outright — bulk power needs that because it
// has to name the VMs it could NOT queue, and a count alone would let the number
// quietly disagree with the selection. Both are optional, so every existing caller is
// unchanged.
window.afterDeploy = function (resp, opts) {
    const o = opts || {};
    const say = o.notify || ((m, t) => toast(m, t || 'success'));
    if (resp && resp.batch_id) {
        const n = resp.count || (resp.job_ids || []).length;
        const unit = o.unit || 'instance';
        say(o.message
            || (o.label || 'Deployment') + ': ' + n + ' ' + unit + (n !== 1 ? 's' : '')
               + ' queued',
            o.type || 'success');
        setTimeout(() => {
            window.location.href = '/jobs?batch_id=' + encodeURIComponent(resp.batch_id);
        }, 400);
        return true;
    }
    return false;
};

// ── Reusable bulk power toolbar ───────────────────────────────────────────────
//
// Spread into an on-prem VM page component (`...bulkPowerState()`) and render with the
// `bulk_power_buttons` Jinja macro (templates/partials/bulk_power_toolbar.html). The
// page keeps its own selection state — `selectedVmIds` — and supplies five seams,
// because the six pages genuinely disagree about all of them:
//
//   bulkPowerUrl            '/api/<kind>/power/bulk'
//   _bulkPowerRows()        the currently visible rows (filteredVms, filteredResources…)
//   _bulkPowerTarget(vm)    the per-VM payload — the SAME object shape the row's own
//                           powerOp already POSTs, so bulk cannot address a VM
//                           differently from the button beside it
//   _bulkPowerState(vm)     'on' | 'off' | 'other' | null
//   _vmKey(vm)              the selection key, matching the server's `_override_key`
//
// And two optional ones:
//
//   bulkPowerConfirmText    {op: sentence} overriding the defaults below. A cloud page
//                           MUST set this for `stop`: the default sentence describes a
//                           power cut, and an Azure deallocate or an OCI SOFTSTOP is
//                           not one. No test can catch a sentence that is merely FALSE.
//   _bulkPowerWarn(vm, op)  prose about a risk that must not block. Cloud pages use it
//                           for a VM whose BeyondTrust wire-up may not survive the
//                           address change a stop causes.
//
// `_bulkPowerState` is three states and a null rather than a boolean, and that is not
// fussiness. A Hyper-V VM can be Saved and an XCP-ng one Suspended or Paused, and the
// per-row buttons treat those as neither on nor off: Start resumes them and Force Off
// cuts their power. A boolean "is it running" collapses Saved into `off`, which would
// make bulk Force Off silently skip exactly the VMs whose own row offers it — the
// under-offering, silent-skip failure this whole helper is written to avoid.
//
// It also uses the page's `showToast` if it has one, and its `guestToolsMaybeReady`
// and `canOp` when present — each behind a `typeof` guard, which is the ONLY way this
// mixin may reach something it does not define itself. Everything it needs
// unconditionally is either a seam listed above (and pinned per page by
// tests/test_hypervisor_power_routing.py) or its own property; reaching for another
// mixin's is what killed the whole toolbar on all six on-prem pages, see
// `bulkPowerScheduled` below. Nothing here is a getter:
// tests/template_helpers_check.js extracts helpers by the literal `name(args) {` shape
// and cannot see one.
// ── Change-window scheduling, shared by every run form ───────────────────────
//
// Spread into a page's Alpine component the same way bulkPowerState() is:
//
//     x-data="awsPage()"   →   function awsPage() { return { ...scheduleState(), … } }
//
// and render the control with the partial:
//
//     {% from "partials/schedule_picker.html" import schedule_picker %}
//     {{ schedule_picker() }}
//
// The page then spreads `schedulePayload()` into whatever body it POSTs. THAT is the
// step to get right: a page that renders the picker but forgets the spread offers a
// control that silently does nothing, which is worse than not offering it. There were
// four post sites on the Config Management page alone and three of them would have
// been missed by hand — tests/test_schedule_picker_wiring.py pins every page that
// renders the partial against the bodies it posts.
//
// Nothing here is a getter, matching the note on bulkPowerState below:
// tests/template_helpers_check.js extracts helpers by the literal `name(args) {`
// shape and cannot see one.
// Turn a change-window refusal into one click.
//
// `admission_service` refuses an action against a workgroup that may only be changed
// inside its window, and attaches the next occurrence as `detail.schedule` — which
// API.request lifts onto the Error as `e.schedule`. Without this helper the operator
// reads "the next window opens Saturday 02:00" and has to go and find a form that can
// book it; for a destroy there was no such form at all, so the refusal was a dead end.
//
// `retry(changeWindowId)` re-issues the ORIGINAL request with the window attached.
// Returns true if it booked (the caller should treat that as success), false if this
// error was not a bookable refusal (the caller should report it as before).
window.bookInstead = async function (e, retry) {
    const offer = e && e.schedule;
    if (!offer || !offer.change_window_id) return false;
    const when = String(offer.next_start || '').replace('T', ' ').slice(0, 16);
    const ok = confirm(
        (e.message || 'That change is outside the allowed window.')
        + '\n\nSchedule it for the next "' + offer.window_name + '" window'
        + (when ? ' (' + when + ' UTC)' : '') + ' instead?');
    if (!ok) return false;
    await retry(offer.change_window_id);
    return true;
};

window.scheduleState = function () {
    return {
        // 'now' is the default and must stay so. In that mode schedulePayload()
        // returns three empty strings, the server's resolve() reads that as "run now"
        // and returns {}, and create_job is called exactly as it was before this
        // feature existed. Every page inherits that property by using this helper.
        scheduleMode: 'now',
        scheduleModes: [
            { id: 'now', label: 'Now' },
            { id: 'at', label: 'At a time' },
            { id: 'window', label: 'Change window' },
        ],
        runAt: '',
        // The BROWSER's zone, not UTC. `datetime-local` yields wall-clock text with no
        // offset, so a server assuming UTC would move every booking by the operator's
        // offset with nothing on screen to explain it.
        runTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
        changeWindowId: '',
        changeWindows: [],

        scheduleWindow() {
            return this.changeWindows.find(w => w.id === this.changeWindowId) || null;
        },

        // True when the chosen mode has everything it needs. Pages put this in their
        // submit button's :disabled so "At a time" with no time cannot be posted as an
        // immediate run — which is what would otherwise happen, since the server reads
        // a blank run_at as "now".
        scheduleReady() {
            if (this.scheduleMode === 'at') return !!this.runAt;
            if (this.scheduleMode === 'window') return !!this.changeWindowId;
            return true;
        },

        scheduleVerb(busyLabel, idleLabel) {
            if (busyLabel) return busyLabel;
            return this.scheduleMode === 'now' ? (idleLabel || 'Run') : 'Schedule';
        },

        schedulePayload() {
            if (this.scheduleMode === 'at') {
                return { run_at: this.runAt, run_timezone: this.runTimezone,
                         change_window_id: '' };
            }
            if (this.scheduleMode === 'window') {
                return { run_at: '', run_timezone: '',
                         change_window_id: this.changeWindowId };
            }
            return { run_at: '', run_timezone: '', change_window_id: '' };
        },

        scheduleStamp(iso) {
            if (!iso) return '';
            return String(iso).replace('T', ' ').slice(0, 16);
        },

        // Back to "Now". A page has ONE scheduleState() and more than one form that
        // reads it — on the cloud pages, the single-deploy modal and the bulk-deploy
        // modal. Both render the picker, so a mode carried over from a cancelled
        // launch is at least visible rather than silent (which is the bulk-power
        // hazard described below), but a datetime typed for one launch is not an
        // answer for the next one. Modal open handlers call this.
        scheduleReset() {
            this.scheduleMode = 'now';
            this.runAt = '';
            this.changeWindowId = '';
        },

        // The bulk-power booking fields (`bulkPowerScheduled` and friends) used to live
        // here, beside the deploy form's. They belong to the toolbar that reads them
        // and now live in bulkPowerState(), below, which every page carrying that
        // toolbar spreads — this one is spread by the four cloud pages only.

        async loadChangeWindows() {
            try {
                const r = await API.get('/api/change-windows?enabled_only=true');
                this.changeWindows = (r && r.windows) || [];
            } catch (e) {
                // A missing picker must never break the form it sits on: "Now" still
                // works, which is the behaviour the page had before.
                this.changeWindows = [];
            }
        },
    };
};

window.bulkPowerState = function () {
    return {
        bulkPowerBusy: false,
        // Which op is in flight, so only the button that was pressed says so. All four
        // are disabled regardless — a second bulk op while the first is still being
        // accepted would send the same selection twice.
        bulkPowerOp: '',

        // Which ops a graceful shutdown has to consult the guest agent for. Kept here
        // rather than in the macro so a page that gains a guest-tools gate does not
        // also have to remember the toolbar.
        bulkGuestOps: ['shutdown', 'reboot'],

        // Bulk power's OWN booking fields, deliberately NOT the deploy form's. A page
        // has one scheduleState() and several forms; the deploy picker lives in a
        // MODAL, so a mode left on "At a time" by a cancelled deploy would otherwise
        // silently book the next power op from a toolbar that showed nothing about it.
        //
        // They live HERE, in the mixin that reads them, and not in scheduleState():
        // they were added there, and submitBulkPower — spread into all ten pages —
        // called bulkPowerScheduleReady() unguarded. The six on-prem pages spread only
        // bulkPowerState(), so on every one of them the first line of the click handler
        // threw "not a function" and the Start and Force Off buttons did nothing at
        // all, with no toast and no request. Only the four cloud pages, which spread
        // both mixins, ever worked. A mixin may call a seam it does not define only
        // behind a `typeof … === 'function'` guard, the way the booking call below
        // does; anything it needs unconditionally has to be its own.
        bulkPowerScheduled: false,
        bulkPowerRunAt: '',
        bulkPowerTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
        // The change-window arm of the same control. Every cloud bulk-power route has
        // resolved a `change_window_id` since the picker shipped — `schedule_kwargs`
        // at api/aws.py bulk_power and its three peers — but this mixin used to send a
        // hard-coded '' for it, so the window half of the feature was reachable only
        // on the single-VM deploy forms. These two are mutually exclusive: a window
        // supplies both the start and the deadline, and resolve() refuses both.
        bulkPowerWindowId: '',
        // Its OWN list and OWN loader, NOT scheduleState()'s. This mixin is spread
        // into all ten power pages and the six on-prem ones do not spread
        // scheduleState() at all, so calling that mixin's window loader from here
        // would be an unbound call on every one of them — the exact failure
        // documented above, which left Start and Force Off dead on six pages. Five
        // duplicated lines is the price of a mixin that depends on nothing.
        //
        // The sibling's loader is deliberately NOT named in this comment: a grep-based
        // check cannot tell a mention from a call, and a comment is a bad place to
        // learn that.
        bulkPowerWindows: [],

        async loadBulkPowerWindows() {
            try {
                const r = await API.get('/api/change-windows?enabled_only=true');
                this.bulkPowerWindows = (r && r.windows) || [];
            } catch (e) {
                // A toolbar that cannot list windows still powers VMs off now.
                this.bulkPowerWindows = [];
            }
        },

        bulkPowerScheduleReady() {
            if (!this.bulkPowerScheduled) return true;
            return !!this.bulkPowerRunAt || !!this.bulkPowerWindowId;
        },

        bulkPowerSchedule() {
            if (!this.bulkPowerScheduled) {
                return { run_at: '', run_timezone: '', change_window_id: '' };
            }
            // A window wins if both are somehow set: it is the stricter of the two,
            // carrying a deadline the bare timestamp does not.
            if (this.bulkPowerWindowId) {
                return { run_at: '', run_timezone: '',
                         change_window_id: this.bulkPowerWindowId };
            }
            if (this.bulkPowerRunAt) {
                return { run_at: this.bulkPowerRunAt,
                         run_timezone: this.bulkPowerTimezone,
                         change_window_id: '' };
            }
            return { run_at: '', run_timezone: '', change_window_id: '' };
        },

        // The op the toolbar may send. Falls back to allowed when the page has no
        // `canOp` — templates/nutanix/index.html has no agent path and therefore no
        // canOp/agentOps at all, and `!canOp(op)` there would be an unbound name, which
        // Alpine fails silently on.
        bulkOpAllowed(op) {
            return typeof this.canOp === 'function' ? this.canOp(op) : true;
        },

        bulkOpTitle(op) {
            return typeof this.opTitle === 'function' ? this.opTitle(op) : '';
        },

        // Is this VM a candidate for `op`, from the state the table has already drawn?
        //
        // UNKNOWN IS NOT ABSENT, and this is the rule worth keeping: a row synced by an
        // agent may carry no power state at all, and a VM we are unsure about is
        // ELIGIBLE, never skipped. A skip is silent — the operator selected a machine
        // and nothing happened to it — whereas a job that should not have run fails
        // with the hypervisor's own message saying so. Same reasoning as
        // guestToolsMaybeReady: the page must not refuse on the strength of a field it
        // never measured.
        bulkPowerEligible(vm, op) {
            const state = this._bulkPowerState(vm);
            // Start: anything not already on. That includes Saved and Suspended, where
            // the row's own Start button resumes rather than boots — same button, same
            // set of VMs.
            if (op === 'start') return state !== 'on';
            // Force Off: anything not already off. A Saved or Paused VM still holds
            // power, and its row offers Force Off for exactly that reason.
            if (op === 'stop') return state !== 'off';
            // Everything else asks the guest to do something, so the guest has to be
            // running. 'other' is not enough and null (unknown) still is.
            if (state !== 'on' && state !== null) return false;
            if (this.bulkGuestOps.includes(op)
                && typeof this.guestToolsMaybeReady === 'function'
                && !this.guestToolsMaybeReady(vm)) {
                return false;
            }
            return true;
        },

        // What pressing `op` would actually do. Pure, and unit-tested in
        // tests/template_helpers_check.js — the eligibility arithmetic is the one piece
        // of this the operator sees before committing.
        bulkPowerPlan(op) {
            const chosen = new Set((this.selectedVmIds || []).map(String));
            const rows = (this._bulkPowerRows() || [])
                .filter(vm => chosen.has(String(this._vmKey(vm))));
            const eligible = rows.filter(vm => this.bulkPowerEligible(vm, op));
            // Counted client-side purely so the CONFIRM can name it. The server decides
            // again per VM and returns the reasons in `warnings` — this number is a
            // heads-up before committing, never the authority.
            const warn = typeof this._bulkPowerWarn === 'function'
                ? eligible.filter(vm => this._bulkPowerWarn(vm, op)).length : 0;
            return {
                targets: eligible.map(vm => this._bulkPowerTarget(vm)),
                total: chosen.size,
                skipped: rows.length - eligible.length,
                warned: warn,
            };
        },

        // Named per op, because "are you sure" tells the operator nothing they did not
        // already know. Each string says what the guest is or is not asked, which is
        // the difference between these buttons.
        bulkPowerConfirm(op, plan) {
            const n = plan.targets.length;
            const vms = n + ' VM' + (n !== 1 ? 's' : '');
            const skip = plan.skipped
                ? ' (' + plan.skipped + ' of the ' + plan.total
                  + ' selected cannot take this and will be skipped)'
                : '';
            const q = {
                shutdown: 'Shut down ' + vms + '? Each guest is asked to shut down; one '
                        + 'with no guest agent running will not answer.',
                stop: 'Force off ' + vms + '? This cuts the virtual power on all of '
                    + 'them — the guests are not asked, and unsaved work is lost.',
                restart: 'Hard-restart ' + vms + '? This is a power cut and back on '
                       + 'again — the guests are not asked.',
                reset: 'Reset ' + vms + '? This is a hard reset — the guests are not '
                     + 'asked.',
                hard_reboot: 'Force reboot ' + vms + '? The guests are not asked.',
                reboot: 'Reboot ' + vms + '? Each guest is asked to reboot.',
            }[op];
            // A page may replace the sentence entirely. The op set is shared across
            // ten providers and the consequences are not: `stop` is a power cut on a
            // hypervisor and a billing change on a cloud, and only the page knows
            // which. Checked before the default so an override always wins.
            const own = (this.bulkPowerConfirmText || {})[op];
            // `start` returns falsy on purpose: it is not destructive, and the row's own
            // Start button does not confirm either. A dialog on the safe op is what
            // teaches an operator to dismiss the dialog on the unsafe one.
            const base = own || q;
            if (!base) return '';
            // Anything the page wants said about the specific VMs, appended once rather
            // than per VM — a dialog listing twenty reasons is a dialog nobody reads.
            const warned = plan.warned || 0;
            const warn = warned
                ? '\n\n' + warned + ' of them may need their BeyondTrust wire-up '
                  + 'repaired afterwards: the address a jump item holds does not survive '
                  + 'a stop. They will still be queued.'
                : '';
            return base + skip + warn;
        },

        async submitBulkPower(op) {
            if (this.bulkPowerBusy) return;
            // Three names, because the pages genuinely use three: five hypervisor
            // pages own a `showToast`, the OCI page an equivalent `notify`, and the
            // rest rely on the global `toast` from base.html. Falling straight through
            // to the global one would work everywhere but would put the toolbar's
            // messages in a different place from the page's own on two of the ten.
            const say = (m, t) => (
                typeof this.showToast === 'function' ? this.showToast(m, t)
                : typeof this.notify === 'function' ? this.notify(m, t)
                : toast(m, t));

            if (!this.bulkPowerScheduleReady()) {
                say('Pick a time or a change window, or untick Schedule — leaving '
                    + 'both blank would run this now, which is the opposite of what '
                    + 'the tick asks for.', 'error');
                return;
            }
            const plan = this.bulkPowerPlan(op);
            if (plan.targets.length === 0) {
                // No request, and no dialog. The selection is real but this op has
                // nothing to do with it, and a 400 from the server would say the same
                // thing far less clearly.
                say('None of the ' + plan.total + ' selected VMs can be sent ' + op
                    + ' right now — check their current state.', 'error');
                return;
            }
            let question = this.bulkPowerConfirm(op, plan);
            // A booked batch is a different question from an immediate one, and the
            // confirm is the last place to notice you left the picker on. Both arms
            // are named: a window books just as firmly as a timestamp, and reading
            // "not run now" is the whole point of saying either.
            if (question && this.bulkPowerScheduled) {
                if (this.bulkPowerWindowId) {
                    const w = this.bulkPowerWindows.find(
                        x => x.id === this.bulkPowerWindowId);
                    question += '\n\nThis will be SCHEDULED for the next "'
                              + ((w && w.name) || 'change window')
                              + '" window, not run now.';
                } else if (this.bulkPowerRunAt) {
                    question += '\n\nThis will be SCHEDULED for '
                              + this.bulkPowerRunAt.replace('T', ' ')
                              + ' (' + this.bulkPowerTimezone + '), not run now.';
                }
            }
            if (question && !confirm(question)) return;

            this.bulkPowerBusy = true;
            this.bulkPowerOp = op;
            try {
                // The booking. It is this mixin's own now, so it is always here; the
                // guard stays because a page may legitimately override it, and on a
                // page that renders no Schedule control it returns three empty
                // strings, which the server reads as "run now".
                const booking = typeof this.bulkPowerSchedule === 'function'
                    ? this.bulkPowerSchedule() : {};
                const resp = await API.post(this.bulkPowerUrl,
                                            { op: op, targets: plan.targets,
                                              ...booking });
                const failed = resp.failed || [];
                let message = 'Queued ' + resp.count + ' job'
                            + (resp.count !== 1 ? 's' : '');
                const warned = resp.warnings || [];
                if (warned.length) {
                    // Named, not counted, for the same reason `failed` is: each carries
                    // its own reason, and these were QUEUED — the operator needs to know
                    // which VMs to go and check afterwards.
                    message += '; ' + warned.length + ' may need attention: '
                             + warned.map(w => w.name + ' (' + w.reason + ')').join('; ');
                }
                if (failed.length) {
                    // Named, not counted. Each of these carries its own reason — an
                    // offline agent, an op with no verb for this product, a workgroup
                    // this user cannot reach — and collapsing them to a number is how
                    // one connection's missing grant becomes "some of them didn't work".
                    message += '; ' + failed.length + ' could not run: '
                             + failed.map(f => f.name + ' (' + f.error + ')').join('; ');
                } else if (plan.skipped) {
                    message += '; ' + plan.skipped + ' skipped';
                }
                this.selectedVmIds = [];
                this.selectAll = false;
                // Lands on the batch, the way a single power op lands on its job —
                // otherwise the only reference to N jobs disappears with the toast.
                // afterDeploy returns false when there is no batch_id, which for this
                // endpoint should not happen; say so rather than clearing the selection
                // and going quiet, which would read as nothing having been queued.
                if (!window.afterDeploy(resp, {
                        unit: 'VM', message: message,
                        // Amber-ish: a warning is not a failure, but it is not silence
                    // either. `failed` still wins, because something did not run.
                    type: failed.length ? 'error' : (warned.length ? 'info' : 'success'),
                        notify: say,
                    })) {
                    say(message + ' — but the response carried no batch id, so there is '
                        + 'no rollup to link to. Check the Jobs page.', 'error');
                }
            } catch (e) {
                say('Bulk ' + op + ' failed: ' + (e.message || e), 'error');
            } finally {
                this.bulkPowerBusy = false;
                this.bulkPowerOp = '';
            }
        },
    };
};

// ── WebSocket job tracker ─────────────────────────────────────────────────────
class JobTracker {
    constructor(jobId, callbacks = {}) {
        this.jobId = jobId;
        this.callbacks = callbacks;
        this.ws = null;
    }

    connect() {
        const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
        // The browser WebSocket API cannot set an Authorization header, and a token in
        // the query string would be logged by every proxy on the path. The subprotocol
        // list is the one client-settable header that is neither, so the token rides
        // there and the server echoes `vmdash.bearer` back on accept.
        const token = localStorage.getItem('vm_cli_token');
        const url = `${protocol}//${location.host}/api/ws/jobs/${this.jobId}`;
        this.ws = token
            ? new WebSocket(url, ['vmdash.bearer', token])
            : new WebSocket(url);

        this.ws.onmessage = (event) => {
            const data = JSON.parse(event.data);
            if (this.callbacks.onMessage) this.callbacks.onMessage(data);
            if (data.status === 'completed' && this.callbacks.onComplete) {
                this.callbacks.onComplete(data);
            }
            if (data.status === 'failed' && this.callbacks.onFailed) {
                this.callbacks.onFailed(data);
            }
        };

        this.ws.onerror = (e) => {
            if (this.callbacks.onError) this.callbacks.onError(e);
        };

        this.ws.onclose = () => {
            if (this.callbacks.onClose) this.callbacks.onClose();
        };
    }

    close() {
        if (this.ws) this.ws.close();
    }
}

// ── the POV setup ladder, as colour and as a mark ────────────────────────────
//
// The six states come from services/pov_setup_steps, and they are rendered on more than
// one surface now -- the POV list's per-row ladder and the home dashboard's POV band. A
// second copy of this map would drift silently the day a seventh state is added, which is
// exactly the failure the ladder exists to prevent somewhere else.
//
// `skipped` is GREY and never amber: a PRA-only POV is complete without a Resource
// Broker, and painting that as a warning is how a correctly scoped evaluation reads as
// half broken. An unknown state falls through to grey rather than throwing -- a state
// added server-side must degrade to "no claim", not to a blank page.
function povStepClass(s) {
    const map = {
        done: 'bg-green-50 text-green-700',
        configured: 'bg-green-50 text-green-600',
        running: 'bg-blue-50 text-blue-700',
        ready: 'bg-blue-100 text-blue-800 font-medium',
        blocked: 'bg-amber-50 text-amber-800',
        skipped: 'bg-gray-50 text-gray-400',
    };
    return map[s.state] || 'bg-gray-50 text-gray-400';
}

// `configured` gets a HOLLOW tick, not a solid one. The Gateway and the Resource Broker
// have no stored installed-signal to read, so a filled tick there would be a claim this
// dashboard cannot make -- see the service's module docstring.
function povStepMark(s) {
    const map = {
        done: '✓', configured: '○', running: '•',
        ready: '→', blocked: '!', skipped: '–',
    };
    return map[s.state] || '–';
}


// ── Utilities ─────────────────────────────────────────────────────────────────
function statusBadge(status) {
    const map = {
        // queued = a child row a parent job will drive; the runner never claims it.
        queued:    'bg-yellow-50 text-yellow-700',
        pending:   'bg-yellow-100 text-yellow-800',
        running:   'bg-blue-100 text-blue-800',
        completed: 'bg-green-100 text-green-800',
        failed:    'bg-red-100 text-red-800',
        cancelled: 'bg-gray-100 text-gray-800',
    };
    return map[status] || 'bg-gray-100 text-gray-600';
}

// ── Change-window badges ─────────────────────────────────────────────────────
//
// `schedule_state` is computed SERVER-side (job_service.schedule_state) and arrives on
// every JobResponse. These three are pure lookups over that one string, shared by the
// jobs list and the job detail page so the two cannot describe one job differently.
//
// Blank for the overwhelming majority of jobs, which carry no schedule at all.

function scheduleBadge(state) {
    const map = {
        // Blue, not yellow: a booked change is healthy and on plan, and colouring it
        // like `pending` would defeat the point of showing a second badge at all.
        scheduled:         'bg-indigo-50 text-indigo-700',
        awaiting_approval: 'bg-amber-100 text-amber-800',
        // Red. A missed change is the one state here that needs somebody today: it did
        // not run, nothing failed, and nothing else in the UI reports it.
        missed:            'bg-red-100 text-red-800',
        overran:           'bg-orange-50 text-orange-700',
    };
    return map[state] || 'bg-gray-100 text-gray-600';
}

function scheduleLabel(state) {
    const map = {
        scheduled:         'scheduled',
        awaiting_approval: 'needs approval',
        missed:            'missed window',
        overran:           'overran window',
    };
    return map[state] || state || '';
}

// The hover text, which is where the actual times live. Timestamps are stored and
// returned as naive UTC, so they are labelled UTC rather than silently rendered as if
// they were local — a change window read an hour wrong is the failure this whole
// feature exists to prevent.
function scheduleTitle(job) {
    if (!job || !job.schedule_state) return '';
    const when = (v) => String(v || '').replace('T', ' ').slice(0, 16);
    const win = job.change_window_name ? ` in "${job.change_window_name}"` : '';
    switch (job.schedule_state) {
        case 'scheduled':
            return `Runs at ${when(job.scheduled_for)} UTC${win}`
                 + (job.window_ends_at
                     ? `, and is marked missed if it has not started by `
                       + `${when(job.window_ends_at)} UTC`
                     : '');
        case 'awaiting_approval':
            return 'Waiting for someone with the change-approval permission. '
                 + (job.scheduled_for
                     ? `Booked for ${when(job.scheduled_for)} UTC${win}.` : '');
        case 'missed':
            return `Its window closed at ${when(job.window_ends_at)} UTC before it `
                 + 'could start. It was not run outside the window.';
        case 'overran':
            return `Started inside its window but was still running at `
                 + `${when(job.window_ends_at)} UTC. Running work is never interrupted.`;
        default:
            return '';
    }
}

// ── Change windows and notification endpoints ────────────────────────────────
//
// Two editors that each render in TWO places: inside Settings → Integrations for an
// administrator configuring the feature, and on a page of their own (/schedules,
// /notifications) for anyone holding the scope. Their routes take a grantable scope
// (`change_windows:write`, `notifications:read/write`), but Settings → Integrations is
// admin-only -- correctly, it is instance configuration -- so while these lived only in
// its drawers a role granting the scope granted the API and no way to use it. Shared here
// so the two places cannot drift; the markup is templates/partials/change_windows_editor
// .html and notification_endpoints.html. Buttons that write show on $store.auth.can(), and
// every route still enforces its own permission whatever the page draws.

// Self-contained -- every method uses only `this` (the `cw` object) plus the page-global
// API/toast helpers. The two approval settings and the grace period are ordinary config
// keys and stay in the Settings drawer, riding `panelCfg` like every other setting.
function changeWindowsEditor() {
    return {
        cw: {
            windows: [], loading: false, saving: false, error: '',
            draft: null,           // the window being added/edited, or null
            dayLabels: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],

            async load() {
                this.loading = true;
                this.error = '';
                try {
                    // Not enabled_only: whoever manages the calendar needs to see the
                    // retired ones, which is the whole difference between disabling and
                    // deleting.
                    const r = await API.get('/api/change-windows');
                    this.windows = (r && r.windows) || [];
                } catch (e) {
                    this.error = e.message || 'Could not load change windows.';
                } finally {
                    this.loading = false;
                }
            },

            blank() {
                return { id: '', name: '', start_at_local: '02:00', duration_minutes: 240,
                         // Blank resolves to UTC server-side rather than to the server's
                         // local zone, which is an accident of the container image.
                         timezone: '', schedule_days: '1111111', description: '',
                         enabled: true };
            },

            startNew() { this.error = ''; this.draft = this.blank(); },

            edit(w) {
                this.error = '';
                this.draft = {
                    id: w.id, name: w.name || '',
                    start_at_local: w.start_at_local || '02:00',
                    duration_minutes: w.duration_minutes || 240,
                    // "UTC" is what describe() renders for an unset zone; send it back as
                    // blank so a round-trip through this form does not turn an unset zone
                    // into a pinned one. They behave identically, but the stored value
                    // should not drift.
                    timezone: (w.timezone === 'UTC' ? '' : (w.timezone || '')),
                    schedule_days: w.schedule_days || '1111111',
                    description: w.description || '',
                    enabled: w.enabled !== false,
                };
            },

            cancel() { this.draft = null; this.error = ''; },

            dayOn(i) {
                return !!this.draft && this.draft.schedule_days.charAt(i) === '1';
            },

            toggleDay(i) {
                if (!this.draft) return;
                const chars = this.draft.schedule_days.split('');
                chars[i] = chars[i] === '1' ? '0' : '1';
                this.draft.schedule_days = chars.join('');
            },

            async save() {
                if (!this.draft) return;
                this.saving = true;
                this.error = '';
                const body = {
                    name: this.draft.name,
                    start_at_local: this.draft.start_at_local,
                    duration_minutes: this.draft.duration_minutes,
                    timezone: this.draft.timezone,
                    schedule_days: this.draft.schedule_days,
                    description: this.draft.description,
                    enabled: this.draft.enabled,
                };
                try {
                    if (this.draft.id) {
                        await API.put(`/api/change-windows/${this.draft.id}`, body);
                    } else {
                        await API.post('/api/change-windows', body);
                    }
                    this.draft = null;
                    await this.load();
                    toast('Change window saved.', 'success');
                } catch (e) {
                    // The server's refusals here are the ones that teach the feature -- a
                    // zero length window, an unknown timezone, a day mask with nothing
                    // selected -- so they are shown verbatim rather than replaced.
                    this.error = e.message || 'Could not save this change window.';
                } finally {
                    this.saving = false;
                }
            },

            async remove(w) {
                if (!confirm(`Delete the change window "${w.name}"?\n\n`
                             + 'Changes already booked into it keep their times and still run; '
                             + 'they just lose the name. To stop it being offered on run forms '
                             + 'without deleting it, edit it and clear Enabled.')) return;
                this.error = '';
                try {
                    await API.del(`/api/change-windows/${w.id}`);
                    await this.load();
                    toast('Change window deleted.', 'success');
                } catch (e) {
                    // Includes the refusal when changes are still booked into it.
                    this.error = e.message || 'Could not delete this change window.';
                    toast(this.error, 'error');
                }
            },
        },
    };
}
window.changeWindowsEditor = changeWindowsEditor;

// Endpoints and deliveries are their own resources, so none of this goes through the
// generic feature-panel save. The API never returns a URL or a secret -- only a
// scheme+host hint and a has_secret flag. The delivery log is require_admin (it carries
// every event's subject, across workgroups), so it is fetched only for an administrator:
// asking for it otherwise is a 403 per page load that the page would only swallow.
function notificationEndpoints() {
    return {
        notif: {
            endpoints: [], formats: [], knownEvents: [], defaultAuthScope: '', summary: null,
            deliveries: [], loading: false, error: '',
            draft: null,           // the endpoint being added/edited, or null
            saving: false, testingId: '',
            testResult: null,      // { id, ok, error, status_code }
        },

        _isAdmin() {
            return !!(this.$store && this.$store.auth && this.$store.auth.isAdmin);
        },

        async loadNotifications() {
            this.notif.loading = true;
            this.notif.error = '';
            this.notif.draft = null;
            this.notif.testResult = null;
            try {
                const [eps, sum, del] = await Promise.all([
                    API.get('/api/notifications/endpoints'),
                    API.get('/api/notifications/summary').catch(() => null),
                    this._isAdmin()
                        ? API.get('/api/notifications/deliveries?page_size=20').catch(() => null)
                        : Promise.resolve(null),
                ]);
                this.notif.endpoints = eps.endpoints || [];
                this.notif.formats = eps.formats || [];
                this.notif.knownEvents = eps.known_events || [];
                this.notif.defaultAuthScope = eps.default_auth_scope || '';
                this.notif.summary = sum;
                this.notif.deliveries = (del && del.deliveries) || [];
            } catch (e) {
                this.notif.error = 'Could not load notification endpoints: ' + e.message;
            } finally {
                this.notif.loading = false;
            }
        },

        newEndpoint() {
            this.notif.draft = { id: '', name: '', url: '', fmt: 'custom', secret: '',
                                 event_types: '', enabled: true,
                                 auth_mode: 'none', auth_tenant_id: '', auth_client_id: '',
                                 auth_client_secret: '', auth_scope: '',
                                 auth_token_url: '', auth_audience: '',
                                 has_auth_client_secret: false };
        },

        editEndpoint(ep) {
            // url and secret start blank on an edit: the server never sends them back, and
            // a blank means "leave it alone" on save. Typing in either field replaces it.
            this.notif.draft = { id: ep.id, name: ep.name, url: '', fmt: ep.fmt, secret: '',
                                 event_types: ep.event_types || '', enabled: ep.enabled,
                                 url_hint: ep.url_hint, has_secret: ep.has_secret,
                                 // The Entra client secret, like the URL and signing secret, is
                                 // never sent back: blank on edit means "keep the stored one".
                                 auth_mode: ep.auth_mode || 'none',
                                 auth_tenant_id: ep.auth_tenant_id || '',
                                 auth_client_id: ep.auth_client_id || '',
                                 auth_client_secret: '', auth_scope: ep.auth_scope || '',
                                 auth_token_url: ep.auth_token_url || '',
                                 auth_audience: ep.auth_audience || '',
                                 has_auth_client_secret: ep.has_auth_client_secret };
        },

        async saveEndpoint() {
            const d = this.notif.draft;
            if (!d) return;
            this.notif.saving = true;
            try {
                if (d.id) {
                    const body = { name: d.name, fmt: d.fmt, event_types: d.event_types,
                                   enabled: d.enabled };
                    if (d.url) body.url = d.url;         // omitted = keep the stored URL
                    if (d.secret) body.secret = d.secret;
                    body.auth_mode = d.auth_mode;
                    if (d.auth_mode !== 'none') {
                        body.auth_client_id = d.auth_client_id;
                        body.auth_scope = d.auth_scope;
                        if (d.auth_mode === 'entra') body.auth_tenant_id = d.auth_tenant_id;
                        if (d.auth_mode === 'oauth2') {
                            body.auth_token_url = d.auth_token_url;
                            body.auth_audience = d.auth_audience;
                        }
                        if (d.auth_client_secret) body.auth_client_secret = d.auth_client_secret;
                    }
                    await API.patch(`/api/notifications/endpoints/${d.id}`, body);
                } else {
                    await API.post('/api/notifications/endpoints', {
                        name: d.name, url: d.url, fmt: d.fmt, secret: d.secret,
                        event_types: d.event_types, enabled: d.enabled,
                        auth_mode: d.auth_mode, auth_tenant_id: d.auth_tenant_id,
                        auth_client_id: d.auth_client_id,
                        auth_client_secret: d.auth_client_secret,
                        auth_scope: d.auth_scope, auth_token_url: d.auth_token_url,
                        auth_audience: d.auth_audience });
                }
                this.notif.draft = null;
                await this.loadNotifications();
                toast('Endpoint saved.', 'success');
            } catch (e) {
                toast('Could not save the endpoint: ' + e.message, 'error');
            } finally {
                this.notif.saving = false;
            }
        },

        async deleteEndpoint(ep) {
            if (!confirm(`Delete the notification endpoint "${ep.name}"? Queued deliveries to it will fail.`)) return;
            try {
                await API.delete(`/api/notifications/endpoints/${ep.id}`);
                await this.loadNotifications();
                toast('Endpoint deleted.', 'success');
            } catch (e) {
                toast('Could not delete the endpoint: ' + e.message, 'error');
            }
        },

        async testEndpoint(ep) {
            this.notif.testingId = ep.id;
            this.notif.testResult = null;
            try {
                const r = await API.post(`/api/notifications/endpoints/${ep.id}/test`, {});
                this.notif.testResult = { id: ep.id, ...r };
                // Reload so last_success_at / last_error reflect the attempt.
                const eps = await API.get('/api/notifications/endpoints');
                this.notif.endpoints = eps.endpoints || [];
            } catch (e) {
                this.notif.testResult = { id: ep.id, ok: false, error: e.message };
            } finally {
                this.notif.testingId = '';
            }
        },

        notifSummaryLine() {
            const s = this.notif.summary;
            if (!s) return 'No delivery activity recorded yet.';
            const parts = [];
            for (const k of ['sent', 'pending', 'failed', 'dry_run', 'suppressed']) {
                if (s[k]) parts.push(`${s[k]} ${k.replace('_', '-')}`);
            }
            const head = parts.length ? parts.join(', ') : 'nothing sent';
            return `Last ${s.window_hours}h: ${head}.`;
        },
    };
}
window.notificationEndpoints = notificationEndpoints;

// Colours for a `user`-class tag chip, indexed by the `tone` the server computed in
// services/tag_policy.tone_of. The hash lives in Python so one tag key is one colour on
// every page; this is a pure lookup table and MUST stay the same length as
// tag_policy.TONE_COUNT — tests/test_tag_policy.py pins the two together.
//
// Blue, green, red, yellow, amber and gray are deliberately absent: this estate already
// spends them on job state (statusBadge above), power state and expiry. Indigo is the
// workgroup pill. A tag that borrowed any of them would read as a status.
window.TAG_TONES = [
    'bg-teal-50 text-teal-700',
    'bg-violet-50 text-violet-700',
    'bg-sky-50 text-sky-700',
    'bg-orange-50 text-orange-700',
    'bg-fuchsia-50 text-fuchsia-700',
    'bg-cyan-50 text-cyan-700',
];

// One tag chip's colour, from the authority class the server assigned it.
//   system   — grey, and rendered with a lock: the dashboard depends on this key.
//   identity — indigo, matching the workgroup pill the cloud pages already show.
//   user     — the operator's own, coloured by key.
window.tagChipClass = function (chip) {
    if (!chip) return 'bg-gray-100 text-gray-600';
    if (chip.cls === 'system') return 'bg-gray-100 text-gray-500';
    if (chip.cls === 'identity') return 'bg-indigo-50 text-indigo-700';
    // A tone the server did not set (or one past the end of this table, i.e. the two
    // drifted) falls back to a legible neutral rather than rendering an unstyled chip.
    const tone = window.TAG_TONES[chip.tone];
    return tone || 'bg-gray-100 text-gray-600';
};

// "key=value", or just "key" for a tag that genuinely has no value (a Proxmox tag, a
// vSphere category). Rendering "prod=" for one would invent a value it never had.
window.tagChipText = function (chip) {
    if (!chip) return '';
    return (chip.value === null || chip.value === undefined)
        ? chip.key : chip.key + '=' + chip.value;
};

// Does this row match a free-text tag query? Accepts "key" or "key=value", both
// substring-matched, so typing `env` finds every environment and `env=prod` narrows it.
// Used by each page's existing filter helper — see templates/aws/index.html.
window.tagMatch = function (chips, query) {
    const q = (query || '').trim().toLowerCase();
    if (!q) return true;
    return (chips || []).some(c => window.tagChipText(c).toLowerCase().includes(q));
};

// ── Reusable tag editor ───────────────────────────────────────────────────────
//
// Spread into a cloud VM page component (`...tagEditState()`) and render with the
// `tag_editor` Jinja macro (templates/partials/tag_editor.html).
//
// Deliberately NOT part of bulkPowerState, and deliberately not an entry in the
// `bulk_power_buttons` ops list: tests/test_cloud_power.py asserts that the toolbar's
// ops EQUAL the router's BULK_OPS and that every toolbar op also exists as a per-row
// power button. Editing tags is neither a power op nor a job, so it gets its own
// button in each page's toolbar chrome and its own route.
//
// One target or fifty is the same request — the per-row pencil opens the editor on a
// list of one — because a second single-VM path is a second place for the server's
// protected-key guard to be forgotten.
//
// The page supplies three seams:
//   tagEditUrl        '/api/<cloud>/instances/tags'
//   _tagTarget(vm)    the per-VM identifier object the route's `targets` takes
//   _tagLabel(vm)     what to call the VM in the editor and its results
// and reuses `_bulkPowerRows()`, `_vmKey(vm)` and `selectedVmIds`, which every cloud
// page already defines for bulk power.
window.tagEditState = function () {
    return {
        tagEdit: {
            open: false,
            rows: [],        // the VM row objects being edited
            addKey: '',
            addValue: '',
            pendingAdd: {},  // key -> value, staged locally until Apply
            pendingRemove: [],
            removable: [],   // computed on open + after each apply; see _tagEditRemovable
            busy: false,
            error: '',
            result: null,
        },

        // Every USER-class tag key across the selection. System and identity chips are
        // excluded because the server refuses them — offering a control that is going to
        // 409 is a promise the page cannot keep. The union, not the intersection: a key
        // present on only some of the selection is still removable, and the VMs that
        // never had it come back as `unchanged` rather than as failures.
        _tagEditRemovable() {
            const seen = new Map();
            for (const row of this.tagEdit.rows) {
                for (const chip of (row.tags || [])) {
                    if (chip.cls !== 'user') continue;
                    if (!seen.has(chip.key)) seen.set(chip.key, chip);
                }
            }
            return [...seen.values()].sort((a, b) => a.key.localeCompare(b.key));
        },

        openTagEditor(rows) {
            const list = (rows || []).filter(Boolean);
            this.tagEdit = {
                open: true, rows: list, addKey: '', addValue: '',
                pendingAdd: {}, pendingRemove: [], removable: [],
                busy: false, error: '', result: null,
            };
            this.tagEdit.removable = this._tagEditRemovable();
        },

        // The bulk entry point: whatever is ticked, resolved through the same filtered
        // rows bulk power uses, so the editor acts on what is on screen.
        openTagEditorSelected() {
            const chosen = new Set((this.selectedVmIds || []).map(String));
            this.openTagEditor((this._bulkPowerRows() || [])
                .filter(vm => chosen.has(String(this._vmKey(vm)))));
        },

        tagEditStageAdd() {
            const k = (this.tagEdit.addKey || '').trim();
            if (!k) return;
            this.tagEdit.pendingAdd[k] = (this.tagEdit.addValue || '').trim();
            // Staging a key that was also staged for removal would be a self-
            // contradicting request, which the server refuses outright — so the two
            // lists are kept disjoint here instead of letting it round-trip to a 409.
            this.tagEdit.pendingRemove = this.tagEdit.pendingRemove.filter(r => r !== k);
            this.tagEdit.addKey = '';
            this.tagEdit.addValue = '';
        },

        tagEditUnstageAdd(key) { delete this.tagEdit.pendingAdd[key]; },

        tagEditToggleRemove(key) {
            const i = this.tagEdit.pendingRemove.indexOf(key);
            if (i >= 0) { this.tagEdit.pendingRemove.splice(i, 1); return; }
            this.tagEdit.pendingRemove.push(key);
            delete this.tagEdit.pendingAdd[key];
        },

        tagEditPendingCount() {
            return Object.keys(this.tagEdit.pendingAdd).length
                 + this.tagEdit.pendingRemove.length;
        },

        async submitTagEdit() {
            if (this.tagEdit.busy || !this.tagEditPendingCount()) return;
            this.tagEdit.busy = true;
            this.tagEdit.error = '';
            try {
                const resp = await API.post(this.tagEditUrl, {
                    targets: this.tagEdit.rows.map(vm => this._tagTarget(vm)),
                    add: this.tagEdit.pendingAdd,
                    remove: this.tagEdit.pendingRemove,
                });
                this.tagEdit.result = resp;
                // Write the new chips straight onto the rows rather than refetching:
                // the listing cache was just invalidated on this worker, but a sibling
                // worker can still answer with the old tags for up to a minute, and a
                // refetch that landed there would silently undo what the operator just
                // watched succeed.
                const byName = new Map((resp.updated || []).map(u => [u.name, u.tags]));
                for (const row of this.tagEdit.rows) {
                    const tags = byName.get(this._tagLabel(row));
                    if (tags) row.tags = tags;
                }
                this.tagEdit.pendingAdd = {};
                this.tagEdit.pendingRemove = [];
                // The rows now carry their new chips, so what is removable has changed.
                this.tagEdit.removable = this._tagEditRemovable();
            } catch (e) {
                // A whole-request refusal — a protected key, an illegal key for this
                // cloud. It names the key and the reason, so show it verbatim.
                this.tagEdit.error = (e && e.message) ? e.message : String(e);
            } finally {
                this.tagEdit.busy = false;
            }
        },

        closeTagEditor() { this.tagEdit.open = false; },
    };
};

// Display name for a PERMISSION_SCOPES key. The keys are persisted in user/group
// permission JSON (and bootstrap_entitle_groups.py turns them into Entitle group names),
// so a scope whose display name has drifted from its key gets an entry here rather than
// a rename. Anything unmapped falls back to the old behaviour: underscores to spaces,
// capitalized by CSS.
function permissionScopeLabel(scope) {
    const map = {
        cloud_database: 'Databases',
        config_mgmt:    'Configuration',
        k8s:            'Kubernetes',
        vms:            'VMs',
        aws:            'AWS',
        azure:          'Azure',
        gcp:            'GCP',
        oci:            'OCI',
        cloud_function: 'Cloud Function',
        // One entry per nav section. Casing matters here: these are product names, and
        // the CSS `capitalize` fallback renders "hyperv" as "Hyperv".
        pov:            'POV',
        pov_own:        'POV — your own',
        pov_templates:  'POV Templates',
        demo:           'Demo hub',
        demo_blueprints: 'Demo cell blueprints',
        proxmox:        'Proxmox',
        vsphere:        'vSphere',
        hyperv:         'Hyper-V',
        nutanix:        'Nutanix',
        xcpng:          'XCP-ng',
        connections:    'Connections',
        storage:        'Storage',
        costs:          'Costs',
        inventory:      'Inventory',
        agents:         'Agents',
        audit:          'Audit',
        gateways:       'Gateways',
        notifications:  'Notifications',
        epml:           'EPM for Linux',
        ot:             'OT Demo Cell',
        change_windows: 'Change Windows',
    };
    return map[scope] || String(scope || '').replace(/_/g, ' ');
}

// Does `scope` offer `level`? Sourced from the backend catalog (api/auth.py
// PERMISSION_SCOPE_LEVELS) via the page route context. A scope that does not offer a
// level renders no checkbox at all rather than a disabled one: a disabled box invites the
// question "why can't I tick this?", and the answer ("nothing enforces it") is not
// something the grid can say in 12 pixels.
//
// Unknown scope => no levels, so a stored-but-retired key renders as a label with an
// empty row. That is deliberate: it makes an orphan visible instead of editable.
function permissionScopeAllowsLevel(levelsByScope, scope, level) {
    const allowed = (levelsByScope || {})[scope];
    return Array.isArray(allowed) && allowed.includes(level);
}

// Shared Alpine state for the permission grid, spread into the Users and Groups page
// components. Both edit the same catalog into the same shape -- `form.permissions` (a map
// of scope -> array of levels) plus `form.permissionsUnrestricted` -- and before this they
// held two copies of the toggle logic that had already drifted in their method names. Each
// page still supplies the catalog itself (`permissionScopes`, `permissionLevels`,
// `permissionScopeLevels`, `permissionScopeGroups`) from its own injected page context, so
// nothing here hard-codes a scope.
//
// Used by templates/partials/permission_matrix.html -- the macro calls these names.
function permissionGridState() {
    return {
        // Display-only. Filtering must never touch the saved map: an admin who types
        // "pov", ticks a box and saves would otherwise wipe the 30 sections they could
        // not see.
        permFilter: '',
        permGroupCollapsed: {},

        allowsLevel(scope, level) {
            return permissionScopeAllowsLevel(this.permissionScopeLevels, scope, level);
        },

        hasPerm(scope, level) {
            if (!this.form.permissions) return false;
            return (this.form.permissions[scope] || []).includes(level);
        },

        togglePerm(scope, level, checked) {
            if (!this.form.permissions) this.form.permissions = {};
            if (!this.form.permissions[scope]) this.form.permissions[scope] = [];
            if (checked) {
                if (!this.form.permissions[scope].includes(level))
                    this.form.permissions[scope].push(level);
            } else {
                this.form.permissions[scope] = this.form.permissions[scope].filter(l => l !== level);
            }
        },

        toggleUnrestricted() {
            // Ticking clears the grid, because the grid is about to stop being read.
            // Unticking deliberately restores nothing: least privilege is the honest
            // starting point, and the previous selection was never saved anywhere.
            if (this.form.permissionsUnrestricted) this.form.permissions = {};
        },

        // ── Filtering and grouping ─────────────────────────────────────────────────
        permScopeMatches(scope) {
            const q = (this.permFilter || '').trim().toLowerCase();
            if (!q) return true;
            return permissionScopeLabel(scope).toLowerCase().includes(q)
                || String(scope).toLowerCase().includes(q);
        },

        // [{label, scopes}] after the filter, groups with nothing visible dropped. The
        // catalog is [[label, [scope...]], ...] from auth.grouped_permission_scopes(), so
        // every scope appears exactly once and an ungrouped one still renders.
        permVisibleGroups() {
            const out = [];
            for (const entry of (this.permissionScopeGroups || [])) {
                const scopes = (entry[1] || []).filter(s => this.permScopeMatches(s));
                if (scopes.length) out.push({ label: entry[0], scopes });
            }
            return out;
        },

        // A filter hides rows, so a collapsed group would hide the very match the admin
        // just searched for. While filtering, everything is expanded.
        permGroupOpen(label) {
            if ((this.permFilter || '').trim()) return true;
            return !this.permGroupCollapsed[label];
        },

        permToggleGroup(label) {
            this.permGroupCollapsed[label] = !this.permGroupCollapsed[label];
        },

        // ── Bulk toggles ───────────────────────────────────────────────────────────
        // Always intersected with what the scope actually offers, so a bulk grant can
        // never produce a level the API 422s on.
        permSetScope(scope, granted) {
            if (!this.form.permissions) this.form.permissions = {};
            this.form.permissions[scope] = granted
                ? [...((this.permissionScopeLevels || {})[scope] || [])]
                : [];
        },

        permScopeCount(scope) {
            return ((this.form.permissions || {})[scope] || []).length;
        },

        permSetGroup(label, granted) {
            const hit = this.permVisibleGroups().find(g => g.label === label);
            for (const scope of (hit ? hit.scopes : [])) this.permSetScope(scope, granted);
        },

        // Column headers act on the VISIBLE rows only. Acting on all 31 from behind a
        // filter would be a silent grant the admin cannot see and did not ask for.
        permToggleColumn(level) {
            const scopes = this.permVisibleGroups()
                .flatMap(g => g.scopes)
                .filter(s => this.allowsLevel(s, level));
            const everyone = scopes.length > 0 && scopes.every(s => this.hasPerm(s, level));
            for (const scope of scopes) this.togglePerm(scope, level, !everyone);
        },

        // ── Summary ────────────────────────────────────────────────────────────────
        permGrantedCount() {
            return (this.permissionScopes || []).filter(s => this.permScopeCount(s) > 0).length;
        },

        permTotalCount() {
            return (this.permissionScopes || []).length;
        },

        // ── Serialisation ──────────────────────────────────────────────────────────
        // The map sent to the API. Two very different empty states, and the difference is
        // the whole point:
        //
        //   unrestricted ticked  -> {}  -> the API stores NULL -> every scope allowed,
        //                                  now and for every scope added in future.
        //   unticked             -> EVERY scope as a key, with its granted levels, which
        //                           may be []. Non-empty, so `has_permission` treats it as
        //                           a strict per-scope allowlist and denies what is absent.
        //
        // Materialising every key is what makes "restricted, nothing granted" expressible
        // at all. The obvious payload for it -- {} -- is what "Full access" sends, and both
        // api/users.py and api/groups.py write a falsy map out as the full map. Do not
        // "optimise" this back down to only the ticked scopes.
        buildPermissionsPayload() {
            if (this.form.permissionsUnrestricted) return {};
            const out = {};
            // Iterates the CATALOG, not the edited map, so a stored-but-retired scope
            // key is dropped here rather than round-tripped forever. It had to be: the
            // grid never rendered such a key, and validate_permissions_payload 422s on
            // it, so an admin who opened that user could not save them at all.
            for (const scope of (this.permissionScopes || [])) {
                out[scope] = [...((this.form.permissions || {})[scope] || [])];
            }
            return out;
        },
    };
}

// A firewall source list short enough for a toast: "a, b, c and 397 more". The
// dashboard's published egress pool puts hundreds of /32s in a node's allow-list.
function summarizeCidrs(list, limit = 6) {
    const xs = list || [];
    if (xs.length <= limit) return xs.join(', ');
    return `${xs.slice(0, limit).join(', ')} and ${xs.length - limit} more`;
}
window.summarizeCidrs = summarizeCidrs;

function formatDuration(seconds) {
    if (seconds == null) return '–';
    if (seconds < 60) return `${seconds}s`;
    const m = Math.floor(seconds / 60);
    const s = seconds % 60;
    return `${m}m ${s}s`;
}

// An absolute timestamp in the admin-chosen display zone (Settings -> Appearance), with the
// zone abbreviation so it is never ambiguous: "2026-11-03 02:19:33 PM CST". Stored times are
// UTC without a zone suffix, so one is added before parsing, as timeAgo does. Falls back to
// UTC if the meta tag is missing (a page that owns its own <head>) or the zone is unknown.
function formatTimestamp(isoStr) {
    if (!isoStr) return '–';
    const utcStr = /Z$|[+-]\d{2}:\d{2}$/.test(isoStr) ? isoStr : isoStr + 'Z';
    const d = new Date(utcStr);
    if (isNaN(d.getTime())) return String(isoStr);
    const meta = document.querySelector('meta[name="display-timezone"]');
    const zone = (meta && meta.content) || 'UTC';
    const opts = {
        year: 'numeric', month: '2-digit', day: '2-digit',
        hour: '2-digit', minute: '2-digit', second: '2-digit',
        hour12: false, timeZoneName: 'short',
    };
    let parts;
    try {
        parts = new Intl.DateTimeFormat('en-CA', { ...opts, timeZone: zone }).formatToParts(d);
    } catch (e) {
        parts = new Intl.DateTimeFormat('en-CA', { ...opts, timeZone: 'UTC' }).formatToParts(d);
    }
    const p = {};
    parts.forEach(x => { p[x.type] = x.value; });
    const hour = p.hour === '24' ? '00' : p.hour;
    return `${p.year}-${p.month}-${p.day} ${hour}:${p.minute}:${p.second} ${p.timeZoneName}`;
}

function timeAgo(isoStr) {
    if (!isoStr) return '–';
    // Server stores datetime.utcnow() without timezone info — treat as UTC
    const utcStr = /Z$|[+-]\d{2}:\d{2}$/.test(isoStr) ? isoStr : isoStr + 'Z';
    const ms = Date.now() - new Date(utcStr).getTime();
    const s = Math.floor(ms / 1000);
    if (s < 0) return 'just now';
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return new Date(utcStr).toLocaleDateString();
}

// Forward-looking sibling of timeAgo, for the auto-delete timer. timeAgo cannot be
// reused: it computes (now - t) and collapses every negative result to 'just now', so a
// future timestamp — which is what an expiry always is — would render "just now" on every
// unexpired resource.
//
// Returns 'overdue' once the moment has passed, so the caller doesn't have to
// distinguish "expiring" from "expired" by re-parsing the date. Granularity stops at
// minutes: seconds churn on every tick and read as false precision on a multi-day timer.
function timeUntil(isoStr) {
    if (!isoStr) return 'never';
    // Server stores datetime.utcnow() without timezone info — treat as UTC
    const utcStr = /Z$|[+-]\d{2}:\d{2}$/.test(isoStr) ? isoStr : isoStr + 'Z';
    const t = new Date(utcStr).getTime();
    if (isNaN(t)) return '–';
    const s = Math.floor((t - Date.now()) / 1000);
    if (s <= 0) return 'overdue';
    if (s < 3600) return `in ${Math.max(1, Math.floor(s / 60))}m`;
    if (s < 172800) return `in ${Math.floor(s / 3600)}h`;   // < 48h → hours
    return `in ${Math.floor(s / 86400)}d`;
}

// Absolute UTC form of a timestamp, for the tooltip behind a relative label. An operator
// about to extend or delete something needs the actual deadline, not "in 6h".
function utcStamp(isoStr) {
    if (!isoStr) return '';
    const utcStr = /Z$|[+-]\d{2}:\d{2}$/.test(isoStr) ? isoStr : isoStr + 'Z';
    const d = new Date(utcStr);
    if (isNaN(d.getTime())) return '';
    return d.toISOString().slice(0, 16).replace('T', ' ') + ' UTC';
}

// Keep $store.auth's isAdmin and permission map current. Login writes them once, but an
// admin's role edit reaches a local user IMMEDIATELY on the server, and a session that
// began before the map was stored has none at all -- so the nav re-asks /api/auth/me when
// its copy is missing or older than PROFILE_MAX_AGE_MS. Failure is silent and changes
// nothing: the copy only decides which links are drawn, never what a route allows.
const PROFILE_MAX_AGE_MS = 5 * 60 * 1000;

async function refreshProfileIfStale() {
    const auth = Alpine.store('auth');
    if (!auth || !auth.isLoggedIn || auth.isAccessor) return;
    const at = parseInt(localStorage.getItem('vm_cli_profile_at') || '0', 10) || 0;
    if (Date.now() - at < PROFILE_MAX_AGE_MS) return;
    try {
        const res = await fetch('/api/auth/me', { headers: { 'Authorization': 'Bearer ' + auth.token } });
        if (res.ok) auth.applyProfile(await res.json());
    } catch (e) { /* offline or mid-deploy: keep the copy we have */ }
}
window.refreshProfileIfStale = refreshProfileIfStale;

// The accessor's own page. One constant, so the redirect below and the page itself can
// never disagree about where an accessor lives.
const ACCESSOR_HOME = '/pov/access';

function requireAuth() {
    const auth = Alpine.store('auth');
    if (!auth.isLoggedIn) {
        window.location.href = '/login';
        return;
    }
    // A POV accessor on any other page would render a shell whose every API call comes
    // back 403 — technically safe and completely baffling. Send them home instead.
    //
    // A CONVENIENCE, not a control. It reads localStorage, which the holder can edit, and
    // it runs in their browser. Nothing here is load-bearing: api/auth.get_current_user
    // refuses an accessor on every path but its own, server-side, whatever this does.
    if (auth.isAccessor && window.location.pathname !== ACCESSOR_HOME) {
        window.location.href = ACCESSOR_HOME;
    }
}

// The nav: one bar, one drawer, at every width.
//
// This used to fold between an inline link row and the drawer, measuring the row's
// scrollWidth on every resize to decide which. The measurement that retired that is in
// tests/test_persona_nav — a fully-enabled admin instance overflows a 1280px viewport by
// 1290px, so the inline row was already folded away for the configuration most people
// run. What is left is the model that was always the complete one.
function responsiveNav() {
    return {
        mobileNav: false,
        _pinned: false,

        // The About box: the running release (26.10.42) and its build. Fetched on first
        // open, through window.API -- /api/about needs the bearer header -- and kept, since
        // the answer cannot change without a restart. A failure leaves `about` null so the
        // next open retries.
        aboutOpen: false,
        about: null,
        aboutError: '',
        async openAbout() {
            this.mobileNav = false;
            this.aboutOpen = true;
            if (this.about) return;
            this.aboutError = '';
            try {
                this.about = await API.get('/api/about');
            } catch (e) {
                this.aboutError = (e && e.message) || 'Could not read the version.';
            }
        },

        // Send feedback. Lives in THIS component, beside openAbout, rather than in a
        // component of its own: the button that opens it is a sibling of the About
        // button in the drawer footer, and an Alpine method calling across to another
        // component's member is the dead-button bug class. Nothing here duplicates a
        // method name already on this object -- a repeated key is taken silently by the
        // last one and kills the whole page's interactivity.
        //
        // The context (mode, repo, whether that repo is private) is fetched on first
        // open and kept: none of it can change without an administrator saving the
        // panel, and re-reading it would mean a GitHub round trip every time somebody
        // opens the form.
        feedbackOpen: false,
        feedbackCtx: null,
        feedbackCtxError: '',
        feedbackSending: false,
        feedbackResult: null,
        feedbackError: '',
        feedback: { category: 'bug', title: '', body: '' },

        async openFeedback() {
            this.mobileNav = false;
            this.feedbackOpen = true;
            this.feedbackResult = null;
            this.feedbackError = '';
            if (this.feedbackCtx) return;
            this.feedbackCtxError = '';
            try {
                this.feedbackCtx = await API.get('/api/feedback/context');
            } catch (e) {
                this.feedbackCtxError = (e && e.message) || 'Could not open the form.';
            }
        },

        closeFeedback() {
            this.feedbackOpen = false;
            // Only clear the text once it has actually gone somewhere. A failed submit
            // leaves what they typed on screen -- retyping a bug report because the
            // token was wrong is the kind of thing that stops people reporting again.
            if (this.feedbackResult) {
                this.feedback = { category: 'bug', title: '', body: '' };
                this.feedbackResult = null;
            }
        },

        async submitFeedback() {
            if (this.feedbackSending) return;
            if (!this.feedback.title.trim() || !this.feedback.body.trim()) {
                this.feedbackError = 'A title and a description are both required.';
                return;
            }
            this.feedbackSending = true;
            this.feedbackError = '';
            try {
                const payload = {
                    category: this.feedback.category,
                    title: this.feedback.title.trim(),
                    body: this.feedback.body.trim(),
                    // The only context the browser supplies. Everything else -- version,
                    // commit, profile -- is read server-side, so a page cannot misreport
                    // which build a bug was found on.
                    page_path: window.location.pathname
                };
                const res = await API.post('/api/feedback/submit', payload);
                this.feedbackResult = res;
                if (res && res.compose_url) {
                    // Compose mode: the issue is filed by the submitter, under their own
                    // account. Opened in a new tab rather than navigating, so the page
                    // they were reporting on is still there when they come back.
                    window.open(res.compose_url, '_blank', 'noopener');
                } else {
                    toast('Thank you - filed as #' + (res.issue_number || ''), 'success');
                }
            } catch (e) {
                this.feedbackError = (e && e.message) || 'Could not send that.';
            } finally {
                this.feedbackSending = false;
            }
        },

        // Persona nav pinning. CURATION ONLY, and now structurally so: the links are
        // REORDERED within the one list that exists. Nothing is moved to a second
        // container that could hide it, and nothing is removed, so "a persona can never
        // make a page unreachable" needs no escape hatch to be true.
        //
        // Scoped to $refs.navDrawer rather than document: the drawer is the only render of
        // _nav_links.html today, but the docs shell and any future second render would
        // both be scrambled by a document-wide selector, and that failure is silent.
        //
        // Runs ONCE (_pinned). It is a DOM move, not a render.
        applyPins() {
            if (this._pinned) return;
            const list = this.$refs.navDrawer;
            if (!list) return;
            this._pinned = true;

            const pins = (list.dataset.navPins || '')
                .split(',').map(s => s.trim()).filter(Boolean);
            // Neutral: no pins, DOM untouched.
            if (!pins.length) return;

            const byId = new Map(Array.from(list.querySelectorAll('a[data-nav]'))
                .map(a => [a.dataset.nav, a]));

            // Hoist the pinned links to the top, in the order the persona named them.
            // insertBefore on a node already in the parent MOVES it, so this reorders
            // without cloning — cloning would drop the Alpine x-show bindings that hide
            // the admin-only links from non-admins.
            let cursor = null;
            for (const id of pins) {
                const el = byId.get(id);
                if (!el) continue;              // a pin for a link this instance lacks
                list.insertBefore(el, cursor ? cursor.nextSibling : list.firstChild);
                cursor = el;
            }

            // A rule between the persona's links and the rest, so the reorder reads as a
            // choice rather than as a scrambled list. Only when something actually moved:
            // a pin set naming nothing this instance has must not leave a divider at the
            // top of an untouched list. createElement, not innerHTML — the siblings are
            // live Alpine-bound nodes.
            if (cursor) {
                list.insertBefore(document.createElement('hr'), cursor.nextSibling);
            }

            // A pinned link leaves its group for the top of the list, so a group whose every
            // link was pinned is now a heading over nothing. Hidden, never removed: the
            // reorder may not subtract a node, and a group holds no page of its own anyway.
            for (const group of list.querySelectorAll('details.nav-group')) {
                if (!group.querySelector('a[data-nav]')) group.hidden = true;
            }
        },

        // The drawer's groups start shut, except the ones this browser last left open and,
        // always, the one holding the page you are on: a lit link inside a shut group is a
        // menu that hides where you are. Remembered per browser only, so the storage is a
        // convenience -- an empty or throwing localStorage just means every group starts
        // shut, which is a working menu.
        _groupsKey: 'navOpenGroups',

        restoreGroups() {
            const list = this.$refs.navDrawer;
            if (!list) return;
            let open = [];
            try { open = JSON.parse(localStorage.getItem(this._groupsKey) || '[]'); } catch (e) { open = []; }
            if (!Array.isArray(open)) open = [];
            const groups = Array.from(list.querySelectorAll('details.nav-group'));
            for (const group of groups) {
                if (open.includes(group.dataset.navGroup)) group.open = true;
            }
            const lit = list.dataset.navActive;
            if (lit) {
                for (const a of list.querySelectorAll('a[data-nav]')) {
                    if (!a.classList.contains(lit)) continue;
                    const group = a.closest('details.nav-group');
                    if (group) group.open = true;
                }
            }
            // Saved from the heading's click, not from `toggle`: toggle also fires (later, as
            // a queued task) for the opens above, which would write the lit group back as
            // if the user had chosen it. The click runs before the details flips, hence the
            // negation for the group clicked. Enter and Space on a heading arrive as clicks.
            for (const group of groups) {
                const heading = group.querySelector(':scope > summary');
                if (!heading) continue;
                heading.addEventListener('click', () => {
                    const ids = groups
                        .filter(g => (g === group ? !g.open : g.open))
                        .map(g => g.dataset.navGroup);
                    try { localStorage.setItem(this._groupsKey, JSON.stringify(ids)); } catch (e) { /* private window */ }
                });
            }
        },

        init() {
            // Scroll lock while the flyout is open. A drawer that lets the page scroll
            // underneath it costs the user their place: they swipe to reach a link near
            // the bottom of a ~28-item list, the swipe lands on the backdrop or runs past
            // the end of the list, and the page behind moves instead. They dismiss the
            // menu and are somewhere they did not choose.
            //
            // `overflow: hidden` on <body> rather than `position: fixed`: html's overflow
            // is `visible`, so body's propagates to the viewport and the page locks in
            // place WITHOUT the scroll position being reset, which the position:fixed
            // version of this trick famously loses. The two chaining paths that overflow
            // alone does not close are handled in the template — `overscroll-contain` on
            // the link list, `touch-none` on the backdrop.
            this.$watch('mobileNav', open => {
                document.body.classList.toggle('overflow-hidden', open);
            });
            // $nextTick, not a bare call: a component's init() runs BEFORE Alpine walks
            // its children, so $refs.navDrawer is still undefined here and applyPins()
            // returns having done nothing — silently, leaving the pins in the attribute
            // and the list in shipped order.
            this.$nextTick(() => this.applyPins());
            this.$nextTick(() => this.restoreGroups());
            // The links' x-show reads $store.auth.can(), which is reactive: a refreshed map
            // redraws them in place, so this needs no await and no re-render.
            refreshProfileIfStale();
        },
    };
}
window.responsiveNav = responsiveNav;

// ── WebAuthn / FIDO2 helper ────────────────────────────────────────────────────
// window assignment ensures inline template scripts can access it regardless of scope
window.WebAuthnHelper = {
    /** Decode a base64url string to Uint8Array */
    decodeChallenge(b64url) {
        const padding = '='.repeat((4 - b64url.length % 4) % 4);
        const b64 = b64url.replace(/-/g, '+').replace(/_/g, '/') + padding;
        const binary = atob(b64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes;
    },

    /** Encode an ArrayBuffer or Uint8Array to base64url string */
    encodeBuffer(buf) {
        const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : buf;
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
        return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    },

    /**
     * Convert server-sent PublicKeyCredentialCreationOptions (JSON with base64url bytes)
     * into the format navigator.credentials.create() expects.
     */
    prepareCreationOptions(opts) {
        const o = JSON.parse(JSON.stringify(opts));  // deep clone
        if (o.challenge) o.challenge = this.decodeChallenge(o.challenge);
        if (o.user && o.user.id) o.user.id = this.decodeChallenge(o.user.id);
        if (o.excludeCredentials) {
            o.excludeCredentials = o.excludeCredentials.map(c => ({
                ...c,
                id: this.decodeChallenge(c.id),
            }));
        }
        return o;
    },

    /**
     * Convert server-sent PublicKeyCredentialRequestOptions (JSON with base64url bytes)
     * into the format navigator.credentials.get() expects.
     */
    prepareRequestOptions(opts) {
        const o = JSON.parse(JSON.stringify(opts));
        if (o.challenge) o.challenge = this.decodeChallenge(o.challenge);
        if (o.allowCredentials) {
            o.allowCredentials = o.allowCredentials.map(c => ({
                ...c,
                id: this.decodeChallenge(c.id),
            }));
        }
        return o;
    },

    /**
     * Serialize a PublicKeyCredential returned by the browser into a plain JSON
     * object suitable for sending to the server.
     */
    serializeCredential(cred) {
        const obj = {
            id: cred.id,
            rawId: this.encodeBuffer(cred.rawId),
            type: cred.type,
        };
        const r = cred.response;
        if (r.attestationObject !== undefined) {
            // Registration response
            obj.response = {
                clientDataJSON: this.encodeBuffer(r.clientDataJSON),
                attestationObject: this.encodeBuffer(r.attestationObject),
            };
        } else {
            // Authentication response
            obj.response = {
                clientDataJSON: this.encodeBuffer(r.clientDataJSON),
                authenticatorData: this.encodeBuffer(r.authenticatorData),
                signature: this.encodeBuffer(r.signature),
                userHandle: r.userHandle ? this.encodeBuffer(r.userHandle) : null,
            };
        }
        return obj;
    },
};

