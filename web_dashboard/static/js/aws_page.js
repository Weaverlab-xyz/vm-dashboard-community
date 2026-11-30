// The AWS page (templates/aws/index.html): the awsDashboard() Alpine component. Moved out
// of the template so it can be linted and read as the program it is.
//
// Four Jinja switches used to be baked into this script. They now arrive as
// window.__awsFlags, set by a small inline script in the template:
//   pra              the OT tab exists (pra_enabled)
//   directories      the joinable-directories lookup is mounted (directories_enabled)
//   arcEntraDefault  new Windows deploys default to Entra join via Arc
//   rdpDefault       new Windows deploys default to RDP enabled
// A missing object reads as all off / not-default.
  function awsDashboard() {
    // Server-side switches the template used to bake into this script as Jinja; see the
    // header of this file. Absent reads as off / not-default, the safe side of each.
    const flags = window.__awsFlags || {};
    const tabs = ['community', 'amis', 'instances', 'build'];
    if (flags.pra) tabs.push('ot');
    return {
      ...secretPickerState(),
      ...deployNameState(),
      // Change-window booking for the deploy form. See partials/schedule_picker.html;
      // the schedulePayload() spread in submitDeploy() is what makes it do anything.
      ...scheduleState(),
      region: 'us-east-2',
      // The shared tab contract (static/js/app.js): select() ignores a tab this render
      // does not have, clicks rewrite the fragment, pickTab() opens the one it names.
      ...tabState(tabs),

      // Private AMIs
      amis: [],
      loadingAmis: false,
      // Which region `amis` was fetched for. AMI ids are region-local, so comparing
      // a form's region against this is the only way to know the list applies.
      amisRegion: '',

      // Community images
      communityAmis: [],
      loadingCommunity: true,
      communityFilter: 'all',

      // Instances
      instances: [],
      filterRegion: '',
      filterTag: '',
      loadingInstances: true,
      cachedAtInstances: null,
      cachedAtAmis: null,

      // Shared
      regionCatalog: [],
      networkOpts: {},
      networkOptsRegion: '',
      loadingNetworkOpts: false,
      loading: false,
      credentialError: '',
      pendingDestroy: new Set(),

      // Copy modal
      showCopyModal: false,
      selectedCommunityAmi: null,
      copyForm: { name: '', description: '' },
      copying: false,
      copyError: '',

      // SSH Key modal
      showSshKeyModal: false,
      adminPw: { open: false, inst: null, loading: false, error: '', data: null },
      sshKeyInst: null,
      sshKeyLoading: false,
      sshKeyError: '',
      sshKeyData: null,
      sshKeyVisible: false,

      // ── Power: per-row and bulk ──────────────────────────────────────────
      // `pendingPower` disables a row's buttons between the click and the redirect,
      // the way `pendingDestroy` does for Destroy.
      pendingPower: new Set(),
      selectedVmIds: [],
      selectAll: false,
      ...bulkPowerState(),
      ...tagEditState(),
      ...workstreamDefaultsState('deployForm', 'aws'),
      ...vmPraState('aws'),
      tagEditUrl: '/api/aws/instances/tags',
      bulkPowerUrl: '/api/aws/power/bulk',
      // The default `stop` sentence describes a power cut with unsaved work lost. An
      // EC2 stop is not that: the guest is asked, the disks persist, and the point is
      // the bill. No test can catch a confirmation that is merely untrue.
      bulkPowerConfirmText: {
        stop: 'Suspend the selected instances? Each stops billing for compute and keeps '
            + 'its disks, so it can be started again later.',
      },

      // Create Image modal
      showCreateImageModal: false,
      selectedInstance: null,
      createImageForm: { name: '', description: '', no_reboot: true },
      creatingImage: false,
      createImageError: '',

      // Deploy modal (single)
      showDeployModal: false,
      selectedAmi: null,
      // BeyondTrust PRA Asset Group / Gateway pickers for the deploy-form
      // dropdowns (shared /api/pra/pickers, fetched once). Empty when PRA isn't
      // configured → dropdowns show only "(configured default)".
      praPickers: { configured: false, jump_groups: [], gateways: [], loaded: false },
      deployForm: {
        instance_name: '',
        count: 1,
        instance_type: 't3.medium',
        region: '',
        sshKeyName: '',
        sshPublicKeyPreview: '',
        sshKeyPreviewLoading: false,
        subnet_id: '',
        security_group_ids: [],
        workgroup: '',
        enable_pra: true, skip_post_deploy: false, jump_group: '', jumpoint_name: '',
        praCredBackend: '', pra_credential_ref: '',
        register_in_entitle: false,
        register_in_passwordsafe: false,
        ad_directory_id: '', ad_ou: '', entra_join_mode: flags.arcEntraDefault ? 'arc' : '', enable_rdp: !!flags.rdpDefault,
        ssh_key_secret_override: '',
        sshKeySecrets: [],
      },
      adDirs: [],
      async loadAdDirs() {
        if (!flags.directories) return;
        try {
          const r = await API.get('/api/directories/joinable?cloud=aws&region=' +
                                  encodeURIComponent(this.deployForm.region || ''));
          this.adDirs = r.directories || [];
        } catch (e) { this.adDirs = []; }
      },
      availableWorkgroups: [],
      deploying: false,
      deployError: '',

      // Bulk selection & deploy
      selectedAmiIds: [],
      showBulkDeployModal: false,
      bulkDeployItems: [],
      bulkDeploying: false,
      bulkDeployError: '',
      bulkDeployResults: [],
      bulkBatchId: '',

      // ENA enablement
      enablingEna: new Set(),
      exportingAmis: new Set(),
      exportDialog: { open: false, target: null, label: '', name: '', error: '', submitting: false },
      // Instance type prefixes that require ENA
      enaRequiredPrefixes: ['t3.', 't4g.', 'm5.', 'm6i.', 'c5.', 'c6i.', 'r5.', 'r6i.', 'x2.'],

      // Packer image builder
      packerForm: {
        image_name: '',
        source_ami: '',
        source_ami_family: '',
        instance_type: 't3.micro',
        ssh_username: 'ec2-user',
        provisioner_script: '',
        archive_template: false,
        loaded_from: '',  // "backend|name" of the script just loaded; lets the user redo the load
        provisioner_env_vars: [],  // [{name, value, is_secret_ref}] → provisioner environment_vars
        bt_admin_user: '',      // → BT_ADMIN_USER (bt-ready provisioner)
        bt_epml: '',            // '' | 'deb' | 'rpm' → BT_EPML_URL (EPM-L install)
        bt_epml_source: 'beyondtrust',  // 'beyondtrust' | 'storage' → where BT_EPML_URL points
      },
      packerBuilding: false,
      packerError: '',
      packerArchiveBucketAws: '',
      // Scripts available across every configured storage backend — populated
      // at init via /api/storage/list-all. The Provisioner Script section
      // offers them so operators don't have to copy-paste from elsewhere.
      storedScripts: [],
      loadingScript: false,
      // Each preset names an OS FAMILY (aws_service.AMI_FAMILIES) the build
      // resolves to the newest public AMI at build time — these used to carry a
      // hardcoded `ami: ''`, so clicking one blanked the field and set only the
      // username. The ot-sim image contract (provisioners/ot/README.md) bakes on
      // debian-12, same as the GCP recipe.
      awsImagePresets: [
        { id: 'al2023',  label: 'Amazon Linux 2023', family: 'al2023',       user: 'ec2-user' },
        { id: 'ubuntu',  label: 'Ubuntu 22.04',      family: 'ubuntu-22.04', user: 'ubuntu'  },
        { id: 'debian',  label: 'Debian 12',         family: 'debian-12',    user: 'admin'   },
      ],

      ...otCellMixin('aws'),  // static/js/demo_cells.js
      otTunnels:       [],
      otTunnelForm: {
        name: '', hostname: '', protocol: 'modbus', remote_port: null,
        enable_pra: true, skip_post_deploy: false, jump_group: '', jumpoint_name: '',
        submitting: false, error: '', message: '',
      },

      async init() {
        requireAuth();
        this.loadChangeWindows();
        // The page has one schedule state, shared by every form on it; each dialog resets
        // it on open, and the Build tab (a tab, not a dialog) resets it on entry, so a time
        // left from a cancelled deploy never books a Packer build.
        this.$watch('activeTab', t => { if (t === 'build') this.scheduleReset(); });
        this.loadSecretBackends();
        this.loadDefaultRegion();
        this.pickTab();
        API.get('/api/groups/workgroups')
          .then(r => { this.availableWorkgroups = r || []; })
          .catch(() => { this.availableWorkgroups = []; });
        // Load .sh scripts across every storage backend so the Packer
        // provisioner field can offer them as a dropdown.
        this.loadStoredScripts();
        // Load community images on start (default tab), instances in background
        const tasks = [this.loadCommunityAmis(), this.loadInstances()];
        await Promise.all(tasks);
        setInterval(() => this.loadInstances(), 30000);
      },

      async loadStoredScripts() {
        try {
          const data = await API.get('/api/storage/list-all');
          this.storedScripts = (data.items || []).filter(a =>
            a.type === 'script' || a.name.endsWith('.sh') || a.name.endsWith('.bash')
          );
        } catch (e) {
          this.storedScripts = [];
        }
      },

      async loadProvisionerScript(key) {
        if (!key) return;
        const [backend, ...rest] = key.split('|');
        const name = rest.join('|');
        this.loadingScript = true;
        try {
          const r = await API.get(`/api/storage/fetch/${encodeURIComponent(backend)}/${encodeURIComponent(name)}`);
          // Decode base64 to text. atob is safe for ASCII scripts; for any
          // bytes > 127 we'd need TextDecoder, but provisioner scripts are
          // shell text so ASCII / UTF-8 ranges are fine.
          const bin = atob(r.content_b64 || '');
          let text;
          try {
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
            text = new TextDecoder('utf-8').decode(bytes);
          } catch (_) {
            text = bin;
          }
          this.packerForm.provisioner_script = text;
          this.packerForm.loaded_from = key;
          toast(`Loaded ${name} from ${backend}`, 'success');
        } catch (e) {
          toast(e.message || 'Failed to load script', 'error');
        } finally {
          this.loadingScript = false;
        }
      },

      backendLabelShort(id) {
        return ({ s3: 'S3', azure_blob: 'Azure', gcs: 'GCS', local: 'Local' })[id] || id;
      },

      async refreshAll() {
        this.loading = true;
        const tasks = [this.loadCommunityAmis(), this.loadInstances()];
        if (this.activeTab === 'amis') tasks.push(this.loadAmis());
        await Promise.all(tasks);
        this.loading = false;
      },

      // Every way onto a tab -- a click, a deep link, a cross-link -- comes through here,
      // so a lazily loaded tab loads however it was opened.
      select(slug, push = true) {
        if (!this.selectTab(slug, push)) return;
        if (slug === 'amis' && !this.amis.length && !this.loadingAmis) this.loadAmis();
        if (slug === 'ot' && !this.otLoaded) this.loadOTData();
      },

      // AMIs are per-region — an id only resolves in the region that owns it — so the
      // list has to be fetched for the region it will be deployed into. Called with no
      // region for the tab (server uses the configured default) and with the deploy
      // region when that changes.
      async loadAmis(region = '') {
        this.loadingAmis = true;
        this.credentialError = '';
        try {
          const q = region ? '?region=' + encodeURIComponent(region) : '';
          const resp = await API.get('/api/aws/amis' + q);
          if (resp) {
            this.amis = resp.amis || [];
            this.cachedAtAmis = resp.cached_at || null;
            this.amisRegion = resp.region || region || '';
          }
        } catch (e) {
          if (e.message.includes('credentials') || e.message.includes('configured')) {
            this.credentialError = e.message;
          } else {
            toast('Failed to load AMIs: ' + e.message, 'error');
          }
        } finally {
          this.loadingAmis = false;
        }
      },

      async deleteAmi(ami) {
        if (!confirm(`Deregister AMI "${ami.name}" (${ami.ami_id})?\n\nThis will also delete its backing EBS snapshots and cannot be undone.`)) return;
        try {
          const resp = await API.del('/api/aws/ami/' + ami.ami_id);
          const snaps = resp.deleted_snapshots?.length ? ` (${resp.deleted_snapshots.length} snapshot(s) deleted)` : '';
          toast(`AMI ${ami.ami_id} deregistered${snaps}.`, 'success');
          await this.loadAmis();
        } catch (e) {
          toast('Deregister failed: ' + e.message, 'error');
        }
      },

      async loadCommunityAmis() {
        this.loadingCommunity = true;
        const qs = this.communityFilter && this.communityFilter !== 'all'
          ? '?os_filter=' + this.communityFilter : '';
        try {
          const resp = await API.get('/api/aws/community-amis' + qs);
          if (resp) this.communityAmis = resp.amis || [];
        } catch (e) {
          if (e.message.includes('credentials') || e.message.includes('configured')) {
            this.credentialError = e.message;
          } else {
            toast('Failed to load community images: ' + e.message, 'error');
          }
        } finally {
          this.loadingCommunity = false;
        }
      },

      async setCommunityFilter(filter) {
        this.communityFilter = filter;
        await this.loadCommunityAmis();
      },

      regions() {
        return [...new Set(this.instances.map(i => i.region).filter(Boolean))].sort();
      },

      filteredInstances() {
        return this.instances.filter(i =>
          (!this.filterRegion || i.region === this.filterRegion) &&
          tagMatch(i.tags, this.filterTag));
      },

      async loadDefaultRegion() {
        // The header shows the configured default; instances themselves carry
        // their own region now that deploys are region-scoped. The catalog also
        // feeds the deploy modal's region picker.
        try {
          const resp = await API.get('/api/regions?cloud=aws');
          if (resp && resp.default) this.region = resp.default;
          if (resp && resp.regions) this.regionCatalog = resp.regions;
        } catch (e) { /* header falls back to the built-in default */ }
      },

      // Network options are region-scoped — subnets, security groups and
      // instance types all differ per region — so this is cached per region and
      // refetched when the deploy region changes.
      // The key a deploy will use: the picked workstream's bound one, else the global one.
    async refreshKeyPreview() {
      const wg = this.deployForm.workgroup || '';
      try {
        const r = await API.get('/api/aws/secrets/ssh-key?workgroup=' + encodeURIComponent(wg));
        if ((this.deployForm.workgroup || '') !== wg) return;
        this.deployForm.sshKeyName = r?.name || '';
        this.deployForm.sshPublicKeyPreview = r?.public_key || '';
      } catch (e) {
        this.deployForm.sshPublicKeyPreview = '';
      }
    },

    async loadNetworkOptsFor(region, force = false) {
        if (!force && this.networkOpts.subnets && region === this.networkOptsRegion) return;
        this.loadingNetworkOpts = true;
        try {
          const q = region ? '?region=' + encodeURIComponent(region) : '';
          const o = await API.get('/api/aws/network-options' + q);
          if (o) {
            this.networkOpts = o;
            this.networkOptsRegion = region || '';
            // Preselect the sandbox private subnet + VM SG (where the on-demand NAT
            // route applies) when the operator hasn't already chosen. Overridable.
            // The picked workstream's network for this region comes first; the server's
            // default fills whatever it leaves empty, and is marked as automatic so a
            // later workstream change may still replace it.
            this.applyNetworkDefaults();
            if (!this.deployForm.subnet_id && o.default_subnet_id) {
              this.deployForm.subnet_id = o.default_subnet_id;
              this.markNetworkAutoFilled('subnet_id', o.default_subnet_id);
            }
            if (this.deployForm.security_group_ids.length === 0 && o.default_security_group_id) {
              this.deployForm.security_group_ids = [o.default_security_group_id];
              this.markNetworkAutoFilled('security_group_ids', this.deployForm.security_group_ids);
            }
          }
        } catch (e) {
          // Caught here, like loadAmis: with no AWS credentials every caller -- the OT
          // tab's region change, the deploy modal -- would otherwise throw an unhandled
          // rejection and skip its own preselects. The pickers stay empty; the toast says why.
          toast(e.message || 'Failed to load AWS network options', 'error');
        } finally {
          this.loadingNetworkOpts = false;
        }
      },

      // A subnet/SG from the previous region can't be used in the new one, so
      // drop both rather than letting the operator submit a mismatched pair.
      async onDeployRegionChange() {
        this.deployForm.ad_directory_id = '';
        this.loadAdDirs();
        this.deployForm.subnet_id = '';
        this.deployForm.security_group_ids = [];
        // The AMI list is region-scoped for the same reason, so refetch it too —
        // otherwise the form keeps offering the old region's ids and the launch fails
        // with InvalidAMIID.NotFound, which names no region and reads like a deleted
        // image. The ami_id itself is left alone (the field is free text and a valid
        // shared AMI legitimately won't appear in the owned list); the
        // amisOutOfRegion warnings below flag it instead.
        await Promise.all([
          this.loadNetworkOptsFor(this.deployForm.region, true),
          this.loadAmis(this.deployForm.region),
        ]);
      },

      // AMI ids from `ids` that the currently-loaded region does not own. Returns []
      // unless the list was actually fetched for the region on the form — comparing
      // against another region's list would flag everything. An *empty* list for the
      // right region is not skipped: a region owning no AMIs at all is the likeliest
      // way to reach InvalidAMIID.NotFound, so it must still warn.
      amisOutOfRegion(ids) {
        if (this.loadingAmis) return [];
        if (!this.amisRegion || this.amisRegion !== this.deployForm.region) return [];
        const known = new Set(this.amis.map(a => a.ami_id));
        return [...new Set(ids.filter(id => id && !known.has(id)))];
      },

      async loadInstances() {
        this.loadingInstances = true;
        try {
          const resp = await API.get('/api/aws/instances');
          if (resp) {
            this.instances = resp.instances || [];
            this.cachedAtInstances = resp.cached_at || null;
          }
        } catch (e) {
          if (!this.credentialError) toast('Failed to load instances: ' + e.message, 'error');
        } finally {
          this.loadingInstances = false;
        }
      },

      openCopyModal(ami) {
        this.selectedCommunityAmi = ami;
        this.copyForm = {
          name: ami.name.replace(/[^a-zA-Z0-9-_.]/g, '-').slice(0, 128),
          description: '',
        };
        this.copyError = '';
        this.scheduleReset();
        this.showCopyModal = true;
      },

      async submitCopy() {
        if (!this.copyForm.name) {
          this.copyError = 'Please enter a name for the private AMI.';
          return;
        }

        this.copying = true;
        this.copyError = '';

        try {
          const resp = await API.post('/api/aws/amis/copy', {
            source_ami_id: this.selectedCommunityAmi.ami_id,
            name: this.copyForm.name,
            description: this.copyForm.description,
            ...this.schedulePayload(),
          });
          this.showCopyModal = false;
          toast('AMI copy started!', 'success');
          setTimeout(() => window.location.href = '/jobs/' + resp.job_id, 400);
        } catch (e) {
          this.copyError = e.message;
        } finally {
          this.copying = false;
        }
      },

      async loadPraPickers() {
        // BeyondTrust PRA Asset Group / Gateway pickers for the deploy-form
        // dropdowns (shared /api/pra/pickers). Fetched once, best-effort: on any
        // failure the dropdowns just show "(configured default)".
        if (this.praPickers.loaded) return;
        try {
          const r = await API.get('/api/pra/pickers');
          if (r) this.praPickers = { configured: !!r.configured, jump_groups: r.jump_groups || [], gateways: r.jumpoints || [], loaded: true };
        } catch (e) { /* non-fatal */ }
      },












      async loadOTTunnels() {
        try {
          const r = await API.get('/api/ot/tunnels?cloud=aws');
          this.otTunnels = r.tunnels || [];
        } catch (_) { this.otTunnels = []; }
      },






      async submitOTTunnel() {
        const f = this.otTunnelForm;
        f.error = ''; f.message = ''; f.submitting = true;
        try {
          const res = await API.post('/api/ot/tunnels', {
            name: f.name.trim(),
            hostname: f.hostname.trim(),
            protocol: f.protocol,
            remote_port: f.protocol === 'custom' ? f.remote_port : null,
            jump_group: f.jump_group || null,
            jumpoint_name: f.jumpoint_name || null,
            cloud: 'aws',
          });
          f.message = res.message || 'Tunnel created.';
          f.name = ''; f.hostname = '';
          this.loadOTTunnels();
        } catch (e) {
          f.error = e.message || 'Tunnel creation failed';
        } finally {
          f.submitting = false;
        }
      },

      async deleteOTTunnel(t) {
        if (!confirm(`Delete OT tunnel ${t.name || t.slug}? The PRA jump item is destroyed.`)) return;
        try {
          await API.delete(`/api/ot/tunnels/${encodeURIComponent(t.slug)}`);
          this.loadOTTunnels();
        } catch (e) {
          toast(e.message || 'Delete failed', 'error');
        }
      },

      async openDeployModal(ami) {
        // ami may be null when invoked from "Deploy from AMI ID…" — user pastes
        // an arbitrary AMI ID into deployForm.ami_id and we skip ENA checks.
        // Back to "Now": this modal and the bulk one share the page's single
        // scheduleState(), so a time typed for a launch that was cancelled must not
        // become the default for the next one.
        this.scheduleReset();
        this.selectedAmi = ami;
        const defaultName = ami
          ? ami.name.replace(/[^a-zA-Z0-9-]/g, '-').slice(0, 30)
          : '';
        this.deployForm = {
          ami_id: ami ? ami.ami_id : '',
          instance_name: defaultName,
          count: 1,
          instance_type: 't3.medium',
          region: this.region,
          sshKeyName: '',
          sshPublicKeyPreview: '',
          sshKeyPreviewLoading: true,
          subnet_id: '',
          security_group_ids: [],
          workgroup: this.availableWorkgroups.includes('default') ? 'default' :
                     (this.availableWorkgroups[0] || ''),
          enable_pra: true, skip_post_deploy: false, jump_group: '', jumpoint_name: '',
          // The secret_picker macro binds to both of these; without them here the
          // wholesale reset drops the keys and the picker starts on undefined.
          praCredBackend: '', pra_credential_ref: '',
          register_in_entitle: false,
          register_in_passwordsafe: false,
          ad_directory_id: '', ad_ou: '', entra_join_mode: flags.arcEntraDefault ? 'arc' : '', enable_rdp: !!flags.rdpDefault,
          ssh_key_secret_override: '',
          sshKeySecrets: [],
        };
        this.deployError = '';
        this.showDeployModal = true;
        this.loadPraPickers();
        this.loadAdDirs();
        this.applyWorkstreamDefaults();

        const fetches = [this.loadNetworkOptsFor(this.deployForm.region)];
        fetches.push(this.refreshKeyPreview());
        fetches.push(
          API.get('/api/aws/secrets/ssh-keys').then(r => {
            this.deployForm.sshKeySecrets = r?.secrets || [];
          }).catch(() => { this.deployForm.sshKeySecrets = []; })
        );
        try {
          await Promise.all(fetches);
        } catch (e) {
          this.deployError = 'Failed to load AWS options: ' + e.message;
        } finally {
          this.loadingNetworkOpts = false;
          this.deployForm.sshKeyPreviewLoading = false;
        }
      },

      // A dialog rather than the prompt() it replaces: an export can be booked into a
      // change window, and a browser prompt has nowhere to put the picker.
      exportAmi(ami) {
        this.scheduleReset();
        this.exportDialog = {
          open: true, target: ami, error: '', submitting: false,
          label: ami.name || ami.ami_id,
          name: (ami.name || ami.ami_id).replace(/[^a-zA-Z0-9._-]/g, '-').slice(0, 64),
        };
      },

      async submitExport() {
        const d = this.exportDialog, ami = d.target;
        if (!d.name.trim()) { d.error = 'A registry name is required.'; return; }
        d.submitting = true;
        d.error = '';
        this.exportingAmis = new Set([...this.exportingAmis, ami.ami_id]);
        try {
          const resp = await API.post(`/api/aws/amis/${ami.ami_id}/export`,
                                      { image_name: d.name.trim(), ...this.schedulePayload() });
          d.open = false;
          toast(`Export job queued. Redirecting to job detail…`, 'success');
          setTimeout(() => { window.location.href = `/jobs/${resp.job_id}`; }, 600);
        } catch (e) {
          d.error = e.message;
          this.exportingAmis = new Set([...this.exportingAmis].filter(id => id !== ami.ami_id));
        } finally {
          d.submitting = false;
        }
      },

      async enableEna(ami) {
        this.enablingEna = new Set([...this.enablingEna, ami.ami_id]);
        try {
          const resp = await API.post(`/api/aws/ami/${ami.ami_id}/enable-ena`, {});
          toast(`New ENA-enabled AMI created: ${resp.new_ami_id} (${ami.name}-ena) — ready for t3/m5/c5/r5`, 'success');
          await this.loadAmis();
        } catch (e) {
          toast(`Failed to enable ENA: ${e.message}`, 'error');
        } finally {
          this.enablingEna = new Set([...this.enablingEna].filter(id => id !== ami.ami_id));
        }
      },

      toggleSG(event, sgId) {
        if (event.target.checked) {
          this.deployForm.security_group_ids = [...this.deployForm.security_group_ids, sgId];
        } else {
          this.deployForm.security_group_ids = this.deployForm.security_group_ids.filter(id => id !== sgId);
        }
      },

      // Preview of the names a count > 1 launch will create.
      namePreviewFor() {
        return this.namePreview(this.deployForm.instance_name, this.deployForm.count,
                                window.NAME_LIMITS.aws);
      },

      async submitDeploy() {
        const amiId = (this.deployForm.ami_id || '').trim();
        if (!amiId || !amiId.startsWith('ami-')) {
          this.deployError = 'Please enter a valid AMI ID (starts with "ami-").';
          return;
        }
        if (!this.deployForm.instance_name ||
            !this.deployForm.subnet_id || this.deployForm.security_group_ids.length === 0) {
          this.deployError = 'Please fill in all required fields.';
          return;
        }
        const count = this.deployForm.count || 1;
        if (!(count >= 1 && count <= this.countMax)) {
          this.deployError = `Count must be between 1 and ${this.countMax}.`;
          return;
        }

        this.deploying = true;
        this.deployError = '';

        try {
          const body = {
            ami_id: amiId,
            instance_name: this.deployForm.instance_name,
            count: count,
            region: this.deployForm.region,
            instance_type: this.deployForm.instance_type,
            subnet_id: this.deployForm.subnet_id,
            security_group_ids: this.deployForm.security_group_ids,
            workgroup: this.deployForm.workgroup,
            enable_pra: this.deployForm.enable_pra !== false,
            skip_post_deploy: !!this.deployForm.skip_post_deploy,
            jump_group: this.deployForm.jump_group || null,
            jumpoint_name: this.deployForm.jumpoint_name || null,
            pra_credential_ref: this.deployForm.pra_credential_ref || null,
            register_in_entitle: this.deployForm.register_in_entitle,
            register_in_passwordsafe: this.deployForm.register_in_passwordsafe,
            ad_directory_id: this.deployForm.ad_directory_id || null,
            ad_ou: this.deployForm.ad_ou || '',
            entra_join_mode: this.deployForm.entra_join_mode || '',
            enable_rdp: !!this.deployForm.enable_rdp,
            ssh_key_secret_override: this.deployForm.ssh_key_secret_override || null,
            ...this.schedulePayload(),
          };

          const resp = await API.post('/api/aws/deploy', body);
          this.showDeployModal = false;
          // A batch lands on the /jobs rollup; a single deploy keeps its own path.
          if (window.afterDeploy(resp, { label: 'EC2 deploy' })) return;
          toast('EC2 deployment started!', 'success');
          setTimeout(() => window.location.href = '/jobs/' + resp.job_id, 400);
        } catch (e) {
          this.deployError = e.message;
        } finally {
          this.deploying = false;
        }
      },

      // ── Power ────────────────────────────────────────────────────────────
      _vmKey(inst) {
        return String(inst.instance_id || '');
      },

      clearSelection() {
        this.selectedVmIds = [];
        this.selectAll = false;
      },

      toggleSelectAll(checked) {
        this.selectAll = checked;
        // The FILTERED rows, and terminated ones excluded exactly as the row checkbox
        // excludes them — select-all must not select something unclickable.
        this.selectedVmIds = checked
          ? this.filteredInstances()
              .filter(i => i.state !== 'terminated')
              .map(i => this._vmKey(i))
          : [];
      },

      // ── Bulk power seams ─────────────────────────────────────────────────
      _bulkPowerRows() {
        return this.filteredInstances();
      },

      // The same payload the row's own powerInstance posts.
      _bulkPowerTarget(inst) {
        return { instance_id: inst.instance_id };
      },

      // Tag-editor seams. Separate from the bulk-power ones above because the
      // route's payload is its own: see window.tagEditState in app.js.
      _tagTarget(vm) {
        return { instance_id: vm.instance_id };
      },

      // What the tag route calls this VM back, so a per-VM result can be matched
      // to the row it came from. Must equal the route's `label_of`.
      _tagLabel(vm) {
        return String(vm.instance_id || '');
      },

      // boto3's State.Name, lowercase. `pending`/`stopping`/`shutting-down` are
      // transitional — 'other', so both ops still reach them, which matches an API that
      // queues the call anyway. `terminated` cannot be selected at all, so it never
      // arrives here. An absent state is unknown, and the mixin treats unknown as
      // eligible rather than silently skipping it.
      _bulkPowerState(inst) {
        if (!inst.state) return null;
        if (inst.state === 'running') return 'on';
        if (inst.state === 'stopped') return 'off';
        return 'other';
      },

      // Prose for a VM a stop may break, not a reason to refuse one — the server
      // decides again per VM and returns the authoritative list. Mirrors
      // services/vm_suspend_policy's first refusal: a wire-up pinned to a public
      // address that does not survive the stop.
      _bulkPowerWarn(inst, op) {
        return op === 'stop' ? (inst.suspend_warning || '') : '';
      },

      async powerInstance(inst, op) {
        if (op === 'stop' && !confirm(
              `Suspend ${inst.name || inst.instance_id}? It stops billing for compute `
              + `and keeps its disks.`)) return;
        this.pendingPower = new Set([...this.pendingPower, inst.instance_id]);
        try {
          const resp = await API.post(`/api/aws/power/${op}`,
                                      { instance_id: inst.instance_id });
          toast(`${op === 'start' ? 'Start' : 'Suspend'} queued for `
                + `${inst.name || inst.instance_id}`, 'success');
          setTimeout(() => window.location.href = '/jobs/' + resp.job_id, 400);
        } catch (e) {
          toast(`${op} failed: ${e.message}`, 'error');
          const next = new Set(this.pendingPower);
          next.delete(inst.instance_id);
          this.pendingPower = next;
        }
      },

      async destroyInstance(inst) {
        const name = inst.name || inst.instance_id;
        if (!confirm(`Destroy instance "${name}" (${inst.instance_id})?\n\nThis will permanently terminate the EC2 instance. This cannot be undone.`)) return;

        this.pendingDestroy = new Set([...this.pendingDestroy, inst.instance_id]);

        try {
          const url = `/api/aws/instances/${inst.instance_id}`;
          const resp = await API.del(url);
          toast(`Destroy queued for ${name}`, 'success');
          setTimeout(() => window.location.href = '/jobs/' + resp.job_id, 400);
        } catch (e) {
          // A workgroup that may only be changed inside its window refuses this and
          // says when the next one opens. Offer to book it rather than leaving the
          // operator with a refusal and no form that can act on it.
          const booked = await bookInstead(e, async (id) => {
            const r = await API.del(
              `/api/aws/instances/${inst.instance_id}?change_window_id=${id}`);
            toast(`Destroy scheduled for ${name}`, 'success');
            setTimeout(() => window.location.href = '/jobs/' + r.job_id, 400);
          });
          if (!booked) toast('Destroy failed: ' + e.message, 'error');
          const s = new Set(this.pendingDestroy);
          s.delete(inst.instance_id);
          this.pendingDestroy = s;
        }
      },

      toggleSelectAmi(amiId) {
        const idx = this.selectedAmiIds.indexOf(amiId);
        if (idx === -1) {
          this.selectedAmiIds = [...this.selectedAmiIds, amiId];
        } else {
          this.selectedAmiIds = this.selectedAmiIds.filter(id => id !== amiId);
        }
      },

      toggleSelectAllAmis() {
        const available = this.amis.filter(a => a.state === 'available').map(a => a.ami_id);
        if (this.selectedAmiIds.length === available.length) {
          this.selectedAmiIds = [];
        } else {
          this.selectedAmiIds = [...available];
        }
      },

      async openBulkDeployModal() {
        this.scheduleReset();
        this.bulkDeployItems = this.selectedAmiIds.map(id => {
          const ami = this.amis.find(a => a.ami_id === id);
          return {
            ami_id: id,
            ami_name: ami?.name || id,
            instance_name: (ami?.name || id).replace(/[^a-zA-Z0-9-]/g, '-').slice(0, 30),
          };
        });
        this.bulkDeployError = '';
        this.bulkDeployResults = [];
        this.bulkBatchId = '';
        this.deployForm.instance_name = '';
        this.deployForm.sshKeyPreviewLoading = true;
        // Bulk shares deployForm with the single-deploy modal, which may never
        // have been opened — seed the region from the configured default.
        this.deployForm.region = this.deployForm.region || this.region;
        // ...and the workgroup, which submitBulkDeploy sends and the API requires.
        // Unseeded it posts '', which is a valid str to pydantic, so the user got a
        // confusing "Unknown workgroup ''" 400 rather than a validation error.
        this.deployForm.workgroup = this.deployForm.workgroup ||
          (this.availableWorkgroups.includes('default') ? 'default'
                                                        : (this.availableWorkgroups[0] || ''));
        // deployForm is shared with the single modal, so anything it left behind would
        // leak into this batch. Reset the fields this modal now exposes.
        this.deployForm.jump_group = '';
        this.deployForm.jumpoint_name = '';
        this.deployForm.praCredBackend = '';
        this.deployForm.pra_credential_ref = '';
        this.deployForm.ad_directory_id = '';
        this.deployForm.ad_ou = '';
        this.deployForm.enable_rdp = !!flags.rdpDefault;
        this.loadAdDirs();
        this.deployForm.ssh_key_secret_override = '';
        this.showBulkDeployModal = true;
        this.loadPraPickers();

        const fetches = [this.loadNetworkOptsFor(this.deployForm.region)];
        // Fetch the key preview if not already loaded from a prior modal open
        if (!this.deployForm.sshKeyName) fetches.push(this.refreshKeyPreview());
        // The override list is only fetched by openDeployModal, so without this the
        // new dropdown below renders empty.
        fetches.push(
          API.get('/api/aws/secrets/ssh-keys').then(r => {
            this.deployForm.sshKeySecrets = r?.secrets || [];
          }).catch(() => { this.deployForm.sshKeySecrets = []; })
        );
        try {
          await Promise.all(fetches);
        } catch (e) {
          this.bulkDeployError = 'Failed to load AWS options: ' + e.message;
        } finally {
          this.loadingNetworkOpts = false;
          this.deployForm.sshKeyPreviewLoading = false;
        }
      },

      async submitBulkDeploy() {
        if (!this.deployForm.subnet_id || this.deployForm.security_group_ids.length === 0) {
          this.bulkDeployError = 'Please fill in all required fields.';
          return;
        }
        if (this.bulkDeployItems.some(i => !i.instance_name)) {
          this.bulkDeployError = 'All instances must have a name.';
          return;
        }
        if (!this.deployForm.workgroup) {
          this.bulkDeployError = 'Select a workstream.';
          return;
        }

        this.bulkDeploying = true;
        this.bulkDeployError = '';

        try {
          const resp = await API.post('/api/aws/bulk-deploy', {
            items: this.bulkDeployItems.map(i => ({
              ami_id: i.ami_id,
              instance_name: i.instance_name,
            })),
            region: this.deployForm.region,
            instance_type: this.deployForm.instance_type,
            subnet_id: this.deployForm.subnet_id,
            security_group_ids: this.deployForm.security_group_ids,
            workgroup: this.deployForm.workgroup,
            enable_pra: this.deployForm.enable_pra !== false,
            jump_group: this.deployForm.jump_group || null,
            jumpoint_name: this.deployForm.jumpoint_name || null,
            pra_credential_ref: this.deployForm.pra_credential_ref || null,
            register_in_entitle: this.deployForm.register_in_entitle,
            register_in_passwordsafe: this.deployForm.register_in_passwordsafe,
            ad_directory_id: this.deployForm.ad_directory_id || null,
            ad_ou: this.deployForm.ad_ou || '',
            entra_join_mode: this.deployForm.entra_join_mode || '',
            enable_rdp: !!this.deployForm.enable_rdp,
            ssh_key_secret_override: this.deployForm.ssh_key_secret_override || null,
            ...this.schedulePayload(),
          });
          this.bulkDeployResults = resp.jobs || [];
          this.bulkBatchId = resp.batch_id || '';
          toast(`${resp.count} deployment${resp.count !== 1 ? 's' : ''} queued!`, 'success');
        } catch (e) {
          this.bulkDeployError = e.message;
        } finally {
          this.bulkDeploying = false;
        }
      },

      async openSshKeyModal(inst) {
        this.sshKeyInst = inst;
        this.sshKeyData = null;
        this.sshKeyError = '';
        this.sshKeyVisible = false;
        this.sshKeyLoading = true;
        this.showSshKeyModal = true;
        try {
          const data = await API.get(`/api/aws/instances/${inst.instance_id}/ssh-key`);
          this.sshKeyData = data;
        } catch (e) {
          this.sshKeyError = e.message;
        } finally {
          this.sshKeyLoading = false;
        }
      },

      async openAdminPasswordModal(inst) {
        this.adminPw = { open: true, inst, loading: true, error: '', data: null };
        try {
          this.adminPw.data = await API.get(`/api/aws/instances/${inst.instance_id}/admin-password`);
        } catch (e) {
          this.adminPw.error = e.message || 'Failed to retrieve the Administrator password';
        } finally {
          this.adminPw.loading = false;
        }
      },

      closeSshKeyModal() {
        this.showSshKeyModal = false;
        this.sshKeyData = null;
        this.sshKeyError = '';
        this.sshKeyVisible = false;
      },

      copyText(text, successMsg) {
        navigator.clipboard.writeText(text).then(() => {
          toast(successMsg || 'Copied!', 'success');
        }).catch(() => {
          toast('Copy failed — please copy manually.', 'error');
        });
      },

      async submitAwsPackerBuild() {
        this.packerError = '';
        if (!this.packerForm.image_name) { this.packerError = 'Image name is required.'; return; }
        if (!this.packerForm.source_ami && !this.packerForm.source_ami_family) { this.packerError = 'Pick a source preset or paste an AMI ID.'; return; }
        this.packerBuilding = true;
        try {
          const resp = await API.post('/api/packer/aws/build',
                                      { ...this.packerForm, ...this.schedulePayload() });
          toast('Packer build queued!', 'success');
          setTimeout(() => window.location.href = '/jobs/' + resp.job_id, 400);
        } catch (e) {
          this.packerError = e.message;
        } finally {
          this.packerBuilding = false;
        }
      },

      openCreateImageModal(inst) {
        this.selectedInstance = inst;
        this.createImageForm = {
          name: (inst.name || inst.instance_id).replace(/[^a-zA-Z0-9-_.]/g, '-').slice(0, 128),
          description: '',
          no_reboot: true,
        };
        this.createImageError = '';
        this.scheduleReset();
        this.showCreateImageModal = true;
      },

      async submitCreateImage() {
        if (!this.createImageForm.name) {
          this.createImageError = 'Please enter a name for the image.';
          return;
        }

        this.creatingImage = true;
        this.createImageError = '';

        try {
          const resp = await API.post(
            `/api/aws/instances/${this.selectedInstance.instance_id}/create-image`,
            {
              name: this.createImageForm.name,
              description: this.createImageForm.description,
              no_reboot: this.createImageForm.no_reboot,
              ...this.schedulePayload(),
            }
          );
          this.showCreateImageModal = false;
          toast('Image creation started!', 'success');
          setTimeout(() => window.location.href = '/jobs/' + resp.job_id, 400);
        } catch (e) {
          this.createImageError = e.message;
        } finally {
          this.creatingImage = false;
        }
      },

      instanceStateBadge(state) {
        const map = {
          running: 'bg-green-100 text-green-700',
          stopped: 'bg-gray-100 text-gray-600',
          stopping: 'bg-yellow-100 text-yellow-700',
          pending: 'bg-blue-100 text-blue-700',
          terminated: 'bg-red-100 text-red-600',
          shutting_down: 'bg-orange-100 text-orange-700',
        };
        return map[state] || 'bg-gray-100 text-gray-600';
      },

      formatDate(isoStr) {
        if (!isoStr) return '–';
        return new Date(isoStr).toLocaleDateString();
      },

      timeAgo,
    };
  }
