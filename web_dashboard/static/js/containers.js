// The Workload Lab's Containers page (templates/containers/index.html): the
// containersDashboard() Alpine component. Moved out of the template so it can be linted
// and read as the program it is.
//
// Its three Jinja conditionals (Portainer, Kubernetes management, PRA) are now runtime
// checks on window.__containersFlags, set by a small inline script in the template. A
// missing object reads as every flag off, so the page never calls an endpoint whose
// router is not mounted.
function containersDashboard() {
  return {
    // Top-level tab — Cloud is the primary view; the Portainer tab needs Portainer
    activeTab: 'cloud',  // 'cloud' | 'portainer' | 'rancher' | 'gateways'

    // BeyondTrust Gateways
    gateways: [],
    gatewaysLoading: false,
    gwDeploying: false,
    gwError: null,
    gwForm: { cloud: 'aws', region: '', zone: '', name: '' },
    // Region picker for the selected cloud: the regions that carry a per-region
    // config set (default first), plus the zone each one places a GCP host in.
    gwRegions: [],
    gwZoneHints: {},
    gwRegionsLoading: false,

    // Portainer state
    endpoints: [],
    selectedEndpointId: '',
    containers: [],
    stacks: [],
    loading: false,
    endpointsLoading: false,
    showAll: true,
    portainerError: null,
    portainerNotConfigured: false,
    actionPending: null,

    // Deploy container modal
    showDeployModal: false,
    deploying: false,
    deployForm: {
      name: '',
      image: '',
      ports: [],
      env: [],
      restart_policy: 'unless-stopped',
    },

    // Deploy stack modal
    showStackModal: false,
    stackDeploying: false,
    stackForm: {
      name: '',
      compose_content: '',
      env: [],
    },

    // Grafana governed by Entitle (deploy + register)
    showGrafanaModal: false,
    grafanaDeploying: false,
    grafanaForm: { public_host: '', stack_name: 'grafana-entitle', port: 3000, private: false },

    // SQL Server governed by Entitle (deploy + register)
    showSqlModal: false,
    sqlDeploying: false,
    sqlForm: { public_host: '', stack_name: 'sqlserver-entitle', port: 1433, private: false, eula_accepted: false },

    // Deploy compose to cloud (ECS / ACI / GCE)
    showComposeModal: false,
    composeDeploying: false,
    composeFiles: [],
    composeFilesLoading: false,
    composeForm: {
      provider: 'ecs',
      name: '',
      compose_ref: '',          // "backend|name"
      cpu: '',
      memory_mb: '',
      showAdvanced: false,
      overrides: {
        cluster: '', subnet_id: '', resource_group: '', location: '',
        zone: '', machine_type: '', create_external_ip: false,
      },
    },

    // ECS Tasks
    ecsTasks: [],
    ecsCluster: '',
    ecsLoading: false,
    ecsError: null,
    ecsShowStopped: false,
    ecsActionPending: null,
    ecsDismissed: JSON.parse(localStorage.getItem('ecs_dismissed') || '[]'),

    // ACI Containers
    aciContainers: [],
    aciRg: '',
    aciLoading: false,
    aciError: null,

    // GCP Gateway container instances (COS on GCE)
    gceJumpoints: [],
    gceProject: '',
    gceLoading: false,
    gceError: null,
    gceActionPending: null,
    aciActionPending: null,

    // GCE compose deployments (COS instances, labels.purpose=compose)
    gceCompose: [],
    gceComposeLoading: false,
    gceComposeError: null,
    gceComposeActionPending: null,

    // GCP Cloud Run runner jobs (ansible / promote / k8s — in-flight, 5 most recent)
    cloudRunJobs: [],
    cloudRunLoading: false,
    cloudRunError: null,

    // Merged view of the two COS instance kinds, tagged by purpose.
    get gceInstances() {
      return [
        ...this.gceJumpoints.map(i => ({ ...i, purpose: 'Gateway' })),
        ...this.gceCompose.map(i => ({ ...i, purpose: 'Compose' })),
      ];
    },

    // Rancher management node (privileged container on GCE COS)
    rancherConfigured: false,
    rancherNodes: [],
    rancherServerUrl: '',
    rancherLoginHint: '',
    rancherLoading: false,
    rancherError: null,
    rancherDeploying: false,
    rancherFirewallPending: false,
    rancherFirewallView: null, rancherFirewallViewLoading: false,
    rancherFirewallNote: '',
    rancherFirewallError: '',
    // Deploy-time cloud + region + PRA picks (parity with DB/VM deploys)
    praOpts: { configured: false, cloud: 'gcp', clouds: [], regions: [], jump_groups: [], gateways: [], vault_account_groups: [] },
    rancherRegionsByCloud: {},
    // Regions for the CURRENTLY selected cloud. Held separately from praOpts.regions
    // (which is the node's current cloud, as the server saw it) so switching the cloud
    // dropdown cannot leave the previous cloud's regions selectable.
    rancherRegions: [],
    deployForm: { cloud: 'gcp', region: '', zone: '', recreate: false, web_jump_enabled: false, jump_group: '', jumpoint_name: '', vault_account_group_id: null },
    rancherActionPending: null,
    // Entitle registration state for the node row. Seeded with the shape GET /rancher
    // returns so every x-show on the row reads a defined field before the first fetch
    // lands — an undefined there reads as false and the control just vanishes.
    rancherEntitle: { enabled: false, integration_id: '', can_register: false,
                      source_cidrs: [], private: false },
    rancherEntitlePending: false,
    rancherImportName: '',
    rancherManifestCmd: '',
    rancherImporting: false,

    // Managed Portainer server (Portainer CE container on GCE COS)
    portainerNodeConfigured: false,
    portainerNodes: [],
    portainerNodeServerUrl: '',
    portainerNodeLoginHint: '',
    portainerNodeTokenConfigured: false,
    portainerNodeLoading: false,
    portainerNodeError: null,
    portainerNodeDeploying: false,
    portainerNodeActionPending: null,
    portainerRegions: [],
    portainerClouds: [],
    portainerRegionsByCloud: {},
    // Deploy-form options: regions + the PRA pickers (same shape as praOpts).
    portainerDeployOpts: { configured: false, regions: [], jump_groups: [], gateways: [], vault_account_groups: [] },
    portainerDeployForm: { cloud: 'gcp', region: '', zone: '', web_jump_enabled: false, jump_group: '', jumpoint_name: '', vault_account_group_id: null },
    // Durable state — drives the teardown confirmation, which has to say something
    // different depending on whether the data disk survives.
    portainerNodeDataDiskEnabled: false,
    portainerNodeDataDiskName: '',
    // Set when the stored URL no longer matches the running node: Edge keys are derived
    // from the node URL, so agents joined before the change have silently stopped.
    portainerNodeStaleEdgeKeys: '',

    // The portainer_access Entitle adapter. Seeded with the shape the API returns so
    // every `x-show` on the card reads a defined field before the first fetch lands —
    // `source_cidrs` in particular, whose .length would throw on undefined.
    portainerAdapter: { viable: false, ineligible_reason: '', entitle_enabled: false,
                        name: '', fn_id: '', status: '', cloud: '', region: '',
                        network_mode: '', invoke_url: '', entitle_integration_id: '',
                        target_url: '', dry_run: true, source_cidrs: [],
                        stranded: false, stranded_reason: '' },
    portainerAdapterPending: false,
    // The stored API token. `portainerTokenNote` carries WHEN a re-staged token takes
    // effect, which differs per cloud and is the part an operator would otherwise
    // have to guess at after clicking.
    portainerTokenPending: false,
    portainerTokenNote: '',
    portainerTokenError: '',
    // The node's ingress rule, re-applied on demand. Kept separate from the token
    // flags: the two buttons sit in one row and a shared note would attribute one
    // click's outcome to the other.
    portainerFirewallPending: false,
    portainerFirewallView: null, portainerFirewallViewLoading: false,
    portainerFirewallNote: '',
    portainerFirewallError: '',
    // Only ever used when there is NO managed node — a managed one dictates its own
    // placement, because a function has to share the node's region to reach its VPC.
    portainerAdapterForm: { cloud: 'gcp', region: '', network_mode: 'public' },

    // Edge agent registration. edgeResult holds a ONE-TIME key — never persisted
    // server-side, so navigating away loses it and a new one must be minted.
    edgeForm: { name: '' },
    edgeRegistering: false,
    edgeResult: null,

    // Migration-bundle import (base64-in-JSON, matching the Storage page).
    importForm: { filename: '', content_b64: '', endpoint_id: null },
    importing: false,

    // Portainer tab's collapsible setup cards. Seeded once by loadEndpoints: all closed
    // when Portainer answers, the managed server open when it is not configured. A
    // later Refresh never re-opens what the user closed.
    portainerOpen: { managed: false, jit: false, edge: false, import: false },
    portainerOpenSeeded: false,

    // ── Lifecycle ──────────────────────────────────────────────────────────
    async init() {
      requireAuth();
      const hash = window.location.hash.slice(1);
      // 'onprem' is this tab's former id — kept as an alias so older links and
      // bookmarks still land on the Portainer tab.
      const tab = hash === 'onprem' ? 'portainer' : hash;
      // 'gateways' is gated on the pra flag, panel and all — unlike #portainer, whose panel
      // renders either way — so honouring it with the feature off would show a blank
      // page. The dashboard's Gateways tile links here.
      const flags = window.__containersFlags || {};
      const tabs = ['portainer', 'cloud', 'rancher'];
      if (flags.pra) tabs.push('gateways');
      if (tabs.includes(tab)) {
        this.activeTab = tab;
      }
      const tasks = [
        this.loadEcsTasks(),
        this.loadAciContainers(),
        this.loadGceJumpoints(),
        this.loadGceCompose(),
        this.loadCloudRunJobs(),
      ];
      if (flags.portainer) {
        tasks.push(this.loadEndpoints());
        tasks.push(this.loadPortainerNode());
      }
      if (flags.k8s) tasks.push(this.loadRancher());
      // Stays lazy — the tab button loads on click. Landing here from the dashboard
      // tile skips that click, so fetch it now or the table renders empty.
      if (flags.pra && this.activeTab === 'gateways') tasks.push(this.loadGateways());
      await Promise.all(tasks);
    },

    async refresh() {
      if (this.activeTab === 'portainer') {
        await this.loadEndpoints();
        if (this.selectedEndpointId) {
          await Promise.all([this.loadContainers(), this.loadStacks()]);
        }
      } else {
        await Promise.all([
          this.loadEcsTasks(),
          this.loadAciContainers(),
          this.loadGceJumpoints(),
          this.loadGceCompose(),
          this.loadCloudRunJobs(),
        ]);
      }
    },

    // ── Data fetching ──────────────────────────────────────────────────────
    async loadEndpoints() {
      this.endpointsLoading = true;
      this.portainerNotConfigured = false;
      try {
        const data = await API.get('/api/containers/endpoints');
        this.endpoints = data.endpoints || [];
        this.portainerError = null;
        if (!this.selectedEndpointId && this.endpoints.length > 0) {
          this.selectedEndpointId = this.endpoints[0].id;
          await Promise.all([this.loadContainers(), this.loadStacks()]);
        }
      } catch (e) {
        if (e.code === 'portainer_not_configured') {
          this.portainerNotConfigured = true;
          this.portainerError = null;
        } else {
          this.portainerError = e.message;
        }
      } finally {
        this.endpointsLoading = false;
        if (!this.portainerOpenSeeded) {
          this.portainerOpenSeeded = true;
          if (this.portainerNotConfigured) this.portainerOpen.managed = true;
        }
      }
    },

    togglePortainerSection(key) {
      this.portainerOpen[key] = !this.portainerOpen[key];
    },

    async loadContainers() {
      if (!this.selectedEndpointId) return;
      this.loading = true;
      this.portainerError = null;
      try {
        const data = await API.get(
          `/api/containers?endpoint_id=${this.selectedEndpointId}&all_containers=${this.showAll}`
        );
        this.containers = data.containers || [];
      } catch (e) {
        this.portainerError = e.message;
        this.containers = [];
      } finally {
        this.loading = false;
      }
    },

    async loadStacks() {
      if (!this.selectedEndpointId) return;
      try {
        const data = await API.get(
          `/api/containers/stacks?endpoint_id=${this.selectedEndpointId}`
        );
        this.stacks = data.stacks || [];
      } catch (e) {
        this.stacks = [];
      }
    },

    // ── Container actions ──────────────────────────────────────────────────
    async startContainer(c) {
      this.actionPending = c.id;
      try {
        await API.post(`/api/containers/${c.id}/start?endpoint_id=${this.selectedEndpointId}`);
        toast(`Started ${c.names[0] || c.short_id}`, 'success');
        await this.loadContainers();
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.actionPending = null;
      }
    },

    async stopContainer(c) {
      this.actionPending = c.id;
      try {
        await API.post(`/api/containers/${c.id}/stop?endpoint_id=${this.selectedEndpointId}`);
        toast(`Stopped ${c.names[0] || c.short_id}`, 'success');
        await this.loadContainers();
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.actionPending = null;
      }
    },

    async deleteContainer(c) {
      const name = c.names[0] || c.short_id;
      if (!confirm(`Delete container "${name}"? This cannot be undone.`)) return;
      this.actionPending = c.id;
      try {
        await API.del(`/api/containers/${c.id}?endpoint_id=${this.selectedEndpointId}&force=true`);
        toast(`Deleted ${name}`, 'success');
        this.containers = this.containers.filter(x => x.id !== c.id);
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.actionPending = null;
      }
    },

    // ── Deploy container ───────────────────────────────────────────────────
    async submitDeploy() {
      this.deploying = true;
      try {
        const payload = {
          endpoint_id: parseInt(this.selectedEndpointId),
          name: this.deployForm.name,
          image: this.deployForm.image,
          ports: this.deployForm.ports
            .filter(p => p.host && p.container)
            .map(p => ({ host: parseInt(p.host), container: parseInt(p.container), protocol: p.protocol })),
          env: this.deployForm.env.filter(e => e.key),
          restart_policy: this.deployForm.restart_policy,
        };
        const resp = await API.post('/api/containers/deploy', payload);
        this.showDeployModal = false;
        this._resetDeployForm();
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.deploying = false;
      }
    },

    _resetDeployForm() {
      this.deployForm = { name: '', image: '', ports: [], env: [], restart_policy: 'unless-stopped' };
    },

    // ── Deploy stack ───────────────────────────────────────────────────────
    async submitStack() {
      this.stackDeploying = true;
      try {
        const payload = {
          endpoint_id: parseInt(this.selectedEndpointId),
          name: this.stackForm.name,
          compose_content: this.stackForm.compose_content,
          env: this.stackForm.env.filter(e => e.key),
        };
        const resp = await API.post('/api/containers/stacks', payload);
        this.showStackModal = false;
        this._resetStackForm();
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.stackDeploying = false;
      }
    },

    _resetStackForm() {
      this.stackForm = { name: '', compose_content: '', env: [] };
    },

    // ── SQL Server governed by Entitle ─────────────────────────────────────
    async submitSql() {
      this.sqlDeploying = true;
      try {
        const resp = await API.post('/api/containers/portainer/sqlserver-entitle', {
          endpoint_id: parseInt(this.selectedEndpointId),
          public_host: this.sqlForm.public_host.trim(),
          stack_name: this.sqlForm.stack_name.trim(),
          port: this.sqlForm.port,
          private: !!this.sqlForm.private,
          eula_accepted: !!this.sqlForm.eula_accepted,
        });
        this.showSqlModal = false;
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.sqlDeploying = false;
      }
    },

    // ── Grafana governed by Entitle ────────────────────────────────────────
    async submitGrafana() {
      this.grafanaDeploying = true;
      try {
        const resp = await API.post('/api/containers/portainer/grafana-entitle', {
          endpoint_id: parseInt(this.selectedEndpointId),
          public_host: this.grafanaForm.public_host.trim(),
          stack_name: this.grafanaForm.stack_name.trim(),
          port: this.grafanaForm.port,
          private: !!this.grafanaForm.private,
        });
        this.showGrafanaModal = false;
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.grafanaDeploying = false;
      }
    },

    // ── Deploy compose to cloud (ECS / ACI / GCE) ──────────────────────────
    async openComposeModal() {
      this.showComposeModal = true;
      if (this.composeFiles.length === 0) await this.loadComposeFiles();
    },

    async loadComposeFiles() {
      this.composeFilesLoading = true;
      try {
        const data = await API.get('/api/storage/list-all');
        this.composeFiles = (data.items || []).filter(f => /\.ya?ml$/i.test(f.name));
      } catch (e) {
        toast(e.message, 'error');
        this.composeFiles = [];
      } finally {
        this.composeFilesLoading = false;
      }
    },

    async submitCompose() {
      const ref = this.composeForm.compose_ref;
      if (!ref) { toast('Choose a compose file', 'error'); return; }
      const sep = ref.indexOf('|');
      const backend = ref.slice(0, sep);
      const fileName = ref.slice(sep + 1);
      this.composeDeploying = true;
      try {
        const o = this.composeForm.overrides;
        const ov = {};
        for (const k of ['cluster', 'subnet_id', 'resource_group', 'location', 'zone', 'machine_type']) {
          if (o[k]) ov[k] = o[k];
        }
        if (o.create_external_ip) ov.create_external_ip = true;
        const payload = {
          provider: this.composeForm.provider,
          name: this.composeForm.name,
          compose_backend: backend,
          compose_file: fileName,
          cpu: this.composeForm.cpu ? parseFloat(this.composeForm.cpu) : null,
          memory_mb: this.composeForm.memory_mb ? parseInt(this.composeForm.memory_mb) : null,
          overrides: ov,
        };
        const resp = await API.post('/api/containers/deploy-compose', payload);
        this.showComposeModal = false;
        this._resetComposeForm();
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.composeDeploying = false;
      }
    },

    _resetComposeForm() {
      this.composeForm = {
        provider: 'ecs', name: '', compose_ref: '', cpu: '', memory_mb: '',
        showAdvanced: false,
        overrides: {
          cluster: '', subnet_id: '', resource_group: '', location: '',
          zone: '', machine_type: '', create_external_ip: false,
        },
      };
    },

    // ── ECS Tasks ──────────────────────────────────────────────────────────
    async loadEcsTasks() {
      this.ecsLoading = true;
      this.ecsError = null;
      try {
        const data = await API.get(`/api/containers/ecs-tasks?include_stopped=${this.ecsShowStopped}`);
        const all = data.tasks || [];
        this.ecsTasks = all.filter(t => !this.ecsDismissed.includes(t.task_id));
        this.ecsCluster = data.cluster || '';
      } catch (e) {
        this.ecsError = e.message;
        this.ecsTasks = [];
      } finally {
        this.ecsLoading = false;
      }
    },

    async stopEcsTask(t) {
      this.ecsActionPending = t.task_id;
      try {
        await API.post(`/api/containers/ecs-tasks/${t.task_id}/stop`);
        toast(`Stopped ECS task ${t.task_id.slice(0,12)}`, 'success');
        await this.loadEcsTasks();
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.ecsActionPending = null;
      }
    },

    dismissEcsTask(taskId) {
      this.ecsDismissed = [...this.ecsDismissed, taskId];
      localStorage.setItem('ecs_dismissed', JSON.stringify(this.ecsDismissed));
      this.ecsTasks = this.ecsTasks.filter(t => t.task_id !== taskId);
    },

    dismissAllStopped() {
      const stoppedIds = this.ecsTasks
        .filter(t => t.last_status === 'STOPPED')
        .map(t => t.task_id);
      this.ecsDismissed = [...new Set([...this.ecsDismissed, ...stoppedIds])];
      localStorage.setItem('ecs_dismissed', JSON.stringify(this.ecsDismissed));
      this.ecsTasks = this.ecsTasks.filter(t => t.last_status !== 'STOPPED');
    },

    // ── ACI Containers ─────────────────────────────────────────────────────
    async loadAciContainers() {
      this.aciLoading = true;
      this.aciError = null;
      try {
        const data = await API.get('/api/containers/aci-containers');
        this.aciContainers = data.containers || [];
        this.aciRg = data.resource_group || '';
      } catch (e) {
        this.aciError = e.message;
        this.aciContainers = [];
      } finally {
        this.aciLoading = false;
      }
    },

    async stopAciContainer(c) {
      if (!confirm(`Stop ACI container "${c.container_group_name}"?`)) return;
      this.aciActionPending = c.container_group_name;
      try {
        await API.post(`/api/containers/aci-containers/${encodeURIComponent(c.container_group_name)}/stop`);
        toast(`Stopped ${c.container_group_name}`, 'success');
        await this.loadAciContainers();
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.aciActionPending = null;
      }
    },

    // ── GCP Gateway container instances (COS on GCE) ──────────────────────
    async loadGceJumpoints() {
      this.gceLoading = true;
      this.gceError = null;
      try {
        const data = await API.get('/api/containers/gce-jumpoints');
        this.gceJumpoints = data.instances || [];
        this.gceProject = data.project_id || '';
      } catch (e) {
        this.gceError = e.message;
        this.gceJumpoints = [];
      } finally {
        this.gceLoading = false;
      }
    },

    async stopGceJumpoint(i) {
      if (!confirm(`Stop Gateway instance "${i.name}"? The instance is deleted and recreated on the next VM deploy.`)) return;
      this.gceActionPending = i.name;
      try {
        await API.post(`/api/containers/gce-jumpoints/${encodeURIComponent(i.name)}/stop?zone=${encodeURIComponent(i.zone)}`);
        toast(`Stopped ${i.name}`, 'success');
        await this.loadGceJumpoints();
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.gceActionPending = null;
      }
    },

    // ── GCE compose deployments ────────────────────────────────────────────
    async loadGceCompose() {
      this.gceComposeLoading = true;
      this.gceComposeError = null;
      try {
        const data = await API.get('/api/containers/gce-compose');
        this.gceCompose = data.instances || [];
      } catch (e) {
        this.gceComposeError = e.message;
        this.gceCompose = [];
      } finally {
        this.gceComposeLoading = false;
      }
    },

    async stopGceCompose(i) {
      if (!confirm(`Delete compose instance "${i.name}"? This deletes the COS instance and its containers.`)) return;
      this.gceComposeActionPending = i.name;
      try {
        await API.post(`/api/containers/gce-compose/${encodeURIComponent(i.name)}/stop?zone=${encodeURIComponent(i.zone)}`);
        toast(`Deleted ${i.name}`, 'success');
        await this.loadGceCompose();
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.gceComposeActionPending = null;
      }
    },

    // ── GCP Cloud Run runner jobs ──────────────────────────────────────────
    async loadCloudRunJobs() {
      this.cloudRunLoading = true;
      this.cloudRunError = null;
      try {
        const data = await API.get('/api/containers/gce-cloud-run-jobs');
        this.cloudRunJobs = data.jobs || [];
      } catch (e) {
        this.cloudRunError = e.message;
        this.cloudRunJobs = [];
      } finally {
        this.cloudRunLoading = false;
      }
    },

    // ── Rancher management node ──────────────────────────────────────────────
    async loadRancher() {
      this.rancherLoading = true;
      this.rancherError = null;
      try {
        const data = await API.get('/api/containers/rancher');
        this.rancherConfigured = !!data.configured;
        this.rancherNodes = data.nodes || [];
        this.rancherServerUrl = data.server_url || '';
        this.rancherLoginHint = data.login_hint || '';
        // Off the payload this call already fetches — one source, so the buttons and
        // the endpoint that serves them cannot disagree about whether a registration
        // exists (which is what keeps the non-idempotent re-register unreachable).
        this.rancherEntitle = {
          enabled: !!data.entitle_enabled,
          integration_id: data.entitle_integration_id || '',
          can_register: !!data.entitle_can_register,
          // Defaulted to [] rather than left undefined: the card calls .length on it.
          source_cidrs: data.entitle_source_cidrs || [],
          private: !!data.entitle_private,
        };
      } catch (e) {
        this.rancherError = e.message;
        this.rancherNodes = [];
      } finally {
        this.rancherLoading = false;
      }
      // PRA pickers for the deploy form (best-effort; empty when PRA unconfigured).
      try {
        // The endpoint answers with `o.jumpoints` (the vendor's field name); fold that
        // into `gateways` rather than assigning the payload wholesale, so every key the
        // markup reads exists in both shapes this object takes.
        const o = await API.get('/api/containers/rancher/pra-options');
        this.praOpts = { ...o, gateways: o.jumpoints || [] };
        // Seed the cloud picker from where the node actually is, then derive its region
        // list from the same payload — one round trip, so the two can never disagree.
        if (o.cloud) this.deployForm.cloud = o.cloud;
        this.rancherRegionsByCloud = o.regions_by_cloud || {};
        this.rancherRegions = this.rancherRegionsByCloud[this.deployForm.cloud] || o.regions || [];
        // Seed the per-deploy toggle from the CONFIGURED default. The form state hard-codes
        // false and the request model defaults false, so without this a Deploy/Redeploy from
        // this page silently skipped Web Jump registration even with the feature enabled in
        // Settings — and the stale jump item was left pointing at the old node.
        if (typeof o.web_jump_enabled === 'boolean') this.deployForm.web_jump_enabled = o.web_jump_enabled;
      } catch (e) { /* leave defaults — the fieldset just stays hidden */ }
    },

    // Switching cloud invalidates both the region and the zone: a region name from
    // another cloud would be rejected, and a zone is GCP-only, so carrying either over
    // is a 400 the operator did not ask for.
    rancherCloudChanged() {
      this.deployForm.region = '';
      this.deployForm.zone = '';
      this.rancherRegions = this.rancherRegionsByCloud[this.deployForm.cloud] || [];
    },

    async deployRancher() {
      this.rancherDeploying = true;
      try {
        const body = { web_jump_enabled: this.deployForm.web_jump_enabled,
                       recreate: this.deployForm.recreate };
        if (this.deployForm.cloud) body.cloud = this.deployForm.cloud;
        if (this.deployForm.region) body.region = this.deployForm.region;
        if (this.deployForm.cloud === 'gcp' && (this.deployForm.zone || '').trim()) body.zone = this.deployForm.zone.trim();
        if (this.deployForm.web_jump_enabled) {
          if (this.deployForm.jump_group) body.jump_group = this.deployForm.jump_group;
          if (this.deployForm.jumpoint_name) body.jumpoint_name = this.deployForm.jumpoint_name;
          if (this.deployForm.vault_account_group_id) body.vault_account_group_id = this.deployForm.vault_account_group_id;
        }
        const resp = await API.post('/api/containers/rancher/deploy', body);
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
        this.rancherDeploying = false;
      }
    },

    async stopRancher(n) {
      if (!confirm(`Tear down Rancher node "${n.name}"? This deletes the VM + firewall and clears its config. Any imported clusters will be orphaned.`)) return;
      this.rancherActionPending = n.name;
      try {
        const resp = await API.post(`/api/containers/rancher/${encodeURIComponent(n.name)}/stop?zone=${encodeURIComponent(n.zone)}&cloud=${encodeURIComponent(n.cloud || '')}&force=true`);
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
        this.rancherActionPending = null;
      }
    },

    // ── The Rancher node's Entitle registration ────────────────────────────
    // Both post to the K8S router, not the containers one: the route is node-scoped
    // Rancher RBAC and lives with the rest of the Entitle registration endpoints. That
    // is also why the button is gated on `can_register` (k8s:write) rather than the
    // containers:write every other control on this tab uses.

    async registerRancherEntitle() {
      if (!confirm(`Register this Rancher as an Entitle integration?

`
        + `Entitle's native Rancher connector mints an EPHEMERAL account per grant and `
        + `removes it on revoke, so users request just-in-time Rancher RBAC rather than `
        + `holding standing access. No Cloud Function is involved.

`
        + `Entitle reaches the node over its public IP, so its egress ranges must be allowed `
        + `by rancher_allowed_source_cidrs. Track progress in Jobs.`)) return;
      this.rancherEntitlePending = true;
      try {
        const resp = await API.post('/api/k8s/rancher/entitle-register', { action: 'register' });
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message || 'Entitle registration failed.', 'error');
        this.rancherEntitlePending = false;
      }
    },

    // ── The node's ingress rule ────────────────────────────────────────────
    // The general repair, for the operator's OWN browser IP as much as for Entitle:
    // adding a CIDR in Settings writes config, and nothing re-applies the cloud rule
    // until a redeploy or a cluster event. The Entitle-labelled button below does the
    // same merge, but only exists once an integration does.

    // ── The node's ingress rule, read-only ─────────────────────────────────
    // The breakdown Settings shows an administrator (GET …/firewall, containers:read),
    // here for whoever runs the node. Toggled, and fetched on every open: the set moves
    // with the dashboard's egress, a cluster event or a Re-apply, so a cached copy lies.
    async toggleFirewallView(kind) {
      const key = kind + 'FirewallView';
      if (this[key]) { this[key] = null; return; }
      const url = kind === 'rancher' ? '/api/containers/rancher/firewall'
                                     : '/api/containers/portainer/node/firewall';
      this[key + 'Loading'] = true;
      try {
        this[key] = await API.get(url);
      } catch (e) {
        toast('Could not read the node firewall: ' + e.message, 'error');
      } finally {
        this[key + 'Loading'] = false;
      }
    },

    // [label, value] rows over the shape both nodes' firewall_status() share. The pool
    // is counted, never listed, and left out of the merged list for the same reason
    // (Azure Container Apps without a NAT gateway publishes ~400 addresses).
    firewallRows(fw) {
      if (!fw) return [];
      const pool = fw.dashboard_egress_pool || {};
      const poolSet = pool.cidrs || [];
      const rows = [['State', fw.opened ? 'open to the sources below'
                                        : 'CLOSED — no source can reach the node']];
      rows.push(['Dashboard egress', fw.dashboard_egress_ip || '(not detected)']);
      if ((fw.manual_cidrs || []).length) rows.push(['Configured sources', summarizeCidrs(fw.manual_cidrs)]);
      if ((fw.cluster_egress_ips || []).length) {
        rows.push(['Provisioned clusters', fw.cluster_egress_ips.map(c => c.name + ' → ' + c.ip).join(', ')]);
      }
      if ((fw.gateway_cidrs || []).length) rows.push(['Web-Jump Gateways', fw.gateway_cidrs.join(', ')]);
      if ((fw.entitle_cidrs || []).length) rows.push(['Entitle egress', summarizeCidrs(fw.entitle_cidrs)]);
      if ((fw.adapter_cidrs || []).length) rows.push(['Entitle adapter', fw.adapter_cidrs.join(', ')]);
      if (fw.runner_source_cidr) rows.push(['Runner connector', fw.runner_source_cidr]);
      if (pool.count) rows.push(['Hosting platform outbound pool', pool.count + ' addresses']);
      if (pool.error) rows.push(['Outbound pool', pool.error]);
      const merged = (fw.merged || []).filter(c => !poolSet.includes(c));
      rows.push(['Merged allow-list', merged.length ? summarizeCidrs(merged, 12) : 'none']);
      return rows;
    },

    async reapplyRancherFirewall() {
      this.rancherFirewallPending = true;
      this.rancherFirewallNote = '';
      this.rancherFirewallError = '';
      try {
        const data = await API.post('/api/containers/rancher/firewall', {});
        if (data) {
          const parts = [];
          if (data.changed) {
            parts.push('Ingress re-applied.');
            if ((data.added || []).length) parts.push(`Now also allowing ${summarizeCidrs(data.added)}.`);
            if ((data.removed || []).length) parts.push(`No longer allowing ${summarizeCidrs(data.removed)}.`);
          } else {
            parts.push(`Ingress re-applied — no change. Allowing ${summarizeCidrs(data.merged) || 'nothing'}.`);
          }
          // Fail-closed is the contract, so an empty set is a real outcome and not an
          // error. Say it plainly rather than reporting a successful no-op.
          if (!data.opened) parts.push('The firewall is CLOSED — no source can reach the node. Add one in Settings → Kubernetes.');
          this.rancherFirewallNote = parts.join(' ');
        }
        await this.loadRancher();
      } catch (e) {
        this.rancherFirewallError = e.message;
      } finally {
        this.rancherFirewallPending = false;
      }
    },

    async refreshRancherEntitleFirewall() {
      this.rancherEntitlePending = true;
      try {
        const resp = await API.post('/api/k8s/rancher/entitle-register', { action: 'reachability' });
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message || 'Firewall re-apply failed.', 'error');
        this.rancherEntitlePending = false;
      }
    },

    async deregisterRancherEntitle() {
      if (!confirm(`Deregister this Rancher from Entitle?

`
        + `This destroys the Entitle integration. The node, its PRA Web Jump and any imported `
        + `clusters are unaffected, and accounts Entitle already granted are left alone — `
        + `revoke those in Entitle first if you want them gone.

`
        + `A node teardown does this for you; doing it here keeps the node.`)) return;
      this.rancherEntitlePending = true;
      try {
        const resp = await API.post('/api/k8s/rancher/entitle-register', { action: 'deregister' });
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message || 'Entitle deregistration failed.', 'error');
        this.rancherEntitlePending = false;
      }
    },

    async importCluster() {
      const name = (this.rancherImportName || '').trim();
      if (!name) { toast('Enter a cluster name', 'error'); return; }
      this.rancherImporting = true;
      try {
        const data = await API.post('/api/containers/rancher/import', { name });
        this.rancherManifestCmd = data.apply_command;
        toast(`Import cluster '${name}' created — run the command on the target cluster`, 'success');
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.rancherImporting = false;
      }
    },

    copyManifestCmd() {
      if (this.rancherManifestCmd) {
        navigator.clipboard.writeText(this.rancherManifestCmd);
        toast('Copied', 'success');
      }
    },

    // ── Managed Portainer server ─────────────────────────────────────────────
    // ── BeyondTrust Gateways ───────────────────────────────────────────────
    // `missing` and `degraded` are gateway states, not job states, so they get a local
    // badge rather than entries in the shared statusBadge() map every job list reads.
    // Both mean "not carrying sessions", so both read as a warning, not a failure.
    gatewayBadge(status) {
      if (status === 'missing')  return 'bg-orange-100 text-orange-800';
      if (status === 'degraded') return 'bg-amber-100 text-amber-800';
      return statusBadge(status);
    },

    async loadGateways() {
      this.gatewaysLoading = true;
      this.gwError = null;
      try {
        const data = await API.get('/api/gateways');
        this.gateways = data.gateways || [];
      } catch (e) {
        this.gwError = e.message;
        this.gateways = [];
      } finally {
        this.gatewaysLoading = false;
      }
      // Regions first, so the suggested name carries the region it will deploy to.
      if (!this.gwRegions.length) await this.gwLoadRegions();
      if (!this.gwForm.name) this.gwSuggestName();
    },

    async gwLoadRegions() {
      // The picker offers what the dashboard can actually place a gateway in: the
      // configured default region plus every region with a config set of its own.
      this.gwRegionsLoading = true;
      try {
        const data = await API.get('/api/regions?cloud=' + encodeURIComponent(this.gwForm.cloud));
        this.gwRegions = data.configured || [];
        this.gwZoneHints = data.zones || {};
      } catch (e) {
        // Leave the picker empty — its "(configured default)" option still deploys.
        this.gwRegions = []; this.gwZoneHints = {};
      } finally {
        this.gwRegionsLoading = false;
      }
      if (!this.gwRegions.includes(this.gwForm.region)) {
        this.gwForm.region = this.gwRegions[0] || '';
      }
      this.gwForm.zone = '';
    },

    async gwCloudChanged() {
      // Regions are per-cloud, so the list and the chosen region both have to move.
      await this.gwLoadRegions();
      this.gwSuggestName();
    },

    gwRegionChanged() {
      // The zone hint follows the region; a zone left over from the previous one
      // would place the host outside the region that was just picked.
      this.gwForm.zone = '';
      this.gwSuggestName();
    },

    async gwSuggestName() {
      // Best-effort convenience: a blank name is a validation error server-side, so
      // prefill a free one. A failure here just leaves the field for the operator.
      try {
        const q = new URLSearchParams({ cloud: this.gwForm.cloud, region: this.gwForm.region || '' });
        const data = await API.get('/api/gateways/suggest-name?' + q.toString());
        this.gwForm.name = data.name || '';
      } catch (e) { /* leave the field as the operator left it */ }
    },

    async deployGateway() {
      this.gwDeploying = true;
      this.gwError = null;
      try {
        const body = {
          cloud: this.gwForm.cloud,
          region: this.gwForm.region || '',
          zone: this.gwForm.cloud === 'gcp' ? (this.gwForm.zone || '') : '',
          name: this.gwForm.name || '',
        };
        await API.post('/api/gateways/deploy', body);
        this.gwForm.name = '';
        await this.loadGateways();
      } catch (e) {
        this.gwError = e.message;
      } finally {
        this.gwDeploying = false;
      }
    },

    async destroyGateway(g) {
      if (!confirm(`Remove gateway "${g.name}"? Sessions routed through it will drop.`)) return;
      this.gwError = null;
      try {
        await API.del('/api/gateways/' + g.id);
        await this.loadGateways();
      } catch (e) {
        this.gwError = e.message;
      }
    },

    async loadPortainerNode() {
      this.portainerNodeLoading = true;
      this.portainerNodeError = null;
      try {
        const data = await API.get('/api/containers/portainer/node');
        this.portainerNodeConfigured = !!data.configured;
        this.portainerNodes = data.nodes || [];
        this.portainerNodeServerUrl = data.server_url || '';
        this.portainerNodeLoginHint = data.login_hint || '';
        this.portainerNodeTokenConfigured = !!data.token_configured;
        this.portainerNodeDataDiskEnabled = !!data.data_disk_enabled;
        this.portainerNodeDataDiskName = data.data_disk_name || '';
        this.portainerNodeStaleEdgeKeys = data.stale_edge_keys || '';
      } catch (e) {
        this.portainerNodeError = e.message;
        this.portainerNodes = [];
      } finally {
        this.portainerNodeLoading = false;
      }
      // Regions + PRA pickers for the deploy form (best-effort; empty just leaves the
      // defaults and keeps the PRA fieldset hidden).
      try {
        const opts = await API.get('/api/containers/portainer/node/deploy-options');
        // The endpoint answers with `opts.jumpoints` (the vendor's field name); fold that
        // into `gateways` rather than assigning the payload wholesale, so every key the
        // markup reads exists in both shapes this object takes.
        this.portainerDeployOpts = { ...opts, gateways: opts.jumpoints || [] };
        // Seed the cloud picker from where the node actually is, then derive its region
        // list from the same payload — one round trip, so the two cannot disagree.
        this.portainerClouds = opts.clouds || [];
        this.portainerRegionsByCloud = opts.regions_by_cloud || {};
        if (opts.cloud) this.portainerDeployForm.cloud = opts.cloud;
        this.portainerRegions = this.portainerRegionsByCloud[this.portainerDeployForm.cloud]
                                || opts.regions || [];
        // Seed the per-deploy toggle from the CONFIGURED default — see the Rancher fetch
        // above for the defect this closes.
        if (typeof opts.web_jump_enabled === 'boolean') this.portainerDeployForm.web_jump_enabled = opts.web_jump_enabled;
        // The adapter's own cloud picker shares this payload rather than fetching it
        // again; it is only reachable when there is no managed node to infer from.
        if (opts.cloud) this.portainerAdapterForm.cloud = opts.cloud;
      } catch (e) { /* leave defaults — the select still offers "(current / default)" */ }
      // Folded in here rather than given its own init hook, so one tab switch fetches
      // the node and its adapter together and the two can never disagree about
      // whether a node exists.
      await this.loadPortainerAdapter();
    },

    // Switching cloud invalidates both the region and the zone: a region name from
    // another cloud would be rejected, and a zone is GCP-only, so carrying either over
    // is a 400 the operator did not ask for.
    portainerCloudChanged() {
      this.portainerDeployForm.region = '';
      this.portainerDeployForm.zone = '';
      this.portainerRegions = this.portainerRegionsByCloud[this.portainerDeployForm.cloud] || [];
    },

    // ── The stored Portainer API token ─────────────────────────────────────
    // Portainer shows a token's value once, so the only way to replace one used to
    // be a node redeploy. Both of these also hand the result to the deployed adapter,
    // which holds its own copy in the cloud's secret store and is otherwise the last
    // thing to find out the token changed.

    async mintPortainerToken() {
      if (!confirm(`Mint a new Portainer API token?\n\n`
        + `The dashboard signs in as the Portainer admin, mints a token that does not `
        + `expire, and stores it. Existing tokens keep working — revoke them in `
        + `Portainer if you want them gone. If the Entitle adapter is deployed, its `
        + `copy is updated too.`)) return;
      this.portainerTokenPending = true;
      this.portainerTokenNote = '';
      this.portainerTokenError = '';
      try {
        const data = await API.post('/api/containers/portainer/token', {});
        if (data) {
          this.portainerTokenNote = `Minted "${data.description}". ${data.note || ''}`.trim();
        }
        await this.loadPortainerNode();
        await this.loadPortainerAdapter();
      } catch (e) {
        this.portainerTokenError = e.message;
      } finally {
        this.portainerTokenPending = false;
      }
    },

    async stagePortainerToken() {
      this.portainerTokenPending = true;
      this.portainerTokenNote = '';
      this.portainerTokenError = '';
      try {
        const data = await API.post('/api/containers/portainer/token/stage', {});
        if (data) {
          this.portainerTokenNote = data.note
            || (data.restaged ? 'The adapter now holds the stored token.' : '');
        }
      } catch (e) {
        this.portainerTokenError = e.message;
      } finally {
        this.portainerTokenPending = false;
      }
    },

    // ── The node's ingress rule ────────────────────────────────────────────
    // The deploy configures the firewall from ONE egress detection and never revisits
    // it, so a node that is running perfectly well stops answering when the
    // dashboard's own outbound address moves — or when the rule is deleted by hand.
    // Minting a token repairs that on its way past; this is the repair on its own,
    // for everything else that can only ever report "unreachable".

    async reapplyPortainerFirewall() {
      this.portainerFirewallPending = true;
      this.portainerFirewallNote = '';
      this.portainerFirewallError = '';
      try {
        const data = await API.post('/api/containers/portainer/node/firewall', {});
        if (data) {
          const parts = [];
          if (data.changed) {
            parts.push('Ingress re-applied.');
            if ((data.added || []).length) parts.push(`Now also allowing ${summarizeCidrs(data.added)}.`);
            if ((data.removed || []).length) parts.push(`No longer allowing ${summarizeCidrs(data.removed)}.`);
          } else {
            parts.push(`Ingress re-applied — no change. Allowing ${summarizeCidrs(data.merged) || 'nothing'}.`);
          }
          // Fail-closed is the contract, so an empty set is a real outcome and not
          // an error. Say it plainly: the node is now reachable by nobody.
          if (!data.opened) parts.push('The firewall is CLOSED — no source can reach the node. Add one in Settings → Containers.');
          this.portainerFirewallNote = parts.join(' ');
        }
        await this.loadPortainerNode();
      } catch (e) {
        this.portainerFirewallError = e.message;
      } finally {
        this.portainerFirewallPending = false;
      }
    },

    // ── The portainer_access Entitle adapter ───────────────────────────────

    async loadPortainerAdapter() {
      try {
        // Assigned only when there IS a payload: API.get answers null on a 401 (it
        // logs out and returns), and null here would break every binding on the card
        // rather than leaving the last known state in place.
        const data = await API.get('/api/containers/portainer/adapter');
        if (data) this.portainerAdapter = data;
      } catch (e) {
        // Quiet: the card's own "not available yet" line covers every state an
        // operator can act on, and a toast on every tab switch for an install that
        // has not enabled Cloud Functions is noise.
        this.portainerAdapter = { ...this.portainerAdapter, viable: false,
                                  ineligible_reason: e.message };
      }
    },

    portainerAdapterCloudChanged() {
      // A region name from another cloud is a 400 the operator did not ask for.
      this.portainerAdapterForm.region = '';
    },

    // Deploys the adapter ARMED. The confirm says so, because the alternative — a
    // deployed adapter that silently grants nothing — is the worse surprise. The
    // adapter never initiates anything: it is an HTTP endpoint behind a fail-closed
    // bearer gate that only Entitle holds, and ENTITLE owns the approval.
    async pairPortainerAdapter() {
      const managed = this.portainerNodes.length > 0;
      // A managed node dictates the placement (the function has to share its region to
      // reach its VPC), so name the node's cloud rather than a picker the card hides.
      const nodeCloud = (this.portainerNodes[0] || {}).cloud || '';
      const where = managed
        ? nodeCloud.toUpperCase() + ', in the Portainer node\'s own region'
        : this.portainerAdapterForm.cloud.toUpperCase() + ' / '
          + (this.portainerAdapterForm.region || '(no region chosen)');
      if (!confirm(`Deploy the portainer_access Entitle adapter into ${where}?

`
        + `It is deployed ARMED: once registered, an Entitle grant creates a real Portainer account `
        + `and adds it to the requested team, and a revoke deletes it. The API token stays in the `
        + `cloud's own secret store — it is never passed to the function as a value.

`
        + `The adapter creates nothing by itself; Entitle owns the approval. Track progress in Jobs.`)) return;
      this.portainerAdapterPending = true;
      try {
        const body = {};
        if (!managed) {
          body.cloud = this.portainerAdapterForm.cloud;
          body.region = this.portainerAdapterForm.region;
          body.network_mode = this.portainerAdapterForm.network_mode;
        }
        const resp = await API.post('/api/containers/portainer/adapter-pair', body);
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message || 'Adapter deployment failed.', 'error');
        this.portainerAdapterPending = false;
      }
    },

    async removePortainerAdapter() {
      if (!confirm(`Remove the Portainer Entitle adapter?

`
        + `This deregisters the Entitle integration, destroys the function, retires its staged `
        + `Portainer API token and drops its range from the node firewall. Portainer itself and any `
        + `accounts already granted are unaffected — revoke those in Entitle first if you want them gone.`)) return;
      this.portainerAdapterPending = true;
      try {
        const resp = await API.post('/api/containers/portainer/adapter-retire', {});
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message || 'Adapter removal failed.', 'error');
        this.portainerAdapterPending = false;
      }
    },

    async deployPortainerNode() {
      this.portainerNodeDeploying = true;
      try {
        const body = { web_jump_enabled: this.portainerDeployForm.web_jump_enabled };
        if (this.portainerDeployForm.cloud) body.cloud = this.portainerDeployForm.cloud;
        if (this.portainerDeployForm.region) body.region = this.portainerDeployForm.region;
        if (this.portainerDeployForm.cloud === 'gcp' && (this.portainerDeployForm.zone || '').trim()) body.zone = this.portainerDeployForm.zone.trim();
        if (this.portainerDeployForm.web_jump_enabled) {
          if (this.portainerDeployForm.jump_group) body.jump_group = this.portainerDeployForm.jump_group;
          if (this.portainerDeployForm.jumpoint_name) body.jumpoint_name = this.portainerDeployForm.jumpoint_name;
          if (this.portainerDeployForm.vault_account_group_id) body.vault_account_group_id = this.portainerDeployForm.vault_account_group_id;
        }
        const resp = await API.post('/api/containers/portainer/node/deploy', body);
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
        this.portainerNodeDeploying = false;
      }
    },

    async stopPortainerNode(n) {
      // Two genuinely different operations behind one button, so they get two
      // different prompts. Without a data disk the state is gone either way; with
      // one, deleting it is the only irreversible part of a teardown, so it is a
      // separate opt-in rather than folded into the first confirm.
      let deleteDisk = false;
      if (this.portainerNodeDataDiskEnabled) {
        if (!confirm(`Tear down Portainer server "${n.name}"? This deletes the VM + firewall and clears its URL.

Its data disk (${this.portainerNodeDataDiskName}) is KEPT, so the next deploy comes back with the same users, environments and settings.`)) return;
        deleteDisk = confirm(`Also delete the data disk "${this.portainerNodeDataDiskName}"?

This CANNOT be undone — every Portainer user, environment and setting on it is destroyed.

OK = delete the disk too.  Cancel = keep it.`);
      } else {
        if (!confirm(`Tear down Portainer server "${n.name}"? This deletes the VM + firewall and clears its URL/token. The node is ephemeral, so its users, environments and settings are lost.`)) return;
      }
      this.portainerNodeActionPending = n.name;
      try {
        const resp = await API.post(`/api/containers/portainer/node/${encodeURIComponent(n.name)}/stop?zone=${encodeURIComponent(n.zone)}&cloud=${encodeURIComponent(n.cloud || '')}&delete_data_disk=${deleteDisk}`);
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
        this.portainerNodeActionPending = null;
      }
    },

    // ── Edge agent registration ────────────────────────────────────────────
    async registerEdgeEndpoint() {
      const name = this.edgeForm.name.trim();
      if (!name) return;
      this.edgeRegistering = true;
      this.edgeResult = null;
      try {
        this.edgeResult = await API.post('/api/containers/portainer/edge-endpoint', { name });
        this.edgeForm.name = '';
        toast(`Edge environment "${name}" registered — run the command on that host.`, 'success');
      } catch (e) {
        toast(e.message, 'error');
      } finally {
        this.edgeRegistering = false;
      }
    },

    async copyEdgeCommand() {
      if (!this.edgeResult) return;
      try {
        await navigator.clipboard.writeText(this.edgeResult.join_command);
        toast('Join command copied.', 'success');
      } catch (e) {
        // Clipboard access needs a secure context; the command is on screen anyway.
        toast('Copy failed — select the command and copy it manually.', 'error');
      }
    },

    // ── Migration-bundle import ────────────────────────────────────────────
    pickBundle(event) {
      const file = event.target.files && event.target.files[0];
      this.importForm.filename = '';
      this.importForm.content_b64 = '';
      if (!file) return;
      // A .tar.gz can't be imported at all, and saying so here beats a 400 after an
      // upload. The server re-checks; this is only to save the round trip.
      if (/\.(t(ar\.)?gz|tgz)$/i.test(file.name)) {
        toast('That is a Portainer backup archive, not a migration bundle. Open it with a throwaway Portainer and export a bundle first.', 'error');
        event.target.value = '';
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        // reader.result is a data URL; the payload is everything after the comma.
        this.importForm.content_b64 = String(reader.result).split(',')[1] || '';
        this.importForm.filename = file.name;
      };
      reader.onerror = () => toast('Could not read that file.', 'error');
      reader.readAsDataURL(file);
    },

    async importBundle() {
      if (!this.importForm.content_b64) return;
      this.importing = true;
      try {
        const resp = await API.post('/api/containers/portainer/import', {
          filename: this.importForm.filename,
          content_b64: this.importForm.content_b64,
          endpoint_id: this.importForm.endpoint_id,
        });
        window.location.href = `/jobs/${resp.job_id}`;
      } catch (e) {
        toast(e.message, 'error');
        this.importing = false;
      }
    },

    // ── UI helpers ─────────────────────────────────────────────────────────
    stateBadge(state) {
      if (state === 'running') return 'bg-green-100 text-green-700';
      if (state === 'exited')  return 'bg-gray-100 text-gray-500';
      if (state === 'paused')  return 'bg-yellow-100 text-yellow-700';
      return 'bg-blue-100 text-blue-600';
    },

    ecsStatusBadge(status) {
      if (status === 'RUNNING')  return 'bg-green-100 text-green-700';
      if (status === 'STOPPED')  return 'bg-gray-100 text-gray-500';
      if (status === 'PENDING')  return 'bg-yellow-100 text-yellow-700';
      return 'bg-blue-100 text-blue-600';
    },

    // Only in-flight jobs reach this table — the API filters COMPLETED out.
    cloudRunStatusBadge(status) {
      if (status === 'RUNNING')   return 'bg-green-100 text-green-700';
      if (status === 'PENDING')   return 'bg-yellow-100 text-yellow-700';
      return 'bg-blue-100 text-blue-600';
    },
  };
}
