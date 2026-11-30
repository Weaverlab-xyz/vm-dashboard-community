const fs = require('fs');
const T = require('path').join(__dirname, '..', 'web_dashboard', 'templates') + require('path').sep;

// A template read as the page it renders: its own text plus the static/js script it loads
// for itself (static_url('js/<name>.js')). Helpers that moved out of a template into such
// a script are still "in the page"; app.js and demo_cells.js are loaded by base.html on
// every page, so they are not any one page's own script and are read explicitly.
const GLOBAL_JS = new Set(['app.js', 'demo_cells.js']);
function readPage(file) {
  let src = fs.readFileSync(T + file, 'utf8');
  const root = require('path').join(__dirname, '..', 'web_dashboard', 'static', 'js');
  for (const m of src.matchAll(/static_url\('js\/([A-Za-z0-9_.-]+\.js)'\)/g)) {
    const p = require('path').join(root, m[1]);
    if (!GLOBAL_JS.has(m[1]) && fs.existsSync(p)) src += '\n' + fs.readFileSync(p, 'utf8');
  }
  return src;
}

// Pull a helper's source straight out of the template so we exercise the real
// code. Anchor on the definition (line-leading `name(...) {`), not markup refs.
// An `async` prefix is part of the definition and is kept — a body with `await` in
// it is a syntax error without it.
function extract(file, name) {
  const src = readPage(file);
  const re = new RegExp(String.raw`\n[ \t]*(?:async[ \t]+)?` + name + String.raw`\s*\([^)]*\)\s*\{`);
  const m = re.exec(src);
  if (!m) throw new Error(file + ': definition of ' + name + ' not found');
  const start = m.index + m[0].search(/\S/);
  let depth = 0, end = -1;
  for (let j = src.indexOf('{', start); j < src.length; j++) {
    if (src[j] === '{') depth++;
    else if (src[j] === '}') { depth--; if (depth === 0) { end = j; break; } }
  }
  return src.slice(start, end + 1);
}

const build = (file, name, state) =>
  Object.assign(eval('({' + extract(file, name) + '})'), state);

// Sibling of extract() for a TOP-LEVEL `function name(...) {}` declaration. The globals
// in static/js/app.js (timeAgo, timeUntil, utcStamp) are written that way, so the
// method-shaped anchor above can't see them — and a function declaration can't be
// wrapped in an object literal the way build() does either. Returns the callable.
function extractFn(file, name) {
  const src = readPage(file);
  const re = new RegExp(String.raw`\nfunction[ \t]+` + name + String.raw`\s*\([^)]*\)\s*\{`);
  const m = re.exec(src);
  if (!m) throw new Error(file + ': function ' + name + ' not found');
  const start = m.index + 1;
  let depth = 0, end = -1;
  for (let j = src.indexOf('{', start); j < src.length; j++) {
    if (src[j] === '{') depth++;
    else if (src[j] === '}') { depth--; if (depth === 0) { end = j; break; } }
  }
  return eval('(' + src.slice(start, end + 1) + ')');
}

// Third sibling of extract()/extractFn(), for the `window.name = function (...) {}`
// form. app.js writes its newer globals that way, so neither the method-shaped anchor
// nor the `function name()` one can see them.
function extractWindowAssigned(file, name) {
  const src = readPage(file);
  const re = new RegExp(String.raw`\nwindow\.` + name + String.raw`\s*=\s*function\s*\([^)]*\)\s*\{`);
  const m = re.exec(src);
  if (!m) throw new Error(file + ': window.' + name + ' = function not found');
  const start = m.index + m[0].indexOf('function');
  let depth = 0, end = -1;
  for (let j = src.indexOf('{', start); j < src.length; j++) {
    if (src[j] === '{') depth++;
    else if (src[j] === '}') { depth--; if (depth === 0) { end = j; break; } }
  }
  return eval('(' + src.slice(start, end + 1) + ')');
}

// The tag helpers, hoisted to real globals BEFORE any page helper is exercised.
// Every cloud page's filter now calls the bare global `tagMatch`, exactly as it does in
// the browser (app.js defines it on window, and an unqualified call finds it there) —
// the same arrangement as `global.timeUntil` further down. Without this, every
// filteredInstances/filteredVms assertion below dies on a ReferenceError rather than
// testing anything, which is how this first reached CI.
global.window = global.window || {};
global.window.tagChipText = extractWindowAssigned('../static/js/app.js', 'tagChipText');
global.tagChipText = global.window.tagChipText;
global.tagMatch = extractWindowAssigned('../static/js/app.js', 'tagMatch');
// The firewall re-apply toasts shorten long source lists through the bare global
// `summarizeCidrs` (the dashboard's egress pool is hundreds of /32s).
global.summarizeCidrs = extractFn('../static/js/app.js', 'summarizeCidrs');

let fail = 0;
const ok = (n, c) => { console.log((c ? 'ok   ' : 'FAIL ') + n); if (!c) fail++; };

const dash = build('dashboard.html', 'regionBreakdown', {});
ok('regionBreakdown sorts desc by total',
  JSON.stringify(dash.regionBreakdown({by_region:{'us-west-2':{total:1,running:1},'us-east-2':{total:3,running:2}}}))
  === JSON.stringify([['us-east-2',{total:3,running:2}],['us-west-2',{total:1,running:1}]]));
ok('regionBreakdown empty when no by_region', dash.regionBreakdown({value:5}).length === 0);
ok('regionBreakdown safe on undefined stat', dash.regionBreakdown(undefined).length === 0);
ok('single-region tile yields 1 entry so the line stays hidden',
  dash.regionBreakdown({by_region:{'us-east-2':{total:3,running:2}}}).length === 1);

for (const [file, fn, arr, field] of [
  ['aws/index.html','filteredInstances','instances','region'],
  ['gcp/index.html','filteredInstances','instances','region'],
  ['k8s/index.html','filteredClusters','clusters','region'],
  ['databases/index.html','filteredDatabases','databases','region'],
  ['azure/index.html','filteredVms','vms','location'],
]) {
  const rows = [{[field]:'r1'},{[field]:'r1'},{[field]:'r2'},{}];
  const key = field === 'location' ? 'filterLocation' : 'filterRegion';
  ok(file+' '+fn+'() unfiltered returns all',
     build(file, fn, {[arr]:rows, [key]:''})[fn]().length === 4);
  ok(file+' '+fn+'() filters to r1',
     build(file, fn, {[arr]:rows, [key]:'r1'})[fn]().length === 2);
}

// ── The tag filter on each VM listing ────────────────────────────────────────
//
// Every cloud page folds `tagMatch` into the filter helper it already had, so these run
// against the real merged predicate rather than against tagMatch alone — a page that
// wires the region filter and the tag filter together with the wrong operator still
// passes a test of tagMatch on its own.
const TAGGED = (extra) => [
  Object.assign({tags: [{key:'env', value:'prod'}, {key:'owner', value:'cw'}]}, extra),
  Object.assign({tags: [{key:'env', value:'dev'}]}, extra),
  // A valueless tag, which is what a Proxmox tag and a vSphere category are, and an
  // untagged row — the two shapes most likely to throw rather than simply not match.
  Object.assign({tags: [{key:'bare', value:null}]}, extra),
  Object.assign({tags: []}, extra),
  Object.assign({}, extra),
];

for (const [file, fn, arr] of [
  ['aws/index.html','filteredInstances','instances'],
  ['gcp/index.html','filteredInstances','instances'],
  ['azure/index.html','filteredVms','vms'],
  ['oci/index.html','filteredInstances','instances'],
]) {
  const st = (tag) => build(file, fn, {[arr]: TAGGED({region:'r1', location:'r1'}),
                                       filterRegion:'', filterLocation:'', filterTag: tag});
  ok(file+' '+fn+'() unset tag filter returns all', st('')[fn]().length === 5);
  ok(file+' '+fn+'() matches a bare key', st('env')[fn]().length === 2);
  ok(file+' '+fn+'() matches key=value', st('env=prod')[fn]().length === 1);
  ok(file+' '+fn+'() key=wrongvalue matches nothing', st('env=nope')[fn]().length === 0);
  ok(file+' '+fn+'() matches a valueless tag by key', st('bare')[fn]().length === 1);
  ok(file+' '+fn+'() is case-insensitive', st('ENV=PROD')[fn]().length === 1);
  ok(file+' '+fn+'() drops untagged rows when a tag is set', st('env')[fn]().every(r => r.tags));
}

// The region and tag filters must AND, not replace one another — the whole reason these
// run through the page's own helper.
{
  const rows = [{region:'r1', tags:[{key:'env', value:'prod'}]},
                {region:'r2', tags:[{key:'env', value:'prod'}]},
                {region:'r1', tags:[{key:'env', value:'dev'}]}];
  const f = (r, t) => build('aws/index.html','filteredInstances',
    {instances: rows, filterRegion: r, filterTag: t}).filteredInstances();
  ok('aws filteredInstances() ANDs region and tag', f('r1','env=prod').length === 1);
  ok('aws filteredInstances() region alone still works', f('r1','').length === 2);
  ok('aws filteredInstances() tag alone still works', f('','env=prod').length === 2);
}

// Inventory filters on the tag KEY from a dropdown, not on free text: an estate has a
// handful of keys and thousands of values.
{
  const rows = [{cloud:'aws', kind:'vm', tags:[{key:'pci', value:'yes'}]},
                {cloud:'proxmox', kind:'vm', tags:[{key:'pci', value:null}]},
                {cloud:'gcp', kind:'vm', tags:[{key:'env', value:'prod'}]},
                {cloud:'workstation', kind:'vm'}];
  const base = {items: rows, filterProvider:'', filterKind:'', filterRegion:'',
                filterState:'', filterWorkgroup:'', filterTag:''};
  const f = (t) => build('inventory/list.html','filtered',
    Object.assign({}, base, {filterTag: t})).filtered();
  ok('inventory filtered() unset tag returns all', f('').length === 4);
  ok('inventory filtered() one key spans providers', f('pci').length === 2);
  ok('inventory filtered() narrows to one row', f('env').length === 1);
  ok('inventory filtered() an untagged row is excluded', f('pci').every(r => r.tags));
  ok('inventory tagKeys() is distinct and sorted',
     JSON.stringify(build('inventory/list.html','tagKeys',{items: rows}).tagKeys())
     === JSON.stringify(['env','pci']));
  ok('inventory tagKeys() is empty when nothing is tagged',
     build('inventory/list.html','tagKeys',{items:[{cloud:'aws'}]}).tagKeys().length === 0);
}

for (const [file, fn, arr, field] of [
  ['aws/index.html','regions','instances','region'],
  ['gcp/index.html','regions','instances','region'],
  ['k8s/index.html','regions','clusters','region'],
  ['databases/index.html','regions','databases','region'],
  ['azure/index.html','vmLocations','vms','location'],
  ['inventory/list.html','regions','items','region'],
  ['inventory/list.html','states','items','state'],
  ['inventory/list.html','workgroups','items','workgroup'],
]) {
  const rows = [{[field]:'r2'},{[field]:'r1'},{[field]:'r1'},{},{[field]:''}];
  ok(file+' '+fn+'() distinct+sorted, blanks dropped',
     JSON.stringify(build(file, fn, {[arr]:rows})[fn]()) === JSON.stringify(['r1','r2']));
}

const INV_ROWS = [
  {cloud:'aws', kind:'vm', region:'us-east-2', state:'running', workgroup:'hydra'},
  {cloud:'aws', kind:'vm', region:'us-west-2', state:'stopped', workgroup:'hydra'},
  {cloud:'gcp', kind:'vm', region:'us-east-2', state:'running', workgroup:'shield'},
  // A workstation row: no region, no workgroup. Every filter must leave it alone
  // unless that filter is the one set.
  {cloud:'workstation', kind:'vm', region:null, state:'stopped', workgroup:null},
];
const invFilter = (over) => build('inventory/list.html', 'filtered', Object.assign(
  {items: INV_ROWS, filterProvider:'', filterKind:'', filterRegion:'',
   filterState:'', filterWorkgroup:''}, over)).filtered();

ok('inventory filtered() ANDs provider+kind+region',
   invFilter({filterProvider:'aws', filterKind:'vm', filterRegion:'us-east-2'}).length === 1);
ok('inventory filtered() unset returns all', invFilter({}).length === 4);
ok('inventory filtered() filters on state alone',
   invFilter({filterState:'stopped'}).length === 2);
ok('inventory filtered() filters on workgroup alone',
   invFilter({filterWorkgroup:'hydra'}).length === 2);
ok('inventory filtered() ANDs state with workgroup',
   invFilter({filterState:'stopped', filterWorkgroup:'hydra'}).length === 1);
ok('inventory filtered() ANDs state and workgroup with the older three',
   invFilter({filterProvider:'aws', filterKind:'vm', filterRegion:'us-east-2',
              filterState:'running', filterWorkgroup:'hydra'}).length === 1);
// A null workgroup must not match a named one — the row is dropped, not kept.
ok('inventory filtered() excludes a null workgroup from a named pick',
   invFilter({filterWorkgroup:'shield'}).every(r => r.workgroup === 'shield'));

// --- admission allow-list picker (Settings: settings/script/regions.js) ---
// The gate reads a comma-separated string, so the chips UI must round-trip it
// without dropping hand-typed entries the catalog doesn't know about.
const S = 'settings/script/regions.js';
const mkPanel = (csv, catalog) => {
  const o = {};
  for (const m of ['allowedRegionList','addAllowedRegion','removeAllowedRegion','regionCatalogGroups'])
    Object.assign(o, eval('({' + extract(S, m) + '})'));
  o.panelCfg = { admission_allowed_regions: csv };
  o.regionCatalog = catalog || { aws: [], gcp: [], azure: [], oci: [] };
  return o;
};

let p = mkPanel('us-east-1, us-west-2');
ok('allowedRegionList parses CSV and trims',
   JSON.stringify(p.allowedRegionList()) === JSON.stringify(['us-east-1','us-west-2']));
ok('allowedRegionList empty on blank', mkPanel('').allowedRegionList().length === 0);
ok('allowedRegionList tolerates trailing commas / gaps',
   JSON.stringify(mkPanel(' us-east-1 , , us-west-2,').allowedRegionList())
   === JSON.stringify(['us-east-1','us-west-2']));

p = mkPanel('us-east-1');
p.addAllowedRegion('eastus');
ok('addAllowedRegion appends', p.panelCfg.admission_allowed_regions === 'us-east-1, eastus');
p.addAllowedRegion('eastus');
ok('addAllowedRegion is idempotent', p.panelCfg.admission_allowed_regions === 'us-east-1, eastus');
p.addAllowedRegion('  ');
ok('addAllowedRegion ignores blank', p.panelCfg.admission_allowed_regions === 'us-east-1, eastus');
p.removeAllowedRegion('us-east-1');
ok('removeAllowedRegion drops only that entry', p.panelCfg.admission_allowed_regions === 'eastus');

// A region typed by hand that isn't in any catalog must survive add/remove.
p = mkPanel('us-gov-west-1', {aws:[{id:'us-east-1'}], gcp:[], azure:[], oci:[]});
p.addAllowedRegion('us-east-1');
ok('hand-typed region outside the catalog is preserved',
   p.allowedRegionList().includes('us-gov-west-1'));

p = mkPanel('us-east-1', {aws:[{id:'us-east-1'},{id:'us-west-2'}], gcp:[], azure:[{id:'eastus'}], oci:[]});
const groups = p.regionCatalogGroups();
ok('regionCatalogGroups hides already-chosen regions',
   !JSON.stringify(groups).includes('"us-east-1"'));
ok('regionCatalogGroups drops empty clouds',
   groups.every(g => g.regions.length > 0) && groups.map(g => g.cloud).sort().join(',') === 'aws,azure');

// ── deploy count: the name preview ───────────────────────────────────────────
// The browser previews the series the SERVER will generate, so these fixtures are a
// contract with services/vm_naming.py. The same table is asserted on the Python side
// in tests/test_vm_naming.py::test_shared_fixtures_with_the_js_preview — change one
// and the other fails.
global.window = global.window || {};
window.DEPLOY_COUNT_MAX = 20;
const N = build('../static/js/app.js', 'nameSeries', {});
Object.assign(N, eval('({' + extract('../static/js/app.js', 'namePreview') + '})'));

const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

ok('nameSeries numbers from 01',
   eq(N.nameSeries('web', 3, 63), ['web-01', 'web-02', 'web-03']));
ok('nameSeries leaves a count of 1 unsuffixed',
   eq(N.nameSeries('web', 1, 63), ['web']));
ok('nameSeries matches the server on a long azure base',
   eq(N.nameSeries('verylongbasename', 2, 15), ['verylongbase-01', 'verylongbase-02']));
ok('nameSeries lowercases for gcp when asked',
   eq(N.nameSeries('Web-Server', 2, 63, {lower: true}), ['web-server-01', 'web-server-02']));

// The property the whole feature rests on: N names in, N DISTINCT names out. Azure is
// the case that bites — azure_service truncates the guest hostname to 15 characters,
// so a series that only differs past there yields two VMs with one hostname.
const azure = N.nameSeries('web-server-vm-cluster', 4, 15);
ok('azure names fit 15 characters', azure.every(n => n.length <= 15));
ok('azure names stay distinct within the 15-char guest truncation',
   new Set(azure.map(n => n.slice(0, 15))).size === 4);

ok('truncation trims the base, never the suffix',
   N.nameSeries('w'.repeat(100), 3, 63).every(n => n.length === 63 && /-0\d$/.test(n)));
ok('truncation leaves no doubled separator',
   !N.nameSeries('web-server-x-', 2, 15)[0].includes('--'));
ok('count is clamped to the shared ceiling',
   N.nameSeries('web', 999, 63).length === window.DEPLOY_COUNT_MAX);

ok('namePreview stays silent for a single deploy',
   N.namePreview('web', 1, 63).text === '');
ok('namePreview lists a short series in full',
   N.namePreview('web', 3, 63).text === 'will create: web-01, web-02, web-03');
ok('namePreview elides a long series',
   N.namePreview('web', 12, 63).text === 'will create: web-01, web-02, web-03 … web-12 (12 total)');
ok('namePreview flags a truncated base',
   N.namePreview('verylongbasename', 2, 15).truncated === true);
ok('namePreview does not flag a base that fits',
   N.namePreview('web', 2, 15).truncated === false);

// ── Azure: a Location change must clear the region-scoped pickers ─────────────
// The bug these pin: the Location <select> reloaded the subnet/NSG options for the
// new region but left the PREVIOUS region's selection in place. An Azure subnet id
// embeds the VNet's resource group, not its region, and the sandbox names its
// VNet/subnet identically in every region, so the stale pick reads as correct — and
// on the bulk route it fails every VM in the batch, after all N child job rows exist.
// The deploy routes reject the mismatch too (api/azure.py::_reject_cross_region_
// network, pinned in tests/test_azure_region.py); this is the half that keeps the
// form from offering it.
const AZ = 'azure/index.html';
for (const [fn, form] of [['onDeployLocationChange', 'deployModal'],
                          ['onBulkLocationChange', 'bulkModal']]) {
  const loaded = [];
  const o = build(AZ, fn, {
    [form]: {
      location: 'westeurope',                       // just changed to
      subnetId: '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network'
                + '/virtualNetworks/sandbox-vnet/subnets/vm-subnet',   // centralus
      nsgIds: ['/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network'
               + '/networkSecurityGroups/sandbox-vm-nsg'],
    },
    loadNetworkOpts: (bust, loc) => { loaded.push([bust, loc]); },
  });
  o[fn]();   // async, but everything asserted below happens before its first await
  ok(AZ + ' ' + fn + '() clears the stale subnet', o[form].subnetId === '');
  ok(AZ + ' ' + fn + '() clears the stale NSGs', o[form].nsgIds.length === 0);
  ok(AZ + ' ' + fn + '() reloads the options for the new location',
     eq(loaded, [[true, 'westeurope']]));
}

// ── auto-delete timer: the expiry label + badge ───────────────────────────────
// timeUntil exists because timeAgo CANNOT be reused: timeAgo computes (now - t) and
// collapses every negative result to 'just now', so an expiry — always a future
// timestamp — would render "just now" on every unexpired resource. These pin that,
// the naive-string-is-UTC rule the server's datetime.utcnow() depends on, and that the
// warn colour is driven by the SERVER's warn_hours rather than a hardcoded 24.
const U = {
  timeUntil: extractFn('../static/js/app.js', 'timeUntil'),
  utcStamp: extractFn('../static/js/app.js', 'utcStamp'),
  timeAgo: extractFn('../static/js/app.js', 'timeAgo'),
};

// The reason timeUntil has to exist at all. If this ever stops holding, someone has
// "simplified" the expiry column by reusing timeAgo and every unexpired resource now
// reads "just now".
ok('timeAgo cannot express a future time (why timeUntil exists)',
   U.timeAgo(new Date(Date.now() + 6 * 3600000).toISOString()) === 'just now');

// Stamps land `slack` past the boundary asked for, and that padding is load-bearing: the
// Date.now() here and the one inside timeUntil are two separate clock reads, so every
// millisecond that elapses between them shaves the delta. An exact 12-day stamp floors to
// 11d the instant the process is one tick slower — the assertion would only hold when both
// reads land in the same millisecond, a coin flip weighted by machine speed. 30s is orders
// of magnitude below every unit the helper prints, so the expected label is unchanged; it
// just can't be lost to scheduling. Pass slack: 0 for a case deliberately mid-unit.
const inFuture = (ms, slack = 30000) => new Date(Date.now() + ms + slack).toISOString();
const MIN = 60000, HR = 3600000, DAY = 86400000;

ok('timeUntil says never for no expiry', U.timeUntil(null) === 'never'
   && U.timeUntil('') === 'never' && U.timeUntil(undefined) === 'never');
ok('timeUntil is overdue for a past time, never "just now"',
   U.timeUntil(new Date(Date.now() - 2 * HR).toISOString()) === 'overdue');
ok('timeUntil counts minutes under an hour', U.timeUntil(inFuture(45 * MIN)) === 'in 45m');
// Deliberately mid-unit — 20s must floor to 0m and be clamped up — so it takes no slack:
// anywhere in (0s, 60s) clamps to 1m, and padding would only walk it toward the minute
// boundary this is asserting below.
ok('timeUntil never shows 0m for a live timer', U.timeUntil(inFuture(20000, 0)) === 'in 1m');
ok('timeUntil counts hours under 48h', U.timeUntil(inFuture(6 * HR)) === 'in 6h');
ok('timeUntil counts days past 48h', U.timeUntil(inFuture(12 * DAY)) === 'in 12d');
ok('timeUntil is – for an unreadable stamp', U.timeUntil('tomorrow') === '–');

// The server stores naive datetime.utcnow(). Read as LOCAL time, every expiry would be
// wrong by the host's UTC offset — invisible in UTC-based CI, wrong on a laptop.
// Through inFuture for its slack: this compares two timeUntil calls, so an unpadded 6h
// stamp can be read as 'in 6h' by the first and 'in 5h' by the second and fail on the
// clock rather than on the timezone rule it means to pin.
const naive = inFuture(6 * HR).replace('Z', '');
ok('timeUntil reads a naive stamp as UTC, not local',
   U.timeUntil(naive) === U.timeUntil(naive + 'Z'));
ok('utcStamp renders an absolute UTC deadline',
   /^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$/.test(U.utcStamp('2026-07-28T14:03:00')));
ok('utcStamp is blank for no expiry', U.utcStamp(null) === '' && U.utcStamp('x') === '');

// expiryLabel calls the bare global timeUntil, exactly as it does in the page (app.js
// defines it at top level and the template re-exports it into the Alpine component).
global.timeUntil = U.timeUntil;

const badge = (row, ttl) =>
  build('inventory/list.html', 'expiryBadge',
        { now: Date.now(), ttl: ttl || {} }).expiryBadge(row);
const label = (row, ttl) =>
  build('inventory/list.html', 'expiryLabel',
        { now: Date.now(), ttl: ttl || {} }).expiryLabel(row);

ok('expiryLabel says never with no timer', label({ expires_at: null }) === 'never');
ok('expiryLabel says exempt for an exempt row',
   label({ expires_at: null, expiry_exempt: true }) === 'exempt');
ok('expiryBadge is unstyled with no timer',
   badge({ expires_at: null }).includes('bg-transparent'));
ok('expiryBadge is red inside the last hour',
   badge({ expires_at: inFuture(30 * MIN) }, { warn_hours: 24 }).includes('bg-red-100'));
ok('expiryBadge is yellow inside the warn window',
   badge({ expires_at: inFuture(6 * HR) }, { warn_hours: 24 }).includes('bg-yellow-100'));
ok('expiryBadge is plain outside the warn window',
   badge({ expires_at: inFuture(10 * DAY) }, { warn_hours: 24 }).includes('bg-transparent'));

// The threshold is the SERVER's. Hardcoding 24 here would let /inventory highlight a row
// the dashboard's warning ignores (and vice versa) with nothing to catch the drift.
ok('expiryBadge honours a server warn_hours of 1',
   badge({ expires_at: inFuture(6 * HR) }, { warn_hours: 1 }).includes('bg-transparent'));
ok('expiryBadge honours a server warn_hours of 240',
   badge({ expires_at: inFuture(5 * DAY) }, { warn_hours: 240 }).includes('bg-yellow-100'));

// Report-only vs live: the operator must not read "deleting…" when nothing deletes, nor
// a mild "overdue" when a destroy really is queued. The label keys off the server's single
// folded `deleting` flag — which already accounts for BOTH arming clocks as well as the two
// flags — so the page can't reach a different conclusion than the sweeper did.
const past = new Date(Date.now() - 2 * HR).toISOString();
ok('an overdue row reads "overdue" when nothing is being deleted',
   label({ expires_at: past }, { deleting: false }) === 'overdue');
ok('an overdue row reads "deleting…" when deletion is live',
   label({ expires_at: past }, { deleting: true }) === 'deleting…');
ok('an overdue row defaults to "overdue" when the flag is absent',
   label({ expires_at: past }, {}) === 'overdue');

// ttlWhyNot: the reason shown when nothing is being destroyed, in the order an operator
// would act on it — the setting they'd change first, then the clock they'd wait out.
const why = (ttl) => build('inventory/list.html', 'ttlWhyNot', { ttl, utcStamp: U.utcStamp }).ttlWhyNot();
global.utcStamp = U.utcStamp;
ok('ttlWhyNot names the disabled setting first',
   /not enabled/i.test(why({ enforce: false, dry_run: true })));
ok('ttlWhyNot names report-only when enforcement is on',
   /report-only/i.test(why({ enforce: true, dry_run: true })));
ok('ttlWhyNot names the feature arming delay',
   /still arming/i.test(why({ enforce: true, dry_run: false, armed: false })));
ok('ttlWhyNot names the deletion arming deadline',
   /arms at/i.test(why({ enforce: true, dry_run: false, armed: true,
                         enforce_arms_at: '2026-07-29T14:00:00' })));

// ── OCI: an availability-domain change must refetch the shape list ───────────
// The bug these pin: /api/oci/network-options listed shapes for the FIRST
// availability domain only (oci_service._get_network_options_sync passed ads[0]
// into the AD-scoped ListShapes call) while the form let the operator pick AD-2 or
// AD-3 and never refetched — there was no @change on the AD select at all. OCI
// does not offer every shape in every AD of a region, so the picker offered shapes
// that cannot launch there, on the deploy form and the Packer build form both.
// A server-side placement check now backs all of these paths (the Packer build
// route/runner and both deploy endpoints reject an unlaunchable pairing with 400
// shape_not_launchable — tests/test_oci_deploy_placement.py). It refuses a pairing
// OCI positively contradicts, but still fails open when a lookup says nothing, so
// the picker is what keeps a bad pick from reaching it in the cases it can't judge.
const OCI = 'oci/index.html';
const ociComp = (over) => {
  const o = {};
  for (const m of ['_shapeScopeKey', 'shapesFor', 'shapeScopeBusy', 'shapeScopeEmpty',
                   '_shapeMeta', '_reconcileShape', '_emptyScopeMessage',
                   'shapeScopeNote',
                   'deployShapes', 'deployShapeNotice', 'selectedShapeMeta',
                   'selectedShapeIsFlex', 'onShapeChange', 'deployReady',
                   'freeTierWarnings', '_freeTierWarnings',
                   'packerShapes', 'packerShapeNotice', 'packerShapeIsFlex',
                   'packerFreeMicroMissing', 'onPackerShapeChange',
                   'onDeployPlacementChange', 'onPackerPlacementChange'])
    Object.assign(o, eval('({' + extract(OCI, m) + '})'));
  return Object.assign(o, {
    networkOpts: { shapes: [], free_tier: {} },
    shapeScopes: {}, shapeScopeLoading: {}, shapeScopeNotes: {},
    packerShapeNote: '', deployShapeNote: '',
    deployForm: { shape: '', availability_domain: '', acknowledge_charges: false },
    ociPackerForm: { shape: '', availability_domain: '', base_image_ocid: '',
                     acknowledge_charges: false },
    selectedImage: null,
    countMax: 20, serverGateTripped: false,
    loadShapeScope() {},        // replaced per case
  }, over);
};

// free_tier first, matching the order oci_service._list_shapes_sync returns.
const MICRO = { shape: 'VM.Standard.E2.1.Micro', free_tier: true };
const FLEXA1 = { shape: 'VM.Standard.A1.Flex', is_flexible: true, free_tier: true };
const FLEXE4 = { shape: 'VM.Standard.E4.Flex', is_flexible: true };

// One cache entry per (AD, image). A single shared list is exactly how AD-2's
// picker ends up displaying AD-1's shapes.
let oc = ociComp();
ok(OCI + ' scope keys separate the availability domains',
   oc._shapeScopeKey('AD-1', '') !== oc._shapeScopeKey('AD-2', ''));
ok(OCI + ' scope keys separate the images',
   oc._shapeScopeKey('AD-1', 'ocid1.image.a') !== oc._shapeScopeKey('AD-1', 'ocid1.image.b'));

// The distinction the fallback rests on: UNLOADED falls back to the baseline list,
// LOADED-EMPTY stays empty. Collapsing the two puts the first AD's shapes back in
// front of the operator — the original bug, restored through the back door.
oc = ociComp({ networkOpts: { shapes: [MICRO, FLEXA1] } });
ok(OCI + ' shapesFor falls back to the baseline while a scope is unloaded',
   oc.shapesFor('AD-2', '').length === 2);
oc.shapeScopes[oc._shapeScopeKey('AD-2', '')] = [];
ok(OCI + ' shapesFor keeps a loaded-empty scope empty, never the baseline',
   oc.shapesFor('AD-2', '').length === 0);
ok(OCI + ' a loaded-empty scope reports empty', oc.shapeScopeEmpty('AD-2', '') === true);
ok(OCI + ' an unloaded scope does not report empty', oc.shapeScopeEmpty('AD-3', '') === false);

// A narrower scope can drop the shape already picked. Alpine leaves the stale value
// in the model while the <select> falls back to the placeholder, so the form would
// submit a shape the picker no longer offers — the very failure this scoping exists
// to prevent, and the same one init()'s default-drop was added for.
oc = ociComp();
let oform = { shape: 'VM.Standard.A1.Flex' };
ok(OCI + ' _reconcileShape leaves a still-offered shape alone',
   oc._reconcileShape(oform, [MICRO, FLEXA1], 'AD-1') === ''
   && oform.shape === 'VM.Standard.A1.Flex');
oform = { shape: 'VM.Standard.A1.Flex' };
const ocmsg = oc._reconcileShape(oform, [MICRO], 'AD-2');
ok(OCI + ' _reconcileShape clears a shape the new scope dropped', oform.shape === '');
ok(OCI + ' _reconcileShape names the dropped shape and the AD, and says to re-pick',
   ocmsg.includes('A1.Flex') && ocmsg.includes('AD-2') && /pick a shape/i.test(ocmsg));
// Clearing, not substituting. Quietly moving the operator onto shapes[0] would be
// the same class of bug as the old hardcoded default: a shape nobody chose. The
// placeholder <option> plus deployReady()/submitOciPackerBuild()'s required-shape
// checks are what make the cleared state safe.
oform = { shape: 'VM.Standard.A1.Flex' };
oc._reconcileShape(oform, [MICRO, FLEXE4], 'AD-2');
ok(OCI + ' _reconcileShape does not substitute a shape the operator did not pick',
   oform.shape === '');
// Nothing loaded is not a reason to clear: an empty scope keeps the operator's pick,
// and _emptyScopeMessage explains the empty dropdown instead.
oform = { shape: 'VM.Standard.A1.Flex' };
ok(OCI + ' _reconcileShape does not clear the pick when the scope is empty',
   oc._reconcileShape(oform, [], 'AD-2') === '' && oform.shape === 'VM.Standard.A1.Flex');

// is_flexible belongs to the SHAPE, not to the scope it was listed in. Reading a
// hidden shape's metadata as absent turns a Flex shape into a fixed one: the
// OCPU/memory inputs disappear and OCI rejects the launch for the missing
// shape_config.
oc = ociComp({ networkOpts: { shapes: [MICRO, FLEXA1] } });
ok(OCI + ' _shapeMeta falls back to the baseline list for shape metadata',
   oc._shapeMeta('VM.Standard.A1.Flex', []).is_flexible === true);
ok(OCI + ' _shapeMeta is null for a shape in neither list',
   oc._shapeMeta('VM.Standard.X9.Nope', []) === null);
ok(OCI + ' _emptyScopeMessage names the AD and offers a next step',
   /AD-2/.test(oc._emptyScopeMessage('AD-2'))
   && /refresh/i.test(oc._emptyScopeMessage('AD-2')));
// An empty dropdown has two causes needing opposite fixes, and only the server can
// tell them apart (it holds both shape lists). When it sends a reason, that reason
// wins — telling someone to try another AD when every AD in the tenancy offers the
// same Ampere-only three is how the us-chicago-1 build burned an afternoon.
ok(OCI + ' _emptyScopeMessage prefers the server reason over the AD guess',
   oc._emptyScopeMessage('AD-2', 'No shape offered here can launch this image.')
   === 'No shape offered here can launch this image.');
oc = ociComp({ shapeScopeNotes: { 'AD-2|ocid1.image..x86': 'pick an aarch64 image' } });
ok(OCI + ' shapeScopeNote reads the note for that exact scope',
   oc.shapeScopeNote('AD-2', 'ocid1.image..x86') === 'pick an aarch64 image'
   && oc.shapeScopeNote('AD-3', 'ocid1.image..x86') === '');

// The region hint annotates the picker, so it has to read the same list. Sourced
// from networkOpts.shapes it would claim the free micro is missing while the
// dropdown right above it offers one, or vice versa.
oc = ociComp({
  networkOpts: { shapes: [MICRO, FLEXA1], free_tier: { amd_shape: MICRO.shape } },
  ociPackerForm: { shape: '', availability_domain: 'AD-3', base_image_ocid: '' },
});
oc.shapeScopes[oc._shapeScopeKey('AD-3', '')] = [FLEXA1];   // Ampere-only AD
ok(OCI + ' packerFreeMicroMissing() reads the scoped list, not the region-wide one',
   oc.packerFreeMicroMissing() === true);
oc.shapeScopes[oc._shapeScopeKey('AD-3', '')] = [MICRO, FLEXA1];
ok(OCI + ' packerFreeMicroMissing() is quiet when the scope does offer the micro',
   oc.packerFreeMicroMissing() === false);

// The handlers await their refetch, so — unlike the Azure block above, which
// asserts only what happens before the first await — the exit has to wait for them.
async function ociPlacementChecks() {
  // The actual regression: changing the AD refetched NOTHING. Both forms have to
  // ask for the newly selected AD (and their image), or the list stays AD-1's.
  for (const [fn, key, seed] of [
        ['onDeployPlacementChange', 'deployForm', { selectedImage: { ocid: 'ocid1.image.a' } }],
        ['onPackerPlacementChange', 'ociPackerForm', {}]]) {
    const asked = [];
    const c = ociComp(Object.assign({
      networkOpts: { shapes: [MICRO, FLEXA1], free_tier: {} },
      loadShapeScope(ad, img) { asked.push([ad, img]); },
    }, seed));
    c[key].shape = 'VM.Standard.A1.Flex';
    c[key].availability_domain = 'Uocm:PHX-AD-2';
    if (key === 'ociPackerForm') c[key].base_image_ocid = 'ocid1.image.a';
    await c[fn]();
    ok(OCI + ' ' + fn + '() refetches shapes for the newly selected AD',
       eq(asked, [['Uocm:PHX-AD-2', 'ocid1.image.a']]));
  }

  // A shape swapped out from under the operator changes the free-tier envelope, so
  // a prior acknowledgment cannot carry — the same rule the Count field and the
  // bulk modal's shape select already follow.
  const c = ociComp({
    networkOpts: { shapes: [MICRO, FLEXA1], free_tier: {} },
    selectedImage: { ocid: 'ocid1.image.a' },
    loadShapeScope(ad, img) {
      this.shapeScopes[this._shapeScopeKey(ad, img)] = [MICRO];   // A1 absent in AD-3
    },
  });
  Object.assign(c.deployForm, { shape: 'VM.Standard.A1.Flex', ocpus: 4, memory_gb: 24,
                                instance_name: 'web', workgroup: 'weaverlab', count: 1,
                                availability_domain: 'Uocm:PHX-AD-3',
                                acknowledge_charges: true });
  await c.onDeployPlacementChange();
  ok(OCI + ' onDeployPlacementChange() drops a shape the new AD does not offer',
     c.deployForm.shape === '');
  ok(OCI + ' onDeployPlacementChange() re-arms the free-tier acknowledgment',
     c.deployForm.acknowledge_charges === false);
  ok(OCI + ' onDeployPlacementChange() says why the shape was cleared',
     /AD-3/.test(c.deployShapeNotice()));
  // onShapeChange() ran for the cleared value: OCI rejects a shape_config on a fixed
  // shape, so the flex sizing left over from A1.Flex has to go.
  ok(OCI + ' clearing the shape clears the stale flex sizing',
     c.deployForm.ocpus === null && c.deployForm.memory_gb === null);
  // The form must not be submittable in the cleared state — otherwise clearing is
  // strictly worse than the stale value it replaced.
  ok(OCI + ' deployReady() is false while the shape is cleared', c.deployReady() === false);
  c.deployForm.shape = MICRO.shape;
  ok(OCI + ' deployReady() passes once a shape from the narrowed list is picked',
     c.deployReady() === true);

  // An AD that lists no shapes at all (bad AD, or a failed ListShapes) reports that
  // rather than silently showing the first AD's list.
  const e = ociComp({
    networkOpts: { shapes: [MICRO, FLEXA1], free_tier: {} },
    selectedImage: { ocid: 'ocid1.image.arm' },
    loadShapeScope(ad, img) { this.shapeScopes[this._shapeScopeKey(ad, img)] = []; },
  });
  e.deployForm.availability_domain = 'Uocm:PHX-AD-2';
  await e.onDeployPlacementChange();
  ok(OCI + ' an AD that lists no shapes offers nothing and says so',
     e.deployShapes().length === 0 && /AD-2/.test(e.deployShapeNotice()));
}

// ── jobs/detail.html — a discovery scan's result panel ────────────────────────
// A scan that finds nothing is the normal outcome of a misconfigured one, and for a
// while the page said nothing at all about it: green badge, empty log pane, no result.
// These helpers ARE the explanation, so each branch is worth pinning.
{
  const JD = 'jobs/detail.html';
  // Several of these call each other (streamLabel → isTerminal), so compose the
  // extracted methods into one object rather than building each in isolation.
  const jobDetail = (state, ...names) =>
    Object.assign({}, ...names.map(n => build(JD, n, {})), state);

  const label = (status, wsConnected) =>
    jobDetail({job: {status}, wsConnected}, 'streamLabel', 'isTerminal').streamLabel();
  ok(JD + ' streamLabel() says Connected while streaming', label('running', true) === 'Connected');
  // The screenshot symptom: a finished job's pane read "Disconnected" over output that
  // had already been replayed in full.
  ok(JD + ' streamLabel() reports a finished job as complete, not disconnected',
     label('completed', false) === 'Output complete');
  ok(JD + ' streamLabel() still says Disconnected on a live job that dropped',
     label('running', false) === 'Disconnected');

  const reasons = (scan) => jobDetail({scan}, 'emptyReasons').emptyReasons();
  const joined = (scan) => reasons(scan).join(' | ');

  // The case the user actually hit: policy refused everything, so nothing was probed.
  ok(JD + ' emptyReasons() names policy when it refused every target',
     /policy\.yaml refused every host and port/.test(joined({refused: 384, scanned: 0})));
  ok(JD + ' emptyReasons() says policy cannot be widened from the dashboard',
     /no dashboard setting can widen it/.test(joined({refused: 384, scanned: 0})));
  // Probed plenty and found nothing — a different answer, and a different next step.
  ok(JD + ' emptyReasons() points at ports when probes ran but found nothing',
     /Check the ports/.test(joined({refused: 0, scanned: 384, hosts: 128})));
  ok(JD + ' emptyReasons() does not blame policy when policy refused nothing',
     !/policy\.yaml refused every/.test(joined({refused: 0, scanned: 384, hosts: 128})));
  // No scope at all: neither a CIDR from the operator nor a range from policy.
  ok(JD + ' emptyReasons() says so when nothing was in scope',
     /No hosts were in scope/.test(joined({hosts: 0, scanned: 0, refused: 0})));
  ok(JD + ' emptyReasons() flags audit mode first — it probes nothing by design',
     /audit mode/.test(reasons({audit_mode: true, scanned: 0})[0]));
  // The kubeconfig bullet is gone with the kubeconfig path itself: discovery looks
  // for hypervisor management endpoints now, and nothing is mounted into the agent.
  ok(JD + ' emptyReasons() no longer mentions a kubeconfig',
     !/kubeconfig/.test(joined({scanned: 384, hosts: 128})));
  // It names the ports an operator can actually check, per product.
  ok(JD + ' emptyReasons() names the hypervisor ports when probes found nothing',
     /8006/.test(joined({refused: 0, scanned: 384, hosts: 128})) &&
     /9440/.test(joined({refused: 0, scanned: 384, hosts: 128})));
  ok(JD + ' emptyReasons() survives a result with no counters at all',
     reasons(undefined).length > 0 && reasons({}).length > 0);

  const summary = (scan) => jobDetail({scan}, 'scanSummary').scanSummary();
  ok(JD + ' scanSummary() reports both probes and hosts',
     /probed 384 endpoint\(s\) across 128 host\(s\)/.test(summary({scanned: 384, hosts: 128})));
  ok(JD + ' scanSummary() surfaces the refused count',
     /12 refused by the agent's policy/.test(summary({scanned: 4, hosts: 2, refused: 12})));
  ok(JD + ' scanSummary() stays quiet about zero refusals',
     !/refused/.test(summary({scanned: 4, hosts: 2, refused: 0})));
  ok(JD + ' scanSummary() reads as zeros on a missing result',
     /probed 0 endpoint\(s\) across 0 host\(s\)/.test(summary(undefined)));

  // Findings now hand off to the Connections form, not the k8s/database register
  // forms — a hypervisor needs a credential, which is exactly what a probe lacks.
  const href = (f) => jobDetail({}, 'connectHref').connectHref(f);
  const pve = href({product: 'proxmox', host: '10.20.0.5', port: 8006,
                    suggested_name: 'pve-10-20-0-5'});
  ok(JD + ' connectHref() sends a finding to the connections form',
     pve.startsWith('/connections?') && /add=1/.test(pve));
  ok(JD + ' connectHref() carries the host, port and suggested name',
     /kind=proxmox/.test(pve) && /host=10.20.0.5/.test(pve) &&
     /port=8006/.test(pve) && /name=pve-10-20-0-5/.test(pve));
  // A probe reports a PRODUCT; the form takes a connection KIND. ESXi and vCenter are
  // both vsphere connections, and WinRM is the Hyper-V case. Passing the product
  // straight through would leave the dropdown on a value the API refuses, and the
  // form ignores an unrecognised kind — so the prefill would silently vanish.
  ok(JD + ' connectHref() maps esxi onto the vsphere connection kind',
     /kind=vsphere/.test(href({product: 'esxi', host: '10.0.0.6', port: 443})));
  ok(JD + ' connectHref() maps winrm onto the hyperv connection kind',
     /kind=hyperv/.test(href({product: 'winrm', host: '10.0.0.7', port: 5985})));
  ok(JD + ' connectHref() omits fields a probe could not learn',
     !/name=/.test(href({product: 'nutanix', host: '10.0.0.2', port: 9440})));
}

// ── the register forms' end of that hand-off ──────────────────────────────────
// A Register link that lands on an empty form is a link that wasted the finding.
{
  const withQuery = (search, file, fn, state, ...names) => {
    global.window = {location: {search}};
    const c = Object.assign({}, ...names.map(n => build(file, n, {})), state);
    c[fn]();
    return c;
  };

  const k = withQuery('?register=1&name=k8s-10-20-0-5&api_server=https://10.20.0.5:6443',
                      'k8s/index.html', 'openFromQuery',
                      {}, 'openFromQuery', 'openRegister', 'defaultWorkgroup');
  ok('k8s/index.html ?register= opens the form with the finding prefilled',
     k.showRegister === true && k.form.name === 'k8s-10-20-0-5' &&
     k.discoveredApiServer === 'https://10.20.0.5:6443');
  // The one field the hand-off must NOT prefill: the agent never had a kubeconfig,
  // because a discovery probe never authenticates to anything.
  ok('k8s/index.html the prefill leaves the kubeconfig empty', k.form.kubeconfig === '');

  const plain = withQuery('', 'k8s/index.html', 'openFromQuery',
                          {showRegister: false}, 'openFromQuery', 'openRegister', 'defaultWorkgroup');
  ok('k8s/index.html a normal page load opens nothing', plain.showRegister === false);

  const d = withQuery('?register=1&engine=mariadb&host=10.20.0.9&port=3306',
                      'databases/index.html', 'openFromQuery',
                      {loadRegAccounts() { this._lookedUp = true; }},
                      'openFromQuery', 'openRegister', 'defaultWorkgroup');
  // mariadb is probed under its own name but has no option in the select; registering
  // it as mysql is correct, and leaving 'mariadb' selected would be a value the API
  // rejects on submit.
  ok('databases/index.html a mariadb finding registers as mysql', d.reg.engine === 'mysql');
  ok('databases/index.html the host and port arrive prefilled',
     d.reg.host === '10.20.0.9' && d.reg.port === 3306);
  ok('databases/index.html prefilling the host looks up its managed accounts',
     d._lookedUp === true);

  const junk = withQuery('?register=1&engine=notarealengine&port=notanumber',
                         'databases/index.html', 'openFromQuery',
                         {loadRegAccounts() {}}, 'openFromQuery', 'openRegister', 'defaultWorkgroup');
  ok('databases/index.html an unknown engine is ignored, not selected',
     junk.reg.engine === 'postgres' && junk.reg.port === null);

  delete global.window;
}

// --- agents/_agents.html: the install-command shell toggle ---
// The Agents panel is a TAB partial now (the hub is agents/index.html, which also carries
// the Connections tab), and its Alpine factory lives in the partial beside its markup.
// The agent image is Linux only, but it runs fine on a Windows host under Docker Desktop,
// so the enrolment modal emits the same container for two shells and a toggle picks one.
// The invariant worth pinning is that Copy copies what the operator is looking at: two
// <pre> blocks behind x-show with their own copy() calls is how that silently comes apart.
const AG = 'agents/_agents.html';
const mkEnrol = (shell, over) => {
  const o = {};
  for (const m of ['isPowershell', 'runCmd', 'codeFileCmd'])
    Object.assign(o, eval('({' + extract(AG, m) + '})'));
  o.shell = shell;
  o.enrol = Object.assign({docker_run: 'SH', docker_run_code_file: 'SHFILE',
                           docker_run_powershell: 'PS',
                           docker_run_code_file_powershell: 'PSFILE'}, over || {});
  return o;
};

ok(AG + ' the toggle selects the PowerShell command', mkEnrol('powershell').runCmd() === 'PS');
ok(AG + ' the toggle selects the POSIX command', mkEnrol('bash').runCmd() === 'SH');
ok(AG + ' the code-file block follows the same toggle',
   mkEnrol('powershell').codeFileCmd() === 'PSFILE' &&
   mkEnrol('bash').codeFileCmd() === 'SHFILE');
// An API older than this page sends no PowerShell keys. Falling back to the POSIX form
// beats rendering an empty black box: a command for the wrong shell is at least visibly a
// command, and the toggle defaults to PowerShell on a Windows browser.
ok(AG + ' falls back to the POSIX form when the API sent no PowerShell command',
   mkEnrol('powershell', {docker_run_powershell: ''}).runCmd() === 'SH');
ok(AG + ' the Windows-only prose is hidden when there is no PowerShell command',
   mkEnrol('powershell', {docker_run_powershell: ''}).isPowershell() === false);

const shellFor = extractFn(AG, 'detectShell');
ok(AG + ' userAgentData Windows opens on PowerShell',
   shellFor({userAgentData: {platform: 'Windows'}}) === 'powershell');
ok(AG + ' userAgentData macOS opens on the POSIX form',
   shellFor({userAgentData: {platform: 'macOS'}}) === 'bash');
ok(AG + ' falls back to navigator.platform where userAgentData is absent',
   shellFor({platform: 'Win32'}) === 'powershell');
ok(AG + ' falls back to the user agent string last',
   shellFor({userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)'}) === 'powershell');
ok(AG + ' an unreadable navigator opens on the POSIX form', shellFor({}) === 'bash');

// --- agents/_agents.html: the SPIRE recommendation banner ---
// Which agents the banner names, and whether it tells one to update its image first.
// versionAtLeast must compare NUMERICALLY: as strings '2.10.0' < '2.6.0', which would tell
// an operator on a newer image to downgrade-proof an image that is already current.
const spire = (agents, dismissed) => {
  const o = {};
  for (const m of ['versionAtLeast', 'spireCandidates', 'loadSpireDismissed', 'dismissSpire'])
    Object.assign(o, eval('({' + extract(AG, m) + '})'));
  o.agents = agents;
  o.spireDismissed = dismissed || {};
  return o;
};
{
  const v = spire([]);
  ok(AG + ' 2.5.2 is older than 2.6.0', v.versionAtLeast('2.5.2', '2.6.0') === false);
  ok(AG + ' 2.6.0 is new enough', v.versionAtLeast('2.6.0', '2.6.0') === true);
  ok(AG + ' 2.10.0 is new enough (numeric, not string, comparison)',
     v.versionAtLeast('2.10.0', '2.6.0') === true);
  ok(AG + ' 3.0 is new enough', v.versionAtLeast('3.0', '2.6.0') === true);
  ok(AG + ' an agent reporting no version is not', v.versionAtLeast('', '2.6.0') === false);

  const agents = [
    {id: 'a', status: 'online', auth_mode: 'ed25519'},
    {id: 'b', status: 'online', auth_mode: 'spiffe'},
    {id: 'c', status: 'revoked', auth_mode: 'ed25519'},
    {id: 'd', status: 'offline', auth_mode: 'ed25519'},
  ];
  const ids = s => s.spireCandidates().map(a => a.id).join(',');
  ok(AG + ' the banner names active Ed25519 agents only', ids(spire(agents)) === 'a,d');
  ok(AG + ' a dismissed agent leaves the banner', ids(spire(agents, {a: true})) === 'd');

  // Storage that throws — a private window, blocked site data — must not break the page.
  const realWindow = global.window;
  global.window = {localStorage: {getItem() { throw new Error('denied'); },
                                  setItem() { throw new Error('denied'); }}};
  const t = spire(agents);
  let threw = false;
  try { ok(AG + ' unreadable storage reads as nothing dismissed',
           JSON.stringify(t.loadSpireDismissed()) === '{}');
        t.dismissSpire('a'); } catch (e) { threw = true; }
  ok(AG + ' unwritable storage still dismisses for this page view',
     !threw && ids(t) === 'd');
  global.window = realWindow;
}

// ── Bulk power: the eligibility arithmetic ────────────────────────────────────
//
// `bulkPowerPlan` decides what a toolbar button will actually do, and the number it
// produces goes straight into the confirm dialog — so it is the last thing between an
// operator and a power cut on machines they did not mean to include. Pure, so it is
// testable here rather than only in a browser.
const APPJS = '../static/js/app.js';

// The mixin's own list, read out of the source rather than restated, so a page that
// gains a guest-gated op cannot leave these tests asserting the old set.
const GUEST_OPS = (() => {
  const src = fs.readFileSync(T + APPJS, 'utf8');
  const m = /bulkGuestOps:\s*\[([^\]]*)\]/.exec(src);
  if (!m) throw new Error('window.bulkPowerState no longer declares bulkGuestOps');
  return m[1].split(',').map(v => v.trim().replace(/^['"]|['"]$/g, '')).filter(Boolean);
})();

// The methods under test plus the seams a page supplies. A row's `state` here is what
// `_bulkPowerState` returns: 'on' | 'off' | 'other' | null, where 'other' is a Hyper-V
// Saved or an XCP-ng Suspended/Paused VM and null means the page does not know.
function planner(rows, selected, extra) {
  return Object.assign(
    eval('({' + extract(APPJS, 'bulkPowerPlan') + ','
             + extract(APPJS, 'bulkPowerEligible') + ','
             + extract(APPJS, 'bulkPowerConfirm') + ','
             + extract(APPJS, 'bulkOpAllowed') + '})'),
    {
      bulkGuestOps: GUEST_OPS,
      selectedVmIds: selected,
      _bulkPowerRows: () => rows,
      _vmKey: (vm) => String(vm.id),
      _bulkPowerTarget: (vm) => ({ id: vm.id, name: vm.name }),
      _bulkPowerState: (vm) => (vm.state === undefined ? null : vm.state),
    },
    extra || {});
}

const VMS = [
  { id: '1', name: 'dc01', state: 'on' },
  { id: '2', name: 'sql01', state: 'on' },
  { id: '3', name: 'web01', state: 'off' },
  { id: '4', name: 'app01', state: 'off' },
];
const ALL = ['1', '2', '3', '4'];

// A Hyper-V Saved VM, an XCP-ng Suspended one, a Nutanix PAUSED one. Neither on nor
// off: the row offers Start (which resumes) AND Force Off (there is still power to
// cut), and the toolbar has to agree with the row.
const SAVED = [{ id: '5', name: 'saved01', state: 'other' }];

ok('bulkPowerPlan: Start targets only the VMs that are not running',
   (() => { const p = planner(VMS, ALL).bulkPowerPlan('start');
            return p.targets.length === 2 && p.skipped === 2 && p.total === 4
                   && p.targets.map(t => t.name).join() === 'web01,app01'; })());

ok('bulkPowerPlan: Force Off targets only the VMs that are running',
   (() => { const p = planner(VMS, ALL).bulkPowerPlan('stop');
            return p.targets.map(t => t.name).join() === 'dc01,sql01'
                   && p.skipped === 2; })());

ok('bulkPowerPlan: Start over an all-running selection plans nothing',
   (() => { const p = planner(VMS.slice(0, 2), ['1', '2']).bulkPowerPlan('start');
            return p.targets.length === 0 && p.skipped === 2 && p.total === 2; })());

// The rule that stops a silent refusal. A row synced by an agent may carry no power
// state at all, and skipping it would mean the operator selected a machine and nothing
// happened to it, with nothing said. A job that should not have run fails out loud
// instead. Same reasoning as guestToolsMaybeReady: unknown is not absent.
ok('bulkPowerPlan: a VM with an UNKNOWN power state is planned, never skipped',
   (() => { const rows = [{ id: '9', name: 'mystery' }];   // state: undefined
            return ['start', 'stop', 'shutdown', 'restart'].every(op => {
              const p = planner(rows, ['9']).bulkPowerPlan(op);
              return p.targets.length === 1 && p.skipped === 0;
            }); })());

// The defect this seam shape exists for. With a boolean "is it running", Saved
// collapsed into `off` and bulk Force Off silently skipped precisely the VMs whose own
// row offers it.
ok('bulkPowerPlan: Force Off reaches a SAVED/SUSPENDED VM, as its row button does',
   (() => { const p = planner(SAVED, ['5']).bulkPowerPlan('stop');
            return p.targets.length === 1 && p.skipped === 0; })());

ok('bulkPowerPlan: Start reaches a SAVED/SUSPENDED VM, which is a resume',
   (() => { const p = planner(SAVED, ['5']).bulkPowerPlan('start');
            return p.targets.length === 1 && p.skipped === 0; })());

// The other direction: these ask software inside the guest, and a suspended guest is
// not running to answer. Skipping is right here, and the dialog says how many.
ok('bulkPowerPlan: Shutdown and Restart skip a SAVED/SUSPENDED VM',
   ['shutdown', 'restart'].every(op => {
     const p = planner(SAVED, ['5']).bulkPowerPlan(op);
     return p.targets.length === 0 && p.skipped === 1;
   }));

ok('bulkPowerPlan: Start skips only the VMs that are already on',
   (() => { const rows = VMS.concat(SAVED);
            const p = planner(rows, ALL.concat(['5'])).bulkPowerPlan('start');
            return p.targets.map(t => t.name).join() === 'web01,app01,saved01'
                   && p.skipped === 2; })());

ok('bulkPowerPlan: Force Off skips only the VMs that are already off',
   (() => { const rows = VMS.concat(SAVED);
            const p = planner(rows, ALL.concat(['5'])).bulkPowerPlan('stop');
            return p.targets.map(t => t.name).join() === 'dc01,sql01,saved01'
                   && p.skipped === 2; })());

// Select-all, then narrow the filter: the button must act on what is on screen.
ok('bulkPowerPlan: a selected VM no longer in the filtered rows is not targeted',
   (() => { const p = planner(VMS.slice(0, 2), ALL).bulkPowerPlan('stop');
            return p.targets.length === 2 && p.total === 4; })());

ok('bulkPowerPlan: targets carry the page\'s own payload shape',
   (() => { const p = planner(VMS, ['3']).bulkPowerPlan('start');
            return JSON.stringify(p.targets) === '[{"id":"3","name":"web01"}]'; })());

ok('bulkPowerPlan: the key is compared as a string, so a numeric id still matches',
   (() => { const rows = [{ id: 7, name: 'seven', state: 'off' }];
            return planner(rows, [7]).bulkPowerPlan('start').targets.length === 1; })());

// Hyper-V and vSphere gate their per-row Shutdown on the guest agent; the toolbar has
// to carry the same gate or bulk Shutdown queues graceful stops for guests that cannot
// answer them.
ok('bulkPowerPlan: Shutdown respects the page\'s guest-tools gate',
   (() => { const p = planner(VMS, ALL,
                { guestToolsMaybeReady: (vm) => vm.name !== 'dc01' })
              .bulkPowerPlan('shutdown');
            return p.targets.map(t => t.name).join() === 'sql01'; })());

ok('bulkPowerPlan: Force Off ignores the guest-tools gate — it does not ask the guest',
   (() => { const p = planner(VMS, ALL, { guestToolsMaybeReady: () => false })
              .bulkPowerPlan('stop');
            return p.targets.length === 2; })());

ok('bulkPowerPlan: a page with no guest-tools gate is not gated by one',
   (() => planner(VMS, ALL).bulkPowerPlan('shutdown').targets.length === 2)());

ok('bulkGuestOps covers the graceful ops and only those',
   GUEST_OPS.includes('shutdown') && !GUEST_OPS.includes('stop')
   && !GUEST_OPS.includes('start'));

// `bulkOpAllowed` must tolerate a page with no canOp: templates/nutanix/index.html has
// no agent path and defines none, and an unbound name in an Alpine binding fails
// silently — the button would just always be live.
ok('bulkOpAllowed defaults to true on a page with no canOp',
   planner([], []).bulkOpAllowed('shutdown') === true);

ok('bulkOpAllowed defers to the page canOp when there is one',
   (() => { const o = planner([], [], { canOp: (op) => op === 'start' });
            return o.bulkOpAllowed('start') === true
                   && o.bulkOpAllowed('shutdown') === false; })());

// The dialog is where the count the operator confirms has to match the count that
// happens, so the skipped total is in the sentence rather than only in the toast after.
ok('bulkPowerConfirm: Start does not confirm, matching the per-row button',
   planner([], []).bulkPowerConfirm('start', { targets: [1, 2], skipped: 0, total: 2 })
   === '');

ok('bulkPowerConfirm: Force Off names the count and what it does to the guests',
   (() => { const q = planner([], []).bulkPowerConfirm(
              'stop', { targets: [1, 2, 3], skipped: 0, total: 3 });
            return q.includes('3 VMs') && q.includes('not asked'); })());

ok('bulkPowerConfirm: the skipped VMs are named in the dialog, not just the toast',
   (() => { const q = planner([], []).bulkPowerConfirm(
              'shutdown', { targets: [1], skipped: 3, total: 4 });
            return q.includes('1 VM?') && q.includes('3 of the 4 selected'); })());

ok('bulkPowerConfirm: every destructive op has its own sentence',
   ['shutdown', 'stop', 'restart', 'reset', 'hard_reboot', 'reboot'].every(op =>
     planner([], []).bulkPowerConfirm(op, { targets: [1], skipped: 0, total: 1 })
       .length > 20));

// ── Cloud pages: the _bulkPowerState mappings ─────────────────────────────────
//
// Each cloud reports power state in its own vocabulary, and one of them cannot be
// compared with ===. These extract the real seam out of each page and exercise the
// values the provider actually emits.
const CLOUD_STATE = {
  'aws/index.html': {
    on:    [{state: 'running'}],
    off:   [{state: 'stopped'}],
    other: [{state: 'pending'}, {state: 'stopping'}, {state: 'shutting-down'}],
    // A terminated instance is excluded by the checkbox, so the seam never sees one —
    // but if it did, 'other' is the honest answer rather than a lie in either direction.
    unknown: [{}, {state: ''}],
  },
  'azure/index.html': {
    // Azure's `state` is the display_status of the PowerState/* code. NOT "running".
    on:    [{state: 'VM running'}],
    off:   [{state: 'VM deallocated'}],
    // "VM stopped" is a portal-side power-off that was never deallocated: not running,
    // and STILL BILLING for compute. It must be 'other' so Suspend still reaches it —
    // mapping it to 'off' would skip exactly the VMs costing money for nothing.
    other: [{state: 'VM stopped'}, {state: 'VM starting'}, {state: 'VM deallocating'}],
    // "Unknown" is what the projection emits when instance_view throws. An absence of
    // knowledge, not a state.
    unknown: [{}, {state: ''}, {state: 'Unknown'}],
  },
  'gcp/index.html': {
    on:    [{status: 'RUNNING'}],
    off:   [{status: 'TERMINATED'}],
    other: [{status: 'STAGING'}, {status: 'STOPPING'}, {status: 'SUSPENDED'}],
    unknown: [{}, {status: ''}],
  },
  'oci/index.html': {
    on:    [{lifecycle_state: 'RUNNING'}],
    off:   [{lifecycle_state: 'STOPPED'}],
    other: [{lifecycle_state: 'PROVISIONING'}, {lifecycle_state: 'STARTING'}],
    unknown: [{}, {lifecycle_state: ''}],
  },
};

for (const [page, cases] of Object.entries(CLOUD_STATE)) {
  const seam = build(page, '_bulkPowerState', {});
  for (const [expected, rows] of Object.entries(cases)) {
    const want = expected === 'unknown' ? null : expected;
    for (const row of rows) {
      const got = seam._bulkPowerState(row);
      ok(`${page} _bulkPowerState(${JSON.stringify(row)}) -> ${want}`, got === want);
    }
  }
}

// The one that would silently break the Azure page: `===` against a value that is
// never bare. If someone "tidies" the substring match away, every Azure row becomes
// unknown — eligible for everything, skipping nothing, and the operator loses the
// already-running/already-stopped filtering entirely.
ok('azure _bulkPowerState does not compare state with ===',
   !/vm\.state\s*===\s*'running'/.test(
     require('fs').readFileSync(T + 'azure/index.html', 'utf8')));

// Eligibility over the cloud states, through the shared mixin, using each page's own
// seam. Suspend must reach an Azure "VM stopped"; Start must not be offered for a VM
// that is already on.
(() => {
  const azure = build('azure/index.html', '_bulkPowerState', {});
  const elig = Object.assign(
    eval('({' + extract(APPJS, 'bulkPowerEligible') + '})'),
    { bulkGuestOps: GUEST_OPS, _bulkPowerState: azure._bulkPowerState });
  ok('azure: Suspend reaches a portal-stopped (still billing) VM',
     elig.bulkPowerEligible({state: 'VM stopped'}, 'stop') === true);
  ok('azure: Suspend skips an already-deallocated VM',
     elig.bulkPowerEligible({state: 'VM deallocated'}, 'stop') === false);
  ok('azure: Start skips an already-running VM',
     elig.bulkPowerEligible({state: 'VM running'}, 'start') === false);
  ok('azure: Start reaches a deallocated VM',
     elig.bulkPowerEligible({state: 'VM deallocated'}, 'start') === true);
  ok('azure: an Unknown state is eligible for both, never skipped',
     elig.bulkPowerEligible({state: 'Unknown'}, 'start') === true
     && elig.bulkPowerEligible({state: 'Unknown'}, 'stop') === true);
})();

// The warn seam: prose on stop, silence on start, and never a refusal.
for (const page of ['aws/index.html', 'azure/index.html', 'gcp/index.html',
                    'oci/index.html']) {
  const w = build(page, '_bulkPowerWarn', {});
  ok(`${page} _bulkPowerWarn warns on stop when the row carries a reason`,
     w._bulkPowerWarn({suspend_warning: 'wired at a public address'}, 'stop')
       === 'wired at a public address');
  ok(`${page} _bulkPowerWarn is silent on start`,
     w._bulkPowerWarn({suspend_warning: 'wired at a public address'}, 'start') === '');
  ok(`${page} _bulkPowerWarn is silent when the row carries no reason`,
     w._bulkPowerWarn({}, 'stop') === '');
}

// ── Bulk power: pressing the button, on a page that spreads ONE mixin ────────
//
// Everything above pulls a single pure method out of the mixin, and that is precisely
// how the mixin shipped with a dead toolbar. `submitBulkPower` is what the button is
// bound to, and its first line called `this.bulkPowerScheduleReady()` — a method of
// `scheduleState()`, a DIFFERENT mixin. The four cloud pages spread both and worked;
// the six on-premises pages spread only `bulkPowerState()`, so there the handler threw
// "not a function" before doing anything at all, and Alpine swallows a handler's
// exception: Start and Force Off produced no dialog, no toast and no request, in a
// released build, on every hypervisor page at once.
//
// So this builds the object an ON-PREM page actually has — window.bulkPowerState()
// plus the seams that page defines, and nothing else — and presses the buttons. Any
// future reach into another mixin fails here rather than in someone's browser.
function onPremToolbar(extra) {
  const log = { posted: [], asked: [], said: [], landed: [] };
  return Object.assign(
    extractWindowAssigned('../static/js/app.js', 'bulkPowerState')(),
    {
      bulkPowerUrl: '/api/vms/power/bulk',
      selectedVmIds: ['3', '4'],
      selectAll: true,
      _bulkPowerRows: () => VMS,
      _vmKey: (vm) => String(vm.id),
      _bulkPowerTarget: (vm) => ({ vm_id: vm.id, name: vm.name }),
      _bulkPowerState: (vm) => (vm.state === undefined ? null : vm.state),
      showToast: (m, t) => log.said.push([m, t]),
      log,
    },
    extra || {});
}

async function bulkPowerClickChecks() {
  const BP = 'submitBulkPower:';
  const arm = (o, opts) => {
    opts = opts || {};
    global.confirm = (q) => { o.log.asked.push(q); return opts.agree !== false; };
    global.API = { post: async (url, body) => {
      o.log.posted.push([url, body]);
      if (opts.boom) throw new Error('503: the agent is offline');
      return Object.assign({ count: body.targets.length, batch_id: 'b-1' },
                           opts.resp || {});
    } };
    // A `global.window` of our own: an earlier block deletes the shared one when it
    // finishes with its fake location, and this runs after it.
    global.window = global.window || {};
    global.window.afterDeploy = (resp, arg) => { o.log.landed.push([resp, arg]);
                                                 return !!resp.batch_id; };
    return o;
  };

  // The regression itself: one mixin, and the request still leaves the page.
  let o = arm(onPremToolbar());
  await o.submitBulkPower('start');
  ok(BP + ' an on-prem page spreading only bulkPowerState() posts the batch',
     o.log.posted.length === 1 && o.log.posted[0][0] === '/api/vms/power/bulk'
     && o.log.posted[0][1].op === 'start'
     && o.log.posted[0][1].targets.map(t => t.name).join() === 'web01,app01');
  ok(BP + ' Start asks nothing first, matching the per-row button',
     o.log.asked.length === 0);
  ok(BP + ' the batch is landed on, and the selection and the button released',
     o.log.landed.length === 1 && o.selectedVmIds.length === 0
     && o.selectAll === false && o.bulkPowerBusy === false && o.bulkPowerOp === '');

  // Unbooked, which is every on-prem page: the three scheduling fields go out empty,
  // which `job_service.resolve()` reads as "run now" — the behaviour these pages had
  // before scheduling existed. A blank run_at must never mean a booking.
  ok(BP + ' an unbooked toolbar sends the scheduling fields empty',
     o.log.posted[0][1].run_at === '' && o.log.posted[0][1].change_window_id === '');

  // Force Off confirms first, and a dismissed dialog sends nothing.
  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'] }), { agree: false });
  await o.submitBulkPower('stop');
  ok(BP + ' Force Off confirms, and a declined dialog posts nothing',
     o.log.asked.length === 1 && /not asked/.test(o.log.asked[0])
     && o.log.posted.length === 0 && o.bulkPowerBusy === false);

  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'] }));
  await o.submitBulkPower('stop');
  ok(BP + ' Force Off posts the running VMs once confirmed',
     o.log.posted.length === 1
     && o.log.posted[0][1].targets.map(t => t.name).join() === 'dc01,sql01');

  // A selection this op cannot touch is a toast, not a request and not a dialog: the
  // 400 the server would answer with talks about the op, not about the VMs.
  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'] }));
  await o.submitBulkPower('start');
  ok(BP + ' an all-running selection sent Start is refused locally, with a reason',
     o.log.posted.length === 0 && o.log.asked.length === 0
     && /None of the 2/.test(o.log.said[0][0]) && o.log.said[0][1] === 'error');

  // A booked batch: the toolbar's OWN picker state, and the confirm has to say so —
  // the last chance to notice the tick is still on.
  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'], bulkPowerScheduled: true,
                          bulkPowerRunAt: '2026-10-01T02:00',
                          bulkPowerTimezone: 'Europe/London' }));
  await o.submitBulkPower('stop');
  ok(BP + ' a booked batch says so in the dialog and carries the time',
     /SCHEDULED for 2026-10-01 02:00 \(Europe\/London\)/.test(o.log.asked[0])
     && o.log.posted[0][1].run_at === '2026-10-01T02:00'
     && o.log.posted[0][1].run_timezone === 'Europe/London');

  // The other arm of the same control: a named change window, which carries a
  // DEADLINE the bare timestamp does not. The toolbar sent a hard-coded '' for this
  // until the on-premises agent path was wired, so every cloud bulk-power route had
  // been resolving a change_window_id that no page could produce.
  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'], bulkPowerScheduled: true,
                          bulkPowerWindowId: 'cw-7',
                          bulkPowerWindows: [{ id: 'cw-7', name: 'Weekend Patching' }] }));
  await o.submitBulkPower('stop');
  ok(BP + ' a window-booked batch names the window and sends its id',
     /SCHEDULED for the next "Weekend Patching" window/.test(o.log.asked[0])
     && o.log.posted[0][1].change_window_id === 'cw-7'
     && o.log.posted[0][1].run_at === '');

  // Mutually exclusive, and the window wins: change_window_service.resolve refuses
  // both together, and a 400 after fifty VMs were selected is a bad way to learn it.
  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'], bulkPowerScheduled: true,
                          bulkPowerRunAt: '2026-10-01T02:00',
                          bulkPowerWindowId: 'cw-7',
                          bulkPowerWindows: [{ id: 'cw-7', name: 'Weekend Patching' }] }));
  await o.submitBulkPower('stop');
  ok(BP + ' a time and a window together send only the window',
     o.log.posted[0][1].change_window_id === 'cw-7'
     && o.log.posted[0][1].run_at === ''
     && o.log.posted[0][1].run_timezone === '');

  // A window whose name has not loaded still books — the confirm degrades, the
  // request does not. The select is populated by its own fetch, which can fail.
  o = arm(onPremToolbar({ selectedVmIds: ['1', '2'], bulkPowerScheduled: true,
                          bulkPowerWindowId: 'cw-9', bulkPowerWindows: [] }));
  await o.submitBulkPower('stop');
  ok(BP + ' an unnamed window still books, with a generic dialog',
     /SCHEDULED for the next "change window" window/.test(o.log.asked[0])
     && o.log.posted[0][1].change_window_id === 'cw-9');

  // Ticked with neither a time nor a window is the one refusal the picker owes the
  // operator: leaving both blank would run the whole batch NOW, which is the opposite
  // of what was asked.
  o = arm(onPremToolbar({ bulkPowerScheduled: true }));
  await o.submitBulkPower('start');
  ok(BP + ' Schedule ticked with neither a time nor a window refuses to run now',
     o.log.posted.length === 0 && /Pick a time or a change window/.test(o.log.said[0][0]));

  // The mixin must not reach into scheduleState(): six on-premises pages spread only
  // bulkPowerState(), and an unbound call there left Start and Force Off dead on all
  // of them. The fixture above supplies no sibling mixin, so a reintroduced
  // dependency shows up as a throw rather than as a silent no-op.
  o = arm(onPremToolbar({ bulkPowerScheduled: true, bulkPowerWindowId: 'cw-7',
                          bulkPowerWindows: [{ id: 'cw-7', name: 'W' }] }));
  ok(BP + ' the mixin owns its window list rather than borrowing one',
     Array.isArray(o.bulkPowerWindows)
     && typeof o.loadBulkPowerWindows === 'function'
     && typeof o.changeWindows === 'undefined'
     && typeof o.loadChangeWindows === 'undefined');

  // A failed request must release the button, or the toolbar is dead until a reload.
  o = arm(onPremToolbar(), { boom: true });
  await o.submitBulkPower('start');
  ok(BP + ' a failed post is reported and the button released',
     /agent is offline/.test(o.log.said[0][0]) && o.log.said[0][1] === 'error'
     && o.bulkPowerBusy === false && o.bulkPowerOp === '');

  // No batch id is not silence: the jobs exist and the operator has to be told where.
  o = arm(onPremToolbar(), { resp: { batch_id: '' } });
  await o.submitBulkPower('start');
  ok(BP + ' a response with no batch id says so instead of going quiet',
     /no batch id/.test(o.log.said[o.log.said.length - 1][0]));

  delete global.API;
  delete global.confirm;
}

// ── Workload Lab → Agent ────────────────────────────────────────────────────
// The tab renders a non-human principal, and three of its helpers decide things the
// markup cannot restate: whether a state is a FAULT, whether a link is a CAPABILITY, and
// whether a request slot is occupied. Each is a distinction the feature's own docs call
// its headline failure mode when it collapses, so each is exercised rather than read.
const WLA = 'workload_lab/_agent.html';
const mkAgent = (over) => {
  const o = {};
  for (const m of ['tokenLabel', 'tokenClass', 'episodeOpen', 'spendable', 'linkKind',
                   'episodeMechanism', 'credentialLabel', 'selectedLab', 'labChanged',
                   'hostsForCloud', 'canMint', 'mintReady', 'mechanisms', 'choices',
                   'blankLinkForm', 'mechanismChanged', 'linkReady'])
    Object.assign(o, eval('({' + extract(WLA, m) + '})'));
  return Object.assign(o, {
    readOnly: false,
    form: {name: '', spire_lab_id: '', cloud: '', host_ref: '', pat_user_id: ''},
    linkForm: {mechanism: '', credential_id: '', account_name: '', bundle_title: '',
               expect_cn: ''},
    options: {labs: [], users: [], hosts: {},
              spendable: ['kubernetes', 'certificates'],
              episode_mechanisms: ['kubernetes'],
              credentials: {cloud: [], kubernetes: [], certificates: []}},
  }, over || {});
};

const _soon = new Date(Date.now() + 3600e3).toISOString();
const _gone = new Date(Date.now() - 3600e3).toISOString();

// AN EXPIRED TOKEN IS THE MECHANISM WORKING, exactly as an expired lease is on the Cloud
// tab — so it renders grey. Red would say the agent is broken when it is behaving.
ok(WLA + ' a live token reads live',
   mkAgent().tokenLabel({pat_expires_at: _soon}) === 'token live');
ok(WLA + ' an expired token is not a fault',
   mkAgent().tokenClass({pat_expires_at: _gone}) === 'bg-gray-100 text-gray-600');
ok(WLA + ' a revoked token outranks its expiry',
   mkAgent().tokenLabel({pat_expires_at: _soon, pat_revoked_at: _gone})
     === 'token revoked');

// A LINK IS NOT ALWAYS A CAPABILITY. `cloud` records accountability and confers nothing;
// reading the two alike is what makes a governance record look like a grant.
ok(WLA + ' kubernetes is spendable',
   mkAgent().spendable({linked_mechanism: 'kubernetes'}) === true);
ok(WLA + ' a cloud link confers nothing spendable',
   mkAgent().spendable({linked_mechanism: 'cloud'}) === false);
ok(WLA + ' an unlinked agent can spend nothing',
   mkAgent().spendable({linked_mechanism: ''}) === false);

// And the tri-state that renders it. A reader whose /options call was refused knows
// NEITHER answer, and both wrong ones are this feature's headline failure modes: a
// governance record reading as a grant, or a real capability reading as bookkeeping.
ok(WLA + ' a kubernetes link renders as a capability',
   mkAgent().linkKind({linked_mechanism: 'kubernetes'}) === 'capability');
ok(WLA + ' a cloud link renders as accountability',
   mkAgent().linkKind({linked_mechanism: 'cloud'}) === 'accountability');
ok(WLA + ' a certificate link renders as a capability too',
   mkAgent().linkKind({linked_mechanism: 'certificates'}) === 'capability');
ok(WLA + ' with no options loaded the tab claims neither',
   mkAgent({options: {labs: [], users: [], hosts: [], spendable: [], credentials: {}}})
     .linkKind({linked_mechanism: 'kubernetes'}) === '');
ok(WLA + ' an unlinked agent claims neither',
   mkAgent().linkKind({linked_mechanism: ''}) === '');

// The episode slot. A terminal state has given the slot back; anything else has not, and
// opening a second request trips Password Safe's concurrent cap.
ok(WLA + ' an open request occupies the slot',
   mkAgent().episodeOpen({episode_state: 'requested'}) === true);
ok(WLA + ' a released request frees it',
   mkAgent().episodeOpen({episode_state: 'released'}) === false);
ok(WLA + ' no request at all is not an open one',
   mkAgent().episodeOpen({episode_state: ''}) === false);

// SPENDABLE IS NOT THE EPISODE GATE, and confusing the two is what made the
// Request-access button lie. `certificates` is spendable and has NO episode route on
// this dashboard — that episode is one shot on the host — so a button gated on
// spendability posted a certificate link at /k8s-request, which looked it up in the
// TOKEN table, missed, and refused a perfectly valid link with "the linked Kubernetes
// token no longer exists. Unlink and relink." If these two answers ever agree for
// `certificates` again, that refusal is back.
ok(WLA + ' a certificates link IS spendable',
   mkAgent().spendable({linked_mechanism: 'certificates'}) === true);
ok(WLA + ' and it still gets no cluster-access button',
   mkAgent().episodeMechanism({linked_mechanism: 'certificates'}) === '');
ok(WLA + ' a kubernetes link is the one episode this dashboard opens',
   mkAgent().episodeMechanism({linked_mechanism: 'kubernetes'}) === 'kubernetes');
ok(WLA + ' a cloud link gets no episode',
   mkAgent().episodeMechanism({linked_mechanism: 'cloud'}) === '');
ok(WLA + ' an unlinked agent gets no episode',
   mkAgent().episodeMechanism({linked_mechanism: ''}) === '');
// Resolved server-side for the same reason `linkKind` is: a reader whose /options call
// was refused has no basis to offer the button, and could not press it anyway.
ok(WLA + ' with no options loaded no episode is offered',
   mkAgent({options: {episode_mechanisms: [], credentials: {}}})
     .episodeMechanism({linked_mechanism: 'kubernetes'}) === '');

// A credential the other tab no longer lists must not degrade into a bare uuid.
(() => {
  const a = mkAgent({options: {labs: [], users: [], hosts: {}, spendable: [],
                               credentials: {cloud: [{id: 'c1', name: 'ci-deployer'}],
                                             kubernetes: []}}});
  ok(WLA + ' a linked credential shows its name',
     a.credentialLabel({linked_mechanism: 'cloud', linked_credential_id: 'c1'})
       === 'cloud · ci-deployer');
  ok(WLA + ' a vanished credential falls back to the mechanism',
     a.credentialLabel({linked_mechanism: 'cloud', linked_credential_id: 'x'})
       === 'cloud');
})();

// The certificates listing is read from the same place, so an empty `certificates` key —
// which is what /options emitted before it populated one — degrades a linked CA to the
// bare word "certificates" beside a uuid nobody can look up.
(() => {
  const a = mkAgent({options: {credentials: {certificates: [{id: 'ca1',
                                                             name: 'demo-ca'}]}}});
  ok(WLA + ' a linked CA shows its name',
     a.credentialLabel({linked_mechanism: 'certificates', linked_credential_id: 'ca1'})
       === 'certificates · demo-ca');
})();

// A certificate link cannot be made from a picker that does not offer one. The note
// leads with the LIMIT rather than the capability, because this is the mechanism whose
// limit an operator assumes away: revoking it stops nothing.
(() => {
  const a = mkAgent();
  ok(WLA + ' the picker offers all three linkable mechanisms',
     a.mechanisms().map(m => m.key).join(',') === 'cloud,kubernetes,certificates');
  const cert = a.mechanisms().find(m => m.key === 'certificates');
  ok(WLA + ' the certificate note says revoking it does not stop the agent',
     /revoking the certificate does not stop it/i.test(cert.note));
  ok(WLA + ' and that its episode is not run from here',
     /on the host/i.test(cert.note));
  // The picker's keys have to be keys of the credentials map, or choosing a mechanism
  // offers an empty list and the option is inert for no stated reason.
  a.linkForm.mechanism = 'certificates';
  ok(WLA + ' choosing certificates reads the certificates listing',
     Array.isArray(a.choices()));
})();

// A CA IS NOT AN IDENTITY. It carries one managed account per identity and this
// dashboard tracks none of them individually, so the link has to name which one — and
// the route would accept a blank name and return notes promising nothing.
(() => {
  const a = mkAgent();
  ok(WLA + ' nothing picked, nothing to link', a.linkReady() === false);
  Object.assign(a.linkForm, {mechanism: 'kubernetes', credential_id: 'k1'});
  ok(WLA + ' a kubernetes link needs only its credential', a.linkReady() === true);
  Object.assign(a.linkForm, a.blankLinkForm(),
                {mechanism: 'certificates', credential_id: 'ca1'});
  ok(WLA + ' a CA alone does not name an identity', a.linkReady() === false);
  a.linkForm.account_name = 'svc-deploy-pipeline';
  ok(WLA + ' the passphrase half alone is not both halves', a.linkReady() === false);
  a.linkForm.bundle_title = 'cert/demo-ca/svc-deploy-pipeline';
  ok(WLA + ' both halves named, the link can be made', a.linkReady() === true);
  ok(WLA + ' the echoed subject stays optional', !a.linkForm.expect_cn);
})();

// Switching mechanism drops the identity fields with the credential. A name left behind
// from an abandoned certificate choice rides along on a kubernetes link, where the route
// ignores it — then reappears the next time certificates is picked, looking saved.
(() => {
  const a = mkAgent();
  Object.assign(a.linkForm, {
    mechanism: 'certificates', credential_id: 'ca1', account_name: 'svc-deploy-pipeline',
    bundle_title: 'cert/demo-ca/svc-deploy-pipeline', expect_cn: 'svc-deploy-pipeline'});
  a.mechanismChanged('kubernetes');
  ok(WLA + ' switching mechanism clears the credential and the identity fields',
     a.linkForm.mechanism === 'kubernetes' && !a.linkForm.credential_id
     && !a.linkForm.account_name && !a.linkForm.bundle_title && !a.linkForm.expect_cn);
})();

// Choosing a lab moves the cloud and the host with it: the worker attaches to a machine
// that is ALREADY a SPIRE agent node, and a host in another cloud is the mistake.
(() => {
  const a = mkAgent({options: {labs: [{id: 'l1', cloud: 'gcp', vm_name: 'spire-host'}],
                               users: [], spendable: [], credentials: {},
                               hosts: {gcp: [{name: 'spire-host', ip: '10.0.0.5'}],
                                       aws: []}}});
  a.form.spire_lab_id = 'l1';
  a.labChanged();
  ok(WLA + ' picking a lab prefills its cloud and its host',
     a.form.cloud === 'gcp' && a.form.host_ref === 'spire-host');
  ok(WLA + ' the host list follows the chosen cloud', a.hostsForCloud().length === 1);
})();

// The mint gate. Both halves are required and neither is cosmetic: no trust domain means
// an unattested worker, and no non-admin user means the cell would refuse on submit.
(() => {
  const base = {labs: [{id: 'l1'}], users: [{id: 'u1'}], hosts: {}, spendable: [],
                credentials: {}};
  ok(WLA + ' a lab and a candidate user is enough to mint', mkAgent({options: base}).canMint());
  ok(WLA + ' no candidate user, no mint',
     mkAgent({options: Object.assign({}, base, {users: []})}).canMint() === false);
  ok(WLA + ' no trust domain, no mint',
     mkAgent({options: Object.assign({}, base, {labs: []})}).canMint() === false);
  ok(WLA + ' a reader cannot mint',
     mkAgent({options: base, readOnly: true}).canMint() === false);
})();

// ── Containers: re-applying the Portainer node's ingress rule ────────────────
// The note IS the feature. The button's entire output is one line of text, and the
// difference between "re-applied — no change" and "now also allowing <addr>" is what
// tells an operator whether the outage they are chasing was this or something else.
const PFW = 'containers/index.html';

const mkFw = (payload) => {
  global.API = {post: async () => payload};
  return build(PFW, 'reapplyPortainerFirewall', {loadPortainerNode: async () => {}});
};

async function portainerFirewallChecks() {
  let o = mkFw({changed: true, opened: true, added: ['203.0.113.9/32'],
                removed: ['198.51.100.2/32'], merged: ['203.0.113.9/32']});
  await o.reapplyPortainerFirewall();
  ok(PFW + ' a widened rule names what it now allows',
     /Now also allowing 203\.0\.113\.9\/32/.test(o.portainerFirewallNote));
  ok(PFW + ' and what it stopped allowing',
     /No longer allowing 198\.51\.100\.2\/32/.test(o.portainerFirewallNote));
  ok(PFW + ' a finished re-apply is not left pending',
     o.portainerFirewallPending === false);

  o = mkFw({changed: false, opened: true, added: [], removed: [],
            merged: ['203.0.113.9/32']});
  await o.reapplyPortainerFirewall();
  ok(PFW + ' no change says so, and still names the allow-list',
     /no change/.test(o.portainerFirewallNote)
       && /203\.0\.113\.9\/32/.test(o.portainerFirewallNote));

  // Fail-closed is the contract, so an empty set is a real outcome — and reporting
  // only "ingress re-applied" would read as a fix when nothing can reach the node.
  o = mkFw({changed: true, opened: false, added: [], removed: ['203.0.113.9/32'],
            merged: []});
  await o.reapplyPortainerFirewall();
  ok(PFW + ' a closed firewall is reported, not dressed up as success',
     /CLOSED/.test(o.portainerFirewallNote));

  // A payload with none of the arrays (an older build, a partial response) must not
  // throw: a handler that throws leaves the button spinning for good.
  o = mkFw({});
  await o.reapplyPortainerFirewall();
  ok(PFW + ' a bare payload neither throws nor leaves the button pending',
     o.portainerFirewallPending === false && o.portainerFirewallError === '');

  global.API = {post: async () => { throw new Error('502: firewall rule denied'); }};
  o = build(PFW, 'reapplyPortainerFirewall', {loadPortainerNode: async () => {}});
  await o.reapplyPortainerFirewall();
  ok(PFW + ' a refused re-apply shows the reason and releases the button',
     /denied/.test(o.portainerFirewallError) && o.portainerFirewallPending === false);

  // ── the same repair, from Settings → Containers ────────────────────────────
  // Settings answers in a toast and re-renders the breakdown beside the button. The
  // stale-box case is the one that matters: the payload IS the new breakdown, so an
  // operator who does not get it re-rendered reads the allow-list that was just
  // replaced and concludes the click did nothing.
  const SFW = 'settings/script/operations.js';
  const toasts = [];
  global.toast = (msg, kind) => toasts.push([msg, kind || '']);
  const mkSfw = (payload) => {
    global.API = {post: async () => payload};
    return build(SFW, 'reapplyPortainerFirewall',
                 {portainerFirewall: {merged: ['198.51.100.2/32'], opened: true}});
  };

  toasts.length = 0;
  let s = mkSfw({changed: true, opened: true, added: ['203.0.113.9/32'], removed: [],
                 merged: ['203.0.113.9/32'], ports: ['9443', '8000']});
  await s.reapplyPortainerFirewall();
  ok(SFW + ' the breakdown re-renders from the result, not the pre-click state',
     JSON.stringify(s.portainerFirewall.merged) === JSON.stringify(['203.0.113.9/32']));
  ok(SFW + ' the toast names what is now allowed',
     /now allowing 203\.0\.113\.9\/32/.test(toasts[0][0]) && toasts[0][1] === 'success');
  ok(SFW + ' a finished re-apply is not left busy', s.portainerFirewallBusy === false);

  toasts.length = 0;
  s = mkSfw({changed: false, opened: true, added: [], removed: [], merged: ['x']});
  await s.reapplyPortainerFirewall();
  ok(SFW + ' no change is said plainly, and not as success',
     /no change/.test(toasts[0][0]) && toasts[0][1] === 'info');

  toasts.length = 0;
  s = mkSfw({changed: true, opened: false, added: [], removed: ['203.0.113.9/32'],
             merged: []});
  await s.reapplyPortainerFirewall();
  ok(SFW + ' an empty allow-list is an ERROR toast, not a success',
     /reachable by nobody/.test(toasts[0][0]) && toasts[0][1] === 'error');

  // A 401: API.post logs out and answers null. Overwriting the breakdown with that
  // would blank the box on the way to the login page.
  toasts.length = 0;
  s = mkSfw(null);
  await s.reapplyPortainerFirewall();
  ok(SFW + ' a null response leaves the breakdown alone and releases the button',
     s.portainerFirewall.merged[0] === '198.51.100.2/32'
       && s.portainerFirewallBusy === false && toasts.length === 0);

  toasts.length = 0;
  global.API = {post: async () => { throw new Error('502: firewall rule denied'); }};
  s = build(SFW, 'reapplyPortainerFirewall', {portainerFirewall: {merged: [], opened: false}});
  await s.reapplyPortainerFirewall();
  ok(SFW + ' a refused re-apply toasts the reason and releases the button',
     /denied/.test(toasts[0][0]) && toasts[0][1] === 'error'
       && s.portainerFirewallBusy === false);

  delete global.API;
  delete global.toast;
}

// ── Workload identities on the dashboard's own trust domain (L1, L2) ──────────
// The agent cell's select carries "__dashboard__" for the dashboard's SPIRE server; the
// API takes trust_source and no lab. And the Users page prefills service-account SVID
// IDs under /workload/ and offers "Create SPIRE entry" only there.
{
  const AGT = 'workload_lab/_agent.html';
  const a = build(AGT, 'mintBody', {});
  const dash = a.mintBody({spire_lab_id: '__dashboard__', workgroup: '', name: 'x'});
  ok(AGT + ' the dashboard choice posts trust_source=dashboard and no lab id',
     dash.trust_source === 'dashboard' && dash.spire_lab_id === '' && dash.workgroup === null);
  const lab = a.mintBody({spire_lab_id: 'lab-1', workgroup: 'blue'});
  ok(AGT + ' a lab choice posts trust_source=lab and keeps the lab id',
     lab.trust_source === 'lab' && lab.spire_lab_id === 'lab-1' && lab.workgroup === 'blue');
  const form = {spire_lab_id: '__dashboard__'};
  a.mintBody(form);
  ok(AGT + ' building the body does not rewrite the form the select is bound to',
     form.spire_lab_id === '__dashboard__');

  const USR = 'rbac/_users.html';
  const u = Object.assign(build(USR, 'dashboardTrustDomain', {}),
                          build(USR, 'workloadSpiffeId', {}),
                          build(USR, 'onDashboardWorkloadPath', {}));
  u.trustDomains = [{trust_domain: 'lab.example', dashboard_owned: false},
                    {trust_domain: 'dash.example', dashboard_owned: true}];
  ok(USR + ' the dashboard trust domain is the one it registered, not the first listed',
     u.dashboardTrustDomain() === 'dash.example');
  ok(USR + ' the prefill puts the service account under /workload/, sanitised',
     u.workloadSpiffeId('dash.example', 'CI Pipeline/1') === 'spiffe://dash.example/workload/ci-pipeline-1');
  ok(USR + ' Create SPIRE entry is offered under /workload/ only',
     u.onDashboardWorkloadPath('spiffe://dash.example/workload/ci')
       && !u.onDashboardWorkloadPath('spiffe://dash.example/agent/x')
       && !u.onDashboardWorkloadPath('spiffe://lab.example/workload/ci')
       && !u.onDashboardWorkloadPath(null));
  u.trustDomains = [];
  ok(USR + ' with no dashboard trust domain there is no prefill and no action',
     u.dashboardTrustDomain() === '' && u.workloadSpiffeId('', 'x') === ''
       && !u.onDashboardWorkloadPath('spiffe://dash.example/workload/ci'));
}

// ── the shared tab contract (window.tabState) ────────────────────────────────
// Every tabbed page spreads it, so these are the page-wide rules for all of them at once:
// an unknown slug is refused, a click rewrites the fragment with replaceState and the
// initial pick does not, and the pick runs fragment > route's initial > first tab.
{
  const realWindow = global.window;
  const tabs = (hash, slugs = ['run', 'targets', 'runs']) => {
    const log = [];
    global.window = {location: {hash}, history: {replaceState: (s, t, url) => log.push(url)}};
    const t = extractWindowAssigned(APPJS, 'tabState')(slugs);
    t.log = log;
    return t;
  };
  let t = tabs('');
  t.pickTab();
  ok('tabs: no fragment opens the first tab, and the URL is left alone',
     t.activeTab === 'run' && t.log.length === 0);
  t = tabs('#runs');
  t.pickTab('targets');
  ok('tabs: the fragment beats the route\'s initial tab', t.activeTab === 'runs');
  t = tabs('#bogus');
  t.pickTab('targets');
  ok('tabs: an unknown fragment falls through to the initial tab', t.activeTab === 'targets');
  t = tabs('#bogus');
  t.pickTab('also-bogus');
  ok('tabs: an unknown fragment and initial fall through to the first tab', t.activeTab === 'run');
  t = tabs('');
  t.pickTab();
  ok('tabs: a click switches and rewrites the fragment',
     t.select('runs') === true && t.activeTab === 'runs' && t.log.join() === '#runs');
  ok('tabs: a slug this page lacks is refused and changes nothing',
     t.select('kubernetes') === false && t.activeTab === 'runs' && t.log.length === 1);
  t.tabSlugs = ['run'];
  ok('tabs: a narrowed tabSlugs (rbac\'s non-admin view) is what select() checks',
     t.select('runs') === false && t.select('run') === true);
  global.window = realWindow;
}

Promise.all([ociPlacementChecks(), portainerFirewallChecks(), bulkPowerClickChecks()])
  .then(() => process.exit(fail ? 1 : 0),
        (e) => { console.log('FAIL a deferred check threw: ' + e);
                 process.exit(1); });
