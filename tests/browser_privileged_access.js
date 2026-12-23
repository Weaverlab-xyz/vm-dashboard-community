// Privileged access page behaviour, in Chromium: what the smoke test cannot see.
//
// The smoke test loads /privileged-access against the real, unconfigured APIs and fails
// only on an uncaught error. This drives the same page with the Privileged access APIs
// faked (every other request reaches the app) and checks what it shows:
//   * the risk badges: Entra matched by UPN or mail, GCP by user: member, AWS by an IAM
//     user named by email; a user Insights does not rate is not badged;
//   * the summary strip: each section's high findings, and its risky standing admins;
//   * one request to Entitle for the section and the badges, a fresh one on Reload;
//   * Entitle's users unread: no badge and no risky count, the rest as before;
//   * a section that failed: Not read, never "no findings".
//
// Driven by scripts/ci/browser_smoke.sh against its demo instance, which has the
// Privileged access flags on. BASE and TOKEN as for browser_smoke.js. Exit 1 on any
// failed expectation, each one named.
const fs = require('fs');

function loadPlaywright() {
  for (const p of ['playwright', '/opt/node22/lib/node_modules/playwright']) {
    try { return require(p); } catch (_) { /* try the next */ }
  }
  throw new Error('playwright is not installed (npm install playwright@1.64.1)');
}
const { chromium } = loadPlaywright();
const BASE = process.env.BASE, TOKEN = process.env.TOKEN;

const RATINGS = {
  'alice@example.test': { risk: 4, sensitivity: 3 },
  'bob@example.test': { risk: 3, sensitivity: null },
  'dana@example.test': { risk: 3, sensitivity: 2 },
};
const high = id => ({ id, severity: 'high', label: id, hint: '', count: 1, examples: [] });
const role = (principal, login, mail) => ({
  kind: 'active', role_id: 'ga', role: 'Global Administrator', privileged: true, built_in: true,
  scope: '/', member_type: 'Direct', assignment_type: 'Assigned', start: '', end: '',
  permanent: true, principal_id: 'id-' + principal, principal, principal_login: login,
  principal_mail: mail, principal_type: 'user' });

function bodies(scenario) {
  const users = scenario === 'entitle-users-unread'
    // Ratings left in: an unread part must badge nothing whatever it carries.
    ? { state: 'error', detail: 'Entitle refused the users list.', risky: [], count: 0, assessed: 0,
        users: 0, truncated: false, threshold: 3, ratings: RATINGS }
    : { state: 'ok', detail: '', risky: [], count: 3, assessed: 3, users: 4, truncated: false,
        threshold: 3, ratings: RATINGS };
  return {
    '/api/entitle-privileged': {
      state: 'ok', detail: '', integrations: [], roles: [], policies: [], policies_state: 'ok',
      truncated: false, findings: [high('auto_approved_privileged')], unchecked: [], users },
    '/api/entra-governance': { directories: [{ id: 'd1', name: 'Contoso', tenant_id: 't1' }] },
    '/api/entra-governance/d1': {
      findings: [high('permanent_privileged'), { ...high('report_only'), severity: 'medium' }],
      unchecked: [{ id: 'break_glass', label: 'Break-glass', state: 'unlicensed' }],
      entitle: { state: 'unchecked', integrations: [], matched: 0 },
      active: { state: 'ok', detail: '', truncated: false, items: [
        // A guest: Entitle and Insights know her by her mail, not her UPN.
        role('Alice', 'alice_example.test#EXT#@contoso.onmicrosoft.com', 'Alice@Example.TEST'),
        role('Carol', 'carol@example.test', 'carol@example.test')] } },
    '/api/gcp-privileged-access': {
      state: 'ok', detail: '', project: 'prod', findings: [], unchecked: [],
      entitle: { state: 'unchecked', integrations: [] },
      members: { state: 'ok', items: [{ member: 'user:BOB@example.test', kind: 'person', standing: true,
        grants: [{ role: 'roles/owner', until: '', why: '', conditional: false, entitle: null }] }] },
      accounts: { state: 'ok', items: [] }, entitlements: { state: 'ok', items: [] } },
    '/api/aws-privileged-access': scenario === 'aws-failed' ? null : {
      state: 'ok', detail: '', account: '111122223333', truncated: false, roles: [],
      users: [{ name: 'dana@example.test', arn: 'arn:aws:iam::111122223333:user/dana@example.test',
                created: '', admin: ['AdministratorAccess'], entitle: null }],
      examined: { roles: 0, users: 1 }, findings: [high('admin_users')], unchecked: [],
      entitle: { state: 'unchecked', integrations: [] } },
  };
}

async function run(browser, scenario) {
  const ctx = await browser.newContext();
  await ctx.addInitScript(t => {
    localStorage.setItem('vm_cli_token', t);
    localStorage.setItem('vm_cli_username', 'admin');
    localStorage.setItem('vm_cli_is_admin', 'true');
  }, TOKEN);
  const fake = bodies(scenario), calls = {}, errors = [];
  await ctx.route(/\/api\/(entitle-privileged|entra-governance|gcp-privileged-access|aws-privileged-access)(\/[^?]*)?(\?.*)?$/, r => {
    const path = new URL(r.request().url()).pathname;
    calls[path] = (calls[path] || 0) + 1;
    const body = fake[path];
    return body ? r.fulfill({ contentType: 'application/json', body: JSON.stringify(body) })
      : r.fulfill({ status: 503, contentType: 'application/json',
                    body: JSON.stringify({ detail: 'AWS is not reachable.' }) });
  });
  const p = await ctx.newPage();
  p.on('pageerror', e => errors.push(String(e.message || e)));
  await p.goto(BASE + '/privileged-access', { waitUntil: 'load' });
  await p.waitForTimeout(1500);
  const badges = await p.$$eval('span', s => s.filter(x => /^Risky · \d$/.test(x.textContent.trim()))
    .map(x => x.closest('td').textContent.replace(/\s+/g, ' ').trim()));
  const strip = Object.fromEntries(await p.$$eval('a[href^="#pa-"]',
    a => a.map(x => [x.getAttribute('href').slice(4), x.innerText.replace(/\s+/g, ' ').trim()])));
  const before = calls['/api/entitle-privileged'] || 0;
  await p.locator('#pa-entitle button', { hasText: /Reload|Refresh/ }).first().click();
  await p.waitForTimeout(800);
  const after = calls['/api/entitle-privileged'] || 0;
  await ctx.close();
  return { badges, strip, before, after, errors };
}

const EXPECT = {
  'all read': r => [
    [r.badges.length === 3, `three badges, got ${JSON.stringify(r.badges)}`],
    [r.badges.some(b => b.startsWith('Alice')), 'the Entra guest is badged, matched by mail'],
    [!r.badges.some(b => b.startsWith('Carol')), 'a user Insights does not rate is not badged'],
    [r.badges.some(b => b.includes('user:BOB@example.test')), 'the GCP member is badged'],
    [r.badges.some(b => b.startsWith('dana@example.test')), 'the AWS user named by email is badged'],
    [/1 high-severity finding.*1 not checked.*1 of 2 standing admins rated risky/.test(r.strip.entra), `Entra cell: ${r.strip.entra}`],
    [/1 high-severity finding.*1 of 1 standing admins rated risky/.test(r.strip.aws), `AWS cell: ${r.strip.aws}`],
    [/No high-severity findings.*1 of 1 standing admins rated risky/.test(r.strip.gcp), `GCP cell: ${r.strip.gcp}`],
    [/1 high-severity finding/.test(r.strip.entitle) && !/rated risky/.test(r.strip.entitle), `Entitle cell: ${r.strip.entitle}`],
    [r.before === 1, `one Entitle request on load, got ${r.before}`],
    [r.after === 2, `a fresh Entitle request on Reload, got ${r.after - r.before}`],
  ],
  'entitle-users-unread': r => [
    [r.badges.length === 0, `no badges, got ${JSON.stringify(r.badges)}`],
    [!Object.values(r.strip).some(c => /rated risky/.test(c)), 'no risky count in any cell'],
    [/1 high-severity finding/.test(r.strip.entra), `Entra cell keeps its findings: ${r.strip.entra}`],
  ],
  'aws-failed': r => [
    [/^AWS Not read: AWS is not reachable\./.test(r.strip.aws), `AWS cell: ${r.strip.aws}`],
    [!r.badges.some(b => b.startsWith('dana')), 'nothing badged from a section that was not read'],
    [/1 of 2 standing admins rated risky/.test(r.strip.entra), 'the other cells as before'],
  ],
};

(async () => {
  const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});
  const failures = [];
  for (const [scenario, expect] of Object.entries(EXPECT)) {
    const r = await run(browser, scenario === 'all read' ? 'ok' : scenario);
    for (const e of r.errors) failures.push(`${scenario}: page error: ${e}`);
    for (const [ok, what] of expect(r)) if (!ok) failures.push(`${scenario}: ${what}`);
    console.log(`[privileged-access] ${scenario}: ${expect(r).filter(([ok]) => ok).length}/${expect(r).length}`);
  }
  await browser.close();
  if (failures.length) {
    for (const f of failures) console.log('  FAIL ' + f);
    process.exit(1);
  }
  console.log('[privileged-access] every expectation met');
})().catch(e => { console.error(e); process.exit(1); });
