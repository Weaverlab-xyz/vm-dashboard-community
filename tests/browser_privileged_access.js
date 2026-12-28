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
//   * a section that failed: Not read, never "no findings";
//   * who can grant themselves admin, on AWS (with who can assume a role) and GCP (with a
//     custom role's permission);
//   * how many people each Entitle policy's groups reach, and the policy finding's examples
//     re-ranked by it, widest first; a failed count says so and leaves the examples as read.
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

const POLICY_ROLE = name => ({ name, resource: 'prod', integration: 'Prod AWS', cloud: 'aws', privileged: true });

function bodies(scenario) {
  const users = scenario === 'entitle-users-unread'
    // Ratings left in: an unread part must badge nothing whatever it carries.
    ? { state: 'error', detail: 'Entitle refused the users list.', risky: [], count: 0, assessed: 0,
        users: 0, truncated: false, threshold: 3, ratings: RATINGS }
    : { state: 'ok', detail: '', risky: [], count: 3, assessed: 3, users: 4, truncated: false,
        threshold: 3, ratings: RATINGS };
  return {
    '/api/entitle-privileged': {
      state: 'ok', detail: '', integrations: [], roles: [], policies_state: 'ok',
      policies: [
        { id: 'p1', number: 7, groups: ['sre'], bundles: [], roles: [POLICY_ROLE('AdministratorAccess')] },
        { id: 'p2', number: 8, groups: ['big', 'okta-ops'], bundles: [], roles: [POLICY_ROLE('Owner')] }],
      truncated: false, unchecked: [], users,
      findings: [high('auto_approved_privileged'),
        { ...high('policy_privileged'), count: 2,
          examples: ['Prod AWS: AdministratorAccess → sre', 'Prod AWS: Owner → big, okta-ops'] }] },
    // Left out when the count fails: the route below answers 503.
    ...(scenario === 'reach-failed' ? {} : { '/api/entitle-privileged/reach': {
      state: 'ok', detail: '', errors: [],
      groups: { sre: { state: 'ok', count: 12, directory: 'Contoso' },
                big: { state: 'ok', count: 2000, at_least: true, directory: 'Workspace' },
                'okta-ops': { state: 'not_found', directory: '' } },
      policy_examples: ['Prod AWS: Owner → big (at least 2000 people), okta-ops',
                        'Prod AWS: AdministratorAccess → sre (12 people)'] } }),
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
      accounts: { state: 'ok', items: [] }, entitlements: { state: 'ok', items: [] },
      self_grant: { state: 'ok', detail: '', truncated: false, items: [
        { member: 'user:rita@example.test', kind: 'person', via: [
          { role: 'projects/prod/roles/deployer', how: 'can grant any role on the project',
            permission: 'resourcemanager.projects.setIamPolicy', conditional: false }] }] } },
    '/api/aws-privileged-access': scenario === 'aws-failed' ? null : {
      state: 'ok', detail: '', account: '111122223333', truncated: false, roles: [],
      users: [{ name: 'dana@example.test', arn: 'arn:aws:iam::111122223333:user/dana@example.test',
                created: '', admin: ['AdministratorAccess'], entitle: null }],
      examined: { roles: 0, users: 1 }, findings: [high('admin_users')], unchecked: [],
      self_grant: [
        { kind: 'role', name: 'Deployer', arn: 'arn:aws:iam::111122223333:role/Deployer',
          via: [{ action: 'iam:attachrolepolicy', how: 'attach any managed policy', policy: 'deploy (inline)' }],
          trust: [{ kind: 'this_account', who: 'arn:aws:iam::111122223333:root', mfa: false, conditional: false }] },
        { kind: 'user', name: 'erin', arn: 'arn:aws:iam::111122223333:user/erin',
          via: [{ action: 'iam:putuserpolicy', how: 'write an inline policy', policy: 'ops, through group Operators' }] }],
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
  // Rows of the table under a heading, inside one section.
  const rows = (anchor, heading) => p.evaluate(([a, h]) => {
    const head = [...document.querySelectorAll(`#${a} h3`)].find(x => x.textContent.includes(h));
    return head ? [...head.closest('section').querySelectorAll('tbody tr')]
      .filter(t => t.offsetParent).map(t => t.innerText.replace(/\s+/g, ' ').trim()) : null;
  }, [anchor, heading]);
  const awsGrant = await rows('pa-aws', 'Can grant themselves admin');
  const gcpGrant = await rows('pa-gcp', 'Can grant themselves admin');
  const policies = await rows('pa-entitle', 'Granted automatically');
  const card = await p.evaluate(() => [...document.querySelectorAll('#pa-entitle li')]
    .filter(l => l.offsetParent).map(l => l.innerText.trim()));
  const notCounted = await p.evaluate(() => [...document.querySelectorAll('#pa-entitle p')]
    .filter(x => x.offsetParent && x.innerText.startsWith('People not counted')).map(x => x.innerText));
  const reached = calls['/api/entitle-privileged/reach'] || 0;
  const before = calls['/api/entitle-privileged'] || 0;
  await p.locator('#pa-entitle button', { hasText: /Reload|Refresh/ }).first().click();
  await p.waitForTimeout(800);
  const after = calls['/api/entitle-privileged'] || 0;
  await ctx.close();
  return { badges, strip, before, after, errors, awsGrant, gcpGrant, policies, card, notCounted, reached };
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
    [/2 high-severity findings/.test(r.strip.entitle) && !/rated risky/.test(r.strip.entitle), `Entitle cell: ${r.strip.entitle}`],
    [r.awsGrant && r.awsGrant.length === 2, `two AWS rows that can grant themselves admin, got ${JSON.stringify(r.awsGrant)}`],
    [r.awsGrant && /Deployer.*arn:aws:iam::111122223333:root.*iam:attachrolepolicy/.test(r.awsGrant[0]), `the role shows who can assume it: ${r.awsGrant && r.awsGrant[0]}`],
    [r.awsGrant && /erin.*through group Operators/.test(r.awsGrant[1]), 'the user shows the group it comes through'],
    [r.gcpGrant && r.gcpGrant.length === 1 && /rita.*resourcemanager\.projects\.setIamPolicy/.test(r.gcpGrant[0]), `the GCP row names the custom role's permission: ${JSON.stringify(r.gcpGrant)}`],
    [r.policies && r.policies.some(t => t.includes('sre · 12 people (Contoso)')), `the policy group is counted: ${JSON.stringify(r.policies)}`],
    [r.policies && r.policies.some(t => t.includes('okta-ops · not in a registered directory')), 'a group no registered directory has says so'],
    [r.policies && r.policies.some(t => t.includes('big · at least 2000 people (Workspace)')), `a capped count says at least: ${JSON.stringify(r.policies)}`],
    [(i => i.owner >= 0 && i.owner < i.admin)({ owner: r.card.indexOf('Prod AWS: Owner → big (at least 2000 people), okta-ops'),
                                               admin: r.card.indexOf('Prod AWS: AdministratorAccess → sre (12 people)') }),
     `the policy finding is counted and ranked widest first: ${JSON.stringify(r.card)}`],
    [r.reached === 1, `one count request, got ${r.reached}`],
    [r.before === 1, `one Entitle request on load, got ${r.before}`],
    [r.after === 2, `a fresh Entitle request on Reload, got ${r.after - r.before}`],
  ],
  'entitle-users-unread': r => [
    [r.badges.length === 0, `no badges, got ${JSON.stringify(r.badges)}`],
    [!Object.values(r.strip).some(c => /rated risky/.test(c)), 'no risky count in any cell'],
    [/1 high-severity finding/.test(r.strip.entra), `Entra cell keeps its findings: ${r.strip.entra}`],
  ],
  'reach-failed': r => [
    [r.notCounted.length === 1 && /^People not counted: /.test(r.notCounted[0]), `the failed count says so: ${JSON.stringify(r.notCounted)}`],
    [r.card.includes('Prod AWS: AdministratorAccess → sre') && !r.card.some(c => /people/.test(c)), `the finding keeps its examples as read: ${JSON.stringify(r.card)}`],
    [r.policies && !r.policies.some(t => /people/.test(t)), 'no group shows a count'],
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
