'use strict';

// Browser regression for the shipped console files. Answers come from memory:
// no control plane, identity provider or VM is contacted.
//   node sites/console/tests/browser.cjs   (PLAYWRIGHT_MODULE, CHROME_PATH, CONSOLE_UI_REPORT are optional)
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const sites = path.resolve(__dirname, '../..');
const origin = 'https://console-fixture.invalid';
const policy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const types = {'.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.html': 'text/html; charset=utf-8'};

// The page may only load files that the local bridge serves.
const allowed = new Set([...fs.readFileSync(path.join(sites, '../scripts/console.py'), 'utf8').match(/CONSOLE_ASSETS = \(([^)]*)\)/)[1].matchAll(/'([^']+)'/g)].map(match => match[1]));
function assetFor(url) {
  if (['/console', '/console/', '/console/index.html'].includes(url)) return 'console/index.html';
  if (['/login', '/login/'].includes(url)) return 'login/index.html';
  if (['/login/app.js', '/login/styles.css'].includes(url)) return url.slice(1);
  return url.startsWith('/console/') && allowed.has(url.slice(9)) ? url.slice(1) : null;
}

const project = 'project-fixture';
const limits = {max_vcpu: 8, max_memory_mib: 16384, max_vms: 8, max_disk_gib: 100, min_free_disk_gib: 20};
const seen = () => new Date().toISOString();
const earlier = seconds => new Date(Date.now() - seconds * 1000).toISOString();
const node = (id, name, extra) => ({id, name, project, owner: 'user-1', owner_kind: 'project', online: true, revoked: false, last_seen: seen(), creation: {runtime: 'mac-vz', arch: 'arm64'}, access_verified_at: earlier(60), access_lease_epoch: 1, limits,
  capabilities: [{runtime: 'mac-vz', arch: 'arm64', available: true, network_isolation: true, resource_sizing: true, topology: {allocatable_vcpu: 8, allocatable_memory_mib: 16384}, resource_limits: limits}],
  status: {phase: 'ready', limits, capacity: {allocated_vcpu: 2, allocated_memory_mib: 2048, reserved_vcpu: 0, reserved_memory_mib: 0, disk_free_bytes: 200 * 2 ** 30}}, ...extra});
const box = (id, name, observed, extra) => ({id, name, project, owner: 'user-1', node_id: 'node-1', runtime: 'mac-vz', environment: {id: 'ubuntu', arch: 'arm64'}, resources: {vcpu: 2, memory_mib: 2048, disk_gib: 1},
  observed, desired: observed === 'stopped' ? 'stopped' : 'running', readiness: observed === 'running' ? 'ready' : 'notready', generation: 1, revision: 1, boot_id: 'boot-1', mounts: [], updated_at: earlier(300), access: {view: true, use: true, manage: true, share: true, delete: true}, ...extra});
const operation = (id, sandbox, action, state, extra) => ({id, sandbox_id: sandbox, node_id: 'node-1', project, actor: 'user-1', action, state, created_at: earlier(120), updated_at: earlier(110), ...extra});

async function fixture(browser, {role = 'owner', width = 1440, height = 900, locale = 'zh-CN', colorScheme = 'light', touch = false} = {}) {
  const context = await browser.newContext({viewport: {width, height}, locale, colorScheme, hasTouch: touch, isMobile: touch, reducedMotion: 'reduce'});
  const page = await context.newPage();
  const view = role === 'viewer';
  const access = {view: true, use: !view, manage: !view, share: !view, delete: !view};
  const world = {
    errors: [], outside: [], posts: [], frames: [], failCreate: null, down: false,
    state: {project, nodes: [node('node-1', 'studio-mac', {version_summary: {running_version: 'v1.3.0', recommended_version: 'v1.4.0', state: 'security', drain_deadline: '2027-02-28T00:00:00Z'}}), node('node-2', 'attic-pc', {online: false, last_seen: earlier(7200), creation: null})], storage: [], limits: {max_vms: 8, can_manage: role === 'owner'},
      sandboxes: [box('sbx-run', 'research', 'running', {access}), box('sbx-stop', 'docs-build', 'stopped', {access}), box('sbx-lost', 'batch-eval', 'unknown', {access, reason: 'RuntimeInspectionUnavailable'}), box('sbx-far', 'old-demo', 'running', {access, node_id: 'node-2'})],
      operations: [operation('op-6cebec5ca8a48a660295722e', 'sbx-run', 'start', 'succeeded'), operation('op-7f3bfc6246866865abe1b33e', 'sbx-lost', 'start', 'unknown', {error: 'RuntimeInspectionUnavailable'}), operation('op-b1cb47c79175c2759f16c5ef', 'sbx-stop', 'start', 'failed', {error: 'LifecycleOrReadinessFailed'})]},
  };
  page.on('pageerror', error => world.errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error' && !/status of (4|5)\d\d/.test(message.text())) world.errors.push(message.text()); });
  const members = [{subject: 'user-1', preferred_username: 'chenyu', role, added_at: earlier(90000), project_id: project}, {subject: 'user-2', name: 'Lin Mo', email: 'linmo@example.com', role: 'operator', added_at: earlier(80000), project_id: project}];
  const quota = {project_id: project, quota: {max_active_sandboxes: 10, max_active_vcpu: 20, max_active_memory_mib: 40960, max_disk_gib: 100}, usage: {active_sandboxes: 2, reserved_sandboxes: 0, active_vcpu: 4, reserved_vcpu: 0, active_memory_mib: 4096, reserved_memory_mib: 0, committed_disk_gib: 4}};
  const answers = {
    'GET /auth/config': () => [200, {mode: 'sso', login_url: '/auth/login', provider_name: 'GitHub'}],
    'GET /api/session': () => [200, {csrf: 'fixture-csrf', user: {subject: 'user-1', preferred_username: 'chenyu', role, project}, workspaces: [{project_id: project, slug: 'studio', name: 'Studio', personal: false, role}], can_create_team: true}],
    'GET /api/state': () => [200, world.state],
    'GET /api/storage-plugins': () => [200, {managed_credentials_supported: true,
      plugins: ['layerfs', 'nervafs', 'juicefs', 'ossfs', 'sshfs'].map(driver => ({
        driver, display_name: driver, featured: driver === 'layerfs', instantiable: driver !== 'nervafs',
        status: driver === 'nervafs' ? 'coming_soon' : 'available', config_fields: [], secret_fields: [],
      }))}],
    'GET /api/storage-profiles': () => [200, world.state.storage],
    'GET /api/storage-secrets': () => [200, []],
    'GET /api/egress/nodes': () => [200, []],
    'GET /api/members': () => [200, members],
    'GET /api/workspaces/members': () => [200, {members}],
    'GET /api/workspaces/invites': () => [200, {invites: []}],
    'GET /api/workspaces/quotas': () => [200, {project: quota, user: quota}],
    'GET /api/workspaces/metering': () => [200, {scope: 'project', scope_id: project, vcpu_seconds: 7200, memory_mib_seconds: 7372800, relay_bytes: 1048576, gpu_seconds: 0, negative_balance: false}],
    'GET /api/node-onboarding/bootstrap': () => [200, {version: 'v1', control_url: origin, supported_targets: ['darwin/arm64', 'linux/amd64']}],
    'POST /api/enrollment-sessions': () => [201, {id: 'pair-6cebec5ca8a48a660295722e', project, created_by: 'user-1', state: 'claimed', created_at: seen(), expires_at: earlier(-600), limits, claims: ['mini', 'a-very-long-host-name-of-a-machine-in-the-basement.local'].map((name, at) => ({attempt_id: 'attempt-' + at, name, hostname: name, os: at ? 'linux' : 'darwin', arch: at ? 'amd64' : 'arm64', fingerprint: String(at).repeat(64), verification_code: ['111-111', '906-804'][at], created_at: seen()}))}],
    'GET /api/admin/limits': () => [200, {limits: world.state.limits}],
    'POST /api/sandboxes': body => world.failCreate || [202, (world.state.sandboxes.push(box('sbx-new', body.name, 'provisioning', {access})), world.state.operations.unshift(operation('op-new', 'sbx-new', 'create', 'pending')), world.state.operations[0])],
    'POST /api/sandboxes/sbx-run/stop': () => { Object.assign(world.state.sandboxes[0], {observed: 'stopped', desired: 'stopped', readiness: 'notready', revision: 2}); return [202, operation('op-stop', 'sbx-run', 'stop', 'succeeded', {created_at: seen(), updated_at: seen()})]; },
    'GET /api/sandboxes/sbx-run/shares': () => [200, {shares: [{subject: 'user-2', permission: 'use'}]}],
    'POST /api/sandboxes/sbx-run/shares': body => [200, {shares: [body]}],
    'DELETE /api/workspaces/members': () => { members.pop(); return [200, {removed: true}]; },
    'PUT /api/workspaces/members': body => { members[1].role = body.role; return [200, members[1]]; },
    'POST /api/sandboxes/sbx-run/files': body => [200, body.action === 'read' ? {path: '/workspace/notes.md', root: '/workspace', text: 'hello', size: 5} : {path: '/workspace', root: '/workspace', entries: [{name: 'notes.md', path: '/workspace/notes.md', type: 'file', size: 5, modified: earlier(60)}]}],
    'POST /api/sandboxes/sbx-run/mounts': () => [200, {state: 'completed', exit_code: 0, mounts: [{target: '/workspace', filesystem: 'ext4', source: '/dev/vdb', mounted: true, accessible: true, required: true, total_bytes: 2 ** 30, available_bytes: 2 ** 29}, {target: '/data/papers', filesystem: 'fuse.juicefs', source: 'JuiceFS:papers', dataset: 'papers', mounted: false, read_only: true}]}],
  };
  await page.route('**/*', async route => {
    const request = route.request(); const url = new URL(request.url());
    if (url.origin !== origin) { world.outside.push(request.url()); return route.abort(); }
    const asset = request.method() === 'GET' && assetFor(url.pathname);
    if (asset) return route.fulfill({body: fs.readFileSync(path.join(sites, asset)), headers: {'content-type': types[path.extname(asset)], 'content-security-policy': policy}});
    const key = request.method() + ' ' + url.pathname;
    if (request.method() !== 'GET') { if (request.headers()['x-csrf-token'] !== 'fixture-csrf') world.errors.push(key + ' without CSRF token'); world.posts.push({key, body: request.postDataJSON()}); }
    if (!answers[key]) { world.errors.push('no answer for ' + key); return route.fulfill({status: 404, json: {error: {message: 'no answer'}}}); }
    if (world.down && url.pathname === '/api/state') return route.fulfill({status: 503, json: {error: {code: 'backend_unavailable', message: '后端请求未完成'}}});
    const [status, json] = answers[key](request.method() === 'GET' ? null : request.postDataJSON());
    return route.fulfill({status, json});
  });
  await page.routeWebSocket(/terminal-stream$/, socket => {
    socket.onMessage(raw => {
      const frame = JSON.parse(raw); world.frames.push(frame);
      if (frame.type === 'open') { socket.send(JSON.stringify({type: 'ready'})); socket.send(JSON.stringify({type: 'output', data: Buffer.from('dev@research$ ').toString('base64')})); }
    });
  });
  // Rows that differ as much as real ones do: long names, missing values, other owners, no, one or two buttons.
  world.fill = () => {
    const long = 'a-very-long-name-that-somebody-really-chose-for-this-one-machine'.slice(0, 63);
    world.state.nodes.push(node('node-3', long), node('node-4', 'x', {status: {phase: 'blocked', reason: 'target node free disk is below its reserve', limits, capacity: {}}, creation: null}), node('node-5', 'arm', {access_lease_epoch: 0, access_verified_at: '0001-01-01T00:00:00Z', status: null, creation: null, capabilities: []}));
    world.state.sandboxes.push(box('sbx-long', long, 'running', {access, node_id: 'node-3', owner: 'user-2', resources: {vcpu: 16, memory_mib: 131072, disk_gib: 1}}), box('sbx-start', 'n', 'starting', {access, owner: 'user-9'}), box('sbx-bad', 'trace', 'running', {access, readiness: 'degraded', reason: 'UnexpectedGuestRestart'}));
    world.state.sandboxes[0].mounts = [{dataset: 'papers', target: '/data/papers', required: false, read_only: true}];
    world.state.operations.push(operation('op-start', 'sbx-start', 'start', 'running'), operation('op-stop', 'sbx-run', 'stop', 'succeeded', {created_at: earlier(90000), updated_at: earlier(86000)}), operation('op-resize', 'sbx-run', 'resize', 'failed', {error: 'NodeResourceSizingUnavailable'}));
    members.push({subject: 'user-3', role: 'viewer', added_at: earlier(700), project_id: project}, {subject: 'user-4', preferred_username: long, name: 'Somebody With A Rather Long Name', email: long + '@example.com', role: 'owner', added_at: earlier(7000000), project_id: project});
    const invite = (id, role, uses, by) => ({invite_id: id, project_id: project, role, uses, max_uses: 20, created_by: by, created_at: earlier(50), expires_at: earlier(-86400)});
    answers['GET /api/workspaces/invites'] = () => [200, {invites: [invite('invite-6cebec5ca8a48a660295722e', 'operator', 0, 'user-1'), invite('invite-7f3bfc6246866865abe1b33e', 'viewer', 12, 'user-4')]}];
    answers['GET /api/sandboxes/sbx-run/shares'] = () => [200, {shares: [{subject: 'user-2', permission: 'use'}, {subject: 'user-3', permission: 'view'}, {subject: 'user-4', permission: 'view'}]}];
    const file = (name, type, size) => ({name, path: '/workspace/' + name, type, size, modified: earlier(size + 60)});
    answers['POST /api/sandboxes/sbx-run/files'] = () => [200, {path: '/workspace', root: '/workspace', entries: [file('src', 'directory', 4096), file(long + '.log', 'file', 48234496), file('a', 'file', 1), file('link', 'symlink', 9)]}];
  };
  // A second workspace: it has a sandbox of user-2, but does not know who that is.
  world.addWorkspace = () => {
    const session = answers['GET /api/session'](); session[1].workspaces.push({...session[1].workspaces[0], project_id: 'project-other', slug: 'other', name: 'Other'}); answers['GET /api/session'] = () => session;
    answers['POST /api/session/project'] = ({project_id}) => { session[1].user.project = project_id; members.splice(1); world.state = {...world.state, project: project_id, nodes: [], operations: [], sandboxes: [box('sbx-other', 'other-box', 'stopped', {access, project: project_id, owner: 'user-2'})]}; return session; };
  };
  world.open = async (route = '/console/') => { await page.goto(origin + route); await page.locator('#sandbox-rows [data-open]').first().waitFor(); };
  return {context, page, world};
}

const rows = page => page.locator('#sandbox-rows [data-open]');
const focused = page => page.evaluate(() => document.activeElement?.id || document.activeElement?.dataset?.open || document.activeElement?.getAttribute('aria-label') || document.activeElement?.tagName);
const settle = page => page.evaluate(() => new Promise(done => requestAnimationFrame(() => requestAnimationFrame(done))));

// Runs in the page: what a person would stumble over in the current state.
function inspect({touch}) {
  const problems = []; const modal = [...document.querySelectorAll('dialog[open]')].filter(dialog => dialog.matches(':modal')).pop(); const scope = modal || document.body;
  const name = item => item.id ? '#' + item.id : item.tagName.toLowerCase() + '.' + (item.getAttribute('class') || '');
  const shown = item => { const rect = item.getBoundingClientRect(); const style = getComputedStyle(item); return rect.width > 1 && rect.height > 1 && style.visibility !== 'hidden' && !item.closest('.sr-only, .skip-link, [hidden]') && item.checkVisibility({opacityProperty: true, visibilityProperty: true}); };
  const rgba = value => { const parts = value.match(/[\d.]+/g).map(Number); if (/^color\(srgb/.test(value)) return [parts[0] * 255, parts[1] * 255, parts[2] * 255, parts[3] ?? 1]; return [parts[0], parts[1], parts[2], parts[3] ?? 1]; };
  const mix = (top, below) => [0, 1, 2].map(i => top[i] * top[3] + below[i] * (1 - top[3])).concat(1);
  const ground = item => { const layers = []; for (let at = item; at; at = at.parentElement) { const color = rgba(getComputedStyle(at).backgroundColor); if (color[3]) layers.push(color); if (color[3] === 1) break; } return layers.reverse().reduce((below, top) => mix(top, below), document.documentElement.dataset.theme === 'dark' ? [0, 0, 0, 1] : [255, 255, 255, 1]); };
  const light = color => { const part = value => { value /= 255; return value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4; }; return 0.2126 * part(color[0]) + 0.7152 * part(color[1]) + 0.0722 * part(color[2]); };
  const ratio = (one, two) => { const a = light(one), b = light(two); return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05); };
  const grey = color => Math.max(color[0], color[1], color[2]) - Math.min(color[0], color[1], color[2]) <= 2;
  if (document.documentElement.scrollWidth > innerWidth) problems.push('page is ' + document.documentElement.scrollWidth + ' px wide in ' + innerWidth);
  if (modal && modal.scrollWidth > modal.clientWidth) problems.push(name(modal) + ' scrolls sideways');
  const texts = []; const layer = item => item.closest('dialog, [popover], .menu, .toast, .tip'); // text of one layer must not run into other text
  const clip = (rect, item) => { let {left, top, right, bottom} = rect; for (let at = item; at && at !== document.body; at = at.parentElement) if (getComputedStyle(at).overflowX !== 'visible') { const edge = at.getBoundingClientRect(); left = Math.max(left, edge.left); top = Math.max(top, edge.top); right = Math.min(right, edge.right); bottom = Math.min(bottom, edge.bottom); } return {left, top, right, bottom}; };
  const walker = document.createTreeWalker(scope, NodeFilter.SHOW_TEXT);
  for (let text = walker.nextNode(); text; text = walker.nextNode()) {
    const item = text.parentElement; if (!text.data.trim() || /^(SCRIPT|STYLE|OPTION|NOSCRIPT)$/.test(item.tagName) || item.closest('.xterm, :disabled, [aria-disabled="true"]') || !shown(item)) continue;
    const range = document.createRange(); range.selectNodeContents(text); for (const rect of range.getClientRects()) { const seen = clip(rect, item); if (seen.right - seen.left > 3 && seen.bottom - seen.top > 6) texts.push({...seen, item, words: text.data.trim().slice(0, 20)}); }
    const below = ground(item), color = mix(rgba(getComputedStyle(item).color), below), value = ratio(color, below);
    if (value < 4.5) problems.push('contrast ' + value.toFixed(2) + ' ' + name(item) + ' "' + text.data.trim().slice(0, 24) + '"');
    if (!grey(color) || !grey(below)) problems.push('colour in ' + name(item));
    if (/^(?:[a-z]+\.)+[a-zA-Z]+$/.test(text.data.trim()) && !item.closest('.mono, code, pre, #file-list, #preview-name')) problems.push('untranslated key "' + text.data.trim() + '"');
  }
  texts.forEach((one, i) => { for (const two of texts.slice(i + 1)) { const wide = Math.min(one.right, two.right) - Math.max(one.left, two.left), high = Math.min(one.bottom, two.bottom) - Math.max(one.top, two.top); if (one.item !== two.item && wide > 2 && high > 6 && layer(one.item) === layer(two.item)) problems.push('text "' + one.words + '" runs into "' + two.words + '"'); } });
  for (const item of scope.querySelectorAll('button, a[href], input, select, summary, [role="tab"], [role="separator"]')) {
    if (item.closest('.xterm') || !shown(item)) continue;
    const label = item.getAttribute('aria-label') || item.getAttribute('aria-labelledby') || item.title || item.textContent.trim() || [...(item.labels || [])].map(entry => entry.textContent.trim()).join(''); if (!label) problems.push('no name for ' + name(item));
    const own = item.getBoundingClientRect(); const hit = x => { const top = document.elementFromPoint(x, own.top + own.height / 2); return Boolean(top && (item.contains(top) || top.closest('label')?.contains(item))); }; if (hit(own.left + 1) !== hit(own.right - 1)) problems.push('partly covered ' + name(item) + ' "' + label.slice(0, 24) + '"');
    if (touch && !item.disabled && !item.matches('[type="checkbox"], [type="radio"]')) { const stretched = ['::before', '::after'].some(part => { const style = getComputedStyle(item, part); return style.content !== 'none' && style.position === 'absolute'; }); const rect = (item.closest('label.search') || (stretched ? item.offsetParent : null) || item).getBoundingClientRect(); if (rect.height < 43.5 || rect.width < 43.5 && !item.matches('a')) problems.push('small target ' + name(item) + ' ' + Math.round(rect.width) + '×' + Math.round(rect.height)); }
  }
  for (const dialog of document.querySelectorAll('dialog[open]')) { const id = dialog.getAttribute('aria-labelledby'); if (!dialog.getAttribute('aria-label') && !document.getElementById(id)?.textContent.trim()) problems.push('dialog without a name ' + name(dialog)); }
  const ids = [...document.querySelectorAll('[id]')].map(item => item.id); for (const id of new Set(ids.filter((value, index) => ids.indexOf(value) !== index))) problems.push('id used twice: ' + id);
  return problems;
}

const checks = {
  async 'both languages switch in place, keep typed text and are remembered'(browser) {
    const {page, world} = await fixture(browser); await world.open();
    assert.equal(await page.locator('html').getAttribute('lang'), 'zh-CN');
    assert.equal(await page.locator('#title-sandboxes').innerText(), '实例');
    await page.locator('#create-open').click(); await page.locator('#vm-name').fill('half-typed');
    const mark = await page.evaluate(() => { window.sameDocument = {}; document.getElementById('vm-name').focus(); return true; }); assert.ok(mark);
    await page.evaluate(() => window.hbxPrefs.setLang('en'));
    assert.equal(await page.locator('#create-title').innerText(), 'Create sandbox');
    assert.equal(await page.locator('#vm-name').inputValue(), 'half-typed'); assert.equal(await focused(page), 'vm-name');
    await page.keyboard.press('Escape'); assert.equal(await page.locator('#title-sandboxes').innerText(), 'Sandboxes');
    assert.ok(await page.evaluate(() => Boolean(window.sameDocument)), 'the page must not reload');
    const left = await page.evaluate(() => { const found = []; const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT); while (walk.nextNode()) if (/[\u4e00-\u9fff]/.test(walk.currentNode.data) && !walk.currentNode.parentElement.closest('[lang="zh-CN"]:not(html)')) found.push(walk.currentNode.data); for (const item of document.querySelectorAll('[aria-label], [title], [placeholder]')) for (const key of ['aria-label', 'title', 'placeholder']) if (/[\u4e00-\u9fff]/.test(item.getAttribute(key) || '') && !item.closest('[lang="zh-CN"]:not(html)')) found.push(key + ' ' + item.getAttribute(key)); return found; });
    assert.deepEqual(left, [], 'English must not contain Chinese, not even in hidden parts');
    await page.locator('#lang-toggle').click(); assert.equal(await page.locator('#title-sandboxes').innerText(), '实例'); await page.locator('#lang-toggle').click();
    await page.reload(); await rows(page).first().waitFor(); assert.equal(await page.locator('#title-sandboxes').innerText(), 'Sandboxes');
    return [page, world];
  },
  async 'white and black are only greys, are remembered and shared with sign-in'(browser) {
    const {page, world} = await fixture(browser); await world.open();
    const background = () => page.evaluate(() => [document.documentElement.dataset.theme, getComputedStyle(document.body).backgroundColor]);
    const first = await background(); assert.equal(first[0], 'light'); await page.locator('#theme-toggle').click(); const second = await background(); assert.equal(second[0], 'dark'); assert.notEqual(second[1], first[1]);
    assert.deepEqual(await page.evaluate(inspect, {touch: false}), []);
    await page.goto(origin + '/login'); assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark'); assert.deepEqual(await page.evaluate(inspect, {touch: false}), []);
    return [page, world];
  },
  async 'keyboard: search, move, open, back, palette and key list'(browser) {
    const {page, world} = await fixture(browser, {locale: 'en-US'}); await world.open();
    await page.keyboard.press('/'); assert.equal(await focused(page), 'sandbox-search'); await page.keyboard.type('docs'); assert.equal(await rows(page).count(), 1);
    await page.keyboard.press('Escape'); await page.locator('#sandbox-search').fill(''); await rows(page).first().focus();
    const order = await rows(page).evaluateAll(list => list.map(item => item.dataset.open)); await page.keyboard.press('j'); assert.equal(await focused(page), order[1]); await page.keyboard.press('k'); assert.equal(await focused(page), order[0]);
    await page.keyboard.press('Enter'); await page.waitForFunction(() => document.getElementById('detail-dialog').open); await page.keyboard.press('Escape'); await page.waitForFunction(() => !document.getElementById('detail-dialog').open); assert.equal(await focused(page), order[0], 'focus returns to the row');
    await page.keyboard.press('Enter'); await page.locator('#detail-close').click(); await page.waitForFunction(id => document.activeElement?.dataset.open === id, order[0]); // closing by mouse returns there too
    await page.keyboard.press('ControlOrMeta+k'); await page.locator('#palette-dialog').waitFor(); await page.keyboard.type('research'); await page.keyboard.press('Enter'); await page.waitForFunction(() => document.getElementById('detail-title').textContent === 'research');
    await page.keyboard.press('Escape'); await page.keyboard.press('?'); await page.locator('#keys-dialog').waitFor(); await page.keyboard.press('Escape');
    return [page, world];
  },
  async 'terminal: first frame, typing, language switch and the way out'(browser) {
    const {page, world} = await fixture(browser); await world.open('/console/?instance=sbx-run');
    await page.locator('#terminal-connect, #terminal-empty-connect').filter({visible: true}).first().click(); await page.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('dev@research$'));
    const first = world.frames[0]; assert.equal(first.type, 'open'); assert.equal(first.csrf, 'fixture-csrf'); assert.ok(first.cols >= 20 && first.rows >= 5);
    await page.keyboard.type('jk/?'); await page.waitForTimeout(100); assert.equal(world.frames.filter(frame => frame.type === 'input').map(frame => Buffer.from(frame.data, 'base64').toString()).join(''), 'jk/?', 'letters belong to the program');
    await page.keyboard.press('Escape'); assert.ok(await page.locator('#detail-dialog').evaluate(dialog => dialog.open));
    await page.evaluate(() => window.hbxPrefs.setLang('en')); assert.match(await page.locator('.xterm-rows').innerText(), /dev@research/); assert.equal(world.frames.filter(frame => frame.type === 'open').length, 1, 'no reconnect');
    await page.locator('.xterm-helper-textarea').focus(); await page.keyboard.press('Control+Shift+Enter'); assert.ok(!await page.evaluate(() => document.activeElement.closest('.xterm')), 'the chord leaves the terminal');
    await page.locator('#detail-close').click(); await page.locator('#sandbox-rows [data-key="terminal:sbx-run"]').click(); await page.waitForFunction(() => document.querySelector('.xterm-rows')?.textContent.includes('dev@research$')); assert.equal(world.frames.filter(frame => frame.type === 'open').length, 2, 'the row button connects once');
    await page.locator('#tab-files').click(); await page.getByRole('button', {name: 'notes.md'}).click(); await page.waitForFunction(() => document.getElementById('preview-text').textContent === 'hello');
    return [page, world];
  },
  async 'create: pattern, request, server refusal in the chosen language'(browser) {
    const {page, world} = await fixture(browser, {locale: 'en-US'}); await world.open(); await page.locator('#create-open').click();
    for (const [value, valid] of [['Bad Name', false], ['-x', false], ['ok-2', true]]) { await page.locator('#vm-name').fill(value); assert.equal(await page.locator('#vm-name').evaluate(input => input.checkValidity()), valid, value); }
    await page.locator('#exit-offline').check();
    world.failCreate = [409, {error: {code: 'name_exists', message: '实例名称已存在'}}]; await page.locator('#create-submit').click(); await page.locator('#create-error').waitFor(); assert.doesNotMatch(await page.locator('#create-error').innerText(), /[\u4e00-\u9fff]/);
    world.failCreate = null; await page.locator('#create-submit').click(); await page.waitForFunction(() => !document.getElementById('create-dialog').open);
    const sent = world.posts.filter(post => post.key === 'POST /api/sandboxes').map(post => post.body); assert.equal(sent.length, 2); assert.deepEqual({...sent[0], request_id: ''}, {name: 'ok-2', node_id: 'node-1', egress: {mode: 'offline'}, vcpu: 2, memory_mib: 2048, request_id: ''}); assert.equal(sent[0].request_id, sent[1].request_id, 'the same request keeps its id');
    return [page, world];
  },
  async 'stop is one request; a role change can be undone; removal asks first'(browser) {
    const {page, world} = await fixture(browser, {locale: 'en-US'}); await world.open(); await page.locator('#sandbox-rows [data-key="stop:sbx-run"]').click(); await page.locator('#sandbox-rows [data-key="start:sbx-run"]').waitFor();
    assert.deepEqual(world.posts.map(post => post.key), ['POST /api/sandboxes/sbx-run/stop']); assert.match(world.posts[0].body.request_id, /^[a-zA-Z0-9-]{8,80}$/);
    await page.locator('#nav-members').click(); await page.locator('#member-rows select:enabled').selectOption('viewer'); await page.getByRole('button', {name: /Undo/}).click(); await page.waitForTimeout(300);
    assert.deepEqual(world.posts.slice(1).map(post => post.body), [{subject: 'user-2', role: 'viewer'}, {subject: 'user-2', role: 'operator'}]);
    const remove = page.locator('#member-rows tr', {hasText: 'Lin Mo'}).getByRole('button'); await remove.first().click(); await page.waitForTimeout(300); assert.equal(world.posts.length, 3, 'removing a member asks first'); await remove.first().click(); await page.waitForTimeout(300); assert.deepEqual(world.posts[3], {key: 'DELETE /api/workspaces/members', body: {subject: 'user-2'}});
    return [page, world];
  },
  async 'a viewer gets no write control'(browser) {
    const {page, world} = await fixture(browser, {role: 'viewer', locale: 'en-US'}); await world.open();
    for (const id of ['#create-open', '#limits-open', '#node-add-open', '#invites-section']) assert.ok(!await page.locator(id).isVisible() || await page.locator(id).isDisabled(), id);
    assert.equal(await page.locator('#sandbox-rows [data-key^="start:"]:enabled, #sandbox-rows [data-key^="stop:"]:enabled').count(), 0); await rows(page).first().click(); assert.ok(await page.locator('#terminal-connect').isDisabled() || !await page.locator('#terminal-connect').isVisible());
    return [page, world];
  },
};
for (const [width, height] of [[360, 740], [768, 1024], [1280, 800], [1920, 1080]]) {
  checks['every view and window fits ' + width + ' px in both languages and themes'] = async browser => {
    const touch = width < 1000; const all = []; let last;
    for (const [locale, colorScheme] of [['zh-CN', 'light'], ['en-US', 'dark']]) {
      const {page, world} = last = Object.assign(await fixture(browser, {width, height, locale, colorScheme, touch})); await world.open(); const bad = [];
      const look = async where => { await settle(page); for (const problem of await page.evaluate(inspect, {touch})) bad.push(where + ': ' + problem); };
      await look('list'); for (const view of ['nodes', 'storage', 'operations', 'members', 'sandboxes']) { await page.locator('.rail [data-view="' + view + '"]').click(); await page.waitForTimeout(150); await look(view); if (view === 'nodes') { await page.locator('[data-computer="node-1"]').click(); await page.waitForTimeout(150); await look('computer'); await page.keyboard.press('Escape'); } }
      for (const id of ['create', 'limits']) { await page.locator('#' + id + '-open').click(); await page.waitForTimeout(150); await look(id); await page.keyboard.press('Escape'); }
      await page.locator('[data-open="sbx-run"]').click(); await page.waitForTimeout(150); await look('sandbox'); for (const tab of ['files', 'storage', 'operations']) { await page.locator('#tab-' + tab).click(); await page.waitForTimeout(150); await look('tab ' + tab); }
      await page.locator('#share-open').click(); await page.waitForTimeout(150); await look('share'); await page.keyboard.press('Escape');
      await page.locator('#palette-open').click(); await page.waitForTimeout(150); await look('palette'); await page.keyboard.press('Escape'); await page.locator('#account-open').click(); await page.waitForTimeout(150); await look('account'); await page.keyboard.press('Escape');
      await page.evaluate(() => { const dialog = document.getElementById('detail-dialog'); if (dialog.open) document.getElementById('detail-close').click(); }); world.down = true; await page.locator('#refresh').click(); await page.locator('#global-error').waitFor(); for (const view of ['sandboxes', 'nodes']) { await page.locator('.rail [data-view="' + view + '"]').click(); await look('server down, ' + view); } world.down = false;
      await page.goto(origin + '/login?error=denied&next=%2Fconsole%2F'); await page.waitForTimeout(150); await look('sign-in');
      all.push(...[...new Set(bad)].map(problem => locale + ' ' + colorScheme + ' ' + problem)); await finish(page, world);
    }
    assert.deepEqual(all, []);
    return [last.page, last.world];
  };
}

// Runs in the page: the start or the end of each column has to be the same in all rows of a list.
function columns([list, rowsOf]) {
  const spread = values => Math.max(...values) - Math.min(...values); const found = new Map();
  const content = item => { if (/^(BUTTON|SELECT|METER|INPUT)$/.test(item.tagName) && !item.matches('.row-open, .file-name, .op-title')) return item.getBoundingClientRect(); const range = document.createRange(); range.selectNodeContents(item); const outer = item.getBoundingClientRect(); const parts = [...range.getClientRects()].filter(rect => rect.width > 0.5 && rect.height > 1); return parts.length ? {left: Math.max(outer.left, Math.min(...parts.map(rect => rect.left))), right: Math.min(outer.right, Math.max(...parts.map(rect => rect.right)))} : null; };
  const kind = item => (item.dataset.key || '').split(':')[0].replace('start', 'stop') || item.classList[0] || item.tagName.toLowerCase();
  const rows = [...document.querySelectorAll(rowsOf)].filter(row => row.checkVisibility() && row.getBoundingClientRect().height);
  for (const row of rows) {
    const cells = [...row.children].flatMap((cell, index) => (getComputedStyle(cell).display === 'contents' ? [...cell.children] : [cell]).map((part, at) => [part, 'column ' + (index + 1) + (at ? '.' + (at + 1) : '')])).flatMap(([cell, column]) => { const name = row.tagName === 'TR' ? column : kind(cell); const inner = [...cell.querySelectorAll('.bar, select, meter, .row-actions > button, .cell-actions > button, .member-controls > button, .share-row-controls > button, td > button.text-button')].filter(item => !item.parentElement.closest('.bar') || item.matches('.bar')); const parts = inner.map((item, at) => [name + ' ' + (item.matches('.bar') ? 'bar ' + at : kind(item)), item]); return cell.matches('.row-actions, .share-row-controls') || cell.querySelector('.cell-actions, .member-controls') ? parts : [[name, cell], ...parts]; });
    for (const [name, cell] of cells) { const rect = cell.checkVisibility() && content(cell); if (rect && rect.right - rect.left > 1) { if (!found.has(name)) found.set(name, []); found.get(name).push({left: rect.left, right: rect.right, row: row.textContent.trim().slice(0, 14)}); } }
  }
  const problems = rows.length < 2 ? [list + ': only ' + rows.length + ' rows'] : [];
  for (const [name, edges] of found) { const left = spread(edges.map(edge => edge.left)), right = spread(edges.map(edge => edge.right)); if (Math.min(left, right) > 0.5) problems.push(list + ', ' + name + ': starts differ by ' + left.toFixed(1) + ' px, ends by ' + right.toFixed(1) + ' px (' + edges.map(edge => edge.row + ' ' + edge.left.toFixed(0) + '-' + edge.right.toFixed(0)).join(', ').slice(0, 160) + ')'); }
  return problems;
}
// Meters and figures stand in a grid: no more different starts than items in its first line.
function grid([list, items]) {
  const rects = [...document.querySelectorAll(items)].filter(item => item.checkVisibility()).map(item => item.getBoundingClientRect()); if (rects.length < 2) return [list + ': only ' + rects.length + ' items'];
  const starts = values => values.map(rect => rect.left).sort((a, b) => a - b).filter((value, at, all) => !at || value - all[at - 1] > 0.5).length; const first = rects.filter(rect => Math.abs(rect.top - rects[0].top) < 2);
  return starts(rects) > first.length ? [list + ': ' + starts(rects) + ' different starts in ' + first.length + ' columns'] : [];
}
// No name of a dictionary entry may show up instead of its words, not even in a label or a hidden part.
function rawKeys() {
  const areas = new Set(Object.keys(hbxWords).map(key => key.split('.')[0])); const raw = value => { const word = String(value || '').trim(); return /^[a-z][a-zA-Z]*(\.[a-zA-Z0-9_]+)+$/.test(word) && areas.has(word.split('.')[0]); }; const found = [];
  for (const item of document.querySelectorAll('body *')) { for (const key of ['aria-label', 'title', 'placeholder', 'aria-valuetext', 'alt']) if (raw(item.getAttribute(key))) found.push(key + ' ' + item.getAttribute(key)); for (const part of item.childNodes) if (part.nodeType === 3 && !/^(SCRIPT|STYLE)$/.test(item.tagName) && raw(part.data)) found.push('text ' + part.data.trim()); }
  return [...new Set(found)];
}

const tables = {sandboxes: '#sandbox-rows .row', computers: '#node-cards .row', activity: '#operation-rows tr', members: '#member-rows tr', invites: '#invite-rows tr', inside: '#computer-dialog .row', shares: '#share-list .share-row', files: '#file-list tbody tr', storage: '#mount-status .mount-item', history: '#detail-operations > *', palette: '#palette-list .palette-item', claims: '#node-claims .node-claim'};
checks['columns are straight in every list and no internal name shows'] = async browser => {
  const bad = []; let last;
  for (const width of [360, 390, 768, 1024, 1440, 1920]) for (const locale of ['zh-CN', 'en-US']) {
    const {page, world} = last = await fixture(browser, {width, height: 900, locale, touch: width < 1000}); world.fill(); await world.open();
    const note = list => bad.push(...list.map(problem => width + ' ' + locale + ' ' + problem)); const look = async name => { await settle(page); note(await page.evaluate(columns, [name, tables[name]])); note(await page.evaluate(rawKeys)); };
    const go = async view => { await page.locator('.rail [data-view="' + view + '"]').click(); await page.waitForTimeout(150); };
    await look('sandboxes'); await page.locator('#sandbox-grouping').selectOption('computer'); await look('sandboxes'); await page.locator('#sandbox-grouping').selectOption('status');
    await page.locator('[data-open="sbx-run"]').click(); if (width >= 1000) await look('sandboxes'); await page.locator('#tab-operations').click(); await look('history'); await page.locator('#tab-storage').click(); await page.waitForTimeout(150); await look('storage'); await page.locator('#tab-files').click(); await page.waitForTimeout(150); await look('files');
    await page.locator('#share-open').click(); await page.waitForTimeout(150); await look('shares'); await page.keyboard.press('Escape'); await page.locator('#detail-close').click();
    await go('nodes'); await look('computers'); await page.locator('[data-computer="node-1"]').click(); await page.waitForTimeout(150); if (width >= 1000) await look('computers'); await look('inside'); await page.locator('#computer-close').click(); await page.locator('#node-add-open').click(); await page.locator('.node-claim').first().waitFor(); await look('claims'); await page.keyboard.press('Escape');
    await go('operations'); await look('activity'); await go('members'); await page.waitForTimeout(150); await look('members'); await look('invites'); note(await page.evaluate(grid, ['quotas', '#members-quotas-body .quota-meter-item'])); note(await page.evaluate(grid, ['usage', '#members-metering-body .metering-stat']));
    await page.locator('#palette-open').click(); await page.waitForTimeout(150); await look('palette'); await page.keyboard.press('Escape');
    await finish(page, world);
  }
  assert.deepEqual([...new Set(bad)], []); return [last.page, last.world];
};

checks['people have names where the workspace knows them, and only there'] = async browser => {
  const {page, world} = await fixture(browser, {locale: 'en-US'}); world.fill(); world.addWorkspace(); await world.open(); const list = page.locator('#sandbox-rows');
  await page.waitForFunction(() => document.getElementById('sandbox-rows').textContent.includes('Lin Mo')); assert.match(await list.innerText(), /user-9/, 'an unknown person keeps the id'); assert.doesNotMatch(await list.innerText(), /user-2/);
  const find = async words => { await page.locator('#sandbox-search').fill(words); await settle(page); return rows(page).evaluateAll(items => items.map(item => item.dataset.open)); };
  assert.deepEqual(await find('lin mo'), ['sbx-long'], 'the search finds the name'); assert.deepEqual(await find('user-2'), ['sbx-long'], 'and still the id'); await find('');
  await page.locator('#workspace-switcher button').first().click(); await page.locator('#workspace-list button', {hasText: 'Other'}).click(); await page.locator('#sandbox-rows [data-open="sbx-other"]').waitFor(); await page.waitForTimeout(300);
  assert.match(await list.innerText(), /user-2/, 'this workspace knows only the id'); assert.ok(!(await page.content()).includes('Lin Mo'), 'no name stays from the workspace before');
  return [page, world];
};
checks['share by keyboard: save and undo keep the focus in the dialog'] = async browser => {
  const {page, world} = await fixture(browser, {locale: 'en-US'}); await world.open('/console/?instance=sbx-run'); await page.locator('#share-open').click(); const row = page.locator('#share-list .share-row'); await row.waitFor();
  const inside = () => page.evaluate(() => document.activeElement !== document.body && Boolean(document.activeElement.closest('#share-dialog')));
  await row.locator('select').selectOption('view'); await row.getByRole('button', {name: /Save/}).focus(); await page.keyboard.press('Enter'); const undo = page.getByRole('button', {name: /Undo/}); await undo.waitFor(); await settle(page); assert.ok(await inside(), 'after saving');
  await undo.focus(); await page.keyboard.press('Enter'); await page.waitForFunction(() => document.querySelector('#share-list select').value === 'use'); await page.waitForTimeout(200); assert.ok(await inside(), 'after undo');
  assert.deepEqual(world.posts.map(post => post.body), [{subject: 'user-2', permission: 'view'}, {subject: 'user-2', permission: 'use'}]); return [page, world];
};
checks['node version advice stays read-only and switches languages'] = async browser => {
  const {page, world} = await fixture(browser);
  await world.open(); await page.locator('.rail [data-view="nodes"]').click();
  const stamp = page.locator('#node-cards [data-id="node-1"] .version-stamp');
  assert.match(await stamp.innerText(), /v1\.3\.0 → v1\.4\.0 · 待安全修复/);
  await page.locator('[data-computer="node-1"]').click();
  assert.match(await page.locator('#computer-body').innerText(), /2027-02-28T00:00:00Z/);
  await page.evaluate(() => window.hbxPrefs.setLang('en'));
  assert.match(await page.locator('#computer-body').innerText(), /Security fix needed/);
  assert.equal(world.posts.length, 0);
  return [page, world];
};

checks['a page that could not load says only that'] = async browser => {
  for (const [locale, wrong] of [['zh-CN', /操作记录|重复提交/], ['en-US', /Check Activity|send it again/]]) {
    const {page, world} = await fixture(browser, {locale}); await world.open(); world.down = true; await page.locator('#refresh').click(); await page.locator('[role="alert"]').filter({visible: true}).first().waitFor();
    const words = await page.locator('[role="alert"]').filter({visible: true}).first().innerText(); assert.doesNotMatch(words, wrong); assert.doesNotMatch(words, locale === 'zh-CN' ? /backend|unavailable/ : /[\u4e00-\u9fff]/); await finish(page, world);
  }
  const {page, world} = await fixture(browser); world.fill(); await world.open(); await page.locator('.rail [data-view="nodes"]').click(); await page.waitForTimeout(150); assert.doesNotMatch(await page.locator('#node-cards').innerText(), /free disk/, 'every known reason is translated');
  return [page, world];
};

async function finish(page, world) {
  assert.deepEqual(world.errors, [], 'page errors'); assert.deepEqual(world.outside, [], 'outside requests');
  if (!page.isClosed()) await page.context().close();
}

async function run() {
  const browser = await chromium.launch({headless: true, executablePath: process.env.CHROME_PATH || undefined});
  const passed = []; const failed = []; const only = process.argv[2];
  try {
    for (const [name, check] of Object.entries(checks)) {
      if (only && !name.includes(only)) continue;
      try { await finish(...await check(browser)); passed.push(name); } catch (error) { failed.push(name); console.error('FAILED ' + name + '\n' + error.message); }
      await Promise.allSettled(browser.contexts().map(context => context.close()));
    }
  } finally { await browser.close(); }
  const report = {status: failed.length ? 'failed' : 'passed', evidence: 'synthetic UI fixture only; no live backend, IdP, credentials, or VM access', passed, failed};
  if (process.env.CONSOLE_UI_REPORT) { fs.mkdirSync(path.dirname(path.resolve(process.env.CONSOLE_UI_REPORT)), {recursive: true}); fs.writeFileSync(process.env.CONSOLE_UI_REPORT, JSON.stringify(report, null, 2) + '\n'); }
  console.log(JSON.stringify(report, null, 2)); if (failed.length) process.exitCode = 1;
}

run().catch(error => { console.error(error.stack); process.exitCode = 1; });
