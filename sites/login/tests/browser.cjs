'use strict';

// Synthetic browser regression only. Uses shipped UI assets with in-memory API
// responses; never contacts an external IdP, control plane, or a VM.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const root = path.resolve(__dirname, '../..');
const origin = 'https://entry-auth-fixture.invalid';
const sandbox = {
  id: 'sbx-auth-fixture', name: 'auth-fixture', node_id: 'node-fixture', runtime: 'mac-vz',
  owner: 'fixture-user', access: {view: true, use: true, manage: true, share: true, delete: true},
  environment: {id: 'fixture-environment', arch: 'arm64'},
  resources: {vcpu: 2, memory_mib: 2048, disk_gib: 1},
  observed: 'running', desired: 'running', readiness: 'ready', generation: 1, boot_id: 'fixture-boot', mounts: [],
};
const privateText = 'PRIVATE_FIXTURE_FILE_CONTENT';
const deepLink = `/console/?instance=${sandbox.id}&tab=files`;

function assetFor(urlPath) {
  if (['/console', '/console/', '/console/index.html'].includes(urlPath)) return path.join(root, 'console/index.html');
  if (['/login', '/login/'].includes(urlPath)) return path.join(root, 'login/index.html');
  const files = {
    '/brand.css': 'landing/dist/brand.css', '/favicon.svg': 'landing/dist/favicon.svg',
    '/login/app.js': 'login/app.js', '/login/styles.css': 'login/styles.css',
    '/console/app.js': 'console/app.js', '/console/styles.css': 'console/styles.css',
    '/console/prefs.js': 'console/prefs.js', '/console/theme.css': 'console/theme.css', '/console/i18n.js': 'console/i18n.js',
    '/console/work.js': 'console/work.js', '/console/favicon.svg': 'console/favicon.svg',
    '/console/vendor/xterm/xterm.js': 'console/vendor/xterm/xterm.js',
    '/console/vendor/xterm/xterm.css': 'console/vendor/xterm/xterm.css',
    '/console/vendor/xterm/addon-fit.js': 'console/vendor/xterm/addon-fit.js',
  };
  return files[urlPath] ? path.join(root, files[urlPath]) : null;
}

async function fixture(browser, mode = 'sso', options = {}) {
  const context = await browser.newContext({locale: 'zh-CN', viewport: {width: 1440, height: 1000}, reducedMotion: 'reduce', ...options});
  const page = await context.newPage();
  const state = {expired: false, logoutCalls: 0, unexpectedRequests: [], errors: []};
  page.on('pageerror', error => state.errors.push(error.message));
  // Observe the real DOM at navigation, before the old document is discarded.
  // Persist only empty-state assertions, never tokens or fixture file contents.
  await page.addInitScript(() => {
    window.addEventListener('pagehide', () => {
      if (!location.pathname.startsWith('/console')) return;
      const text = id => document.getElementById(id)?.textContent || '';
      sessionStorage.setItem('auth-fixture-cleanup', JSON.stringify({
        previewEmpty: text('preview-text') === '', titleEmpty: text('detail-title') === '',
        technicalEmpty: text('detail-technical') === '', filesEmpty: text('file-list') === '',
        rowsEmpty: text('sandbox-rows') === '', terminalEmpty: text('terminal-host') === '',
        identityCleared: text('identity-name') === '尚未登录',
        detailClosed: !document.getElementById('detail-dialog')?.open,
      }));
    });
  });
  await page.route('**/*', async route => {
    try {
      const request = route.request();
      const url = new URL(request.url());
      const respond = (status, json) => route.fulfill({status, json});
      if (url.origin !== origin) {
        state.unexpectedRequests.push(request.method() + ' ' + url.origin + url.pathname);
        return route.abort();
      }
      const asset = assetFor(url.pathname);
      if (asset && request.method() === 'GET') return route.fulfill({path: asset});
      if (url.pathname === '/auth/config') return mode === 'sso'
        ? respond(200, {mode: 'sso', login_url: '/auth/login'})
        : respond(404, {error: {message: 'Local demo has no enterprise login endpoint'}});
      if (mode === 'local-demo' || state.expired) return respond(401, {error: {message: mode === 'local-demo' ? '请用本地启动命令生成的控制台链接登录' : 'Fixture session expired'}});
      if (url.pathname === '/api/session' && request.method() === 'GET') return respond(200, {csrf: 'fixture-csrf', user: {subject: 'fixture-user', role: 'operator', project: 'fixture-project'}});
      if (url.pathname === '/api/state' && request.method() === 'GET') return respond(200, {
        nodes: [{id: 'node-fixture', name: 'Fixture Node', online: true, capabilities: [{runtime: 'mac-vz', available: true, network_isolation: true}]}],
        sandboxes: [sandbox], operations: [], storage: [], limits: {max_vms: 2}, project: 'fixture-project',
      });
      if (url.pathname === `/api/sandboxes/${sandbox.id}/files` && request.method() === 'POST') {
        const body = request.postDataJSON();
        return respond(200, body.action === 'read'
          ? {path: '/workspace/private.txt', text: privateText, size: privateText.length}
          : {path: '/workspace', root: '/workspace', entries: [{name: 'private.txt', path: '/workspace/private.txt', type: 'file', size: privateText.length}]});
      }
      if (url.pathname === '/auth/logout' && request.method() === 'POST') {
        assert.equal(request.headers()['x-csrf-token'], 'fixture-csrf');
        state.logoutCalls++;
        return respond(200, {ok: true});
      }
      // A server without quotas and usage: the console asks once and goes on.
      if (['/api/workspaces/quotas', '/api/workspaces/metering'].includes(url.pathname) && request.method() === 'GET') return respond(404, {error: {message: 'Not supported here'}});
      state.unexpectedRequests.push(request.method() + ' ' + url.pathname);
      return respond(404, {error: {message: 'Fixture route not supplied'}});
    } catch (error) {
      state.errors.push(error.message);
      await route.abort().catch(() => {});
    }
  });
  return {context, page, state};
}

async function openPrivatePreview(page) {
  await page.goto(origin + deepLink, {waitUntil: 'networkidle'});
  await page.getByRole('button', {name: 'private.txt', exact: true}).click();
  await page.waitForFunction(expected => document.getElementById('preview-text').textContent === expected, privateText);
  assert.equal(await page.locator('#detail-dialog').evaluate(dialog => dialog.open), true);
}

async function assertCleanup(page) {
  const cleanup = await page.evaluate(() => JSON.parse(sessionStorage.getItem('auth-fixture-cleanup')));
  assert.ok(cleanup, 'old console document did not report navigation cleanup');
  assert.ok(Object.values(cleanup).every(Boolean), JSON.stringify(cleanup));
  assert.equal(await page.locator('#detail-dialog').count(), 0, 'login must use its own document');
  assert.doesNotMatch(await page.locator('body').innerText(), new RegExp(privateText));
}

async function run() {
  const browser = await chromium.launch({headless: true, executablePath: process.env.CHROME_PATH || undefined});
  const checks = [];
  const fixtures = [];
  try {
    const logout = await fixture(browser); fixtures.push(logout);
    await openPrivatePreview(logout.page);
    await logout.page.locator('#detail-close').click();
    await logout.page.locator('#account-open').click();
    await logout.page.locator('#logout').click();
    await logout.page.waitForURL(origin + '/login?reason=signed-out');
    await logout.page.locator('#login-notice').waitFor({state: 'visible'});
    assert.equal(logout.state.logoutCalls, 1);
    assert.match(await logout.page.locator('#login-notice').innerText(), /已退出/);
    assert.equal(await logout.page.locator('#login-label').innerText(), '使用 GitHub 登录');
    assert.doesNotMatch(await logout.page.locator('body').innerText(), /企业 SSO|企业账号|团队管理员/);
    await assertCleanup(logout.page);
    checks.push('Authenticated console logout makes one CSRF-bound request, clears private DOM, and opens the standalone signed-out login page');

    const expiry = await fixture(browser); fixtures.push(expiry);
    await openPrivatePreview(expiry.page);
    expiry.state.expired = true;
    await expiry.page.locator('#files-refresh').click();
    await expiry.page.waitForURL(url => url.pathname === '/login' && url.searchParams.get('reason') === 'expired');
    const returned = new URL(expiry.page.url());
    assert.equal(returned.searchParams.get('next'), deepLink);
    await expiry.page.locator('#login-notice').waitFor({state: 'visible'});
    assert.match(await expiry.page.locator('#login-notice').innerText(), /登录已过期/);
    const continueLink = new URL(await expiry.page.locator('#login-submit').getAttribute('href'), origin);
    assert.equal(continueLink.pathname, '/auth/login');
    assert.equal(continueLink.searchParams.get('next'), deepLink);
    await assertCleanup(expiry.page);
    checks.push('An API 401 clears the populated private file/details DOM and retains instance and tab through the dedicated expired-login page');

    const local = await fixture(browser, 'local-demo'); fixtures.push(local);
    await local.page.goto(origin + '/console/', {waitUntil: 'networkidle'});
    await local.page.waitForFunction(() => document.getElementById('global-error').textContent.includes('启动命令'));
    assert.equal(local.page.url(), origin + '/console/');
    assert.equal(await local.page.locator('#login-submit').count(), 0);
    assert.equal(await local.page.locator('#create-open').isDisabled(), true);
    checks.push('Local demo with a missing enterprise auth endpoint remains in the console with its local bootstrap guidance');

    const reader = await fixture(browser, 'sso', {locale: 'en-GB', colorScheme: 'dark', viewport: {width: 360, height: 740}}); fixtures.push(reader);
    const login = reader.page, shown = selector => login.locator(selector).innerText();
    await login.goto(origin + '/login?error=denied&next=' + encodeURIComponent(deepLink), {waitUntil: 'networkidle'});
    assert.equal(await shown('h1'), 'Sign in to Hybridbox'); assert.equal(await login.title(), 'Sign in · Hybridbox');
    assert.equal(await shown('#login-label'), 'Sign in with GitHub'); assert.match(await shown('#login-notice'), /no access.*owner/);
    assert.doesNotMatch(await login.locator('main').innerText(), /\p{Script=Han}/u);
    const ground = () => login.evaluate(() => getComputedStyle(document.body).backgroundColor);
    assert.equal(await ground(), 'rgb(0, 0, 0)');
    await login.getByRole('button', {name: '中文'}).click(); await login.getByRole('button', {name: '切换黑白主题'}).click();
    assert.equal(await shown('h1'), '登录 Hybridbox'); assert.match(await shown('#login-notice'), /联系它的所有者/); assert.equal(await login.title(), '登录 · Hybridbox');
    assert.equal(await login.evaluate(() => document.documentElement.lang), 'zh-CN'); assert.equal(await ground(), 'rgb(255, 255, 255)');
    assert.ok(await login.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'login scrolls sideways at 360 px');
    await login.reload({waitUntil: 'networkidle'}); assert.equal(await shown('#login-label'), '使用 GitHub 登录');
    await login.goto(origin + '/console/', {waitUntil: 'networkidle'});
    assert.deepEqual(await login.evaluate(() => [document.documentElement.lang, document.documentElement.dataset.theme]), ['zh-CN', 'light']);
    checks.push('Login follows the browser language and theme, switches both in place, and shares the choice with the console');

    for (const {state} of fixtures) {
      assert.deepEqual(state.errors, [], 'browser JavaScript errors');
      assert.deepEqual(state.unexpectedRequests, [], 'fixture attempted unapproved network requests');
    }
    const report = {status: 'passed', evidence: 'synthetic UI fixture only; no live backend, IdP, credentials, or VM access', checks};
    const output = process.env.AUTH_UI_REPORT;
    if (output) { fs.mkdirSync(path.dirname(path.resolve(output)), {recursive: true}); fs.writeFileSync(output, JSON.stringify(report, null, 2) + '\n'); }
    console.log(JSON.stringify(report, null, 2));
  } finally {
    await Promise.allSettled(fixtures.map(({context}) => context.close()));
    await browser.close();
  }
}

run().catch(error => { console.error(error.stack); process.exitCode = 1; });
