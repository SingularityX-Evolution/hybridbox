'use strict';

// Headless checks of the folder that site.mjs builds for the static host: what a
// crawler sees without JavaScript, and that the pages still work with it.
// A small server stands in for the host: folder indexes, /404.html with status
// 404 for unknown paths, and the /docs redirects from _redirects.
// Usage: node sites/landing/tests/site.cjs   (PLAYWRIGHT_MODULE, CHROME_PATH as for browser.cjs)
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const playwright = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2', '.webp': 'image/webp', '.png': 'image/png', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml',
  '.md': 'text/markdown; charset=utf-8', '.sh': 'text/plain; charset=utf-8', '.ps1': 'text/plain; charset=utf-8',
};

function serve(root) {
  const redirects = fs.readFileSync(path.join(root, '_redirects'), 'utf8').split('\n').filter(line => line && !line.startsWith('#')).map(line => line.split(/\s+/));
  return http.createServer((request, response) => {
    const url = new URL(request.url, 'http://localhost');
    for (const [from, to, status] of redirects) {
      const splat = from.endsWith('/*') && url.pathname.startsWith(from.slice(0, -1)) ? url.pathname.slice(from.length - 1) : null;
      if (url.pathname === from || splat !== null) {
        response.writeHead(Number(status), {location: to.replace(':splat', splat || '')});
        return response.end();
      }
    }
    let file = path.join(root, decodeURIComponent(url.pathname));
    if (!file.startsWith(root)) { response.writeHead(400); return response.end(); }
    if (url.pathname.endsWith('/')) file = path.join(file, 'index.html');
    else if (fs.existsSync(file) && fs.statSync(file).isDirectory()) { response.writeHead(308, {location: url.pathname + '/'}); return response.end(); }
    let status = 200;
    if (!fs.existsSync(file) || !fs.statSync(file).isFile()) { file = path.join(root, '404.html'); status = 404; }
    response.writeHead(status, {'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'x-content-type-options': 'nosniff'});
    fs.createReadStream(file).pipe(response);
  });
}

async function open(browser, origin, pathname, options = {}) {
  const {javaScriptEnabled = true, width = 1440, height = 900, storage} = options;
  const context = await browser.newContext({viewport: {width, height}, javaScriptEnabled});
  const page = await context.newPage();
  const log = {errors: [], foreign: [], failed: []};
  page.on('pageerror', error => log.errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') log.errors.push(message.text()); });
  page.on('request', request => { if (!request.url().startsWith(origin + '/') && !/^(data|blob):/.test(request.url())) log.foreign.push(request.url()); });
  page.on('response', response => { if (response.url().startsWith(origin + '/') && response.status() >= 400 && !response.url().includes('/missing')) log.failed.push(response.url() + ' ' + response.status()); });
  await page.addInitScript(saved => {
    window.violations = [];
    document.addEventListener('securitypolicyviolation', event => window.violations.push(event.violatedDirective + ' ' + event.blockedURI));
    if (saved) localStorage.setItem('hybridbox-language', saved);
  }, storage || null);
  const response = await page.goto(origin + pathname);
  return {page, log, response, close: () => context.close()};
}

async function clean(page, log, label) {
  assert.deepEqual(log.errors, [], label + ': errors');
  assert.deepEqual(log.foreign, [], label + ': external requests');
  assert.deepEqual(log.failed, [], label + ': failed responses');
  if (await page.evaluate(() => 'violations' in window)) assert.deepEqual(await page.evaluate(() => window.violations), [], label + ': policy violations');
}

const overflow = page => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);

async function withoutScript(browser, origin) {
  const expected = {
    '/en/': ['Share one computer. Use a whole cluster.', 'Linux and Apple Silicon Mac machines', 'Firecracker v1.17.0', 'Lima 2.2.1', 'hosted Beta console', 'roadmap (M3)'],
    '/zh/': ['共享一台电脑，用上整个集群。', 'Linux 与 Apple Silicon Mac 机器', 'Firecracker v1.17.0', 'Lima 2.2.1', '托管 Beta 控制台', '路线图中（M3）'],
  };
  for (const [pathname, facts] of Object.entries(expected)) {
    const {page, close} = await open(browser, origin, pathname, {javaScriptEnabled: false});
    assert.ok(await page.locator('h1').isVisible(), pathname + ': h1');
    const body = (await page.locator('body').innerText()).replaceAll('\u200b', '');
    for (const fact of facts) assert.ok(body.includes(fact), pathname + ': says ' + fact);
    for (const id of ['top', 'network', 'snapshots', 'security', 'platforms', 'start']) {
      assert.ok((await page.locator('#' + id).innerText()).trim().length > 40, pathname + ': #' + id + ' readable');
    }
    assert.equal(await page.locator('a[data-lang="zh"]').getAttribute('href'), '/zh/');
    assert.equal(await page.locator('a[data-lang="en"]').getAttribute('href'), '/en/');
    await close();
  }
  for (const pathname of ['/en/docs/what-is-hybridbox/', '/zh/docs/compare/e2b/', '/en/docs/security/creator-egress/']) {
    const {page, close} = await open(browser, origin, pathname, {javaScriptEnabled: false});
    assert.ok(await page.locator('h1').isVisible(), pathname + ': h1');
    assert.ok((await page.locator('article').innerText()).length > 1500, pathname + ': article text');
    await close();
  }
}

async function withScript(browser, origin) {
  for (const [pathname, lang, storage] of [['/en/', 'en', 'zh'], ['/zh/', 'zh', 'en'], ['/', 'en', null]]) {
    const label = 'script ' + pathname;
    const {page, log, close} = await open(browser, origin, pathname, {storage});
    await page.waitForSelector('html[data-ready="true"]', {state: 'attached', timeout: 20000});
    assert.equal(await page.getAttribute('html', 'lang'), lang === 'zh' ? 'zh-CN' : 'en', label + ': the page keeps its language');
    assert.equal(await page.locator(`a[data-lang="${lang}"]`).first().getAttribute('aria-current'), 'true', label + ': current language marked');
    await page.waitForLoadState('networkidle');
    assert.equal(await overflow(page), 0, label + ': overflow');
    await clean(page, log, label);
    await close();
  }
  // The language link moves between the pages and is remembered.
  {
    const {page, log, close} = await open(browser, origin, '/en/');
    await page.waitForSelector('html[data-ready="true"]', {state: 'attached', timeout: 20000});
    await Promise.all([page.waitForURL(origin + '/zh/'), page.locator('a[data-lang="zh"]:visible').first().click()]);
    await page.waitForSelector('html[data-ready="true"]', {state: 'attached', timeout: 20000});
    assert.equal(await page.getAttribute('html', 'lang'), 'zh-CN');
    assert.match(await page.locator('h1').innerText(), /\p{Script=Han}/u);
    await page.goto(origin + '/');
    await page.waitForURL(origin + '/zh/');
    await clean(page, log, 'language link');
    await close();
  }
  for (const [pathname, width] of [['/en/docs/', 1440], ['/zh/docs/guides/mac-linux-sandbox-pool/', 390], ['/en/docs/api/', 390], ['/en/docs/compare/e2b/', 768]]) {
    const label = 'docs ' + pathname + ' ' + width;
    const {page, log, response, close} = await open(browser, origin, pathname, {width});
    assert.equal(response.status(), 200, label);
    await page.waitForLoadState('networkidle');
    assert.equal(await overflow(page), 0, label + ': overflow');
    assert.equal(await page.locator('h1').count(), 1, label + ': one h1');
    await clean(page, log, label);
    await close();
  }
}

async function hostRules(browser, origin) {
  const {page, response, close} = await open(browser, origin, '/missing/page');
  assert.equal(response.status(), 404, 'unknown paths return 404');
  assert.match(await page.locator('h1').innerText(), /Page not found/);
  await close();
  for (const pathname of ['/docs', '/docs/', '/docs/quickstart']) {
    const result = await fetch(origin + pathname, {redirect: 'manual'});
    assert.equal(result.status, 301, pathname);
    assert.match(result.headers.get('location'), /^\/en\/docs\//, pathname);
  }
  for (const [pathname, pattern] of [['/robots.txt', /^User-agent: Googlebot/], ['/llms.txt', /^# Hybridbox\n/], ['/sitemap.xml', /^<\?xml/], ['/en/docs/what-is-hybridbox.md', /^# What is Hybridbox\?/]]) {
    const result = await fetch(origin + pathname);
    assert.equal(result.status, 200, pathname);
    assert.match(await result.text(), pattern, pathname);
  }
}

async function main() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hybridbox-site-'));
  execFileSync(process.execPath, [path.join(__dirname, '..', 'scripts', 'site.mjs'), '--out', root], {stdio: 'inherit'});
  const server = serve(root);
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = 'http://127.0.0.1:' + server.address().port;
  const name = process.env.BROWSER || 'chromium';
  const browser = await playwright[name].launch({
    executablePath: process.env.CHROME_PATH,
    args: name === 'chromium' ? ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist'] : [],
  });
  const failures = [];
  try {
    for (const [label, check] of Object.entries({'without script': withoutScript, 'with script': withScript, 'host rules': hostRules})) {
      try { await check(browser, origin); console.log(label + ': passed'); } catch (error) { failures.push(label); console.error(label + ': FAILED ' + error.message); }
    }
  } finally {
    await browser.close();
    server.close();
    fs.rmSync(root, {recursive: true, force: true});
  }
  if (failures.length) process.exitCode = 1;
}

main().catch(error => { console.error(error); process.exitCode = 1; });
