'use strict';

// Browser checks for the landing page. Pages come from the real enterprise bridge
// (serve.py), so the allowlist, content types and policy header are the shipped ones.
// demos.json lists each demo's steps. Nothing here contacts a machine or the network.
const assert = require('node:assert/strict');
const {spawn, execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const playwright = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

const root = path.resolve(__dirname, '..');
const python = process.env.PYTHON || 'python3';
const plan = JSON.parse(fs.readFileSync(path.join(__dirname, 'demos.json'), 'utf8'));
const SECTIONS = ['top', 'use', 'request', 'network', 'snapshots', 'pool', 'teams', 'security', 'platforms', 'start'];
const WIDTHS = [[390, 844], [768, 1024], [1440, 900], [1920, 1080]];
const CONSOLE = 'https://app.hybridbox.singularity-x.ai/console/';
const COMMANDS = {
  sh: 'curl -fsSL https://hybridbox.singularity-x.ai/install.sh | sh',
  ps: 'irm https://hybridbox.singularity-x.ai/install.ps1 | iex',
};
const TYPES = {
  html: 'text/html; charset=utf-8', js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8',
  svg: 'image/svg+xml', woff2: 'font/woff2', webp: 'image/webp', avif: 'image/avif', png: 'image/png',
};

// Runs in the page before its own scripts.
function instrument({noWebGL}) {
  window.checks = {copied: [], violations: []};
  document.addEventListener('securitypolicyviolation', event => window.checks.violations.push(event.violatedDirective + ' ' + event.blockedURI));
  const clipboard = {writeText: async text => { window.checks.copied.push(text); }};
  Object.defineProperty(navigator, 'clipboard', {configurable: true, get: () => clipboard});
  if (noWebGL) {
    for (const type of [window.HTMLCanvasElement, window.OffscreenCanvas]) {
      if (!type) continue;
      const original = type.prototype.getContext;
      type.prototype.getContext = function (kind, ...rest) {
        return /webgl/i.test(kind) ? null : original.call(this, kind, ...rest);
      };
    }
  }
}

async function open(browser, origin, options = {}) {
  const {width = 1440, height = 900, lang = 'en', noWebGL = false, url, ...rest} = options;
  const context = await browser.newContext({viewport: {width, height}, ...rest});
  const page = await context.newPage();
  const log = {errors: [], foreign: [], bytes: 0, failed: []};
  page.on('pageerror', error => log.errors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') log.errors.push(message.text()); });
  page.on('request', request => {
    if (!request.url().startsWith(origin + '/') && !/^(data|blob):/.test(request.url())) log.foreign.push(request.url());
  });
  page.on('response', response => {
    if (!response.url().startsWith(origin + '/')) return;
    const name = new URL(response.url()).pathname;
    const type = response.headers()['content-type'];
    const wanted = TYPES[name === '/' ? 'html' : name.split('.').pop()];
    if (response.status() !== 200 || type !== wanted) log.failed.push(name + ' ' + response.status() + ' ' + type);
    log.bytes += Number(response.headers()['content-length'] || 0);
  });
  await page.addInitScript(instrument, {noWebGL});
  await page.goto(url || origin + '/?lang=' + lang);
  await page.waitForSelector('html[data-ready="true"]', {state: 'attached', timeout: 15000}).catch(() => {
    throw new Error('the page never became ready: ' + JSON.stringify([...log.failed, ...log.errors]).slice(0, 600));
  });
  return {page, log, close: () => context.close()};
}

async function clean(page, log, label) {
  assert.deepEqual(log.errors, [], label + ': errors');
  assert.deepEqual(log.foreign, [], label + ': external requests');
  assert.deepEqual(log.failed, [], label + ': responses');
  assert.deepEqual(await page.evaluate(() => window.checks.violations), [], label + ': policy violations');
}

const jump = (page, id) => page.evaluate(target => document.getElementById(target).scrollIntoView({behavior: 'instant', block: 'start'}), id);

async function layout(browser, origin) {
  for (const lang of ['en', 'zh']) for (const [width, height] of WIDTHS) {
    const label = lang + ' ' + width;
    const {page, log, close} = await open(browser, origin, {lang, width, height});
    assert.equal(await page.getAttribute('html', 'lang'), lang === 'zh' ? 'zh-CN' : 'en', label);
    if (plan.render) assert.match(await page.getAttribute('html', 'data-render') || '', /^(webgl|still)$/, label);
    // First what a visitor downloads before scrolling, then the whole page.
    await page.waitForLoadState('networkidle');
    const first = log.bytes;
    for (const id of SECTIONS) {
      assert.equal(await page.locator('[id="' + id + '"]').count(), 1, label + ': #' + id);
      await jump(page, id);
      await page.waitForTimeout(120);
      const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      assert.equal(overflow, 0, label + ': horizontal overflow at #' + id);
    }
    const report = await page.evaluate(() => {
      const shown = element => element.checkVisibility({visibilityProperty: true, opacityProperty: true});
      const levels = [...document.querySelectorAll('h1,h2,h3,h4,h5,h6')].filter(shown).map(element => Number(element.tagName[1]));
      const outside = [...document.querySelectorAll('h1,h2,h3,p,li,button,a,td,th,label')].filter(element => {
        if (!shown(element)) return false;
        const box = element.getBoundingClientRect();
        if (!box.width || box.left >= -1 && box.right <= innerWidth + 1) return false;
        for (let parent = element.parentElement; parent && parent !== document.body; parent = parent.parentElement) {
          if (/auto|scroll/.test(getComputedStyle(parent).overflowX)) return false;
        }
        return box.right > 0; // a skip link may wait off screen on the left or top
      }).map(element => element.tagName + ' ' + element.textContent.trim().slice(0, 40));
      return {
        levels, outside,
        unnamed: [...document.querySelectorAll('button,a[href],select,input')].filter(element => shown(element) &&
          !(element.getAttribute('aria-label') || element.getAttribute('aria-labelledby') || element.textContent.trim() || element.labels?.length)).length,
        images: [...document.images].filter(image => !image.hasAttribute('alt')).length,
      };
    });
    assert.equal(report.levels.filter(level => level === 1).length, 1, label + ': one h1');
    report.levels.reduce((previous, level) => {
      assert.ok(level <= previous + 1, label + ': heading jumps from h' + previous + ' to h' + level);
      return level;
    }, 0);
    assert.deepEqual(report.outside, [], label + ': text outside the screen');
    assert.equal(report.unnamed, 0, label + ': controls without a name');
    assert.equal(report.images, 0, label + ': images without alt');
    assert.ok(first < plan.budget_kb * 1000, label + ': ' + first + ' bytes before scrolling is over the budget');
    assert.ok(log.bytes < plan.scroll_budget_kb * 1000, label + ': ' + log.bytes + ' bytes for the whole page is over the budget');
    await clean(page, log, label);
    console.log('layout ' + label + ': ok, ' + Math.round(first / 1000) + ' KB, ' + Math.round(log.bytes / 1000) + ' KB after scrolling');
    await close();
  }
}

// Text layout can fail at a single width, up to a crash of the whole page, so try
// many. Resizing lays out the full page again without loading it again.
async function widths(browser, origin) {
  for (const lang of ['en', 'zh']) {
    const {page, log, close} = await open(browser, origin, {lang, noWebGL: true, reducedMotion: 'reduce'});
    const wide = [];
    for (let width = 320; width <= 1920; width += 10) {
      try {
        await page.setViewportSize({width, height: 900});
        const overflow = await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() =>
          resolve(document.documentElement.scrollWidth - document.documentElement.clientWidth))));
        if (overflow > 0) wide.push(width + ' (+' + overflow + ')');
      } catch (error) {
        throw new Error(lang + ': the page fails at ' + width + ' px: ' + error.message.split('\n')[0]);
      }
    }
    assert.deepEqual(wide, [], lang + ': horizontal overflow at these widths');
    await clean(page, log, 'widths ' + lang);
    await close();
  }
}

async function language(browser, origin) {
  const {page, log, close} = await open(browser, origin);
  const heading = () => page.locator('h1').innerText();
  const english = await heading();
  await page.locator('[data-lang="zh"]:visible').first().click();
  await page.waitForFunction(() => document.documentElement.lang === 'zh-CN');
  assert.notEqual(await heading(), english);
  assert.match(await heading(), /\p{Script=Han}/u);
  assert.equal(await page.locator('[data-lang="zh"]').first().getAttribute('aria-pressed'), 'true');
  await page.goto(origin + '/');
  await page.waitForSelector('html[data-ready="true"]', {state: 'attached'});
  assert.equal(await page.getAttribute('html', 'lang'), 'zh-CN', 'the choice is remembered');
  await page.goto(origin + '/?lang=en#snapshots');
  await page.waitForSelector('html[data-ready="true"]', {state: 'attached'});
  assert.equal(await page.getAttribute('html', 'lang'), 'en', 'the address wins');
  await page.waitForFunction(() => Math.abs(document.getElementById('snapshots').getBoundingClientRect().top) < innerHeight / 2);
  await clean(page, log, 'language');
  await close();
}

// The hosted console is a different site, so its address is written out in full.
async function consoleLinks(browser, origin) {
  for (const [lang, name] of [['en', 'Console'], ['zh', '控制台']]) for (const width of [390, 1440]) {
    const label = 'console links ' + lang + ' ' + width;
    const {page, log, close} = await open(browser, origin, {lang, width});
    const links = page.locator('a[href="' + CONSOLE + '"]');
    assert.equal(await links.count(), 4, label + ': menu, header, hero and footer');
    for (const link of await links.all()) {
      assert.equal(await link.getAttribute('target'), '_blank', label);
      assert.equal(await link.getAttribute('rel'), 'noopener noreferrer', label);
      assert.ok((await link.textContent()).replaceAll('\u200b', '').toLowerCase().includes(name.toLowerCase()), label + ': name');
    }
    // Exactly one of the two header links shows: in the bar, or in the menu on a phone.
    if (width === 390) await page.locator('.menu').click();
    assert.equal(await page.locator('header a[href="' + CONSOLE + '"]:visible').count(), 1, label + ': one in the header');
    // The login page and the console link here.
    assert.equal(await page.locator('#start [data-copy]').count(), 1, label + ': #start holds the install command');
    await clean(page, log, label);
    await close();
  }
}

async function copy(browser, origin) {
  const {page, log, close} = await open(browser, origin);
  const buttons = page.locator('[data-copy]');
  assert.ok(await buttons.count() > 0, 'copy buttons');
  for (const system of ['sh', 'ps']) {
    await page.locator('[data-os="' + system + '"]:visible').first().click();
    const copied = [];
    for (let index = 0; index < await buttons.count(); index++) {
      const button = buttons.nth(index);
      if (!await button.isVisible()) continue;
      await button.scrollIntoViewIfNeeded();
      await button.focus();
      await page.keyboard.press('Enter');
      await page.waitForFunction(element => element.dataset.copied === 'true', await button.elementHandle(), {timeout: 3000});
      copied.push(await page.evaluate(() => window.checks.copied.at(-1)));
    }
    assert.ok(copied.includes(COMMANDS[system]), 'install command for ' + system + ': ' + JSON.stringify(copied));
    for (const text of copied) assert.ok(text && text === text.trim(), 'copied text is clean');
  }
  await clean(page, log, 'copy');
  await close();
}

// Reach a control without the pointer: focus it, then use the keys its kind expects.
async function press(page, control, value) {
  const kind = await control.evaluate(element => element.tagName === 'SELECT' ? 'select' : element.tagName === 'INPUT' ? element.type : 'button');
  if (kind === 'radio') {
    // Tab lands on the current choice of a group. Arrow keys move it from there.
    // WebKit does not wrap around at the ends of a group, so pick the direction.
    const key = await control.evaluate(element => {
      const group = [...document.getElementsByName(element.name)].filter(other => other.form === element.form);
      const current = group.find(other => other.checked) || element;
      current.focus();
      return group.indexOf(element) < group.indexOf(current) ? 'ArrowLeft' : 'ArrowRight';
    });
    for (let step = 0; step < 12 && !await control.isChecked(); step++) await page.keyboard.press(key);
    return assert.ok(await control.isChecked(), 'radio reachable by arrow keys');
  }
  await control.focus();
  if (kind === 'select') return control.selectOption(String(value));
  if (kind === 'range') {
    await page.keyboard.press('Home');
    for (let step = 0; step < 400 && await control.inputValue() !== String(value); step++) await page.keyboard.press('ArrowRight');
    return assert.equal(await control.inputValue(), String(value));
  }
  return page.keyboard.press(kind === 'checkbox' ? 'Space' : 'Enter');
}

async function click(page, control, value) {
  const kind = await control.evaluate(element => element.tagName === 'SELECT' ? 'select' : element.tagName === 'INPUT' ? element.type : 'button');
  if (kind === 'select') return control.selectOption(String(value));
  if (kind === 'range') return control.fill(String(value));
  if (kind === 'radio' || kind === 'checkbox') {
    // The visible part of a styled choice is usually its label.
    const label = page.locator('label').filter({has: control});
    if (await label.count()) return label.first().click();
  }
  return control.click();
}

async function demo(page, item, act, lang) {
  const area = page.locator('[data-demo="' + item.name + '"]');
  assert.equal(await area.count(), 1, 'demo ' + item.name);
  await area.scrollIntoViewIfNeeded();
  for (const [index, step] of item.steps.entries()) {
    const label = item.name + ' step ' + (index + 1) + ' ' + step.act + ' (' + lang + ')';
    const control = area.locator('[data-act="' + step.act + '"]').first();
    try {
      await control.waitFor({state: 'attached', timeout: 8000});
      await page.waitForFunction(element => !element.disabled && element.getAttribute('aria-disabled') !== 'true', await control.elementHandle(), {timeout: 8000});
      await act(page, control, step.value);
      if (step.state) await page.waitForFunction(([name, state]) => document.querySelector('[data-demo="' + name + '"]').dataset.state === state, [item.name, step.state], {timeout: 8000});
      const said = step.says && (step.says[lang] || step.says);
      if (said) await page.waitForFunction(([name, text]) => document.querySelector('[data-demo="' + name + '"] [data-result]').textContent.includes(text), [item.name, said], {timeout: 8000});
      if (step.state) assert.ok((await area.locator('[data-result]').first().innerText()).trim(), 'the result is told in words');
    } catch (error) {
      const now = await area.evaluate(element => element.dataset.state + ' | ' + element.querySelector('[data-result]')?.textContent.trim().slice(0, 160));
      throw new Error(label + ': ' + error.message.split('\n')[0] + ' | page says: ' + now);
    }
  }
}

async function demos(browser, origin) {
  const modes = [
    ['pointer', click, {lang: 'en'}], ['keyboard', press, {lang: 'zh'}],
    ['phone', click, {lang: 'zh', width: 390, height: 844, hasTouch: true}],
    ['reduced motion', click, {lang: 'en', reducedMotion: 'reduce'}],
    ['no WebGL', press, {lang: 'en', noWebGL: true}],
  ];
  for (const [name, act, options] of modes) {
    const {page, log, close} = await open(browser, origin, options);
    if (plan.render && options.noWebGL) {
      assert.equal(await page.getAttribute('html', 'data-render'), 'still', 'fallback picture');
      const broken = await page.evaluate(() => [...document.images].filter(image => image.currentSrc && image.complete && !image.naturalWidth).length);
      assert.equal(broken, 0, 'fallback images load');
    }
    for (const item of plan.demos) await demo(page, item, act, options.lang);
    // Mash every control: nothing may throw or widen the page.
    if (name === 'pointer') {
      await page.evaluate(async () => {
        const controls = [...document.querySelectorAll('[data-demo] [data-act]')];
        for (let index = 0; index < 300; index++) {
          controls[index * 7919 % controls.length].click();
          if (index % 5 === 0) await new Promise(resolve => setTimeout(resolve, 10));
        }
      });
      await page.waitForTimeout(1500);
    }
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0, name + ': overflow');
    await clean(page, log, name);
    console.log('demos by ' + name + ': ok');
    await close();
  }
}

async function keyboard(browser, origin) {
  const {page, log, close} = await open(browser, origin);
  // WebKit skips links on Tab unless the reader turns that on.
  await page.keyboard.press(browser.browserType().name() === 'webkit' ? 'Alt+Tab' : 'Tab');
  const skip = await page.evaluate(() => {
    const link = document.activeElement;
    return {tag: link.tagName, href: link.getAttribute('href'), top: link.getBoundingClientRect().top};
  });
  assert.equal(skip.tag, 'A', 'the first stop is the skip link');
  assert.match(skip.href, /^#./);
  assert.ok(skip.top >= 0, 'the skip link is visible when focused');
  assert.equal(await page.locator('[id="' + skip.href.slice(1) + '"]').count(), 1);
  await clean(page, log, 'keyboard');
  await close();
}

async function withoutScript(browser, origin) {
  const context = await browser.newContext({viewport: {width: 1440, height: 900}, javaScriptEnabled: false});
  const page = await context.newPage();
  await page.goto(origin + '/');
  assert.ok(await page.locator('h1').isVisible());
  for (const id of SECTIONS) assert.ok((await page.locator('[id="' + id + '"]').innerText()).trim().length > 40, 'readable without script: #' + id);
  assert.ok((await page.locator('body').innerText()).includes(COMMANDS.sh));
  await context.close();
}

async function preview(browser) {
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'hybridbox-preview-'));
  try {
    execFileSync(python, [path.join(root, 'scripts/package.py'), '--output', folder], {stdio: 'pipe'});
    const file = 'file://' + path.join(folder, 'preview.html');
    const context = await browser.newContext({viewport: {width: 1440, height: 900}});
    const page = await context.newPage();
    const errors = [], requests = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => { if (message.type() === 'error') errors.push(message.text()); });
    page.on('request', request => { if (!request.url().startsWith(file) && !/^data:/.test(request.url())) requests.push(request.url().slice(0, 120)); });
    await page.addInitScript(instrument, {noWebGL: false});
    await page.goto(file);
    await page.waitForSelector('html[data-ready="true"]', {state: 'attached', timeout: 15000});
    for (const item of plan.demos) await demo(page, item, click, 'en');
    assert.equal(await page.evaluate(async () => { await document.fonts.ready; return [...document.fonts].filter(font => font.status === 'error').length; }), 0, 'preview fonts');
    assert.deepEqual(errors, [], 'preview errors');
    assert.deepEqual(requests, [], 'preview requests');
    assert.deepEqual(await page.evaluate(() => window.checks.violations), [], 'preview policy');
    await context.close();
  } finally {
    fs.rmSync(folder, {recursive: true, force: true});
  }
}

async function main() {
  const server = spawn(python, [path.join(__dirname, 'serve.py')], {stdio: ['pipe', 'pipe', 'inherit']});
  const failures = [];
  let browser;
  try {
    const origin = await new Promise((resolve, reject) => {
      server.stdout.once('data', data => resolve(String(data).trim()));
      server.once('exit', code => reject(new Error('serve.py ended with ' + code)));
    });
    const name = process.env.BROWSER || 'chromium';
    browser = await playwright[name].launch({
      executablePath: process.env.CHROME_PATH,
      // Lets WebGL pages draw on machines without a graphics card.
      args: name === 'chromium' ? ['--use-angle=swiftshader', '--enable-unsafe-swiftshader', '--ignore-gpu-blocklist'] : [],
    });
    const checks = {layout, widths, language, 'console links': consoleLinks, copy, demos, keyboard, 'without script': withoutScript, preview};
    const only = process.env.ONLY ? process.env.ONLY.split(',') : Object.keys(checks);
    for (const check of only) {
      try {
        await checks[check](browser, origin);
        console.log(check + ': passed');
      } catch (error) {
        failures.push(check);
        console.error(check + ': FAILED ' + error.message);
      }
    }
    console.log(name + ' ' + browser.version() + ': ' + (only.length - failures.length) + ' of ' + only.length + ' groups passed');
  } finally {
    await browser?.close();
    server.stdin.end();
  }
  if (failures.length) process.exitCode = 1;
}

main().catch(error => { console.error(error); process.exitCode = 1; });
