'use strict';

// The same checks can run against an existing browser page or the local Node runner.
const assert = require('node:assert/strict');

async function verify(page, origin, session) {
  const url = new URL(origin);
  assert.ok(['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname), 'Use an isolated loopback preview');
  const cdp = (method, params = {}) => session ? session.send(method, params) : page.cdp(method, params);
  const queued = [];
  const watched = ['Runtime.exceptionThrown', 'Runtime.consoleAPICalled', 'Log.entryAdded',
    'Network.loadingFailed', 'Network.requestWillBeSent', 'Network.responseReceived'];
  if (session) {
    for (const method of watched) session.on(method, params => queued.push({ method, params }));
  } else {
    await cdp('egoAutomated.disable');
  }
  for (const domain of ['Network', 'Runtime', 'Log']) await cdp(domain + '.enable');
  const requests = new Set();
  const responses = new Set();
  const errors = [];
  const failures = [];
  const results = [];
  const overflows = [];

  async function inspectEvents() {
    const events = session ? queued.splice(0) : await page.events();
    for (const { method, params: p } of events) {
      if (method === 'Runtime.exceptionThrown') errors.push(p.exceptionDetails.exception?.description || p.exceptionDetails.text);
      if (method === 'Runtime.consoleAPICalled' && p.type === 'error') errors.push(p.args.map(v => v.value || v.description));
      if (method === 'Log.entryAdded' && p.entry.level === 'error') errors.push(p.entry.text);
      if (method === 'Network.loadingFailed') failures.push(p.errorText);
      if (method === 'Network.requestWillBeSent' && /^https?:/.test(p.request.url)) {
        const target = new URL(p.request.url);
        assert.equal(target.origin, url.origin, 'No external requests');
        assert.equal(p.request.method, 'GET');
        requests.add(target.pathname);
      }
      if (method === 'Network.responseReceived') {
        if (p.response.status >= 400) failures.push([p.response.status, p.response.url]);
        if (/^https?:/.test(p.response.url)) responses.add(new URL(p.response.url).pathname);
      }
    }
    assert.deepEqual(errors, [], 'No console, policy or runtime errors');
    assert.deepEqual(failures, [], 'No failed requests or HTTP errors');
  }

  const size = (width, height) => cdp('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  const motion = value => cdp('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-reduced-motion', value }] });
  // Allow a busy renderer time to report the state. The independent cutoff
  // assertion below still measures the interval between the two DOM mutations.
  const wait = (condition, argument) => page.waitForFunction(condition, argument, { timeout: 25000 });
  const text = selector => page.evaluate(s => document.querySelector(s).textContent.trim(), selector);
  const attr = (selector, name) => page.evaluate(([s, key]) => document.querySelector(s).getAttribute(key), [selector, name]);
  // Exercise every control with a pointer and again with a keyboard.
  let keyboard = false;
  const activate = async selector => {
    if (page.snapshot) await page.snapshot({ scope: 'full_page' });
    // Role changes can move the next control partly outside a short viewport.
    if (selector.startsWith('[data-copy=')) {
      await page.evaluate(s => document.querySelector(s).scrollIntoView({ block: 'center', behavior: 'instant' }), selector);
    }
    if (keyboard) await page.press(selector, 'Enter');
    else await page.click(selector);
  };
  const choice = async (name, value) => {
    const group = '[data-switch="' + name + '"]';
    await activate(group + ' [data-value="' + value + '"]');
    assert.deepEqual(await page.evaluate(s => [...document.querySelectorAll(s + ' [aria-pressed="true"]')].map(el => el.dataset.value), group), [value]);
    assert.equal(await attr('[data-' + name + ']', 'data-' + name), value);
  };

  async function layout(label) {
    const { issues, overflow } = await page.evaluate(() => {
      const issues = [];
      const width = document.documentElement.clientWidth;
      const overflow = Math.max(document.documentElement.scrollWidth, document.body.scrollWidth) - width;
      for (const el of document.querySelectorAll('a,button,summary,h1,h2,h3,p,pre,code,.scene-labels div,.steps li span,.milestones li,.milestones span,.tabs,.scope-labels span')) {
        const r = el.getBoundingClientRect();
        if (r.width && (r.left < -1 || r.right > innerWidth + 1 || el.scrollWidth > el.clientWidth + 1 && el.clientWidth)) {
          issues.push([el.outerHTML.slice(0, 75), r.left, r.right, el.scrollWidth, el.clientWidth]);
        }
      }
      const heading = document.querySelector('h1');
      if (heading.clientHeight > parseFloat(getComputedStyle(heading).lineHeight) * 2 + 1) issues.push('heading exceeds two lines');
      const subtitle = [...document.querySelectorAll('.intro p')].find(p => p.clientHeight);
      if (subtitle.clientHeight > parseFloat(getComputedStyle(subtitle).lineHeight) * 2 + 1) issues.push('subtitle exceeds two lines');
      const copy = document.querySelector('[data-copy="commands"]').getBoundingClientRect();
      const tabs = document.querySelector('.terminal .tabs').getBoundingClientRect();
      if (copy.top >= tabs.bottom || copy.left < tabs.right - 1) issues.push('misplaced copy control');
      const frame = document.querySelector('.manifest').getBoundingClientRect();
      for (const code of document.querySelectorAll('.manifest code')) {
        const r = code.getBoundingClientRect();
        if (r.left < frame.left - 1 || r.right > frame.right + 1) issues.push(['path clipped', code.textContent]);
      }
      if (document.querySelector('[style],script:not([src]),[role="img"] :is(button,a,summary)')) issues.push('unexpected inline markup or child of image');
      if ([...document.querySelectorAll('*')].some(el => el.getAttributeNames().some(key => /^on[a-z]/i.test(key)))) issues.push('inline handler');
      return { issues, overflow };
    });
    overflows.push(overflow);
    assert.equal(overflow, 0, label + ' document width');
    assert.deepEqual(issues, [], label);
  }

  async function preferences(lang, theme) {
    const fields = await page.evaluate(() => {
      const params = new URLSearchParams(location.search);
      return [document.documentElement.lang, document.documentElement.dataset.theme,
        params.get('lang'), params.get('theme'), localStorage.getItem('hybridbox.lang'), localStorage.getItem('hybridbox.theme'),
        getComputedStyle(document.body).backgroundColor, document.querySelector('#language span').textContent];
    });
    assert.deepEqual(fields, [lang === 'zh' ? 'zh-CN' : 'en', theme, lang, theme, lang, theme,
      theme === 'dark' ? 'rgb(9, 9, 11)' : 'rgb(246, 246, 242)', lang === 'en' ? '中文' : 'EN']);
    assert.match(await text('h1'), lang === 'en' ? /Share one computer\. Use a whole cluster\./ : /贡献一台电脑，\s*拥有一整个集群。/);
    assert.match(await text('.intro-wide'), lang === 'en' ? /hbx[\s\S]*same CLI.*AI agents.*microVM/ : /hbx.*Mac[\s\S]*AI Agent.*hbx/);
    assert.match(await text('title'), lang === 'en' ? /cluster/ : /集群/);
    assert.equal(await text('a[href="https://github.com/SingularityX-Evolution/hybridbox/blob/main/LICENSE"]'),
      lang === 'en' ? 'MIT License' : 'MIT 许可证');
    const consoleUrl = 'https://app.hybridbox.singularity-x.ai/console/';
    const consoleLinks = await page.evaluate(target => [...document.querySelectorAll('a[href="' + target + '"]')]
      .map(el => ({ area: el.closest('header,dialog,main,footer')?.tagName.toLowerCase(), cls: el.className, text: el.textContent.trim(), rel: el.getAttribute('rel') })), consoleUrl);
    assert.equal(consoleLinks.length, 5, 'Header, drawer, hero, quickstart and footer Console entries');
    for (const entry of consoleLinks) assert.equal(entry.rel, 'noopener noreferrer', 'Safe external Console link');
    assert.equal(await text('.nav-console'), lang === 'en' ? 'Console' : '控制台');
    assert.equal(await text('#drawer .drawer-console'), lang === 'en' ? 'Console' : '控制台');
    assert.equal(await text('.intro .actions .primary'), lang === 'en' ? 'Open Console' : '进入控制台');
    assert.equal(await text('footer nav a[href="' + consoleUrl + '"]'), lang === 'en' ? 'Console ↗' : '控制台 ↗');
    assert.match(await text('.hosted-hint'), lang === 'en' ? /GitHub.*app\.hybridbox\.singularity-x\.ai/ : /GitHub.*控制台.*app\.hybridbox\.singularity-x\.ai/);
    assert.match(await text('.milestones p'), lang === 'en' ? /M3 and M4 are planned/ : /M3、M4 仍在规划中/);
    assert.match(await attr('#theme', 'aria-label'), lang === 'en' ? /theme/ : /模式/);
    if (lang === 'zh') {
      assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('[data-zh-label]')]
        .filter(el => el.getAttribute('aria-label') !== el.dataset.zhLabel).map(el => el.id)), []);
    }
  }

  async function disclosure(lang) {
    const sheets = ['#architecture', '#policy', '#pool details', '#snapshots details', '#limits', '#setup', '#enroll', '#control'];
    const checks = [
      ['hbx agent', 'hbx control serve', 'STUN', 'DERP', 'KVM', 'Lima/VZ', 'PostgreSQL', 'S3'],
      ['compute_quota=0', '200ms', '240ms', '650ms', '0600', '--upstream-file', '400 unsafe_egress'],
      ['hbx agent --warm-pool-config', 'BootID', 'RootFS', lang === 'en' ? '1 GiB preallocated' : '预分配 1 GiB', 'seed.img', 'FICLONE', 'clonefile'],
      ['os.OpenRoot', 'FastCDC', 'gzip', 'AES-256-GCM', 'KEK', 'Ed25519', lang === 'en' ? '10m' : '10 分钟', lang === 'en' ? '15m' : '15 分钟'],
      ['Firecracker v1.17', 'seccomp mode 2', 'nftables', 'Seatbelt', 'hbx node panic-stop', 'S1 / S2'],
      ['hbx login', '--derp-map', '--upstream-file', 'hbx snapshot create', '--from-snapshot'],
      ['hbx node connect', 'hbx node join', '--token-stdin', 'hbx agent', '--host-helper', 'hbx node warm-pool status'],
      ['hbx dev-idp serve', 'hbx control serve', 'SQLite', 'PostgreSQL', '--database-config', '--snapshot-store-local-dir', '--snapshot-kek-path']
    ];
    for (const [i, selector] of sheets.entries()) {
      await activate(selector + ' > summary');
      assert.equal(await attr(selector, 'open'), '');
      const body = await page.evaluate(s => document.querySelector(s).innerText, selector);
      for (const term of checks[i]) assert.ok(body.includes(term), term);
    }
    await layout(lang + ' expanded');
    for (const block of await page.evaluate(() => [...document.querySelectorAll('pre')].map(el => el.textContent))) {
      assert.doesNotMatch(block, /node\s+(drain|panic-stop)|snapshot\s+delete/);
      for (const line of block.split('\n')) {
        if (/^[a-z]/i.test(line)) assert.match(line, /^hbx /);
      }
      if (block.includes('hbx node join')) assert.match(block, /--token-stdin < "\$\{TOKEN_FILE:\?\}"/);
      if (block.includes('hbx control serve')) {
        assert.match(block, /--client-id hybridbox-cli\b/);
        for (const flag of ['--issuer', '--members', '--snapshot-store-local-dir', '--snapshot-kek-path']) assert.ok(block.includes(flag));
      }
    }
    for (const selector of sheets.reverse()) await activate(selector + ' > summary');
    assert.equal(await page.evaluate(() => document.querySelectorAll('details[open]').length), 0);
  }

  async function scenarios(lang) {
    const en = lang === 'en';
    assert.equal(await attr('#scene', 'data-scene'), 'share');
    assert.match(await text('#mesh-state'), en ? /4 machines/ : /4 台电脑/);
    assert.match(await text('#scene-note'), en ? /your Mac/i : /你的 Mac/);
    assert.match(await text('.hero-foot > p'), en ? /community pools are planned/ : /社区.*规划/);
    await choice('scene', 'burst');
    assert.match(await text('#scene-note'), en ? /four machines/ : /四台电脑/);
    assert.match(await text('#mesh-state'), en ? /4 microVMs/ : /4 台微虚机/);
    // A cell must arrive on each distinct machine in both SVG projections.
    await wait(() => {
      const svg = [...document.querySelectorAll('.drawing svg')].find(el => el.clientWidth);
      const hosts = { tower: 'workstation', laptop: 'laptop', rack: 'server', mac: 'desktop' };
      return Object.entries(hosts).every(([cell, host]) => {
        const vm = svg.querySelector('.vm-' + cell).getBoundingClientRect();
        const box = svg.querySelector('use[href="#' + host + '"]').getBoundingClientRect();
        return vm.width > 0 && vm.left + vm.width / 2 >= box.left && vm.left + vm.width / 2 <= box.right &&
          vm.top + vm.height / 2 >= box.top && vm.top + vm.height / 2 <= box.bottom;
      });
    });
    await layout('four agents');
    await choice('scene', 'move');
    await wait(() => getComputedStyle(document.querySelector('.parcel')).opacity === '1');
    assert.equal(await text('#mesh-state'), '/workspace');
    assert.equal(await text('#local-state'), 'Apple VZ');
    assert.equal(await text('#remote-state'), 'Firecracker');
    assert.match(await text('#scene-note'), en ? /encrypted/ : /加密/);
    await layout('workspace in transit');
    await page.keyboard.press('ArrowRight');
    assert.equal(await attr('#scene', 'data-scene'), 'share');
    assert.equal(await text('#local-state'), 'Apple silicon');
    await wait(() => getComputedStyle(document.querySelector('.parcel')).opacity === '0');

    for (const role of ['share', 'use']) {
      await activate('[data-start="' + role + '"]');
      await wait(role => location.hash === '#start' && document.querySelector('#quickstart').dataset.role === role, role);
      assert.equal(await attr('#commands pre:not([hidden])', 'data-for'), role);
      assert.ok(await page.evaluate(() => {
        const box = document.querySelector('#start-title').getBoundingClientRect();
        return box.top >= 0 && box.bottom <= innerHeight;
      }), 'The hero shortcut reaches the requested guide');
    }
  }

  async function examples(lang, reduced) {
    const en = lang === 'en';
    await scenarios(lang);

    if (!reduced) {
      await activate('#packets');
      assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.pulse .packets')).animationPlayState), 'paused');
      await activate('#packets');
    }
    await choice('route', 'cloud');
    await wait(() => {
      const key = document.querySelector('.moving-key').getBoundingClientRect();
      const unit = document.querySelector('.scope-face svg').getBoundingClientRect();
      return key.left > unit.left + unit.width * .5;
    });
    assert.match(await text('#key-note'), en ? /copy a password/ : /代理密码/);
    await activate('#disconnect');
    assert.equal(await attr('#scope', 'data-route'), 'local');
    await wait(() => document.querySelector('.moving-key').getBoundingClientRect().left < document.querySelector('.scope-face svg').getBoundingClientRect().left + 100);
    await page.evaluate(() => {
      const trace = window.landingTrace = { link: [], phase: [], move: [] };
      for (const key of Object.keys(trace)) {
        const node = document.querySelector('[data-' + key + ']');
        const observer = new MutationObserver(() => trace[key].push([node.dataset[key], performance.now()]));
        observer.observe(node, { attributes: true, attributeFilter: ['data-' + key] });
      }
    });
    await activate('#disconnect');
    await wait(() => document.querySelector('#scope').dataset.link === 'locked');
    const link = await page.evaluate(() => window.landingTrace.link);
    assert.deepEqual(link.map(step => step[0]), ['testing', 'locked']);
    const milliseconds = Math.round(link[1][1] - link[0][1]);
    assert.ok(milliseconds >= 640 && milliseconds < 1000, 'Simulated lock time ' + milliseconds);
    assert.equal(await text('#elapsed'), '650');
    assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('#thresholds li.hit b')].map(el => el.textContent)), ['0ms', '200ms', '240ms', '650ms']);
    assert.match(await text('#log'), en ? /curl: connection refused \(fail-closed — host NAT disabled\)/ : /拒绝.*NAT/);
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.gate')).opacity), '1');
    await layout('cutoff');
    await activate('#disconnect');
    assert.equal(await attr('#scope', 'data-link'), 'live');
    assert.equal(await text('#elapsed'), '000');

    await activate('#run');
    await wait(() => document.querySelector('.lifecycle').dataset.phase === 'spent');
    assert.deepEqual(await page.evaluate(() => window.landingTrace.phase.map(el => el[0])), ['blank', 'claim', 'task', 'destroy', 'spent']);
    await activate('#reuse');
    assert.equal(await attr('.lifecycle', 'data-phase'), 'denied');
    assert.match(await text('#pool-note'), en ? /never rejoin/ : /不能回池/);
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.return-path span')).opacity), '1');
    await activate('#run');
    assert.equal(await attr('#run', 'aria-disabled'), 'true');
    await activate('#reuse');
    assert.equal(await attr('.lifecycle', 'data-phase'), 'denied');
    assert.equal(await attr('#run', 'aria-disabled'), 'false');

    await activate('#move');
    await wait(() => document.querySelector('.transfer').dataset.move === 'arrived');
    assert.deepEqual(await page.evaluate(() => window.landingTrace.move.map(el => el[0])), ['pack', 'travel', 'arrived']);
    assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('.file-tree code')].map(el => el.innerText)),
      ['/workspace/src', '/workspace/tests', '/workspace/package.json']);
    assert.equal(await text('.exception code'), '/run/sbx-secrets/token');
    assert.equal(await page.evaluate(() => getComputedStyle(document.querySelector('.exception code')).textDecorationLine), 'line-through');
    assert.match(await text('#move-note'), en ? /never left/ : /原虚拟机/);
    assert.equal(await attr('.lifecycle', 'data-phase'), 'denied', 'No stale lifecycle timer after a rejected loop');
    await layout('restored');
    await activate('#move');
    assert.equal(await attr('.transfer', 'data-move'), 'ready');

    await choice('view', 'host');
    assert.match(await text('#view-note'), en ? /live RAM/ : /内存/);
    await wait(() => getComputedStyle(document.querySelector('.sight')).opacity === '1');
    await choice('view', 'guest');
    assert.match(await text('#view-note'), /Jailer/);
    await choice('tier', 'sensitive');
    assert.match(await text('#guidance'), en ? /only machines you or your organization control/ : /组织控制/);
    await choice('tier', 'public');
    assert.match(await text('#guidance'), en ? /community/ : /社区/);
    if (reduced) assert.equal(await page.evaluate(() => document.getAnimations().length), 0);
    return milliseconds;
  }

  async function installer(lang) {
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async value => { window.copied = value; } }
      });
    });
    for (const [platform, command] of [
      ['windows', 'irm https://hybridbox.singularity-x.ai/install.ps1 | iex'],
      ['unix', 'curl -fsSL https://hybridbox.singularity-x.ai/install.sh | sh']
    ]) {
      await choice('platform', platform);
      assert.equal(await text('#install-status'), '');
      assert.equal(await text('.install-line code:not([hidden])'), command);
      await activate('[data-copy="install"]');
      assert.equal(await page.evaluate(() => window.copied), command);
      assert.match(await text('#install-status'), lang === 'en' ? /Install command copied/ : /已复制安装命令/);
      await layout('install ' + platform);
    }
  }

  async function clipboard(lang) {
    const en = lang === 'en';
    // Never read or modify a developer's system clipboard.
    await page.evaluate(() => {
      Object.defineProperty(navigator, 'clipboard', {
        configurable: true,
        value: { writeText: async value => { window.copied = value; } }
      });
    });
    await activate('[data-copy="commands"]');
    assert.equal(await page.evaluate(() => window.copied), 'hbx nodes\nhbx list\nhbx exec demo -- uname -m');
    assert.match(await text('#copy-status'), en ? /commands copied/ : /已复制 hbx 命令/);
    await activate('[data-copy="prompt"]');
    const prompt = await page.evaluate(() => window.copied);
    assert.match(prompt, /hybridbox\/blob\/main\/README.md/);
    assert.match(prompt, en ? /Ask me.*uname -m/ : /先问我.*uname -m/);
    await choice('role', 'share');
    assert.match(await text('#prerequisite'), en ? /background service/ : /后台服务/);
    await activate('[data-copy="prompt"]');
    assert.match(await page.evaluate(() => window.copied), /hbx node connect.*hbx node join/);
    await page.evaluate(() => {
      navigator.clipboard.writeText = async () => { throw new Error('denied'); };
      document.execCommand = key => {
        window.copied = document.activeElement.value;
        return key === 'copy';
      };
    });
    await activate('[data-copy="install"]');
    assert.equal(await page.evaluate(() => window.copied), await text('.install-line [data-for="unix"]'));
    await activate('[data-copy="commands"]');
    const share = await page.evaluate(() => window.copied);
    assert.equal(share, await text('#commands [data-for="share"]'));
    assert.match(share, /^hbx node connect[\s\S]*--pair[^\n]+\nhbx node status\nhbx node doctor$/);
    assert.doesNotMatch(share, /drain|panic-stop|delete/);
    await layout('contributor');
    await choice('role', 'host');
    assert.match(await text('#prerequisite'), /OIDC/);
    await activate('[data-copy="commands"]');
    const host = await page.evaluate(() => window.copied);
    assert.equal(host, await text('#commands [data-for="host"]'));
    assert.match(host, /^hbx control serve/);
    for (const flag of ['--issuer', '--members-file', '--database-config', '--snapshot-store-local-dir', '--snapshot-kek-path']) {
      assert.ok(host.includes(flag), flag);
    }
    assert.doesNotMatch(host, /\nhbx |drain|panic-stop|delete/);
    await layout('host');
    await page.evaluate(() => { document.execCommand = () => false; });
    await activate('[data-copy="install"]');
    assert.equal(await page.evaluate(() => document.activeElement.value), await text('.install-line [data-for="unix"]'));
    await activate('#dismiss');
    await activate('[data-copy="prompt"]');
    assert.match(await text('#copy-status'), en ? /Clipboard unavailable/ : /手动复制/);
    assert.ok(await page.evaluate(() => {
      const field = document.querySelector('#copy-field');
      return document.activeElement === field && field.value.includes('hbx control serve') && field.value.includes('KEK') && field.selectionStart === 0 && field.selectionEnd === field.value.length;
    }));
    await activate('#dismiss');
    assert.equal(await page.evaluate(() => document.activeElement.dataset.copy), 'prompt');
    await choice('role', 'use');
    assert.equal(await text('#copy-status'), '');
  }

  async function drawer(width, height) {
    if (width > 896) {
      assert.equal(await page.evaluate(() => document.querySelector('#menu').clientWidth), 0);
      return;
    }
    await activate('#menu');
    assert.equal(await attr('#menu', 'aria-expanded'), 'true');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'close');
    if (width === 667) {
      const reachedEnd = await page.evaluate(() => {
        const box = document.querySelector('#drawer');
        const last = box.querySelector('nav a:last-child');
        last.scrollIntoView({ block: 'end' });
        return box.scrollHeight > box.clientHeight && box.scrollTop > 0 && last.getBoundingClientRect().bottom <= innerHeight + 1;
      });
      assert.ok(reachedEnd, 'Landscape navigation scrolls to the last link');
    }
    await page.keyboard.press('Escape');
    await wait(() => document.activeElement.id === 'menu' && document.querySelector('#menu').getAttribute('aria-expanded') === 'false');
    await activate('#menu');
    await activate('#close');
    await wait(() => document.activeElement.id === 'menu');
    await activate('#menu');
    await activate('#drawer [href="#security"]');
    await wait(() => !document.querySelector('#drawer').open && location.hash === '#security');
    await activate('#menu');
    await size(1440, 900);
    await wait(() => !document.querySelector('#drawer').open && document.querySelector('#menu').getAttribute('aria-expanded') === 'false');
    assert.ok(await page.evaluate(() => document.activeElement.matches('.wide-nav a')));
    await size(width, height);
  }

  const screens = [[1440, 900], [390, 844], [667, 375]];
  await size(...screens[0]);
  await motion('no-preference');
  await page.goto(url.href);
  await inspectEvents();
  const saved = await page.evaluate(() => {
    const keys = ['hybridbox.lang', 'hybridbox.theme'];
    const values = keys.map(key => [key, localStorage.getItem(key)]);
    for (const key of keys) localStorage.removeItem(key);
    return values;
  });
  let words;
  let borderedStages;
  try {
    await page.goto(new URL('?source=preview&feature=1#main', url).href);
    await preferences('en', 'dark');
    const first = await page.evaluate(() => {
      const ids = [...document.querySelectorAll('[id]')].map(el => el.id);
      const visible = document.body.innerText;
      const borders = [...document.querySelectorAll('[role="region"],.scene,.terminal,.picker')].filter(el => {
        const css = getComputedStyle(el);
        return ['Top', 'Bottom', 'Right', 'Left'].every(edge => parseFloat(css['border' + edge + 'Width']) > 0);
      });
      return {
        framed: borders.map(n => n.id),
        order: [...document.querySelectorAll('main > section')].map(el => el.id || el.className.split(' ')[0]),
        unique: ids.length === new Set(ids).size, hook: document.querySelector('h1').innerText.split(/\s+/).length,
        detail: /FastCDC|STUN|FICLONE/.test(visible), words: visible.split(/\s+/).filter(token => /[a-z0-9]/i.test(token)).length,
        broken: [...document.querySelectorAll('a[href^="#"],use[href^="#"]')].filter(el => !document.getElementById(el.getAttribute('href').slice(1))).length,
        sheets: document.querySelectorAll('details').length, lines: document.querySelectorAll('#commands pre:not([hidden]) code').length
      };
    });
    assert.ok(first.unique && first.hook >= 3 && first.hook <= 8);
    assert.ok(!first.detail && first.broken === 0 && first.sheets === 8 && first.lines === 3);
    assert.deepEqual(first.order, ['hero', 'pool', 'snapshots', 'security', 'boundaries', 'start']);
    assert.deepEqual(first.framed, ['scope']);
    borderedStages = first.framed.length;
    words = first.words;
    assert.ok(words >= 600 && words <= 750, 'Visible English words ' + words);
    const before = await page.evaluate(() => history.length);
    await activate('#language');
    await activate('#theme');
    await preferences('zh', 'light');
    assert.deepEqual(await page.evaluate(() => [history.length, location.hash, new URLSearchParams(location.search).get('source'),
      new URLSearchParams(location.search).get('feature')]), [before, '#main', 'preview', '1']);
    await page.goto(url.href);
    await preferences('zh', 'light');
    await page.goto(new URL('?lang=en&theme=dark', url).href);
    await preferences('en', 'dark');
    await inspectEvents();

    for (const [width, height] of screens) {
      await size(width, height);
      for (const lang of ['en', 'zh']) {
        const reduced = lang === 'zh';
        keyboard = reduced;
        await motion(reduced ? 'reduce' : 'no-preference');
        const dark = lang === 'en';
        await page.goto(new URL('?lang=' + lang + '&theme=' + (dark ? 'dark' : 'light'), url).href);
        assert.deepEqual(await page.evaluate(() => [innerWidth, innerHeight]), [width, height]);
        await preferences(lang, dark ? 'dark' : 'light');
        await layout(lang + ' initial ' + width);
        await inspectEvents();
        const milliseconds = await examples(lang, reduced);
        await installer(lang);
        await clipboard(lang);
        await disclosure(lang);
        await activate('#theme');
        await preferences(lang, dark ? 'light' : 'dark');
        await layout(lang + ' alternate ' + width);
        await installer(lang);
        await drawer(width, height);
        await inspectEvents();
        results.push({ width, height, lang, reduced, milliseconds });
      }
    }
    for (const width of [320, 360, 375, 428, 656, 657, 672, 673, 768, 896, 897, 976, 977, 1008, 1009, 1024, 1190, 1280, 1920]) {
      await size(width, 844);
      for (const lang of ['zh', 'en']) {
        await layout(lang + ' extra ' + width);
        await activate('#language');
      }
    }
    await inspectEvents();
    for (const asset of ['brand.css', 'styles.css', 'app.js']) assert.ok(responses.has(new URL(asset, url).pathname), asset);
    return {
      words, borderedStages, results, requests: [...requests], consoleErrors: errors.length, requestFailures: failures.length,
      layoutChecks: overflows.length, maximumOverflowPx: Math.max(...overflows)
    };
  } finally {
    await page.evaluate(values => {
      for (const [key, value] of values) {
        if (value === null) localStorage.removeItem(key);
        else localStorage.setItem(key, value);
      }
    }, saved);
    await cdp('Emulation.setEmulatedMedia', { features: [] });
    await cdp('Emulation.clearDeviceMetricsOverride');
  }
}

module.exports = { verify };

// Preserve the existing Playwright entry point for contributors.
if (require.main === module) {
  (async () => {
    const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
    const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH || undefined });
    try {
      const page = await browser.newPage();
      const session = await page.context().newCDPSession(page);
      const result = await verify(page, process.env.PREVIEW_URL || 'http://127.0.0.1:4173', session);
      console.log(JSON.stringify(result, null, 2));
    } finally {
      await browser.close();
    }
  })().catch(error => {
    console.error(error);
    process.exitCode = 1;
  });
}
