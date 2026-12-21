const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

async function run() {
  const base = (process.env.PREVIEW_URL || 'http://127.0.0.1:4174').replace(/\/$/, '');
  const live = base.startsWith('https:');
  const out = path.resolve(__dirname, '../artifacts');
  const checks = [];
  const errors = [];
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH || undefined });
  const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' });
  const page = await context.newPage();
  page.on('pageerror', (e) => errors.push(e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  const screenshotStyle = '.skip-link:not(:focus) { visibility:hidden !important; }';
  const noChinese = async () => {
    const untranslated = await page.evaluate(() => {
      const found = [];
      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      while (walker.nextNode()) {
        const n = walker.currentNode;
        if (!n.parentElement?.closest('script,style,textarea,[data-i18n-ignore]') && /[\u3400-\u9fff]/u.test(n.textContent)) found.push(n.textContent.trim());
      }
      for (const e of document.querySelectorAll('[aria-label],[alt],[title],meta[content]')) {
        if (e.closest('[data-i18n-ignore]')) continue;
        for (const a of ['aria-label', 'alt', 'title', 'content']) if (/[\u3400-\u9fff]/u.test(e.getAttribute(a) || '')) found.push(`${a}: ${e.getAttribute(a)}`);
      }
      return [...new Set(found)];
    });
    assert.deepEqual(untranslated, [], 'Untranslated English page content');
  };
  try {
    assert.equal((await page.goto(`${base}/`, { waitUntil: 'networkidle' })).status(), 200);
    assert.equal(await page.locator('html').getAttribute('lang'), 'zh-CN');
    const originalHero = await page.locator('h1').innerText();
    await page.locator('#language-toggle').focus();
    await page.keyboard.press('Enter');
    assert.equal(await page.locator('html').getAttribute('lang'), 'en');
    assert.equal(await page.locator('#language-toggle').evaluate((e) => e === document.activeElement), true);
    await noChinese();
    assert.match(await page.locator('h1').innerText(), /Give your agents a computer/);
    assert.equal(await page.locator('meta[property="og:locale"]').getAttribute('content'), 'en_US');
    await page.locator('.hero-illustration img').evaluate((img) => img.decode());
    await page.screenshot({ style: screenshotStyle, path: path.join(out, live ? 'live-hero-en.png' : 'i18n-hero-en.png') });
    checks.push('Keyboard-accessible language toggle translates the complete DOM, accessible labels and page metadata');

    const widths = live ? [390, 1440] : [320, 390, 680, 720, 900, 901, 1024, 1440];
    for (const width of widths) {
      await page.setViewportSize({ width, height: width < 681 ? 844 : 1000 });
      for (const key of ['research', 'team', 'agent']) {
        await page.locator(`#tab-${key}`).click();
        await noChinese();
        for (const flow of ['all', 'data', 'credentials', 'network']) {
          await page.locator(`[data-flow-filter="${flow}"]`).click();
          assert.equal(await page.locator('.relationship-map').getAttribute('data-focus'), flow);
          await noChinese();
        }
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `Overflow at ${width}/${key}`);
      }
      for (const step of [0, 1, 2, 3]) {
        await page.locator(`#step-${step}`).click();
        await noChinese();
        assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `Overflow at ${width}/step ${step}`);
      }
      const image = page.locator('.hero-illustration img');
      await image.evaluate((img) => img.decode());
      assert.ok((await image.evaluate((img) => img.currentSrc)).endsWith(width <= 680 ? 'hero-mobile-en.svg' : 'hero-en.svg'));
      if (width === 390) {
        await page.evaluate(() => scrollTo(0, 0));
        await page.screenshot({ style: screenshotStyle, path: path.join(out, live ? 'live-hero-en-mobile.png' : 'i18n-hero-en-mobile.png') });
        await page.locator('#tab-team').click();
        await page.locator('[data-flow-filter="all"]').click();
        await page.locator('#scenario-architecture').screenshot({ path: path.join(out, live ? 'live-diagram-en-mobile.png' : 'i18n-diagram-en-mobile.png') });
        await page.locator('.menu-button').click();
        assert.equal(await page.locator('.menu-button').getAttribute('aria-label'), 'Close navigation');
        await page.locator('#navigation a[href="#start"]').click();
        assert.equal(await page.locator('.menu-button').getAttribute('aria-expanded'), 'false');
      }
    }
    checks.push(`English layout, hero assets, all scenes and workflow steps fit ${widths.join('/')}px without untranslated content`);
    await page.locator('#language-toggle').click();
    assert.equal(await page.locator('html').getAttribute('lang'), 'zh-CN');
    assert.equal(await page.locator('h1').innerText(), originalHero);
    await page.locator('.hero-illustration img').evaluate((img) => img.decode());
    await page.evaluate(() => scrollTo(0, 0));
    await page.screenshot({ style: screenshotStyle, path: path.join(out, live ? 'live-hero-zh.png' : 'i18n-hero-zh.png') });
    await page.locator('#language-toggle').click();
    await page.reload({ waitUntil: 'networkidle' });
    assert.equal(await page.locator('html').getAttribute('lang'), 'en');
    await page.goto(`${base}/#scenarios`, { waitUntil: 'networkidle' });
    assert.equal(await page.locator('html').getAttribute('lang'), 'en');
    await page.locator('#language-toggle').click();
    assert.equal(new URL(page.url()).hash, '#scenarios');
    assert.equal(new URL(page.url()).searchParams.get('lang'), 'zh');
    await page.goto(`${base}/?lang=en#workflow-demo`, { waitUntil: 'networkidle' });
    assert.equal(await page.locator('html').getAttribute('lang'), 'en');
    await noChinese();
    checks.push('Language persists across reload/navigation; explicit URL overrides preference and switching preserves anchors');

    const restricted = await browser.newContext();
    await restricted.addInitScript(() => {
      Object.defineProperty(window, 'localStorage', { get() { throw new DOMException('Disabled', 'SecurityError'); } });
    });
    const restrictedPage = await restricted.newPage();
    restrictedPage.on('pageerror', (e) => errors.push(e.message));
    await restrictedPage.goto(`${base}/?lang=en`, { waitUntil: 'networkidle' });
    assert.equal(await restrictedPage.locator('html').getAttribute('lang'), 'en');
    await restrictedPage.locator('#language-toggle').click();
    assert.equal(await restrictedPage.locator('html').getAttribute('lang'), 'zh-CN');
    await restricted.close();
    checks.push('Language control works when browser storage is blocked');
    assert.deepEqual(errors, []);
    const report = { status: 'passed', origin: base, checks, errors, date: new Date().toISOString() };
    fs.writeFileSync(path.join(out, live ? 'live-i18n-report.json' : 'i18n-report.json'), JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report, null, 2));
  } finally { await browser.close(); }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
