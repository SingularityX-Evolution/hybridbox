const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

async function run() {
  const origin = (process.env.PREVIEW_URL || 'http://127.0.0.1:4174').replace(/\/$/, '');
  const smoke = process.env.SMOKE_ONLY === '1';
  const out = path.resolve(__dirname, '../artifacts');
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH || undefined });
  const errors = [];
  const checks = [];
  const scenarioKeys = ['research', 'team', 'agent'];
  const filters = ['all', 'data', 'credentials', 'network'];
  const screenshotStyle = '.skip-link:not(:focus) { visibility: hidden !important; }';
  const open = async (options = {}) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', permissions: ['clipboard-read', 'clipboard-write'], ...options });
    const page = await context.newPage();
    page.on('pageerror', (error) => errors.push(error.message));
    page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
    const response = await page.goto(`${origin}/`, { waitUntil: 'networkidle' });
    assert.equal(response.status(), 200);
    return { context, page };
  };
  const assertScenario = async (page, key) => {
    assert.equal(await page.locator('[data-scenario][aria-selected="true"]').getAttribute('data-scenario'), key);
    assert.equal(await page.locator('#use-case').inputValue(), key);
    assert.equal(await page.locator('.relationship-map').getAttribute('data-scenario'), key);
  };
  const assertFits = async (page, width, state) => {
    const dimensions = await page.evaluate(() => ({ width: document.documentElement.scrollWidth, viewport: innerWidth }));
    assert.equal(dimensions.viewport, width);
    assert.ok(dimensions.width <= width, `Horizontal overflow at ${width}: ${state}: ${dimensions.width}`);
  };
  const assertHero = async (page) => {
    const image = page.locator('img[src="hero.svg"]');
    assert.equal(await image.count(), 1);
    const loaded = await image.evaluate((img) => ({ loaded: img.complete && img.naturalWidth > 0, current: img.currentSrc }));
    assert.equal(loaded.loaded, true, 'Hero image loads');
    const source = await page.locator('source[srcset="hero-mobile.svg"]').evaluate((element) => matchMedia(element.media).matches);
    assert.ok(loaded.current.endsWith(source ? '/hero-mobile.svg' : '/hero.svg'), `Unexpected hero source: ${loaded.current}`);
  };
  try {
    const { context, page } = await open();
    assert.match(await page.title(), /hybridbox/i);
    assert.doesNotMatch(await page.title(), /insta|对比/i);
    assert.equal(await page.locator('link[rel="canonical"]').getAttribute('href'), 'https://hybridbox.singularity-x.ai/en/');
    assert.equal(await page.locator('meta[name="robots"]').getAttribute('content'), 'noindex, nofollow');
    assert.equal(await page.locator('h1').count(), 1);
    assert.match(await page.locator('h1').innerText(), /给 Agent 一台电脑/);
    assert.doesNotMatch(await page.locator('body').innerText(), /insta|A\/B|分层概览|B 对比版|打开原版/iu);
    assert.equal(await page.locator('.comparison-bar, [data-diagram-view]').count(), 0);
    assert.equal(await page.locator('.relationship-map').count(), 1);
    assert.equal(await page.locator('.relationship-desktop').isVisible(), true);
    assert.equal(await page.locator('.relationship-mobile').isVisible(), false);
    await assertHero(page);
    await page.screenshot({ style: screenshotStyle, path: path.join(out, smoke ? 'live-hero-desktop.png' : 'hero-desktop.png') });
    checks.push('Production hybridbox branding, canonical domain, illustration assets and relationship view load without comparison controls');

    for (const key of scenarioKeys) {
      await page.locator(`#tab-${key}`).click();
      await assertScenario(page, key);
      assert.equal(await page.locator('.relationship-svg').count(), 2);
      if (key === 'team') assert.match(await page.locator('.relationship-desktop').textContent(), /审计存储/);
      for (const filter of filters) {
        await page.locator(`[data-flow-filter="${filter}"]`).click();
        assert.equal(await page.locator('#scenario-architecture').getAttribute('data-focus'), filter);
        assert.equal(await page.locator('.relationship-map').getAttribute('data-focus'), filter);
        assert.equal(await page.locator('[data-flow-filter][aria-pressed="true"]').count(), 1);
        assert.ok((await page.locator('#flow-description').innerText()).length > 35);
        if (filter !== 'all') {
          const selected = page.locator(`.relationship-desktop .relation-edge[data-flow="${filter}"]`).first();
          assert.equal(await selected.evaluate((el) => getComputedStyle(el).opacity), '1');
          const other = page.locator(`.relationship-desktop .relation-edge:not([data-flow="${filter}"])`).first();
          assert.ok(Number(await other.evaluate((el) => getComputedStyle(el).opacity)) < 1);
        }
      }
      await page.locator('[data-flow-filter="all"]').click();
      if (!smoke) {
        await page.locator('#scenarios').screenshot({ style: screenshotStyle, path: path.join(out, `scenario-${key}.png`) });
        await page.locator('#scenario-architecture').screenshot({ style: screenshotStyle, path: path.join(out, `diagram-${key}.png`) });
      }
    }
    checks.push('Three scenarios and every data/credential/network path update diagram highlights and reading guides');

    if (!smoke) {
      await page.locator('#tab-research').click();
      await page.locator('#tab-research').press('ArrowRight');
      await assertScenario(page, 'team');
      await page.locator('#tab-team').press('End');
      await assertScenario(page, 'agent');
      await page.locator('#tab-agent').press('Home');
      await assertScenario(page, 'research');
      assert.equal(await page.locator('#tab-research').evaluate((el) => el === document.activeElement), true);
      await page.locator('[data-flow-filter="credentials"]').focus();
      await page.keyboard.press('Enter');
      assert.equal(await page.locator('.relationship-map').getAttribute('data-focus'), 'credentials');
      assert.equal(await page.locator('#scenario-panel').evaluate((el) => el.getAnimations().length), 0);
      checks.push('Scenario arrow/Home/End navigation, keyboard path controls and reduced-motion transition behavior');

      for (const [key, display] of [['mac', 'Mac Node'], ['linux', 'lab-server'], ['cloud', 'cloud-node']]) {
        await page.locator(`button[data-node="${key}"]`).click();
        assert.ok((await page.locator('[data-selected-node]').allTextContents()).every((name) => name === display));
      }
      for (let i = 0; i < 4; i++) {
        await page.locator(`#step-${i}`).click();
        assert.equal(await page.locator(`#demo-stage-${i}`).isVisible(), true);
        assert.equal(await page.locator('.demo-stage:visible').count(), 1);
      }
      await page.locator('#open-report').click();
      assert.equal(await page.locator('#report-dialog').evaluate((el) => el.open), true);
      assert.equal(await page.locator('#report-node').textContent(), 'cloud-node');
      const downloaded = page.waitForEvent('download');
      await page.locator('#download-report').click();
      const reportDownload = await downloaded;
      assert.match(reportDownload.suggestedFilename(), /^hybridbox.*\.md$/);
      await page.keyboard.press('Escape');
      assert.equal(await page.locator('#open-report').evaluate((el) => el === document.activeElement), true);
      const requests = [];
      const recordRequest = (request) => requests.push(request.url());
      page.on('request', recordRequest);
      await page.locator('#readiness-form button[type="submit"]').click();
      assert.equal(await page.locator('#checklist-dialog').evaluate((el) => el.open), true);
      assert.match(await page.locator('#checklist-content').innerText(), /Coding/);
      const checklistDownloadEvent = page.waitForEvent('download');
      await page.locator('#download-checklist').click();
      const checklistDownload = await checklistDownloadEvent;
      assert.match(checklistDownload.suggestedFilename(), /^hybridbox.*\.txt$/);
      await page.locator('#close-dialog').click();
      assert.deepEqual(requests, [], 'Device assessment remains browser-local');
      page.off('request', recordRequest);
      const brokenAnchors = await page.locator('a[href^="#"]').evaluateAll((links) => links.map((link) => link.getAttribute('href')).filter((href) => href.length > 1 && !document.getElementById(href.slice(1))));
      assert.deepEqual(brokenAnchors, []);
      await page.locator('#approach').screenshot({ style: screenshotStyle, path: path.join(out, 'capabilities.png') });
      checks.push('Three nodes, four workflow stages, branded report/checklist downloads, focus restoration, local-only assessment and anchor targets');
    }
    await context.close();

    if (!smoke) {
      for (const width of [320, 390, 720, 900, 901, 1024, 1440]) {
        const responsive = await open({ viewport: { width, height: width < 680 ? 844 : 1000 }, deviceScaleFactor: 1 });
        const p = responsive.page;
        await assertFits(p, width, 'initial');
        await assertHero(p);
        await p.screenshot({ style: screenshotStyle, path: path.join(out, width === 390 ? 'hero-mobile.png' : `viewport-${width}.png`) });
        for (const key of scenarioKeys) {
          await p.locator(`#tab-${key}`).click();
          await assertFits(p, width, key);
          assert.equal(await p.locator('.relationship-mobile').isVisible(), width <= 900);
          assert.equal(await p.locator('.relationship-desktop').isVisible(), width > 900);
          const visibleSvg = p.locator(width <= 900 ? '.relationship-mobile' : '.relationship-desktop');
          const details = visibleSvg.locator('text.relation-node-detail');
          assert.equal(await visibleSvg.locator('text.relation-node-detail:visible').count(), await details.count(), `Hidden SVG details at ${width}: ${key}`);
          for (const flow of filters) {
            await p.locator(`[data-flow-filter="${flow}"]`).click();
            await assertFits(p, width, `${key} ${flow}`);
          }
          await p.locator('[data-flow-filter="all"]').click();
          if (width === 720 && key === 'research') await p.locator('#scenario-architecture').screenshot({ style: screenshotStyle, path: path.join(out, 'tablet-diagram.png') });
          if (width === 390) await p.locator('#scenario-architecture').screenshot({ style: screenshotStyle, path: path.join(out, `mobile-diagram-${key}.png`) });
        }
        for (let step = 0; step < 4; step++) {
          await p.locator(`#step-${step}`).click();
          await assertFits(p, width, `workflow ${step}`);
        }
        if (width === 390) {
          await p.locator('.menu-button').click();
          assert.equal(await p.locator('.menu-button').getAttribute('aria-expanded'), 'true');
          await p.locator('#navigation a[href="#start"]').click();
          assert.equal(await p.locator('.menu-button').getAttribute('aria-expanded'), 'false');
        }
        await responsive.context.close();
      }
      checks.push('All scenarios, paths and workflow stages fit 320/390/720/900/901/1024/1440px; responsive hero, SVG subtitles and mobile navigation work');

      const motion = await open({ reducedMotion: 'no-preference' });
      await motion.page.locator('#tab-team').click();
      await motion.page.locator('#tab-agent').click();
      await assertScenario(motion.page, 'agent');
      await motion.page.emulateMedia({ reducedMotion: 'reduce' });
      await motion.page.waitForFunction(() => document.querySelector('#scenario-panel').getAnimations().length === 0);
      await motion.page.locator('[data-flow-filter="data"]').click();
      assert.equal(await motion.page.locator('.relationship-desktop .relation-part').first().evaluate((el) => getComputedStyle(el).transitionDuration), '0s');
      await motion.context.close();
      checks.push('Rapid scenario changes stay current; live reduced-motion changes remove animations');
    }
    assert.deepEqual(errors, []);
    checks.push('No browser JavaScript or console errors');
    const result = { status: 'passed', mode: smoke ? 'production-smoke' : 'full', origin, checks, errors, date: new Date().toISOString() };
    fs.writeFileSync(path.join(out, smoke ? 'live-qa-report.json' : 'qa-report.json'), JSON.stringify(result, null, 2) + '\n');
    console.log(JSON.stringify(result, null, 2));
  } catch (error) {
    fs.writeFileSync(path.join(out, smoke ? 'live-qa-report.json' : 'qa-report.json'), JSON.stringify({ status: 'failed', origin, checks, errors, failure: error.message, date: new Date().toISOString() }, null, 2) + '\n');
    throw error;
  } finally { await browser.close(); }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
