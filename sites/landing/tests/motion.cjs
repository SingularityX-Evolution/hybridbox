const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

async function snapshot(page) {
  return page.evaluate(() => ({
    elapsedMs: Math.round(performance.now()),
    packets: [...document.querySelectorAll('.data-packet')].map((element) => {
      const style = getComputedStyle(element);
      return {
        route: element.classList[1],
        dashOffset: parseFloat(style.strokeDashoffset),
        opacity: parseFloat(style.opacity),
        animationName: style.animationName,
        runningAnimations: element.getAnimations().filter((animation) => animation.playState === 'running').length
      };
    })
  }));
}

async function verifyAsset(browser, filename, reducedMotion) {
  const context = await browser.newContext({
    reducedMotion,
    viewport: filename.includes('mobile') ? { width: 390, height: 180 } : { width: 1120, height: 310 }
  });
  const errors = [];
  // A standalone SVG has no HTML favicon declaration; omit Chrome's incidental icon request.
  await context.route('**/favicon.ico', (route) => route.fulfill({ status: 204 }));
  const page = await context.newPage();
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  const origin = process.env.PREVIEW_URL || 'http://127.0.0.1:4173';
  try {
    const response = await page.goto(new URL(filename, `${origin.replace(/\/$/, '')}/`).href, { waitUntil: 'domcontentloaded' });
    assert.equal(response.status(), 200);
    assert.equal(await page.locator('.data-packet').count(), 3);
    await page.waitForFunction(() => performance.now() >= 180);
    const early = await snapshot(page);
    await page.waitForFunction(() => performance.now() >= 760);
    const moving = await snapshot(page);
    assert.deepEqual(errors, []);

    if (reducedMotion === 'reduce') {
      for (const sample of [early, moving]) {
        sample.packets.forEach((packet) => {
          assert.equal(packet.animationName, 'none', `${filename}: reduced-motion disables the CSS animation`);
          assert.equal(packet.runningAnimations, 0);
          assert.equal(packet.opacity, 0, `${filename}: decorative packets remain hidden`);
        });
      }
      assert.deepEqual(early.packets.map((packet) => packet.dashOffset), moving.packets.map((packet) => packet.dashOffset));
      return { filename, reducedMotion, status: 'passed', checks: ['No active animation', 'Packets stay transparent and stationary'], samples: { early, moving } };
    }

    moving.packets.forEach((packet, index) => {
      assert.ok(Math.abs(packet.dashOffset - early.packets[index].dashOffset) > 0.1, `${filename}: ${packet.route} moves between samples`);
      assert.equal(packet.runningAnimations, 1);
      assert.ok(packet.opacity > 0, `${filename}: ${packet.route} becomes visible while moving`);
    });

    await page.waitForFunction(() => performance.now() >= 5100);
    const settled = await snapshot(page);
    await page.waitForFunction(() => performance.now() >= 5600);
    const later = await snapshot(page);
    for (const sample of [settled, later]) {
      sample.packets.forEach((packet) => {
        assert.equal(packet.runningAnimations, 0, `${filename}: every route stops within five seconds`);
        assert.equal(packet.opacity, 0, `${filename}: animated overlays disappear when finished`);
      });
    }
    assert.deepEqual(settled.packets.map((packet) => packet.dashOffset), later.packets.map((packet) => packet.dashOffset));
    assert.deepEqual(errors, []);
    return { filename, reducedMotion, status: 'passed', checks: ['All three route dash offsets change', 'All packets are visible while moving', 'No animation remains after five seconds', 'Final geometry remains stable'], samples: { early, moving, settled, later } };
  } finally {
    await context.close();
  }
}

async function run() {
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH || undefined });
  const report = { status: 'passed', date: new Date().toISOString(), cases: [] };
  try {
    const cases = await Promise.allSettled(['hybrid-landscape.svg', 'hybrid-landscape-mobile.svg'].flatMap((filename) =>
      ['no-preference', 'reduce'].map((preference) => verifyAsset(browser, filename, preference))
    ));
    report.cases = cases.map((result) => result.status === 'fulfilled' ? result.value : { status: 'failed', error: result.reason.message });
    if (cases.some((result) => result.status === 'rejected')) report.status = 'failed';
    const output = path.resolve(__dirname, '../artifacts/v4-motion-report.json');
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, `${JSON.stringify(report, null, 2)}\n`);
    console.log(JSON.stringify({ status: report.status, cases: report.cases.map(({ filename, reducedMotion, status, checks, error }) => ({ filename, reducedMotion, status, checks, error })), report: output }, null, 2));
    assert.equal(report.status, 'passed');
  } finally {
    await browser.close();
  }
}

run().catch((error) => { console.error(error); process.exitCode = 1; });
