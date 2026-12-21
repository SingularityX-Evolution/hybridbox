const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

async function run() {
  const origin = process.env.PREVIEW_URL || 'http://127.0.0.1:4173';
  const out = path.resolve(__dirname, '../artifacts');
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH || undefined });
  const errors = [];
  const checks = [];
  const watchErrors = (page) => {
    page.on('pageerror', (error) => errors.push(error.message));
    page.on('console', (message) => { if (message.type() === 'error') errors.push(message.text()); });
  };
  const observeTransitions = async (context) => context.addInitScript(() => {
    window.__uiTransitions = [];
    const animate = Element.prototype.animate;
    Element.prototype.animate = function (keyframes, options) {
      if (this.matches('.demo-stage, #scenario-panel')) window.__uiTransitions.push({ id: this.id, duration: options.duration });
      return animate.call(this, keyframes, options);
    };
  });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', permissions: ['clipboard-read', 'clipboard-write'] });
    await observeTransitions(context);
    const page = await context.newPage();
    watchErrors(page);
    const response = await page.goto(origin, { waitUntil: 'networkidle' });
    if (response) assert.equal(response.status(), 200);
    assert.match(await page.title(), /Hybridbox/);
    assert.equal(await page.locator('h1').count(), 1);
    assert.equal(await page.locator('.site-header').count(), 1);
    checks.push('Page loads with expected metadata and semantic structure');
    assert.equal(await page.locator('.site-header .brand').innerText(), 'hybridbox_');
    assert.equal(await page.locator('#navigation .nav-cta').innerText(), '登录');
    assert.equal(await page.locator('.hero-actions .button-primary').innerText(), '进入工作空间');
    assert.equal(await page.evaluate(() => getComputedStyle(document.body).backgroundColor), 'rgb(248, 247, 241)');
    assert.equal(await page.locator('.hero h1 span').evaluate((element) => getComputedStyle(element).color), 'rgb(214, 92, 53)');
    assert.equal(await page.locator('.hero-actions .button-primary').getAttribute('href'), '/login?next=%2Fconsole%2F');
    assert.equal(await page.locator('#navigation .nav-cta').getAttribute('href'), '/login?next=%2Fconsole%2F');
    assert.equal(await page.locator('.site-footer a[href="/login?next=%2Fconsole%2F"]').count(), 1);
    assert.match(await page.locator('.stage-note').innerText(), /SSO.*Mac/s);
    assert.match(await page.locator('.landscape-note').innerText(), /非实时节点目录/);
    assert.match(await page.locator('#scope').innerText(), /本机实测/);
    assert.match(await page.locator('#scope').innerText(), /真实 KVM 与三节点验收待完成/);
    assert.match(await page.locator('#scope').innerText(), /Snapshot 与浏览器桌面正在调研/);
    assert.doesNotMatch(await page.locator('body').innerText(), /目前处于 MVP 设计阶段/);
    checks.push('Public landing directs through the dedicated login page and separates verified Mac capabilities from roadmap');


    const workflowRequests = [];
    const trackWorkflowRequest = (request) => { if (/^https?:/.test(request.url())) workflowRequests.push({ method: request.method(), url: request.url() }); };
    page.on('request', trackWorkflowRequest);
    const stepNames = ['SSO 登录', '创建 Mac VM', '交互终端', '文件浏览', 'JuiceFS 持久化'];
    assert.equal(await page.locator('button[data-node]').count(), 0);
    assert.equal(await page.locator('button[data-step]').count(), 5);
    assert.equal(await page.locator('#demo-progress').textContent(), '01 / 05');
    assert.equal(await page.locator('#demo-prev').isDisabled(), true);
    assert.equal(await page.locator('#demo-file-preview').isVisible(), false);
    assert.equal(await page.locator('#demo-stage-0 a[href="/login?next=%2Fconsole%2F"]').count(), 1);
    const sampleCommand = "printf 'Hello Hybridbox\\n' > /workspace/hello.txt\ncat /workspace/hello.txt";
    for (let step = 0; step < 5; step++) {
      assert.equal(await page.locator(`#demo-stage-${step}`).isVisible(), true);
      assert.equal(await page.locator('.demo-stage:visible').count(), 1);
      assert.equal(await page.locator(`#step-${step}`).getAttribute('aria-selected'), 'true');
      assert.ok((await page.locator(`#step-${step}`).innerText()).includes(stepNames[step]));
      assert.equal(await page.locator('#demo-progress').textContent(), `0${step + 1} / 05`);
      assert.ok((await page.locator('#demo-announcement').textContent()).includes(`共 5 步：${stepNames[step]}`));
      assert.match(await page.locator('#demo-announcement').textContent(), /导览步骤不执行资源操作；登录链接前往真实登录页/);
      assert.ok((await page.locator('#demo-summary-title').textContent()).length > 0);
      if (step === 1) {
        assert.match(await page.locator('#demo-summary-copy').textContent(), /my-sandbox.*2 vCPU、2 GiB 内存、1 GiB 工作盘/);
        assert.match(await page.locator('#demo-summary-copy').textContent(), /新建实例不会自动挂载 JuiceFS/);
      }
      if (step === 2) {
        await page.locator('#copy-command').click();
        assert.equal(await page.evaluate(() => navigator.clipboard.readText()), sampleCommand);
        assert.match(await page.locator('#toast').innerText(), /示例命令已复制.*请在控制台终端执行/);
      }
      if (step === 3) {
        await page.locator('#demo-file-open').click();
        assert.equal(await page.locator('#demo-file-open').getAttribute('aria-expanded'), 'true');
        assert.equal(await page.locator('#demo-file-preview').isVisible(), true);
        assert.match(await page.locator('#demo-file-preview').innerText(), /Hello Hybridbox/);
        assert.equal(await page.locator('#demo-file-close').evaluate((element) => element === document.activeElement), true);
        await page.locator('#demo-file-close').click();
        assert.equal(await page.locator('#demo-file-preview').isVisible(), false);
        assert.equal(await page.locator('#demo-file-open').evaluate((element) => element === document.activeElement), true);
      }
      if (step === 4) {
        assert.match(await page.locator('#demo-summary-copy').innerText(), /预先配置 JuiceFS 的 data-demo/);
        assert.match(await page.locator('#demo-summary-copy').innerText(), /正常停止、启动后/);
      }
      await page.locator('#workflow-demo').screenshot({ path: path.join(out, `v4-workflow-stage-${step}.png`) });
      if (step < 4) await page.locator('#demo-next').click();
    }
    assert.equal(await page.locator('#demo-next').isDisabled(), true);
    checks.push('Five-step SSO/create/terminal/files/JuiceFS guide, copied real shell sample, read-only file preview and explicit preconfigured JuiceFS boundary');

    await page.locator('#open-report').click();
    assert.equal(await page.locator('#report-dialog').evaluate((element) => element.open), true);
    assert.match(await page.locator('#report-dialog').innerText(), /实操持久化检查清单/);
    const reportDownloadEvent = page.waitForEvent('download');
    await page.locator('#download-report').click();
    const reportDownload = await reportDownloadEvent;
    assert.equal(reportDownload.suggestedFilename(), 'hybrid-persistence-checklist.md');
    const reportPath = path.join(out, reportDownload.suggestedFilename());
    await reportDownload.saveAs(reportPath);
    const reportText = fs.readFileSync(reportPath, 'utf8');
    assert.match(reportText, /本清单不是验收报告/);
    assert.match(reportText, /新建实例不会自动挂载 JuiceFS/);
    assert.ok(reportText.includes(sampleCommand));
    assert.match(reportText, /data-demo/);
    assert.match(reportText, /findmnt -T \/data\/demo/);
    const guardedWrite = '(\n  set -eu\n  test "$(findmnt -n -o FSTYPE -T /data/demo)" = fuse.juicefs\n  file="$(mktemp -p /data/demo)"';
    assert.ok(reportText.includes(guardedWrite), 'JuiceFS write must require the real filesystem inside a subshell');
    assert.doesNotMatch(reportText, /mkdir -p \/data/);
    assert.match(reportText, /保存的同一路径/);
    assert.match(reportText, /强制停止不能保证最后一次写入完整/);
    assert.doesNotMatch(reportText, /analyze\.py|sample-data|run-summary/);
    await page.screenshot({ path: path.join(out, 'v4-report.png') });
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#report-dialog').evaluate((element) => element.open), false);
    await page.waitForFunction(() => document.body.style.overflow === '');
    assert.equal(await page.locator('#open-report').evaluate((element) => element === document.activeElement), true);
    await page.locator('#open-report').click();
    await page.locator('#close-report').click();
    assert.equal(await page.locator('#report-dialog').evaluate((element) => element.open), false);
    checks.push('Persistence checklist downloads actual reproducible instructions with no claimed execution, mount prerequisites and restart/file integrity checks');

    await page.locator('#demo-prev').click();
    assert.equal(await page.locator('#demo-stage-3').isVisible(), true);
    await page.locator('#step-3').press('Home');
    assert.equal(await page.locator('#step-0').getAttribute('aria-selected'), 'true');
    await page.locator('#step-0').press('ArrowRight');
    assert.equal(await page.locator('#step-1').getAttribute('aria-selected'), 'true');
    await page.locator('#step-1').press('End');
    assert.equal(await page.locator('#step-4').getAttribute('aria-selected'), 'true');
    await page.locator('#step-4').press('ArrowLeft');
    assert.equal(await page.locator('#step-3').getAttribute('aria-selected'), 'true');
    await page.locator('#demo-file-open').click();
    await page.locator('#demo-reset').click();
    assert.equal(await page.locator('#demo-progress').textContent(), '01 / 05');
    await page.locator('#step-3').click();
    assert.equal(await page.locator('#demo-file-preview').isVisible(), false);
    assert.equal(await page.locator('#demo-file-open').getAttribute('aria-expanded'), 'false');
    for (const target of [1, 2, 3, 4]) {
      await page.locator(`#step-${target - 1}`).click();
      await page.locator(`#demo-stage-${target - 1} button[data-demo-step="${target}"]`).click();
      assert.equal(await page.locator(`#step-${target}`).getAttribute('aria-selected'), 'true');
    }
    page.off('request', trackWorkflowRequest);
    assert.deepEqual(workflowRequests, []);
    checks.push('Workflow back/reset, file-preview reset, in-panel next actions, ARIA/keyboard navigation and zero network requests during demo interactions');

    assert.equal(await page.locator('#tab-research').getAttribute('aria-selected'), 'true');
    assert.equal(await page.locator('#use-case').inputValue(), 'research');
    const architecture = page.locator('#scenario-architecture');
    assert.match(await architecture.locator('.architecture-title').textContent(), /Coding/);
    const architectureCases = [
      { key: 'research', labels: ['xterm.js', '真实 PTY', '只读浏览', '挂载状态', 'Node Agent', '私有 SSH', 'Mac · Lima/vz', '/workspace', '/data · JuiceFS', '单机已实测'], layers: 4, status: 'verified', boundary: /可在 VM 内自行安装/ },
      { key: 'team', labels: ['Computer Use', '后续规划', 'noVNC', 'Desktop VM', 'Browser profile', 'cookies', 'Audit logs', '外部留存', '独立于 VM'], layers: 3, status: 'planned', boundary: /均未完成/ },
      { key: 'agent', labels: ['General Agent', 'Codex / Hermes', '用户安装与配置', '/workspace', '本地记忆', '/data · JuiceFS', 'tailcat', '已登记服务', '另配获准网络与凭证', '当前无通用出口代理'], layers: 4, status: 'available', boundary: /尚未提供跨机器记忆同步、Vault \/ API Key 自动注入、固定公网出口与 Agent 任务编排/ }
    ];
    await page.waitForFunction(() => !document.querySelector('#toast').classList.contains('visible'));
    for (const { key, labels, layers, status, boundary } of architectureCases) {
      await page.locator(`#tab-${key}`).click();
      const diagramText = await architecture.innerText();
      for (const label of labels) assert.ok(diagramText.includes(label), `${key} architecture missing ${label}`);
      assert.equal(await architecture.getAttribute('data-status'), status);
      assert.doesNotMatch(diagramText, /ttyd|临时草稿|Vault · 外部访问服务/);
      assert.equal(await architecture.locator('.architecture-layer').count(), layers);
      assert.equal(await architecture.locator('.architecture-arrow').count(), layers - 1);
      assert.equal(await architecture.locator('.architecture-layer .architecture-vault').count(), 0);
      assert.equal(await architecture.locator(':scope > .architecture-vault').count(), 1);
      assert.match(await architecture.locator('.architecture-vault').textContent(), boundary);
      assert.ok((await architecture.locator('.architecture-caption').textContent()).length > 0);
      assert.equal(await page.locator('#use-case').inputValue(), key);
      assert.equal(await page.locator('button[data-scenario][aria-selected="true"]').count(), 1);
      await page.locator('#scenarios').screenshot({ path: path.join(out, `v4-scenario-${key}.png`) });
    }
    await page.locator('#tab-research').click();
    await page.locator('#tab-research').press('ArrowRight');
    assert.equal(await page.locator('#tab-team').getAttribute('aria-selected'), 'true');
    await page.locator('#tab-team').press('Home');
    assert.equal(await page.locator('#tab-research').getAttribute('aria-selected'), 'true');
    await page.locator('#tab-research').press('End');
    assert.equal(await page.locator('#tab-agent').getAttribute('aria-selected'), 'true');
    await page.locator('#tab-agent').press('ArrowLeft');
    assert.equal(await page.locator('#tab-team').getAttribute('aria-selected'), 'true');
    assert.match(await architecture.locator('.architecture-title').textContent(), /Computer Use/);
    assert.equal(await page.locator('#use-case').inputValue(), 'team');
    checks.push('Scenario diagrams distinguish current Mac capability, user-installed Agent tools and planned desktop access; boundaries, select synchronization and keyboard navigation');

    const readinessRequests = [];
    const trackReadinessRequest = (request) => { if (/^https?:/.test(request.url())) readinessRequests.push({ method: request.method(), url: request.url() }); };
    page.on('request', trackReadinessRequest);
    for (const input of await page.locator('input[name="nodes"]').all()) await input.uncheck({ force: true });
    await page.locator('#readiness-form button[type="submit"]').click();
    assert.equal(await page.locator('#nodes-error').isVisible(), true);
    assert.equal(await page.locator('#checklist-dialog').evaluate((element) => element.open), false);
    await page.locator('input[name="nodes"][value="linux"]').check({ force: true });
    await page.locator('input[name="nodes"][value="cloud"]').check({ force: true });
    await page.locator('#use-case').selectOption('research');
    await page.locator('#readiness-form button[type="submit"]').click();
    assert.equal(await page.locator('#checklist-dialog').evaluate((element) => element.open), true);
    assert.match(await page.locator('#checklist-content').textContent(), /编码或研究任务/);
    assert.match(await page.locator('.checklist-summary').textContent(), /本地 Linux、已有云主机/);
    assert.doesNotMatch(await page.locator('.checklist-summary').textContent(), /Apple/);
    assert.match(await page.locator('#checklist-content').innerText(), /适合从这里开始/);
    assert.match(await page.locator('#checklist-content').innerText(), /目标是留下可复现的代码版本/);
    assert.doesNotMatch(await page.locator('#checklist-content').innerText(), /FUSE/);
    assert.equal(await page.locator('.technical-checks').evaluate((element) => element.open), false);
    await page.locator('.technical-checks summary').click();
    assert.equal(await page.locator('.technical-checks').evaluate((element) => element.open), true);
    assert.match(await page.locator('.technical-checks').innerText(), /FUSE/);
    await page.locator('.technical-checks summary').click();
    const downloadEvent = page.waitForEvent('download');
    await page.locator('#download-checklist').click();
    const download = await downloadEvent;
    assert.equal(download.suggestedFilename(), 'hybridbox-readiness.txt');
    const downloadPath = path.join(out, download.suggestedFilename());
    await download.saveAs(downloadPath);
    const checklistDownload = fs.readFileSync(downloadPath, 'utf8');
    assert.match(checklistDownload, /本地 Linux、已有云主机/);
    assert.match(checklistDownload, /适合从这里开始/);
    assert.match(checklistDownload, /FUSE/);
    await page.locator('#copy-checklist').click();
    assert.match(await page.evaluate(() => navigator.clipboard.readText()), /编码或研究任务/);
    await page.screenshot({ path: path.join(out, 'v4-checklist-dialog.png') });
    await page.keyboard.press('Escape');
    assert.equal(await page.locator('#checklist-dialog').evaluate((element) => element.open), false);
    await page.waitForFunction(() => document.body.style.overflow === '');
    page.off('request', trackReadinessRequest);
    assert.deepEqual(readinessRequests, []);
    checks.push('Checklist starts with user outcomes, collapses technical checks, exports full content and makes no network requests');
    checks.push('Checklist empty-selection validation, custom output, download, copy and dialog close');

    const faq = page.locator('#faq details').first();
    await faq.locator('summary').click();
    assert.equal(await faq.evaluate((element) => element.open), true);
    await faq.locator('summary').click();
    const missingAnchors = await page.locator('a[href^="#"]').evaluateAll((links) => links.map((link) => link.getAttribute('href')).filter((href) => href.length > 1 && !document.getElementById(href.slice(1))));
    assert.deepEqual(missingAnchors, []);
    checks.push('FAQ and all on-page navigation targets');
    assert.deepEqual(await page.evaluate(() => window.__uiTransitions), []);
    checks.push('Reduced-motion preference skips workflow and scenario transition animations');
    await context.close();

    const motionContext = await browser.newContext({ viewport: { width: 1440, height: 1000 }, reducedMotion: 'no-preference' });
    await observeTransitions(motionContext);
    const motionPage = await motionContext.newPage();
    watchErrors(motionPage);
    await motionPage.goto(origin, { waitUntil: 'networkidle' });
    const transitionState = await motionPage.evaluate(() => {
      document.querySelector('#step-1').click();
      const firstCount = window.__uiTransitions.length;
      document.querySelector('#step-1').click();
      const sameStepCount = window.__uiTransitions.length;
      document.querySelector('#step-2').click();
      document.querySelector('#step-3').click();
      document.querySelector('#step-4').click();
      document.querySelector('#tab-research').focus();
      for (const key of ['ArrowRight', 'ArrowRight', 'ArrowLeft', 'Home', 'End']) {
        document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
      }
      const scenarioCount = window.__uiTransitions.length;
      document.querySelector('#tab-agent').click();
      return {
        firstCount, sameStepCount, scenarioCount, finalCount: window.__uiTransitions.length,
        durations: window.__uiTransitions.map((item) => item.duration),
        title: document.querySelector('.architecture-title').textContent,
        activeTab: document.querySelector('button[data-scenario][aria-selected="true"]').id,
        activeStep: document.querySelector('button[data-step][aria-selected="true"]').id,
        visiblePanels: [...document.querySelectorAll('.demo-stage')].filter((element) => !element.hidden).length,
        oldAnimations: document.querySelector('#demo-stage-1').getAnimations().length + document.querySelector('#demo-stage-2').getAnimations().length + document.querySelector('#demo-stage-3').getAnimations().length,
        scenarioAnimations: document.querySelector('#scenario-panel').getAnimations().length
      };
    });
    assert.equal(transitionState.firstCount, 1);
    assert.equal(transitionState.sameStepCount, 1);
    assert.equal(transitionState.scenarioCount, transitionState.finalCount);
    assert.ok(transitionState.durations.every((duration) => duration >= 180 && duration <= 240));
    assert.match(transitionState.title, /General Agent/);
    assert.equal(transitionState.activeTab, 'tab-agent');
    assert.equal(transitionState.activeStep, 'step-4');
    assert.equal(transitionState.visiblePanels, 1);
    assert.equal(transitionState.oldAnimations, 0);
    assert.equal(transitionState.scenarioAnimations, 1);
    await motionPage.emulateMedia({ reducedMotion: 'reduce' });
    await motionPage.waitForFunction(() => [...document.querySelectorAll('.demo-stage, #scenario-panel')].every((element) => element.getAnimations().length === 0));
    const noMotionState = await motionPage.evaluate(() => {
      const before = window.__uiTransitions.length;
      document.querySelector('#step-0').click();
      document.querySelector('#tab-team').click();
      return { before, after: window.__uiTransitions.length, title: document.querySelector('.architecture-title').textContent };
    });
    assert.equal(noMotionState.before, noMotionState.after);
    assert.match(noMotionState.title, /Computer Use/);
    await motionContext.close();
    checks.push('220ms transitions cancel superseded animations; rapid keyboard changes stay current; same selection does not replay; live reduced-motion change is respected');

    for (const width of [320, 390, 768, 1024, 1440]) {
      const responsiveContext = await browser.newContext({ viewport: { width, height: width < 680 ? 844 : 1000 }, reducedMotion: 'reduce', deviceScaleFactor: 1 });
      const responsive = await responsiveContext.newPage();
      watchErrors(responsive);
      await responsive.goto(origin, { waitUntil: 'networkidle' });
      const assertFits = async (state) => {
        const scroll = await responsive.evaluate(() => document.documentElement.scrollWidth);
        assert.ok(scroll <= width, `Horizontal overflow at ${width}, ${state}: ${scroll}`);
      };
      await assertFits('initial');
      assert.equal(await responsive.locator('.site-header').count(), 1);
      await responsive.screenshot({ path: path.join(out, `v4-viewport-${width}.png`) });
      if (width === 390 || width === 1440) await responsive.screenshot({ path: path.join(out, `v4-full-${width}.png`), fullPage: true });
      for (let step = 0; step < 5; step++) {
        await responsive.locator(`#step-${step}`).click();
        await assertFits(`workflow step ${step + 1}`);
        if (width === 390) await responsive.locator('#workflow-demo').screenshot({ path: path.join(out, `v4-workflow-stage-${step}-mobile.png`) });
        if (step === 3) {
          await responsive.locator('#demo-file-open').click();
          await assertFits('file preview');
          await responsive.locator('#demo-file-close').click();
        }
      }
      for (const key of ['research', 'team', 'agent']) {
        await responsive.locator(`#tab-${key}`).click();
        await assertFits(`scenario ${key}`);
      }
      if (width === 1440) {
        await responsive.locator('#scenarios').screenshot({ path: path.join(out, 'v4-scenarios-desktop.png') });
        await responsive.locator('#start').screenshot({ path: path.join(out, 'v4-readiness-desktop.png') });
      }
      if (width === 390) {
        await responsive.locator('#open-report').click();
        await assertFits('report dialog');
        await responsive.screenshot({ path: path.join(out, 'v4-report-mobile.png') });
        await responsive.locator('#close-report').click();
        await responsive.locator('.menu-button').click();
        assert.equal(await responsive.locator('.menu-button').getAttribute('aria-expanded'), 'true');
        await responsive.locator('#navigation a[href="#start"]').click();
        assert.equal(await responsive.locator('.menu-button').getAttribute('aria-expanded'), 'false');
        await responsive.locator('#start').screenshot({ path: path.join(out, 'v4-readiness-mobile.png') });
      }
      await responsiveContext.close();
    }
    checks.push('No overflow in all five workflow steps and file preview and scenario architectures at 320/390/768/1024/1440px; mobile report and menu work');
    assert.deepEqual(errors, []);
    checks.push('No browser JavaScript or console errors');
    const report = { status: 'passed', checks, errors, date: new Date().toISOString() };
    fs.writeFileSync(path.join(out, 'v4-qa-report.json'), JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify(report, null, 2));
  } finally { await browser.close(); }
}
run().catch((error) => { console.error(error); process.exitCode = 1; });
