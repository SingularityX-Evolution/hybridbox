'use strict';

(() => {
  const $ = (selector, scope = document) => scope.querySelector(selector);
  const all = (selector, scope = document) => [...scope.querySelectorAll(selector)];
  const root = document.documentElement;
  const url = new URL(location.href);
  const motion = matchMedia('(prefers-reduced-motion: reduce)');

  function preference(key, values) {
    const param = url.searchParams.get(key);
    if (values.includes(param)) return param;
    try {
      const saved = localStorage.getItem('hybridbox.' + key);
      if (values.includes(saved)) return saved;
    } catch { /* Storage is optional in private and file previews. */ }
    return values[0];
  }

  let lang = preference('lang', ['en', 'zh']);
  let theme = preference('theme', ['dark', 'light']);
  const t = (en, zh) => lang === 'zh' ? zh : en;

  function applyPreferences() {
    root.lang = t('en', 'zh-CN');
    root.dataset.theme = theme;
    $('meta[name="theme-color"]').content = theme === 'dark' ? '#09090b' : '#f6f6f2';
    const next = new URL(location.href);
    for (const [key, value] of Object.entries({ lang, theme })) {
      next.searchParams.set(key, value);
      try { localStorage.setItem('hybridbox.' + key, value); } catch { /* URL still works. */ }
    }
    if (next.href !== location.href) {
      try { history.replaceState(history.state, '', next); } catch { /* Local file origin. */ }
    }
  }

  // Match the first paint to the URL, including on a saved light-theme visit.
  applyPreferences();

  function init() {
    const labels = all('[data-zh]').map(el => [el, el.textContent, el.dataset.zh]);
    const names = all('[data-zh-label]').map(el => [el, el.getAttribute('aria-label'), el.dataset.zhLabel]);
    const title = document.title;
    const description = $('meta[name="description"]').content;

    function localize() {
      document.title = t(title, 'Hybridbox — 贡献一台电脑，拥有一整个集群。');
      $('meta[property="og:title"]').content = document.title;
      $('meta[name="description"]').content = $('meta[property="og:description"]').content =
        t(description, '用 hbx 把自己或团队的 Linux 主机和 Mac 组成共享集群。闲时共享算力，需要时让多个 AI Agent 在独立的微虚机里并行工作。');
      for (const [el, en, zh] of labels) el.textContent = t(en, zh);
      for (const [el, en, zh] of names) el.setAttribute('aria-label', t(en, zh));
      $('#language span').lang = t('zh-CN', 'en');
      $('#language span').textContent = t('中文', 'EN');
      $('#language').setAttribute('aria-label', t('Switch to Chinese · 中文', '切换到英文 · EN'));
      themeLabel();
      showScene();
      showLink();
      showPool();
      showMove();
      showView();
      showTier();
      showCommands();
    }

    function themeLabel() {
      const label = theme === 'dark' ? t('Switch to light theme', '切换到浅色模式') : t('Switch to dark theme', '切换到深色模式');
      $('#theme').setAttribute('aria-label', label);
      $('#theme').title = label;
    }

    $('#language').addEventListener('click', () => {
      lang = t('zh', 'en');
      applyPreferences();
      localize();
    });
    $('#theme').addEventListener('click', () => {
      theme = theme === 'dark' ? 'light' : 'dark';
      applyPreferences();
      themeLabel();
    });

    const drawer = $('#drawer');
    const menu = $('#menu');
    const wide = matchMedia('(min-width: 56.001rem)');
    menu.addEventListener('click', () => {
      menu.setAttribute('aria-expanded', 'true');
      drawer.showModal();
      drawer.scrollTop = 0;
    });
    $('#close').addEventListener('click', () => drawer.close());
    drawer.addEventListener('click', event => {
      if (event.target.closest('a') || event.clientY > drawer.getBoundingClientRect().bottom) drawer.close();
    });
    drawer.addEventListener('close', () => {
      menu.setAttribute('aria-expanded', 'false');
      if (!wide.matches) menu.focus({ preventScroll: true });
    });
    wide.addEventListener('change', () => {
      if (wide.matches && drawer.open) {
        drawer.close();
        $('.wide-nav a').focus({ preventScroll: true });
      }
    });

    // Native buttons keep touch, Enter and Space equivalent. Arrow keys are optional shortcuts.
    function bindChoice(name, render) {
      const group = $('[data-switch="' + name + '"]');
      const buttons = all('button', group);
      for (const [i, button] of buttons.entries()) {
        button.addEventListener('click', () => {
          if (button.getAttribute('aria-pressed') === 'true') return;
          for (const el of buttons) el.setAttribute('aria-pressed', String(el === button));
          group.closest('[data-' + name + ']').dataset[name] = button.dataset.value;
          render();
        });
        button.addEventListener('keydown', event => {
          const end = buttons.length - 1;
          const index = { ArrowRight: i === end ? 0 : i + 1, ArrowLeft: i === 0 ? end : i - 1, Home: 0, End: end }[event.key];
          if (index === undefined) return;
          event.preventDefault();
          buttons[index].focus();
          buttons[index].click();
        });
      }
    }

    function showScene() {
      const scene = $('#scene').dataset.scene;
      const [local, pool, team, note] = {
        share: [
          [t('Your Mac', '你的 Mac'), 'Apple silicon'],
          [t('Shared cluster', '共享集群'), t('4 machines', '4 台电脑')],
          [t('Your team', '团队的电脑'), '2 Linux · 1 Mac'],
          t('Your Mac hosts a VM you can stop. No host files or direct internet by default.', '你的 Mac 只借出算力。默认不共享文件、不直连外网，随时能叫停。')
        ],
        burst: [
          [t('Your Mac', '你的 Mac'), t('1 agent', '1 个 Agent')],
          [t('In parallel', '并行工作'), t('4 microVMs', '4 台微虚机')],
          [t('Your team', '团队的电脑'), t('3 agents', '3 个 Agent')],
          t('Pick four machines. Each agent gets its own microVM.', '选好四台电脑，每个 Agent 独占一台微虚机。')
        ],
        move: [
          [t('Your Mac', '你的 Mac'), 'Apple VZ'],
          [t('Snapshot', '加密快照'), '/workspace'],
          [t('Linux server', 'Linux 主机'), 'Firecracker'],
          t('Restore encrypted files from Linux in a new VM on your Mac.', '把 Linux 上的工作目录加密打包，在 Mac 的新虚拟机里恢复。')
        ]
      }[scene];
      const labels = [local, pool, team];
      all('.scene-labels > div').forEach((el, i) => {
        $('strong', el).textContent = labels[i][0];
        $('span', el).textContent = labels[i][1];
      });
      $('#scene-note').textContent = note;
    }
    bindChoice('scene', () => {
      showScene();
      // Replay the short burst on each deliberate scenario change.
      for (const path of all('.beam-packets')) {
        for (const burst of path.getAnimations()) {
          burst.currentTime = 0;
          burst.play();
        }
      }
    });
    const scope = $('#scope');
    const disconnect = $('#disconnect');
    const packets = $('#packets');
    const log = $('#log');
    const ticks = [0, 200, 240, 650];
    const marks = all('#thresholds li');
    let elapsed = 0;
    let frame;
    let cutoff;

    function showLink() {
      const cloud = scope.dataset.route === 'cloud';
      const state = scope.dataset.link;
      const running = state === 'testing';
      const locked = state === 'locked';
      const label = cloud ? t('Use Hybridbox', '切回 Hybridbox')
        : locked ? t('Reconnect', '重新接通')
        : running ? t('Closing route…', '正在关闭出口…') : t('Simulate disconnect', '模拟断网 / 撤权');
      $('span', disconnect).textContent = label;
      $('use', disconnect).setAttribute('href', cloud ? '#i-arrow' : locked ? '#i-back' : '#i-cut');
      disconnect.setAttribute('aria-disabled', String(running));
      $('.clock .stamp').textContent = cloud ? t('Proxy key location', '代理密钥位置') : t('Simulated clock · <1s', '模拟时钟 · <1s');
      packets.setAttribute('aria-label', t('Pause packet animation', '暂停数据包动画'));
      packets.title = packets.getAttribute('aria-pressed') === 'true'
        ? t('Resume packet animation', '继续数据包动画') : packets.getAttribute('aria-label');
      $('#nic-label').textContent = cloud ? t('Public NIC', '公网网卡') : t('Public NIC blocked', '公网网卡已阻断');
      $('#key-note').textContent = cloud
        ? t('In this example you copy a password into the sandbox. The host can read it while the agent runs.', '这里把代理密码复制到了云沙箱。Agent 运行时，宿主机也能读到密码。')
        : t('Your laptop holds the proxy key. Egress logs and the control API never get it.', '代理密钥只存在你的电脑上。出口日志和控制面 API 都拿不到它。');
      $('#thresholds').hidden = !running && !locked;
      log.textContent = cloud ? t('HTTP 200 · key on remote host', 'HTTP 200 · 密钥已传到远端')
        : locked ? t('curl: connection refused (fail-closed — host NAT disabled)', 'curl: 连接被拒绝（出口已锁定，宿主机 NAT 已禁用）')
        : running ? t('Proxy offline · checking grant…', '代理离线，正在复核授权…')
        : t('HTTP 200 · via your local proxy', 'HTTP 200 · 通过本机代理');
    }

    function updateClock(ms) {
      elapsed = ms;
      $('#elapsed').textContent = String(ms).padStart(3, '0');
      marks.forEach((mark, i) => mark.classList.toggle('hit', ms >= ticks[i]));
    }

    function resetLink() {
      cancelAnimationFrame(frame);
      clearTimeout(cutoff);
      scope.dataset.link = 'live';
      updateClock(0);
      showLink();
    }

    function cutLink() {
      if (scope.dataset.link === 'testing') return;
      if (scope.dataset.route === 'cloud') {
        $('#scope [data-value="local"]').click();
        return;
      }
      if (scope.dataset.link === 'locked') {
        resetLink();
        return;
      }
      scope.dataset.link = 'testing';
      showLink();
      const start = performance.now();
      const limit = ticks.at(-1);
      // Whichever runs first after the deadline closes the simulated gate.
      // This also handles a suspended timer or a skipped animation frame.
      const lock = () => {
        const remaining = limit - (performance.now() - start);
        if (remaining > 0) {
          cutoff = setTimeout(lock, Math.ceil(remaining));
          return;
        }
        cancelAnimationFrame(frame);
        clearTimeout(cutoff);
        scope.dataset.link = 'locked';
        updateClock(limit);
        showLink();
      };
      const paint = () => {
        const time = Math.floor(performance.now() - start);
        if (time >= limit) return lock();
        const next = motion.matches ? ticks.filter(tick => tick <= time).at(-1) : time;
        if (next !== elapsed) updateClock(next);
        frame = requestAnimationFrame(paint);
      };
      frame = requestAnimationFrame(paint);
      cutoff = setTimeout(lock, limit);
    }
    bindChoice('route', resetLink);
    disconnect.addEventListener('click', cutLink);
    packets.addEventListener('click', () => {
      packets.setAttribute('aria-pressed', String(packets.getAttribute('aria-pressed') !== 'true'));
      showLink();
    });

    const cycle = $('.lifecycle');
    const steps = all('.steps li');
    const run = $('#run');
    const reuse = $('#reuse');
    const phases = ['blank', 'claim', 'task', 'destroy', 'spent'];
    let poolTimer;
    let runningPool = false;

    function showPool() {
      const phase = cycle.dataset.phase;
      const current = phase === 'denied' ? 3 : Math.min(phases.indexOf(phase), 3);
      cycle.toggleAttribute('data-running', runningPool);
      steps.forEach((item, index) => {
        if (index === current) item.setAttribute('aria-current', 'step');
        else item.removeAttribute('aria-current');
        item.classList.toggle('passed', index < current && !(index === 0 && phase === 'spent'));
      });
      run.setAttribute('aria-disabled', String(runningPool));
      $('span', run).textContent = runningPool
        ? t(`Running ${current + 1} of 4`, `演示中 ${current + 1} / 4`)
        : t('Run one lifecycle', '演示一次完整流程');
      $('#pool-note').textContent = {
        blank: runningPool
          ? t('Boot complete. The VM stays offline until a claim.', '启动完成。虚拟机离线等待领用。')
          : t('Simulation · An idle VM has no tenant data and no internet access.', '模拟演示 · 预热机不含租户数据，也无法访问外网。'),
        claim: t('Claimed. The temporary key is replaced with a fresh identity.', '领用成功。临时密钥已替换，虚拟机有了新身份。'),
        task: t('The agent runs its tests in this VM. No other tenant gets it.', 'Agent 在独占的虚拟机里跑测试。这台机器只用一次。'),
        destroy: t('Task finished. The VM stops and is destroyed.', '任务完成。虚拟机停机后直接销毁。'),
        spent: t('The pool boots another blank VM. No previous session’s memory carries over.', '池里补上了一台新机器，上一次任务的内存不会带过去。'),
        denied: t('Reuse blocked. Once claimed, a VM can never rejoin the pool.', '无法复用。虚拟机一经领用就不能回池。')
      }[phase];
    }

    function advancePool(index) {
      cycle.dataset.phase = phases[index];
      runningPool = index < phases.length - 1;
      if (runningPool) poolTimer = setTimeout(() => advancePool(index + 1), motion.matches ? 420 : 850);
      showPool();
    }
    run.addEventListener('click', () => {
      if (runningPool) return;
      clearTimeout(poolTimer);
      advancePool(0);
    });
    reuse.addEventListener('click', () => {
      clearTimeout(poolTimer);
      runningPool = false;
      if (cycle.dataset.phase === 'denied') {
        cycle.dataset.phase = 'spent';
        void cycle.offsetWidth;
      }
      cycle.dataset.phase = 'denied';
      showPool();
    });

    const transfer = $('.transfer');
    const move = $('#move');
    function showMove() {
      const state = transfer.dataset.move;
      const busy = state === 'pack' || state === 'travel';
      move.setAttribute('aria-disabled', String(busy));
      $('use', move).setAttribute('href', state === 'arrived' ? '#i-back' : '#i-arrow');
      $('span', move).textContent = {
        ready: t('Snapshot & move to Mac', '打快照，迁到 Mac'),
        pack: t('Packing files…', '正在打包文件…'),
        travel: t('Moving to Mac…', '正在迁到 Mac…'),
        arrived: t('Reset simulation', '重置演示')
      }[state];
      $('#move-note').textContent = {
        ready: t('Simulation · Three workspace entries. One temporary token.', '模拟演示 · 目录里有三项工作文件，内存里有一个临时令牌。'),
        pack: t('Only /workspace enters the encrypted snapshot.', '只有 /workspace 里的文件进入加密快照。'),
        travel: t('Transferring the sealed files to Apple VZ.', '加密快照正在传往 Apple VZ。'),
        arrived: t('Three entries restored on the Mac. The token never left the source VM.', 'Mac 上已恢复三项工作文件。令牌始终留在原虚拟机里。')
      }[state];
    }
    function moveTo(state) {
      transfer.dataset.move = state;
      showMove();
      if (state === 'pack') setTimeout(() => moveTo('travel'), motion.matches ? 420 : 720);
      if (state === 'travel') setTimeout(() => moveTo('arrived'), motion.matches ? 420 : 820);
    }
    move.addEventListener('click', () => {
      if (transfer.dataset.move === 'arrived') moveTo('ready');
      else if (transfer.dataset.move === 'ready') moveTo('pack');
    });

    function showView() {
      const guest = $('.security-stage').dataset.view === 'guest';
      $('#memory').textContent = guest ? t('Guest kernel', '独立内核') : t('RAM visible', '内存可见');
      $('#view-note').textContent = guest
        ? t('Each microVM has a Linux kernel. The Jailer confines Firecracker. On a Mac, Seatbelt restricts the offline runtime. Hosts preallocate disk space.', '每台微虚机独享 Linux 内核，磁盘空间提前分配。Linux 用 Jailer 限制 Firecracker 的权限，Mac 则用 Seatbelt 约束离线虚拟机。')
        : t('The host can inspect live RAM and decrypted files. Your long-lived proxy key stays on your laptop, outside that view.', '宿主机能查看内存和解密后的文件。长期代理密钥留在你的电脑上，宿主机看不到它。');
    }

    function showTier() {
      $('#guidance').textContent = $('.picker').dataset.tier === 'public'
        ? t('Use shared nodes for public code. Check test fixtures for private data before you share. The same rule will apply to community pools.', '先检查测试样本，去掉里面的私人数据。公开代码和脱敏任务可以在共享节点上跑，未来的社区池也一样。')
        : t('Use only machines you or your organization control. This includes regulated data, private source and sensitive credentials.', '私有源码、受监管数据和敏感凭据，只能放在你自己或所在组织控制的机器上。');
    }
    bindChoice('view', showView);
    bindChoice('tier', showTier);

    const start = $('#quickstart');
    const commandStatus = $('#copy-status');
    const installStatus = $('#install-status');
    const manual = $('#manual-copy');
    const field = $('#copy-field');
    let copyVersion = 0;
    let copyTrigger;

    function showCommands() {
      const role = start.dataset.role;
      for (const block of all('#commands pre')) block.hidden = block.dataset.for !== role;
      $('#prerequisite').textContent = {
        use: t('Sign in to your cluster. Pick an available running sandbox. Replace demo with its name to check the guest’s CPU architecture.',
          '先登录集群，找到一台你能用、正在运行的沙箱。把 demo 换成它的名字，就能查看虚拟机的 CPU 架构。'),
        share: t('On an Apple silicon Mac, set CONSOLE and PAIR_ID from Add Node. Approval installs a background service. For Linux, follow the manual enrollment steps below.',
          '在 Apple 芯片的 Mac 上，用控制台「添加节点」给出的地址和配对 ID 设置 CONSOLE 和 PAIR_ID。批准后会安装后台服务。Linux 请按下方步骤手动接入。'),
        host: t('Use a private directory and a full hbx build. Set your HTTPS OIDC issuer and project. Prepare the membership map, PostgreSQL config and snapshot key. This starts a loopback listener.',
          '在私有目录里用完整版 hbx，设置 HTTPS OIDC 签发方和项目名。准备好成员表、PostgreSQL 配置和快照密钥。示例只监听本机。')
      }[role];
      for (const block of all('.install-line code')) block.hidden = block.dataset.for !== $('.installer').dataset.platform;
      copyVersion++;
      manual.hidden = true;
      field.value = '';
      commandStatus.textContent = installStatus.textContent = '';
    }

    function prompt() {
      const task = {
        use: t('Use hbx nodes and hbx list to show available machines and sandboxes. Ask me which sandbox to use before running uname -m.',
          '用 hbx nodes 和 hbx list 列出可用机器和沙箱。先问我用哪台，再在指定沙箱内运行 uname -m。'),
        share: t('Help me contribute a machine with hbx. Check my platform and available hbx commands. Explain Mac pairing with hbx node connect or Linux enrollment with hbx node join. Recommend resource limits. Do not enroll, install or start anything.',
          '帮我用 hbx 贡献电脑。确认平台和本机支持的 hbx 命令。Mac 请说明 hbx node connect 配对流程，Linux 请说明 hbx node join 登记流程。建议资源上限，不要登记、安装或启动服务。'),
        host: t('Plan a team pool using hbx control serve. Check for a full build. Explain OIDC, membership, TLS, one PostgreSQL writer, snapshot storage and a private KEK. Give me a checklist without starting a service or reading secret files.',
          '用 hbx control serve 规划团队集群。确认是完整版。列出 OIDC、成员权限、TLS、PostgreSQL 单写、快照存储和私有 KEK 的准备步骤。不要启动服务或读取密钥文件。')
      }[start.dataset.role];
      return [
        t('Read the Hybridbox setup guide at', '请先阅读 Hybridbox 配置说明'),
        'https://github.com/SingularityX-Evolution/hybridbox/blob/main/README.md',
        task,
        t('If a required hbx command is unavailable, stop and tell me. Keep credentials private. Do not change resources or settings.',
          '如果缺少所需的 hbx 命令，请停下来告诉我。不要显示凭据，不要修改资源或配置。')
      ].join(' ');
    }

    function legacyCopy(value) {
      const input = document.createElement('textarea');
      input.readOnly = true;
      input.value = value;
      input.className = 'clipboard';
      input.setAttribute('aria-label', t('Text to copy', '待复制内容'));
      const focused = document.activeElement;
      document.body.append(input);
      try {
        input.focus({ preventScroll: true });
        input.select();
        return document.execCommand('copy');
      } catch { return false; }
      finally {
        input.remove();
        focused?.focus({ preventScroll: true });
      }
    }

    async function copy(event) {
      const version = ++copyVersion;
      copyTrigger = event.currentTarget;
      const isPrompt = copyTrigger.dataset.copy === 'prompt';
      const install = copyTrigger.dataset.copy === 'install';
      const status = install ? installStatus : commandStatus;
      const selector = install ? '.install-line code:not([hidden])' : '#commands pre:not([hidden])';
      const value = isPrompt ? prompt() : $(selector).textContent.trim();
      let ok = false;
      manual.hidden = true;
      commandStatus.textContent = installStatus.textContent = '';
      try {
        await navigator.clipboard.writeText(value);
        ok = true;
      } catch {
        if (version === copyVersion) ok = legacyCopy(value);
      }
      if (version !== copyVersion) return;
      if (ok) {
        status.textContent = install ? t('Install command copied.', '已复制安装命令。')
          : isPrompt ? t('Agent prompt copied.', '已复制提示词。') : t('hbx commands copied.', '已复制 hbx 命令。');
      } else {
        status.textContent = t('Clipboard unavailable. Copy the selected text below.', '无法访问剪贴板。请手动复制下方选中的文字。');
        manual.hidden = false;
        field.value = value;
        field.focus();
        field.select();
      }
    }
    all('[data-copy]').forEach(button => button.addEventListener('click', copy));
    $('#dismiss').addEventListener('click', () => {
      manual.hidden = true;
      commandStatus.textContent = installStatus.textContent = '';
      copyTrigger?.focus();
    });
    bindChoice('role', showCommands);
    bindChoice('platform', showCommands);
    for (const link of all('[data-start]')) {
      link.addEventListener('click', () => {
        const tab = $('[data-switch="role"] [data-value="' + link.dataset.start + '"]');
        tab.click();
      });
    }
    localize();
  }
  document.addEventListener('DOMContentLoaded', init, { once: true });
})();
