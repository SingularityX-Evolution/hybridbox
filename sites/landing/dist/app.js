'use strict';

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];

const nodes = {
  mac: { name: 'Apple 芯片 Mac', display: 'Mac Node', command: 'mac-node', description: '在自己的 Mac 上准备独立 Linux 环境，用于 Agent 开发与小规模实验。', requirement: 'Apple 芯片 Mac：预留任务需要的内存和磁盘，并在工作期间保持设备运行。', preparation: '确认 Mac 的系统版本与 ARM64 环境依赖；首轮验证原生 Linux VM、持久工作盘及常驻运行。' },
  linux: { name: '本地 Linux', display: 'lab-server', command: 'lab-server', description: '选择团队已有的 Linux 服务器，让研究任务使用可用 CPU 和已有数据。', requirement: '本地 Linux：选择团队可管理、支持虚拟机且能访问研究数据的服务器。', preparation: '确认 Linux 服务器具备可用 KVM，以及 CPU、内存和工作盘容量；实际验证 Firecracker 启动。' },
  cloud: { name: '已有云主机', display: 'cloud-node', command: 'cloud-node', description: '在已有云主机上使用同样的环境入口；此处选择不会购买或创建云资源。', requirement: '已有云主机：使用已开通、支持所需虚拟化能力的实例，并确认能访问团队数据。', preparation: '核对云规格是否支持所需 KVM；验证到控制服务与数据端点的网络路径。首版纳管已有云主机。' }
};

const scenarios = {
  research: {
    name: 'Coding · 编码与研究', kicker: '01 / CODING',
    title: ['打开终端与文件，', '接着上次的研究。'],
    description: '在 Web 控制台进入 Mac 上的 Linux VM，使用交互终端、只读文件浏览与挂载状态。代码放在持久工作盘，研究数据通过 JuiceFS 挂载。',
    points: ['交互终端支持光标、颜色与 Ctrl-C，文件浏览可查看产物', '工作盘 /workspace 保留项目文件，JuiceFS /data 接入数据', 'VS Code Server、JupyterLab 可自行安装，尚未集成到控制台'],
    goal: '选择一个编码或研究任务，验证交互终端、文件浏览、JuiceFS 挂载状态，以及 VM 停止与重启后的文件持久化。',
    startingPoint: '先选一个编码或研究任务，在控制台打开终端并接入需要的数据。目标是留下可复现的代码版本和实验记录，并确认停止与重启后可以继续工作。',
    boundary: 'Mac VM、持久工作盘与单机 JuiceFS/FUSE 已实测。VS Code Server、JupyterLab 需要自行安装；公司共享数据、Linux/KVM 与三节点互联仍待实测。',
    architecture: {
      title: 'Coding / 当前开发路径', status: 'Mac 已实测', statusKind: 'verified',
      layers: [
        { label: 'WEB CONSOLE', cells: [['交互终端', 'xterm.js · 真实 PTY'], ['文件与挂载', '只读浏览 · 挂载状态']], relation: '经过会话与连接授权' },
        { label: 'CONNECTION', cells: [['Node Agent', '节点执行与状态上报'], ['私有 SSH', 'guest 终端与文件访问']], relation: '连接所选节点上的实例' },
        { label: 'RUNTIME', cells: [['Mac · Lima/vz', 'Apple 原生虚拟化'], ['Linux guest', '编码 · 命令执行']], relation: '代码与数据分别持久化' },
        { label: 'STORAGE', kind: 'storage', cells: [['/workspace', '持久工作盘 · 项目文件'], ['/data · JuiceFS', 'guest FUSE · 单机已实测']] }
      ],
      boundaryTitle: '可选开发工具',
      boundary: 'VS Code Server、JupyterLab 可在 VM 内自行安装，需使用受控镜像或获准通道；当前控制台提供终端、只读文件浏览与挂载状态。',
      caption: '当前 Mac 路径已完成真实验证；单机 JuiceFS 不代表公司共享存储与跨节点吞吐已验收。'
    }
  },
  team: {
    name: 'Computer Use · 桌面操作', kicker: '02 / COMPUTER USE',
    title: ['下一步，给 Agent', '一台可接手的桌面。'],
    description: '计划在现有 VM 能力之上增加桌面与浏览器操作，让人员通过 noVNC 接手。桌面接入、登录态保护和外部审计仍需实现与验收。',
    points: ['计划增加 noVNC 桌面入口与人工接管', '浏览器 profile 与 cookies 需要受保护的持久存储', '桌面操作审计需要在 VM 之外留存'],
    goal: '后续选择一项浏览器或桌面任务，验证桌面授权与人工接管、profile 与 cookies 的保护，以及 VM 回收后的外部审计记录。',
    startingPoint: '这一场景属于后续规划。先明确需要操作的桌面任务，以及人工接管、登录态保留和操作追溯的要求，再实现独立的桌面接入路径。',
    boundary: 'Computer Use 尚未实现，当前终端能力不等于桌面接入。浏览器 profile、cookies 保护与外部桌面操作审计都是交付要求。',
    architecture: {
      title: 'Computer Use / 后续桌面路径', status: '后续规划', statusKind: 'planned',
      layers: [
        { label: 'PLANNED ACCESS', cells: [['noVNC', '计划：浏览器内桌面'], ['人工接管', '计划：桌面会话授权']], relation: '新增受控桌面访问路径' },
        { label: 'PLANNED RUNTIME', cells: [['Desktop VM', '计划：Linux 桌面'], ['Browser', '计划：Agent 操作浏览器']], relation: '登录态保护与审计是交付要求' },
        { label: 'REQUIRED STORAGE', kind: 'storage', cells: [['Browser profile', '要求：保护 cookies'], ['Workspace', '要求：保存任务产物'], ['Audit logs', '要求：外部留存 · 独立于 VM']] }
      ],
      boundaryTitle: '交付边界',
      boundary: 'noVNC、桌面运行环境、受保护的 profile 与外部桌面操作审计均未完成。不能把当前 SSH 终端作为桌面能力验收。',
      caption: '这是后续实现方案，当前控制台尚不提供 Computer Use 或远程桌面。'
    }
  },
  agent: {
    name: 'General Agent · 通用任务', kicker: '03 / GENERAL AGENT',
    title: ['把 Agent 和项目，', '放进持久的工作环境。'],
    description: '通过受控镜像或获准网络通道安装 Codex、Hermes 或自定义 Harness。项目文件与本地记忆保存在工作盘，研究数据使用 JuiceFS；外部 API 需要另配获准通道与凭证。',
    points: ['Codex、Hermes 由用户安装与配置，复用现有 VM', '项目文件与本地记忆放在 /workspace，数据挂载到 /data', '跨机器记忆、自动凭证注入与任务编排尚未提供'],
    goal: '选择一项通用 Agent 任务，自行安装 Harness，验证项目文件与本地记忆在重启后可用，以及数据和已授权服务的访问。',
    startingPoint: '先在已有 VM 中安装需要的 Agent，把项目与本地记忆保存在工作盘。目标是让任务可以继续执行，同时明确外部 API 和凭证由谁配置。',
    boundary: '软件安装与外部 API 访问需要受控镜像或获准网络通道，当前没有通用出口代理。平台未提供跨机器记忆同步、Vault 与 API Key 自动注入、固定公网出口或 Agent 任务编排。',
    architecture: {
      title: 'General Agent / 自行安装工具', status: '复用当前 VM', statusKind: 'available',
      layers: [
        { label: 'USER INSTALLED', cells: [['Codex / Hermes', '用户安装与配置'], ['Custom Harness', '用户管理任务与工具']], relation: '工具运行在已有 VM 内' },
        { label: 'RUNTIME', cells: [['Linux VM', '当前 Mac 路径已实测'], ['Agent process', '通过交互终端启动']], relation: '本地记忆按普通文件持久化' },
        { label: 'STORAGE', kind: 'storage', cells: [['/workspace', '项目文件 · 本地记忆'], ['/data · JuiceFS', '研究数据 · 挂载访问']], relation: '仅开放已授权的服务连接' },
        { label: 'CONNECTION', kind: 'network', cells: [['tailcat', '已登记服务 · 连接授权'], ['External API', '另配获准网络与凭证']] }
      ],
      boundaryTitle: '平台能力边界',
      boundary: '外部 API 需获准网络通道，当前无通用出口代理。尚未提供跨机器记忆同步、Vault / API Key 自动注入、固定公网出口与 Agent 任务编排。',
      caption: '这里展示用户工具与现有 VM 的组合方式；不代表平台已集成 Codex、Hermes 或分布式记忆服务。'
    }
  }
};

let currentStep = -1;
let currentScenario = null;
let workflowAnimation;
let scenarioAnimation;
const motionPreference = matchMedia('(prefers-reduced-motion: reduce)');
let toastTimer;
const stepNames = ['SSO 登录', '创建 Mac VM', '交互终端', '文件浏览', 'JuiceFS 持久化'];
const stepSummaries = [
  ['从企业账号进入工作空间', '在独立登录页使用企业 SSO。登录后进入实例列表，再选择自己的 Mac 节点。'],
  ['创建自己的 Mac VM', '选择在线 Mac 节点，创建 my-sandbox：2 vCPU、2 GiB 内存、1 GiB 工作盘。等待实际状态变为就绪；新建实例不会自动挂载 JuiceFS。'],
  ['在真实终端写入一个文件', '打开 my-sandbox 的终端，在 /workspace 写入 hello.txt。这里可复制示例命令，实际执行请进入控制台。'],
  ['在文件页查看刚才的结果', '进入 my-sandbox 的文件页，打开 /workspace/hello.txt 预览内容。文件浏览为只读，修改文件请使用终端。'],
  ['在已配置的实例验证数据持久化', '切换到预先配置 JuiceFS 的 data-demo，在 /data/demo 写入测试文件。正常停止、启动后，核对挂载状态并读取同一路径。']
];
const workspaceCommand = "printf 'Hello Hybridbox\\n' > /workspace/hello.txt\ncat /workspace/hello.txt";
const stepTabs = $$('button[data-step]');

function toast(message) {
  $('#toast').textContent = message;
  $('#toast').classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => $('#toast').classList.remove('visible'), 2600);
}

async function copyText(value) {
  if (navigator.clipboard && window.isSecureContext) {
    try { await navigator.clipboard.writeText(value); return true; } catch { /* Use the selected-field fallback below. */ }
  }
  const field = document.createElement('textarea');
  field.value = value;
  field.setAttribute('readonly', '');
  field.style.cssText = 'position:fixed;opacity:0;left:0;top:0;';
  const parent = $('dialog[open]') || document.body;
  const focused = document.activeElement;
  parent.append(field);
  field.select();
  let copied = false;
  try { copied = document.execCommand('copy'); } catch { copied = false; }
  field.remove();
  if (focused instanceof HTMLElement) focused.focus({ preventScroll: true });
  return copied;
}

function downloadText(filename, contents, type = 'text/plain;charset=utf-8') {
  const url = URL.createObjectURL(new Blob(['\uFEFF', contents], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function animateTransition(element, previous) {
  previous?.cancel();
  if (motionPreference.matches || typeof element.animate !== 'function') return undefined;
  return element.animate(
    [{ opacity: 0.65, transform: 'translateY(6px)' }, { opacity: 1, transform: 'translateY(0)' }],
    { duration: 220, easing: 'cubic-bezier(0.22, 1, 0.36, 1)' }
  );
}
motionPreference.addEventListener('change', () => {
  if (motionPreference.matches) {
    workflowAnimation?.cancel();
    scenarioAnimation?.cancel();
  }
});

function setStep(index) {
  const nextStep = Math.max(0, Math.min(stepTabs.length - 1, index));
  if (nextStep === currentStep) return;
  const animate = currentStep !== -1;
  currentStep = nextStep;
  stepTabs.forEach((button, step) => {
    const active = step === currentStep;
    button.setAttribute('aria-selected', String(active));
    button.tabIndex = active ? 0 : -1;
    button.classList.toggle('active', active);
    button.classList.toggle('visited', step < currentStep);
    $(`#demo-stage-${step}`).hidden = !active;
  });
  $('#demo-progress').textContent = `${String(currentStep + 1).padStart(2, '0')} / ${String(stepTabs.length).padStart(2, '0')}`;
  $('#demo-prev').disabled = currentStep === 0;
  $('#demo-next').disabled = currentStep === stepTabs.length - 1;
  $('#demo-next').textContent = currentStep === stepTabs.length - 1 ? '已到流程末尾' : `下一步：${stepNames[currentStep + 1]} →`;
  $('#demo-summary-title').textContent = stepSummaries[currentStep][0];
  $('#demo-summary-copy').textContent = stepSummaries[currentStep][1];
  $('#demo-announcement').textContent = `操作导览，第 ${currentStep + 1} 步，共 ${stepTabs.length} 步：${stepNames[currentStep]}。导览步骤不执行资源操作；登录链接前往真实登录页。`;
  if (animate) workflowAnimation = animateTransition($(`#demo-stage-${currentStep}`), workflowAnimation);
}

function tabKeyIndex(event, index, count) {
  if (event.key === 'ArrowRight') return (index + 1) % count;
  if (event.key === 'ArrowLeft') return (index + count - 1) % count;
  if (event.key === 'Home') return 0;
  if (event.key === 'End') return count - 1;
  return undefined;
}

stepTabs.forEach((button, index) => {
  button.addEventListener('click', () => setStep(index));
  button.addEventListener('keydown', (event) => {
    const next = tabKeyIndex(event, index, stepTabs.length);
    if (next === undefined) return;
    event.preventDefault();
    setStep(next);
    stepTabs[next].focus();
  });
});
$('#demo-prev').addEventListener('click', () => setStep(currentStep - 1));
$('#demo-next').addEventListener('click', () => setStep(currentStep + 1));
function setFilePreview(open) {
  $('#demo-file-preview').hidden = !open;
  $('#demo-file-open').setAttribute('aria-expanded', String(open));
}
$('#demo-reset').addEventListener('click', () => { setFilePreview(false); setStep(0); });
$$('button[data-demo-step]').forEach((button) => button.addEventListener('click', () => setStep(Number(button.dataset.demoStep))));
$('#demo-file-open').addEventListener('click', () => { setFilePreview(true); $('#demo-file-close').focus(); });
$('#demo-file-close').addEventListener('click', () => { setFilePreview(false); $('#demo-file-open').focus(); });
$('#copy-command').addEventListener('click', async () => {
  const ok = await copyText(workspaceCommand);
  toast(ok ? '示例命令已复制 · 请在控制台终端执行' : '未能复制，请手动选择示例命令');
});
setFilePreview(false);
setStep(0);

function renderArchitecture(architecture) {
  const diagram = $('#scenario-architecture');
  const content = document.createDocumentFragment();
  const heading = document.createElement('div');
  heading.className = 'architecture-heading';
  const title = document.createElement('h4');
  title.className = 'architecture-title';
  title.textContent = architecture.title;
  const status = document.createElement('small');
  status.className = 'architecture-status';
  status.textContent = architecture.status;
  diagram.dataset.status = architecture.statusKind;
  heading.append(title, status);
  content.append(heading);
  architecture.layers.forEach((layer, index) => {
    const row = document.createElement('div');
    row.className = `architecture-layer${layer.kind ? ` architecture-layer--${layer.kind}` : ''}`;
    const label = document.createElement('div');
    label.className = 'architecture-layer-label';
    label.textContent = layer.label;
    const grid = document.createElement('div');
    grid.className = 'architecture-grid';
    layer.cells.forEach(([name, purpose]) => {
      const cell = document.createElement('div');
      cell.className = 'architecture-cell';
      const cellTitle = document.createElement('strong');
      cellTitle.textContent = name;
      const cellPurpose = document.createElement('small');
      cellPurpose.textContent = purpose;
      cell.append(cellTitle, cellPurpose);
      grid.append(cell);
    });
    row.append(label, grid);
    content.append(row);
    if (index < architecture.layers.length - 1) {
      const arrow = document.createElement('div');
      arrow.className = 'architecture-arrow';
      const symbol = document.createElement('small');
      symbol.textContent = '↓';
      symbol.setAttribute('aria-hidden', 'true');
      const relation = document.createElement('span');
      relation.textContent = layer.relation;
      arrow.append(symbol, relation);
      content.append(arrow);
    }
  });
  const boundary = document.createElement('div');
  boundary.className = 'architecture-vault';
  const boundaryTitle = document.createElement('strong');
  boundaryTitle.textContent = architecture.boundaryTitle;
  const boundaryDescription = document.createElement('p');
  boundaryDescription.textContent = architecture.boundary;
  boundary.append(boundaryTitle, boundaryDescription);
  const caption = document.createElement('figcaption');
  caption.className = 'architecture-caption';
  caption.textContent = architecture.caption;
  content.append(boundary, caption);
  diagram.replaceChildren(content);
}

function setScenario(key) {
  $('#use-case').value = key;
  if (key === currentScenario) return;
  const animate = currentScenario !== null;
  currentScenario = key;
  const scenario = scenarios[key];
  $$('[data-scenario]').forEach((button) => {
    const active = button.dataset.scenario === key;
    button.setAttribute('aria-selected', String(active));
    button.tabIndex = active ? 0 : -1;
  });
  $('#scenario-panel').setAttribute('aria-labelledby', `tab-${key}`);
  $('#scenario-kicker').textContent = scenario.kicker;
  $('#scenario-headline').replaceChildren(document.createTextNode(scenario.title[0]), document.createElement('br'), document.createTextNode(scenario.title[1]));
  $('#scenario-description').textContent = scenario.description;
  $('#scenario-points').replaceChildren(...scenario.points.map((point) => { const li = document.createElement('li'); li.textContent = point; return li; }));
  renderArchitecture(scenario.architecture);
  if (animate) scenarioAnimation = animateTransition($('#scenario-panel'), scenarioAnimation);
}

const tabs = $$('[data-scenario]');
tabs.forEach((button, index) => {
  button.addEventListener('click', () => setScenario(button.dataset.scenario));
  button.addEventListener('keydown', (event) => {
    const next = tabKeyIndex(event, index, tabs.length);
    if (next === undefined) return;
    event.preventDefault();
    setScenario(tabs[next].dataset.scenario);
    tabs[next].focus();
  });
});
$$('#use-case option').forEach((option) => { option.textContent = scenarios[option.value].name; });
setScenario('research');

const menu = $('.menu-button');
function closeMenu() { menu.setAttribute('aria-expanded', 'false'); menu.setAttribute('aria-label', '展开导航'); $('#navigation').classList.remove('open'); }
menu.addEventListener('click', () => {
  const open = menu.getAttribute('aria-expanded') !== 'true';
  menu.setAttribute('aria-expanded', String(open));
  menu.setAttribute('aria-label', open ? '收起导航' : '展开导航');
  $('#navigation').classList.toggle('open', open);
});
$$('#navigation a').forEach((link) => link.addEventListener('click', closeMenu));
document.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeMenu(); });

let priorOverflow = '';
function openDialog(dialog) {
  if (dialog.open) return;
  priorOverflow = document.body.style.overflow;
  dialog.showModal();
  document.body.style.overflow = 'hidden';
}
for (const dialog of [$('#checklist-dialog'), $('#report-dialog')]) {
  dialog.addEventListener('close', () => { document.body.style.overflow = priorOverflow; });
  dialog.addEventListener('click', (event) => {
    if (event.target !== dialog) return;
    const bounds = dialog.getBoundingClientRect();
    if (event.clientX < bounds.left || event.clientX > bounds.right || event.clientY < bounds.top || event.clientY > bounds.bottom) dialog.close();
  });
}
$('#open-report').addEventListener('click', () => openDialog($('#report-dialog')));
$('#close-report').addEventListener('click', () => $('#report-dialog').close());
$('#download-report').addEventListener('click', () => {
  const report = [
    '# Hybridbox · 实操持久化检查清单', '',
    '> 首页只提供操作导览，未创建资源、执行命令或挂载数据。本清单不是验收报告；请在真实控制台记录自己的操作结果。', '',
    '## 1. 企业 SSO 与创建 VM', '',
    '- 从首页进入独立登录页，完成企业 SSO 登录。',
    '- 在实例列表选择在线 Mac 节点，创建 my-sandbox：2 vCPU、2 GiB 内存、1 GiB 工作盘。',
    '- 等待实例实际状态为就绪；失败时查看错误，不把提交成功当作创建成功。',
    '- 新建实例不会自动挂载 JuiceFS。/workspace 是持久工作盘，不能把它当作 /data/demo 的 JuiceFS 挂载。', '',
    '## 2. 终端与文件浏览', '',
    '- 在 my-sandbox 详情打开终端，执行：', '',
    '```sh', workspaceCommand, '```', '',
    '- 在文件页进入 /workspace，打开 hello.txt，核对内容为 Hello Hybridbox。',
    '- 文件浏览为只读；编辑仍使用终端。',
    '- 正常停止、启动 my-sandbox 后，再读取 /workspace/hello.txt，核对工作盘文件。', '',
    '## 3. JuiceFS 持久化验证', '',
    '- 切换到已经配置 JuiceFS 的 data-demo；不要在新建 my-sandbox 上假定 /data/demo 已挂载。',
    '- 先在挂载状态页确认 /data/demo 的实际状态为已挂载，再在终端确认 findmnt -T /data/demo 的文件系统为 fuse.juicefs。',
    '- 在 /data/demo 创建一个独立的测试文件，不覆盖已有文件：', '',
    '```sh', '(', '  set -eu',
    '  test "$(findmnt -n -o FSTYPE -T /data/demo)" = fuse.juicefs',
    '  file="$(mktemp -p /data/demo)"',
    "  printf 'hybrid-persistence-check\\n' > \"$file\"",
    "  printf '保存此路径：%s\\n' \"$file\"",
    '  cat "$file"', ')', '```', '',
    '- 保存输出的完整路径；正常停止、启动 data-demo，重新进入终端。',
    '- 再次核对 /data/demo 的真实挂载状态，并确认 findmnt -n -o FSTYPE -T /data/demo 返回 fuse.juicefs，然后用 cat 读取刚才保存的同一路径，确认内容仍为 hybrid-persistence-check。不要新建文件冒充原文件。',
    '- 强制停止不能保证最后一次写入完整，不能替代正常停止与恢复验证。',
    '- 当前演示使用单机 JuiceFS；共享存储、公司数据与跨节点持久化仍需独立验收。', '',
    '## 记录实际结果', '',
    '- 实例名称、节点、创建与就绪状态', '- 工作盘文件路径及停止/启动前后的内容',
    '- JuiceFS 挂载状态、完整测试文件路径及恢复后的内容', '- 实际错误与未完成项'
  ].join('\n');
  downloadText('hybrid-persistence-checklist.md', report, 'text/markdown;charset=utf-8');
});

let checklistText = '';
$('#readiness-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const selected = $$('input[name="nodes"]:checked').map((input) => input.value);
  $('#nodes-error').hidden = selected.length > 0;
  if (!selected.length) { $('input[name="nodes"]').focus(); return; }
  const scenario = scenarios[$('#use-case').value];
  const sections = [
    { title: '适合从这里开始', items: [scenario.startingPoint] },
    { title: '节点的基本条件', items: selected.map((key) => nodes[key].requirement) },
    { title: '用一项真实工作验证', technical: true, items: [scenario.goal] },
    { title: '设备与数据接入', technical: true, items: [...selected.map((key) => nodes[key].preparation), '使用数据挂载时，验证 guest 的 FUSE 支持，以及 JuiceFS 元数据和对象存储的可达性与权限。'] },
    { title: '首轮验证范围', technical: true, items: ['检查环境的实际运行节点、工作盘持久化、跨网访问、服务权限撤销和断线后的状态恢复。', scenario.boundary, '企业 Web 控制台已开放 Mac 环境体验。Linux/KVM、公司共享数据及跨地域节点仍需实际验证；该清单不代表兼容性验收。'] }
  ];
  const summary = `已有节点：${selected.map((key) => nodes[key].name).join('、')} · 主要场景：${scenario.name}`;
  const summaryElement = document.createElement('p');
  summaryElement.className = 'checklist-summary';
  summaryElement.textContent = summary;
  const content = document.createDocumentFragment();
  content.append(summaryElement);
  const technical = document.createElement('details');
  technical.className = 'technical-checks';
  const technicalSummary = document.createElement('summary');
  technicalSummary.textContent = '展开技术验证清单';
  technical.append(technicalSummary);
  sections.forEach((section) => {
    const heading = document.createElement('h3'); heading.textContent = section.title;
    const list = document.createElement('ul');
    section.items.forEach((item) => { const li = document.createElement('li'); li.textContent = item; list.append(li); });
    (section.technical ? technical : content).append(heading, list);
  });
  content.append(technical);
  $('#checklist-content').replaceChildren(content);
  checklistText = ['Hybridbox · 团队接入评估清单', summary, '', ...sections.flatMap((section) => [section.title, ...section.items.map((item) => `- ${item}`), '']), '本清单仅在浏览器生成，未提交任何设备或个人信息。'].join('\n');
  openDialog($('#checklist-dialog'));
});
$$('input[name="nodes"]').forEach((input) => input.addEventListener('change', () => { if ($$('input[name="nodes"]:checked').length) $('#nodes-error').hidden = true; }));
$('#close-dialog').addEventListener('click', () => $('#checklist-dialog').close());
$('#download-checklist').addEventListener('click', () => downloadText('hybridbox-readiness.txt', checklistText));
$('#copy-checklist').addEventListener('click', async () => {
  const button = $('#copy-checklist');
  const copied = await copyText(checklistText);
  button.textContent = copied ? '已复制' : '请使用下载清单';
  setTimeout(() => { button.textContent = '复制文字'; }, 2200);
});
