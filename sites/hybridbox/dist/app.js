'use strict';

const $ = (selector) => document.querySelector(selector);
const $$ = (selector) => [...document.querySelectorAll(selector)];
const t = (source) => window.HybridI18n.t(source);
const format = (source, values) => t(source).replace(/\{(\w+)\}/g, (_, key) => values[key]);

const nodes = {
  mac: { name: 'Apple 芯片 Mac', display: 'Mac Node', command: 'mac-node', description: '在自己的 Mac 上准备独立 Linux 环境，用于 Agent 开发与小规模实验。', requirement: 'Apple 芯片 Mac：预留任务需要的内存和磁盘，并在工作期间保持设备运行。', preparation: '确认 Mac 的系统版本与 ARM64 环境依赖；首轮验证原生 Linux VM、持久工作盘及常驻运行。' },
  linux: { name: '本地 Linux', display: 'lab-server', command: 'lab-server', description: '选择团队已有的 Linux 服务器，让研究任务使用可用 CPU 和已有数据。', requirement: '本地 Linux：选择团队可管理、支持虚拟机且能访问研究数据的服务器。', preparation: '确认 Linux 服务器具备可用 KVM，以及 CPU、内存和工作盘容量；实际验证 Firecracker 启动。' },
  cloud: { name: '已有云主机', display: 'cloud-node', command: 'cloud-node', description: '在已有云主机上使用同样的环境入口；此处选择不会购买或创建云资源。', requirement: '已有云主机：使用已开通、支持所需虚拟化能力的实例，并确认能访问团队数据。', preparation: '核对云规格是否支持所需 KVM；验证到控制服务与数据端点的网络路径。首版纳管已有云主机。' }
};

const scenarios = {
  research: {
    name: 'Coding · 编码与研究', kicker: '01 / CODING',
    title: ['工具留在 Sandbox，', '数据按需接进来。'],
    description: 'VS Code Server、JupyterLab 或终端 ADE 运行在 Sandbox 内。研究进程读写自己的 Workspace，经 FUSE 存储 访问共享数据；Git 与 LLM 请求按策略走统一网关。',
    points: ['VS Code Server、JupyterLab 与终端 ADE 作为应用示例', 'Workspace 管理临时草稿与 Git 版本，Data 接入 FUSE 存储', '依赖环境可选持久化，外部凭证通过受限服务访问'],
    goal: '选择一个编码或研究任务，验证编辑入口、Git 版本、FUSE 存储 数据访问，以及临时工作区与可选持久环境的生命周期。',
    startingPoint: '先选一个编码或研究任务，配置工具并接入需要的数据。目标是留下可复现的代码版本和实验记录，同时明确哪些临时文件可以回收。',
    boundary: '应用名称为目标架构示例，尚未完成集成验收。本例使用临时工作区，下方研究工作流展示持久工作盘，可按任务选择。临时文件需要及时提交或导出；依赖持久化与 FUSE 存储 吞吐应分别验证。',
  },
  team: {
    name: 'Computer Use · 桌面操作', kicker: '02 / COMPUTER USE',
    title: ['Agent 操作自己的电脑，', '你随时接手。'],
    description: 'VNC、浏览器或 SSH 连接到 Sandbox 中的桌面。浏览器请求经过统一出口，登录态进入受保护的持久存储；审计记录独立保存在 VM 之外。',
    points: ['VNC、Browser、SSH 提供不同访问入口', '浏览器 profile 与 cookies 单独保护并按需保留', '审计日志外部留存，独立于 VM 的销毁与回收'],
    goal: '选择一项浏览器或桌面任务，验证访问授权、人工接管、浏览器 profile 与 cookies 的持久保护，以及 VM 回收后的外部审计记录。',
    startingPoint: '先选一个需要浏览器或桌面操作的任务。目标是让 Agent 执行、人员接手和操作追溯都有明确入口，并保留受保护的必要登录态。',
    boundary: '桌面接入、登录态保护与外部审计属于目标能力，尚需逐项验证。浏览器 cookies 具有账号访问能力，不能按普通临时文件共享。',
  },
  agent: {
    name: 'General Agent · 通用任务', kicker: '03 / GENERAL AGENT',
    title: ['让 Agent 带着上下文，', '连接需要的能力。'],
    description: 'Harness 在独立 Sandbox 运行，通过挂载读取 Memory、Knowledge 与 Skills。LLM 调用走凭证代理与出口网关，Agent 协作则走项目内服务网络。',
    points: ['Harness 复用持久的 Memory、Knowledge 与 Skills', 'API 配置保留 endpoint 与引用，密钥由外部服务管理', '固定公网出口与授权服务互联分别控制'],
    goal: '选择一项通用 Agent 任务，验证 Memory、Knowledge、Skills 的读写边界、API 引用解析、出口网关策略及获授权服务连接。',
    startingPoint: '先选一个需要长期上下文和外部工具的 Agent 任务。目标是保留可复用的记忆、知识与技能，并清楚控制它能访问的 API 和服务。',
    boundary: '固定公网 IP 由受控出口网关提供，不能由点对点连接本身保证。API 引用不含明文密钥；实际下发给进程的短期令牌并非对进程不可见。',
  }
};

let focusedFlow = 'all';
let selectedNode = 'linux';
let currentStep = -1;
let currentScenario = null;
let workflowAnimation;
let scenarioAnimation;
const motionPreference = matchMedia('(prefers-reduced-motion: reduce)');
let toastTimer;
let toastMessage = '';
const stepNames = ['选择计算节点', '准备环境与数据', '查看运行步骤', '打开实验产物'];
const stepTabs = $$('button[data-step]');

function toast(message) {
  toastMessage = message;
  $('#toast').textContent = t(message);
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

function setNode(key) {
  selectedNode = key;
  const node = nodes[key];
  $$('button[data-node]').forEach((button) => {
    const active = button.dataset.node === key;
    button.setAttribute('aria-pressed', String(active));
    button.classList.toggle('selected', active);
  });
  $$('[data-selected-node]').forEach((element) => { element.textContent = node.display; });
  $('#command-node').textContent = node.command;
  $('#node-description').textContent = t(node.description);
  $('#report-node').textContent = node.display;
  $('#workflow-demo').dataset.node = key;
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
  $('#demo-progress').textContent = `${String(currentStep + 1).padStart(2, '0')} / 04`;
  $('#demo-prev').disabled = currentStep === 0;
  $('#demo-next').disabled = currentStep === stepTabs.length - 1;
  renderStepCopy();
  if (animate) workflowAnimation = animateTransition($(`#demo-stage-${currentStep}`), workflowAnimation);
}

function renderStepCopy() {
  $('#demo-next').textContent = currentStep === stepTabs.length - 1
    ? t('已到流程末尾')
    : format('下一步：{step} →', { step: t(stepNames[currentStep + 1]) });
  $('#demo-announcement').textContent = format('流程示意，第 {step} 步，共 4 步：{name}。不会创建资源或运行分析。', {
    step: currentStep + 1,
    name: t(stepNames[currentStep])
  });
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
$('#demo-reset').addEventListener('click', () => { setNode('linux'); setStep(0); });
$$('button[data-node]').forEach((button) => button.addEventListener('click', () => setNode(button.dataset.node)));
$('#copy-command').addEventListener('click', async () => {
  const ok = await copyText(`hbx create research --node ${nodes[selectedNode].command}`);
  toast(ok ? '示意命令已复制 · CLI 尚未发布' : '未能复制，请手动选择命令');
});
setNode('linux');
setStep(0);

const flowReadings = {
  research: {
    all: '应用运行在隔离 VM 里；数据访问与 API 请求分别连接存储和网关，Vault 留在 Sandbox 之外。',
    data: '研究进程 → Workspace / FUSE 存储 客户端 → 分布式存储。临时草稿留在工作区，版本交给 Git；样本与产物按项目权限读写。',
    credentials: '平台校验工作负载身份 → Vault 提供限定权限 → 代理代用上游密钥，或向 FUSE 存储 客户端发放受限凭证。发给进程的凭证仍可被进程读取。',
    network: 'Git / LLM 请求 → 凭证代理与出口网关 → 指定公网 IP → 外部服务；Agent 间调用通过 tailcat 连接同项目获授权的 Sandbox。'
  },
  team: {
    all: '人或 Agent 连接 Sandbox 中的桌面；浏览器联网、登录态保存和外部审计各有独立路径。',
    data: '浏览器 → 受保护的 profile / cookies 持久存储；工作产物按策略保存，审计记录送往 VM 外的日志存储。',
    credentials: 'Vault 向外部代理提供上游凭证；桌面只取得所需授权。浏览器 cookies 本身也是敏感登录凭证，单独隔离保存。',
    network: '浏览器 / 桌面请求 → 受控出口 → 指定公网 IP → 目标网站；VNC / SSH 服务通过项目网络授权访问。'
  },
  agent: {
    all: 'Harness 在 Sandbox 执行，持久资产通过挂载使用，LLM 与其他 Agent 分别通过公网出口和内部服务网络访问。',
    data: 'Harness → FUSE 存储 挂载 → Memory / Knowledge / Skills。Snapshot 保存兼容环境的磁盘状态，分布式存储保留跨环境使用的资产。',
    credentials: 'Harness 携带工作负载身份请求代理 → 代理按策略从 Vault 使用 LLM 密钥。配置只需保留 endpoint 和凭证引用；工具需要的本地令牌按范围下发。',
    network: 'LLM 请求 → API 代理 / 出口网关 → 固定公网 IP；Agent A → tailcat 服务网络 → Agent B，应用层可再适配 A2A / ANP。'
  }
};
function updateFlowFocus() {
  $('#scenario-architecture').dataset.focus = focusedFlow;
  const map = $('#scenario-architecture .relationship-map');
  if (map) map.dataset.focus = focusedFlow;
  $$('[data-flow-filter]').forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.flowFilter === focusedFlow)));
  $('#flow-reading-label').textContent = t({ all: '完整路径', data: '数据如何访问', credentials: '凭证如何使用', network: '请求如何联网' }[focusedFlow]);
  $('#flow-description').textContent = t(flowReadings[currentScenario || 'research'][focusedFlow]);
}
function renderArchitecture() {
  $('#scenario-panel').dataset.view = 'relations';
  $('#scenario-architecture').classList.add('is-relationship');
  $('#scenario-architecture').innerHTML = window.HybridRelationships.render(currentScenario || 'research');
  updateFlowFocus();
}
$$('[data-flow-filter]').forEach((button) => button.addEventListener('click', () => {
  focusedFlow = button.dataset.flowFilter;
  updateFlowFocus();
}));

function setScenario(key) {
  $('#use-case').value = key;
  if (key === currentScenario) return;
  const animate = currentScenario !== null;
  currentScenario = key;
  $$('[data-scenario]').forEach((button) => {
    const active = button.dataset.scenario === key;
    button.setAttribute('aria-selected', String(active));
    button.tabIndex = active ? 0 : -1;
  });
  $('#scenario-panel').setAttribute('aria-labelledby', `tab-${key}`);
  renderScenarioCopy();
  if (animate) scenarioAnimation = animateTransition($('#scenario-panel'), scenarioAnimation);
}

function renderScenarioCopy() {
  const scenario = scenarios[currentScenario];
  $('#scenario-kicker').textContent = scenario.kicker;
  $('#scenario-headline').replaceChildren(document.createTextNode(t(scenario.title[0])), document.createElement('br'), document.createTextNode(t(scenario.title[1])));
  $('#scenario-description').textContent = t(scenario.description);
  $('#scenario-points').replaceChildren(...scenario.points.map((point) => { const li = document.createElement('li'); li.textContent = t(point); return li; }));
  renderArchitecture();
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
function renderScenarioOptions() {
  $$('#use-case option').forEach((option) => { option.textContent = t(scenarios[option.value].name); });
}
renderScenarioOptions();
setScenario('research');

const menu = $('.menu-button');
function closeMenu() { menu.setAttribute('aria-expanded', 'false'); menu.setAttribute('aria-label', t('展开导航')); $('#navigation').classList.remove('open'); }
menu.addEventListener('click', () => {
  const open = menu.getAttribute('aria-expanded') !== 'true';
  menu.setAttribute('aria-expanded', String(open));
  menu.setAttribute('aria-label', t(open ? '收起导航' : '展开导航'));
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
    '# hybridbox · 研究工作流示例', '',
    '> 本报告由浏览器生成，仅用于产品流程演示。未创建 Sandbox，未挂载数据，未运行分析；不含真实结果或性能结果。', '',
    '## 工作环境', '',
    format('- 选定节点：{node}', { node: nodes[selectedNode].display }), '- 环境配方：research',
    '- 数据接入：FUSE 存储', '- 数据路径：/sample-data', '- 挂载方式：read-only（示例设置）',
    '- 任务入口：tasks/analyze.py', '- 产物路径：reports/run-summary.md', '',
    '## 实际验证时应记录', '',
    '- 代码版本、环境版本与数据范围', '- 实际节点、执行状态与退出码',
    '- 任务日志、报告与结果校验', '',
    '项目目前处于 MVP 设计阶段，以上为拟议工作流程。'
  ].map(t).join('\n');
  downloadText('hybridbox-research-example.md', report, 'text/markdown;charset=utf-8');
});

let checklistText = '';
let checklistSelection;
let copyChecklistMessage = '复制文字';
function renderChecklist() {
  const { selected, scenarioKey } = checklistSelection;
  const scenario = scenarios[scenarioKey];
  const technicalWasOpen = Boolean($('#checklist-content .technical-checks')?.open);
  const technicalHadFocus = document.activeElement === $('#checklist-content .technical-checks > summary');
  const sections = [
    { title: '适合从这里开始', items: [scenario.startingPoint] },
    { title: '节点的基本条件', items: selected.map((key) => nodes[key].requirement) },
    { title: '用一项真实工作验证', technical: true, items: [scenario.goal] },
    { title: '设备与数据接入', technical: true, items: [...selected.map((key) => nodes[key].preparation), '使用数据挂载时，验证 guest 的 FUSE 支持，以及 FUSE 存储 元数据和对象存储的可达性与权限。'] },
    { title: '首轮验证范围', technical: true, items: ['检查环境的实际运行节点、工作盘持久化、跨网访问、服务权限撤销和断线后的状态恢复。', scenario.boundary, '项目目前处于 MVP 设计阶段，尚未发布 CLI 或提供在线试用。该清单用于团队评估。'] }
  ];
  const summary = format('已有节点：{nodes} · 主要场景：{scenario}', {
    nodes: selected.map((key) => t(nodes[key].name)).join(window.HybridI18n.language === 'en' ? ', ' : '、'),
    scenario: t(scenario.name)
  });
  const summaryElement = document.createElement('p');
  summaryElement.className = 'checklist-summary';
  summaryElement.textContent = summary;
  const content = document.createDocumentFragment();
  content.append(summaryElement);
  const technical = document.createElement('details');
  technical.className = 'technical-checks';
  technical.open = technicalWasOpen;
  const technicalSummary = document.createElement('summary');
  technicalSummary.textContent = t('展开技术验证清单');
  technical.append(technicalSummary);
  sections.forEach((section) => {
    const heading = document.createElement('h3'); heading.textContent = t(section.title);
    const list = document.createElement('ul');
    section.items.forEach((item) => { const li = document.createElement('li'); li.textContent = t(item); list.append(li); });
    (section.technical ? technical : content).append(heading, list);
  });
  content.append(technical);
  $('#checklist-content').replaceChildren(content);
  if (technicalHadFocus) technicalSummary.focus({ preventScroll: true });
  checklistText = [t('hybridbox · 团队接入评估清单'), summary, '', ...sections.flatMap((section) => [t(section.title), ...section.items.map((item) => `- ${t(item)}`), '']), t('本清单仅在浏览器生成，未提交任何设备或个人信息。')].join('\n');
}
$('#readiness-form').addEventListener('submit', (event) => {
  event.preventDefault();
  const selected = $$('input[name="nodes"]:checked').map((input) => input.value);
  $('#nodes-error').hidden = selected.length > 0;
  if (!selected.length) { $('input[name="nodes"]').focus(); return; }
  checklistSelection = { selected, scenarioKey: $('#use-case').value };
  renderChecklist();
  openDialog($('#checklist-dialog'));
});
$$('input[name="nodes"]').forEach((input) => input.addEventListener('change', () => { if ($$('input[name="nodes"]:checked').length) $('#nodes-error').hidden = true; }));
$('#close-dialog').addEventListener('click', () => $('#checklist-dialog').close());
$('#download-checklist').addEventListener('click', () => downloadText('hybridbox-readiness.txt', checklistText));
$('#copy-checklist').addEventListener('click', async () => {
  const button = $('#copy-checklist');
  const copied = await copyText(checklistText);
  copyChecklistMessage = copied ? '已复制' : '请使用下载清单';
  button.textContent = t(copyChecklistMessage);
  setTimeout(() => { copyChecklistMessage = '复制文字'; button.textContent = t(copyChecklistMessage); }, 2200);
});

window.addEventListener('hybridbox:languagechange', () => {
  setNode(selectedNode);
  renderStepCopy();
  renderScenarioCopy();
  renderScenarioOptions();
  menu.setAttribute('aria-label', t(menu.getAttribute('aria-expanded') === 'true' ? '收起导航' : '展开导航'));
  if (checklistSelection) renderChecklist();
  $('#copy-checklist').textContent = t(copyChecklistMessage);
  if (toastMessage) $('#toast').textContent = t(toastMessage);
});
