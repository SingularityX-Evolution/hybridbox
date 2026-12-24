'use strict';

const $ = (id) => document.getElementById(id);
const app = {authEpoch: 0, authMode: 'local-demo', user: null, csrf: '', workspaces: [], hasWorkspacesFeature: false, canCreateTeam: false, workspaceMenuOpen: false, workspaceSwitching: false, workspaceTransitioning: false, workspaceTransitionSeq: 0, reconcilingSession: false, syncingIdentity: false, selfMutationInFlight: 0, identitySyncRequiredVersion: 0, bindingDriftSeq: 0, identityPendingSync: false, identityPendingSyncError: '', identityPendingRemoved: false, identityPendingOldProject: '', identityPendingPriorWorkspaces: [], teamSubmitting: false, quotas: null, metering: null, quotasStatus: 'idle', meteringStatus: 'idle', quotasError: '', meteringError: '', quotasStale: false, meteringStale: false, quotasUpdatedAt: null, meteringUpdatedAt: null, telemetryEnabled: false, telemetryRequest: 0, telemetryInFlight: {quotas: null, metering: null}, quotasUnsupported: false, meteringUnsupported: false, data: null, selected: null, tab: 'overview', view: 'sandboxes', loading: false, refreshSeq: 0, lastUpdated: null, authorized: false, connected: false, createSubmitting: false, busy: new Set(), mounts: new Map(), files: new Map(), fileBusy: new Map(), createRequest: null, sandboxSignature: null, terminal: null, terminalOpen: false, terminalRatio: 45, fileSelection: null, fileSignature: null, fileRequest: 0, limitsRequest: 0, limitsLoading: false, limitsSubmitting: false, limitsRevision: 0};
const roleLabels = {owner: '所有者', operator: '操作员', viewer: '只读成员'};
const teamDialog = {slugEdited: false};
const membersState = {loading: false, loaded: false, unsupported: false, busy: new Set(), items: [], error: '', feedback: '', confirmRemove: null, request: 0};
const invitesState = {loading: false, loaded: false, unsupported: false, creating: false, createVersion: 0, busy: new Set(), items: [], latest: null, error: '', request: 0};
const pendingInvite = {token: '', submitting: false, error: '', terminalError: false};
const labels = {running: '运行中', stopped: '已停止', creating: '创建中', starting: '启动中', stopping: '停止中', deleted: '已删除', deleting: '删除中', unknown: '状态未知', pending: '等待处理', queued: '排队中', dispatched: '已下发', succeeded: '成功', failed: '失败', cancelled: '已取消', ready: '已就绪', notready: '未就绪', create: '创建', start: '启动', stop: '停止', resize: '停机改配', delete: '删除'};
const finalOperations = new Set(['succeeded', 'failed', 'cancelled']);
const resizing = {sandbox: null, fingerprint: null, request: null, submitting: false};
function el(tag, className, value) { const node = document.createElement(tag); if (className) node.className = className; if (value !== undefined) node.textContent = String(value); return node; }
const iconPaths = {
  box: ['M21 8l-9 5-9-5', 'M3 8l9-5 9 5v9l-9 5-9-5V8Z', 'M12 13v9'],
  search: ['M21 21l-5-5', 'M18 10a8 8 0 1 1-16 0 8 8 0 0 1 16 0Z'],
  folder: ['M3 7V5a2 2 0 0 1 2-2h5l2 3h7a2 2 0 0 1 2 2v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z'],
  file: ['M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6Z', 'M14 2v6h6', 'M8 13h8', 'M8 17h6'],
  link: ['M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2', 'M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2'],
  refresh: ['M20 7v5h-5', 'M4 17v-5h5', 'M6 6a8 8 0 0 1 13 3l1 3', 'M18 18a8 8 0 0 1-13-3l-1-3'],
  terminal: ['M4 6l6 6-6 6', 'M13 18h7'],
  play: ['M8 5l11 7-11 7V5Z'], stop: ['M6 6h12v12H6Z'],
  drive: ['M4 4h16l2 12v4H2v-4L4 4Z', 'M2 16h20', 'M6 18h.01', 'M10 18h.01'],
  arrow: ['M5 12h14', 'M13 6l6 6-6 6'],
  check: ['M5 13l4 4L19 7'],
  users: ['M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8Z']
};
function icon(name, className = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('fill', 'none'); svg.setAttribute('stroke', 'currentColor'); svg.setAttribute('stroke-width', '1.7'); svg.setAttribute('stroke-linecap', 'round'); svg.setAttribute('stroke-linejoin', 'round'); svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('focusable', 'false'); svg.setAttribute('class', `icon ${className}`.trim());
  for (const path of iconPaths[name] || iconPaths.file) { const part = document.createElementNS('http://www.w3.org/2000/svg', 'path'); part.setAttribute('d', path); svg.append(part); }
  return svg;
}
function setButtonContent(button, iconName, label) { button.replaceChildren(icon(iconName), el('span', '', label)); }
function text(id, value) { const next = value === undefined || value === null ? '' : String(value); if ($(id).textContent !== next) $(id).textContent = next; }
function lower(value) { return String(value || '').toLowerCase(); }
function short(value) { return value ? String(value).slice(0, 18) : '—'; }
function time(value) { if (!value) return '—'; const date = new Date(value); return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString('zh-CN', {hour12: false}); }
function bytes(value) { if (!Number.isFinite(value) || value < 0) return '—'; const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']; let unit = 0; while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; } return `${unit ? value.toFixed(1) : value} ${units[unit]}`; }
function identity(sandbox) { return JSON.stringify([sandbox?.id, sandbox?.generation, sandbox?.boot_id]); }
function badge(value, label) { const state = lower(value); const cls = ['running', 'ready', 'succeeded', 'online', 'mounted'].includes(state) ? 'good' : ['failed', 'revoked', 'error'].includes(state) ? 'bad' : ['pending', 'queued', 'creating', 'starting', 'stopping', 'unknown', 'notready', 'dispatched'].includes(state) ? 'warn' : ''; return el('span', `badge ${cls}`, label || labels[state] || value || '未知'); }
function toast(message) { const id = $('detail-dialog').open ? 'detail-toast' : 'toast'; text(id, message); $(id).hidden = false; clearTimeout(toast.timer); toast.timer = setTimeout(() => { $(id).hidden = true; }, 4500); }
function showError(message) { text('global-error', message); $('global-error').hidden = !message; }
function isProjectScopedAPI(path, method = 'GET') {
  if (typeof path !== 'string' || !path.startsWith('/api/')) return false;
  const clean = path.split('?')[0];
  const verb = String(method || 'GET').toUpperCase();
  if (verb === 'GET' && clean === '/api/session') return false;
  if (verb === 'POST' && (clean === '/api/session/project' || clean === '/api/invites/accept' || clean === '/api/workspaces')) return false;
  return true;
}
function createReconcileBudget(allow = true) {
  return {used: !allow};
}
function consumeReconcileBudget(budget) {
  if (!budget) return true;
  if (budget.used) return false;
  budget.used = true;
  return true;
}
function isUncertainWriteError(error) {
  return Boolean(error && (error.network || error.parseError || !error.status || error.status >= 500));
}
async function api(path, body, options = {}) {
  const {allowReconcile = true, reconcileBudget = null, ...fetchOptions} = options || {};
  const epoch = app.authEpoch;
  const config = {method: body === undefined ? 'GET' : 'POST', credentials: 'same-origin', cache: 'no-store', headers: {}, ...fetchOptions};
  const method = String(config.method || 'GET').toUpperCase();
  config.method = method;
  const projectScoped = isProjectScopedAPI(path, method);
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && app.csrf) config.headers['X-CSRF-Token'] = app.csrf;
  if (projectScoped && app.user?.project) config.headers['X-HBX-Project'] = app.user.project;
  if (body !== undefined) { config.headers['Content-Type'] = 'application/json'; config.body = JSON.stringify(body); }
  let response;
  try { response = await fetch(path, config); } catch { const err = new Error('连接中断。已提交操作的结果可能未知，请核对后再操作。'); err.network = true; throw err; }
  let result = null;
  let parsed = false;
  try { result = await response.json(); parsed = true; } catch { /* non-JSON body */ }
  if (epoch !== app.authEpoch) throw new Error('会话已结束。');
  if (!response.ok) {
    if (response.status === 401) { clearPrivateState(); showError(app.authMode === 'sso' ? '登录会话已失效，请重新登录。' : '本机会话已失效。请重新打开启动命令输出的授权链接。'); if (app.authMode === 'sso') redirectToLogin('expired'); disableActions(); }
    const message = parsed && result && typeof result === 'object' ? (result.error && typeof result.error === 'object' ? result.error.message : result.error) : '';
    const code = parsed && result && typeof result === 'object' ? (result.error && typeof result.error === 'object' ? result.error.code : result.code) : '';
    const error = new Error(message || `请求失败（${response.status}）`); error.status = response.status; if (typeof code === 'string' && code) error.code = code;
    if (response.status === 409 && projectScoped && app.authorized && app.authMode === 'sso' && /workspace[_\s-]*changed/i.test(`${code || ''} ${message || ''}`)) {
      error.workspaceChanged = true;
      app.bindingDriftSeq++;
      const budget = reconcileBudget || createReconcileBudget(allowReconcile);
      if (app.identityPendingSync || app.selfMutationInFlight > 0) {
        if (!app.syncingIdentity && !app.reconcilingSession && !app.workspaceTransitioning && consumeReconcileBudget(budget)) {
          void syncSessionAfterMembershipChange({reconcileBudget: budget});
        }
      } else if (!app.reconcilingSession && !app.workspaceTransitioning && consumeReconcileBudget(budget)) {
        void reconcileSessionFromServer('检测到工作空间已在其他标签页切换，正在同步最新工作空间…', {reconcileBudget: budget});
      }
    }
    throw error;
  }
  if (!parsed) {
    const error = new Error(`响应无法读取（${response.status}）。请核对实际结果。`); error.status = response.status; error.parseError = true; throw error;
  }
  return result;
}
function current() { return (app.data?.sandboxes || []).find((s) => s.id === app.selected); }
function nodeFor(id) { return (app.data?.nodes || []).find((n) => n.id === id); }
function nodeOnline(node) { return node && (typeof node.online === 'boolean' ? node.online : Number.isFinite(Date.parse(node.last_seen)) && Date.now() - Date.parse(node.last_seen) < 30000); }
function nodeCreation(node) {
  const capabilities = (node?.capabilities || []).filter(c => c.available && c.network_isolation);
  if (node && Object.prototype.hasOwnProperty.call(node, 'creation')) {
    const choice = node.creation;
    const supported = choice && (choice.runtime === 'mac-vz' && choice.arch === 'arm64' || choice.runtime === 'linux-firecracker' && ['arm64', 'amd64'].includes(choice.arch));
    return supported && capabilities.some(c => c.runtime === choice.runtime && c.arch === choice.arch) ? choice : null;
  }
  const legacy = capabilities.find(c => c.runtime === 'mac-vz');
  return legacy ? {runtime: legacy.runtime, arch: legacy.arch || 'arm64'} : null;
}
function nodeRuntimeReady(node) {
  const localRecipes = node?.owner_kind !== 'project' && node?.status?.phase === 'notready' && node?.status?.reason === 'node recipes are locally managed';
  return nodeOnline(node) && !node.revoked && Boolean(nodeCreation(node)) &&
    (node.owner_kind === 'project' ? node.status?.phase === 'ready' : !node.status || node.status.phase === 'ready' || localRecipes);
}
function nodeAccessReady(node) { return node.owner_kind !== 'project' || Date.parse(node.access_verified_at) > 0 && node.access_lease_epoch > 0 && (!node.lease_epoch || node.access_lease_epoch === node.lease_epoch); }
function usableNode(node) { return nodeRuntimeReady(node) && nodeAccessReady(node); }
function pending(sandbox) { return app.busy.has(sandbox.id) || (app.data?.operations || []).some((op) => op.sandbox_id === sandbox.id && !finalOperations.has(lower(op.state))); }
function isProjectBlocked() { return app.workspaceTransitioning || app.workspaceSwitching || app.reconcilingSession || app.identityPendingSync || app.selfMutationInFlight > 0; }
function canWrite() { return app.authorized && !isProjectBlocked() && (app.authMode !== 'sso' || ['owner', 'operator'].includes(app.user?.role)); }
function isOwner() { return app.authorized && !isProjectBlocked() && app.authMode === 'sso' && app.user?.role === 'owner'; }
function canAccess(sandbox, permission) {
  if (!app.authorized || !sandbox) return false;
  if (permission !== 'view' && sandbox.access_revoked) return false;
  if (permission !== 'view' && !canWrite()) return false;
  if (sandbox.access) return sandbox.access[permission] === true;
  // Older catalogs can authorize their own instances, but do not expose sharing.
  if (permission === 'share') return false;
  return app.authMode !== 'sso' || isOwner() || Boolean(sandbox.owner && sandbox.owner === app.user?.subject);
}
function accessLabel(sandbox) {
  if (sandbox.owner === app.user?.subject) return '我的实例';
  if (isOwner()) return '项目管理';
  return canAccess(sandbox, 'manage') ? '可管理' : canAccess(sandbox, 'use') ? '可使用' : '仅查看';
}
const sharePermissions = {view: ['查看', '查看实例状态和活动，不可进入终端或读取文件。'], use: ['使用', '可进入终端、读取和修改文件，不可启停实例。'], manage: ['管理', '可使用实例并启停，不可删除实例或继续分享。']};
const sharing = {request: 0, sandbox: null, members: [], shares: [], loading: false, submitting: false, loaded: false};
function sharingActive(epoch, request, id) {
  return epoch === app.authEpoch && request === sharing.request && sharing.sandbox === id && app.selected === id && $('share-dialog').open && canAccess(current(), 'share');
}
function closeShares() {
  sharing.request++; sharing.sandbox = null; sharing.members = []; sharing.shares = []; sharing.loading = sharing.submitting = sharing.loaded = false;
  if ($('share-dialog').open) $('share-dialog').close();
  $('share-member').replaceChildren(); $('share-permission').replaceChildren(); $('share-list').replaceChildren();
  for (const id of ['share-instance', 'share-error', 'share-feedback', 'share-permission-help']) text(id, '');
  $('share-error').hidden = $('share-feedback').hidden = true; $('share-save').disabled = true;
}
function shareError(message) { text('share-error', message); $('share-error').hidden = !message; }
function shareRecipient(member) { return Boolean(member && member.role !== 'owner' && member.subject !== current()?.owner && member.subject !== app.user?.subject); }
function permissionOptions(select, member, selected = 'view') {
  select.replaceChildren();
  if (member?.role === 'owner') { const option = el('option', '', '管理员'); option.value = 'owner'; select.append(option); select.value = 'owner'; return; }
  for (const [value, [label]] of Object.entries(sharePermissions)) { const option = el('option', '', label); option.value = value; option.disabled = member?.role === 'viewer' && value !== 'view'; select.append(option); }
  select.value = member?.role === 'viewer' ? 'view' : selected;
}
function renderShareControls() {
  const member = sharing.members.find(value => value.subject === $('share-member').value);
  const disabled = !sharing.loaded || sharing.loading || sharing.submitting || !app.connected || !canAccess(current(), 'share');
  $('share-member').disabled = disabled || !sharing.members.some(shareRecipient);
  $('share-permission').disabled = disabled || !shareRecipient(member);
  for (const option of $('share-permission').children) option.disabled = member?.role === 'viewer' && option.value !== 'view';
  if (member?.role === 'viewer') $('share-permission').value = 'view';
  $('share-save').disabled = disabled || !shareRecipient(member);
  text('share-save', sharing.submitting ? '保存中…' : '分享');
  text('share-permission-help', member?.role === 'owner' ? '项目管理员已拥有完整访问权限，无需单独分享。' : member?.role === 'viewer' ? '该成员的项目角色为只读，只能授予查看权限。' : sharePermissions[$('share-permission').value]?.[1] || '选择成员与权限。');
  $('share-list').setAttribute('aria-busy', String(sharing.loading || sharing.submitting));
  for (const control of $('share-list').querySelectorAll('button, select')) control.disabled = disabled || control.dataset.unavailable === 'true';
}
function renderShares() {
  const list = $('share-list'); list.replaceChildren();
  if (sharing.loading) list.append(el('p', 'muted', '正在读取共享成员…'));
  else if (!sharing.loaded) list.append(el('p', 'muted', '尚未读取共享成员，请关闭后重新打开。'));
  else if (!sharing.shares.length) list.append(el('p', 'share-empty', '尚未分享给其他成员。'));
  const disabled = sharing.loading || sharing.submitting || !app.connected || !canAccess(current(), 'share');
  for (const share of sharing.shares) {
    const row = el('div', 'share-row'); const person = el('div', 'share-person'); person.append(el('strong', '', share.subject));
    const member = sharing.members.find(value => value.subject === share.subject);
    person.append(el('small', 'muted', member?.role === 'owner' ? '项目管理员 · 已继承完整访问权限' : member ? '项目成员' : '成员已不可用，可撤销共享'));
    const controls = el('div', 'share-row-controls'); const select = el('select'); permissionOptions(select, member, share.permission); select.setAttribute('aria-label', `${share.subject} 的权限`); select.disabled = disabled || !shareRecipient(member); select.dataset.unavailable = String(!shareRecipient(member));
    const save = el('button', 'button secondary compact', '保存'); save.type = 'button'; save.setAttribute('aria-label', `保存 ${share.subject} 的权限`); save.disabled = disabled || !shareRecipient(member); save.dataset.unavailable = String(!shareRecipient(member)); save.addEventListener('click', () => saveShare(share.subject, select.value));
    const revoke = el('button', 'text-button share-revoke', '撤销'); revoke.type = 'button'; revoke.setAttribute('aria-label', `撤销 ${share.subject} 的共享`); revoke.disabled = disabled; revoke.addEventListener('click', () => revokeShare(share.subject));
    controls.append(select, save, revoke); row.append(person, controls); list.append(row);
  }
  renderShareControls();
}
function validShares(result) {
  return result && Array.isArray(result.shares) && result.shares.every(share => share && typeof share.subject === 'string' && share.subject && Object.hasOwn(sharePermissions, share.permission));
}
async function openShares() {
  const sandbox = current(); if (!app.connected || !canAccess(sandbox, 'share')) return;
  closeShares(); sharing.sandbox = sandbox.id; sharing.loading = true; const epoch = app.authEpoch; const request = ++sharing.request;
  text('share-instance', sandbox.name); $('share-dialog').showModal(); renderShares();
  try {
    const [members, result] = await Promise.all([api('/api/members'), api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/shares`)]);
    if (!sharingActive(epoch, request, sandbox.id)) return;
    if (!Array.isArray(members) || !members.every(member => member && typeof member.subject === 'string' && member.subject && ['owner', 'operator', 'viewer'].includes(member.role)) || !validShares(result)) throw new Error('共享信息响应无效，请重新读取。');
    sharing.members = members; sharing.shares = result.shares; sharing.loaded = true;
    const recipients = members.filter(shareRecipient);
    const select = $('share-member'); select.replaceChildren(); const placeholder = el('option', '', recipients.length ? '选择项目成员' : '暂无可分享的成员'); placeholder.value = ''; select.append(placeholder);
    for (const member of recipients) { const option = el('option', '', member.subject + (member.role === 'viewer' ? ' · 只读成员' : '')); option.value = member.subject; select.append(option); }
    select.value = ''; permissionOptions($('share-permission'), null);
  } catch (error) { if (sharingActive(epoch, request, sandbox.id)) shareError(error.message); }
  finally { if (sharingActive(epoch, request, sandbox.id)) { sharing.loading = false; renderShares(); } }
}
async function mutateShare(subject, permission, revoke = false) {
  const sandbox = current(); if (!app.connected || !canAccess(sandbox, 'share') || !sharing.loaded || sharing.loading || sharing.submitting || !$('share-dialog').open || sharing.sandbox !== sandbox.id) return;
  const member = sharing.members.find(value => value.subject === subject);
  if (!revoke && (!shareRecipient(member) || !Object.hasOwn(sharePermissions, permission) || (member.role === 'viewer' && permission !== 'view'))) { shareError(member?.role === 'owner' ? '项目管理员已拥有完整访问权限，无需单独分享。' : member?.role === 'viewer' ? '只读成员只能获得查看权限。' : '请选择有效的项目成员与权限。'); return; }
  if (revoke && !sharing.shares.some(share => share.subject === subject)) return;
  const epoch = app.authEpoch; const request = ++sharing.request; sharing.submitting = true; shareError(''); $('share-feedback').hidden = true; renderShares();
  try {
    const result = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/shares${revoke ? '/revoke' : ''}`, revoke ? {subject} : {subject, permission});
    if (!sharingActive(epoch, request, sandbox.id)) return;
    if (!validShares(result)) throw new Error('未能确认共享结果，请关闭后重新读取。');
    sharing.shares = result.shares; text('share-feedback', revoke ? member?.role === 'owner' ? `已移除 ${subject} 的显式共享记录，项目管理员访问权限仍保留。` : `已撤销 ${subject} 的共享。现有连接将在授权更新后关闭。` : `已将 ${subject} 的权限设为${sharePermissions[permission][0]}。`); $('share-feedback').hidden = false;
  } catch (error) { if (sharingActive(epoch, request, sandbox.id)) shareError(error.message); }
  finally { if (sharingActive(epoch, request, sandbox.id)) { sharing.submitting = false; renderShares(); } }
}
function saveShare(subject, permission) { return mutateShare(subject, permission); }
function revokeShare(subject) { return mutateShare(subject, undefined, true); }
function canManageLimits() { return isOwner() && app.data?.limits?.can_manage === true; }
function quotaLabel(value) { return value === null ? '不限制数量' : Number.isInteger(value) && value > 0 ? `最多 ${value} 台` : '配额待同步'; }
function renderAdminControls() {
  const owner = isOwner(); const manageable = canManageLimits(); const inventory = owner ? app.data?.inventory : null;
  $('node-add-open').hidden = !owner; $('node-add-open').disabled = !owner || !app.connected;
  if (!owner && $('node-dialog').open) closeNodePair();
  renderNodePending();
  $('limits-open').hidden = !owner; $('limits-open').disabled = !manageable || !app.connected;
  $('limits-open').title = owner && !manageable ? '当前服务尚未提供配额管理，请联系部署管理员。' : '';
  $('inventory-summary').hidden = !inventory || inventory.scope !== 'project' || app.view === 'members';
  text('inventory-counts', inventory ? `运行 ${inventory.running ?? '—'} · 已停止 ${inventory.stopped ?? '—'} · 处理中 ${inventory.pending ?? '—'}` : '');
  text('inventory-status', inventory ? inventory.status !== 'known' ? '宿主清单待核对' : inventory.unresolved ? `${inventory.unresolved} 个请求待核对` : inventory.untracked_running ? `${inventory.untracked_running} 台宿主 VM 未关联当前项目` : '' : '');
  $('sandbox-search').placeholder = owner ? '搜索名称、ID、节点或所有者…' : '搜索名称、ID 或节点…';
  $('sandbox-search').setAttribute('aria-label', owner ? '搜索实例名称、ID、节点或所有者' : '搜索实例名称、ID 或节点');
  if (app.view === 'sandboxes') text('page-subtitle', owner ? '当前项目全部实例，统一查看与管理。' : '打开环境，继续工作。');
  if (!manageable && $('limits-dialog').open) { app.limitsRequest++; $('limits-dialog').close(); clearQuotaForm(); }
  if (manageable && $('limits-dialog').open) renderQuotaInventory();
  renderControlPlaneQuotas();
  renderQuotaControls();
  renderMembersNav();
}
function renderQuotaControls() {
  const disabled = !canManageLimits() || !app.connected || app.limitsLoading || app.limitsSubmitting;
  $('limits-mode').disabled = disabled; $('limits-max').disabled = disabled || $('limits-mode').value === 'unlimited';
  $('limits-number-field').hidden = $('limits-mode').value === 'unlimited';
  $('limits-save').disabled = disabled; $('limits-close').disabled = app.limitsSubmitting; $('limits-cancel').disabled = app.limitsSubmitting;
  text('limits-save', app.limitsSubmitting ? '保存中…' : app.limitsLoading ? '读取中…' : '保存配额');
}
function clearQuotaForm() {
  app.limitsLoading = false; app.limitsSubmitting = false;
  $('limits-mode').value = 'limited'; $('limits-max').value = ''; $('limits-error').hidden = true; text('limits-error', '');
  text('limits-allocated', '—'); text('limits-usage-note', ''); $('limits-sources').replaceChildren(); $('limits-inventory').open = false;
  renderQuotaControls();
}
function renderQuotaInventory() {
  const inventory = app.data?.inventory;
  text('limits-allocated', inventory?.allocated === undefined ? '—' : `${inventory.allocated} 台`);
  text('limits-usage-note', inventory ? `宿主实际运行 ${inventory.actual_running ?? '—'} 台 · 处理中 ${inventory.pending ?? '—'} · 结果待核对 ${inventory.unresolved ?? '—'}${inventory.status !== 'known' ? '。宿主清单尚未核对完成。' : ''}` : '尚未取得宿主清单。');
  const sources = $('limits-sources'); sources.replaceChildren();
  for (const source of inventory?.sources || []) {
    const group = el('section', 'quota-source-group'); const row = el('div', 'quota-source'); row.append(el('span', '', source.name), el('span', '', `运行 ${source.running ?? '—'} · 停止 ${source.stopped ?? '—'} · 未知 ${source.unknown ?? '—'}`)); group.append(row);
    for (const instance of source.instances || []) { const entry = el('div', 'quota-instance'); entry.append(el('span', 'mono', instance.name), badge(instance.state), el('small', '', instance.managed ? '当前项目' : '未关联项目')); group.append(entry); }
    sources.append(group);
  }
  if (!sources.children.length) sources.append(el('p', '', '暂无可核对的运行环境。'));
}
async function openLimits() {
  if (!canManageLimits() || !app.connected) return;
  clearQuotaForm(); const epoch = app.authEpoch; const request = ++app.limitsRequest; app.limitsLoading = true; renderQuotaControls();
  $('limits-dialog').showModal(); renderQuotaInventory(); renderControlPlaneQuotas();
  if (app.authMode === 'sso' && app.telemetryEnabled && !app.quotas && !app.quotasUnsupported) void refreshWorkspaceTelemetry();
  try {
    const result = await api('/api/admin/limits');
    if (epoch !== app.authEpoch || request !== app.limitsRequest || !canManageLimits() || !$('limits-dialog').open) return;
    if (result.limits?.can_manage !== true || (result.limits.max_vms !== null && (!Number.isInteger(result.limits.max_vms) || result.limits.max_vms < 1 || result.limits.max_vms > 10000))) throw new Error('配额响应无效，请刷新后重试。');
    app.data.limits = result.limits; app.limitsRevision++; renderMetrics();
    $('limits-mode').value = result.limits.max_vms === null ? 'unlimited' : 'limited'; $('limits-max').value = result.limits.max_vms === null ? '' : String(result.limits.max_vms);
  } catch (error) { if (epoch === app.authEpoch && request === app.limitsRequest && canManageLimits()) { text('limits-error', error.message); $('limits-error').hidden = false; } }
  finally { if (epoch === app.authEpoch && request === app.limitsRequest) { app.limitsLoading = false; renderQuotaControls(); } }
}
async function saveLimits(event) {
  event.preventDefault(); if (!canManageLimits() || !app.connected || app.limitsLoading || app.limitsSubmitting || !$('limits-dialog').open) return;
  const max = $('limits-mode').value === 'unlimited' ? null : Number($('limits-max').value);
  if (max !== null && (!Number.isInteger(max) || max < 1 || max > 10000)) { text('limits-error', '请输入 1–10000 之间的整数，或选择不限制数量。'); $('limits-error').hidden = false; return; }
  const epoch = app.authEpoch; const request = ++app.limitsRequest; app.limitsSubmitting = true; $('limits-error').hidden = true; renderQuotaControls();
  try {
    const result = await api('/api/admin/limits', {max_vms: max});
    if (epoch !== app.authEpoch || request !== app.limitsRequest || !canManageLimits()) return;
    if (result.limits?.can_manage !== true || result.limits.max_vms !== max) throw new Error('未能确认配额保存结果，请关闭后重新读取。');
    app.data.limits = result.limits; app.limitsRevision++; $('limits-dialog').close(); renderMetrics(); toast(`运行配额已更新：${quotaLabel(max)}。`);
  } catch (error) { if (epoch === app.authEpoch && request === app.limitsRequest && canManageLimits()) { text('limits-error', error.message); $('limits-error').hidden = false; } }
  finally { if (epoch === app.authEpoch && request === app.limitsRequest) { app.limitsSubmitting = false; renderQuotaControls(); } }
}
function isReady(sandbox) { const node = nodeFor(sandbox?.node_id); return Boolean(canAccess(sandbox, 'use') && app.connected && sandbox && node?.online && !node.revoked && !sandbox.access_revoked && lower(sandbox.observed) === 'running' && lower(sandbox.readiness) === 'ready' && lower(sandbox.desired) === 'running' && !pending(sandbox)); }
function actionButton(sandbox, action) {
  const button = el('button', 'button secondary compact'); button.type = 'button';
  const inProgress = pending(sandbox);
  setButtonContent(button, action === 'start' ? 'play' : 'stop', inProgress ? '处理中…' : labels[action]);
  const observed = lower(sandbox.observed); const node = nodeFor(sandbox.node_id);
  button.disabled = !canAccess(sandbox, 'manage') || !app.connected || !node?.online || node.revoked || sandbox.access_revoked || pending(sandbox) || (action === 'start' ? observed !== 'stopped' : observed !== 'running');
  button.addEventListener('click', () => lifecycle(sandbox, action)); return button;
}
function disableActions() { app.sandboxSignature = null; ['create-submit', 'create-open', 'terminal-connect', 'terminal-empty-connect', 'overview-connect', 'mount-refresh', 'files-refresh', 'files-up', 'file-search', 'limits-open', 'limits-save', 'limits-mode', 'limits-max', 'node-add-open', 'node-approve', 'node-pair-create', 'share-open', 'share-save', 'share-member', 'share-permission', 'invite-create-submit', 'invite-role', 'invite-ttl', 'invite-max-uses', 'members-refresh', 'team-submit', 'invite-accept-confirm'].forEach(id => { $(id).disabled = true; }); document.querySelectorAll('.row-actions button, #detail-lifecycle button, [data-root], #share-list button, #share-list select, #member-rows button, #member-rows select, #invite-rows button').forEach(button => { button.disabled = true; }); }
function formatGiB(mib) {
  if (!Number.isFinite(mib) || mib < 0) return '—';
  const gib = mib / 1024;
  return Number.isInteger(gib) ? String(gib) : gib.toFixed(1);
}
function formatNumber(value, digits = 1) {
  if (!Number.isFinite(value) || value < 0) return '0';
  if (Math.abs(value - Math.round(value)) < 1e-6) return String(Math.round(value));
  return value.toFixed(digits).replace(/(\.\d*?[1-9])0+$/, '$1').replace(/\.0+$/, '');
}
function formatSignedNumber(value, digits = 2) {
  if (!Number.isFinite(value)) return '0';
  if (Math.abs(value) < 1e-9) return '0';
  const sign = value < 0 ? '-' : '';
  return sign + formatNumber(Math.abs(value), digits);
}
function signedBytes(value) {
  if (!Number.isFinite(value)) return '—';
  if (value < 0) return `-${bytes(Math.abs(value))}`;
  return bytes(value);
}
function effectiveQuotaLimit(section, key) {
  if (!section || typeof section !== 'object') return undefined;
  const effective = section.quota;
  if (effective && typeof effective === 'object' && Object.hasOwn(effective, key) && Number.isFinite(effective[key])) {
    return effective[key];
  }
  const configured = section.limits;
  if (configured && typeof configured === 'object' && Object.hasOwn(configured, key) && Number.isFinite(configured[key])) {
    return configured[key];
  }
  return undefined;
}
function quotaDiskUsage(usage) {
  if (!usage || typeof usage !== 'object') return undefined;
  if (Number.isFinite(usage.committed_disk_gib)) return usage.committed_disk_gib;
  if (Number.isFinite(usage.disk_gib)) return usage.disk_gib;
  return undefined;
}
function roleLabel(role) { return Object.hasOwn(roleLabels, role) ? roleLabels[role] : (role || '成员'); }
function renderMetrics() {
  const data = app.data; if (!data) return;
  const boxes = data.sandboxes.filter(s => lower(s.observed) !== 'deleted'); const running = boxes.filter(s => lower(s.observed) === 'running');
  text('metric-nodes', data.nodes.filter(n => n.online && !n.revoked).length);
  const projectQuota = app.quotas?.project;
  if (projectQuota && (projectQuota.quota || projectQuota.limits || projectQuota.usage)) {
    const usage = projectQuota.usage || {};
    const activeBoxes = Number.isFinite(usage.active_sandboxes) ? usage.active_sandboxes : running.length;
    const reservedBoxes = Number.isFinite(usage.reserved_sandboxes) && usage.reserved_sandboxes > 0 ? usage.reserved_sandboxes : 0;
    const rawMaxBoxes = effectiveQuotaLimit(projectQuota, 'max_active_sandboxes');
    const maxBoxes = Number.isFinite(rawMaxBoxes) && rawMaxBoxes > 0 ? rawMaxBoxes : null;
    const activeVcpu = Number.isFinite(usage.active_vcpu) ? usage.active_vcpu : running.reduce((n, s) => n + (s.resources?.vcpu || 0), 0);
    const reservedVcpu = Number.isFinite(usage.reserved_vcpu) && usage.reserved_vcpu > 0 ? usage.reserved_vcpu : 0;
    const rawMaxVcpu = effectiveQuotaLimit(projectQuota, 'max_active_vcpu');
    const maxVcpu = Number.isFinite(rawMaxVcpu) && rawMaxVcpu > 0 ? rawMaxVcpu : null;
    const activeMem = Number.isFinite(usage.active_memory_mib) ? usage.active_memory_mib : running.reduce((n, s) => n + (s.resources?.memory_mib || 0), 0);
    const reservedMem = Number.isFinite(usage.reserved_memory_mib) && usage.reserved_memory_mib > 0 ? usage.reserved_memory_mib : 0;
    const rawMaxMem = effectiveQuotaLimit(projectQuota, 'max_active_memory_mib');
    const maxMem = Number.isFinite(rawMaxMem) && rawMaxMem > 0 ? rawMaxMem : null;
    const diskUsed = quotaDiskUsage(usage);
    const rawMaxDisk = effectiveQuotaLimit(projectQuota, 'max_disk_gib');
    const maxDisk = Number.isFinite(rawMaxDisk) && rawMaxDisk > 0 ? rawMaxDisk : null;
    text('metric-running', activeBoxes);
    const limitSuffix = maxBoxes !== null ? `/ 配额 ${maxBoxes} 台` : `/ ${quotaLabel(data.limits?.max_vms)}`;
    text('metric-limit', reservedBoxes > 0 ? `(+${reservedBoxes} 预留) ${limitSuffix}` : limitSuffix);
    const vcpuPart = reservedVcpu > 0 ? `${activeVcpu}+${reservedVcpu}` : `${activeVcpu}`;
    text('metric-cpu', maxVcpu !== null ? `${vcpuPart} / ${maxVcpu} vCPU` : `${vcpuPart} vCPU`);
    const memPart = reservedMem > 0 ? `${formatGiB(activeMem)}+${formatGiB(reservedMem)}` : formatGiB(activeMem);
    text('metric-memory', maxMem !== null ? `· ${memPart} / ${formatGiB(maxMem)} GiB` : `/ ${memPart} GiB 已分配`);
    const hasDisk = Number.isFinite(diskUsed) || Number.isFinite(rawMaxDisk);
    $('metric-disk-wrap').hidden = !hasDisk;
    if (hasDisk) text('metric-disk', `${formatNumber(diskUsed ?? 0)} / ${maxDisk !== null ? formatNumber(maxDisk) : '不限'} GiB`);
    const rawMaxSnap = effectiveQuotaLimit(projectQuota, 'max_snapshots');
    const hasSnap = Number.isFinite(usage.snapshots) || Number.isFinite(rawMaxSnap);
    $('metric-snapshot-wrap').hidden = !hasSnap;
    if (hasSnap) text('metric-snapshots', `${usage.snapshots ?? 0} / ${Number.isFinite(rawMaxSnap) && rawMaxSnap > 0 ? rawMaxSnap : '不限'}`);
  } else {
    text('metric-running', running.length);
    text('metric-cpu', `${running.reduce((n, s) => n + (s.resources?.vcpu || 0), 0)} vCPU`);
    text('metric-memory', `/ ${(running.reduce((n, s) => n + (s.resources?.memory_mib || 0), 0) / 1024).toFixed(0)} GiB 已分配`);
    text('metric-limit', `/ ${quotaLabel(data.limits?.max_vms)}`);
    $('metric-disk-wrap').hidden = true;
    $('metric-snapshot-wrap').hidden = true;
  }
  text('metric-storage', data.storage.length);
  if (!currentWorkspace() && !app.workspaces.length) text('project-label', `${data.project || 'default'} · ${app.authMode === 'sso' ? '个人与团队算力池' : '本地工作空间'}`);
  text('nav-count', boxes.length);
  $('create-open').disabled = !canWrite() || !app.connected || !data.nodes.some(usableNode); $('create-submit').disabled = app.createSubmitting || $('create-open').disabled; renderAdminControls();
}
function filteredSandboxes(sandboxes, query = '', status = 'all') {
  const needle = query.trim().toLowerCase();
  return sandboxes.filter(sandbox => {
    const observed = lower(sandbox.observed);
    if (observed === 'deleted') return false;
    const matchesText = [sandbox.name, sandbox.id, nodeFor(sandbox.node_id)?.name, sandbox.node_id, ...(isOwner() ? [sandbox.owner] : [])].some(value => lower(value).includes(needle));
    const inProgress = pending(sandbox) || ['creating', 'starting', 'stopping', 'deleting'].includes(observed);
    const attention = sandbox.access_revoked || !nodeFor(sandbox.node_id)?.online || ['failed', 'unknown'].includes(observed) || (observed === 'running' && lower(sandbox.readiness) !== 'ready');
    return matchesText && (status === 'all' || (status === 'pending' ? inProgress : status === 'attention' ? attention : observed === status));
  });
}
async function copyText(value, label) {
  if (!value) return;
  try { await navigator.clipboard.writeText(value); toast(`${label}已复制`); }
  catch { toast('浏览器未允许复制，请选中文本后手动复制。'); }
}
function routeFromSearch(search) {
  const params = new URLSearchParams(search);
  return {view: ['sandboxes', 'nodes', 'operations', 'members'].includes(params.get('view')) ? params.get('view') : 'sandboxes', sandbox: params.get('instance'), tab: ['overview', 'files', 'storage', 'operations'].includes(params.get('tab')) ? params.get('tab') : 'overview'};
}
function hasInviteSearchParam(search) {
  return new URLSearchParams(search || '').has('invite');
}
function inviteFromSearch(search) {
  const all = new URLSearchParams(search || '').getAll('invite');
  if (all.length !== 1) return '';
  const value = all[0];
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value)) return '';
  return value;
}
function clearInviteFromURL() {
  if (typeof location === 'undefined' || typeof history === 'undefined') return;
  try {
    const url = new URL(location.href);
    if (!url.searchParams.has('invite')) return;
    url.searchParams.delete('invite');
    history.replaceState(null, '', url.pathname + url.search);
  } catch { /* Ignore in non-URL environments. */ }
}
function syncRoute() {
  if (typeof location === 'undefined' || typeof history === 'undefined') return;
  const url = new URL(location.href);
  url.searchParams.delete('view'); url.searchParams.delete('instance'); url.searchParams.delete('tab'); url.hash = '';
  if (app.view !== 'sandboxes') url.searchParams.set('view', app.view);
  if ($('detail-dialog').open && app.selected) { url.searchParams.set('instance', app.selected); if (app.tab !== 'overview') url.searchParams.set('tab', app.tab); }
  history.replaceState(null, '', url.pathname + url.search);
}
function renderSandboxes() {
  if (!app.data) return;
  const query = $('sandbox-search').value.trim().toLowerCase(); const status = $('sandbox-status').value || 'all'; const boxes = filteredSandboxes(app.data.sandboxes, query, status);
  const total = app.data.sandboxes.filter(s => lower(s.observed) !== 'deleted').length;
  text('result-count', query || status !== 'all' ? `${boxes.length} / ${total} 个实例` : `${total} 个实例`); $('filter-clear').hidden = !query && status === 'all';
  const signature = JSON.stringify([query, status, app.selected, app.authorized, app.connected, isOwner(), boxes.map(sandbox => { const node = nodeFor(sandbox.node_id); return [sandbox.id, sandbox.name, sandbox.owner, sandbox.access, sandbox.observed, sandbox.readiness, sandbox.node_id, sandbox.runtime, sandbox.environment?.arch, sandbox.resources, sandbox.access_revoked, pending(sandbox), node?.name, node?.online, node?.revoked]; })]);
  if (signature === app.sandboxSignature) return; app.sandboxSignature = signature;
  const container = $('sandbox-rows'); container.replaceChildren();
  if (!boxes.length) {
    const row = el('tr'); const cell = el('td', 'empty'); cell.colSpan = 5;
    const filtered = query || status !== 'all';
    cell.append(icon(filtered ? 'search' : 'box', 'empty-icon'), el('h3', '', filtered ? '没有匹配的实例' : '从一个工作环境开始'), el('p', '', filtered ? '调整关键词或状态筛选，查看其他实例。' : canWrite() ? '创建实例，代码、终端和工作盘集中在同一个环境。' : '当前项目还没有可查看的实例。'));
    const action = el('button', 'button secondary', filtered ? '清除筛选' : '创建实例');
    if (filtered) action.addEventListener('click', clearFilters);
    else { action.disabled = $('create-open').disabled; action.addEventListener('click', () => $('create-open').click()); }
    if (filtered || canWrite()) cell.append(action); row.append(cell); container.append(row);
  }
  for (const sandbox of boxes) {
    const row = el('tr', sandbox.id === app.selected ? 'selected' : ''); const nameCell = el('td'); const nameButton = el('button', 'name-button'); nameButton.type = 'button'; nameButton.setAttribute('aria-label', `打开 ${sandbox.name}`);
    const nameText = el('span', '', sandbox.name); nameText.append(el('small', '', short(sandbox.id))); nameButton.append(icon('box', 'vm-icon'), nameText); nameButton.addEventListener('click', () => select(sandbox.id)); nameCell.append(nameButton); if (sandbox.owner) { const owner = el('span', 'row-sub instance-owner', `${accessLabel(sandbox)} · ${sandbox.owner}`); owner.title = sandbox.owner || ''; nameCell.append(owner); }
    const statusCell = el('td'); statusCell.append(badge(sandbox.observed), el('span', 'row-sub', labels[lower(sandbox.readiness)] || sandbox.readiness || '等待就绪检查'));
    const nodeCell = el('td'); nodeCell.append(el('span', 'node-name', nodeFor(sandbox.node_id)?.name || short(sandbox.node_id)), el('span', 'row-sub', `${sandbox.runtime} · ${sandbox.environment?.arch || '—'}`));
    const configCell = el('td', 'resource-text', `${sandbox.resources?.vcpu || 0} vCPU · ${(sandbox.resources?.memory_mib || 0) / 1024} GiB`);
    const actionCell = el('td'); const actions = el('div', 'row-actions'); const open = el('button', 'text-button', '打开'); open.addEventListener('click', () => select(sandbox.id)); actions.append(open); actions.append(actionButton(sandbox, lower(sandbox.observed) === 'stopped' ? 'start' : 'stop')); actionCell.append(actions);
    row.append(nameCell, statusCell, nodeCell, configCell, actionCell); container.append(row);
  }
}
function renderNodes() {
  const container = $('node-cards'); const signature = JSON.stringify([app.data.nodes, isOwner(), canWrite(), app.connected, [...app.busy].filter(key => key.startsWith('probe:'))]); if (app.nodeSignature === signature) return; app.nodeSignature = signature; const focused = container.contains(document.activeElement) ? document.activeElement?.id : null; container.replaceChildren();
  if (!app.data.nodes.length) { const empty = el('div', 'panel empty node-empty'); empty.append(icon('box', 'empty-icon'), el('h3', '', '接入你的第一台计算节点'), el('p', '', isOwner() ? '在你的 Mac 或 Linux 机器上运行一条命令，即可接入当前工作空间。' : '工作空间管理员接入计算节点后，你就可以在这里创建工作环境。')); if (isOwner()) { const button = el('button', 'button primary', '添加节点'); button.addEventListener('click', openNodePair); empty.append(button); } container.append(empty); return; }
  for (const node of app.data.nodes) {
    const state = nodeDisplayState(node); const card = el('article', 'panel node-card'); const header = el('div', 'node-card-head'); header.append(el('h3', '', node.name), badge(state.state, state.label));
    const list = el('dl'); for (const [label, value] of [['节点 ID', node.id], ['归属项目', node.project], ['最近心跳', time(node.last_seen)], ['归属', node.owner_kind === 'project' ? '项目共享节点' : node.owner || '—']]) list.append(el('dt', '', label), el('dd', '', value)); card.append(header, list);
    if (node.status) { const status = node.status, limits = status.limits || node.limits || {}, capacity = status.capacity || {}; const resources = el('div', 'node-capacity'); resources.append(el('span', '', `${capacity.allocated_vcpu ?? 0} / ${limits.max_vcpu ?? '—'} vCPU 已分配`), el('span', '', `${((capacity.allocated_memory_mib || 0) / 1024).toFixed(1)} / ${(limits.max_memory_mib || 0) / 1024} GiB 内存`), el('span', '', `宿主磁盘可用 ${bytes(capacity.disk_free_bytes)} · 最少保留 ${limits.min_free_disk_gib ?? '—'} GiB`)); if (capacity.reserved_vcpu || capacity.reserved_memory_mib) resources.append(el('span', '', `处理中预留 ${capacity.reserved_vcpu || 0} vCPU · ${((capacity.reserved_memory_mib || 0) / 1024).toFixed(1)} GiB`)); card.append(resources); if (status.reason) card.append(el('p', 'field-help', status.reason)); }
    for (const cap of node.capabilities || []) card.append(el('div', 'capability', `${cap.runtime} / ${cap.arch} · ${cap.available ? '可用' : '不可用'} · ${cap.network_isolation ? '已报告网络隔离' : '隔离未验证'}${cap.reason ? ` · ${cap.reason}` : ''}`)); container.append(card);
    const actions = el('div', 'node-card-actions'); const create = el('button', 'button secondary compact', '创建 VM'); create.id = `node-create-${node.id}`; create.disabled = !canWrite() || !app.connected || !usableNode(node); create.addEventListener('click', () => openCreate(node.id)); actions.append(create); if (isOwner() && node.owner_kind === 'project' && nodeRuntimeReady(node)) { const check = el('button', 'text-button', app.busy.has(`probe:${node.id}`) ? '检查中…' : '检查连接'); check.id = `node-probe-${node.id}`; check.disabled = app.busy.has(`probe:${node.id}`); check.addEventListener('click', () => checkNodeAccess(node.id, check)); actions.append(check); } card.append(actions);
  }
  if (focused) document.getElementById(focused)?.focus();
}

// Pairing state is scoped to the current person and project. Only the public
// session ID is persisted; CSRs, tokens and device keys stay out of the browser.
const nodePlatforms = [
  {target: 'darwin/arm64', os: 'darwin', arch: 'arm64', buttonId: 'node-platform-darwin-arm64', statusId: 'node-platform-status-darwin-arm64', label: 'macOS · Apple Silicon', help: '安装固定版本 hbx 与专属轻量隔离环境（Apple Virtualization）；不接管已有 VM，关闭终端后后台守护进程继续运行。'},
  {target: 'linux/amd64', os: 'linux', arch: 'amd64', buttonId: 'node-platform-linux-amd64', statusId: 'node-platform-status-linux-amd64', label: 'Linux · x86_64 (KVM)', help: '安装固定版本 hbx 并建立节点连接；运行 VM 需宿主管理员预置 /dev/kvm、Firecracker 宿主 helper 及签名匹配的内核与镜像（未预置时仅可连通探针）。紧急停机可在宿主机执行 hbx node panic-stop <sandbox-id>（需相应宿主权限）。'},
  {target: 'linux/arm64', os: 'linux', arch: 'arm64', buttonId: 'node-platform-linux-arm64', statusId: 'node-platform-status-linux-arm64', label: 'Linux · ARM64 (KVM)', help: '安装固定版本 hbx 并建立节点连接；运行 VM 需宿主管理员预置 /dev/kvm、Firecracker 宿主 helper 及签名匹配的内核与镜像（未预置时仅可连通探针）。紧急停机可在宿主机执行 hbx node panic-stop <sandbox-id>（需相应宿主权限）。'},
];
const nodePair = {session: null, busy: false, polling: false, timer: null, installedCLI: false, selected: null, claimsSignature: '', origin: '', request: 0, probeAttempt: null, probeError: '', missingSession: false, platform: 'darwin/arm64', supportedTargets: ['darwin/arm64'], bootstrapUnavailable: false, sessionUnavailable: false};
function parseSupportedTargets(bootstrap) {
  if (!bootstrap || typeof bootstrap !== 'object') return [];
  const valid = new Set(nodePlatforms.map(item => item.target));
  if (Object.prototype.hasOwnProperty.call(bootstrap, 'supported_targets')) {
    if (!Array.isArray(bootstrap.supported_targets)) return [];
    return [...new Set(bootstrap.supported_targets.filter(target => typeof target === 'string' && valid.has(target)))];
  }
  // Legacy single-Mac bootstrap omits supported_targets and carries a top-level release object.
  if (bootstrap.release && typeof bootstrap.release === 'object' && !Array.isArray(bootstrap.release)) {
    return ['darwin/arm64'];
  }
  return [];
}
function selectedNodePlatform() {
  return nodePlatforms.find(item => item.target === nodePair.platform) || nodePlatforms[0];
}
function isNodePlatformSupported(target = nodePair.platform) {
  return Array.isArray(nodePair.supportedTargets) && nodePair.supportedTargets.includes(target);
}
function activeNodePairCommand() {
  const session = nodePair.session;
  const state = session?.state;
  if (!session || ['approved', 'enrolled', 'cancelled', 'expired'].includes(state)) return '';
  if (nodePair.busy || nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || !isNodePlatformSupported()) return '';
  return nodePairCommand(nodePair.origin, session.id, nodePair.installedCLI);
}
function platformLabelForClaim(claim) {
  if (!claim || !claim.os || !claim.arch) return '';
  const target = `${claim.os}/${claim.arch}`;
  const known = nodePlatforms.find(item => item.target === target);
  if (known) return known.label;
  const osName = claim.os === 'darwin' ? 'macOS' : claim.os === 'linux' ? 'Linux' : claim.os;
  return `${osName} · ${claim.arch}`;
}
function sessionPlatformLabel(session) {
  if (!session) return '';
  const claims = Array.isArray(session.claims) ? session.claims : [];
  const claim = session.approved_attempt_id
    ? claims.find(item => item.attempt_id === session.approved_attempt_id)
    : (claims.length === 1 ? claims[0] : null);
  if (claim) return platformLabelForClaim(claim);
  const caps = Array.isArray(session.node?.capabilities) ? session.node.capabilities : [];
  const cap = caps.find(item => item.available) || caps[0];
  if (cap?.runtime === 'mac-vz') return platformLabelForClaim({os: 'darwin', arch: cap.arch || 'arm64'});
  if (cap?.runtime === 'linux-firecracker' && cap.arch) return platformLabelForClaim({os: 'linux', arch: cap.arch});
  return '';
}
function selectNodePlatform(target) {
  if (!nodePlatforms.some(item => item.target === target)) return;
  nodePair.platform = target;
  renderNodePair();
}
function renderNodePlatforms(approved, finished) {
  const badgeNode = $('node-platform-badge');
  if (approved || finished) {
    const actual = sessionPlatformLabel(nodePair.session);
    text('node-platform-badge', actual);
    badgeNode.hidden = !actual;
  } else if (nodePair.bootstrapUnavailable || nodePair.sessionUnavailable) {
    text('node-platform-badge', '');
    badgeNode.hidden = true;
  } else {
    text('node-platform-badge', selectedNodePlatform().label);
    badgeNode.hidden = false;
  }
  const active = selectedNodePlatform();
  const supportedSet = new Set(nodePair.bootstrapUnavailable ? [] : (nodePair.supportedTargets || []));
  for (const item of nodePlatforms) {
    const button = $(item.buttonId);
    const supported = supportedSet.has(item.target);
    button.setAttribute('aria-pressed', String(item.target === active.target));
    button.classList.toggle('is-supported', supported);
    text(item.statusId, nodePair.bootstrapUnavailable ? '服务暂不可用' : supported ? '已发布 · 可接入' : '未发布 · 暂不可用');
  }
  const activeSupported = supportedSet.has(active.target);
  if (nodePair.bootstrapUnavailable) {
    text('node-platform-help', '节点安装服务尚未配置或暂不可用，请待部署管理员配置后点击「重新检查」。');
  } else if (!activeSupported) {
    text('node-platform-help', `当前服务端尚未发布 ${active.label} 安装包，暂不可通过本弹窗生成或复制该平台接入命令；请切换至已发布平台，或联系部署管理员发布对应目标构建。`);
  } else {
    text('node-platform-help', active.help);
  }
}
function nodePairKey() { return `hybrid-node-pair:${app.user?.project || ''}:${app.user?.subject || ''}`; }
function savedNodePair() { try { const value = localStorage.getItem(nodePairKey()); return /^[a-z][a-z0-9-]{0,62}$/.test(value || '') ? value : ''; } catch { return ''; } }
function rememberNodePair(id) {
  try {
    const key = nodePairKey();
    if (id) localStorage.setItem(key, id);
    else if (typeof localStorage.removeItem === 'function') localStorage.removeItem(key);
    else localStorage.setItem(key, '');
  } catch { /* Session progress remains usable without browser storage. */ }
}
function nodeDisplayState(node) {
  if (node.revoked) return {state: 'revoked', label: '身份已撤销'};
  if (!nodeOnline(node)) return {state: 'offline', label: '离线'};
  if (usableNode(node)) return {state: 'ready', label: '可创建 VM'};
  if (node.setup?.state === 'failed') return {state: 'failed', label: '安装需要处理'};
  if (nodeRuntimeReady(node) && !nodeAccessReady(node)) return {state: 'notready', label: '待验证访问连接'};
  return {state: 'notready', label: '已连接，待准备'};
}
function nodePairCommand(origin, id, installed = false) {
  let url; try { url = new URL(origin); } catch { return ''; }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || url.pathname !== '/' || !/^[a-z][a-z0-9-]{0,62}$/.test(id || '')) return '';
  const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
  const args = `--server ${quote(url.origin)} --pair ${quote(id)}`;
  return installed ? `hbx node connect ${args}` : `curl -fsSL ${quote(url.origin + '/downloads/install.sh')} | sh -s -- --connect ${args}`;
}
function renderNodePending() {
  const visible = isOwner() && Boolean(savedNodePair()); $('node-pending').hidden = !visible;
  if (visible) text('node-pending-note', nodePair.session?.node_id ? '机器身份已建立，继续查看安装与连接检查。' : '关闭面板不会取消接入，可以随时继续查看。');
}
function pairError(message) { text('node-pair-error', message || ''); $('node-pair-error').hidden = !message; }
function pairFeedback(message) { text('node-pair-feedback', message || ''); $('node-pair-feedback').hidden = !message; }
function closeNodePair() { clearTimeout(nodePair.timer); nodePair.timer = null; $('node-dialog').close(); $('node-add-open').focus(); }
function scheduleNodePair() {
  clearTimeout(nodePair.timer);
  if (!$('node-dialog').open || !isOwner() || !nodePair.session || nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || ['expired', 'cancelled'].includes(nodePair.session?.state) || nodePair.session?.node && usableNode(nodePair.session.node)) return;
  nodePair.timer = setTimeout(() => { if (typeof document.visibilityState === 'string' && document.visibilityState === 'hidden') scheduleNodePair(); else void pollNodePair(); }, 2000);
  nodePair.timer.unref?.();
}
function setNodePairSession(value, reset = false) {
  nodePair.session = value; rememberNodePair(value.id);
  nodePair.missingSession = false;
  nodePair.bootstrapUnavailable = false;
  nodePair.sessionUnavailable = false;
  if (reset) { nodePair.selected = null; nodePair.claimsSignature = ''; nodePair.probeAttempt = null; nodePair.probeError = ''; $('node-key-confirm').checked = false; const limits = value.limits || {}; for (const [id, number] of [['node-limit-cpu', limits.max_vcpu || 4], ['node-limit-memory', (limits.max_memory_mib || 4096) / 1024], ['node-limit-vms', limits.max_vms || 2], ['node-limit-disk', limits.max_disk_gib || 20], ['node-limit-free', limits.min_free_disk_gib || 20]]) $(id).value = String(number); }
  if (['cancelled', 'expired'].includes(value.state)) rememberNodePair('');
  renderNodePair(); renderNodePending();
}
async function openNodePair() {
  if (!isOwner() || !app.connected || nodePair.busy) return;
  if (!$('node-dialog').open) { $('node-dialog').showModal(); $('node-dialog-close').focus(); }
  pairError(''); pairFeedback('');
  const request = ++nodePair.request;
  nodePair.busy = true;
  nodePair.bootstrapUnavailable = false;
  nodePair.sessionUnavailable = false;
  nodePair.missingSession = false;
  nodePair.session = null;
  nodePair.claimsSignature = '';
  nodePair.selected = null;
  renderNodePair();
  try {
    let bootstrap;
    try {
      bootstrap = await api('/api/node-onboarding/bootstrap');
    } catch (error) {
      if (request !== nodePair.request) return;
      nodePair.bootstrapUnavailable = true;
      nodePair.supportedTargets = [];
      nodePair.session = null;
      pairError(error.status === 503 ? '节点安装服务尚未配置或暂不可用，请联系部署管理员。' : error.message);
      return;
    }
    if (request !== nodePair.request) return;
    nodePair.supportedTargets = parseSupportedTargets(bootstrap);
    if (nodePair.supportedTargets.length && !nodePair.supportedTargets.includes(nodePair.platform)) {
      nodePair.platform = nodePair.supportedTargets[0];
    }
    nodePair.origin = location.origin;
    const saved = savedNodePair();
    const session = saved ? await api(`/api/enrollment-sessions/${saved}`) : await api('/api/enrollment-sessions', {project: app.user.project, ttl_seconds: 600});
    if (request !== nodePair.request) return;
    setNodePairSession(session, true);
  } catch (error) {
    if (request === nodePair.request) {
      nodePair.session = null;
      if ([404, 410].includes(error.status) && savedNodePair()) {
        nodePair.missingSession = true;
        rememberNodePair('');
        pairError(error.message || '之前的配对会话已失效，请重新生成命令。');
      } else {
        nodePair.sessionUnavailable = true;
        pairError(error.status === 503 ? '配对服务暂时不可用，请稍后重试。' : error.message);
      }
    }
  }
  finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); scheduleNodePair(); } }
}
async function newNodePair() {
  if (!isOwner() || nodePair.busy) return;
  // An unconfirmed request may already exist; stop it explicitly before creating
  // a replacement. An approved/enrolled node must never be cancelled here.
  const previous = nodePair.session;
  if (previous && !['expired', 'cancelled'].includes(previous.state)) return;
  rememberNodePair(''); nodePair.session = null; nodePair.claimsSignature = ''; nodePair.selected = null;
  await openNodePair();
}
async function pollNodePair() {
  if (nodePair.polling || !nodePair.session || !isOwner() || !$('node-dialog').open) return;
  nodePair.polling = true; const request = nodePair.request, id = nodePair.session.id;
  try {
    const value = await api(`/api/enrollment-sessions/${id}`);
    if (request !== nodePair.request || nodePair.session?.id !== id) return;
    if (value.node && usableNode(value.node)) nodePair.probeError = '';
    setNodePairSession(value); pairError(nodePair.probeError);
    const node = value.node;
    if (node && nodeRuntimeReady(node) && !nodeAccessReady(node) && nodePair.probeAttempt !== node.id && !nodePair.busy) {
      nodePair.probeAttempt = node.id; nodePair.busy = true; renderNodePair();
      try { await api(`/api/nodes/${node.id}/probe`, {}); if (request === nodePair.request) { setNodePairSession(await api(`/api/enrollment-sessions/${id}`)); await refresh(); } }
      catch (error) { if (request === nodePair.request) { nodePair.probeError = `访问连接尚未通过：${error.message}`; pairError(nodePair.probeError); } }
      finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); } }
    }
  } catch (error) { if (request === nodePair.request) pairError(error.message); }
  finally { nodePair.polling = false; scheduleNodePair(); }
}
function renderNodeClaims(session) {
  const claims = session.claims || []; const signature = JSON.stringify(claims);
  if (signature === nodePair.claimsSignature) return;
  nodePair.claimsSignature = signature;
  if (!claims.some(claim => claim.attempt_id === nodePair.selected)) { nodePair.selected = claims[0]?.attempt_id || null; $('node-key-confirm').checked = false; }
  const list = $('node-claims'); list.replaceChildren();
  for (const claim of claims) {
    const card = el('label', 'node-claim'); const radio = el('input'); radio.type = 'radio'; radio.name = 'node-claim'; radio.value = claim.attempt_id; radio.checked = claim.attempt_id === nodePair.selected;
    radio.addEventListener('change', () => { nodePair.selected = claim.attempt_id; $('node-key-confirm').checked = false; renderNodePair(); });
    const detail = el('span', 'node-claim-detail'); detail.append(el('strong', '', claim.hostname || claim.name), el('span', 'muted', `${claim.os === 'darwin' ? 'macOS' : claim.os === 'linux' ? 'Linux' : claim.os} · ${claim.arch} · ${claim.name}`));
    const code = el('span', 'node-verification'); code.append(el('small', '', '核对终端验证码'), el('code', '', claim.verification_code));
    const fingerprint = el('span', 'node-fingerprint'); fingerprint.append(el('small', '', '设备密钥 SHA-256'), el('code', '', claim.fingerprint));
    detail.append(fingerprint); card.append(radio, detail, code); list.append(card);
  }
}
function renderNodePair() {
  const session = nodePair.session, state = session?.state, approved = ['approved', 'enrolled'].includes(state), finished = ['cancelled', 'expired'].includes(state), node = session?.node;
  const ready = Boolean(node && usableNode(node));
  const unavailable = nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || nodePair.missingSession;
  text('node-pair-project', `${app.user?.project || '当前工作空间'} · 共享算力池`);
  renderNodePlatforms(approved, finished);
  $('node-command-section').hidden = approved || finished || unavailable;
  $('node-claims-section').hidden = approved || finished || unavailable || !session?.claims?.length;
  $('node-progress-section').hidden = !approved && !finished;
  $('node-step-command').classList.toggle('complete', !unavailable && (Boolean(session?.claims?.length) || approved));
  $('node-step-confirm').classList.toggle('complete', !unavailable && approved);
  $('node-step-ready').classList.toggle('complete', !unavailable && ready);
  for (const [id, active] of [['node-step-command', !unavailable && !approved && !session?.claims?.length], ['node-step-confirm', !unavailable && !approved && Boolean(session?.claims?.length)], ['node-step-ready', !unavailable && approved]]) { $(id).classList.toggle('active', active && !finished); if (active && !finished) $(id).setAttribute('aria-current', 'step'); else $(id).removeAttribute('aria-current'); }
  const platformSupported = !unavailable && isNodePlatformSupported();
  const command = activeNodePairCommand();
  text('node-install-command', unavailable ? '' : (command || (nodePair.busy ? '正在准备接入命令…' : !platformSupported ? '当前平台尚未发布安装包，暂不可用' : '接入命令尚未生成')));
  text('node-command-mode', nodePair.installedCLI ? '需要安装 CLI？' : '已安装 CLI？');
  $('node-command-mode').disabled = !platformSupported || nodePair.busy || !session;
  $('node-command-copy').disabled = !command;
  const remaining = session ? Math.max(0, Math.ceil((Date.parse(session.expires_at) - Date.now()) / 1000)) : 0;
  text('node-pair-expiry', remaining ? `${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, '0')} 后过期` : session ? '等待更新有效期' : '');
  text('node-waiting-title', session?.claims?.length ? '已发现机器，请核对下方信息' : nodePair.busy && !session ? '正在准备接入' : !platformSupported ? '当前平台暂不可接入' : '等待机器连接');
  text('node-waiting-description', session?.claims?.length ? '复制命令本身不会授权，确认后才会接入。' : !platformSupported ? '请切换到上方已发布的目标平台后运行接入命令。' : '在目标机器终端运行命令后，这里会自动更新。');
  if (session && !approved && !unavailable) renderNodeClaims(session);
  const locked = nodePair.busy || !isOwner() || finished || approved || unavailable;
  for (const id of ['node-limit-cpu', 'node-limit-memory', 'node-limit-vms', 'node-limit-disk', 'node-limit-free', 'node-key-confirm']) $(id).disabled = locked;
  $('node-approve').disabled = locked || !nodePair.selected || !$('node-key-confirm').checked; text('node-approve', nodePair.busy ? '正在确认…' : '确认并接入');
  $('node-pair-cancel').hidden = !session || approved || finished || unavailable; $('node-pair-cancel').disabled = nodePair.busy;
  const showRetry = (approved && !ready) || nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || (!session && !nodePair.missingSession && !nodePair.busy);
  $('node-pair-retry').hidden = !showRetry; $('node-pair-retry').disabled = nodePair.busy;
  $('node-pair-new').hidden = !finished && !nodePair.missingSession; $('node-pair-new').disabled = nodePair.busy;
  $('node-pair-create').hidden = !ready; $('node-pair-create').disabled = !ready || nodePair.busy || !app.connected;
  text('node-pair-done', ready || finished || unavailable ? '关闭' : '稍后继续');
  if (finished) { text('node-result-title', state === 'expired' ? '这次接入已过期' : '这次接入已取消'); text('node-result-description', '现有节点和 VM 不受影响。需要接入时，重新生成命令。'); $('node-install-progress').replaceChildren(); text('node-result-detail', ''); }
  else if (approved) {
    text('node-result-title', ready ? `${node.name} 已准备好` : node?.setup?.state === 'failed' ? '安装需要处理' : '正在准备计算节点');
    text('node-result-description', ready ? '可以在这台计算节点上创建 VM，进入终端并保存工作文件。' : '设备身份已经确认。安装与能力检查可能需要几分钟，可关闭面板稍后继续。');
    const stage = node?.setup?.stage, status = node?.status;
    const phases = [
      ['机器身份已确认', true, false],
      ['安装组件与后台服务', Boolean(status) || stage === 'runtime_check', !status && ['download', 'verify', 'install_service'].includes(stage)],
      ['检查 VM 运行环境与资源', Boolean(node && nodeRuntimeReady(node)), Boolean(status) && !nodeRuntimeReady(node)],
      ['验证终端与文件访问连接', ready, Boolean(node && nodeRuntimeReady(node)) && !ready],
    ];
    const progress = $('node-install-progress'); progress.replaceChildren();
    for (const [label, done, active] of phases) { const item = el('li', done ? 'complete' : active ? 'active' : ''); item.append(el('span', 'node-check-mark', done ? '✓' : active ? '•' : '○'), el('span', '', label), el('small', '', done ? '已完成' : active ? '检查中' : '等待')); progress.append(item); }
    text('node-result-detail', node?.setup?.state === 'failed' ? node.setup.message || '请查看目标机器的安装输出，修复后重新运行同一命令。' : status?.reason || node?.setup?.message || (node ? `最后联系：${time(node.last_seen)}` : '等待目标机器领取设备身份并继续安装。'));
    if (ready) rememberNodePair('');
  }
}
async function approveNodePair(event) {
  event?.preventDefault(); const session = nodePair.session;
  const claim = session?.claims?.find(value => value.attempt_id === nodePair.selected);
  if (!isOwner() || nodePair.busy || !claim || !$('node-key-confirm').checked || !['waiting', 'claimed'].includes(session.state)) return;
  const limits = {max_vcpu: Number($('node-limit-cpu').value), max_memory_mib: Number($('node-limit-memory').value) * 1024, max_vms: Number($('node-limit-vms').value), max_disk_gib: Number($('node-limit-disk').value), min_free_disk_gib: Number($('node-limit-free').value)};
  if (Object.values(limits).some(value => !Number.isSafeInteger(value) || value <= 0)) { pairError('请输入有效的整数资源上限。'); return; }
  nodePair.busy = true; pairError(''); renderNodePair(); const request = nodePair.request;
  try { const value = await api(`/api/enrollment-sessions/${session.id}/approve`, {attempt_id: claim.attempt_id, fingerprint: claim.fingerprint, limits}); if (request === nodePair.request) setNodePairSession(value); }
  catch (error) { if (request === nodePair.request) pairError(error.message); }
  finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); scheduleNodePair(); } }
}
async function cancelNodePair() {
  if (!isOwner() || nodePair.busy || !nodePair.session || !['waiting', 'claimed'].includes(nodePair.session.state)) return;
  nodePair.busy = true; const request = nodePair.request; pairError(''); renderNodePair();
  try { const value = await api(`/api/enrollment-sessions/${nodePair.session.id}/cancel`, {}); if (request === nodePair.request) setNodePairSession(value); }
  catch (error) { if (request === nodePair.request) pairError(error.message); }
  finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); } }
}
async function retryNodePair() { pairError(''); nodePair.probeAttempt = null; nodePair.probeError = ''; if (nodePair.session) { await pollNodePair(); } else await openNodePair(); }
async function checkNodeAccess(id, button) { const key = `probe:${id}`; if (!isOwner() || !app.connected || app.busy.has(key)) return; app.busy.add(key); button.disabled = true; renderNodes(); try { await api(`/api/nodes/${id}/probe`, {}); toast('节点访问连接已通过。'); await refresh(); } catch (error) { showError(error.message); } finally { app.busy.delete(key); if (app.data) renderNodes(); } }

function sizingLimits(node, recipe) {
  const capability = node?.capabilities?.find(c => c.runtime === recipe?.runtime && c.arch === recipe?.arch &&
    c.available && c.network_isolation && c.resource_sizing && c.topology && c.resource_limits);
  if (!capability || !node.status) return null;
  const limits = [capability.topology, capability.resource_limits, node.limits, node.status.limits].filter(Boolean);
  const cpu = Math.min(capability.topology.allocatable_vcpu, ...limits.flatMap(l => [l.max_vcpu_per_vm, l.max_vcpu].filter(v => v > 0)));
  const ram = Math.min(capability.topology.allocatable_memory_mib, ...limits.flatMap(l => [l.max_memory_mib_per_vm, l.max_memory_mib].filter(v => v > 0)));
  return cpu >= 1 && ram >= 512 ? {cpu, ram, firecracker: recipe.runtime === 'linux-firecracker'} : null;
}
function showSizing(prefix, limits) {
  const cpu = $(prefix + '-cpu'), ram = $(prefix + '-ram');
  cpu.max = limits?.cpu ?? ''; ram.max = limits?.ram ?? '';
  text(prefix + '-sizing-help', limits ?
    `单台上限 ${limits.cpu} vCPU / ${limits.ram} MiB。内存以 256 MiB 递增，至少 512 MiB。${limits.firecracker ? ' CPU 支持 1 核或偶数核。' : ''} 提交时检查节点余量。` :
    '节点未上报自定义规格能力。创建仅支持默认 2 vCPU / 2048 MiB。');
}
function readSizing(prefix, limits) {
  const cpu = Number($(prefix + '-cpu').value), ram = Number($(prefix + '-ram').value);
  if (!Number.isInteger(cpu) || cpu < 1 || !Number.isInteger(ram) || ram < 512 || ram % 256) {
    throw new Error('请输入整数 vCPU，内存至少 512 MiB 并按 256 MiB 递增。');
  }
  if (!limits && (cpu !== 2 || ram !== 2048)) throw new Error('该节点仅支持默认 2 vCPU / 2048 MiB。');
  if (limits && (cpu > limits.cpu || ram > limits.ram)) throw new Error('规格超出节点单台上限。');
  if (limits?.firecracker && cpu !== 1 && cpu % 2) throw new Error('Firecracker 支持 1 vCPU 或偶数 vCPU。');
  return {vcpu: cpu, memory_mib: ram};
}
function creationSizing() {
  const node = nodeFor($('vm-node').value);
  return sizingLimits(node, nodeCreation(node));
}
function sandboxSizing(sandbox) {
  return sizingLimits(nodeFor(sandbox.node_id), {runtime: sandbox.runtime, arch: sandbox.environment?.arch});
}
function resizeBlocker(sandbox) {
  if (!app.connected || !nodeOnline(nodeFor(sandbox.node_id))) return '节点当前离线。';
  if (sandbox.desired !== 'stopped' || lower(sandbox.observed) !== 'stopped') return '请先正常停止实例。';
  if (pending(sandbox)) return '请等待当前操作完成。';
  if (!sandboxSizing(sandbox)) return '节点需要上报改配支持。请升级 Agent，Linux 节点还需升级 Host Helper。';
  return '';
}
function openResize(sandbox) {
  if (!canAccess(sandbox, 'delete') || resizeBlocker(sandbox)) return;
  resizing.sandbox = {id: sandbox.id, revision: sandbox.revision};
  resizing.fingerprint = null; resizing.request = crypto.randomUUID();
  $('resize-cpu').value = sandbox.resources.vcpu; $('resize-ram').value = sandbox.resources.memory_mib;
  showSizing('resize', sandboxSizing(sandbox));
  $('resize-error').hidden = true; $('resize-dialog').showModal(); $('resize-cpu').focus();
}
function openCreate(nodeID) {
  if (!canWrite() || !app.connected || !app.data?.nodes.some(usableNode)) return;
  $('vm-node').replaceChildren(); for (const node of app.data.nodes.filter(usableNode)) { const choice = nodeCreation(node); const option = el('option', '', `${node.name} · ${choice.runtime} / ${choice.arch}`); option.value = node.id; $('vm-node').append(option); }
  if (nodeID && app.data.nodes.some(node => node.id === nodeID && usableNode(node))) $('vm-node').value = nodeID;
  $('create-cpu').value = '2'; $('create-ram').value = '2048'; showSizing('create', creationSizing());
  app.createRequest = crypto.randomUUID(); app.createFingerprint = null; $('create-error').hidden = true; $('create-dialog').showModal(); $('vm-name').focus();
}

function operationsFor(id) { return [...(app.data?.operations || [])].filter(op => !id || op.sandbox_id === id).sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 100); }
function renderOperations() {
  const container = $('operation-rows'); const operations = operationsFor(); const signature = JSON.stringify(operations);
  if (app.operationSignature === signature) return; app.operationSignature = signature; container.replaceChildren();
  if (!operations.length) { const row = el('tr'); const cell = el('td', 'empty', '暂无操作记录。'); cell.colSpan = 4; row.append(cell); container.append(row); }
  for (const op of operations) { const row = el('tr'); const name = app.data.sandboxes.find(s => s.id === op.sandbox_id)?.name; const title = el('td'); title.append(el('strong', '', `${labels[op.action] || op.action} · ${name || short(op.sandbox_id)}`), el('small', 'row-sub mono', short(op.id))); const state = el('td'); state.append(badge(op.state)); row.append(title, state, el('td', 'resource-text', time(op.created_at)), el('td', 'operation-detail', op.error || '—')); container.append(row); }
}
function renderDetail() {
  const sandbox = current(); if (!sandbox || !$('detail-dialog').open) return;
  text('detail-title', sandbox.name); $('detail-status').replaceChildren(badge(sandbox.observed)); $('sandbox-reason').hidden = !sandbox.reason; text('sandbox-reason', sandbox.reason || '');
  const blocker = resizeBlocker(sandbox);
  const lifecycleSig = JSON.stringify([sandbox.id, sandbox.revision, sandbox.observed, sandbox.access, app.authorized, app.connected, nodeFor(sandbox.node_id)?.online, sandbox.access_revoked, pending(sandbox), blocker]);
  if (app.lifecycleSignature !== lifecycleSig) {
    app.lifecycleSignature = lifecycleSig;
    const controls = $('detail-lifecycle');
    controls.replaceChildren(actionButton(sandbox, lower(sandbox.observed) === 'stopped' ? 'start' : 'stop'));
    if (canAccess(sandbox, 'delete') && lower(sandbox.observed) === 'stopped') {
      const resize = el('button', 'button secondary', '调整规格');
      resize.type = 'button';
      if (blocker) {
        resize.setAttribute('aria-disabled', 'true');
        resize.title = blocker;
        resize.setAttribute('aria-label', '调整规格。' + blocker);
      }
      resize.addEventListener('click', () => { if (blocker) toast(blocker); else openResize(sandbox); });
      controls.append(resize);
    }
  }
  const info = $('detail-info'); const node = nodeFor(sandbox.node_id); const detailSignature = JSON.stringify([sandbox, node?.name, node?.online]);
  if (app.detailSignature !== detailSignature) { app.detailSignature = detailSignature; info.replaceChildren();
  for (const [key, value] of [['开发环境', sandbox.environment?.id || '默认环境'], ['计算节点', node?.name || short(sandbox.node_id)], ['节点连接', node?.revoked ? '已撤销' : node?.online ? '在线' : '离线'], ['运行环境', `${sandbox.runtime === 'mac-vz' ? 'Mac 原生 VM' : sandbox.runtime} · ${sandbox.environment?.arch || '—'}`], ['工作状态', labels[lower(sandbox.readiness)] || sandbox.readiness || '等待检查'], ['所有者', sandbox.owner || '未记录'], ['我的权限', accessLabel(sandbox)]]) info.append(el('dt', '', key), el('dd', '', value));
  text('detail-node-label', `${node?.name || short(sandbox.node_id)} · ${sandbox.runtime === 'mac-vz' ? 'Mac 原生 VM' : sandbox.runtime}`);
  const technical = $('detail-technical'); technical.replaceChildren(); for (const [key, value] of [['实例 ID', sandbox.id], ['节点 ID', sandbox.node_id], ['期望状态', labels[lower(sandbox.desired)] || sandbox.desired], ['Generation', sandbox.generation], ['启动标识', sandbox.boot_id || '—']]) technical.append(el('dt', '', key), el('dd', 'mono', value));
  $('detail-resources').replaceChildren(); for (const [value, label] of [[sandbox.resources?.vcpu || 0, 'vCPU'], [(sandbox.resources?.memory_mib || 0) / 1024 + ' GiB', '内存'], [(sandbox.resources?.disk_gib ?? '—') + ' GiB', '工作盘']]) { const item = el('div'); item.append(el('strong', '', value), el('span', '', label)); $('detail-resources').append(item); }
  }
  const shareAllowed = canAccess(sandbox, 'share') && !sandbox.access_revoked;
  $('share-open').hidden = !shareAllowed; $('share-open').disabled = !shareAllowed || !app.connected;
  if ($('share-dialog').open && (!shareAllowed || sharing.sandbox !== sandbox.id)) closeShares();
  const ready = app.authorized && isReady(sandbox);
  $('mount-refresh').disabled = !ready || app.busy.has(`mounts:${sandbox.id}`); setButtonContent($('mount-refresh'), 'refresh', app.busy.has(`mounts:${sandbox.id}`) ? '检查中…' : '检查挂载');
  const terminal = app.terminal;
  if (terminal && !terminal.closed && (terminal.identity !== identity(sandbox) || !ready)) void stopTerminal('环境状态或授权已变化，终端已断开。请核对之前的命令结果。');
  $('terminal-toggle').disabled = !canAccess(sandbox, 'use');
  if (!canAccess(sandbox, 'use')) { disposeTerminal(); setTerminalOpen(false); app.mounts.delete(sandbox.id); app.files.delete(sandbox.id); app.fileRequest++; app.fileSignature = null; $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); text('files-status', '查看权限不包含文件内容，请联系所有者获取使用权限。'); }
  $('terminal-connect').disabled = !ready || Boolean(app.terminal && !app.terminal.closed); $('terminal-empty-connect').disabled = !ready; $('overview-connect').disabled = !ready; $('terminal-connect').hidden = Boolean(app.terminal && !app.terminal.closed); $('terminal-disconnect').hidden = !app.terminal || app.terminal.closed; renderTerminalAction();
  text('terminal-hint', !canAccess(sandbox, 'use') ? '你目前仅可查看此实例，请联系所有者获取使用权限。' : ready ? '连接此实例，开始命令行工作。' : lower(sandbox.observed) === 'stopped' ? '启动实例后，即可连接终端。' : '实例就绪且节点在线后，即可连接终端。');
  $('copy-sandbox-id').disabled = !app.authorized;
  let files = app.files.get(sandbox.id); if (files && (files.identity !== identity(sandbox) || !ready)) { app.fileRequest++; app.files.delete(sandbox.id); files = null; app.fileSignature = null; $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); text('files-status', '环境状态或使用权限已变化，请重新获取使用权限并在实例就绪后读取目录。'); }
  renderFileControls(files);
  renderMounts(sandbox); renderDetailOperations(sandbox);
}
function renderDetailOperations(sandbox) {
  const root = $('detail-operations'); const operations = operationsFor(sandbox.id); const signature = JSON.stringify(operations); if (app.detailOperationSignature === signature) return; app.detailOperationSignature = signature; root.replaceChildren();
  if (!operations.length) root.append(el('p', 'muted', '暂无操作记录。'));
  for (const op of operations) { const item = el('article', 'operation-card'); const head = el('div', 'section-title'); head.append(el('strong', '', labels[op.action] || op.action), badge(op.state)); item.append(head, el('small', 'muted', time(op.created_at)), el('p', 'mono muted', short(op.id))); if (op.error) item.append(el('p', 'field-error', op.error)); root.append(item); }
}
function renderMounts(sandbox) {
  const root = $('mount-status'); const record = app.mounts.get(sandbox.id); const filesBusy = app.busy.has(`files:${sandbox.id}`); const signature = JSON.stringify([identity(sandbox), isReady(sandbox), filesBusy, record, sandbox.mounts]); if (app.mountSignature === signature) return; app.mountSignature = signature; root.replaceChildren();
  const valid = record && record.identity === identity(sandbox);
  if (valid && record.error) root.append(el('p', 'field-error', record.error));
  const mounts = valid && !record.error ? record.mounts || [] : sandbox.mounts || [];
  for (const mount of mounts) {
    const measured = valid && !record.error; const historical = measured && !isReady(sandbox); const juicefs = /juicefs/i.test(mount.filesystem || '') || Boolean(mount.dataset); const healthy = mount.mounted && mount.accessible !== false;
    const item = el('article', 'mount-item'); const head = el('div', 'section-title'); const title = el('div', 'mount-title'); title.append(icon('drive'), el('strong', '', juicefs ? 'JuiceFS' : mount.target === '/workspace' ? '工作盘' : '文件系统'));
    head.append(title, badge(!measured || historical ? 'unknown' : healthy ? 'mounted' : 'notready', !measured ? '待检查' : historical ? '历史状态' : !mount.mounted ? '未挂载' : mount.accessible === false ? '无法访问' : '已挂载')); item.append(head, el('p', 'mount-path mono', mount.target));
    const meta = el('p', 'mount-kind', measured ? `${mount.filesystem || '未知格式'} · ${mount.read_only ? '只读' : '可读写'}${mount.required ? ' · 必需挂载' : ''}` : `${mount.dataset || '已配置'} · 尚未验证${mount.required ? ' · 必需挂载' : ''}`); item.append(meta);
    if (measured && !juicefs && Number.isFinite(mount.available_bytes) && Number.isFinite(mount.total_bytes)) {
      const used = Math.max(0, Math.min(mount.total_bytes, mount.total_bytes - mount.available_bytes)); const percentage = mount.total_bytes > 0 ? Math.round(used / mount.total_bytes * 100) : 0; const capacity = el('div', 'mount-capacity'); capacity.append(el('span', '', `已用 ${bytes(used)} · ${percentage}%`), el('span', 'muted', `可用 ${bytes(mount.available_bytes)} / 总计 ${bytes(mount.total_bytes)}`)); item.append(capacity);
      if (mount.total_bytes > 0) { const meter = el('meter', 'storage-meter'); meter.min = 0; meter.max = mount.total_bytes; meter.value = used; meter.setAttribute('aria-label', `工作盘已用 ${bytes(used)}，占 ${percentage}%`); item.append(meter); }
    }
    if (mount.error) item.append(el('p', 'field-error', mount.error));
    if (mount.dataset) item.append(el('p', 'muted', `数据源：${mount.dataset}`));
    if (measured && (juicefs || mount.source)) { const details = el('details', 'mount-diagnostics'); details.append(el('summary', '', '挂载诊断')); if (mount.source) details.append(el('p', 'mono muted', mount.source)); if (juicefs && Number.isFinite(mount.available_bytes)) details.append(el('p', 'muted', `文件系统报告：可用 ${bytes(mount.available_bytes)} / 总计 ${bytes(mount.total_bytes)}。这是 JuiceFS 的逻辑容量，不代表实际磁盘余量。`)); item.append(details); }
    const browseButton = el('button', 'button secondary compact'); browseButton.type = 'button'; setButtonContent(browseButton, 'folder', '浏览文件'); browseButton.disabled = !isReady(sandbox) || filesBusy || !measured || !healthy;
    browseButton.addEventListener('click', () => { changeTab('files', {load: false}); void browse(mount.target); }); item.append(browseButton); root.append(item);
  }
  if (!mounts.length) root.append(el('div', 'storage-empty', measuredEmpty(record, valid)));
  root.append(el('p', 'mount-check-time', valid && !record.error ? `检查于 ${time(record.at)}${!isReady(sandbox) ? ' · 当前不可用，结果仅供参考' : ''}` : record && !valid ? '实例已重启，请重新检查挂载。' : '检查挂载后，显示实例内的真实读写状态。'));
}
function measuredEmpty(record, valid) { return valid && !record.error ? '未发现工作盘或 JuiceFS 挂载。' : '还没有挂载检查结果。'; }

function select(id) {
  if (app.selected !== id) { closeShares(); void stopTerminal(); disposeTerminal(); app.fileRequest++; app.mountSignature = null; app.detailOperationSignature = null; app.lifecycleSignature = null; app.detailSignature = null; app.fileSignature = null; $('file-search').value = ''; $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); setTerminalOpen(false); text('files-status', '选择目录，读取实例内的真实文件。'); }
  app.selected = id; if (!$('detail-dialog').open) { setTerminalOpen(false); $('detail-dialog').showModal(); } renderSandboxes(); renderDetail(); changeTab('overview'); syncRoute(); $('detail-close').focus();
}
function renderWorkspaceLoadingPlaceholders(message = '正在同步当前工作空间数据…') {
  const sRow = el('tr'); const sCell = el('td', 'empty', message); sCell.colSpan = 5; sRow.append(sCell); $('sandbox-rows').replaceChildren(sRow);
  const nCard = el('div', 'panel empty node-empty'); nCard.append(el('p', 'muted', message)); $('node-cards').replaceChildren(nCard);
  const oRow = el('tr'); const oCell = el('td', 'empty', message); oCell.colSpan = 4; oRow.append(oCell); $('operation-rows').replaceChildren(oRow);
}
function renderWorkspaceErrorPlaceholders(message) {
  const makeRetry = () => {
    const btn = el('button', 'button secondary compact', '重试读取');
    btn.type = 'button';
    btn.addEventListener('click', () => { void refresh(); });
    return btn;
  };
  const sRow = el('tr'); const sCell = el('td', 'empty'); sCell.colSpan = 5; sCell.append(el('p', 'field-error', message), makeRetry()); sRow.append(sCell); $('sandbox-rows').replaceChildren(sRow);
  const nCard = el('div', 'panel empty node-empty'); nCard.append(el('p', 'field-error', message), makeRetry()); $('node-cards').replaceChildren(nCard);
  const oRow = el('tr'); const oCell = el('td', 'empty'); oCell.colSpan = 4; oCell.append(el('p', 'field-error', message), makeRetry()); oRow.append(oCell); $('operation-rows').replaceChildren(oRow);
}
function syncConnectionControls() {
  renderWorkspaceSwitcher();
  renderAdminControls();
  renderTeamControls();
  if (app.view === 'members' || membersState.loaded || membersState.loading || membersState.error) renderMembers();
  renderInvites();
  if ($('invite-accept-dialog').open || pendingInvite.token) renderInviteAccept();
}
async function refresh({allowReconcile = true, allowMembersLoad = true, reconcileBudget = null} = {}) {
  if (!app.authorized || app.loading || app.workspaceTransitioning || app.workspaceSwitching || app.reconcilingSession || app.selfMutationInFlight > 0) return false;
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  if (app.identityPendingSync) {
    if (app.syncingIdentity) return false;
    budget.used = true;
    return await syncSessionAfterMembershipChange({
      removedSelf: app.identityPendingRemoved,
      oldProject: app.identityPendingOldProject || app.user?.project || '',
      priorWorkspaces: app.identityPendingPriorWorkspaces,
      reconcileBudget: budget,
    });
  }
  const epoch = app.authEpoch; const seq = ++app.refreshSeq; const limitsRevision = app.limitsRevision;
  app.loading = true; $('refresh').disabled = true; setButtonContent($('refresh'), 'refresh', '同步中'); $('view-sandboxes').setAttribute('aria-busy', 'true');
  try {
    const data = await api('/api/state', undefined, {reconcileBudget: budget});
    if (epoch !== app.authEpoch || seq !== app.refreshSeq || app.workspaceTransitioning || app.workspaceSwitching || app.reconcilingSession || app.selfMutationInFlight > 0 || !app.authorized) return false;
    if (app.identityPendingSync) {
      app.loading = false; $('refresh').disabled = !app.authorized; setButtonContent($('refresh'), 'refresh', '刷新'); $('view-sandboxes').setAttribute('aria-busy', 'false');
      if (app.syncingIdentity) return false;
      budget.used = true;
      return await syncSessionAfterMembershipChange({
        removedSelf: app.identityPendingRemoved,
        oldProject: app.identityPendingOldProject || app.user?.project || '',
        priorWorkspaces: app.identityPendingPriorWorkspaces,
        reconcileBudget: budget,
      });
    }
    const stateProject = typeof data?.project === 'string' ? data.project.trim() : '';
    const userProject = typeof app.user?.project === 'string' ? app.user.project.trim() : '';
    if (app.authMode === 'sso' && stateProject && userProject && stateProject !== userProject) {
      app.loading = false; $('refresh').disabled = !app.authorized; setButtonContent($('refresh'), 'refresh', '刷新'); $('view-sandboxes').setAttribute('aria-busy', 'false');
      if (!consumeReconcileBudget(budget)) {
        app.connected = false;
        const driftMsg = `工作空间会话与状态持续不一致（会话：${userProject}，状态：${stateProject}），请点击重试核对。`;
        showError(driftMsg);
        $('connection').classList.add('stale'); text('connection', '工作空间状态待核对');
        if (!app.data) renderWorkspaceErrorPlaceholders(driftMsg);
        disableActions();
        return false;
      }
      return await reconcileSessionFromServer('检测到工作空间会话已在其他页面切换，正在同步最新工作空间…', {reconcileBudget: budget});
    }
    if (limitsRevision !== app.limitsRevision && app.data) data.limits = app.data.limits;
    data.nodes ||= []; data.sandboxes ||= []; data.operations ||= []; data.storage ||= [];
    app.data = data;
    for (const cache of [app.files, app.mounts]) { for (const id of cache.keys()) if (!canAccess(data.sandboxes.find(box => box.id === id), 'use')) cache.delete(id); }
    app.connected = true; app.lastUpdated = new Date();
    renderMetrics(); renderSandboxes(); renderNodes(); renderOperations();
    if (app.selected && !current()) {
      const removed = app.selected; closeShares(); void stopTerminal('实例访问已撤销，终端已断开。'); disposeTerminal();
      app.fileRequest++; app.files.delete(removed); app.mounts.delete(removed);
      $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); app.selected = null; $('detail-dialog').close();
    }
    renderDetail(); if ($('share-dialog').open) renderShareControls();
    syncConnectionControls();
    $('connection').replaceChildren(el('span', 'live-dot'), document.createTextNode(`已连接 · ${new Date().toLocaleTimeString('zh-CN', {hour12: false})}`));
    $('connection').classList.remove('stale');
    text('refresh-note', '每 3 秒同步一次 · 状态来自节点上报');
    showError('');
    if (allowMembersLoad && app.view === 'members' && supportsWorkspaces() && !isProjectBlocked()) {
      const needMembers = !membersState.loaded && !membersState.loading && !membersState.unsupported;
      const needInvites = isOwner() && !invitesState.loaded && !invitesState.loading && !invitesState.unsupported;
      if (needMembers || needInvites) void loadMembersView({reconcileBudget: budget});
    }
    if (app.authMode === 'sso' && app.telemetryEnabled) void refreshWorkspaceTelemetry({reconcileBudget: budget});
    return true;
  } catch (error) {
    if (epoch !== app.authEpoch || seq !== app.refreshSeq || app.workspaceTransitioning || app.reconcilingSession) return false;
    app.connected = false; showError(error.message);
    $('connection').classList.add('stale');
    text('connection', app.authorized ? '连接中断 · 状态可能已过期' : '需要重新登录');
    text('refresh-note', app.lastUpdated ? `最近成功同步 ${time(app.lastUpdated)} · 请刷新重试` : '尚未取得当前工作空间状态，请重试');
    if (!app.data) {
      text('result-count', '状态读取失败');
      renderWorkspaceErrorPlaceholders(`当前工作空间状态读取失败：${error.message}`);
    }
    disableActions();
    if (app.terminal && !app.terminal.closed) void stopTerminal('控制面连接中断，结果可能未知；不会自动重连。');
    return false;
  } finally {
    if (epoch === app.authEpoch && seq === app.refreshSeq) {
      app.loading = false; $('refresh').disabled = !app.authorized; setButtonContent($('refresh'), 'refresh', '刷新'); $('view-sandboxes').setAttribute('aria-busy', 'false');
    }
  }
}
async function lifecycle(sandbox, action) {
  const target = app.data?.sandboxes.find(value => value.id === sandbox?.id);
  if (!target || !canAccess(target, 'manage') || !app.connected || pending(target)) return;
  app.busy.add(sandbox.id); renderSandboxes(); renderDetail();
  try { const operation = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/${action}`, {request_id: crypto.randomUUID()}); toast(`${sandbox.name}：${labels[action]}请求已提交。`); if (operation.id && app.data) app.data.operations.unshift(operation); await refresh(); }
  catch (error) { showError(error.message); toast(error.message); }
  finally { app.busy.delete(sandbox.id); renderSandboxes(); renderDetail(); }
}
function changeView(view) {
  if (!['sandboxes', 'nodes', 'operations', 'members'].includes(view)) return;
  if (view === 'members' && !supportsWorkspaces()) view = 'sandboxes';
  const previousView = app.view;
  if (previousView === 'members' && view !== 'members') clearLatestInvite();
  app.view = view;
  const names = {
    sandboxes: ['实例', '打开环境，继续工作。'],
    nodes: ['计算节点', '统一管理节点身份、运行时能力与连接状态。'],
    operations: ['操作记录', '跟踪提交到节点的每一次操作。'],
    members: ['成员与邀请', '管理当前工作空间的成员角色、邀请链接与资源用量。']
  };
  for (const name of Object.keys(names)) $('view-' + name).hidden = name !== view;
  document.querySelectorAll('[data-view]').forEach(button => { const active = button.dataset.view === view; button.classList.toggle('active', active); if (active) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current'); });
  text('page-title', names[view][0]); text('breadcrumb', names[view][0]); text('page-subtitle', names[view][1]);
  $('create-open').hidden = view === 'operations' || view === 'members';
  renderAdminControls(); syncRoute();
  if (view === 'members' && app.authorized && supportsWorkspaces()) {
    renderMembers(); renderInvites();
    if (!isProjectBlocked()) void loadMembersView();
  }
}
function changeTab(tab, {load = true} = {}) { app.tab = tab; document.querySelectorAll('[data-tab]').forEach(button => { const active = button.dataset.tab === tab; button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1; $('panel-' + button.dataset.tab).hidden = !active; }); if (load && tab === 'files' && current() && isReady(current())) { const files = app.files.get(app.selected); if (files?.identity === identity(current())) renderFiles(files); else void browse('/workspace'); } if (tab === 'storage' && current() && app.mounts.get(app.selected)?.identity !== identity(current()) && isReady(current())) void checkMounts(); syncRoute(); }

function clampTerminalRatio(value) { const ratio = Number(value); return Number.isFinite(ratio) ? Math.min(65, Math.max(30, ratio)) : 45; }
function setTerminalRatio(value, persist = false) {
  app.terminalRatio = clampTerminalRatio(value); $('workspace-split').style.setProperty('--terminal-width', `${app.terminalRatio}%`); $('workspace-resizer').setAttribute('aria-valuenow', String(Math.round(app.terminalRatio))); $('workspace-resizer').setAttribute('aria-valuetext', `终端占 ${Math.round(app.terminalRatio)}%`);
  if (persist) { try { localStorage.setItem('hybrid-terminal-width', String(app.terminalRatio)); } catch { /* Layout still works when local storage is unavailable. */ } }
  fitTerminal(); return app.terminalRatio;
}
function fitTerminal(terminal = app.terminal) {
  if (!terminal || terminal.closed || !app.terminalOpen) return false;
  const bounds = $('terminal-host').getBoundingClientRect(); if (bounds.width < 80 || bounds.height < 40) return false;
  try { terminal.fit.fit(); return true; } catch { return false; }
}
function renderTerminalAction() {
  const connected = Boolean(app.terminal?.ready && !app.terminal.closed); const button = $('overview-connect');
  button.classList.toggle('primary', !connected); button.classList.toggle('secondary', connected);
  setButtonContent(button, 'terminal', connected ? app.terminalOpen ? '聚焦终端' : '返回终端' : '进入终端');
}
function setTerminalOpen(open, {focus = false} = {}) {
  app.terminalOpen = Boolean(open); $('workspace-split').classList.toggle('terminal-open', app.terminalOpen); $('terminal-toggle').setAttribute('aria-expanded', String(app.terminalOpen)); text('terminal-toggle-label', app.terminalOpen ? '收起终端' : '打开终端'); renderTerminalAction();
  if (app.terminalOpen) { fitTerminal(); if (focus) { if (app.terminal?.ready) app.terminal.term.focus(); else $('terminal-connect').focus(); } }
  else if (focus) $('terminal-toggle').focus();
}
function resizeTerminalByKey(event) {
  let value; if (event.key === 'ArrowLeft') value = app.terminalRatio - (event.shiftKey ? 5 : 2); if (event.key === 'ArrowRight') value = app.terminalRatio + (event.shiftKey ? 5 : 2); if (event.key === 'Home') value = 30; if (event.key === 'End') value = 65;
  if (value !== undefined) { event.preventDefault(); setTerminalRatio(value, true); }
}
function initTerminalLayout() {
  let stored; try { stored = localStorage.getItem('hybrid-terminal-width'); } catch { /* Optional preference. */ }
  setTerminalRatio(stored === null || stored === undefined ? 45 : stored); setTerminalOpen(false);
  const resizer = $('workspace-resizer'); let dragging = null;
  resizer.addEventListener('pointerdown', event => { if (event.button !== 0 || !app.terminalOpen) return; event.preventDefault(); dragging = event.pointerId; resizer.setPointerCapture(event.pointerId); $('workspace-split').classList.add('is-resizing'); });
  resizer.addEventListener('pointermove', event => { if (dragging !== event.pointerId) return; const bounds = $('workspace-split').getBoundingClientRect(); if (bounds.width > 0) setTerminalRatio((event.clientX - bounds.left) / bounds.width * 100); });
  const finish = event => { if (dragging !== event.pointerId) return; dragging = null; $('workspace-split').classList.remove('is-resizing'); setTerminalRatio(app.terminalRatio, true); };
  resizer.addEventListener('pointerup', finish); resizer.addEventListener('pointercancel', finish); resizer.addEventListener('lostpointercapture', finish); resizer.addEventListener('dblclick', () => setTerminalRatio(45, true)); resizer.addEventListener('keydown', resizeTerminalByKey);
  window.addEventListener('resize', () => fitTerminal());
}

// The terminal is mounted once per detail workspace, never during state polling.
function encodeBytes(bytes) { let value = ''; for (const byte of bytes) value += String.fromCharCode(byte); return btoa(value); }
function decodeBytes(value) { return Uint8Array.from(atob(value), char => char.charCodeAt(0)); }
function setupTerminal() {
  if (typeof Terminal !== 'function' || !window.FitAddon) throw new Error('本地终端组件未加载，请检查服务静态资源。');
  $('terminal-empty').hidden = true; $('terminal-host').hidden = false;
  const term = new Terminal({cursorBlink: true, fontSize: 13, fontFamily: '"SFMono-Regular", Menlo, Consolas, monospace', scrollback: 3000, theme: {background: '#1d2a22', foreground: '#f0f0e1', cursor: '#ef966f', selectionBackground: '#50624f'}, allowProposedApi: false, screenReaderMode: true});
  const fit = new FitAddon.FitAddon(); term.loadAddon(fit); term.open($('terminal-host')); term.options.disableStdin = true;
  if (term.textarea) term.textarea.setAttribute('aria-label', '实例交互终端输入');
  const terminal = {term, fit, transport: app.authMode === 'sso' ? 'websocket' : 'http', id: null, sandbox: app.selected, identity: identity(current()), cursor: 0, closed: false, ready: false, sending: Promise.resolve(), receiving: Promise.resolve(), pendingBytes: 0, pendingOutputBytes: 0, pendingOutputFrames: 0, pollTimer: null, resizeTimer: null, abort: new AbortController()};
  term.onData(data => sendInput(terminal, new TextEncoder().encode(data)));
  term.onBinary(data => sendInput(terminal, Uint8Array.from(data, char => char.charCodeAt(0))));
  term.onResize(({cols, rows}) => { if ((!terminal.id && terminal.transport !== 'websocket') || terminal.closed || !terminal.ready) return; clearTimeout(terminal.resizeTimer); terminal.resizeTimer = setTimeout(() => { queueTerminal(terminal, 'resize', {cols: Math.min(500, Math.max(20, cols)), rows: Math.min(200, Math.max(5, rows))}); }, 100); });
  terminal.observer = new ResizeObserver(() => fitTerminal(terminal)); terminal.observer.observe($('terminal-host')); app.terminal = terminal; fitTerminal(terminal); term.resize(Math.min(500, Math.max(20, term.cols)), Math.min(200, Math.max(5, term.rows))); return terminal;
}
function disposeTerminal() { const terminal = app.terminal; if (!terminal) return; terminal.closed = true; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); closeTerminalSocket(terminal); terminal.observer?.disconnect(); terminal.term.dispose(); app.terminal = null; $('terminal-host').replaceChildren(); $('terminal-host').hidden = true; $('terminal-empty').hidden = false; text('terminal-status', '未连接'); renderTerminalAction(); }
async function connectTerminal() {
  setTerminalOpen(true, {focus: true});
  if (!isReady(current()) || !app.authorized || app.terminal && !app.terminal.closed) return;
  disposeTerminal(); let terminal;
  try {
    terminal = setupTerminal(); renderDetail(); text('terminal-status', '正在连接…'); text('terminal-message', '正在建立到 Guest 的授权 PTY 会话…');
    if (terminal.transport === 'websocket') { connectTerminalSocket(terminal); return; }
    const result = await api(`/api/sandboxes/${encodeURIComponent(terminal.sandbox)}/terminal`, {cols: terminal.term.cols, rows: terminal.term.rows}); terminal.id = result.session_id; terminal.cursor = result.cursor || 0; if (!terminal.id) throw new Error('服务未返回终端会话 ID。'); if (terminal.closed || app.terminal !== terminal) { await api(`/api/terminals/${encodeURIComponent(terminal.id)}/close`, {}); return; } void pollTerminal(terminal);
  }
  catch (error) { if (terminal) await stopTerminal(`连接未完成：${error.message}`, terminal); else { text('terminal-status', '连接失败'); text('terminal-message', error.message); } }
}
function sendSocketFrame(terminal, event) {
  const socket = terminal.socket; const frame = JSON.stringify(event);
  if (terminal.closed || !socket || socket.readyState !== 1) throw new Error('连接不可写，输入结果 Unknown。');
  if (socket.bufferedAmount + new TextEncoder().encode(frame).length > 65536) throw new Error('输入缓冲超过限制，结果 Unknown；不会重发。');
  socket.send(frame);
}
function closeTerminalSocket(terminal) {
  const socket = terminal.socket; if (!socket) return;
  socket.onopen = socket.onmessage = socket.onerror = socket.onclose = null;
  if (socket.readyState === 2 || socket.readyState === 3) return;
  try { if (socket.readyState === 1 && socket.bufferedAmount < 65500) socket.send(JSON.stringify({type: 'close'})); } catch { /* Closing never retries input. */ }
  socket.close();
}
function connectTerminalSocket(terminal) {
  if (typeof WebSocket !== 'function') throw new Error('浏览器不支持交互终端连接。');
  const url = new URL(location.href); url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = `/api/sandboxes/${encodeURIComponent(terminal.sandbox)}/terminal-stream`; url.search = ''; url.hash = '';
  const socket = new WebSocket(url.href); terminal.socket = socket;
  const epoch = app.authEpoch; const csrf = app.csrf; const active = () => !terminal.closed && app.terminal === terminal && epoch === app.authEpoch;
  const failed = message => { if (active()) void stopTerminal(`终端连接中断，结果 Unknown；不会自动重连或重发。${message}`, terminal); };
  socket.onopen = () => { if (!active()) return; try { sendSocketFrame(terminal, {type: 'open', csrf, cols: terminal.term.cols, rows: terminal.term.rows}); } catch (error) { failed(error.message); } };
  socket.onmessage = message => {
    if (!active()) return;
    let event; let size;
    try {
      if (typeof message.data !== 'string' || message.data.length > 128 * 1024) throw new Error('终端帧无效。');
      size = new TextEncoder().encode(message.data).length;
      if (size > 128 * 1024 || terminal.pendingOutputBytes + size > 1024 * 1024 || terminal.pendingOutputFrames >= 128) throw new Error('终端输出超过缓冲限制。');
      event = JSON.parse(message.data);
      if (!event || !['ready', 'output', 'exit'].includes(event.type)) throw new Error('终端事件无效。');
      if (event.type === 'output' && (typeof event.data !== 'string' || event.data.length > 87384 || decodeBytes(event.data).length > 65536)) throw new Error('终端输出帧无效。');
      if (event.type === 'exit' && (!['completed', 'unknown'].includes(event.state) || !Number.isInteger(event.exit_code))) throw new Error('终端退出结果无效。');
    } catch (error) { failed(error.message); return; }
    terminal.pendingOutputBytes += size; terminal.pendingOutputFrames++;
    terminal.receiving = terminal.receiving.then(async () => { if (active()) await applyTerminalEvent(terminal, event); }).catch(error => failed(error.message)).finally(() => { terminal.pendingOutputBytes -= size; terminal.pendingOutputFrames--; });
  };
  socket.onerror = () => failed('网络连接未完成或已失效。');
  socket.onclose = () => {
    if (!active()) return;
    terminal.ready = false; terminal.term.options.disableStdin = true;
    // An exit frame may be waiting behind an xterm write callback. Drain it
    // before classifying a transport close as an unknown guest outcome.
    void terminal.receiving.then(() => { if (active()) failed('未收到完整退出结果。'); });
  };
}
function queueTerminal(terminal, action, body) {
  if (terminal.transport === 'websocket') {
    if (!terminal.closed && terminal.ready) { try { sendSocketFrame(terminal, {type: action, ...body}); } catch (error) { void stopTerminal(`输入或窗口同步失败，结果 Unknown；不会重发。${error.message}`, terminal); } }
    return Promise.resolve();
  }
  terminal.sending = terminal.sending.then(async () => { if (terminal.closed || !terminal.id || !terminal.ready) return; await api(`/api/terminals/${encodeURIComponent(terminal.id)}/${action}`, body); }).catch(error => stopTerminal(`输入或窗口同步失败，结果 Unknown；不会重发。${error.message}`, terminal));
  return terminal.sending;
}
function sendInput(terminal, data) {
  if (terminal.closed || !terminal.ready || (!terminal.id && terminal.transport !== 'websocket')) return;
  if (terminal.pendingBytes + data.length > 65536) { void stopTerminal('输入队列超过限制，终端已断开；未自动重发输入。', terminal); return; }
  if (terminal.transport === 'websocket') { for (let offset = 0; offset < data.length && !terminal.closed; offset += 1536) queueTerminal(terminal, 'input', {data: encodeBytes(data.slice(offset, offset + 1536))}); return; }
  for (let offset = 0; offset < data.length; offset += 1536) { const chunk = data.slice(offset, offset + 1536); terminal.pendingBytes += chunk.length; queueTerminal(terminal, 'input', {data: encodeBytes(chunk)}).finally(() => { terminal.pendingBytes -= chunk.length; }); }
}
async function applyTerminalEvent(terminal, event) {
  if (terminal.closed) return;
  if (event.type === 'output') await new Promise(resolve => terminal.term.write(decodeBytes(event.data), resolve));
  else if (event.type === 'ready') { terminal.ready = true; terminal.term.options.disableStdin = false; renderTerminalAction(); text('terminal-status', '已连接'); text('terminal-message', '实时 SSH PTY · 闲置 5 分钟自动断开 · Ctrl-C 中断'); fitTerminal(terminal); if (app.terminalOpen) terminal.term.focus(); }
  else if (event.type === 'exit') {
    terminal.closed = true; terminal.ready = false; terminal.term.options.disableStdin = true; clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); terminal.observer?.disconnect(); closeTerminalSocket(terminal);
    text('terminal-status', event.state === 'completed' ? `已退出 · ${event.exit_code}` : '连接结束 · Unknown'); text('terminal-message', event.error || (event.state === 'completed' ? 'Shell 会话已结束。可以手动连接新的会话。' : '会话结果未知，请核对实例中的进程和文件。')); renderDetail();
  }
}
async function pollTerminal(terminal) {
  if (terminal.closed || !terminal.id) return;
  try {
    const result = await api(`/api/terminals/${encodeURIComponent(terminal.id)}/events?cursor=${terminal.cursor}`, undefined, {signal: terminal.abort.signal});
    if (terminal.closed) return;
    for (const event of result.events || []) {
      if (event.seq <= terminal.cursor) continue;
      await applyTerminalEvent(terminal, event);
      terminal.cursor = event.seq;
    }
    if (Number.isInteger(result.cursor)) terminal.cursor = Math.max(terminal.cursor, result.cursor);
    if (result.closed && !terminal.closed) { terminal.closed = true; terminal.ready = false; terminal.term.options.disableStdin = true; text('terminal-status', '连接已关闭'); text('terminal-message', '未取得完整退出结果。请核对实际状态，不会自动重连。'); }
    if (!terminal.closed) terminal.pollTimer = setTimeout(() => void pollTerminal(terminal), result.events?.length ? 20 : 150);
    else { terminal.observer?.disconnect(); renderDetail(); }
  } catch (error) { if (!terminal.closed) await stopTerminal(`终端连接中断，结果 Unknown。${error.message}`, terminal); }
}
async function stopTerminal(message = '已断开终端。不会自动重连或重跑命令。', terminal = app.terminal) {
  if (!terminal || terminal.closed) return; terminal.closed = true; terminal.ready = false; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); terminal.observer?.disconnect(); terminal.term.options.disableStdin = true;
  if (app.terminal === terminal) { text('terminal-status', '已断开'); text('terminal-message', message); renderDetail(); }
  if (terminal.transport === 'websocket') { closeTerminalSocket(terminal); return; }
  if (terminal.id) { try { await api(`/api/terminals/${encodeURIComponent(terminal.id)}/close`, {}, {keepalive: true}); } catch { if (app.terminal === terminal) text('terminal-message', message + ' 关闭确认未返回，服务端将按会话超时清理。'); } }
}
async function browse(path, action = 'list') {
  const sandbox = current(); if (!sandbox || !isReady(sandbox) || !app.authorized || app.busy.has(`files:${sandbox.id}`)) return; const request = ++app.fileRequest; const targetIdentity = identity(sandbox); app.busy.add(`files:${sandbox.id}`); app.fileBusy.set(sandbox.id, request); text('files-status', '正在读取…'); $('files-status').className = 'file-status'; $('file-list').setAttribute('aria-busy', 'true'); renderDetail();
  try {
    const result = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/files`, {path, action});
    if (request !== app.fileRequest || app.selected !== sandbox.id || identity(current()) !== targetIdentity || !isReady(current())) return;
    if (action === 'read') {
      app.fileSelection = {sandbox: sandbox.id, identity: targetIdentity, path: result.path || path}; $('file-preview').hidden = false; $('file-workspace').classList.add('has-preview'); text('preview-name', (result.path || path).split('/').pop()); $('preview-name').title = result.path || path; text('preview-meta', `${bytes(result.size)}${result.truncated ? ' · 内容已截断' : ''}${result.binary ? ' · 二进制文件不预览' : ' · 只读预览'}`); text('preview-text', result.binary ? '该文件不是可预览的文本。' : result.text || ''); text('files-status', ''); updateFileSelection(); ($('preview-back').getClientRects().length ? $('preview-back') : $('preview-close')).focus();
    } else {
      const prior = app.files.get(sandbox.id); const changedDirectory = prior?.path !== result.path || prior?.identity !== targetIdentity;
      if (changedDirectory) { $('file-search').value = ''; closeFilePreview(); }
      app.files.set(sandbox.id, {...result, identity: targetIdentity}); renderFiles(app.files.get(sandbox.id)); text('files-status', '');
    }
  } catch (error) { if (request === app.fileRequest) { text('files-status', error.message); $('files-status').className = 'file-status field-error'; } }
  finally { if (app.fileBusy.get(sandbox.id) === request) { app.busy.delete(`files:${sandbox.id}`); app.fileBusy.delete(sandbox.id); if (app.selected === sandbox.id) $('file-list').setAttribute('aria-busy', 'false'); } if (app.selected === sandbox.id) renderDetail(); }
}
function parentDirectory(record) {
  if (!record?.path || !record.root || record.path === record.root || !record.path.startsWith(record.root + '/')) return null;
  const path = record.path.slice(0, record.path.lastIndexOf('/')); return path.length >= record.root.length ? path : null;
}
function filteredFileEntries(record, query = '') {
  const needle = query.trim().toLocaleLowerCase();
  return (record.entries || []).filter(entry => String(entry.name).toLocaleLowerCase().includes(needle)).slice().sort((a, b) => Number(['directory', 'dir'].includes(b.type)) - Number(['directory', 'dir'].includes(a.type)) || String(a.name).localeCompare(String(b.name), 'zh-CN', {numeric: true}));
}
function updateFileSelection(record = app.files.get(app.selected)) {
  const selected = app.fileSelection?.sandbox === app.selected ? app.fileSelection.path : null;
  document.querySelectorAll('#file-list tr[data-path]').forEach(row => { row.classList.toggle('selected', row.dataset.path === selected); row.setAttribute('aria-selected', String(row.dataset.path === selected)); });
  const count = record ? filteredFileEntries(record, $('file-search').value || '').length : 0; const total = record?.entries?.length || 0; const summary = record ? `${count}${count !== total ? ' / ' + total : ''} 项${record.truncated ? ' · 目录已截断' : ''}` : '';
  text('file-selection-count', [summary, selected ? '已选择 1 个文件' : ''].filter(Boolean).join(' · '));
}
function closeFilePreview({focus = false} = {}) {
  const prior = app.fileSelection?.path; app.fileSelection = null; $('file-preview').hidden = true; $('file-workspace').classList.remove('has-preview');
  for (const id of ['preview-name', 'preview-meta', 'preview-text']) text(id, ''); $('preview-name').title = ''; updateFileSelection();
  if (focus) { const rows = [...document.querySelectorAll('#file-list tr[data-path]')]; const selected = rows.find(row => row.dataset.path === prior); (selected?.querySelector('button') || $('file-search')).focus(); }
}
function renderFileControls(record = app.files.get(app.selected)) {
  const ready = app.authorized && isReady(current()); const disabled = !ready || app.busy.has(`files:${app.selected}`);
  $('files-refresh').disabled = disabled; $('files-up').disabled = disabled || !parentDirectory(record); $('file-search').disabled = disabled || !record; $('copy-file-path').disabled = !ready || !record;
  document.querySelectorAll('[data-root], #file-breadcrumbs button, #file-list button').forEach(button => { button.disabled = disabled || button.dataset.symlink === 'true'; });
  return disabled;
}
function renderFiles(record) {
  const query = $('file-search').value || ''; const entries = filteredFileEntries(record, query); const signature = JSON.stringify([app.selected, record.path, record.identity, record.entries, record.truncated, query]);
  const disabled = renderFileControls(record); if (!app.busy.has(`files:${app.selected}`)) { $('files-status').className = 'file-status'; text('files-status', ''); }
  if (app.fileSignature === signature) { updateFileSelection(record); return; } app.fileSignature = signature;
  const crumbs = $('file-breadcrumbs'); crumbs.replaceChildren(); const parts = (record.path || '/workspace').split('/').filter(Boolean);
  parts.forEach((part, index) => { if (index) crumbs.append(el('span', 'breadcrumb-divider', '/')); const button = el('button', 'text-button mono', index === 0 ? '/' + part : part); button.type = 'button'; button.disabled = disabled; if (index === parts.length - 1) button.setAttribute('aria-current', 'location'); button.addEventListener('click', () => browse('/' + parts.slice(0, index + 1).join('/'))); crumbs.append(button); });
  document.querySelectorAll('[data-root]').forEach(button => { button.classList.toggle('selected', record.root === button.dataset.root); button.setAttribute('aria-pressed', String(record.root === button.dataset.root)); });
  const list = $('file-list'); list.replaceChildren();
  if (!entries.length) { const empty = el('div', 'empty file-empty'); empty.append(icon(query ? 'search' : 'folder'), el('h3', '', query ? '没有匹配的文件' : '这个目录是空的'), el('p', 'muted', query ? '换个关键词，或清除搜索。' : '从终端创建文件，再刷新这里。')); if (query) { const clear = el('button', 'button secondary compact', '清除搜索'); clear.disabled = disabled; clear.addEventListener('click', () => { $('file-search').value = ''; renderFiles(record); $('file-search').focus(); }); empty.append(clear); } list.append(empty); updateFileSelection(record); return; }
  const table = el('table'); table.setAttribute('aria-label', `目录 ${record.path}`); const head = el('thead'); const heading = el('tr'); for (const value of ['名称', '大小', '修改时间']) heading.append(el('th', '', value)); head.append(heading); const body = el('tbody');
  for (const entry of entries) { const row = el('tr'); row.dataset.path = entry.path; const name = el('td'); const directory = ['directory', 'dir'].includes(entry.type); const link = ['symlink', 'link'].includes(entry.type); const button = el('button', 'file-name'); button.type = 'button'; button.dataset.symlink = String(link); button.disabled = link || disabled; if (link) button.title = '不跟随符号链接'; button.append(icon(directory ? 'folder' : link ? 'link' : 'file', `file-icon${directory ? ' folder-icon' : ''}`), el('span', '', entry.name)); button.addEventListener('click', () => browse(entry.path, directory ? 'list' : 'read')); name.append(button); row.append(name, el('td', 'mono muted', directory ? '—' : bytes(entry.size)), el('td', 'muted file-modified', time(entry.modified))); body.append(row); }
  table.append(head, body); list.append(table); updateFileSelection(record);
}

async function checkMounts() {
  const sandbox = current(); if (!sandbox || !app.authorized || !isReady(sandbox) || app.busy.has(`mounts:${sandbox.id}`)) return; app.busy.add(`mounts:${sandbox.id}`); renderDetail(); const epoch = app.authEpoch; const targetIdentity = identity(sandbox); const record = {identity: targetIdentity, at: new Date().toISOString()};
  try { const result = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/mounts`, {}); record.mounts = result.mounts; record.at = result.sampled_at || record.at; if (result.generation !== undefined) record.identity = identity({id: sandbox.id, generation: result.generation, boot_id: result.boot_id}); if (result.error || result.exit_code !== 0 || lower(result.state) !== 'completed') record.error = result.error || '挂载检查未成功完成，请重试读取。'; }
  catch (error) { record.error = error.message; }
  finally { const live = app.data?.sandboxes.find(box => box.id === sandbox.id); if (epoch === app.authEpoch && canAccess(live, 'use') && identity(live) === targetIdentity) app.mounts.set(sandbox.id, record); app.busy.delete(`mounts:${sandbox.id}`); if (app.selected === sandbox.id) renderDetail(); }
}

document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => changeView(button.dataset.view)));
document.querySelectorAll('[data-tab]').forEach(button => { button.addEventListener('click', () => changeTab(button.dataset.tab)); button.addEventListener('keydown', event => { const tabs = [...document.querySelectorAll('[data-tab]')]; const index = tabs.indexOf(button); let next; if (event.key === 'ArrowRight') next = (index + 1) % tabs.length; if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length; if (event.key === 'Home') next = 0; if (event.key === 'End') next = tabs.length - 1; if (next !== undefined) { event.preventDefault(); changeTab(tabs[next].dataset.tab); tabs[next].focus(); } }); });
function clearFilters() { $('sandbox-search').value = ''; $('sandbox-status').value = 'all'; renderSandboxes(); $('sandbox-search').focus(); }
$('node-add-open').addEventListener('click', openNodePair); $('node-pending-open').addEventListener('click', openNodePair);
for (const id of ['node-dialog-close', 'node-pair-done']) $(id).addEventListener('click', closeNodePair);
$('node-dialog').addEventListener('close', () => { clearTimeout(nodePair.timer); nodePair.timer = null; renderNodePending(); });
$('node-dialog').addEventListener('cancel', () => { clearTimeout(nodePair.timer); nodePair.timer = null; });
for (const item of nodePlatforms) $(item.buttonId).addEventListener('click', () => selectNodePlatform(item.target));
$('node-command-mode').addEventListener('click', () => {
  if (nodePair.busy || nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || !isNodePlatformSupported() || !nodePair.session) return;
  nodePair.installedCLI = !nodePair.installedCLI;
  renderNodePair();
});
$('node-command-copy').addEventListener('click', async () => {
  const value = activeNodePairCommand();
  if (!value) return;
  try { await navigator.clipboard.writeText(value); pairFeedback('接入命令已复制。请在目标机器的终端运行。'); }
  catch { pairFeedback('浏览器未允许复制，请选中命令手动复制。'); }
});
$('node-key-confirm').addEventListener('change', renderNodePair); $('node-approve-form').addEventListener('submit', approveNodePair);
$('node-pair-cancel').addEventListener('click', cancelNodePair); $('node-pair-retry').addEventListener('click', retryNodePair); $('node-pair-new').addEventListener('click', newNodePair);
$('node-pair-create').addEventListener('click', async () => { const id = nodePair.session?.node_id; closeNodePair(); await refresh(); if (id && usableNode(nodeFor(id) || {})) { changeView('sandboxes'); openCreate(id); } else showError('节点状态已变化，请检查运行时与访问连接。'); });
$('share-open').addEventListener('click', openShares);
$('share-close').addEventListener('click', closeShares);
$('share-done').addEventListener('click', closeShares);
$('share-dialog').addEventListener('cancel', event => { event.preventDefault(); closeShares(); });
$('share-dialog').addEventListener('close', () => { if (!$('share-dialog').open && sharing.sandbox) closeShares(); });
$('share-member').addEventListener('change', renderShareControls);
$('share-permission').addEventListener('change', renderShareControls);
$('share-form').addEventListener('submit', event => { event.preventDefault(); return saveShare($('share-member').value, $('share-permission').value); });
$('limits-open').addEventListener('click', openLimits); $('limits-form').addEventListener('submit', saveLimits); $('limits-mode').addEventListener('change', renderQuotaControls);
for (const id of ['limits-close', 'limits-cancel']) $(id).addEventListener('click', () => { if (!app.limitsSubmitting) { app.limitsRequest++; app.limitsLoading = false; $('limits-dialog').close(); } });
$('limits-dialog').addEventListener('cancel', event => { if (app.limitsSubmitting) event.preventDefault(); else { app.limitsRequest++; app.limitsLoading = false; } });
$('filter-clear').addEventListener('click', clearFilters); $('sandbox-status').addEventListener('change', renderSandboxes);
$('copy-sandbox-id').addEventListener('click', () => copyText(current()?.id, '实例 ID'));
$('copy-file-path').addEventListener('click', () => copyText(app.files.get(app.selected)?.path, '目录路径'));
$('refresh').addEventListener('click', refresh); $('sandbox-search').addEventListener('input', () => { if (app.data) renderSandboxes(); });
$('detail-close').addEventListener('click', () => $('detail-dialog').close());
$('detail-dialog').addEventListener('cancel', event => { if (app.terminal?.ready && $('terminal-host').contains(document.activeElement)) event.preventDefault(); });
$('detail-dialog').addEventListener('close', () => { closeShares(); void stopTerminal(); app.fileRequest++; syncRoute(); });
$('terminal-toggle').addEventListener('click', () => setTerminalOpen(!app.terminalOpen, {focus: true})); $('terminal-collapse').addEventListener('click', () => setTerminalOpen(false, {focus: true})); $('terminal-empty-connect').addEventListener('click', connectTerminal); $('overview-connect').addEventListener('click', connectTerminal);
$('terminal-connect').addEventListener('click', connectTerminal); $('terminal-disconnect').addEventListener('click', () => void stopTerminal());
$('mount-refresh').addEventListener('click', checkMounts); $('files-refresh').addEventListener('click', () => browse(app.files.get(app.selected)?.path || '/workspace')); document.querySelectorAll('[data-root]').forEach(button => button.addEventListener('click', () => browse(button.dataset.root))); $('preview-close').addEventListener('click', () => closeFilePreview({focus: true})); $('preview-back').addEventListener('click', () => closeFilePreview({focus: true})); $('files-up').addEventListener('click', () => { const path = parentDirectory(app.files.get(app.selected)); if (path) void browse(path); }); $('file-search').addEventListener('input', () => { const record = app.files.get(app.selected); if (record) renderFiles(record); });
$('create-open').addEventListener('click', () => openCreate());
$('vm-node').addEventListener('change', () => showSizing('create', creationSizing()));
$('create-close').addEventListener('click', () => $('create-dialog').close()); $('create-cancel').addEventListener('click', () => $('create-dialog').close()); $('create-dialog').addEventListener('cancel', event => { if (app.createSubmitting) event.preventDefault(); });
$('create-form').addEventListener('submit', async event => {
  event.preventDefault(); const button = $('create-submit'); if (button.disabled || !canWrite() || !app.connected) return; button.disabled = true; app.createSubmitting = true; $('create-close').disabled = true; $('create-cancel').disabled = true; text('create-submit', '提交中…'); $('create-error').hidden = true;
  try { const name = $('vm-name').value.trim(); const nodeID = $('vm-node').value; const sizing = readSizing('create', creationSizing()); const fingerprint = JSON.stringify([name, nodeID, sizing]); if (app.createFingerprint && app.createFingerprint !== fingerprint) app.createRequest = crypto.randomUUID(); app.createFingerprint = fingerprint; const operation = await api('/api/sandboxes', {name, node_id: nodeID, ...sizing, request_id: app.createRequest}); $('create-dialog').close(); $('vm-name').value = ''; changeView('sandboxes'); toast('创建请求已提交，状态会自动更新。'); await refresh(); if (operation.sandbox_id && app.data.sandboxes.some(s => s.id === operation.sandbox_id)) select(operation.sandbox_id); }
  catch (error) { text('create-error', error.message); $('create-error').hidden = false; }
  finally { app.createSubmitting = false; $('create-close').disabled = false; $('create-cancel').disabled = false; button.disabled = !canWrite() || !app.connected; text('create-submit', '创建并启动'); }
});
$('resize-cancel').addEventListener('click', () => $('resize-dialog').close());
$('resize-dialog').addEventListener('cancel', event => { if (resizing.submitting) event.preventDefault(); });
$('resize-form').addEventListener('submit', async event => {
  event.preventDefault();
  const sandbox = current(), requested = resizing.sandbox;
  if (resizing.submitting || !requested || sandbox?.id !== requested.id || !canAccess(sandbox, 'delete')) return;
  const error = $('resize-error'), submit = $('resize-submit'), cancel = $('resize-cancel');
  error.hidden = true;
  try {
    const blocker = resizeBlocker(sandbox);
    if (blocker) throw new Error(blocker);
    if (sandbox.revision !== requested.revision) throw new Error('实例状态已变化，请关闭表单并重新打开。');
    const sizing = readSizing('resize', sandboxSizing(sandbox));
    const fingerprint = JSON.stringify(sizing);
    if (resizing.fingerprint && fingerprint !== resizing.fingerprint) resizing.request = crypto.randomUUID();
    resizing.fingerprint = fingerprint;
    resizing.submitting = submit.disabled = cancel.disabled = true;
    const op = await api(`/api/sandboxes/${encodeURIComponent(requested.id)}/resize`,
      {...sizing, expected_revision: requested.revision, request_id: resizing.request});
    $('resize-dialog').close();
    if (op.id && app.data) app.data.operations.unshift(op);
    renderDetail(); renderSandboxes(); renderOperations();
    toast('改配请求已提交。请等待操作记录确认成功后启动实例。');
    await refresh();
  } catch (failure) {
    text('resize-error', failure.message); error.hidden = false;
  } finally {
    resizing.submitting = submit.disabled = cancel.disabled = false;
  }
});
// Multi-workspace switching, team creation, members/invites, invite accept, and control-plane quotas/metering.
function slugifyWorkspaceName(name) {
  let slug = String(name || '').toLowerCase().trim().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  if (!slug) return '';
  if (!/^[a-z]/.test(slug)) slug = `team-${slug}`;
  return slug.slice(0, 63).replace(/-+$/, '');
}
function validWorkspaceSlug(slug) {
  return typeof slug === 'string' && /^[a-z][a-z0-9-]{0,62}$/.test(slug);
}
function supportsWorkspaces() {
  return app.authMode === 'sso' && app.hasWorkspacesFeature;
}
function currentWorkspace() {
  if (!Array.isArray(app.workspaces) || !app.workspaces.length) return null;
  const project = app.user?.project || app.data?.project || '';
  if (!project) return null;
  return app.workspaces.find(ws => ws.project_id === project) || null;
}
function renderMembersNav() {
  const show = supportsWorkspaces();
  $('nav-members').hidden = !show;
  if (!show && app.view === 'members') changeView('sandboxes');
}
function setWorkspaceMenuOpen(open, {focus = false} = {}) {
  const next = Boolean(open) && !$('workspace-trigger').disabled;
  app.workspaceMenuOpen = next;
  $('workspace-menu').hidden = !next;
  $('workspace-trigger').setAttribute('aria-expanded', String(next));
  if (!next && focus) $('workspace-trigger').focus();
}
function renderWorkspaceSwitcher() {
  const ws = currentWorkspace();
  const interactive = app.authorized && supportsWorkspaces() && (app.workspaces.length > 0 || app.canCreateTeam);
  $('workspace-trigger').disabled = !interactive || app.workspaceTransitioning || app.reconcilingSession;
  $('workspace-chevron').hidden = !interactive;
  $('workspace-chevron').classList.toggle('is-hidden', !interactive);
  if (!interactive) setWorkspaceMenuOpen(false);
  if (ws) {
    const label = ws.name || ws.slug || ws.project_id;
    text('workspace-avatar', label.trim().slice(0, 1).toUpperCase() || 'W');
    text('workspace-name', label);
    text('topbar-workspace', label);
    $('workspace-kind').hidden = false;
    text('workspace-kind', ws.personal ? '个人' : '团队');
    $('workspace-kind').classList.toggle('is-team', !ws.personal);
    text('project-label', app.workspaceTransitioning || app.reconcilingSession ? '正在切换工作空间…' : `${ws.slug || ws.project_id} · ${roleLabel(ws.role || app.user?.role)}`);
  } else if (supportsWorkspaces() && app.user?.project) {
    const fallbackName = app.user.project;
    text('workspace-avatar', fallbackName.trim().slice(0, 1).toUpperCase() || 'W');
    text('workspace-name', fallbackName);
    text('topbar-workspace', fallbackName);
    $('workspace-kind').hidden = true;
    $('workspace-kind').classList.remove('is-team');
    text('project-label', app.workspaceTransitioning || app.reconcilingSession ? '正在同步工作空间…' : '当前工作空间不在列表中 · 请重新选择');
  } else {
    text('workspace-avatar', 'W');
    text('workspace-name', '工作空间');
    text('topbar-workspace', '工作空间');
    $('workspace-kind').hidden = true;
    $('workspace-kind').classList.remove('is-team');
    if (app.data) text('project-label', `${app.data.project || 'default'} · ${app.authMode === 'sso' ? '个人与团队算力池' : '本地工作空间'}`);
  }
  const list = $('workspace-list'); list.replaceChildren();
  const activeProject = ws?.project_id || '';
  const groups = [
    ['个人工作空间', app.workspaces.filter(item => item.personal)],
    ['团队工作空间', app.workspaces.filter(item => !item.personal)],
  ];
  for (const [heading, items] of groups) {
    if (!items.length) continue;
    list.append(el('div', 'workspace-group-label', heading));
    for (const item of items) {
      const selected = Boolean(activeProject && item.project_id === activeProject);
      const option = el('button', 'workspace-option');
      option.type = 'button';
      option.setAttribute('role', 'menuitemradio');
      option.setAttribute('aria-checked', String(selected));
      option.disabled = app.workspaceTransitioning || app.reconcilingSession;
      const name = item.name || item.slug || item.project_id;
      const avatar = el('span', 'avatar', name.trim().slice(0, 1).toUpperCase() || 'W');
      const body = el('span', 'workspace-option-text');
      body.append(
        el('span', 'workspace-option-name', name),
        el('span', 'workspace-option-sub', `${item.personal ? '个人' : '团队'} · ${roleLabel(item.role)}`)
      );
      option.append(avatar, body);
      if (selected) option.append(icon('check', 'workspace-check'));
      option.addEventListener('click', () => { void switchWorkspace(item.project_id); });
      list.append(option);
    }
  }
  $('workspace-menu-footer').hidden = !app.canCreateTeam;
  $('team-create-open').disabled = !app.canCreateTeam || !app.authorized || isProjectBlocked();
}
function applySession(session) {
  if (!session || typeof session !== 'object') return;
  if (typeof session.csrf === 'string' && session.csrf) app.csrf = session.csrf;
  if (Array.isArray(session.workspaces)) {
    app.hasWorkspacesFeature = true;
    app.workspaces = session.workspaces.filter(ws => ws && typeof ws.project_id === 'string' && ws.project_id);
  } else if (Object.hasOwn(session, 'workspaces') || !app.hasWorkspacesFeature) {
    app.hasWorkspacesFeature = false;
    app.workspaces = [];
  }
  app.canCreateTeam = Boolean(session.can_create_team);
  if (session.user) {
    app.telemetryEnabled = true;
    showSSO(session.user);
  } else {
    renderWorkspaceSwitcher();
    renderMembersNav();
    renderInvites();
  }
}
function clearLatestInvite() {
  invitesState.createVersion++;
  invitesState.latest = null;
  text('invite-created-url', '');
  text('invite-created-meta', '');
  $('invite-created-box').hidden = true;
}
function clearMembersAndInvitesState() {
  clearLatestInvite();
  membersState.request++; membersState.loading = false; membersState.loaded = false; membersState.unsupported = false; membersState.busy.clear(); membersState.items = []; membersState.error = ''; membersState.feedback = ''; membersState.confirmRemove = null;
  invitesState.request++; invitesState.loading = false; invitesState.loaded = false; invitesState.unsupported = false; invitesState.creating = false; invitesState.busy.clear(); invitesState.items = []; invitesState.error = '';
  $('member-rows').replaceChildren(); $('invite-rows').replaceChildren();
  for (const id of ['members-count', 'members-error', 'members-feedback', 'invites-count', 'invites-error', 'telemetry-period']) text(id, '');
  $('members-error').hidden = $('members-feedback').hidden = $('invites-error').hidden = true;
  $('members-quotas-body').replaceChildren(); $('members-user-quotas').replaceChildren(); $('members-user-quotas').hidden = true;
  $('members-metering-body').replaceChildren(); $('members-telemetry-section').hidden = true;
}
function mismatchProject(expected, actual) {
  return Boolean(expected && typeof actual === 'string' && actual.trim() && actual.trim() !== expected);
}
function clearIdentityPendingSync() {
  app.identityPendingSync = false;
  app.identityPendingSyncError = '';
  app.identityPendingRemoved = false;
  app.identityPendingOldProject = '';
  app.identityPendingPriorWorkspaces = [];
}
function beginWorkspaceTransition() {
  const token = ++app.workspaceTransitionSeq;
  const interruptedMembers = membersState.loading;
  const interruptedInvites = invitesState.loading;
  app.workspaceTransitioning = true;
  app.workspaceSwitching = true;
  app.refreshSeq++;
  app.loading = false;
  membersState.request++;
  invitesState.request++;
  membersState.loading = false;
  invitesState.loading = false;
  app.telemetryRequest++;
  app.telemetryInFlight = {quotas: null, metering: null};
  disableActions();
  renderWorkspaceSwitcher();
  renderAdminControls();
  if (interruptedMembers) renderMembers();
  if (interruptedInvites) renderInvites();
  return {token, interruptedMembers, interruptedInvites};
}
function endWorkspaceTransition(token) {
  if (token !== undefined && token !== app.workspaceTransitionSeq) return false;
  app.workspaceTransitioning = false;
  app.workspaceSwitching = false;
  renderWorkspaceSwitcher();
  renderAdminControls();
  return true;
}
function recoverInterruptedMembersView(tx) {
  if (!app.authorized || !app.connected || isProjectBlocked() || app.view !== 'members' || !supportsWorkspaces()) return;
  const needMembers = !membersState.unsupported && (tx?.interruptedMembers || !membersState.loaded);
  const needInvites = isOwner() && !invitesState.unsupported && (tx?.interruptedInvites || !invitesState.loaded);
  if (!needMembers && !needInvites) return;
  if (needMembers) void loadMembersList({allowReconcile: false});
  if (needInvites) void loadInvitesList({allowReconcile: false});
}
function closeTransitionDialogs() {
  app.teamSubmitting = false;
  text('team-error', ''); $('team-error').hidden = true;
  if ($('team-dialog').open) $('team-dialog').close();
  renderTeamControls();
  clearInviteAcceptPreview();
  clearInviteFromURL();
  if ($('invite-accept-dialog').open) $('invite-accept-dialog').close();
  renderInviteAccept();
}
function resetWorkspaceScopedState() {
  if (app.user) rememberNodePair('');
  clearLatestInvite();
  closeTransitionDialogs();
  closeShares(); setWorkspaceMenuOpen(false);
  app.authEpoch++; app.refreshSeq++; app.limitsRequest++; app.fileRequest++; app.telemetryRequest++;
  app.loading = false; app.connected = false; app.lastUpdated = null;
  app.data = null; app.selected = null; app.fileSelection = null; app.fileSignature = null;
  app.files.clear(); app.fileBusy.clear(); app.mounts.clear(); app.busy.clear();
  app.quotas = null; app.metering = null; app.quotasStatus = 'idle'; app.meteringStatus = 'idle'; app.quotasError = ''; app.meteringError = '';
  app.quotasStale = false; app.meteringStale = false; app.quotasUpdatedAt = null; app.meteringUpdatedAt = null;
  app.quotasUnsupported = false; app.meteringUnsupported = false;
  app.telemetryInFlight = {quotas: null, metering: null};
  const terminal = app.terminal; app.terminal = null;
  if (terminal) { terminal.closed = true; terminal.ready = false; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); closeTerminalSocket(terminal); terminal.observer?.disconnect(); terminal.term.dispose?.(); }
  nodePair.request++; clearTimeout(nodePair.timer); nodePair.timer = null; nodePair.session = null; nodePair.busy = nodePair.polling = false; nodePair.claimsSignature = ''; nodePair.selected = null; nodePair.probeAttempt = null; nodePair.probeError = ''; nodePair.missingSession = false;
  resizing.sandbox = null; resizing.request = null; resizing.fingerprint = null;
  for (const id of ['detail-dialog', 'create-dialog', 'resize-dialog', 'limits-dialog', 'node-dialog']) if ($(id).open) $(id).close();
  for (const id of ['detail-info', 'detail-technical', 'detail-resources', 'detail-operations', 'detail-lifecycle', 'file-list', 'file-breadcrumbs', 'mount-status', 'terminal-host', 'node-claims', 'node-install-progress']) $(id).replaceChildren();
  for (const id of ['preview-text', 'preview-name', 'preview-meta', 'detail-title', 'detail-node-label', 'sandbox-reason', 'terminal-message', 'files-status', 'toast', 'detail-toast', 'create-error', 'node-install-command', 'node-pair-error', 'node-pair-feedback', 'node-result-title', 'node-result-description', 'node-result-detail']) text(id, '');
  $('toast').hidden = $('detail-toast').hidden = true;
  for (const id of ['metric-nodes', 'metric-running', 'metric-cpu', 'metric-memory', 'metric-storage', 'nav-count', 'metric-limit', 'metric-disk', 'metric-snapshots']) text(id, '—');
  $('metric-disk-wrap').hidden = $('metric-snapshot-wrap').hidden = $('inventory-summary').hidden = true;
  $('sandbox-search').value = ''; $('sandbox-status').value = 'all'; $('filter-clear').hidden = true;
  text('result-count', '正在同步工作空间…');
  showError('');
  $('connection').classList.add('stale'); text('connection', '正在同步工作空间…');
  text('refresh-note', '正在同步当前工作空间状态…');
  renderWorkspaceLoadingPlaceholders('正在读取当前工作空间数据…');
  closeFilePreview(); setTerminalOpen(false); $('file-search').value = ''; $('terminal-host').hidden = true; $('terminal-empty').hidden = false; text('terminal-status', '未连接'); $('vm-name').value = '';
  app.sandboxSignature = app.nodeSignature = app.operationSignature = app.mountSignature = app.detailSignature = app.lifecycleSignature = app.detailOperationSignature = null;
  clearQuotaForm(); clearMembersAndInvitesState(); renderControlPlaneQuotas(); disableActions();
}
async function activateWorkspaceSession(nextSession, {allowMembersLoad = true, allowReconcile = true, reconcileBudget = null} = {}) {
  resetWorkspaceScopedState();
  clearIdentityPendingSync();
  applySession(nextSession);
  app.authorized = true;
  renderInvites();
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  return await refresh({reconcileBudget: budget, allowMembersLoad});
}
async function reconcileSessionFromServer(noticeMessage = '', {allowReconcile = false, reconcileBudget = null} = {}) {
  if (!app.authorized || app.authMode !== 'sso' || app.reconcilingSession) return false;
  app.bindingDriftSeq++;
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  budget.used = true;
  app.reconcilingSession = true;
  app.workspaceTransitionSeq++;
  const prevProject = app.user?.project || '';
  resetWorkspaceScopedState();
  if (noticeMessage) text('connection', noticeMessage);
  renderWorkspaceSwitcher();
  try {
    const latest = await api('/api/session');
    if (!latest?.csrf || !latest?.user) throw new Error('无法取得最新工作空间会话。');
    clearIdentityPendingSync();
    applySession(latest);
    app.authorized = true;
    app.reconcilingSession = false;
    app.workspaceTransitioning = false;
    app.workspaceSwitching = false;
    renderInvites();
    const ok = await refresh({reconcileBudget: budget});
    if (ok && latest.user.project && latest.user.project !== prevProject) {
      const ws = currentWorkspace();
      toast(`已同步至最新工作空间「${ws?.name || latest.user.project}」。`);
    }
    return ok;
  } catch (error) {
    app.reconcilingSession = false;
    app.workspaceTransitioning = false;
    app.workspaceSwitching = false;
    app.connected = false;
    const msg = error.message || '工作空间会话同步失败，请刷新页面重试。';
    app.identityPendingSync = true;
    app.identityPendingOldProject = app.identityPendingOldProject || prevProject;
    if (!app.identityPendingPriorWorkspaces.length) app.identityPendingPriorWorkspaces = [...app.workspaces];
    app.identityPendingSyncError = `${msg}；在取得最新权威会话前已暂停旧角色写操作，请点击刷新重试。`;
    clearLatestInvite();
    showError(app.identityPendingSyncError);
    renderWorkspaceErrorPlaceholders(`工作空间会话同步失败：${error.message || '请重试'}`);
    disableActions();
    renderWorkspaceSwitcher();
    renderAdminControls();
    renderMembers();
    renderInvites();
    return false;
  }
}
async function calibrateAfterUncertainTransition({epoch, previousProject, error, onStayedSame, tx}) {
  if (epoch !== app.authEpoch || !app.authorized || (tx && tx.token !== app.workspaceTransitionSeq)) return {calibrated: false, switched: false};
  try {
    const synced = await api('/api/session');
    if (epoch !== app.authEpoch || !app.authorized || (tx && tx.token !== app.workspaceTransitionSeq)) return {calibrated: false, switched: false};
    if (!synced?.csrf || !synced?.user) throw new Error('会话核对响应无效。');
    if (synced.user.project !== previousProject) {
      endWorkspaceTransition(tx?.token);
      const ok = await activateWorkspaceSession(synced, {allowReconcile: false});
      if (ok) {
        const active = currentWorkspace();
        toast(`操作结果已核对：已切换至工作空间「${active?.name || synced.user.project}」。`);
      }
      return {calibrated: true, switched: ok};
    }
    clearIdentityPendingSync();
    applySession(synced);
    endWorkspaceTransition(tx?.token);
    if (app.connected) { if (app.data) renderMetrics(); syncConnectionControls(); recoverInterruptedMembersView(tx); }
    const uncertainMsg = `操作结果未知，已核对当前仍在原工作空间（${error.message}），请确认后再决定是否重试。`;
    onStayedSame?.(uncertainMsg);
    showError(uncertainMsg); toast(uncertainMsg);
    return {calibrated: true, switched: false};
  } catch {
    if (tx && tx.token !== app.workspaceTransitionSeq) return {calibrated: false, switched: false};
    endWorkspaceTransition(tx?.token);
    app.connected = false;
    const unknownMsg = `${error.message} 会话核对未完成，请点击刷新确认当前工作空间，勿盲目重复提交。`;
    onStayedSame?.(unknownMsg);
    showError(unknownMsg);
    disableActions();
    renderWorkspaceSwitcher();
    return {calibrated: false, switched: false};
  }
}
async function switchWorkspace(projectId, {bypassIdentityLock = false, allowReconcile = true, reconcileBudget = null} = {}) {
  const blocked = app.workspaceTransitioning || app.workspaceSwitching || app.reconcilingSession || (!bypassIdentityLock && app.identityPendingSync);
  if (!app.authorized || app.authMode !== 'sso' || blocked || !projectId) return false;
  if (projectId === app.user?.project) { setWorkspaceMenuOpen(false); return true; }
  setWorkspaceMenuOpen(false);
  const epoch = app.authEpoch;
  const previousProject = app.user?.project || '';
  const tx = beginWorkspaceTransition();
  try {
    const next = await api('/api/session/project', {project_id: projectId});
    if (epoch !== app.authEpoch || !app.authorized || tx.token !== app.workspaceTransitionSeq) return false;
    if (!next?.csrf || !next?.user) throw new Error('切换工作空间失败：会话响应无效。');
    endWorkspaceTransition(tx.token);
    const ok = await activateWorkspaceSession(next, {allowReconcile, reconcileBudget});
    if (ok) {
      const active = currentWorkspace();
      toast(`已切换至工作空间「${active?.name || next.user.project}」。`);
    }
    return ok;
  } catch (error) {
    if (tx.token !== app.workspaceTransitionSeq) return false;
    if (epoch !== app.authEpoch) { endWorkspaceTransition(tx.token); return false; }
    if (isUncertainWriteError(error) && app.authorized) {
      const result = await calibrateAfterUncertainTransition({epoch, previousProject, error, tx});
      return result.switched;
    }
    endWorkspaceTransition(tx.token);
    showError(error.message); toast(error.message);
    if (app.connected) { if (app.data) renderMetrics(); syncConnectionControls(); recoverInterruptedMembersView(tx); }
    return false;
  } finally {
    if (app.workspaceTransitioning) endWorkspaceTransition(tx.token);
  }
}
function renderTeamControls() {
  const blocked = !app.authorized || !app.connected || !app.canCreateTeam || app.teamSubmitting || isProjectBlocked();
  $('team-submit').disabled = blocked;
  $('team-cancel').disabled = app.teamSubmitting;
  $('team-close').disabled = app.teamSubmitting;
  text('team-submit', app.teamSubmitting ? '创建中…' : '创建并进入');
}
function openTeamDialog() {
  if (!app.authorized || !supportsWorkspaces() || !app.canCreateTeam || isProjectBlocked()) return;
  setWorkspaceMenuOpen(false);
  teamDialog.slugEdited = false;
  $('team-name').value = ''; $('team-slug').value = '';
  text('team-error', ''); $('team-error').hidden = true;
  renderTeamControls();
  $('team-dialog').showModal(); $('team-name').focus();
}
function closeTeamDialog() {
  if (app.teamSubmitting) return;
  if ($('team-dialog').open) $('team-dialog').close();
  text('team-error', ''); $('team-error').hidden = true;
}
function mapTeamCreateError(error, slug) {
  if (error?.status === 409 || error?.code === 'slug_conflict') return `工作空间标识「${slug}」已被占用，请更换其他标识。`;
  if (error?.status === 429 || error?.code === 'quota_exceeded') return '当前账号已达到可创建团队工作空间的上限。';
  if (error?.status === 403) return '当前账号暂无权限创建团队工作空间。';
  return error?.message || '创建团队工作空间失败，请稍后重试。';
}
async function submitTeamCreate(event) {
  event?.preventDefault();
  if (!app.authorized || app.authMode !== 'sso' || !app.canCreateTeam || app.teamSubmitting || isProjectBlocked()) return false;
  const name = $('team-name').value.trim();
  const slug = $('team-slug').value.trim().toLowerCase();
  if (!name) { text('team-error', '请输入团队名称。'); $('team-error').hidden = false; return false; }
  if ([...name].length > 80) { text('team-error', '团队名称最多 80 个字符。'); $('team-error').hidden = false; return false; }
  if (!validWorkspaceSlug(slug)) { text('team-error', '标识必须以小写字母开头，仅允许小写字母、数字和连字符（a-z, 0-9, -），最长 63 个字符。'); $('team-error').hidden = false; return false; }
  const epoch = app.authEpoch;
  const previousProject = app.user?.project || '';
  app.teamSubmitting = true; text('team-error', ''); $('team-error').hidden = true;
  const tx = beginWorkspaceTransition();
  renderTeamControls();
  try {
    const result = await api('/api/workspaces', {name, slug});
    if (epoch !== app.authEpoch || !app.authorized || tx.token !== app.workspaceTransitionSeq) return false;
    $('team-dialog').close();
    app.teamSubmitting = false;
    endWorkspaceTransition(tx.token);
    renderTeamControls();
    let ok = false;
    if (result?.session?.csrf && result?.session?.user) {
      ok = await activateWorkspaceSession(result.session);
    } else if (result?.workspace?.project_id) {
      if (!app.workspaces.some(w => w.project_id === result.workspace.project_id)) app.workspaces.push(result.workspace);
      ok = await switchWorkspace(result.workspace.project_id);
    } else {
      showError('团队工作空间已创建，但服务端未返回可切换的会话。请刷新页面确认。');
      return false;
    }
    if (ok) toast(`已创建并切换至团队工作空间「${result?.workspace?.name || name}」。`);
    return ok;
  } catch (error) {
    if (tx.token !== app.workspaceTransitionSeq) return false;
    if (epoch !== app.authEpoch) { endWorkspaceTransition(tx.token); return false; }
    if (isUncertainWriteError(error) && app.authorized) {
      const calibrated = await calibrateAfterUncertainTransition({
        epoch,
        previousProject,
        error,
        onStayedSame: msg => { text('team-error', msg); $('team-error').hidden = false; },
        tx,
      });
      return calibrated.switched;
    }
    endWorkspaceTransition(tx.token);
    text('team-error', mapTeamCreateError(error, slug));
    $('team-error').hidden = false;
    if (app.connected) { if (app.data) renderMetrics(); syncConnectionControls(); recoverInterruptedMembersView(tx); }
    return false;
  } finally {
    if (tx.token === app.workspaceTransitionSeq) {
      app.teamSubmitting = false;
      if (app.workspaceTransitioning) endWorkspaceTransition(tx.token);
      renderTeamControls();
    }
  }
}

function formatMemberPrimary(member) {
  if (!member) return '未知成员';
  const handle = typeof member.preferred_username === 'string' ? member.preferred_username.trim() : '';
  if (handle) return handle.startsWith('@') ? handle : `@${handle}`;
  const name = typeof member.name === 'string' ? member.name.trim() : '';
  if (name) return name;
  const email = typeof member.email === 'string' ? member.email.trim() : '';
  if (email) return email;
  return member.subject || '未知成员';
}
function formatMemberSecondary(member, primary) {
  if (!member) return '';
  const parts = [];
  const name = typeof member.name === 'string' ? member.name.trim() : '';
  const email = typeof member.email === 'string' ? member.email.trim() : '';
  const subject = typeof member.subject === 'string' ? member.subject.trim() : '';
  if (name && name !== primary) parts.push(name);
  if (email && email !== primary && !parts.includes(email)) parts.push(email);
  if (subject && subject !== primary && !parts.includes(subject)) parts.push(subject);
  return parts.join(' · ');
}
function formatCreatorDisplay(subject) {
  if (!subject) return '—';
  const found = membersState.items.find(item => item.subject === subject);
  return found ? formatMemberPrimary(found) : short(subject);
}
function renderMembers() {
  const owner = isOwner();
  text('members-subtitle', app.identityPendingSync ? '权限变更待同步，正在核对最新会话身份…' : owner ? '管理当前工作空间成员角色，或移除不再需要访问权限的成员。' : '查看当前工作空间成员与权限角色。仅所有者可调整成员角色。');
  text('members-count', membersState.loaded ? `${membersState.items.length} 名成员` : '');
  const memberErr = app.identityPendingSync ? (app.identityPendingSyncError || membersState.error) : membersState.error;
  text('members-error', memberErr); $('members-error').hidden = !memberErr;
  text('members-feedback', membersState.feedback); $('members-feedback').hidden = !membersState.feedback;
  $('members-refresh').disabled = membersState.loading || !app.authorized || !app.connected || isProjectBlocked();
  const rows = $('member-rows'); rows.replaceChildren();
  if (!membersState.loaded) {
    const tr = el('tr'); const td = el('td', 'empty', membersState.error ? '暂未能读取成员列表。' : membersState.loading ? '正在读取成员列表…' : '等待工作空间就绪后读取成员列表…'); td.colSpan = 4; tr.append(td); rows.append(tr); return;
  }
  if (!membersState.items.length) {
    const tr = el('tr'); const td = el('td', 'empty', '当前工作空间暂无成员记录。'); td.colSpan = 4; tr.append(td); rows.append(tr); return;
  }
  const ownerCount = membersState.items.filter(item => item.role === 'owner').length;
  for (const member of membersState.items) {
    const tr = el('tr');
    const isSelf = member.subject === app.user?.subject;
    const isLastSelfOwner = isSelf && member.role === 'owner' && ownerCount <= 1;
    const busy = membersState.busy.has(member.subject);
    const primary = formatMemberPrimary(member);
    const secondary = formatMemberSecondary(member, primary);
    const idCell = el('td');
    const idBox = el('div', 'member-identity');
    const primaryRow = el('div', 'member-primary');
    primaryRow.append(el('strong', '', primary));
    if (isSelf) primaryRow.append(el('span', 'tag', '当前账号'));
    idBox.append(primaryRow);
    if (secondary) { const sub = el('span', 'member-subject mono', secondary); sub.title = member.subject || ''; idBox.append(sub); }
    idCell.append(idBox);
    const roleCell = el('td');
    const pill = el('span', `role-pill${member.role === 'owner' ? ' is-owner' : member.role === 'operator' ? ' is-operator' : ''}`, `${roleLabel(member.role)} (${member.role})`);
    roleCell.append(pill);
    const addedCell = el('td', 'resource-text', time(member.added_at));
    const actionCell = el('td');
    if (owner && !membersState.unsupported) {
      const controls = el('div', 'member-controls');
      const select = el('select', 'member-role-select');
      select.setAttribute('aria-label', `调整 ${primary} 的角色`);
      for (const [value, label] of [['owner', '所有者 (owner)'], ['operator', '操作员 (operator)'], ['viewer', '只读成员 (viewer)']]) {
        const option = el('option', '', label); option.value = value; select.append(option);
      }
      select.value = member.role;
      select.disabled = busy || !app.connected || isLastSelfOwner || isProjectBlocked();
      if (isLastSelfOwner) select.title = '工作空间至少需要保留一名所有者';
      select.addEventListener('change', () => { void updateMemberRole(member.subject, select.value); });
      controls.append(select);
      if (membersState.confirmRemove === member.subject) {
        const group = el('span', 'member-confirm-group');
        const confirmBtn = el('button', 'button danger-button compact', busy ? '移除中…' : '确认移除');
        confirmBtn.type = 'button'; confirmBtn.disabled = busy || !app.connected || isLastSelfOwner || isProjectBlocked();
        confirmBtn.setAttribute('aria-label', `确认移除 ${primary}`);
        confirmBtn.addEventListener('click', () => { void removeMember(member.subject); });
        const cancelBtn = el('button', 'button secondary compact', '取消');
        cancelBtn.type = 'button'; cancelBtn.disabled = busy;
        cancelBtn.addEventListener('click', () => { membersState.confirmRemove = null; renderMembers(); });
        group.append(confirmBtn, cancelBtn);
        controls.append(group);
      } else {
        const removeBtn = el('button', 'text-button danger-text', '移除');
        removeBtn.type = 'button';
        removeBtn.setAttribute('aria-label', `移除成员 ${primary}`);
        removeBtn.disabled = busy || !app.connected || isLastSelfOwner || isProjectBlocked();
        if (isLastSelfOwner) removeBtn.title = '不能移除工作空间的最后一名所有者';
        removeBtn.addEventListener('click', () => { membersState.confirmRemove = member.subject; renderMembers(); });
        controls.append(removeBtn);
      }
      actionCell.append(controls);
    } else {
      actionCell.append(el('span', 'muted', '—'));
    }
    tr.append(idCell, roleCell, addedCell, actionCell);
    rows.append(tr);
  }
}
function resolveInviteURL(result) {
  const origin = typeof location !== 'undefined' && location.origin && location.origin !== 'null' ? location.origin : '';
  const raw = typeof result?.invite_url === 'string' ? result.invite_url.trim() : '';
  if (raw) {
    if (/^https?:\/\//i.test(raw)) return raw;
    if (raw.startsWith('/') && origin) return origin + raw;
    return raw;
  }
  const token = typeof result?.token === 'string' ? result.token.trim() : '';
  if (!token) return '';
  return `${origin}/console/?invite=${encodeURIComponent(token)}`;
}
function renderInvites() {
  const owner = isOwner() && supportsWorkspaces();
  $('invites-section').hidden = !owner;
  if (!owner) {
    if (invitesState.latest || $('invite-created-url').textContent) clearLatestInvite();
    return;
  }
  $('invite-create-form').hidden = invitesState.unsupported;
  text('invites-count', invitesState.loaded ? `${invitesState.items.length} 条活跃邀请` : '');
  text('invites-error', invitesState.error); $('invites-error').hidden = !invitesState.error;
  const blocked = invitesState.creating || invitesState.unsupported || !app.authorized || !app.connected || isProjectBlocked();
  $('invite-create-submit').disabled = blocked;
  setButtonContent($('invite-create-submit'), 'link', invitesState.creating ? '生成中…' : '生成邀请链接');
  $('invite-role').disabled = $('invite-ttl').disabled = $('invite-max-uses').disabled = blocked;
  const latest = invitesState.latest;
  $('invite-created-box').hidden = !latest;
  if (latest) {
    text('invite-created-url', latest.url);
    text('invite-created-meta', `角色：${roleLabel(latest.role)} · 最多使用 ${latest.max_uses ?? '—'} 次${latest.expires_at ? ` · 有效期至 ${time(latest.expires_at)}` : ''}`);
  } else {
    text('invite-created-url', '');
    text('invite-created-meta', '');
  }
  const rows = $('invite-rows'); rows.replaceChildren();
  if (invitesState.unsupported) {
    const tr = el('tr'); const td = el('td', 'empty', '当前服务端尚未启用邀请链接功能。'); td.colSpan = 5; tr.append(td); rows.append(tr); return;
  }
  if (!invitesState.loaded) {
    const tr = el('tr'); const td = el('td', 'empty', invitesState.error ? '暂未能读取邀请列表。' : invitesState.loading ? '正在读取活跃邀请…' : '等待工作空间就绪后读取活跃邀请…'); td.colSpan = 5; tr.append(td); rows.append(tr); return;
  }
  if (!invitesState.items.length) {
    const tr = el('tr'); const td = el('td', 'empty', '暂无有效邀请链接。可在上方生成新的邀请链接。'); td.colSpan = 5; tr.append(td); rows.append(tr); return;
  }
  for (const inv of invitesState.items) {
    const tr = el('tr');
    const busy = invitesState.busy.has(inv.invite_id);
    const roleCell = el('td');
    roleCell.append(el('span', `role-pill${inv.role === 'owner' ? ' is-owner' : inv.role === 'operator' ? ' is-operator' : ''}`, `${roleLabel(inv.role)} (${inv.role})`), el('span', 'mono', short(inv.invite_id)));
    const usesCell = el('td', 'resource-text', `${inv.uses ?? 0} / ${inv.max_uses ?? '—'}`);
    const expCell = el('td', 'resource-text', time(inv.expires_at));
    const creatorCell = el('td', 'muted', formatCreatorDisplay(inv.created_by));
    const actionCell = el('td');
    const revokeBtn = el('button', 'text-button danger-text', busy ? '撤销中…' : '撤销');
    revokeBtn.type = 'button';
    revokeBtn.setAttribute('aria-label', `撤销邀请 ${inv.invite_id}`);
    revokeBtn.disabled = busy || !app.connected || isProjectBlocked();
    revokeBtn.addEventListener('click', () => { void revokeInvite(inv.invite_id); });
    actionCell.append(revokeBtn);
    tr.append(roleCell, usesCell, expCell, creatorCell, actionCell);
    rows.append(tr);
  }
}
async function syncSessionAfterMembershipChange({removedSelf = false, oldProject = '', priorWorkspaces = null, allowReconcile = false, reconcileBudget = null} = {}) {
  if (!app.authorized || app.authMode !== 'sso') return false;
  const previousProject = oldProject || app.identityPendingOldProject || app.user?.project || '';
  const savedWorkspaces = Array.isArray(priorWorkspaces) && priorWorkspaces.length ? [...priorWorkspaces] : (app.identityPendingPriorWorkspaces.length ? [...app.identityPendingPriorWorkspaces] : [...app.workspaces]);
  if (app.syncingIdentity) {
    if (removedSelf) app.identityPendingRemoved = true;
    if (previousProject) app.identityPendingOldProject = previousProject;
    if (savedWorkspaces.length && !app.identityPendingPriorWorkspaces.length) app.identityPendingPriorWorkspaces = savedWorkspaces;
    return false;
  }
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  budget.used = true;
  app.syncingIdentity = true;
  app.identityPendingSync = true;
  app.identityPendingRemoved = Boolean(removedSelf || app.identityPendingRemoved);
  app.identityPendingOldProject = previousProject;
  app.identityPendingPriorWorkspaces = savedWorkspaces;
  clearLatestInvite();
  disableActions();
  renderAdminControls();
  renderMembers();
  renderInvites();
  const epoch = app.authEpoch;
  const startedVersion = app.identitySyncRequiredVersion;
  let recheckRequested = false;
  try {
    const next = await api('/api/session');
    if (epoch !== app.authEpoch || !app.authorized) return false;
    if (!next?.csrf || !next?.user) throw new Error('会话同步响应无效。');
    if (app.selfMutationInFlight > 0) {
      return false;
    }
    if (app.identitySyncRequiredVersion > startedVersion) {
      recheckRequested = true;
      app.syncingIdentity = false;
      return await syncSessionAfterMembershipChange({
        removedSelf: app.identityPendingRemoved,
        oldProject: app.identityPendingOldProject || previousProject,
        priorWorkspaces: app.identityPendingPriorWorkspaces.length ? app.identityPendingPriorWorkspaces : savedWorkspaces,
        reconcileBudget: budget,
      });
    }
    const nextWorkspaces = Array.isArray(next.workspaces) ? next.workspaces : [];
    const stillMemberOfPrev = previousProject ? nextWorkspaces.some(ws => ws.project_id === previousProject) : true;
    const stillMemberOfCurrent = nextWorkspaces.some(ws => ws.project_id === next.user.project);
    const wasConfirmedRemoved = Boolean(removedSelf || app.identityPendingRemoved);
    clearIdentityPendingSync();
    if (next.user.project !== previousProject) {
      const ok = await activateWorkspaceSession(next, {reconcileBudget: budget});
      if (ok) {
        const ws = currentWorkspace();
        toast(wasConfirmedRemoved && !stillMemberOfPrev
          ? `你已退出原工作空间，已切换至「${ws?.name || next.user.project}」。`
          : `工作空间权限已更新，当前位于「${ws?.name || next.user.project}」。`);
      }
      return ok;
    }
    if (!stillMemberOfCurrent) {
      const fallback = nextWorkspaces.find(ws => ws.project_id !== previousProject) || savedWorkspaces.find(ws => ws.project_id !== previousProject);
      applySession(next);
      if (fallback) {
        const switched = await switchWorkspace(fallback.project_id, {reconcileBudget: budget});
        if (switched) {
          toast(wasConfirmedRemoved
            ? `你已退出原工作空间，已切换至「${fallback.name || fallback.project_id}」。`
            : `当前工作空间访问权限已变更，已切换至「${fallback.name || fallback.project_id}」。`);
        }
        return switched;
      }
      resetWorkspaceScopedState();
      applySession(next);
      showError('你已退出当前工作空间，暂无其他可切换的工作空间。');
      return false;
    }
    applySession(next);
    const ok = await refresh({reconcileBudget: budget, allowMembersLoad: false});
    if (ok && app.view === 'members' && supportsWorkspaces() && !isProjectBlocked()) void loadMembersView({reconcileBudget: budget});
    return ok;
  } catch (error) {
    if (epoch === app.authEpoch) {
      const wasConfirmedRemoved = Boolean(removedSelf || app.identityPendingRemoved);
      const fallback = savedWorkspaces.find(ws => ws.project_id !== previousProject);
      if (wasConfirmedRemoved && app.selfMutationInFlight === 0 && fallback) {
        showError(`已退出原工作空间，正在尝试切回「${fallback.name || fallback.project_id}」…`);
        const switched = await switchWorkspace(fallback.project_id, {bypassIdentityLock: true, reconcileBudget: budget});
        if (!switched) {
          app.identityPendingSync = true;
          app.identityPendingSyncError = error.message || '切回有效工作空间失败，请点击刷新重试。';
          showError(app.identityPendingSyncError);
          disableActions();
          renderAdminControls(); renderMembers(); renderInvites();
        }
        return switched;
      }
      app.identityPendingSync = true;
      app.identityPendingSyncError = `${error.message || '同步最新身份权限失败'}；已暂停旧角色写操作，请点击刷新重新同步。`;
      showError(app.identityPendingSyncError);
      disableActions();
      renderAdminControls(); renderMembers(); renderInvites();
    }
    return false;
  } finally {
    if (!recheckRequested) app.syncingIdentity = false;
  }
}
async function loadMembersList({allowReconcile = true, reconcileBudget = null} = {}) {
  if (!app.authorized || !supportsWorkspaces() || isProjectBlocked()) return;
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  const epoch = app.authEpoch;
  const targetProject = app.user?.project || '';
  const memberReq = ++membersState.request;
  membersState.loading = true; membersState.error = '';
  renderMembers();
  try {
    const data = await api('/api/workspaces/members', undefined, {reconcileBudget: budget});
    if (epoch !== app.authEpoch || memberReq !== membersState.request || isProjectBlocked() || (app.user?.project || '') !== targetProject) return;
    const list = Array.isArray(data) ? data : (Array.isArray(data?.members) ? data.members : null);
    if (!list) throw new Error('成员列表响应无效。');
    if (list.some(item => mismatchProject(targetProject, item?.project_id))) {
      membersState.loading = false;
      if (consumeReconcileBudget(budget)) {
        void reconcileSessionFromServer('检测到成员列表归属工作空间已变化，正在同步最新工作空间…', {reconcileBudget: budget});
      } else {
        membersState.error = '成员列表归属工作空间与当前会话持续不一致，请点击刷新重试。';
        renderMembers();
      }
      return;
    }
    membersState.items = list; membersState.loaded = true; membersState.unsupported = false;
    membersState.confirmRemove = null;
    const selfMember = list.find(item => item.subject === app.user?.subject);
    if (app.user?.subject && list.length > 0 && (!selfMember || (selfMember.role && selfMember.role !== app.user.role))) {
      membersState.loading = false;
      app.identityPendingSync = true;
      app.identityPendingRemoved = Boolean(!selfMember || app.identityPendingRemoved);
      app.identityPendingOldProject = app.identityPendingOldProject || app.user.project || '';
      if (!app.identityPendingPriorWorkspaces.length) app.identityPendingPriorWorkspaces = [...app.workspaces];
      clearLatestInvite();
      disableActions();
      renderAdminControls();
      if (!consumeReconcileBudget(budget)) {
        app.identityPendingSyncError = !selfMember
          ? '成员列表与当前工作空间身份持续不一致，已暂停旧角色操作，请点击刷新重试。'
          : `成员角色（${roleLabel(selfMember.role)}）与当前会话（${roleLabel(app.user.role)}）持续不一致，已暂停旧角色操作，请点击刷新重试。`;
        showError(app.identityPendingSyncError);
        renderMembers(); renderInvites();
        return;
      }
      renderMembers(); renderInvites();
      await syncSessionAfterMembershipChange({removedSelf: !selfMember, oldProject: app.user.project, reconcileBudget: budget});
      return;
    }
  } catch (error) {
    if (epoch !== app.authEpoch || memberReq !== membersState.request || isProjectBlocked()) return;
    if ([404, 405, 501].includes(error.status)) {
      membersState.unsupported = true;
      membersState.error = '当前后端尚未启用工作空间成员管理接口。';
    } else {
      membersState.error = error.message;
    }
  } finally {
    if (epoch === app.authEpoch && memberReq === membersState.request) {
      membersState.loading = false; renderMembers(); renderInvites();
    }
  }
}
async function loadInvitesList({allowReconcile = true, reconcileBudget = null} = {}) {
  if (!app.authorized || !supportsWorkspaces() || !isOwner() || isProjectBlocked()) return;
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  const epoch = app.authEpoch;
  const targetProject = app.user?.project || '';
  const inviteReq = ++invitesState.request;
  invitesState.loading = true; invitesState.error = '';
  renderInvites();
  try {
    const data = await api('/api/workspaces/invites', undefined, {reconcileBudget: budget});
    if (epoch !== app.authEpoch || inviteReq !== invitesState.request || isProjectBlocked() || (app.user?.project || '') !== targetProject) return;
    const list = Array.isArray(data) ? data : (Array.isArray(data?.invites) ? data.invites : null);
    if (!list) throw new Error('邀请列表响应无效。');
    if (list.some(item => mismatchProject(targetProject, item?.project_id))) {
      invitesState.loading = false;
      if (consumeReconcileBudget(budget)) {
        void reconcileSessionFromServer('检测到邀请列表归属工作空间已变化，正在同步最新工作空间…', {reconcileBudget: budget});
      } else {
        invitesState.error = '邀请列表归属工作空间与当前会话持续不一致，请点击刷新重试。';
        renderInvites();
      }
      return;
    }
    invitesState.items = list; invitesState.loaded = true; invitesState.unsupported = false;
  } catch (error) {
    if (epoch !== app.authEpoch || inviteReq !== invitesState.request || isProjectBlocked()) return;
    if ([404, 405, 501].includes(error.status)) {
      invitesState.unsupported = true;
      invitesState.error = '';
    } else {
      invitesState.error = error.message;
    }
  } finally {
    if (epoch === app.authEpoch && inviteReq === invitesState.request) {
      invitesState.loading = false; renderInvites();
    }
  }
}
async function loadMembersView({allowReconcile = true, reconcileBudget = null} = {}) {
  if (!app.authorized || !supportsWorkspaces() || isProjectBlocked()) return;
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  if (app.telemetryEnabled) void refreshWorkspaceTelemetry({reconcileBudget: budget});
  const tasks = [loadMembersList({reconcileBudget: budget})];
  if (isOwner()) tasks.push(loadInvitesList({reconcileBudget: budget}));
  else renderInvites();
  await Promise.allSettled(tasks);
}
async function updateMemberRole(subject, role) {
  if (!isOwner() || !app.connected || !subject || !['owner', 'operator', 'viewer'].includes(role) || membersState.busy.has(subject) || isProjectBlocked()) return;
  const ownerCount = membersState.items.filter(item => item.role === 'owner').length;
  const existing = membersState.items.find(item => item.subject === subject);
  if (existing && subject === app.user?.subject && existing.role === 'owner' && role !== 'owner' && ownerCount <= 1) {
    membersState.error = '不能降级工作空间的最后一名所有者。'; renderMembers(); return;
  }
  const epoch = app.authEpoch;
  const driftSeq = app.bindingDriftSeq;
  const isSelf = subject === app.user?.subject;
  const expectedProject = app.user?.project || '';
  const priorWorkspaces = [...app.workspaces];
  const prevPendingSync = app.identityPendingSync;
  let selfReleased = false;
  const releaseSelf = () => {
    if (isSelf && !selfReleased) {
      selfReleased = true;
      app.selfMutationInFlight = Math.max(0, app.selfMutationInFlight - 1);
    }
  };
  membersState.busy.add(subject); membersState.error = ''; membersState.feedback = '';
  if (isSelf) {
    app.selfMutationInFlight++;
    app.identityPendingSync = true;
    app.identityPendingOldProject = app.identityPendingOldProject || expectedProject;
    if (!app.identityPendingPriorWorkspaces.length) app.identityPendingPriorWorkspaces = priorWorkspaces;
    clearLatestInvite();
    disableActions();
    renderAdminControls();
    renderInvites();
  }
  renderMembers();
  try {
    await api('/api/workspaces/members', {subject, role}, {method: 'PUT'});
    releaseSelf();
    if (isSelf) app.identitySyncRequiredVersion++;
    if (epoch !== app.authEpoch) return;
    membersState.request++;
    membersState.items = membersState.items.map(item => item.subject === subject ? {...item, role} : item);
    const display = formatMemberPrimary(existing || {subject});
    membersState.feedback = `已将 ${display} 的角色调整为${roleLabel(role)}。`;
    toast(membersState.feedback);
    membersState.busy.delete(subject);
    if (isSelf) {
      await syncSessionAfterMembershipChange({oldProject: expectedProject, priorWorkspaces});
      return;
    }
    renderMembers();
    void loadMembersList();
  } catch (error) {
    releaseSelf();
    if (epoch === app.authEpoch) {
      membersState.error = error.message;
      const definiteBusinessReject = isSelf && !prevPendingSync && driftSeq === app.bindingDriftSeq && !error.workspaceChanged && !isUncertainWriteError(error) && !app.reconcilingSession && app.selfMutationInFlight === 0;
      if (definiteBusinessReject) {
        clearIdentityPendingSync();
        if (app.connected) syncConnectionControls();
      } else if (isSelf) {
        app.identitySyncRequiredVersion++;
        app.identityPendingSync = true;
        app.identityPendingSyncError = `${error.message || '角色变更结果待核对'}；已暂停旧角色写操作，请点击刷新确认最新身份。`;
        showError(app.identityPendingSyncError);
        disableActions();
        renderAdminControls();
        renderInvites();
      }
    } else if (isSelf) {
      app.identitySyncRequiredVersion++;
    }
  } finally {
    releaseSelf();
    if (epoch === app.authEpoch) { membersState.busy.delete(subject); renderMembers(); }
  }
}
async function removeMember(subject) {
  if (!isOwner() || !app.connected || !subject || membersState.busy.has(subject) || isProjectBlocked()) return;
  const expectedProject = app.user?.project || '';
  const existing = membersState.items.find(item => item.subject === subject);
  if (!existing || membersState.confirmRemove !== subject) return;
  const ownerCount = membersState.items.filter(item => item.role === 'owner').length;
  if (subject === app.user?.subject && existing.role === 'owner' && ownerCount <= 1) {
    membersState.error = '不能移除工作空间的最后一名所有者。'; membersState.confirmRemove = null; renderMembers(); return;
  }
  const epoch = app.authEpoch;
  const driftSeq = app.bindingDriftSeq;
  const isSelf = subject === app.user?.subject;
  const priorWorkspaces = [...app.workspaces];
  const prevPendingSync = app.identityPendingSync;
  let selfReleased = false;
  const releaseSelf = () => {
    if (isSelf && !selfReleased) {
      selfReleased = true;
      app.selfMutationInFlight = Math.max(0, app.selfMutationInFlight - 1);
    }
  };
  membersState.busy.add(subject); membersState.error = ''; membersState.feedback = '';
  if (isSelf) {
    app.selfMutationInFlight++;
    app.identityPendingSync = true;
    app.identityPendingOldProject = app.identityPendingOldProject || expectedProject;
    if (!app.identityPendingPriorWorkspaces.length) app.identityPendingPriorWorkspaces = priorWorkspaces;
    clearLatestInvite();
    disableActions();
    renderAdminControls();
    renderInvites();
  }
  renderMembers();
  try {
    if (app.user?.project !== expectedProject) return;
    await api('/api/workspaces/members', {subject}, {method: 'DELETE'});
    releaseSelf();
    if (isSelf) app.identitySyncRequiredVersion++;
    if (epoch !== app.authEpoch || app.user?.project !== expectedProject) return;
    membersState.request++;
    membersState.items = membersState.items.filter(item => item.subject !== subject);
    membersState.confirmRemove = null;
    const display = formatMemberPrimary(existing);
    membersState.feedback = `已将 ${display} 移出当前工作空间。`;
    toast(membersState.feedback);
    membersState.busy.delete(subject);
    if (isSelf) {
      app.identityPendingRemoved = true;
      await syncSessionAfterMembershipChange({removedSelf: true, oldProject: expectedProject, priorWorkspaces});
      return;
    }
    renderMembers();
    void loadMembersList();
  } catch (error) {
    releaseSelf();
    if (epoch === app.authEpoch) {
      membersState.error = error.message;
      const definiteBusinessReject = isSelf && !prevPendingSync && driftSeq === app.bindingDriftSeq && !error.workspaceChanged && !isUncertainWriteError(error) && !app.reconcilingSession && app.selfMutationInFlight === 0;
      if (definiteBusinessReject) {
        clearIdentityPendingSync();
        if (app.connected) syncConnectionControls();
      } else if (isSelf) {
        app.identitySyncRequiredVersion++;
        app.identityPendingSync = true;
        app.identityPendingSyncError = `${error.message || '退出工作空间结果待核对'}；已暂停旧角色写操作，请点击刷新确认最新身份。`;
        showError(app.identityPendingSyncError);
        disableActions();
        renderAdminControls();
        renderInvites();
      }
    } else if (isSelf) {
      app.identitySyncRequiredVersion++;
    }
  } finally {
    releaseSelf();
    if (epoch === app.authEpoch) { membersState.busy.delete(subject); renderMembers(); }
  }
}
async function createInvite(event) {
  event?.preventDefault();
  if (!isOwner() || !supportsWorkspaces() || !app.connected || invitesState.creating || invitesState.unsupported || isProjectBlocked()) return;
  const role = $('invite-role').value;
  const ttlSeconds = Number($('invite-ttl').value);
  const maxUses = Number($('invite-max-uses').value);
  if (!['owner', 'operator', 'viewer'].includes(role) || !Number.isInteger(ttlSeconds) || ttlSeconds <= 0 || !Number.isInteger(maxUses) || maxUses <= 0) {
    invitesState.error = '请选择有效的角色、有效期与使用次数。'; renderInvites(); return;
  }
  const epoch = app.authEpoch;
  const createVersion = ++invitesState.createVersion;
  const targetProject = app.user?.project || '';
  invitesState.creating = true; invitesState.error = ''; renderInvites();
  try {
    const result = await api('/api/workspaces/invites', {role, ttl_seconds: ttlSeconds, max_uses: maxUses});
    if (epoch !== app.authEpoch || createVersion !== invitesState.createVersion || app.view !== 'members' || !isOwner() || app.user?.project !== targetProject) return;
    invitesState.request++;
    const url = resolveInviteURL(result);
    if (!url) throw new Error('服务未返回有效的邀请链接。');
    invitesState.latest = {invite_id: result.invite_id || '', url, role: result.role || role, max_uses: result.max_uses ?? maxUses, expires_at: result.expires_at || ''};
    if (result.invite_id) {
      const record = {invite_id: result.invite_id, project_id: result.project_id || targetProject, role: result.role || role, max_uses: result.max_uses ?? maxUses, uses: result.uses ?? 0, created_by: result.created_by || app.user?.subject || '', created_at: result.created_at || new Date().toISOString(), expires_at: result.expires_at || ''};
      invitesState.items = [record, ...invitesState.items.filter(item => item.invite_id !== record.invite_id)];
      invitesState.loaded = true;
    }
    toast('邀请链接已生成，请立即复制保存。');
    void loadInvitesList();
  } catch (error) {
    if (epoch === app.authEpoch && createVersion === invitesState.createVersion) invitesState.error = error.message;
  } finally {
    if (epoch === app.authEpoch) { invitesState.creating = false; renderInvites(); }
  }
}
async function revokeInvite(inviteId) {
  if (!isOwner() || !supportsWorkspaces() || !app.connected || !inviteId || invitesState.busy.has(inviteId) || isProjectBlocked()) return;
  const epoch = app.authEpoch;
  invitesState.busy.add(inviteId); invitesState.error = ''; renderInvites();
  try {
    await api(`/api/workspaces/invites/${encodeURIComponent(inviteId)}`, undefined, {method: 'DELETE'});
    if (epoch !== app.authEpoch) return;
    invitesState.request++;
    invitesState.items = invitesState.items.filter(item => item.invite_id !== inviteId);
    if (invitesState.latest?.invite_id === inviteId) clearLatestInvite();
    toast('邀请链接已撤销。');
    void loadInvitesList();
  } catch (error) {
    if (epoch === app.authEpoch) invitesState.error = error.message;
  } finally {
    if (epoch === app.authEpoch) { invitesState.busy.delete(inviteId); renderInvites(); }
  }
}

function clearInviteAcceptPreview() {
  pendingInvite.token = ''; pendingInvite.submitting = false; pendingInvite.error = ''; pendingInvite.terminalError = false;
  text('invite-accept-account', '');
  text('invite-accept-token-preview', '');
  text('invite-accept-error', ''); $('invite-accept-error').hidden = true;
}
function renderInviteAccept() {
  text('invite-accept-account', formatIdentityName(app.user));
  const token = pendingInvite.token;
  text('invite-accept-token-preview', token ? `${token.slice(0, 8)}…${token.slice(-4)}` : '');
  text('invite-accept-error', pendingInvite.error); $('invite-accept-error').hidden = !pendingInvite.error;
  $('invite-accept-confirm').disabled = pendingInvite.submitting || pendingInvite.terminalError || !token || !app.authorized || !app.connected || isProjectBlocked();
  text('invite-accept-confirm', pendingInvite.submitting ? '正在加入…' : '接受并切换');
  $('invite-accept-dismiss').disabled = pendingInvite.submitting;
  $('invite-accept-close').disabled = pendingInvite.submitting;
  text('invite-accept-dismiss', pendingInvite.terminalError ? '关闭' : '暂不加入');
}
function openInviteAccept(token) {
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token) || !app.authorized || app.authMode !== 'sso') {
    clearInviteFromURL();
    return;
  }
  pendingInvite.token = token; pendingInvite.submitting = false; pendingInvite.error = ''; pendingInvite.terminalError = false;
  renderInviteAccept();
  if (!$('invite-accept-dialog').open) $('invite-accept-dialog').showModal();
  $('invite-accept-confirm').focus();
}
function dismissInviteAccept() {
  if (pendingInvite.submitting) return;
  clearInviteAcceptPreview();
  clearInviteFromURL();
  if ($('invite-accept-dialog').open) $('invite-accept-dialog').close();
}
function mapInviteAcceptError(error) {
  const code = lower(error?.code);
  if (error?.status === 404 || error?.status === 410 || ['expired', 'invite_expired', 'revoked', 'invite_revoked', 'invalid', 'not_found'].includes(code)) {
    return {message: '该邀请链接无效、已过期或已被撤销，请联系工作空间所有者重新生成。', terminal: true};
  }
  if (error?.status === 409 || ['exhausted', 'invite_exhausted', 'max_uses_reached'].includes(code)) {
    return {message: '该邀请链接已达到最大使用次数，请联系工作空间所有者重新生成。', terminal: true};
  }
  if (error?.status === 400) return {message: error.message || '邀请链接格式无效，已清理链接参数。', terminal: true};
  if (error?.status === 403) return {message: error.message || '当前账号暂无权接受此工作空间邀请。', terminal: false};
  return {message: error?.message || '加入工作空间失败，请稍后重试。', terminal: false};
}
async function acceptInvite() {
  if (!pendingInvite.token || pendingInvite.submitting || pendingInvite.terminalError || !app.authorized || app.authMode !== 'sso' || isProjectBlocked()) return false;
  const epoch = app.authEpoch;
  const previousProject = app.user?.project || '';
  const token = pendingInvite.token;
  pendingInvite.submitting = true; pendingInvite.error = '';
  const tx = beginWorkspaceTransition();
  renderInviteAccept();
  try {
    const result = await api('/api/invites/accept', {token});
    if (epoch !== app.authEpoch || !app.authorized || tx.token !== app.workspaceTransitionSeq) return false;
    clearInviteAcceptPreview();
    clearInviteFromURL();
    if ($('invite-accept-dialog').open) $('invite-accept-dialog').close();
    endWorkspaceTransition(tx.token);
    let ok = false;
    if (result?.session?.csrf && result?.session?.user) {
      ok = await activateWorkspaceSession(result.session);
    } else if (result?.accepted?.project_id) {
      ok = await switchWorkspace(result.accepted.project_id);
    } else {
      showError('邀请已接受，但服务端未返回可切换的工作空间会话，请刷新页面确认。');
      return false;
    }
    if (ok) {
      const wsName = result?.accepted?.name || currentWorkspace()?.name || result?.accepted?.project_id || '目标工作空间';
      toast(result?.accepted?.already_member ? `你已是工作空间「${wsName}」成员，已为你切换。` : `已加入工作空间「${wsName}」并切换。`);
    }
    return ok;
  } catch (error) {
    if (tx.token !== app.workspaceTransitionSeq) return false;
    if (epoch !== app.authEpoch) { endWorkspaceTransition(tx.token); return false; }
    if (isUncertainWriteError(error) && app.authorized) {
      const calibrated = await calibrateAfterUncertainTransition({
        epoch,
        previousProject,
        error,
        onStayedSame: msg => { pendingInvite.error = msg; },
        tx,
      });
      return calibrated.switched;
    }
    endWorkspaceTransition(tx.token);
    const mapped = mapInviteAcceptError(error);
    pendingInvite.error = mapped.message;
    pendingInvite.terminalError = mapped.terminal;
    if (mapped.terminal) {
      pendingInvite.token = '';
      text('invite-accept-token-preview', '');
      clearInviteFromURL();
    }
    if (app.connected) { if (app.data) renderMetrics(); syncConnectionControls(); recoverInterruptedMembersView(tx); }
    return false;
  } finally {
    if (tx.token === app.workspaceTransitionSeq) {
      pendingInvite.submitting = false;
      if (app.workspaceTransitioning) endWorkspaceTransition(tx.token);
      renderInviteAccept();
    }
  }
}

function validQuotasPayload(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  const hasProject = Boolean(data.project && typeof data.project === 'object' && (data.project.quota || data.project.limits || data.project.usage));
  const hasUser = Boolean(data.user && typeof data.user === 'object' && (data.user.quota || data.user.limits || data.user.usage));
  return hasProject || hasUser;
}
const meteringNumericKeys = ['vcpu_seconds', 'cpu_seconds', 'compute_vcpu_seconds', 'vcpu_hours', 'cpu_hours', 'compute_vcpu_hours', 'memory_mib_seconds', 'mem_mib_seconds', 'memory_gib_hours', 'mem_gib_hours', 'memory_gb_hours', 'storage_mib_seconds', 'disk_mib_seconds', 'disk_gib_hours', 'storage_gib_hours', 'storage_gb_hours', 'gpu_seconds', 'gpu_hours', 'relay_bytes', 'egress_bytes', 'network_bytes', 'traffic_bytes', 'relay_gib', 'egress_gib'];
function validMeteringPayload(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  const windowList = Array.isArray(data.windows) ? data.windows : [];
  const primaryWindow = windowList.length ? windowList[0] : (data.windows && typeof data.windows === 'object' ? Object.values(data.windows)[0] : null);
  const sources = [data.totals, data.summary, data.usage, primaryWindow?.totals, primaryWindow, data];
  if (firstFiniteSigned(sources, meteringNumericKeys) !== null) return true;
  if (Array.isArray(data.balances) && data.balances.some(e => e && typeof e === 'object' && Number.isFinite(e.remaining ?? e.balance ?? e.used ?? e.amount))) return true;
  if (data.balances && typeof data.balances === 'object' && !Array.isArray(data.balances) && Object.values(data.balances).some(v => Number.isFinite(v) || (v && typeof v === 'object' && Number.isFinite(v.remaining ?? v.balance ?? v.used)))) return true;
  return false;
}
function extractQuotaRows(section) {
  if (!section || typeof section !== 'object') return [];
  const usage = section.usage || {};
  const specs = [
    {label: '沙箱配额', active: usage.active_sandboxes, reserved: usage.reserved_sandboxes, max: effectiveQuotaLimit(section, 'max_active_sandboxes'), format: v => `${formatNumber(v, 0)} 台`},
    {label: 'vCPU 配额', active: usage.active_vcpu, reserved: usage.reserved_vcpu, max: effectiveQuotaLimit(section, 'max_active_vcpu'), format: v => `${formatNumber(v, 1)} vCPU`},
    {label: '内存配额', active: usage.active_memory_mib, reserved: usage.reserved_memory_mib, max: effectiveQuotaLimit(section, 'max_active_memory_mib'), format: v => `${formatGiB(v)} GiB`},
    {label: '已提交磁盘', active: quotaDiskUsage(usage), reserved: 0, max: effectiveQuotaLimit(section, 'max_disk_gib'), format: v => `${formatNumber(v, 1)} GiB`},
    {label: '快照数量', active: usage.snapshots, reserved: 0, max: effectiveQuotaLimit(section, 'max_snapshots'), format: v => `${formatNumber(v, 0)} 个`},
    {label: '快照容量', active: usage.snapshot_mib, reserved: 0, max: effectiveQuotaLimit(section, 'max_snapshot_mib'), format: v => v >= 1024 ? `${formatGiB(v)} GiB` : `${formatNumber(v, 0)} MiB`},
  ];
  return specs
    .filter(item => Number.isFinite(item.active) || Number.isFinite(item.reserved) && item.reserved > 0 || Number.isFinite(item.max))
    .map(item => {
      const active = Number.isFinite(item.active) && item.active >= 0 ? item.active : 0;
      const reserved = Number.isFinite(item.reserved) && item.reserved > 0 ? item.reserved : 0;
      const occupied = active + reserved;
      const hasMax = Number.isFinite(item.max) && item.max > 0;
      const maxLabel = hasMax ? item.format(item.max) : '不限';
      const detail = reserved > 0 ? `活跃 ${item.format(active)} · 预留 ${item.format(reserved)}` : '';
      return {label: item.label, active, reserved, used: occupied, max: hasMax ? item.max : null, text: `${item.format(occupied)} / ${maxLabel}`, detail};
    });
}
function renderQuotaMeterGrid(container, rows, status = 'loaded', errorMessage = '', {stale = false, updatedAt = null} = {}) {
  container.replaceChildren();
  if (status === 'error') {
    container.append(el('p', 'field-error', `控制面配额读取失败：${errorMessage || '请稍后重试'}`));
    return;
  }
  if (status === 'unsupported') {
    container.append(el('p', 'metering-empty', '当前服务端尚未启用控制面配额接口。'));
    return;
  }
  if (status === 'loading' || status === 'idle') {
    container.append(el('p', 'metering-empty', '正在读取控制面配额…'));
    return;
  }
  if (!rows.length) { container.append(el('p', 'metering-empty', '暂无控制面配额项。')); return; }
  for (const row of rows) {
    const item = el('div', 'quota-meter-item');
    const head = el('div', 'quota-meter-head');
    head.append(el('span', '', row.label), el('strong', '', row.text));
    item.append(head);
    if (row.max !== null) {
      const meter = el('meter', 'quota-meter');
      meter.min = 0; meter.max = row.max; meter.low = row.max * 0.7; meter.high = row.max * 0.9; meter.optimum = 0;
      meter.value = Math.min(row.max, row.used);
      meter.setAttribute('aria-label', `${row.label} ${row.text}`);
      item.append(meter);
    }
    if (row.detail) item.append(el('span', 'quota-meter-sub', row.detail));
    container.append(item);
  }
  if (stale) {
    const staleNote = el('p', 'metering-note', `配额刷新失败（${errorMessage || '网络异常'}），当前显示${updatedAt ? ` ${time(updatedAt)} 的` : ''}缓存数据。`);
    staleNote.setAttribute('role', 'status');
    container.append(staleNote);
  }
}
function firstFiniteSigned(sources, keys) {
  for (const src of sources) {
    if (!src || typeof src !== 'object') continue;
    for (const key of keys) {
      if (typeof src[key] === 'number' && Number.isFinite(src[key])) return src[key];
    }
  }
  return null;
}
function isValidMeteringTimestamp(value) {
  if (typeof value !== 'string' || !value) return false;
  const date = new Date(value);
  return !Number.isNaN(date.getTime()) && date.getUTCFullYear() > 1970;
}
function meteringScopeLabel(scope) {
  const s = lower(scope);
  if (s === 'user') return '当前项目个人用量';
  if (s === 'project') return '工作空间汇总用量';
  if (s === 'org') return '组织汇总用量';
  if (s === 'sandbox') return '单实例用量';
  return '纯计量记账';
}
function extractMeteringSummary(metering) {
  if (!metering || typeof metering !== 'object') return null;
  const windowList = Array.isArray(metering.windows) ? metering.windows : [];
  const primaryWindow = windowList.length ? windowList[0] : (metering.windows && typeof metering.windows === 'object' ? Object.values(metering.windows)[0] : null);
  const sources = [metering.totals, metering.summary, metering.usage, primaryWindow?.totals, primaryWindow, metering];

  let cpuHours = firstFiniteSigned(sources, ['vcpu_hours', 'cpu_hours', 'compute_vcpu_hours']);
  if (cpuHours === null) {
    const cpuSec = firstFiniteSigned(sources, ['vcpu_seconds', 'cpu_seconds', 'compute_vcpu_seconds']);
    cpuHours = cpuSec !== null ? cpuSec / 3600 : 0;
  }
  let memGibHours = firstFiniteSigned(sources, ['memory_gib_hours', 'mem_gib_hours', 'memory_gb_hours']);
  if (memGibHours === null) {
    const memMibSec = firstFiniteSigned(sources, ['memory_mib_seconds', 'mem_mib_seconds']);
    memGibHours = memMibSec !== null ? memMibSec / (1024 * 3600) : 0;
  }
  let storageGibHours = firstFiniteSigned(sources, ['disk_gib_hours', 'storage_gib_hours', 'storage_gb_hours']);
  let hasStorageField = storageGibHours !== null;
  if (storageGibHours === null) {
    const storageMibSec = firstFiniteSigned(sources, ['storage_mib_seconds', 'disk_mib_seconds']);
    if (storageMibSec !== null) {
      hasStorageField = true;
      storageGibHours = storageMibSec / (1024 * 3600);
    } else {
      storageGibHours = 0;
    }
  }
  let gpuHours = firstFiniteSigned(sources, ['gpu_hours']);
  let hasGpuField = gpuHours !== null;
  if (gpuHours === null) {
    const gpuSec = firstFiniteSigned(sources, ['gpu_seconds']);
    if (gpuSec !== null) {
      hasGpuField = true;
      gpuHours = gpuSec / 3600;
    } else {
      gpuHours = 0;
    }
  }
  let relayBytes = firstFiniteSigned(sources, ['relay_bytes', 'egress_bytes', 'network_bytes', 'traffic_bytes']);
  if (relayBytes === null) {
    const relayGib = firstFiniteSigned(sources, ['relay_gib', 'egress_gib']);
    relayBytes = relayGib !== null ? relayGib * 1024 * 1024 * 1024 : 0;
  }

  const stats = [
    {label: 'CPU 核时', value: `${formatSignedNumber(cpuHours, 2)} vCPU·h`},
    {label: '内存时', value: `${formatSignedNumber(memGibHours, 2)} GiB·h`},
    {label: '中继流量', value: signedBytes(relayBytes)},
  ];
  if (hasStorageField) stats.push({label: '存储时', value: `${formatSignedNumber(storageGibHours, 2)} GiB·h`});
  if (hasGpuField && gpuHours !== 0) stats.push({label: 'GPU 核时', value: `${formatSignedNumber(gpuHours, 2)} GPU·h`});

  const balances = [];
  if (Array.isArray(metering.balances)) {
    for (const entry of metering.balances) {
      if (!entry || typeof entry !== 'object') continue;
      const name = entry.label || entry.metric || entry.resource || entry.name || entry.key;
      const amount = Number.isFinite(entry.remaining) ? entry.remaining : Number.isFinite(entry.balance) ? entry.balance : Number.isFinite(entry.used) ? entry.used : entry.amount;
      if (name && Number.isFinite(amount)) balances.push({label: String(name), value: `${formatSignedNumber(amount, 2)}${entry.unit ? ' ' + entry.unit : ''}`});
    }
  } else if (metering.balances && typeof metering.balances === 'object') {
    for (const [key, value] of Object.entries(metering.balances)) {
      if (Number.isFinite(value)) balances.push({label: key, value: formatSignedNumber(value, 2)});
      else if (value && typeof value === 'object' && Number.isFinite(value.balance ?? value.remaining ?? value.used)) {
        const num = value.remaining ?? value.balance ?? value.used;
        balances.push({label: value.label || key, value: `${formatSignedNumber(num, 2)}${value.unit ? ' ' + value.unit : ''}`});
      }
    }
  }

  let period = typeof metering.window === 'string' ? metering.window : typeof metering.period === 'string' ? metering.period : typeof primaryWindow?.window === 'string' ? primaryWindow.window : typeof primaryWindow?.label === 'string' ? primaryWindow.label : '';
  if (!period && (isValidMeteringTimestamp(metering.from) || isValidMeteringTimestamp(metering.to))) {
    const fromLabel = isValidMeteringTimestamp(metering.from) ? time(metering.from) : '起始';
    const toLabel = isValidMeteringTimestamp(metering.to) ? time(metering.to) : '当前';
    period = `${fromLabel} – ${toLabel}`;
  }
  const scope = typeof metering.scope === 'string' ? metering.scope : '';
  const scopeLabel = meteringScopeLabel(scope);
  const negativeBalance = Boolean(metering.negative_balance) || cpuHours < 0 || memGibHours < 0 || storageGibHours < 0 || gpuHours < 0 || relayBytes < 0;
  const hasActivity = cpuHours !== 0 || memGibHours !== 0 || storageGibHours !== 0 || gpuHours !== 0 || relayBytes !== 0 || negativeBalance || balances.length > 0;
  return {stats, balances, period, scope, scopeLabel, negativeBalance, hasActivity};
}
function renderMeteringInto(container, summary, status = 'loaded', errorMessage = '', {stale = false, updatedAt = null} = {}) {
  container.replaceChildren();
  if (status === 'error') {
    container.append(el('p', 'field-error', `计量数据暂不可用：${errorMessage || '请稍后重试'}`));
    return;
  }
  if (status === 'unsupported') {
    container.append(el('p', 'metering-empty', '当前服务端尚未启用计量摘要接口。'));
    return;
  }
  if (status === 'loading' || status === 'idle' || !summary) {
    container.append(el('p', 'metering-empty', '正在读取计量数据…'));
    return;
  }
  const grid = el('div', `metering-grid${summary.stats.length === 4 ? ' is-even' : ''}`);
  for (const stat of summary.stats) {
    const card = el('div', 'metering-stat');
    card.append(el('span', '', stat.label), el('strong', '', stat.value));
    grid.append(card);
  }
  container.append(grid);
  if (stale) {
    const staleNote = el('p', 'metering-note', `计量最近一次刷新失败（${errorMessage || '网络异常'}），当前显示${updatedAt ? ` ${time(updatedAt)} 的` : ''}缓存数据。`);
    staleNote.setAttribute('role', 'status');
    container.append(staleNote);
  }
  if (summary.negativeBalance) {
    container.append(el('p', 'metering-note', '当前统计包含负向冲正调整记录，账本按净增量记账。'));
  }
  if (summary.balances.length) {
    const box = el('div', 'metering-balances');
    for (const entry of summary.balances) {
      const row = el('div', 'metering-balance-row');
      row.append(el('span', '', entry.label), el('strong', '', entry.value));
      box.append(row);
    }
    container.append(box);
  }
  if (!summary.hasActivity) {
    container.append(el('p', 'metering-empty', `当前统计范围（${summary.scopeLabel}）暂无累计计量记录；运行沙箱或产生中继流量后将按纯资源单位自动记账。`));
  }
}
function renderUserQuotaSummary(container, userSection) {
  const rows = extractQuotaRows(userSection);
  container.hidden = !rows.length;
  container.replaceChildren();
  if (!rows.length) return;
  container.append(el('strong', '', '当前项目个人配额：'), el('span', '', rows.slice(0, 4).map(r => `${r.label} ${r.text}`).join(' · ')));
}
function renderControlPlaneQuotas() {
  const hasAny = app.quotasStatus === 'loaded' || app.meteringStatus === 'loaded' || app.quotasStatus === 'error' || app.meteringStatus === 'error';
  $('limits-control-plane').hidden = !hasAny;
  $('limits-bridge-heading').hidden = !hasAny;
  if (!hasAny) return;
  const rows = extractQuotaRows(app.quotas?.project);
  renderQuotaMeterGrid($('limits-cp-grid'), rows, app.quotasStatus, app.quotasError, {stale: app.quotasStale, updatedAt: app.quotasUpdatedAt});
  renderUserQuotaSummary($('limits-cp-user'), app.quotas?.user);
  const meteringBox = $('limits-cp-metering');
  const showMetering = app.meteringStatus === 'loaded' || app.meteringStatus === 'error';
  meteringBox.hidden = !showMetering;
  if (showMetering) {
    const summary = app.meteringStatus === 'loaded' ? extractMeteringSummary(app.metering) : null;
    const scopeText = summary?.scopeLabel ? ` · ${summary.scopeLabel}` : '';
    const periodText = summary?.period ? ` · ${summary.period}` : '';
    meteringBox.replaceChildren(el('h4', '', `计量摘要${scopeText}${periodText}`));
    const body = el('div', 'metering-summary-body');
    renderMeteringInto(body, summary, app.meteringStatus, app.meteringError, {stale: app.meteringStale, updatedAt: app.meteringUpdatedAt});
    meteringBox.append(body);
  }
}
function renderMembersTelemetry() {
  const show = supportsWorkspaces() && (app.quotasStatus === 'loaded' || app.meteringStatus === 'loaded' || app.quotasStatus === 'error' || app.meteringStatus === 'error');
  $('members-telemetry-section').hidden = !show;
  if (!show) return;
  const rows = extractQuotaRows(app.quotas?.project);
  renderQuotaMeterGrid($('members-quotas-body'), rows, app.quotasStatus, app.quotasError, {stale: app.quotasStale, updatedAt: app.quotasUpdatedAt});
  renderUserQuotaSummary($('members-user-quotas'), app.quotas?.user);
  const summary = app.meteringStatus === 'loaded' ? extractMeteringSummary(app.metering) : null;
  text('members-metering-scope', summary?.scopeLabel || (app.meteringStatus === 'error' ? '读取失败' : '纯计量记账'));
  text('telemetry-period', summary?.period ? `统计窗口：${summary.period}` : '');
  renderMeteringInto($('members-metering-body'), summary, app.meteringStatus, app.meteringError, {stale: app.meteringStale, updatedAt: app.meteringUpdatedAt});
}
async function refreshWorkspaceTelemetry({allowReconcile = true, reconcileBudget = null} = {}) {
  if (!app.authorized || app.authMode !== 'sso' || isProjectBlocked()) return;
  if (app.quotasUnsupported && app.meteringUnsupported) return;
  const budget = reconcileBudget || createReconcileBudget(allowReconcile);
  const epoch = app.authEpoch;
  const targetProject = app.user?.project || '';
  const tasks = [];
  if (!app.quotasUnsupported) {
    const existing = app.telemetryInFlight.quotas;
    if (existing && existing.epoch === epoch && existing.project === targetProject) {
      tasks.push(existing.promise);
    } else {
      if (app.quotasStatus === 'idle') app.quotasStatus = 'loading';
      const promise = api('/api/workspaces/quotas', undefined, {reconcileBudget: budget}).then(
        data => {
          if (epoch !== app.authEpoch || !app.authorized || isProjectBlocked() || (app.user?.project || '') !== targetProject) return;
          if (!validQuotasPayload(data)) {
            if (app.quotas) { app.quotasStale = true; app.quotasError = '控制面配额响应格式无效'; }
            else { app.quotas = null; app.quotasStatus = 'error'; app.quotasError = '控制面配额响应格式无效'; }
            return;
          }
          if (mismatchProject(targetProject, data.project?.project_id) || mismatchProject(targetProject, data.user?.project_id)) {
            if (consumeReconcileBudget(budget)) {
              void reconcileSessionFromServer('检测到配额归属工作空间已变化，正在同步最新工作空间…', {reconcileBudget: budget});
            } else if (app.quotas) {
              app.quotasStale = true; app.quotasError = '控制面配额归属与当前工作空间持续不一致';
            } else {
              app.quotas = null; app.quotasStatus = 'error'; app.quotasError = '控制面配额归属与当前工作空间持续不一致';
            }
            return;
          }
          app.quotas = data; app.quotasStatus = 'loaded'; app.quotasError = ''; app.quotasStale = false; app.quotasUpdatedAt = new Date();
        },
        error => {
          if (epoch !== app.authEpoch || isProjectBlocked()) return;
          if ([404, 405, 501].includes(error.status)) {
            app.quotasUnsupported = true; app.quotas = null; app.quotasStatus = 'unsupported'; app.quotasError = ''; app.quotasStale = false;
          } else if (app.quotas) {
            app.quotasStatus = 'loaded'; app.quotasStale = true; app.quotasError = error.message;
          } else {
            app.quotasStatus = 'error'; app.quotasStale = false; app.quotasError = error.message;
          }
        }
      ).finally(() => {
        if (app.telemetryInFlight.quotas?.promise === promise) app.telemetryInFlight.quotas = null;
        if (epoch === app.authEpoch && app.authorized && !isProjectBlocked() && (app.user?.project || '') === targetProject) {
          if (app.data) renderMetrics();
          renderControlPlaneQuotas();
          renderMembersTelemetry();
        }
      });
      app.telemetryInFlight.quotas = {epoch, project: targetProject, promise};
      tasks.push(promise);
    }
  }
  if (!app.meteringUnsupported) {
    const existing = app.telemetryInFlight.metering;
    if (existing && existing.epoch === epoch && existing.project === targetProject) {
      tasks.push(existing.promise);
    } else {
      if (app.meteringStatus === 'idle') app.meteringStatus = 'loading';
      const promise = api('/api/workspaces/metering', undefined, {reconcileBudget: budget}).then(
        data => {
          if (epoch !== app.authEpoch || !app.authorized || isProjectBlocked() || (app.user?.project || '') !== targetProject) return;
          if (!validMeteringPayload(data)) {
            if (app.metering) { app.meteringStale = true; app.meteringError = '计量摘要响应缺少有效指标字段'; }
            else { app.metering = null; app.meteringStatus = 'error'; app.meteringError = '计量摘要响应缺少有效指标字段'; }
            return;
          }
          if (lower(data.scope) === 'project' && mismatchProject(targetProject, data.scope_id)) {
            if (consumeReconcileBudget(budget)) {
              void reconcileSessionFromServer('检测到计量数据归属工作空间已变化，正在同步最新工作空间…', {reconcileBudget: budget});
            } else if (app.metering) {
              app.meteringStale = true; app.meteringError = '计量归属与当前工作空间持续不一致';
            } else {
              app.metering = null; app.meteringStatus = 'error'; app.meteringError = '计量归属与当前工作空间持续不一致';
            }
            return;
          }
          app.metering = data; app.meteringStatus = 'loaded'; app.meteringError = ''; app.meteringStale = false; app.meteringUpdatedAt = new Date();
        },
        error => {
          if (epoch !== app.authEpoch || isProjectBlocked()) return;
          if ([404, 405, 501].includes(error.status)) {
            app.meteringUnsupported = true; app.metering = null; app.meteringStatus = 'unsupported'; app.meteringError = ''; app.meteringStale = false;
          } else if (app.metering) {
            app.meteringStatus = 'loaded'; app.meteringStale = true; app.meteringError = error.message;
          } else {
            app.meteringStatus = 'error'; app.meteringStale = false; app.meteringError = error.message;
          }
        }
      ).finally(() => {
        if (app.telemetryInFlight.metering?.promise === promise) app.telemetryInFlight.metering = null;
        if (epoch === app.authEpoch && app.authorized && !isProjectBlocked() && (app.user?.project || '') === targetProject) {
          renderControlPlaneQuotas();
          renderMembersTelemetry();
        }
      });
      app.telemetryInFlight.metering = {epoch, project: targetProject, promise};
      tasks.push(promise);
    }
  }
  await Promise.allSettled(tasks);
}

$('workspace-trigger').addEventListener('click', () => setWorkspaceMenuOpen(!app.workspaceMenuOpen));
$('team-create-open').addEventListener('click', openTeamDialog);
$('team-close').addEventListener('click', closeTeamDialog);
$('team-cancel').addEventListener('click', closeTeamDialog);
$('team-dialog').addEventListener('cancel', event => { if (app.teamSubmitting) event.preventDefault(); });
$('team-name').addEventListener('input', () => { if (!teamDialog.slugEdited) $('team-slug').value = slugifyWorkspaceName($('team-name').value); });
$('team-slug').addEventListener('input', () => { teamDialog.slugEdited = Boolean($('team-slug').value.trim()); });
$('team-form').addEventListener('submit', submitTeamCreate);
$('members-refresh').addEventListener('click', () => { void loadMembersView(); });
$('invite-create-form').addEventListener('submit', createInvite);
$('invite-created-copy').addEventListener('click', () => copyText(invitesState.latest?.url, '邀请链接'));
$('invite-created-dismiss').addEventListener('click', () => { clearLatestInvite(); renderInvites(); });
$('invite-accept-confirm').addEventListener('click', () => { void acceptInvite(); });
$('invite-accept-dismiss').addEventListener('click', dismissInviteAccept);
$('invite-accept-close').addEventListener('click', dismissInviteAccept);
$('invite-accept-dialog').addEventListener('cancel', event => { if (pendingInvite.submitting) event.preventDefault(); else dismissInviteAccept(); });
document.addEventListener?.('click', event => { if (app.workspaceMenuOpen && !$('workspace-switcher').contains(event.target)) setWorkspaceMenuOpen(false); });
document.addEventListener?.('keydown', event => { if (event.key === 'Escape' && app.workspaceMenuOpen) { event.preventDefault(); setWorkspaceMenuOpen(false, {focus: true}); } });

window.addEventListener('pagehide', () => { clearLatestInvite(); void stopTerminal(); });
function clearPrivateState() {
  if (app.user) rememberNodePair('');
  clearLatestInvite();
  clearInviteAcceptPreview();
  closeShares(); setWorkspaceMenuOpen(false);
  app.authEpoch++; app.refreshSeq++; app.limitsRequest++; app.telemetryRequest++; app.loading = false; app.authorized = false; app.connected = false; app.csrf = ''; app.user = null;
  app.workspaces = []; app.hasWorkspacesFeature = false; app.canCreateTeam = false; app.workspaceSwitching = false; app.workspaceTransitioning = false; app.workspaceTransitionSeq++; app.reconcilingSession = false; app.syncingIdentity = false; app.selfMutationInFlight = 0; app.identitySyncRequiredVersion++; clearIdentityPendingSync(); app.teamSubmitting = false;
  app.quotas = null; app.metering = null; app.quotasStatus = 'idle'; app.meteringStatus = 'idle'; app.quotasError = ''; app.meteringError = ''; app.quotasStale = false; app.meteringStale = false; app.quotasUpdatedAt = null; app.meteringUpdatedAt = null;
  app.telemetryEnabled = false; app.quotasUnsupported = false; app.meteringUnsupported = false; app.telemetryInFlight = {quotas: null, metering: null};
  app.data = null; app.selected = null; app.fileSelection = null; app.fileSignature = null; app.fileRequest++; app.files.clear(); app.fileBusy.clear(); app.mounts.clear(); app.busy.clear();
  const terminal = app.terminal; app.terminal = null;
  if (terminal) { terminal.closed = true; terminal.ready = false; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); closeTerminalSocket(terminal); terminal.observer?.disconnect(); terminal.term.dispose?.(); }
  nodePair.request++; clearTimeout(nodePair.timer); nodePair.timer = null; nodePair.session = null; nodePair.busy = nodePair.polling = false; nodePair.claimsSignature = ''; nodePair.selected = null; nodePair.probeAttempt = null; nodePair.probeError = ''; nodePair.missingSession = false; nodePair.platform = 'darwin/arm64'; nodePair.supportedTargets = ['darwin/arm64']; nodePair.bootstrapUnavailable = false; nodePair.sessionUnavailable = false;
  resizing.sandbox = null; resizing.request = null;
  for (const id of ['detail-dialog', 'create-dialog', 'resize-dialog', 'limits-dialog', 'node-dialog', 'team-dialog', 'invite-accept-dialog']) if ($(id).open) $(id).close();
  for (const id of ['sandbox-rows', 'node-cards', 'operation-rows', 'detail-info', 'detail-technical', 'detail-resources', 'detail-operations', 'detail-lifecycle', 'file-list', 'file-breadcrumbs', 'mount-status', 'terminal-host', 'node-claims', 'node-install-progress']) $(id).replaceChildren();
  for (const id of ['preview-text', 'preview-name', 'preview-meta', 'detail-title', 'detail-node-label', 'sandbox-reason', 'terminal-message', 'files-status', 'toast', 'detail-toast', 'create-error', 'node-install-command', 'node-pair-error', 'node-pair-feedback', 'node-result-title', 'node-result-description', 'node-result-detail', 'team-error', 'invite-accept-error']) text(id, '');
  for (const id of ['metric-nodes', 'metric-running', 'metric-cpu', 'metric-memory', 'metric-storage', 'nav-count', 'metric-limit', 'metric-disk', 'metric-snapshots']) text(id, '—');
  $('metric-disk-wrap').hidden = $('metric-snapshot-wrap').hidden = true;
  text('result-count', '登录后查看实例'); $('sandbox-status').value = 'all'; $('filter-clear').hidden = true;
  closeFilePreview(); setTerminalOpen(false); $('file-search').value = ''; $('terminal-host').hidden = true; $('terminal-empty').hidden = false; text('terminal-status', '未连接'); $('vm-name').value = ''; $('sandbox-search').value = '';
  app.sandboxSignature = app.nodeSignature = app.operationSignature = app.mountSignature = null;
  clearQuotaForm(); clearMembersAndInvitesState(); renderControlPlaneQuotas(); renderWorkspaceSwitcher(); renderAdminControls(); disableActions(); if (app.authMode === 'sso') showSSO(null);
}
function safeAvatarURL(raw) {
  if (typeof raw !== 'string' || !raw) return '';
  if ([...raw].length > 512) return '';
  if (/[\s\\@]/.test(raw) || /[\p{Cc}\p{Cf}]/u.test(raw) || !/^https:\/\/[^/?#]/i.test(raw)) return '';
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) return '';
    if (/^\[?\]?$/.test(parsed.hostname)) return '';
    return parsed.href;
  } catch { return ''; }
}
function formatIdentityName(user) {
  if (!user) return '尚未登录';
  const handle = typeof user.preferred_username === 'string' ? user.preferred_username.trim() : '';
  if (handle) return handle.startsWith('@') ? handle : `@${handle}`;
  const name = typeof user.name === 'string' ? user.name.trim() : '';
  if (name) return name;
  const email = typeof user.email === 'string' ? user.email.trim() : '';
  if (email) return email;
  const subject = typeof user.subject === 'string' ? user.subject.trim() : '';
  if (subject && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(subject)) return subject;
  return '已登录用户';
}
function renderIdentityAvatar(user, displayName) {
  const avatar = $('identity-avatar');
  const fallback = user ? (displayName.replace(/^@/, '').trim().slice(0, 1).toUpperCase() || 'U') : 'H';
  const picture = user ? safeAvatarURL(user.picture) : '';
  if (!picture) {
    avatar.classList.remove('has-image');
    avatar.replaceChildren();
    avatar.textContent = fallback;
    return;
  }
  const img = el('img', 'avatar-img');
  img.alt = '';
  img.referrerPolicy = 'no-referrer';
  img.src = picture;
  img.addEventListener('error', () => {
    if (avatar.contains(img)) {
      avatar.classList.remove('has-image');
      avatar.replaceChildren();
      avatar.textContent = fallback;
    }
  });
  avatar.classList.add('has-image');
  avatar.replaceChildren(img);
}
function showSSO(user) {
  const prevRole = app.user?.role || '';
  const prevProject = app.user?.project || '';
  app.authMode = 'sso'; app.user = user || null;
  if (!user) {
    app.workspaces = []; app.hasWorkspacesFeature = false; app.canCreateTeam = false;
    app.quotas = null; app.metering = null; app.quotasStatus = 'idle'; app.meteringStatus = 'idle'; app.quotasError = ''; app.meteringError = '';
    app.telemetryEnabled = false; app.telemetryInFlight = {quotas: null, metering: null};
    clearLatestInvite();
  } else if (prevRole && (prevRole !== user.role || prevProject !== user.project)) {
    clearLatestInvite();
  }
  text('environment-note', user ? 'OAuth 已认证 · 权限按工作空间隔离' : '尚未登录 · 登录后按工作空间隔离权限');
  const displayName = formatIdentityName(user);
  text('identity-name', displayName); $('identity-name').title = user?.email || user?.preferred_username || user?.subject || '';
  renderIdentityAvatar(user, displayName);
  text('identity-role', user ? `${user.project} · ${user.role}` : '需要 OAuth 登录');
  $('logout').hidden = !user;
  $('login-panel').hidden = Boolean(user);
  renderWorkspaceSwitcher(); renderAdminControls(); renderInvites();
}
async function discoverLogin() {
  try {
    const config = await api('/auth/config');
    if (config.mode === 'sso' && config.login_url === '/auth/login') { showSSO(null); redirectToLogin(); }
  } catch { /* Local demo has no enterprise auth endpoint. Keep its actionable error. */ }
}
function loginLocation(path = '/console/', search = '', reason = '') {
  const next = ['/console', '/console/', '/console/index.html'].includes(path) ? path + search : '/console/';
  const params = new URLSearchParams();
  if (reason !== 'signed-out') params.set('next', next);
  if (['expired', 'signed-out'].includes(reason)) params.set('reason', reason);
  return '/login' + (params.size ? '?' + params.toString() : '');
}
function redirectToLogin(reason = '') {
  if (typeof location === 'undefined' || app.redirecting) return;
  app.redirecting = true;
  location.replace(loginLocation(location.pathname, location.search, reason));
}
$('logout').addEventListener('click', async () => {
  await stopTerminal();
  try { await api('/auth/logout', {}); clearPrivateState(); showSSO(null); redirectToLogin('signed-out'); }
  catch (error) { showError(error.message); }
});
async function boot() {
  initTerminalLayout();
  try {
    const fragment = location.hash.slice(1); const token = /^[A-Za-z0-9_-]{43}$/.test(fragment) ? fragment : ''; history.replaceState(null, '', location.pathname + location.search);
    const session = token ? await api('/api/session', {token}) : await api('/api/session');
    if (!session.csrf) throw new Error('没有取得控制台会话，请重新登录。');
    const initialRoute = routeFromSearch(location.search);
    const hasInvite = hasInviteSearchParam(location.search);
    const inviteToken = inviteFromSearch(location.search);
    app.authorized = true;
    applySession(session);
    await refresh();
    changeView(initialRoute.view); if (initialRoute.sandbox && app.data?.sandboxes.some(s => s.id === initialRoute.sandbox)) { select(initialRoute.sandbox); changeTab(initialRoute.tab); }
    if (hasInvite) {
      if (inviteToken && app.authMode === 'sso') openInviteAccept(inviteToken);
      else { clearInviteFromURL(); if (app.authMode === 'sso') toast('邀请链接格式无效，已清理链接参数。'); }
    }
  }
  catch (error) { showError(error.message); text('connection', '尚未连接'); $('connection').classList.add('stale'); await discoverLogin(); }
  setInterval(refresh, 3000);
}
boot();
