'use strict';

const $ = (id) => document.getElementById(id);
const app = {authEpoch: 0, authMode: 'local-demo', user: null, csrf: '', previewEnabled: false, previewBaseDomain: '', workspaces: [], hasWorkspacesFeature: false, canCreateTeam: false, workspaceMenuOpen: false, workspaceSwitching: false, workspaceTransitioning: false, workspaceTransitionSeq: 0, reconcilingSession: false, syncingIdentity: false, selfMutationInFlight: 0, identitySyncRequiredVersion: 0, bindingDriftSeq: 0, identityPendingSync: false, identityPendingSyncError: '', identityPendingRemoved: false, identityPendingOldProject: '', identityPendingPriorWorkspaces: [], teamSubmitting: false, quotas: null, metering: null, quotasStatus: 'idle', meteringStatus: 'idle', quotasError: '', meteringError: '', quotasStale: false, meteringStale: false, quotasUpdatedAt: null, meteringUpdatedAt: null, telemetryEnabled: false, telemetryRequest: 0, telemetryInFlight: {quotas: null, metering: null}, quotasUnsupported: false, meteringUnsupported: false, data: null, selected: null, tab: 'overview', view: 'sandboxes', loading: false, refreshSeq: 0, lastUpdated: null, authorized: false, connected: false, createSubmitting: false, busy: new Set(), mounts: new Map(), files: new Map(), fileBusy: new Map(), fileAbort: new Map(), createRequest: null, sandboxSignature: null, portsSignature: null, centerMenuOpen: false, terminal: null, listWidth: 344, preferredListWidth: 344, listCollapsed: false, sidecarWidth: 380, preferredSidecarWidth: 380, sidecarCollapsed: false, fitFrame: 0, fileSelection: null, fileSignature: null, fileRequest: 0, limitsRequest: 0, limitsLoading: false, limitsSubmitting: false, limitsRevision: 0, grouping: 'status', cpQuotasGridSig: null, cpMeteringSig: null, membersQuotasGridSig: null, membersMeteringSig: null, invitesSignature: null};
const roleLabels = {owner: t('role.owner'), operator: t('role.operator'), viewer: t('role.viewer')};
const teamDialog = {slugEdited: false};
const membersState = {loading: false, loaded: false, unsupported: false, busy: new Set(), items: [], error: '', feedback: '', confirmRemove: null, request: 0};
const invitesState = {loading: false, loaded: false, unsupported: false, creating: false, createVersion: 0, busy: new Set(), items: [], latest: null, error: '', request: 0};
const pendingInvite = {token: '', submitting: false, error: '', terminalError: false};
const labels = Object.fromEntries(['running', 'stopped', 'creating', 'provisioning', 'starting', 'stopping', 'absent', 'deleted', 'deleting', 'unknown', 'pending', 'failed', 'ready', 'notready', 'degraded'].map(name => [name, t('state.' + name)]));
function camel(name) { return name.replace(/-([a-z])/g, (_, letter) => letter.toUpperCase()); }
const actionLabels = Object.fromEntries(['create', 'start', 'stop', 'resize', 'delete', 'suspend', 'resume', 'force-stop', 'delete-compute', 'snapshot-create'].map(name => [name, t('action.' + camel(name))]));
function runtimeLabel(runtime) { return runtime === 'mac-vz' ? t('detail.runtime.mac') : runtime; }
const operationLabels = Object.fromEntries(['pending', 'queued', 'dispatched', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'].map(name => [name, t('operation.' + name)]));
const finalOperations = new Set(['succeeded', 'failed', 'cancelled']);
const resizing = {sandbox: null, fingerprint: null, request: null, submitting: false};
function el(tag, className, value) { const node = document.createElement(tag); if (className) node.className = className; if (value !== undefined) bindText(node, value); return node; }
function icon(name, className = '') {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  svg.setAttribute('class', `icon ${className}`.trim()); svg.setAttribute('aria-hidden', 'true'); use.setAttribute('href', name.includes('-') ? '#' + name : '#i-' + name); svg.append(use);
  return svg;
}
function setButtonContent(button, iconName, label) { button.replaceChildren(icon(iconName), el('span', '', label)); }
function text(id, value) { bindText($(id), value); }
function lower(value) { return String(value || '').toLowerCase(); }
function short(value) { return value ? String(value).slice(0, 18) : '—'; }
function bytes(value) { if (!Number.isFinite(value) || value < 0) return '—'; const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB']; let unit = 0; while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; } return `${unit ? value.toFixed(1) : value} ${units[unit]}`; }
function identity(sandbox) { return JSON.stringify([sandbox?.id, sandbox?.generation, sandbox?.boot_id]); }
// A state is always a shape and a word; colour carries nothing.
const stateShapes = {running: 's-running', ready: 's-running', online: 's-running', mounted: 's-running', succeeded: 's-done', stopped: 's-stopped', absent: 's-stopped', cancelled: 's-stopped', failed: 's-failed', error: 's-failed', revoked: 's-failed', offline: 's-offline', unknown: 's-unknown', notready: 's-unknown', degraded: 's-unknown'};
const busyStates = new Set(['pending', 'queued', 'dispatched', 'creating', 'provisioning', 'starting', 'stopping', 'deleting']);
function badge(value, label) {
  const state = lower(value); const node = el('span', 'badge'); node.dataset.state = state;
  node.append(icon(busyStates.has(state) ? 's-busy' : stateShapes[state] || 's-unknown'), el('span', '', label || labels[state] || value || labels.unknown));
  return node;
}
function operationBadge(op) { const state = lower(op.state); return badge(state === 'running' ? 'pending' : state, operationLabels[state] || op.state); }
function toast(message, options) { work.notify(message, options); }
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
  const reading = ['GET', 'HEAD'].includes(method);
  const projectScoped = isProjectScopedAPI(path, method);
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && app.csrf) config.headers['X-CSRF-Token'] = app.csrf;
  if (projectScoped && app.user?.project) config.headers['X-HBX-Project'] = app.user.project;
  if (body !== undefined) { config.headers['Content-Type'] = 'application/json'; config.body = JSON.stringify(body); }
  let response;
  try { response = await fetch(path, config); } catch (caught) { const err = problem(reading ? 'error.network.read' : 'error.network'); err.network = true; if (config.signal?.aborted || caught?.name === 'AbortError') err.aborted = true; throw err; }
  let result = null;
  let parsed = false;
  try { result = await response.json(); parsed = true; } catch { /* non-JSON body */ }
  if (epoch !== app.authEpoch) throw problem('error.sessionEnded');
  if (!response.ok) {
    if (response.status === 401) { clearPrivateState(); showError(app.authMode === 'sso' ? t('error.signedOut') : t('error.localSessionEnded')); if (app.authMode === 'sso') redirectToLogin('expired'); disableActions(); }
    const message = parsed && result && typeof result === 'object' ? (result.error && typeof result.error === 'object' ? result.error.message : result.error) : '';
    const code = parsed && result && typeof result === 'object' ? (result.error && typeof result.error === 'object' ? result.error.code : result.code) : '';
    const volumeId = parsed && result && typeof result === 'object' ? (result.volume_id || (result.error && typeof result.error === 'object' ? result.error.volume_id : '')) : '';
    const uncertain = Boolean(parsed && result && typeof result === 'object' && (result.uncertain === true || (result.error && typeof result.error === 'object' && result.error.uncertain === true)));
    const error = new Error(message || String(t('error.http', {status: response.status}))); error.status = response.status; error.withoutDetail = !message; error.reading = reading; if (typeof code === 'string' && code) error.code = code; if (typeof volumeId === 'string' && volumeId) error.volumeId = volumeId; if (uncertain) error.uncertain = true;
    if (response.status === 409 && projectScoped && app.authorized && app.authMode === 'sso' && /workspace[_\s-]*changed/i.test(`${code || ''} ${message || ''}`)) {
      error.workspaceChanged = true;
      app.bindingDriftSeq++;
      const budget = reconcileBudget || createReconcileBudget(allowReconcile);
      if (app.identityPendingSync || app.selfMutationInFlight > 0) {
        if (!app.syncingIdentity && !app.reconcilingSession && !app.workspaceTransitioning && consumeReconcileBudget(budget)) {
          void syncSessionAfterMembershipChange({reconcileBudget: budget});
        }
      } else if (!app.reconcilingSession && !app.workspaceTransitioning && consumeReconcileBudget(budget)) {
        void reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget: budget});
      }
    }
    throw error;
  }
  if (!parsed) {
    const error = problem('error.unreadable', {status: response.status}); error.status = response.status; error.parseError = true; throw error;
  }
  return result;
}
function current() { return (app.data?.sandboxes || []).find((s) => s.id === app.selected); }
function nodeFor(id) { return (app.data?.nodes || []).find((n) => n.id === id); }
function nodeOnline(node) { return node && (typeof node.online === 'boolean' ? node.online : Number.isFinite(Date.parse(node.last_seen)) && Date.now() - Date.parse(node.last_seen) < 30000); }
// The enrollment API reports capabilities before the catalog can approve a recipe.
function nodeRuntimes(node) {
  const platform = node?.status?.platform || node?.platform, arch = node?.status?.arch || node?.arch;
  const native = platform === 'linux' ? 'linux-firecracker' : platform === 'darwin' ? 'mac-vz' : '';
  return (node?.capabilities || []).map(c => c.runtime === 'mac-vz' && !c.arch && !Object.hasOwn(node, 'creation') ? {...c, arch: 'arm64'} : c)
    .filter(c => (!native || native === c.runtime) && (!arch || arch === c.arch) &&
      (c.runtime === 'mac-vz' && c.arch === 'arm64' || c.runtime === 'linux-firecracker' && ['amd64', 'arm64'].includes(c.arch)));
}
function availableRuntime(c) { return c.available === true && c.network_isolation === true; }
function nodeCreation(node) {
  const capabilities = nodeRuntimes(node).filter(availableRuntime);
  // An explicit null from /api/state is authoritative, even after a successful probe.
  if (node && Object.prototype.hasOwnProperty.call(node, 'creation')) {
    const choice = node.creation;
    return choice && capabilities.some(c => c.runtime === choice.runtime && c.arch === choice.arch) ? choice : null;
  }
  return capabilities.length === 1 ? {runtime: capabilities[0].runtime, arch: capabilities[0].arch} : null;
}
function nodeRuntimeReady(node) {
  const localRecipes = node?.owner_kind !== 'project' && node?.status?.phase === 'notready' && node?.status?.reason === 'node recipes are locally managed';
  return Boolean(nodeOnline(node) && !node.revoked && nodeRuntimes(node).some(availableRuntime) &&
    (node.owner_kind === 'project' ? node.status?.phase === 'ready' : !node.status || node.status.phase === 'ready' || localRecipes));
}
function nodeAccessReady(node) {
  if (node.owner_kind !== 'project') return true;
  const epoch = node.access_lease_epoch;
  return Date.parse(node.access_verified_at) > 0 && Number.isSafeInteger(epoch) && epoch > 0 &&
    (node.lease_epoch == null || epoch === node.lease_epoch) && (!node.lease || epoch === node.lease.epoch);
}
function nodeVerified(node) { return nodeRuntimeReady(node) && nodeAccessReady(node); }
function usableNode(node) { return nodeVerified(node) && Boolean(nodeCreation(node)); }
function nodeSupportsBDS(node) {
  if (!node) return false;
  if (typeof node.bds_supported === 'boolean') return node.bds_supported;
  if (typeof node.bds === 'boolean') return node.bds;
  const choice = nodeCreation(node);
  const capabilities = nodeRuntimes(node).filter(availableRuntime);
  if (choice) return capabilities.some(c => c.runtime === choice.runtime && c.arch === choice.arch && c.bds === true);
  return capabilities.some(c => c.bds === true);
}
function nodeBDSEligible(node) {
  if (!node) return false;
  if (typeof node.bds_eligible === 'boolean') return node.bds_eligible;
  if (node.owner_kind && node.owner_kind !== 'project') return false;
  return nodeSupportsBDS(node);
}
const volumeIDPattern = /^vol-[a-z0-9-]{1,59}$/;
const volumesState = {items: [], loading: false, loaded: false, failed: false, saving: false, loadSeq: 0, mutateSeq: 0, controller: null, signature: null, confirmDelete: null, recoverTarget: null};
const createVolumeState = {items: [], loading: false, loaded: false, request: 0, controller: null, userPickedLocal: false, bdsLostWarning: false, bdsSubMode: 'auto', selectedVolumeId: '', volumeSelectionInvalid: false};
function createDiskChoice() {
  const node = nodeFor($('vm-node').value);
  if ($('disk-mode-local').checked) return {mode: 'local'};
  if ($('disk-mode-bds').checked) {
    if (!nodeBDSEligible(node) || createVolumeState.bdsLostWarning) return null;
    if ($('bds-sub-existing').checked) {
      if (createVolumeState.volumeSelectionInvalid) return null;
      const volumeId = $('create-volume-id').value;
      return volumeIDPattern.test(volumeId) ? {mode: 'bds-existing', volume_id: volumeId} : null;
    }
    const size = Number($('create-disk-gib').value);
    if (!Number.isInteger(size) || size < 1 || size > 1024) return null;
    return {mode: 'bds-auto', disk_gib: size};
  }
  return null;
}
function syncCreateDiskPresets(size) {
  for (const preset of [4, 8, 16, 32]) $('create-disk-' + preset).setAttribute('aria-pressed', String(Number(size) === preset));
}
function renderCreateVolumeSelect() {
  const select = $('create-volume-id'), note = $('create-volume-note');
  const paused = createVolumeState.bdsLostWarning;
  const trackedId = createVolumeState.selectedVolumeId || (volumeIDPattern.test(select.value) ? select.value : '');
  select.replaceChildren();
  if (createVolumeState.loading) {
    const opt = el('option', '', t('create.disk.loadingVolumes'));
    opt.value = ''; select.append(opt); select.disabled = true;
    note.hidden = true;
    return;
  }
  const attachable = createVolumeState.items.filter(volumeAttachable);
  if (trackedId && volumeIDPattern.test(trackedId)) {
    if (attachable.some(v => v.id === trackedId)) {
      createVolumeState.selectedVolumeId = trackedId;
      createVolumeState.volumeSelectionInvalid = false;
      select.disabled = paused;
      note.hidden = true;
      for (const vol of attachable) {
        const opt = el('option', '', `${vol.name || vol.id} (${formatVolumeSize(vol.size_bytes)}) · ${vol.id}`);
        opt.value = vol.id; select.append(opt);
      }
      select.value = trackedId;
    } else {
      // Never silently switch a previously selected volume to a different idle volume on refresh.
      createVolumeState.selectedVolumeId = trackedId;
      createVolumeState.volumeSelectionInvalid = true;
      const placeholder = el('option', '', t('create.disk.volumeUnavailableOption', {id: trackedId}));
      placeholder.value = '';
      placeholder.disabled = true;
      select.append(placeholder);
      for (const vol of attachable) {
        const opt = el('option', '', `${vol.name || vol.id} (${formatVolumeSize(vol.size_bytes)}) · ${vol.id}`);
        opt.value = vol.id; select.append(opt);
      }
      select.value = '';
      select.disabled = paused || !attachable.length;
      text('create-volume-note', t('create.disk.volumeLost', {id: trackedId}));
      note.hidden = false;
    }
    return;
  }
  createVolumeState.volumeSelectionInvalid = false;
  if (!attachable.length) {
    const opt = el('option', '', t('create.disk.noIdle'));
    opt.value = ''; select.append(opt); select.disabled = true;
    text('create-volume-note', t('create.disk.noIdle')); note.hidden = false;
  } else {
    select.disabled = paused;
    note.hidden = true;
    for (const vol of attachable) {
      const opt = el('option', '', `${vol.name || vol.id} (${formatVolumeSize(vol.size_bytes)}) · ${vol.id}`);
      opt.value = vol.id; select.append(opt);
    }
    select.value = attachable[0].id;
    createVolumeState.selectedVolumeId = attachable[0].id;
  }
}
async function loadCreateVolumes() {
  if (!app.authorized || !app.connected || isProjectBlocked()) return;
  createVolumeState.controller?.abort();
  const controller = createVolumeState.controller = new AbortController();
  const seq = ++createVolumeState.request, epoch = app.authEpoch, project = app.user?.project;
  createVolumeState.loading = true;
  renderCreateVolumeSelect();
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
  try {
    const items = await api('/api/volumes', undefined, {signal: controller.signal, reconcileBudget: createReconcileBudget()});
    if (seq !== createVolumeState.request || epoch !== app.authEpoch || project !== app.user?.project || isProjectBlocked()) return;
    if (!Array.isArray(items)) throw problem('error.invalidAnswer');
    for (const row of items) {
      if (!row || typeof row.id !== 'string' || !volumeIDPattern.test(row.id)) throw problem('error.invalidAnswer');
      if (mismatchProject(project, row.project)) throw problem('workspace.wrongData');
    }
    createVolumeState.items = items;
    createVolumeState.loaded = true;
  } catch (error) {
    if (seq === createVolumeState.request && !error?.aborted) createVolumeState.items = [];
  } finally {
    if (seq === createVolumeState.request) {
      createVolumeState.loading = false;
      renderCreateVolumeSelect();
      $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
    }
  }
}
function syncCreateDiskMode({reset = false, fromRefresh = false} = {}) {
  const node = nodeFor($('vm-node').value);
  const eligible = nodeBDSEligible(node);
  const rawBDS = nodeSupportsBDS(node);
  $('disk-mode-bds').disabled = !eligible;
  $('disk-bds-unavailable').hidden = eligible;
  if (reset) {
    createVolumeState.userPickedLocal = false;
    createVolumeState.bdsLostWarning = false;
    createVolumeState.bdsSubMode = 'auto';
    createVolumeState.selectedVolumeId = '';
    createVolumeState.volumeSelectionInvalid = false;
  }
  if (!eligible) {
    if ((fromRefresh || createVolumeState.bdsLostWarning) && $('disk-mode-bds').checked) {
      // Latch the pause state until the user explicitly chooses local disk or a BDS-eligible node.
      createVolumeState.bdsLostWarning = true;
      $('disk-mode-bds').checked = true;
      $('disk-mode-local').checked = false;
      $('bds-sub-auto').checked = createVolumeState.bdsSubMode !== 'existing';
      $('bds-sub-existing').checked = createVolumeState.bdsSubMode === 'existing';
      text('workspace-disk-note', t('create.disk.bdsLost'));
    } else {
      createVolumeState.bdsLostWarning = false;
      $('disk-mode-bds').checked = false;
      $('disk-mode-local').checked = true;
      text('workspace-disk-note', rawBDS && node?.owner_kind && node.owner_kind !== 'project'
        ? t('create.disk.personalNodeFallback')
        : t('create.disk.localFallback'));
    }
  } else {
    createVolumeState.bdsLostWarning = false;
    if (reset || (!fromRefresh && !$('disk-mode-bds').checked && !createVolumeState.userPickedLocal)) {
      $('disk-mode-bds').checked = true;
      $('disk-mode-local').checked = false;
    }
    if (reset) {
      $('bds-sub-auto').checked = true;
      $('bds-sub-existing').checked = false;
      $('create-disk-gib').value = '8';
      syncCreateDiskPresets(8);
    }
    createVolumeState.bdsSubMode = $('bds-sub-existing').checked ? 'existing' : 'auto';
    text('workspace-disk-note', $('disk-mode-bds').checked ? t('create.disk.bdsHelp') : t('create.disk.localNote'));
  }
  const paused = createVolumeState.bdsLostWarning;
  const showBDS = $('disk-mode-bds').checked && (eligible || paused);
  const autoActive = eligible && !paused && $('disk-mode-bds').checked && $('bds-sub-auto').checked;
  $('disk-bds-options').hidden = !showBDS;
  $('bds-auto-config').hidden = !showBDS || !$('bds-sub-auto').checked;
  $('bds-existing-config').hidden = !showBDS || !$('bds-sub-existing').checked;
  $('bds-sub-auto').disabled = paused || !eligible;
  $('bds-sub-existing').disabled = paused || !eligible;
  for (const preset of [4, 8, 16, 32]) $('create-disk-' + preset).disabled = !autoActive;
  // Disable hidden capacity input so native browser constraint validation never blocks local/existing submit.
  $('create-disk-gib').disabled = !autoActive;
  renderCreateVolumeSelect();
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
}
let relayID = '', sealedExit = '', exitLoad = 0;
function exitChoice() {
  if ($('exit-offline').checked) return {mode: 'offline'};
  if ($('exit-creator').checked && $('exit-node').value) return {mode: 'creator', node_id: $('exit-node').value};
  if ($('exit-relay').checked && relayID && (sealedExit || $('exit-url').value.trim())) return {mode: 'relay', node_id: relayID};
  return null;
}
function showCreatorWarning(summary = app.data?.creator_egress) {
  const selected = $('exit-node').value;
  const none = summary?.online_count === 0;
  const offline = selected && summary?.online_ids && !summary.online_ids.includes(selected);
  $('exit-creator-warning').hidden = !$('exit-creator').checked || !(none || offline);
  text('exit-creator-warning', t(none ? 'create.egress.noDaemon' : 'create.egress.selectedOffline'));
}
function showExit() {
  showCreatorWarning();
  $('exit-devices').hidden = !$('exit-creator').checked;
  $('exit-proxy').hidden = !$('exit-relay').checked;
  $('exit-unavailable').hidden = !!relayID;
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
}
async function loadExits() {
  const epoch = ++exitLoad, authEpoch = app.authEpoch;
  relayID = sealedExit = $('exit-url').value = '';
  for (const id of ['exit-creator', 'exit-relay', 'exit-offline']) $(id).checked = false;
  $('exit-node').replaceChildren();
  showExit();
  let nodes;
  try { nodes = await api('/api/egress/nodes'); } catch { nodes = null; }
  if (epoch !== exitLoad || authEpoch !== app.authEpoch) return;
  const choices = [], online = [];
  for (const n of Array.isArray(nodes) ? nodes : []) {
    if (!n.status || n.status.state === 'revoked' || !n.features?.includes('proxy_public_web')) continue;
    if (n.status.mode === 'relay') { if (n.status.state === 'connected' && !relayID) relayID = n.node_id; continue; }
    if (n.status.mode !== 'creator') continue;
    if (n.status.state === 'connected') online.push(n.node_id);
    const option = el('option', '', [n.name || n.node_id, n.os, n.arch, n.status.proxy_kind, t(n.status.state === 'connected' ? 'node.state.online' : 'node.state.offline')].filter(Boolean).join(' · '));
    option.value = n.node_id; choices.push(option);
  }
  if (!choices.length) { const empty = el('option', '', t('create.egress.none')); empty.value = ''; choices.push(empty); }
  $('exit-node').replaceChildren(...choices);
  if (Array.isArray(nodes) && app.data) app.data.creator_egress = {online_count: online.length, online_ids: online};
  showExit();
}
function canSubmitCreate() { return !invalidMountTier() && !!exitChoice() && !!createDiskChoice() && canWrite() && app.connected && usableNode(nodeFor($('vm-node').value)); }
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
  if (sandbox.owner === app.user?.subject) return t('access.mine');
  if (isOwner()) return t('access.owner');
  return canAccess(sandbox, 'manage') ? t('access.manage') : canAccess(sandbox, 'use') ? t('access.use') : t('access.view');
}
const sharePermissions = {view: [t('share.view'), t('share.view.help')], use: [t('share.use'), t('share.use.help')], manage: [t('share.manage'), t('share.manage.help')]};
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
  if (member?.role === 'owner') { const option = el('option', '', t('role.owner')); option.value = 'owner'; select.append(option); select.value = 'owner'; return; }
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
  text('share-save', sharing.submitting ? t('common.saving') : t('share.save'));
  text('share-permission-help', member?.role === 'owner' ? t('share.ownerHasAccess') : member?.role === 'viewer' ? t('share.viewerOnly') : sharePermissions[$('share-permission').value]?.[1] || t('share.choose'));
  $('share-list').setAttribute('aria-busy', String(sharing.loading || sharing.submitting));
  for (const control of $('share-list').querySelectorAll('button, select')) control.disabled = disabled || control.dataset.unavailable === 'true';
}
// The name helps, the subject decides: two people may use the same name.
function shareName(subject) { const member = sharing.members.find(value => value.subject === subject); return member ? formatMemberPrimary(member) : subject; }
function renderShares() {
  const list = $('share-list'); list.replaceChildren();
  if (sharing.loading) list.append(el('p', 'muted', t('share.loading')));
  else if (!sharing.loaded) list.append(el('p', 'muted', t('share.notLoaded')));
  else if (!sharing.shares.length) list.append(el('p', 'share-empty', t('share.empty')));
  const disabled = sharing.loading || sharing.submitting || !app.connected || !canAccess(current(), 'share');
  for (const share of sharing.shares) {
    const member = sharing.members.find(value => value.subject === share.subject), name = shareName(share.subject);
    const row = el('div', 'share-row'); const person = el('div', 'share-person'); person.append(el('strong', '', name));
    const place = member?.role === 'owner' ? t('share.row.owner') : member ? t('share.row.member') : t('share.row.gone'); person.append(el('small', 'muted', name === share.subject ? place : live`${share.subject} · ${place}`));
    const controls = el('div', 'share-row-controls'); const select = el('select'); permissionOptions(select, member, share.permission); attr(select, 'aria-label', t('share.row.permission', {name})); select.disabled = disabled || !shareRecipient(member); select.dataset.unavailable = String(!shareRecipient(member));
    const save = el('button', 'button', t('common.save')); save.type = 'button'; attr(save, 'aria-label', t('share.row.save', {name})); save.disabled = disabled || !shareRecipient(member); save.dataset.unavailable = String(!shareRecipient(member)); save.dataset.key = 'share-save:' + share.subject; save.addEventListener('click', () => saveShare(share.subject, select.value));
    const revoke = el('button', 'text-button share-revoke', t('share.revoke')); revoke.type = 'button'; attr(revoke, 'aria-label', t('share.row.revoke', {name})); revoke.disabled = disabled; revoke.dataset.key = 'share-revoke:' + share.subject; revoke.addEventListener('click', () => revokeShare(share.subject));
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
    if (!Array.isArray(members) || !members.every(member => member && typeof member.subject === 'string' && member.subject && ['owner', 'operator', 'viewer'].includes(member.role)) || !validShares(result)) throw problem('share.invalid');
    sharing.members = members; sharing.shares = result.shares; sharing.loaded = true;
    const recipients = members.filter(shareRecipient);
    const select = $('share-member'); select.replaceChildren(); const placeholder = el('option', '', recipients.length ? t('share.pickMember') : t('share.nobody')); placeholder.value = ''; select.append(placeholder);
    for (const member of recipients) { const name = shareName(member.subject), label = name === member.subject ? name : `${name} · ${member.subject}`; const option = el('option', '', member.role === 'viewer' ? live`${label} · ${roleLabels.viewer}` : label); option.value = member.subject; select.append(option); }
    select.value = ''; permissionOptions($('share-permission'), null);
  } catch (error) { if (sharingActive(epoch, request, sandbox.id)) shareError(errorText(error)); }
  finally { if (sharingActive(epoch, request, sandbox.id)) { sharing.loading = false; renderShares(); } }
}
async function mutateShare(subject, permission, revoke = false) {
  const sandbox = current(); if (!app.connected || !canAccess(sandbox, 'share') || !sharing.loaded || sharing.loading || sharing.submitting || !$('share-dialog').open || sharing.sandbox !== sandbox.id) return;
  const member = sharing.members.find(value => value.subject === subject);
  if (!revoke && (!shareRecipient(member) || !Object.hasOwn(sharePermissions, permission) || (member.role === 'viewer' && permission !== 'view'))) { shareError(member?.role === 'owner' ? t('share.ownerHasAccess') : member?.role === 'viewer' ? t('share.viewerOnly') : t('share.invalidChoice')); return; }
  if (revoke && !sharing.shares.some(share => share.subject === subject)) return;
  const before = sharing.shares.find(share => share.subject === subject)?.permission || '';
  const epoch = app.authEpoch; const request = ++sharing.request, place = work.remember(); sharing.submitting = true; shareError(''); $('share-feedback').hidden = true; renderShares();
  try {
    const result = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/shares${revoke ? '/revoke' : ''}`, revoke ? {subject} : {subject, permission});
    if (!sharingActive(epoch, request, sandbox.id)) return;
    if (!validShares(result)) throw problem('share.unconfirmed');
    sharing.shares = result.shares; const done = revoke ? member?.role === 'owner' ? t('share.removedOwner', {name: shareName(subject)}) : t('share.revoked', {name: shareName(subject)}) : t('share.saved', {name: shareName(subject), permission: sharePermissions[permission][0]}); text('share-feedback', done); $('share-feedback').hidden = false;
    const undo = work.undoShare(subject, before, revoke ? '' : permission); if (undo) toast(done, {undo});
  } catch (error) { if (sharingActive(epoch, request, sandbox.id)) shareError(errorText(error)); }
  finally { if (sharingActive(epoch, request, sandbox.id)) { sharing.submitting = false; renderShares(); if (!$('share-dialog').contains(document.activeElement) && !work.giveBack(place)) $('share-done').focus(); } }
}
function saveShare(subject, permission) { return mutateShare(subject, permission); }
function revokeShare(subject) { return mutateShare(subject, undefined, true); }
function canManageLimits() { return isOwner() && app.data?.limits?.can_manage === true; }
function quotaLabel(value) { return value === null ? t('limit.none') : Number.isInteger(value) && value > 0 ? t('limit.max', {n: value}) : t('limit.unknown'); }
function renderAdminControls() {
  $('storage-open').disabled = !app.connected || !app.authorized || isProjectBlocked();
  $('volumes-open').disabled = !app.connected || !app.authorized || isProjectBlocked();
  if (!canWrite() && $('create-dialog').open) {
    $('create-dialog').close();
    clearMountRows();
  }
  $('mount-add').disabled = !app.connected || !canWrite() || !app.data?.storage?.length;
  marketControls();
  volumeControls();
  if (app.view === 'storage' && !market.loaded && !market.loading && !market.failed && !$('storage-open').disabled) void loadMarket();
  if (app.view === 'volumes' && !volumesState.loaded && !volumesState.loading && !volumesState.failed && !$('volumes-open').disabled) void loadVolumes();
  if ($('storage-dialog').open && !storageState.saving) {
    if (storageState.writeControls && !canManageStorage()) storageDirectory();
    if (storageState.paused && !$('storage-open').disabled) {
      const controls = storageState.paused;
      storageState.paused = null;
      // Preserve the owner's draft and any fields that were disabled before the interruption.
      if (storageState.writeControls && canManageStorage()) {
        controls.forEach(control => { control.disabled = false; });
      } else void loadStorage();
    }
  }
  const owner = isOwner(); const manageable = canManageLimits(); const inventory = owner ? app.data?.inventory : null;
  $('node-add-open').hidden = !owner; $('node-add-open').disabled = !owner || !app.connected;
  if (!owner && $('node-dialog').open) closeNodePair();
  renderNodePending();
  $('create-open').hidden = app.authMode === 'sso' && app.user?.role === 'viewer';
  $('limits-open').hidden = !owner; $('limits-open').disabled = !manageable || !app.connected;
  attr($('limits-open'), 'title', owner && !manageable ? t('limit.unavailable') : '');
  $('inventory-summary').hidden = !inventory || inventory.scope !== 'project' || app.view === 'members';
  text('inventory-counts', inventory ? t('inventory.counts', {running: inventory.running ?? '—', stopped: inventory.stopped ?? '—', pending: inventory.pending ?? '—'}) : '');
  text('inventory-status', inventory ? inventory.status !== 'known' ? t('inventory.unchecked') : inventory.unresolved ? t('inventory.unresolved', {n: inventory.unresolved}) : inventory.untracked_running ? t('inventory.untracked', {n: inventory.untracked_running}) : '' : '');
  const others = owner || (app.data?.sandboxes || []).some(shownOwner);
  attr($('sandbox-search'), 'placeholder', others ? t('list.search.owner') : t('list.search'));
  attr($('sandbox-search'), 'aria-label', others ? t('list.search.owner.label') : t('list.search.label'));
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
  text('limits-save', app.limitsSubmitting ? t('common.saving') : app.limitsLoading ? t('common.loading') : t('quota.save'));
}
function clearQuotaForm() {
  app.limitsLoading = false; app.limitsSubmitting = false;
  $('limits-mode').value = 'limited'; $('limits-max').value = ''; $('limits-error').hidden = true; text('limits-error', '');
  text('limits-allocated', '—'); text('limits-usage-note', ''); $('limits-sources').replaceChildren(); $('limits-inventory').open = false;
  renderQuotaControls();
}
function renderQuotaInventory() {
  const inventory = app.data?.inventory;
  text('limits-allocated', inventory?.allocated === undefined ? '—' : t('quota.machines', {n: inventory.allocated}));
  text('limits-usage-note', inventory ? live`${t('inventory.usage', {running: inventory.actual_running ?? '—', pending: inventory.pending ?? '—', unresolved: inventory.unresolved ?? '—'})}${inventory.status !== 'known' ? t('inventory.usage.unchecked') : ''}` : t('inventory.none'));
  const sources = $('limits-sources'); sources.replaceChildren();
  for (const source of inventory?.sources || []) {
    const group = el('section', 'quota-source-group'); const row = el('div', 'quota-source'); row.append(el('span', '', source.name), el('span', '', t('inventory.source', {running: source.running ?? '—', stopped: source.stopped ?? '—', unknown: source.unknown ?? '—'}))); group.append(row);
    for (const instance of source.instances || []) { const entry = el('div', 'quota-instance'); entry.append(el('span', 'mono', instance.name), badge(instance.state), el('small', '', instance.managed ? t('inventory.managed') : t('inventory.unmanaged'))); group.append(entry); }
    sources.append(group);
  }
  if (!sources.children.length) sources.append(el('p', '', t('inventory.empty')));
}
async function openLimits() {
  if (!canManageLimits() || !app.connected) return;
  clearQuotaForm(); const epoch = app.authEpoch; const request = ++app.limitsRequest; app.limitsLoading = true; renderQuotaControls();
  $('limits-dialog').showModal(); renderQuotaInventory(); renderControlPlaneQuotas();
  if (app.authMode === 'sso' && app.telemetryEnabled && !app.quotas && !app.quotasUnsupported) void refreshWorkspaceTelemetry();
  try {
    const result = await api('/api/admin/limits');
    if (epoch !== app.authEpoch || request !== app.limitsRequest || !canManageLimits() || !$('limits-dialog').open) return;
    if (result.limits?.can_manage !== true || (result.limits.max_vms !== null && (!Number.isInteger(result.limits.max_vms) || result.limits.max_vms < 1 || result.limits.max_vms > 10000))) throw problem('limit.invalid');
    app.data.limits = result.limits; app.limitsRevision++; renderMetrics();
    $('limits-mode').value = result.limits.max_vms === null ? 'unlimited' : 'limited'; $('limits-max').value = result.limits.max_vms === null ? '' : String(result.limits.max_vms);
  } catch (error) { if (epoch === app.authEpoch && request === app.limitsRequest && canManageLimits()) { text('limits-error', errorText(error)); $('limits-error').hidden = false; } }
  finally { if (epoch === app.authEpoch && request === app.limitsRequest) { app.limitsLoading = false; renderQuotaControls(); } }
}
async function saveLimits(event) {
  event.preventDefault(); if (!canManageLimits() || !app.connected || app.limitsLoading || app.limitsSubmitting || !$('limits-dialog').open) return;
  const max = $('limits-mode').value === 'unlimited' ? null : Number($('limits-max').value);
  if (max !== null && (!Number.isInteger(max) || max < 1 || max > 10000)) { text('limits-error', t('limit.range')); $('limits-error').hidden = false; return; }
  const epoch = app.authEpoch; const request = ++app.limitsRequest; app.limitsSubmitting = true; $('limits-error').hidden = true; renderQuotaControls();
  try {
    const result = await api('/api/admin/limits', {max_vms: max});
    if (epoch !== app.authEpoch || request !== app.limitsRequest || !canManageLimits()) return;
    if (result.limits?.can_manage !== true || result.limits.max_vms !== max) throw problem('limit.unconfirmed');
    app.data.limits = result.limits; app.limitsRevision++; $('limits-dialog').close(); renderMetrics(); toast(t('limit.saved', {limit: quotaLabel(max)}));
  } catch (error) { if (epoch === app.authEpoch && request === app.limitsRequest && canManageLimits()) { text('limits-error', errorText(error)); $('limits-error').hidden = false; } }
  finally { if (epoch === app.authEpoch && request === app.limitsRequest) { app.limitsSubmitting = false; renderQuotaControls(); } }
}
function isReady(sandbox) { const node = nodeFor(sandbox?.node_id); return Boolean(canAccess(sandbox, 'use') && app.connected && sandbox && node?.online && !node.revoked && !sandbox.access_revoked && lower(sandbox.observed) === 'running' && lower(sandbox.readiness) === 'ready' && lower(sandbox.desired) === 'running' && !pending(sandbox)); }
function actionButton(sandbox, action, {compact = false} = {}) {
  const button = el('button', compact ? 'icon-button' : 'button'); button.type = 'button'; button.dataset.key = `${action}:${sandbox.id}`;
  const inProgress = pending(sandbox);
  setButtonContent(button, action === 'start' ? 'play' : 'stop', inProgress ? t('common.working') : actionLabels[action]);
  if (compact) { const label = t('list.' + action, {name: sandbox.name}); attr(button, 'aria-label', label); attr(button, 'title', label); }
  const observed = lower(sandbox.observed); const node = nodeFor(sandbox.node_id);
  button.disabled = !canAccess(sandbox, 'manage') || !app.connected || !node?.online || node.revoked || sandbox.access_revoked || pending(sandbox) || (action === 'start' ? observed !== 'stopped' : observed !== 'running');
  button.addEventListener('click', () => lifecycle(sandbox, action)); return button;
}
function disableStorageActions() {
  for (const group of document.querySelectorAll('.market-controls')) group.disabled = true;
  $('market-create').disabled = $('market-refresh').disabled = true;
  $('storage-open').disabled = $('mount-add').disabled = $('mount-manage').disabled = true;
  const controls = document.querySelectorAll('#storage-body button, #storage-body input, #storage-body select');
  if ($('storage-dialog').open) storageState.paused ??= [...controls].filter(control => !control.disabled);
  controls.forEach(control => { control.disabled = true; });
}
function disableActions() {
  disableStorageActions();
  app.sandboxSignature = app.nodeSignature = app.memberSignature = null;
  ['create-submit', 'create-open', 'terminal-connect', 'terminal-empty-connect', 'mount-refresh', 'files-refresh', 'files-up', 'file-search', 'limits-open', 'limits-save', 'limits-mode', 'limits-max', 'node-add-open', 'node-approve', 'node-pair-create', 'share-open', 'share-save', 'share-member', 'share-permission', 'invite-create-submit', 'invite-role', 'invite-ttl', 'invite-max-uses', 'members-refresh', 'team-submit', 'invite-accept-confirm'].forEach(id => { $(id).disabled = true; });
  document.querySelectorAll('.row-actions button, #computer-actions button, #detail-lifecycle button, [data-root], #share-list button, #share-list select, #member-rows button, #member-rows select, #invite-rows button').forEach(button => { button.disabled = true; });
}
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
function roleLabel(role) { return Object.hasOwn(roleLabels, role) ? roleLabels[role] : (role || t('role.member')); }
function observedProjectQuotaFloor() {
  const running = (app.data?.sandboxes || []).filter(s =>
    lower(s.observed) === 'running' &&
    (!s.desired || lower(s.desired) === 'running') &&
    !s.access_revoked &&
    !nodeFor(s.node_id)?.revoked
  );
  if (!running.length) return null;
  return {
    active_sandboxes: running.length,
    active_vcpu: running.reduce((n, s) => n + (s.resources?.vcpu || 0), 0),
    active_memory_mib: running.reduce((n, s) => n + (s.resources?.memory_mib || 0), 0),
    committed_disk_gib: running.reduce((n, s) => n + (s.resources?.disk_gib || 0), 0),
  };
}
function reconcileProjectQuotaUsage(usage, floor) {
  const src = usage && typeof usage === 'object' ? usage : {};
  const hasRaw = key => Number.isFinite(src[key]) && src[key] >= 0;
  const rawActive = {
    boxes: hasRaw('active_sandboxes') ? src.active_sandboxes : undefined,
    vcpu: hasRaw('active_vcpu') ? src.active_vcpu : undefined,
    memory: hasRaw('active_memory_mib') ? src.active_memory_mib : undefined,
    disk: quotaDiskUsage(src),
  };
  const rawReserved = {
    boxes: Number.isFinite(src.reserved_sandboxes) && src.reserved_sandboxes > 0 ? src.reserved_sandboxes : 0,
    vcpu: Number.isFinite(src.reserved_vcpu) && src.reserved_vcpu > 0 ? src.reserved_vcpu : 0,
    memory: Number.isFinite(src.reserved_memory_mib) && src.reserved_memory_mib > 0 ? src.reserved_memory_mib : 0,
  };
  const floorVal = key => (floor && Number.isFinite(floor[key]) && floor[key] > 0 ? floor[key] : null);
  const floorBoxes = floorVal('active_sandboxes');
  const floorVcpu = floorVal('active_vcpu');
  const floorMem = floorVal('active_memory_mib');
  const floorDisk = floorVal('committed_disk_gib');

  const activeBoxes = floorBoxes !== null ? Math.max(rawActive.boxes ?? 0, floorBoxes) : rawActive.boxes;
  const activeVcpu = floorVcpu !== null ? Math.max(rawActive.vcpu ?? 0, floorVcpu) : rawActive.vcpu;
  const activeMem = floorMem !== null ? Math.max(rawActive.memory ?? 0, floorMem) : rawActive.memory;
  const activeDisk = floorDisk !== null ? Math.max(rawActive.disk ?? 0, floorDisk) : rawActive.disk;

  const defBoxes = floorBoxes !== null ? Math.max(0, floorBoxes - (rawActive.boxes ?? 0)) : 0;
  const defVcpu = floorVcpu !== null ? Math.max(0, floorVcpu - (rawActive.vcpu ?? 0)) : 0;
  const defMem = floorMem !== null ? Math.max(0, floorMem - (rawActive.memory ?? 0)) : 0;

  let reservedBoxes = rawReserved.boxes, reservedVcpu = rawReserved.vcpu, reservedMem = rawReserved.memory;
  const hasBoxesReserved = Number.isFinite(src.reserved_sandboxes);
  const hasVcpuReserved = Number.isFinite(src.reserved_vcpu);
  const hasMemReserved = Number.isFinite(src.reserved_memory_mib);
  const anyDeficit = defBoxes > 0 || defVcpu > 0 || defMem > 0;
  const anyReserved = rawReserved.boxes > 0 || rawReserved.vcpu > 0 || rawReserved.memory > 0;
  if (anyDeficit && anyReserved) {
    // Only deduct from server-reported reserved counts when every present
    // dimension remains mutually consistent (never producing splits such as
    // 0 reserved machines with >0 reserved vCPU, or >0 machines with 0 vCPU).
    const remBoxes = hasBoxesReserved ? rawReserved.boxes - defBoxes : null;
    const remVcpu = hasVcpuReserved ? rawReserved.vcpu - defVcpu : null;
    const remMem = hasMemReserved ? rawReserved.memory - defMem : null;
    const nonNegative = (remBoxes === null || remBoxes >= 0) && (remVcpu === null || remVcpu >= 0) && (remMem === null || remMem >= 0);
    let consistent = nonNegative;
    if (consistent && remBoxes !== null) {
      if (remBoxes === 0) {
        consistent = (remVcpu === null || remVcpu === 0) && (remMem === null || remMem === 0);
      } else {
        consistent = (remVcpu === null || rawReserved.vcpu === 0 || remVcpu > 0) && (remMem === null || rawReserved.memory === 0 || remMem > 0);
      }
    } else if (consistent) {
      const present = [
        remVcpu !== null && rawReserved.vcpu > 0 ? remVcpu : null,
        remMem !== null && rawReserved.memory > 0 ? remMem : null,
      ].filter(v => v !== null);
      consistent = present.length > 0 && (present.every(v => v === 0) || present.every(v => v > 0));
    }
    if (consistent) {
      if (remBoxes !== null) reservedBoxes = remBoxes;
      if (remVcpu !== null) reservedVcpu = remVcpu;
      if (remMem !== null) reservedMem = remMem;
    }
  }
  return {
    boxes: {active: activeBoxes, reserved: reservedBoxes},
    vcpu: {active: activeVcpu, reserved: reservedVcpu},
    memory: {active: activeMem, reserved: reservedMem},
    disk: {active: activeDisk, reserved: 0},
  };
}
function renderMetrics() {
  const data = app.data; if (!data) return; $('totals').hidden = false;
  const boxes = data.sandboxes.filter(s => lower(s.observed) !== 'deleted'); const running = boxes.filter(s => lower(s.observed) === 'running');
  const observedBoxes = running.length;
  const observedVcpu = running.reduce((n, s) => n + (s.resources?.vcpu || 0), 0);
  const observedMem = running.reduce((n, s) => n + (s.resources?.memory_mib || 0), 0);
  const floor = observedProjectQuotaFloor();
  const online = data.nodes.filter(n => n.online && !n.revoked).length; text('metric-nodes', online); text('metric-nodes-label', t('list.online', {n: online}));
  const projectQuota = app.quotas?.project;
  if (projectQuota && (projectQuota.quota || projectQuota.limits || projectQuota.usage)) {
    const usage = projectQuota.usage || {};
    const reconciled = reconcileProjectQuotaUsage(usage, floor);
    const activeBoxes = Number.isFinite(reconciled.boxes.active) ? reconciled.boxes.active : 0;
    const reservedBoxes = reconciled.boxes.reserved;
    const rawMaxBoxes = effectiveQuotaLimit(projectQuota, 'max_active_sandboxes');
    const maxBoxes = Number.isFinite(rawMaxBoxes) && rawMaxBoxes > 0 ? rawMaxBoxes : null;
    const activeVcpu = Number.isFinite(reconciled.vcpu.active) ? reconciled.vcpu.active : 0;
    const reservedVcpu = reconciled.vcpu.reserved;
    const rawMaxVcpu = effectiveQuotaLimit(projectQuota, 'max_active_vcpu');
    const maxVcpu = Number.isFinite(rawMaxVcpu) && rawMaxVcpu > 0 ? rawMaxVcpu : null;
    const activeMem = Number.isFinite(reconciled.memory.active) ? reconciled.memory.active : 0;
    const reservedMem = reconciled.memory.reserved;
    const rawMaxMem = effectiveQuotaLimit(projectQuota, 'max_active_memory_mib');
    const maxMem = Number.isFinite(rawMaxMem) && rawMaxMem > 0 ? rawMaxMem : null;
    const diskUsed = reconciled.disk.active;
    const rawMaxDisk = effectiveQuotaLimit(projectQuota, 'max_disk_gib');
    const maxDisk = Number.isFinite(rawMaxDisk) && rawMaxDisk > 0 ? rawMaxDisk : null;
    text('metric-running', activeBoxes);
    const limitSuffix = maxBoxes !== null ? t('metric.quota', {n: maxBoxes}) : live`/ ${quotaLabel(data.limits?.max_vms)}`;
    text('metric-limit', reservedBoxes > 0 ? live`${t('metric.reserved', {n: reservedBoxes})} ${limitSuffix}` : limitSuffix);
    const vcpu = maxVcpu !== null ? `${activeVcpu} / ${maxVcpu} vCPU` : `${activeVcpu} vCPU`;
    text('metric-cpu', reservedVcpu > 0 ? live`${vcpu} ${t('metric.reserved', {n: reservedVcpu})}` : vcpu);
    const memory = maxMem !== null ? `· ${formatGiB(activeMem)} / ${formatGiB(maxMem)} GiB` : t('metric.allocated', {size: formatGiB(activeMem)});
    text('metric-memory', reservedMem > 0 ? live`${memory} ${t('metric.reserved', {n: formatGiB(reservedMem)})}` : memory);
    const hasDisk = Number.isFinite(diskUsed) || Number.isFinite(rawMaxDisk);
    $('metric-disk-wrap').hidden = !hasDisk;
    if (hasDisk) text('metric-disk', maxDisk !== null ? `${formatNumber(diskUsed ?? 0)} / ${formatNumber(maxDisk)} GiB` : live`${formatNumber(diskUsed ?? 0)} GiB / ${t('common.unlimited')}`);
    const rawMaxSnap = effectiveQuotaLimit(projectQuota, 'max_snapshots');
    const hasSnap = Number.isFinite(usage.snapshots) || Number.isFinite(rawMaxSnap);
    $('metric-snapshot-wrap').hidden = !hasSnap;
    if (hasSnap) text('metric-snapshots', live`${usage.snapshots ?? 0} / ${Number.isFinite(rawMaxSnap) && rawMaxSnap > 0 ? rawMaxSnap : t('common.unlimited')}`);
  } else {
    text('metric-running', observedBoxes);
    text('metric-cpu', `${observedVcpu} vCPU`);
    text('metric-memory', t('metric.allocated', {size: formatGiB(observedMem)}));
    text('metric-limit', live`/ ${quotaLabel(data.limits?.max_vms)}`);
    $('metric-disk-wrap').hidden = true;
    $('metric-snapshot-wrap').hidden = true;
  }
  text('metric-storage', data.storage.length); text('metric-storage-label', t('list.sources', {n: data.storage.length}));
  if (!currentWorkspace() && !app.workspaces.length) text('project-label', live`${data.project || 'default'} · ${app.authMode === 'sso' ? t('workspace.shared') : t('workspace.local')}`);
  $('create-open').disabled = !canWrite() || !app.connected || !data.nodes.some(usableNode); $('create-submit').disabled = app.createSubmitting || !canSubmitCreate(); renderAdminControls();
  if ($('node-dialog').open && nodePair.session?.node) renderNodePair();
}
// The name that the row shows. An id is searched by owners only.
function shownOwner(sandbox) { const name = sandbox.owner ? personName(sandbox.owner) : ''; return name === sandbox.owner ? '' : name; }
function filteredSandboxes(sandboxes, query = '', status = 'all') {
  const needle = query.trim().toLowerCase();
  return sandboxes.filter(sandbox => {
    const observed = lower(sandbox.observed);
    if (observed === 'deleted') return false;
    const matchesText = [sandbox.name, sandbox.id, nodeFor(sandbox.node_id)?.name, sandbox.node_id, ...(isOwner() ? [sandbox.owner] : []), shownOwner(sandbox)].some(value => lower(value).includes(needle));
    const inProgress = pending(sandbox) || ['creating', 'starting', 'stopping', 'deleting'].includes(observed);
    const attention = sandbox.access_revoked || !nodeFor(sandbox.node_id)?.online || ['failed', 'unknown'].includes(observed) || (observed === 'running' && lower(sandbox.readiness) !== 'ready') || work.statusKey(sandbox) === 'need';
    return matchesText && (status === 'all' || (status === 'pending' ? inProgress : status === 'attention' ? attention : observed === status));
  });
}
async function copyText(value, label) {
  if (!value) return;
  try { await navigator.clipboard.writeText(value); toast(t('toast.copied', {what: label})); }
  catch { toast(t('toast.copyBlocked')); }
}
const RESERVED_PREVIEW_PORTS = new Set([22, 53, 3128, 9222]);
function validatePreviewPort(raw) {
  const value = String(raw ?? '').trim();
  if (!/^[1-9][0-9]{0,4}$/.test(value)) return {error: t('preview.error.invalidPort')};
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return {error: t('preview.error.invalidPort')};
  if (RESERVED_PREVIEW_PORTS.has(port)) return {error: t('preview.error.reserved', {port})};
  return {port};
}
function normalizePreviewPath(raw) {
  const trimmed = String(raw ?? '').trim();
  const path = !trimmed ? '/' : trimmed.startsWith('/') ? trimmed : '/' + trimmed;
  if (path.length > 2048 || path.startsWith('//') || path.startsWith('/\\') || path.includes('\\') || /[\s\u0000-\u001f\u007f]/.test(path)) {
    return {error: t('preview.error.invalidPath')};
  }
  return {path};
}
function safePreviewURL(raw) {
  if (typeof raw !== 'string' || !raw) return '';
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    if (app.previewBaseDomain && !parsed.host.toLowerCase().endsWith('.' + app.previewBaseDomain.toLowerCase())) return '';
    return parsed.href;
  } catch { return ''; }
}
function parseWorkRoute(raw) {
  if (typeof raw !== 'string' || !raw) return null;
  const match = /^preview:([1-9][0-9]{0,4})$/.exec(raw.trim());
  if (!match) return null;
  const checked = validatePreviewPort(match[1]);
  return checked.port ? {kind: 'preview', port: checked.port} : null;
}
function sandboxPorts(sandbox) {
  if (!sandbox || !isReady(sandbox) || !canAccess(sandbox, 'use') || !Array.isArray(sandbox.listening_ports)) return [];
  const seen = new Set(), out = [];
  for (const item of sandbox.listening_ports) {
    const port = Number(item?.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535 || RESERVED_PREVIEW_PORTS.has(port) || seen.has(port)) continue;
    seen.add(port);
    out.push({port, address: typeof item.address === 'string' ? item.address : '127.0.0.1', process: typeof item.process === 'string' ? item.process : ''});
  }
  return out.sort((a, b) => a.port - b.port);
}
function portForwardCommand(sandbox, port) {
  const name = sandbox?.name || sandbox?.id || 'sandbox';
  return `hbx port-forward ${name} ${port}:${port}`;
}
function detachNode(node, parent) {
  if (!node) return;
  if (typeof node.remove === 'function') { node.remove(); return; }
  if (parent && Array.isArray(parent.children)) parent.children = parent.children.filter(child => child !== node);
}
const hbxWorkbench = (() => {
  const kinds = new Map();
  const tabs = new Map();
  let active = 'terminal';
  let sandboxId = null;
  let sandboxIdentity = '';

  function syncTabBarSelection() {
    const termTab = $('center-tab-terminal');
    const isTerminal = active === 'terminal';
    if (termTab) {
      termTab.setAttribute('aria-selected', String(isTerminal));
      termTab.tabIndex = isTerminal ? 0 : -1;
    }
    for (const [id, entry] of tabs) {
      const selected = id === active;
      entry.tabButton.setAttribute('aria-selected', String(selected));
      entry.tabButton.tabIndex = selected ? 0 : -1;
      entry.tabGroup.classList.toggle('active', selected);
      entry.panel.hidden = !selected;
    }
    $('terminal-pane').hidden = !isTerminal;
    $('center-dynamic-panels').hidden = isTerminal;
    $('terminal-bar-tools').hidden = !isTerminal;
    $('terminal-message').hidden = !isTerminal;
    $('terminal-exit-hint').hidden = !isTerminal;
    $('preview-footer-message').hidden = isTerminal;
  }

  function setFooterMessage(message) {
    text('preview-footer-message', message || '');
  }

  function registerTabKind(kind, definition) {
    if (!kind || !definition || typeof definition.create !== 'function') return;
    kinds.set(kind, definition);
  }

  function openTab(kind, params = {}, {activate = true, sync = true} = {}) {
    const def = kinds.get(kind);
    if (!def) return null;
    const id = typeof def.key === 'function' ? def.key(params) : `${kind}:${Date.now()}`;
    const existing = tabs.get(id);
    if (existing) {
      if (typeof def.onReopen === 'function') def.onReopen(existing, params, apiContext);
      if (activate) activateTab(id, {sync});
      return existing;
    }
    const panelId = 'center-panel-' + id.replace(/[^a-zA-Z0-9_-]/g, '-');
    const tabIdAttr = 'center-tab-' + id.replace(/[^a-zA-Z0-9_-]/g, '-');
    const tabGroup = el('div', 'center-tab-group');
    tabGroup.dataset.workGroup = id;
    const tabButton = el('button', 'center-tab');
    tabButton.type = 'button';
    tabButton.id = tabIdAttr;
    tabButton.setAttribute('role', 'tab');
    tabButton.setAttribute('aria-selected', 'false');
    tabButton.setAttribute('aria-controls', panelId);
    tabButton.tabIndex = -1;
    tabButton.dataset.workTab = id;
    const iconName = typeof def.icon === 'function' ? def.icon(params) : 'globe';
    const labelText = typeof def.label === 'function' ? def.label(params) : id;
    tabButton.append(icon(iconName), el('span', '', labelText));
    tabButton.addEventListener('click', () => activateTab(id));

    const closeBtn = el('button', 'center-tab-close');
    closeBtn.type = 'button';
    closeBtn.append(icon('close'));
    const closeLabel = typeof def.closeLabel === 'function' ? def.closeLabel(params) : t('common.close');
    attr(closeBtn, 'aria-label', closeLabel);
    attr(closeBtn, 'title', closeLabel);
    closeBtn.addEventListener('click', event => { event.stopPropagation?.(); closeTab(id); });
    tabGroup.append(tabButton, closeBtn);

    const panel = el('section', 'center-panel');
    panel.id = panelId;
    panel.hidden = true;
    panel.setAttribute('role', 'tabpanel');
    panel.setAttribute('aria-labelledby', tabIdAttr);

    const entry = {id, kind, params, def, tabGroup, tabButton, closeBtn, panel, disposed: false};
    tabs.set(id, entry);
    $('center-tabs').append(tabGroup);
    $('center-dynamic-panels').append(panel);
    def.create(entry, apiContext);
    if (activate) activateTab(id, {sync});
    else syncTabBarSelection();
    return entry;
  }

  function activateTab(id, {sync = true, focus = false} = {}) {
    const nextId = id === 'terminal' || tabs.has(id) ? id : 'terminal';
    const prevId = active;
    if (prevId !== nextId && prevId !== 'terminal') {
      const prevEntry = tabs.get(prevId);
      prevEntry?.def.onDeactivate?.(prevEntry, apiContext);
    }
    active = nextId;
    syncTabBarSelection();
    if (nextId === 'terminal') {
      scheduleFitTerminal();
      if (focus && app.terminal && !app.terminal.closed && app.terminal.ready) app.terminal.term.focus();
    } else {
      const entry = tabs.get(nextId);
      entry?.def.onActivate?.(entry, apiContext);
    }
    if (sync) syncRoute();
    return active;
  }

  function closeTab(id, {sync = true} = {}) {
    if (id === 'terminal') return false;
    const entry = tabs.get(id);
    if (!entry) return false;
    const order = ['terminal', ...tabs.keys()];
    const idx = order.indexOf(id);
    entry.disposed = true;
    try { entry.def.onDispose?.(entry, apiContext); } catch { /* Best-effort cleanup. */ }
    tabs.delete(id);
    detachNode(entry.tabGroup, $('center-tabs'));
    detachNode(entry.panel, $('center-dynamic-panels'));
    if (active === id) {
      const fallback = order[idx + 1] && tabs.has(order[idx + 1]) ? order[idx + 1] : order[Math.max(0, idx - 1)] || 'terminal';
      activateTab(fallback, {sync});
    } else {
      syncTabBarSelection();
      if (sync) syncRoute();
    }
    return true;
  }

  function clearAll({sync = false} = {}) {
    for (const entry of [...tabs.values()]) {
      entry.disposed = true;
      try { entry.def.onDispose?.(entry, apiContext); } catch { /* Best-effort cleanup. */ }
      detachNode(entry.tabGroup, $('center-tabs'));
      detachNode(entry.panel, $('center-dynamic-panels'));
    }
    tabs.clear();
    sandboxId = null;
    sandboxIdentity = '';
    active = 'terminal';
    setFooterMessage('');
    syncTabBarSelection();
    if (sync) syncRoute();
  }

  function resetForSandbox(nextSandboxId, nextIdentity) {
    clearAll({sync: false});
    sandboxId = nextSandboxId || null;
    sandboxIdentity = nextIdentity || '';
  }

  function onSandboxUpdate(sandbox) {
    for (const entry of [...tabs.values()]) {
      entry.def.onSandboxUpdate?.(entry, sandbox, apiContext);
    }
  }

  function routeWorkValue() {
    if (active === 'terminal') return '';
    const entry = tabs.get(active);
    return entry?.def.routeValue ? entry.def.routeValue(entry) : '';
  }

  function tabButtons() {
    return [$('center-tab-terminal'), ...[...tabs.values()].map(entry => entry.tabButton)].filter(Boolean);
  }

  function handleTabKeydown(event) {
    if (!['ArrowRight', 'ArrowLeft', 'Home', 'End'].includes(event.key)) return;
    const list = tabButtons();
    if (list.length < 2) return;
    const currentButton = event.target?.closest?.('[data-work-tab]') || (event.target?.dataset?.workTab ? event.target : null);
    const index = currentButton ? list.indexOf(currentButton) : list.findIndex(button => button.dataset?.workTab === active || (button === $('center-tab-terminal') && active === 'terminal'));
    if (index < 0) return;
    let next;
    if (event.key === 'ArrowRight') next = (index + 1) % list.length;
    else if (event.key === 'ArrowLeft') next = (index + list.length - 1) % list.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = list.length - 1;
    if (next === undefined) return;
    event.preventDefault();
    const targetButton = list[next];
    const targetId = targetButton.dataset?.workTab || (targetButton === $('center-tab-terminal') ? 'terminal' : '');
    if (targetId) activateTab(targetId, {focus: false});
    targetButton.focus?.();
  }

  const apiContext = {
    getSandbox: () => current(),
    setFooterMessage,
    isActive: id => active === id,
  };

  return {
    registerTabKind,
    openTab,
    activateTab,
    closeTab,
    clearAll,
    resetForSandbox,
    onSandboxUpdate,
    routeWorkValue,
    tabButtons,
    handleTabKeydown,
    activeTab: () => active,
    listTabs: () => [...tabs.values()].map(e => ({id: e.id, kind: e.kind, port: e.port, path: e.path})),
    get sandboxId() { return sandboxId; },
    set sandboxId(v) { sandboxId = v; },
    get sandboxIdentity() { return sandboxIdentity; },
    set sandboxIdentity(v) { sandboxIdentity = v; },
  };
})();
if (typeof window !== 'undefined') window.hbxWorkbench = hbxWorkbench;

function renderPreviewState(tab, mode, detail = '') {
  const sandbox = current();
  tab.mode = mode;
  if (tab.frame) {
    tab.frame.hidden = true;
    tab.frame.src = 'about:blank';
  }
  const box = tab.stateBox;
  box.replaceChildren();
  box.hidden = false;
  if (mode === 'loading') {
    box.append(el('div', 'preview-skeleton'), el('h3', '', t('preview.loading')), el('p', '', t('preview.loadingOrigin', {port: tab.port})));
    return;
  }
  if (mode === 'notConfigured') {
    const cmdText = portForwardCommand(sandbox, tab.port);
    const cmdBox = el('div', 'command');
    const pre = el('pre');
    pre.append(el('code', '', cmdText));
    const copyBtn = el('button', 'icon-button');
    copyBtn.type = 'button';
    copyBtn.append(icon('copy'));
    attr(copyBtn, 'aria-label', t('preview.copyCli'));
    attr(copyBtn, 'title', t('preview.copyCli'));
    copyBtn.addEventListener('click', () => void copyText(cmdText, t('preview.cliCopiedLabel')));
    cmdBox.append(pre, copyBtn);
    box.append(el('h3', '', t('preview.notConfiguredTitle')), el('p', '', t('preview.notConfiguredNote')), cmdBox);
    return;
  }
  if (mode === 'stopped') {
    box.append(el('h3', '', t('preview.stoppedTitle')), el('p', '', t('preview.stoppedNote')));
    return;
  }
  if (mode === 'notReady') {
    box.append(el('h3', '', t('preview.notReadyTitle')), el('p', '', t('preview.notReadyNote')));
    return;
  }
  if (mode === 'needUse') {
    box.append(el('h3', '', t('preview.needUseTitle')), el('p', '', t('preview.needUseNote')));
    return;
  }
  const actions = el('div', 'preview-state-actions');
  const retry = el('button', 'button primary', t('common.retry'));
  retry.type = 'button';
  retry.addEventListener('click', () => void loadPreviewTab(tab));
  actions.append(retry);
  box.append(el('h3', '', t('preview.failedTitle')), el('p', '', detail || t('error.network')), actions);
}

function updatePreviewPortTag(tab, sandbox) {
  if (!tab.portTag) return;
  const discovered = sandboxPorts(sandbox).find(p => p.port === tab.port);
  tab.portTag.textContent = discovered?.process ? `:${tab.port} · ${discovered.process}` : `:${tab.port}`;
}

async function loadPreviewTab(tab, {path} = {}) {
  if (!tab || tab.disposed) return;
  if (path !== undefined) {
    tab.path = path;
    if (tab.pathInput) tab.pathInput.value = path;
  }
  tab.abort?.abort();
  tab.abort = null;
  const sandbox = current();
  updatePreviewPortTag(tab, sandbox);
  if (!sandbox || !app.authorized || !canAccess(sandbox, 'use')) {
    renderPreviewState(tab, 'needUse');
    return;
  }
  if (!app.previewEnabled) {
    renderPreviewState(tab, 'notConfigured');
    return;
  }
  if (!isReady(sandbox)) {
    renderPreviewState(tab, lower(sandbox.observed) === 'stopped' ? 'stopped' : 'notReady');
    return;
  }
  const controller = new AbortController();
  tab.abort = controller;
  const epoch = app.authEpoch;
  const targetIdentity = identity(sandbox);
  const seq = ++tab.reqSeq;
  renderPreviewState(tab, 'loading');
  try {
    const res = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/ports/${tab.port}/preview-ticket`, {path: tab.path}, {signal: controller.signal});
    if (tab.disposed || controller.signal.aborted || tab.reqSeq !== seq || epoch !== app.authEpoch || !isReady(current()) || !canAccess(current(), 'use') || identity(current()) !== targetIdentity) return;
    const url = safePreviewURL(res?.url);
    if (!url) throw problem('error.unreadable', {status: 502});
    tab.origin = typeof res.origin === 'string' ? res.origin : '';
    tab.mode = 'loaded';
    tab.stateBox.hidden = true;
    tab.frame.hidden = false;
    tab.frame.src = url;
    if (hbxWorkbench.activeTab() === tab.id) {
      text('preview-footer-message', tab.origin ? t('preview.footer', {origin: tab.origin}) : t('preview.footerPort', {port: tab.port}));
    }
  } catch (error) {
    if (error?.aborted || controller.signal.aborted || tab.disposed || tab.reqSeq !== seq || epoch !== app.authEpoch || !isReady(current()) || !canAccess(current(), 'use') || identity(current()) !== targetIdentity) return;
    if (error?.code === 'preview_not_configured') {
      app.previewEnabled = false;
      renderPreviewState(tab, 'notConfigured');
      return;
    }
    renderPreviewState(tab, 'error', errorText(error));
  }
}

async function openPreviewNewWindow(tab) {
  const sandbox = current();
  if (!sandbox || !app.authorized || !canAccess(sandbox, 'use') || !isReady(sandbox)) return;
  if (!app.previewEnabled) {
    toast(t('preview.notConfiguredTitle'));
    return;
  }
  tab.openWindowAbort?.abort();
  const controller = new AbortController();
  tab.openWindowAbort = controller;
  const epoch = app.authEpoch;
  const targetIdentity = identity(sandbox);
  try {
    const res = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/ports/${tab.port}/preview-ticket`, {path: tab.path}, {signal: controller.signal});
    if (tab.disposed || controller.signal.aborted || epoch !== app.authEpoch || !isReady(current()) || !canAccess(current(), 'use') || identity(current()) !== targetIdentity) return;
    const url = safePreviewURL(res?.url);
    if (!url) return;
    const opened = typeof window !== 'undefined' ? window.open?.(url, '_blank', 'noopener,noreferrer') : null;
    if (!opened) toast(t('preview.popupBlocked'));
  } catch (error) {
    if (!error?.aborted && !controller.signal.aborted && epoch === app.authEpoch) toast(errorText(error));
  }
}

hbxWorkbench.registerTabKind('preview', {
  key: ({port}) => 'preview:' + port,
  icon: () => 'globe',
  label: ({port}) => ':' + port,
  closeLabel: ({port}) => t('preview.closeTab', {port}),
  routeValue: tab => 'preview:' + tab.port,
  create(tab, ctx) {
    tab.port = tab.params.port;
    tab.path = tab.params.path || '/';
    tab.origin = '';
    tab.reqSeq = 0;
    tab.abort = null;
    tab.openWindowAbort = null;
    tab.mode = 'init';

    const wrap = el('div', 'preview-panel');
    const bar = el('div', 'preview-bar');
    const reloadBtn = el('button', 'icon-button');
    reloadBtn.type = 'button';
    reloadBtn.append(icon('refresh'));
    attr(reloadBtn, 'aria-label', t('preview.reload'));
    attr(reloadBtn, 'title', t('preview.reload'));
    reloadBtn.addEventListener('click', () => void loadPreviewTab(tab));

    const portTag = el('span', 'preview-port-tag', `:${tab.port}`);
    tab.portTag = portTag;

    const pathForm = el('form', 'preview-path-form');
    const pathInput = el('input', 'preview-path-input');
    pathInput.type = 'text';
    pathInput.value = tab.path;
    pathInput.autocomplete = 'off';
    pathInput.spellcheck = false;
    attr(pathInput, 'aria-label', t('preview.pathLabel'));
    tab.pathInput = pathInput;
    pathForm.append(pathInput);
    pathForm.addEventListener('submit', event => {
      event.preventDefault();
      const checked = normalizePreviewPath(pathInput.value);
      if (checked.error) { toast(checked.error); return; }
      void loadPreviewTab(tab, {path: checked.path});
    });

    const actions = el('div', 'preview-bar-actions');
    const openBtn = el('button', 'icon-button');
    openBtn.type = 'button';
    openBtn.append(icon('external'));
    attr(openBtn, 'aria-label', t('preview.openWindow'));
    attr(openBtn, 'title', t('preview.openWindow'));
    openBtn.addEventListener('click', () => void openPreviewNewWindow(tab));

    const copyBtn = el('button', 'icon-button');
    copyBtn.type = 'button';
    copyBtn.append(icon('copy'));
    attr(copyBtn, 'aria-label', t('preview.copyCli'));
    attr(copyBtn, 'title', t('preview.copyCli'));
    copyBtn.addEventListener('click', () => void copyText(portForwardCommand(ctx.getSandbox(), tab.port), t('preview.cliCopiedLabel')));

    actions.append(openBtn, copyBtn);
    bar.append(reloadBtn, portTag, pathForm, actions);

    const stage = el('div', 'preview-stage');
    const stateBox = el('div', 'preview-state');
    const frame = el('iframe', 'preview-frame');
    frame.hidden = true;
    frame.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox');
    frame.setAttribute('referrerpolicy', 'no-referrer');
    attr(frame, 'title', t('preview.frameTitle', {port: tab.port}));
    stage.append(stateBox, frame);

    tab.stateBox = stateBox;
    tab.frame = frame;
    wrap.append(bar, stage);
    tab.panel.append(wrap);
    void loadPreviewTab(tab);
  },
  onReopen(tab, params) {
    if (params?.path && params.path !== tab.path) void loadPreviewTab(tab, {path: params.path});
  },
  onActivate(tab, ctx) {
    ctx.setFooterMessage(tab.origin ? t('preview.footer', {origin: tab.origin}) : t('preview.footerPort', {port: tab.port}));
  },
  onSandboxUpdate(tab, sandbox) {
    updatePreviewPortTag(tab, sandbox);
    if (!sandbox || !app.authorized || !canAccess(sandbox, 'use')) {
      tab.reqSeq++;
      tab.abort?.abort();
      tab.abort = null;
      tab.openWindowAbort?.abort();
      tab.openWindowAbort = null;
      if (tab.mode !== 'needUse') renderPreviewState(tab, 'needUse');
      return;
    }
    if (!isReady(sandbox)) {
      tab.reqSeq++;
      tab.abort?.abort();
      tab.abort = null;
      tab.openWindowAbort?.abort();
      tab.openWindowAbort = null;
      const want = lower(sandbox.observed) === 'stopped' ? 'stopped' : 'notReady';
      if (tab.mode !== want) renderPreviewState(tab, want);
      return;
    }
    if (tab.mode === 'stopped' || tab.mode === 'notReady' || tab.mode === 'needUse') {
      void loadPreviewTab(tab);
    }
  },
  onDispose(tab) {
    tab.abort?.abort();
    tab.abort = null;
    tab.openWindowAbort?.abort();
    tab.openWindowAbort = null;
    if (tab.frame) {
      tab.frame.src = 'about:blank';
      tab.frame.hidden = true;
    }
  },
});

function openPreviewTab(rawPort, {path = '/', activate = true, sync = true} = {}) {
  const checked = validatePreviewPort(rawPort);
  if (checked.error) { toast(checked.error); return null; }
  const normalized = normalizePreviewPath(path);
  if (normalized.error) { toast(normalized.error); return null; }
  setCenterMenuOpen(false);
  return hbxWorkbench.openTab('preview', {port: checked.port, path: normalized.path}, {activate, sync});
}

function openPreviewForSandbox(sandboxId, port) {
  if (app.selected !== sandboxId || !$('detail-dialog').open) select(sandboxId);
  return openPreviewTab(port, {activate: true, sync: true});
}

function setCenterMenuOpen(open, {focus = false} = {}) {
  const next = Boolean(open) && Boolean(current()) && Boolean(app.authorized);
  app.centerMenuOpen = next;
  const menu = $('center-tab-menu'), trigger = $('center-tab-add');
  if (menu) menu.hidden = !next;
  if (trigger) trigger.setAttribute('aria-expanded', String(next));
  if (!next) {
    text('center-tab-menu-error', '');
    $('center-tab-menu-error').hidden = true;
    if (focus) trigger?.focus?.({preventScroll: true});
  } else {
    renderCenterTabMenu(current());
    $('center-tab-custom-port')?.focus?.({preventScroll: true});
  }
}

function renderCenterTabMenu(sandbox) {
  const container = $('center-tab-menu-ports');
  if (!container) return;
  const ports = sandboxPorts(sandbox);
  container.replaceChildren();
  if (!ports.length) {
    container.append(el('p', 'center-tab-menu-empty', t('preview.noneDiscovered')));
  } else {
    for (const entry of ports) {
      const item = el('button', 'menu-item');
      item.type = 'button';
      item.setAttribute('role', 'menuitem');
      item.append(el('span', 'mono', `:${entry.port}`), el('span', 'quiet', entry.process || entry.address));
      item.addEventListener('click', () => openPreviewTab(entry.port));
      container.append(item);
    }
  }
  const canPreview = Boolean(sandbox && app.authorized && canAccess(sandbox, 'use') && isReady(sandbox));
  $('center-tab-custom-open').disabled = !canPreview;
  $('center-tab-custom-port').disabled = !canPreview;
}

function renderPorts(sandbox) {
  const list = $('ports-list'), badgeCount = $('ports-tab-count');
  if (!list) return;
  const ports = sandboxPorts(sandbox);
  const ready = Boolean(sandbox && app.authorized && isReady(sandbox));
  const usable = Boolean(sandbox && canAccess(sandbox, 'use'));
  if (badgeCount) {
    badgeCount.hidden = ports.length === 0;
    badgeCount.textContent = ports.length > 0 ? String(ports.length) : '';
  }
  const sig = JSON.stringify([sandbox?.id, sandbox?.name, ready, usable, app.previewEnabled, ports]);
  if (app.portsSignature === sig) return;
  app.portsSignature = sig;

  work.keepFocus(list, () => {
    list.replaceChildren();
    if (!usable) {
      list.append(el('p', 'quiet', t('ports.needUse')));
    } else if (!ready) {
      list.append(el('p', 'quiet', t('ports.stopped')));
    } else if (!ports.length) {
      list.append(el('p', 'quiet', t('ports.empty')));
    } else {
      for (const entry of ports) {
        const row = el('div', 'port-row');
        const meta = el('div', 'port-meta');
        meta.append(el('strong', '', `:${entry.port}`), el('span', '', entry.process ? `${entry.process} · ${entry.address}` : entry.address));
        const actions = el('div', 'port-actions');
        const previewBtn = el('button', 'button primary', t('ports.preview'));
        previewBtn.type = 'button';
        previewBtn.dataset.key = `port-preview:${entry.port}`;
        previewBtn.addEventListener('click', () => openPreviewTab(entry.port));
        const copyBtn = el('button', 'button', t('ports.copyCli'));
        copyBtn.type = 'button';
        copyBtn.dataset.key = `port-cli:${entry.port}`;
        copyBtn.addEventListener('click', () => void copyText(portForwardCommand(sandbox, entry.port), t('preview.cliCopiedLabel')));
        actions.append(previewBtn, copyBtn);
        row.append(meta, actions);
        list.append(row);
      }
    }
  });
  $('ports-custom-input').disabled = !ready || !usable;
  $('ports-custom-open').disabled = !ready || !usable;
  text('ports-note', usable && ready && !app.previewEnabled ? t('ports.gatewayOff') : '');
}
function routeFromSearch(search) {
  const params = new URLSearchParams(search);
  const rawTab = params.get('tab') === 'activity' ? 'operations' : params.get('tab');
  const work = parseWorkRoute(params.get('work'));
  return {view: ['sandboxes', 'nodes', 'volumes', 'operations', 'storage', 'members'].includes(params.get('view')) ? params.get('view') : 'sandboxes', sandbox: params.get('instance'), tab: ['overview', 'files', 'ports', 'storage', 'operations'].includes(rawTab) ? rawTab : 'overview', ...(work ? {work} : {})};
}
function applyInitialRoute(search) {
  const initialRoute = routeFromSearch(search);
  const params = new URLSearchParams(search || '');
  const computer = params.get('computer');
  const validExplicitTab = ['overview', 'files', 'ports', 'storage', 'operations', 'activity'].includes(params.get('tab'));
  if (initialRoute.view === 'storage') market.driver = params.get('plugin') || '';
  changeView(initialRoute.view);
  if (initialRoute.view === 'storage' || initialRoute.view === 'volumes') return;
  if (initialRoute.sandbox && app.data?.sandboxes.some(s => s.id === initialRoute.sandbox)) {
    select(initialRoute.sandbox);
    changeTab(initialRoute.tab, {reveal: validExplicitTab || initialRoute.tab !== 'overview'});
    if (initialRoute.work?.kind === 'preview') openPreviewTab(initialRoute.work.port, {activate: true, sync: false});
    syncRoute();
  }
  if (initialRoute.view === 'nodes' && app.data?.nodes.some(node => node.id === computer)) selectComputer(computer);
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
  url.searchParams.delete('view'); url.searchParams.delete('instance'); url.searchParams.delete('tab'); url.searchParams.delete('work'); url.searchParams.delete('computer'); url.hash = '';
  if (app.view !== 'sandboxes') url.searchParams.set('view', app.view);
  url.searchParams.delete('plugin');
  if (app.view === 'storage' && market.driver) url.searchParams.set('plugin', market.driver);
  if (app.view === 'sandboxes' && $('detail-dialog').open && app.selected) {
    url.searchParams.set('instance', app.selected);
    if (app.tab !== 'overview') url.searchParams.set('tab', app.tab);
    const workRoute = hbxWorkbench.routeWorkValue();
    if (workRoute) url.searchParams.set('work', workRoute);
  }
  if (app.view === 'nodes' && $('computer-dialog').open && app.computer) url.searchParams.set('computer', app.computer);
  history.replaceState(null, '', url.pathname + url.search);
}
function emptyState(title, help, label, run, disabled = false) {
  const box = el('div', 'empty'); box.append(el('h2', '', title), el('p', '', help));
  if (label) { const button = el('button', 'button', label); button.type = 'button'; button.disabled = disabled; button.addEventListener('click', run); box.append(button); }
  return box;
}
function openedSandbox() { return $('detail-dialog').open ? app.selected : null; }
function renderSandboxes() {
  if (!app.data) return;
  const query = $('sandbox-search').value.trim().toLowerCase(); const status = $('sandbox-status').value || 'all'; const boxes = filteredSandboxes(app.data.sandboxes, query, status);
  const total = app.data.sandboxes.filter(s => lower(s.observed) !== 'deleted').length; const opened = openedSandbox();
  text('result-count', query || status !== 'all' ? t('list.countFiltered', {shown: boxes.length, n: total}) : t('list.count', {n: total})); $('filter-clear').hidden = !query && status === 'all';
  renderRail();
  const signature = JSON.stringify([query, status, app.grouping, opened, app.authorized, app.connected, isOwner(), app.data.nodes.length, $('create-open').disabled, boxes.map(sandbox => { const node = nodeFor(sandbox.node_id); const op = operationsFor(sandbox.id)[0]; return [sandbox.id, sandbox.name, sandbox.owner, sandbox.owner ? personName(sandbox.owner) : '', sandbox.access, sandbox.observed, sandbox.readiness, sandbox.reason, sandbox.node_id, sandbox.runtime, sandbox.environment?.arch, sandbox.resources, sandbox.access_revoked, pending(sandbox), work.statusKey(sandbox), op?.id, op?.state, op?.updated_at, node?.name, node?.online, node?.revoked, app.grouping === 'computer' ? node?.status : 0]; })]);
  if (signature === app.sandboxSignature) return; app.sandboxSignature = signature;
  const container = $('sandbox-rows');
  work.keepFocus(container, () => {
    container.replaceChildren();
    if (!boxes.length) {
      if (query || status !== 'all') container.append(emptyState(t('list.noMatch'), t('list.noMatch.help'), t('list.clear'), clearFilters));
      else if (!app.data.nodes.length && isOwner()) container.append(emptyState(t('list.empty'), t('list.empty.noComputer'), t('node.add'), () => { changeView('nodes'); void openNodePair(); }, $('node-add-open').disabled));
      else container.append(emptyState(t('list.empty'), canWrite() ? t('list.empty.help') : t('list.empty.viewer'), canWrite() ? t('create.open') : null, () => openCreate(), $('create-open').disabled));
      return;
    }
    work.groups(boxes, app.grouping).forEach((group, index) => {
      const section = el('section', 'group'); section.dataset.group = group.id; const title = el('h2', 'group-title'); title.id = 'sandbox-group-' + index; section.setAttribute('aria-labelledby', title.id);
      title.append(el('span', '', group.title), el('span', 'count', group.items.length)); if (group.node) title.append(...computerLoad(group.node));
      const rows = el('ul', 'rows'); for (const item of group.items) rows.append(sandboxRow(item, opened)); section.append(title, rows); container.append(section);
    });
  });
}
function computerLoad(node) {
  const limits = node.status?.limits || node.limits || {}, capacity = node.status?.capacity; const parts = [];
  if (work.nodeNeed(node)) { const state = nodeDisplayState(node); parts.push(badge(state.state, state.label)); }
  if (capacity) parts.push(el('span', 'load', `${capacity.allocated_vcpu ?? 0} / ${limits.max_vcpu ?? '—'} vCPU · ${formatGiB(capacity.allocated_memory_mib || 0)} / ${formatGiB(limits.max_memory_mib)} GiB`));
  return parts;
}
function sandboxRow({sandbox, need}, opened) {
  const row = el('li', ['row', need ? 'need' : '', sandbox.id === opened ? 'selected' : ''].filter(Boolean).join(' ')); row.dataset.id = sandbox.id;
  const open = el('button', 'row-open'); open.type = 'button'; open.dataset.open = sandbox.id; open.dataset.key = 'open:' + sandbox.id; if (sandbox.id === opened) open.setAttribute('aria-current', 'true');
  open.append(el('strong', '', sandbox.name)); if (sandbox.owner && sandbox.owner !== app.user?.subject) { const name = el('small', '', personName(sandbox.owner)); name.title = sandbox.owner; open.append(name); } open.title = sandbox.id;
  open.addEventListener('click', () => select(sandbox.id));
  const state = el('span', 'row-state'); state.append(need ? badge(need.state, need.text) : badge(sandbox.observed));
  const note = el('span', 'row-note'); const said = work.rowNote(sandbox); note.append(said?.nodeType ? said : el('span', '', said));
  const actions = el('div', 'row-actions'); if (isReady(sandbox)) { const enter = el('button', 'icon-button'), label = t('list.terminal', {name: sandbox.name}); enter.type = 'button'; enter.dataset.key = 'terminal:' + sandbox.id; enter.append(icon('terminal')); attr(enter, 'aria-label', label); attr(enter, 'title', label); enter.addEventListener('click', () => work.openTerminal(sandbox)); actions.append(enter); }
  const action = actionButton(sandbox, lower(sandbox.observed) === 'stopped' ? 'start' : 'stop', {compact: true}); if (!action.disabled) actions.append(action);
  const line = el('span', 'row-line'); line.append(state, note);
  row.append(open, line, el('span', 'row-node', nodeFor(sandbox.node_id)?.name || short(sandbox.node_id)), el('span', 'row-size', `${sandbox.resources?.vcpu || 0} vCPU · ${formatGiB(sandbox.resources?.memory_mib || 0)} GiB`), actions);
  return row;
}
function renderRail() {
  const counts = work.counts();
  for (const [view, label, need, quiet] of [['sandboxes', 'nav.sandboxes', counts.needSandboxes, 0], ['nodes', 'nav.computers', counts.needNodes, 0], ['operations', 'nav.activity', 0, counts.activeOperations]]) {
    const badgeNode = $('rail-count-' + view); badgeNode.classList.toggle('need', need > 0); text('rail-count-' + view, need || quiet || '');
    const button = document.querySelector?.(`.rail-item[data-view=${view}]`); if (button) attr(button, 'aria-label', need ? live`${t(label)}, ${t('nav.need', {n: need})}` : quiet ? live`${t(label)}, ${t('nav.active', {n: quiet})}` : t(label));
  }
}
function usageBar(label, value, used, max) {
  const row = el('div', 'bar'); row.append(el('span', '', label), el('span', '', value));
  if (max > 0) { const meter = el('meter'); meter.min = 0; meter.max = max; meter.value = Math.min(max, used); attr(meter, 'aria-label', live`${label} ${value}`); row.append(meter); }
  return row;
}
function currentComputer() { return $('computer-dialog').open ? app.data?.nodes.find(node => node.id === app.computer) || null : null; }
function renderNodes() {
  const container = $('node-cards'), opened = currentComputer(); if (app.computer && $('computer-dialog').open && !opened) return closeComputer();
  if (opened && $('computer-seen')) text('computer-seen', time(opened.last_seen));
  // Times that move at every sync do not redraw: a selection, the focus and a reader's place would be lost.
  const signature = JSON.stringify([app.data.nodes.map(computerShown), opened?.id, app.data.sandboxes.map(box => [box.id, box.name, box.node_id, box.observed, box.readiness, box.resources, pending(box), work.need(box)?.code]), isOwner(), canWrite(), app.connected, [...app.busy].filter(key => key.startsWith('probe:'))]); if (app.nodeSignature === signature) return; app.nodeSignature = signature;
  work.keepFocus(container, () => {
    container.replaceChildren();
    if (!app.data.nodes.length) { container.append(emptyState(t('node.empty'), isOwner() ? t('node.empty.owner') : t('node.empty.member'), isOwner() ? t('node.add') : null, openNodePair)); return; }
    const calm = node => Number(!work.nodeNeed(node)), rows = el('ul', 'rows');
    for (const node of [...app.data.nodes].sort((a, b) => calm(a) - calm(b) || String(a.name).localeCompare(String(b.name)))) rows.append(computerRow(node, opened));
    container.append(rows);
  });
  if (opened) renderComputer(opened);
}
function computerParts(node) {
  const limits = node.status?.limits || node.limits || {}, capacity = node.status?.capacity || {}, runtimes = nodeRuntimes(node);
  const recipe = nodeCreation(node) || runtimes.find(availableRuntime) || runtimes.find(c => c.available === true) || runtimes[0];
  return {limits, capacity, state: nodeDisplayState(node), runtime: recipe ? live`${runtimeLabel(recipe.runtime)} · ${recipe.arch}` : '',
    cpu: [`${capacity.allocated_vcpu ?? 0} / ${limits.max_vcpu ?? '—'}`, capacity.allocated_vcpu || 0, limits.max_vcpu],
    memory: [`${formatGiB(capacity.allocated_memory_mib || 0)} / ${formatGiB(limits.max_memory_mib)} GiB`, capacity.allocated_memory_mib || 0, limits.max_memory_mib]};
}
// Everything that is shown of a computer, as it is shown: free disk moves by bytes at every report, "148 GiB" does not.
function computerVersion(node) {
  const info = node.version_summary || {};
  const running = Object.hasOwn(info, 'running_version') ? info.running_version : node.status?.agent_version;
  const valid = value => {
    if (typeof value !== 'string' || value.length > 96 || /dirty/i.test(value) || /-\d+-g[0-9a-f]+$/.test(value)) return false;
    const release = /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*))?$/.exec(value);
    return Boolean(release) && !release[1]?.split('.').some(part => /^0\d+$/.test(part));
  };
  const known = valid(running);
  const states = {current: t('node.current'), available: t('node.available'), security: t('node.security'), compatibility: t('node.compatibility')};
  const state = known && Object.hasOwn(states, info.state) ? info.state : 'unknown';
  const current = known ? running : labels.unknown;
  const pair = valid(info.recommended_version) ? live`${current} → ${info.recommended_version}` : current;
  const deadline = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(info.drain_deadline) ? info.drain_deadline : '';
  const digest = known && typeof info.digest_prefix === 'string' && /^[0-9a-f]{12}$/.test(info.digest_prefix) ? info.digest_prefix : '';
  return {state, pair, label: states[state] || labels.unknown, deadline, digest, blocked: known && info.would_block === true};
}
function computerShown(node) {
  const {limits, capacity, state, runtime, cpu, memory} = computerParts(node);
  return [computerVersion(node), node.id, node.name, node.project, node.owner_kind, node.owner, node.owner ? personName(node.owner) : '', state, runtime, cpu, memory, bytes(capacity.disk_free_bytes), limits.min_free_disk_gib, capacity.reserved_vcpu, capacity.reserved_memory_mib, computerProblem(node), Boolean(node.status), node.status?.reason, node.setup?.message, node.access_verified_at, node.capabilities?.map(cap => [cap.runtime, cap.arch, cap.available, cap.network_isolation, cap.reason]), usableNode(node), nodeRuntimeReady(node)];
}
function computerProblem(node) { return !nodeOnline(node) ? t('node.seen', {time: ago(node.last_seen)}) : node.setup?.state === 'failed' && node.setup.message ? briefReason(node.setup.message) : node.status?.reason && !nodeRuntimeReady(node) ? briefReason(node.status.reason) : ''; }
function computerRow(node, opened) {
  const {state, runtime, cpu, memory} = computerParts(node), selected = node.id === opened?.id;
  const row = el('li', ['row', 'computer', work.nodeNeed(node) ? 'need' : '', selected ? 'selected' : ''].filter(Boolean).join(' ')); row.dataset.id = node.id;
  const open = el('button', 'row-open'); open.type = 'button'; open.dataset.computer = node.id; open.dataset.key = 'computer:' + node.id; if (selected) open.setAttribute('aria-current', 'true');
  open.append(el('strong', '', node.name)); open.title = node.id; open.addEventListener('click', () => selectComputer(node.id));
  const status = el('span', 'row-state'); status.append(badge(state.state, state.label));
  const version = computerVersion(node);
  const stamp = el('span', 'version-stamp', live`${version.pair} · ${version.label}`);
  stamp.dataset.state = version.state;
  attr(stamp, 'title', live`${version.pair} · ${version.label} ${version.deadline}`);
  status.append(stamp);
  const load = el('span', 'row-load'); if (node.status) load.append(usageBar('vCPU', ...cpu), usageBar(t('detail.memory'), ...memory));
  const actions = el('div', 'row-actions');
  if (canWrite() && app.connected && usableNode(node)) { const create = el('button', 'icon-button'), label = t('node.createOn', {name: node.name}); create.type = 'button'; create.dataset.key = 'create:' + node.id; create.append(icon('plus')); attr(create, 'aria-label', label); attr(create, 'title', label); create.addEventListener('click', () => openCreate(node.id)); actions.append(create); }
  const line = el('span', 'row-line'); line.append(status, el('span', 'row-note', computerProblem(node)));
  row.append(open, line, el('span', 'row-node', runtime), load, actions);
  return row;
}
function renderComputer(node) {
  const {limits, capacity, state, runtime, cpu, memory} = computerParts(node);
  text('computer-title', node.name); $('computer-status').replaceChildren(badge(state.state, state.label));
  const actions = $('computer-actions'), body = $('computer-body');
  work.keepFocus(actions, () => {
    actions.replaceChildren();
    if (canWrite()) { const create = el('button', 'button', t('create.open')); create.type = 'button'; create.id = `node-create-${node.id}`; create.dataset.key = create.id; create.disabled = !app.connected || !usableNode(node); create.addEventListener('click', () => openCreate(node.id)); actions.append(create); }
    if (isOwner() && node.owner_kind === 'project' && nodeRuntimeReady(node)) { const busy = app.busy.has(`probe:${node.id}`); const check = el('button', 'button', busy ? t('common.checking') : t('node.check')); check.type = 'button'; check.id = `node-probe-${node.id}`; check.dataset.key = check.id; check.disabled = busy; check.addEventListener('click', () => checkNodeAccess(node.id, check)); actions.append(check); }
  });
  const expanded = Boolean(body.querySelector('details[open]'));
  work.keepFocus(body, () => {
    body.replaceChildren();
    const part = title => { const section = el('section', 'part'); section.append(el('h3', '', title)); body.append(section); return section; };
    const problem = computerProblem(node); if (problem) body.append(el('p', 'notice', problem));
    if (node.status) {
      const use = part(t('node.use')), bars = el('div', 'bars'); bars.append(usageBar('vCPU', ...cpu), usageBar(t('detail.memory'), ...memory)); use.append(bars, el('p', 'quiet', t('node.disk', {free: bytes(capacity.disk_free_bytes), keep: limits.min_free_disk_gib ?? '—'})));
      if (capacity.reserved_vcpu || capacity.reserved_memory_mib) use.append(el('p', 'quiet', t('node.reserved', {cpu: capacity.reserved_vcpu || 0, memory: formatGiB(capacity.reserved_memory_mib || 0)})));
    }
    const boxes = app.data.sandboxes.filter(box => box.node_id === node.id && lower(box.observed) !== 'deleted').sort((a, b) => String(a.name).localeCompare(String(b.name))), here = part(t('node.sandboxes'));
    if (!boxes.length) here.append(el('p', 'quiet', t('node.sandboxes.none')));
    else { const rows = el('ul', 'rows'); for (const box of boxes) rows.append(computerBox(box)); here.append(rows); }
    const checks = part(t('node.checks')), facts = el('dl', 'facts');
    const verified = Date.parse(node.access_verified_at) > 0;
    for (const [label, value, id] of [[t('detail.runtime'), runtime || '—'], [t('node.lastSeen'), time(node.last_seen), 'computer-seen'], ...(node.owner_kind === 'project' ? [[t('node.accessChecked'), verified ? time(node.access_verified_at) : t('node.accessNever')]] : []), [t('node.owner'), node.owner_kind === 'project' ? t('node.sharedByWorkspace') : node.owner ? personName(node.owner) : '—']]) { const cell = el('dd', '', value); if (id) cell.id = id; facts.append(el('dt', '', label), cell); }
    const version = computerVersion(node), release = el('dd', 'node-version');
    release.append(el('span', 'mono', version.pair), badge(version.state === 'current' ? 'ready' : 'unknown', version.label));
    facts.append(el('dt', '', t('node.version')), release);
    if (version.digest) facts.append(el('dt', '', t('node.digest')), el('dd', 'mono', version.digest));
    if (version.deadline) facts.append(el('dt', '', t('node.deadline')), el('dd', 'mono', version.deadline));
    checks.append(facts);
    if (version.blocked) checks.append(el('p', 'quiet', t('node.observation')));
    const more = el('details', 'more'); more.open = expanded; const summary = el('summary', '', t('detail.technical')); summary.dataset.key = 'more:' + node.id; const technical = el('dl', 'facts');
    for (const [label, value] of [[t('node.id'), node.id], [t('node.workspace'), node.project], [t('detail.ownerId'), node.owner || '—']]) technical.append(el('dt', '', label), el('dd', 'mono', value));
    for (const cap of node.capabilities || []) technical.append(el('dt', '', `${cap.runtime} / ${cap.arch}`), el('dd', '', live`${cap.available ? t('node.runtime.available') : t('node.runtime.unavailable')} · ${cap.network_isolation ? t('node.runtime.isolated') : t('node.runtime.notIsolated')}${cap.reason ? live` · ${codeText(cap.reason)}` : ''}`));
    for (const raw of new Set([node.status?.reason, node.setup?.message].map(rawReason).filter(Boolean))) technical.append(el('dt', '', t('node.reported')), el('dd', 'mono', raw));
    more.append(summary, technical); checks.append(more);
  });
}
function computerBox(sandbox) {
  const row = el('li', 'row'); const open = el('button', 'row-open'); open.type = 'button'; open.dataset.key = 'box:' + sandbox.id; open.append(el('strong', '', sandbox.name)); open.addEventListener('click', () => select(sandbox.id));
  const state = el('span', 'row-state'); const need = work.need(sandbox); state.append(need ? badge(need.state, need.text) : badge(sandbox.observed));
  row.append(open, state, el('span', 'row-size', `${sandbox.resources?.vcpu || 0} vCPU · ${formatGiB(sandbox.resources?.memory_mib || 0)} GiB`)); return row;
}
function selectComputer(id) {
  if (app.view !== 'nodes') changeView('nodes');
  app.computer = id; if (!$('computer-dialog').open) $('computer-dialog').show();
  renderNodes(); syncRoute(); $('computer-body').scrollTop = 0;
  if (window.matchMedia('(max-width: 860px)').matches) $('computer-close').focus();
}
function closeComputer() { if ($('computer-dialog').open) $('computer-dialog').close(); }

// Pairing state is scoped to the current person and project. Only the public
// session ID is persisted; CSRs, tokens and device keys stay out of the browser.
const nodePlatforms = [
  {target: 'darwin/arm64', os: 'darwin', arch: 'arm64', buttonId: 'node-platform-darwin-arm64', statusId: 'node-platform-status-darwin-arm64', label: 'macOS · Apple Silicon', help: t('pair.help.mac')},
  {target: 'linux/amd64', os: 'linux', arch: 'amd64', buttonId: 'node-platform-linux-amd64', statusId: 'node-platform-status-linux-amd64', label: 'Linux · x86_64 (KVM)', help: t('pair.help.linux')},
  {target: 'linux/arm64', os: 'linux', arch: 'arm64', buttonId: 'node-platform-linux-arm64', statusId: 'node-platform-status-linux-arm64', label: 'Linux · ARM64 (KVM)', help: t('pair.help.linux')},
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
    text(item.statusId, nodePair.bootstrapUnavailable ? t('pair.platform.offline') : supported ? t('pair.platform.available') : t('pair.platform.missing'));
  }
  const activeSupported = supportedSet.has(active.target);
  if (nodePair.bootstrapUnavailable) {
    text('node-platform-help', t('pair.help.offline'));
  } else if (!activeSupported) {
    text('node-platform-help', t('pair.help.missing', {platform: active.label}));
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
  if (node.revoked) return {state: 'revoked', label: t('node.state.revoked')};
  if (!nodeOnline(node)) return {state: 'offline', label: t('node.state.offline')};
  if (usableNode(node)) return {state: 'ready', label: t('node.state.ready')};
  if (node.setup?.state === 'failed') return {state: 'failed', label: t('node.state.setupFailed')};
  if (nodeRuntimeReady(node) && !nodeAccessReady(node)) return {state: 'notready', label: t('node.state.checkAccess')};
  if (node.status?.phase === 'blocked') return {state: 'failed', label: t('node.state.blocked')};
  return {state: 'notready', label: t('node.state.preparing')};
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
  if (visible) text('node-pending-note', nodePair.session?.node_id ? t('pair.pending.known') : t('pair.pending'));
}
function pairError(message) { text('node-pair-error', message || ''); $('node-pair-error').hidden = !message; }
function pairFeedback(message) { text('node-pair-feedback', message || ''); $('node-pair-feedback').hidden = !message; }
function closeNodePair() { clearTimeout(nodePair.timer); nodePair.timer = null; $('node-dialog').close(); $('node-add-open').focus(); }
function scheduleNodePair() {
  clearTimeout(nodePair.timer);
  if (!$('node-dialog').open || !isOwner() || !nodePair.session || nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || ['expired', 'cancelled'].includes(nodePair.session?.state) || nodeVerified(nodePair.session.node)) return;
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
      pairError(error.status === 503 ? t('pair.offline') : errorText(error));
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
        pairError(t('pair.sessionGone'));
      } else {
        nodePair.sessionUnavailable = true;
        pairError(error.status === 503 ? t('pair.serviceDown') : errorText(error));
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
    if (nodeVerified(value.node)) nodePair.probeError = '';
    setNodePairSession(value); pairError(nodePair.probeError);
    const node = value.node, attempt = node && [node.id, node.lease_epoch ?? node.lease?.epoch].join('/');
    if (node && nodeRuntimeReady(node) && !nodeAccessReady(node) && nodePair.probeAttempt !== attempt && !nodePair.busy) {
      nodePair.probeAttempt = attempt; nodePair.busy = true; renderNodePair();
      try {
        await api(`/api/nodes/${node.id}/probe`, {});
        if (request !== nodePair.request || nodePair.session?.id !== id) return;
        const updated = await api(`/api/enrollment-sessions/${id}`);
        if (request !== nodePair.request || nodePair.session?.id !== id) return;
        setNodePairSession(updated); await refresh();
      } catch (error) { if (request === nodePair.request) { nodePair.probeError = t('pair.accessFailed', {error: errorText(error)}); pairError(nodePair.probeError); } }
      finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); } }
    }
  } catch (error) { if (request === nodePair.request) pairError(errorText(error)); }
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
    const code = el('span', 'node-verification'); code.append(el('small', '', t('pair.claim.code')), el('code', '', claim.verification_code));
    const fingerprint = el('span', 'node-fingerprint'); fingerprint.append(el('small', '', t('pair.claim.key')), el('code', '', claim.fingerprint));
    detail.append(fingerprint); card.append(radio, detail, code); list.append(card);
  }
}
function renderNodePair() {
  const session = nodePair.session, state = session?.state, approved = ['approved', 'enrolled'].includes(state), finished = ['cancelled', 'expired'].includes(state), node = session?.node;
  const ready = nodeVerified(node);
  const unavailable = nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || nodePair.missingSession;
  text('node-pair-project', live`${app.user?.project || t('workspace.current')} · ${t('workspace.shared')}`);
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
  text('node-install-command', unavailable ? '' : (command || (nodePair.busy ? t('pair.command.preparing') : !platformSupported ? t('pair.command.missing') : t('pair.command.none'))));
  text('node-command-mode', nodePair.installedCLI ? t('pair.cli.install') : t('node.hasCli'));
  $('node-command-mode').disabled = !platformSupported || nodePair.busy || !session;
  $('node-command-copy').disabled = !command;
  const remaining = session ? Math.max(0, Math.ceil((Date.parse(session.expires_at) - Date.now()) / 1000)) : 0;
  text('node-pair-expiry', remaining ? t('pair.expires', {time: `${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, '0')}`}) : session ? t('pair.expiring') : '');
  text('node-waiting-title', session?.claims?.length ? t('pair.wait.found') : nodePair.busy && !session ? t('pair.wait.preparing') : !platformSupported ? t('pair.wait.missing') : t('pair.wait'));
  text('node-waiting-description', session?.claims?.length ? t('pair.wait.found.help') : !platformSupported ? t('pair.wait.missing.help') : t('pair.wait.help'));
  if (session && !approved && !unavailable) renderNodeClaims(session);
  const locked = nodePair.busy || !isOwner() || finished || approved || unavailable;
  for (const id of ['node-limit-cpu', 'node-limit-memory', 'node-limit-vms', 'node-limit-disk', 'node-limit-free', 'node-key-confirm']) $(id).disabled = locked;
  $('node-approve').disabled = locked || !nodePair.selected || !$('node-key-confirm').checked; text('node-approve', nodePair.busy ? t('pair.approving') : t('node.approve'));
  $('node-pair-cancel').hidden = !session || approved || finished || unavailable; $('node-pair-cancel').disabled = nodePair.busy;
  const showRetry = (approved && !ready) || nodePair.bootstrapUnavailable || nodePair.sessionUnavailable || (!session && !nodePair.missingSession && !nodePair.busy);
  $('node-pair-retry').hidden = !showRetry; $('node-pair-retry').disabled = nodePair.busy;
  $('node-pair-new').hidden = !finished && !nodePair.missingSession; $('node-pair-new').disabled = nodePair.busy;
  $('node-pair-create').hidden = !ready;
  $('node-pair-create').disabled = !ready || nodePair.busy || !app.connected || !canWrite() || !usableNode(nodeFor(node.id)) || !nodeCreation(node);
  text('node-pair-done', ready || finished || unavailable ? t('common.close') : t('node.later'));
  if (finished) { text('node-result-title', state === 'expired' ? t('pair.expired') : t('pair.cancelled')); text('node-result-description', t('pair.finished.help')); $('node-install-progress').replaceChildren(); text('node-result-detail', ''); }
  else if (approved) {
    text('node-result-title', ready ? t('pair.ready', {name: node.name}) : node?.setup?.state === 'failed' ? t('node.state.setupFailed') : t('pair.preparing'));
    text('node-result-description', ready ? t('pair.ready.help') : t('pair.preparing.help'));
    const stage = node?.setup?.stage, status = node?.status;
    const phases = [
      [t('pair.step.identity'), true, false],
      [t('pair.step.install'), Boolean(status) || stage === 'runtime_check', !status && ['download', 'verify', 'install_service'].includes(stage)],
      [t('pair.step.runtime'), Boolean(node && nodeRuntimeReady(node)), Boolean(status) && !nodeRuntimeReady(node)],
      [t('pair.step.access'), ready, Boolean(node && nodeRuntimeReady(node)) && !ready],
    ];
    const progress = $('node-install-progress'); progress.replaceChildren();
    for (const [label, done, active] of phases) { const item = el('li', done ? 'complete' : active ? 'active' : ''); item.append(el('span', 'node-check-mark', done ? '✓' : active ? '•' : '○'), el('span', '', label), el('small', '', done ? t('step.done') : active ? t('step.active') : t('step.waiting'))); progress.append(item); }
    text('node-result-detail', node?.setup?.state === 'failed' ? codeText(node.setup.message) || t('pair.setupFailed.help') : codeText(status?.reason) || codeText(node?.setup?.message) || (node ? t('pair.lastSeen', {time: time(node.last_seen)}) : t('pair.waitIdentity')));
    if (ready) rememberNodePair('');
  }
}
async function approveNodePair(event) {
  event?.preventDefault(); const session = nodePair.session;
  const claim = session?.claims?.find(value => value.attempt_id === nodePair.selected);
  if (!isOwner() || nodePair.busy || !claim || !$('node-key-confirm').checked || !['waiting', 'claimed'].includes(session.state)) return;
  const limits = {max_vcpu: Number($('node-limit-cpu').value), max_memory_mib: Number($('node-limit-memory').value) * 1024, max_vms: Number($('node-limit-vms').value), max_disk_gib: Number($('node-limit-disk').value), min_free_disk_gib: Number($('node-limit-free').value)};
  if (Object.values(limits).some(value => !Number.isSafeInteger(value) || value <= 0)) { pairError(t('pair.limits.invalid')); return; }
  nodePair.busy = true; pairError(''); renderNodePair(); const request = nodePair.request;
  try { const value = await api(`/api/enrollment-sessions/${session.id}/approve`, {attempt_id: claim.attempt_id, fingerprint: claim.fingerprint, limits}); if (request === nodePair.request) setNodePairSession(value); }
  catch (error) { if (request === nodePair.request) pairError(errorText(error)); }
  finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); scheduleNodePair(); } }
}
async function cancelNodePair() {
  if (!isOwner() || nodePair.busy || !nodePair.session || !['waiting', 'claimed'].includes(nodePair.session.state)) return;
  nodePair.busy = true; const request = nodePair.request; pairError(''); renderNodePair();
  try { const value = await api(`/api/enrollment-sessions/${nodePair.session.id}/cancel`, {}); if (request === nodePair.request) setNodePairSession(value); }
  catch (error) { if (request === nodePair.request) pairError(errorText(error)); }
  finally { if (request === nodePair.request) { nodePair.busy = false; renderNodePair(); } }
}
async function retryNodePair() { pairError(''); nodePair.probeAttempt = null; nodePair.probeError = ''; if (nodePair.session) { await pollNodePair(); } else await openNodePair(); }
async function checkNodeAccess(id, button) { const epoch = app.authEpoch, key = `probe:${id}`; if (!isOwner() || !app.connected || app.busy.has(key)) return; app.busy.add(key); if (button) button.disabled = true; renderNodes(); try { await api(`/api/nodes/${id}/probe`, {}); toast(t('node.accessOk')); await refresh(); } catch (error) { if (epoch === app.authEpoch) showError(errorText(error)); } finally { app.busy.delete(key); if (app.data) renderNodes(); } }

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
    live`${t('size.limits', {cpu: limits.cpu, ram: limits.ram})}${limits.firecracker ? t('size.limits.evenCpu') : ''}` :
    t('size.defaultOnly'));
}
function readSizing(prefix, limits) {
  const cpu = Number($(prefix + '-cpu').value), ram = Number($(prefix + '-ram').value);
  if (!Number.isInteger(cpu) || cpu < 1 || !Number.isInteger(ram) || ram < 512 || ram % 256) {
    throw problem('size.invalid');
  }
  if (!limits && (cpu !== 2 || ram !== 2048)) throw problem('size.defaultOnly');
  if (limits && (cpu > limits.cpu || ram > limits.ram)) throw problem('size.tooBig');
  if (limits?.firecracker && cpu !== 1 && cpu % 2) throw problem('size.evenCpu');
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
  if (!app.connected || !nodeOnline(nodeFor(sandbox.node_id))) return t('resize.blocked.offline');
  if (sandbox.desired !== 'stopped' || lower(sandbox.observed) !== 'stopped') return t('resize.blocked.running');
  if (pending(sandbox)) return t('resize.blocked.busy');
  if (!sandboxSizing(sandbox)) return t('resize.blocked.unsupported');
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
// A catalog, its profiles and its references always belong to one request
// generation. Never reuse a credential draft across workspace transitions.
const market = {plugins: [], profiles: [], secrets: [], managed: false, request: 0, controller: null,
  driver: '', filter: 'all', loading: false, saving: false, loaded: false, failed: false, quick: false, focusForm: false};

function clearCredentials(root) {
  for (const input of root.querySelectorAll('[data-credential]')) input.value = '';
}
function clearInstanceDialog() {
  clearCredentials($('instance-body'));
  $('instance-body').replaceChildren();
  text('instance-heading', '');
  market.quick = false;
  if ($('instance-dialog').open) $('instance-dialog').close();
}
function resetMarket() {
  market.controller?.abort();
  market.request++;
  Object.assign(market, {plugins: [], profiles: [], secrets: [], managed: false, driver: '', filter: 'all',
    loading: false, saving: false, loaded: false, failed: false, focusForm: false, controller: null});
  clearInstanceDialog();
  clearCredentials($('market-body'));
  $('market-body').replaceChildren();
  for (const id of ['market-count', 'market-kek', 'market-project']) text(id, '');
}
function marketControls() {
  const blocked = !app.authorized || !app.connected || isProjectBlocked();
  $('market-create').hidden = !canWrite();
  $('market-refresh').disabled = $('market-create').disabled = blocked || market.loading || market.saving;
  $('instance-close').disabled = market.saving;
  $('mount-manage').hidden = app.authMode === 'sso' && !isOwner();
  $('mount-manage').disabled = !canManageStorage() || market.saving || app.createSubmitting;
  for (const group of document.querySelectorAll('.market-controls')) group.disabled = blocked || market.saving;
}
function marketError(root, error) {
  root.hidden = !error;
  const key = 'error.code.' + error?.code;
  bindText(root, !error ? '' : error.i18n || (error.code !== 'invalid_request' && Object.hasOwn(hbxWords, key)
    ? t(key) : t('storage.invalidFields')));
  if (error) root.scrollIntoView?.({block: 'nearest'});
}
function marketNotice() {
  const root = el('p', 'field-error');
  root.setAttribute('role', 'alert');
  root.hidden = true;
  return root;
}
function marketActive(seq, epoch, project) {
  return seq === market.request && app.authEpoch === epoch && project === app.user?.project &&
    app.authorized && !isProjectBlocked();
}
function activePlugin(p) { return p.instantiable === true && p.status === 'available' && p.driver !== 'nervafs'; }
function pluginProfiles(plugin) { return market.profiles.filter(p => p.driver === plugin.driver); }
function marketButton(label, run, style = 'button') {
  const button = el('button', style, label);
  button.type = 'button';
  button.addEventListener('click', run);
  return button;
}
function pluginPills(current, choose) {
  const pills = el('div', 'market-pills');
  for (const plugin of market.plugins.filter(activePlugin)) {
    const button = marketButton(plugin.display_name, () => choose(plugin), 'market-pill');
    button.setAttribute('aria-pressed', String(plugin.driver === current));
    pills.append(button);
  }
  return pills;
}
async function loadMarket(quick = false, selectID = '') {
  if (!app.authorized || !app.connected || isProjectBlocked() || market.saving) return;
  market.controller?.abort();
  const controller = market.controller = new AbortController();
  const seq = ++market.request, epoch = app.authEpoch, project = app.user?.project;
  const options = {signal: controller.signal, reconcileBudget: createReconcileBudget()};
  const root = $(quick ? 'instance-body' : 'market-body');
  market.loading = true;
  market.failed = false;
  marketControls();
  clearCredentials(root);
  root.replaceChildren(el('p', 'quiet', t('common.refreshing')));
  try {
    const [catalog, profiles, secrets] = await Promise.all(['plugins', 'profiles', 'secrets'].map(
      kind => api('/api/storage-' + kind, undefined, options)));
    if (!marketActive(seq, epoch, project)) return;
    if (!Array.isArray(profiles) || !Array.isArray(secrets) || !Array.isArray(catalog?.plugins) ||
        typeof catalog.managed_credentials_supported !== 'boolean' ||
        !catalog.plugins.length || catalog.plugins.some(p => !p || !Object.hasOwn(pluginNames, p.driver) ||
          !Array.isArray(p.config_fields) || !Array.isArray(p.secret_fields))) {
      throw problem('error.invalidAnswer');
    }
    for (const row of [...profiles, ...secrets]) {
      if (!row || typeof row.id !== 'string' || !storageID.test(row.id)) throw problem('error.invalidAnswer');
      if (mismatchProject(project, row.project)) {
        if (consumeReconcileBudget(options.reconcileBudget)) void reconcileSessionFromServer(t('workspace.changedElsewhere'), options);
        throw problem('workspace.wrongData');
      }
    }
    Object.assign(market, {plugins: catalog.plugins, managed: catalog.managed_credentials_supported,
      profiles, secrets, loaded: true});
    if (app.data) app.data.storage = profiles;
    if ($('create-dialog').open) syncMountOptions();
    if (quick) {
      if (selectID) {
        const created = profiles.find(p => p.id === selectID);
        if (!created) throw problem('error.invalidAnswer');
        pickMount(created);
        clearInstanceDialog();
        $('mount-manage').focus();
      } else renderQuick(market.plugins.find(activePlugin));
    }
    if (app.view === 'storage' && (!quick || selectID)) {
      if (market.focusForm) market.driver = market.plugins.find(activePlugin)?.driver || '';
      renderMarket();
      if (market.focusForm) $('market-body').querySelector('input[name=name]')?.focus();
      market.focusForm = false;
    }
  } catch (error) {
    if (marketActive(seq, epoch, project)) {
      market.failed = !quick;
      const notice = marketNotice();
      root.replaceChildren(notice, storageButton('common.retry', () => loadMarket(quick, selectID)));
      marketError(notice, error.i18n ? error : problem('error.read'));
    }
  } finally {
    if (seq === market.request) { market.loading = false; marketControls(); }
  }
}
async function writeInstance(path, method, body, notice, done) {
  if (!canManageStorage() || market.saving || market.loading) return;
  const seq = ++market.request, epoch = app.authEpoch, project = app.user?.project;
  market.saving = true;
  marketControls();
  marketError(notice, null);
  try {
    const result = await api(path, body, {method});
    if (!marketActive(seq, epoch, project)) return;
    if (!result || typeof result.id !== 'string' || !storageID.test(result.id) ||
        (method !== 'DELETE' && mismatchProject(project, result.project))) throw problem('error.invalidAnswer');
    market.saving = false;
    if (market.quick) {
      await loadMarket(true, result.id);
    } else {
      clearInstanceDialog();
      await loadMarket();
    }
    if (epoch === app.authEpoch && project === app.user?.project && !isProjectBlocked()) toast(t(done, {id: result.id}));
  } catch (error) {
    if (marketActive(seq, epoch, project)) marketError(notice, error);
  } finally {
    if (seq === market.request) { market.saving = false; marketControls(); }
  }
}
function newStorageInstance() {
  if (!canManageStorage() || market.saving) return;
  if (app.view !== 'storage') changeView('storage');
  if (market.loaded && !market.loading) {
    const current = market.plugins.find(p => activePlugin(p) && p.driver === market.driver);
    if (!current) showPlugin(market.plugins.find(activePlugin)?.driver);
    $('market-body').querySelector('input[name=name]')?.focus();
  } else market.focusForm = true;
}
function showPlugin(driver = '') {
  if (market.saving || market.loading) return;
  market.driver = driver;
  renderMarket();
  $('market-scroll').scrollTop = 0;
}
function pluginCard(plugin) {
  const count = pluginProfiles(plugin).length, available = activePlugin(plugin);
  const card = el('article', available ? 'plugin-card' : 'plugin-card preview');
  card.dataset.driver = plugin.driver;
  const head = el('header', 'market-head'), mark = el('span', 'plugin-mark');
  mark.append(icon('plugin-' + plugin.driver));
  head.append(mark, el('h2', '', plugin.display_name));
  if (plugin.featured || !available) head.append(el('span', 'market-tag', t(available ? 'market.featured' : 'market.soon')));
  const foot = el('footer', 'market-head');
  const button = storageButton(!available ? 'market.soon' : count || !canManageStorage() ? 'market.manage' : 'market.configure',
    () => showPlugin(plugin.driver), 'button' + (available && !count && canManageStorage() ? ' primary' : ''));
  button.disabled = !available;
  foot.append(el('span', 'quiet', t(available ? 'market.instances' : 'market.preview', {n: count})), button);
  card.append(head, el('p', '', t('market.summary.' + plugin.driver)), foot);
  return card;
}
function renderMarket() {
  const body = $('market-body'), root = el('fieldset', 'storage-group market-controls');
  clearCredentials(body);
  const current = market.plugins.find(p => activePlugin(p) && p.driver === market.driver);
  market.driver = current?.driver || '';
  syncRoute();
  text('market-project', app.user?.project || app.data?.project || '');
  text('market-kek', t(market.managed ? 'market.available' : 'market.unavailable'));
  text('market-count', t('market.instances', {n: market.profiles.length}));
  const bar = el('div', 'market-head market-bar');
  if (current) {
    bar.append(storageButton('market.back', () => showPlugin(), 'text-button'),
      pluginPills(current.driver, p => showPlugin(p.driver)));
    root.append(bar, instanceList(current));
    if (canManageStorage()) root.append(instanceForm(current));
  } else {
    const pills = el('div', 'market-pills');
    for (const [id, label] of [['all', t('market.all', {n: market.plugins.length})], ['configured', t('storage.configured')], ['soon', t('market.soon')]]) {
      const button = marketButton(label, () => { market.filter = id; renderMarket(); }, 'market-pill');
      button.dataset.filter = id;
      button.setAttribute('aria-pressed', String(market.filter === id));
      pills.append(button);
    }
    bar.append(pills, el('span', market.managed ? 'market-tag' : 'quiet', t(market.managed ? 'market.available' : 'market.noKey')));
    const grid = el('div', 'plugin-grid');
    const plugins = market.plugins.filter(p => market.filter === 'all' ||
      (market.filter === 'configured' ? pluginProfiles(p).length : !activePlugin(p)));
    for (const plugin of plugins) grid.append(pluginCard(plugin));
    root.append(bar, grid);
    if (!plugins.length) root.append(el('p', 'quiet storage-empty', t('market.none')));
  }
  const advanced = el('details', 'market-advanced');
  advanced.append(el('summary', '', t('market.advanced')), el('p', 'help', t('storage.metadata')),
    storageButton('storage.manage', openStorage));
  root.append(advanced);
  body.replaceChildren(root);
  marketControls();
}
function instanceList(plugin) {
  const profiles = pluginProfiles(plugin);
  const root = el('section', 'instance-list'), head = el('div', 'market-head');
  head.append(el('h2', '', t('market.list', {plugin: plugin.display_name})),
    el('span', 'quiet', t('market.instances', {n: profiles.length})));
  root.append(head);
  if (!profiles.length) root.append(el('p', 'quiet storage-empty', t('market.empty')));
  for (const profile of profiles) {
    const line = el('article', 'instance-row'), info = el('div', 'instance-info'), actions = el('div', 'market-actions');
    const config = profile[plugin.driver] || {};
    const summary = plugin.config_fields.filter(f => config[f.key] !== undefined).map(f =>
      t('market.property', {key: t('storage.field.' + f.key), value: typeof config[f.key] === 'boolean' ?
        t(config[f.key] ? 'market.yes' : 'market.no') : config[f.key]}));
    const name = el('div', 'market-actions');
    name.append(el('strong', '', profile.name));
    if (profile.id !== profile.name) name.append(el('span', 'mono quiet', profile.id));
    name.append(el('code', '', '/data/' + profile.id));
    info.append(name, el('p', 'quiet', joined(' / ', summary)));
    const managed = profile.credential_mode === 'managed';
    actions.append(el('span', 'market-tag', managed ? t('market.key', {key: profile.kek_id}) : t('market.local')),
      el('span', 'market-tag', t(storageLocked(profile) ? 'storage.readOnly' : 'storage.readWrite')));
    const notice = marketNotice();
    if (canManageStorage()) {
      if (managed) {
        const rotate = storageButton('market.rotate', () => openRotation(plugin, profile));
        rotate.disabled = !market.managed;
        actions.append(rotate);
      }
      actions.append(storageButton('storage.delete', () => {
        const previous = [...actions.children];
        const confirm = storageButton('storage.confirm', () => writeInstance('/api/storage-profiles/' + encodeURIComponent(profile.id),
          'DELETE', undefined, notice, 'market.deleted'), 'button primary');
        actions.replaceChildren(el('span', '', t('storage.confirmText', {id: profile.id})),
          storageButton('common.cancel', () => { actions.replaceChildren(...previous); marketError(notice, null); }), confirm);
        confirm.focus();
      }, 'text-button'));
    }
    line.append(info, actions);
    root.append(line, notice);
  }
  return root;
}

function schemaFields(parent, schema, {secret = false, refs, refDriver, rotation = false} = {}) {
  const controls = {};
  for (const field of schema) {
    const {key, input_kind: kind} = field;
    const label = t('storage.field.' + key);
    const input = storageField(parent, key, label, {required: rotation || field.required,
      checked: kind === 'boolean' ? false : undefined, multiline: kind === 'textarea' && !refs,
      choices: refs ? [['', t('storage.chooseRef')], ...storageOptions(refs)] : undefined});
    if (refs) input.dataset.refDriver = refDriver;
    if (secret && !refs) {
      input.dataset.credential = key;
      input.autocomplete = 'new-password';
      if (kind !== 'textarea') input.type = 'password';
      attr(input, 'placeholder', t('market.enter', {label}));
    } else if (!refs && kind !== 'boolean') {
      if (kind === 'url') input.type = 'url';
      if (key === 'strict_host_key_checking') { input.value = 'yes'; input.readOnly = true; }
      if (field.placeholder) attr(input, 'placeholder', t('market.example', {example: field.placeholder}));
    }
    controls[key] = input;
  }
  return controls;
}
function fieldValues(fields) {
  const result = {};
  for (const [key, input] of Object.entries(fields)) {
    if (input.required && !input.value.trim()) throw problem('storage.invalidFields');
    if (input.type === 'checkbox') result[key] = input.checked;
    else if (input.value) result[key] = input.type === 'number' ? Number(input.value) : input.value;
  }
  return result;
}
function validateInstance(config, values, driver) {
  if (Boolean(values.access_key) !== Boolean(values.secret_key)) throw problem('storage.keyPair');
  if (config.endpoint) {
    const invalid = problem('storage.invalidEndpoint');
    if (!/^https?:\/\/[^\s/?#@\\]+\/?$/i.test(config.endpoint)) throw invalid;
    try { if (new URL(config.endpoint).port === '0') throw invalid; } catch { throw invalid; }
  }
  if (driver === 'sshfs') {
    if (config.port != null && (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535)) throw problem('storage.invalidPort');
    const pin = config.host_key_fingerprint;
    if (Boolean(values.known_hosts) === Boolean(pin) ||
        (pin && !/^SHA256:[A-Za-z0-9+/]{43}$/.test(pin) && !/^[a-fA-F0-9]{64}$/.test(pin.replaceAll(':', '')))) throw problem('market.verify');
  }
}
function instanceForm(plugin, rotation = null) {
  const form = el('form', 'instance-form'), group = el('fieldset', 'storage-group market-controls');
  form.noValidate = true;
  form.autocomplete = 'off';
  const notice = marketNotice();
  const {driver, display_name: display, secret_fields: schema} = plugin;
  let name, id, configInputs, readOnly, reuse, managed;
  let credentials = {};
  if (rotation) {
    group.append(el('p', 'help', t('market.replace', {id: rotation.secret_id})));
    const fields = el('div', 'storage-grid');
    const keys = schema.filter(f => rotation.field_keys.includes(f.key));
    credentials = schemaFields(fields, keys, {secret: true, rotation: true});
    group.append(fields);
  } else {
    group.append(el('h2', '', t('market.new', {plugin: display})));
    const grid = el('div', 'storage-grid');
    name = storageField(grid, 'name', t('create.name'), {required: true});
    id = storageField(grid, 'id', t('storage.id'));
    attr(name, 'placeholder', t('market.example', {example: 'my-' + driver}));
    attr(id, 'placeholder', t('market.auto'));
    group.append(grid, el('p', 'help', t('storage.idHelp')));
    const config = el('div', 'storage-grid');
    configInputs = schemaFields(config, plugin.config_fields);
    readOnly = storageField(config, 'read_only', t('market.readOnly'), {checked: true});
    group.append(config);
    const modes = el('div', 'market-actions mode-choice');
    const choice = (mode, key, checked) => {
      const label = el('label', 'check'), radio = el('input');
      Object.assign(radio, {type: 'radio', name: 'credential_mode', value: mode, checked});
      label.append(radio, el('span', '', t(key)));
      modes.append(label);
      return radio;
    };
    managed = choice('managed', 'market.managed', market.managed);
    managed.disabled = !market.managed;
    const local = choice('node_local', 'market.node', !market.managed);
    const panel = el('div');
    const chooseMode = () => {
      clearCredentials(panel);
      panel.replaceChildren();
      reuse = null;
      const fields = el('div', 'storage-grid');
      const useKey = managed.checked && market.managed;
      if (useKey) {
        panel.append(el('p', 'help', t('market.writeOnly')));
        const shared = market.secrets.filter(s => s.credential_mode === 'managed' && s.driver === driver);
        if (shared.length) {
          reuse = storageField(panel, 'secret_id', t('market.source'), {required: true,
            choices: [['', t('market.fresh')], ...storageOptions(shared)]});
        }
        const changeSource = () => {
          clearCredentials(fields);
          fields.replaceChildren();
          credentials = reuse?.value ? {} : schemaFields(fields, schema, {secret: true});
          if (reuse?.value) fields.append(el('p', 'help storage-span', t('market.sharing')));
        };
        reuse?.addEventListener('change', changeSource);
        changeSource();
      } else {
        const refs = market.secrets.filter(s => s.credential_mode !== 'managed' && (!s.driver || s.driver === driver));
        credentials = schemaFields(fields, schema, {refs, refDriver: driver, secret: true});
        panel.append(el('p', 'help', t('storage.metadata')), storageButton('market.refs', openStorage, 'text-button'));
      }
      panel.append(fields);
      if (schema.some(f => f.key === 'access_key')) panel.append(el('p', 'help', t('storage.keyPair')));
      if (driver === 'sshfs') panel.append(el('p', 'help', t('market.verify')));
    };
    managed.addEventListener('change', chooseMode);
    local.addEventListener('change', chooseMode);
    group.append(modes);
    if (!market.managed) group.append(el('p', 'help', t('market.noKey')));
    group.append(panel);
    chooseMode();
  }
  const foot = el('footer', 'dialog-foot');
  const submit = el('button', 'button primary', t(rotation ? 'market.rotate' : 'market.save'));
  submit.type = 'submit';
  foot.append(submit);
  group.append(notice, foot);
  form.append(group);
  form.addEventListener('submit', event => {
    event.preventDefault();
    try {
      const values = fieldValues(credentials);
      if (rotation) return writeInstance('/api/storage-secrets/' + encodeURIComponent(rotation.secret_id),
        'PUT', {credentials: values}, notice, 'market.rotated');
      if (!storageID.test(name.value) || id.value && !storageID.test(id.value)) throw problem('storage.idHelp');
      const config = fieldValues(configInputs);
      const body = {driver, name: name.value, read_only: readOnly.checked, config};
      if (id.value) body.id = id.value;
      if (managed.checked && market.managed) {
        if (reuse?.value) {
          const shared = market.secrets.find(s => s.id === reuse.value && s.driver === driver && s.credential_mode === 'managed');
          if (!shared) throw problem('storage.invalidFields');
          body.secret_id = shared.id;
          for (const key of shared.field_keys) values[key] = true;
        } else body.credentials = values;
      } else body.secret_refs = values;
      validateInstance(config, values, driver);
      return writeInstance('/api/storage-profiles', 'POST', body, notice, 'market.saved');
    } catch (error) {
      marketError(notice, error);
    } finally {
      for (const input of Object.values(credentials)) if (input.dataset.credential) input.value = '';
    }
  });
  return form;
}
function renderQuick(plugin) {
  const root = $('instance-body');
  clearCredentials(root);
  root.replaceChildren(pluginPills(plugin.driver, renderQuick), instanceForm(plugin));
  $('instance-dialog').scrollTop = 0;
}
function openQuick() {
  if (!canManageStorage() || !$('create-dialog').open || market.saving) return;
  market.quick = true;
  text('instance-heading', t('market.quick'));
  $('instance-dialog').showModal();
  return loadMarket(true);
}
function openRotation(plugin, profile) {
  if (!canManageStorage() || !market.managed || typeof profile.secret_id !== 'string' ||
      !storageID.test(profile.secret_id) || !Array.isArray(profile.field_keys) || !profile.field_keys.length) return;
  text('instance-heading', t('market.rotateFor', {name: profile.name}));
  $('instance-body').replaceChildren(instanceForm(plugin, profile));
  $('instance-dialog').showModal();
}
function dismissInstance() {
  if (market.saving) return;
  if (market.quick && market.loading) {
    market.request++;
    market.controller?.abort();
    market.loading = false;
  }
  clearInstanceDialog();
  marketControls();
}
$('instance-close').addEventListener('click', dismissInstance);
$('instance-dialog').addEventListener('cancel', event => { event.preventDefault(); dismissInstance(); });
$('market-refresh').addEventListener('click', () => loadMarket());
$('market-create').addEventListener('click', () => openCreate());
$('mount-manage').addEventListener('click', openQuick);

const storageDrivers = {
  layerfs: ['store_name', 'store_dsn_secret_ref', 'branch', 'endpoint', 'bucket', 'access_key_secret_ref', 'secret_key_secret_ref'],
  juicefs: ['volume_name', 'meta_url_secret_ref', 'storage_type', 'bucket', 'endpoint', 'access_key_secret_ref', 'secret_key_secret_ref'],
  sshfs: ['host', 'port', 'user', 'remote_path', 'private_key_secret_ref', 'known_hosts_secret_ref', 'host_key_fingerprint'],
  ossfs: ['endpoint', 'bucket', 'access_key_id_secret_ref', 'secret_access_key_secret_ref', 'region', 'prefix', 'use_path_style'],
};
const storageRequired = {
  layerfs: ['store_name', 'store_dsn_secret_ref'],
  juicefs: ['volume_name', 'meta_url_secret_ref'],
  sshfs: ['host', 'user', 'remote_path', 'private_key_secret_ref'],
  ossfs: ['endpoint', 'bucket', 'access_key_id_secret_ref', 'secret_access_key_secret_ref'],
};
const storageID = /^[a-z][a-z0-9-]{0,62}$/;
const mountTarget = /^\/data\/[a-z][a-z0-9-]{0,62}$/;
const storageState = {request: 0, saving: false, changed: false, profileChanged: false, profiles: [], secrets: [], opener: null, writeControls: false, paused: null};
const mountRows = [];

function isHostStorage(profile) {
  return /^host(?:-readonly)?:\/\//.test(profile?.meta_url);
}
function storageKind(profile) {
  if (profile.driver) return profile.driver;
  return isHostStorage(profile) ? t('storage.host') : t('storage.legacy');
}
function storageLocked(profile) {
  return profile.read_only !== false || isHostStorage(profile);
}
function storageButton(key, action, style = 'button') {
  return marketButton(t(key), action, style);
}
function fillChoices(control, choices) {
  control.replaceChildren();
  for (const [value, title] of choices) {
    const option = el('option', '', title);
    option.value = value;
    control.append(option);
  }
  control.value = choices[0]?.[0] || '';
}
function storageField(parent, name, label, options = {}) {
  const {choices, checked, required = false} = options;
  const wrapper = el('label', checked === undefined ? 'storage-field' : 'check');
  const control = el(choices ? 'select' : options.multiline ? 'textarea' : 'input');
  control.name = name;
  control.required = required;
  if (choices) {
    fillChoices(control, choices);
  } else if (checked !== undefined) {
    control.type = 'checkbox';
    control.checked = checked;
  } else {
    control.autocomplete = 'off';
    control.spellcheck = false;
    if (name === 'port') Object.assign(control, {type: 'number', min: 1, max: 65535, value: '22'});
    if (name === 'id' || name === 'name') Object.assign(control, {pattern: '[a-z][a-z0-9\\-]{0,62}', maxLength: 63});
  }
  if (checked !== undefined) wrapper.append(control, el('span', '', label));
  else wrapper.append(el('span', '', required ? label : live`${label} · ${t('storage.optional')}`), control);
  parent.append(wrapper);
  return control;
}
function storageOptions(rows) {
  return rows.map(row => [row.id, row.name === row.id ? row.id : row.id + ' · ' + row.name]);
}
function storageConfigFields(parent, driver) {
  parent.replaceChildren();
  const fields = {};
  const refs = [['', t('storage.chooseRef')], ...storageOptions(storageState.secrets.filter(s => !s.driver || s.driver === driver))];
  for (const name of storageDrivers[driver]) {
    if (['known_hosts_secret_ref', 'host_key_fingerprint'].includes(name)) continue;
    fields[name] = storageField(parent, name, t('storage.field.' + name), {
      choices: name.endsWith('_secret_ref') ? refs : undefined,
      checked: name === 'use_path_style' ? false : undefined,
      required: storageRequired[driver].includes(name) || name === 'port',
    });
  }
  if (driver === 'sshfs') {
    const policy = storageField(parent, 'policy', t('storage.policy'), {required: true, choices: [
      ['known_hosts_secret_ref', t('storage.field.known_hosts_secret_ref')],
      ['host_key_fingerprint', t('storage.field.host_key_fingerprint')],
    ]});
    const slot = el('div');
    const changePolicy = () => {
      slot.replaceChildren();
      delete fields.known_hosts_secret_ref;
      delete fields.host_key_fingerprint;
      const name = policy.value;
      fields[name] = storageField(slot, name, t('storage.field.' + name),
        {required: true, choices: name.endsWith('_secret_ref') ? refs : undefined});
    };
    policy.addEventListener('change', changePolicy);
    changePolicy();
    parent.append(slot, el('p', 'help storage-span', t('storage.strict')));
  }
  return fields;
}
function storageProfilePayload(identity, driver, values, readOnly) {
  if (!Object.hasOwn(storageDrivers, driver)) throw problem('storage.invalidFields');
  const config = {};
  for (const name of storageDrivers[driver]) {
    const value = values[name];
    if (value !== undefined && value !== '') config[name] = value;
    if (name.endsWith('_secret_ref') && value && !storageID.test(value)) throw problem('storage.invalidFields');
  }
  if (storageRequired[driver].some(key => !config[key])) throw problem('storage.invalidFields');
  if (Boolean(config.access_key_secret_ref) !== Boolean(config.secret_key_secret_ref)) throw problem('storage.keyPair');
  if (config.endpoint) {
    const invalid = problem('storage.invalidEndpoint');
    if (!/^https?:\/\/[^\s/?#@\\]+\/?$/i.test(config.endpoint)) throw invalid;
    try { if (new URL(config.endpoint).port === '0') throw invalid; } catch { throw invalid; }
  }
  if (driver === 'sshfs') {
    config.port = Number(config.port ?? 22);
    if (!Number.isInteger(config.port) || config.port < 1 || config.port > 65535) throw problem('storage.invalidPort');
    if (Boolean(config.known_hosts_secret_ref) === Boolean(config.host_key_fingerprint)) throw problem('storage.invalidPolicy');
    if (config.host_key_fingerprint && !/^(?:SHA256:[A-Za-z0-9+/]{43}|[0-9a-fA-F:]{32,256})$/.test(config.host_key_fingerprint)) throw problem('storage.invalidPolicy');
    config.strict_host_key_checking = 'yes';
  }
  return {...identity, driver, read_only: readOnly, [driver]: config};
}
function storageError(error) {
  $('storage-error').hidden = !error;
  text('storage-error', error?.code === 'invalid_request' ? t('storage.invalidFields') : error ? errorText(error) : '');
  if (error) $('storage-error').scrollIntoView?.({block: 'nearest'});
}
function canManageStorage() {
  return app.connected && canWrite() && (app.authMode !== 'sso' || isOwner());
}
function clearStorage() {
  storageState.request++;
  storageState.opener = null;
  storageState.writeControls = false;
  storageState.paused = null;
  storageState.profiles = [];
  storageState.secrets = [];
  storageState.saving = false;
  storageState.changed = storageState.profileChanged = false;
  $('storage-close').disabled = false;
  $('storage-body').replaceChildren();
  text('storage-project', '');
  storageError(null);
}
function formatVolumeSize(sizeBytes) {
  if (!Number.isFinite(sizeBytes) || sizeBytes <= 0) return '—';
  const gib = 1024 ** 3;
  if (sizeBytes % gib === 0) return `${sizeBytes / gib} GiB`;
  return bytes(sizeBytes);
}
function volumeReferenced(vol) {
  if (!vol) return false;
  if (vol.in_use === true || vol.state === 'attached' || Boolean(vol.attached_sandbox_id) || vol.unsealed === true) return true;
  return (app.data?.sandboxes || []).some(s => lower(s.observed) !== 'deleted' && (s.volume_id === vol.id || (vol.attached_sandbox_id && s.id === vol.attached_sandbox_id)));
}
function volumeDeletable(vol) {
  if (!vol) return false;
  if (vol.deletable === false) return false;
  if (vol.unsealed === true || vol.state === 'attached' || Boolean(vol.attached_sandbox_id)) return false;
  if (Array.isArray(vol.referenced_sandboxes) && vol.referenced_sandboxes.length > 0) return false;
  return !(app.data?.sandboxes || []).some(s => lower(s.observed) !== 'deleted' && s.volume_id === vol.id);
}
function volumeAttachable(vol) {
  if (!vol) return false;
  if (vol.attachable === false) return false;
  if (vol.owner && app.user?.subject && vol.owner !== app.user.subject) return false;
  if (vol.unsealed === true || vol.state === 'attached' || Boolean(vol.attached_sandbox_id) || vol.lease_active === true) return false;
  const liveRef = (app.data?.sandboxes || []).some(s => {
    const obs = lower(s.observed);
    return s.volume_id === vol.id && obs !== 'stopped' && obs !== 'deleted';
  });
  return !liveRef;
}
function volumeRecoverEligible(vol) {
  if (!vol) return false;
  if (typeof vol.recover_eligible === 'boolean') return vol.recover_eligible;
  if (vol.unsealed !== true || vol.state !== 'attached') return false;
  if (!Number.isSafeInteger(vol.writer_epoch) || vol.writer_epoch < 1) return false;
  if (typeof vol.lease_expires_at !== 'string' || !vol.lease_expires_at.trim()) return false;
  const exp = Date.parse(vol.lease_expires_at.trim());
  if (!Number.isFinite(exp) || exp <= 0) return false;
  const serverTime = typeof vol.server_time === 'string' && vol.server_time.trim() ? Date.parse(vol.server_time.trim()) : NaN;
  const refNow = Number.isFinite(serverTime) && serverTime > 0 ? serverTime : Date.now();
  return refNow >= exp;
}
function volumeHealthyWriter(vol) {
  return Boolean(vol && vol.state === 'attached' && vol.unsealed === true && !volumeRecoverEligible(vol));
}
function volumesReadActive(seq, epoch, project) {
  return seq === volumesState.loadSeq && app.authEpoch === epoch && project === app.user?.project && app.authorized && !isProjectBlocked();
}
function volumesWriteActive(seq, epoch, project) {
  return seq === volumesState.mutateSeq && app.authEpoch === epoch && project === app.user?.project && app.authorized && !isProjectBlocked();
}
function abortVolumeRead() {
  if (volumesState.controller) {
    volumesState.controller.abort();
    volumesState.controller = null;
  }
  volumesState.loadSeq++;
  volumesState.loading = false;
}
function volumeControls() {
  const blocked = !app.authorized || !app.connected || isProjectBlocked();
  $('volumes-create-open').hidden = !canWrite();
  $('volumes-create-open').disabled = blocked || !canWrite() || volumesState.saving;
  $('volumes-refresh').disabled = blocked || volumesState.loading || volumesState.saving;
  if (!canWrite()) {
    if ($('volume-create-dialog').open) $('volume-create-dialog').close();
    if ($('volume-recover-dialog').open) $('volume-recover-dialog').close();
  }
}
function resetVolumes() {
  abortVolumeRead();
  createVolumeState.controller?.abort();
  volumesState.mutateSeq++;
  createVolumeState.request++;
  Object.assign(volumesState, {items: [], loading: false, loaded: false, failed: false, saving: false, controller: null, signature: null, confirmDelete: null, recoverTarget: null});
  Object.assign(createVolumeState, {items: [], loading: false, loaded: false, controller: null, userPickedLocal: false, bdsLostWarning: false, bdsSubMode: 'auto', selectedVolumeId: '', volumeSelectionInvalid: false});
  if ($('volume-create-dialog').open) $('volume-create-dialog').close();
  if ($('volume-recover-dialog').open) $('volume-recover-dialog').close();
  $('volumes-body').replaceChildren();
  text('volumes-error', ''); $('volumes-error').hidden = true;
  for (const id of ['volumes-project', 'volumes-count']) text(id, '');
}
async function loadVolumes({silent = false} = {}) {
  if (!app.authorized || !app.connected || isProjectBlocked() || volumesState.saving) return;
  volumesState.controller?.abort();
  const controller = volumesState.controller = new AbortController();
  const seq = ++volumesState.loadSeq, epoch = app.authEpoch, project = app.user?.project;
  const options = {signal: controller.signal, reconcileBudget: createReconcileBudget()};
  volumesState.loading = true;
  volumesState.failed = false;
  volumeControls();
  if (!silent && !volumesState.loaded) {
    $('volumes-body').replaceChildren(el('p', 'quiet', t('common.refreshing')));
  }
  try {
    const items = await api('/api/volumes', undefined, options);
    if (!volumesReadActive(seq, epoch, project)) return;
    if (!Array.isArray(items)) throw problem('error.invalidAnswer');
    for (const row of items) {
      if (!row || typeof row.id !== 'string' || !volumeIDPattern.test(row.id)) throw problem('error.invalidAnswer');
      if (mismatchProject(project, row.project)) {
        if (consumeReconcileBudget(options.reconcileBudget)) void reconcileSessionFromServer(t('workspace.changedElsewhere'), options);
        throw problem('workspace.wrongData');
      }
    }
    volumesState.items = items;
    volumesState.loaded = true;
    text('volumes-error', ''); $('volumes-error').hidden = true;
    if (app.view === 'volumes') renderVolumes();
  } catch (error) {
    if (volumesReadActive(seq, epoch, project) && !error?.aborted) {
      volumesState.failed = true;
      text('volumes-error', errorText(error)); $('volumes-error').hidden = false;
      if (!volumesState.loaded) {
        $('volumes-body').replaceChildren(storageButton('common.retry', () => loadVolumes()));
      }
    }
  } finally {
    if (seq === volumesState.loadSeq) {
      volumesState.loading = false;
      if (volumesState.controller === controller) volumesState.controller = null;
      volumeControls();
    }
  }
}
function renderVolumes() {
  text('volumes-project', app.user?.project || app.data?.project || '');
  text('volumes-count', t('volumes.count', {n: volumesState.items.length}));
  const refsSig = (app.data?.sandboxes || []).filter(s => lower(s.observed) !== 'deleted' && s.volume_id).map(s => [s.id, s.name, s.volume_id]);
  const signature = JSON.stringify([volumesState.items, volumesState.confirmDelete, volumesState.saving, canWrite(), app.connected, isProjectBlocked(), refsSig]);
  if (volumesState.signature === signature) return;
  volumesState.signature = signature;
  const body = $('volumes-body');
  work.keepFocus(body, () => {
    body.replaceChildren();
    const list = el('section', 'instance-list');
    if (!volumesState.items.length) {
      list.append(el('p', 'quiet storage-empty', t('volumes.empty')));
      body.append(list);
      return;
    }
    const writable = canWrite() && app.connected && !isProjectBlocked();
    for (const vol of volumesState.items) {
      const row = el('article', 'instance-row');
      row.dataset.volumeId = vol.id;
      const info = el('div', 'instance-info');
      const head = el('div', 'market-actions');
      head.append(el('strong', '', vol.name || vol.id));
      const idWrap = el('span', 'volume-id-wrap');
      idWrap.append(el('code', 'mono', vol.id));
      const copyBtn = el('button', 'icon-button');
      copyBtn.type = 'button';
      copyBtn.dataset.key = 'vol-copy:' + vol.id;
      attr(copyBtn, 'aria-label', t('volumes.copyId'));
      attr(copyBtn, 'title', t('volumes.copyId'));
      copyBtn.append(icon('copy'));
      copyBtn.addEventListener('click', () => void copyText(vol.id, t('volumes.id')));
      idWrap.append(copyBtn);
      head.append(idWrap, el('span', 'market-tag mono', formatVolumeSize(vol.size_bytes)));
      const stateKey = vol.state === 'attached' ? 'attached' : vol.state === 'hibernated' ? 'hibernated' : 'available';
      head.append(badge(stateKey === 'attached' ? 'running' : 'stopped', t('volumes.state.' + stateKey)));
      const recoverReady = volumeRecoverEligible(vol);
      const healthyWriter = volumeHealthyWriter(vol);
      if (recoverReady) head.append(badge('failed', t('volumes.unsealed')));
      else if (healthyWriter) head.append(el('span', 'market-tag', t('volumes.activeWriter')));
      info.append(head);

      const meta = el('div', 'volume-meta');
      meta.append(el('span', 'mono', t('volumes.epochSeq', {epoch: vol.writer_epoch ?? 0, seq: vol.sequence ?? 0})));
      const attachedSandbox = vol.attached_sandbox_id ? (app.data?.sandboxes || []).find(s => s.id === vol.attached_sandbox_id) : null;
      const attachedName = vol.attached_sandbox_name || attachedSandbox?.name || vol.attached_sandbox_id;
      if (attachedName) meta.append(el('span', '', t('volumes.attachedTo', {name: attachedName})));
      else if (Array.isArray(vol.referenced_sandboxes) && vol.referenced_sandboxes.length) {
        meta.append(el('span', '', t('volumes.referencedBy', {names: vol.referenced_sandboxes.map(s => s.name || s.id).join(', ')})));
      }
      info.append(meta);

      const actions = el('div', 'market-actions');
      if (writable) {
        if (recoverReady || healthyWriter) {
          const recoverBtn = el('button', 'button', t('volumes.recover'));
          recoverBtn.type = 'button';
          recoverBtn.dataset.key = 'vol-recover:' + vol.id;
          recoverBtn.disabled = !recoverReady || volumesState.saving;
          if (!recoverReady) {
            attr(recoverBtn, 'title', t('volumes.recoverLeaseActive'));
            attr(recoverBtn, 'aria-label', live`${t('volumes.recover')}: ${t('volumes.recoverLeaseActive')}`);
          }
          recoverBtn.addEventListener('click', () => { if (volumeRecoverEligible(vol)) openVolumeRecover(vol); });
          actions.append(recoverBtn);
        }
        const canDelete = volumeDeletable(vol);
        if (volumesState.confirmDelete === vol.id && canDelete) {
          const confirmBtn = el('button', 'button primary', t('volumes.confirm'));
          confirmBtn.type = 'button';
          confirmBtn.dataset.key = 'vol-confirm:' + vol.id;
          confirmBtn.disabled = volumesState.saving;
          confirmBtn.addEventListener('click', () => void deleteVolume(vol.id));
          const cancelBtn = el('button', 'button', t('common.cancel'));
          cancelBtn.type = 'button';
          cancelBtn.disabled = volumesState.saving;
          cancelBtn.addEventListener('click', () => { volumesState.confirmDelete = null; renderVolumes(); });
          actions.append(el('span', 'quiet', t('volumes.confirmDelete', {id: vol.id})), cancelBtn, confirmBtn);
        } else {
          const delBtn = el('button', 'text-button', t('volumes.delete'));
          delBtn.type = 'button';
          delBtn.dataset.key = 'vol-delete:' + vol.id;
          delBtn.disabled = !canDelete || volumesState.saving;
          if (!canDelete) {
            attr(delBtn, 'title', t('volumes.deleteBlocked'));
            attr(delBtn, 'aria-label', live`${t('volumes.delete')}: ${t('volumes.deleteBlocked')}`);
          }
          delBtn.addEventListener('click', () => { volumesState.confirmDelete = vol.id; renderVolumes(); });
          actions.append(delBtn);
        }
      }
      row.append(info, actions);
      list.append(row);
    }
    body.append(list);
  });
}
function syncVolSizePresets(size) {
  for (const preset of [4, 8, 16, 32]) $('vol-size-' + preset).setAttribute('aria-pressed', String(Number(size) === preset));
}
function openVolumeCreate() {
  if (!canWrite() || !app.connected || volumesState.saving) return;
  text('volume-create-error', ''); $('volume-create-error').hidden = true;
  $('volume-create-submit').disabled = $('volume-create-cancel').disabled = $('volume-create-close').disabled = false;
  if (!$('volume-create-dialog').open) {
    $('vol-name').value = '';
    $('vol-size').value = '8';
    syncVolSizePresets(8);
    $('volume-create-dialog').showModal();
  }
  $('vol-name').focus();
}
function closeVolumeCreate() {
  if (volumesState.saving) return;
  if ($('volume-create-dialog').open) $('volume-create-dialog').close();
  text('volume-create-error', ''); $('volume-create-error').hidden = true;
}
async function submitVolumeCreate(event) {
  event.preventDefault();
  if (!canWrite() || !app.connected || volumesState.saving) return;
  const name = $('vol-name').value.trim();
  const size = Number($('vol-size').value);
  if (!storageID.test(name)) { text('volume-create-error', t('volumes.invalidName')); $('volume-create-error').hidden = false; return; }
  if (!Number.isInteger(size) || size < 1 || size > 1024) { text('volume-create-error', t('volumes.invalidSize')); $('volume-create-error').hidden = false; return; }
  abortVolumeRead();
  const mseq = ++volumesState.mutateSeq, epoch = app.authEpoch, project = app.user?.project;
  volumesState.saving = true;
  $('volume-create-submit').disabled = $('volume-create-cancel').disabled = $('volume-create-close').disabled = true;
  text('volume-create-error', ''); $('volume-create-error').hidden = true;
  volumeControls();
  let created = null;
  try {
    created = await api('/api/volumes', {name, size_gib: size});
    if (!volumesWriteActive(mseq, epoch, project)) return;
    if (!created || typeof created.id !== 'string' || !volumeIDPattern.test(created.id)) throw problem('error.invalidAnswer');
  } catch (error) {
    if (volumesWriteActive(mseq, epoch, project)) {
      text('volume-create-error', errorText(error)); $('volume-create-error').hidden = false;
    }
    created = null;
  } finally {
    if (mseq === volumesState.mutateSeq) {
      volumesState.saving = false;
      $('volume-create-submit').disabled = $('volume-create-cancel').disabled = $('volume-create-close').disabled = false;
      volumeControls();
    }
  }
  if (created && volumesWriteActive(mseq, epoch, project)) {
    $('volume-create-dialog').close();
    $('vol-name').value = '';
    toast(t('volumes.created', {id: created.id}));
    await loadVolumes({silent: true});
  }
}
async function deleteVolume(id) {
  if (!canWrite() || !app.connected || volumesState.saving || !volumeIDPattern.test(id)) return;
  abortVolumeRead();
  const mseq = ++volumesState.mutateSeq, epoch = app.authEpoch, project = app.user?.project;
  volumesState.saving = true;
  text('volumes-error', ''); $('volumes-error').hidden = true;
  volumeControls(); renderVolumes();
  let ok = false;
  try {
    await api('/api/volumes/' + encodeURIComponent(id), undefined, {method: 'DELETE'});
    if (!volumesWriteActive(mseq, epoch, project)) return;
    volumesState.confirmDelete = null;
    ok = true;
  } catch (error) {
    if (volumesWriteActive(mseq, epoch, project)) {
      text('volumes-error', errorText(error)); $('volumes-error').hidden = false;
    }
  } finally {
    if (mseq === volumesState.mutateSeq) {
      volumesState.saving = false;
      volumeControls();
      renderVolumes();
    }
  }
  if (ok && volumesWriteActive(mseq, epoch, project)) {
    toast(t('volumes.deleted', {id}));
    await loadVolumes({silent: true});
  }
}
function openVolumeRecover(vol) {
  if (!canWrite() || !app.connected || volumesState.saving || !vol || !volumeIDPattern.test(vol.id)) return;
  const live = volumesState.items.find(v => v.id === vol.id);
  if (!live || live.id !== vol.id || !Number.isSafeInteger(live.writer_epoch) || live.writer_epoch < 1 || !volumeRecoverEligible(live)) {
    text('volumes-error', live ? t('volumes.recoverLeaseActive') : t('volumes.recoverTargetMissing'));
    $('volumes-error').hidden = false;
    return;
  }
  volumesState.recoverTarget = {id: live.id, name: live.name || live.id, writer_epoch: live.writer_epoch};
  text('vol-recover-name', volumesState.recoverTarget.name);
  text('vol-recover-id', volumesState.recoverTarget.id);
  text('vol-recover-epoch', String(volumesState.recoverTarget.writer_epoch));
  $('vol-recover-confirm').checked = false;
  $('volume-recover-cancel').disabled = $('volume-recover-close').disabled = false;
  $('volume-recover-submit').disabled = true;
  text('volume-recover-error', ''); $('volume-recover-error').hidden = true;
  $('volume-recover-dialog').showModal();
}
function closeVolumeRecover() {
  if (volumesState.saving) return;
  volumesState.recoverTarget = null;
  if ($('volume-recover-dialog').open) $('volume-recover-dialog').close();
  text('volume-recover-error', ''); $('volume-recover-error').hidden = true;
}
async function submitVolumeRecover(event) {
  event.preventDefault();
  const target = volumesState.recoverTarget;
  if (!canWrite() || !app.connected || volumesState.saving || !target || !$('vol-recover-confirm').checked) return;
  const live = volumesState.items.find(v => v.id === target.id);
  if (!live || !volumeRecoverEligible(live) || !Number.isSafeInteger(live.writer_epoch) || live.writer_epoch < 1 || live.writer_epoch !== target.writer_epoch) {
    text('volume-recover-error', live ? t('volumes.recoverLeaseActive') : t('volumes.recoverTargetMissing')); $('volume-recover-error').hidden = false;
    return;
  }
  abortVolumeRead();
  const mseq = ++volumesState.mutateSeq, epoch = app.authEpoch, project = app.user?.project;
  volumesState.saving = true;
  $('volume-recover-submit').disabled = $('volume-recover-cancel').disabled = $('volume-recover-close').disabled = true;
  text('volume-recover-error', ''); $('volume-recover-error').hidden = true;
  volumeControls();
  let ok = false;
  try {
    await api(`/api/volumes/${encodeURIComponent(target.id)}/recover-fence`, {writer_epoch: target.writer_epoch, confirm: true});
    if (!volumesWriteActive(mseq, epoch, project)) return;
    volumesState.recoverTarget = null;
    ok = true;
  } catch (error) {
    if (volumesWriteActive(mseq, epoch, project)) {
      text('volume-recover-error', errorText(error)); $('volume-recover-error').hidden = false;
    }
  } finally {
    if (mseq === volumesState.mutateSeq) {
      volumesState.saving = false;
      $('volume-recover-cancel').disabled = $('volume-recover-close').disabled = false;
      $('volume-recover-submit').disabled = !$('vol-recover-confirm').checked;
      volumeControls();
    }
  }
  if (ok && volumesWriteActive(mseq, epoch, project)) {
    $('volume-recover-dialog').close();
    toast(t('volumes.recovered', {id: target.id}));
    await loadVolumes({silent: true});
  }
}
$('volumes-refresh').addEventListener('click', () => loadVolumes());
$('volumes-create-open').addEventListener('click', openVolumeCreate);
$('volume-create-close').addEventListener('click', closeVolumeCreate);
$('volume-create-cancel').addEventListener('click', closeVolumeCreate);
$('volume-create-dialog').addEventListener('cancel', event => { event.preventDefault(); closeVolumeCreate(); });
$('volume-create-form').addEventListener('submit', submitVolumeCreate);
for (const preset of [4, 8, 16, 32]) {
  $('vol-size-' + preset).addEventListener('click', () => { $('vol-size').value = String(preset); syncVolSizePresets(preset); });
}
$('vol-size').addEventListener('input', () => syncVolSizePresets($('vol-size').value));
$('volume-recover-close').addEventListener('click', closeVolumeRecover);
$('volume-recover-cancel').addEventListener('click', closeVolumeRecover);
$('volume-recover-dialog').addEventListener('cancel', event => { event.preventDefault(); closeVolumeRecover(); });
$('vol-recover-confirm').addEventListener('change', () => { $('volume-recover-submit').disabled = volumesState.saving || !$('vol-recover-confirm').checked; });
$('volume-recover-form').addEventListener('submit', submitVolumeRecover);

function resetStorage() {
  resetMarket();
  resetVolumes();
  if ($('storage-dialog').open) $('storage-dialog').close();
  clearStorage();
  clearMountRows();
}
function storagePage(...nodes) {
  storageError(null);
  storageState.writeControls = false;
  storageState.paused = null;
  $('storage-body').replaceChildren(...nodes);
  $('storage-dialog').scrollTop = 0;
  if (!app.connected || isProjectBlocked()) disableStorageActions();
  if ($('storage-dialog').open && !$('storage-dialog').contains(document.activeElement)) {
    const first = $('storage-body').querySelector('input:not([disabled]), select:not([disabled]), button:not([disabled])');
    (first || $('storage-close')).focus();
  }
}
async function loadStorage(id = '') {
  if (!app.authorized || isProjectBlocked() || storageState.saving) return;
  const epoch = app.authEpoch, targetProject = app.user?.project || '', reconcileBudget = createReconcileBudget();
  const seq = ++storageState.request;
  const current = () => epoch === app.authEpoch && seq === storageState.request && $('storage-dialog').open &&
    app.authorized && !isProjectBlocked() && (app.user?.project || '') === targetProject;
  const validate = rows => {
    if (rows.some(row => mismatchProject(targetProject, row?.project))) {
      if (consumeReconcileBudget(reconcileBudget)) {
        void reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget});
      }
      throw problem('workspace.wrongData');
    }
    if (rows.some(row => !row || typeof row !== 'object' || Array.isArray(row) ||
        typeof row.id !== 'string' || !storageID.test(row.id))) throw problem('error.invalidAnswer');
  };
  storagePage(el('p', 'quiet', t('common.refreshing')));
  try {
    if (id) {
      const profile = await api('/api/storage-profiles/' + encodeURIComponent(id), undefined, {reconcileBudget});
      if (!current()) return;
      validate([profile]);
      if (profile.id !== id) throw problem('error.invalidAnswer');
      storageDetails(profile);
      return;
    }
    const [profiles, secrets] = await Promise.all([
      api('/api/storage-profiles', undefined, {reconcileBudget}),
      api('/api/storage-secrets', undefined, {reconcileBudget}),
    ]);
    if (!current()) return;
    if (!Array.isArray(profiles) || !Array.isArray(secrets)) throw problem('error.invalidAnswer');
    validate([...profiles, ...secrets]);
    storageState.profiles = profiles;
    storageState.secrets = secrets.filter(s => s.credential_mode !== 'managed');
    if (app.data) app.data.storage = profiles;
    syncMountOptions();
    storageDirectory();
  } catch (error) {
    if (current()) {
      storagePage(storageButton('common.refresh', () => loadStorage()));
      storageError(error);
    }
  }
}
function openStorage() {
  if (!app.authorized || !app.connected || isProjectBlocked()) return;
  text('storage-project', app.user?.project || app.data?.project || '');
  storageState.opener = work.remember();
  $('storage-dialog').showModal();
  return loadStorage();
}
async function saveStorage(path, body, form) {
  if (storageState.saving || !canManageStorage()) return;
  const seq = ++storageState.request;
  storageError(null);
  storageState.saving = true;
  $('storage-close').disabled = true;
  form.disabled = true;
  try {
    await api(path, body, body === undefined ? {method: 'DELETE'} : {});
    if (seq !== storageState.request) return;
    storageState.saving = false;
    storageState.changed = true;
    if (path !== '/api/storage-secrets') storageState.profileChanged = true;
    $('storage-close').disabled = false;
    void refresh();
    await loadStorage();
  } catch (error) {
    if (seq === storageState.request) {
      storageState.saving = false;
      $('storage-close').disabled = form.disabled = false;
      if (!canManageStorage()) storageDirectory();
      storageError(error);
    }
  }
}
function storageDirectory() {
  const root = el('div');
  const section = (key, rows, action, profile) => {
    const head = el('div', 'block-head');
    head.append(el('h3', '', live`${t(key)} · ${rows.length}`));
    if (canManageStorage()) {
      const add = storageButton(action, () => storageEditor(profile), profile ? 'button primary' : 'button');
      add.disabled = profile && !storageState.secrets.length;
      head.append(add);
    }
    root.append(head);
    if (!profile) root.append(el('p', 'help', t('storage.metadata')));
    if (!rows.length) root.append(el('p', 'quiet storage-empty', t(profile ? 'storage.emptyProfiles' : 'storage.emptySecrets')));
    for (const row of rows) {
      const line = el('div', 'storage-line');
      const identity = el('div');
      identity.append(el('strong', '', row.name), el('p', 'quiet mono', row.id));
      line.append(identity);
      if (profile) {
        line.append(el('span', 'quiet', live`${storageKind(row)} · ${storageLocked(row) ? t('storage.readOnly') : t('storage.readWrite')}`),
          storageButton('storage.inspect', () => loadStorage(row.id)));
      } else line.append(el('span', 'quiet', row.project));
      root.append(line);
    }
  };
  section('storage.profiles', storageState.profiles, 'storage.newProfile', true);
  section('storage.secrets', storageState.secrets, 'storage.register', false);
  storagePage(root);
  storageState.writeControls = canManageStorage();
}
function storageEditor(profile) {
  if (!canManageStorage()) return;
  const form = el('form');
  const group = el('fieldset', 'storage-group');
  group.append(el('h3', '', t(profile ? 'storage.newProfile' : 'storage.register')),
    el('p', 'help', t(profile ? 'storage.immutable' : 'storage.metadata')));
  const grid = el('div', 'storage-grid');
  const id = storageField(grid, 'id', t('storage.id'), {required: true});
  const name = storageField(grid, 'name', t('create.name'), {required: true});
  group.append(grid, el('p', 'help', t('storage.idHelp')));
  let driver, readOnly, fields;
  if (profile) {
    driver = storageField(grid, 'driver', t('storage.driver'), {required: true, choices: Object.keys(storageDrivers).map(key => [key, key])});
    readOnly = storageField(grid, 'read_only', t('storage.readOnly'), {checked: true});
    const config = el('div', 'storage-grid storage-config');
    const changeDriver = () => { fields = storageConfigFields(config, driver.value); storageError(null); };
    driver.addEventListener('change', changeDriver);
    changeDriver();
    group.append(config);
  }
  const foot = el('footer', 'dialog-foot');
  const save = el('button', 'button primary', t(profile ? 'storage.newProfile' : 'storage.register'));
  save.type = 'submit';
  foot.append(storageButton('common.cancel', storageDirectory), save);
  group.append(foot);
  form.append(group);
  form.addEventListener('submit', event => {
    event.preventDefault();
    try {
      const identity = {id: id.value, name: name.value, project: app.user?.project || app.data.project};
      if (!storageID.test(identity.id) || !storageID.test(identity.name)) throw problem('storage.idHelp');
      if (!profile) return saveStorage('/api/storage-secrets', identity, group);
      const values = Object.fromEntries(Object.entries(fields).map(([key, input]) =>
        [key, input.type === 'checkbox' ? input.checked : input.value]));
      return saveStorage('/api/storage-profiles', storageProfilePayload(identity, driver.value, values, readOnly.checked), group);
    } catch (error) { storageError(error); }
  });
  storagePage(form);
  storageState.writeControls = true;
  id.focus();
}
function storageDetails(profile) {
  const group = el('fieldset', 'storage-group');
  const list = el('dl', 'storage-details');
  const show = (label, value) => list.append(el('dt', 'quiet', label), el('dd', 'mono', value));
  show(t('storage.id'), profile.id);
  show(t('create.name'), profile.name);
  show(t('storage.driver'), storageKind(profile));
  show(t('storage.access'), t(storageLocked(profile) ? 'storage.readOnly' : 'storage.readWrite'));
  if (Object.hasOwn(storageDrivers, profile.driver)) {
    const config = profile[profile.driver] || {};
    for (const name of storageDrivers[profile.driver]) {
      if (config[name] !== undefined || name === 'use_path_style') {
        show(t('storage.field.' + name), name === 'use_path_style' ? String(!!config[name]) : config[name]);
      }
    }
    if (profile.driver === 'sshfs') group.append(el('p', 'help', t('storage.strict')));
  } else if (profile.secret_ref) show(t('storage.legacyRef'), profile.secret_ref);
  group.append(list);
  const foot = el('footer', 'dialog-foot');
  foot.append(storageButton('storage.back', storageDirectory));
  if (profile.driver && canManageStorage()) {
    const remove = storageButton('storage.delete', () => {
      const confirm = storageButton('storage.confirm', () => saveStorage('/api/storage-profiles/' + encodeURIComponent(profile.id), undefined, group), 'button primary');
      foot.replaceChildren(el('p', 'storage-span', t('storage.confirmText', {id: profile.id})), storageButton('common.cancel', () => storageDetails(profile)), confirm);
      confirm.focus();
    });
    foot.append(remove);
  }
  group.append(foot);
  storagePage(group);
  storageState.writeControls = Boolean(profile.driver && canManageStorage());
}

const pluginNames = {layerfs: 'LayerFS', nervafs: 'NervaFS', juicefs: 'JuiceFS', ossfs: 'OSSFS', sshfs: 'SSHFS'};
function selectedManaged() {
  return mountRows.some(row => app.data?.storage?.some(p => p.id === row.profile.value && p.credential_mode === 'managed'));
}
function invalidMountTier() { return $('security-tier').value === 's0' && selectedManaged(); }
function updateMountSummary() {
  text('mount-count', t('market.selected', {n: mountRows.length}));
  $('mount-tier').hidden = !mountRows.length;
  $('mount-trust').hidden = !selectedManaged();
  $('mount-trust').className = invalidMountTier() ? 'field-error' : 'help';
  text('mount-trust', t(invalidMountTier() ? 'error.code.managed_storage_requires_trusted_node' : 'market.trust'));
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
}
$('security-tier').addEventListener('change', updateMountSummary);

function pickMount(profile) {
  if (!mountRows.some(row => row.picked && row.profile.value === profile.id)) {
    const row = addMountRow(profile);
    row.readOnly.checked = storageLocked(profile);
  }
  renderPicker();
}
function renderPicker() {
  const picker = $('mount-picker');
  picker.replaceChildren();
  for (const profile of app.data?.storage || []) {
    const row = mountRows.find(r => r.picked && r.profile.value === profile.id);
    const item = el('div', 'mount-option');
    const label = el('label', 'check'), check = el('input');
    Object.assign(check, {type: 'checkbox', value: profile.id, checked: !!row});
    const title = el('span', 'mount-title');
    title.append(el('strong', '', pluginNames[profile.driver] || storageKind(profile)),
      el('span', '', profile.name || profile.id));
    if (profile.name !== profile.id) title.append(el('span', 'quiet mono', profile.id));
    label.append(check, title);
    check.addEventListener('change', () => {
      if (check.checked) pickMount(profile);
      else { mountRows.splice(mountRows.indexOf(row), 1); renderPicker(); }
      picker.querySelector('input[value="' + profile.id + '"]')?.focus();
    });
    item.append(label);
    if (row) item.append(row.root);
    else item.append(el('span', 'quiet', t(storageLocked(profile) ? 'storage.readOnly' : 'storage.readWrite')));
    picker.append(item);
  }
  updateMountSummary();
}

function clearMountRows() {
  $('mount-picker').replaceChildren();
  $('security-tier').value = 's1';
  mountRows.length = 0;
  $('create-mounts').replaceChildren();
}
function syncMountOptions() {
  const profiles = app.data?.storage || [];
  $('mount-manage').disabled = !canManageStorage();
  $('mount-add').disabled = !app.connected || !canWrite() || !profiles.length;
  text('mount-help', t(profiles.length ? 'storage.mountHelp' : 'storage.emptyProfiles'));
  for (const row of mountRows) {
    const selected = row.profile.value;
    if (row.picked) { row.sync(); continue; }
    row.profile.replaceChildren();
    for (const [id, label] of storageOptions(profiles)) {
      const option = el('option', '', label);
      option.value = id;
      row.profile.append(option);
    }
    row.profile.value = profiles.some(p => p.id === selected) ? selected : '';
    row.sync();
  }
  renderPicker();
}
function addMountRow(picked) {
  const profiles = app.data?.storage || [];
  if (!profiles.length) return;
  const root = el('div', picked ? 'mount-options' : 'storage-grid mount-row');
  const profile = picked ? {value: picked.id} : storageField(root, 'profile_id', t('storage.profile'), {required: true, choices: storageOptions(profiles)});
  const target = storageField(root, 'target', t('storage.target'), {required: true});
  const readOnly = storageField(root, 'read_only', t('storage.readOnly'), {checked: true});
  const required = storageField(root, 'required', t('storage.mustMount'), {checked: true});
  let previous = '';
  const sync = () => {
    const selected = app.data?.storage?.find(p => p.id === profile.value);
    if (!target.value || target.value === previous) target.value = profile.value ? '/data/' + profile.value : '';
    previous = profile.value ? '/data/' + profile.value : '';
    readOnly.disabled = !selected || storageLocked(selected);
    if (readOnly.disabled) readOnly.checked = true;
    required.disabled = isHostStorage(selected);
    if (required.disabled) required.checked = true;
  };
  const row = {profile, target, readOnly, required, sync, root, picked: !!picked};
  mountRows.push(row);
  sync();
  if (picked) {
    attr(target, 'aria-label', t('storage.target'));
    return row;
  }
  profile.addEventListener('change', () => { sync(); updateMountSummary(); });
  root.append(storageButton('storage.remove', () => {
    mountRows.splice(mountRows.indexOf(row), 1);
    root.remove();
    updateMountSummary();
  }, 'text-button'));
  $('create-mounts').append(root);
  updateMountSummary();
}
function readMountRows() {
  if (invalidMountTier()) throw problem('error.code.managed_storage_requires_trusted_node');
  const targets = new Set();
  return mountRows.map(row => {
    const profile = app.data?.storage?.find(p => p.id === row.profile.value);
    const target = row.target.value;
    if (!profile || !storageID.test(profile.id) || !mountTarget.test(target) || targets.has(target)) throw problem('error.code.invalid_mount');
    targets.add(target);
    const identity = row.picked ? {dataset: profile.id, ...(profile.driver ? {driver: profile.driver} : {})} : {profile_id: profile.id};
    return {...identity, target, read_only: storageLocked(profile) || row.readOnly.checked,
      required: isHostStorage(profile) || row.required.checked};
  });
}
$('storage-close').addEventListener('click', () => $('storage-dialog').close());
$('storage-dialog').addEventListener('cancel', event => { if (storageState.saving) event.preventDefault(); });
$('storage-dialog').addEventListener('close', () => {
  if ($('storage-dialog').open) return;
  const opener = storageState.opener;
  if (market.loaded && storageState.changed) {
    // Registering a reference must not discard an in-progress instance draft.
    if (!storageState.profileChanged) {
      market.secrets = [...market.secrets.filter(s => s.credential_mode === 'managed'), ...storageState.secrets];
      for (const select of document.querySelectorAll('select[data-ref-driver]')) {
        const selected = select.value;
        const refs = storageState.secrets.filter(s => !s.driver || s.driver === select.dataset.refDriver);
        fillChoices(select, [['', t('storage.chooseRef')], ...storageOptions(refs)]);
        if (refs.some(s => s.id === selected)) select.value = selected;
      }
    } else if (market.quick) void loadMarket(true);
    else if (app.view === 'storage') void loadMarket();
  }
  clearStorage();
  if (document.activeElement === document.body || opener?.node.closest?.('dialog[open]')) work.giveBack(opener);
});
$('mount-add').addEventListener('click', () => addMountRow());

function openCreate(nodeID) {
  if (!canWrite() || !app.connected || !app.data) return;
  const ready = app.data.nodes.some(usableNode);
  if (!ready && app.view !== 'storage') return;
  $('mount-no-node').hidden = ready;
  $('vm-node').hidden = $('vm-node').disabled = !ready;
  $('create-sizing-help').hidden = !ready;
  clearMountRows();
  syncMountOptions();
  loadExits();
  $('vm-node').replaceChildren(); for (const node of app.data.nodes.filter(usableNode)) { const choice = nodeCreation(node); const option = el('option', '', `${node.name} · ${choice.runtime} / ${choice.arch}${choice.environment_id ? ' · ' + choice.environment_id : ''}`); option.value = node.id; $('vm-node').append(option); }
  if (nodeID && app.data.nodes.some(node => node.id === nodeID && usableNode(node))) $('vm-node').value = nodeID;
  $('create-toolchains').checked = false;
  $('create-cpu').value = '2'; $('create-ram').value = '2048'; showSizing('create', creationSizing());
  syncCreateDiskMode({reset: true});
  if (nodeBDSEligible(nodeFor($('vm-node').value))) void loadCreateVolumes();
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
  app.createRequest = crypto.randomUUID(); app.createFingerprint = null; $('create-error').hidden = true; $('create-dialog').showModal(); $('vm-name').focus();
}

function operationsFor(id) { return [...(app.data?.operations || [])].filter(op => !id || op.sandbox_id === id).sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))).slice(0, 100); }
function operationTime(op) { const start = Date.parse(op.created_at), end = Date.parse(op.updated_at); return finalOperations.has(lower(op.state)) && start > 0 && end >= start ? duration(end - start) : '—'; }
function renderOperations() {
  const container = $('operation-rows'); const operations = operationsFor(); const signature = JSON.stringify([operations, app.connected, canWrite(), app.data.sandboxes.map(box => [box.id, box.name, box.observed, pending(box)])]);
  if (app.operationSignature === signature) return; app.operationSignature = signature;
  work.keepFocus(container, () => {
    container.replaceChildren();
    if (!operations.length) { const row = el('tr'); const cell = el('td', 'empty', t('activity.empty')); cell.colSpan = 5; row.append(cell); container.append(row); }
    for (const op of operations) {
      const row = el('tr'); const sandbox = app.data.sandboxes.find(s => s.id === op.sandbox_id); const known = sandbox && lower(sandbox.observed) !== 'deleted';
      const name = el(known ? 'button' : 'span', 'op-title', live`${actionLabels[op.action] || op.action} ${sandbox?.name || short(op.sandbox_id)}`); if (known) { name.type = 'button'; name.dataset.key = 'op:' + op.id; name.addEventListener('click', () => select(sandbox.id)); }
      const title = el('td'); title.append(name, el('span', 'row-sub mono', op.id)); const result = el('td'); result.append(operationBadge(op)); if (op.error_code || op.error) result.append(el('span', 'op-error', codeText(op.error_code || op.error)));
      const actions = el('td'); const box = el('div', 'cell-actions'); const again = work.retryButton(op); if (again) box.append(again); actions.append(box);
      row.append(title, result, el('td', 'resource-text', time(op.created_at)), el('td', 'resource-text', operationTime(op)), actions); container.append(row);
    }
  });
}
function renderDetail() {
  const sandbox = current(); if (!sandbox || !$('detail-dialog').open) return;
  text('detail-title', sandbox.name); const need = work.need(sandbox); $('detail-status').replaceChildren(need ? badge(need.state, need.text) : badge(sandbox.observed)); $('sandbox-reason').hidden = !sandbox.reason; text('sandbox-reason', codeText(sandbox.reason));
  const steps = work.steps(sandbox); $('detail-progress').hidden = !steps; $('detail-progress').replaceChildren(...(steps ? [steps] : []));
  $('storage-scope').hidden = app.authMode === 'sso';
  const blocker = resizeBlocker(sandbox);
  const lifecycleSig = JSON.stringify([sandbox.id, sandbox.revision, sandbox.observed, sandbox.access, app.authorized, app.connected, nodeFor(sandbox.node_id)?.online, sandbox.access_revoked, pending(sandbox), blocker]);
  if (app.lifecycleSignature !== lifecycleSig) {
    app.lifecycleSignature = lifecycleSig;
    const controls = $('detail-lifecycle'), focused = controls.contains(document.activeElement);
    controls.replaceChildren(actionButton(sandbox, lower(sandbox.observed) === 'stopped' ? 'start' : 'stop'));
    if (canAccess(sandbox, 'delete') && lower(sandbox.observed) === 'stopped') {
      const resize = el('button', 'button', t('resize.open'));
      resize.type = 'button';
      if (blocker) {
        resize.setAttribute('aria-disabled', 'true');
        attr(resize, 'title', blocker);
        attr(resize, 'aria-label', live`${t('resize.open')}. ${blocker}`);
      }
      resize.addEventListener('click', () => { if (blocker) toast(blocker); else openResize(sandbox); });
      controls.append(resize);
    }
    if (focused && !controls.contains(document.activeElement)) (controls.querySelector('button:not(:disabled)') || $('detail-close')).focus();
  }
  const online = app.data?.creator_egress?.online_ids;
  const creatorOffline = sandbox.network_policy?.egress_mode === 'creator' && sandbox.owner === (app.authMode === 'sso' ? app.user?.subject : 'alice') &&
    !!sandbox.network_policy.egress_node_id && Array.isArray(online) && !online.includes(sandbox.network_policy.egress_node_id);
  const info = $('detail-info'); const node = nodeFor(sandbox.node_id); const detailSignature = JSON.stringify([sandbox, creatorOffline, node?.name, node?.online, sandbox.owner ? personName(sandbox.owner) : '']);
  if (app.detailSignature !== detailSignature) { app.detailSignature = detailSignature; info.replaceChildren();
  const exit = ({creator: t('create.egress.creator'), relay: t('create.egress.relay'), disabled: t('create.egress.offline'), host: t('create.egress.host')})[sandbox.network_policy?.egress_mode] || t('create.egress.legacy');
  const exitValue = el('dd', creatorOffline ? 'field-error' : '', creatorOffline ? undefined : exit);
  if (creatorOffline) {
    exitValue.replaceChildren(el('span', '', t('detail.egress.offline')), el('p', 'help', t('detail.egress.recover')));
  }
  info.append(el('dt', '', t('create.egress.title')), exitValue);
  for (const [key, value] of [['vCPU', sandbox.resources?.vcpu || 0], [t('detail.memory'), (sandbox.resources?.memory_mib || 0) / 1024 + ' GiB'], [t('detail.disk'), (sandbox.resources?.disk_gib ?? '—') + ' GiB'], [t('detail.environment'), sandbox.environment?.id || t('detail.environment.default')], [t('detail.toolchains'), t(sandbox.toolchains ? 'detail.toolchainsOn' : 'detail.toolchainsOff')], [t('detail.node'), node?.name || short(sandbox.node_id)], [t('detail.connection'), node?.revoked ? t('node.state.revoked') : node?.online ? t('node.state.online') : t('node.state.offline')], [t('detail.runtime'), live`${runtimeLabel(sandbox.runtime)} · ${sandbox.environment?.arch || '—'}`], [t('detail.readiness'), labels[lower(sandbox.readiness)] || sandbox.readiness || t('state.unchecked')], [t('detail.owner'), sandbox.owner ? personName(sandbox.owner) : t('detail.owner.none')], [t('detail.access'), accessLabel(sandbox)]]) info.append(el('dt', '', key), el('dd', '', value));
  text('detail-node-label', live`${node?.name || short(sandbox.node_id)} · ${runtimeLabel(sandbox.runtime)}`);
  const technical = $('detail-technical'); technical.replaceChildren(); for (const [key, value] of [[t('detail.id'), sandbox.id], [t('node.id'), sandbox.node_id], [t('detail.ownerId'), sandbox.owner || '—'], [t('detail.desired'), labels[lower(sandbox.desired)] || sandbox.desired], [t('detail.generation'), sandbox.generation], [t('detail.bootId'), sandbox.boot_id || '—']]) technical.append(el('dt', '', key), el('dd', 'mono', value));
  }
  const shareAllowed = canAccess(sandbox, 'share') && !sandbox.access_revoked;
  $('share-open').hidden = !shareAllowed; $('share-open').disabled = !shareAllowed || !app.connected;
  if ($('share-dialog').open && (!shareAllowed || sharing.sandbox !== sandbox.id)) closeShares();
  const ready = app.authorized && isReady(sandbox);
  $('mount-refresh').disabled = !ready || app.busy.has(`mounts:${sandbox.id}`); setButtonContent($('mount-refresh'), 'refresh', app.busy.has(`mounts:${sandbox.id}`) ? t('common.checking') : t('storage.check'));
  const terminal = app.terminal;
  if (terminal && !terminal.closed && (terminal.identity !== identity(sandbox) || !ready)) void stopTerminal(t('terminal.stateChanged'));
  if (!canAccess(sandbox, 'use')) { disposeTerminal(); cancelFileRequest(sandbox.id); app.mounts.delete(sandbox.id); app.files.delete(sandbox.id); app.fileRequest++; app.fileSignature = null; $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); text('files-status', t('files.needUse')); }
  $('terminal-connect').disabled = !ready || Boolean(app.terminal && !app.terminal.closed); $('terminal-empty-connect').disabled = !ready; $('terminal-connect').hidden = Boolean(app.terminal && !app.terminal.closed); $('terminal-disconnect').hidden = !app.terminal || app.terminal.closed;
  text('terminal-hint', !canAccess(sandbox, 'use') ? t('terminal.needUse') : ready ? t('terminal.hint') : lower(sandbox.observed) === 'stopped' ? t('terminal.hint.stopped') : t('terminal.hint.waiting'));
  $('copy-sandbox-id').disabled = !app.authorized;
  const currentIdentity = identity(sandbox);
  if (hbxWorkbench.sandboxId === sandbox.id && hbxWorkbench.sandboxIdentity && hbxWorkbench.sandboxIdentity !== currentIdentity) {
    hbxWorkbench.resetForSandbox(sandbox.id, currentIdentity);
  } else if (!canAccess(sandbox, 'use')) {
    hbxWorkbench.resetForSandbox(sandbox.id, currentIdentity);
  } else {
    hbxWorkbench.sandboxId = sandbox.id;
    hbxWorkbench.sandboxIdentity = currentIdentity;
    hbxWorkbench.onSandboxUpdate(sandbox);
  }
  let files = app.files.get(sandbox.id);
  const inflight = app.fileAbort.get(sandbox.id);
  const staleCache = Boolean(files && (files.identity !== currentIdentity || !ready));
  const staleInflight = Boolean(inflight && (inflight.targetIdentity !== currentIdentity || !ready));
  if (staleCache || staleInflight) {
    cancelFileRequest(sandbox.id);
    app.fileRequest++;
    if (staleCache) {
      app.files.delete(sandbox.id);
      files = null;
      app.fileSignature = null;
      $('file-list').replaceChildren();
      $('file-breadcrumbs').replaceChildren();
      closeFilePreview();
    }
    $('files-status').className = 'file-status';
    text('files-status', t('files.stateChanged'));
  }
  renderFileControls(files);
  renderPorts(sandbox); renderCenterTabMenu(sandbox);
  renderMounts(sandbox); renderDetailOperations(sandbox);
}
function renderDetailOperations(sandbox) {
  const root = $('detail-operations'); const operations = operationsFor(sandbox.id); const signature = JSON.stringify([operations, app.connected, canAccess(sandbox, 'manage'), sandbox.observed, pending(sandbox)]); if (app.detailOperationSignature === signature) return; app.detailOperationSignature = signature;
  work.keepFocus(root, () => {
    root.replaceChildren(); if (!operations.length) root.append(el('p', 'quiet', t('activity.empty')));
    for (const op of operations) {
      const item = el('article', 'operation-card'); const head = el('header'); head.append(el('strong', '', actionLabels[op.action] || op.action), operationBadge(op));
      item.append(head, el('p', 'quiet', live`${time(op.created_at)} · ${operationTime(op)}`)); if (op.error_code || op.error) item.append(el('p', '', codeText(op.error_code || op.error)));
      const again = work.retryButton(op); if (again) item.append(again); root.append(item);
    }
  });
}
function renderMounts(sandbox) {
  const root = $('mount-status'); const record = app.mounts.get(sandbox.id); const filesBusy = app.busy.has(`files:${sandbox.id}`); const signature = JSON.stringify([identity(sandbox), isReady(sandbox), filesBusy, record, sandbox.mounts, app.data.storage]); if (app.mountSignature === signature) return; app.mountSignature = signature; root.replaceChildren();
  const valid = record && record.identity === identity(sandbox);
  if (valid && record.error) root.append(el('p', 'field-error', record.error));
  const mounts = valid && !record.error ? record.mounts || [] : sandbox.mounts || [];
  for (const mount of mounts) {
    const measured = valid && !record.error; const historical = measured && !isReady(sandbox); const profile = app.data.storage?.find(p => p.id === mount.dataset); const external = Boolean(mount.dataset); const healthy = mount.mounted && mount.accessible !== false;
    const item = el('article', 'mount-item'); const head = el('header'); const title = el('div'); title.append(el('strong', '', profile ? storageKind(profile) : mount.target === '/workspace' ? t('detail.disk') : t('storage.filesystem')));
    head.append(title, badge(!measured || historical ? 'unknown' : healthy ? 'mounted' : 'notready', !measured ? t('storage.unchecked') : historical ? t('storage.old') : !mount.mounted ? t('storage.notMounted') : mount.accessible === false ? t('storage.noAccess') : t('storage.mounted'))); item.append(head, el('p', 'mono', mount.target));
    const meta = el('p', 'mount-kind', measured ? live`${mount.filesystem || t('storage.unknownFormat')} · ${mount.read_only ? t('storage.readOnly') : t('storage.readWrite')}${mount.required ? t('storage.required') : t('storage.notRequired')}` : live`${mount.dataset || t('storage.configured')} · ${mount.read_only || (profile && storageLocked(profile)) ? t('storage.readOnly') : t('storage.readWrite')} · ${t('storage.notVerified')}${mount.required ? t('storage.required') : t('storage.notRequired')}`); item.append(meta);
    if (measured && !external && Number.isFinite(mount.available_bytes) && Number.isFinite(mount.total_bytes)) {
      const used = Math.max(0, Math.min(mount.total_bytes, mount.total_bytes - mount.available_bytes)); const percentage = mount.total_bytes > 0 ? Math.round(used / mount.total_bytes * 100) : 0; const capacity = el('div', 'mount-size'); capacity.append(el('span', '', t('storage.used', {size: bytes(used), percent: percentage})), el('span', 'muted', t('storage.free', {free: bytes(mount.available_bytes), total: bytes(mount.total_bytes)}))); item.append(capacity);
      if (mount.total_bytes > 0) { const meter = el('meter', 'storage-meter'); meter.min = 0; meter.max = mount.total_bytes; meter.value = used; attr(meter, 'aria-label', t('storage.meter', {size: bytes(used), percent: percentage})); item.append(meter); }
    }
    if (mount.code || mount.error_code || mount.error) item.append(el('p', 'field-error', codeText(mount.code || mount.error_code || mount.error)));
    if (mount.dataset) item.append(el('p', 'muted', t('storage.dataset', {name: mount.dataset})));
    if (measured && external && Number.isFinite(mount.available_bytes)) {
      const details = el('details', 'more');
      details.append(el('summary', '', t('storage.diagnostics')), el('p', 'muted', t('storage.logicalSize', {free: bytes(mount.available_bytes), total: bytes(mount.total_bytes)})));
      item.append(details);
    }
    const browseButton = el('button', 'button'); browseButton.type = 'button'; setButtonContent(browseButton, 'folder', t('storage.browse')); browseButton.disabled = !isReady(sandbox) || filesBusy || !measured || !healthy;
    browseButton.addEventListener('click', () => { changeTab('files', {load: false}); void browse(mount.target); }); item.append(browseButton); root.append(item);
  }
  if (!mounts.length) root.append(el('div', 'quiet', measuredEmpty(record, valid)));
  root.append(el('p', 'quiet', valid && !record.error ? live`${t('storage.checkedAt', {time: time(record.at)})}${!isReady(sandbox) ? t('storage.checkedAt.old') : ''}` : record && !valid ? t('storage.restarted') : t('storage.checkHelp')));
}
function measuredEmpty(record, valid) { return valid && !record.error ? t('storage.none') : t('storage.notChecked'); }

function select(id) {
  if (app.view !== 'sandboxes') changeView('sandboxes');
  const targetBox = (app.data?.sandboxes || []).find(box => box.id === id);
  if (app.selected !== id) { closeShares(); void stopTerminal(); disposeTerminal(); hbxWorkbench.resetForSandbox(id, identity(targetBox)); setCenterMenuOpen(false); cancelFileRequest(app.selected); app.fileRequest++; app.mountSignature = null; app.portsSignature = null; app.detailOperationSignature = null; app.lifecycleSignature = null; app.detailSignature = null; app.fileSignature = null; $('file-search').value = ''; $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); text('files-status', isReady(targetBox) ? t('files.start') : t('files.waiting')); }
  app.selected = id; if (!$('detail-dialog').open) $('detail-dialog').show();
  if (!app.listCollapsed) applyListWidth();
  if (!app.sidecarCollapsed) applySidecarWidth();
  renderSandboxes(); renderDetail(); changeTab('overview', {reveal: false}); syncRoute(); scheduleFitTerminal();
  // The list keeps the focus while it is visible, so the next row is one key away.
  if (window.matchMedia('(max-width: 860px)').matches) $('detail-close').focus();
}
function renderWorkspaceLoadingPlaceholders(message = t('workspace.loading')) {
  for (const id of ['sandbox-rows', 'node-cards']) $(id).replaceChildren(el('p', 'empty', message));
  const row = el('tr'); const cell = el('td', 'empty', message); cell.colSpan = 5; row.append(cell); $('operation-rows').replaceChildren(row);
}
function renderWorkspaceErrorPlaceholders(message) {
  const makeRetry = () => {
    const btn = el('button', 'button', t('common.retry'));
    btn.type = 'button';
    btn.addEventListener('click', () => { void refresh(); });
    return btn;
  };
  for (const id of ['sandbox-rows', 'node-cards']) { const box = el('div', 'empty'); box.append(el('p', 'field-error', message), makeRetry()); $(id).replaceChildren(box); }
  const row = el('tr'); const cell = el('td', 'empty'); cell.colSpan = 5; cell.append(el('p', 'field-error', message), makeRetry()); row.append(cell); $('operation-rows').replaceChildren(row);
}
function syncConnectionControls({skipAdmin = false} = {}) {
  renderWorkspaceSwitcher();
  if (!skipAdmin) renderAdminControls();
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
  app.loading = true; $('refresh').disabled = true; setButtonContent($('refresh'), 'refresh', t('common.refreshing')); $('view-sandboxes').setAttribute('aria-busy', 'true');
  try {
    const data = await api('/api/state', undefined, {reconcileBudget: budget});
    if (epoch !== app.authEpoch || seq !== app.refreshSeq || app.workspaceTransitioning || app.workspaceSwitching || app.reconcilingSession || app.selfMutationInFlight > 0 || !app.authorized) return false;
    if (app.identityPendingSync) {
      app.loading = false; $('refresh').disabled = !app.authorized; setButtonContent($('refresh'), 'refresh', t('common.refresh')); $('view-sandboxes').setAttribute('aria-busy', 'false');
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
      app.loading = false; $('refresh').disabled = !app.authorized; setButtonContent($('refresh'), 'refresh', t('common.refresh')); $('view-sandboxes').setAttribute('aria-busy', 'false');
      if (!consumeReconcileBudget(budget)) {
        app.connected = false;
        const driftMsg = t('workspace.mismatch', {session: userProject, state: stateProject});
        showError(driftMsg);
        $('connection').classList.add('stale'); text('connection', t('connection.unchecked'));
        if (!app.data) renderWorkspaceErrorPlaceholders(driftMsg);
        disableActions();
        return false;
      }
      return await reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget: budget});
    }
    if (limitsRevision !== app.limitsRevision && app.data) data.limits = app.data.limits;
    data.nodes ||= []; data.sandboxes ||= []; data.operations ||= []; data.storage ||= [];
    app.data = data;
    for (const cache of [app.files, app.mounts]) { for (const id of cache.keys()) if (!canAccess(data.sandboxes.find(box => box.id === id), 'use')) cache.delete(id); }
    app.connected = true; app.lastUpdated = new Date();
    renderMetrics(); renderSandboxes(); renderNodes(); renderOperations();
    if (app.selected && !current()) {
      const removed = app.selected; closeShares(); void stopTerminal(t('terminal.accessRevoked')); disposeTerminal();
      hbxWorkbench.clearAll(); setCenterMenuOpen(false);
      cancelFileRequest(removed);
      app.fileRequest++; app.files.delete(removed); app.mounts.delete(removed); app.fileSignature = null; app.portsSignature = null;
      $('file-list').replaceChildren(); $('file-breadcrumbs').replaceChildren(); closeFilePreview(); app.selected = null; $('detail-dialog').close();
    }
    renderDetail(); if ($('share-dialog').open) renderShareControls();
    if ($('create-dialog').open) { syncCreateDiskMode({fromRefresh: true}); showCreatorWarning(); }
    syncConnectionControls({skipAdmin: true});
    $('connection').replaceChildren(icon('s-running'), el('span', '', t('connection.ok', {time: clock(new Date())})));
    $('connection').classList.remove('stale');
    text('refresh-note', t('list.refreshNote'));
    showError('');
    if (allowMembersLoad && app.view === 'members' && supportsWorkspaces() && !isProjectBlocked()) {
      const needMembers = !membersState.loaded && !membersState.loading && !membersState.unsupported;
      const needInvites = isOwner() && !invitesState.loaded && !invitesState.loading && !invitesState.unsupported;
      if (needMembers || needInvites) void loadMembersView({reconcileBudget: budget});
    }
    if (app.view === 'volumes' && !volumesState.loading && !volumesState.saving && !isProjectBlocked()) {
      void loadVolumes({silent: true});
    }
    if (app.authMode === 'sso' && app.telemetryEnabled) void refreshWorkspaceTelemetry({reconcileBudget: budget});
    void loadPeople({reconcileBudget: budget});
    return true;
  } catch (error) {
    if (epoch !== app.authEpoch || seq !== app.refreshSeq || app.workspaceTransitioning || app.reconcilingSession) return false;
    app.connected = false; showError(errorText(error));
    $('connection').classList.add('stale');
    text('connection', app.authorized ? t('connection.lost') : t('connection.signIn'));
    text('refresh-note', app.lastUpdated ? t('connection.lastSync', {time: time(app.lastUpdated)}) : t('connection.never'));
    if (!app.data) {
      text('result-count', t('list.failed'));
      renderWorkspaceErrorPlaceholders(t('workspace.loadFailed', {error: errorText(error)}));
    }
    disableActions();
    if (app.terminal && !app.terminal.closed) void stopTerminal(t('terminal.consoleLost'));
    return false;
  } finally {
    if (epoch === app.authEpoch && seq === app.refreshSeq) {
      app.loading = false; $('refresh').disabled = !app.authorized; setButtonContent($('refresh'), 'refresh', t('common.refresh')); $('view-sandboxes').setAttribute('aria-busy', 'false');
    }
  }
}
async function lifecycle(sandbox, action) {
  const target = app.data?.sandboxes.find(value => value.id === sandbox?.id), epoch = app.authEpoch;
  if (!target || !canAccess(target, 'manage') || !app.connected || pending(target)) return;
  app.busy.add(sandbox.id); renderSandboxes(); renderDetail();
  try { const operation = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/${action}`, {request_id: crypto.randomUUID()}); toast(action === 'start' ? t('toast.starting', {name: sandbox.name}) : t('toast.stopping', {name: sandbox.name})); if (operation.id && app.data) app.data.operations.unshift(operation); await refresh(); }
  catch (error) { if (epoch === app.authEpoch) { const message = errorText(error); showError(message); toast(message); } }
  finally { app.busy.delete(sandbox.id); renderSandboxes(); renderDetail(); }
}
function changeView(view) {
  if (!['sandboxes', 'nodes', 'volumes', 'operations', 'storage', 'members'].includes(view)) return;
  if (view === 'members' && !supportsWorkspaces()) view = 'sandboxes';
  const previousView = app.view;
  if (previousView === 'storage' && view !== 'storage') resetMarket();
  if (previousView === 'volumes' && view !== 'volumes') { abortVolumeRead(); volumesState.confirmDelete = null; }
  if (previousView !== 'storage' && view === 'storage') {
    // A quick-create dialog can load a catalog without rendering the page.
    market.loaded = market.failed = false;
  }
  if (previousView !== 'volumes' && view === 'volumes') {
    volumesState.loaded = volumesState.failed = false;
    volumesState.signature = null;
  }
  if (previousView === 'members' && view !== 'members') clearLatestInvite();
  app.view = view;
  const names = {sandboxes: t('nav.sandboxes'), nodes: t('nav.computers'), volumes: t('nav.volumes'), operations: t('nav.activity'), storage: t('market.title'), members: t('nav.team')};
  for (const name of Object.keys(names)) $('view-' + name).hidden = name !== view;
  document.querySelectorAll('button[data-view]').forEach(button => { const active = button.dataset.view === view; button.classList.toggle('active', active); if (active) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current'); });
  $('main-content').dataset.view = view; text('breadcrumb', names[view]);
  renderAdminControls(); syncRoute();
  if (view === 'sandboxes') {
    renderSandboxes();
    syncSplitLayout();
    if ($('detail-dialog')?.open && !app.sidecarCollapsed && ($('workspace-split')?.getBoundingClientRect?.().width || 0) <= 0 && typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => { if (app.view === 'sandboxes' && $('detail-dialog')?.open) syncSplitLayout(); });
    }
  }
  if (view === 'nodes') { if (!app.listCollapsed) applyListWidth(); if (app.data) renderNodes(); }
  if (view === 'members' && app.authorized && supportsWorkspaces()) {
    renderMembers(); renderInvites();
    if (!isProjectBlocked()) void loadMembersView();
  }
}
function changeTab(tab, {load = true, reveal = tab !== 'overview'} = {}) {
  if (reveal && app.sidecarCollapsed) setSidecarCollapsed(false, {persist: true});
  app.tab = tab;
  document.querySelectorAll('[data-tab]').forEach(button => { const active = button.dataset.tab === tab; button.setAttribute('aria-selected', String(active)); button.tabIndex = active ? 0 : -1; $('panel-' + button.dataset.tab).hidden = !active; });
  if (load && tab === 'files' && current() && isReady(current())) { const files = app.files.get(app.selected); if (files?.identity === identity(current())) renderFiles(files); else void browse('/workspace'); }
  if (tab === 'storage' && current() && app.mounts.get(app.selected)?.identity !== identity(current()) && isReady(current())) void checkMounts();
  syncRoute();
}

const LIST_WIDTH_DEFAULT = 344, LIST_WIDTH_MIN = 220, LIST_WIDTH_MAX = 460, LIST_COLLAPSE_THRESHOLD = 140;
function listWidthMax() {
  const bounds = $('main-content')?.getBoundingClientRect?.();
  if (bounds && bounds.width > LIST_WIDTH_MIN * 2) return Math.min(LIST_WIDTH_MAX, Math.max(LIST_WIDTH_MIN, Math.floor(bounds.width * 0.45)));
  return LIST_WIDTH_MAX;
}
function clampListWidth(value) {
  const width = Number(value);
  return Number.isFinite(width) ? Math.min(listWidthMax(), Math.max(LIST_WIDTH_MIN, Math.round(width))) : LIST_WIDTH_DEFAULT;
}
function scheduleFitTerminal(terminal = app.terminal) {
  if (!terminal || terminal.closed || $('terminal-host').hidden) return;
  if (typeof requestAnimationFrame !== 'function') { fitTerminal(terminal); return; }
  if (app.fitFrame) return;
  app.fitFrame = requestAnimationFrame(() => { app.fitFrame = 0; fitTerminal(app.terminal); });
}
function applyListWidth(value = app.preferredListWidth, {allowHidden = false} = {}) {
  const bounds = $('main-content')?.getBoundingClientRect?.();
  if (!allowHidden && (!bounds || bounds.width <= 0)) return app.listWidth;
  app.listWidth = clampListWidth(value);
  $('main-content').style.setProperty('--list-width', `${app.listWidth}px`);
  const resizer = $('list-resizer');
  if (resizer) {
    resizer.setAttribute('aria-valuemin', String(LIST_WIDTH_MIN));
    resizer.setAttribute('aria-valuemax', String(listWidthMax()));
    resizer.setAttribute('aria-valuenow', String(app.listWidth));
    attr(resizer, 'aria-valuetext', t('list.width', {width: app.listWidth}));
  }
  if (!app.sidecarCollapsed && app.view === 'sandboxes' && $('detail-dialog')?.open) applySidecarWidth();
  return app.listWidth;
}
function setListWidth(value, persist = false, options = {}) {
  const parsed = Number(value);
  app.preferredListWidth = Number.isFinite(parsed) ? Math.min(LIST_WIDTH_MAX, Math.max(LIST_WIDTH_MIN, Math.round(parsed))) : LIST_WIDTH_DEFAULT;
  applyListWidth(app.preferredListWidth, options);
  if (persist) { try { localStorage.setItem('hbx.listWidth', String(app.preferredListWidth)); } catch { /* Layout still works when local storage is unavailable. */ } }
  scheduleFitTerminal();
  return app.listWidth;
}
function setListCollapsed(collapsed, {persist = false, focus = false} = {}) {
  app.listCollapsed = Boolean(collapsed);
  $('main-content').classList.toggle('list-collapsed', app.listCollapsed);
  if (!app.listCollapsed) applyListWidth();
  else if (!app.sidecarCollapsed && app.view === 'sandboxes' && $('detail-dialog')?.open) applySidecarWidth();
  const label = app.listCollapsed ? t('list.expand') : t('list.collapse');
  for (const id of ['list-toggle', 'computer-list-toggle']) {
    const button = $(id);
    if (!button) continue;
    button.setAttribute('aria-expanded', String(!app.listCollapsed));
    attr(button, 'aria-label', label);
    attr(button, 'title', label);
  }
  if (persist) { try { localStorage.setItem('hbx.listCollapsed', app.listCollapsed ? '1' : '0'); } catch { /* Optional preference. */ } }
  scheduleFitTerminal();
  if (focus) {
    const active = app.view === 'nodes' ? $('computer-list-toggle') : $('list-toggle');
    active?.focus?.({preventScroll: true});
  }
  return app.listCollapsed;
}
function toggleListCollapsed(options = {}) {
  return setListCollapsed(!app.listCollapsed, {persist: true, ...options});
}
function resizeListByKey(event) {
  if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggleListCollapsed({focus: true}); return; }
  let value;
  if (event.key === 'ArrowLeft') value = app.listWidth - (event.shiftKey ? 40 : 16);
  if (event.key === 'ArrowRight') value = app.listWidth + (event.shiftKey ? 40 : 16);
  if (event.key === 'Home') value = LIST_WIDTH_MIN;
  if (event.key === 'End') value = listWidthMax();
  if (value !== undefined) { event.preventDefault(); setListWidth(value, true); }
}
function initListLayout() {
  let storedWidth = null, storedCollapsed = null;
  try { storedWidth = localStorage.getItem('hbx.listWidth'); storedCollapsed = localStorage.getItem('hbx.listCollapsed'); } catch { /* Optional preference. */ }
  setListWidth(storedWidth === null || storedWidth === undefined || storedWidth === '' ? LIST_WIDTH_DEFAULT : storedWidth, false, {allowHidden: true});
  setListCollapsed(storedCollapsed === '1');
  for (const id of ['list-toggle', 'computer-list-toggle']) $(id)?.addEventListener('click', () => toggleListCollapsed());
  const resizer = $('list-resizer');
  if (!resizer) return;
  let dragging = null, snapCollapse = false, hasMoved = false, startX = NaN, lastX = NaN, startWidth = LIST_WIDTH_DEFAULT, startPreferred = LIST_WIDTH_DEFAULT;
  resizer.addEventListener('pointerdown', event => {
    if (event.button !== 0 || app.listCollapsed) return;
    event.preventDefault();
    dragging = event.pointerId; snapCollapse = false; hasMoved = false;
    startX = lastX = event.clientX; startWidth = app.listWidth; startPreferred = app.preferredListWidth;
    resizer.setPointerCapture?.(event.pointerId);
    $('main-content').classList.add('is-resizing-list');
  });
  resizer.addEventListener('pointermove', event => {
    if (dragging !== event.pointerId) return;
    const nearStart = Number.isFinite(startX) && Number.isFinite(event.clientX) && Math.abs(event.clientX - startX) < 1;
    if (!hasMoved) {
      if (nearStart || !Number.isFinite(event.clientX)) return;
      hasMoved = true;
    }
    lastX = event.clientX;
    const bounds = $('main-content').getBoundingClientRect();
    if (bounds.width <= 0) return;
    const raw = event.clientX - bounds.left;
    snapCollapse = !nearStart && raw < LIST_COLLAPSE_THRESHOLD;
    $('main-content').classList.toggle('is-collapsing-list', snapCollapse);
    if (nearStart) {
      app.preferredListWidth = startPreferred;
      applyListWidth(startPreferred);
      scheduleFitTerminal();
    } else if (!snapCollapse) {
      setListWidth(raw);
    }
  });
  const commit = event => {
    if (dragging !== event.pointerId) return;
    dragging = null;
    $('main-content').classList.remove('is-resizing-list', 'is-collapsing-list');
    const endX = Number.isFinite(event.clientX) ? event.clientX : lastX;
    const netMoved = Number.isFinite(startX) && Number.isFinite(endX) ? Math.abs(endX - startX) >= 1 : hasMoved;
    if (!hasMoved || !netMoved) {
      hasMoved = false; snapCollapse = false;
      app.preferredListWidth = startPreferred;
      applyListWidth(startPreferred);
      scheduleFitTerminal();
      return;
    }
    hasMoved = false;
    if (snapCollapse) {
      snapCollapse = false;
      app.preferredListWidth = startPreferred;
      setListCollapsed(true, {persist: true});
    } else if (app.listWidth === startWidth) {
      app.preferredListWidth = startPreferred;
    } else {
      setListWidth(app.listWidth, true);
    }
  };
  const cancel = event => {
    if (dragging !== event.pointerId) return;
    dragging = null;
    const restore = hasMoved;
    hasMoved = false; snapCollapse = false;
    $('main-content').classList.remove('is-resizing-list', 'is-collapsing-list');
    if (restore) {
      app.preferredListWidth = startPreferred;
      applyListWidth(startPreferred);
      scheduleFitTerminal();
    }
  };
  resizer.addEventListener('pointerup', commit);
  resizer.addEventListener('pointercancel', cancel);
  resizer.addEventListener('lostpointercapture', cancel);
  resizer.addEventListener('dblclick', () => setListWidth(LIST_WIDTH_DEFAULT, true));
  resizer.addEventListener('keydown', resizeListByKey);
}

const SIDECAR_WIDTH_DEFAULT = 380, SIDECAR_WIDTH_MIN = 260, SIDECAR_WIDTH_MAX = 560, SIDECAR_COLLAPSE_THRESHOLD = 180;
function sidecarWidthMax() {
  const bounds = $('workspace-split')?.getBoundingClientRect?.();
  if (bounds && bounds.width > 0) return Math.min(SIDECAR_WIDTH_MAX, Math.max(SIDECAR_WIDTH_MIN, Math.floor(bounds.width * 0.5)));
  return SIDECAR_WIDTH_MAX;
}
function clampSidecarWidth(value) {
  const width = value === null || value === undefined || value === '' ? NaN : Number(value);
  return Number.isFinite(width) ? Math.min(sidecarWidthMax(), Math.max(SIDECAR_WIDTH_MIN, Math.round(width))) : Math.min(sidecarWidthMax(), SIDECAR_WIDTH_DEFAULT);
}
function fitTerminal(terminal = app.terminal) {
  if (!terminal || terminal.closed || $('terminal-host').hidden) return false;
  const bounds = $('terminal-host').getBoundingClientRect(); if (bounds.width < 80 || bounds.height < 40) return false;
  try { terminal.fit.fit(); return true; } catch { return false; }
}
function applySidecarWidth(value = app.preferredSidecarWidth, {allowHidden = false} = {}) {
  const bounds = $('workspace-split')?.getBoundingClientRect?.();
  const measurable = Boolean(bounds && bounds.width > 0);
  if (!allowHidden && (!measurable || app.view !== 'sandboxes')) return app.sidecarWidth;
  app.sidecarWidth = clampSidecarWidth(value);
  $('workspace-split').style.setProperty('--sidecar-width', `${app.sidecarWidth}px`);
  const resizer = $('sidecar-resizer');
  if (resizer) {
    resizer.setAttribute('aria-valuemin', String(SIDECAR_WIDTH_MIN));
    resizer.setAttribute('aria-valuemax', String(sidecarWidthMax()));
    resizer.setAttribute('aria-valuenow', String(app.sidecarWidth));
    attr(resizer, 'aria-valuetext', t('sidecar.width', {width: app.sidecarWidth}));
  }
  return app.sidecarWidth;
}
function syncSplitLayout() {
  if (!app.listCollapsed) applyListWidth();
  if (!app.sidecarCollapsed && app.view === 'sandboxes' && $('detail-dialog')?.open) applySidecarWidth();
  scheduleFitTerminal();
}
function setSidecarWidth(value, persist = false, options = {}) {
  const parsed = value === null || value === undefined || value === '' ? NaN : Number(value);
  app.preferredSidecarWidth = Number.isFinite(parsed) ? Math.min(SIDECAR_WIDTH_MAX, Math.max(SIDECAR_WIDTH_MIN, Math.round(parsed))) : SIDECAR_WIDTH_DEFAULT;
  applySidecarWidth(app.preferredSidecarWidth, options);
  if (persist) { try { localStorage.setItem('hbx.sidecarWidth', String(app.preferredSidecarWidth)); } catch { /* Layout still works when local storage is unavailable. */ } }
  scheduleFitTerminal();
  return app.sidecarWidth;
}
function setSidecarCollapsed(collapsed, {persist = false, focus = false} = {}) {
  app.sidecarCollapsed = Boolean(collapsed);
  $('workspace-split').classList.toggle('sidecar-collapsed', app.sidecarCollapsed);
  if (!app.sidecarCollapsed) applySidecarWidth();
  const label = app.sidecarCollapsed ? t('sidecar.expand') : t('sidecar.collapse');
  const button = $('sidecar-toggle');
  if (button) {
    button.setAttribute('aria-expanded', String(!app.sidecarCollapsed));
    attr(button, 'aria-label', label);
    attr(button, 'title', label);
  }
  if ($('sidecar-toggle-label')) text('sidecar-toggle-label', label);
  if (persist) { try { localStorage.setItem('hbx.sidecarCollapsed', app.sidecarCollapsed ? '1' : '0'); } catch { /* Optional preference. */ } }
  scheduleFitTerminal();
  if (focus) button?.focus?.({preventScroll: true});
  return app.sidecarCollapsed;
}
function toggleSidecarCollapsed(options = {}) {
  return setSidecarCollapsed(!app.sidecarCollapsed, {persist: true, ...options});
}
function resizeSidecarByKey(event) {
  if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); toggleSidecarCollapsed({focus: true}); return; }
  let value;
  if (event.key === 'ArrowLeft') value = app.sidecarWidth + (event.shiftKey ? 40 : 16);
  if (event.key === 'ArrowRight') value = app.sidecarWidth - (event.shiftKey ? 40 : 16);
  if (event.key === 'Home') value = SIDECAR_WIDTH_MIN;
  if (event.key === 'End') value = sidecarWidthMax();
  if (value !== undefined) { event.preventDefault(); setSidecarWidth(value, true); }
}
function initSidecarLayout() {
  let storedWidth = null, storedCollapsed = null;
  try { storedWidth = localStorage.getItem('hbx.sidecarWidth'); storedCollapsed = localStorage.getItem('hbx.sidecarCollapsed'); } catch { /* Optional preference. */ }
  setSidecarWidth(storedWidth === null || storedWidth === undefined || storedWidth === '' ? SIDECAR_WIDTH_DEFAULT : storedWidth, false, {allowHidden: true});
  setSidecarCollapsed(storedCollapsed === '1');
  $('sidecar-toggle')?.addEventListener('click', () => toggleSidecarCollapsed());
  const resizer = $('sidecar-resizer');
  if (!resizer) return;
  let dragging = null, snapCollapse = false, hasMoved = false, startX = NaN, lastX = NaN, startWidth = SIDECAR_WIDTH_DEFAULT, startPreferred = SIDECAR_WIDTH_DEFAULT;
  resizer.addEventListener('pointerdown', event => {
    if (event.button !== 0 || app.sidecarCollapsed) return;
    event.preventDefault();
    dragging = event.pointerId; snapCollapse = false; hasMoved = false;
    startX = lastX = event.clientX; startWidth = app.sidecarWidth; startPreferred = app.preferredSidecarWidth;
    resizer.setPointerCapture?.(event.pointerId);
    $('main-content').classList.add('is-resizing-sidecar');
  });
  resizer.addEventListener('pointermove', event => {
    if (dragging !== event.pointerId) return;
    const nearStart = Number.isFinite(startX) && Number.isFinite(event.clientX) && Math.abs(event.clientX - startX) < 1;
    if (!hasMoved) {
      if (nearStart || !Number.isFinite(event.clientX)) return;
      hasMoved = true;
    }
    lastX = event.clientX;
    const bounds = $('workspace-split').getBoundingClientRect();
    if (bounds.width <= 0) return;
    const right = Number.isFinite(bounds.right) ? bounds.right : bounds.left + bounds.width;
    const raw = right - event.clientX;
    snapCollapse = !nearStart && raw < SIDECAR_COLLAPSE_THRESHOLD;
    $('workspace-split').classList.toggle('is-collapsing-sidecar', snapCollapse);
    if (nearStart) {
      app.preferredSidecarWidth = startPreferred;
      applySidecarWidth(startPreferred);
      scheduleFitTerminal();
    } else if (!snapCollapse) {
      setSidecarWidth(raw);
    }
  });
  const commit = event => {
    if (dragging !== event.pointerId) return;
    dragging = null;
    $('main-content').classList.remove('is-resizing-sidecar');
    $('workspace-split').classList.remove('is-collapsing-sidecar');
    const endX = Number.isFinite(event.clientX) ? event.clientX : lastX;
    const netMoved = Number.isFinite(startX) && Number.isFinite(endX) ? Math.abs(endX - startX) >= 1 : hasMoved;
    if (!hasMoved || !netMoved) {
      hasMoved = false; snapCollapse = false;
      app.preferredSidecarWidth = startPreferred;
      applySidecarWidth(startPreferred);
      scheduleFitTerminal();
      return;
    }
    hasMoved = false;
    if (snapCollapse) {
      snapCollapse = false;
      app.preferredSidecarWidth = startPreferred;
      setSidecarCollapsed(true, {persist: true});
    } else if (app.sidecarWidth === startWidth) {
      app.preferredSidecarWidth = startPreferred;
    } else {
      setSidecarWidth(app.sidecarWidth, true);
    }
  };
  const cancel = event => {
    if (dragging !== event.pointerId) return;
    dragging = null;
    const restore = hasMoved;
    hasMoved = false; snapCollapse = false;
    $('main-content').classList.remove('is-resizing-sidecar');
    $('workspace-split').classList.remove('is-collapsing-sidecar');
    if (restore) {
      app.preferredSidecarWidth = startPreferred;
      applySidecarWidth(startPreferred);
      scheduleFitTerminal();
    }
  };
  resizer.addEventListener('pointerup', commit);
  resizer.addEventListener('pointercancel', cancel);
  resizer.addEventListener('lostpointercapture', cancel);
  resizer.addEventListener('dblclick', () => setSidecarWidth(SIDECAR_WIDTH_DEFAULT, true));
  resizer.addEventListener('keydown', resizeSidecarByKey);
  window.addEventListener('resize', () => syncSplitLayout());
}

// The terminal is mounted once per detail workspace, never during state polling.
function encodeBytes(bytes) { let value = ''; for (const byte of bytes) value += String.fromCharCode(byte); return btoa(value); }
function decodeBytes(value) { return Uint8Array.from(atob(value), char => char.charCodeAt(0)); }
// The terminal draws what the program prints. Only the 16 named colours come from
// here, dark enough for the white ground and light enough for the black one.
const terminalThemes = {
  light: {background: '#ffffff', foreground: '#0a0a0a', cursor: '#0a0a0a', cursorAccent: '#ffffff', selectionBackground: '#cfcfcf', selectionInactiveBackground: '#e2e2e2', black: '#000000', red: '#b3201a', green: '#146c2e', yellow: '#7a5600', blue: '#0b4fc4', magenta: '#8a1fa0', cyan: '#00626e', white: '#5c5c5c', brightBlack: '#6a6a6a', brightRed: '#c62a22', brightGreen: '#1a7f37', brightYellow: '#8a6200', brightBlue: '#1a63dd', brightMagenta: '#a02fb8', brightCyan: '#007582', brightWhite: '#3a3a3a'},
  dark: {background: '#000000', foreground: '#f2f2f2', cursor: '#f2f2f2', cursorAccent: '#000000', selectionBackground: '#4a4a4a', selectionInactiveBackground: '#333333', black: '#7a7a7a', red: '#ff8a80', green: '#78d18f', yellow: '#e6bd5c', blue: '#82b4ff', magenta: '#dda2f0', cyan: '#6fd0da', white: '#d0d0d0', brightBlack: '#949494', brightRed: '#ffaaa3', brightGreen: '#a0e5b1', brightYellow: '#f5d68a', brightBlue: '#abccff', brightMagenta: '#ecc4f8', brightCyan: '#9ee6ed', brightWhite: '#ffffff'}
};
let terminalScreenReaderFallback = null;
function terminalScreenReaderEnabled() {
  if (terminalScreenReaderFallback !== null) return terminalScreenReaderFallback;
  try { return localStorage.getItem('hbx.termA11y') === 'on'; } catch { return false; }
}
function setTerminalScreenReader(on) {
  const enabled = Boolean(on);
  try { localStorage.setItem('hbx.termA11y', enabled ? 'on' : 'off'); terminalScreenReaderFallback = null; }
  catch { terminalScreenReaderFallback = enabled; }
  if (app.terminal?.term?.options) app.terminal.term.options.screenReaderMode = enabled;
  toast(enabled ? t('terminal.srEnabled') : t('terminal.srDisabled'));
  return enabled;
}
function terminalTheme() { return terminalThemes[document.documentElement?.dataset?.theme === 'dark' ? 'dark' : 'light']; }
function setupTerminal() {
  if (typeof Terminal !== 'function' || !window.FitAddon) throw problem('terminal.notLoaded');
  $('terminal-empty').hidden = true; $('terminal-host').hidden = false;
  const term = new Terminal({cursorBlink: !window.matchMedia('(prefers-reduced-motion: reduce)').matches, fontSize: 13, fontFamily: 'ui-monospace, "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace', scrollback: 3000, theme: terminalTheme(), allowProposedApi: false, screenReaderMode: terminalScreenReaderEnabled()});
  work.terminalKeys(term);
  const fit = new FitAddon.FitAddon(); term.loadAddon(fit); term.open($('terminal-host')); term.options.disableStdin = true;
  if (term.textarea) attr(term.textarea, 'aria-label', t('terminal.input'));
  const terminal = {term, fit, transport: app.authMode === 'sso' ? 'websocket' : 'http', id: null, sandbox: app.selected, identity: identity(current()), cursor: 0, closed: false, ready: false, sending: Promise.resolve(), receiving: Promise.resolve(), pendingBytes: 0, pendingOutputBytes: 0, pendingOutputFrames: 0, pollTimer: null, resizeTimer: null, abort: new AbortController()};
  term.onData(data => sendInput(terminal, new TextEncoder().encode(data)));
  term.onBinary(data => sendInput(terminal, Uint8Array.from(data, char => char.charCodeAt(0))));
  term.onResize(({cols, rows}) => { if ((!terminal.id && terminal.transport !== 'websocket') || terminal.closed || !terminal.ready) return; clearTimeout(terminal.resizeTimer); terminal.resizeTimer = setTimeout(() => { queueTerminal(terminal, 'resize', {cols: Math.min(500, Math.max(20, cols)), rows: Math.min(200, Math.max(5, rows))}); }, 100); });
  terminal.observer = new ResizeObserver(() => scheduleFitTerminal(terminal)); terminal.observer.observe($('terminal-host')); app.terminal = terminal; fitTerminal(terminal); term.resize(Math.min(500, Math.max(20, term.cols)), Math.min(200, Math.max(5, term.rows))); return terminal;
}
function disposeTerminal() { const terminal = app.terminal; if (!terminal) return; terminal.closed = true; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); closeTerminalSocket(terminal); terminal.observer?.disconnect(); terminal.term.dispose(); app.terminal = null; $('terminal-host').replaceChildren(); $('terminal-host').hidden = true; $('terminal-empty').hidden = false; text('terminal-status', t('terminal.off')); }
async function connectTerminal() {
  if (app.terminal && !app.terminal.closed) { fitTerminal(); if (app.terminal.ready) app.terminal.term.focus(); return; }
  if (!isReady(current()) || !app.authorized) return;
  disposeTerminal(); let terminal;
  try {
    terminal = setupTerminal(); renderDetail(); text('terminal-status', t('terminal.connecting')); text('terminal-message', '');
    if (terminal.transport === 'websocket') { connectTerminalSocket(terminal); return; }
    const result = await api(`/api/sandboxes/${encodeURIComponent(terminal.sandbox)}/terminal`, {cols: terminal.term.cols, rows: terminal.term.rows}); terminal.id = result.session_id; terminal.cursor = result.cursor || 0; if (!terminal.id) throw problem('terminal.noSession'); if (terminal.closed || app.terminal !== terminal) { await api(`/api/terminals/${encodeURIComponent(terminal.id)}/close`, {}); return; } void pollTerminal(terminal);
  }
  catch (error) { if (terminal) await stopTerminal(t('terminal.connectFailed', {error: errorText(error)}), terminal); else { text('terminal-status', t('terminal.failed')); text('terminal-message', errorText(error)); } }
}
function sendSocketFrame(terminal, event) {
  const socket = terminal.socket; const frame = JSON.stringify(event);
  if (terminal.closed || !socket || socket.readyState !== 1) throw problem('terminal.notWritable');
  if (socket.bufferedAmount + new TextEncoder().encode(frame).length > 65536) throw problem('terminal.inputOverflow');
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
  if (typeof WebSocket !== 'function') throw problem('terminal.unsupported');
  const url = new URL(location.href); url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  url.pathname = `/api/sandboxes/${encodeURIComponent(terminal.sandbox)}/terminal-stream`; url.search = ''; url.hash = '';
  const socket = new WebSocket(url.href); terminal.socket = socket;
  const epoch = app.authEpoch; const csrf = app.csrf; const active = () => !terminal.closed && app.terminal === terminal && epoch === app.authEpoch;
  const failed = message => { if (active()) void stopTerminal(t('terminal.lost', {detail: message}), terminal); };
  socket.onopen = () => { if (!active()) return; try { sendSocketFrame(terminal, {type: 'open', csrf, cols: terminal.term.cols, rows: terminal.term.rows}); } catch (error) { failed(errorText(error)); } };
  socket.onmessage = message => {
    if (!active()) return;
    let event; let size;
    try {
      if (typeof message.data !== 'string' || message.data.length > 128 * 1024) throw problem('terminal.badData');
      size = new TextEncoder().encode(message.data).length;
      if (size > 128 * 1024 || terminal.pendingOutputBytes + size > 1024 * 1024 || terminal.pendingOutputFrames >= 128) throw problem('terminal.outputOverflow');
      event = JSON.parse(message.data);
      if (!event || !['ready', 'output', 'exit'].includes(event.type)) throw problem('terminal.badData');
      if (event.type === 'output' && (typeof event.data !== 'string' || event.data.length > 87384 || decodeBytes(event.data).length > 65536)) throw problem('terminal.badData');
      if (event.type === 'exit' && (!['completed', 'unknown'].includes(event.state) || !Number.isInteger(event.exit_code))) throw problem('terminal.badData');
    } catch (error) { failed(errorText(error)); return; }
    terminal.pendingOutputBytes += size; terminal.pendingOutputFrames++;
    terminal.receiving = terminal.receiving.then(async () => { if (active()) await applyTerminalEvent(terminal, event); }).catch(error => failed(errorText(error))).finally(() => { terminal.pendingOutputBytes -= size; terminal.pendingOutputFrames--; });
  };
  socket.onerror = () => failed(t('terminal.noNetwork'));
  socket.onclose = () => {
    if (!active()) return;
    terminal.ready = false; terminal.term.options.disableStdin = true;
    // An exit frame may be waiting behind an xterm write callback. Drain it
    // before classifying a transport close as an unknown guest outcome.
    void terminal.receiving.then(() => { if (active()) failed(t('terminal.noExit')); });
  };
}
function queueTerminal(terminal, action, body) {
  if (terminal.transport === 'websocket') {
    if (!terminal.closed && terminal.ready) { try { sendSocketFrame(terminal, {type: action, ...body}); } catch (error) { void stopTerminal(t('terminal.inputLost', {detail: errorText(error)}), terminal); } }
    return Promise.resolve();
  }
  terminal.sending = terminal.sending.then(async () => { if (terminal.closed || !terminal.id || !terminal.ready) return; await api(`/api/terminals/${encodeURIComponent(terminal.id)}/${action}`, body); }).catch(error => stopTerminal(t('terminal.inputLost', {detail: errorText(error)}), terminal));
  return terminal.sending;
}
function sendInput(terminal, data) {
  if (terminal.closed || !terminal.ready || (!terminal.id && terminal.transport !== 'websocket')) return;
  if (terminal.pendingBytes + data.length > 65536) { void stopTerminal(t('terminal.inputOverflow'), terminal); return; }
  if (terminal.transport === 'websocket') { for (let offset = 0; offset < data.length && !terminal.closed; offset += 1536) queueTerminal(terminal, 'input', {data: encodeBytes(data.slice(offset, offset + 1536))}); return; }
  for (let offset = 0; offset < data.length; offset += 1536) { const chunk = data.slice(offset, offset + 1536); terminal.pendingBytes += chunk.length; queueTerminal(terminal, 'input', {data: encodeBytes(chunk)}).finally(() => { terminal.pendingBytes -= chunk.length; }); }
}
// Connecting takes a moment. Someone who has gone on to type elsewhere must not end up in the shell.
function terminalMayFocus() { const active = document.activeElement; return app.view === 'sandboxes' && hbxWorkbench.activeTab() === 'terminal' && (!active || active === document.body || active === $('terminal-connect') || active === $('terminal-empty-connect') || $('terminal-pane').contains(active)); }
async function applyTerminalEvent(terminal, event) {
  if (terminal.closed) return;
  if (event.type === 'output') await new Promise(resolve => terminal.term.write(decodeBytes(event.data), resolve));
  else if (event.type === 'ready') { terminal.ready = true; terminal.term.options.disableStdin = false; text('terminal-status', t('terminal.on')); text('terminal-message', t('terminal.idle')); fitTerminal(terminal); if (terminalMayFocus()) terminal.term.focus(); }
  else if (event.type === 'exit') {
    terminal.closed = true; terminal.ready = false; terminal.term.options.disableStdin = true; clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); terminal.observer?.disconnect(); closeTerminalSocket(terminal);
    text('terminal-status', event.state === 'completed' ? t('terminal.exited', {code: event.exit_code}) : t('terminal.unknown')); text('terminal-message', serverText(event.error) || (event.state === 'completed' ? t('terminal.exited.help') : t('terminal.unknown.help'))); renderDetail();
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
    if (result.closed && !terminal.closed) { terminal.closed = true; terminal.ready = false; terminal.term.options.disableStdin = true; text('terminal-status', t('terminal.closed')); text('terminal-message', t('terminal.unknown.help')); }
    if (!terminal.closed) terminal.pollTimer = setTimeout(() => void pollTerminal(terminal), result.events?.length ? 20 : 150);
    else { terminal.observer?.disconnect(); renderDetail(); }
  } catch (error) { if (!terminal.closed) await stopTerminal(t('terminal.lost', {detail: errorText(error)}), terminal); }
}
async function stopTerminal(message = t('terminal.disconnected.help'), terminal = app.terminal) {
  if (!terminal || terminal.closed) return; terminal.closed = true; terminal.ready = false; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); terminal.observer?.disconnect(); terminal.term.options.disableStdin = true;
  if (app.terminal === terminal) { text('terminal-status', t('terminal.disconnected')); text('terminal-message', message); renderDetail(); }
  if (terminal.transport === 'websocket') { closeTerminalSocket(terminal); return; }
  if (terminal.id) { try { await api(`/api/terminals/${encodeURIComponent(terminal.id)}/close`, {}, {keepalive: true}); } catch { if (app.terminal === terminal) text('terminal-message', live`${message} ${t('terminal.closeUnconfirmed')}`); } }
}
const FILE_REQUEST_TIMEOUT_MS = 18000;
function cancelFileRequest(sandboxId) {
  if (!sandboxId) {
    for (const id of [...app.fileAbort.keys()]) cancelFileRequest(id);
    return;
  }
  const active = app.fileAbort.get(sandboxId);
  if (active) {
    clearTimeout(active.timer);
    app.fileAbort.delete(sandboxId);
    try { active.controller?.abort(); } catch { /* ignore */ }
  }
  app.busy.delete(`files:${sandboxId}`);
  app.fileBusy.delete(sandboxId);
  if (!app.selected || app.selected === sandboxId) $('file-list').setAttribute('aria-busy', 'false');
}
async function browse(path, action = 'list') {
  const sandbox = current(); if (!sandbox || !isReady(sandbox) || !app.authorized || app.busy.has(`files:${sandbox.id}`)) return;
  const request = ++app.fileRequest; const targetIdentity = identity(sandbox);
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  let timedOut = false;
  const timer = controller ? setTimeout(() => { timedOut = true; try { controller.abort(); } catch { /* ignore */ } }, FILE_REQUEST_TIMEOUT_MS) : null;
  timer?.unref?.();
  app.fileAbort.set(sandbox.id, {request, controller, timer, targetIdentity});
  app.busy.add(`files:${sandbox.id}`); app.fileBusy.set(sandbox.id, request); text('files-status', t('common.loading')); $('files-status').className = 'file-status'; $('file-list').setAttribute('aria-busy', 'true'); renderDetail();
  try {
    const result = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/files`, {path, action}, controller ? {signal: controller.signal} : undefined);
    if (request !== app.fileRequest || app.selected !== sandbox.id || identity(current()) !== targetIdentity || !isReady(current())) return;
    if (action === 'read') {
      app.fileSelection = {sandbox: sandbox.id, identity: targetIdentity, path: result.path || path}; $('file-preview').hidden = false; $('file-workspace').classList.add('has-preview'); text('preview-name', (result.path || path).split('/').pop()); $('preview-name').title = result.path || path; text('preview-meta', live`${bytes(result.size)}${result.truncated ? t('files.cut') : ''}${result.binary ? '' : t('files.previewOnly')}`); text('preview-text', result.binary ? t('files.binary') : result.text || ''); text('files-status', ''); updateFileSelection(); ($('preview-back').getClientRects().length ? $('preview-back') : $('preview-close')).focus();
    } else {
      const prior = app.files.get(sandbox.id); const changedDirectory = prior?.path !== result.path || prior?.identity !== targetIdentity;
      if (changedDirectory) { $('file-search').value = ''; closeFilePreview(); }
      app.files.set(sandbox.id, {...result, identity: targetIdentity}); renderFiles(app.files.get(sandbox.id)); text('files-status', '');
    }
  } catch (error) {
    if (error?.aborted && !timedOut) return;
    if (request === app.fileRequest) {
      const message = timedOut ? t('files.timeout') : errorText(error);
      text('files-status', message); $('files-status').className = 'file-status field-error';
      if (action === 'list' && !app.files.get(sandbox.id) && app.selected === sandbox.id) {
        $('file-list').replaceChildren(emptyState(message, '', t('common.retry'), () => { void browse(path, action); }));
      }
    }
  }
  finally {
    clearTimeout(timer);
    if (app.fileAbort.get(sandbox.id)?.request === request) app.fileAbort.delete(sandbox.id);
    if (app.fileBusy.get(sandbox.id) === request) { app.busy.delete(`files:${sandbox.id}`); app.fileBusy.delete(sandbox.id); if (!app.selected || app.selected === sandbox.id) $('file-list').setAttribute('aria-busy', 'false'); }
    if (app.selected === sandbox.id) renderDetail();
  }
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
  const count = record ? filteredFileEntries(record, $('file-search').value || '').length : 0; const total = record?.entries?.length || 0; const summary = record ? live`${count !== total ? t('files.countFiltered', {shown: count, n: total}) : t('files.count', {n: total})}${record.truncated ? t('files.listCut') : ''}` : '';
  text('file-selection-count', summary && selected ? live`${summary} · ${t('files.selected')}` : summary || (selected ? t('files.selected') : ''));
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
  if (!entries.length) { const empty = el('div', 'empty file-empty'); empty.append(el('h2', '', query ? t('files.noMatch') : t('files.empty')), el('p', 'muted', query ? t('files.noMatch.help') : t('files.empty.help'))); if (query) { const clear = el('button', 'button', t('files.clear')); clear.disabled = disabled; clear.addEventListener('click', () => { $('file-search').value = ''; renderFiles(record); $('file-search').focus(); }); empty.append(clear); } list.append(empty); updateFileSelection(record); return; }
  const table = el('table'); attr(table, 'aria-label', t('files.table', {path: record.path})); const head = el('thead'); const heading = el('tr'); for (const value of [t('files.name'), t('files.size'), t('files.modified')]) heading.append(el('th', '', value)); head.append(heading); const body = el('tbody');
  for (const entry of entries) { const row = el('tr'); row.dataset.path = entry.path; const name = el('td'); const directory = ['directory', 'dir'].includes(entry.type); const link = ['symlink', 'link'].includes(entry.type); const button = el('button', 'file-name'); button.type = 'button'; button.dataset.symlink = String(link); button.disabled = link || disabled; if (link) attr(button, 'title', t('files.link')); button.append(icon(directory ? 'folder' : link ? 'link' : 'file', `file-icon${directory ? ' folder-icon' : ''}`), el('span', '', entry.name)); button.addEventListener('click', () => browse(entry.path, directory ? 'list' : 'read')); name.append(button); row.append(name, el('td', 'mono muted', directory ? '—' : bytes(entry.size)), el('td', 'muted file-modified', time(entry.modified))); body.append(row); }
  table.append(head, body); list.append(table); updateFileSelection(record);
}

async function checkMounts() {
  const sandbox = current(); if (!sandbox || !app.authorized || !isReady(sandbox) || app.busy.has(`mounts:${sandbox.id}`)) return; app.busy.add(`mounts:${sandbox.id}`); renderDetail(); const epoch = app.authEpoch; const targetIdentity = identity(sandbox); const record = {identity: targetIdentity, at: new Date().toISOString()};
  try { const result = await api(`/api/sandboxes/${encodeURIComponent(sandbox.id)}/mounts`, {}); record.mounts = result.mounts; record.at = result.sampled_at || record.at; if (result.generation !== undefined) record.identity = identity({id: sandbox.id, generation: result.generation, boot_id: result.boot_id}); if (result.error || result.exit_code !== 0 || lower(result.state) !== 'completed') record.error = serverText(result.error) || t('storage.checkFailed'); }
  catch (error) { record.error = errorText(error); }
  finally { const live = app.data?.sandboxes.find(box => box.id === sandbox.id); if (epoch === app.authEpoch && canAccess(live, 'use') && identity(live) === targetIdentity) app.mounts.set(sandbox.id, record); app.busy.delete(`mounts:${sandbox.id}`); if (app.selected === sandbox.id) renderDetail(); }
}

document.querySelectorAll('button[data-view]').forEach(button => button.addEventListener('click', () => {
  if (button.dataset.view === 'storage' && app.view === 'storage' && market.loaded) showPlugin();
  else changeView(button.dataset.view);
}));
document.querySelectorAll('[data-tab]').forEach(button => { button.addEventListener('click', () => changeTab(button.dataset.tab)); button.addEventListener('keydown', event => { const tabs = [...document.querySelectorAll('[data-tab]')]; const index = tabs.indexOf(button); let next; if (event.key === 'ArrowRight') next = (index + 1) % tabs.length; if (event.key === 'ArrowLeft') next = (index + tabs.length - 1) % tabs.length; if (event.key === 'Home') next = 0; if (event.key === 'End') next = tabs.length - 1; if (next !== undefined) { event.preventDefault(); changeTab(tabs[next].dataset.tab); tabs[next].focus(); } }); });
$('sandbox-grouping').addEventListener('change', () => { app.grouping = $('sandbox-grouping').value; try { localStorage.setItem('hbx.grouping', app.grouping); } catch { /* The choice lasts for this page. */ } renderSandboxes(); });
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
  try { await navigator.clipboard.writeText(value); pairFeedback(t('pair.copied')); }
  catch { pairFeedback(t('toast.copyBlocked')); }
});
$('node-key-confirm').addEventListener('change', renderNodePair); $('node-approve-form').addEventListener('submit', approveNodePair);
$('node-pair-cancel').addEventListener('click', cancelNodePair); $('node-pair-retry').addEventListener('click', retryNodePair); $('node-pair-new').addEventListener('click', newNodePair);
$('node-pair-create').addEventListener('click', async () => { const id = nodePair.session?.node_id; closeNodePair(); await refresh(); if (id && usableNode(nodeFor(id) || {})) { changeView('sandboxes'); openCreate(id); } else showError(t('node.changed')); });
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
$('copy-sandbox-id').addEventListener('click', () => copyText(current()?.id, t('detail.id')));
$('copy-file-path').addEventListener('click', () => copyText(app.files.get(app.selected)?.path, t('files.folderPath')));
$('refresh').addEventListener('click', refresh); $('sandbox-search').addEventListener('input', () => { if (app.data) renderSandboxes(); });
$('detail-close').addEventListener('click', () => $('detail-dialog').close());
// After closing, the focus belongs on the row that was open.
function leftWithoutFocus(dialog) { const active = document.activeElement; return !active || active === document.body || active === $('main-content') || dialog.contains(active); }
$('computer-close').addEventListener('click', closeComputer);
$('computer-dialog').addEventListener('close', () => {
  if ($('computer-dialog').open) return;
  const id = app.computer; app.computer = null; syncRoute(); if (app.data) renderNodes();
  if (leftWithoutFocus($('computer-dialog'))) [...document.querySelectorAll('#node-cards [data-computer]')].find(button => button.dataset.computer === id)?.focus({preventScroll: true});
});
$('detail-dialog').addEventListener('close', () => {
  if ($('detail-dialog').open) return;
  const closedId = app.selected;
  closeShares();
  hbxWorkbench.clearAll({sync: false});
  setCenterMenuOpen(false);
  if (app.terminal && (!closedId || app.terminal.sandbox === closedId)) void stopTerminal();
  if (closedId) { cancelFileRequest(closedId); app.fileRequest++; }
  else $('file-list').setAttribute('aria-busy', 'false');
  syncRoute(); renderSandboxes();
  const row = leftWithoutFocus($('detail-dialog')) && [...document.querySelectorAll('#sandbox-rows [data-open]')].find(button => button.dataset.open === closedId); if (row) row.focus({preventScroll: true});
});
$('terminal-empty-connect').addEventListener('click', connectTerminal);
$('terminal-connect').addEventListener('click', connectTerminal); $('terminal-disconnect').addEventListener('click', () => void stopTerminal());
$('center-tab-terminal')?.addEventListener('click', () => hbxWorkbench.activateTab('terminal', {focus: true}));
$('center-tabs')?.addEventListener('keydown', hbxWorkbench.handleTabKeydown);
$('center-tab-add')?.addEventListener('click', event => { event.stopPropagation?.(); setCenterMenuOpen(!app.centerMenuOpen); });
$('center-tab-custom-form')?.addEventListener('submit', event => {
  event.preventDefault();
  const checked = validatePreviewPort($('center-tab-custom-port').value);
  if (checked.error) { text('center-tab-menu-error', checked.error); $('center-tab-menu-error').hidden = false; return; }
  text('center-tab-menu-error', ''); $('center-tab-menu-error').hidden = true;
  $('center-tab-custom-port').value = '';
  openPreviewTab(checked.port);
});
$('ports-custom-form')?.addEventListener('submit', event => {
  event.preventDefault();
  const checked = validatePreviewPort($('ports-custom-input').value);
  if (checked.error) { text('ports-custom-error', checked.error); $('ports-custom-error').hidden = false; return; }
  text('ports-custom-error', ''); $('ports-custom-error').hidden = true;
  $('ports-custom-input').value = '';
  openPreviewTab(checked.port);
});
document.addEventListener?.('click', event => { if (app.centerMenuOpen && !$('center-tab-add-wrap').contains(event.target)) setCenterMenuOpen(false); });
document.addEventListener?.('keydown', event => { if (event.key === 'Escape' && app.centerMenuOpen) { event.preventDefault(); setCenterMenuOpen(false, {focus: true}); } });
$('mount-refresh').addEventListener('click', checkMounts); $('files-refresh').addEventListener('click', () => browse(app.files.get(app.selected)?.path || '/workspace')); document.querySelectorAll('[data-root]').forEach(button => button.addEventListener('click', () => browse(button.dataset.root))); $('preview-close').addEventListener('click', () => closeFilePreview({focus: true})); $('preview-back').addEventListener('click', () => closeFilePreview({focus: true})); $('files-up').addEventListener('click', () => { const path = parentDirectory(app.files.get(app.selected)); if (path) void browse(path); }); $('file-search').addEventListener('input', () => { const record = app.files.get(app.selected); if (record) renderFiles(record); });
for (const id of ['exit-creator', 'exit-relay', 'exit-offline', 'exit-node']) $(id).addEventListener('change', showExit);
$('exit-url').addEventListener('input', () => { sealedExit = ''; showExit(); });
$('create-dialog').addEventListener('close', () => { exitLoad++; sealedExit = $('exit-url').value = ''; createVolumeState.controller?.abort(); createVolumeState.request++; });
$('create-open').addEventListener('click', () => openCreate());
$('vm-node').addEventListener('change', () => {
  showSizing('create', creationSizing());
  syncCreateDiskMode();
  if (nodeBDSEligible(nodeFor($('vm-node').value)) && !createVolumeState.loaded && !createVolumeState.loading) void loadCreateVolumes();
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
});
$('disk-mode-bds').addEventListener('change', () => { if ($('disk-mode-bds').checked) { createVolumeState.userPickedLocal = false; if (!createVolumeState.loaded && !createVolumeState.loading) void loadCreateVolumes(); } syncCreateDiskMode(); });
$('disk-mode-local').addEventListener('change', () => { if ($('disk-mode-local').checked) { createVolumeState.userPickedLocal = true; createVolumeState.bdsLostWarning = false; } syncCreateDiskMode(); });
$('bds-sub-auto').addEventListener('change', () => {
  if (createVolumeState.bdsLostWarning) { syncCreateDiskMode(); return; }
  if ($('bds-sub-auto').checked) createVolumeState.bdsSubMode = 'auto';
  syncCreateDiskMode();
});
$('bds-sub-existing').addEventListener('change', () => {
  if (createVolumeState.bdsLostWarning) { syncCreateDiskMode(); return; }
  if ($('bds-sub-existing').checked) {
    createVolumeState.bdsSubMode = 'existing';
    if (!createVolumeState.loaded && !createVolumeState.loading) void loadCreateVolumes();
  }
  syncCreateDiskMode();
});
$('create-volume-id').addEventListener('change', () => {
  const val = $('create-volume-id').value;
  if (volumeIDPattern.test(val)) {
    createVolumeState.selectedVolumeId = val;
    createVolumeState.volumeSelectionInvalid = false;
    renderCreateVolumeSelect();
  }
  $('create-submit').disabled = app.createSubmitting || !canSubmitCreate();
});
$('create-disk-gib').addEventListener('input', () => { syncCreateDiskPresets($('create-disk-gib').value); $('create-submit').disabled = app.createSubmitting || !canSubmitCreate(); });
for (const preset of [4, 8, 16, 32]) {
  $('create-disk-' + preset).addEventListener('click', () => { $('create-disk-gib').value = String(preset); syncCreateDiskPresets(preset); $('create-submit').disabled = app.createSubmitting || !canSubmitCreate(); });
}
$('create-close').addEventListener('click', () => $('create-dialog').close()); $('create-cancel').addEventListener('click', () => $('create-dialog').close()); $('create-dialog').addEventListener('cancel', event => { if (app.createSubmitting) event.preventDefault(); });
$('create-form').addEventListener('submit', async event => {
  event.preventDefault(); const button = $('create-submit'); if (button.disabled || !canSubmitCreate()) return; button.disabled = true; app.createSubmitting = true; $('create-close').disabled = true; $('create-cancel').disabled = true; text('create-submit', t('common.sending')); $('create-error').hidden = true;
  try { const name = $('vm-name').value.trim(); const nodeID = $('vm-node').value; const sizing = readSizing('create', creationSizing()); const egress = exitChoice();
    const mounts = readMountRows(), tier = mounts.length ? $('security-tier').value : '';
    const disk = createDiskChoice();
    if (!disk) throw problem('volumes.invalidSize');
    const diskPayload = disk.mode === 'bds-auto' ? {auto_bds_volume: true, disk_gib: disk.disk_gib} : disk.mode === 'bds-existing' ? {volume_id: disk.volume_id} : {};
    if (egress.mode === 'relay') {
      if (!sealedExit) {
        const epoch = exitLoad;
        $('exit-url').disabled = true;
        try {
          const profile = await api('/api/egress/profiles', {url: $('exit-url').value.trim()});
          if (epoch !== exitLoad || !canWrite()) return;
          sealedExit = profile.id;
        } finally { $('exit-url').disabled = false; }
      }
      $('exit-url').value = '';
      egress.profile_id = sealedExit;
    }
    const toolchains = $('create-toolchains').checked;
    const fingerprint = JSON.stringify([name, nodeID, sizing, egress, mounts, tier, diskPayload, toolchains]); if (app.createFingerprint && app.createFingerprint !== fingerprint) app.createRequest = crypto.randomUUID(); app.createFingerprint = fingerprint; const operation = await api('/api/sandboxes', {name, node_id: nodeID, egress, ...sizing, ...diskPayload, ...(toolchains ? {toolchains: true} : {}), ...(mounts.length ? {mounts, security_tier: tier} : {}), request_id: app.createRequest}); $('create-dialog').close(); $('vm-name').value = ''; changeView('sandboxes'); toast(t('toast.creating', {name})); await refresh(); if (operation.sandbox_id && app.data.sandboxes.some(s => s.id === operation.sandbox_id)) select(operation.sandbox_id); }
  catch (error) {
    if (error?.volumeId) {
      const uncertain = Boolean(error.uncertain || error.code === 'result_unknown' || !error.status || error.status >= 500);
      if (uncertain) {
        text('create-error', live`${errorText(error)} ${t('volumes.createdUncertainHint', {id: error.volumeId})}`);
      } else {
        text('create-error', live`${errorText(error)} ${t('volumes.createdHint', {id: error.volumeId})}`);
        void loadCreateVolumes();
      }
    } else {
      text('create-error', errorText(error));
    }
    $('create-error').hidden = false;
  }
  finally { app.createSubmitting = false; $('create-close').disabled = false; $('create-cancel').disabled = false; button.disabled = !canSubmitCreate(); text('create-submit', t('create.submit')); }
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
    if (blocker) throw problem(blocker);
    if (sandbox.revision !== requested.revision) throw problem('resize.changed');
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
    toast(t('toast.resizing', {name: sandbox.name}));
    await refresh();
  } catch (failure) {
    text('resize-error', errorText(failure)); error.hidden = false;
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
    $('workspace-kind').hidden = false;
    text('workspace-kind', ws.personal ? t('workspace.personal') : t('workspace.team'));
    $('workspace-kind').classList.toggle('is-team', !ws.personal);
    text('project-label', app.workspaceTransitioning || app.reconcilingSession ? t('workspace.switching') : live`${ws.slug || ws.project_id} · ${roleLabel(ws.role || app.user?.role)}`);
  } else if (supportsWorkspaces() && app.user?.project) {
    const fallbackName = app.user.project;
    text('workspace-avatar', fallbackName.trim().slice(0, 1).toUpperCase() || 'W');
    text('workspace-name', fallbackName);
    $('workspace-kind').hidden = true;
    $('workspace-kind').classList.remove('is-team');
    text('project-label', app.workspaceTransitioning || app.reconcilingSession ? t('workspace.switching') : t('workspace.notListed'));
  } else {
    text('workspace-avatar', 'W');
    text('workspace-name', t('workspace.title'));
    $('workspace-kind').hidden = true;
    $('workspace-kind').classList.remove('is-team');
    if (app.data) text('project-label', live`${app.data.project || 'default'} · ${app.authMode === 'sso' ? t('workspace.shared') : t('workspace.local')}`);
  }
  const list = $('workspace-list'), activeProject = ws?.project_id || '';
  $('workspace-menu-footer').hidden = !app.canCreateTeam;
  $('team-create-open').disabled = !app.canCreateTeam || !app.authorized || isProjectBlocked();
  // Unchanged entries stay, so the focus in the open menu survives the sync.
  const signature = JSON.stringify([app.workspaces, activeProject, app.workspaceTransitioning || app.reconcilingSession]);
  if (signature === app.workspaceSignature) return; app.workspaceSignature = signature;
  list.replaceChildren();
  const groups = [
    [t('workspace.personalGroup'), app.workspaces.filter(item => item.personal)],
    [t('workspace.teamGroup'), app.workspaces.filter(item => !item.personal)],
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
        el('span', 'workspace-option-sub', roleLabel(item.role))
      );
      option.append(avatar, body);
      if (selected) option.append(icon('check', 'workspace-check'));
      option.addEventListener('click', () => { void switchWorkspace(item.project_id); });
      list.append(option);
    }
  }
}
function applySession(session) {
  if (!session || typeof session !== 'object') return;
  if (typeof session.csrf === 'string' && session.csrf) app.csrf = session.csrf;
  if (Object.hasOwn(session, 'preview_enabled')) app.previewEnabled = Boolean(session.preview_enabled);
  if (Object.hasOwn(session, 'preview_base_domain')) app.previewBaseDomain = typeof session.preview_base_domain === 'string' ? session.preview_base_domain : '';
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
  forgetPeople();
  clearLatestInvite();
  membersState.request++; membersState.loading = false; membersState.loaded = false; membersState.unsupported = false; membersState.busy.clear(); membersState.items = []; membersState.error = ''; membersState.feedback = ''; membersState.confirmRemove = null;
  invitesState.request++; invitesState.loading = false; invitesState.loaded = false; invitesState.unsupported = false; invitesState.creating = false; invitesState.busy.clear(); invitesState.items = []; invitesState.error = '';
  app.memberSignature = null; $('member-rows').replaceChildren(); $('invite-rows').replaceChildren();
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
  resetMarket();
  resetVolumes();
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
  resetStorage();
  app.authEpoch++; app.refreshSeq++; app.limitsRequest++; app.fileRequest++; app.telemetryRequest++;
  app.loading = false; app.connected = false; app.lastUpdated = null;
  app.data = null; app.selected = null; app.fileSelection = null; app.fileSignature = null;
  cancelFileRequest(); app.files.clear(); app.fileBusy.clear(); app.mounts.clear(); app.busy.clear();
  app.cpQuotasGridSig = app.cpMeteringSig = app.membersQuotasGridSig = app.membersMeteringSig = app.invitesSignature = null;
  app.quotas = null; app.metering = null; app.quotasStatus = 'idle'; app.meteringStatus = 'idle'; app.quotasError = ''; app.meteringError = '';
  app.quotasStale = false; app.meteringStale = false; app.quotasUpdatedAt = null; app.meteringUpdatedAt = null;
  app.quotasUnsupported = false; app.meteringUnsupported = false;
  app.telemetryInFlight = {quotas: null, metering: null};
  const terminal = app.terminal; app.terminal = null;
  if (terminal) { terminal.closed = true; terminal.ready = false; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); closeTerminalSocket(terminal); terminal.observer?.disconnect(); terminal.term.dispose?.(); }
  hbxWorkbench.clearAll({sync: false}); setCenterMenuOpen(false); app.portsSignature = null; $('ports-list').replaceChildren(); $('ports-tab-count').hidden = true; text('ports-tab-count', ''); text('ports-note', ''); $('ports-custom-error').hidden = true; text('ports-custom-error', ''); $('ports-custom-input').value = '';
  nodePair.request++; clearTimeout(nodePair.timer); nodePair.timer = null; nodePair.session = null; nodePair.busy = nodePair.polling = false; nodePair.claimsSignature = ''; nodePair.selected = null; nodePair.probeAttempt = null; nodePair.probeError = ''; nodePair.missingSession = false;
  resizing.sandbox = null; resizing.request = null; resizing.fingerprint = null;
  for (const id of ['detail-dialog', 'computer-dialog', 'create-dialog', 'resize-dialog', 'limits-dialog', 'node-dialog']) if ($(id).open) $(id).close();
  for (const id of ['computer-status', 'computer-actions', 'computer-body', 'detail-status', 'detail-progress', 'detail-info', 'detail-technical', 'detail-operations', 'detail-lifecycle', 'file-list', 'file-breadcrumbs', 'mount-status', 'terminal-host', 'node-claims', 'node-install-progress']) $(id).replaceChildren();
  for (const id of ['preview-text', 'preview-name', 'preview-meta', 'detail-title', 'detail-node-label', 'computer-title', 'sandbox-reason', 'terminal-message', 'files-status', 'create-error', 'node-install-command', 'node-pair-error', 'node-pair-feedback', 'node-result-title', 'node-result-description', 'node-result-detail']) text(id, '');
  work.forget(); renderRail();
  for (const id of ['metric-nodes', 'metric-running', 'metric-cpu', 'metric-memory', 'metric-storage', 'metric-limit', 'metric-disk', 'metric-snapshots']) text(id, '—');
  $('totals').hidden = $('metric-disk-wrap').hidden = $('metric-snapshot-wrap').hidden = $('inventory-summary').hidden = true;
  $('sandbox-search').value = ''; $('sandbox-status').value = 'all'; $('filter-clear').hidden = true;
  text('result-count', t('workspace.loading'));
  showError('');
  $('connection').classList.add('stale'); text('connection', t('workspace.loading'));
  text('refresh-note', t('workspace.loading'));
  renderWorkspaceLoadingPlaceholders(t('workspace.loading'));
  closeFilePreview(); $('file-search').value = ''; $('terminal-host').hidden = true; $('terminal-empty').hidden = false; text('terminal-status', t('terminal.off')); $('vm-name').value = '';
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
    if (!latest?.csrf || !latest?.user) throw problem('error.sessionInvalid');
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
      toast(t('workspace.now', {name: ws?.name || latest.user.project}));
    }
    return ok;
  } catch (error) {
    app.reconcilingSession = false;
    app.workspaceTransitioning = false;
    app.workspaceSwitching = false;
    app.connected = false;
    const msg = errorText(error);
    app.identityPendingSync = true;
    app.identityPendingOldProject = app.identityPendingOldProject || prevProject;
    if (!app.identityPendingPriorWorkspaces.length) app.identityPendingPriorWorkspaces = [...app.workspaces];
    app.identityPendingSyncError = t('workspace.paused', {error: msg});
    clearLatestInvite();
    showError(app.identityPendingSyncError);
    renderWorkspaceErrorPlaceholders(t('workspace.syncFailed', {error: msg}));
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
    if (!synced?.csrf || !synced?.user) throw problem('error.sessionInvalid');
    if (synced.user.project !== previousProject) {
      endWorkspaceTransition(tx?.token);
      const ok = await activateWorkspaceSession(synced, {allowReconcile: false});
      if (ok) {
        const active = currentWorkspace();
        toast(t('workspace.now', {name: active?.name || synced.user.project}));
      }
      return {calibrated: true, switched: ok};
    }
    clearIdentityPendingSync();
    applySession(synced);
    endWorkspaceTransition(tx?.token);
    if (app.connected) { if (app.data) renderMetrics(); syncConnectionControls(); recoverInterruptedMembersView(tx); }
    const uncertainMsg = t('workspace.uncertain', {error: errorText(error)});
    onStayedSame?.(uncertainMsg);
    showError(uncertainMsg); toast(uncertainMsg);
    return {calibrated: true, switched: false};
  } catch {
    if (tx && tx.token !== app.workspaceTransitionSeq) return {calibrated: false, switched: false};
    endWorkspaceTransition(tx?.token);
    app.connected = false;
    const unknownMsg = t('workspace.unverified', {error: errorText(error)});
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
    if (!next?.csrf || !next?.user) throw problem('error.sessionInvalid');
    endWorkspaceTransition(tx.token);
    const ok = await activateWorkspaceSession(next, {allowReconcile, reconcileBudget});
    if (ok) {
      const active = currentWorkspace();
      toast(t('workspace.now', {name: active?.name || next.user.project}));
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
    const message = errorText(error); showError(message); toast(message);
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
  text('team-submit', app.teamSubmitting ? t('newTeam.creating') : t('team.submit'));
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
  if (error?.status === 409 || error?.code === 'slug_conflict') return t('newTeam.slugTaken', {slug});
  if (error?.status === 429 || error?.code === 'quota_exceeded') return t('newTeam.limit');
  if (error?.status === 403) return t('newTeam.forbidden');
  return errorText(error, 'newTeam.failed');
}
async function submitTeamCreate(event) {
  event?.preventDefault();
  if (!app.authorized || app.authMode !== 'sso' || !app.canCreateTeam || app.teamSubmitting || isProjectBlocked()) return false;
  const name = $('team-name').value.trim();
  const slug = $('team-slug').value.trim().toLowerCase();
  if (!name) { text('team-error', t('newTeam.nameMissing')); $('team-error').hidden = false; return false; }
  if ([...name].length > 80) { text('team-error', t('newTeam.nameTooLong')); $('team-error').hidden = false; return false; }
  if (!validWorkspaceSlug(slug)) { text('team-error', t('newTeam.slugInvalid')); $('team-error').hidden = false; return false; }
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
      showError(t('newTeam.noSession'));
      return false;
    }
    if (ok) toast(t('newTeam.created', {name: result?.workspace?.name || name}));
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

// Names come from the member list, which every member may read (the team view shows it). It is read when a
// sandbox belongs to somebody whose name is not known yet: once for each such person, and after a failure
// not before a minute has passed. Without a name the subject stays.
const people = {project: '', items: [], asked: new Set(), notBefore: 0, loading: false};
function forgetPeople() { Object.assign(people, {project: '', items: [], asked: new Set(), notBefore: 0, loading: false}); }
function personName(subject) {
  const same = item => item?.subject === subject, member = same(app.user) ? app.user : membersState.items.find(same) || people.items.find(same);
  return member ? formatMemberPrimary(member) : subject;
}
async function loadPeople(options) {
  const project = app.user?.project || '';
  if (!app.authorized || !supportsWorkspaces() || isProjectBlocked() || !project || app.view === 'members') return;
  if (people.project !== project) { forgetPeople(); people.project = project; }
  const known = new Set([app.user.subject, ...people.asked, ...membersState.items.map(item => item.subject)]);
  const missing = [...new Set((app.data?.sandboxes || []).map(box => box.owner))].filter(owner => owner && !known.has(owner));
  if (!missing.length || people.loading || Date.now() < people.notBefore) return;
  people.loading = true; const epoch = app.authEpoch, asked = people.asked, current = () => epoch === app.authEpoch && people.asked === asked && app.user?.project === project && !isProjectBlocked();
  try {
    const data = await api('/api/workspaces/members', undefined, options), list = Array.isArray(data) ? data : data?.members;
    if (!current()) return;
    if (!Array.isArray(list) || list.some(item => !item || typeof item.subject !== 'string' || mismatchProject(project, item.project_id))) throw problem('error.invalidAnswer');
    for (const owner of missing) asked.add(owner);
    people.items = list; if (app.data) { renderMetrics(); renderSandboxes(); renderDetail(); renderNodes(); }
  } catch { if (current()) people.notBefore = Date.now() + 60000; }
  finally { if (people.asked === asked) people.loading = false; }
}
function formatMemberPrimary(member) {
  if (!member) return t('team.unknownMember');
  const handle = typeof member.preferred_username === 'string' ? member.preferred_username.trim() : '';
  if (handle) return handle.startsWith('@') ? handle : `@${handle}`;
  const name = typeof member.name === 'string' ? member.name.trim() : '';
  if (name) return name;
  const email = typeof member.email === 'string' ? member.email.trim() : '';
  if (email) return email;
  return member.subject || t('team.unknownMember');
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
  text('members-subtitle', app.identityPendingSync ? t('team.syncing') : owner ? t('team.members.owner') : t('team.members.viewer'));
  text('members-count', membersState.loaded ? t('team.count', {n: membersState.items.length}) : '');
  const memberErr = app.identityPendingSync ? (app.identityPendingSyncError || membersState.error) : membersState.error;
  text('members-error', memberErr); $('members-error').hidden = !memberErr;
  text('members-feedback', membersState.feedback); $('members-feedback').hidden = !membersState.feedback;
  $('members-refresh').disabled = membersState.loading || !app.authorized || !app.connected || isProjectBlocked();
  const rows = $('member-rows');
  // Drawn only when something changed: an open role menu must survive the three-second sync.
  const signature = JSON.stringify([owner, membersState.unsupported, membersState.loaded, Boolean(membersState.error), membersState.items, [...membersState.busy], membersState.confirmRemove, app.connected, isProjectBlocked(), app.user?.subject]);
  if (app.memberSignature === signature) return; app.memberSignature = signature;
  work.keepFocus(rows, () => {
  rows.replaceChildren();
  if (!membersState.loaded) {
    const tr = el('tr'); const td = el('td', 'empty', membersState.error ? t('team.loadFailed') : t('common.loading')); td.colSpan = 4; tr.append(td); rows.append(tr); return;
  }
  if (!membersState.items.length) {
    const tr = el('tr'); const td = el('td', 'empty', t('team.empty')); td.colSpan = 4; tr.append(td); rows.append(tr); return;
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
    if (isSelf) primaryRow.append(el('span', 'tag', t('team.you')));
    idBox.append(primaryRow);
    if (secondary) { const sub = el('span', 'member-subject', secondary); sub.title = member.subject || ''; idBox.append(sub); }
    idCell.append(idBox);
    const roleCell = el('td');
    const addedCell = el('td', 'resource-text', time(member.added_at));
    const actionCell = el('td');
    if (owner && !membersState.unsupported) {
      const controls = el('div', 'member-controls');
      const select = el('select', 'member-role-select'); select.dataset.key = 'role:' + member.subject;
      attr(select, 'aria-label', t('team.changeRole', {name: primary}));
      for (const [value, label] of Object.entries(roleLabels)) {
        const option = el('option', '', label); option.value = value; select.append(option);
      }
      select.value = member.role;
      select.disabled = busy || !app.connected || isLastSelfOwner || isProjectBlocked();
      if (isLastSelfOwner) attr(select, 'title', t('team.lastOwner'));
      select.addEventListener('change', () => { void updateMemberRole(member.subject, select.value); });
      roleCell.append(select);
      if (membersState.confirmRemove === member.subject) {
        const group = el('span', 'member-confirm-group');
        const confirmBtn = el('button', 'button primary', busy ? t('team.removing') : t('team.confirmRemove'));
        confirmBtn.type = 'button'; confirmBtn.dataset.key = 'confirm:' + member.subject; confirmBtn.disabled = busy || !app.connected || isLastSelfOwner || isProjectBlocked();
        attr(confirmBtn, 'aria-label', t('team.confirmRemoveNamed', {name: primary}));
        confirmBtn.addEventListener('click', () => { void removeMember(member.subject); });
        const cancelBtn = el('button', 'button', t('common.cancel'));
        // The focus moves here, so a held or doubled Enter never confirms.
        cancelBtn.type = 'button'; cancelBtn.dataset.key = 'remove:' + member.subject; cancelBtn.disabled = busy;
        cancelBtn.addEventListener('click', () => { membersState.confirmRemove = null; renderMembers(); });
        group.append(confirmBtn, cancelBtn);
        controls.append(group);
      } else {
        const removeBtn = el('button', 'text-button', t('team.remove'));
        removeBtn.type = 'button'; removeBtn.dataset.key = 'remove:' + member.subject;
        attr(removeBtn, 'aria-label', t('team.removeNamed', {name: primary}));
        removeBtn.disabled = busy || !app.connected || isLastSelfOwner || isProjectBlocked();
        if (isLastSelfOwner) attr(removeBtn, 'title', t('team.lastOwner'));
        removeBtn.addEventListener('click', () => { membersState.confirmRemove = member.subject; renderMembers(); });
        controls.append(removeBtn);
      }
      actionCell.append(controls);
    } else {
      roleCell.append(el('span', '', roleLabel(member.role)));
    }
    tr.append(idCell, roleCell, addedCell, actionCell);
    rows.append(tr);
  }
  });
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
  text('invites-count', invitesState.loaded ? t('invite.count', {n: invitesState.items.length}) : '');
  text('invites-error', invitesState.error); $('invites-error').hidden = !invitesState.error;
  const blocked = invitesState.creating || invitesState.unsupported || !app.authorized || !app.connected || isProjectBlocked();
  $('invite-create-submit').disabled = blocked;
  text('invite-create-submit', invitesState.creating ? t('invite.creating') : t('invite.create'));
  $('invite-role').disabled = $('invite-ttl').disabled = $('invite-max-uses').disabled = blocked;
  const latest = invitesState.latest;
  $('invite-created-box').hidden = !latest;
  if (latest) {
    text('invite-created-url', latest.url);
    text('invite-created-meta', live`${roleLabel(latest.role)} · ${t('invite.maxUses', {n: latest.max_uses ?? '—'})}${latest.expires_at ? live` · ${t('invite.validUntil', {time: time(latest.expires_at)})}` : ''}`);
  } else {
    text('invite-created-url', '');
    text('invite-created-meta', '');
  }
  const invitesSig = JSON.stringify([invitesState.unsupported, invitesState.loaded, Boolean(invitesState.error), invitesState.items, [...invitesState.busy], app.connected, isProjectBlocked(), invitesState.items.map(inv => String(formatCreatorDisplay(inv.created_by)))]);
  if (app.invitesSignature !== invitesSig) {
    app.invitesSignature = invitesSig;
    work.keepFocus($('invite-rows'), () => drawInvites($('invite-rows')));
  }
}
function drawInvites(rows) {
  rows.replaceChildren();
  function emptyInviteRow(message) {
    const tr = el('tr');
    const td = el('td', 'empty', message);
    td.colSpan = 5;
    tr.append(td);
    rows.append(tr);
  }
  if (invitesState.unsupported) return emptyInviteRow(t('invite.unsupported'));
  if (!invitesState.loaded) return emptyInviteRow(invitesState.error ? t('invite.loadFailed') : t('common.loading'));
  if (!invitesState.items.length) return emptyInviteRow(t('invite.empty'));
  for (const inv of invitesState.items) {
    const tr = el('tr');
    const busy = invitesState.busy.has(inv.invite_id);
    const roleCell = el('td');
    roleCell.append(el('span', '', roleLabel(inv.role)), el('span', 'row-sub mono', short(inv.invite_id)));
    const usesCell = el('td', 'resource-text', `${inv.uses ?? 0} / ${inv.max_uses ?? '—'}`);
    const expCell = el('td', 'resource-text', time(inv.expires_at));
    const creatorCell = el('td', 'muted', formatCreatorDisplay(inv.created_by));
    const actionCell = el('td');
    const revokeBtn = el('button', 'text-button', busy ? t('invite.revoking') : t('invite.revoke'));
    revokeBtn.type = 'button'; revokeBtn.dataset.key = 'revoke:' + inv.invite_id;
    attr(revokeBtn, 'aria-label', t('invite.revokeNamed', {id: inv.invite_id}));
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
    if (!next?.csrf || !next?.user) throw problem('error.sessionInvalid');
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
          ? t('workspace.leftNow', {name: ws?.name || next.user.project})
          : t('workspace.accessChanged', {name: ws?.name || next.user.project}));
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
            ? t('workspace.leftNow', {name: fallback.name || fallback.project_id})
            : t('workspace.accessChanged', {name: fallback.name || fallback.project_id}));
        }
        return switched;
      }
      resetWorkspaceScopedState();
      applySession(next);
      showError(t('workspace.leftNone'));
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
        showError(t('workspace.leaving', {name: fallback.name || fallback.project_id}));
        const switched = await switchWorkspace(fallback.project_id, {bypassIdentityLock: true, reconcileBudget: budget});
        if (!switched) {
          app.identityPendingSync = true;
          app.identityPendingSyncError = errorText(error);
          showError(app.identityPendingSyncError);
          disableActions();
          renderAdminControls(); renderMembers(); renderInvites();
        }
        return switched;
      }
      app.identityPendingSync = true;
      app.identityPendingSyncError = t('workspace.paused', {error: errorText(error)});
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
    if (!list) throw problem('error.invalidAnswer');
    if (list.some(item => mismatchProject(targetProject, item?.project_id))) {
      membersState.loading = false;
      if (consumeReconcileBudget(budget)) {
        void reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget: budget});
      } else {
        membersState.error = t('workspace.wrongData');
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
          ? t('team.notListed')
          : t('team.roleMismatch', {listed: roleLabel(selfMember.role), session: roleLabel(app.user.role)});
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
      membersState.error = t('team.unsupported');
    } else {
      membersState.error = errorText(error);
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
    if (!list) throw problem('error.invalidAnswer');
    if (list.some(item => mismatchProject(targetProject, item?.project_id))) {
      invitesState.loading = false;
      if (consumeReconcileBudget(budget)) {
        void reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget: budget});
      } else {
        invitesState.error = t('workspace.wrongData');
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
      invitesState.error = errorText(error);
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
    membersState.error = t('team.lastOwner'); renderMembers(); return;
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
    membersState.feedback = t('team.roleChanged', {name: display, role: roleLabel(role)});
    toast(membersState.feedback, {undo: work.undoRole(subject, existing?.role, role)});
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
      membersState.error = errorText(error);
      const definiteBusinessReject = isSelf && !prevPendingSync && driftSeq === app.bindingDriftSeq && !error.workspaceChanged && !isUncertainWriteError(error) && !app.reconcilingSession && app.selfMutationInFlight === 0;
      if (definiteBusinessReject) {
        clearIdentityPendingSync();
        if (app.connected) syncConnectionControls();
      } else if (isSelf) {
        app.identitySyncRequiredVersion++;
        app.identityPendingSync = true;
        app.identityPendingSyncError = t('workspace.paused', {error: errorText(error)});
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
    membersState.error = t('team.lastOwner'); membersState.confirmRemove = null; renderMembers(); return;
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
    membersState.feedback = t('team.removed', {name: display});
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
      membersState.error = errorText(error);
      const definiteBusinessReject = isSelf && !prevPendingSync && driftSeq === app.bindingDriftSeq && !error.workspaceChanged && !isUncertainWriteError(error) && !app.reconcilingSession && app.selfMutationInFlight === 0;
      if (definiteBusinessReject) {
        clearIdentityPendingSync();
        if (app.connected) syncConnectionControls();
      } else if (isSelf) {
        app.identitySyncRequiredVersion++;
        app.identityPendingSync = true;
        app.identityPendingSyncError = t('workspace.paused', {error: errorText(error)});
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
    invitesState.error = t('invite.invalidChoice'); renderInvites(); return;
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
    if (!url) throw problem('invite.noLink');
    invitesState.latest = {invite_id: result.invite_id || '', url, role: result.role || role, max_uses: result.max_uses ?? maxUses, expires_at: result.expires_at || ''};
    if (result.invite_id) {
      const record = {invite_id: result.invite_id, project_id: result.project_id || targetProject, role: result.role || role, max_uses: result.max_uses ?? maxUses, uses: result.uses ?? 0, created_by: result.created_by || app.user?.subject || '', created_at: result.created_at || new Date().toISOString(), expires_at: result.expires_at || ''};
      invitesState.items = [record, ...invitesState.items.filter(item => item.invite_id !== record.invite_id)];
      invitesState.loaded = true;
    }
    void loadInvitesList();
  } catch (error) {
    if (epoch === app.authEpoch && createVersion === invitesState.createVersion) invitesState.error = errorText(error);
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
    toast(t('invite.revoked'));
    void loadInvitesList();
  } catch (error) {
    if (epoch === app.authEpoch) invitesState.error = errorText(error);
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
  text('invite-accept-confirm', pendingInvite.submitting ? t('join.joining') : t('invite.accept'));
  $('invite-accept-dismiss').disabled = pendingInvite.submitting;
  $('invite-accept-close').disabled = pendingInvite.submitting;
  text('invite-accept-dismiss', pendingInvite.terminalError ? t('common.close') : t('invite.later'));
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
    return {message: t('join.gone'), terminal: true};
  }
  if (error?.status === 409 || ['exhausted', 'invite_exhausted', 'max_uses_reached'].includes(code)) {
    return {message: t('join.usedUp'), terminal: true};
  }
  if (error?.status === 400) return {message: t('join.malformed'), terminal: true};
  if (error?.status === 403) return {message: t('join.forbidden'), terminal: false};
  return {message: errorText(error, 'join.failed'), terminal: false};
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
      showError(t('join.noSession'));
      return false;
    }
    if (ok) {
      const wsName = result?.accepted?.name || currentWorkspace()?.name || result?.accepted?.project_id || t('workspace.title');
      toast(result?.accepted?.already_member ? t('join.alreadyMember', {name: wsName}) : t('join.joined', {name: wsName}));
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
function extractQuotaRows(section, floor = null) {
  if (!section || typeof section !== 'object') return [];
  const usage = section.usage || {};
  const reconciled = reconcileProjectQuotaUsage(usage, floor);
  const {boxes, vcpu, memory, disk} = reconciled;
  const specs = [
    {label: t('quota.sandboxes'), active: boxes.active, reserved: boxes.reserved, max: effectiveQuotaLimit(section, 'max_active_sandboxes'), format: v => t('quota.machines', {n: Number(formatNumber(v, 0))})},
    {label: 'vCPU', active: vcpu.active, reserved: vcpu.reserved, max: effectiveQuotaLimit(section, 'max_active_vcpu'), format: v => `${formatNumber(v, 1)} vCPU`},
    {label: t('detail.memory'), active: memory.active, reserved: memory.reserved, max: effectiveQuotaLimit(section, 'max_active_memory_mib'), format: v => `${formatGiB(v)} GiB`},
    {label: t('quota.disk'), active: disk.active, reserved: 0, max: effectiveQuotaLimit(section, 'max_disk_gib'), format: v => `${formatNumber(v, 1)} GiB`},
    {label: t('quota.snapshots'), active: usage.snapshots, reserved: 0, max: effectiveQuotaLimit(section, 'max_snapshots'), format: v => t('quota.items', {n: Number(formatNumber(v, 0))})},
    {label: t('quota.snapshotSize'), active: usage.snapshot_mib, reserved: 0, max: effectiveQuotaLimit(section, 'max_snapshot_mib'), format: v => v >= 1024 ? `${formatGiB(v)} GiB` : `${formatNumber(v, 0)} MiB`},
  ];
  return specs
    .filter(item => Number.isFinite(item.active) || Number.isFinite(item.reserved) && item.reserved > 0 || Number.isFinite(item.max))
    .map(item => {
      const active = Number.isFinite(item.active) && item.active >= 0 ? item.active : 0;
      const reserved = Number.isFinite(item.reserved) && item.reserved > 0 ? item.reserved : 0;
      const occupied = active + reserved;
      const hasMax = Number.isFinite(item.max) && item.max > 0;
      const maxLabel = hasMax ? item.format(item.max) : t('common.unlimited');
      const detail = reserved > 0 ? t('quota.split', {active: item.format(active), reserved: item.format(reserved)}) : '';
      return {label: item.label, active, reserved, used: occupied, max: hasMax ? item.max : null, text: live`${item.format(occupied)} / ${maxLabel}`, detail};
    });
}
function renderQuotaMeterGrid(container, rows, status = 'loaded', errorMessage = '', {stale = false, updatedAt = null} = {}) {
  container.replaceChildren();
  if (status === 'error') {
    container.append(el('p', 'field-error', t('quota.failed', {error: errorMessage || t('error.unknown')})));
    return;
  }
  if (status === 'unsupported') {
    container.append(el('p', 'metering-empty', t('quota.unsupported')));
    return;
  }
  if (status === 'loading' || status === 'idle') {
    container.append(el('p', 'metering-empty', t('common.loading')));
    return;
  }
  if (!rows.length) { container.append(el('p', 'metering-empty', t('quota.empty'))); return; }
  for (const row of rows) {
    const item = el('div', 'quota-meter-item');
    const head = el('div', 'quota-meter-head');
    head.append(el('span', '', row.label), el('strong', '', row.text));
    item.append(head);
    if (row.max !== null) {
      const meter = el('meter', 'quota-meter');
      meter.min = 0; meter.max = row.max; meter.low = row.max * 0.7; meter.high = row.max * 0.9; meter.optimum = 0;
      meter.value = Math.min(row.max, row.used);
      attr(meter, 'aria-label', live`${row.label} ${row.text}`);
      item.append(meter);
    }
    if (row.detail) item.append(el('span', 'quota-meter-sub', row.detail));
    container.append(item);
  }
  if (stale) {
    const staleNote = el('p', 'metering-note', updatedAt ? t('usage.stale', {time: time(updatedAt), error: errorMessage || t('error.unknown')}) : t('usage.staleUndated', {error: errorMessage || t('error.unknown')}));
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
  if (s === 'user') return t('usage.scope.user');
  if (s === 'project') return t('usage.scope.project');
  if (s === 'org') return t('usage.scope.org');
  if (s === 'sandbox') return t('usage.scope.sandbox');
  return t('usage.scope.other');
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
    {label: t('usage.cpu'), value: `${formatSignedNumber(cpuHours, 2)} vCPU·h`},
    {label: t('usage.memory'), value: `${formatSignedNumber(memGibHours, 2)} GiB·h`},
    {label: t('usage.relay'), value: signedBytes(relayBytes)},
  ];
  if (hasStorageField) stats.push({label: t('usage.storage'), value: `${formatSignedNumber(storageGibHours, 2)} GiB·h`});
  if (hasGpuField && gpuHours !== 0) stats.push({label: t('usage.gpu'), value: `${formatSignedNumber(gpuHours, 2)} GPU·h`});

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
    const fromLabel = isValidMeteringTimestamp(metering.from) ? time(metering.from) : t('usage.fromStart');
    const toLabel = isValidMeteringTimestamp(metering.to) ? time(metering.to) : t('usage.toNow');
    period = live`${fromLabel} – ${toLabel}`;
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
    container.append(el('p', 'field-error', t('usage.failed', {error: errorMessage || t('error.unknown')})));
    return;
  }
  if (status === 'unsupported') {
    container.append(el('p', 'metering-empty', t('usage.unsupported')));
    return;
  }
  if (status === 'loading' || status === 'idle' || !summary) {
    container.append(el('p', 'metering-empty', t('common.loading')));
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
    const staleNote = el('p', 'metering-note', updatedAt ? t('usage.stale', {time: time(updatedAt), error: errorMessage || t('error.unknown')}) : t('usage.staleUndated', {error: errorMessage || t('error.unknown')}));
    container.append(staleNote);
  }
  if (summary.negativeBalance) {
    container.append(el('p', 'metering-note', t('usage.corrections')));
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
    container.append(el('p', 'metering-empty', t('usage.empty')));
  }
}
function renderUserQuotaSummary(container, userSection) {
  const rows = extractQuotaRows(userSection);
  container.hidden = !rows.length;
  container.replaceChildren();
  if (!rows.length) return;
  container.append(el('strong', '', t('quota.yours')), el('span', '', joined(' · ', rows.slice(0, 4).map(r => live`${r.label} ${r.text}`))));
}
function renderControlPlaneQuotas() {
  const hasAny = app.quotasStatus === 'loaded' || app.meteringStatus === 'loaded' || app.quotasStatus === 'error' || app.meteringStatus === 'error';
  $('limits-control-plane').hidden = !hasAny;
  $('limits-bridge-heading').hidden = !hasAny;
  if (!hasAny) { app.cpQuotasGridSig = app.cpMeteringSig = null; return; }
  const floor = observedProjectQuotaFloor();
  const quotasSig = JSON.stringify([app.quotas, app.quotasStatus, String(app.quotasError), app.quotasStale, app.quotasStale ? (app.quotasUpdatedAt?.getTime?.() || 0) : 0, floor]);
  if (app.cpQuotasGridSig !== quotasSig) {
    app.cpQuotasGridSig = quotasSig;
    const rows = extractQuotaRows(app.quotas?.project, floor);
    renderQuotaMeterGrid($('limits-cp-grid'), rows, app.quotasStatus, app.quotasError, {stale: app.quotasStale, updatedAt: app.quotasUpdatedAt});
    renderUserQuotaSummary($('limits-cp-user'), app.quotas?.user);
  }
  const meteringSig = JSON.stringify([app.metering, app.meteringStatus, String(app.meteringError), app.meteringStale, app.meteringStale ? (app.meteringUpdatedAt?.getTime?.() || 0) : 0]);
  if (app.cpMeteringSig !== meteringSig) {
    app.cpMeteringSig = meteringSig;
    const meteringBox = $('limits-cp-metering');
    const showMetering = app.meteringStatus === 'loaded' || app.meteringStatus === 'error';
    meteringBox.hidden = !showMetering;
    if (showMetering) {
      const summary = app.meteringStatus === 'loaded' ? extractMeteringSummary(app.metering) : null;
      const scopeText = summary?.scopeLabel ? live` · ${summary.scopeLabel}` : '';
      const periodText = summary?.period ? live` · ${summary.period}` : '';
      meteringBox.replaceChildren(el('h4', '', live`${t('usage.title')}${scopeText}${periodText}`));
      const body = el('div', 'metering-summary-body');
      renderMeteringInto(body, summary, app.meteringStatus, app.meteringError, {stale: app.meteringStale, updatedAt: app.meteringUpdatedAt});
      meteringBox.append(body);
    }
  }
}
function renderMembersTelemetry() {
  const show = supportsWorkspaces() && (app.quotasStatus === 'loaded' || app.meteringStatus === 'loaded' || app.quotasStatus === 'error' || app.meteringStatus === 'error');
  $('members-telemetry-section').hidden = !show;
  if (!show) { app.membersQuotasGridSig = app.membersMeteringSig = null; return; }
  const floor = observedProjectQuotaFloor();
  const quotasSig = JSON.stringify([app.quotas, app.quotasStatus, String(app.quotasError), app.quotasStale, app.quotasStale ? (app.quotasUpdatedAt?.getTime?.() || 0) : 0, floor]);
  if (app.membersQuotasGridSig !== quotasSig) {
    app.membersQuotasGridSig = quotasSig;
    const rows = extractQuotaRows(app.quotas?.project, floor);
    renderQuotaMeterGrid($('members-quotas-body'), rows, app.quotasStatus, app.quotasError, {stale: app.quotasStale, updatedAt: app.quotasUpdatedAt});
    renderUserQuotaSummary($('members-user-quotas'), app.quotas?.user);
  }
  const meteringSig = JSON.stringify([app.metering, app.meteringStatus, String(app.meteringError), app.meteringStale, app.meteringStale ? (app.meteringUpdatedAt?.getTime?.() || 0) : 0]);
  if (app.membersMeteringSig !== meteringSig) {
    app.membersMeteringSig = meteringSig;
    const summary = app.meteringStatus === 'loaded' ? extractMeteringSummary(app.metering) : null;
    text('members-metering-scope', summary?.scopeLabel || (app.meteringStatus === 'error' ? t('usage.notLoaded') : ''));
    text('telemetry-period', summary?.period ? live`${summary.period}` : '');
    renderMeteringInto($('members-metering-body'), summary, app.meteringStatus, app.meteringError, {stale: app.meteringStale, updatedAt: app.meteringUpdatedAt});
  }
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
            if (app.quotas) { app.quotasStale = true; app.quotasError = t('error.invalidAnswer'); }
            else { app.quotas = null; app.quotasStatus = 'error'; app.quotasError = t('error.invalidAnswer'); }
            return;
          }
          if (mismatchProject(targetProject, data.project?.project_id) || mismatchProject(targetProject, data.user?.project_id)) {
            if (consumeReconcileBudget(budget)) {
              void reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget: budget});
            } else if (app.quotas) {
              app.quotasStale = true; app.quotasError = t('workspace.wrongData');
            } else {
              app.quotas = null; app.quotasStatus = 'error'; app.quotasError = t('workspace.wrongData');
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
            app.quotasStatus = 'loaded'; app.quotasStale = true; app.quotasError = errorText(error);
          } else {
            app.quotasStatus = 'error'; app.quotasStale = false; app.quotasError = errorText(error);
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
            if (app.metering) { app.meteringStale = true; app.meteringError = t('error.invalidAnswer'); }
            else { app.metering = null; app.meteringStatus = 'error'; app.meteringError = t('error.invalidAnswer'); }
            return;
          }
          if (lower(data.scope) === 'project' && mismatchProject(targetProject, data.scope_id)) {
            if (consumeReconcileBudget(budget)) {
              void reconcileSessionFromServer(t('workspace.changedElsewhere'), {reconcileBudget: budget});
            } else if (app.metering) {
              app.meteringStale = true; app.meteringError = t('workspace.wrongData');
            } else {
              app.metering = null; app.meteringStatus = 'error'; app.meteringError = t('workspace.wrongData');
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
            app.meteringStatus = 'loaded'; app.meteringStale = true; app.meteringError = errorText(error);
          } else {
            app.meteringStatus = 'error'; app.meteringStale = false; app.meteringError = errorText(error);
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
$('invite-created-copy').addEventListener('click', () => copyText(invitesState.latest?.url, t('invite.link')));
$('invite-created-dismiss').addEventListener('click', () => { clearLatestInvite(); renderInvites(); });
$('invite-accept-confirm').addEventListener('click', () => { void acceptInvite(); });
$('invite-accept-dismiss').addEventListener('click', dismissInviteAccept);
$('invite-accept-close').addEventListener('click', dismissInviteAccept);
$('invite-accept-dialog').addEventListener('cancel', event => { if (pendingInvite.submitting) event.preventDefault(); else dismissInviteAccept(); });
document.addEventListener?.('click', event => { if (app.workspaceMenuOpen && !$('workspace-switcher').contains(event.target)) setWorkspaceMenuOpen(false); });
document.addEventListener?.('keydown', event => { if (event.key === 'Escape' && app.workspaceMenuOpen) { event.preventDefault(); setWorkspaceMenuOpen(false, {focus: true}); } });

window.addEventListener('pagehide', () => { clearLatestInvite(); hbxWorkbench.clearAll({sync: false}); void stopTerminal(); });
function clearPrivateState() {
  work.forget();
  if (app.user) rememberNodePair('');
  clearLatestInvite();
  clearInviteAcceptPreview();
  closeShares(); setWorkspaceMenuOpen(false); setCenterMenuOpen(false);
  hbxWorkbench.clearAll({sync: false});
  resetStorage();
  app.authEpoch++; app.refreshSeq++; app.limitsRequest++; app.telemetryRequest++; app.loading = false; app.authorized = false; app.connected = false; app.csrf = ''; app.user = null; app.previewEnabled = false; app.previewBaseDomain = ''; app.portsSignature = null;
  $('ports-list').replaceChildren(); $('ports-tab-count').hidden = true; text('ports-tab-count', ''); text('ports-note', ''); $('ports-custom-error').hidden = true; text('ports-custom-error', ''); $('ports-custom-input').value = '';
  app.workspaces = []; app.hasWorkspacesFeature = false; app.canCreateTeam = false; app.workspaceSwitching = false; app.workspaceTransitioning = false; app.workspaceTransitionSeq++; app.reconcilingSession = false; app.syncingIdentity = false; app.selfMutationInFlight = 0; app.identitySyncRequiredVersion++; clearIdentityPendingSync(); app.teamSubmitting = false;
  app.quotas = null; app.metering = null; app.quotasStatus = 'idle'; app.meteringStatus = 'idle'; app.quotasError = ''; app.meteringError = ''; app.quotasStale = false; app.meteringStale = false; app.quotasUpdatedAt = null; app.meteringUpdatedAt = null;
  app.telemetryEnabled = false; app.quotasUnsupported = false; app.meteringUnsupported = false; app.telemetryInFlight = {quotas: null, metering: null};
  app.data = null; app.selected = null; app.fileSelection = null; app.fileSignature = null; app.fileRequest++; cancelFileRequest(); app.files.clear(); app.fileBusy.clear(); app.mounts.clear(); app.busy.clear();
  app.cpQuotasGridSig = app.cpMeteringSig = app.membersQuotasGridSig = app.membersMeteringSig = app.invitesSignature = null;
  const terminal = app.terminal; app.terminal = null;
  if (terminal) { terminal.closed = true; terminal.ready = false; terminal.abort.abort(); clearTimeout(terminal.pollTimer); clearTimeout(terminal.resizeTimer); closeTerminalSocket(terminal); terminal.observer?.disconnect(); terminal.term.dispose?.(); }
  hbxWorkbench.clearAll({sync: false}); setCenterMenuOpen(false); app.portsSignature = null; $('ports-list').replaceChildren(); $('ports-tab-count').hidden = true; text('ports-tab-count', ''); text('ports-note', ''); $('ports-custom-error').hidden = true; text('ports-custom-error', ''); $('ports-custom-input').value = '';
  nodePair.request++; clearTimeout(nodePair.timer); nodePair.timer = null; nodePair.session = null; nodePair.busy = nodePair.polling = false; nodePair.claimsSignature = ''; nodePair.selected = null; nodePair.probeAttempt = null; nodePair.probeError = ''; nodePair.missingSession = false; nodePair.platform = 'darwin/arm64'; nodePair.supportedTargets = ['darwin/arm64']; nodePair.bootstrapUnavailable = false; nodePair.sessionUnavailable = false;
  resizing.sandbox = null; resizing.request = null;
  for (const id of ['detail-dialog', 'computer-dialog', 'create-dialog', 'resize-dialog', 'limits-dialog', 'node-dialog', 'team-dialog', 'invite-accept-dialog']) if ($(id).open) $(id).close();
  for (const id of ['sandbox-rows', 'node-cards', 'computer-status', 'computer-actions', 'computer-body', 'operation-rows', 'detail-status', 'detail-progress', 'detail-info', 'detail-technical', 'detail-operations', 'detail-lifecycle', 'file-list', 'file-breadcrumbs', 'mount-status', 'terminal-host', 'node-claims', 'node-install-progress']) $(id).replaceChildren();
  for (const id of ['preview-text', 'preview-name', 'preview-meta', 'detail-title', 'detail-node-label', 'computer-title', 'sandbox-reason', 'terminal-message', 'files-status', 'create-error', 'node-install-command', 'node-pair-error', 'node-pair-feedback', 'node-result-title', 'node-result-description', 'node-result-detail', 'team-error', 'invite-accept-error']) text(id, '');
  for (const id of ['metric-nodes', 'metric-running', 'metric-cpu', 'metric-memory', 'metric-storage', 'metric-limit', 'metric-disk', 'metric-snapshots']) text(id, '—');
  $('totals').hidden = $('metric-disk-wrap').hidden = $('metric-snapshot-wrap').hidden = true; renderRail();
  text('result-count', t('list.signedOut')); $('sandbox-status').value = 'all'; $('filter-clear').hidden = true;
  closeFilePreview(); $('file-search').value = ''; $('terminal-host').hidden = true; $('terminal-empty').hidden = false; text('terminal-status', t('terminal.off')); $('vm-name').value = ''; $('sandbox-search').value = '';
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
  if (!user) return t('account.signedOut');
  const handle = typeof user.preferred_username === 'string' ? user.preferred_username.trim() : '';
  if (handle) return handle.startsWith('@') ? handle : `@${handle}`;
  const name = typeof user.name === 'string' ? user.name.trim() : '';
  if (name) return name;
  const email = typeof user.email === 'string' ? user.email.trim() : '';
  if (email) return email;
  const subject = typeof user.subject === 'string' ? user.subject.trim() : '';
  if (subject && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(subject)) return subject;
  return t('account.signedIn');
}
function renderIdentityAvatar(user, displayName) {
  const avatar = $('identity-avatar');
  const fallback = user ? (String(displayName).replace(/^@/, '').trim().slice(0, 1).toUpperCase() || 'U') : 'H';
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
  text('environment-note', user ? '' : t('account.signedOut'));
  const displayName = formatIdentityName(user);
  text('identity-name', displayName); $('identity-name').title = user?.email || user?.preferred_username || user?.subject || '';
  renderIdentityAvatar(user, displayName);
  text('identity-role', user ? live`${user.project} · ${roleLabel(user.role)}` : t('account.needSignIn'));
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
  catch (error) { showError(errorText(error)); }
});
// Theme and language change in place: nothing is loaded, closed or typed again.
function renderPreferences() { const zh = window.hbxPrefs?.lang === 'zh'; text('lang-mark', t('shell.languageMark')); $('lang-toggle').lang = zh ? 'en' : 'zh-CN'; if (app.terminal) app.terminal.term.options.theme = terminalTheme(); }
$('lang-toggle').addEventListener('click', () => window.hbxPrefs.setLang(window.hbxPrefs.lang === 'zh' ? 'en' : 'zh'));
$('theme-toggle').addEventListener('click', () => window.hbxPrefs.setTheme(window.hbxPrefs.theme === 'dark' ? 'light' : 'dark'));
// The hint of a rail button goes away once it is pressed.
document.querySelectorAll('.rail-item').forEach(item => { item.addEventListener('click', () => item.classList.add('pressed')); item.addEventListener('pointerleave', () => item.classList.remove('pressed')); });
for (const name of ['hbx:lang', 'hbx:theme']) document.addEventListener?.(name, renderPreferences);
async function boot() {
  initListLayout(); initSidecarLayout(); renderPreferences();
  try { app.grouping = localStorage.getItem('hbx.grouping') === 'computer' ? 'computer' : 'status'; } catch { /* Optional preference. */ }
  $('sandbox-grouping').value = app.grouping;
  try {
    const fragment = location.hash.slice(1); const token = /^[A-Za-z0-9_-]{43}$/.test(fragment) ? fragment : ''; history.replaceState(null, '', location.pathname + location.search);
    const session = token ? await api('/api/session', {token}) : await api('/api/session');
    if (!session.csrf) throw problem('error.sessionInvalid');
    const initialSearch = location.search;
    const hasInvite = hasInviteSearchParam(initialSearch);
    const inviteToken = inviteFromSearch(initialSearch);
    app.authorized = true;
    applySession(session);
    await refresh();
    applyInitialRoute(initialSearch);
    if (hasInvite) {
      if (inviteToken && app.authMode === 'sso') openInviteAccept(inviteToken);
      else { clearInviteFromURL(); if (app.authMode === 'sso') toast(t('join.malformed')); }
    }
  }
  catch (error) { showError(errorText(error)); text('connection', t('connection.none')); $('connection').classList.add('stale'); if (error.network && !app.authorized) $('sandbox-rows').replaceChildren(emptyState(t('connection.none'), t('connection.never'), t('common.retry'), () => location.reload())); await discoverLogin(); }
  setInterval(() => { if (document.visibilityState !== 'hidden') void refresh(); }, 3000);
  document.addEventListener?.('visibilitychange', () => { if (document.visibilityState === 'visible' && app.authorized) void refresh(); });
}
boot();
