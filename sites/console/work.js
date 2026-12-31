'use strict';

// Working aids on top of app.js: grouping, progress, running time, retry, undo,
// command palette and keyboard. Loaded before app.js and reads its state when called;
// every change goes through the functions and buttons of app.js, so the same
// permission checks apply and nothing is offered that they would refuse.
const work = (() => {
  const TRANSIENT = ['creating', 'provisioning', 'starting', 'stopping', 'deleting'];
  const settled = op => finalOperations.has(lower(op?.state));
  const byName = (a, b) => String(a.name).localeCompare(String(b.name), undefined, {numeric: true}) || String(a.id).localeCompare(String(b.id));

  /* ---------- what the data says about one sandbox ---------- */
  function operationsOf(id) { return (app.data?.operations || []).filter(op => op.sandbox_id === id).sort((a, b) => String(b.created_at).localeCompare(String(a.created_at))); }
  function latest(id) { return operationsOf(id)[0] || null; }
  // A snapshot leaves the sandbox as it is, so it neither hides nor becomes its last step.
  function lastStep(id) { return operationsOf(id).find(op => op.action !== 'snapshot-create') || null; }
  function reached(op, box) {
    const observed = lower(box?.observed);
    return ['stop', 'force-stop'].includes(op.action) ? observed === 'stopped' : ['create', 'start'].includes(op.action) ? observed === 'running' : false;
  }
  function busy(box) { const op = latest(box.id); return app.busy.has(box.id) || Boolean(op && !settled(op) && lower(op.state) !== 'unknown') || TRANSIENT.includes(lower(box.observed)); }

  // Codes are ordered by how much they stand in the way of work.
  const NEEDS = ['failed', 'unsure', 'unknown', 'restarted', 'notready', 'opfailed', 'revoked', 'computerRevoked', 'offline'];
  const FAILS = ['create', 'start', 'stop', 'force-stop', 'delete', 'delete-compute'];
  function needCode(box) {
    const observed = lower(box.observed), node = nodeFor(box.node_id), op = latest(box.id);
    if (box.access_revoked) return 'revoked';
    if (node?.revoked) return 'computerRevoked';
    if (!nodeOnline(node)) return 'offline';
    if (observed === 'failed') return 'failed';
    if (lower(op?.state) === 'unknown') return 'unsure';
    if (busy(box)) return '';
    if (observed === 'unknown') return 'unknown';
    if (observed === 'running' && lower(box.readiness) !== 'ready') return box.reason === 'UnexpectedGuestRestart' ? 'restarted' : 'notready';
    // A failed resize or snapshot leaves the sandbox as it was; it stays visible in the activity list.
    const step = lastStep(box.id); if (lower(step?.state) === 'failed' && FAILS.includes(step.action) && !reached(step, box)) return 'opfailed';
    return '';
  }
  // `state` picks the shape of the badge: a triangle, a dash or a question mark.
  const SHAPE = {offline: 'offline', computerRevoked: 'offline', revoked: 'offline', unknown: 'unknown', unsure: 'unknown'};
  function need(box) { const code = needCode(box); return code ? {code, state: SHAPE[code] || 'failed', text: t('work.need.' + code)} : null; }
  function nodeNeed(node) {
    const shown = nodeDisplayState(node);
    const code = node.revoked ? 'computerRevoked' : !nodeOnline(node) ? 'offline' : shown.state === 'failed' ? 'setup' : '';
    return code ? {code, text: shown.label} : null;
  }
  function counts() {
    const boxes = (app.data?.sandboxes || []).filter(box => lower(box.observed) !== 'deleted'), nodes = app.data?.nodes || [];
    return {sandboxes: boxes.length, needSandboxes: boxes.filter(needCode).length, nodes: nodes.length, needNodes: nodes.filter(nodeNeed).length, activeOperations: (app.data?.operations || []).filter(op => !settled(op) && lower(op.state) !== 'unknown').length};
  }

  /* ---------- grouping: what needs the person comes first ---------- */
  function statusKey(box) { return needCode(box) ? 'need' : busy(box) ? 'busy' : lower(box.observed) === 'running' ? 'running' : 'stopped'; }
  const ORDER = ['need', 'busy', 'running', 'stopped'];
  function compare(a, b) {
    const x = ORDER.indexOf(statusKey(a)), y = ORDER.indexOf(statusKey(b));
    return x - y || (x === 0 ? NEEDS.indexOf(needCode(a)) - NEEDS.indexOf(needCode(b)) : 0) || byName(a, b);
  }
  function groups(boxes, mode = 'status') {
    const found = new Map();
    const add = (id, title, sandbox, node) => { if (!found.has(id)) found.set(id, {id, title, items: [], ...(node ? {node} : {})}); found.get(id).items.push({sandbox, need: need(sandbox)}); };
    for (const box of [...boxes].sort(compare)) {
      if (mode !== 'computer') { const id = statusKey(box); add(id, t('work.group.' + id), box); continue; }
      const node = nodeFor(box.node_id); add('computer:' + box.node_id, node?.name || short(box.node_id), box, node);
    }
    if (mode !== 'computer') return [...found.values()];
    const calm = group => Number(!(group.node && nodeNeed(group.node)) && !group.items.some(item => item.need));
    return [...found.values()].sort((a, b) => calm(a) - calm(b) || String(a.title).localeCompare(String(b.title), undefined, {numeric: true}));
  }

  /* ---------- progress, running time, last event ---------- */
  // Only steps that the data really reports. state: done, now, wait, failed, check.
  function progress(box) {
    const op = latest(box?.id); if (!op) return null;
    const state = lower(op.state), observed = lower(box.observed), ready = lower(box.readiness) === 'ready';
    if (['succeeded', 'cancelled'].includes(state) || state === 'failed' && (reached(op, box) || op.action === 'resize')) return null;
    const known = {create: ['submitted', 'taken', 'started', 'ready'], start: ['submitted', 'taken', 'started', 'ready'], stop: ['submitted', 'taken', 'stopped'], 'force-stop': ['submitted', 'taken', 'stopped'], resize: ['submitted', 'taken', 'resized']}[op.action];
    if (!known) return null;
    const done = {submitted: true, taken: state !== 'pending', started: observed === 'running', ready: observed === 'running' && ready, stopped: observed === 'stopped', resized: false};
    let open = true;
    const list = known.map(key => {
      if (open && done[key]) return {key, state: 'done'};
      const first = open; open = false;
      return {key, state: !first ? 'wait' : state === 'failed' ? 'failed' : state === 'unknown' ? 'check' : 'now'};
    });
    return {operation: op, steps: list};
  }
  function glyph(id) {
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), use = document.createElementNS('http://www.w3.org/2000/svg', 'use');
    svg.setAttribute('class', 'icon'); svg.setAttribute('aria-hidden', 'true'); use.setAttribute('href', '#' + id); svg.append(use); return svg;
  }
  function steps(box) {
    const found = progress(box); if (!found) return null;
    const list = el('ol', 'progress');
    for (const step of found.steps) {
      const item = el('li'); item.dataset.state = step.state; item.append(glyph({done: 's-done', now: 's-busy', failed: 's-failed', check: 's-unknown', wait: 's-stopped'}[step.state]), el('span', '', t('work.step.' + step.key)));
      if (step.state === 'now') item.setAttribute('aria-current', 'step');
      if (step.state !== 'wait') item.append(el('span', 'sr-only', t('work.stepState.' + step.state)));
      list.append(item);
    }
    return list;
  }
  // The start of this boot, when the last completed start or creation is in the
  // data. An unexpected restart is reported as "degraded" and shows no time.
  function startedAt(box) {
    if (lower(box?.observed) !== 'running' || lower(box.readiness) !== 'ready') return '';
    const op = operationsOf(box.id).find(value => ['create', 'start', 'stop', 'force-stop'].includes(value.action) && !['failed', 'cancelled'].includes(lower(value.state)));
    return op && ['create', 'start'].includes(op.action) && lower(op.state) === 'succeeded' && Date.parse(op.updated_at) > 0 ? op.updated_at : '';
  }
  function ticking(iso, name) {
    const node = el('time'); node.dateTime = iso; node.dataset.since = iso; node.dataset.text = name; tick(node); return node;
  }
  function tick(node) { const next = String(t(node.dataset.text, {time: duration(Math.max(1000, Date.now() - Date.parse(node.dataset.since)))})); if (node.textContent !== next) node.textContent = next; }
  function since(box) { const iso = startedAt(box); return iso ? ticking(iso, 'work.runningFor') : null; }
  function lastEvent(box, op = lastStep(box.id), brief = false) {
    if (!op || !(Date.parse(op.updated_at || op.created_at) > 0)) return null;
    if (brief) return [...FAILS, 'resize', 'snapshot-create'].includes(op.action) ? ticking(op.updated_at || op.created_at, 'work.last.' + camel(op.action)) : null;
    const state = lower(op.state), action = op.action === 'force-stop' ? 'stop' : op.action, known = ['create', 'start', 'stop', 'resize'].includes(action) && ['pending', 'running', 'succeeded', 'failed', 'cancelled', 'unknown'].includes(state);
    // A step that the sandbox has left since says nothing about it now.
    if (state === 'succeeded' && op.action !== 'resize' && !reached(op, box)) return null;
    return known ? ticking(op.updated_at || op.created_at, 'work.event.' + action + '.' + (state === 'pending' ? 'running' : state)) : null;
  }
  function rowNote(box) {
    if (app.busy.has(box.id)) return t('common.sending');
    const code = needCode(box);
    // The badge names the problem; here is what is known besides.
    if (['offline', 'computerRevoked', 'revoked'].includes(code)) return t('work.lastReported', {state: labels[lower(box.observed)] || labels.unknown});
    if (code === 'restarted') return t('work.checkProcesses');
    if (['failed', 'unknown'].includes(code) && box.reason) return briefReason(box.reason);
    if (code === 'notready') return labels[lower(box.observed)] || '';
    if (code) return lastEvent(box, code === 'unsure' ? latest(box.id) : undefined, true) || '';
    const current = progress(box)?.steps.find(step => step.state === 'now'); if (current) return t('work.stepNow.' + current.key);
    return since(box) || lastEvent(box) || '';
  }

  /* ---------- retry: always a new request, never for an unknown result ---------- */
  function freeName(name) {
    const taken = new Set((app.data?.sandboxes || []).filter(box => lower(box.observed) !== 'deleted').map(box => box.name));
    if (!taken.has(name)) return name;
    const stem = name.replace(/-\d+$/, '');
    for (let n = 2; n < 1000; n++) { const next = stem.slice(0, 63 - String(n).length - 1).replace(/-+$/, '') + '-' + n; if (!taken.has(next)) return next; }
    return name;
  }
  function retryAction(op) {
    const box = (app.data?.sandboxes || []).find(value => value.id === op?.sandbox_id), state = lower(op?.state);
    if (!box || !['failed', 'cancelled'].includes(state) || latest(box.id)?.id !== op.id || !app.connected) return null;
    if (op.action === 'start' || op.action === 'stop') return actionButton(box, op.action).disabled ? null : () => lifecycle(box, op.action);
    if (op.action === 'resize') return !canAccess(box, 'delete') || resizeBlocker(box) ? null : () => {
      if (app.selected !== box.id || !$('detail-dialog').open) select(box.id);
      openResize(box); if (!$('resize-dialog').open) return;
      if (op.resize?.vcpu) $('resize-cpu').value = String(op.resize.vcpu); if (op.resize?.memory_mib) $('resize-ram').value = String(op.resize.memory_mib);
    };
    if (op.action === 'create') return $('create-open').disabled || !nodeFor(box.node_id) || !usableNode(nodeFor(box.node_id)) ? null : () => {
      openCreate(box.node_id); if (!$('create-dialog').open) return;
      $('vm-name').value = freeName(box.name); $('create-cpu').value = String(box.resources?.vcpu || 2); $('create-ram').value = String(box.resources?.memory_mib || 2048);
    };
    return null;
  }
  function retryButton(op) {
    if (!retryAction(op)) return null;
    const button = el('button', 'button secondary compact', t(op.action === 'create' || op.action === 'resize' ? 'work.retryForm' : 'work.retry')); button.type = 'button'; button.dataset.key = 'retry:' + op.id;
    // The state may have moved since the button was drawn: decide again on click.
    button.addEventListener('click', () => { const run = retryAction(op); if (run) return run(); notify(t('work.retryGone')); });
    return button;
  }

  /* ---------- toasts with undo ---------- */
  const note = {timer: null, undo: null, back: null, left: 0, at: 0};
  function modal() { try { return [...document.querySelectorAll('dialog:modal')].at(-1) || null; } catch { return null; } }
  function hideNote() { clearTimeout(note.timer); note.undo = null; const box = $('toast'); try { box.hidePopover?.(); } catch { /* already hidden */ } box.hidden = true; }
  function arm(ms) { clearTimeout(note.timer); note.left = ms; note.at = Date.now(); note.timer = setTimeout(hideNote, ms); }
  function notify(message, {undo} = {}) {
    const box = $('toast'), host = modal() || document.body;
    if (!box.contains?.(document.activeElement)) note.back = remember();
    try { box.hidePopover?.(); } catch { /* not shown yet */ }
    // Everything outside an open modal dialog is inert, a toast would be silent there.
    if (host && box.parentNode !== host) host.append(box);
    box.replaceChildren(el('span', '', message)); note.undo = undo || null;
    if (undo) { const button = el('button', 'text-button', t('work.undo')); button.type = 'button'; button.append(key('z')); button.addEventListener('click', runUndo); box.append(button); }
    box.hidden = false; try { box.showPopover?.(); } catch { /* shown in place */ }
    arm(undo ? 10000 : 4500);
  }
  function runUndo() {
    const undo = note.undo, inside = $('toast').contains?.(document.activeElement); if (!undo) return undefined;
    // Nothing is sent now, so the way back stays open.
    if (undo.blocked?.()) { notify(t('work.undoWait'), {undo}); if (inside) $('toast').querySelector('button')?.focus?.(); return undefined; }
    hideNote();
    // The button that held the focus is gone: go back to where the person was.
    if (inside && !giveBack(note.back)) (modal()?.querySelector('button:not([disabled])') || $('main-content'))?.focus?.({preventScroll: true});
    return undo();
  }
  // An undo is a normal change back. It is dropped when the value, the person or
  // the workspace has changed in the meantime.
  function guarded(busy, still, run) {
    const epoch = app.authEpoch, undo = () => { if (epoch !== app.authEpoch || !still()) { notify(t('work.undoGone')); return undefined; } return run(); };
    undo.blocked = () => epoch === app.authEpoch && (!app.connected || isProjectBlocked() || busy()); return undo;
  }
  function undoShare(subject, before, after) {
    const member = sharing.members.find(value => value.subject === subject), sandbox = sharing.sandbox;
    if (before === after || before && (!shareRecipient(member) || member.role === 'viewer' && before !== 'view')) return undefined;
    const now = () => sharing.shares.find(share => share.subject === subject)?.permission || '';
    return guarded(() => sharing.sandbox === sandbox && (sharing.loading || sharing.submitting), () => sharing.sandbox === sandbox && $('share-dialog').open && canAccess(current(), 'share') && now() === (after || ''), () => mutateShare(subject, before || undefined, !before));
  }
  function undoRole(subject, before, after) {
    if (!before || before === after || subject === app.user?.subject) return undefined;
    return guarded(() => membersState.busy.has(subject), () => isOwner() && membersState.items.find(item => item.subject === subject)?.role === after, () => updateMemberRole(subject, before));
  }

  /* ---------- focus survives a list that is drawn again ---------- */
  function keepFocus(container, render) {
    const active = container.contains(document.activeElement) ? document.activeElement : null, id = active?.closest?.('[data-key]')?.dataset.key, row = active?.closest?.('[data-id]')?.dataset.id;
    render();
    if (!active || container.contains(document.activeElement)) return;
    const same = id && [...container.querySelectorAll('[data-key]')].find(node => node.dataset.key === id && !node.disabled);
    const fallback = row && [...container.querySelectorAll('[data-id]')].find(node => node.dataset.id === row)?.querySelector('[data-open]');
    (same || fallback || null)?.focus({preventScroll: true});
  }

  // The list may be drawn again while a window is open, so the way back is kept
  // as a key and looked up when it is needed.
  function remember(node = document.activeElement) { return node && node !== document.body ? {node, key: node.closest?.('[data-key]')?.dataset.key, id: node.id, row: node.closest?.('[data-id]')?.dataset.id} : null; }
  function giveBack(place) {
    if (!place) return false;
    const usable = node => Boolean(node && node.isConnected !== false && !node.disabled && (!node.getClientRects || node.getClientRects().length));
    const among = (selector, match) => [...document.querySelectorAll(selector)].find(node => match(node) && usable(node));
    const found = usable(place.node) ? place.node : place.key && among('[data-key]', node => node.dataset.key === place.key) || place.id && among('[id]', node => node.id === place.id) || place.row && among('[data-open], [data-computer]', node => node.closest('[data-id]')?.dataset.id === place.row);
    found?.focus?.({preventScroll: true}); return Boolean(found);
  }
  let place = null;

  /* ---------- commands ---------- */
  const mac = /mac|iphone|ipad/i.test(typeof navigator === 'undefined' ? '' : navigator.userAgentData?.platform || navigator.platform || '');
  function key(...names) { const node = el('kbd', '', names.join(' ')); node.setAttribute('aria-hidden', 'true'); return node; }
  function ready(id) { const node = $(id); return node && !node.hidden && !node.disabled; }
  const press = id => () => $(id).click();
  function subject() { const id = document.activeElement?.closest?.('[data-id]')?.dataset.id; return (app.data?.sandboxes || []).find(box => box.id === id) || ($('detail-dialog').open ? current() : null) || null; }
  async function openTerminal(box) { if (app.selected !== box.id || !$('detail-dialog').open) select(box.id); if (typeof hbxWorkbench !== 'undefined') hbxWorkbench.activateTab('terminal', {focus: true}); if (isReady(current())) return connectTerminal(); $('terminal-connect')?.focus?.(); return undefined; }
  function boxCommands(box) {
    const list = [], node = nodeFor(box.node_id)?.name || '', words = [box.id, node, (isOwner() ? box.owner || '' : '') + ' ' + shownOwner(box)].join(' ');
    const add = (code, run, hint) => list.push({id: code + ':' + box.id, group: 'sandbox', label: t('palette.' + code, {name: box.name}), also: words + ' ' + alias('palette.' + code, {name: box.name}), run, hint});
    // The first entry is what Enter runs right after opening: never a change.
    if (app.selected !== box.id || !$('detail-dialog').open) add('openNamed', () => select(box.id), 'Enter');
    if (isReady(box)) add('terminal', () => openTerminal(box), 't');
    if (isReady(box)) add('files', () => { select(box.id); changeTab('files'); });
    if (isReady(box) && canAccess(box, 'use')) {
      add('ports', () => { select(box.id); changeTab('ports', {reveal: true}); $('ports-custom-input')?.focus?.(); });
      const ports = typeof sandboxPorts === 'function' ? sandboxPorts(box) : [];
      for (const entry of ports) {
        const keyName = entry.process ? 'palette.previewPort' : 'palette.previewPortPlain';
        const vals = entry.process ? {port: entry.port, process: entry.process} : {port: entry.port};
        list.push({id: 'preview:' + box.id + ':' + entry.port, group: 'sandbox', label: t(keyName, vals), detail: box.name, also: words + ' ' + entry.port + ' ' + (entry.process || '') + ' ' + alias(keyName, vals), run: () => openPreviewForSandbox(box.id, entry.port)});
      }
    }
    if (canAccess(box, 'delete') && !resizeBlocker(box)) add('resize', () => { select(box.id); openResize(current()); });
    if (canAccess(box, 'share') && !box.access_revoked && app.connected) add('share', () => { select(box.id); return openShares(); });
    const op = latest(box.id), again = op && retryAction(op);
    for (const action of ['start', 'stop']) if (!actionButton(box, action).disabled) add(action, () => lifecycle(box, action));
    if (again) add('retry', again);
    return list;
  }
  // Commands are found by their words in both languages, whichever is shown.
  const alias = (name, values) => ['zh', 'en'].map(lang => String(t(name, values, lang))).join(' ');
  function commands() {
    const list = [], prefs = window.hbxPrefs;
    const here = app.authorized ? subject() : null, boxes = (app.authorized && app.data?.sandboxes || []).filter(box => lower(box.observed) !== 'deleted').sort(compare);
    const add = (group, code, run, {hint, label, also = '', id = code, detail} = {}) => list.push({id, group, label: label || t('palette.' + code), also: also + ' ' + alias('palette.' + code, {name: ''}), run, hint, detail});
    if (app.authorized) {
      if (here) list.push(...boxCommands(here).map(item => ({...item, group: 'here'})));
      for (const box of boxes) add('open', 'open', () => select(box.id), {id: 'open:' + box.id, label: box.name, also: box.id + ' ' + (nodeFor(box.node_id)?.name || '') + ' ' + ((isOwner() ? box.owner || '' : '') + ' ' + shownOwner(box)), detail: need(box)?.text || t('work.group.' + statusKey(box))});
      if (canWrite() && !$('create-open').disabled) add('do', 'create', () => openCreate(), {hint: 'n'});
      if (isOwner() && ready('node-add-open')) add('do', 'addComputer', () => { changeView('nodes'); return openNodePair(); });
      if (ready('storage-open')) {
        add('do', 'storage', press('storage-open'), {also: 'FUSE'});
        if (canManageStorage() && !market.saving) add('do', 'storageNew', newStorageInstance, {also: 'FUSE'});
      }
      if (ready('volumes-open') && canWrite() && typeof openVolumeCreate === 'function') {
        add('do', 'volumesNew', () => { changeView('volumes'); openVolumeCreate(); }, {also: 'BDS volume disk'});
      }
      if (canManageLimits() && ready('limits-open')) add('do', 'quotas', press('limits-open'));
      if (isOwner() && supportsWorkspaces() && !invitesState.unsupported) add('do', 'invite', () => { changeView('members'); $('invite-role').focus(); });
      if (supportsWorkspaces() && app.canCreateTeam && !isProjectBlocked()) add('do', 'newTeam', openTeamDialog);
      if (ready('refresh')) add('do', 'refresh', press('refresh'));
      if ((app.view === 'sandboxes' && $('detail-dialog').open || app.view === 'nodes' && $('computer-dialog').open) && typeof toggleListCollapsed === 'function') add('do', app.listCollapsed ? 'expandList' : 'collapseList', () => toggleListCollapsed());
      if (app.view === 'sandboxes' && $('detail-dialog').open && typeof toggleSidecarCollapsed === 'function') add('do', app.sidecarCollapsed ? 'expandSidecar' : 'collapseSidecar', () => toggleSidecarCollapsed());
      if (typeof terminalScreenReaderEnabled === 'function' && typeof setTerminalScreenReader === 'function') add('do', terminalScreenReaderEnabled() ? 'disableScreenReader' : 'enableScreenReader', () => setTerminalScreenReader(!terminalScreenReaderEnabled()));
      for (const [view, hint] of [['sandboxes', 'g s'], ['nodes', 'g c'], ['volumes', 'g v'], ['operations', 'g a'], ['members', 'g t']]) if (view !== 'members' || supportsWorkspaces()) add('go', 'go.' + view, () => changeView(view), {hint, ...(view === 'volumes' ? {also: 'BDS volume disk'} : {})});
      for (const node of app.data?.nodes || []) {
        add('computers', 'computer', () => selectComputer(node.id), {id: 'node:' + node.id, label: t('palette.computer', {name: node.name}), also: node.id, detail: nodeDisplayState(node).label});
        if (isOwner() && app.connected && node.owner_kind === 'project' && nodeRuntimeReady(node) && !app.busy.has('probe:' + node.id)) add('computers', 'probe', () => checkNodeAccess(node.id), {id: 'probe:' + node.id, label: t('palette.probe', {name: node.name})});
      }
      if (supportsWorkspaces() && !isProjectBlocked()) for (const ws of app.workspaces) if (ws.project_id !== app.user?.project) add('workspaces', 'workspace', () => switchWorkspace(ws.project_id), {id: 'ws:' + ws.project_id, label: t('palette.workspace', {name: ws.name || ws.slug || ws.project_id}), also: ws.slug || ''});
    }
    if (prefs) { add('do', 'theme', () => prefs.setTheme(prefs.theme === 'dark' ? 'light' : 'dark')); add('do', 'language', () => prefs.setLang(/^zh/.test(prefs.lang) ? 'en' : 'zh')); }
    add('do', 'keys', openKeys, {hint: '?'});
    if (app.authorized && ready('logout')) add('do', 'logout', press('logout'));
    // Actions on every other sandbox would drown the list; they appear once the person types.
    for (const box of boxes) if (box.id !== here?.id) list.push(...boxCommands(box).filter(item => !item.id.startsWith('openNamed:')).map(item => ({...item, typed: true, hint: undefined})));
    return list;
  }
  const wordStart = term => new RegExp('(^|[^a-z0-9])' + term.replace(/[^a-z0-9]/g, char => '\\u{' + char.codePointAt(0).toString(16) + '}'), 'u');
  function search(list, query) {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
    if (!terms.length) return list.filter(item => !item.typed && item.group !== 'computers');
    const scored = [];
    list.forEach((item, index) => {
      const label = String(item.label).toLowerCase(), all = label + ' ' + (item.also || '').toLowerCase(); let score = 0;
      for (const term of terms) { if (!all.includes(term)) return; score += label === term ? 0 : label.startsWith(term) ? 1 : wordStart(term).test(label) ? 2 : label.includes(term) ? 3 : 5; }
      scored.push({item, score: score + (item.group === 'here' ? -.5 : 0), index});
    });
    return scored.sort((a, b) => a.score - b.score || a.index - b.index).slice(0, 60).map(value => value.item);
  }

  /* ---------- palette ---------- */
  const palette = {items: [], at: 0, back: null, ran: false};
  function paletteDialog() {
    let dialog = document.getElementById('palette-dialog'); if (dialog) return dialog;
    dialog = el('dialog', 'palette'); dialog.id = 'palette-dialog';
    const input = el('input'); input.id = 'palette-input'; input.type = 'text'; input.autocomplete = 'off'; input.spellcheck = false; input.setAttribute('role', 'combobox'); input.setAttribute('aria-expanded', 'true'); input.setAttribute('aria-controls', 'palette-list'); input.setAttribute('aria-autocomplete', 'list');
    const list = el('div'); list.id = 'palette-list'; list.setAttribute('role', 'listbox');
    const status = el('p', 'sr-only'); status.id = 'palette-status'; status.setAttribute('role', 'status');
    dialog.append(input, list, status); document.body.append(dialog);
    input.addEventListener('input', () => { palette.at = 0; drawPalette(); });
    input.addEventListener('keydown', event => {
      if (event.isComposing) return;
      const last = palette.items.length - 1, step = {ArrowDown: 1, ArrowUp: -1, PageDown: 8, PageUp: -8}[event.key];
      if (step) { event.preventDefault(); if (last < 0) return; palette.at = Math.abs(step) === 1 ? (palette.at + step + last + 1) % (last + 1) : clampIndex(palette.at + step, last); markPalette(); }
      else if (event.key === 'Enter') { event.preventDefault(); runPalette(palette.items[palette.at]); }
    });
    dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); });
    dialog.addEventListener('close', () => { const back = palette.back; palette.back = null; if (!palette.ran) giveBack(back); });
    return dialog;
  }
  const clampIndex = (value, last) => Math.min(last, Math.max(0, value));
  function openPalette() {
    const dialog = paletteDialog(); if (dialog.open || modal()) return;
    palette.back = remember(); palette.ran = false; palette.at = 0; palette.all = commands(); palette.name = subject()?.name || '';
    const input = $('palette-input'); input.value = ''; attr(input, 'placeholder', t('palette.placeholder')); attr(input, 'aria-label', t('palette.placeholder')); attr($('palette-list'), 'aria-label', t('palette.title')); attr(dialog, 'aria-label', t('palette.title'));
    dialog.showModal(); drawPalette(); input.focus();
  }
  function drawPalette() {
    const query = $('palette-input').value, found = search(palette.all, query), list = $('palette-list'); list.replaceChildren();
    // Without a query the entries stand in their groups; with one, the best match comes first.
    palette.items = []; let group = '', holder = list;
    const put = item => {
      const index = palette.items.push(item) - 1, row = el('div', 'palette-item'); row.id = 'palette-item-' + index; row.setAttribute('role', 'option'); row.append(el('span', '', item.label));
      if (item.detail) row.append(el('span', 'palette-detail', item.detail)); if (item.hint && keysOn()) row.append(key(item.hint));
      row.addEventListener('pointermove', () => { if (palette.at !== index) { palette.at = index; markPalette(false); } }); row.addEventListener('click', () => runPalette(item)); holder.append(row);
    };
    if (query.trim()) found.forEach(put);
    else for (const name of ['here', 'open', 'do', 'go', 'workspaces']) {
      const part = found.filter(item => item.group === name).slice(0, name === 'open' ? 8 : 20); if (!part.length) continue;
      group = name; holder = el('div'); holder.setAttribute('role', 'group'); const title = el('div', 'palette-group', name === 'here' ? palette.name : t('palette.group.' + name)); title.id = 'palette-group-' + group; holder.setAttribute('aria-labelledby', title.id); holder.append(title); list.append(holder); part.forEach(put);
    }
    if (!palette.items.length) list.append(el('p', 'palette-empty', t('palette.none')));
    text('palette-status', query.trim() ? t('palette.count', {n: palette.items.length}) : ''); markPalette();
  }
  function markPalette(scroll = true) {
    palette.items.forEach((_, index) => { const row = $('palette-item-' + index), on = index === palette.at; row.setAttribute('aria-selected', String(on)); if (on && scroll) row.scrollIntoView?.({block: 'nearest'}); });
    const input = $('palette-input'); if (palette.items.length) input.setAttribute('aria-activedescendant', 'palette-item-' + palette.at); else input.removeAttribute('aria-activedescendant');
  }
  function runPalette(item) {
    if (!item) return; const back = palette.back; palette.ran = true; $('palette-dialog').close(); giveBack(back);
    // What is allowed may have changed while the palette was open.
    const live = commands().find(value => value.id === item.id); if (live) void live.run(); else notify(t('work.retryGone'));
  }

  // Another person or workspace: names in an open palette or message must not stay.
  function forget() {
    const dialog = document.getElementById('palette-dialog'); palette.all = []; palette.items = []; palette.back = null; palette.ran = true; palette.name = '';
    if (dialog) { if (dialog.open) dialog.close(); $('palette-list').replaceChildren(); $('palette-input').value = ''; }
    hideNote(); note.back = null; $('toast').replaceChildren();
  }

  /* ---------- keys ---------- */
  const KEYS = [['move', ['j', 'k']], ['open', ['Enter']], ['back', ['Esc']], ['filter', ['/']], ['terminal', ['t']], ['leave', [mac ? '⌃ ⇧ Enter' : 'Ctrl Shift Enter']], ['create', ['n']], ['sandboxes', ['g s']], ['computers', ['g c']], ['volumes', ['g v']], ['activity', ['g a']], ['team', ['g t']], ['undo', ['z']], ['palette', [mac ? '⌘ K' : 'Ctrl K']], ['help', ['?']]];
  let single = null; // only used when the browser refuses to store the choice
  function keysOn() { if (single !== null) return single; try { return localStorage.getItem('hbx.keys') !== 'off'; } catch { return true; } }
  function setKeys(on) { try { localStorage.setItem('hbx.keys', on ? 'on' : 'off'); single = null; } catch { single = on; } document.documentElement?.setAttribute?.('data-keys', on ? 'on' : 'off'); }
  function openKeys() {
    let dialog = document.getElementById('keys-dialog');
    if (!dialog) { dialog = el('dialog', 'keys'); dialog.id = 'keys-dialog'; document.body.append(dialog); dialog.addEventListener('click', event => { if (event.target === dialog) dialog.close(); }); }
    if (dialog.open || modal()) return;
    const title = el('h2', '', t('keys.title')); title.id = 'keys-title'; dialog.setAttribute('aria-labelledby', 'keys-title');
    const list = el('dl'); for (const [code, names] of KEYS) { if (code === 'team' && !supportsWorkspaces()) continue; const keys = el('dt'); names.forEach(name => { const node = key(name); node.removeAttribute('aria-hidden'); keys.append(node); }); list.append(keys, el('dd', '', t('keys.' + code))); }
    const label = el('label', 'keys-switch'), box = el('input'); box.type = 'checkbox'; box.id = 'keys-enabled'; box.checked = keysOn(); box.addEventListener('change', () => setKeys(box.checked)); label.append(box, el('span', '', t('keys.single')));
    const close = el('button', 'button secondary', t('keys.close')); close.type = 'button'; close.addEventListener('click', () => dialog.close());
    dialog.replaceChildren(title, list, label, close); dialog.showModal(); close.focus();
  }
  const chord = {at: 0};
  function letter(event) { return /^[\x20-\x7e]$/.test(event.key) ? event.key.toLowerCase() : /^Key[A-Z]$/.test(event.code || '') && event.key.length === 1 ? event.code.slice(3).toLowerCase() : event.key; }
  function inField(target) { return Boolean(target?.closest?.('input, textarea, select, [contenteditable=""], [contenteditable="true"], .xterm')); }
  // The two lists that open something beside them: same keys, same way back.
  const LISTS = {
    sandboxes: {rows: '#sandbox-rows [data-open]', id: node => node.dataset.open, dialog: 'detail-dialog', opened: () => app.selected},
    nodes: {rows: '#node-cards [data-computer]', id: node => node.dataset.computer, dialog: 'computer-dialog', opened: () => app.computer},
  };
  function rowsOf(list) { return [...document.querySelectorAll(list.rows)]; }
  function move(step) {
    const list = LISTS[app.view], rows = list ? rowsOf(list) : []; if (!rows.length) return false;
    const id = document.activeElement?.closest?.('[data-id]')?.dataset.id || ($(list.dialog).open ? list.opened() : ''), at = rows.findIndex(node => list.id(node) === id);
    const next = rows[at < 0 ? (step > 0 ? 0 : rows.length - 1) : clampIndex(at + step, rows.length - 1)]; next.focus({preventScroll: true}); next.scrollIntoView?.({block: 'nearest'}); return true;
  }
  function back() {
    const list = LISTS[app.view]; if (!list || !$(list.dialog).open) return false;
    if (list === LISTS.sandboxes && !app.sidecarCollapsed && !$('file-preview').hidden && app.tab === 'files') { closeFilePreview({focus: true}); return true; }
    const id = list.opened(), find = () => rowsOf(list).find(node => list.id(node) === id), row = find();
    // Closing ends a terminal session. With one connected, only go back to the list.
    if (list === LISTS.sandboxes && app.terminal?.ready && !app.terminal.closed) { if (!row?.getClientRects().length || row === document.activeElement) return false; row.focus(); return true; }
    $(list.dialog).close(); find()?.focus({preventScroll: true}); return true;
  }
  function menuOpen() { try { return Boolean(document.querySelector('[popover="auto"]:popover-open, [popover=""]:popover-open')); } catch { return false; } }
  function onKey(event) {
    if (event.defaultPrevented || event.isComposing) return;
    const name = letter(event), terminal = event.target?.closest?.('.xterm');
    if (name === 'k' && !event.altKey && !event.shiftKey && (mac ? event.metaKey && !event.ctrlKey : event.ctrlKey && !event.metaKey)) { if (terminal && !mac) return; event.preventDefault(); if (document.getElementById('palette-dialog')?.open) $('palette-dialog').close(); else openPalette(); return; }
    if (event.ctrlKey || event.metaKey || event.altKey) { chord.at = 0; return; }
    if (modal()) { if (name === 'z' && note.undo && keysOn() && !inField(event.target)) { event.preventDefault(); void runUndo(); } return; }
    if (event.key === 'Escape' && menuOpen()) return; // the browser closes the menu
    if (event.key === 'Escape') { if (event.target?.id === 'sandbox-search' && !event.target.value) { event.preventDefault(); move(1); } else if (!inField(event.target) && !app.workspaceMenuOpen && !app.centerMenuOpen && back()) event.preventDefault(); return; }
    if (inField(event.target) || !keysOn() || !app.authorized) return;
    const go = Date.now() - chord.at < 1500; chord.at = 0;
    let done = true;
    if (go && ['s', 'c', 'v', 'a', 't'].includes(name)) { const view = {s: 'sandboxes', c: 'nodes', v: 'volumes', a: 'operations', t: 'members'}[name]; if (view === 'members' && !supportsWorkspaces()) done = false; else { changeView(view); $('main-content').focus({preventScroll: true}); } }
    else if (name === 'g') chord.at = Date.now();
    else if (name === 'j' || event.key === 'ArrowDown' && event.target?.closest?.('[data-open], [data-computer]')) done = move(1);
    else if (name === 'k' || event.key === 'ArrowUp' && event.target?.closest?.('[data-open], [data-computer]')) done = move(-1);
    else if (name === '/') { if (app.view !== 'sandboxes') changeView('sandboxes'); $('sandbox-search').focus(); $('sandbox-search').select?.(); }
    else if (name === 'n') { if ($('create-open').disabled) done = false; else openCreate(); }
    else if (name === 't') { const box = app.view === 'sandboxes' && subject(); if (box && canAccess(box, 'use')) void openTerminal(box); else done = false; }
    else if (name === 'z' && note.undo) void runUndo();
    else if (name === '?') openKeys();
    else done = false;
    if (done) event.preventDefault();
  }
  // The terminal keeps every key for the program. One chord leaves it.
  function terminalKeys(term) {
    term.attachCustomKeyEventHandler?.(event => {
      if (event.type !== 'keydown') return true;
      if (event.key === 'Enter' && event.ctrlKey && event.shiftKey) { event.preventDefault(); ($('terminal-disconnect').hidden ? $('terminal-connect') : $('terminal-disconnect')).focus(); return false; }
      return !(mac && event.metaKey && !event.ctrlKey && event.key.toLowerCase() === 'k');
    });
  }

  function start() {
    document.addEventListener('keydown', onKey);
    document.querySelectorAll('[data-palette]').forEach(node => node.addEventListener('click', openPalette));
    document.getElementById('keys-open')?.addEventListener('click', () => { document.getElementById('account-menu')?.hidePopover?.(); openKeys(); });
    const hint = document.getElementById('palette-key'); if (hint) hint.textContent = mac ? '⌘ K' : 'Ctrl K';
    const box = $('toast'); if ('popover' in box) box.setAttribute('popover', 'manual');
    for (const type of ['pointerenter', 'focusin']) box.addEventListener(type, () => { clearTimeout(note.timer); note.left = Math.max(2000, note.left - (Date.now() - note.at)); });
    for (const type of ['pointerleave', 'focusout']) box.addEventListener(type, () => { if (!box.hidden) arm(note.left); });
    document.addEventListener('focusin', event => { if (!modal()) place = remember(event.target); });
    document.addEventListener('close', event => {
      if (['detail-dialog', 'computer-dialog', 'palette-dialog'].includes(event.target?.id) || modal()) return;
      const active = document.activeElement; if (!active || active === document.body || event.target?.contains?.(active)) giveBack(place);
    }, true);
    // A toast that sits in a dialog must not vanish with it.
    document.addEventListener('close', event => { if (event.target?.contains?.(box) && event.target !== document) { document.body.append(box); hideNote(); } }, true);
    setKeys(keysOn());
    setInterval(() => { if (!document.hidden) document.querySelectorAll('time[data-since]').forEach(tick); }, 5000);
    document.addEventListener('hbx:lang', () => document.querySelectorAll('time[data-since]').forEach(tick));
  }
  return {start, need, nodeNeed, counts, groups, statusKey, progress, steps, startedAt, since, lastEvent, rowNote, freeName, retryAction, retryButton, notify, runUndo, undoShare, undoRole, keepFocus, remember, giveBack, commands, search, openPalette, runPalette, forget, openTerminal, openKeys, keysOn, setKeys, onKey, terminalKeys, key};
})();
document.addEventListener?.('DOMContentLoaded', () => work.start());
