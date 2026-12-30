'use strict';
// Grouping, progress, running time, retry, undo, command search and keys.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const read = name => fs.readFileSync(__dirname + '/' + name, 'utf8');
function load(overrides = {}) {
  const nodes = new Map(), stored = new Map(), listeners = new Map();
  let document;
  function element(tagName = 'div') {
    const attributes = new Map(), classes = new Set();
    return {
      tagName: tagName.toUpperCase(), textContent: '', hidden: false, value: '', children: [], dataset: {}, events: new Map(), parentNode: null,
      style: {setProperty() {}}, classList: {add: (...v) => v.forEach(x => classes.add(x)), remove: (...v) => v.forEach(x => classes.delete(x)), contains: v => classes.has(v), toggle() {}},
      addEventListener(type, fn) { this.events.set(type, fn); }, click() { if (!this.disabled) return this.events.get('click')?.({target: this}); return undefined; },
      append(...items) { for (const item of items) { if (item && typeof item === 'object') item.parentNode = this; this.children.push(item); } }, replaceChildren(...items) { this.children = []; this.append(...items); this.textContent = ''; },
      setAttribute(name, value) { attributes.set(name, String(value)); }, getAttribute: name => attributes.get(name) ?? null, removeAttribute: name => attributes.delete(name),
      getClientRects: () => [{}], getBoundingClientRect: () => ({left: 0, top: 0, width: 1200, height: 800}), focus() { document.activeElement = this; }, select() {},
      contains(other) { return this === other || this.children.some(child => child?.contains?.(other)); }, querySelectorAll: () => [], querySelector: () => null,
      closest(selector) { return this.matching?.includes(selector) ? this : null; }, showModal() { this.open = true; }, show() { this.open = true; }, close() { this.open = false; },
    };
  }
  const node = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
  document = {getElementById: node, querySelectorAll: () => [], createElement: element, createElementNS: (_, tag) => element(tag), createTextNode: value => ({textContent: value}), addEventListener(type, fn) { listeners.set(type, [...(listeners.get(type) || []), fn]); }, activeElement: null, documentElement: element('html'), body: element('body')};
  document.documentElement.lang = 'en';
  const timer = (fn, ms, ...args) => { const id = setTimeout(fn, ms, ...args); id?.unref?.(); return id; };
  const context = vm.createContext({document, window: {addEventListener() {}, matchMedia: () => ({matches: false})}, localStorage: {getItem: key => stored.get(key) ?? null, setItem: (key, value) => stored.set(key, value), removeItem: key => stored.delete(key)}, TextEncoder, Uint8Array, AbortController, URL, URLSearchParams, Intl, setTimeout: timer, clearTimeout, setInterval: () => 0, requestAnimationFrame: fn => fn(), crypto: {randomUUID: () => 'request-' + Math.random()}, btoa, atob, ...overrides});
  const source = ['i18n.js', 'work.js'].map(read).join('\n') + '\n' + read('app.js').replace(/\nboot\(\);\s*$/, '\n');
  vm.runInContext(source + '\nglobalThis.testing = {app, work, sharing, membersState, filteredSandboxes, setAPI: fn => { api = fn; }};', context);
  return Object.assign(context.testing, {node, stored, document, listeners});
}
const past = seconds => new Date(Date.now() - seconds * 1000).toISOString();
function ready(ui, {sandboxes = [], operations = [], nodes = [host()]} = {}) {
  ui.app.authorized = ui.app.connected = true; ui.app.data = {nodes, sandboxes, operations, storage: []}; return ui;
}
const host = (overrides = {}) => ({id: 'mac', name: 'studio', online: true, revoked: false, capabilities: [{runtime: 'mac-vz', arch: 'arm64', available: true, network_isolation: true}], ...overrides});
const box = (id, overrides = {}) => ({id, name: id, node_id: 'mac', runtime: 'mac-vz', environment: {arch: 'arm64'}, resources: {vcpu: 2, memory_mib: 2048}, desired: 'running', observed: 'running', readiness: 'ready', revision: 1, ...overrides});
const stopped = (id, overrides = {}) => box(id, {desired: 'stopped', observed: 'stopped', readiness: 'notready', ...overrides});
const op = (sandbox, action, state, age, overrides = {}) => ({id: 'op-' + sandbox + action + age, sandbox_id: sandbox, action, state, created_at: past(age + 5), updated_at: past(age), ...overrides});
const plain = value => JSON.parse(JSON.stringify(value));
const shape = groups => groups.map(group => [group.id, group.items.map(item => item.sandbox.id)]);

test('groups put what needs the person first and keep a stable order', () => {
  const ui = ready(load(), {sandboxes: [stopped('b-10'), stopped('b-9'), box('web'), box('api'), box('sick', {readiness: 'degraded', reason: 'UnexpectedGuestRestart'}), box('bad', {observed: 'failed', readiness: 'notready'}), box('new', {observed: 'starting', readiness: 'notready'})], operations: [op('new', 'start', 'running', 3)]});
  const groups = ui.work.groups(ui.app.data.sandboxes);
  assert.deepEqual(plain(shape(groups)), [['need', ['bad', 'sick']], ['busy', ['new']], ['running', ['api', 'web']], ['stopped', ['b-9', 'b-10']]]);
  assert.equal(groups[0].items[1].need.code, 'restarted'); assert.equal(groups[2].items[0].need, null);
  assert.deepEqual(plain(shape(ui.work.groups([box('only')]))), [['running', ['only']]]);
});
test('grouping by computer names the computer and moves one with a problem up', () => {
  const nodes = [host({id: 'a', name: 'alpha'}), host({id: 'z', name: 'zeta', online: false})];
  const ui = ready(load(), {nodes, sandboxes: [box('one', {node_id: 'a'}), box('two', {node_id: 'z'}), box('lost', {node_id: 'gone'})]});
  const groups = ui.work.groups(ui.app.data.sandboxes, 'computer');
  assert.deepEqual(plain(groups.map(group => [group.id, String(group.title), group.node?.id || null])), [['computer:gone', 'gone', null], ['computer:z', 'zeta', 'z'], ['computer:a', 'alpha', 'a']]);
});
test('reasons follow the reported state, and a settled or replaced failure is not a problem', () => {
  const ui = ready(load(), {nodes: [host(), host({id: 'off', online: false}), host({id: 'out', revoked: true})]});
  const code = (sandbox, ...operations) => { ui.app.data.sandboxes = [sandbox]; ui.app.data.operations = operations; return ui.work.need(sandbox)?.code || ''; };
  assert.equal(code(box('x')), ''); assert.equal(code(box('x', {node_id: 'off'})), 'offline'); assert.equal(code(box('x', {node_id: 'out'})), 'computerRevoked');
  assert.equal(code(box('x', {access_revoked: true})), 'revoked'); assert.equal(code(box('x', {observed: 'unknown'})), 'unknown');
  assert.equal(code(stopped('x'), op('x', 'start', 'failed', 60)), 'opfailed');
  assert.equal(code(box('x'), op('x', 'start', 'failed', 60)), '', 'it runs now');
  assert.equal(code(stopped('x'), op('x', 'start', 'failed', 60), op('x', 'stop', 'succeeded', 5)), '', 'a later operation counts');
  assert.equal(code(stopped('x'), op('x', 'resize', 'failed', 5)), '', 'the sandbox is unchanged');
  assert.equal(code(stopped('x'), op('x', 'start', 'unknown', 5)), 'unsure');
  assert.equal(code(box('x', {readiness: 'notready'}), op('x', 'start', 'running', 2)), '', 'still being carried out');
});
test('the row names the problem with a shape and adds what is known besides', () => {
  const ui = ready(load(), {nodes: [host(), host({id: 'off', online: false})]});
  const row = (sandbox, ...operations) => { ui.app.data.sandboxes = [sandbox]; ui.app.data.operations = operations; const need = ui.work.need(sandbox), note = ui.work.rowNote(sandbox); return [need.state, String(need.text), note.dataset?.text || String(note)]; };
  assert.deepEqual(plain(row(box('x', {node_id: 'off'}))), ['offline', '计算节点离线', '最近上报：运行中']);
  assert.deepEqual(plain(row(box('x', {readiness: 'notready', reason: 'UnexpectedGuestRestart'}))), ['failed', '意外重启过', '请检查进程']);
  assert.deepEqual(plain(row(box('x', {readiness: 'notready'}))), ['failed', '尚未就绪', '运行中']);
  assert.deepEqual(plain(row(stopped('x'), op('x', 'start', 'failed', 60))), ['failed', '上次操作失败', 'work.last.start']);
  assert.deepEqual(plain(row(stopped('x'), op('x', 'start', 'unknown', 5))), ['unknown', '结果未知', 'work.last.start']);
});
test('counts for the navigation come from the same rules', () => {
  const ui = ready(load(), {nodes: [host(), host({id: 'off', online: false})], sandboxes: [box('a'), box('b', {node_id: 'off'}), stopped('c'), stopped('gone', {observed: 'deleted'})], operations: [op('a', 'start', 'succeeded', 50), op('c', 'stop', 'pending', 1)]});
  assert.deepEqual(plain(ui.work.counts()), {sandboxes: 3, needSandboxes: 1, nodes: 2, needNodes: 1, activeOperations: 1});
});
test('a result nobody knows is not counted as in progress', () => {
  const ui = ready(load(), {sandboxes: [box('a')], operations: [op('a', 'start', 'unknown', 50), op('a', 'stop', 'running', 90)]});
  assert.equal(ui.work.counts().activeOperations, 1);
});
test('a failed snapshot leaves the sandbox alone, a failed forced stop or removal does not', () => {
  const ui = ready(load()); const see = (sandbox, ...operations) => { ui.app.data.sandboxes = [sandbox]; ui.app.data.operations = operations; const note = ui.work.rowNote(sandbox); return [ui.work.need(sandbox)?.code || '', note.dataset?.text || String(note)]; };
  assert.deepEqual(plain(see(box('x'), op('x', 'start', 'succeeded', 900), op('x', 'snapshot-create', 'failed', 5))), ['', 'work.runningFor']);
  assert.deepEqual(plain(see(stopped('x'), op('x', 'start', 'failed', 900), op('x', 'snapshot-create', 'succeeded', 5))), ['opfailed', 'work.last.start'], 'a snapshot does not hide the failed start');
  assert.deepEqual(plain(see(box('x'), op('x', 'force-stop', 'failed', 5))), ['opfailed', 'work.last.forceStop']); assert.deepEqual(plain(see(stopped('x'), op('x', 'delete-compute', 'failed', 5))), ['opfailed', 'work.last.deleteCompute']);
  assert.deepEqual(plain(see(stopped('x'), op('x', 'force-stop', 'succeeded', 5))), ['', 'work.event.stop.succeeded']); assert.deepEqual(plain(see(box('x'), op('x', 'snapshot-create', 'unknown', 5))), ['unsure', 'work.last.snapshotCreate']);
});
test('the filter for what needs the person finds exactly that group', () => {
  const ui = ready(load(), {nodes: [host(), host({id: 'off', online: false})]}); const boxes = [box('fine'), stopped('failed'), box('far', {node_id: 'off'}), box('raw', {readiness: 'notready'})];
  ui.app.data.sandboxes = boxes; ui.app.data.operations = [op('failed', 'start', 'failed', 60)];
  assert.deepEqual(plain(ui.filteredSandboxes(boxes, '', 'attention').map(value => value.id).sort()), plain(ui.work.groups(boxes)[0].items.map(item => item.sandbox.id).sort()));
});
test('the checklist shows only steps that the data has', () => {
  const ui = ready(load()); const states = (sandbox, operation) => { ui.app.data.sandboxes = [sandbox]; ui.app.data.operations = [operation]; return plain(ui.work.progress(sandbox)?.steps.map(step => step.key + ':' + step.state) || null); };
  const starting = overrides => box('x', {observed: 'starting', readiness: 'notready', ...overrides});
  assert.deepEqual(states(starting(), op('x', 'create', 'pending', 1)), ['submitted:done', 'taken:now', 'started:wait', 'ready:wait']);
  assert.deepEqual(states(starting(), op('x', 'start', 'running', 1)), ['submitted:done', 'taken:done', 'started:now', 'ready:wait']);
  assert.deepEqual(states(box('x', {readiness: 'notready'}), op('x', 'start', 'running', 1)), ['submitted:done', 'taken:done', 'started:done', 'ready:now']);
  assert.deepEqual(states(box('x', {observed: 'stopping'}), op('x', 'stop', 'running', 1)), ['submitted:done', 'taken:done', 'stopped:now']);
  assert.deepEqual(states(box('x', {observed: 'unknown'}), op('x', 'start', 'unknown', 1)), ['submitted:done', 'taken:done', 'started:check', 'ready:wait']);
  assert.deepEqual(states(stopped('x'), op('x', 'start', 'failed', 1)), ['submitted:done', 'taken:done', 'started:failed', 'ready:wait']);
  assert.equal(states(box('x'), op('x', 'start', 'succeeded', 1)), null); assert.equal(states(stopped('x'), op('x', 'snapshot', 'running', 1)), null);
});
test('running time appears only when the start of this boot is known', () => {
  const ui = ready(load()); const started = (sandbox, ...operations) => { ui.app.data.sandboxes = [sandbox]; ui.app.data.operations = operations; return ui.work.startedAt(sandbox); };
  const first = op('x', 'create', 'succeeded', 900);
  assert.equal(started(box('x'), first), first.updated_at); assert.equal(started(box('x')), '');
  assert.equal(started(box('x', {readiness: 'degraded'}), first), ''); assert.equal(started(stopped('x'), first), '');
  assert.equal(started(box('x'), first, op('x', 'stop', 'succeeded', 100)), '', 'started again without a record');
  assert.equal(started(box('x'), first, op('x', 'stop', 'failed', 100)), first.updated_at);
  assert.equal(started(box('x'), first, op('x', 'resize', 'failed', 100)), first.updated_at);
  assert.match(ui.work.since(box('x')).textContent, /15/);
});
test('retry sends a new request, is limited to the latest failure and never repeats an unknown result', async () => {
  const ui = ready(load()); const failed = op('x', 'start', 'failed', 5); const calls = [];
  ui.setAPI(async (path, body) => { calls.push([path, body]); return path === '/api/state' ? ui.app.data : {id: 'op-new', sandbox_id: 'x', action: 'start', state: 'pending', created_at: past(0)}; });
  const set = (sandbox, ...operations) => { ui.app.data.sandboxes = [sandbox]; ui.app.data.operations = operations; };
  set(stopped('x'), failed); await ui.work.retryAction(failed)(); assert.equal(calls[0][0], '/api/sandboxes/x/start'); assert.match(calls[0][1].request_id, /^request-/);
  set(stopped('x'), failed, op('x', 'start', 'failed', 1)); assert.equal(ui.work.retryAction(failed), null, 'an older failure');
  const unsure = op('x', 'start', 'unknown', 5); set(stopped('x'), unsure); assert.equal(ui.work.retryAction(unsure), null);
  set(stopped('x', {node_id: 'none'}), failed); assert.equal(ui.work.retryAction(failed), null);
  set(stopped('x'), failed); ui.app.connected = false; assert.equal(ui.work.retryAction(failed), null); ui.app.connected = true;
  ui.app.authMode = 'sso'; ui.app.user = {subject: 'reader', role: 'viewer'}; assert.equal(ui.work.retryAction(failed), null, 'no permission');
  assert.equal(ui.work.retryButton(failed), null);
});
test('a failed creation reopens the form with a free name instead of sending it again', () => {
  const ui = ready(load()); const failed = op('web-2', 'create', 'failed', 5); let calls = 0; ui.setAPI(async path => { if (path !== '/api/egress/nodes') calls++; });
  ui.app.data.sandboxes = [box('web-2', {observed: 'failed', readiness: 'notready', resources: {vcpu: 4, memory_mib: 4096}}), box('web-3')]; ui.app.data.operations = [failed];
  ui.work.retryAction(failed)();
  assert.equal(ui.node('create-dialog').open, true); assert.equal(ui.node('vm-name').value, 'web-4'); assert.equal(ui.node('create-cpu').value, '4'); assert.equal(ui.node('create-ram').value, '4096'); assert.equal(calls, 0);
  const long = 'a'.repeat(63); ui.app.data.sandboxes.push(box('l', {name: long})); assert.equal(ui.work.freeName(long).length, 63); assert.equal(ui.work.freeName('free'), 'free');
});
test('undo is a normal change back and is dropped when anything moved on', async () => {
  const ui = ready(load()); ui.app.authMode = 'sso'; ui.app.view = 'members'; ui.app.user = {subject: 'me', role: 'owner', project: 'p'}; ui.app.hasWorkspacesFeature = true;
  ui.membersState.loaded = true; ui.membersState.items = [{subject: 'me', role: 'owner'}, {subject: 'ana', role: 'viewer'}]; const calls = [];
  ui.setAPI(async (path, body, options) => { calls.push([path, body, options?.method]); return path.endsWith('/members') && !body ? ui.membersState.items : {}; });
  await ui.work.undoRole('ana', 'operator', 'viewer')(); assert.deepEqual(plain(calls[0]), ['/api/workspaces/members', {subject: 'ana', role: 'operator'}, 'PUT']);
  assert.equal(ui.work.undoRole('me', 'owner', 'viewer'), undefined, 'not for the own role');
  calls.length = 0; ui.membersState.items = [{subject: 'me', role: 'owner'}, {subject: 'ana', role: 'owner'}];
  const late = ui.work.undoRole('ana', 'operator', 'viewer'); await late(); assert.equal(calls.length, 0, 'the role is another one now');
  ui.membersState.items[1].role = 'viewer'; const old = ui.work.undoRole('ana', 'operator', 'viewer'); ui.app.authEpoch++; await old(); assert.equal(calls.length, 0, 'the session is another one now');
});
test('undo waits while nothing can be sent and works from every view', async () => {
  const ui = ready(load()); ui.app.authMode = 'sso'; ui.app.view = 'sandboxes'; ui.app.user = {subject: 'me', role: 'owner', project: 'p'}; ui.app.hasWorkspacesFeature = true;
  ui.membersState.loaded = true; ui.membersState.items = [{subject: 'me', role: 'owner'}, {subject: 'ana', role: 'viewer'}]; const calls = [];
  ui.setAPI(async (path, body, options) => { if (body) calls.push([body, options?.method]); return path.endsWith('/members') && !body ? ui.membersState.items : {}; });
  ui.work.notify('changed', {undo: ui.work.undoRole('ana', 'operator', 'viewer')});
  for (const [stop, go] of [[() => { ui.app.connected = false; }, () => { ui.app.connected = true; }], [() => { ui.app.workspaceSwitching = true; }, () => { ui.app.workspaceSwitching = false; }], [() => ui.membersState.busy.add('ana'), () => ui.membersState.busy.delete('ana')]]) {
    stop(); await ui.work.runUndo(); assert.equal(calls.length, 0); assert.match(String(ui.node('toast').children[0].textContent), /稍后/); assert.equal(ui.node('toast').children.length, 2, 'the way back stays'); go();
  }
  await ui.work.runUndo(); assert.deepEqual(plain(calls), [[{subject: 'ana', role: 'operator'}, 'PUT']]);
});
test('undo of a share restores or removes the permission, but never one that may not be given', async () => {
  const ui = ready(load(), {sandboxes: [box('x', {owner: 'me', access: {view: true, use: true, manage: true, share: true, delete: true}})]}); ui.app.authMode = 'sso'; ui.app.user = {subject: 'me', role: 'owner'}; ui.app.selected = 'x'; ui.node('share-dialog').open = true;
  Object.assign(ui.sharing, {sandbox: 'x', loaded: true, members: [{subject: 'ana', role: 'operator'}, {subject: 'vic', role: 'viewer'}], shares: [{subject: 'ana', permission: 'manage'}]}); const calls = [];
  ui.setAPI(async (path, body) => { calls.push([path, body]); return {shares: []}; });
  await ui.work.undoShare('ana', 'use', 'manage')(); assert.deepEqual(plain(calls[0]), ['/api/sandboxes/x/shares', {subject: 'ana', permission: 'use'}]);
  ui.sharing.shares = [{subject: 'ana', permission: 'manage'}]; await ui.work.undoShare('ana', '', 'manage')(); assert.deepEqual(plain(calls[1]), ['/api/sandboxes/x/shares/revoke', {subject: 'ana'}]);
  assert.equal(ui.work.undoShare('vic', 'use', ''), undefined); assert.equal(ui.work.undoShare('ana', 'use', 'use'), undefined);
});
test('the palette offers only what is allowed and finds commands in both languages', () => {
  const ui = ready(load(), {sandboxes: [box('web'), stopped('job')]}); const ids = () => ui.work.commands().map(item => item.id);
  ui.node('create-open').disabled = false;
  assert.ok(ids().includes('open:web')); assert.ok(ids().includes('stop:web')); assert.ok(ids().includes('start:job')); assert.ok(!ids().includes('start:web')); assert.ok(!ids().includes('go.members'));
  const find = query => ui.work.search(ui.work.commands(), query).map(item => item.id);
  assert.equal(find('stop web')[0], 'stop:web'); assert.equal(find('停止 web')[0], 'stop:web'); assert.equal(find('web')[0], 'open:web'); assert.deepEqual(plain(find('zzz')), []); assert.doesNotThrow(() => find('a(b[c\\'));
  assert.ok(!ui.work.search(ui.work.commands(), '').some(item => item.typed));
  ui.app.authMode = 'sso'; ui.app.user = {subject: 'reader', role: 'viewer'}; ui.node('create-open').disabled = true;
  for (const id of ['create', 'stop:web', 'start:job', 'terminal:web', 'addComputer', 'invite', 'share:web']) assert.ok(!ids().includes(id), id);
  ui.app.authorized = false; assert.deepEqual(plain(ids()), ['keys'], 'without a session only the person\'s own settings');
});
test('storage is searchable in both languages only while its button is available', () => {
  const ui = ready(load());
  const open = ui.node('storage-open');
  let clicks = 0;
  open.addEventListener('click', () => clicks++);
  for (const title of require('./i18n.js').hbxWords['palette.storage']) {
    const [command] = ui.work.search(ui.work.commands(), title);
    assert.equal(command.id, 'storage');
    command.run();
  }
  assert.equal(clicks, 2);
  assert.ok(ui.work.commands().some(item => item.id === 'storageNew'));
  ui.app.authMode = 'sso';
  ui.app.user = {role: 'viewer', project: 'team'};
  assert.ok(!ui.work.commands().some(item => item.id === 'storageNew'));
  assert.ok(ui.work.commands().some(item => item.id === 'storage'));
  for (const key of ['hidden', 'disabled']) {
    open[key] = true;
    assert.ok(!ui.work.commands().some(item => item.id === 'storage'));
    open[key] = false;
  }
});
test('signing out or changing the workspace takes messages and their undo along', () => {
  const ui = ready(load()); let undone = 0; ui.work.notify('ana', {undo: () => undone++}); assert.equal(ui.node('toast').hidden, false);
  ui.work.forget(); assert.equal(ui.node('toast').hidden, true); ui.work.runUndo(); assert.equal(undone, 0);
});
test('single keys stay silent in fields, in the terminal, with modifiers and when switched off', () => {
  const ui = ready(load()); const press = (key, overrides = {}) => { const event = {key, target: {closest: () => null}, prevented: false, preventDefault() { this.prevented = true; }, ...overrides}; ui.work.onKey(event); return event.prevented; };
  assert.equal(press('/'), true); assert.equal(ui.document.activeElement, ui.node('sandbox-search'));
  const field = {closest: selector => selector.startsWith('input') ? {} : null}, terminal = {closest: () => ({})};
  assert.equal(press('/', {target: field}), false); assert.equal(press('/', {target: terminal}), false); assert.equal(press('/', {ctrlKey: true}), false); assert.equal(press('/', {isComposing: true}), false); assert.equal(press('k', {ctrlKey: true, target: terminal}), false);
  assert.equal(press('g'), true); assert.equal(press('c'), true); assert.equal(ui.app.view, 'nodes');
  ui.work.setKeys(false); assert.equal(press('/'), false); assert.equal(ui.stored.get('hbx.keys'), 'off'); assert.equal(press('k', {ctrlKey: true}), true, 'the palette stays');
});
test('Escape belongs to an open menu first', () => {
  const ui = ready(load()); let menu = true; ui.node('detail-dialog').open = true; ui.document.querySelector = selector => selector.includes(':popover-open') && menu ? {} : null;
  const press = () => { const event = {key: 'Escape', target: {closest: () => null}, prevented: false, preventDefault() { this.prevented = true; }}; ui.work.onKey(event); return event.prevented; };
  assert.equal(press(), false); assert.equal(ui.node('detail-dialog').open, true); menu = false; assert.equal(press(), true); assert.equal(ui.node('detail-dialog').open, false);
});
test('without storage the choice about single keys holds for the page', () => {
  const refuse = () => { throw new Error('blocked'); }; const ui = ready(load({localStorage: {getItem: refuse, setItem: refuse, removeItem: refuse}}));
  assert.equal(ui.work.keysOn(), true); ui.work.setKeys(false); assert.equal(ui.work.keysOn(), false); ui.work.setKeys(true); assert.equal(ui.work.keysOn(), true);
});
test('closing a window returns to the control, also when it was drawn again', () => {
  const ui = ready(load()); ui.work.start(); const fire = (type, target) => ui.listeners.get(type).forEach(run => run({target}));
  const old = ui.node('old'); old.dataset.key = 'create:mac'; old.matching = ['[data-key]']; old.isConnected = false; const drawn = ui.node('new'); drawn.dataset.key = 'create:mac';
  fire('focusin', old); ui.document.activeElement = ui.document.body; ui.document.querySelectorAll = selector => selector === '[data-key]' ? [drawn] : [];
  fire('close', ui.node('create-dialog')); assert.equal(ui.document.activeElement, drawn);
  ui.node('sandbox-search').focus(); fire('close', ui.node('create-dialog')); assert.equal(ui.document.activeElement, ui.node('sandbox-search'), 'a focus that already went on stays');
});
test('command palette exposes collapse and expand list commands while a detail panel is open', () => {
  const ui = ready(load(), {sandboxes: [box('web')]});
  const ids = () => ui.work.commands().map(item => item.id);
  assert.ok(!ids().includes('collapseList'));
  ui.node('detail-dialog').open = true;
  assert.ok(ids().includes('collapseList'));
  ui.work.commands().find(item => item.id === 'collapseList').run();
  assert.equal(ui.app.listCollapsed, true);
  assert.ok(ids().includes('expandList'));
  ui.work.commands().find(item => item.id === 'expandList').run();
  assert.equal(ui.app.listCollapsed, false);
});
test('command palette toggles terminal screen reader mode and persists choice', () => {
  const ui = ready(load(), {sandboxes: [box('web')]});
  const ids = () => ui.work.commands().map(item => item.id);
  assert.ok(ids().includes('enableScreenReader'));
  assert.ok(!ids().includes('disableScreenReader'));
  ui.work.commands().find(item => item.id === 'enableScreenReader').run();
  assert.equal(ui.stored.get('hbx.termA11y'), 'on');
  assert.ok(ids().includes('disableScreenReader'));
  ui.work.commands().find(item => item.id === 'disableScreenReader').run();
  assert.equal(ui.stored.get('hbx.termA11y'), 'off');
  assert.ok(ids().includes('enableScreenReader'));
});
test('command palette exposes sidecar collapse/expand commands and auto-expands sidecar when opening files', () => {
  const ui = ready(load(), {sandboxes: [box('web')]});
  const ids = () => ui.work.commands().map(item => item.id);
  assert.ok(!ids().includes('collapseSidecar'));
  assert.ok(!ids().includes('expandSidecar'));
  ui.node('detail-dialog').open = true;
  assert.ok(ids().includes('collapseSidecar'));
  assert.ok(ui.work.search(ui.work.commands(), '收起侧栏').some(item => item.id === 'collapseSidecar'));
  assert.ok(ui.work.search(ui.work.commands(), 'hide sidecar').some(item => item.id === 'collapseSidecar'));
  ui.work.commands().find(item => item.id === 'collapseSidecar').run();
  assert.equal(ui.app.sidecarCollapsed, true);
  assert.equal(ui.stored.get('hbx.sidecarCollapsed'), '1');
  assert.ok(ids().includes('expandSidecar'));
  assert.ok(ui.work.search(ui.work.commands(), '展开侧栏').some(item => item.id === 'expandSidecar'));
  assert.ok(ui.work.search(ui.work.commands(), 'show sidecar').some(item => item.id === 'expandSidecar'));

  // Triggering "Browse files" from command palette auto-expands the collapsed sidecar.
  ui.app.selected = 'web';
  const filesCmd = ui.work.commands().find(item => item.id === 'files:web');
  assert.ok(filesCmd);
  filesCmd.run();
  assert.equal(ui.app.sidecarCollapsed, false);
  assert.equal(ui.app.tab, 'files');
});

test('command palette exposes port preview commands for discovered listening ports and opens preview tabs', () => {
  const web = box('web', {access: {view: true, use: true}, listening_ports: [{port: 3000, address: '127.0.0.1', process: 'node'}, {port: 5173, address: '0.0.0.0', process: 'vite'}, {port: 9222, address: '127.0.0.1', process: 'chrome'}]});
  const ui = ready(load(), {sandboxes: [web]});
  ui.app.selected = 'web';
  ui.node('detail-dialog').open = true;
  const cmds = ui.work.commands();
  assert.ok(cmds.some(c => c.id === 'ports:web'));
  assert.ok(cmds.some(c => c.id === 'preview:web:3000' && /3000.*node/.test(String(c.label))));
  assert.ok(cmds.some(c => c.id === 'preview:web:5173' && /5173.*vite/.test(String(c.label))));
  assert.ok(!cmds.some(c => c.id === 'preview:web:9222'), 'CDP port 9222 must not appear in palette');
  assert.ok(ui.work.search(cmds, '3000').some(c => c.id === 'preview:web:3000'));
});

test('R1 P2-1: Escape does not close detail dialog while center port menu is open', () => {
  const ui = ready(load(), {sandboxes: [box('web')]});
  ui.app.selected = 'web';
  ui.node('detail-dialog').open = true;
  ui.app.centerMenuOpen = true;
  ui.work.onKey({key: 'Escape', target: ui.document.body, preventDefault() {}});
  assert.equal(ui.node('detail-dialog').open, true);
});
