'use strict';
// Unit-level browser transport tests. Real PTY/rendering evidence is collected separately.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
function load(overrides = {}) {
  const nodes = new Map();
  let document;
  function element(tagName = 'div') {
    const classes = new Set(), attributes = new Map(), properties = new Map();
    const result = {
      tagName: tagName.toUpperCase(), textContent: '', hidden: false, value: '', children: [], dataset: {}, events: new Map(),
      addEventListener(type, listener) { this.events.set(type, listener); },
      classList: {
        add(...values) { values.forEach(value => classes.add(value)); },
        remove(...values) { values.forEach(value => classes.delete(value)); },
        contains(value) { return classes.has(value); },
        toggle(value, force) { const present = force ?? !classes.has(value); if (present) classes.add(value); else classes.delete(value); return present; },
      },
      style: {setProperty(name, value) { properties.set(name, value); }, getPropertyValue(name) { return properties.get(name) || ''; }},
      append(...children) { this.children.push(...children); },
      replaceChildren(...children) { this.children = children; this.textContent = ''; },
      setAttribute(name, value) { attributes.set(name, String(value)); },
      getAttribute(name) { return attributes.get(name) ?? null; },
      removeAttribute(name) { attributes.delete(name); },
      getBoundingClientRect() { return {left: 0, top: 0, width: 1200, height: 800}; },
      getClientRects() { return this.hidden ? [] : [this.getBoundingClientRect()]; },
      focus() { document.activeElement = this; },
      contains(other) { return this === other || this.children.some(child => child.contains?.(other)); },
      querySelectorAll() { return []; },
      querySelector() { return null; },
      close() { this.open = false; },
      showModal() { this.open = true; },
      show() { this.open = true; },
    };
    return result;
  }
  const node = id => { if (!nodes.has(id)) nodes.set(id, element()); return nodes.get(id); };
  document = {getElementById: node, querySelectorAll: () => [], createElement: element, createElementNS: (_, tag) => element(tag), createTextNode: value => ({textContent: value}), activeElement: null};
  const stored = new Map();
  const unrefTimeout = (fn, ms, ...args) => { const t = setTimeout(fn, ms, ...args); t?.unref?.(); return t; };
  const context = vm.createContext({document, window: {addEventListener() {}, matchMedia: () => ({matches: false})}, localStorage: {getItem: key => stored.get(key) ?? null, setItem: (key, value) => stored.set(key, value), removeItem: key => stored.delete(key), has: key => stored.has(key)}, requestAnimationFrame: callback => callback(), TextEncoder, Uint8Array, AbortController, URL, URLSearchParams, setTimeout: unrefTimeout, clearTimeout, btoa: value => Buffer.from(value, 'binary').toString('base64'), atob: value => Buffer.from(value, 'base64').toString('binary'), ...overrides});
  const source = fs.readFileSync(__dirname + '/app.js', 'utf8').replace(/\nboot\(\);\s*$/, '\n');
  vm.runInContext(fs.readFileSync(__dirname + '/i18n.js', 'utf8'), context);
  vm.runInContext(fs.readFileSync(__dirname + '/work.js', 'utf8'), context);
  vm.runInContext(source + '\nglobalThis.testing={nodeCreation,computerParts,renderComputer,openCreate,openNodePair,retryNodePair,nodePair,nodePairCommand,activeNodePairCommand,parseSupportedTargets,selectNodePlatform,sessionPlatformLabel,nodeDisplayState,nodeOnline,nodeRuntimeReady,nodeAccessReady,usableNode,setNodePairSession,renderNodePair,renderNodePending,approveNodePair,cancelNodePair,closeNodePair,pollNodePair,app,sendInput,connectTerminal,disposeTerminal,stopTerminal,encodeBytes,decodeBytes,bytes,canWrite,isOwner,canManageLimits,quotaLabel,renderMetrics,renderAdminControls,openLimits,saveLimits,showSSO,safeAvatarURL,formatIdentityName,discoverLogin,clearPrivateState,renderSandboxes,filteredSandboxes,routeFromSearch,applyInitialRoute,loginLocation,redirectToLogin,refresh,clampSidecarWidth,sidecarWidthMax,applySidecarWidth,syncSplitLayout,setSidecarWidth,setSidecarCollapsed,toggleSidecarCollapsed,resizeSidecarByKey,initSidecarLayout,fitTerminal,closeFilePreview,filteredFileEntries,parentDirectory,renderFiles,renderDetail,browse,changeTab,node:document.getElementById,setAPI:fn=>{api=fn;}};', context);
  vm.runInContext('Object.assign(testing, {renderNodes:(...args)=>renderNodes(...args),renderOperations:(...args)=>renderOperations(...args),checkMounts:(...args)=>checkMounts(...args),openShares:(...args)=>openShares(...args),closeShares:(...args)=>closeShares(...args),saveShare:(...args)=>saveShare(...args),revokeShare:(...args)=>revokeShare(...args),canAccess:(...args)=>canAccess(...args),lifecycle:(...args)=>lifecycle(...args),applySession:(...args)=>applySession(...args),switchWorkspace:(...args)=>switchWorkspace(...args),setWorkspaceMenuOpen:(...args)=>setWorkspaceMenuOpen(...args),openTeamDialog:(...args)=>openTeamDialog(...args),submitTeamCreate:(...args)=>submitTeamCreate(...args),slugifyWorkspaceName:(...args)=>slugifyWorkspaceName(...args),validWorkspaceSlug:(...args)=>validWorkspaceSlug(...args),changeView:(...args)=>changeView(...args),loadMembersView:(...args)=>loadMembersView(...args),loadMembersList:(...args)=>loadMembersList(...args),loadInvitesList:(...args)=>loadInvitesList(...args),updateMemberRole:(...args)=>updateMemberRole(...args),removeMember:(...args)=>removeMember(...args),createInvite:(...args)=>createInvite(...args),revokeInvite:(...args)=>revokeInvite(...args),clearLatestInvite:(...args)=>clearLatestInvite(...args),inviteFromSearch:(...args)=>inviteFromSearch(...args),hasInviteSearchParam:(...args)=>hasInviteSearchParam(...args),openInviteAccept:(...args)=>openInviteAccept(...args),acceptInvite:(...args)=>acceptInvite(...args),dismissInviteAccept:(...args)=>dismissInviteAccept(...args),refreshWorkspaceTelemetry:(...args)=>refreshWorkspaceTelemetry(...args),extractQuotaRows:(...args)=>extractQuotaRows(...args),extractMeteringSummary:(...args)=>extractMeteringSummary(...args),reconcileSessionFromServer:(...args)=>reconcileSessionFromServer(...args),isProjectScopedAPI:(...args)=>isProjectScopedAPI(...args),api:(...args)=>api(...args),clampListWidth:(...args)=>clampListWidth(...args),applyListWidth:(...args)=>applyListWidth(...args),setListWidth:(...args)=>setListWidth(...args),setListCollapsed:(...args)=>setListCollapsed(...args),toggleListCollapsed:(...args)=>toggleListCollapsed(...args),resizeListByKey:(...args)=>resizeListByKey(...args),initListLayout:(...args)=>initListLayout(...args),cancelFileRequest:(...args)=>cancelFileRequest(...args),observedProjectQuotaFloor:(...args)=>observedProjectQuotaFloor(...args),reconcileProjectQuotaUsage:(...args)=>reconcileProjectQuotaUsage(...args),renderControlPlaneQuotas:(...args)=>renderControlPlaneQuotas(...args),renderMembersTelemetry:(...args)=>renderMembersTelemetry(...args),renderInvites:(...args)=>renderInvites(...args),terminalScreenReaderEnabled:(...args)=>terminalScreenReaderEnabled(...args),setTerminalScreenReader:(...args)=>setTerminalScreenReader(...args),setupTerminal:(...args)=>setupTerminal(...args),select:(...args)=>select(...args),hbxWorkbench,openPreviewTab:(...args)=>openPreviewTab(...args),openPreviewNewWindow:(...args)=>openPreviewNewWindow(...args),safePreviewURL:(...args)=>safePreviewURL(...args),validatePreviewPort:(...args)=>validatePreviewPort(...args),normalizePreviewPath:(...args)=>normalizePreviewPath(...args),sandboxPorts:(...args)=>sandboxPorts(...args),renderPorts:(...args)=>renderPorts(...args),setCenterMenuOpen:(...args)=>setCenterMenuOpen(...args),membersState,invitesState,pendingInvite});', context);
  vm.runInContext('Object.assign(testing, {market, loadMarket, showPlugin, resetMarket, openQuick, openRotation, pickMount, renderPicker, beginWorkspaceTransition, openStorage, loadStorage, disableActions, storageState, storageEditor, storageDetails, storageProfilePayload, readMountRows, mountRows, renderMounts, nodeSupportsBDS, nodeBDSEligible, volumeDeletable, volumeAttachable, volumeRecoverEligible, volumesState, createVolumeState, loadVolumes, renderVolumes, resetVolumes, openVolumeCreate, openVolumeRecover, syncCreateDiskMode, loadCreateVolumes, createDiskChoice});', context);
  return Object.assign(context.testing, {document, stored});
}
function terminal() { return {id: 'test-session', closed: false, ready: true, pendingBytes: 0, sending: Promise.resolve(), abort: new AbortController(), term: {options: {}}, observer: {disconnect() {}}}; }

function onboardingOwner(ui) {
  ui.app.authorized = ui.app.connected = true; ui.app.authMode = 'sso'; ui.app.user = {subject: 'admin', role: 'owner', project: 'test-project'};
  ui.nodePair.origin = 'https://sandbox.example:9443';
}
function pairingSession(overrides = {}) {
  return {id: 'pair-test', state: 'claimed', project: 'test-project', expires_at: new Date(Date.now() + 600000).toISOString(), limits: {max_vcpu: 4, max_memory_mib: 4096, max_vms: 2, max_disk_gib: 20, min_free_disk_gib: 20}, claims: [{attempt_id: 'attempt-test', name: 'studio', hostname: 'Research Mac', os: 'darwin', arch: 'arm64', fingerprint: 'ab'.repeat(32), verification_code: '123-456'}], ...overrides};
}
test('node installer commands contain only the chosen HTTPS origin and public pairing ID', () => {
  const ui = load();
  const command = ui.nodePairCommand('https://sandbox.example:9443', 'pair-test');
  assert.equal(command, "curl -fsSL 'https://sandbox.example:9443/downloads/install.sh' | sh -s -- --connect --server 'https://sandbox.example:9443' --pair 'pair-test'");
  assert.equal(ui.nodePairCommand('https://sandbox.example:9443', 'pair-test', true), "hbx node connect --server 'https://sandbox.example:9443' --pair 'pair-test'");
  for (const origin of ['http://sandbox.example', 'https://user:secret@sandbox.example', 'https://sandbox.example/path', 'https://sandbox.example/?token=x']) assert.equal(ui.nodePairCommand(origin, 'pair-test'), '');
  assert.equal(ui.nodePairCommand('https://sandbox.example', 'pair-test;echo secret'), '');
});
test('new project nodes require runtime readiness and verified access, while legacy nodes keep their contract', () => {
  const ui = load(); const node = {online: true, revoked: false, capabilities: [{runtime: 'mac-vz', available: true, network_isolation: true}]};
  assert.equal(ui.usableNode(node), true);
  node.owner_kind = 'project'; assert.equal(ui.usableNode(node), false);
  node.status = {phase: 'ready'}; assert.equal(ui.usableNode(node), false);
  node.access_verified_at = new Date().toISOString(); assert.equal(ui.usableNode(node), false);
  node.access_lease_epoch = 2; assert.equal(ui.usableNode(node), true);
  node.lease_epoch = 3; assert.equal(ui.usableNode(node), false);
  node.lease_epoch = 2; node.status.phase = 'failed'; assert.equal(ui.usableNode(node), false);
  node.status.phase = 'ready'; node.revoked = true; assert.equal(ui.usableNode(node), false);
});

function linuxNode(arch, overrides = {}) {
  return {id: 'linux-' + arch, name: 'Linux ' + arch, online: true, revoked: false,
    project: 'test-project', owner: 'admin',
    capabilities: [{runtime: 'mac-vz', arch, available: false, network_isolation: false},
      {runtime: 'linux-firecracker', arch, available: true, network_isolation: true}],
    creation: {runtime: 'linux-firecracker', arch, environment_id: 'ubuntu-24-04-' + arch}, ...overrides};
}
test('node version changes invalidate rows and details without changing admission', () => {
  const ui = load(); onboardingOwner(ui);
  const node = linuxNode('amd64', {status: {phase: 'ready', agent_version: 'wp1a-v2'}});
  ui.app.data = {nodes: [node], sandboxes: [], operations: []};
  ui.app.computer = node.id; ui.node('computer-dialog').open = true;
  ui.renderNodes();
  assert.doesNotMatch(treeText(ui.node('node-cards')), /wp1a/);
  for (const [state, label] of [['available', '有更新'], ['security', '待安全修复'], ['compatibility', '兼容观测'], ['current', '最新']]) {
    node.version_summary = {running_version: 'v1.1.0', recommended_version: 'v1.2.0', state, drain_deadline: '2027-02-28T01:02:03Z', would_block: state === 'compatibility'};
    ui.renderNodes();
    assert.match(treeText(ui.node('node-cards')), /v1\.1\.0 → v1\.2\.0/);
    assert.ok(treeText(ui.node('node-cards')).includes(label));
    assert.ok(treeText(ui.node('computer-body')).includes(label));
    assert.match(treeText(ui.node('computer-body')), /2027-02-28T01:02:03Z/);
    assert.equal(ui.usableNode(node), true);
  }
});
test('node details only show a safe digest and advisory for a known release', () => {
  const ui = load(); onboardingOwner(ui);
  const node = linuxNode('amd64', {status: {phase: 'ready', agent_version: 'v1.0.0'}});
  ui.app.data = {nodes: [node], sandboxes: [], operations: []};
  ui.app.computer = node.id; ui.node('computer-dialog').open = true;
  function details(running_version, digest_prefix, would_block) {
    node.version_summary = {running_version, digest_prefix, would_block, state: 'compatibility'};
    ui.renderNodes();
    return treeText(ui.node('computer-body'));
  }
  const digest = 'abcdef012345';
  const good = details('v1.2.3-rc.1', digest, true);
  assert.match(good, /SHA-256 前缀/);
  assert.match(good, /abcdef012345/);
  assert.match(good, /仅观测/);
  for (const value of ['unknown', '', null, 'dev', 'wp1a-v2', 'v1.2.03', 'v1.2.3-rc.01', 'v1.2.3-dirty']) {
    assert.doesNotMatch(details(value, digest, true), /SHA-256 前缀|abcdef012345|仅观测/);
  }
  for (const value of ['private/path', 'abcdef01234', 'abcdef0123456', 'ABCDEF012345', 123456789012, [digest]]) {
    assert.doesNotMatch(details('v1.2.3', value, 'true'), /SHA-256 前缀|仅观测/);
  }
});
test('approved Linux nodes enable creation for both supported architectures', () => {
  const ui = load(); onboardingOwner(ui);
  ui.app.data = {nodes: [linuxNode('arm64'), linuxNode('amd64')], sandboxes: [], storage: []};
  ui.renderMetrics();
  assert.equal(ui.node('create-open').disabled, false);
  for (const node of ui.app.data.nodes) assert.equal(ui.usableNode(node), true);
});
test('creation requires an approved profile matching an available isolated runtime', () => {
  const ui = load();
  for (const node of [linuxNode('arm64', {creation: null}), linuxNode('arm64', {online: false}),
    linuxNode('amd64', {revoked: true}), linuxNode('arm64', {creation: {runtime: 'mac-vz', arch: 'arm64'}}),
    linuxNode('arm64', {creation: {runtime: 'linux-firecracker', arch: 'amd64'}}),
    linuxNode('amd64', {capabilities: [{runtime: 'linux-firecracker', arch: 'amd64', available: true, network_isolation: false}]})]) {
    assert.equal(ui.usableNode(node), false);
  }
});
test('Linux creation does not bypass project-node readiness and access checks', () => {
  const ui = load(); const node = linuxNode('arm64', {owner_kind: 'project'});
  assert.equal(ui.usableNode(node), false);
  node.status = {phase: 'ready'}; assert.equal(ui.usableNode(node), false);
  node.access_verified_at = new Date().toISOString(); node.access_lease_epoch = 2;
  assert.equal(ui.usableNode(node), true);
  node.lease_epoch = 3; assert.equal(ui.usableNode(node), false);
});
for (const [runtime, arch] of [['linux-firecracker', 'amd64'], ['linux-firecracker', 'arm64'], ['mac-vz', 'arm64']]) {
  test(`managed ${runtime}/${arch} can probe before creation and must reverify a new lease`, async () => {
    const ui = load({crypto: {randomUUID: () => 'managed-create'}}); onboardingOwner(ui);
    const node = linuxNode(arch, {owner_kind: 'project', creation: null, access_lease_epoch: 0, lease_epoch: 2,
      status: {phase: 'ready', platform: runtime === 'mac-vz' ? 'darwin' : 'linux', arch}});
    if (runtime === 'mac-vz') node.capabilities = [{runtime, arch, available: true, network_isolation: true}];
    ui.app.data = {nodes: [node], sandboxes: [], operations: [], storage: []};
    const drawer = () => {
      ui.renderComputer(node);
      const action = name => ui.node('computer-actions').children.find(button => button.id === `node-${name}-${node.id}`);
      assert.equal(action('probe').disabled, false);
      return action('create');
    };
    assert.equal(ui.nodeRuntimeReady(node), true);
    assert.equal(ui.nodeCreation(node), null);
    assert.equal(drawer().disabled, true);
    if (runtime === 'linux-firecracker') {
      assert.equal(String(ui.computerParts(node).runtime), runtime + ' · ' + arch);
      const offline = node.capabilities.map(c => ({...c, available: false}));
      assert.equal(String(ui.computerParts({...node, capabilities: offline}).runtime), runtime + ' · ' + arch);
    }
    ui.renderMetrics(); assert.equal(ui.node('create-open').disabled, true);
    const session = () => {
      const enrollment = {...node}; delete enrollment.creation;
      return pairingSession({state: 'enrolled', node_id: node.id, node: enrollment});
    };
    assert.equal(ui.nodeCreation(session().node).runtime, runtime);
    ui.setNodePairSession(session(), true); ui.node('node-dialog').showModal();
    assert.equal(ui.node('node-pair-create').disabled, true);
    const probes = [], creates = [];
    ui.setAPI(async (path, body) => {
      if (path === '/api/sandboxes') creates.push(body);
      if (path === '/api/enrollment-sessions/pair-test') return session();
      if (path === '/api/state') return ui.app.data;
      if (path !== '/api/nodes/' + node.id + '/probe' || !body) throw Error(path);
      probes.push(node.lease_epoch);
      node.access_verified_at = new Date().toISOString(); node.access_lease_epoch = node.lease_epoch;
      assert.equal(ui.usableNode(node), false);
      node.creation = {runtime, arch}; return {ok: true};
    });
    await ui.pollNodePair();
    assert.deepEqual(probes, [2]); assert.equal(ui.nodePair.probeError, '');
    assert.equal(drawer().disabled, false); assert.equal(ui.node('node-pair-create').disabled, false);
    ui.openCreate(node.id); assert.equal(ui.node('create-submit').disabled, true);
    ui.node('exit-offline').checked = true; ui.node('exit-offline').events.get('change')(); assert.equal(ui.node('create-submit').disabled, false);
    ui.app.data.nodes.push(linuxNode(arch, {id: 'another'}));
    node.lease_epoch++;
    await ui.node('create-form').events.get('submit')({preventDefault() {}});
    assert.equal(creates.length, 0);
    node.creation = null; ui.renderMetrics();
    assert.equal(drawer().disabled, true); assert.equal(ui.node('create-submit').disabled, true);
    assert.equal(ui.node('node-pair-create').disabled, true);
    await ui.pollNodePair(); assert.deepEqual(probes, [2, 3]);
    assert.equal(ui.usableNode(node), true);
    node.lease = {epoch: 4}; assert.equal(ui.usableNode(node), false);
    assert.equal(drawer().disabled, true);
    ui.closeNodePair();
  });
}

test('create dialog selects the approved node runtime and architecture', () => {
  const ui = load({crypto: {randomUUID: () => 'create-regression-request'}}); onboardingOwner(ui);
  ui.app.data = {nodes: [linuxNode('arm64'), linuxNode('amd64'), linuxNode('arm64', {id: 'unapproved', creation: null})]};
  ui.openCreate('linux-amd64');
  assert.equal(ui.node('create-dialog').open, true);
  assert.equal(ui.node('vm-node').value, 'linux-amd64');
  assert.deepEqual(Array.from(ui.node('vm-node').children, option => option.value), ['linux-arm64', 'linux-amd64']);
  assert.match(ui.node('vm-node').children[0].textContent, /linux-firecracker \/ arm64/);
  assert.match(ui.node('vm-node').children[1].textContent, /linux-firecracker \/ amd64/);
});

test('only the current SSO owner can open node enrollment controls', () => {
  const ui = load(); onboardingOwner(ui); ui.renderAdminControls();
  assert.equal(ui.node('node-add-open').hidden, false); assert.equal(ui.node('node-add-open').disabled, false);
  ui.app.user.role = 'operator'; ui.renderAdminControls(); assert.equal(ui.node('node-add-open').hidden, true);
  ui.app.user.role = 'owner'; ui.app.authMode = 'local-demo'; ui.renderAdminControls(); assert.equal(ui.node('node-add-open').hidden, true);
});
test('node approval requires explicit key confirmation and binds the exact selected fingerprint and limits', async () => {
  const ui = load(); onboardingOwner(ui); ui.setNodePairSession(pairingSession(), true);
  const calls = []; let finish;
  ui.setAPI((path, body) => { calls.push({path, body}); return new Promise(resolve => { finish = resolve; }); });
  await ui.approveNodePair(); assert.equal(calls.length, 0);
  ui.node('node-key-confirm').checked = true; ui.node('node-limit-memory').value = '8';
  const first = ui.approveNodePair(); const duplicate = ui.approveNodePair(); await duplicate;
  assert.equal(calls.length, 1); assert.equal(calls[0].path, '/api/enrollment-sessions/pair-test/approve');
  assert.equal(calls[0].body.fingerprint, 'ab'.repeat(32)); assert.equal(calls[0].body.attempt_id, 'attempt-test'); assert.equal(calls[0].body.limits.max_memory_mib, 8192);
  finish(pairingSession({state: 'approved', approved_attempt_id: 'attempt-test'})); await first;
  assert.equal(ui.nodePair.session.state, 'approved'); assert.equal(ui.node('node-pair-create').hidden, true);
});
test('a changed candidate invalidates key confirmation and approval errors preserve entered resource limits', async () => {
  const ui = load(); onboardingOwner(ui); ui.setNodePairSession(pairingSession(), true); ui.node('node-key-confirm').checked = true;
  ui.setNodePairSession(pairingSession({claims: [{...pairingSession().claims[0], attempt_id: 'attempt-new', fingerprint: 'cd'.repeat(32)}]}));
  assert.equal(ui.node('node-key-confirm').checked, false);
  ui.node('node-key-confirm').checked = true; ui.node('node-limit-cpu').value = '6';
  ui.setAPI(async () => { throw new Error('response lost; check status'); }); await ui.approveNodePair();
  assert.equal(ui.nodePair.session.state, 'claimed'); assert.equal(ui.node('node-limit-cpu').value, '6'); assert.match(ui.node('node-pair-error').textContent, /response lost/); assert.equal(ui.node('node-pair-create').hidden, true);
});
test('closing pairing preserves progress and never cancels or revokes a device', async () => {
  const ui = load(); onboardingOwner(ui); ui.setNodePairSession(pairingSession(), true); ui.node('node-dialog').showModal();
  let writes = 0; ui.setAPI(async () => { writes++; }); ui.closeNodePair();
  assert.equal(ui.node('node-dialog').open, false); assert.equal(ui.nodePair.session.id, 'pair-test'); assert.equal(writes, 0);
  ui.setNodePairSession(pairingSession({state: 'enrolled', node_id: 'node-test'})); await ui.cancelNodePair(); assert.equal(writes, 0);
});
test('enrollment success alone never enables first VM creation', () => {
  const ui = load(); onboardingOwner(ui); ui.setNodePairSession(pairingSession({state: 'enrolled', node_id: 'node-test', node: {id: 'node-test', owner_kind: 'project', last_seen: new Date().toISOString(), status: {phase: 'preparing'}, capabilities: []}}), true);
  assert.equal(ui.node('node-pair-create').hidden, true); assert.equal(ui.node('node-pair-create').disabled, true);
  assert.match(ui.node('node-result-title').textContent, /准备/);
});

test('UTF-8 terminal bytes survive base64 transport', () => {
  const ui = load(); const data = new TextEncoder().encode('研究员\r\x03\x1b[A');
  assert.deepEqual(Array.from(ui.decodeBytes(ui.encodeBytes(data))), Array.from(data));
});
test('large paste uses bounded serialized chunks without changing bytes', async () => {
  const ui = load(); const t = terminal(); const calls = []; let active = 0;
  ui.setAPI(async (path, body) => { active++; assert.equal(active, 1); await new Promise(resolve => setTimeout(resolve, 1)); calls.push({path, body}); active--; });
  const data = new TextEncoder().encode('样本'.repeat(800) + '\x03');
  ui.sendInput(t, data); await t.sending;
  assert.equal(calls.length, Math.ceil(data.length / 1536));
  const chunks = calls.map(call => { assert.match(call.path, /\/input$/); const bytes = Buffer.from(call.body.data, 'base64'); assert.ok(bytes.length <= 1536); return bytes; });
  assert.deepEqual(Buffer.concat(chunks), Buffer.from(data)); assert.equal(t.pendingBytes, 0);
});
test('input failure closes session and does not replay queued input', async () => {
  const ui = load(); const t = terminal(); const calls = []; ui.app.terminal = t;
  ui.setAPI(async path => { calls.push(path); if (path.endsWith('/input')) throw new Error('lost response'); });
  ui.sendInput(t, new TextEncoder().encode('x'.repeat(4000))); await t.sending;
  assert.equal(t.closed, true); assert.equal(t.term.options.disableStdin, true);
  assert.equal(calls.filter(path => path.endsWith('/input')).length, 1);
  assert.equal(calls.filter(path => path.endsWith('/close')).length, 1);
});
test('closed or not-ready sessions cannot receive input', async () => {
  const ui = load(); let calls = 0; ui.setAPI(async () => { calls++; });
  const t = terminal(); t.ready = false; ui.sendInput(t, new Uint8Array([3])); await t.sending;
  t.ready = true; t.closed = true; ui.sendInput(t, new Uint8Array([3])); await t.sending;
  assert.equal(calls, 0);
});

test('filesystem capacities use IEC units through PiB and reject missing values', () => {
  const ui = load();
  assert.equal(ui.bytes(0), '0 B');
  assert.equal(ui.bytes(1024), '1.0 KiB');
  assert.equal(ui.bytes(1024 ** 3), '1.0 GiB');
  assert.equal(ui.bytes(1024 ** 4), '1.0 TiB');
  assert.equal(ui.bytes(1024 ** 5), '1.0 PiB');
  assert.equal(ui.bytes(undefined), '—');
  assert.equal(ui.bytes(-1), '—');
});


test('SSO login discovery exposes only the same-origin login route', async () => {
  const ui = load(); ui.setAPI(async () => ({mode: 'sso', login_url: '/auth/login'}));
  await ui.discoverLogin();
  assert.equal(ui.app.authMode, 'sso'); assert.equal(ui.node('login-panel').hidden, false);
  assert.equal(ui.node('identity-name').textContent, '尚未登录');
  const other = load(); other.setAPI(async () => ({mode: 'sso', login_url: 'https://untrusted.test/login'}));
  await other.discoverLogin(); assert.equal(other.app.authMode, 'local-demo');
});
test('SSO profile uses text, GitHub handle priority, safe https avatar fallback, and clears subject on logout', () => {
  const ui = load();
  ui.showSSO({subject: '<img src=x>', role: 'operator', project: 'public-beta'});
  assert.equal(ui.node('identity-name').textContent, '已登录用户');
  assert.equal(ui.node('identity-name').title, '<img src=x>');
  assert.match(ui.node('identity-role').textContent, /public-beta · 操作员/);
  assert.doesNotMatch(ui.node('environment-note').textContent, /企业/);
  ui.showSSO({subject: 'CggyMTAyMTIzNA==', role: 'owner', project: 'default'});
  assert.equal(ui.node('identity-name').textContent, '已登录用户');
  ui.showSSO({subject: 'CggyMTAyMTIzNA==', preferred_username: 'Airine', name: 'Aaron', email: 'a@example.test', picture: 'https://avatars.githubusercontent.com/u/1?v=4', role: 'owner', project: 'default'});
  assert.equal(ui.node('identity-name').textContent, '@Airine');
  assert.equal(ui.node('identity-avatar').children.length, 1);
  assert.equal(ui.node('identity-avatar').children[0].tagName, 'IMG');
  assert.equal(ui.node('identity-avatar').children[0].src, 'https://avatars.githubusercontent.com/u/1?v=4');
  assert.equal(ui.node('identity-avatar').children[0].referrerPolicy, 'no-referrer');
  ui.node('identity-avatar').children[0].events.get('error')();
  assert.equal(ui.node('identity-avatar').children.length, 0);
  assert.equal(ui.node('identity-avatar').textContent, 'A');
  ui.showSSO({subject: 'opaque-id', name: '<img src=x>', picture: 'javascript:alert(1)', role: 'operator', project: 'public-beta'});
  assert.equal(ui.node('identity-name').textContent, '<img src=x>');
  assert.equal(ui.node('identity-name').children.length, 0);
  assert.equal(ui.node('identity-avatar').children.length, 0);
  assert.equal(ui.node('logout').hidden, false); assert.equal(ui.node('login-panel').hidden, true);
  ui.showSSO(null); assert.equal(ui.app.user, null); assert.equal(ui.node('logout').hidden, true);
  assert.equal(ui.node('identity-name').textContent, '尚未登录');
  assert.equal(ui.node('identity-name').title, '');
  assert.doesNotMatch(ui.node('identity-role').textContent, /企业|GitHub/);
  assert.doesNotMatch(ui.node('environment-note').textContent, /已认证|GitHub/);
});
test('safeAvatarURL enforces Track 1 raw-string bounds, disallowed chars, and https hostname', () => {
  const ui = load();
  assert.equal(ui.safeAvatarURL('https://avatars.githubusercontent.com/u/1?v=4'), 'https://avatars.githubusercontent.com/u/1?v=4');
  const maxUrl = 'https://a.test/' + 'x'.repeat(512 - 'https://a.test/'.length);
  assert.equal(ui.safeAvatarURL(maxUrl), maxUrl);
  const bad = [
    '', null, undefined,
    maxUrl + 'x',
    'https://a.test/' + '😀'.repeat(500),
    ' https://a.test/a', 'https://a.test/a ', 'https://a.test/a b',
    'https://a.test/\na', 'https://a.test/\ta', 'https://a.test/\ra',
    'https://a.test/\x01a', 'https://a.test/\x7fa', 'https://a.test/\u200ba', 'https://a.test/\u202ea', 'https://a.test/\ufeffa',
    'https://a.test\\b', 'https://@a.test/a', 'https://user:pass@a.test/a', 'https://a.test/@user',
    'http://a.test/a', 'javascript:alert(1)', 'data:image/png;base64,AA==', 'https:///no-host',
  ];
  for (const value of bad) assert.equal(ui.safeAvatarURL(value), '', String(value));
});
test('parseSupportedTargets distinguishes legacy single-Mac from explicit empty or unknown targets', () => {
  const ui = load();
  assert.deepEqual(Array.from(ui.parseSupportedTargets({version: 'v1', release: {payload: 'abc'}})), ['darwin/arm64']);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({supported_targets: ['darwin/arm64']})), ['darwin/arm64']);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({supported_targets: ['linux/amd64']})), ['linux/amd64']);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({supported_targets: ['darwin/arm64', 'linux/arm64']})), ['darwin/arm64', 'linux/arm64']);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({supported_targets: ['darwin/arm64', 'linux/amd64', 'linux/arm64', 'invalid']})), ['darwin/arm64', 'linux/amd64', 'linux/arm64']);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({supported_targets: []})), []);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({supported_targets: ['windows/amd64', 'freebsd/arm64']})), []);
  assert.deepEqual(Array.from(ui.parseSupportedTargets(null)), []);
  assert.deepEqual(Array.from(ui.parseSupportedTargets({})), []);
});
test('node onboarding blocks command display, copy, and CLI toggle on unpublished targets and restores on published targets', async () => {
  const cases = [
    {name: 'single-mac', bootstrap: {supported_targets: ['darwin/arm64']}, published: 'darwin/arm64', unpublished: 'linux/amd64'},
    {name: 'legacy-mac', bootstrap: {version: 'v1', release: {payload: 'x'}}, published: 'darwin/arm64', unpublished: 'linux/arm64'},
    {name: 'single-linux', bootstrap: {supported_targets: ['linux/amd64']}, published: 'linux/amd64', unpublished: 'darwin/arm64'},
    {name: 'partial', bootstrap: {supported_targets: ['darwin/arm64', 'linux/arm64']}, published: 'linux/arm64', unpublished: 'linux/amd64'},
    {name: 'empty', bootstrap: {supported_targets: []}, published: null, unpublished: 'darwin/arm64'},
    {name: 'unknown', bootstrap: {supported_targets: ['windows/amd64']}, published: null, unpublished: 'linux/amd64'},
    {name: 'all-three', bootstrap: {supported_targets: ['darwin/arm64', 'linux/amd64', 'linux/arm64']}, published: 'linux/amd64', unpublished: null},
  ];
  for (const tc of cases) {
    const copied = [];
    const ui = load({location: {origin: 'https://app.hybridbox.singularity-x.ai'}, navigator: {clipboard: {writeText: async v => copied.push(v)}}});
    onboardingOwner(ui);
    ui.setAPI(async path => path === '/api/node-onboarding/bootstrap' ? tc.bootstrap : pairingSession({state: 'waiting', claims: []}));
    await ui.openNodePair();
    if (tc.unpublished) {
      ui.selectNodePlatform(tc.unpublished);
      assert.doesNotMatch(ui.node('node-install-command').textContent, /curl|hbx node connect/, tc.name);
      assert.match(ui.node('node-install-command').textContent, /暂无安装包|还没有命令/, tc.name);
      assert.equal(ui.node('node-command-copy').disabled, true, tc.name);
      assert.equal(ui.node('node-command-mode').disabled, true, tc.name);
      ui.node('node-command-mode').events.get('click')();
      assert.equal(ui.nodePair.installedCLI, false, tc.name);
      await ui.node('node-command-copy').events.get('click')();
      assert.equal(copied.length, 0, tc.name);
    }
    if (tc.published) {
      ui.selectNodePlatform(tc.published);
      assert.match(ui.node('node-install-command').textContent, /^curl -fsSL /, tc.name);
      assert.equal(ui.node('node-command-copy').disabled, false, tc.name);
      assert.equal(ui.node('node-command-mode').disabled, false, tc.name);
      if (tc.published.startsWith('linux/')) {
        assert.match(ui.node('node-platform-help').textContent, /\/dev\/kvm.*hbx node panic-stop <sandbox-id>/, tc.name);
      }
      await ui.node('node-command-copy').events.get('click')();
      assert.match(copied.at(-1), /^curl -fsSL /, tc.name);
      ui.node('node-command-mode').events.get('click')();
      assert.equal(ui.nodePair.installedCLI, true, tc.name);
      assert.match(ui.node('node-install-command').textContent, /^hbx node connect /, tc.name);
      await ui.node('node-command-copy').events.get('click')();
      assert.match(copied.at(-1), /^hbx node connect /, tc.name);
    }
  }
});
test('node onboarding handles double 503, stale waiting reopen without leaking old command, session-only 503, and 200 recovery', async () => {
  const err503 = msg => { const e = new Error(msg); e.status = 503; return e; };
  // 1. Initial double 503: bootstrap stops immediately, no enrollment-sessions call, no copy, retry visible
  const first = load({location: {origin: 'https://app.hybridbox.singularity-x.ai'}}); onboardingOwner(first);
  const firstCalls = [];
  first.setAPI(async path => { firstCalls.push(path); throw err503('unavailable'); });
  await first.openNodePair();
  assert.deepEqual(firstCalls, ['/api/node-onboarding/bootstrap']);
  assert.equal(first.node('node-command-section').hidden, true);
  assert.equal(first.node('node-install-command').textContent, '');
  assert.equal(first.node('node-command-copy').disabled, true);
  assert.equal(first.node('node-command-mode').disabled, true);
  assert.equal(first.node('node-pair-retry').hidden, false);
  assert.match(first.node('node-pair-error').textContent, /尚未配置或暂不可用/);
  assert.doesNotMatch(first.node('node-pair-error').textContent, /手动/);

  // 2. Existing waiting session -> close -> double 503 on reopen -> old command cleared & copy blocked -> 200 recovery re-verifies saved session
  const copied = [];
  const reopen = load({location: {origin: 'https://app.hybridbox.singularity-x.ai'}, navigator: {clipboard: {writeText: async v => copied.push(v)}}});
  onboardingOwner(reopen);
  let outage = false;
  const reopenCalls = [];
  reopen.setAPI(async path => {
    reopenCalls.push(path);
    if (outage) throw err503('service down');
    if (path === '/api/node-onboarding/bootstrap') return {supported_targets: ['darwin/arm64', 'linux/amd64']};
    return pairingSession({state: 'waiting', claims: []});
  });
  const origShowModal = reopen.node('node-dialog').showModal;
  reopen.node('node-dialog').showModal = function () {
    if (this.open) throw new Error('InvalidStateError: dialog already open');
    origShowModal.call(this);
  };
  await reopen.openNodePair();
  assert.match(reopen.node('node-install-command').textContent, /^curl -fsSL /);
  reopen.closeNodePair();
  outage = true;
  await reopen.openNodePair();
  assert.equal(reopen.node('node-command-section').hidden, true);
  assert.equal(reopen.node('node-install-command').textContent, '');
  assert.equal(reopen.node('node-command-copy').disabled, true);
  assert.equal(reopen.node('node-pair-retry').hidden, false);
  await reopen.node('node-command-copy').events.get('click')();
  assert.equal(copied.length, 0);
  outage = false;
  await reopen.retryNodePair();
  assert.ok(reopenCalls.includes('/api/enrollment-sessions/pair-test'));
  assert.equal(reopen.node('node-command-section').hidden, false);
  assert.match(reopen.node('node-install-command').textContent, /^curl -fsSL /);
  assert.equal(reopen.node('node-command-copy').disabled, false);
  assert.equal(reopen.node('node-pair-error').hidden, true);

  // 3. Bootstrap 200 + enrollment-sessions 503 reports transient pairing error, NOT unconfigured
  const sessionOnly = load({location: {origin: 'https://app.hybridbox.singularity-x.ai'}}); onboardingOwner(sessionOnly);
  sessionOnly.setAPI(async path => {
    if (path === '/api/node-onboarding/bootstrap') return {supported_targets: ['darwin/arm64']};
    throw err503('control unavailable');
  });
  await sessionOnly.openNodePair();
  assert.equal(sessionOnly.node('node-command-section').hidden, true);
  assert.equal(sessionOnly.node('node-command-copy').disabled, true);
  assert.equal(sessionOnly.node('node-pair-retry').hidden, false);
  assert.match(sessionOnly.node('node-pair-error').textContent, /配对服务暂时不可用/);
  assert.doesNotMatch(sessionOnly.node('node-pair-error').textContent, /尚未配置/);
});
test('approved or restored node session displays actual claim platform badge or hides badge when unknown', () => {
  const ui = load(); onboardingOwner(ui);
  ui.nodePair.supportedTargets = [];
  ui.setNodePairSession(pairingSession({
    state: 'approved',
    approved_attempt_id: 'attempt-linux',
    claims: [
      {attempt_id: 'attempt-mac', os: 'darwin', arch: 'arm64', name: 'mac', fingerprint: 'aa'.repeat(32), verification_code: '111-111'},
      {attempt_id: 'attempt-linux', os: 'linux', arch: 'arm64', name: 'arm-box', fingerprint: 'bb'.repeat(32), verification_code: '222-222'},
    ],
  }), true);
  assert.equal(ui.node('node-progress-section').hidden, false);
  assert.equal(ui.node('node-platform-badge').hidden, false);
  assert.equal(ui.node('node-platform-badge').textContent, 'Linux · ARM64 (KVM)');
  ui.setNodePairSession(pairingSession({state: 'approved', approved_attempt_id: 'missing', claims: []}), true);
  assert.equal(ui.node('node-platform-badge').hidden, true);
  assert.equal(ui.node('node-platform-badge').textContent, '');
});

test('viewer controls cannot enable guest execution or VM mutations', () => {
  const ui = load(); ui.app.authorized = true;
  assert.equal(ui.canWrite(), true);
  ui.showSSO({subject: 'reader', project: 'enterprise', role: 'viewer'});
  assert.equal(ui.canWrite(), false);
  ui.showSSO({subject: 'operator', project: 'enterprise', role: 'operator'});
  assert.equal(ui.canWrite(), true);
});


test('ending a session clears private files, VM data and terminal scrollback', () => {
  const ui = load(); let disposed = false; const t = terminal(); t.term.dispose = () => { disposed = true; };
  ui.app.terminal = t; ui.app.authorized = true; ui.app.csrf = 'secret'; ui.app.data = {sandboxes: [{id: 'private'}]};
  ui.app.files.set('private', {text: 'private'}); ui.app.mounts.set('private', {}); ui.node('preview-text').textContent = 'private';
  ui.app.fileSelection = {sandbox: 'private', path: '/workspace/private.txt'};
  ui.node('terminal-host').hidden = false; ui.node('terminal-empty').hidden = true;
  ui.node('detail-technical').textContent = 'private-generation'; ui.node('preview-name').title = '/workspace/private.txt';
  ui.node('file-search').value = 'private';
  ui.clearPrivateState();
  assert.equal(ui.app.data, null); assert.equal(ui.app.files.size, 0); assert.equal(ui.app.mounts.size, 0);
  assert.equal(ui.app.terminal, null); assert.equal(disposed, true); assert.equal(ui.node('preview-text').textContent, '');
  assert.equal(ui.app.authorized, false); assert.equal(ui.app.csrf, ''); assert.equal(ui.app.authEpoch, 1);
  assert.equal(ui.app.fileSelection, null); assert.equal(ui.node('terminal-host').hidden, true); assert.equal(ui.node('terminal-empty').hidden, false);
  assert.equal(ui.node('detail-technical').textContent, ''); assert.equal(ui.node('preview-name').title, '');
  assert.equal(ui.node('file-search').value, '');
});


test('late lifecycle rendering after session expiry tolerates cleared data', () => {
  const ui = load(); ui.clearPrivateState(); assert.doesNotThrow(() => ui.renderSandboxes());
});


test('instance search matches ID and node while omitting deleted resources', () => {
  const ui = load(); ui.app.data = {nodes: [{id:'node-a', name:'Mac Node', online:true}], operations: []};
  const boxes = [{id:'sbx-123', name:'research', node_id:'node-a', observed:'running', readiness:'ready'}, {id:'sbx-gone', name:'research-old', observed:'deleted'}];
  assert.equal(ui.filteredSandboxes(boxes, '123').length, 1);
  assert.equal(ui.filteredSandboxes(boxes, 'mac node').length, 1);
  assert.equal(ui.filteredSandboxes(boxes, 'missing').length, 0);
  assert.equal(ui.filteredSandboxes(boxes).length, 1);
});
test('status filters distinguish busy resources and offline-node uncertainty', () => {
  const ui = load(); ui.app.data = {nodes: [{id:'online', online:true}, {id:'offline', online:false}], operations:[{sandbox_id:'pending',state:'queued'}]};
  const boxes = [{id:'ready', node_id:'online', observed:'running',readiness:'ready'}, {id:'pending',node_id:'online',observed:'stopped'}, {id:'uncertain',node_id:'offline',observed:'running',readiness:'ready'}];
  assert.deepEqual(Array.from(ui.filteredSandboxes(boxes, '', 'pending'), box => box.id), ['pending']);
  assert.deepEqual(Array.from(ui.filteredSandboxes(boxes, '', 'attention'), box => box.id), ['uncertain']);
  assert.equal(ui.filteredSandboxes(boxes, '', 'stopped').length, 1);
});
test('deep links accept only declared views and tabs and never read bootstrap fragments', () => {
  const ui = load();
  assert.deepEqual(JSON.parse(JSON.stringify(ui.routeFromSearch('?view=nodes&instance=sbx-123&tab=files'))), {view:'nodes', sandbox:'sbx-123', tab:'files'});
  assert.deepEqual(JSON.parse(JSON.stringify(ui.routeFromSearch('?view=unknown&tab=https://invalid.example'))), {view:'sandboxes', sandbox:null, tab:'overview'});
});
test('refresh failure preserves data but disables changes and reports staleness', async () => {
  const ui = load(); ui.app.authorized = true; ui.app.connected = true;
  const prior = {sandboxes:[{id:'existing'}]}; ui.app.data = prior; ui.app.lastUpdated = new Date();
  ui.setAPI(async () => { throw new Error('network unavailable'); });
  await ui.refresh();
  assert.equal(ui.app.data, prior); assert.equal(ui.app.connected, false); assert.equal(ui.app.loading, false);
  assert.match(ui.node('connection').textContent, /连接中断/); assert.match(ui.node('refresh-note').textContent, /显示的是.*的状态/);
  assert.equal(ui.node('create-open').disabled, true); assert.equal(ui.node('refresh').disabled, false);
});

test('sidecar width stays usable and rejects malformed saved preferences', () => {
  const ui = load();
  assert.equal(ui.clampSidecarWidth(-100), 260);
  assert.equal(ui.clampSidecarWidth(900), 560);
  assert.equal(ui.clampSidecarWidth(420), 420);
  assert.equal(ui.clampSidecarWidth(NaN), 380);
  assert.equal(ui.clampSidecarWidth(Infinity), 380);
  assert.equal(ui.clampSidecarWidth(''), 380);
  assert.equal(ui.clampSidecarWidth(null), 380);
  ui.setSidecarWidth(900, true);
  assert.equal(ui.app.sidecarWidth, 560);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuenow'), '560');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuemax'), '560');
  assert.match(ui.node('workspace-split').style.getPropertyValue('--sidecar-width'), /^560px$/);
});

test('collapsing and expanding sidecar preserves live PTY and refits the same terminal', async () => {
  const ui = load(); const t = terminal(); let fits = 0, disposed = 0; const calls = [];
  t.fit = {fit() { fits++; }}; t.term.focus = () => {}; t.term.dispose = () => { disposed++; };
  ui.app.terminal = t; ui.node('terminal-host').hidden = false; ui.setAPI(async path => calls.push(path));
  ui.setSidecarCollapsed(true, {persist: true});
  assert.equal(ui.app.terminal, t); assert.equal(t.id, 'test-session'); assert.equal(t.closed, false);
  assert.equal(t.ready, true); assert.equal(t.abort.signal.aborted, false); assert.equal(disposed, 0);
  assert.equal(ui.node('workspace-split').classList.contains('sidecar-collapsed'), true);
  assert.equal(ui.node('sidecar-toggle').getAttribute('aria-expanded'), 'false');
  assert.equal(ui.stored.get('hbx.sidecarCollapsed'), '1');
  assert.equal(fits, 1);
  ui.setSidecarCollapsed(false, {persist: true});
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(ui.app.terminal, t); assert.equal(t.closed, false); assert.equal(fits, 2);
  assert.equal(ui.node('workspace-split').classList.contains('sidecar-collapsed'), false);
  assert.equal(ui.node('sidecar-toggle').getAttribute('aria-expanded'), 'true');
  assert.equal(ui.stored.get('hbx.sidecarCollapsed'), '0');
  assert.deepEqual(calls, []); assert.equal(disposed, 0);
});

test('hidden or zero-sized terminal never sends a meaningless fit', () => {
  const ui = load(); const t = terminal(); let fits = 0; t.fit = {fit() { fits++; }}; ui.app.terminal = t;
  ui.node('terminal-host').hidden = true; ui.fitTerminal(t); assert.equal(fits, 0);
  ui.node('terminal-host').hidden = false; ui.node('terminal-host').getBoundingClientRect = () => ({width: 0, height: 0});
  ui.fitTerminal(t); assert.equal(fits, 0);
});

test('sidecar keyboard separator changes width within bounds, toggles collapse and ignores other keys', () => {
  const ui = load(); let prevented = 0;
  const press = (key, extra = {}) => ui.resizeSidecarByKey({key, shiftKey: false, preventDefault() { prevented++; }, ...extra});
  press('Home'); assert.equal(ui.app.sidecarWidth, 260);
  press('ArrowRight'); assert.equal(ui.app.sidecarWidth, 260);
  press('End'); assert.equal(ui.app.sidecarWidth, 560);
  press('ArrowLeft'); assert.equal(ui.app.sidecarWidth, 560);
  press('ArrowRight', {shiftKey: true}); assert.equal(ui.app.sidecarWidth, 520);
  press('ArrowLeft'); assert.equal(ui.app.sidecarWidth, 536);
  const previous = ui.app.sidecarWidth, handled = prevented;
  press('Tab'); assert.equal(ui.app.sidecarWidth, previous); assert.equal(prevented, handled);
  press('Enter'); assert.equal(ui.app.sidecarCollapsed, true); assert.equal(ui.document.activeElement, ui.node('sidecar-toggle'));
  press(' '); assert.equal(ui.app.sidecarCollapsed, false);
});

test('file directory navigation stays inside the permitted root', () => {
  const ui = load();
  assert.equal(ui.parentDirectory({root: '/workspace', path: '/workspace/project/src'}), '/workspace/project');
  assert.equal(ui.parentDirectory({root: '/data', path: '/data/demo'}), '/data');
  assert.equal(ui.parentDirectory({root: '/data', path: '/data'}), null);
  assert.equal(ui.parentDirectory({root: '/data', path: '/database/private'}), null);
  assert.equal(ui.parentDirectory({path: '/workspace'}), null);
  assert.equal(ui.parentDirectory(null), null);
});

test('file search is case insensitive, directories sort first and source order is untouched', () => {
  const ui = load(); const record = {entries: [
    {name: 'hello10.txt', type: 'file'}, {name: 'z-dir', type: 'directory'},
    {name: 'Hello2.txt', type: 'file'}, {name: 'a-dir', type: 'dir'},
  ]};
  assert.deepEqual(Array.from(ui.filteredFileEntries(record), entry => entry.name), ['a-dir', 'z-dir', 'Hello2.txt', 'hello10.txt']);
  assert.deepEqual(Array.from(ui.filteredFileEntries(record, ' HELLO '), entry => entry.name), ['Hello2.txt', 'hello10.txt']);
  assert.equal(ui.filteredFileEntries(record, 'no-match').length, 0);
  assert.deepEqual(record.entries.map(entry => entry.name), ['hello10.txt', 'z-dir', 'Hello2.txt', 'a-dir']);
});

test('returning from a file preview clears its selection and restores list focus', () => {
  const ui = load(); const cached = {path: '/workspace', entries: [{name: 'hello.txt', type: 'file'}]};
  ui.app.selected = 'sandbox'; ui.app.files.set('sandbox', cached); ui.app.fileSelection = {sandbox: 'sandbox', path: '/workspace/hello.txt'};
  ui.node('file-preview').hidden = false; ui.node('file-workspace').classList.add('has-preview');
  ui.node('preview-text').textContent = 'private content'; ui.node('preview-name').title = '/workspace/hello.txt';
  ui.closeFilePreview({focus: true});
  assert.equal(ui.app.fileSelection, null); assert.equal(ui.node('file-preview').hidden, true);
  assert.equal(ui.node('file-workspace').classList.contains('has-preview'), false);
  assert.equal(ui.node('preview-text').textContent, ''); assert.equal(ui.node('preview-name').title, '');
  assert.equal(ui.node('file-selection-count').textContent, '1 项');
  assert.equal(ui.app.files.get('sandbox'), cached); assert.equal(ui.document.activeElement, ui.node('file-search'));
});

test('rerendering a directory retains its selected file preview', () => {
  const ui = load(); ui.app.selected = 'sandbox';
  const record = {path: '/workspace', root: '/workspace', entries: [{path: '/workspace/hello.txt', name: 'hello.txt', type: 'file', size: 10}]};
  ui.app.fileSelection = {sandbox: 'sandbox', path: '/workspace/hello.txt'};
  ui.node('file-preview').hidden = false; ui.node('preview-text').textContent = 'still reading';
  ui.renderFiles(record); ui.renderFiles(record);
  assert.equal(ui.node('file-preview').hidden, false); assert.equal(ui.node('preview-text').textContent, 'still reading');
  assert.equal(ui.app.fileSelection.path, '/workspace/hello.txt');
  assert.equal(ui.node('files-status').textContent, '');
  assert.equal(ui.node('file-selection-count').textContent, '1 项 · 已选择 1 个文件');
});

test('file footer shows filtered totals without repeating counts in the loading status', () => {
  const ui = load(); ui.app.selected = 'sandbox';
  const record = {path: '/workspace', root: '/workspace', entries: [
    {path: '/workspace/hello.txt', name: 'hello.txt', type: 'file'},
    {path: '/workspace/readme.md', name: 'readme.md', type: 'file'},
  ]};
  ui.app.files.set('sandbox', record); ui.node('files-status').textContent = '正在读取…';
  ui.node('file-search').value = 'hello'; ui.renderFiles(record);
  assert.equal(ui.node('file-selection-count').textContent, '1 / 2 项');
  assert.equal(ui.node('files-status').textContent, '');
  ui.node('file-search').value = ''; ui.renderFiles(record);
  assert.equal(ui.node('file-selection-count').textContent, '2 项');
});

function fileUI() {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true; ui.app.selected = 'file-vm';
  ui.app.data = {nodes: [{id: 'node', online: true}], sandboxes: [{id: 'file-vm', node_id: 'node', observed: 'running', desired: 'running', readiness: 'ready', generation: 1, boot_id: 'boot'}], operations: []};
  ui.node('detail-dialog').showModal();
  const roots = ['/workspace', '/data'].map(path => { const button = ui.document.createElement('button'); button.dataset.root = path; return button; });
  function descendants(node) { return (node.children || []).flatMap(child => [child, ...descendants(child)]); }
  ui.document.querySelectorAll = selector => selector.split(',').flatMap(part => {
    part = part.trim();
    if (part === '[data-root]') return roots;
    const match = part.match(/^#([\w-]+) (button|tr\[data-path\])$/);
    if (!match) return [];
    return descendants(ui.node(match[1])).filter(child => match[2] === 'button' ? child.tagName === 'BUTTON' : child.tagName === 'TR' && child.dataset.path);
  });
  ui.roots = roots;
  ui.record = {root: '/workspace', path: '/workspace/project', identity: JSON.stringify(['file-vm', 1, 'boot']), entries: [
    {name: 'data', path: '/workspace/project/data', type: 'directory'},
    {name: 'readme.txt', path: '/workspace/project/readme.txt', type: 'file'},
    {name: 'linked', path: '/workspace/project/linked', type: 'symlink'},
  ]};
  return ui;
}

test('delayed directory reads ignore duplicate browse and file-tab requests', async () => {
  const ui = fileUI(); const calls = []; let finish;
  ui.setAPI((path, body) => { calls.push({path, body}); return new Promise(resolve => { finish = resolve; }); });
  const first = ui.browse('/workspace/project');
  const duplicate = ui.browse('/data'); const extraRead = ui.browse('/workspace/project/readme.txt', 'read');
  ui.changeTab('overview'); ui.changeTab('files'); ui.changeTab('files');
  assert.equal(calls.length, 1); assert.equal(calls[0].body.path, '/workspace/project');
  assert.equal(ui.node('file-list').getAttribute('aria-busy'), 'true');
  assert.ok(ui.roots.every(button => button.disabled)); assert.equal(ui.node('files-refresh').disabled, true);
  finish(ui.record); await Promise.all([first, duplicate, extraRead]);
  assert.equal(ui.app.files.get('file-vm').path, '/workspace/project');
  assert.equal(ui.node('file-list').getAttribute('aria-busy'), 'false');
  assert.equal(ui.node('files-status').textContent, '');
  assert.ok(ui.roots.every(button => !button.disabled)); assert.equal(ui.node('files-refresh').disabled, false);
});

test('pending previews disable navigation and rows through cached rerenders, preserving symlinks', async () => {
  const ui = fileUI(); ui.app.files.set('file-vm', ui.record); ui.renderFiles(ui.record);
  const buttons = () => ui.document.querySelectorAll('#file-list button');
  assert.deepEqual(buttons().map(button => Boolean(button.disabled)), [false, true, false]);
  let finish; let calls = 0;
  ui.setAPI(() => { calls++; return new Promise(resolve => { finish = resolve; }); });
  const reading = ui.browse('/workspace/project/readme.txt', 'read');
  ui.changeTab('files'); ui.renderFiles(ui.record);
  assert.equal(ui.node('files-status').textContent, '正在读取…');
  for (const control of [...ui.roots, ...ui.document.querySelectorAll('#file-breadcrumbs button'), ...buttons(), ui.node('files-up'), ui.node('file-search')]) assert.equal(control.disabled, true);
  // Direct event invocation represents a click already queued before disabling.
  buttons()[0].events.get('click')(); ui.document.querySelectorAll('#file-breadcrumbs button')[0].events.get('click')();
  assert.equal(calls, 1);
  finish({path: '/workspace/project/readme.txt', text: 'confirmed content', size: 17}); await reading;
  assert.equal(ui.node('preview-text').textContent, 'confirmed content');
  assert.deepEqual(buttons().map(button => Boolean(button.disabled)), [false, true, false]);
  assert.equal(ui.node('files-up').disabled, false); assert.equal(ui.node('file-search').disabled, false);
});

test('a failed file request unlocks controls for one explicit retry', async () => {
  const ui = fileUI(); let reject; let calls = 0;
  ui.setAPI(() => { calls++; return new Promise((_, fail) => { reject = fail; }); });
  const reading = ui.browse('/workspace'); const duplicate = ui.browse('/workspace');
  assert.equal(calls, 1);
  reject(new Error('read failed')); await Promise.all([reading, duplicate]);
  assert.equal(calls, 1); assert.equal(ui.node('files-status').textContent, 'read failed');
  assert.equal(ui.app.busy.has('files:file-vm'), false); assert.ok(ui.roots.every(button => !button.disabled));
  ui.setAPI(async () => { calls++; return ui.record; }); await ui.browse('/workspace/project');
  assert.equal(calls, 2); assert.equal(ui.app.files.get('file-vm').path, '/workspace/project');
});

test('in-flight file reads stay isolated by sandbox and ignore stale identity or logout replies', async () => {
  const ui = fileUI(); const completions = [];
  ui.setAPI(() => new Promise(resolve => completions.push(resolve)));
  const first = ui.browse('/workspace/project');
  ui.app.data.sandboxes.push({...ui.app.data.sandboxes[0], id: 'another-vm'}); ui.app.selected = 'another-vm';
  const second = ui.browse('/workspace');
  assert.equal(completions.length, 2);
  completions[0](ui.record); await first;
  assert.equal(ui.app.files.has('file-vm'), false); assert.equal(ui.app.busy.has('files:another-vm'), true);
  ui.app.data.sandboxes[1].generation = 2;
  completions[1]({...ui.record, path: '/workspace'}); await second;
  assert.equal(ui.app.files.has('another-vm'), false); assert.equal(ui.app.busy.size, 0);
  const late = ui.browse('/workspace/private.txt', 'read'); ui.clearPrivateState();
  completions[2]({path: '/workspace/private.txt', text: 'private content'}); await late;
  assert.equal(ui.app.files.size, 0); assert.equal(ui.node('preview-text').textContent, '');
});

test('enterprise reauthentication keeps the current console route without carrying secrets', () => {
  const ui = load();
  const target = new URL(ui.loginLocation('/console/', '?instance=sbx-123&tab=files', 'expired'), 'https://sandbox.test');
  assert.equal(target.pathname, '/login');
  assert.equal(target.searchParams.get('next'), '/console/?instance=sbx-123&tab=files');
  assert.equal(target.searchParams.get('reason'), 'expired');
  assert.equal(ui.loginLocation('/console/', '?instance=private', 'signed-out'), '/login?reason=signed-out');
  assert.equal(new URL(ui.loginLocation('//evil.test', '?token=secret'), 'https://sandbox.test').searchParams.get('next'), '/console/');
});

function adminUI(role = 'owner', max = 2) {
  const ui = load(); ui.app.authorized = true; ui.app.connected = true;
  ui.app.data = {project: 'enterprise', nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: max, can_manage: true}, inventory: {scope: 'project', running: 2, stopped: 1, pending: 1, unresolved: 1, actual_running: 3, untracked_running: 1, allocated: 4, status: 'known', sources: [{name: 'test-mac', running: 3, stopped: 1, unknown: 0, instances: [{name: '<old-vm>', state: 'Running', managed: false}, {name: 'known-vm', state: 'Stopped', managed: true}]}]}};
  ui.showSSO({subject: 'admin@example.test', role, project: 'enterprise'}); return ui;
}
const submitEvent = {preventDefault() {}};

test('quota capability requires an authorized SSO owner and server capability', async () => {
  for (const role of ['viewer', 'operator', 'owner']) {
    const ui = adminUI(role); let calls = 0; ui.setAPI(async () => { calls++; return {limits: {max_vms: 2, can_manage: true}}; });
    assert.equal(ui.canManageLimits(), role === 'owner'); assert.equal(ui.node('limits-open').hidden, role !== 'owner');
    await ui.openLimits(); assert.equal(calls, role === 'owner' ? 1 : 0);
    ui.app.data.limits.can_manage = false; ui.renderAdminControls(); assert.equal(ui.canManageLimits(), false); assert.equal(ui.node('limits-open').disabled, true);
    await ui.openLimits(); assert.equal(calls, role === 'owner' ? 1 : 0);
  }
  const local = adminUI(); local.app.authMode = 'local-demo'; assert.equal(local.canManageLimits(), false);
  const signedOut = adminUI(); signedOut.app.authorized = false; assert.equal(signedOut.canManageLimits(), false);
});

test('unlimited and unknown quotas are never rendered as the old two-VM limit', () => {
  const ui = adminUI('owner', null); ui.renderMetrics();
  assert.equal(ui.node('metric-limit').textContent, '/ 不限数量');
  assert.equal(String(ui.quotaLabel(undefined)), '配额未知'); assert.equal(String(ui.quotaLabel(0)), '配额未知'); assert.equal(String(ui.quotaLabel(12)), '最多 12 台');
  assert.equal(ui.node('inventory-summary').hidden, false); assert.match(ui.node('inventory-counts').textContent, /运行 2.*处理中 1/);
  assert.match(ui.node('inventory-status').textContent, /1 个请求待核对/);
  ui.showSSO({subject: 'member', role: 'operator', project: 'enterprise'});
  assert.equal(ui.node('inventory-summary').hidden, true); assert.equal(ui.node('inventory-counts').textContent, '');
});

test('owner inventory search includes exact owner text without changing ordinary user scope', () => {
  const ui = adminUI(); const boxes = [{id: 'a', name: 'one', observed: 'running', owner: 'researcher@example.test'}];
  assert.equal(ui.filteredSandboxes(boxes, 'researcher@example.test').length, 1);
  ui.showSSO({subject: 'member', role: 'operator', project: 'enterprise'});
  assert.equal(ui.filteredSandboxes(boxes, 'researcher@example.test').length, 0);
});

test('quota dialog reads current server state, counts pending reservations and saves unlimited explicitly', async () => {
  const ui = adminUI(); const calls = []; let resolveRead;
  ui.setAPI((path, body) => { calls.push({path, body}); if (body === undefined) return new Promise(resolve => { resolveRead = resolve; }); return Promise.resolve({limits: {max_vms: body.max_vms, can_manage: true}}); });
  const opening = ui.openLimits(); assert.equal(ui.node('limits-dialog').open, true); assert.equal(ui.node('limits-save').disabled, true); assert.equal(ui.node('limits-mode').disabled, true);
  assert.match(ui.node('limits-usage-note').textContent, /处理中 1.*结果待核对 1/); assert.equal(ui.node('limits-allocated').textContent, '4 台');
  const source = ui.node('limits-sources').children[0]; assert.equal(source.children[1].children[0].textContent, '<old-vm>'); assert.equal(source.children[1].children[2].textContent, '未关联'); assert.equal(source.children[2].children[2].textContent, '当前工作空间');
  resolveRead({limits: {max_vms: 8, can_manage: true}}); await opening;
  assert.equal(ui.node('limits-max').value, '8'); assert.equal(ui.node('limits-save').disabled, false);
  ui.node('limits-mode').value = 'unlimited'; await ui.saveLimits(submitEvent);
  assert.equal(calls.length, 2); assert.equal(calls[1].path, '/api/admin/limits'); assert.deepEqual(JSON.parse(JSON.stringify(calls[1].body)), {max_vms: null});
  assert.equal(ui.app.data.limits.max_vms, null); assert.equal(ui.node('limits-dialog').open, false); assert.equal(ui.node('metric-limit').textContent, '/ 不限数量');
});

test('invalid quota values and repeat submits do not send duplicate writes', async () => {
  const ui = adminUI(); ui.node('limits-dialog').showModal(); let calls = 0, resolveSave;
  ui.setAPI(() => { calls++; return new Promise(resolve => { resolveSave = resolve; }); });
  for (const value of ['', '0', '-1', '1.5', '10001', 'NaN']) { ui.node('limits-mode').value = 'limited'; ui.node('limits-max').value = value; await ui.saveLimits(submitEvent); }
  assert.equal(calls, 0); assert.match(ui.node('limits-error').textContent, /1–10000/);
  ui.node('limits-max').value = '12'; const saving = ui.saveLimits(submitEvent);
  assert.equal(ui.node('limits-save').disabled, true); assert.equal(ui.node('limits-close').disabled, true); assert.equal(ui.node('limits-mode').disabled, true);
  await ui.saveLimits(submitEvent); assert.equal(calls, 1);
  resolveSave({limits: {max_vms: 12, can_manage: true}}); await saving; assert.equal(ui.app.data.limits.max_vms, 12);
});

test('quota write failure keeps the entered value and never claims success', async () => {
  const ui = adminUI(); ui.node('limits-dialog').showModal(); ui.node('limits-mode').value = 'limited'; ui.node('limits-max').value = '6';
  ui.setAPI(async () => { throw new Error('清单待核对'); }); await ui.saveLimits(submitEvent);
  assert.equal(ui.node('limits-dialog').open, true); assert.equal(ui.node('limits-max').value, '6'); assert.equal(ui.node('limits-error').hidden, false); assert.equal(ui.node('limits-error').textContent, '清单待核对');
  assert.equal(ui.node('limits-save').disabled, false); assert.equal(ui.app.data.limits.max_vms, 2); assert.equal(ui.app.limitsSubmitting, false);
});

test('quota read failure is visible and closing discards late read responses', async () => {
  const ui = adminUI(); ui.setAPI(async () => { throw new Error('读取失败'); }); await ui.openLimits();
  assert.equal(ui.node('limits-error').textContent, '读取失败');
  let resolveRead; ui.setAPI(() => new Promise(resolve => { resolveRead = resolve; })); const opening = ui.openLimits();
  ui.node('limits-cancel').events.get('click')(); resolveRead({limits: {max_vms: 27, can_manage: true}}); await opening;
  assert.equal(ui.node('limits-dialog').open, false); assert.equal(ui.app.data.limits.max_vms, 2);
});

test('logout clears administrator inventory and ignores a late quota write response', async () => {
  const ui = adminUI(); ui.node('limits-dialog').showModal(); ui.node('limits-mode').value = 'unlimited'; let resolveSave;
  ui.setAPI(() => new Promise(resolve => { resolveSave = resolve; })); const saving = ui.saveLimits(submitEvent);
  ui.clearPrivateState(); resolveSave({limits: {max_vms: null, can_manage: true}}); await saving;
  assert.equal(ui.app.data, null); assert.equal(ui.node('limits-dialog').open, false); assert.equal(ui.node('limits-open').hidden, true); assert.equal(ui.node('limits-sources').children.length, 0);
  assert.equal(ui.node('limits-usage-note').textContent, ''); assert.equal(ui.node('limits-max').value, ''); assert.equal(ui.node('limits-error').textContent, ''); assert.equal(ui.app.limitsSubmitting, false);
});

test('late snapshot cannot replace a successfully saved quota or repopulate a signed-out session', async () => {
  const ui = adminUI(); let resolveSnapshot;
  ui.setAPI(() => new Promise(resolve => { resolveSnapshot = resolve; })); const refreshing = ui.refresh();
  ui.app.data.limits = {max_vms: null, can_manage: true}; ui.app.limitsRevision++;
  resolveSnapshot({nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: 2, can_manage: true}}); await refreshing;
  assert.equal(ui.app.data.limits.max_vms, null);
  ui.setAPI(() => new Promise(resolve => { resolveSnapshot = resolve; })); const late = ui.refresh(); ui.clearPrivateState();
  resolveSnapshot({nodes: [], sandboxes: [{id:'private'}], operations: [], storage: [], limits: {max_vms: 9, can_manage: true}}); await late;
  assert.equal(ui.app.data, null); assert.equal(ui.node('limits-open').hidden, true);
});


test('live inventory refresh retains an open quota form and user input', () => {
  const ui = adminUI(); ui.node('limits-dialog').showModal(); ui.node('limits-mode').value = 'limited'; ui.node('limits-max').value = '24';
  ui.app.data.inventory.allocated = 7; ui.app.data.inventory.actual_running = 5; ui.renderAdminControls();
  assert.equal(ui.node('limits-allocated').textContent, '7 台'); assert.match(ui.node('limits-usage-note').textContent, /实际运行 5 台/);
  assert.equal(ui.node('limits-max').value, '24'); assert.equal(ui.node('limits-dialog').open, true);
});

function socketUI() {
  const sockets = [], terms = [], http = [];
  class Socket {
    constructor(url) { this.url = String(url); this.readyState = 0; this.bufferedAmount = 0; this.frames = []; this.closes = 0; sockets.push(this); }
    open() { this.readyState = 1; this.onopen?.({}); }
    send(data) { if (this.readyState !== 1) throw new Error('socket not open'); if (this.failSend) throw new Error('delivery unknown'); this.frames.push(JSON.parse(data)); }
    message(frame) { this.onmessage?.({data: typeof frame === 'string' ? frame : JSON.stringify(frame)}); }
    remoteClose() { this.readyState = 3; this.onclose?.({code:1006}); }
    close() { this.closes++; this.readyState = 3; this.onclose?.({code:1000}); }
  }
  class Xterm {
    constructor(options) { this.options = options; this.cols = 100; this.rows = 30; this.output = []; this.callbacks = []; this.textarea = {setAttribute() {}}; terms.push(this); }
    loadAddon() {} open() {} onData(fn) { this.data = fn; } onBinary(fn) { this.binary = fn; } onResize(fn) { this.resizing = fn; }
    resize(cols, rows) { this.cols = cols; this.rows = rows; this.resizing({cols, rows}); }
    focus() { this.focused = true; }
    write(data, done) { this.output.push(Buffer.from(data)); if (this.holdWrites) this.callbacks.push(done); else done(); }
    dispose() { this.disposed = true; }
  }
  const FitAddon = {FitAddon: class { fit() {} }};
  const ui = load({WebSocket: Socket, Terminal: Xterm, FitAddon, ResizeObserver: class { observe() {} disconnect() {} },
    window: {FitAddon, addEventListener() {}, matchMedia: () => ({matches:false})}, location: {href:'https://sandbox.example:9443/console/?instance=vm', protocol:'https:', host:'sandbox.example:9443'}});
  ui.app.authorized = true; ui.app.connected = true; ui.app.selected = 'vm'; ui.app.csrf = 'current-csrf';
  ui.app.data = {nodes:[{id:'node', online:true}], sandboxes:[{id:'vm', owner:'member', node_id:'node', generation:1, boot_id:'original', observed:'running', desired:'running', readiness:'ready'}], operations:[]};
  ui.showSSO({subject:'member', role:'operator', project:'company'});
  ui.setAPI(async (path, body) => { http.push({path, body}); throw new Error('enterprise must not use HTTP terminal fallback'); });
  return Object.assign(ui, {sockets, terms, http});
}
async function readySocket(ui) {
  await ui.connectTerminal(); assert.equal(ui.sockets.length, 1);
  const socket = ui.sockets[0]; socket.open(); socket.message({type:'ready'});
  await ui.app.terminal.receiving;
  return socket;
}

test('enterprise WebSocket authenticates its first frame and accepts individual onData key events without per-key HTTP waits', async () => {
  const ui = socketUI(); await ui.connectTerminal();
  assert.equal(ui.sockets.length, 1); const socket = ui.sockets[0]; const term = ui.terms[0];
  assert.equal(socket.url, 'wss://sandbox.example:9443/api/sandboxes/vm/terminal-stream');
  assert.equal(term.options.disableStdin, true); term.data('ignored'); assert.equal(socket.frames.length, 0);
  socket.open(); assert.deepEqual(socket.frames, [{type:'open', csrf:'current-csrf', cols:100, rows:30}]);
  term.data('ignored-before-ready'); assert.equal(socket.frames.length, 1);
  socket.message({type:'ready'}); await ui.app.terminal.receiving;
  assert.equal(term.options.disableStdin, false); assert.equal(term.focused, true);
  const keys = ['p','r','i','n','t','f',' ','研究员','\x7f','\x1b[A','\x03','\r'];
  for (const key of keys) term.data(key);
  assert.equal(socket.frames.length, keys.length + 1); assert.deepEqual(ui.http, []);
  assert.deepEqual(Buffer.concat(socket.frames.slice(1).map(frame => Buffer.from(frame.data, 'base64'))), Buffer.from(keys.join('')));
  assert.equal(term.output.length, 0, 'typing must never synthesize local echo');
  socket.message({type:'output', data:Buffer.from('guest echoed this').toString('base64')}); await ui.app.terminal.receiving;
  assert.equal(Buffer.concat(term.output).toString(), 'guest echoed this');
  await ui.stopTerminal();
});

test('a terminal that becomes ready late never takes the focus from where the person has gone on to type', async () => {
  const ui = socketUI(); await ui.connectTerminal(); const socket = ui.sockets[0]; socket.open();
  ui.node('sandbox-search').focus(); socket.message({type:'ready'}); await ui.app.terminal.receiving;
  assert.equal(ui.app.terminal.ready, true); assert.notEqual(ui.terms[0].focused, true);
  await ui.stopTerminal();
});

test('WebSocket paste and binary input stay byte-exact with bounded chunks and backpressure', async () => {
  const ui = socketUI(); const socket = await readySocket(ui); const term = ui.terms[0];
  const pasted = '样本'.repeat(700) + '\x03'; term.data(pasted); term.binary('\x00\xff');
  const inputs = socket.frames.filter(frame => frame.type === 'input').map(frame => Buffer.from(frame.data, 'base64'));
  assert.ok(inputs.every(chunk => chunk.length <= 1536));
  assert.deepEqual(Buffer.concat(inputs), Buffer.concat([Buffer.from(pasted), Buffer.from([0,255])]));
  socket.bufferedAmount = 65530; const before = socket.frames.filter(frame => frame.type === 'input').length;
  term.data('cannot-fit');
  assert.equal(ui.app.terminal.closed, true); assert.equal(term.options.disableStdin, true);
  assert.equal(socket.frames.filter(frame => frame.type === 'input').length, before);
  assert.equal(socket.closes, 1); assert.match(ui.node('terminal-message').textContent, /Unknown|未知|不会.*发/);
  assert.deepEqual(ui.http, []);
});

test('WebSocket output keeps rendering order and completes only after the final guest output', async () => {
  const ui = socketUI(); const socket = await readySocket(ui); const terminal = ui.app.terminal; const term = ui.terms[0]; term.holdWrites = true;
  socket.message({type:'output', data:Buffer.from('first').toString('base64')});
  socket.message({type:'output', data:Buffer.from('second').toString('base64')});
  socket.message({type:'exit', state:'completed', exit_code:7}); socket.remoteClose();
  await Promise.resolve(); assert.equal(term.output.length, 1); assert.notEqual(ui.node('terminal-status').textContent, '已退出 · 7');
  term.callbacks.shift()(); await new Promise(resolve => setImmediate(resolve));
  assert.equal(term.output.length, 2); term.callbacks.shift()(); await terminal.receiving;
  assert.equal(Buffer.concat(term.output).toString(), 'firstsecond'); assert.equal(ui.node('terminal-status').textContent, '已退出 · 7');
  assert.equal(terminal.closed, true); assert.equal(term.options.disableStdin, true); assert.deepEqual(ui.http, []);
});

test('WebSocket errors and missing exit are Unknown with no reconnect, HTTP fallback, or input replay', async () => {
  for (const failure of ['send', 'error', 'close', 'malformed']) {
    const ui = socketUI(); const socket = await readySocket(ui); const terminal = ui.app.terminal; const term = ui.terms[0];
    term.data('one');
    if (failure === 'send') { socket.failSend = true; term.data('two'); }
    if (failure === 'error') socket.onerror?.({});
    if (failure === 'close') socket.remoteClose();
    if (failure === 'malformed') socket.message('{bad json');
    await terminal.receiving; await new Promise(resolve => setImmediate(resolve));
    term.data('never-replay');
    assert.equal(terminal.closed, true, failure); assert.equal(term.options.disableStdin, true, failure);
    assert.match(ui.node('terminal-message').textContent, /Unknown|未知/, failure);
    assert.equal(socket.frames.filter(frame => frame.type === 'input').length, 1, failure);
    assert.equal(ui.sockets.length, 1); assert.deepEqual(ui.http, []);
  }
});

test('WebSocket output overload closes the terminal instead of growing an unbounded render queue', async () => {
  const ui = socketUI(); const socket = await readySocket(ui); const terminal = ui.app.terminal; const term = ui.terms[0]; term.holdWrites = true;
  const data = Buffer.alloc(65536, 65).toString('base64');
  for (let i = 0; i < 20; i++) socket.message({type:'output', data});
  assert.equal(terminal.closed, true); assert.equal(socket.closes, 1); assert.equal(term.options.disableStdin, true);
  assert.ok((terminal.pendingOutputBytes || 0) <= 1024 * 1024);
  assert.deepEqual(ui.http, []);
});

test('WebSocket folding keeps the same stream and resize bursts coalesce without blocking keyboard input', async () => {
  const ui = socketUI(); const socket = await readySocket(ui); const term = ui.terms[0];
  ui.setSidecarCollapsed(true); ui.setSidecarCollapsed(false); assert.equal(socket.closes, 0); assert.equal(ui.sockets.length, 1);
  term.resize(110,35); term.resize(120,40); term.resize(130,45); term.data('\x03');
  assert.equal(socket.frames.at(-1).type, 'input');
  await new Promise(resolve => setTimeout(resolve, 120));
  assert.deepEqual(socket.frames.filter(frame => frame.type === 'resize'), [{type:'resize', cols:130, rows:45}]);
  await ui.stopTerminal(); assert.equal(socket.closes, 1); assert.deepEqual(ui.http, []);
});

test('WebSocket disposal and logout cancel connecting or connected streams and discard late callbacks', async () => {
  for (const connected of [false, true]) {
    const ui = socketUI(); await ui.connectTerminal(); const socket = ui.sockets[0]; const terminal = ui.app.terminal; const term = ui.terms[0];
    if (connected) { socket.open(); socket.message({type:'ready'}); await terminal.receiving; }
    const oldOpen = socket.onopen, oldMessage = socket.onmessage;
    if (connected) ui.clearPrivateState(); else ui.disposeTerminal();
    assert.equal(socket.closes, 1); assert.equal(terminal.closed, true); assert.equal(term.disposed, true);
    const count = socket.frames.length;
    oldOpen?.({}); oldMessage?.({data:JSON.stringify({type:'output', data:Buffer.from('late private output').toString('base64')})});
    await terminal.receiving;
    assert.equal(socket.frames.length, count); assert.equal(term.output.length, 0); assert.equal(ui.app.terminal, null);
    assert.deepEqual(ui.http, []);
  }
});

function sharedUI(permission = 'owner', overrides = {}) {
  const ui = load(overrides); onboardingOwner(ui);
  ui.app.user = {subject: permission === 'owner' ? 'alice' : 'bob', role: 'operator', project: 'test-project'};
  const box = {id: 'sbx-shared', name: 'research', owner: 'alice', node_id: 'node-shared', generation: 1,
    observed: 'running', desired: 'running', readiness: 'ready', runtime: 'mac-vz',
    access: {view: true, use: permission !== 'view', manage: ['owner', 'manage'].includes(permission), share: permission === 'owner', delete: permission === 'owner'}};
  ui.app.data = {sandboxes: [box], nodes: [{id: box.node_id, name: 'studio', online: true}], operations: [], storage: []};
  ui.app.selected = box.id; ui.node('detail-dialog').showModal();
  return Object.assign(ui, {box});
}
function treeText(node) { return [node.textContent, ...node.children.map(treeText)].join(' '); }
function descendants(node) { return node.children.flatMap(child => [child, ...descendants(child)]); }
function shareMembers() { return [{subject: 'alice', role: 'operator'}, {subject: 'bob', role: 'operator'}, {subject: 'observer', role: 'viewer'}]; }

test('shared instance controls distinguish view, use and manage permissions', async () => {
  for (const permission of ['view', 'use', 'manage', 'owner']) {
    const ui = sharedUI(permission); const calls = []; ui.setAPI(async (...args) => { calls.push(args); return {}; });
    ui.renderDetail();
    assert.equal(ui.node('terminal-connect').disabled, permission === 'view', permission);
    assert.equal(ui.node('files-refresh').disabled, permission === 'view', permission);
    assert.equal(ui.node('detail-lifecycle').children[0].disabled, ['view', 'use'].includes(permission), permission);
    assert.equal(ui.node('share-open').hidden, permission !== 'owner', permission);
    assert.match(treeText(ui.node('detail-info')), /alice/);
    if (['view', 'use'].includes(permission)) { await ui.lifecycle(ui.box, 'stop'); assert.equal(calls.length, 0); }
  }
});

test('missing access preserves legacy owners but never grants another member permission', () => {
  const ui = sharedUI('use'); delete ui.box.access;
  assert.equal(ui.canAccess(ui.box, 'use'), false);
  assert.equal(ui.canAccess(ui.box, 'share'), false);
  ui.app.user.subject = 'alice'; assert.equal(ui.canAccess(ui.box, 'use'), true);
  ui.app.user.role = 'viewer'; assert.equal(ui.canAccess(ui.box, 'use'), false);
  ui.box.access = {view: true, use: true, manage: true, share: true};
  assert.equal(ui.canAccess(ui.box, 'manage'), false);
});

test('sharing dialog invites a selected member with explicit permission and can update then revoke it', async () => {
  const ui = sharedUI(); const calls = []; let shares = [];
  ui.setAPI(async (path, body) => {
    calls.push({path, body});
    if (path === '/api/members') return shareMembers();
    assert.ok(path.startsWith('/api/sandboxes/sbx-shared/shares'));
    if (body) shares = path.endsWith('/revoke') ? [] : [{subject: body.subject, permission: body.permission}];
    return {shares};
  });
  await ui.openShares();
  assert.equal(ui.node('share-dialog').open, true);
  assert.equal(ui.node('share-member').children.some(child => child.value === 'alice'), false);
  assert.equal(ui.node('share-member').children.some(child => child.value === 'bob'), true);
  ui.node('share-member').value = 'bob'; ui.node('share-permission').value = 'use';
  await ui.node('share-form').events.get('submit')({preventDefault() {}});
  assert.deepEqual(JSON.parse(JSON.stringify(calls.at(-1))), {path: '/api/sandboxes/sbx-shared/shares', body: {subject: 'bob', permission: 'use'}});
  assert.match(treeText(ui.node('share-list')), /bob/);
  const select = descendants(ui.node('share-list')).find(node => node.tagName === 'SELECT');
  select.value = 'manage';
  await descendants(ui.node('share-list')).find(node => node.textContent === '保存').events.get('click')();
  assert.equal(calls.at(-1).body.permission, 'manage');
  await descendants(ui.node('share-list')).find(node => node.textContent === '撤销').events.get('click')();
  assert.equal(calls.at(-1).path, '/api/sandboxes/sbx-shared/shares/revoke');
  assert.equal(calls.at(-1).body.subject, 'bob');
  assert.doesNotMatch(treeText(ui.node('share-list')), /bob/);
});

test('sharing cannot give a project viewer use or manage permission', async () => {
  const ui = sharedUI(); const writes = [];
  ui.setAPI(async (path, body) => { if (body) writes.push(body); return path === '/api/members' ? shareMembers() : {shares: []}; });
  await ui.openShares();
  ui.node('share-member').value = 'observer'; ui.node('share-permission').value = 'use';
  ui.node('share-member').events.get('change')();
  assert.equal(ui.node('share-permission').value, 'view');
  assert.equal(ui.node('share-permission').children.find(option => option.value === 'use').disabled, true);
  await ui.saveShare('observer', 'manage');
  assert.equal(writes.length, 0);
  assert.match(ui.node('share-error').textContent, /查看/);
});

test('a shared manager cannot list members or reshare through the dialog', async () => {
  const ui = sharedUI('manage'); const requests = [];
  ui.setAPI(async path => { requests.push(path); return []; });
  await ui.openShares(); await ui.saveShare('observer', 'view'); await ui.revokeShare('observer');
  assert.equal(requests.length, 0); assert.notEqual(ui.node('share-dialog').open, true);
});

test('logout and closed sharing dialogs discard delayed member and share responses', async () => {
  for (const action of ['logout', 'close', 'lost-access']) {
    const ui = sharedUI(); const resolvers = [];
    ui.setAPI(() => new Promise(resolve => resolvers.push(resolve)));
    const pending = ui.openShares();
    if (action === 'logout') ui.clearPrivateState();
    if (action === 'close') ui.closeShares();
    if (action === 'lost-access') { ui.box.access.share = false; ui.renderDetail(); }
    resolvers[0](shareMembers()); resolvers[1]({shares: [{subject: 'private-member', permission: 'use'}]}); await pending;
    assert.equal(ui.node('share-dialog').open, false, action);
    assert.equal(ui.node('share-list').children.length, 0, action);
    assert.equal(ui.node('share-member').children.length, 0, action);
  }
});

test('failed sharing mutations keep the prior grants and allow a deliberate retry', async () => {
  const ui = sharedUI();
  ui.setAPI(async (path, body) => { if (body) throw new Error('保存失败'); return path === '/api/members' ? shareMembers() : {shares: [{subject: 'bob', permission: 'use'}]}; });
  await ui.openShares(); await ui.saveShare('bob', 'manage');
  assert.match(treeText(ui.node('share-list')), /bob/);
  assert.match(ui.node('share-error').textContent, /保存失败/);
  assert.equal(descendants(ui.node('share-list')).find(node => node.textContent === '保存').disabled, false);
});

test('a revoked instance disappears and closes sharing and private file state after refresh', async () => {
  const ui = sharedUI();
  ui.setAPI(async path => path === '/api/members' ? shareMembers() : {shares: []});
  await ui.openShares(); ui.app.files.set(ui.box.id, {path: '/workspace', entries: []});
  ui.setAPI(async () => ({nodes: [], sandboxes: [], operations: [], storage: []}));
  await ui.refresh();
  assert.equal(ui.node('share-dialog').open, false);
  assert.equal(ui.app.files.has(ui.box.id), false);
  assert.equal(ui.app.selected, null);
});

test('downgrading a shared user to view closes terminal output and clears private file and mount state', async () => {
  const ui = socketUI(); const socket = await readySocket(ui); const term = ui.terms[0];
  ui.node('detail-dialog').showModal();
  ui.app.files.set('vm', {identity: JSON.stringify(['vm', 1, 'original']), path: '/workspace/private', entries: []});
  ui.app.mounts.set('vm', {identity: JSON.stringify(['vm', 1, 'original']), mounts: [{source: 'private-source'}]});
  ui.node('file-breadcrumbs').append({textContent: 'private-directory'});
  ui.app.data.sandboxes[0].access = {view: true, use: false, manage: false, share: false, delete: false};
  ui.renderDetail();
  assert.equal(socket.closes, 1); assert.equal(term.disposed, true);
  assert.equal(ui.app.terminal, null); assert.equal(ui.app.files.size, 0); assert.equal(ui.app.mounts.size, 0);
  assert.equal(ui.node('file-breadcrumbs').children.length, 0);
  assert.equal(ui.node('terminal-connect').disabled, true);
  assert.equal(ui.node('terminal-empty-connect').disabled, true);
});

test('a delayed share update cannot overwrite a reopened sharing dialog', async () => {
  const ui = sharedUI(); let resolveWrite;
  ui.setAPI(async (path, body) => {
    if (body) return new Promise(resolve => { resolveWrite = resolve; });
    return path === '/api/members' ? shareMembers() : {shares: []};
  });
  await ui.openShares(); const saving = ui.saveShare('bob', 'use');
  ui.closeShares(); await ui.openShares();
  resolveWrite({shares: [{subject: 'bob', permission: 'use'}]}); await saving;
  assert.doesNotMatch(treeText(ui.node('share-list')), /bob/);
  assert.equal(ui.node('share-feedback').hidden, true);
});

test('mount inspection completed after losing use permission cannot restore private details', async () => {
  const ui = sharedUI('use'); let resolve;
  ui.setAPI(() => new Promise(done => { resolve = done; }));
  const inspecting = ui.checkMounts();
  ui.box.access.use = false; ui.renderDetail(); ui.node('detail-dialog').close();
  resolve({state: 'completed', exit_code: 0, mounts: [{source: 'private-source'}]}); await inspecting;
  assert.equal(ui.app.mounts.has(ui.box.id), false);
  assert.doesNotMatch(treeText(ui.node('mount-status')), /private-source/);
});

test('project administrators cannot be selected or granted a lower explicit sharing permission', async () => {
  const ui = sharedUI(); const writes = [];
  ui.setAPI(async (path, body) => {
    if (body) writes.push(body);
    return path === '/api/members' ? [...shareMembers(), {subject: 'admin', role: 'owner'}] : {shares: []};
  });
  await ui.openShares();
  assert.equal(ui.node('share-member').children.some(option => option.value === 'admin'), false);
  ui.node('share-member').value = 'admin'; ui.node('share-member').events.get('change')();
  assert.equal(ui.node('share-save').disabled, true);
  await ui.saveShare('admin', 'view');
  assert.equal(writes.length, 0); assert.match(ui.node('share-error').textContent, /所有者/);
});

test('an explicit share for a promoted administrator shows inherited access and revoking retains that access', async () => {
  for (const viewingSelf of [false, true]) {
    const ui = sharedUI(); const writes = [];
    if (viewingSelf) ui.app.user = {subject: 'admin', role: 'owner', project: 'test-project'};
    ui.setAPI(async (path, body) => {
      if (body) { writes.push({path, body}); return {shares: []}; }
      return path === '/api/members' ? [...shareMembers(), {subject: 'admin', role: 'owner'}] : {shares: [{subject: 'admin', permission: 'view'}]};
    });
    await ui.openShares();
    assert.match(treeText(ui.node('share-list')), /所有者.*全部权限/);
    assert.equal(descendants(ui.node('share-list')).find(node => node.tagName === 'SELECT').disabled, true);
    assert.equal(descendants(ui.node('share-list')).find(node => node.textContent === '保存').disabled, true);
    assert.equal(descendants(ui.node('share-list')).find(node => node.textContent === '撤销').disabled, false);
    await descendants(ui.node('share-list')).find(node => node.textContent === '撤销').events.get('click')();
    assert.equal(writes.length, 1); assert.equal(writes[0].path, '/api/sandboxes/sbx-shared/shares/revoke');
    assert.equal(writes[0].body.subject, 'admin');
    assert.match(ui.node('share-feedback').textContent, /共享记录/);
    assert.match(ui.node('share-feedback').textContent, /所有者.*保留/);
    assert.doesNotMatch(ui.node('share-feedback').textContent, /连接.*关闭/);
  }
});

test('a project with only the instance owner and administrators offers no share recipients', async () => {
  const ui = sharedUI();
  ui.setAPI(async path => path === '/api/members' ? [{subject: 'alice', role: 'operator'}, {subject: 'admin', role: 'owner'}] : {shares: []});
  await ui.openShares();
  assert.equal(ui.node('share-member').disabled, true);
  assert.equal(ui.node('share-save').disabled, true);
  assert.match(treeText(ui.node('share-member')), /暂无/);
});

function workspaceSession(overrides = {}) {
  return {
    csrf: 'csrf-ws-1',
    expires_at: new Date(Date.now() + 3600000).toISOString(),
    user: {subject: 'u-aaron', role: 'owner', project: 'proj-personal', org_id: 'org-personal', name: 'Aaron', preferred_username: 'aaron', email: 'aaron@example.test'},
    workspaces: [
      {project_id: 'proj-personal', org_id: 'org-personal', slug: 'aaron', name: 'Aaron Personal', org_name: 'Aaron', personal: true, role: 'owner'},
      {project_id: 'proj-ai', org_id: 'org-ai', slug: 'ai-infra', name: 'AI Infra', org_name: 'AI Infra', personal: false, role: 'operator'},
    ],
    can_create_team: true,
    ...overrides,
  };
}

test('workspace switcher groups personal and team spaces, degrades gracefully when workspaces are absent', () => {
  const legacy = load();
  legacy.app.authorized = true; legacy.app.connected = true;
  legacy.applySession({csrf: 'csrf-legacy', user: {subject: 'u1', role: 'owner', project: 'default'}});
  assert.equal(legacy.node('workspace-trigger').disabled, true);
  assert.equal(legacy.node('workspace-chevron').hidden, true);
  assert.equal(legacy.node('workspace-kind').hidden, true);

  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  assert.equal(ui.node('workspace-trigger').disabled, false);
  assert.equal(ui.node('workspace-chevron').hidden, false);
  assert.equal(ui.node('workspace-name').textContent, 'Aaron Personal');
  assert.equal(ui.node('workspace-kind').textContent, '个人');
  assert.equal(ui.node('workspace-menu-footer').hidden, false);
  ui.setWorkspaceMenuOpen(true);
  assert.equal(ui.node('workspace-menu').hidden, false);
  assert.equal(ui.node('workspace-trigger').getAttribute('aria-expanded'), 'true');
  const text = treeText(ui.node('workspace-list'));
  assert.match(text, /个人工作空间/);
  assert.match(text, /团队工作空间/);
  assert.match(text, /AI Infra/);
  const options = descendants(ui.node('workspace-list')).filter(n => n.className === 'workspace-option');
  assert.equal(options.length, 2);
  assert.equal(options[0].getAttribute('aria-checked'), 'true');
  assert.equal(options[1].getAttribute('aria-checked'), 'false');
});

test('switching workspace clears old terminal/detail state, updates session, and preserves active view', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'nodes';
  const t = terminal(); let disposed = false; t.term.dispose = () => { disposed = true; };
  ui.app.terminal = t; ui.app.selected = 'old-vm'; ui.app.files.set('old-vm', {path: '/workspace'});
  ui.node('detail-dialog').showModal();
  const calls = [];
  ui.setAPI(async (path, body) => {
    calls.push({path, body});
    if (path === '/api/session/project') {
      return workspaceSession({
        csrf: 'csrf-ws-2',
        user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'},
      });
    }
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await ui.switchWorkspace('proj-ai');
  assert.equal(calls[0].path, '/api/session/project');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0].body)), {project_id: 'proj-ai'});
  assert.equal(disposed, true);
  assert.equal(ui.app.selected, null);
  assert.equal(ui.app.files.size, 0);
  assert.equal(ui.node('detail-dialog').open, false);
  assert.equal(ui.app.csrf, 'csrf-ws-2');
  assert.equal(ui.app.user.project, 'proj-ai');
  assert.equal(ui.node('workspace-name').textContent, 'AI Infra');
  assert.equal(ui.node('workspace-kind').textContent, '团队');
  assert.equal(ui.app.view, 'nodes');
});

test('team workspace creation auto-syncs slug, handles 409/429 errors, and switches into created team', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  assert.equal(ui.slugifyWorkspaceName('AI Infra Lab!'), 'ai-infra-lab');
  assert.equal(ui.validWorkspaceSlug('ai-infra-1'), true);
  assert.equal(ui.validWorkspaceSlug('-bad'), false);
  assert.equal(ui.validWorkspaceSlug('Bad_Slug'), false);

  ui.openTeamDialog();
  assert.equal(ui.node('team-dialog').open, true);
  ui.node('team-name').value = 'GPU Research';
  ui.node('team-name').events.get('input')();
  assert.equal(ui.node('team-slug').value, 'gpu-research');

  ui.setAPI(async () => { const err = new Error('slug conflict'); err.status = 409; err.code = 'slug_conflict'; throw err; });
  await ui.submitTeamCreate(submitEvent);
  assert.equal(ui.node('team-dialog').open, true);
  assert.match(ui.node('team-error').textContent, /已被占用/);

  ui.setAPI(async () => { const err = new Error('limit reached'); err.status = 429; err.code = 'quota_exceeded'; throw err; });
  await ui.submitTeamCreate(submitEvent);
  assert.match(ui.node('team-error').textContent, /上限/);

  const calls = [];
  ui.setAPI(async (path, body) => {
    calls.push({path, body});
    if (path === '/api/workspaces') {
      const ws = {project_id: 'proj-gpu', org_id: 'org-gpu', slug: 'gpu-research', name: 'GPU Research', personal: false, role: 'owner'};
      return {
        workspace: ws,
        session: workspaceSession({
          csrf: 'csrf-gpu',
          user: {subject: 'u-aaron', role: 'owner', project: 'proj-gpu', org_id: 'org-gpu', preferred_username: 'aaron'},
          workspaces: [...workspaceSession().workspaces, ws],
        }),
      };
    }
    if (path === '/api/state') return {project: 'proj-gpu', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await ui.submitTeamCreate(submitEvent);
  assert.equal(calls[0].path, '/api/workspaces');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0].body)), {name: 'GPU Research', slug: 'gpu-research'});
  assert.equal(ui.node('team-dialog').open, false);
  assert.equal(ui.app.user.project, 'proj-gpu');
  assert.equal(ui.node('workspace-name').textContent, 'GPU Research');
});

test('members view supports role updates, two-step removal, last-owner protection, and non-owner isolation', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  assert.equal(ui.node('nav-members').hidden, false);
  let memberStore = [
    {subject: 'u-aaron', role: 'owner', preferred_username: 'aaron', name: 'Aaron', email: 'aaron@example.test', added_at: '2026-12-20T10:00:00Z'},
    {subject: 'u-bob/1', role: 'operator', preferred_username: 'bob_dev', name: '<img src=x>', email: 'bob@example.test', added_at: '2026-12-21T10:00:00Z'},
  ];
  const calls = [];
  ui.setAPI(async (path, body, options) => {
    const method = options?.method || (body === undefined ? 'GET' : 'POST');
    calls.push({path, body, method});
    if (path === '/api/workspaces/members' && method === 'GET') return memberStore.map(m => ({...m}));
    if (path === '/api/workspaces/invites') return [];
    if (path === '/api/workspaces/members' && method === 'PUT') {
      memberStore = memberStore.map(m => m.subject === body.subject ? {...m, role: body.role} : m);
      return {ok: true};
    }
    if (path === '/api/workspaces/members' && method === 'DELETE') {
      memberStore = memberStore.filter(m => m.subject !== body.subject);
      return {removed: true};
    }
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await ui.loadMembersView();
  assert.equal(ui.node('invites-section').hidden, false);
  const emptyInvite = ui.node('invite-rows').children[0].children[0];
  assert.equal(emptyInvite.colSpan, 5);
  assert.equal(emptyInvite.className, 'empty');
  assert.match(emptyInvite.textContent, /没有有效的邀请链接/);
  const rowsText = treeText(ui.node('member-rows'));
  assert.match(rowsText, /@aaron/);
  assert.match(rowsText, /@bob_dev/);
  assert.match(rowsText, /<img src=x>/);

  // An unchanged list is left alone, so an open role menu survives the sync; a lost connection draws it again.
  const drawn = ui.node('member-rows').children[0]; await ui.loadMembersList(); assert.equal(ui.node('member-rows').children[0], drawn);

  // Last owner cannot demote or remove self.
  const selects = descendants(ui.node('member-rows')).filter(n => n.tagName === 'SELECT');
  assert.equal(selects[0].disabled, true);
  assert.equal(selects[1].disabled, false);

  await ui.updateMemberRole('u-aaron', 'operator');
  assert.equal(calls.some(c => c.method === 'PUT'), false);

  await ui.updateMemberRole('u-bob/1', 'viewer');
  const putCall = calls.find(c => c.method === 'PUT');
  assert.ok(putCall);
  assert.deepEqual(JSON.parse(JSON.stringify(putCall.body)), {subject: 'u-bob/1', role: 'viewer'});
  assert.equal(ui.membersState.items.find(m => m.subject === 'u-bob/1').role, 'viewer');

  // Direct remove without two-step confirm is ignored; confirm sends collection DELETE with JSON subject body.
  await ui.removeMember('u-bob/1');
  assert.equal(calls.some(c => c.method === 'DELETE'), false);
  ui.membersState.confirmRemove = 'u-bob/1';
  await ui.removeMember('u-bob/1');
  const delCall = calls.find(c => c.method === 'DELETE');
  assert.ok(delCall);
  assert.equal(delCall.path, '/api/workspaces/members');
  assert.deepEqual(JSON.parse(JSON.stringify(delCall.body)), {subject: 'u-bob/1'});
  assert.equal(ui.membersState.items.length, 1);

  // Non-owner hides invites section.
  ui.showSSO({subject: 'u-bob/1', role: 'operator', project: 'proj-ai'});
  await ui.loadMembersView();
  assert.equal(ui.node('invites-section').hidden, true);
});

const VALID_INVITE_TOKEN = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk012345';
const VALID_INVITE_TOKEN_2 = '0123456789-_ABCDEFGHIJKLMNOPQRSTUVWXYZabcde';

test('invites creation shows one-time URL highlight box and revocation removes active invite', async () => {
  const ui = load({location: {origin: 'https://app.hybridbox.test', href: 'https://app.hybridbox.test/console/?view=members', pathname: '/console/', search: '?view=members'}});
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'members';
  ui.node('invite-role').value = 'operator';
  ui.node('invite-ttl').value = '86400';
  ui.node('invite-max-uses').value = '5';
  let inviteStore = [];
  const calls = [];
  ui.setAPI(async (path, body, options) => {
    const method = options?.method || (body === undefined ? 'GET' : 'POST');
    calls.push({path, body, method});
    if (path === '/api/workspaces/invites' && method === 'POST') {
      const rec = {invite_id: 'inv-01', project_id: 'proj-personal', role: 'operator', max_uses: 5, uses: 0, expires_at: '2026-12-25T10:00:00Z'};
      inviteStore = [rec];
      return {...rec, token: VALID_INVITE_TOKEN, invite_url: `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}`};
    }
    if (path === '/api/workspaces/invites' && method === 'GET') return inviteStore.map(i => ({...i}));
    if (path === '/api/workspaces/invites/inv-01' && method === 'DELETE') {
      inviteStore = [];
      return {revoked: true};
    }
    return [];
  });
  await ui.createInvite(submitEvent);
  assert.equal(calls[0].path, '/api/workspaces/invites');
  assert.deepEqual(JSON.parse(JSON.stringify(calls[0].body)), {role: 'operator', ttl_seconds: 86400, max_uses: 5});
  assert.equal(ui.node('invite-created-box').hidden, false);
  assert.equal(ui.node('invite-created-url').textContent, `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}`);
  assert.equal(ui.invitesState.items.length, 1);

  await ui.revokeInvite('inv-01');
  const delCall = calls.find(c => c.method === 'DELETE');
  assert.ok(delCall);
  assert.equal(delCall.path, '/api/workspaces/invites/inv-01');
  assert.equal(ui.invitesState.items.length, 0);
  assert.equal(ui.node('invite-created-box').hidden, true);
  assert.equal(ui.node('invite-created-url').textContent, '');
});

test('api() attaches X-CSRF-Token on DELETE and PUT requests even without body', async () => {
  const requests = [];
  const ui = load({
    fetch: async (path, config) => {
      requests.push({path, method: config.method, headers: config.headers, body: config.body});
      return {ok: true, status: 200, json: async () => ({revoked: true})};
    },
  });
  ui.app.csrf = 'csrf-token-xyz';
  await ui.api('/api/workspaces/invites/inv-1', undefined, {method: 'DELETE'});
  await ui.api('/api/workspaces/members', {subject: 'u1', role: 'viewer'}, {method: 'PUT'});
  assert.equal(requests[0].method, 'DELETE');
  assert.equal(requests[0].headers['X-CSRF-Token'], 'csrf-token-xyz');
  assert.equal(requests[1].method, 'PUT');
  assert.equal(requests[1].headers['X-CSRF-Token'], 'csrf-token-xyz');
  assert.equal(requests[1].headers['Content-Type'], 'application/json');
});

test('invite accept flow enforces 43-char base64url token, switches workspace, cleans URL/preview, and handles errors', async () => {
  const replaced = [];
  const ui = load({
    location: {href: `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}&view=sandboxes`, origin: 'https://app.hybridbox.test', pathname: '/console/', search: `?invite=${VALID_INVITE_TOKEN}&view=sandboxes`},
    history: {replaceState: (_, __, next) => replaced.push(next)},
  });
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  assert.equal(ui.inviteFromSearch(`?invite=${VALID_INVITE_TOKEN}&view=sandboxes`), VALID_INVITE_TOKEN);
  assert.equal(ui.inviteFromSearch(`?invite=${VALID_INVITE_TOKEN}&invite=${VALID_INVITE_TOKEN_2}`), '');
  assert.equal(ui.inviteFromSearch('?invite=short-token'), '');
  assert.equal(ui.inviteFromSearch(`?invite=%20${VALID_INVITE_TOKEN}`), '');
  assert.equal(ui.inviteFromSearch(`?invite=${'a'.repeat(42)}=`), '');

  ui.openInviteAccept(VALID_INVITE_TOKEN);
  assert.equal(ui.node('invite-accept-dialog').open, true);
  assert.notEqual(ui.node('invite-accept-token-preview').textContent, '');
  ui.setAPI(async () => { const err = new Error('gone'); err.status = 410; err.code = 'invite_expired'; throw err; });
  await ui.acceptInvite();
  assert.match(ui.node('invite-accept-error').textContent, /过期|撤销/);
  assert.equal(ui.node('invite-accept-confirm').disabled, true);
  assert.equal(ui.node('invite-accept-token-preview').textContent, '');
  assert.ok(replaced.some(url => !url.includes('invite=')));

  // Dismissing dialog also clears preview and URL.
  replaced.length = 0;
  ui.openInviteAccept(VALID_INVITE_TOKEN_2);
  ui.dismissInviteAccept();
  assert.equal(ui.node('invite-accept-dialog').open, false);
  assert.equal(ui.node('invite-accept-token-preview').textContent, '');
  assert.equal(ui.pendingInvite.token, '');
  assert.ok(replaced.some(url => !url.includes('invite=')));

  replaced.length = 0;
  ui.openInviteAccept(VALID_INVITE_TOKEN_2);
  ui.setAPI(async (path, body) => {
    if (path === '/api/invites/accept') {
      assert.equal(body.token, VALID_INVITE_TOKEN_2);
      return {
        accepted: {project_id: 'proj-ai', org_id: 'org-ai', name: 'AI Infra', role: 'operator', already_member: false},
        session: workspaceSession({
          csrf: 'csrf-joined',
          user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'},
        }),
      };
    }
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await ui.acceptInvite();
  assert.equal(ui.node('invite-accept-dialog').open, false);
  assert.equal(ui.node('invite-accept-token-preview').textContent, '');
  assert.equal(ui.app.user.project, 'proj-ai');
  assert.equal(ui.node('workspace-name').textContent, 'AI Infra');
  assert.ok(replaced.some(url => !url.includes('invite=')));
});

test('P1-1: switching, creating, and accepting workspaces synchronously clear old DOM/pairing and do not toast success on first state 500', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.data = {
    project: 'proj-personal',
    nodes: [{id: 'n-old', name: 'Old Mac', online: true}],
    sandboxes: [{id: 'sbx-old', name: 'old-box', node_id: 'n-old', observed: 'running', readiness: 'ready', runtime: 'mac-vz', resources: {vcpu: 2, memory_mib: 2048}}],
    operations: [{id: 'op-old', sandbox_id: 'sbx-old', action: 'start', state: 'succeeded', created_at: '2026-12-24T00:00:00Z'}],
    storage: [{id: 'st-old'}],
  };
  ui.renderMetrics(); ui.renderSandboxes(); ui.renderNodes(); ui.renderOperations();
  ui.node('sandbox-search').value = 'old-box';
  ui.node('node-install-command').textContent = 'curl -fsSL https://old.example/install.sh';
  ui.setNodePairSession(pairingSession({id: 'pair-old'}), true);
  ui.app.view = 'operations';

  let resolveState;
  ui.setAPI((path) => {
    if (path === '/api/session/project') {
      return Promise.resolve(workspaceSession({
        csrf: 'csrf-b',
        user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'},
      }));
    }
    if (path === '/api/state') return new Promise((_, reject) => { resolveState = reject; });
    const err = new Error('not found'); err.status = 404; return Promise.reject(err);
  });

  const switching = ui.switchWorkspace('proj-ai');
  await new Promise(r => setTimeout(r, 0));
  // During slow state load: old rows, metrics, filters, pairing command, and invites section are already cleared/updated.
  assert.equal(ui.app.connected, false);
  assert.equal(ui.node('workspace-name').textContent, 'AI Infra');
  assert.equal(ui.node('invites-section').hidden, true);
  assert.doesNotMatch(treeText(ui.node('operation-rows')), /op-old/);
  assert.doesNotMatch(treeText(ui.node('sandbox-rows')), /old-box/);
  assert.equal(ui.node('metric-storage').textContent, '—');
  assert.equal(ui.node('sandbox-search').value, '');
  assert.equal(ui.node('node-install-command').textContent, '');
  assert.equal(ui.node('create-open').disabled, true);

  // First state fails with 500: must NOT toast success and must show error placeholder.
  const err500 = new Error('gateway 500'); err500.status = 500;
  resolveState(err500);
  const switchResult = await switching;
  assert.equal(switchResult, false);
  assert.equal(ui.app.connected, false);
  assert.doesNotMatch(ui.node('toast').textContent, /当前工作空间：/);
  assert.match(ui.node('global-error').textContent, /gateway 500/);
  assert.match(treeText(ui.node('operation-rows')), /工作空间没有加载/);

  // Recovery succeeds and restores controls.
  ui.setAPI(async (path) => {
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [{id: 'op-new', sandbox_id: 's-new', action: 'create', state: 'succeeded', created_at: '2026-12-24T01:00:00Z'}], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  const recovered = await ui.refresh();
  assert.equal(recovered, true);
  assert.equal(ui.app.connected, true);
  assert.match(treeText(ui.node('operation-rows')), /op-new/);
  assert.equal(ui.node('global-error').hidden, true);

  // Create-team path: first state 500 clears old rows and must not toast success.
  ui.openTeamDialog();
  ui.node('team-name').value = 'Fail State Team';
  ui.node('team-slug').value = 'fail-state-team';
  ui.setAPI(async (path) => {
    if (path === '/api/workspaces') {
      const ws = {project_id: 'proj-fail', org_id: 'org-fail', slug: 'fail-state-team', name: 'Fail State Team', personal: false, role: 'owner'};
      return {workspace: ws, session: workspaceSession({csrf: 'csrf-fail', user: {subject: 'u-aaron', role: 'owner', project: 'proj-fail', preferred_username: 'aaron'}, workspaces: [...workspaceSession().workspaces, ws]})};
    }
    const err = new Error('new team state 500'); err.status = 500; throw err;
  });
  const createOk = await ui.submitTeamCreate(submitEvent);
  assert.equal(createOk, false);
  assert.doesNotMatch(treeText(ui.node('operation-rows')), /op-new/);
  assert.doesNotMatch(ui.node('toast').textContent, /已创建/);

  // Accept-invite path: first state 500 clears old rows and must not toast success.
  ui.app.connected = true;
  ui.openInviteAccept(VALID_INVITE_TOKEN);
  ui.setAPI(async (path) => {
    if (path === '/api/invites/accept') {
      return {
        accepted: {project_id: 'proj-ai', org_id: 'org-ai', name: 'AI Infra', role: 'viewer', already_member: false},
        session: workspaceSession({csrf: 'csrf-acc', user: {subject: 'u-aaron', role: 'viewer', project: 'proj-ai', preferred_username: 'aaron'}}),
      };
    }
    const err = new Error('accepted state 500'); err.status = 500; throw err;
  });
  const acceptOk = await ui.acceptInvite();
  assert.equal(acceptOk, false);
  assert.equal(ui.node('invites-section').hidden, true);
  assert.doesNotMatch(ui.node('toast').textContent, /你已加入/);
});

test('P1-2: state project drift triggers session reconciliation, uncertain switch calibrates, missing project is not defaulted, and compat fallback checks switch failure', async () => {
  // 1. Cross-tab drift: A receives state with project=proj-ai -> reconciles session before rendering.
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  let reconciled = false;
  ui.setAPI(async (path) => {
    if (path === '/api/state' && !reconciled) return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [{id: 'op-b'}], storage: []};
    if (path === '/api/session') {
      reconciled = true;
      return workspaceSession({csrf: 'csrf-synced', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'}});
    }
    if (path === '/api/state' && reconciled) return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [{id: 'op-b-clean'}], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  const ok = await ui.refresh();
  assert.equal(ok, true);
  assert.equal(reconciled, true);
  assert.equal(ui.app.user.project, 'proj-ai');
  assert.equal(ui.node('workspace-name').textContent, 'AI Infra');
  assert.match(treeText(ui.node('operation-rows')), /op-b-clean/);

  // 2. Missing active project in workspaces does not silently check workspaces[0].
  ui.applySession(workspaceSession({user: {subject: 'u-aaron', role: 'owner', project: 'proj-deleted', preferred_username: 'aaron'}}));
  const options = descendants(ui.node('workspace-list')).filter(n => n.className === 'workspace-option');
  assert.ok(options.every(opt => opt.getAttribute('aria-checked') === 'false'));
  assert.equal(ui.node('workspace-name').textContent, 'proj-deleted');

  // 3. Uncertain network error during switchWorkspace reconciles actual server project.
  const netUI = load();
  netUI.app.authorized = true; netUI.app.connected = true;
  netUI.applySession(workspaceSession());
  netUI.setAPI(async (path) => {
    if (path === '/api/session/project') { const err = new Error('connection reset'); err.network = true; throw err; }
    if (path === '/api/session') return workspaceSession({csrf: 'csrf-cal', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'}});
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  const calibrated = await netUI.switchWorkspace('proj-ai');
  assert.equal(calibrated, true);
  assert.equal(netUI.app.user.project, 'proj-ai');

  // 4. Create team compat fallback checks switchWorkspace failure and does not toast success.
  const fbUI = load();
  fbUI.app.authorized = true; fbUI.app.connected = true;
  fbUI.applySession(workspaceSession());
  fbUI.openTeamDialog();
  fbUI.node('team-name').value = 'New Lab';
  fbUI.node('team-slug').value = 'new-lab';
  fbUI.setAPI(async (path) => {
    if (path === '/api/workspaces') return {workspace: {project_id: 'proj-new-lab', slug: 'new-lab', name: 'New Lab', personal: false, role: 'owner'}};
    if (path === '/api/session/project') { const err = new Error('switch denied'); err.status = 403; throw err; }
    const err = new Error('not found'); err.status = 404; throw err;
  });
  const created = await fbUI.submitTeamCreate(submitEvent);
  assert.equal(created, false);
  assert.doesNotMatch(fbUI.node('toast').textContent, /已创建/);
});

test('P1-3: one-time invite URL clears DOM on dismiss, view leave, pagehide, and discards late in-flight creates', async () => {
  const pagehideHandlers = [];
  const ui = load({
    location: {origin: 'https://app.hybridbox.test', href: 'https://app.hybridbox.test/console/?view=members', pathname: '/console/', search: '?view=members'},
    window: {addEventListener: (type, fn) => { if (type === 'pagehide') pagehideHandlers.push(fn); }, matchMedia: () => ({matches: false})},
  });
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'members';
  ui.node('invite-role').value = 'operator';
  ui.node('invite-ttl').value = '86400';
  ui.node('invite-max-uses').value = '5';

  // Generate, then dismiss -> DOM code & meta must be empty.
  ui.setAPI(async (path, body) => {
    if (path === '/api/workspaces/invites' && body) return {invite_id: 'inv-a', role: 'operator', max_uses: 5, token: VALID_INVITE_TOKEN, invite_url: `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}`};
    return [];
  });
  await ui.createInvite(submitEvent);
  assert.equal(ui.node('invite-created-url').textContent, `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}`);
  ui.node('invite-created-dismiss').events.get('click')();
  assert.equal(ui.invitesState.latest, null);
  assert.equal(ui.node('invite-created-box').hidden, true);
  assert.equal(ui.node('invite-created-url').textContent, '');
  assert.equal(ui.node('invite-created-meta').textContent, '');

  // Generate, then leave members view and return -> must not reappear.
  await ui.createInvite(submitEvent);
  assert.notEqual(ui.node('invite-created-url').textContent, '');
  ui.changeView('sandboxes');
  assert.equal(ui.invitesState.latest, null);
  assert.equal(ui.node('invite-created-url').textContent, '');
  ui.changeView('members');
  assert.equal(ui.node('invite-created-box').hidden, true);
  assert.equal(ui.node('invite-created-url').textContent, '');

  // In-flight create returning after leaving members view must be discarded.
  let resolveCreate;
  ui.setAPI((path, body) => {
    if (path === '/api/workspaces/invites' && body) return new Promise(r => { resolveCreate = r; });
    return Promise.resolve([]);
  });
  const pending = ui.createInvite(submitEvent);
  ui.changeView('nodes');
  resolveCreate({invite_id: 'inv-late', role: 'operator', max_uses: 5, token: VALID_INVITE_TOKEN_2, invite_url: `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN_2}`});
  await pending;
  assert.equal(ui.invitesState.latest, null);
  assert.equal(ui.node('invite-created-url').textContent, '');

  // pagehide clears latest invite.
  ui.app.view = 'members';
  ui.setAPI(async (path, body) => {
    if (path === '/api/workspaces/invites' && body) return {invite_id: 'inv-ph', role: 'operator', max_uses: 5, token: VALID_INVITE_TOKEN, invite_url: `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}`};
    return [];
  });
  await ui.createInvite(submitEvent);
  assert.notEqual(ui.node('invite-created-url').textContent, '');
  for (const fn of pagehideHandlers) fn();
  assert.equal(ui.invitesState.latest, null);
  assert.equal(ui.node('invite-created-url').textContent, '');
});

test('P1-4: multi-owner self-demotion, self-removal, and external role change sync session and UI permissions', async () => {
  // 1. Dual owner self-demotes to viewer -> /api/session synced, invites hidden immediately.
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'members';
  ui.membersState.items = [
    {subject: 'u-aaron', role: 'owner', preferred_username: 'aaron'},
    {subject: 'u-other', role: 'owner', preferred_username: 'other_owner'},
  ];
  ui.membersState.loaded = true;
  ui.invitesState.latest = {invite_id: 'inv-1', url: 'https://secret', role: 'operator', max_uses: 1};

  let sessionSynced = false;
  ui.setAPI(async (path, body, options) => {
    if (path === '/api/workspaces/members' && options?.method === 'PUT') return {ok: true};
    if (path === '/api/session') {
      sessionSynced = true;
      return workspaceSession({user: {subject: 'u-aaron', role: 'viewer', project: 'proj-personal', org_id: 'org-personal', preferred_username: 'aaron'}});
    }
    if (path === '/api/state') return {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
    if (path === '/api/workspaces/members') return [{subject: 'u-aaron', role: 'viewer'}, {subject: 'u-other', role: 'owner'}];
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await ui.updateMemberRole('u-aaron', 'viewer');
  assert.equal(sessionSynced, true);
  assert.equal(ui.app.user.role, 'viewer');
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.invitesState.latest, null);

  // 2. Dual owner self-removes -> switches smoothly to remaining valid workspace.
  const rmUI = load();
  rmUI.app.authorized = true; rmUI.app.connected = true;
  rmUI.applySession(workspaceSession());
  rmUI.membersState.items = [
    {subject: 'u-aaron', role: 'owner', preferred_username: 'aaron'},
    {subject: 'u-other', role: 'owner', preferred_username: 'other_owner'},
  ];
  rmUI.membersState.confirmRemove = 'u-aaron';
  rmUI.setAPI(async (path, body, options) => {
    if (path === '/api/workspaces/members' && options?.method === 'DELETE') return {removed: true};
    if (path === '/api/session') {
      return workspaceSession({
        user: {subject: 'u-aaron', role: 'owner', project: 'proj-personal', preferred_username: 'aaron'},
        workspaces: [{project_id: 'proj-ai', org_id: 'org-ai', slug: 'ai-infra', name: 'AI Infra', personal: false, role: 'operator'}],
      });
    }
    if (path === '/api/session/project') {
      return workspaceSession({
        csrf: 'csrf-ai',
        user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'},
        workspaces: [{project_id: 'proj-ai', org_id: 'org-ai', slug: 'ai-infra', name: 'AI Infra', personal: false, role: 'operator'}],
      });
    }
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await rmUI.removeMember('u-aaron');
  assert.equal(rmUI.app.user.project, 'proj-ai');
  assert.equal(rmUI.node('workspace-name').textContent, 'AI Infra');

  // 3. External role change detected on member list refresh triggers session sync.
  const driftUI = load();
  driftUI.app.authorized = true; driftUI.app.connected = true;
  driftUI.applySession(workspaceSession());
  let syncedOnDrift = false;
  driftUI.setAPI(async (path) => {
    if (path === '/api/workspaces/members') return [{subject: 'u-aaron', role: 'operator'}, {subject: 'u-other', role: 'owner'}];
    if (path === '/api/session') {
      syncedOnDrift = true;
      return workspaceSession({user: {subject: 'u-aaron', role: 'operator', project: 'proj-personal', preferred_username: 'aaron'}});
    }
    if (path === '/api/state') return {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await driftUI.loadMembersList();
  assert.equal(syncedOnDrift, true);
  assert.equal(driftUI.app.user.role, 'operator');
  assert.equal(driftUI.node('invites-section').hidden, true);
});

test('P1-5 & P1-6: verbatim control-plane quotas (committed_disk_gib, effective user quota, reserved) and top-level metering (storage, gpu, negative, scope, partial failure)', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.data = {project: 'proj-personal', nodes: [{id: 'n1', online: true}], sandboxes: [], operations: [], storage: [], limits: {max_vms: 2, can_manage: true}};

  // Verbatim control-plane QuotaSpec/QuotaUsage & MeteringSummary JSON shapes.
  ui.setAPI(async (path) => {
    if (path === '/api/workspaces/quotas') {
      return {
        project: {
          scope_kind: 'project',
          scope_id: 'proj-personal',
          project_id: 'proj-personal',
          quota: {max_active_sandboxes: 10, max_active_vcpu: 32, max_active_memory_mib: 65536, max_disk_gib: 200},
          limits: {max_active_sandboxes: 10, max_active_vcpu: 32, max_active_memory_mib: 65536, max_disk_gib: 200},
          usage: {active_sandboxes: 2, reserved_sandboxes: 1, active_vcpu: 6, reserved_vcpu: 2, active_memory_mib: 12288, reserved_memory_mib: 4096, committed_disk_gib: 45},
        },
        user: {
          scope_kind: 'user',
          scope_id: 'u-aaron',
          project_id: 'proj-personal',
          quota: {max_active_sandboxes: 5, max_active_vcpu: 4, max_active_memory_mib: 8192, max_disk_gib: 80},
          limits: {max_active_sandboxes: 0, max_active_vcpu: 0, max_active_memory_mib: 0, max_disk_gib: 0},
          usage: {active_sandboxes: 1, reserved_sandboxes: 0, active_vcpu: 1, reserved_vcpu: 0, active_memory_mib: 2048, reserved_memory_mib: 0, committed_disk_gib: 12},
        },
      };
    }
    if (path === '/api/workspaces/metering') {
      return {
        scope: 'project',
        scope_id: 'proj-personal',
        from: '0001-01-01T00:00:00Z',
        to: '0001-01-01T00:00:00Z',
        vcpu_seconds: 0,
        memory_mib_seconds: 0,
        storage_mib_seconds: 3686400,
        relay_bytes: 0,
        gpu_seconds: 0,
        cpu_hours_display: '0.0000',
        memory_gb_hours_display: '0.0000',
        gpu_hours_display: '0.0000',
        negative_balance: false,
      };
    }
    throw new Error('unexpected ' + path);
  });

  await ui.refreshWorkspaceTelemetry();
  // Top summary strip: committed_disk_gib=45, reserved shown, no fabricated snapshots.
  assert.equal(ui.node('metric-running').textContent, '2');
  assert.equal(ui.node('metric-limit').textContent, '(+1 预留) / 配额 10 台');
  assert.equal(ui.node('metric-cpu').textContent, '6 / 32 vCPU (+2 预留)');
  assert.equal(ui.node('metric-memory').textContent, '· 12 / 64 GiB (+4 预留)');
  assert.equal(ui.node('metric-disk-wrap').hidden, false);
  assert.equal(ui.node('metric-disk').textContent, '45 / 200 GiB');
  assert.equal(ui.node('metric-snapshot-wrap').hidden, true);

  // Limits dialog and members page: user quota uses effective `quota` (4 vCPU, NOT "不限") and project-local wording.
  const userText = treeText(ui.node('limits-cp-user'));
  assert.match(userText, /你的个人配额/);
  assert.doesNotMatch(userText, /跨工作空间/);
  assert.match(userText, /1 vCPU \/ 4 vCPU/);
  assert.match(treeText(ui.node('members-quotas-body')), /45 GiB \/ 200 GiB/);
  assert.match(treeText(ui.node('members-quotas-body')), /使用 2 台 · 预留 1 台/);

  // Storage-only metering (storage_mib_seconds=3686400 -> 1 GiB·h) must NOT say "还没有用量".
  const storageMeterText = treeText(ui.node('members-metering-body'));
  assert.match(storageMeterText, /存储时间.*1 GiB·h/);
  assert.doesNotMatch(storageMeterText, /还没有用量/);
  assert.equal(ui.node('members-metering-scope').textContent, '整个工作空间');

  // GPU-only metering with scope="user".
  const gpuSummary = ui.extractMeteringSummary({scope: 'user', vcpu_seconds: 0, memory_mib_seconds: 0, relay_bytes: 0, gpu_seconds: 7200, negative_balance: false});
  assert.equal(gpuSummary.hasActivity, true);
  assert.equal(String(gpuSummary.scopeLabel), '你的用量');
  assert.ok(gpuSummary.stats.some(s => String(s.label) === 'GPU 时间' && s.value === '2 GPU·h'));

  // Negative adjustment / negative_balance preserved and displayed.
  const negSummary = ui.extractMeteringSummary({scope: 'project', vcpu_seconds: -3600, memory_mib_seconds: 0, relay_bytes: -1048576, gpu_seconds: 0, negative_balance: true});
  assert.equal(negSummary.hasActivity, true);
  assert.equal(negSummary.negativeBalance, true);
  assert.ok(negSummary.stats.some(s => s.value === '-1 vCPU·h'));
  assert.ok(negSummary.stats.some(s => s.value === '-1.0 MiB'));

  // Quotas succeed, Metering fails with 500 -> members page must show error, NEVER synthesize zero metering!
  const partialUI = load();
  partialUI.app.authorized = true; partialUI.app.connected = true;
  partialUI.applySession(workspaceSession());
  partialUI.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
  partialUI.setAPI(async (path) => {
    if (path === '/api/workspaces/quotas') return {project: {quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 10}}};
    const err = new Error('metering down'); err.status = 500; throw err;
  });
  await partialUI.refreshWorkspaceTelemetry();
  assert.equal(partialUI.node('members-telemetry-section').hidden, false);
  const partialMeterText = treeText(partialUI.node('members-metering-body'));
  assert.match(partialMeterText, /用量没有加载/);
  assert.doesNotMatch(partialMeterText, /0 vCPU·h/);

  // Legacy backend 404 fallback: silent, zero errors, restores legacy limits display.
  const fallback = load();
  fallback.app.authorized = true; fallback.app.connected = true;
  fallback.applySession(workspaceSession());
  fallback.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: 6, can_manage: true}};
  fallback.setAPI(async () => { const err = new Error('not found'); err.status = 404; throw err; });
  await fallback.refreshWorkspaceTelemetry();
  assert.equal(fallback.app.quotasUnsupported, true);
  assert.equal(fallback.app.meteringUnsupported, true);
  assert.equal(fallback.node('global-error').textContent, '');
  assert.equal(fallback.node('metric-limit').textContent, '/ 最多 6 台');
  assert.equal(fallback.node('metric-disk-wrap').hidden, true);
  assert.equal(fallback.node('limits-control-plane').hidden, true);
});

test('P2-1, P2-2, P2-4, P2-6: stale member GET invalidation, old SSO degradation, non-JSON 404 status, slug rules, reconnect enablement, and telemetry coalescing', async () => {
  // P2-1: stale member GET resolving after DELETE cannot resurrect removed member; refresh clears confirmRemove.
  const mUI = load();
  mUI.app.authorized = true; mUI.app.connected = true;
  mUI.applySession(workspaceSession());
  mUI.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: 'u-bob', role: 'operator'}];
  mUI.membersState.confirmRemove = 'u-bob';
  let resolveStaleGet;
  let getCount = 0;
  mUI.setAPI((path, body, options) => {
    const method = options?.method || (body === undefined ? 'GET' : 'POST');
    if (path === '/api/workspaces/members' && method === 'GET') {
      getCount++;
      if (getCount === 1) return new Promise(r => { resolveStaleGet = r; });
      return Promise.resolve([{subject: 'u-aaron', role: 'owner'}]);
    }
    if (path === '/api/workspaces/members' && method === 'DELETE') return Promise.resolve({removed: true});
    return Promise.resolve([]);
  });
  const staleGet = mUI.loadMembersList();
  mUI.membersState.confirmRemove = 'u-bob';
  await mUI.removeMember('u-bob');
  resolveStaleGet([{subject: 'u-aaron', role: 'owner'}, {subject: 'u-bob', role: 'operator'}]);
  await staleGet;
  assert.equal(mUI.membersState.items.length, 1);
  assert.equal(mUI.membersState.confirmRemove, null);

  // P2-2: old SSO session without workspaces hides nav-members and falls back ?view=members to sandboxes; non-JSON 404 keeps err.status=404.
  const oldSSO = load({
    fetch: async () => ({ok: false, status: 404, json: async () => { throw new SyntaxError('html'); }}),
  });
  oldSSO.app.authorized = true; oldSSO.app.connected = true;
  oldSSO.applySession({csrf: 'c1', user: {subject: 'u1', role: 'owner', project: 'default'}});
  assert.equal(oldSSO.node('nav-members').hidden, true);
  oldSSO.changeView('members');
  assert.equal(oldSSO.app.view, 'sandboxes');
  await assert.rejects(() => oldSSO.api('/api/workspaces/quotas'), err => err.status === 404);

  // P2-4: team slug aligns with protocol.ValidID (lowercase letter start, <=63) and name <=80.
  assert.equal(mUI.slugifyWorkspaceName('2026 Lab'), 'team-2026-lab');
  assert.equal(mUI.validWorkspaceSlug('2026-lab'), false);
  assert.equal(mUI.validWorkspaceSlug('a' + 'b'.repeat(62)), true);
  assert.equal(mUI.validWorkspaceSlug('a' + 'b'.repeat(63)), false);
  mUI.openTeamDialog();
  mUI.node('team-name').value = 'a'.repeat(81);
  mUI.node('team-slug').value = 'valid-slug';
  assert.equal(await mUI.submitTeamCreate(submitEvent), false);
  assert.match(mUI.node('team-error').textContent, /80/);

  // P2-6: reconnect restores disabled invite controls, and slow telemetry coalesces without discarding.
  const recUI = load();
  recUI.app.authorized = true; recUI.app.connected = true;
  recUI.applySession(workspaceSession());
  recUI.app.view = 'members';
  recUI.setAPI(async () => { const err = new Error('temp 500'); err.status = 500; throw err; });
  await recUI.refresh();
  assert.equal(recUI.app.connected, false);
  assert.equal(recUI.node('invite-create-submit').disabled, true);

  let quotaCalls = 0, resolveSlowQuota;
  recUI.setAPI((path) => {
    if (path === '/api/state') return Promise.resolve({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []});
    if (path === '/api/workspaces/quotas') {
      quotaCalls++;
      return new Promise(r => { resolveSlowQuota = r; });
    }
    if (path === '/api/workspaces/metering') return Promise.resolve({scope: 'project', vcpu_seconds: 3600, memory_mib_seconds: 0, relay_bytes: 0, gpu_seconds: 0, negative_balance: false});
    return Promise.resolve([]);
  });
  await recUI.refresh();
  assert.equal(recUI.app.connected, true);
  assert.equal(recUI.node('invite-create-submit').disabled, false);
  // Second refresh while quotas is still in flight must coalesce instead of discarding slow quota call.
  await recUI.refresh();
  assert.equal(quotaCalls, 1);
  assert.equal(recUI.app.meteringStatus, 'loaded');
  resolveSlowQuota({project: {quota: {max_disk_gib: 150}, usage: {committed_disk_gib: 30}}});
  await new Promise(r => setTimeout(r, 0));
  assert.equal(recUI.app.quotasStatus, 'loaded');
  assert.equal(recUI.node('metric-disk').textContent, '30 / 150 GiB');
});

test('R2 P1-1: invite accept and team create share workspaceTransitioning lock so polling cannot hijack and lock dialogs', async () => {
  const replaced = [];
  const ui = load({
    location: {href: `https://app.hybridbox.test/console/?invite=${VALID_INVITE_TOKEN}`, origin: 'https://app.hybridbox.test', pathname: '/console/', search: `?invite=${VALID_INVITE_TOKEN}`},
    history: {replaceState: (_, __, next) => replaced.push(next)},
  });
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());

  let resolveAccept;
  let stateCalls = 0;
  ui.setAPI((path) => {
    if (path === '/api/invites/accept') return new Promise(r => { resolveAccept = r; });
    if (path === '/api/state') {
      stateCalls++;
      return Promise.resolve({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []});
    }
    if (path === '/api/session') {
      return Promise.resolve(workspaceSession({csrf: 'csrf-b', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}}));
    }
    const err = new Error('not found'); err.status = 404; return Promise.reject(err);
  });

  ui.openInviteAccept(VALID_INVITE_TOKEN);
  const accepting = ui.acceptInvite();
  assert.equal(ui.app.workspaceTransitioning, true);
  // Periodic poll during in-flight invite accept must be ignored (cannot hijack!).
  const pollDuringAccept = await ui.refresh();
  assert.equal(pollDuringAccept, false);
  assert.equal(stateCalls, 0);

  // Even if reconcileSessionFromServer runs concurrently, dialog must be cleanly closed and unlocked.
  const reconciled = await ui.reconcileSessionFromServer('drift');
  assert.equal(reconciled, true);
  assert.equal(ui.node('invite-accept-dialog').open, false);
  assert.equal(ui.pendingInvite.submitting, false);
  assert.equal(ui.pendingInvite.token, '');
  assert.equal(ui.node('invite-accept-token-preview').textContent, '');
  assert.equal(ui.node('invite-accept-close').disabled, false);
  assert.ok(replaced.some(u => !u.includes('invite=')));

  // Releasing old accept POST afterwards must not break state or re-lock dialog.
  resolveAccept({accepted: {project_id: 'proj-ai', name: 'AI Infra', role: 'operator'}, session: workspaceSession({csrf: 'csrf-late', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai'}})});
  await accepting;
  assert.equal(ui.pendingInvite.submitting, false);
  assert.equal(ui.app.workspaceTransitioning, false);
  assert.equal(ui.node('invite-accept-dialog').open, false);

  // Re-opening invite dialog works cleanly afterwards.
  ui.openInviteAccept(VALID_INVITE_TOKEN_2);
  assert.equal(ui.node('invite-accept-dialog').open, true);
  assert.equal(ui.node('invite-accept-confirm').disabled, false);
  ui.dismissInviteAccept();
  assert.equal(ui.node('invite-accept-dialog').open, false);
});

test('R2 P1-2: during workspace switch, members reads are blocked, stale in-flight state is discarded, and foreign project_id/scope_id payloads trigger reconciliation', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: 2, can_manage: true}};
  ui.renderAdminControls();

  let resolveOldState, resolveSwitch, rejectSwitch;
  const calls = [];
  ui.setAPI((path) => {
    calls.push(path);
    if (path === '/api/state') return new Promise(r => { resolveOldState = r; });
    if (path === '/api/session/project') return new Promise((r, rej) => { resolveSwitch = r; rejectSwitch = rej; });
    return Promise.resolve([]);
  });

  // Start old A state refresh, then begin switch to B.
  const oldRefresh = ui.refresh();
  const switching = ui.switchWorkspace('proj-ai');
  assert.equal(ui.app.workspaceTransitioning, true);
  assert.equal(ui.node('node-add-open').disabled, true);
  assert.equal(ui.node('limits-open').disabled, true);

  // Clicking Members view during switch must NOT issue members/invites GETs.
  ui.changeView('members');
  assert.equal(calls.includes('/api/workspaces/members'), false);
  assert.equal(calls.includes('/api/workspaces/invites'), false);

  // Old A state resolves while switch is still in flight -> must be discarded, controls stay disabled!
  resolveOldState({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: 2, can_manage: true}});
  assert.equal(await oldRefresh, false);
  assert.equal(ui.node('node-add-open').disabled, true);
  assert.equal(ui.node('limits-open').disabled, true);

  // Switch fails with ordinary 403 -> cleanly restores A controls.
  const err403 = new Error('forbidden'); err403.status = 403;
  rejectSwitch(err403);
  assert.equal(await switching, false);
  assert.equal(ui.app.workspaceTransitioning, false);
  assert.equal(ui.node('node-add-open').disabled, false);

  // Foreign project_id on members/invites/quotas/metering triggers reconciliation instead of mixing B data under A title.
  const mixUI = load();
  mixUI.app.authorized = true; mixUI.app.connected = true;
  mixUI.applySession(workspaceSession());
  let reconciledCount = 0;
  mixUI.setAPI(async (path) => {
    if (path === '/api/workspaces/members') return [{subject: 'u-foreign', project_id: 'proj-ai', role: 'owner'}];
    if (path === '/api/session') {
      reconciledCount++;
      return workspaceSession({csrf: 'csrf-reconciled', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}});
    }
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await mixUI.loadMembersList();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(reconciledCount, 1);
  assert.equal(mixUI.app.user.project, 'proj-ai');
  assert.doesNotMatch(treeText(mixUI.node('member-rows')), /u-foreign/);

  // Foreign scope_id when scope==='project' on metering triggers bounded reconciliation (even if quotas keeps returning old project_id, never loops!).
  const mMix = load();
  mMix.app.authorized = true; mMix.app.connected = true;
  mMix.applySession(workspaceSession());
  let mReconcileCount = 0;
  mMix.setAPI(async (path) => {
    if (path === '/api/workspaces/quotas') return {project: {project_id: 'proj-personal', quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 10}}};
    if (path === '/api/workspaces/metering') return {scope: 'project', scope_id: 'proj-ai', vcpu_seconds: 3600, memory_mib_seconds: 0, relay_bytes: 0, gpu_seconds: 0, negative_balance: false};
    if (path === '/api/session') {
      mReconcileCount++;
      return workspaceSession({csrf: 'csrf-m2', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}});
    }
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await mMix.refreshWorkspaceTelemetry();
  await new Promise(r => setTimeout(r, 10));
  assert.equal(mReconcileCount, 1);
  assert.equal(mMix.app.user.project, 'proj-ai');
  assert.equal(mMix.app.quotasStatus, 'error');
  assert.match(String(mMix.app.quotasError), /其他工作空间/);
});

test('R2 P1-3: self-demotion followed by failed /api/session holds identityPendingSync lock across state 200 until /api/session succeeds', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'members';
  ui.membersState.items = [
    {subject: 'u-aaron', role: 'owner', preferred_username: 'aaron'},
    {subject: 'u-other', role: 'owner', preferred_username: 'other'},
  ];
  ui.membersState.loaded = true;

  let sessionFails = true;
  let sessionCalls = 0;
  ui.setAPI(async (path, body, options) => {
    if (path === '/api/workspaces/members' && options?.method === 'PUT') return {ok: true};
    if (path === '/api/session') {
      sessionCalls++;
      if (sessionFails) { const err = new Error('session 500'); err.status = 500; throw err; }
      return workspaceSession({csrf: 'csrf-viewer', user: {subject: 'u-aaron', role: 'viewer', project: 'proj-personal', preferred_username: 'aaron'}});
    }
    if (path === '/api/state') return {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
    if (path === '/api/workspaces/members') return [{subject: 'u-aaron', role: 'viewer'}, {subject: 'u-other', role: 'owner'}];
    const err = new Error('not found'); err.status = 404; throw err;
  });

  await ui.updateMemberRole('u-aaron', 'viewer');
  assert.equal(ui.app.identityPendingSync, true);
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.isOwner(), false);
  assert.equal(ui.canWrite(), false);
  assert.match(ui.node('global-error').textContent, /session 500/);

  // Next refresh while session still returns 500 must NOT restore old owner UI or clear error.
  const stillFailed = await ui.refresh();
  assert.equal(stillFailed, false);
  assert.equal(sessionCalls, 2);
  assert.equal(ui.app.identityPendingSync, true);
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.node('global-error').hidden, false);

  // Now /api/session recovers with viewer role -> clears lock and renders viewer UI cleanly.
  sessionFails = false;
  const recovered = await ui.refresh();
  assert.equal(recovered, true);
  assert.equal(ui.app.identityPendingSync, false);
  assert.equal(ui.app.user.role, 'viewer');
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.node('global-error').hidden, true);
});

test('R2 P2-1..P2-5 & physical pairing removal: uncertain JSON-parse/500 calibration, bounded reconcile, members recovery, stale telemetry cache & incomplete 200, limits dialog preserving metric-limit', async () => {
  // P2-1: HTTP 200 with invalid JSON during switchWorkspace calibrates via /api/session.
  const parseUI = load({
    fetch: async (path) => {
      if (path === '/api/session/project') return {ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); }};
      if (path === '/api/session') return {ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-b', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}})};
      if (path === '/api/state') return {ok: true, status: 200, json: async () => ({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []})};
      return {ok: false, status: 404, json: async () => ({error: 'not found'})};
    },
  });
  parseUI.app.authorized = true; parseUI.app.connected = true;
  parseUI.applySession(workspaceSession());
  assert.equal(await parseUI.switchWorkspace('proj-ai'), true);
  assert.equal(parseUI.app.user.project, 'proj-ai');

  // P2-1: create team returning 500 calibrates via /api/session and does not blind-retry.
  const create500 = load();
  create500.app.authorized = true; create500.app.connected = true;
  create500.applySession(workspaceSession());
  create500.openTeamDialog();
  create500.node('team-name').value = 'Cal Team';
  create500.node('team-slug').value = 'cal-team';
  let calSessionChecked = false;
  create500.setAPI(async (path) => {
    if (path === '/api/workspaces') { const err = new Error('upstream 500'); err.status = 500; throw err; }
    if (path === '/api/session') { calSessionChecked = true; return workspaceSession(); }
    const err = new Error('not found'); err.status = 404; throw err;
  });
  assert.equal(await create500.submitTeamCreate(submitEvent), false);
  assert.equal(calSessionChecked, true);
  assert.match(create500.node('team-error').textContent, /结果未知|已核对/);

  // P2-2: persistent A/B mismatch does at most 1 reconcile per refresh, never infinite recursion.
  const loopUI = load();
  loopUI.app.authorized = true; loopUI.app.connected = true;
  loopUI.applySession(workspaceSession());
  let sessionLoops = 0, stateLoops = 0;
  loopUI.setAPI(async (path) => {
    if (path === '/api/state') { stateLoops++; return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []}; }
    if (path === '/api/session') { sessionLoops++; return workspaceSession(); }
    const err = new Error('not found'); err.status = 404; throw err;
  });
  assert.equal(await loopUI.refresh(), false);
  assert.equal(sessionLoops, 1);
  assert.equal(stateLoops, 2);
  assert.match(loopUI.node('global-error').textContent, /不同的工作空间/);

  // P2-3: staying on members view, switching to B with first state 500 then recovering auto-loads members (no fake empty state).
  const memRec = load();
  memRec.app.authorized = true; memRec.app.connected = true;
  memRec.applySession(workspaceSession());
  memRec.app.view = 'members';
  let failState = true;
  let memberGetCount = 0;
  memRec.setAPI(async (path) => {
    if (path === '/api/session/project') return workspaceSession({csrf: 'csrf-b', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}});
    if (path === '/api/state') {
      if (failState) { const err = new Error('booting 500'); err.status = 500; throw err; }
      return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    }
    if (path === '/api/workspaces/members') { memberGetCount++; return [{subject: 'u-aaron', role: 'operator', preferred_username: 'aaron'}]; }
    const err = new Error('not found'); err.status = 404; throw err;
  });
  assert.equal(await memRec.switchWorkspace('proj-ai'), false);
  assert.equal(memberGetCount, 0);
  // Before loaded, members table must NOT claim "还没有成员".
  memRec.changeView('members');
  assert.doesNotMatch(treeText(memRec.node('member-rows')), /还没有成员/);
  failState = false;
  assert.equal(await memRec.refresh(), true);
  await new Promise(r => setTimeout(r, 0));
  assert.equal(memberGetCount, 1);
  assert.match(treeText(memRec.node('member-rows')), /@aaron/);

  // P2-4: cached metering followed by 500 keeps cache AND shows stale warning; incomplete 200 {scope, scope_id} is rejected.
  const staleUI = load();
  staleUI.app.authorized = true; staleUI.app.connected = true;
  staleUI.applySession(workspaceSession());
  staleUI.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
  let failMeter = false;
  staleUI.setAPI(async (path) => {
    if (path === '/api/workspaces/quotas') return {project: {project_id: 'proj-personal', quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 20}}};
    if (path === '/api/workspaces/metering') {
      if (failMeter) { const err = new Error('meter 500'); err.status = 500; throw err; }
      return {scope: 'project', scope_id: 'proj-personal', vcpu_seconds: 3600, memory_mib_seconds: 0, relay_bytes: 0, gpu_seconds: 0, negative_balance: false};
    }
    throw new Error('unexpected');
  });
  await staleUI.refreshWorkspaceTelemetry();
  assert.equal(staleUI.app.meteringStale, false);
  failMeter = true;
  await staleUI.refreshWorkspaceTelemetry();
  assert.equal(staleUI.app.meteringStale, true);
  assert.match(treeText(staleUI.node('members-metering-body')), /刷新失败.*数据/);

  const incompleteUI = load();
  incompleteUI.app.authorized = true; incompleteUI.app.connected = true;
  incompleteUI.applySession(workspaceSession());
  incompleteUI.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
  incompleteUI.setAPI(async (path) => {
    if (path === '/api/workspaces/quotas') return {project: {project_id: 'proj-personal', quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 20}}};
    if (path === '/api/workspaces/metering') return {scope: 'project', scope_id: 'proj-personal'};
    throw new Error('unexpected');
  });
  await incompleteUI.refreshWorkspaceTelemetry();
  assert.equal(incompleteUI.app.meteringStatus, 'error');
  assert.match(treeText(incompleteUI.node('members-metering-body')), /用量没有加载/);
  assert.doesNotMatch(treeText(incompleteUI.node('members-metering-body')), /还没有用量/);

  // P2-5: opening limits dialog does NOT overwrite top #metric-limit when control-plane quotas are active.
  const limUI = load();
  limUI.app.authorized = true; limUI.app.connected = true;
  limUI.applySession(workspaceSession());
  limUI.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: 2, can_manage: true}};
  limUI.app.quotas = {project: {quota: {max_active_sandboxes: 8}, usage: {active_sandboxes: 2, reserved_sandboxes: 1}}};
  limUI.app.quotasStatus = 'loaded';
  limUI.renderMetrics();
  assert.equal(limUI.node('metric-limit').textContent, '(+1 预留) / 配额 8 台');
  limUI.setAPI(async (path) => path === '/api/admin/limits' ? {limits: {max_vms: 2, can_manage: true}} : {});
  await limUI.openLimits();
  assert.equal(limUI.node('metric-limit').textContent, '(+1 预留) / 配额 8 台');

  // Physical removal of pairing key via localStorage.removeItem on workspace switch.
  const pairUI = load();
  pairUI.app.authorized = true; pairUI.app.connected = true;
  pairUI.applySession(workspaceSession());
  pairUI.setNodePairSession(pairingSession({id: 'pair-phys'}), true);
  assert.equal(pairUI.stored.has('hybrid-node-pair:proj-personal:u-aaron'), true);
  pairUI.clearPrivateState();
  assert.equal(pairUI.stored.has('hybrid-node-pair:proj-personal:u-aaron'), false);
});

test('Cross-track contracts: X-HBX-Project header on project APIs, 409 workspace changed reconcile without logout, and collection DELETE /api/workspaces/members for special subjects', async () => {
  const sent = [];
  let force409 = false;
  const ui = load({
    fetch: async (path, config) => {
      sent.push({path, method: config.method, headers: {...config.headers}, body: config.body ? JSON.parse(config.body) : undefined});
      if (force409 && path === '/api/sandboxes') {
        force409 = false;
        return {ok: false, status: 409, json: async () => ({error: {code: 'workspace_changed', message: 'workspace changed in another tab'}})};
      }
      if (path === '/api/session') return {ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-re', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}})};
      if (path === '/api/state') return {ok: true, status: 200, json: async () => ({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []})};
      return {ok: true, status: 200, json: async () => ({ok: true})};
    },
  });
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());

  // Non-project endpoints omit X-HBX-Project (exact method+path match); all other /api/* include X-HBX-Project.
  assert.equal(ui.isProjectScopedAPI('/api/session', 'GET'), false);
  assert.equal(ui.isProjectScopedAPI('/api/session', 'POST'), true);
  assert.equal(ui.isProjectScopedAPI('/api/session', 'PUT'), true);
  assert.equal(ui.isProjectScopedAPI('/api/session', 'DELETE'), true);
  assert.equal(ui.isProjectScopedAPI('/api/session/project', 'POST'), false);
  assert.equal(ui.isProjectScopedAPI('/api/session/project', 'GET'), true);
  assert.equal(ui.isProjectScopedAPI('/api/session/project', 'PUT'), true);
  assert.equal(ui.isProjectScopedAPI('/api/session/project', 'DELETE'), true);
  assert.equal(ui.isProjectScopedAPI('/api/invites/accept', 'POST'), false);
  assert.equal(ui.isProjectScopedAPI('/api/invites/accept', 'GET'), true);
  assert.equal(ui.isProjectScopedAPI('/api/invites/accept', 'PUT'), true);
  assert.equal(ui.isProjectScopedAPI('/api/invites/accept', 'DELETE'), true);
  assert.equal(ui.isProjectScopedAPI('/api/workspaces', 'POST'), false);
  assert.equal(ui.isProjectScopedAPI('/api/workspaces', 'GET'), true);
  assert.equal(ui.isProjectScopedAPI('/api/workspaces', 'PUT'), true);
  assert.equal(ui.isProjectScopedAPI('/api/workspaces', 'DELETE'), true);
  assert.equal(ui.isProjectScopedAPI('/auth/logout', 'POST'), false);
  assert.equal(ui.isProjectScopedAPI('/api/workspaces/members', 'GET'), true);
  assert.equal(ui.isProjectScopedAPI('/api/workspaces/members', 'DELETE'), true);
  assert.equal(ui.isProjectScopedAPI('/api/state', 'GET'), true);

  await ui.api('/api/session');
  await ui.api('/api/workspaces', {name: 'X', slug: 'x'});
  assert.equal(sent[0].headers['X-HBX-Project'], undefined);
  assert.equal(sent[1].headers['X-HBX-Project'], undefined);

  // Special subject removal uses collection DELETE /api/workspaces/members with JSON body, X-CSRF-Token, and X-HBX-Project.
  const weirdSubject = 'https://idp.example/users/a+b=c%20\\d';
  ui.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: weirdSubject, role: 'operator'}];
  ui.membersState.confirmRemove = weirdSubject;
  await ui.removeMember(weirdSubject);
  const delReq = sent.find(r => r.method === 'DELETE' && r.path === '/api/workspaces/members');
  assert.ok(delReq);
  assert.deepEqual(delReq.body, {subject: weirdSubject});
  assert.equal(delReq.headers['X-CSRF-Token'], 'csrf-ws-1');
  assert.equal(delReq.headers['X-HBX-Project'], 'proj-personal');
  assert.equal(delReq.headers['Content-Type'], 'application/json');

  // 409 workspace changed triggers reconcile without logging out.
  force409 = true;
  await assert.rejects(() => ui.api('/api/sandboxes', {name: 'vm1'}), err => err.status === 409 && err.workspaceChanged === true);
  await new Promise(r => setTimeout(r, 10));
  assert.equal(ui.app.authorized, true);
  assert.equal(ui.app.user.project, 'proj-ai');
});

test('R3 P1-1: member role divergence shares allowReconcile budget without infinite session loops and switching into members view emits single GET each', async () => {
  // (a) Direct refresh on members view with persistent owner session vs viewer member list -> strictly bounded /api/session (1 call) and owner controls locked.
  const uiA = load();
  uiA.app.authorized = true; uiA.app.connected = true;
  uiA.applySession(workspaceSession());
  uiA.app.view = 'members';
  let sessionA = 0;
  uiA.setAPI(async (path) => {
    if (path === '/api/session') { sessionA++; return workspaceSession(); }
    if (path === '/api/state') return {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
    if (path === '/api/workspaces/members') return [{subject: 'u-aaron', project_id: 'proj-personal', role: 'viewer'}];
    if (path === '/api/workspaces/invites') return [];
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await uiA.refresh();
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sessionA, 1);
  assert.equal(uiA.app.identityPendingSync, true);
  assert.equal(uiA.isOwner(), false);
  assert.equal(uiA.node('invites-section').hidden, true);
  assert.match(uiA.node('global-error').textContent, /不能更改/);

  // (b) Initial state returns foreign project (or 409), session returns A owner, members persists viewer -> strictly 1 /api/session call and locked.
  const uiB = load();
  uiB.app.authorized = true; uiB.app.connected = true;
  uiB.applySession(workspaceSession());
  uiB.app.view = 'members';
  let sessionB = 0, stateCountB = 0;
  uiB.setAPI(async (path) => {
    if (path === '/api/session') { sessionB++; return workspaceSession(); }
    if (path === '/api/state') {
      stateCountB++;
      return {project: stateCountB === 1 ? 'proj-ai' : 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
    }
    if (path === '/api/workspaces/members') return [{subject: 'u-aaron', project_id: 'proj-personal', role: 'viewer'}];
    if (path === '/api/workspaces/invites') return [];
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await uiB.refresh();
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sessionB, 1);
  assert.equal(uiB.app.identityPendingSync, true);
  assert.equal(uiB.isOwner(), false);

  // (c) Switch POST returns 200 invalid JSON -> calibrates to B -> members keeps returning A (or 409) -> only 1 /api/session call, never loops.
  let sessionC = 0, membersCallsC = 0;
  const uiC = load({
    fetch: async (path) => {
      if (path === '/api/session/project') return {ok: true, status: 200, json: async () => { throw new SyntaxError('bad json'); }};
      if (path === '/api/session') {
        sessionC++;
        return {ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-b', user: {subject: 'u-aaron', role: 'owner', project: 'proj-ai', preferred_username: 'aaron'}})};
      }
      if (path === '/api/state') return {ok: true, status: 200, json: async () => ({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []})};
      if (path === '/api/workspaces/members') {
        membersCallsC++;
        return {ok: true, status: 200, json: async () => [{subject: 'u-aaron', project_id: 'proj-personal', role: 'owner'}]};
      }
      if (path === '/api/workspaces/invites') return {ok: true, status: 200, json: async () => []};
      return {ok: false, status: 404, json: async () => ({error: 'not found'})};
    },
  });
  uiC.app.authorized = true; uiC.app.connected = true;
  uiC.applySession(workspaceSession());
  uiC.app.view = 'members';
  await uiC.switchWorkspace('proj-ai');
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sessionC, 1);
  assert.equal(membersCallsC, 1);
  assert.match(String(uiC.membersState.error), /其他工作空间/);

  // (d) Normal switch into members view issues members & invites GET exactly once each (no duplicate load).
  const uiD = load();
  uiD.app.authorized = true; uiD.app.connected = true;
  uiD.applySession(workspaceSession());
  uiD.app.view = 'members';
  let mGets = 0, iGets = 0;
  uiD.setAPI(async (path) => {
    if (path === '/api/session/project') return workspaceSession({csrf: 'csrf-d', user: {subject: 'u-aaron', role: 'owner', project: 'proj-ai', preferred_username: 'aaron'}});
    if (path === '/api/state') return {project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []};
    if (path === '/api/workspaces/members') { mGets++; return [{subject: 'u-aaron', project_id: 'proj-ai', role: 'owner'}]; }
    if (path === '/api/workspaces/invites') { iGets++; return []; }
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await uiD.switchWorkspace('proj-ai');
  await new Promise(r => setTimeout(r, 20));
  assert.equal(mGets, 1);
  assert.equal(iGets, 1);
});

test('R3 P1-2: earlier switch finally cannot unlock a newer in-flight switch workspaceTransitioning lock', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());

  let resolveBState, resolveSecondPost;
  const switchPosts = [];
  ui.setAPI((path, body) => {
    if (path === '/api/session/project') {
      switchPosts.push(body.project_id);
      if (switchPosts.length === 1) {
        return Promise.resolve(workspaceSession({csrf: 'csrf-b', user: {subject: 'u-aaron', role: 'operator', project: 'proj-ai', preferred_username: 'aaron'}}));
      }
      return new Promise(r => { resolveSecondPost = r; });
    }
    if (path === '/api/state') {
      if (!resolveBState) return new Promise(r => { resolveBState = r; });
      return Promise.resolve({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []});
    }
    const err = new Error('not found'); err.status = 404; return Promise.reject(err);
  });

  // 1. Switch A -> B: POST succeeds immediately, B's first state is held.
  const firstSwitch = ui.switchWorkspace('proj-ai');
  await new Promise(r => setTimeout(r, 0));
  assert.equal(ui.app.user.project, 'proj-ai');
  assert.equal(ui.app.workspaceTransitioning, false);

  // 2. Initiate switch B -> A while B's first state is still pending; hold second POST.
  const secondSwitch = ui.switchWorkspace('proj-personal');
  assert.equal(ui.app.workspaceTransitioning, true);
  assert.equal(ui.node('workspace-trigger').disabled, true);

  // 3. Release B's state -> firstSwitch finishes and runs finally, MUST NOT unlock secondSwitch!
  resolveBState({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []});
  assert.equal(await firstSwitch, false);
  assert.equal(ui.app.workspaceTransitioning, true);
  assert.equal(ui.node('workspace-trigger').disabled, true);

  // Duplicate click while second POST is in flight must be blocked (no 3rd POST!).
  assert.equal(await ui.switchWorkspace('proj-personal'), false);
  assert.deepEqual(switchPosts, ['proj-ai', 'proj-personal']);

  // 4. Release second POST -> completes cleanly and unlocks.
  resolveSecondPost(workspaceSession({csrf: 'csrf-a2', user: {subject: 'u-aaron', role: 'owner', project: 'proj-personal', preferred_username: 'aaron'}}));
  assert.equal(await secondSwitch, true);
  assert.equal(ui.app.workspaceTransitioning, false);
  assert.equal(ui.app.user.project, 'proj-personal');
  assert.equal(ui.node('workspace-trigger').disabled, false);
});

test('R3 P1-3: late 409 after self-demotion preserves identityPendingSync across repeated session 500s until authoritative viewer session arrives', async () => {
  let resolveOldState;
  let sessionCount = 0;
  let sessionMode = 'fail';
  let stateRequests = 0;
  const ui = load({
    fetch: (path, config) => {
      if (path === '/api/state') {
        stateRequests++;
        if (stateRequests === 1) {
          return new Promise(r => { resolveOldState = r; });
        }
        return Promise.resolve({ok: true, status: 200, json: async () => ({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []})});
      }
      if (path === '/api/workspaces/members' && config.method === 'PUT') {
        return Promise.resolve({ok: true, status: 200, json: async () => ({updated: true})});
      }
      if (path === '/api/session') {
        sessionCount++;
        if (sessionMode === 'fail') {
          return Promise.resolve({ok: false, status: 500, json: async () => ({error: 'session unavailable'})});
        }
        return Promise.resolve({ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-v', user: {subject: 'u-aaron', role: 'viewer', project: 'proj-personal', preferred_username: 'aaron'}})});
      }
      if (path === '/api/workspaces/members') {
        return Promise.resolve({ok: true, status: 200, json: async () => [{subject: 'u-aaron', role: 'viewer'}, {subject: 'u-other', role: 'owner'}]});
      }
      return Promise.resolve({ok: false, status: 404, json: async () => ({error: 'not found'})});
    },
  });
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'members';
  ui.membersState.items = [
    {subject: 'u-aaron', role: 'owner', preferred_username: 'aaron'},
    {subject: 'u-other', role: 'owner', preferred_username: 'other'},
  ];
  ui.membersState.loaded = true;

  // 1. Start old /api/state request and hold it.
  const oldRefresh = ui.refresh();
  await new Promise(r => setTimeout(r, 0));
  assert.equal(stateRequests, 1);

  // 2. Self-demote PUT succeeds -> 1st GET /api/session returns 500 -> identity lock active.
  await ui.updateMemberRole('u-aaron', 'viewer');
  assert.equal(sessionCount, 1);
  assert.equal(ui.app.identityPendingSync, true);
  assert.equal(ui.isOwner(), false);
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.node('invite-create-submit').disabled, true);

  // 3. Release old /api/state with A1 gateway nested Conflict 409 -> 2nd GET /api/session also returns 500.
  resolveOldState({ok: false, status: 409, json: async () => ({error: {code: 'Conflict', message: 'active workspace changed in another tab'}})});
  await oldRefresh;
  await new Promise(r => setTimeout(r, 15));
  assert.equal(sessionCount, 2);
  assert.equal(ui.app.identityPendingSync, true);
  assert.equal(ui.isOwner(), false);
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.node('invite-create-submit').disabled, true);

  // 4. Next refresh MUST retry /api/session (NOT call /api/state 200 to unlock old owner!).
  const blockedRefresh = await ui.refresh();
  assert.equal(blockedRefresh, false);
  assert.equal(sessionCount, 3);
  assert.equal(stateRequests, 1);
  assert.equal(ui.app.identityPendingSync, true);
  assert.equal(ui.isOwner(), false);
  assert.equal(ui.node('invites-section').hidden, true);
  assert.equal(ui.node('invite-create-submit').disabled, true);

  // 5. Finally /api/session recovers with viewer role -> unlocks cleanly as viewer.
  sessionMode = 'viewer';
  const ok = await ui.refresh();
  assert.equal(ok, true);
  assert.equal(sessionCount, 4);
  assert.equal(ui.app.identityPendingSync, false);
  assert.equal(ui.app.user.role, 'viewer');
  assert.equal(ui.isOwner(), false);
  assert.equal(ui.node('invites-section').hidden, true);
});

test('R3 P2-1 & P2-2: rejected switch recovers interrupted members/invites loading and metering rejects boolean-only negative_balance payloads', async () => {
  // R3 P2-1: A's members & invites GETs in flight -> switch B fails with 403 -> old responses resolve -> loading resets and lists reload cleanly.
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
  ui.app.view = 'members';

  let resolveOldMembers, resolveOldInvites;
  let membersCalls = 0, invitesCalls = 0;
  ui.setAPI((path) => {
    if (path === '/api/workspaces/members') {
      membersCalls++;
      if (membersCalls === 1) return new Promise(r => { resolveOldMembers = r; });
      return Promise.resolve([{subject: 'u-aaron', project_id: 'proj-personal', role: 'owner', preferred_username: 'aaron'}]);
    }
    if (path === '/api/workspaces/invites') {
      invitesCalls++;
      if (invitesCalls === 1) return new Promise(r => { resolveOldInvites = r; });
      return Promise.resolve([{invite_id: 'inv-1', project_id: 'proj-personal', role: 'operator', max_uses: 5, uses: 0, created_by: 'u-aaron', expires_at: '2026-12-30T00:00:00Z'}]);
    }
    if (path === '/api/session/project') {
      const err = new Error('forbidden'); err.status = 403; return Promise.reject(err);
    }
    const err = new Error('not found'); err.status = 404; return Promise.reject(err);
  });

  const initialLoad = ui.loadMembersView();
  assert.equal(ui.membersState.loading, true);
  assert.equal(ui.invitesState.loading, true);

  assert.equal(await ui.switchWorkspace('proj-ai'), false);
  resolveOldMembers([{subject: 'stale-old', role: 'owner'}]);
  resolveOldInvites([]);
  await initialLoad;
  await new Promise(r => setTimeout(r, 15));

  assert.equal(membersCalls, 2);
  assert.equal(invitesCalls, 2);
  assert.equal(ui.membersState.loading, false);
  assert.equal(ui.invitesState.loading, false);
  assert.equal(ui.membersState.loaded, true);
  assert.equal(ui.invitesState.loaded, true);
  assert.equal(ui.node('members-refresh').disabled, false);
  assert.match(treeText(ui.node('member-rows')), /@aaron/);

  // R3 P2-2: metering payloads with only negative_balance (false or true) and no numeric fields are rejected; explicit numeric zeros are accepted.
  for (const negFlag of [false, true]) {
    const mUI = load();
    mUI.app.authorized = true; mUI.app.connected = true;
    mUI.applySession(workspaceSession());
    mUI.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
    mUI.setAPI(async (path) => {
      if (path === '/api/workspaces/quotas') return {project: {project_id: 'proj-personal', quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 0}}};
      if (path === '/api/workspaces/metering') return {scope: 'project', scope_id: 'proj-personal', negative_balance: negFlag};
      const err = new Error('not found'); err.status = 404; throw err;
    });
    await mUI.refreshWorkspaceTelemetry();
    assert.equal(mUI.app.meteringStatus, 'error');
    assert.match(treeText(mUI.node('members-metering-body')), /用量没有加载/);
    assert.doesNotMatch(treeText(mUI.node('members-metering-body')), /还没有用量/);
  }

  const zeroUI = load();
  zeroUI.app.authorized = true; zeroUI.app.connected = true;
  zeroUI.applySession(workspaceSession());
  zeroUI.app.data = {project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []};
  zeroUI.setAPI(async (path) => {
    if (path === '/api/workspaces/quotas') return {project: {project_id: 'proj-personal', quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 0}}};
    if (path === '/api/workspaces/metering') return {scope: 'project', scope_id: 'proj-personal', vcpu_seconds: 0, memory_mib_seconds: 0, relay_bytes: 0, negative_balance: false};
    const err = new Error('not found'); err.status = 404; throw err;
  });
  await zeroUI.refreshWorkspaceTelemetry();
  assert.equal(zeroUI.app.meteringStatus, 'loaded');
  assert.match(treeText(zeroUI.node('members-metering-body')), /0 vCPU·h/);
  assert.match(treeText(zeroUI.node('members-metering-body')), /还没有用量/);
});

test('R4 P1-1: old 409 arriving before self-demotion PUT 200 with session 503 preserves identityPendingSync lock until authoritative viewer session arrives', async () => {
  const conflictPayloads = [
    {error: {code: 'Conflict', message: 'active workspace changed in another tab'}},
    {error: {code: 'workspace_changed', message: 'workspace changed'}},
  ];
  for (const conflictBody of conflictPayloads) {
    let resolveOldState, resolvePut, resolveSession1;
    let stateCalls = 0, sessionCalls = 0;
    let sessionMode = 'hold503';
    const ui = load({
      fetch: (path, config) => {
        if (path === '/api/state') {
          stateCalls++;
          if (stateCalls === 1) return new Promise(r => { resolveOldState = r; });
          return Promise.resolve({ok: true, status: 200, json: async () => ({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []})});
        }
        if (path === '/api/workspaces/members' && config.method === 'PUT') {
          return new Promise(r => { resolvePut = r; });
        }
        if (path === '/api/session') {
          sessionCalls++;
          if (sessionCalls === 1 && sessionMode === 'hold503') {
            return new Promise(r => { resolveSession1 = r; });
          }
          if (sessionMode === 'fail503') {
            return Promise.resolve({ok: false, status: 503, json: async () => ({error: 'session 503'})});
          }
          return Promise.resolve({ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-v4', user: {subject: 'u-aaron', role: 'viewer', project: 'proj-personal', preferred_username: 'aaron'}})});
        }
        if (path === '/api/workspaces/members') {
          return Promise.resolve({ok: false, status: 500, json: async () => ({error: 'members unavailable'})});
        }
        if (path === '/api/workspaces/invites') {
          return Promise.resolve({ok: false, status: 403, json: async () => ({error: 'forbidden'})});
        }
        return Promise.resolve({ok: false, status: 404, json: async () => ({error: 'not found'})});
      },
    });
    ui.app.authorized = true; ui.app.connected = true;
    ui.applySession(workspaceSession());
    ui.app.view = 'members';
    ui.membersState.items = [
      {subject: 'u-aaron', role: 'owner', preferred_username: 'aaron'},
      {subject: 'u-other', role: 'owner', preferred_username: 'other'},
    ];
    ui.membersState.loaded = true;

    // 1. Hold old state GET and self-demotion PUT.
    const oldRefresh = ui.refresh();
    await new Promise(r => setTimeout(r, 0));
    const demoting = ui.updateMemberRole('u-aaron', 'viewer');
    await new Promise(r => setTimeout(r, 0));
    assert.equal(ui.app.identityPendingSync, true);
    assert.equal(ui.isOwner(), false);

    // 2. Release old state with 409 FIRST (starts GET /api/session #1).
    resolveOldState({ok: false, status: 409, json: async () => conflictBody});
    await oldRefresh;
    await new Promise(r => setTimeout(r, 5));
    assert.equal(sessionCalls, 1);

    // 3. Release self-demotion PUT 200 BEFORE session #1 resolves.
    resolvePut({ok: true, status: 200, json: async () => ({updated: true})});
    await demoting;
    await new Promise(r => setTimeout(r, 5));

    // 4. Now let session #1 fail with 503 -> lock MUST remain active!
    sessionMode = 'fail503';
    resolveSession1({ok: false, status: 503, json: async () => ({error: 'session 503'})});
    await new Promise(r => setTimeout(r, 10));
    assert.equal(ui.app.identityPendingSync, true);
    assert.equal(ui.isOwner(), false);
    assert.equal(ui.node('invites-section').hidden, true);
    assert.equal(ui.node('invite-create-submit').disabled, true);

    // 5. Ordinary refresh while session is still 503 must retry /api/session, NOT restore owner via state 200!
    assert.equal(await ui.refresh(), false);
    assert.equal(stateCalls, 1);
    assert.equal(sessionCalls, 2);
    assert.equal(ui.app.identityPendingSync, true);
    assert.equal(ui.isOwner(), false);
    assert.equal(ui.node('invites-section').hidden, true);
    assert.equal(ui.node('invite-create-submit').disabled, true);

    // 6. Authoritative viewer session finally arrives -> unlocks cleanly as viewer.
    sessionMode = 'viewer';
    assert.equal(await ui.refresh(), true);
    assert.equal(sessionCalls, 3);
    assert.equal(ui.app.identityPendingSync, false);
    assert.equal(ui.app.user.role, 'viewer');
    assert.equal(ui.isOwner(), false);
    assert.equal(ui.node('invites-section').hidden, true);
  }

  // Standalone reconcileSessionFromServer failing with 503 also locks identityPendingSync so next refresh checks /api/session first.
  let recSessions = 0, recStates = 0, recFail = true;
  const recUI = load({
    fetch: async (path) => {
      if (path === '/api/session') {
        recSessions++;
        if (recFail) return {ok: false, status: 503, json: async () => ({error: 'unavailable'})};
        return {ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-ok', user: {subject: 'u-aaron', role: 'viewer', project: 'proj-personal', preferred_username: 'aaron'}})};
      }
      if (path === '/api/state') {
        recStates++;
        return {ok: true, status: 200, json: async () => ({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []})};
      }
      return {ok: false, status: 404, json: async () => ({error: 'not found'})};
    },
  });
  recUI.app.authorized = true; recUI.app.connected = true;
  recUI.applySession(workspaceSession());
  assert.equal(await recUI.reconcileSessionFromServer('drift'), false);
  assert.equal(recUI.app.identityPendingSync, true);
  assert.equal(recUI.isOwner(), false);
  assert.equal(await recUI.refresh(), false);
  assert.equal(recStates, 0);
  assert.equal(recSessions, 2);
  recFail = false;
  assert.equal(await recUI.refresh(), true);
  assert.equal(recUI.app.identityPendingSync, false);
  assert.equal(recUI.app.user.role, 'viewer');

  // Definite business 403 on self-demotion PUT restores original non-pending state.
  const bizUI = load({
    fetch: async (path, config) => {
      if (path === '/api/workspaces/members' && config.method === 'PUT') {
        return {ok: false, status: 403, json: async () => ({error: 'policy denied'})};
      }
      return {ok: false, status: 404, json: async () => ({error: 'not found'})};
    },
  });
  bizUI.app.authorized = true; bizUI.app.connected = true;
  bizUI.applySession(workspaceSession());
  bizUI.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: 'u-other', role: 'owner'}];
  await bizUI.updateMemberRole('u-aaron', 'viewer');
  assert.equal(bizUI.app.identityPendingSync, false);
  assert.equal(bizUI.isOwner(), true);
});

test('R4 P2-1: parallel requests from a single refresh share one consumable reconcile budget across staggered 409s while next independent refresh can still retry', async () => {
  for (const mode of ['503', 'owner', 'viewer']) {
    let resolveInvites, resolveQuotas, resolveMetering;
    let sessionCalls = 0, invitesCalls = 0, quotasCalls = 0, meteringCalls = 0;
    const ui = load({
      fetch: (path) => {
        if (path === '/api/state') {
          return Promise.resolve({ok: true, status: 200, json: async () => ({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []})});
        }
        if (path === '/api/workspaces/members') {
          return Promise.resolve({ok: true, status: 200, json: async () => [{subject: 'u-aaron', project_id: 'proj-personal', role: 'viewer'}]});
        }
        if (path === '/api/workspaces/invites') {
          invitesCalls++;
          if (invitesCalls === 1) return new Promise(r => { resolveInvites = r; });
          return Promise.resolve({ok: true, status: 200, json: async () => []});
        }
        if (path === '/api/workspaces/quotas') {
          quotasCalls++;
          if (quotasCalls === 1) return new Promise(r => { resolveQuotas = r; });
          return Promise.resolve({ok: true, status: 200, json: async () => ({project: {project_id: 'proj-personal', quota: {max_disk_gib: 100}, usage: {committed_disk_gib: 0}}})});
        }
        if (path === '/api/workspaces/metering') {
          meteringCalls++;
          if (meteringCalls === 1) return new Promise(r => { resolveMetering = r; });
          return Promise.resolve({ok: true, status: 200, json: async () => ({scope: 'project', scope_id: 'proj-personal', vcpu_seconds: 0, memory_mib_seconds: 0, relay_bytes: 0, negative_balance: false})});
        }
        if (path === '/api/session') {
          sessionCalls++;
          if (mode === '503') {
            return Promise.resolve({ok: false, status: 503, json: async () => ({error: 'session 503'})});
          }
          const role = mode === 'owner' ? 'owner' : 'viewer';
          return Promise.resolve({ok: true, status: 200, json: async () => workspaceSession({csrf: `csrf-${role}`, user: {subject: 'u-aaron', role, project: 'proj-personal', preferred_username: 'aaron'}})});
        }
        return Promise.resolve({ok: false, status: 404, json: async () => ({error: 'not found'})});
      },
    });
    ui.app.authorized = true; ui.app.connected = true;
    ui.app.telemetryEnabled = true;
    ui.applySession(workspaceSession());
    ui.app.view = 'members';

    // Single members-view refresh triggers state -> members (viewer -> 1st session) + held invites/quotas/metering.
    await ui.refresh();
    await new Promise(r => setTimeout(r, 25));
    assert.equal(sessionCalls, 1);

    // Staggered release of same-cycle invites, quotas, metering returning gateway 409 -> MUST NOT trigger extra /api/session calls!
    const resp409 = {ok: false, status: 409, json: async () => ({error: {code: 'Conflict', message: 'active workspace changed'}})};
    resolveInvites(resp409);
    await new Promise(r => setTimeout(r, 15));
    assert.equal(sessionCalls, 1);

    resolveQuotas(resp409);
    await new Promise(r => setTimeout(r, 15));
    assert.equal(sessionCalls, 1);

    resolveMetering(resp409);
    await new Promise(r => setTimeout(r, 15));
    assert.equal(sessionCalls, 1);

    if (mode === '503' || mode === 'owner') {
      assert.equal(ui.app.identityPendingSync, true);
      // A brand-new independent refresh gets a fresh budget and CAN retry /api/session.
      await ui.refresh();
      await new Promise(r => setTimeout(r, 20));
      assert.equal(sessionCalls, 2);
    } else {
      assert.equal(ui.app.identityPendingSync, false);
      assert.equal(ui.app.user.role, 'viewer');
    }
  }
});

test('R5 P1-1: in-flight self DELETE/PUT blocks polling switches/unlocks, uncertain DELETE 500/503 never auto-switches while still member, and pre-write session snapshot is discarded on PUT 503', async () => {
  // (a) Self DELETE held while polling refresh() runs -> zero /api/session, zero /api/session/project, stays locked; then 403 / 409 / 503 handled cleanly.
  for (const status of [403, 409, 503]) {
    let resolveDel;
    let sessionCalls = 0, switchCalls = 0;
    const teamSession = workspaceSession({
      csrf: 'csrf-ai',
      user: {subject: 'u-aaron', role: 'owner', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'},
      workspaces: [
        {project_id: 'proj-personal', org_id: 'org-personal', slug: 'aaron-personal', name: 'Aaron Personal', personal: true, role: 'owner'},
        {project_id: 'proj-ai', org_id: 'org-ai', slug: 'ai-infra', name: 'AI Infra', personal: false, role: 'owner'},
      ],
    });
    const ui = load({
      fetch: (path, config) => {
        if (path === '/api/workspaces/members' && config.method === 'DELETE') {
          return new Promise(r => { resolveDel = r; });
        }
        if (path === '/api/session') {
          sessionCalls++;
          return Promise.resolve({ok: true, status: 200, json: async () => teamSession});
        }
        if (path === '/api/session/project') {
          switchCalls++;
          return Promise.resolve({ok: true, status: 200, json: async () => workspaceSession()});
        }
        if (path === '/api/state') {
          return Promise.resolve({ok: true, status: 200, json: async () => ({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []})});
        }
        if (path === '/api/workspaces/members') {
          return Promise.resolve({ok: true, status: 200, json: async () => [{subject: 'u-aaron', project_id: 'proj-ai', role: 'owner'}, {subject: 'u-other', project_id: 'proj-ai', role: 'owner'}]});
        }
        if (path === '/api/workspaces/invites') return Promise.resolve({ok: true, status: 200, json: async () => []});
        return Promise.resolve({ok: false, status: 404, json: async () => ({error: 'not found'})});
      },
    });
    ui.app.authorized = true; ui.app.connected = true;
    ui.applySession(teamSession);
    ui.app.view = 'members';
    ui.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: 'u-other', role: 'owner'}];
    ui.membersState.loaded = true;
    ui.membersState.confirmRemove = 'u-aaron';

    const deleting = ui.removeMember('u-aaron');
    await new Promise(r => setTimeout(r, 0));
    assert.equal(ui.app.selfMutationInFlight, 1);
    assert.equal(ui.app.identityPendingRemoved, false);

    // Polling refresh while DELETE is in flight MUST NOT call /api/session, MUST NOT switch to B, MUST NOT unlock!
    assert.equal(await ui.refresh(), false);
    assert.equal(sessionCalls, 0);
    assert.equal(switchCalls, 0);
    assert.equal(ui.app.user.project, 'proj-ai');
    assert.equal(ui.isOwner(), false);

    const errBody = status === 409 ? {error: {code: 'last_owner', message: 'cannot remove last owner'}} : {error: `http ${status}`};
    resolveDel({ok: false, status, json: async () => errBody});
    await deleting;
    assert.equal(ui.app.selfMutationInFlight, 0);
    assert.equal(switchCalls, 0);
    assert.equal(ui.app.user.project, 'proj-ai');
    assert.doesNotMatch(ui.node('toast').textContent, /你已离开原工作空间/);

    if (status === 403 || status === 409) {
      assert.equal(ui.app.identityPendingSync, false);
      assert.equal(ui.isOwner(), true);
      assert.ok(ui.membersState.error);
    } else {
      assert.equal(ui.app.identityPendingSync, true);
      // Subsequent refresh checks /api/session -> still member of proj-ai -> MUST stay in proj-ai without switching or claiming exit!
      assert.equal(await ui.refresh(), true);
      assert.equal(sessionCalls, 1);
      assert.equal(switchCalls, 0);
      assert.equal(ui.app.user.project, 'proj-ai');
      assert.doesNotMatch(ui.node('toast').textContent, /你已离开原工作空间/);
    }
  }

  // (b) Non-concurrent DELETE 500 followed by refresh showing still owner of A -> stays in A, never switches to B or toasts exit.
  let nonConcSwitch = 0;
  const teamSess2 = workspaceSession({
    csrf: 'csrf-ai2',
    user: {subject: 'u-aaron', role: 'owner', project: 'proj-ai', org_id: 'org-ai', preferred_username: 'aaron'},
    workspaces: [
      {project_id: 'proj-personal', org_id: 'org-personal', slug: 'aaron-personal', name: 'Aaron Personal', personal: true, role: 'owner'},
      {project_id: 'proj-ai', org_id: 'org-ai', slug: 'ai-infra', name: 'AI Infra', personal: false, role: 'owner'},
    ],
  });
  const ncUI = load({
    fetch: async (path, config) => {
      if (path === '/api/workspaces/members' && config.method === 'DELETE') return {ok: false, status: 500, json: async () => ({error: 'db timeout'})};
      if (path === '/api/session') return {ok: true, status: 200, json: async () => teamSess2};
      if (path === '/api/session/project') { nonConcSwitch++; return {ok: true, status: 200, json: async () => workspaceSession()}; }
      if (path === '/api/state') return {ok: true, status: 200, json: async () => ({project: 'proj-ai', nodes: [], sandboxes: [], operations: [], storage: []})};
      if (path === '/api/workspaces/members') return {ok: true, status: 200, json: async () => [{subject: 'u-aaron', project_id: 'proj-ai', role: 'owner'}, {subject: 'u-other', project_id: 'proj-ai', role: 'owner'}]};
      if (path === '/api/workspaces/invites') return {ok: true, status: 200, json: async () => []};
      return {ok: false, status: 404, json: async () => ({error: 'not found'})};
    },
  });
  ncUI.app.authorized = true; ncUI.app.connected = true;
  ncUI.applySession(teamSess2);
  ncUI.app.view = 'members';
  ncUI.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: 'u-other', role: 'owner'}];
  ncUI.membersState.confirmRemove = 'u-aaron';
  await ncUI.removeMember('u-aaron');
  assert.equal(ncUI.app.identityPendingSync, true);
  assert.equal(await ncUI.refresh(), true);
  assert.equal(nonConcSwitch, 0);
  assert.equal(ncUI.app.user.project, 'proj-ai');
  assert.doesNotMatch(ncUI.node('toast').textContent, /你已离开原工作空间/);

  // (c) Self PUT held -> polling refresh stays locked; and old state 409 -> PUT 503 -> pre-write owner session is discarded & triggers 2nd post-write session.
  let resolveOldState, resolvePut, resolveSession1;
  let stateCalls = 0, sessionCalls = 0;
  const putUI = load({
    fetch: (path, config) => {
      if (path === '/api/state') {
        stateCalls++;
        if (stateCalls === 1) return new Promise(r => { resolveOldState = r; });
        return Promise.resolve({ok: true, status: 200, json: async () => ({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []})});
      }
      if (path === '/api/workspaces/members' && config.method === 'PUT') {
        return new Promise(r => { resolvePut = r; });
      }
      if (path === '/api/session') {
        sessionCalls++;
        if (sessionCalls === 1) return new Promise(r => { resolveSession1 = r; });
        return Promise.resolve({ok: false, status: 503, json: async () => ({error: 'post-write session 503'})});
      }
      if (path === '/api/workspaces/members') return Promise.resolve({ok: false, status: 503, json: async () => ({error: 'members 503'})});
      if (path === '/api/workspaces/invites') return Promise.resolve({ok: false, status: 403, json: async () => ({error: 'invites 403'})});
      return Promise.resolve({ok: false, status: 404, json: async () => ({error: 'not found'})});
    },
  });
  putUI.app.authorized = true; putUI.app.connected = true;
  putUI.applySession(workspaceSession());
  putUI.app.view = 'members';
  putUI.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: 'u-other', role: 'owner'}];
  putUI.membersState.loaded = true;

  const oldStateRefresh = putUI.refresh();
  await new Promise(r => setTimeout(r, 0));
  const demoting = putUI.updateMemberRole('u-aaron', 'viewer');
  await new Promise(r => setTimeout(r, 0));
  // Polling refresh during held PUT stays blocked & emits 0 session calls.
  assert.equal(await putUI.refresh(), false);
  assert.equal(sessionCalls, 0);
  assert.equal(putUI.isOwner(), false);

  // Release old state 409 -> starts pre-write session #1.
  resolveOldState({ok: false, status: 409, json: async () => ({error: {code: 'Conflict', message: 'active workspace changed'}})});
  await oldStateRefresh;
  await new Promise(r => setTimeout(r, 5));
  assert.equal(sessionCalls, 1);

  // Release PUT 503 -> increments identitySyncRequiredVersion!
  resolvePut({ok: false, status: 503, json: async () => ({error: 'upstream 503'})});
  await demoting;
  assert.equal(putUI.app.selfMutationInFlight, 0);

  // Now release pre-write owner session #1 -> MUST be discarded and trigger post-write session #2 (which returns 503 -> stays locked!).
  resolveSession1({ok: true, status: 200, json: async () => workspaceSession()});
  await new Promise(r => setTimeout(r, 20));
  assert.equal(sessionCalls, 2);
  assert.equal(stateCalls, 1);
  assert.equal(putUI.app.identityPendingSync, true);
  assert.equal(putUI.isOwner(), false);
  assert.equal(putUI.node('invites-section').hidden, true);
  assert.equal(putUI.node('invite-create-submit').disabled, true);
});

test('R5 P1-2: repeated polling refresh() during slow GET /api/session does not invalidate or starve post-write session verification', async () => {
  let resolveSlowSession;
  let sessionCalls = 0, stateCalls = 0;
  const ui = load({
    fetch: (path, config) => {
      if (path === '/api/workspaces/members' && config.method === 'PUT') {
        return Promise.resolve({ok: true, status: 200, json: async () => ({updated: true})});
      }
      if (path === '/api/session') {
        sessionCalls++;
        return new Promise(r => { resolveSlowSession = r; });
      }
      if (path === '/api/state') {
        stateCalls++;
        return Promise.resolve({ok: true, status: 200, json: async () => ({project: 'proj-personal', nodes: [], sandboxes: [], operations: [], storage: []})});
      }
      if (path === '/api/workspaces/members') {
        return Promise.resolve({ok: true, status: 200, json: async () => [{subject: 'u-aaron', project_id: 'proj-personal', role: 'viewer'}, {subject: 'u-other', project_id: 'proj-personal', role: 'owner'}]});
      }
      return Promise.resolve({ok: false, status: 404, json: async () => ({error: 'not found'})});
    },
  });
  ui.app.authorized = true; ui.app.connected = true;
  ui.applySession(workspaceSession());
  ui.app.view = 'members';
  ui.membersState.items = [{subject: 'u-aaron', role: 'owner'}, {subject: 'u-other', role: 'owner'}];
  ui.membersState.loaded = true;

  const demoting = ui.updateMemberRole('u-aaron', 'viewer');
  await new Promise(r => setTimeout(r, 5));
  assert.equal(sessionCalls, 1);
  assert.equal(ui.app.syncingIdentity, true);

  // Simulate 5 polling refresh() ticks arriving while the slow 3.2s /api/session is still in flight.
  for (let i = 0; i < 5; i++) {
    assert.equal(await ui.refresh(), false);
  }
  assert.equal(sessionCalls, 1);
  assert.equal(stateCalls, 0);

  // First and only valid viewer session resolves -> immediately applied and unlocked!
  resolveSlowSession({ok: true, status: 200, json: async () => workspaceSession({csrf: 'csrf-v-slow', user: {subject: 'u-aaron', role: 'viewer', project: 'proj-personal', preferred_username: 'aaron'}})});
  await demoting;
  await new Promise(r => setTimeout(r, 10));
  assert.equal(sessionCalls, 1);
  assert.equal(stateCalls, 1);
  assert.equal(ui.app.identityPendingSync, false);
  assert.equal(ui.app.syncingIdentity, false);
  assert.equal(ui.app.user.role, 'viewer');
  assert.equal(ui.node('invites-section').hidden, true);
});

test('new instances describe optional FUSE storage and invite placeholders align left', () => {
  const html = fs.readFileSync(__dirname + '/index.html', 'utf8');
  assert.ok(html.includes('\u9ed8\u8ba4\u4e0d\u6302\u8f7d\u5916\u90e8 FUSE \u5b58\u50a8\u63d2\u4ef6'));
  assert.ok(!html.includes('默认不挂载 JuiceFS'));
  const css = fs.readFileSync(__dirname + '/styles.css', 'utf8');
  assert.match(css, /\.invites-table td\.empty\[colspan\]\s*\{[^}]*text-align:\s*left/);
});

test('list divider resizes within bounds, collapses via button or drag snap, persists and refits terminal', () => {
  const ui = load();
  let fits = 0;
  ui.node('terminal-host').hidden = false;
  ui.app.terminal = {closed: false, fit: {fit() { fits++; }}};
  ui.initListLayout();
  assert.equal(ui.app.listWidth, 344);
  assert.equal(ui.node('main-content').style.getPropertyValue('--list-width'), '344px');
  assert.equal(ui.node('list-resizer').getAttribute('aria-valuenow'), '344');
  assert.equal(ui.app.listCollapsed, false);

  // Width clamping and persistence
  assert.equal(ui.setListWidth(100, true), 220);
  assert.equal(ui.stored.get('hbx.listWidth'), '220');
  assert.equal(ui.setListWidth(900, true), 460);
  assert.equal(ui.stored.get('hbx.listWidth'), '460');
  assert.ok(fits >= 2);

  // Keyboard resize + Enter toggle
  const key = (k, extra = {}) => { const e = {key: k, shiftKey: false, preventDefault() { this.prevented = true; }, ...extra}; ui.resizeListByKey(e); return e; };
  assert.equal(key('Home').prevented, true);
  assert.equal(ui.app.listWidth, 220);
  assert.equal(key('ArrowRight', {shiftKey: true}).prevented, true);
  assert.equal(ui.app.listWidth, 260);
  assert.equal(key('Enter').prevented, true);
  assert.equal(ui.app.listCollapsed, true);
  assert.equal(ui.node('main-content').classList.contains('list-collapsed'), true);
  assert.equal(ui.node('list-toggle').getAttribute('aria-expanded'), 'false');
  assert.equal(ui.stored.get('hbx.listCollapsed'), '1');

  // Toggle button expands back
  ui.node('list-toggle').events.get('click')();
  assert.equal(ui.app.listCollapsed, false);
  assert.equal(ui.node('list-toggle').getAttribute('aria-expanded'), 'true');
  assert.equal(ui.stored.get('hbx.listCollapsed'), '0');

  // Pointer drag below threshold snaps to collapsed; double-click resets default width
  const resizer = ui.node('list-resizer');
  resizer.setPointerCapture = () => {};
  resizer.events.get('pointerdown')({button: 0, pointerId: 1, preventDefault() {}});
  resizer.events.get('pointermove')({pointerId: 1, clientX: 380});
  assert.equal(ui.app.listWidth, 380);
  resizer.events.get('pointermove')({pointerId: 1, clientX: 110});
  assert.equal(ui.node('main-content').classList.contains('is-collapsing-list'), true);
  resizer.events.get('pointerup')({pointerId: 1});
  assert.equal(ui.app.listCollapsed, true);
  ui.setListCollapsed(false, {persist: true});
  resizer.events.get('dblclick')();
  assert.equal(ui.app.listWidth, 344);
});

test('closing detail dialog aborts in-flight file request and unlocks immediate reopen', async () => {
  const ui = fileUI();
  let aborted = false;
  let calls = 0;
  ui.setAPI((path, body, options) => {
    calls++;
    return new Promise((resolve, reject) => {
      options?.signal?.addEventListener?.('abort', () => {
        aborted = true;
        const err = new Error('aborted'); err.aborted = true; reject(err);
      });
      if (calls === 2) resolve(ui.record);
    });
  });
  const first = ui.browse('/workspace');
  assert.equal(ui.app.busy.has('files:file-vm'), true);
  ui.node('detail-dialog').close();
  ui.node('detail-dialog').events.get('close')();
  await first;
  assert.equal(aborted, true);
  assert.equal(ui.app.busy.has('files:file-vm'), false);
  ui.node('detail-dialog').show();
  await ui.browse('/workspace/project');
  assert.equal(calls, 2);
  assert.equal(ui.app.files.get('file-vm').path, '/workspace/project');
});

test('initial file read aborts and unlocks when sandbox generation changes before cache exists', async () => {
  const ui = fileUI();
  assert.equal(ui.app.files.has('file-vm'), false);
  let aborted = false;
  let resolveLate;
  ui.setAPI((path, body, options) => new Promise((resolve, reject) => {
    resolveLate = () => resolve({root: '/workspace', path: '/workspace', entries: [{name: 'stale.txt', path: '/workspace/stale.txt', type: 'file', size: 1, modified: '2026-01-01T00:00:00Z'}]});
    options?.signal?.addEventListener?.('abort', () => {
      aborted = true;
      const err = new Error('aborted'); err.aborted = true; reject(err);
    });
  }));
  const pending = ui.browse('/workspace');
  assert.equal(ui.app.busy.has('files:file-vm'), true);
  assert.equal(ui.node('files-refresh').disabled, true);
  // Generation bumps in /api/state while initial read is still hanging with no cache.
  ui.app.data.sandboxes[0] = {...ui.app.data.sandboxes[0], generation: 2};
  ui.renderDetail();
  assert.equal(aborted, true);
  assert.equal(ui.app.busy.has('files:file-vm'), false);
  assert.equal(ui.node('files-refresh').disabled, false);
  assert.match(ui.node('files-status').textContent, /实例状态或权限已变化/);
  resolveLate();
  await pending;
  assert.equal(ui.app.files.has('file-vm'), false);
  // A fresh read for generation 2 succeeds immediately.
  ui.setAPI(() => Promise.resolve({...ui.record, entries: [{name: 'fresh.txt', path: '/workspace/fresh.txt', type: 'file', size: 5, modified: '2026-01-01T00:00:00Z'}]}));
  await ui.browse('/workspace');
  assert.equal(ui.app.files.get('file-vm').entries[0].name, 'fresh.txt');
});

test('queued detail-dialog close event after synchronous reopen does not cancel new sandbox file request', async () => {
  const ui = fileUI();
  const second = {...ui.app.data.sandboxes[0], id: 'file-vm-2', name: 'second-vm', boot_id: 'boot-2'};
  ui.app.data.sandboxes.push(second);
  const abortedPaths = [];
  let finishSecond;
  ui.setAPI((path, body, options) => new Promise((resolve, reject) => {
    options?.signal?.addEventListener?.('abort', () => {
      abortedPaths.push(path);
      const err = new Error('aborted'); err.aborted = true; reject(err);
    });
    finishSecond = () => resolve({...ui.record, path: '/workspace'});
  }));
  // Simulate closing sandbox 1, synchronously selecting sandbox 2 (which reopens detail-dialog)
  // and starting sandbox 2's file request before the browser dispatches the queued close event.
  ui.node('detail-dialog').close();
  ui.select('file-vm-2');
  assert.equal(ui.node('detail-dialog').open, true);
  const req2 = ui.browse('/workspace');
  ui.node('detail-dialog').events.get('close')();
  assert.deepEqual(abortedPaths, []);
  assert.equal(ui.app.busy.has('files:file-vm-2'), true);
  finishSecond();
  await req2;
  assert.equal(ui.app.files.get('file-vm-2')?.path, '/workspace');
});

test('removing selected sandbox from /api/state aborts pending initial file read and clears aria-busy', async () => {
  const ui = fileUI();
  assert.equal(ui.app.files.has('file-vm'), false);
  let aborted = false;
  let settle;
  ui.setAPI((path, body, options) => {
    if (path === '/api/state') {
      return Promise.resolve({project: 'poc', nodes: ui.app.data.nodes, sandboxes: [], operations: [], storage: []});
    }
    return new Promise((resolve, reject) => {
      settle = () => resolve(ui.record);
      options?.signal?.addEventListener?.('abort', () => {
        aborted = true;
        const err = new Error('aborted'); err.aborted = true; reject(err);
      });
    });
  });
  const pending = ui.browse('/workspace');
  assert.equal(ui.app.busy.has('files:file-vm'), true);
  assert.equal(ui.app.fileAbort.has('file-vm'), true);
  assert.equal(ui.node('file-list').getAttribute('aria-busy'), 'true');

  await ui.refresh();
  ui.node('detail-dialog').events.get('close')();
  assert.equal(ui.app.selected, null);
  assert.equal(ui.node('detail-dialog').open, false);
  assert.equal(aborted, true);
  assert.equal(ui.app.fileAbort.size, 0);
  assert.equal(ui.app.fileBusy.size, 0);
  assert.equal(ui.app.busy.has('files:file-vm'), false);
  assert.equal(ui.node('file-list').getAttribute('aria-busy'), 'false');

  settle();
  await pending;
  assert.equal(ui.app.files.has('file-vm'), false);
  assert.equal(ui.node('file-list').getAttribute('aria-busy'), 'false');
});

test('observed quota floor excludes revoked sandboxes and never double-counts reserved plus active', () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true; ui.app.authMode = 'sso';
  ui.app.user = {subject: 'u-aaron', role: 'owner', project: 'hybridbox'};
  ui.app.data = {
    project: 'hybridbox',
    nodes: [
      {id: 'node-1', name: 'mac-studio', online: true, revoked: false},
      {id: 'node-rev', name: 'revoked-host', online: false, revoked: true},
    ],
    sandboxes: [
      {id: 'sbx-live', name: 'live', node_id: 'node-1', observed: 'running', desired: 'running', readiness: 'ready', access_revoked: false, resources: {vcpu: 2, memory_mib: 2048, disk_gib: 8}},
      {id: 'sbx-rev', name: 'revoked', node_id: 'node-1', observed: 'running', desired: 'running', readiness: 'ready', access_revoked: true, resources: {vcpu: 4, memory_mib: 4096, disk_gib: 16}},
      {id: 'sbx-revnode', name: 'on-rev-node', node_id: 'node-rev', observed: 'running', desired: 'running', readiness: 'ready', access_revoked: false, resources: {vcpu: 4, memory_mib: 4096, disk_gib: 16}},
      {id: 'sbx-stopping', name: 'stopping', node_id: 'node-1', observed: 'running', desired: 'stopped', readiness: 'notready', access_revoked: false, resources: {vcpu: 2, memory_mib: 2048, disk_gib: 8}},
    ],
    operations: [], storage: [], limits: {max_vms: 4, can_manage: true},
  };
  const floor = ui.observedProjectQuotaFloor();
  assert.deepEqual({...floor}, {active_sandboxes: 1, active_vcpu: 2, active_memory_mib: 2048, committed_disk_gib: 8});

  // Stale quota snapshot still shows the newly-started sandbox in reserved (active=0, reserved=1).
  // Reconciling with floor must transfer from reserved to active so used stays 1, not 2.
  ui.app.quotasStatus = 'loaded';
  ui.app.quotas = {
    project: {
      project_id: 'hybridbox',
      quota: {max_active_sandboxes: 2, max_active_vcpu: 4, max_active_memory_mib: 4096, max_disk_gib: 32},
      usage: {active_sandboxes: 0, reserved_sandboxes: 1, active_vcpu: 0, reserved_vcpu: 2, active_memory_mib: 0, reserved_memory_mib: 2048, committed_disk_gib: 8},
    },
  };
  const rows = ui.extractQuotaRows(ui.app.quotas.project, floor);
  assert.equal(rows[0].active, 1);
  assert.equal(rows[0].reserved, 0);
  assert.equal(rows[0].used, 1);
  assert.equal(rows[1].active, 2);
  assert.equal(rows[1].reserved, 0);
  assert.equal(rows[1].used, 2);
  ui.renderMetrics();
  assert.equal(ui.node('metric-running').textContent, '1');
  assert.equal(ui.node('metric-cpu').textContent, '2 / 4 vCPU');
  assert.doesNotMatch(ui.node('metric-limit').textContent, /预留/);

  // Team stale snapshot with a DIFFERENT sized reservation (1 machine / 8 vCPU / 8 GiB)
  // while another 2 vCPU / 2 GiB sandbox is visibly running must NOT deduct per-dimension
  // into an impossible "0 reserved machines, 6 reserved vCPU" split.
  ui.app.quotas = {
    project: {
      project_id: 'hybridbox',
      quota: {max_active_sandboxes: 4, max_active_vcpu: 16, max_active_memory_mib: 16384, max_disk_gib: 64},
      usage: {active_sandboxes: 0, reserved_sandboxes: 1, active_vcpu: 0, reserved_vcpu: 8, active_memory_mib: 0, reserved_memory_mib: 8192, committed_disk_gib: 16},
    },
  };
  const teamRows = ui.extractQuotaRows(ui.app.quotas.project, floor);
  assert.equal(teamRows[0].active, 1);
  assert.equal(teamRows[0].reserved, 1);
  assert.equal(teamRows[0].used, 2);
  assert.equal(teamRows[1].active, 2);
  assert.equal(teamRows[1].reserved, 8);
  assert.equal(teamRows[1].used, 10);
  assert.equal(teamRows[2].active, 2048);
  assert.equal(teamRows[2].reserved, 8192);
  assert.equal(teamRows[2].used, 10240);

  // Reverse mismatch (reserved=2 machines / 4 vCPU, running floor=1 machine / 4 vCPU)
  // must also avoid an impossible "1 reserved machine, 0 reserved vCPU" split.
  const reverseRows = ui.extractQuotaRows({
    quota: {max_active_sandboxes: 4, max_active_vcpu: 16, max_active_memory_mib: 16384},
    usage: {active_sandboxes: 0, reserved_sandboxes: 2, active_vcpu: 0, reserved_vcpu: 4, active_memory_mib: 0, reserved_memory_mib: 4096},
  }, {active_sandboxes: 1, active_vcpu: 4, active_memory_mib: 4096, committed_disk_gib: 8});
  assert.equal(reverseRows[0].reserved, 2);
  assert.equal(reverseRows[1].reserved, 4);
  assert.equal(reverseRows[2].reserved, 4096);
});

test('expanding list after narrowing viewport while collapsed re-clamps width and restores preferred width on widen', () => {
  const ui = load();
  let viewportWidth = 1200;
  ui.node('main-content').getBoundingClientRect = () => ({left: 0, top: 0, width: viewportWidth, height: 800});
  ui.initListLayout();
  ui.setListWidth(440, true);
  assert.equal(ui.app.listWidth, 440);
  assert.equal(ui.app.preferredListWidth, 440);

  ui.setListCollapsed(true, {persist: true});
  viewportWidth = 600; // listWidthMax() = floor(600 * 0.45) = 270
  ui.setListCollapsed(false, {persist: true});
  assert.equal(ui.app.listWidth, 270);
  assert.equal(ui.app.preferredListWidth, 440);
  assert.equal(ui.node('main-content').style.getPropertyValue('--list-width'), '270px');
  assert.equal(ui.node('list-resizer').getAttribute('aria-valuemax'), '270');
  assert.equal(ui.node('list-resizer').getAttribute('aria-valuenow'), '270');

  viewportWidth = 1200;
  ui.applyListWidth();
  assert.equal(ui.app.listWidth, 440);
  assert.equal(ui.node('main-content').style.getPropertyValue('--list-width'), '440px');
});

test('identical telemetry polls preserve quota and metering DOM node references without redundant rebuilds', async () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true; ui.app.authMode = 'sso';
  ui.app.hasWorkspacesFeature = true; ui.app.telemetryEnabled = true;
  ui.app.user = {subject: 'u-1', role: 'owner', project: 'proj-1'};
  ui.app.data = {project: 'proj-1', nodes: [], sandboxes: [], operations: [], storage: [], limits: {max_vms: 2, can_manage: true}};
  const quotasPayload = {
    project: {project_id: 'proj-1', quota: {max_active_sandboxes: 4, max_active_vcpu: 8}, usage: {active_sandboxes: 1, active_vcpu: 2}},
    user: {project_id: 'proj-1', quota: {max_active_vcpu: 8}, usage: {active_vcpu: 2}},
  };
  const meteringPayload = {scope: 'project', scope_id: 'proj-1', totals: {vcpu_hours: 1.5, memory_gib_hours: 2.0, relay_bytes: 1024}};
  ui.setAPI(path => {
    if (path === '/api/workspaces/quotas') return Promise.resolve(JSON.parse(JSON.stringify(quotasPayload)));
    if (path === '/api/workspaces/metering') return Promise.resolve(JSON.parse(JSON.stringify(meteringPayload)));
    return Promise.resolve({});
  });
  await ui.refreshWorkspaceTelemetry();
  const cpFirstQuota = ui.node('limits-cp-grid').children[0];
  const cpFirstMetering = ui.node('limits-cp-metering').children[0];
  const memFirstQuota = ui.node('members-quotas-body').children[0];
  const memFirstMetering = ui.node('members-metering-body').children[0];
  assert.ok(cpFirstQuota && cpFirstMetering && memFirstQuota && memFirstMetering);

  // Advance timestamps and poll again with identical payloads.
  await new Promise(resolve => setTimeout(resolve, 5));
  await ui.refreshWorkspaceTelemetry();
  assert.equal(ui.node('limits-cp-grid').children[0], cpFirstQuota);
  assert.equal(ui.node('limits-cp-metering').children[0], cpFirstMetering);
  assert.equal(ui.node('members-quotas-body').children[0], memFirstQuota);
  assert.equal(ui.node('members-metering-body').children[0], memFirstMetering);
});

test('renderInvites updates creator display name when member profile changes without member count changing', () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true; ui.app.authMode = 'sso';
  ui.app.hasWorkspacesFeature = true;
  ui.app.user = {subject: 'u-owner', role: 'owner', project: 'proj-1'};
  ui.membersState.loaded = true;
  ui.membersState.items = [{subject: 'u-owner', role: 'owner', name: 'Alice Old'}];
  ui.invitesState.loaded = true;
  ui.invitesState.items = [{invite_id: 'inv-1', project_id: 'proj-1', role: 'operator', uses: 0, max_uses: 5, created_by: 'u-owner', expires_at: '2026-12-31T00:00:00Z'}];
  ui.renderInvites();
  assert.equal(ui.node('invite-rows').children[0].children[3].textContent, 'Alice Old');

  // Same member count (1), only display name changed.
  ui.membersState.items = [{subject: 'u-owner', role: 'owner', name: 'Alice Renamed'}];
  ui.renderInvites();
  assert.equal(ui.node('invite-rows').children[0].children[3].textContent, 'Alice Renamed');
});

test('terminal screen reader mode defaults off, persists toggle, and updates live and reopened terminals', () => {
  const createdOpts = [];
  class FakeTerminal {
    constructor(opts) { createdOpts.push(opts); this.options = {...opts}; this.cols = 80; this.rows = 24; }
    loadAddon() {}
    open() {}
    onData() {}
    onBinary() {}
    onResize() {}
    resize() {}
    dispose() {}
    attachCustomKeyEventHandler() {}
  }
  const fitAddon = {FitAddon: class { fit() {} }};
  const ui = load({
    Terminal: FakeTerminal,
    FitAddon: fitAddon,
    window: {addEventListener() {}, matchMedia: () => ({matches: false}), FitAddon: fitAddon},
    ResizeObserver: class { observe() {} disconnect() {} },
  });
  ui.app.authorized = true; ui.app.connected = true; ui.app.selected = 'vm-1';
  ui.app.data = {nodes: [{id: 'n1', online: true}], sandboxes: [{id: 'vm-1', node_id: 'n1', generation: 1, boot_id: 'b1'}]};
  assert.equal(ui.terminalScreenReaderEnabled(), false);
  const term = ui.setupTerminal();
  assert.equal(createdOpts[0].screenReaderMode, false);

  assert.equal(ui.setTerminalScreenReader(true), true);
  assert.equal(ui.stored.get('hbx.termA11y'), 'on');
  assert.equal(term.term.options.screenReaderMode, true);

  ui.disposeTerminal();
  ui.setupTerminal();
  assert.equal(createdOpts[1].screenReaderMode, true);

  assert.equal(ui.setTerminalScreenReader(false), false);
  assert.equal(ui.stored.get('hbx.termA11y'), 'off');
  assert.equal(ui.app.terminal.term.options.screenReaderMode, false);
});

test('running quota floor reconciles stale zero quota usage against live running sandboxes', () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true; ui.app.authMode = 'sso';
  ui.app.user = {subject: 'u-aaron', role: 'owner', project: 'hybridbox'};
  ui.app.data = {
    project: 'hybridbox',
    nodes: [{id: 'node-1', name: 'mac-studio-lima', online: true, revoked: false}],
    sandboxes: [{id: 'sbx-1', name: 'nervafs-mvp1-accept', node_id: 'node-1', observed: 'running', desired: 'running', readiness: 'ready', resources: {vcpu: 4, memory_mib: 4096, disk_gib: 8}}],
    operations: [], storage: [], limits: {max_vms: 2, can_manage: true},
  };
  ui.app.quotasStatus = 'loaded';
  ui.app.quotas = {
    project: {
      project_id: 'hybridbox',
      quota: {max_active_sandboxes: 0, max_active_vcpu: 0, max_active_memory_mib: 0, max_disk_gib: 0},
      limits: {max_active_sandboxes: 0, max_active_vcpu: 0, max_active_memory_mib: 0, max_disk_gib: 0},
      usage: {active_sandboxes: 0, reserved_sandboxes: 0, active_vcpu: 0, reserved_vcpu: 0, active_memory_mib: 0, reserved_memory_mib: 0, committed_disk_gib: 0},
    },
  };
  ui.renderMetrics();
  assert.equal(ui.node('metric-running').textContent, '1');
  assert.equal(ui.node('metric-cpu').textContent, '4 vCPU');
  assert.equal(ui.node('metric-memory').textContent, '/ 4 GiB 已分配');
  assert.equal(ui.node('metric-disk').textContent, '8 GiB / 不限');
  const rows = ui.extractQuotaRows(ui.app.quotas.project, ui.observedProjectQuotaFloor());
  assert.equal(rows[0].used, 1);
  assert.equal(rows[1].used, 4);
  assert.equal(rows[2].used, 4096);
  assert.equal(rows[3].used, 8);
});

test('sidecar divider resizes via pointer drag, snaps to collapse, resets on dblclick, re-clamps on viewport change and tolerates storage errors', () => {
  const ui = load();
  let fits = 0;
  let splitWidth = 1040;
  ui.node('workspace-split').getBoundingClientRect = () => ({left: 400, right: 400 + splitWidth, top: 0, width: splitWidth, height: 800});
  ui.node('terminal-host').hidden = false;
  ui.app.terminal = {closed: false, fit: {fit() { fits++; }}};
  ui.initSidecarLayout();
  assert.equal(ui.app.sidecarWidth, 380);
  assert.equal(ui.app.sidecarCollapsed, false);
  assert.equal(ui.node('workspace-split').style.getPropertyValue('--sidecar-width'), '380px');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuemax'), '520');

  const resizer = ui.node('sidecar-resizer');
  resizer.setPointerCapture = () => {};
  // Dragging left widens sidecar (right = 1440, clientX = 980 -> raw = 460)
  resizer.events.get('pointerdown')({button: 0, pointerId: 7, preventDefault() {}});
  assert.equal(ui.node('main-content').classList.contains('is-resizing-sidecar'), true);
  resizer.events.get('pointermove')({pointerId: 7, clientX: 980});
  assert.equal(ui.app.sidecarWidth, 460);
  resizer.events.get('pointerup')({pointerId: 7});
  assert.equal(ui.node('main-content').classList.contains('is-resizing-sidecar'), false);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '460');
  assert.ok(fits >= 2);

  // Dragging right past threshold (< 180px from right edge) snaps to collapse
  resizer.events.get('pointerdown')({button: 0, pointerId: 8, preventDefault() {}});
  resizer.events.get('pointermove')({pointerId: 8, clientX: 1300}); // raw = 140 < 180
  assert.equal(ui.node('workspace-split').classList.contains('is-collapsing-sidecar'), true);
  resizer.events.get('pointerup')({pointerId: 8});
  assert.equal(ui.app.sidecarCollapsed, true);
  assert.equal(ui.stored.get('hbx.sidecarCollapsed'), '1');
  assert.equal(ui.node('workspace-split').classList.contains('sidecar-collapsed'), true);
  assert.equal(ui.node('sidecar-toggle').getAttribute('aria-expanded'), 'false');

  // Narrow viewport while collapsed -> expand re-clamps width & syncs aria-valuemax, preserves preferredSidecarWidth
  splitWidth = 640; // sidecarWidthMax() = floor(640 * 0.5) = 320
  ui.node('sidecar-toggle').events.get('click')();
  assert.equal(ui.app.sidecarCollapsed, false);
  assert.equal(ui.app.sidecarWidth, 320);
  assert.equal(ui.app.preferredSidecarWidth, 460);
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuemax'), '320');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuenow'), '320');

  // Widen viewport -> restores preferred width; double-click resets to default 380
  splitWidth = 1040;
  ui.applySidecarWidth();
  assert.equal(ui.app.sidecarWidth, 460);
  resizer.events.get('dblclick')();
  assert.equal(ui.app.sidecarWidth, 380);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '380');

  // Storage failure tolerance (private browsing mode)
  const refuse = () => { throw new Error('quota denied'); };
  const privateUI = load({localStorage: {getItem: refuse, setItem: refuse, removeItem: refuse}});
  assert.doesNotThrow(() => {
    privateUI.initSidecarLayout();
    privateUI.setSidecarWidth(410, true);
    privateUI.setSidecarCollapsed(true, {persist: true});
  });
  assert.equal(privateUI.app.sidecarWidth, 410);
  assert.equal(privateUI.app.sidecarCollapsed, true);
});

test('both list and sidecar collapse cleanly while middle workspace stays permanent for running, stopped and viewer sandboxes', () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.app.data = {
    nodes: [{id: 'node-1', name: 'studio', online: true, revoked: false}],
    sandboxes: [
      {id: 'sbx-run', name: 'run-box', node_id: 'node-1', runtime: 'mac-vz', observed: 'running', desired: 'running', readiness: 'ready', generation: 1, boot_id: 'b1', resources: {vcpu: 2, memory_mib: 2048, disk_gib: 1}},
      {id: 'sbx-stop', name: 'stop-box', node_id: 'node-1', runtime: 'mac-vz', observed: 'stopped', desired: 'stopped', readiness: 'notready', generation: 1, boot_id: '', resources: {vcpu: 2, memory_mib: 2048, disk_gib: 1}},
    ],
    operations: [], storage: [],
  };
  ui.initListLayout();
  ui.initSidecarLayout();
  ui.select('sbx-run');
  ui.setListCollapsed(true, {persist: true});
  ui.setSidecarCollapsed(true, {persist: true});
  assert.equal(ui.node('main-content').classList.contains('list-collapsed'), true);
  assert.equal(ui.node('workspace-split').classList.contains('sidecar-collapsed'), true);
  assert.equal(ui.node('terminal-pane').hidden, false);

  // Stopped sandbox keeps middle workspace visible with clear hint and disabled connect
  ui.select('sbx-stop');
  assert.equal(ui.node('detail-dialog').open, true);
  assert.equal(ui.node('terminal-pane').hidden, false);
  assert.equal(ui.node('terminal-connect').disabled, true);
  assert.match(ui.node('terminal-hint').textContent, /启动实例后才能连接/);
  // Selecting another sandbox without explicit tab preserves collapsed sidecar preference
  assert.equal(ui.app.sidecarCollapsed, true);

  // Viewer role keeps middle workspace visible with read-only hint and disabled connect
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'u-view', role: 'viewer', project: 'p1'};
  ui.select('sbx-run');
  assert.equal(ui.node('terminal-pane').hidden, false);
  assert.equal(ui.node('terminal-connect').disabled, true);
  assert.match(ui.node('terminal-hint').textContent, /只能查看这台实例/);
});

test('deep link tab parameters auto-expand collapsed sidecar while plain instance link respects collapsed state', () => {
  const ui = load();
  ui.app.authorized = true; ui.app.connected = true;
  ui.app.data = {
    nodes: [{id: 'node-1', name: 'studio', online: true, revoked: false}],
    sandboxes: [{id: 'sbx-1', name: 'box-1', node_id: 'node-1', runtime: 'mac-vz', observed: 'running', desired: 'running', readiness: 'ready', generation: 1, boot_id: 'b1', resources: {vcpu: 2, memory_mib: 2048, disk_gib: 1}}],
    operations: [], storage: [],
  };
  ui.setAPI(async () => ({root: '/workspace', path: '/workspace', entries: []}));
  ui.setSidecarCollapsed(true, {persist: true});
  ui.applyInitialRoute('?instance=sbx-1');
  assert.equal(ui.app.selected, 'sbx-1');
  assert.equal(ui.app.sidecarCollapsed, true);

  for (const [query, expectedTab] of [['?instance=sbx-1&tab=files', 'files'], ['?instance=sbx-1&tab=storage', 'storage'], ['?instance=sbx-1&tab=activity', 'operations'], ['?instance=sbx-1&tab=operations', 'operations']]) {
    ui.setSidecarCollapsed(true, {persist: true});
    ui.applyInitialRoute(query);
    assert.equal(ui.app.sidecarCollapsed, false, query);
    assert.equal(ui.app.tab, expectedTab, query);
    assert.equal(ui.node('workspace-split').classList.contains('sidecar-collapsed'), false, query);
  }
});

test('R1 P1-1: resizing while hidden on another view or widening list on nodes re-clamps both panes on returning to sandboxes', () => {
  const windowListeners = new Map();
  const ui = load({
    window: {
      addEventListener(type, fn) { windowListeners.set(type, [...(windowListeners.get(type) || []), fn]); },
      matchMedia: () => ({matches: false}),
    },
  });
  let mainWidth = 1387, splitWidth = 1042, fits = 0;
  ui.node('main-content').getBoundingClientRect = () => ({left: 53, right: 53 + mainWidth, top: 45, width: mainWidth, height: 855});
  ui.node('workspace-split').getBoundingClientRect = () => ({left: 398, right: 398 + splitWidth, top: 97, width: splitWidth, height: 803});
  ui.node('terminal-host').hidden = false;
  ui.app.authorized = true; ui.app.connected = true;
  ui.app.data = {
    nodes: [{id: 'node-1', name: 'studio', online: true, revoked: false}],
    sandboxes: [{id: 'sbx-1', name: 'box-1', node_id: 'node-1', runtime: 'mac-vz', observed: 'running', desired: 'running', readiness: 'ready', generation: 1, boot_id: 'b1', resources: {vcpu: 2, memory_mib: 2048, disk_gib: 1}}],
    operations: [], storage: [],
  };
  ui.initListLayout();
  ui.initSidecarLayout();
  ui.select('sbx-1');
  ui.app.terminal = {closed: false, fit: {fit() { fits++; }}};
  ui.setSidecarWidth(560, true);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.app.sidecarWidth, 521); // floor(1042 * 0.5)

  // Case A: Switch to operations (detail-dialog hidden => splitWidth = 0), narrow window to 861px (mainWidth = 808), fire resize
  ui.changeView('operations');
  mainWidth = 808;
  splitWidth = 0;
  for (const fn of windowListeners.get('resize') || []) fn();
  // Must NOT clobber sidecarWidth or aria-valuemax to 560 while hidden
  assert.equal(ui.app.sidecarWidth, 521);
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuemax'), '521');

  // Return to sandboxes where visible splitWidth is 463 (808 - 344 - 1)
  fits = 0;
  splitWidth = 463;
  ui.changeView('sandboxes');
  assert.equal(ui.app.sidecarWidth, 260);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.node('workspace-split').style.getPropertyValue('--sidecar-width'), '260px');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuemax'), '260');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuenow'), '260');
  assert.ok(fits >= 1);

  // Case B: Switch to nodes at wide viewport, widen left list to 460px while detail-dialog is hidden, then return to sandboxes
  mainWidth = 1200;
  splitWidth = 0;
  ui.changeView('nodes');
  ui.setListWidth(460, true);
  assert.equal(ui.app.listWidth, 460);
  assert.equal(ui.app.sidecarWidth, 260, 'hidden sidecar untouched while on nodes');
  fits = 0;
  splitWidth = 739; // 1200 - 460 - 1 => sidecarWidthMax() = floor(739 * 0.5) = 369
  ui.changeView('sandboxes');
  assert.equal(ui.app.sidecarWidth, 369);
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuemax'), '369');
  assert.equal(ui.node('sidecar-resizer').getAttribute('aria-valuenow'), '369');
  assert.ok(fits >= 1);
});

test('R1 P2-1: resizer click without movement or pointercancel/lostpointercapture preserves preferred width and never commits snap collapse', () => {
  const ui = load();
  let mainWidth = 1200, splitWidth = 463;
  ui.node('main-content').getBoundingClientRect = () => ({left: 0, right: mainWidth, top: 0, width: mainWidth, height: 800});
  ui.node('workspace-split').getBoundingClientRect = () => ({left: 400, right: 400 + splitWidth, top: 0, width: splitWidth, height: 800});
  ui.initListLayout();
  ui.initSidecarLayout();

  // Preferred sidecar width is 560, currently clamped to 260 in narrow split
  ui.setSidecarWidth(560, true);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.app.sidecarWidth, 260);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');

  const sidecarResizer = ui.node('sidecar-resizer');
  sidecarResizer.setPointerCapture = () => {};

  // 1. Click without pointermove must NOT overwrite preferredSidecarWidth or localStorage
  sidecarResizer.events.get('pointerdown')({button: 0, pointerId: 11, clientX: 603, preventDefault() {}});
  sidecarResizer.events.get('pointerup')({pointerId: 11});
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');

  // 2. Click with zero-displacement pointermove (< 1px) also must NOT overwrite preferredSidecarWidth
  sidecarResizer.events.get('pointerdown')({button: 0, pointerId: 12, clientX: 603, preventDefault() {}});
  sidecarResizer.events.get('pointermove')({pointerId: 12, clientX: 603.4});
  sidecarResizer.events.get('pointerup')({pointerId: 12});
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');

  // 3. Drag into snap-collapse preview then pointercancel -> restores preferredSidecarWidth and never collapses
  splitWidth = 1040;
  ui.applySidecarWidth();
  assert.equal(ui.app.sidecarWidth, 520);
  sidecarResizer.events.get('pointerdown')({button: 0, pointerId: 13, clientX: 920, preventDefault() {}});
  sidecarResizer.events.get('pointermove')({pointerId: 13, clientX: 1040}); // raw = 400
  sidecarResizer.events.get('pointermove')({pointerId: 13, clientX: 1320}); // raw = 120 < 180 -> snap preview
  assert.equal(ui.node('workspace-split').classList.contains('is-collapsing-sidecar'), true);
  sidecarResizer.events.get('pointercancel')({pointerId: 13});
  assert.equal(ui.app.sidecarCollapsed, false);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.app.sidecarWidth, 520);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');
  assert.equal(ui.stored.get('hbx.sidecarCollapsed'), undefined);
  assert.equal(ui.node('workspace-split').classList.contains('is-collapsing-sidecar'), false);

  // 4. Unexpected lostpointercapture mid-drag also cancels and restores preferred width
  sidecarResizer.events.get('pointerdown')({button: 0, pointerId: 14, clientX: 920, preventDefault() {}});
  sidecarResizer.events.get('pointermove')({pointerId: 14, clientX: 1080}); // raw = 360
  sidecarResizer.events.get('lostpointercapture')({pointerId: 14});
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.app.sidecarWidth, 520);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');

  // 5. Same guarantees for #list-resizer: clamped click & pointercancel restore preferredListWidth
  ui.setListWidth(460, true);
  mainWidth = 600; // listWidthMax() = 270
  ui.applyListWidth();
  assert.equal(ui.app.listWidth, 270);
  assert.equal(ui.app.preferredListWidth, 460);
  const listResizer = ui.node('list-resizer');
  listResizer.setPointerCapture = () => {};
  listResizer.events.get('pointerdown')({button: 0, pointerId: 21, clientX: 270, preventDefault() {}});
  listResizer.events.get('pointerup')({pointerId: 21});
  assert.equal(ui.app.preferredListWidth, 460);
  assert.equal(ui.stored.get('hbx.listWidth'), '460');

  listResizer.events.get('pointerdown')({button: 0, pointerId: 22, clientX: 270, preventDefault() {}});
  listResizer.events.get('pointermove')({pointerId: 22, clientX: 100}); // snap preview
  assert.equal(ui.node('main-content').classList.contains('is-collapsing-list'), true);
  listResizer.events.get('pointercancel')({pointerId: 22});
  assert.equal(ui.app.listCollapsed, false);
  assert.equal(ui.app.preferredListWidth, 460);
  assert.equal(ui.app.listWidth, 270);
  assert.equal(ui.stored.get('hbx.listWidth'), '460');
  assert.equal(ui.node('main-content').classList.contains('is-collapsing-list'), false);
});

test('R2 P2: dragging back to gesture origin clears snap preview and preserves preferred width for both resizers', () => {
  const ui = load();
  let mainLeft = 0, mainWidth = 1440, splitLeft = 398, splitWidth = 1042;
  ui.node('main-content').getBoundingClientRect = () => ({left: mainLeft, right: mainLeft + mainWidth, top: 0, width: mainWidth, height: 800});
  ui.node('workspace-split').getBoundingClientRect = () => ({left: splitLeft, right: splitLeft + splitWidth, top: 0, width: splitWidth, height: 800});
  ui.initListLayout();
  ui.initSidecarLayout();

  const sidecarResizer = ui.node('sidecar-resizer');
  sidecarResizer.setPointerCapture = () => {};
  const listResizer = ui.node('list-resizer');
  listResizer.setPointerCapture = () => {};

  // 1. Right sidecar: right=1440, preferred=560, shown=521. Drag 919 -> 1350 (snap) -> 919 -> up(919)
  ui.setSidecarWidth(560, true);
  assert.equal(ui.app.sidecarWidth, 521);
  sidecarResizer.events.get('pointerdown')({button: 0, pointerId: 31, clientX: 919, preventDefault() {}});
  sidecarResizer.events.get('pointermove')({pointerId: 31, clientX: 1350});
  assert.equal(ui.node('workspace-split').classList.contains('is-collapsing-sidecar'), true);
  sidecarResizer.events.get('pointermove')({pointerId: 31, clientX: 919});
  assert.equal(ui.node('workspace-split').classList.contains('is-collapsing-sidecar'), false);
  sidecarResizer.events.get('pointerup')({pointerId: 31, clientX: 919});
  assert.equal(ui.app.sidecarCollapsed, false);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.app.sidecarWidth, 521);
  assert.equal(ui.stored.get('hbx.sidecarCollapsed'), undefined);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');

  // 2. Left list: left=0, shown=344. Drag 344 -> 90 (snap) -> 344 -> up(344)
  ui.setListWidth(344, true);
  listResizer.events.get('pointerdown')({button: 0, pointerId: 32, clientX: 344, preventDefault() {}});
  listResizer.events.get('pointermove')({pointerId: 32, clientX: 90});
  assert.equal(ui.node('main-content').classList.contains('is-collapsing-list'), true);
  listResizer.events.get('pointermove')({pointerId: 32, clientX: 344});
  assert.equal(ui.node('main-content').classList.contains('is-collapsing-list'), false);
  listResizer.events.get('pointerup')({pointerId: 32, clientX: 344});
  assert.equal(ui.app.listCollapsed, false);
  assert.equal(ui.app.preferredListWidth, 344);
  assert.equal(ui.app.listWidth, 344);
  assert.equal(ui.stored.get('hbx.listCollapsed'), undefined);
  assert.equal(ui.stored.get('hbx.listWidth'), '344');

  // 3. Clamped sidecar slight jitter back to origin: right=861, split=463, preferred=560, shown=260. 601 -> 603 -> 601 -> up(601)
  splitLeft = 398; splitWidth = 463;
  ui.applySidecarWidth();
  assert.equal(ui.app.sidecarWidth, 260);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  sidecarResizer.events.get('pointerdown')({button: 0, pointerId: 33, clientX: 601, preventDefault() {}});
  sidecarResizer.events.get('pointermove')({pointerId: 33, clientX: 603});
  sidecarResizer.events.get('pointermove')({pointerId: 33, clientX: 601});
  sidecarResizer.events.get('pointerup')({pointerId: 33, clientX: 601});
  assert.equal(ui.app.sidecarCollapsed, false);
  assert.equal(ui.app.preferredSidecarWidth, 560);
  assert.equal(ui.app.sidecarWidth, 260);
  assert.equal(ui.stored.get('hbx.sidecarWidth'), '560');

  // 4. Clamped list slight jitter back to origin: main=600, preferred=460, shown=270. 270 -> 272 -> 270 -> up(270)
  ui.setListWidth(460, true);
  mainWidth = 600;
  ui.applyListWidth();
  assert.equal(ui.app.listWidth, 270);
  listResizer.events.get('pointerdown')({button: 0, pointerId: 34, clientX: 270, preventDefault() {}});
  listResizer.events.get('pointermove')({pointerId: 34, clientX: 272});
  listResizer.events.get('pointermove')({pointerId: 34, clientX: 270});
  listResizer.events.get('pointerup')({pointerId: 34, clientX: 270});
  assert.equal(ui.app.listCollapsed, false);
  assert.equal(ui.app.preferredListWidth, 460);
  assert.equal(ui.app.listWidth, 270);
  assert.equal(ui.stored.get('hbx.listWidth'), '460');
});

test('console assets share footer bar height token, expose sidecar controls without terminal-toggle, reserve short-screen file workspace height, and contain no HTML injection sinks or inline handlers', () => {
  const css = fs.readFileSync(__dirname + '/styles.css', 'utf8');
  assert.match(css, /--footer-bar-height:\s*32px/);
  for (const sel of [/\.totals\s*\{[^}]*height:\s*var\(--footer-bar-height\)/, /\.terminal-foot\s*\{[^}]*height:\s*var\(--footer-bar-height\)/, /\.files-foot\s*\{[^}]*height:\s*var\(--footer-bar-height\)/]) {
    assert.match(css, sel);
  }
  assert.match(css, /@media \(max-width:\s*860px\)[\s\S]*?\.workspace-split\s*\{[^}]*overflow-y:\s*auto/);
  assert.match(css, /@media \(max-width:\s*860px\)[\s\S]*?\.file-workspace\s*\{[^}]*min-height:\s*160px/);
  assert.match(css, /@media \(max-height:\s*520px\)[\s\S]*?\.file-workspace\s*\{[^}]*min-height:\s*160px/);
  const html = fs.readFileSync(__dirname + '/index.html', 'utf8');
  assert.doesNotMatch(html, /\s(?:style|on[a-z]+)\s*=/i);
  assert.match(html, /id="sidecar-toggle"/);
  assert.match(html, /id="sidecar-resizer"/);
  assert.match(html, /id="detail-sidecar"/);
  assert.doesNotMatch(html, /id="terminal-toggle"/);
  assert.doesNotMatch(html, /id="terminal-collapse"/);
  assert.doesNotMatch(html, /id="workspace-resizer"/);
  for (const file of ['app.js', 'work.js', 'i18n.js', 'prefs.js']) {
    const src = fs.readFileSync(__dirname + '/' + file, 'utf8');
    for (const name of ['inner' + 'HTML', 'outer' + 'HTML', 'insertAdjacent' + 'HTML']) assert.ok(!src.includes(name));
  }
});

test('hbxWorkbench switches between terminal and preview tabs without disposing PTY, deduplicates ports, and cleans up on generation change or workspace switch', async () => {
  let replacedURL = '';
  const ui = load({
    location: {href: 'https://app.hybridbox.singularity-x.ai/console/', pathname: '/console/', search: ''},
    history: {replaceState(_, __, next) { replacedURL = next; }},
  });
  ui.applySession({csrf: 'csrf-1', preview_enabled: true, preview_base_domain: 'preview.hybridbox.singularity-x.ai', user: {subject: 'alice', role: 'operator', project: 'prj-a'}, workspaces: [{project_id: 'prj-a', name: 'A'}, {project_id: 'prj-b', name: 'B'}]});
  ui.app.authorized = ui.app.connected = true;
  const sbx = {id: 'sbx-web', name: 'web', node_id: 'node-1', runtime: 'linux-firecracker', desired: 'running', observed: 'running', readiness: 'ready', generation: 2, boot_id: 'boot-2', access: {view: true, use: true, manage: true}, listening_ports: [{port: 3000, address: '127.0.0.1', process: 'node'}, {port: 5173, address: '0.0.0.0', process: 'vite'}, {port: 9222, address: '127.0.0.1', process: 'chrome'}]};
  ui.app.data = {nodes: [{id: 'node-1', name: 'n1', online: true}], sandboxes: [sbx], operations: [], storage: []};

  const ticketCalls = [];
  const signals = [];
  let resolveTicket;
  ui.setAPI((path, body, opts) => {
    ticketCalls.push({path, body});
    if (opts?.signal) signals.push(opts.signal);
    if (path.endsWith('/ports/3000/preview-ticket')) {
      return Promise.resolve({url: 'https://3000-sbx-web.preview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_abc', origin: 'https://3000-sbx-web.preview.hybridbox.singularity-x.ai', port: 3000});
    }
    return new Promise(resolve => { resolveTicket = resolve; });
  });

  ui.select('sbx-web');
  // Simulate live PTY terminal attached.
  let disposed = 0, fits = 0, focused = 0;
  ui.app.terminal = {...terminal(), sandbox: 'sbx-web', identity: JSON.stringify(['sbx-web', 2, 'boot-2']), fit: {fit() { fits++; }}, term: {cols: 80, rows: 24, options: {}, focus() { focused++; }, dispose() { disposed++; }}};

  // Discovered ports omit blocked CDP 9222 and show count 2.
  assert.deepEqual(Array.from(ui.sandboxPorts(sbx), p => p.port), [3000, 5173]);
  assert.equal(ui.node('ports-tab-count').textContent, '2');
  assert.equal(ui.node('ports-tab-count').hidden, false);

  // Reserved ports rejected on frontend.
  for (const bad of [22, 53, 3128, 9222, 0, 70000, 'abc']) {
    assert.equal(ui.openPreviewTab(bad), null);
  }
  assert.equal(ui.hbxWorkbench.listTabs().length, 0);

  // Open :3000 preview tab.
  const tab3000 = ui.openPreviewTab(3000);
  assert.ok(tab3000);
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.equal(ui.hbxWorkbench.activeTab(), 'preview:3000');
  assert.equal(ui.node('terminal-pane').hidden, true);
  assert.equal(ui.node('center-dynamic-panels').hidden, false);
  assert.equal(disposed, 0, 'opening preview must never dispose live PTY');
  assert.equal(tab3000.frame.hidden, false);
  assert.equal(tab3000.frame.src, 'https://3000-sbx-web.preview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_abc');
  assert.equal(tab3000.frame.getAttribute('referrerpolicy'), 'no-referrer');
  assert.match(tab3000.frame.getAttribute('sandbox'), /allow-scripts/);
  assert.match(replacedURL, /work=preview(?:%3A|:)3000/);

  // Opening :3000 again deduplicates without adding a second tab.
  ui.openPreviewTab(3000);
  assert.equal(ui.hbxWorkbench.listTabs().length, 1);

  // Switch back to Terminal tab -> preserves PTY and refits/focuses.
  ui.hbxWorkbench.activateTab('terminal', {focus: true});
  assert.equal(ui.node('terminal-pane').hidden, false);
  assert.equal(ui.node('center-dynamic-panels').hidden, true);
  assert.equal(disposed, 0);
  assert.ok(fits >= 1 && focused >= 1);

  // Open :5173 with pending ticket, then bump generation -> aborts in-flight ticket and resets to Terminal.
  const tab5173 = ui.openPreviewTab(5173);
  assert.equal(signals.at(-1).aborted, false);
  sbx.generation = 3;
  ui.renderDetail();
  assert.equal(signals.at(-1).aborted, true, 'generation change must abort in-flight preview-ticket');
  assert.equal(ui.hbxWorkbench.listTabs().length, 0);
  assert.equal(ui.hbxWorkbench.activeTab(), 'terminal');
  assert.equal(tab5173.frame.src, 'about:blank');

  // Reopen :3000 and verify clearPrivateState (logout) destroys iframe and resets.
  const tabAgain = ui.openPreviewTab(3000);
  await new Promise(resolve => setTimeout(resolve, 0));
  ui.clearPrivateState();
  assert.equal(ui.hbxWorkbench.listTabs().length, 0);
  assert.equal(ui.hbxWorkbench.activeTab(), 'terminal');
  assert.equal(tabAgain.frame.src, 'about:blank');
  assert.equal(ui.app.previewEnabled, false);
  if (resolveTicket) resolveTicket({});
});

test('deep link &work=preview:3000 restores preview tab and rejects reserved ports, and unconfigured gateway degrades gracefully', () => {
  const ui = load({
    location: {href: 'https://app.hybridbox.singularity-x.ai/console/?instance=sbx-one&tab=ports&work=preview:3000', pathname: '/console/', search: '?instance=sbx-one&tab=ports&work=preview:3000'},
    history: {replaceState() {}},
  });
  assert.deepEqual(JSON.parse(JSON.stringify(ui.routeFromSearch('?instance=sbx-one&tab=ports&work=preview:3000'))), {view: 'sandboxes', sandbox: 'sbx-one', tab: 'ports', work: {kind: 'preview', port: 3000}});
  assert.deepEqual(JSON.parse(JSON.stringify(ui.routeFromSearch('?instance=sbx-one&work=preview:9222'))), {view: 'sandboxes', sandbox: 'sbx-one', tab: 'overview'});
  assert.deepEqual(JSON.parse(JSON.stringify(ui.routeFromSearch('?instance=sbx-one&work=preview:22'))), {view: 'sandboxes', sandbox: 'sbx-one', tab: 'overview'});

  ui.applySession({csrf: 'csrf-1', preview_enabled: false});
  ui.app.authorized = ui.app.connected = true;
  ui.app.data = {nodes: [{id: 'n1', name: 'n1', online: true}], sandboxes: [{id: 'sbx-one', name: 'app-box', node_id: 'n1', runtime: 'mac-vz', desired: 'running', observed: 'running', readiness: 'ready', generation: 1, access: {view: true, use: true}, listening_ports: [{port: 3000, address: '127.0.0.1', process: 'node'}]}], operations: [], storage: []};

  ui.applyInitialRoute('?instance=sbx-one&tab=ports&work=preview:3000');
  assert.equal(ui.app.selected, 'sbx-one');
  assert.equal(ui.app.tab, 'ports');
  assert.equal(ui.hbxWorkbench.activeTab(), 'preview:3000');
  const openTab = ui.hbxWorkbench.listTabs()[0];
  assert.equal(openTab.port, 3000);
});

test('R1 P2-1: center-tabs supports ArrowLeft/ArrowRight/Home/End keyboard navigation across terminal and dynamic preview tabs', () => {
  const ui = load();
  ui.applySession({csrf: 'csrf-1', preview_enabled: false});
  ui.app.authorized = ui.app.connected = true;
  ui.app.data = {nodes: [{id: 'n1', name: 'n1', online: true}], sandboxes: [{id: 'sbx-kbd', name: 'kbd', node_id: 'n1', runtime: 'mac-vz', desired: 'running', observed: 'running', readiness: 'ready', generation: 1, access: {view: true, use: true}, listening_ports: []}], operations: [], storage: []};
  ui.node('center-tab-terminal').dataset.workTab = 'terminal';
  ui.select('sbx-kbd');
  const t3000 = ui.openPreviewTab(3000);
  const t5173 = ui.openPreviewTab(5173);
  assert.equal(ui.hbxWorkbench.activeTab(), 'preview:5173');

  const sendKey = (key, target) => {
    let prevented = false;
    ui.node('center-tabs').events.get('keydown')({key, target, preventDefault() { prevented = true; }});
    assert.equal(prevented, true);
  };

  sendKey('Home', t5173.tabButton);
  assert.equal(ui.hbxWorkbench.activeTab(), 'terminal');
  assert.equal(ui.document.activeElement, ui.node('center-tab-terminal'));

  sendKey('ArrowRight', ui.node('center-tab-terminal'));
  assert.equal(ui.hbxWorkbench.activeTab(), 'preview:3000');
  assert.equal(ui.document.activeElement, t3000.tabButton);

  sendKey('End', t3000.tabButton);
  assert.equal(ui.hbxWorkbench.activeTab(), 'preview:5173');
  assert.equal(ui.document.activeElement, t5173.tabButton);

  sendKey('ArrowLeft', t5173.tabButton);
  assert.equal(ui.hbxWorkbench.activeTab(), 'preview:3000');
  assert.equal(ui.document.activeElement, t3000.tabButton);
});

test('R1 P2-2: same-generation stop drops late preview-ticket & openWindow responses and safePreviewURL enforces previewBaseDomain', async () => {
  const openedWindows = [];
  const ui = load({
    window: {addEventListener() {}, matchMedia: () => ({matches: false}), open: (...args) => { openedWindows.push(args); return {}; }},
  });
  ui.applySession({csrf: 'csrf-1', preview_enabled: true, preview_base_domain: 'preview.hybridbox.singularity-x.ai'});
  ui.app.authorized = ui.app.connected = true;

  // safePreviewURL domain verification when previewBaseDomain is configured.
  assert.equal(ui.safePreviewURL('https://3000-sbx-race.preview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_1'), 'https://3000-sbx-race.preview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_1');
  assert.equal(ui.safePreviewURL('https://evil.example/_hbx_auth?ticket=ptk_1'), '');
  assert.equal(ui.safePreviewURL('https://preview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_1'), '');
  assert.equal(ui.safePreviewURL('https://evilpreview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_1'), '');

  const sbx = {id: 'sbx-race', name: 'race', node_id: 'n1', runtime: 'mac-vz', desired: 'running', observed: 'running', readiness: 'ready', generation: 5, boot_id: 'boot-5', access: {view: true, use: true}, listening_ports: [{port: 3000, address: '127.0.0.1', process: 'node'}]};
  ui.app.data = {nodes: [{id: 'n1', name: 'n1', online: true}], sandboxes: [sbx], operations: [], storage: []};

  const resolvers = [];
  ui.setAPI(() => new Promise(resolve => { resolvers.push(resolve); }));
  ui.select('sbx-race');
  const tab = ui.openPreviewTab(3000);
  const openWinPromise = ui.openPreviewNewWindow(tab);
  assert.equal(resolvers.length, 2);

  // Transition sandbox to stopping/notready with the SAME generation & boot_id while both tickets are in flight.
  sbx.observed = 'stopping';
  sbx.readiness = 'notready';
  ui.renderDetail();
  assert.equal(tab.mode, 'notReady');
  assert.equal(tab.frame.hidden, true);
  assert.equal(tab.frame.src, 'about:blank');

  // Resolve both late ticket responses (simulating response.json() microtask completing after abort).
  for (const resolve of resolvers) {
    resolve({url: 'https://3000-sbx-race.preview.hybridbox.singularity-x.ai/_hbx_auth?ticket=ptk_late', origin: 'https://3000-sbx-race.preview.hybridbox.singularity-x.ai', port: 3000});
  }
  await openWinPromise;
  await new Promise(r => setTimeout(r, 0));

  assert.equal(tab.mode, 'notReady', 'late ticket response must not overwrite notReady state');
  assert.equal(tab.frame.hidden, true);
  assert.equal(tab.frame.src, 'about:blank');
  assert.equal(openedWindows.length, 0, 'late openPreviewNewWindow response must not call window.open');
});

test('Clash creates with an opaque profile and keeps credentials out of browser storage', async () => {
  const ui = load({crypto: {randomUUID: () => 'request-one'}}); onboardingOwner(ui);
  const node = linuxNode('amd64');
  ui.app.data = {nodes: [node], sandboxes: [], storage: [], operations: []};
  const secret = 'https://user:synthetic@proxy.example:443';
  let submitted;
  ui.setAPI(async (path, body) => {
    if (path === '/api/egress/nodes') return [{node_id: 'exit', features: ['proxy_public_web'], status: {mode: 'relay', state: 'connected'}}];
    if (path === '/api/egress/profiles') { assert.equal(body.url, secret); return {id: 'egp-example'}; }
    if (path === '/api/sandboxes') { submitted = body; throw Error('rejected'); }
    throw Error(path);
  });
  ui.openCreate(node.id); await new Promise(resolve => setImmediate(resolve));
  assert.equal(ui.node('create-submit').disabled, true);
  ui.node('vm-name').value = 'testing';
  ui.node('exit-relay').checked = true;
  ui.node('exit-url').value = secret;
  ui.node('exit-url').events.get('input')();
  assert.equal(ui.node('create-submit').disabled, false);
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(submitted.egress.profile_id, 'egp-example');
  assert.equal(submitted.egress.node_id, 'exit');
  assert.equal(ui.node('exit-url').value, '');
  assert.doesNotMatch(JSON.stringify([submitted, ui.app.createFingerprint, [...ui.stored]]), /synthetic/);
});

test('Debian Slim creation shows the node default and requests tools only on opt-in', async () => {
  const ui = load({crypto: {randomUUID: () => 'request-tools'}});
  onboardingOwner(ui);
  const node = linuxNode('amd64');
  node.creation.environment_id = 'debian-slim-amd64';
  ui.app.data = {nodes: [node], sandboxes: [], storage: [], operations: []};
  let submitted;
  ui.setAPI(async (path, body) => {
    if (path === '/api/sandboxes') { submitted = body; throw Error('rejected'); }
    return [];
  });
  ui.openCreate(node.id);
  await new Promise(resolve => setImmediate(resolve));
  assert.match(treeText(ui.node('vm-node')), /debian-slim-amd64/);
  assert.equal(ui.node('create-toolchains').checked, false);
  ui.node('vm-name').value = 'dev';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  ui.node('create-toolchains').checked = true;
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(submitted.toolchains, true);
  const detail = sharedUI();
  detail.box.toolchains = true;
  detail.renderDetail();
  assert.match(treeText(detail.node('detail-info')), /\/opt\/toolchains/);
  detail.box.toolchains = false;
  detail.renderDetail();
  assert.doesNotMatch(treeText(detail.node('detail-info')), /\/opt\/toolchains/);
});

function storageUI(overrides = {}) {
  const ui = load({crypto: {randomUUID: () => 'storage-request'}, ...overrides});
  onboardingOwner(ui);
  ui.app.data = {project: ui.app.user.project, nodes: [linuxNode('amd64')], storage: [], operations: [], sandboxes: []};
  ui.storageState.secrets = ['key', 'hosts'].map(id => ({id, name: id, project: ui.app.user.project}));
  ui.storageNodes = () => descendants(ui.node('storage-body'));
  ui.storageButtons = () => ui.storageNodes().filter(node => node.tagName === 'BUTTON');
  ui.document.body = ui.document.createElement('body');
  ui.node('storage-dialog').append(ui.node('storage-body'), ui.node('storage-close'));
  ui.node('storage-body').querySelector = selector => ui.storageNodes().find(node =>
    !node.disabled && selector.includes(node.tagName.toLowerCase() + ':not([disabled])'));
  ui.field = name => ui.storageNodes().find(node => node.name === name);
  ui.submitStorage = () => ui.storageNodes().find(node => node.tagName === 'FORM').events.get('submit')({preventDefault() {}});
  ui.fill = values => { for (const [field, value] of Object.entries(values)) ui.field(field).value = value; };
  return ui;
}

for (const [driver, fields] of Object.entries({
  layerfs: {store_name: 'reports', store_dsn_secret_ref: 'key', branch: 'main', endpoint: 'https://objects.test', bucket: 'data', access_key_secret_ref: 'key', secret_key_secret_ref: 'hosts'},
  juicefs: {volume_name: 'data', meta_url_secret_ref: 'key', storage_type: 's3', bucket: 'archive'},
  sshfs: {host: 'files.test', user: 'reader', remote_path: '/documents', private_key_secret_ref: 'key', known_hosts_secret_ref: 'hosts'},
  ossfs: {endpoint: 'https://objects.test', bucket: 'archive', prefix: 'team/data', region: 'region-a', access_key_id_secret_ref: 'key', secret_access_key_secret_ref: 'hosts'},
})) {
  test(driver + ' editor submits one typed object with only registered reference pickers', async () => {
    const ui = storageUI();
    let posted;
    ui.setAPI(async (path, body) => {
      posted = {path, body};
      throw Object.assign(Error('hidden upstream detail'), {status: 400, code: 'invalid_secret_ref'});
    });
    ui.storageEditor(true);
    ui.fill({id: 'profile', name: 'reports', driver});
    ui.field('driver').events.get('change')();
    ui.fill(fields);
    assert.equal(ui.field('read_only').checked, true);
    for (const key of Object.keys(fields).filter(key => key.endsWith('_secret_ref'))) {
      assert.equal(ui.field(key).tagName, 'SELECT');
      assert.deepEqual(ui.field(key).children.map(option => option.value), ['', 'key', 'hosts']);
    }
    if (driver === 'ossfs') ui.field('use_path_style').checked = true;
    const expected = {...fields};
    if (driver === 'sshfs') Object.assign(expected, {port: 22, strict_host_key_checking: 'yes'});
    if (driver === 'ossfs') expected.use_path_style = true;
    await ui.submitStorage();
    assert.equal(posted.path, '/api/storage-profiles');
    assert.deepEqual(JSON.parse(JSON.stringify(posted.body)), {id: 'profile', name: 'reports', project: 'test-project', driver, read_only: true, [driver]: expected});
    assert.match(ui.node('storage-error').textContent, /invalid_secret_ref/);
    assert.doesNotMatch(ui.node('storage-error').textContent, /hidden upstream detail/);
    assert.equal(ui.field('name').value, 'reports');
  });
}
test('SSH policy is exclusive, cannot be disabled and validates the port and fingerprint', async () => {
  const ui = storageUI();
  ui.storageEditor(true);
  ui.fill({driver: 'sshfs', id: 'share', name: 'share'});
  ui.field('driver').events.get('change')();
  assert.match(treeText(ui.node('storage-body')), /StrictHostKeyChecking=yes/);
  assert.equal(ui.field('strict_host_key_checking'), undefined);
  const fields = {host: 'files.test', user: 'reader', remote_path: '/files', private_key_secret_ref: 'key'};
  const fingerprint = 'SHA256:' + 'a'.repeat(43);
  const create = extra => ui.storageProfilePayload({}, 'sshfs', {...fields, ...extra}, true);
  assert.throws(() => create({}));
  assert.throws(() => create({known_hosts_secret_ref: 'hosts', host_key_fingerprint: fingerprint}));
  assert.throws(() => create({host_key_fingerprint: 'invalid'}));
  for (const port of [-1, 0, 22.5, 65536]) assert.throws(() => create({port, known_hosts_secret_ref: 'hosts'}));
  for (const port of [1, 65535]) assert.equal(create({port, known_hosts_secret_ref: 'hosts'}).sshfs.port, port);
  ui.fill({...fields, known_hosts_secret_ref: 'hosts', policy: 'host_key_fingerprint'});
  ui.field('policy').events.get('change')();
  assert.equal(ui.field('known_hosts_secret_ref'), undefined);
  ui.fill({host_key_fingerprint: fingerprint});
  let sent;
  ui.setAPI(async (_, body) => { sent = body; throw Error('rejected'); });
  await ui.submitStorage();
  assert.equal(sent.sshfs.host_key_fingerprint, fingerprint);
  assert.equal(sent.sshfs.known_hosts_secret_ref, undefined);
  assert.equal(sent.sshfs.strict_host_key_checking, 'yes');
});

test('paired credentials and credential-free origins are checked before submission', () => {
  const ui = storageUI();
  const create = extra => ui.storageProfilePayload({}, 'juicefs', {volume_name: 'data', meta_url_secret_ref: 'key', ...extra}, true);
  for (const endpoint of ['https://reader:token@files.test', 'https://objects.test?key=x', 'http://objects.test/files', 'file:///data']) {
    assert.throws(() => create({endpoint}));
  }
  assert.throws(() => create({secret_key_secret_ref: 'key'}));
  assert.throws(() => create({access_key_secret_ref: 'key'}));
});

test('reference registration sends ownership only and displays the immutable reference error', async () => {
  const ui = storageUI();
  ui.storageEditor(false);
  assert.match(treeText(ui.node('storage-body')), /VALUE/);
  assert.equal(ui.field('value'), undefined);
  assert.equal(ui.field('secret'), undefined);
  ui.fill({id: 'dsn', name: 'reports'});
  let sent;
  ui.setAPI(async (path, body) => { sent = {path, ...body}; throw Object.assign(Error('private'), {status: 409, code: 'immutable_secret'}); });
  await ui.submitStorage();
  assert.deepEqual(sent, {path: '/api/storage-secrets', id: 'dsn', name: 'reports', project: 'test-project'});
  assert.match(ui.node('storage-error').textContent, /immutable_secret/);
});

test('the directory and profile inspector render text only and confirm typed removal', async () => {
  const ui = storageUI();
  const injected = '<img src=x on' + 'error=alert(1)>';
  const profile = {id: 'data', name: injected, driver: 'layerfs', layerfs: {branch: injected, secret: 'hidden'}};
  const requests = [];
  ui.setAPI(async (path, body, options) => {
    requests.push([path, options?.method]);
    if (options?.method === 'DELETE') throw Object.assign(Error('private'), {status: 409, code: 'profile_in_use'});
    if (path === '/api/storage-profiles/data') return profile;
    return path === '/api/storage-profiles' ? [profile] : [{id: 'key', name: injected, project: 'test-project'}];
  });
  await ui.openStorage();
  const buttons = () => ui.storageNodes().filter(node => node.tagName === 'BUTTON');
  assert.ok(treeText(ui.node('storage-body')).includes(injected));
  await buttons()[1].events.get('click')();
  assert.ok(treeText(ui.node('storage-body')).includes(injected));
  assert.doesNotMatch(treeText(ui.node('storage-body')), /hidden/);
  assert.equal(ui.storageNodes().some(node => node['inner' + 'HTML'] || node.tagName === 'IMG'), false);
  buttons().at(-1).events.get('click')();
  assert.equal(requests.length, 3);
  await buttons().at(-1).events.get('click')();
  assert.deepEqual(requests.at(-1), ['/api/storage-profiles/data', 'DELETE']);
  assert.match(ui.node('storage-error').textContent, /profile_in_use/);
  for (const [meta_url, label] of [['redis://private', /JuiceFS/], ['host-readonly://data', /host-readonly/], ['host://data', /host-readonly/]]) {
    ui.storageDetails({id: 'data', name: 'data', meta_url});
    assert.match(treeText(ui.node('storage-body')), label);
    assert.doesNotMatch(treeText(ui.node('storage-body')), /private/);
    assert.equal(buttons().length, 1);
  }
  ui.app.user.role = 'operator';
  ui.storageDetails(profile);
  assert.equal(buttons().length, 1);
});

test('staggered workspace conflicts during one directory load share one identity check', async () => {
  const replies = [];
  let checks = 0;
  const ui = storageUI({fetch: path => {
    if (path === '/api/session') {
      checks++;
      return {ok: false, status: 503, json: async () => ({error: 'unavailable'})};
    }
    return new Promise(resolve => replies.push(resolve));
  }});
  const pending = ui.openStorage();
  assert.equal(replies.length, 2);
  const conflict = {ok: false, status: 409, json: async () => ({error: {code: 'workspace_changed'}})};
  ui.app.identityPendingSync = true;
  replies[0](conflict);
  await pending;
  await new Promise(setImmediate);
  assert.equal(checks, 1);
  assert.equal(ui.app.syncingIdentity, false);
  assert.equal(ui.app.identityPendingSync, true);
  replies[1](conflict);
  await new Promise(setImmediate);
  assert.equal(ui.app.bindingDriftSeq, 2);
  assert.equal(checks, 1);
});

test('late storage responses cannot update a blocked, signed-out or changed workspace', async () => {
  for (const change of [app => app.identityPendingSync = true, app => app.authorized = false,
    app => app.user.project = 'other', app => app.authEpoch++]) {
    const ui = storageUI();
    const {profiles, secrets} = ui.storageState, original = ui.app.data.storage;
    ui.setAPI(async () => [{id: 'late', name: 'late'}]);
    const pending = ui.openStorage();
    change(ui.app);
    await pending;
    assert.equal(ui.storageState.profiles, profiles);
    assert.equal(ui.storageState.secrets, secrets);
    assert.equal(ui.app.data.storage, original);
    assert.doesNotMatch(treeText(ui.node('storage-body')), /late/);
  }
});

test('invalid collections and profile details never replace the storage directory or mount options', async () => {
  for (const [id, profiles, secrets] of [['', {}, []], ['', [], null], ['', [null], []],
    ['data', []], ['data', null], ['data', 'data'], ['data', {id: 'other'}]]) {
    const ui = storageUI();
    const before = {...ui.storageState}, original = ui.app.data.storage;
    ui.setAPI(async path => path === '/api/storage-secrets' ? secrets : profiles);
    ui.node('storage-dialog').showModal();
    await ui.loadStorage(id);
    assert.equal(ui.node('storage-error').hidden, false);
    assert.equal(ui.storageState.profiles, before.profiles);
    assert.equal(ui.storageState.secrets, before.secrets);
    assert.equal(ui.app.data.storage, original);
  }
});

test('a foreign profile, reference or detail starts one reconciliation without rendering the row', async () => {
  for (const source of ['storage-profiles', 'storage-secrets', 'storage-profiles/data']) {
    const ui = storageUI();
    const row = {id: 'data', name: 'foreign-row', project: 'other'};
    let checks = 0;
    ui.setAPI(async path => {
      if (path === '/api/session') { checks++; throw Error('unavailable'); }
      if (path !== '/api/' + source) return [];
      return source.endsWith('/data') ? row : [row];
    });
    ui.node('storage-dialog').showModal();
    await ui.loadStorage(source.endsWith('/data') ? 'data' : '');
    assert.equal(checks, 1);
    assert.equal(ui.node('storage-dialog').open, false);
    assert.equal(ui.storageState.profiles.length + ui.storageState.secrets.length, 0);
    assert.doesNotMatch(treeText(ui.node('storage-body')), /foreign-row/);
  }
});

test('same-project demotion removes editors and deletion controls and closes creation for viewers', () => {
  for (const role of ['operator', 'viewer']) for (const view of ['editor', 'delete', 'confirm']) {
    const ui = storageUI();
    const profile = {id: 'data', name: 'reports', driver: 'layerfs'};
    ui.app.data.storage = ui.storageState.profiles = [profile];
    ui.node('create-dialog').showModal();
    ui.node('mount-add').events.get('click')();
    ui.node('storage-dialog').showModal();
    if (view === 'editor') ui.storageEditor(true);
    else ui.storageDetails(profile);
    if (view === 'confirm') ui.storageButtons().at(-1).events.get('click')();
    assert.equal(ui.storageButtons().length, 2);
    ui.app.user.role = role;
    ui.renderAdminControls();
    assert.equal(ui.storageButtons().length, 1);
    assert.ok(!ui.storageNodes().some(node => ['FORM', 'INPUT', 'SELECT', 'DL'].includes(node.tagName)));
    assert.match(treeText(ui.node('storage-body')), /reports/);
    assert.equal(ui.node('create-dialog').open, role === 'operator');
    assert.equal(ui.mountRows.length, role === 'operator' ? 1 : 0);
  }
});

test('disabling actions freezes storage controls and mount actions but permits closing', () => {
  const ui = storageUI();
  ui.node('storage-dialog').showModal();
  ui.storageEditor(true);
  const controls = ui.storageNodes().filter(node => ['BUTTON', 'INPUT', 'SELECT'].includes(node.tagName));
  ui.document.querySelectorAll = selector => controls.filter(node => selector.includes('#storage-body ' + node.tagName.toLowerCase()));
  ui.field('id').value = 'draft';
  ui.field('driver').disabled = true;
  ui.app.connected = false;
  ui.disableActions();
  ui.disableActions();
  for (const id of ['storage-open', 'mount-add', 'mount-manage']) assert.equal(ui.node(id).disabled, true);
  assert.ok(controls.length && controls.every(node => node.disabled));
  assert.ok(!ui.node('storage-close').disabled);
  ui.app.connected = true;
  ui.renderAdminControls();
  assert.equal(ui.field('id').value, 'draft');
  assert.equal(ui.field('id').disabled, false);
  assert.equal(ui.field('driver').disabled, true);
});

test('storage keeps focus inside after inspect, back, cancel, error, refresh, save and deletion', async () => {
  const ui = storageUI();
  ui.app.loading = true;
  const profile = {id: 'data', name: 'reports', driver: 'layerfs'};
  let fail = false, saved = false, deleted = false;
  ui.setAPI(async (path, body, options) => {
    if (fail) throw Error('unavailable');
    if (options?.method === 'DELETE') { deleted = true; return {}; }
    if (body) { saved = true; return {}; }
    if (path === '/api/storage-profiles/data') return profile;
    if (path === '/api/storage-secrets') return [{id: 'key'}];
    return deleted ? [] : [profile];
  });
  const inside = () => assert.ok(ui.node('storage-dialog').contains(ui.document.activeElement));
  const click = async index => {
    const button = ui.storageButtons().at(index);
    button.focus();
    await button.events.get('click')();
    inside();
  };
  await ui.openStorage();
  assert.equal(ui.document.activeElement, ui.node('storage-close'));
  await click(1);
  await click(0);
  assert.equal(ui.document.activeElement, ui.storageButtons()[0]);
  await click(0);
  assert.equal(ui.document.activeElement, ui.field('id'));
  await click(0);
  fail = true;
  await click(1);
  assert.equal(ui.node('storage-error').hidden, false);
  fail = false;
  await click(0);
  await click(-1);
  ui.fill({id: 'reference', name: 'reports'});
  await ui.submitStorage();
  assert.ok(saved);
  inside();
  await click(1);
  await click(-1);
  await click(0);
  await click(-1);
  await click(-1);
  assert.ok(deleted);
  assert.equal(ui.storageState.profiles.length, 0);
});

test('closing storage restores the nested mount opener or recovers focus from the body', async () => {
  for (const nested of [true, false]) {
    const ui = storageUI();
    ui.setAPI(async () => []);
    const opener = ui.node(nested ? 'mount-manage' : 'storage-open');
    if (nested) {
      ui.node('create-dialog').showModal();
      opener.closest = selector => selector === 'dialog[open]' ? ui.node('create-dialog') : null;
    }
    opener.focus();
    await ui.openStorage();
    ui.node('storage-dialog').close();
    if (!nested) ui.document.body.focus();
    ui.node('storage-dialog').events.get('close')();
    assert.equal(ui.document.activeElement, opener);
    assert.equal(ui.storageState.opener, null);
  }
});

test('both host schemes force required even when tampered with, while typed read-only mounts can be optional', () => {
  const ui = storageUI();
  ui.app.data.storage = [{id: 'one', meta_url: 'host://one'}, {id: 'two', meta_url: 'host-readonly://two'},
    {id: 'typed', driver: 'juicefs', read_only: true}];
  ui.node('mount-add').events.get('click')();
  const row = ui.mountRows[0];
  for (const id of ['one', 'typed', 'two']) {
    row.profile.value = id;
    row.profile.events.get('change')();
    assert.equal(row.required.disabled, id !== 'typed');
    if (id !== 'typed') assert.equal(row.required.checked, true);
    row.required.checked = false;
    assert.equal(ui.readMountRows()[0].required, id !== 'typed');
  }
});

test('switching workspace discards in-flight data sources and unsaved mount rows', async () => {
  const ui = storageUI();
  ui.app.data.storage = [{id: 'data', name: 'data', read_only: true}];
  ui.node('mount-add').events.get('click')();
  const replies = [];
  ui.setAPI(() => new Promise(resolve => replies.push(resolve)));
  const pending = ui.openStorage();
  ui.clearPrivateState();
  replies.forEach(resolve => resolve([{id: 'private', name: 'private'}]));
  await pending;
  assert.equal(ui.mountRows.length, 0);
  assert.equal(ui.storageState.secrets.length, 0);
  assert.equal(ui.node('storage-dialog').open, false);
  assert.doesNotMatch(treeText(ui.node('storage-body')), /private/);
});

test('sandbox create enforces unique single-level mount targets and independent policies', async () => {
  const ui = storageUI();
  ui.app.data.storage = [{id: 'one', name: 'one', read_only: true}, {id: 'two', name: 'two', read_only: false}];
  let submitted;
  ui.setAPI(async (path, body) => {
    if (path === '/api/egress/nodes') return [];
    submitted = body;
    throw Error('rejected');
  });
  ui.openCreate(ui.app.data.nodes[0].id);
  ui.node('vm-name').value = 'testing';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  const add = ui.node('mount-add').events.get('click');
  add();
  const row = ui.mountRows[0];
  assert.equal(row.target.value, '/data/one');
  assert.equal(row.readOnly.disabled, true);
  for (const target of ['/data/', '/data/A', '/data/1', '/data/-demo', '/data/../bad', '/data/a/b', '/data/demo\n', '/workspace', '/data/' + 'a'.repeat(64)]) {
    row.target.value = target;
    assert.throws(() => ui.readMountRows());
  }
  row.target.value = '/data/' + 'a'.repeat(63);
  assert.equal(ui.readMountRows().length, 1);
  row.target.value = '/data/one';
  add();
  assert.throws(() => ui.readMountRows());
  const other = ui.mountRows[1];
  other.profile.value = 'two';
  other.profile.events.get('change')();
  assert.equal(other.target.value, '/data/two');
  other.readOnly.checked = other.required.checked = false;
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.deepEqual(JSON.parse(JSON.stringify(submitted.mounts)), [
    {profile_id: 'one', target: '/data/one', read_only: true, required: true},
    {profile_id: 'two', target: '/data/two', read_only: false, required: false},
  ]);
});

test('storage detail and activity show driver and diagnostic without plugin output', () => {
  const ui = storageUI();
  ui.app.data.storage = [{id: 'files', driver: 'sshfs', read_only: true}];
  const box = {id: 'box', name: 'work', observed: 'running', readiness: 'ready',
    mounts: [{dataset: 'files', target: '/data/work', code: 'storage_network_unapproved', error: 'private detail'}]};
  ui.app.data.sandboxes = [box];
  ui.renderMounts(box);
  const rendered = treeText(ui.node('mount-status'));
  assert.match(rendered, /sshfs/);
  assert.match(rendered, /storage_network_unapproved/);
  assert.doesNotMatch(rendered, /JuiceFS|private detail/);
  ui.app.data.operations = [{id: 'op', sandbox_id: 'box', state: 'failed', action: 'start', error: 'storage_mount_failed: private detail'}];
  ui.renderOperations();
  assert.match(treeText(ui.node('operation-rows')), /storage_mount_failed/);
  assert.doesNotMatch(treeText(ui.node('operation-rows')), /private detail/);
});

test('storage writes use the active project and CSRF including bodyless DELETE', async () => {
  const calls = [];
  const ui = load({fetch: async (url, init) => {
    calls.push({url, init});
    return {ok: true, status: 200, json: async () => ({})};
  }});
  onboardingOwner(ui);
  ui.app.csrf = 'test-csrf';
  await ui.api('/api/storage-secrets', {id: 'key', name: 'key'});
  await ui.api('/api/storage-profiles/data', undefined, {method: 'DELETE'});
  assert.equal(calls[0].init.headers['Content-Type'], 'application/json');
  assert.equal(calls[1].init.method, 'DELETE');
  assert.equal(calls[1].init.body, undefined);
  for (const {init} of calls) {
    assert.equal(init.headers['X-HBX-Project'], 'test-project');
    assert.equal(init.headers['X-CSRF-Token'], 'test-csrf');
    assert.equal(init.credentials, 'same-origin');
  }
});

function marketUI(managed = true) {
  const ui = storageUI();
  const field = (key, input_kind = 'text', required = true) => ({key, input_kind, required});
  const plugins = ['layerfs', 'nervafs', 'juicefs', 'ossfs', 'sshfs'].map(driver => ({
    id: driver, driver, display_name: driver, featured: driver === 'layerfs',
    instantiable: driver !== 'nervafs', status: driver === 'nervafs' ? 'coming_soon' : 'available',
    config_fields: [], secret_fields: [],
  }));
  plugins[0].config_fields = [field('store_name')];
  plugins[0].secret_fields = [field('store_dsn', 'password'), field('access_key', 'password', false), field('secret_key', 'password', false)];
  plugins[3].config_fields = [field('bucket'), field('use_path_style', 'boolean', false)];
  plugins[3].secret_fields = [field('access_key_id', 'password'), field('secret_access_key', 'password')];
  plugins[4].config_fields = [field('host'), field('port', 'integer', false), field('host_key_fingerprint', 'text', false)];
  plugins[4].secret_fields = [field('private_key', 'textarea'), field('known_hosts', 'textarea', false)];
  ui.catalog = {plugins, managed_credentials_supported: managed};
  ui.profiles = [];
  ui.secrets = [];
  ui.read = path => ({'/api/storage-plugins': ui.catalog, '/api/storage-profiles': ui.profiles,
    '/api/storage-secrets': ui.secrets, '/api/egress/nodes': []})[path];
  ui.setAPI(ui.read);
  ui.app.view = 'storage';
  ui.parts = (id = 'market-body') => descendants(ui.node(id));
  ui.field = (name, id) => ui.parts(id).find(n => n.name === name);
  ui.choose = (mode, id) => ui.parts(id).find(n => n.name === 'credential_mode' && n.value === mode);
  ui.submit = id => ui.parts(id).find(n => n.tagName === 'FORM').events.get('submit')({preventDefault() {}});
  return ui;
}

test('storage view follows the live catalog, filters instances and excludes preview from the switcher', async () => {
  const ui = marketUI();
  ui.profiles.push({id: 'logs', name: 'logs', driver: 'ossfs'});
  await ui.loadMarket();
  const cards = () => ui.parts().filter(n => n.dataset.driver);
  assert.deepEqual(cards().map(n => n.dataset.driver), ui.catalog.plugins.map(p => p.driver));
  assert.match(treeText(cards()[0]), /\u5b98\u65b9\u9996\u63a8|Recommended/);
  assert.ok(descendants(cards()[1]).some(n => n.tagName === 'BUTTON' && n.disabled));
  assert.ok(!descendants(cards()[0]).find(n => n.tagName === 'BUTTON').disabled);
  for (const [filter, driver] of [['soon', 'nervafs'], ['configured', 'ossfs']]) {
    ui.parts().find(n => n.dataset.filter === filter).events.get('click')();
    assert.deepEqual(cards().map(n => n.dataset.driver), [driver]);
  }
  ui.showPlugin('nervafs');
  assert.equal(ui.market.driver, '');
  ui.showPlugin('ossfs');
  assert.equal(ui.parts().filter(n => n.className === 'market-pill').length, 4);
  assert.equal(ui.field('use_path_style').type, 'checkbox');
  assert.equal(ui.field('access_key_id').type, 'password');
  assert.ok(ui.choose('managed').checked);
  ui.showPlugin('sshfs');
  assert.equal(ui.field('port').type, 'number');
  assert.equal(ui.field('private_key').tagName, 'TEXTAREA');
  assert.equal(ui.field('known_hosts').tagName, 'TEXTAREA');
});

test('managed creation and rotation are write-only, preserve exact field keys and clear before a reply', async () => {
  const ui = marketUI();
  await ui.loadMarket();
  ui.showPlugin('layerfs');
  const marker = require('node:crypto').randomUUID();
  const profile = {name: 'reports', id: 'reports-123', driver: 'layerfs', secret_id: 'key',
    field_keys: ['store_dsn'], kek_id: 'k1', credential_mode: 'managed', layerfs: {store_name: 'data'}};
  let release, wrote;
  ui.setAPI((path, body, options) => {
    if (body === undefined) return ui.read(path);
    wrote = {path, method: options.method, keys: Object.keys(body.credentials), same: body.credentials.store_dsn === marker,
      config: body.config?.store_name, hasID: 'id' in body};
    return new Promise(resolve => { release = resolve; });
  });
  ui.field('name').value = 'reports';
  ui.field('store_name').value = 'data';
  const input = ui.field('store_dsn');
  input.value = marker;
  ui.field('secret_key').value = marker;
  await ui.submit();
  assert.ok(!wrote && !input.value && !ui.field('secret_key').value);
  input.value = marker;
  const pending = ui.submit();
  assert.equal(input.value.length, 0);
  assert.deepEqual(wrote, {path: '/api/storage-profiles', method: 'POST', keys: ['store_dsn'], same: true, config: 'data', hasID: false});
  ui.profiles.push(profile);
  release(profile);
  await pending;
  assert.ok(!treeText(ui.node('market-body')).includes(marker));
  ui.openRotation(ui.market.plugins[0], profile);
  const next = ui.field('store_dsn', 'instance-body');
  assert.ok(!next.value && !ui.field('access_key', 'instance-body'));
  next.value = marker;
  const rotate = ui.submit('instance-body');
  assert.ok(!next.value && wrote.same);
  assert.equal(wrote.method, 'PUT');
  assert.equal(wrote.path, '/api/storage-secrets/key');
  release({id: 'key'});
  await rotate;
  assert.ok(!ui.node('instance-dialog').open);
});

test('KEK fallback and managed sharing keep node references and secret IDs separate', async () => {
  for (const supported of [false, true]) {
    const ui = marketUI(supported);
    ui.secrets.push({id: 'local', name: 'local', credential_mode: 'node_local'},
      ...['layerfs', 'ossfs'].map(driver => ({id: driver, name: driver, driver, credential_mode: 'managed', field_keys: ['store_dsn']})));
    await ui.loadMarket();
    ui.showPlugin('layerfs');
    assert.equal(ui.choose('managed').disabled, !supported);
    assert.equal(ui.choose('node_local').checked, !supported);
    const select = ui.field(supported ? 'secret_id' : 'store_dsn');
    assert.equal(select.tagName, 'SELECT');
    const expected = supported ? 'layerfs' : 'local';
    assert.deepEqual(select.children.map(n => n.value), ['', expected]);
    select.value = expected;
    select.events.get('change')?.();
    ui.field('name').value = 'reports';
    ui.field('store_name').value = 'docs';
    let post;
    ui.setAPI(async (path, body) => {
      if (!body) return ui.read(path);
      post = body;
      throw Object.assign(Error('untrusted'), {status: 400, code: 'invalid_secret_ref'});
    });
    await ui.submit();
    assert.equal(post.credentials, undefined);
    assert.equal(supported ? post.secret_id : post.secret_refs.store_dsn, expected);
    assert.doesNotMatch(treeText(ui.node('market-body')), /untrusted/);
  }
});

test('picker preserves a draft across quick creation, selects the assigned ID and guards S0 and duplicate targets', async () => {
  const ui = marketUI();
  const first = {driver: 'ossfs', name: 'logs', id: 'logs', read_only: false, credential_mode: 'managed'};
  ui.profiles.push(first);
  await ui.loadMarket();
  ui.openCreate(ui.app.data.nodes[0].id);
  ui.node('vm-name').value = 'existing-draft';
  const pick = ui.parts('mount-picker').find(n => n.type === 'checkbox');
  pick.checked = true;
  pick.events.get('change')();
  assert.ok(!ui.mountRows[0].readOnly.checked);
  ui.mountRows[0].target.value = '/data/archive';
  ui.mountRows[0].required.checked = false;
  await ui.openQuick();
  const created = {...first, driver: 'layerfs', name: 'new', id: 'new-123', read_only: true};
  ui.setAPI(async (path, body) => {
    if (body) { ui.profiles.push(created); return created; }
    return ui.read(path);
  });
  for (const [key, value] of Object.entries({name: 'new', store_name: 'docs', store_dsn: require('node:crypto').randomUUID()})) {
    ui.field(key, 'instance-body').value = value;
  }
  await ui.submit('instance-body');
  assert.equal(ui.node('vm-name').value, 'existing-draft');
  assert.equal(ui.node('security-tier').value, 's1');
  assert.deepEqual(JSON.parse(JSON.stringify(ui.readMountRows())), [
    {dataset: 'logs', driver: 'ossfs', target: '/data/archive', read_only: false, required: false},
    {dataset: 'new-123', driver: 'layerfs', target: '/data/new-123', read_only: true, required: true},
  ]);
  assert.ok(ui.mountRows[1].readOnly.disabled);
  ui.node('security-tier').value = 's0';
  ui.node('security-tier').events.get('change')();
  assert.throws(() => ui.readMountRows(), /S0/);
  ui.node('security-tier').value = 's1';
  ui.mountRows[1].target.value = '/data/archive';
  assert.throws(() => ui.readMountRows());
  ui.mountRows[1].target.value = '/data/new-123';
  ui.node('security-tier').value = 's2';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  let request;
  ui.setAPI(async (path, body) => { request = {path, body}; throw Error('rejected'); });
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(request.path, '/api/sandboxes');
  assert.equal(request.body.security_tier, 's2');
  assert.equal(request.body.name, 'existing-draft');
  assert.deepEqual(JSON.parse(JSON.stringify(request.body.mounts)), JSON.parse(JSON.stringify(ui.readMountRows())));
});

test('a workspace transition aborts the catalog, even if the old server completes out of order', async () => {
  const ui = marketUI();
  let resume, signal;
  ui.setAPI((path, body, options) => {
    signal = options.signal;
    if (path === '/api/storage-plugins') return new Promise(resolve => { resume = resolve; });
    return [{id: 'old', name: 'old'}];
  });
  const pending = ui.loadMarket();
  ui.beginWorkspaceTransition();
  assert.ok(signal.aborted);
  ui.app.user.project = 'another';
  ui.app.workspaceTransitioning = ui.app.workspaceSwitching = false;
  ui.setAPI(ui.read);
  await ui.loadMarket();
  resume(ui.catalog);
  await pending;
  assert.equal(ui.market.profiles.length, 0);
  assert.equal(ui.market.secrets.length, 0);
  assert.doesNotMatch(treeText(ui.node('market-body')), /old/);
});

test('volumes view renders states, unsealed fence recovery, delete guards, and preserves open form during polling', async () => {
  const ui = load();
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  ui.app.data = {
    project: 'proj-a',
    nodes: [],
    sandboxes: [{id: 'sbx-1', name: 'gpu-dev', observed: 'running', volume_id: 'vol-attached1'}],
    operations: [],
    storage: [],
  };
  const calls = [];
  const volumes = [
    {id: 'vol-attached1', name: 'dev-vol', project: 'proj-a', owner: 'alice', size_bytes: 16 * 1024 ** 3, state: 'attached', attached_sandbox_id: 'sbx-1', attached_sandbox_name: 'gpu-dev', writer_epoch: 4, sequence: 19, unsealed: true, recover_eligible: true, in_use: true, deletable: false, attachable: false},
    {id: 'vol-healthy2', name: 'healthy-vol', project: 'proj-a', owner: 'alice', size_bytes: 8 * 1024 ** 3, state: 'attached', attached_sandbox_id: 'sbx-1', attached_sandbox_name: 'gpu-dev', writer_epoch: 2, sequence: 9, unsealed: true, lease_active: true, recover_eligible: false, in_use: true, deletable: false, attachable: false},
    {id: 'vol-idle2', name: 'cold-vol', project: 'proj-a', owner: 'alice', size_bytes: 8 * 1024 ** 3, state: 'hibernated', writer_epoch: 2, sequence: 7, unsealed: false, recover_eligible: false, in_use: false, deletable: true, attachable: true},
    {id: 'vol-avail3', name: 'fresh-vol', project: 'proj-a', owner: 'alice', size_bytes: 4 * 1024 ** 3, state: 'available', writer_epoch: 0, sequence: 0, unsealed: false, recover_eligible: false, in_use: false, deletable: true, attachable: true},
  ];
  ui.setAPI(async (path, body, options = {}) => {
    calls.push({method: options.method || (body === undefined ? 'GET' : 'POST'), path, body});
    if (path === '/api/volumes' && body === undefined) return volumes;
    if (path === '/api/state') return ui.app.data;
    if (path === '/api/volumes/vol-attached1/recover-fence') return {id: 'vol-attached1', state: 'hibernated', unsealed: false};
    if (path === '/api/volumes/vol-idle2' && options.method === 'DELETE') return {id: 'vol-idle2', state: 'deleted'};
    if (path === '/api/volumes' && body) return {id: 'vol-new3', name: body.name, project: 'proj-a', size_bytes: body.size_gib * 1024 ** 3, state: 'available'};
    return {};
  });

  assert.equal(ui.routeFromSearch('?view=volumes').view, 'volumes');
  ui.changeView('volumes');
  await new Promise(resolve => setImmediate(resolve));
  const rendered = treeText(ui.node('volumes-body'));
  assert.match(rendered, /dev-vol/);
  assert.match(rendered, /vol-attached1/);
  assert.match(rendered, /gpu-dev/);
  assert.match(rendered, /Epoch 4/);
  assert.match(rendered, /Seq 19/);
  assert.match(rendered, /cold-vol/);
  const hasUnsealedBadge = (node) => node.dataset?.state === 'failed' || (node.children || []).some(hasUnsealedBadge);
  assert.equal(hasUnsealedBadge(ui.node('volumes-body')), true);

  // Delete button for referenced/attached volume is disabled; idle volume is enabled.
  const findButtons = (node, out = []) => {
    if (node.tagName === 'BUTTON') out.push(node);
    for (const child of node.children || []) findButtons(child, out);
    return out;
  };
  const buttons = findButtons(ui.node('volumes-body'));
  const delAttached = buttons.find(b => b.dataset.key === 'vol-delete:vol-attached1');
  const delIdle = buttons.find(b => b.dataset.key === 'vol-delete:vol-idle2');
  const recoverBtn = buttons.find(b => b.dataset.key === 'vol-recover:vol-attached1');
  const recoverHealthy = buttons.find(b => b.dataset.key === 'vol-recover:vol-healthy2');
  assert.equal(delAttached.disabled, true);
  assert.equal(delIdle.disabled, false);
  assert.equal(recoverBtn.disabled, false);
  assert.equal(recoverHealthy.disabled, true);

  // Explicit two-step Recover Fence requires checkbox before submit.
  recoverBtn.events.get('click')();
  assert.equal(ui.node('volume-recover-dialog').open, true);
  assert.equal(ui.node('volume-recover-submit').disabled, true);
  ui.node('vol-recover-confirm').checked = true;
  ui.node('vol-recover-confirm').events.get('change')();
  assert.equal(ui.node('volume-recover-submit').disabled, false);
  await ui.node('volume-recover-form').events.get('submit')({preventDefault() {}});
  const recoverCall = calls.find(c => c.path === '/api/volumes/vol-attached1/recover-fence');
  assert.deepEqual(JSON.parse(JSON.stringify(recoverCall.body)), {writer_epoch: 4, confirm: true});

  // Polling refresh while New Volume dialog is open MUST NOT clear inputs or close dialog.
  ui.openVolumeCreate();
  ui.node('vol-name').value = 'in-progress-draft';
  ui.node('vol-size-16').events.get('click')();
  assert.equal(ui.node('vol-size').value, '16');
  await ui.refresh();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(ui.node('volume-create-dialog').open, true);
  assert.equal(ui.node('vol-name').value, 'in-progress-draft');
  assert.equal(ui.node('vol-size').value, '16');

  // Submitting New Volume creates via POST /api/volumes with size_gib.
  await ui.node('volume-create-form').events.get('submit')({preventDefault() {}});
  const createCall = calls.find(c => c.path === '/api/volumes' && c.method === 'POST');
  assert.deepEqual(JSON.parse(JSON.stringify(createCall.body)), {name: 'in-progress-draft', size_gib: 16});

  // Second consecutive New Volume dialog open must keep submit/cancel/close enabled!
  ui.openVolumeCreate();
  assert.equal(ui.node('volume-create-submit').disabled, false);
  assert.equal(ui.node('volume-create-cancel').disabled, false);
  assert.equal(ui.node('volume-create-close').disabled, false);
  ui.node('vol-name').value = 'second-volume';
  await ui.node('volume-create-form').events.get('submit')({preventDefault() {}});
  ui.openVolumeCreate();
  assert.equal(ui.node('volume-create-submit').disabled, false);
  assert.equal(ui.node('volume-create-cancel').disabled, false);
  assert.equal(ui.node('volume-create-close').disabled, false);
});

test('overlapping volume GET and failing write does not wedge loading or polling', async () => {
  const ui = load();
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  ui.app.view = 'volumes';
  let finishGet, getSignal;
  ui.setAPI((path, body, options = {}) => {
    if (path === '/api/volumes' && body === undefined) {
      getSignal = options.signal;
      return new Promise(resolve => { finishGet = resolve; });
    }
    if (path === '/api/volumes' && body) {
      return Promise.reject(Object.assign(new Error('quota'), {status: 409, code: 'quota_exceeded'}));
    }
    return {};
  });
  const pendingGet = ui.loadVolumes();
  assert.equal(ui.volumesState.loading, true);
  ui.openVolumeCreate();
  ui.node('vol-name').value = 'race-vol';
  ui.node('vol-size').value = '8';
  await ui.node('volume-create-form').events.get('submit')({preventDefault() {}});
  assert.equal(getSignal.aborted, true);
  finishGet([]);
  await pendingGet;
  assert.equal(ui.volumesState.loading, false);
  assert.equal(ui.volumesState.saving, false);
  assert.equal(ui.node('volumes-refresh').disabled, false);
  assert.equal(ui.node('volume-create-submit').disabled, false);
});

test('polling capability loss pauses BDS submit instead of silently submitting local disk, and hidden capacity input is disabled', async () => {
  let seq = 0;
  const ui = load({crypto: {randomUUID: () => 'req-poll-' + (++seq)}});
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  const makeNode = (bds, ownerKind = 'project') => ({
    id: 'node-bds', name: 'mac-bds', online: true, revoked: false, owner_kind: ownerKind,
    bds, bds_supported: bds, bds_eligible: bds && ownerKind === 'project',
    status: {phase: 'ready'}, access_verified_at: new Date().toISOString(), access_lease_epoch: 1,
    capabilities: [{runtime: 'mac-vz', arch: 'arm64', available: true, network_isolation: true, bds}],
    creation: {runtime: 'mac-vz', arch: 'arm64', environment_id: 'ubuntu-arm64'},
  });
  let stateData = {project: 'proj-a', nodes: [makeNode(true)], sandboxes: [], operations: [], storage: []};
  ui.app.data = stateData;
  let submitted = null;
  ui.setAPI(async (path, body) => {
    if (path === '/api/egress/nodes') return [];
    if (path === '/api/volumes') {
      return [
        {id: 'vol-alice1', name: 'alice-vol', project: 'proj-a', owner: 'alice', size_bytes: 8 * 1024 ** 3, state: 'hibernated', unsealed: false, deletable: false, attachable: true},
        {id: 'vol-bob1', name: 'bob-vol', project: 'proj-a', owner: 'bob', size_bytes: 8 * 1024 ** 3, state: 'available', unsealed: false, deletable: true, attachable: false},
      ];
    }
    if (path === '/api/state') return stateData;
    if (path === '/api/sandboxes') { submitted = body; return {id: 'op-1', sandbox_id: 'sbx-1'}; }
    return {};
  });

  // 1) Auto-create 16 GiB mode + refresh drops BDS: must NOT downgrade to local or allow submit!
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  ui.node('vm-name').value = 'box-poll';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  ui.node('create-disk-16').events.get('click')();
  assert.equal(ui.node('create-disk-gib').disabled, false);

  stateData = {project: 'proj-a', nodes: [makeNode(false)], sandboxes: [], operations: [], storage: []};
  await ui.refresh();
  assert.equal(ui.node('disk-mode-bds').checked, true);
  assert.equal(ui.node('disk-mode-local').checked, false);
  assert.equal(ui.node('create-disk-gib').value, '16');
  assert.equal(ui.createDiskChoice(), null);
  assert.equal(ui.node('create-submit').disabled, true);
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(submitted, null);

  // Explicit switch to local disk disables hidden invalid capacity input and enables submit.
  ui.node('create-disk-gib').value = '1025';
  ui.node('disk-mode-bds').checked = false;
  ui.node('disk-mode-local').checked = true;
  ui.node('disk-mode-local').events.get('change')();
  assert.equal(ui.node('create-disk-gib').disabled, true);
  assert.equal(ui.node('create-disk-gib').value, '1025');
  assert.deepEqual(JSON.parse(JSON.stringify(ui.createDiskChoice())), {mode: 'local'});
  assert.equal(ui.node('create-submit').disabled, false);

  // 2) Existing volume mode: Bob's idle volume excluded, Alice's stopped-sandbox volume included; refresh drops BDS pauses submit!
  stateData = {project: 'proj-a', nodes: [makeNode(true)], sandboxes: [], operations: [], storage: []};
  ui.app.data = stateData;
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  const options = ui.node('create-volume-id').children.map(o => o.value);
  assert.deepEqual(options, ['vol-alice1']);
  ui.node('bds-sub-auto').checked = false;
  ui.node('bds-sub-existing').checked = true;
  ui.node('bds-sub-existing').events.get('change')();
  assert.equal(ui.node('create-disk-gib').disabled, true);
  stateData = {project: 'proj-a', nodes: [makeNode(false)], sandboxes: [], operations: [], storage: []};
  await ui.refresh();
  assert.equal(ui.node('disk-mode-bds').checked, true);
  assert.equal(ui.createDiskChoice(), null);
  assert.equal(ui.node('create-submit').disabled, true);

  // 3) Personal/legacy node with bds=true but bds_eligible=false defaults to Local disk honestly.
  stateData = {project: 'proj-a', nodes: [makeNode(true, 'legacy_member')], sandboxes: [], operations: [], storage: []};
  ui.app.data = stateData;
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(ui.node('disk-mode-bds').disabled, true);
  assert.equal(ui.node('disk-mode-local').checked, true);
  assert.equal(ui.node('create-disk-gib').disabled, true);
});

test('workspace transition aborts in-flight volumes request and prevents cross-project pollution', async () => {
  const ui = load();
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-old'};
  ui.app.view = 'volumes';
  let resume, capturedSignal;
  ui.setAPI((path, body, options = {}) => {
    capturedSignal = options.signal;
    return new Promise(resolve => { resume = resolve; });
  });
  const pending = ui.loadVolumes();
  ui.beginWorkspaceTransition();
  assert.equal(capturedSignal.aborted, true);
  ui.app.user.project = 'proj-new';
  ui.app.workspaceTransitioning = ui.app.workspaceSwitching = false;
  resume([{id: 'vol-leaked1', name: 'old-vol', project: 'proj-old', size_bytes: 4 * 1024 ** 3, state: 'available'}]);
  await pending;
  assert.equal(ui.volumesState.items.length, 0);
  assert.doesNotMatch(treeText(ui.node('volumes-body')), /vol-leaked1/);
});

test('create sandbox modal defaults to BDS when node supports BDS, falls back to local when bds is false, and reports created volume_id on failure', async () => {
  let reqSeq = 0;
  const ui = load({crypto: {randomUUID: () => 'req-bds-' + (++reqSeq)}});
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  const bdsNode = {
    id: 'node-bds', name: 'mac-bds', online: true, revoked: false, bds: true, bds_supported: true,
    capabilities: [{runtime: 'mac-vz', arch: 'arm64', available: true, network_isolation: true, bds: true}],
    creation: {runtime: 'mac-vz', arch: 'arm64', environment_id: 'ubuntu-arm64'},
  };
  const legacyNode = {
    id: 'node-local', name: 'legacy-host', online: true, revoked: false, bds: false, bds_supported: false,
    capabilities: [{runtime: 'linux-firecracker', arch: 'amd64', available: true, network_isolation: true, bds: false}],
    creation: {runtime: 'linux-firecracker', arch: 'amd64', environment_id: 'ubuntu-amd64'},
  };
  ui.app.data = {project: 'proj-a', nodes: [bdsNode, legacyNode], sandboxes: [], operations: [], storage: []};
  let submitted = null;
  let failWithVolume = false;
  let failUncertain = false;
  ui.setAPI(async (path, body) => {
    if (path === '/api/egress/nodes') return [];
    if (path === '/api/volumes') return [{id: 'vol-idle9', name: 'shared-work', project: 'proj-a', owner: 'alice', size_bytes: 16 * 1024 ** 3, state: 'hibernated', unsealed: false, in_use: false, attachable: true}];
    if (path === '/api/sandboxes') {
      submitted = body;
      if (failWithVolume) {
        const err = new Error('node full');
        err.status = 409;
        err.code = 'node_capacity';
        err.volumeId = 'vol-orphan77';
        throw err;
      }
      if (failUncertain) {
        const err = new Error('timeout');
        err.status = 503;
        err.code = 'backend_unavailable';
        err.volumeId = 'vol-uncertain88';
        err.uncertain = true;
        throw err;
      }
      return {id: 'op-1', sandbox_id: 'sbx-1'};
    }
    return ui.app.data;
  });

  // Node with bds: true defaults to BDS auto-create volume.
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(ui.node('disk-mode-bds').checked, true);
  assert.equal(ui.node('disk-mode-bds').disabled, false);
  assert.equal(ui.node('bds-sub-auto').checked, true);
  assert.equal(ui.node('create-disk-gib').value, '8');

  ui.node('vm-name').value = 'box-bds';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  ui.node('create-disk-16').events.get('click')();
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(submitted.auto_bds_volume, true);
  assert.equal(submitted.disk_gib, 16);
  assert.equal(submitted.volume_id, undefined);

  // Switching to Attach existing idle volume sends volume_id.
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  ui.node('vm-name').value = 'box-attach';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  ui.node('bds-sub-auto').checked = false;
  ui.node('bds-sub-existing').checked = true;
  ui.node('bds-sub-existing').events.get('change')();
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(submitted.volume_id, 'vol-idle9');
  assert.equal(submitted.auto_bds_volume, undefined);

  // Failure returning volumeId surfaces created volume ID in #create-error.
  failWithVolume = true;
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  ui.node('vm-name').value = 'box-fail';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(ui.node('create-error').hidden, false);
  assert.match(ui.node('create-error').textContent, /vol-orphan77/);
  failWithVolume = false;

  // Uncertain 503 failure with volumeId shows conservative inspect-first message (not reuse/delete).
  failUncertain = true;
  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  ui.node('vm-name').value = 'box-uncertain';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(ui.node('create-error').hidden, false);
  assert.match(ui.node('create-error').textContent, /vol-uncertain88/);
  assert.doesNotMatch(ui.node('create-error').textContent, /Retrying this form/);
  failUncertain = false;

  // Node with bds: false automatically falls back to Local node disk with honest note.
  ui.openCreate('node-local');
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(ui.node('disk-mode-bds').disabled, true);
  assert.equal(ui.node('disk-mode-bds').checked, false);
  assert.equal(ui.node('disk-mode-local').checked, true);
  assert.equal(ui.node('disk-bds-options').hidden, true);
  assert.match(ui.node('workspace-disk-note').textContent, /BDS/);
  ui.node('vm-name').value = 'box-local';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(submitted.auto_bds_volume, undefined);
  assert.equal(submitted.volume_id, undefined);
});

test('R2 P1-01: polling refresh never silently replaces a selected existing volume with another idle volume', async () => {
  let seq = 0;
  const ui = load({crypto: {randomUUID: () => 'req-r2-vol-' + (++seq)}});
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  const node = {
    id: 'node-bds', name: 'mac-bds', online: true, revoked: false, owner_kind: 'project',
    bds: true, bds_supported: true, bds_eligible: true,
    status: {phase: 'ready'}, access_verified_at: new Date().toISOString(), access_lease_epoch: 1,
    capabilities: [{runtime: 'mac-vz', arch: 'arm64', available: true, network_isolation: true, bds: true}],
    creation: {runtime: 'mac-vz', arch: 'arm64', environment_id: 'ubuntu-arm64'},
  };
  let stateData = {project: 'proj-a', nodes: [node], sandboxes: [], operations: [], storage: []};
  ui.app.data = stateData;
  const posts = [];
  ui.setAPI(async (path, body) => {
    if (path === '/api/egress/nodes') return [];
    if (path === '/api/volumes') {
      return [
        {id: 'vol-alice1', name: 'first-vol', project: 'proj-a', owner: 'alice', size_bytes: 8 * 1024 ** 3, state: 'available', unsealed: false, attachable: true},
        {id: 'vol-alice2', name: 'second-vol', project: 'proj-a', owner: 'alice', size_bytes: 16 * 1024 ** 3, state: 'available', unsealed: false, attachable: true},
      ];
    }
    if (path === '/api/state') return stateData;
    if (path === '/api/sandboxes') { posts.push(body); return {id: 'op-1', sandbox_id: 'sbx-1'}; }
    return {};
  });

  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  ui.node('vm-name').value = 'box-existing';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  ui.node('bds-sub-auto').checked = false;
  ui.node('bds-sub-existing').checked = true;
  ui.node('bds-sub-existing').events.get('change')();
  assert.equal(ui.node('create-volume-id').value, 'vol-alice1');

  // Next refresh adds a running sandbox occupying vol-alice1: must pause submit and NEVER switch to vol-alice2!
  stateData = {
    project: 'proj-a',
    nodes: [node],
    sandboxes: [{id: 'sbx-busy', name: 'busy-box', node_id: 'node-bds', observed: 'running', volume_id: 'vol-alice1'}],
    operations: [],
    storage: [],
  };
  await ui.refresh();
  assert.equal(ui.node('create-volume-id').value, '');
  assert.equal(ui.node('create-volume-note').hidden, false);
  assert.equal(ui.createDiskChoice(), null);
  assert.equal(ui.node('create-submit').disabled, true);
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(posts.length, 0);

  // Explicit user re-selection of vol-alice2 resumes submit with vol-alice2.
  ui.node('create-volume-id').value = 'vol-alice2';
  ui.node('create-volume-id').events.get('change')();
  assert.equal(ui.node('create-submit').disabled, false);
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(posts.length, 1);
  assert.equal(posts[0].volume_id, 'vol-alice2');
});

test('R2 P2-01: latched bdsLost pause ignores sub-option clicks and never switches to local disk', async () => {
  let seq = 0;
  const ui = load({crypto: {randomUUID: () => 'req-r2-latch-' + (++seq)}});
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  const makeNode = bds => ({
    id: 'node-bds', name: 'mac-bds', online: true, revoked: false, owner_kind: 'project',
    bds, bds_supported: bds, bds_eligible: bds,
    status: {phase: 'ready'}, access_verified_at: new Date().toISOString(), access_lease_epoch: 1,
    capabilities: [{runtime: 'mac-vz', arch: 'arm64', available: true, network_isolation: true, bds}],
    creation: {runtime: 'mac-vz', arch: 'arm64', environment_id: 'ubuntu-arm64'},
  });
  let stateData = {project: 'proj-a', nodes: [makeNode(true)], sandboxes: [], operations: [], storage: []};
  ui.app.data = stateData;
  const posts = [];
  ui.setAPI(async (path, body) => {
    if (path === '/api/egress/nodes') return [];
    if (path === '/api/volumes') return [];
    if (path === '/api/state') return stateData;
    if (path === '/api/sandboxes') { posts.push(body); return {id: 'op-1', sandbox_id: 'sbx-1'}; }
    return {};
  });

  ui.openCreate('node-bds');
  await new Promise(resolve => setImmediate(resolve));
  ui.node('vm-name').value = 'box-latch';
  ui.node('exit-offline').checked = true;
  ui.node('exit-offline').events.get('change')();
  ui.node('create-disk-16').events.get('click')();

  stateData = {project: 'proj-a', nodes: [makeNode(false)], sandboxes: [], operations: [], storage: []};
  await ui.refresh();
  assert.equal(ui.node('bds-sub-auto').disabled, true);
  assert.equal(ui.node('bds-sub-existing').disabled, true);

  // Clicking/changing existing-volume sub-option while paused MUST NOT clear pause or switch to local disk!
  ui.node('bds-sub-auto').checked = false;
  ui.node('bds-sub-existing').checked = true;
  ui.node('bds-sub-existing').events.get('change')();
  assert.equal(ui.node('disk-mode-local').checked, false);
  assert.equal(ui.node('disk-mode-bds').checked, true);
  assert.equal(ui.node('bds-sub-auto').checked, true);
  assert.equal(ui.node('bds-sub-existing').checked, false);
  assert.equal(ui.node('create-disk-gib').value, '16');
  assert.equal(ui.createDiskChoice(), null);
  assert.equal(ui.node('create-submit').disabled, true);
  await ui.node('create-form').events.get('submit')({preventDefault() {}});
  assert.equal(posts.length, 0);
});

test('R2 P2-02: invalid lease timestamps fail closed and disappearing target blocks fence recovery POST', async () => {
  const ui = load();
  ui.app.authorized = ui.app.connected = true;
  ui.app.authMode = 'sso';
  ui.app.user = {subject: 'alice', role: 'owner', project: 'proj-a'};
  ui.app.view = 'volumes';
  const serverNow = '2026-06-01T12:00:00Z';
  for (const badLease of [null, undefined, '', 'bad-date', '0001-01-01T00:00:00Z']) {
    assert.equal(ui.volumeRecoverEligible({
      id: 'vol-bad1', state: 'attached', unsealed: true, writer_epoch: 2,
      lease_expires_at: badLease, server_time: serverNow,
    }), false);
  }
  assert.equal(ui.volumeRecoverEligible({
    id: 'vol-ep0', state: 'attached', unsealed: true, writer_epoch: 0,
    lease_expires_at: '2026-06-01T11:00:00Z', server_time: serverNow,
  }), false);

  const expiredVol = {
    id: 'vol-exp1', name: 'stuck-vol', project: 'proj-a', size_bytes: 8 * 1024 ** 3,
    state: 'attached', unsealed: true, writer_epoch: 4,
    lease_expires_at: '2026-06-01T11:00:00Z', server_time: serverNow, recover_eligible: true,
  };
  ui.volumesState.items = [expiredVol];
  ui.volumesState.loaded = true;
  const posts = [];
  ui.setAPI(async (path, body) => { posts.push([path, body]); return {}; });

  ui.openVolumeRecover(expiredVol);
  assert.equal(ui.node('volume-recover-dialog').open, true);
  ui.node('vol-recover-confirm').checked = true;
  ui.node('vol-recover-confirm').events.get('change')();

  // Target disappears from latest volumesState.items before confirm submit -> MUST block with zero POST!
  ui.volumesState.items = [];
  await ui.node('volume-recover-form').events.get('submit')({preventDefault() {}});
  assert.equal(posts.length, 0);
  assert.equal(ui.node('volume-recover-error').hidden, false);

  // R3 polish: calling openVolumeRecover directly with a stale/missing target must NOT open the dialog!
  ui.node('volume-recover-dialog').close();
  ui.node('volumes-error').hidden = true;
  ui.openVolumeRecover(expiredVol);
  assert.equal(ui.node('volume-recover-dialog').open, false);
  assert.equal(ui.node('volumes-error').hidden, false);

  // If live target is present but no longer eligible (healthy active lease), openVolumeRecover also blocks opening.
  ui.volumesState.items = [{...expiredVol, recover_eligible: false}];
  ui.node('volumes-error').hidden = true;
  ui.openVolumeRecover(expiredVol);
  assert.equal(ui.node('volume-recover-dialog').open, false);
  assert.equal(ui.node('volumes-error').hidden, false);
});

test('console scripts never assign dynamic data via innerHTML', () => {
  for (const file of ['app.js', 'work.js']) {
    const src = fs.readFileSync(__dirname + '/' + file, 'utf8');
    assert.doesNotMatch(src, /\.innerHTML\b/, file + ' must not use innerHTML');
  }
});

test('creator egress warns on create and follows the bound daemon in overview', () => {
  for (const lang of ['zh', 'en']) {
    const ui = sharedUI('owner', {window: {hbxPrefs: {lang}, addEventListener() {}, matchMedia: () => ({matches: false})}});
    ui.app.data.creator_egress = {online_count: 0, online_ids: []};
    ui.box.network_policy = {egress_mode: 'creator', egress_node_id: 'mine'};
    const choice = ui.node('exit-creator'), warning = ui.node('exit-creator-warning');
    choice.checked = true;
    choice.events.get('change')();
    assert.equal(warning.hidden, false);
    assert.match(String(warning.textContent), lang === 'zh' ? /hbx node connect 只注册计算节点/ : /hbx node connect only registers a compute node/);
    choice.checked = false;
    choice.events.get('change')();
    assert.equal(warning.hidden, true);
    const detail = () => { ui.renderDetail(); return treeText(ui.node('detail-info')); };
    ui.app.data.creator_egress = {online_count: 1, online_ids: ['other']};
    assert.match(detail(), lang === 'zh' ? /我的 hbx daemon · 离线.*请在本机启动/ : /My hbx daemon · Offline.*Start hbx daemon/);
    ui.app.data.creator_egress.online_ids = ['mine'];
    assert.doesNotMatch(detail(), /daemon · (Offline|离线)/);
    ui.box.owner = 'bob';
    ui.app.data.creator_egress.online_ids = [];
    assert.doesNotMatch(detail(), /daemon · (Offline|离线)/);
  }
});
