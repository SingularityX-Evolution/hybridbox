'use strict';
// Both languages are complete, every shown text comes from the dictionary, and
// switching the language changes texts in place.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const read = name => fs.readFileSync(__dirname + '/' + name, 'utf8');
const {hbxWords: words, hbxServerSentences: sentences} = require('./i18n.js');
const scripts = {'app.js': read('app.js'), 'work.js': read('work.js'), 'prefs.js': read('prefs.js')};
const html = read('index.html');
const han = /\p{Script=Han}/u;
const withoutComments = source => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '').replace(/([;,{})])\s*\/\/ .*$/gm, '$1');
const forms = value => typeof value === 'string' ? [value] : [value.one, value.other];
const places = text => [...new Set([...text.matchAll(/\{(\w+)\}/g)].map(match => match[1]))].sort();

test('every key has a Chinese and an English text with the same values', () => {
  const otherLanguage = ['shell.switchLanguage', 'palette.language', 'shell.languageMark'];
  const deliberatelyEmpty = ['team.members.owner'];
  for (const [key, pair] of Object.entries(words)) {
    assert.match(key, /^[a-z][A-Za-z]*(\.[A-Za-z0-9_]+)+$/, key);
    assert.equal(pair.length, 2, key);
    const [zh, en] = pair;
    assert.equal(typeof zh, 'string', key + ': Chinese has no plural forms');
    if (typeof en !== 'string') { assert.deepEqual(Object.keys(en), ['one', 'other'], key); }
    for (const form of forms(en)) {
      assert.deepEqual(places(form), places(zh), key + ': values differ');
      if (deliberatelyEmpty.includes(key)) continue;
      assert.ok(zh.trim() && form.trim(), key + ' is empty');
      if (otherLanguage.includes(key)) continue;
      assert.doesNotMatch(form, han, key + ': Chinese in the English text');
      assert.doesNotMatch(form, /[，。：；！？（）「」]/, key + ': Chinese punctuation in the English text');
      if (/[A-Za-z]{4}/.test(form.replace(/\{\w+\}/g, '')) && !['terminal.exited'].includes(key)) assert.match(zh, han, key + ': no Chinese in the Chinese text');
    }
  }
  for (const [sentence, key] of Object.entries(sentences)) assert.ok(Object.hasOwn(words, key), sentence + ' leads to the missing key ' + key);
});

// Keys put together from a part that is only known while the console runs.
const outcomes = ['running', 'succeeded', 'failed', 'cancelled', 'unknown'];
const composed = {
  'market.summary.': ['layerfs', 'nervafs', 'juicefs', 'ossfs', 'sshfs'],
  'storage.field.': ['store_dsn', 'meta_url', 'access_key', 'secret_key', 'access_key_id', 'secret_access_key', 'private_key', 'known_hosts', 'strict_host_key_checking', 'store_name', 'store_dsn_secret_ref', 'branch', 'endpoint', 'bucket', 'access_key_secret_ref', 'secret_key_secret_ref', 'volume_name', 'meta_url_secret_ref', 'storage_type', 'host', 'port', 'user', 'remote_path', 'private_key_secret_ref', 'known_hosts_secret_ref', 'host_key_fingerprint', 'access_key_id_secret_ref', 'secret_access_key_secret_ref', 'region', 'prefix', 'use_path_style'],
  'state.': ['running', 'stopped', 'creating', 'provisioning', 'starting', 'stopping', 'absent', 'deleted', 'deleting', 'unknown', 'pending', 'failed', 'ready', 'notready', 'degraded'],
  'action.': ['create', 'start', 'stop', 'resize', 'delete', 'suspend', 'resume', 'forceStop', 'deleteCompute', 'snapshotCreate'],
  'operation.': ['pending', 'queued', 'dispatched', ...outcomes],
  'list.': ['start', 'stop'],
  'work.need.': ['failed', 'unsure', 'unknown', 'restarted', 'notready', 'opfailed', 'revoked', 'computerRevoked', 'offline'],
  'work.group.': ['need', 'busy', 'running', 'stopped'],
  'work.last.': ['create', 'start', 'stop', 'resize', 'forceStop', 'delete', 'deleteCompute', 'snapshotCreate'],
  'work.step.': ['submitted', 'taken', 'started', 'ready', 'stopped', 'resized'], 'work.stepNow.': ['taken', 'started', 'ready', 'stopped', 'resized'],
  'work.stepState.': ['done', 'now', 'failed', 'check'],
  'work.event.': ['create', 'start', 'stop', 'resize'].flatMap(action => outcomes.map(outcome => action + '.' + outcome)),
  'palette.': ['terminal', 'start', 'stop', 'files', 'ports', 'resize', 'share', 'retry', 'open', 'openNamed', 'create', 'addComputer', 'storage', 'storageNew', 'volumesNew', 'quotas', 'invite', 'newTeam', 'refresh', 'collapseList', 'expandList', 'collapseSidecar', 'expandSidecar', 'enableScreenReader', 'disableScreenReader', 'logout', 'go.sandboxes', 'go.nodes', 'go.volumes', 'go.operations', 'go.members', 'keys', 'language', 'theme'],
  'palette.group.': ['open', 'do', 'go', 'computers', 'workspaces'],
  'keys.': ['move', 'open', 'back', 'filter', 'terminal', 'leave', 'create', 'sandboxes', 'computers', 'volumes', 'activity', 'team', 'undo', 'palette', 'help'],
  'volumes.state.': ['available', 'hibernated', 'attached'],
};
function usedKeys() {
  const used = new Set([...html.matchAll(/data-i18n(?:-label|-title|-placeholder)?="([^"]+)"/g)].map(match => match[1]));
  for (const source of Object.values(scripts)) {
    for (const match of source.matchAll(/'([a-z][A-Za-z]*(?:\.[A-Za-z0-9_]+)+)'/g)) if (Object.hasOwn(words, match[1]) || new RegExp("(?:\\bt|problem)\\('" + match[1].replaceAll('.', '\\.') + "'").test(source)) used.add(match[1]);
  }
  for (const key of Object.values(sentences)) used.add(key);
  for (const [prefix, parts] of Object.entries(composed)) for (const part of parts) used.add(prefix + part);
  return used;
}
test('every key that is used exists, and no key is left over', () => {
  const used = usedKeys(), fromServers = /^(error\.status|error\.code|error\.network|error\.read$|error\.withDetail|error\.http|reason|time)(\.|$)/;
  assert.deepEqual([...used].filter(key => !Object.hasOwn(words, key)), [], 'keys without a text');
  assert.deepEqual(Object.keys(words).filter(key => !used.has(key) && !fromServers.test(key)), [], 'texts that nothing shows');
});

test('keys that are put together at run time exist for every part', () => {
  for (const [prefix, parts] of Object.entries(composed)) for (const part of parts) assert.ok(Object.hasOwn(words, prefix + part), prefix + part);
  for (const [name, source] of Object.entries(scripts)) for (const [, prefix] of source.matchAll(/\bt\('([a-z][A-Za-z.]*\.)' \+/g)) assert.ok(Object.hasOwn(composed, prefix), name + ': list the parts of ' + prefix);
});

test('no text is written into the scripts or the page beside the dictionary', () => {
  for (const [name, source] of Object.entries(scripts)) {
    withoutComments(source).split('\n').forEach((line, index) => assert.doesNotMatch(line, han, name + ' line ' + (index + 1)));
    assert.doesNotMatch(source, /new Error\((['`])(?!\1)/, name + ': use problem(key)');
    for (const [, literal] of source.matchAll(/\bel\('[^']*', '[^']*', '([^']*[A-Za-z]{2}[^']*)'\)/g)) assert.ok(['JuiceFS', 'vCPU'].includes(literal), name + ': ' + literal);
    // A plain template would keep the language in which it was made.
    for (const [, tag, body] of source.matchAll(/(\w*)`((?:[^`\\]|\\.)*)`/g)) if (/\$\{\s*(?:t|time|clock|ago|duration)\(/.test(body)) assert.equal(tag, 'live', name + ': ' + body.slice(0, 80));
  }
  const attributes = {'aria-label': 'data-i18n-label', title: 'data-i18n-title', placeholder: 'data-i18n-placeholder'};
  // Filled by the scripts before anybody can use them.
  const setByScript = ['sandbox-search'], examples = ['my-sandbox', 'AI Infra', 'ai-infra'];
  for (const [tag] of html.matchAll(/<[a-z][^>]*>/g)) {
    for (const [name, source] of Object.entries(attributes)) {
      const text = new RegExp('\\s' + name + '="([^"]*)"').exec(tag)?.[1], key = new RegExp(source + '="([^"]*)"').exec(tag)?.[1];
      if (key) assert.equal(text, words[key][0], tag);
      else if (text && !examples.includes(text) && !setByScript.includes(/\sid="([^"]*)"/.exec(tag)?.[1])) assert.doesNotMatch(text, /\p{L}{2}/u, tag);
    }
  }
  for (const [, tag, text] of html.matchAll(/(<[a-z][^>]*>)([^<]*)/g)) {
    const key = /data-i18n="([^"]*)"/.exec(tag)?.[1];
    if (key) assert.equal(text, words[key][0], tag); else assert.doesNotMatch(text, han, tag);
  }
});

function page(language = 'zh') {
  const listeners = new Map();
  const element = (dataset = {}, text = '') => ({
    dataset, textContent: text, title: '', placeholder: '', attributes: new Map(),
    getAttribute(name) { return this.attributes.get(name) ?? null; },
    setAttribute(name, value) { this.attributes.set(name, value); },
    removeAttribute(name) { this.attributes.delete(name); if (name === 'data-i18n') delete this.dataset.i18n; },
  });
  const nodes = [];
  const root = Object.assign(element(), {querySelectorAll: () => nodes});
  const window = {hbxPrefs: {lang: language}};
  const context = vm.createContext({window, Intl, Date, document: {documentElement: root, readyState: 'complete', addEventListener: (name, run) => listeners.set(name, run)}});
  vm.runInContext(read('i18n.js') + '\nglobalThis.i18n = {t, live, joined, bindText, attr, time, clock, ago, duration, problem, errorText, codeText, briefReason, rawReason};', context);
  const add = (...values) => { const node = element(...values); nodes.push(node); return node; };
  return {...context.i18n, add, to(value) { window.hbxPrefs.lang = value; listeners.get('hbx:lang')(); }};
}

test('a language switch changes bound texts and attributes in place and nothing else', () => {
  const ui = page();
  const title = ui.add({i18n: 'nav.sandboxes'}, '实例'), count = ui.add(), mixed = ui.add(), replaced = ui.add({i18n: 'shell.connecting'}, '正在连接');
  const field = ui.add(), plain = ui.add({i18n: 'nav.team'}, '团队');
  ui.bindText(count, ui.t('list.count', {n: 1}));
  ui.bindText(mixed, ui.live`${ui.t('state.running')} · ${'web'} · ${ui.t('role.owner')}`);
  replaced.textContent = 'something else';
  field.value = 'typed'; ui.attr(field, 'placeholder', ui.t('files.filter')); ui.attr(field, 'aria-label', ui.t('files.filterLabel'));
  ui.bindText(plain, 'my-team');
  ui.to('en');
  assert.equal(title.textContent, 'Sandboxes'); assert.equal(count.textContent, '1 sandbox'); assert.equal(mixed.textContent, 'Running · web · Owner');
  assert.equal(field.value, 'typed'); assert.equal(field.placeholder, 'Filter'); assert.equal(field.getAttribute('aria-label'), 'Filter files in this folder');
  assert.equal(replaced.textContent, 'something else'); assert.equal(plain.textContent, 'my-team');
  ui.bindText(count, ui.t('list.count', {n: 3})); assert.equal(count.textContent, '3 sandboxes');
  ui.to('zh');
  assert.equal(count.textContent, '3 个实例'); assert.equal(title.textContent, '实例'); assert.equal(field.placeholder, '筛选');
});

test('a message serializes by key and values, so a language switch does not look like new data', () => {
  const ui = page(), message = ui.live`${ui.t('list.count', {n: 2})} · ${ui.t('role.viewer')}`;
  const before = JSON.stringify(message); ui.to('en'); assert.equal(JSON.stringify(message), before);
  assert.equal(ui.t('nav.sandboxes', {}, 'zh'), '实例'); assert.equal(ui.t('nav.sandboxes', {}, 'en'), 'Sandboxes');
});

test('durations, dates and missing values read well in both languages', () => {
  const ui = page(), en = value => { ui.to('en'); const text = String(value); ui.to('zh'); return text; };
  for (const [milliseconds, zh, english] of [[0, '0 秒', '0 s'], [59000, '59 秒', '59 s'], [60000, '1 分钟', '1 min'], [7500000, '2 小时 5 分钟', '2 h 5 min'], [7200000, '2 小时', '2 h'], [86400000, '1 天', '1 day'], [183600000, '2 天 3 小时', '2 days 3 h'], [864000000, '10 天', '10 days']]) {
    assert.equal(String(ui.duration(milliseconds)), zh); assert.equal(en(ui.duration(milliseconds)), english);
  }
  assert.equal(String(ui.ago(new Date().toISOString())), '刚刚');
  assert.equal(en(ui.ago(new Date(Date.now() - 180000).toISOString())), '3 min ago');
  const old = ui.time('2020-02-03T04:05:00');
  assert.equal(String(old), '2020年2月3日 04:05'); assert.equal(en(old), 'Feb 3, 2020, 04:05');
  for (const value of ['', null, undefined, 'nonsense']) { assert.equal(ui.time(value), '—'); assert.equal(ui.ago(value), '—'); }
});

test('server answers become our own sentences, by sentence, then code, then status', () => {
  const ui = page('en'), said = values => String(ui.errorText(Object.assign(new Error(values.message || ''), values)));
  assert.equal(said({status: 409, code: 'slug_conflict', message: 'slug already in use'}), words['error.code.slug_conflict'][1]);
  assert.equal(said({status: 404, code: 'not_found', message: '路径不存在'}), words['error.said.folderGone'][1]);
  assert.equal(said({status: 403, code: 'Forbidden', message: 'project owner required'}), words['error.said.ownerOnly'][1]);
  assert.equal(said({status: 409, code: 'brand_new', message: 'a new rule'}), words['error.status.409'][1] + ' The server said: a new rule');
  assert.equal(said({status: 503, message: 'request failed', withoutDetail: true}), words['error.status.503'][1]);
  assert.equal(said({status: 500, reading: true, withoutDetail: true, message: 'x'}), words['error.read'][1]);
  assert.equal(said({status: 503, code: 'backend_unavailable', reading: true, message: 'x'}), words['error.read'][1]);
  assert.equal(said({status: 503, code: 'backend_unavailable', message: 'x'}), words['error.code.backend_unavailable'][1]);
  assert.equal(said({status: 418, code: '__proto__', withoutDetail: true, message: 'x'}), 'The request failed (418).');
  assert.equal(String(ui.errorText(undefined)), words['error.unknown'][1]);
  const own = ui.problem('size.tooBig'); assert.equal(own.name, 'Error'); assert.equal(own.message, words['size.tooBig'][1]);
  ui.to('zh'); assert.equal(String(ui.errorText(own)), words['size.tooBig'][0]);
});

test('reasons that computers report are explained, and unknown ones are quoted', () => {
  const ui = page('en');
  assert.equal(String(ui.codeText('DiskFull')), words['reason.DiskFull'][1]);
  assert.equal(String(ui.codeText('UncleanShutdown: DiskFull')), words['reason.UncleanShutdown'][1].replace('{detail}', words['reason.DiskFull'][1]));
  assert.equal(String(ui.codeText('target node free disk is below its reserve')), words['reason.said.lowDisk'][1]);
  for (const word of ['SomethingNew', 'constructor']) {
    assert.equal(String(ui.codeText(word)), 'Reported: ' + word);
    assert.equal(String(ui.briefReason(word)), words['reason.brief'][1]); assert.equal(ui.rawReason(word), word);
  }
  assert.equal(ui.codeText(''), ''); assert.equal(ui.briefReason(''), ''); assert.equal(ui.rawReason('DiskFull'), '');
});

// Each name that must not be shortened away is mentioned where it matters.
test('the safety notes stay in both languages', () => {
  for (const text of words['pair.help.linux']) { assert.match(text, /\/dev\/kvm/); assert.match(text, /hbx node panic-stop <sandbox-id>/); }
  for (const text of words['terminal.lost']) assert.match(text, /结果未知.*不会自动重发|unknown.*nothing is sent again/);
});

test('storage diagnostics and conflict hints keep the stable code in both languages', () => {
  const ui = page();
  const diagnostics = ['storage_plugin_not_installed', 'fuse_unavailable', 'storage_network_unapproved',
    'storage_network_unreachable', 'invalid_storage_driver', 'invalid_storage_profile', 'invalid_mount_target',
    'storage_install_failed', 'storage_mount_failed', 'storage_mount_unavailable', 'storage_unmount_failed', 'OptionalDatasetUnavailable'];
  for (const code of [...diagnostics, 'profile_in_use', 'immutable_secret', 'immutable_profile', 'invalid_secret_ref']) {
    const node = ui.add();
    const value = diagnostics.includes(code) ? ui.codeText(code + ': private detail') :
      ui.errorText({status: code === 'invalid_secret_ref' ? 400 : 409, code, message: 'private detail'});
    ui.bindText(node, value);
    assert.match(node.textContent, han);
    assert.ok(node.textContent.includes(code));
    ui.to('en');
    assert.doesNotMatch(node.textContent, han);
    assert.ok(node.textContent.includes(code));
    assert.doesNotMatch(node.textContent, /private detail/);
    ui.to('zh');
  }
});
