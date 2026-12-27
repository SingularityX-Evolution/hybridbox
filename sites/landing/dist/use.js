// "Use one, from create to delete": a simulated life of one sandbox.
import { put, onLanguage } from './language.js';
import { reduced } from './scene.js';

const NODES = {
  studio: { id: 'node-3c9a51f07be2d4886a10c7de', runtime: 'linux-firecracker', mac: false },
  'mac-mini': { id: 'node-a4e81d6620bf95c37d08f1b2', runtime: 'mac-vz', mac: true },
};
export const hex = () => [...crypto.getRandomValues(new Uint8Array(12))].map((b) => b.toString(16).padStart(2, '0')).join('');
const stamp = () => new Date().toISOString().replace('Z', String(Math.floor(Math.random() * 1e6)).padStart(6, '0') + 'Z');

const RULE = '-'.repeat(70);
const FAIL = `F...
${'='.repeat(70)}
FAIL: test_total (test_cart.CartTest.test_total)
${RULE}
Traceback (most recent call last):
  File "/workspace/shop/test_cart.py", line 9, in test_total
    self.assertEqual(total([2, 3]), 5)
AssertionError: 6 != 5

${RULE}
Ran 4 tests in 0.002s

FAILED (failures=1)`;
const PASS = `....
${RULE}
Ran 4 tests in 0.002s

OK`;

// columns the way Go's tabwriter prints them for hbx
export function table(rows) {
  const width = rows[0].map((_, i) => Math.max(...rows.map((row) => String(row[i]).length)) + 2);
  return rows.map((row) => row.map((cell, i) => (i === row.length - 1 ? String(cell) : String(cell).padEnd(width[i]))).join('')).join('\n');
}
// on narrow screens a command may break between its words, never inside --an-option
export function keepWords(el) {
  for (const node of [...el.childNodes]) if (node.nodeType === 3) node.replaceWith(...node.data.split(/(\s+)/).filter(Boolean).map((part) => { if (/^\s/.test(part)) return part; const word = document.createElement('span'); word.className = 'word'; word.textContent = part; return word; }));
}
export function print(target, command, output = '', failed = false) {
  const code = document.createElement('code');
  const line = (kind, text) => { const span = document.createElement('span'); span.className = 'line ' + kind; span.textContent = text; if (kind === 'cmd') keepWords(span); code.append(span); };
  line('cmd', '$ ' + command);
  if (output) { code.append('\n'); line(failed ? 'err' : 'out', output); }
  target.replaceChildren(code);
  target.scrollTop = 0;
}

export function startUse(root, picture) {
  const act = (name) => root.querySelector('[data-act="' + name + '"]');
  const result = root.querySelector('[data-result]'), screen = root.querySelector('[data-console]');
  const status = Object.fromEntries([...root.querySelectorAll('[data-status]')].map((el) => [el.dataset.status, el]));
  const more = root.querySelector('[data-more-output]');
  let folded = null; // { command, full, open } when the output is an operation
  const operationOutput = (command, full) => { folded = { command, full, open: false }; showOutput(); };
  function showOutput() {
    const { command, full, open } = folded, keep = /^[{}]|"(id|sandbox_id|action|vcpu|memory_mib|state)"/;
    print(screen, command, open ? full : full.split('\n').filter((line) => keep.test(line)).join('\n').replace('\n}', '\n  …\n}'));
    put(more, open ? 'lessOutput' : 'moreOutput');
    more.hidden = false;
  }
  more.addEventListener('click', () => { folded.open = !folded.open; showOutput(); });
  const strong = root.querySelector('[data-do]'), others = root.querySelector('[data-more]'), size = root.querySelector('#use-size');
  const settings = act('settings'), buttons = [strong.firstElementChild, ...others.children].filter((button) => button !== settings);
  const showSize = (open) => { size.hidden = !open; settings.setAttribute('aria-expanded', String(open)); };
  // the part that has just changed is marked and explained
  const mark = (part = null) => { for (const label of root.querySelectorAll('[data-part]')) label.classList.toggle('changed', label.dataset.part === part); picture.explain.show(part, 'auto'); };
  let box = null; // the sandbox, or null
  let state = 'none';
  let pending = null;

  const form = () => ({ node: act('node').value, cpu: Number(act('cpu').value), memory: Number(act('memory').value), disk: Number(act('disk').value) });
  const operation = (action, extra = {}) => JSON.stringify({
    org_id: 'demo', id: 'op-' + hex(), idempotency_key: 'request-' + hex(), actor: 'alice', project: 'demo', node_id: NODES[box.node].id, sandbox_id: box.id, action, ...extra,
    expected_revision: ++box.revision, state: 'succeeded', created_at: stamp(), updated_at: stamp(),
  }, null, 2);

  function nextStep() {
    if (state === 'none' || state === 'deleted') return 'create';
    if (state === 'stopped') return box.restarted ? 'delete' : 'start';
    if (!box.project) return 'copy-in';
    if (!box.failed && !box.fixed) return 'test';
    if (!box.fixed) return 'fix';
    if (!box.passed) return 'test';
    return !box.snapshot ? 'snapshot' : box.restarted ? 'delete' : 'stop';
  }
  // why a button cannot work now, or null
  function blocked(name) {
    if (name === 'create') return state === 'running' || state === 'stopped' ? 'wExists' : null;
    if (!box) return 'wCreate';
    if (state === 'deleted') return 'wCreate';
    if (name === 'delete') return null;
    if (name === 'start') return state === 'running' ? 'wRunning' : null;
    if (name === 'stop') return state === 'stopped' ? 'wStopped' : null;
    if (name === 'resize') return state === 'running' ? 'wStopFirst' : null;
    if (state !== 'running') return 'wStart';
    if ((name === 'test' || name === 'fix') && !box.project) return 'wProject';
    if (name === 'fix') return box.fixed ? 'wFixed' : box.failed ? null : 'wTest';
    if (name === 'copy-in' && box.project) return 'wCopied';
    return null;
  }
  // what else makes sense now, next to the suggestion
  function offered(name) {
    if (blocked(name) || !box) return false;
    if (state === 'stopped') return ['start', 'resize', 'delete'].includes(name);
    return name === 'stop' || name === 'delete' || (name === 'outside' && !box.outside);
  }
  function paint() {
    const suggestion = nextStep(), held = document.activeElement, focused = buttons.includes(held);
    for (const button of buttons) {
      const name = button.dataset.act, home = name === suggestion ? strong : others;
      if (button.parentNode !== home || home === others) home.append(button); // keeps the order of the list
      button.hidden = name !== suggestion && !offered(name);
      button.setAttribute('aria-disabled', String(button.hidden));
    }
    others.append(settings);
    settings.hidden = state === 'running';
    if (settings.hidden) showSize(false);
    put(act('test'), box && box.failed ? 'bTestAgain' : 'bTest');
    if (focused) (held.hidden || held.dataset.act === suggestion ? act(suggestion) : held).focus({ preventScroll: true });
    const mac = box ? NODES[box.node].mac : NODES[act('node').value].mac;
    put(status.root, mac ? 'partSystem' : 'partRoot');
  }

  const steps = {
    create() {
      const f = form(), node = NODES[f.node];
      box = { ...f, id: 'sbx-' + hex(), revision: 0 };
      operationOutput(`hbx create research --egress offline --node ${f.node} \\\n    --runtime ${node.runtime} --environment env.json \\\n    --cpu ${f.cpu} --memory ${f.memory} --disk ${f.disk} --wait`, operation('create'));
      picture.set({ mac: node.mac, exists: true, running: true, kept: false, parcel: false, files: 0, changes: 0 });
      mark();
      return [1700, 'running', 'rCreated', f];
    },
    'copy-in'() {
      print(screen, 'hbx exec research --stdin -- \\\n    tar xf - -C /workspace < shop.tar');
      box.project = true;
      picture.set({ files: 1 });
      picture.touch('workspace');
      mark('workspace');
      return [900, 'running', 'rCopied'];
    },
    test() {
      const ok = box.fixed;
      print(screen, 'hbx exec research --cwd /workspace/shop -- \\\n    python3 -m unittest', ok ? PASS : FAIL, !ok);
      if (ok) box.passed = true; else box.failed = true;
      picture.touch('workspace', 'none');
      mark('workspace');
      return [900, 'running', ok ? 'rPassed' : 'rFailed'];
    },
    fix() {
      print(screen, 'hbx exec research --stdin --cwd /workspace/shop -- \\\n    git apply < fix.patch');
      box.fixed = true;
      picture.touch('workspace', 'chunk');
      mark('workspace');
      return [900, 'running', 'rFixed'];
    },
    outside() {
      print(screen, 'hbx exec research -- touch /var/tmp/notes.txt');
      box.outside = true;
      picture.set({ changes: 1 });
      picture.touch('writable');
      mark(NODES[box.node].mac ? 'root' : 'writable');
      return [900, 'running', NODES[box.node].mac ? 'rOutsideMac' : 'rOutside'];
    },
    snapshot() {
      const name = box.fixed ? 'tests-pass' : 'work-so-far';
      box.snapshot = 'snap-' + hex();
      print(screen, 'hbx snapshot create research --name ' + name + ' --wait', table([['FIELD', 'VALUE'], ['SNAPSHOT ID', box.snapshot], ['OPERATION ID', 'op-' + hex()], ['OPERATION STATE', 'succeeded'], ['SNAPSHOT STATE', 'ready'], ['NAME', name]]));
      picture.set({ parcel: false }); picture.now.parcel = 0; picture.set({ parcel: true });
      mark('workspace');
      return [2900, 'running', 'rSnapshot'];
    },
    stop() {
      operationOutput('hbx stop research --wait', operation('stop'));
      picture.set({ running: false });
      mark('secrets');
      return [1900, 'stopped', 'rStopped'];
    },
    start() {
      operationOutput('hbx start research --wait', operation('start'));
      box.restarted = true;
      picture.set({ running: true });
      mark('secrets');
      return [1100, 'running', 'rStarted'];
    },
    resize() {
      const f = form();
      if (f.cpu === box.cpu && f.memory === box.memory) { showSize(true); return [0, state, 'wSameSize']; }
      mark();
      operationOutput(`hbx resize research --cpu ${f.cpu} --memory ${f.memory} --wait`, operation('resize', { resize: { vcpu: f.cpu, memory_mib: f.memory } }));
      Object.assign(box, { cpu: f.cpu, memory: f.memory });
      return [500, 'stopped', 'rResized', f];
    },
    delete() {
      operationOutput('hbx delete research --wait', operation('delete-compute'));
      picture.set({ exists: false, kept: true, running: false, parcel: false });
      mark('workspace');
      return [1500, 'deleted', 'rDeleted'];
    },
  };

  const finish = () => { if (!pending) return; clearTimeout(pending.timer); const { done } = pending; pending = null; done(); };
  function run(name) {
    finish(); // a second press completes the step before it
    const reason = blocked(name);
    if (reason) { put(result, reason); return; }
    more.hidden = true;
    const [time, after, sentence, values] = steps[name]();
    root.dataset.state = 'working';
    const done = () => { state = after; put(result, sentence, values); paint(); root.dataset.state = state; };
    if (!time) { done(); return; }
    put(result, 'rWorking');
    pending = { done, timer: setTimeout(finish, reduced ? 60 : time) };
  }
  for (const button of buttons) button.addEventListener('click', () => run(button.dataset.act));
  settings.addEventListener('click', () => showSize(size.hidden));
  for (const name of ['node', 'cpu', 'memory', 'disk']) act(name).addEventListener('change', () => {
    if (state !== 'none' && state !== 'deleted') return;
    picture.set({ mac: NODES[act('node').value].mac });
    showForm();
    paint();
    put(result, 'rForm', form());
  });
  function showForm() {
    const f = form();
    print(screen, `hbx create research --egress offline --node ${f.node} \\\n    --runtime ${NODES[f.node].runtime} --environment env.json \\\n    --cpu ${f.cpu} --memory ${f.memory} --disk ${f.disk} --wait`);
  }
  showForm();
  onLanguage(paint);
  paint();
  return () => { if (state === 'none' && !pending) run('create'); };
}
