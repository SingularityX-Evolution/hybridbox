// Starts everything: language, copy buttons, pictures and the demos.
import { startLanguage, put } from './language.js';
import { openStudio, startStudio, addStage, reduced } from './scene.js';
import { SandboxPicture } from './sandbox.js';
import { startUse, keepWords } from './use.js';
import { ArchitecturePicture, startArchitecture } from './architecture.js';
import { NetworkPicture, startNetwork } from './network.js';
import { SnapshotsPicture, startSnapshots } from './snapshots.js';
import { PoolPicture, startPool } from './pool.js';
import { startShare, startQuota } from './teams.js';

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const INSTALL = {
  sh: 'curl -fsSL https://hybridbox.singularity-x.ai/install.sh | sh',
  ps: 'irm https://hybridbox.singularity-x.ai/install.ps1 | iex',
};

function startMenu() {
  const button = $('.menu'), nav = $('#page-nav');
  const open = (on) => { button.setAttribute('aria-expanded', String(on)); nav.classList.toggle('open', on); };
  button.addEventListener('click', () => open(!nav.classList.contains('open')));
  nav.addEventListener('click', (e) => { if (e.target.closest('a')) open(false); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && nav.classList.contains('open')) { open(false); button.focus(); } });
}

function startInstall() {
  const choose = (os) => {
    for (const code of $$('[data-install]')) {
      const [head, tail] = INSTALL[os].split('https://');
      const rest = document.createElement('span');
      rest.textContent = tail;
      code.replaceChildren(head + 'https://', rest);
    }
    for (const button of $$('[data-os]')) button.setAttribute('aria-pressed', String(button.dataset.os === os));
  };
  for (const button of $$('[data-os]')) button.addEventListener('click', () => choose(button.dataset.os));
  for (const button of $$('[data-copy]')) {
    let timer = 0;
    const label = $('span', button);
    button.addEventListener('click', async () => {
      const code = $('code', button.parentNode);
      let copied = false;
      try { await navigator.clipboard.writeText(code.textContent); copied = true; } catch {
        const range = document.createRange();
        range.selectNodeContents(code);
        getSelection().removeAllRanges();
        getSelection().addRange(range);
        copied = document.execCommand('copy');
      }
      put(label, copied ? 'copied' : 'copyByHand');
      if (copied) button.dataset.copied = 'true';
      clearTimeout(timer);
      timer = setTimeout(() => { delete button.dataset.copied; put(label, 'copy'); }, 1800);
    });
  }
}

// The first step plays by itself once, when its picture is on screen. Without motion it is done from the start.
function playOnce(figure, run) {
  if (reduced) { run(); return; }
  const watch = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) { watch.disconnect(); run(); } }, { threshold: 0.4 });
  watch.observe(figure);
}

async function start() {
  let moved = false;
  for (const event of ['wheel', 'touchmove', 'keydown', 'pointerdown']) addEventListener(event, () => { moved = true; }, { once: true, passive: true });
  startLanguage();
  startMenu();
  $$('pre .cmd, .first code').forEach(keepWords);
  startInstall();
  const root = document.documentElement;
  root.classList.add('live');
  if (matchMedia('(hover: none)').matches) put($('[data-t="archP"]'), 'archTouch');
  await openStudio();
  const hero = new SandboxPicture($('#hero-picture'), { appear: true }), use = new SandboxPicture($('#use-picture'), { exists: false, running: false, files: 0, changes: 0 });
  const architecture = new ArchitecturePicture($('#arch-picture')), network = new NetworkPicture($('#network-picture'));
  const snapshots = new SnapshotsPicture($('#snapshots-picture')), pool = new PoolPicture($('#pool-picture'));
  for (const picture of [hero, use, architecture, network, snapshots, pool]) addStage(picture.stage);
  playOnce($('#use-picture'), startUse($('#use'), use));
  startArchitecture($('#request'), architecture);
  startNetwork($('#network'), network);
  playOnce($('#snapshots-picture'), startSnapshots($('#snapshots'), snapshots));
  startPool($('#pool'), pool);
  startShare($('[data-demo="teams"]'));
  startQuota($('[data-demo="quota"]'));
  // the pictures change the height of the page: go back to the section in the address
  const goal = location.hash.length > 1 && document.getElementById(location.hash.slice(1));
  if (goal && !moved) goal.scrollIntoView();
  root.dataset.ready = 'true';
  await startStudio();
}
start();
