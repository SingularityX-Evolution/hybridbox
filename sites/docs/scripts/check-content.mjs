// Checks the documentation sources: front matter, navigation, translations,
// internal links, the five canonical pages and the content rules.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { loadDocs, LANGS, DOCS_ROOT, renderMarkdown } from './build.mjs';
import { problems } from './rules.mjs';
import { FACTS, VERSION } from '../../landing/scripts/site.mjs';

const REPO_ROOT = join(DOCS_ROOT, '..', '..');
const docs = await loadDocs();
const urls = new Set();
for (const lang of LANGS) for (const page of docs[lang].pages) { urls.add(page.url); urls.add(page.mdUrl); }
const STATIC = new Set(['/llms.txt', '/llms-full.txt', '/en/', '/zh/', '/']);

const CANONICAL = ['what-is-hybridbox', 'compare/e2b', 'guides/mac-linux-sandbox-pool', 'security/creator-egress', 'security/threat-model'];
const failures = [];
let count = 0;

// Keep the bilingual tables and discovery summaries tied to the hardware reports.
const archive = join(REPO_ROOT, 'docs/benchmarks/v0.2-hardware');
const linux = JSON.parse(await readFile(join(archive, 'm2-benchmark-report.json'), 'utf8'));
const mac = JSON.parse(await readFile(join(archive, 'mac-vz/m2-benchmark-report.json'), 'utf8'));
for (const report of [linux, mac]) {
  assert.equal(report.measurement_mode, 'hardware');
  assert.equal(report.is_hardware_measurement, true);
}
assert.equal(linux.startup_comparison.runtime, 'linux-firecracker');
assert.equal(mac.startup_comparison.runtime, 'mac-vz');
function pair(sample) {
  assert.equal(sample.count, 3);
  return `${sample.p50_ms.toFixed(2)} / ${sample.p95_ms.toFixed(2)}`;
}
const timingRows = ['cold_full_copy', 'cow_cold_start', 'warm_pool_claim'].map((key) =>
  `${pair(linux.startup_comparison[key])} | ${pair(mac.startup_comparison[key])}`);
const summaries = [FACTS, await readFile(join(REPO_ROOT, 'llms.txt'), 'utf8'),
  ...LANGS.map(lang => docs[lang].pages.find(p => p.rel === 'reference').body)];
for (const { startup_comparison: result } of [linux, mac]) {
  for (const text of [`${result.cow_vs_full_copy_p50_reduction_pct.toFixed(2)}%`, `${result.warm_pool_claim.p95_ms.toFixed(2)} ms`]) {
    for (const summary of summaries) assert.ok(summary.includes(text), `Missing hardware summary value ${text}`);
  }
}

for (const lang of LANGS) {
  for (const page of docs[lang].pages) {
    count++;
    const where = page.source;
    const raw = await readFile(join(REPO_ROOT, page.source), 'utf8');
    failures.push(...problems(raw, where));
    if (page.description.length > 320) failures.push(`${where}: description longer than 320 characters`);
    // every page has its translation, so hreflang pairs are complete
    for (const other of LANGS) if (!page.alternates[other]) failures.push(`${where}: missing ${other} translation`);
    for (const match of page.body.matchAll(/\]\((\/[^)\s]*)\)/g)) {
      const target = match[1].split('#')[0];
      if (!urls.has(target) && !STATIC.has(target)) failures.push(`${where}: broken internal link ${target}`);
      if (/^\/(en|zh)\/docs\//.test(target) && !target.startsWith(`/${lang}/`)) failures.push(`${where}: links to the other language: ${target}`);
      if (/^\/(en|zh)\/docs\/.*[^/]$/.test(target) && !target.endsWith('.md')) failures.push(`${where}: page links end with a slash: ${target}`);
    }
    // repository links must point at files that exist
    for (const match of page.body.matchAll(/github\.com\/SingularityX-Evolution\/hybridbox\/blob\/main\/([^)#\s]+)/g)) {
      if (!existsSync(join(REPO_ROOT, match[1]))) failures.push(`${where}: repository file does not exist: ${match[1]}`);
    }
    if (/\]\(\/docs\//.test(page.body)) failures.push(`${where}: unprefixed /docs/ link`);
    try { renderMarkdown(page.body); } catch (error) { failures.push(`${where}: ${error.message}`); }
  }
}

for (const lang of LANGS) {
  for (const rel of CANONICAL) {
    const page = docs[lang].pages.find((p) => p.rel === rel);
    if (!page) { failures.push(`${lang}: canonical page ${rel} is missing`); continue; }
    if (!/^\*\*.+\*\*/.test(page.body.trim())) failures.push(`${page.source}: should open with a bold answer-first sentence`);
  }
  const get = (rel) => docs[lang].pages.find((p) => p.rel === rel)?.body || '';
  const storage = get('guides/storage');
  for (const term of ['layerfs', 'juicefs', 'sshfs', 'ossfs', 'SecretRef', 'VALUE', '--storage-plugin-dir',
    'hbx storage create', 'hbx create', '--storage ', 'invalid_secret_ref', 'profile_in_use', 'immutable_secret']) {
    assert.ok(storage.includes(term), `${lang}/guides/storage: missing ${term}`);
  }
  const guide = `sites/docs/content/${lang}/guides/storage.mdx`;
  for (const word of ['layerfs', 'juicefs']) {
    assert.ok(problems(storage + '\n' + word, guide).length, 'Driver exception must exclude prose');
  }
  assert.ok(problems(storage, 'README.md').length, 'Driver exception must exclude other pages');
  const what = get('what-is-hybridbox'), e2b = get('compare/e2b'), egress = get('security/creator-egress'), threat = get('security/threat-model');
  if (lang === 'en') assert.ok(what.includes('Hybridbox is an independent MIT-licensed open-source project on GitHub, not an internal or proprietary component.'), 'identity statement');
  for (const text of ['v0.1.0', 'v0.2.0', 'v0.3.0', 'v0.3.1', 'v0.3.2', 'v0.3.3', 'v0.3.4', 'v0.3.5', 'v0.3.6', 'v0.3.7', 'v0.3.8', 'v0.3.9', 'v0.3.10', 'v0.3.11', `v${VERSION}`, 'M3', 'M4']) if (!what.includes(text)) failures.push(`${lang}/what-is-hybridbox: missing ${text}`);
  for (const rel of ['compare/e2b', 'guides/mac-linux-sandbox-pool']) {
    const body = get(rel);
    for (const text of ['2026-12-27', 'docs/benchmarks/v0.2-hardware/README.md', 'p50', 'p95', ...timingRows]) {
      if (!body.includes(text)) failures.push(`${lang}/${rel}: missing hardware evidence reference ${text}`);
    }
  }
  if (!e2b.includes('scripts/benchmarks/m2_benchmark.py')) failures.push(`${lang}/compare/e2b: missing the benchmark script link`);
  for (const text of [
    'WebSocket', '/v1/egress/session', 'ACK', '`CreatorKeepalive` | `2s`', '`CreatorSessionTimeout` | `12s`',
    'internal/protocol/egress.go:73-74', 'internal/protocol/egress.go#L73-L74',
    '`HeartbeatInterval` | `200ms`', '`NodeTimeout` | `650ms`', '<1s', 'internal/egress/daemon.go:87-88',
    'internal/egress/daemon.go#L87-L88', 'proxy_public_web: true',
  ]) if (!egress.includes(text)) failures.push(`${lang}/security/creator-egress: missing ${text}`);
  for (const text of ['S0', 'S1', 'S2', 'M3']) if (!threat.includes(text)) failures.push(`${lang}/security/threat-model: missing ${text}`);
  if (lang === 'en' && !threat.includes('Whoever controls a node can read the memory and files of sandboxes on it')) failures.push('en/security/threat-model: missing the node-owner statement');
  const packageLine = get('guides/cli').split('\n').find(line => line.includes('[packaging/README.md]'));
  if (!packageLine?.includes(`\`v${VERSION}\``)) {
    failures.push(`${lang}/guides/cli: expected package manifests for v${VERSION}`);
  }
  const lifecycle = get('api/lifecycle');
  const createExample = lifecycle.match(/```json\s+([\s\S]*?)```/);
  if (!createExample || JSON.parse(createExample[1]).network_policy?.egress_mode !== 'disabled') {
    failures.push(`${lang}/api/lifecycle: expected an explicit offline policy in the create example`);
  }
  if (!lifecycle.includes('400 egress_choice_required')) failures.push(`${lang}/api/lifecycle: missing egress error`);
  if (!get('api/index').includes('/v1/snapshots')) failures.push(`${lang}/api: missing the snapshot routes`);
}

// The README of this folder and the repository-level files follow the same rules.
for (const file of ['sites/docs/README.md', 'README.md', 'CHANGELOG.md', 'llms.txt', 'docs/benchmarks/v0.2-hardware/README.md']) {
  if (!existsSync(join(REPO_ROOT, file))) { failures.push(`${file}: missing`); continue; }
  const raw = await readFile(join(REPO_ROOT, file), 'utf8');
  failures.push(...problems(raw, file));
  if (file === 'CHANGELOG.md') {
    for (const word of ['layerfs', 'juicefs']) {
      assert.ok(problems(raw + '\n' + word, file).length, 'Driver list exception must exclude prose');
    }
    assert.ok(problems(raw, 'README.md').length, 'Driver list exception must exclude other pages');
  }
}

if (failures.length) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log(`Validated ${count} pages in ${LANGS.length} languages: front matter, navigation, translations, links and content rules.`);
