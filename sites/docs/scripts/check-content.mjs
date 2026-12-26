// Checks the documentation sources: front matter, navigation, translations,
// internal links, the five canonical pages and the content rules.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { loadDocs, LANGS, DOCS_ROOT, renderMarkdown } from './build.mjs';
import { problems } from './rules.mjs';

const REPO_ROOT = join(DOCS_ROOT, '..', '..');
const docs = await loadDocs();
const urls = new Set();
for (const lang of LANGS) for (const page of docs[lang].pages) { urls.add(page.url); urls.add(page.mdUrl); }
const STATIC = new Set(['/llms.txt', '/llms-full.txt', '/en/', '/zh/', '/']);

const CANONICAL = ['what-is-hybridbox', 'compare/e2b', 'guides/mac-linux-sandbox-pool', 'security/creator-egress', 'security/threat-model'];
const failures = [];
let count = 0;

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
  const what = get('what-is-hybridbox'), e2b = get('compare/e2b'), egress = get('security/creator-egress'), threat = get('security/threat-model');
  if (lang === 'en') assert.ok(what.includes('Hybridbox is an independent MIT-licensed open-source project on GitHub, not an internal or proprietary component.'), 'identity statement');
  for (const text of ['v0.1.0', 'v0.2.0', 'M3', 'M4']) if (!what.includes(text)) failures.push(`${lang}/what-is-hybridbox: missing ${text}`);
  if (!e2b.includes('Measured performance: not yet published')) failures.push(`${lang}/compare/e2b: missing the performance disclaimer`);
  if (!e2b.includes('scripts/benchmarks/m2_benchmark.py')) failures.push(`${lang}/compare/e2b: missing the benchmark script link`);
  for (const text of ['200ms', '650ms', '<1s', 'internal/egress/daemon.go:58-59']) if (!egress.includes(text)) failures.push(`${lang}/security/creator-egress: missing ${text}`);
  for (const text of ['S0', 'S1', 'S2', 'M3']) if (!threat.includes(text)) failures.push(`${lang}/security/threat-model: missing ${text}`);
  if (lang === 'en' && !threat.includes('Whoever controls a node can read the memory and files of sandboxes on it')) failures.push('en/security/threat-model: missing the node-owner statement');
  if (!get('api/index').includes('/v1/snapshots')) failures.push(`${lang}/api: missing the snapshot routes`);
}

// The README of this folder and the repository-level files follow the same rules.
for (const file of ['sites/docs/README.md', 'README.md', 'CHANGELOG.md', 'llms.txt']) {
  if (!existsSync(join(REPO_ROOT, file))) { failures.push(`${file}: missing`); continue; }
  failures.push(...problems(await readFile(join(REPO_ROOT, file), 'utf8'), file));
}

if (failures.length) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log(`Validated ${count} pages in ${LANGS.length} languages: front matter, navigation, translations, links and content rules.`);
