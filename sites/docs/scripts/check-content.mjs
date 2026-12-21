import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import assert from 'node:assert/strict';

const root = new URL('../content/docs/', import.meta.url);
async function collect(dir, prefix = '') {
  const result = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) result.push(...await collect(new URL(`${entry.name}/`, dir), `${prefix}${entry.name}/`));
    else if (entry.name.endsWith('.mdx')) result.push({ path: prefix + entry.name, text: await readFile(new URL(entry.name, dir), 'utf8') });
  }
  return result;
}
const pages = await collect(root);
const urlFor = path => ('/docs/' + path.replace(/(^|\/)index\.mdx$/, '').replace(/\.mdx$/, '')).replace(/\/$/, '');
const urls = new Set(pages.map(page => urlFor(page.path)));
for (const page of pages) {
  assert.match(page.text, /^---\ntitle: .+\ndescription: .+\n---/, `${page.path}: missing metadata`);
  for (const match of page.text.matchAll(/\]\((\/docs[^)\s]*)\)/g)) {
    const target = match[1].split('#')[0].replace(/\/$/, '');
    assert.ok(urls.has(target), `${page.path}: broken internal link ${target}`);
  }
}
async function checkMeta(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  const names = new Set(entries.map(entry => entry.name.replace(/\.mdx$/, '')));
  if (names.has('meta.json')) {
    const meta = JSON.parse(await readFile(join(dir, 'meta.json'), 'utf8'));
    for (const item of meta.pages || []) assert.ok(names.has(item), `${dir}: missing navigation item ${item}`);
  }
  for (const entry of entries) if (entry.isDirectory()) await checkMeta(join(dir, entry.name));
}
await checkMeta(new URL('../content/docs/', import.meta.url).pathname);
console.log(`Validated ${pages.length} MDX pages, internal links and sidebar entries.`);
