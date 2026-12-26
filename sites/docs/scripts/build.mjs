// Static generator for the bilingual documentation at /en/docs/ and /zh/docs/.
//
// It reads content/{en,zh}/**.mdx (Markdown with front matter; no JSX), orders
// pages with meta.json, and writes plain HTML pages that need no JavaScript,
// plus a Markdown twin of every page (<page path>.md) for agents. Nothing here
// downloads anything or depends on packages outside Node.js.
import { lstat, readdir, readFile, mkdir, writeFile, copyFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { join, dirname, isAbsolute, parse, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ORIGIN = 'https://hybridbox.singularity-x.ai';
export const REPO = 'https://github.com/SingularityX-Evolution/hybridbox';
export const CONSOLE = 'https://app.hybridbox.singularity-x.ai/console/';
export const LANGS = ['en', 'zh'];
export const OG_IMAGE = ORIGIN + '/og-image.png';
const here = dirname(fileURLToPath(import.meta.url));
export const DOCS_ROOT = join(here, '..');
export const CONTENT = join(DOCS_ROOT, 'content');
export const POLICY = "default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'";

const WORDS = {
  en: {
    htmlLang: 'en', locale: 'en_US', docs: 'Docs', home: 'Home', skip: 'Skip to the content', menu: 'Documentation',
    onPage: 'On this page', markdown: 'Markdown version', edit: 'Edit on GitHub', other: '中文', otherLang: 'zh',
    console: 'Console', github: 'GitHub', license: 'MIT License', siteName: 'Hybridbox documentation',
    tagline: 'Self-hosted microVM sandboxes for AI coding agents',
  },
  zh: {
    htmlLang: 'zh-CN', locale: 'zh_CN', docs: '文档', home: '首页', skip: '跳到正文', menu: '文档目录',
    onPage: '本页内容', markdown: 'Markdown 版本', edit: '在 GitHub 上编辑', other: 'English', otherLang: 'en',
    console: '控制台', github: 'GitHub', license: 'MIT 许可', siteName: 'Hybridbox 文档',
    tagline: '自托管的 AI 编程 Agent 微虚机沙箱',
  },
};
export const words = (lang) => WORDS[lang];

// ---------- content ----------

function frontMatter(raw, file) {
  const match = raw.replace(/\r\n/g, '\n').match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (!match) throw new Error(`${file}: missing front matter`);
  const data = {};
  for (const line of match[1].split('\n')) {
    const field = line.match(/^(\w+):\s*(.*)$/);
    if (field) data[field[1]] = field[2].trim();
  }
  if (!data.title || !data.description) throw new Error(`${file}: front matter needs title and description`);
  return { data, body: match[2].trim() + '\n' };
}

export function urlFor(lang, rel) {
  const path = rel === 'index' ? '' : rel.replace(/(^|\/)index$/, '') + '/';
  return `/${lang}/docs/${path}`;
}
export function mdUrlFor(lang, rel) {
  return rel === 'index' ? `/${lang}/docs/index.md` : `/${lang}/docs/${rel.replace(/\/index$/, '')}.md`;
}

const SAFE_SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export function assertSafeSlug(slug, where = 'slug') {
  if (typeof slug !== 'string' || !SAFE_SLUG.test(slug)) {
    throw new Error(`${where}: invalid slug "${slug}"`);
  }
  return slug;
}

async function assertRegularFile(filePath) {
  const st = await lstat(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`refusing to read symlink or non-regular file: ${filePath}`);
  }
}

async function assertRealDirectory(dirPath) {
  const st = await lstat(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`refusing to traverse symlink or non-directory: ${dirPath}`);
  }
}

async function readTree(lang, dir = join(CONTENT, lang), prefix = '') {
  await assertRealDirectory(dir);
  const metaPath = join(dir, 'meta.json');
  await assertRegularFile(metaPath);
  const meta = JSON.parse(await readFile(metaPath, 'utf8'));
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new Error(`refusing symlink in docs content: ${join(dir, entry.name)}`);
    }
  }
  const names = new Set(entries.map((e) => e.isDirectory() ? e.name : e.name.replace(/\.mdx$/, '')));
  const items = [];
  const pages = [];
  const seen = new Set();
  for (const name of meta.pages || []) {
    assertSafeSlug(name, metaPath);
    if (seen.has(name)) throw new Error(`${metaPath}: duplicate navigation item ${name}`);
    seen.add(name);
    if (!names.has(name)) throw new Error(`${metaPath}: missing navigation item ${name}`);
    const childMeta = join(dir, name, 'meta.json');
    if (existsSync(childMeta)) {
      const child = await readTree(lang, join(dir, name), `${prefix}${name}/`);
      items.push({ section: child.title, items: child.items });
      pages.push(...child.pages);
    } else {
      const rel = prefix + name;
      const file = join(dir, name + '.mdx');
      await assertRegularFile(file);
      const raw = await readFile(file, 'utf8');
      const { data, body } = frontMatter(raw, file);
      const page = {
        lang, rel, title: data.title, description: data.description, body,
        url: urlFor(lang, rel), mdUrl: mdUrlFor(lang, rel),
        source: `sites/docs/content/${lang}/${rel}.mdx`,
      };
      items.push({ page });
      pages.push(page);
    }
  }
  // every .mdx file must be reachable from the navigation
  for (const entry of entries) {
    if (entry.isFile() && entry.name.endsWith('.mdx') && !(meta.pages || []).includes(entry.name.replace(/\.mdx$/, ''))) {
      throw new Error(`${dir}: ${entry.name} is not listed in meta.json`);
    }
  }
  return { title: meta.title, items, pages };
}

export async function loadDocs() {
  const result = {};
  for (const lang of LANGS) result[lang] = await readTree(lang);
  // pair translations by their relative path
  for (const lang of LANGS) {
    for (const page of result[lang].pages) {
      page.alternates = {};
      for (const other of LANGS) {
        const twin = result[other].pages.find((p) => p.rel === page.rel);
        if (twin) page.alternates[other] = twin.url;
      }
    }
  }
  return result;
}

// ---------- Markdown ----------

export const escapeHtml = (text) => String(text).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function slugify(text) {
  return text.toLowerCase().replace(/<[^>]+>/g, '').replace(/[`*_"'’“”()\[\]{}:;,.!?/\\|+=<>@#$%^&~]/g, '')
    .trim().replace(/\s+/g, '-').replace(/-+/g, '-') || 'section';
}

export function assertSafeHref(href) {
  const trimmed = String(href).trim();
  if (!trimmed || /[\u0000-\u001f\u007f]/.test(trimmed)) {
    throw new Error(`unsafe link href: ${href}`);
  }
  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//')) throw new Error(`protocol-relative link href not allowed: ${href}`);
    return trimmed;
  }
  if (trimmed.startsWith('#')) return trimmed;
  const match = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!match) throw new Error(`disallowed relative or schemeless link href: ${href}`);
  const scheme = match[1].toLowerCase();
  if (scheme !== 'https' && scheme !== 'http' && scheme !== 'mailto') {
    throw new Error(`disallowed link protocol "${scheme}": ${href}`);
  }
  if ((scheme === 'http' || scheme === 'https') && !/^https?:\/\/[^\s]+$/i.test(trimmed)) {
    throw new Error(`malformed HTTP(S) link href: ${href}`);
  }
  return trimmed;
}

export function inline(text) {
  const codes = [];
  let out = text.replace(/`([^`]+)`/g, (_, code) => { codes.push(`<code>${escapeHtml(code)}</code>`); return `\u0000${codes.length - 1}\u0000`; });
  out = escapeHtml(out);
  out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, label, href) => `<a href="${assertSafeHref(href)}">${label}</a>`);
  out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  out = out.replace(/(^|[\s(])\*([^*\s][^*]*?)\*(?=[\s).,;:]|$)/g, '$1<em>$2</em>');
  return out.replace(/\u0000(\d+)\u0000/g, (_, n) => codes[Number(n)]);
}

function cells(line) {
  return line.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map((cell) => cell.trim());
}

export function renderMarkdown(markdown) {
  const lines = markdown.replace(/\r\n/g, '\n').split('\n');
  const html = [];
  const toc = [];
  const ids = new Set();
  let i = 0;
  const isBlank = (line) => !line || !line.trim();
  const startsBlock = (line) => /^(#{2,4})\s|^```|^\s*([-*]|\d+\.)\s|^>\s?|^\|/.test(line);
  while (i < lines.length) {
    const line = lines[i];
    if (isBlank(line)) { i++; continue; }
    let match;
    if ((match = line.match(/^```(\w*)\s*$/))) {
      const code = [];
      i++;
      while (i < lines.length && !/^```\s*$/.test(lines[i])) code.push(lines[i++]);
      if (i >= lines.length) throw new Error('unclosed code block');
      i++;
      const lang = match[1] ? ` data-lang="${escapeHtml(match[1])}"` : '';
      html.push(`<pre${lang} tabindex="0"><code>${escapeHtml(code.join('\n'))}</code></pre>`);
      continue;
    }
    if ((match = line.match(/^(#{2,4})\s+(.+?)\s*$/))) {
      const level = match[1].length;
      const content = inline(match[2]);
      let id = slugify(match[2].replace(/`/g, ''));
      for (let n = 2; ids.has(id); n++) id = `${slugify(match[2])}-${n}`;
      ids.add(id);
      if (level === 2) toc.push({ id, html: content });
      const wrapped = content.includes('<a ') ? content : `<a class="anchor" href="#${id}">${content}</a>`;
      html.push(`<h${level} id="${id}">${wrapped}</h${level}>`);
      i++;
      continue;
    }
    if (line.startsWith('|') && i + 1 < lines.length && /^\|\s*:?-{3,}/.test(lines[i + 1])) {
      const head = cells(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].startsWith('|')) rows.push(cells(lines[i++]));
      html.push('<div class="table" tabindex="0"><table><thead><tr>' + head.map((c) => `<th scope="col">${inline(c)}</th>`).join('') + '</tr></thead><tbody>' +
        rows.map((row) => '<tr>' + head.map((_, n) => `<td>${inline(row[n] ?? '')}</td>`).join('') + '</tr>').join('') + '</tbody></table></div>');
      continue;
    }
    if (/^>\s?/.test(line)) {
      const quote = [];
      while (i < lines.length && /^>\s?/.test(lines[i])) quote.push(lines[i++].replace(/^>\s?/, ''));
      html.push(`<blockquote><p>${inline(quote.join(' '))}</p></blockquote>`);
      continue;
    }
    if ((match = line.match(/^\s*([-*]|\d+\.)\s+/))) {
      const ordered = /\d/.test(match[1]);
      const items = [];
      while (i < lines.length && !isBlank(lines[i])) {
        const item = lines[i].match(/^\s*([-*]|\d+\.)\s+(.*)$/);
        if (item) items.push(item[2]);
        else if (items.length && /^\s+\S/.test(lines[i])) items[items.length - 1] += ' ' + lines[i].trim();
        else break;
        i++;
      }
      const tag = ordered ? 'ol' : 'ul';
      html.push(`<${tag}>` + items.map((item) => `<li>${inline(item)}</li>`).join('') + `</${tag}>`);
      continue;
    }
    const paragraph = [];
    while (i < lines.length && !isBlank(lines[i]) && !(paragraph.length && startsBlock(lines[i]))) paragraph.push(lines[i++].trim());
    html.push(`<p>${inline(paragraph.join(' '))}</p>`);
  }
  return { html: html.join('\n'), toc };
}

// Internal links in the Markdown twins become absolute, so a copied file still works.
export const absoluteLinks = (markdown) => markdown.replace(/\]\(\/(?!\/)/g, `](${ORIGIN}/`);

export function markdownTwin(page) {
  return `# ${page.title}\n\n> ${page.description}\n\n${absoluteLinks(page.body).trim()}\n\n---\n\nCanonical: ${ORIGIN}${page.url}\nSource: ${REPO}/blob/main/${page.source}\nLicense: MIT\n`;
}

// ---------- HTML ----------

function navHtml(items, current) {
  return '<ul>' + items.map((item) => {
    if (item.page) {
      const here = item.page.url === current.url ? ' aria-current="page"' : '';
      return `<li><a href="${item.page.url}"${here}>${escapeHtml(item.page.title)}</a></li>`;
    }
    return `<li class="section"><span>${escapeHtml(item.section)}</span>${navHtml(item.items, current)}</li>`;
  }).join('') + '</ul>';
}

function breadcrumbs(page, tree) {
  const w = words(page.lang);
  const crumbs = [
    { name: w.home, url: `/${page.lang}/` },
    { name: w.docs, url: `/${page.lang}/docs/` },
  ];
  const parts = page.rel.split('/');
  if (parts.length > 1) {
    const section = tree.items.find((item) => item.section && item.items.some((child) => child.page && child.page.rel.startsWith(parts[0] + '/')));
    const landing = section && section.items.find((child) => child.page && child.page.rel === parts[0] + '/index');
    if (section) crumbs.push({ name: section.section, url: landing ? landing.page.url : null });
  }
  if (page.rel !== 'index' && !(crumbs.at(-1).url === page.url)) crumbs.push({ name: page.title, url: page.url });
  return crumbs;
}

export function pageTitle(page) {
  const w = words(page.lang);
  return page.rel === 'index' ? `${page.title} — ${w.tagline}` : `${page.title} · ${w.siteName}`;
}

function jsonLd(page, crumbs) {
  const graph = [
    {
      '@type': 'TechArticle', '@id': `${ORIGIN}${page.url}#article`, headline: page.title, description: page.description,
      url: `${ORIGIN}${page.url}`, inLanguage: page.lang === 'zh' ? 'zh-CN' : 'en', license: 'https://opensource.org/licenses/MIT',
      isPartOf: { '@id': `${ORIGIN}/#website` }, about: { '@id': `${ORIGIN}/#software` }, publisher: { '@id': `${ORIGIN}/#organization` },
      image: OG_IMAGE,
    },
  ];
  const listItems = crumbs.filter((c) => c.url).map((crumb, index) => ({
    '@type': 'ListItem', position: index + 1, name: crumb.name, item: ORIGIN + crumb.url,
  }));
  if (listItems.length >= 2) {
    graph.push({ '@type': 'BreadcrumbList', itemListElement: listItems });
  }
  return JSON.stringify({ '@context': 'https://schema.org', '@graph': graph }).replace(/</g, '\\u003c');
}

export function headLinks(page) {
  const links = [`<link rel="canonical" href="${ORIGIN}${page.url}">`];
  for (const lang of LANGS) if (page.alternates[lang]) links.push(`<link rel="alternate" hreflang="${lang}" href="${ORIGIN}${page.alternates[lang]}">`);
  if (page.alternates.en) links.push(`<link rel="alternate" hreflang="x-default" href="${ORIGIN}${page.alternates.en}">`);
  return links.join('\n');
}

export function renderPage(page, tree) {
  const w = words(page.lang);
  const { html, toc } = renderMarkdown(page.body);
  const crumbs = breadcrumbs(page, tree);
  const otherUrl = page.alternates[w.otherLang] || `/${w.otherLang}/docs/`;
  const title = pageTitle(page);
  const otherHreflang = w.otherLang === 'zh' ? 'zh-CN' : 'en';
  return `<!doctype html>
<html lang="${w.htmlLang}">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${POLICY}">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<meta name="description" content="${escapeHtml(page.description)}">
${headLinks(page)}
<link rel="alternate" type="text/markdown" href="${page.mdUrl}">
<meta property="og:type" content="article">
<meta property="og:site_name" content="Hybridbox">
<meta property="og:locale" content="${w.locale}">
<meta property="og:title" content="${escapeHtml(title)}">
<meta property="og:description" content="${escapeHtml(page.description)}">
<meta property="og:url" content="${ORIGIN}${page.url}">
<meta property="og:image" content="${OG_IMAGE}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<meta name="theme-color" content="#e9edf0">
<link rel="icon" href="/mark.svg" type="image/svg+xml">
<link rel="stylesheet" href="/docs-assets/docs.css">
<script type="application/ld+json">${jsonLd(page, crumbs)}</script>
</head>
<body>
<a class="skip" href="#content">${w.skip}</a>
<header class="bar">
  <a class="brand" href="/${page.lang}/"><img src="/mark.svg" alt="" width="24" height="24">Hybridbox</a>
  <nav aria-label="${w.siteName}">
    <a href="/${page.lang}/docs/">${w.docs}</a><a href="${REPO}">${w.github}</a><a href="${CONSOLE}" rel="noopener noreferrer">${w.console}</a><a class="lang" href="${otherUrl}" hreflang="${otherHreflang}" lang="${otherHreflang}">${w.other}</a>
  </nav>
</header>
<div class="layout">
<nav class="side" aria-label="${w.menu}">
${navHtml(tree.items, page)}
</nav>
<main id="content">
<article>
<p class="crumbs">${crumbs.map((c) => c.url && c.url !== page.url ? `<a href="${c.url}">${escapeHtml(c.name)}</a>` : `<span>${escapeHtml(c.name)}</span>`).join(' / ')}</p>
<h1>${inline(page.title)}</h1>
<p class="lead">${inline(page.description)}</p>
${html}
<p class="page-links"><a href="${page.mdUrl}" type="text/markdown">${w.markdown}</a> · <a href="${REPO}/blob/main/${page.source}">${w.edit}</a> · <a href="${REPO}/blob/main/LICENSE">${w.license}</a></p>
</article>
${toc.length > 1 ? `<aside class="toc" aria-label="${w.onPage}"><p>${w.onPage}</p><ul>${toc.map((t) => `<li><a href="#${t.id}">${t.html.replace(/<a [^>]*>|<\/a>/g, '')}</a></li>`).join('')}</ul></aside>` : ''}
</main>
</div>
<footer class="foot"><span>Hybridbox · MIT</span><a href="/${page.lang}/">${w.home}</a><a href="/${page.lang}/docs/">${w.docs}</a><a href="/llms.txt">llms.txt</a><a href="${REPO}">${w.github}</a></footer>
</body>
</html>
`;
}

// ---------- build ----------

export function resolveInsideRoot(root, ...segments) {
  const outRoot = resolve(root);
  const target = resolve(outRoot, ...segments);
  const rel = relative(outRoot, target);
  if (!rel || rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel)) {
    throw new Error(`output path escapes output root: ${target}`);
  }
  return target;
}

async function assertSafeOutputRoot(out) {
  if (typeof out !== 'string' || !out.trim()) throw new Error('output directory must be a non-empty path');
  const outRoot = resolve(out);
  if (outRoot === parse(outRoot).root) throw new Error(`refusing to write docs to filesystem root: ${outRoot}`);
  try {
    const st = await lstat(outRoot);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`output root is a symlink or not a directory: ${outRoot}`);
    }
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  return outRoot;
}

async function assertNoSymlinkPath(outRoot, target) {
  const rel = relative(outRoot, target);
  if (!rel || rel === '..' || rel.startsWith('..' + sep) || isAbsolute(rel)) {
    throw new Error(`output path escapes output root: ${target}`);
  }
  let cursor = outRoot;
  for (const part of rel.split(sep)) {
    cursor = join(cursor, part);
    try {
      const st = await lstat(cursor);
      if (st.isSymbolicLink()) throw new Error(`refusing to traverse or overwrite symlink: ${cursor}`);
    } catch (err) {
      if (err.code === 'ENOENT') break;
      throw err;
    }
  }
}

async function safeWrite(outRoot, target, content) {
  await assertNoSymlinkPath(outRoot, target);
  await mkdir(dirname(target), { recursive: true });
  await assertNoSymlinkPath(outRoot, target);
  try {
    const st = await lstat(target);
    if (st.isSymbolicLink() || st.isDirectory()) throw new Error(`refusing to overwrite symlink or directory: ${target}`);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  await writeFile(target, content);
}

export async function buildDocs(out) {
  const outRoot = await assertSafeOutputRoot(out);
  await mkdir(outRoot, { recursive: true });
  await assertRealDirectory(outRoot);
  const docs = await loadDocs();
  const written = [];
  for (const lang of LANGS) {
    const tree = docs[lang];
    for (const page of tree.pages) {
      const htmlPath = resolveInsideRoot(outRoot, page.url.slice(1), 'index.html');
      await safeWrite(outRoot, htmlPath, renderPage(page, tree));
      const mdPath = resolveInsideRoot(outRoot, page.mdUrl.slice(1));
      await safeWrite(outRoot, mdPath, markdownTwin(page));
      written.push(page);
    }
  }
  const cssSource = join(DOCS_ROOT, 'static', 'docs.css');
  await assertRegularFile(cssSource);
  const cssTarget = resolveInsideRoot(outRoot, 'docs-assets', 'docs.css');
  await assertNoSymlinkPath(outRoot, cssTarget);
  await mkdir(dirname(cssTarget), { recursive: true });
  await assertNoSymlinkPath(outRoot, cssTarget);
  await copyFile(cssSource, cssTarget);
  return docs;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  const args = process.argv.slice(2);
  const at = args.indexOf('--out');
  if (at >= 0 && (!args[at + 1] || args[at + 1].startsWith('-'))) {
    throw new Error('--out requires a directory path');
  }
  const out = at >= 0 ? args[at + 1] : join(DOCS_ROOT, 'out');
  const docs = await buildDocs(out);
  console.log(`Wrote ${LANGS.map((l) => docs[l].pages.length).reduce((a, b) => a + b)} pages to ${out}`);
}
