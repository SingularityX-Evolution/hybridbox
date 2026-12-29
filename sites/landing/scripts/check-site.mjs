// Validates a folder built by site.mjs: what crawlers and agents read without
// JavaScript, the machine-readable files, links, and the content rules.
import { readFile, readdir, stat } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, relative } from 'node:path';
import { ORIGIN, LANGS, loadDocs } from '../../docs/scripts/build.mjs';
import { problems } from '../../docs/scripts/rules.mjs';
import { DIST, TEXT, VERSION, RELEASE_DATE } from './site-config.mjs';

const CRAWLERS = ['Googlebot', 'OAI-SearchBot', 'GPTBot', 'Claude-SearchBot', 'ClaudeBot', 'PerplexityBot'];
const CANONICAL = ['what-is-hybridbox', 'compare/e2b', 'guides/mac-linux-sandbox-pool', 'security/creator-egress', 'security/threat-model'];
const H1 = { en: 'Share one computer. Use a whole cluster.', zh: '共享一台电脑，用上整个集群。' };
// Facts that the first view must state in plain HTML, before any script runs.
const FACTS = {
  en: ['Linux and Apple Silicon Mac machines', 'hosted Beta console', 'roadmap (M3)', 'Firecracker v1.17.0', 'Lima 2.2.1', 'MIT License', 'hbx', 'creator egress', '2 seconds after each ACK', '12 seconds without renewal', 'Legacy heartbeat demo', '200 ms', '650 ms'],
  zh: ['Linux 与 Apple Silicon Mac 机器', '托管 Beta 控制台', '路线图中（M3）', 'Firecracker v1.17.0', 'Lima 2.2.1', 'MIT', 'hbx', '创建者出口', 'ACK 后等 2 秒', '12 秒内未更新', '兼容版心跳演示', '200 毫秒', '650 毫秒'],
};

const sha = (data) => createHash('sha256').update(data).digest('hex');

async function walk(dir) {
  const files = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...await walk(path));
    else files.push(path);
  }
  return files;
}

// Does a site path exist the way a static host serves it?
function served(out, path) {
  const clean = decodeURIComponent(path.split('#')[0].split('?')[0]);
  if (clean === '/') return existsSync(join(out, 'index.html'));
  if (clean.endsWith('/')) return existsSync(join(out, clean, 'index.html'));
  return existsSync(join(out, clean)) && !clean.endsWith('/index.html');
}

const attrOf = (html, pattern) => (html.match(pattern) || [])[1];

export async function checkSite(out) {
  const failures = [];
  const fail = (message) => failures.push(message);
  const read = (path) => readFile(join(out, path), 'utf8');

  for (const file of ['index.html', 'en/index.html', 'zh/index.html', '404.html', 'robots.txt', 'sitemap.xml', 'llms.txt', 'llms-full.txt',
    '_redirects', '_headers', 'og-image.png', 'docs-assets/docs.css', 'install.sh', 'install.ps1', 'en/docs/index.html', 'zh/docs/index.html']) {
    if (!existsSync(join(out, file))) fail(`missing ${file}`);
  }
  if (failures.length) return failures;

  // Gateway files are published unchanged; the installers byte for byte.
  for (const name of await readdir(DIST)) {
    if (name.startsWith('.') || name === 'index.html') continue;
    const [a, b] = await Promise.all([readFile(join(DIST, name)), readFile(join(out, name))]);
    if (sha(a) !== sha(b)) fail(`${name} differs from sites/landing/dist/${name}`);
  }
  const [distShStat, outShStat] = await Promise.all([stat(join(DIST, 'install.sh')), stat(join(out, 'install.sh'))]);
  if (!outShStat.size) fail('install.sh is empty');
  const distMode = distShStat.mode & 0o777;
  const outMode = outShStat.mode & 0o777;
  if (process.platform !== 'win32' && ((outMode & 0o111) === 0 || outMode !== distMode)) {
    fail(`install.sh mode is ${outMode.toString(8)}, expected executable mode ${distMode.toString(8)}`);
  }

  const docs = await loadDocs();
  const docPages = LANGS.flatMap((lang) => docs[lang].pages);

  // robots.txt
  const robots = await read('robots.txt');
  if (/<html/i.test(robots)) fail('robots.txt is HTML');
  for (const bot of CRAWLERS) if (!new RegExp(`User-agent: ${bot}\\nAllow: /`).test(robots)) fail(`robots.txt does not allow ${bot}`);
  if (!robots.includes(`Sitemap: ${ORIGIN}/sitemap.xml`)) fail('robots.txt does not point to the sitemap');
  if (/Disallow: \/\s*$/m.test(robots)) fail('robots.txt disallows the site');

  // sitemap.xml
  const map = await read('sitemap.xml');
  if (!map.startsWith('<?xml')) fail('sitemap.xml is not XML');
  const locs = [...map.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  const expected = ['/en/', '/zh/', ...docPages.map((p) => p.url)];
  for (const path of expected) if (!locs.includes(ORIGIN + path)) fail(`sitemap.xml lacks ${path}`);
  for (const loc of locs) {
    if (!loc.startsWith(ORIGIN + '/')) fail(`sitemap.xml has a non-canonical URL ${loc}`);
    else if (!served(out, loc.slice(ORIGIN.length))) fail(`sitemap.xml lists a missing page ${loc}`);
  }
  for (const href of [...map.matchAll(/href="([^"]+)"/g)].map((m) => m[1])) if (!href.startsWith(ORIGIN + '/')) fail(`sitemap.xml alternate is not absolute: ${href}`);

  // 404
  const lost = await read('404.html');
  const home = await read('index.html');
  if (lost === home || !lost.includes('Page not found') || !lost.includes('noindex')) fail('404.html is not a real not-found page');

  // llms.txt and llms-full.txt
  const index = await read('llms.txt');
  if (!index.startsWith('# Hybridbox\n') || /<html|<!doctype/i.test(index)) fail('llms.txt is not plain Markdown text');
  for (const rel of CANONICAL) {
    const page = docs.en.pages.find((p) => p.rel === rel);
    if (!index.includes(`${ORIGIN}${page.url}`)) fail(`llms.txt lacks ${page.url}`);
  }
  for (const url of index.match(/https:\/\/hybridbox\.singularity-x\.ai[^\s)]*/g) || []) {
    if (!served(out, url.slice(ORIGIN.length) || '/')) fail(`llms.txt links to a missing file ${url}`);
  }
  const full = await read('llms-full.txt');
  if (/<html|<!doctype/i.test(full)) fail('llms-full.txt is HTML');
  for (const text of ['Shipped', 'Roadmap', 'M3', 'M4', 'v0.1.0', `v${VERSION}`, '2026-12-27', 'superseded', 'Firecracker v1.17.0', 'Lima 2.2.1', 'docs/benchmarks/v0.2-hardware/README.md', 'not an internal or proprietary component']) {
    if (!full.includes(text)) fail(`llms-full.txt lacks "${text}"`);
  }
  if (/\bin preparation\b|\btoward\s+`?v0\.2\.0`?|\bplanned\s+for\s+`?v0\.2\.0`?|\bon\s+`?main`?\s+for\s+`?v0\.2\.0`?/i.test(full)) {
    fail('llms-full.txt still describes v0.2.0 as in preparation');
  }

  // _redirects must never loop on the landing page
  const redirects = await read('_redirects');
  if (!/^\/docs\/\* \/en\/docs\/:splat 301$/m.test(redirects) || !/^\/docs \/en\/docs\/ 301$/m.test(redirects)) fail('_redirects lacks the /docs rules');
  if (/^\/(\*)?\s/m.test(redirects) || /^\/(en|zh)\//m.test(redirects)) fail('_redirects redirects the landing pages');

  // landing pages, read as plain HTML
  for (const [file, lang] of [['en/index.html', 'en'], ['zh/index.html', 'zh'], ['index.html', 'en']]) {
    const html = await read(file);
    const t = TEXT[lang];
    const self = `${ORIGIN}/${lang}/`;
    const where = file;
    if (attrOf(html, /<title>([^<]*)<\/title>/) !== t.title) fail(`${where}: title`);
    if (attrOf(html, /<meta name="description" content="([^"]*)">/) !== t.description) fail(`${where}: description`);
    if (attrOf(html, /<link rel="canonical" href="([^"]*)">/) !== self) fail(`${where}: canonical`);
    for (const [hreflang, url] of [['en', '/en/'], ['zh', '/zh/'], ['x-default', '/en/']]) {
      if (!html.includes(`<link rel="alternate" hreflang="${hreflang}" href="${ORIGIN}${url}">`)) fail(`${where}: hreflang ${hreflang}`);
    }
    for (const property of ['og:url', 'og:title', 'og:description', 'og:image']) if (!html.includes(`property="${property}"`)) fail(`${where}: ${property}`);
    if (attrOf(html, /<meta property="og:url" content="([^"]*)">/) !== self) fail(`${where}: og:url`);
    const ld = attrOf(html, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
    try {
      const graph = JSON.parse(ld)['@graph'];
      const types = graph.map((node) => node['@type']);
      for (const type of ['Organization', 'SoftwareSourceCode', 'SoftwareApplication']) if (!types.includes(type)) fail(`${where}: JSON-LD lacks ${type}`);
      const app = graph.find((node) => node['@type'] === 'SoftwareApplication');
      if (!app || app.softwareVersion !== VERSION) fail(`${where}: JSON-LD softwareVersion is "${app?.softwareVersion}", expected "${VERSION}"`);
      const release = lang === 'zh' ? `v${VERSION}（${RELEASE_DATE}）` : `v${VERSION} (${RELEASE_DATE})`;
      if (app?.datePublished !== RELEASE_DATE || !app?.releaseNotes?.startsWith(release)) fail(`${where}: missing localized release metadata`);
    } catch { fail(`${where}: JSON-LD does not parse`); }
    const h1 = attrOf(html, /<h1[^>]*>([\s\S]*?)<\/h1>/);
    if (h1 !== H1[lang]) fail(`${where}: h1 is "${h1}"`);
    const text = html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
    for (const fact of FACTS[lang]) if (!text.includes(fact)) fail(`${where}: the page does not say "${fact}" without JavaScript`);
    if (!html.includes('curl -fsSL https://<span>hybridbox.singularity-x.ai/install.sh | sh</span>')) fail(`${where}: install command`);
    if (html.includes('tree/main/docs') || html.includes('sites/docs/content')) fail(`${where}: links documentation on GitHub instead of this site`);
    if (!html.includes(`href="/${lang}/docs/"`)) fail(`${where}: no link to /${lang}/docs/`);
    if (lang === 'zh' && /href="\/en\/docs\//.test(html)) fail(`${where}: Chinese page links to English docs`);
    if (!html.includes('<a href="/en/" hreflang="en"') || !html.includes('<a href="/zh/" hreflang="zh-CN"')) fail(`${where}: language links`);
    if (/\s(?:src|href|data-src)="(?!\/|#|https?:|data:|mailto:)[^"]+"/.test(html)) fail(`${where}: relative asset URL breaks under /${lang}/`);
    if (!html.includes(`data-page="${lang}"`)) fail(`${where}: data-page`);
    if (file === 'index.html' && !html.includes('data-root')) fail('index.html: data-root');
    if (!html.includes("connect-src 'none'")) fail(`${where}: content security policy`);
  }
  const zhHtml = await read('zh/index.html');
  if (!zhHtml.includes('<html lang="zh-CN"')) fail('zh/index.html: html lang');

  // every HTML page: canonical, hreflang and internal links that resolve
  const files = await walk(out);
  for (const path of files.filter((f) => f.endsWith('.html'))) {
    const rel = '/' + relative(out, path).replaceAll('\\', '/');
    const html = await readFile(path, 'utf8');
    for (const href of [...html.matchAll(/\shref="(\/[^"]*)"/g)].map((m) => m[1])) {
      if (!served(out, href)) fail(`${rel}: broken link ${href}`);
    }
    for (const src of [...html.matchAll(/\s(?:src|data-src)="(\/[^"]*)"/g)].map((m) => m[1])) {
      if (!served(out, src)) fail(`${rel}: missing file ${src}`);
    }
    if (rel.includes('/docs/')) {
      const url = rel.replace(/index\.html$/, '');
      if (attrOf(html, /<link rel="canonical" href="([^"]*)">/) !== ORIGIN + url) fail(`${rel}: canonical`);
      if (!/hreflang="en"/.test(html) || !/hreflang="zh"/.test(html) || !/hreflang="x-default"/.test(html)) fail(`${rel}: hreflang`);
      if ((html.match(/<script/g) || []).length !== (html.match(/<script type="application\/ld\+json">/g) || []).length) fail(`${rel}: executable script on a docs page`);
      if (!/<h1>/.test(html) || !/<meta property="og:image"/.test(html)) fail(`${rel}: h1 or og:image`);
      const ld = attrOf(html, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
      try {
        const graph = JSON.parse(ld)['@graph'] || [];
        const crumbNode = graph.find((node) => node['@type'] === 'BreadcrumbList');
        if (crumbNode && (!Array.isArray(crumbNode.itemListElement) || crumbNode.itemListElement.length < 2)) {
          fail(`${rel}: BreadcrumbList must have at least 2 items`);
        }
      } catch { fail(`${rel}: JSON-LD does not parse`); }
    }
  }
  // Markdown twins exist for every page
  for (const page of docPages) if (!existsSync(join(out, page.mdUrl))) fail(`missing ${page.mdUrl}`);

  // content rules on everything a reader or crawler can fetch
  for (const path of files) {
    if (!/\.(html|md|txt|xml|js|css|json|sh|ps1)$|_headers$|_redirects$/.test(path)) continue;
    failures.push(...problems(await readFile(path, 'utf8'), relative(out, path)));
  }
  return failures;
}
