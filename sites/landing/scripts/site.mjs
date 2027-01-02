// Builds the single static folder published at https://hybridbox.singularity-x.ai/
// (for example on Cloudflare Pages):
//
//   /                 English landing page (canonical /en/)
//   /en/  /zh/        one static landing page per language, readable without JavaScript
//   /en/docs/ /zh/docs/  the documentation (see sites/docs/scripts/build.mjs), with .md twins
//   /404.html /robots.txt /sitemap.xml /llms.txt /llms-full.txt /_redirects /_headers
//   every file of dist/ unchanged, including install.sh and install.ps1
//
// Usage: node sites/landing/scripts/site.mjs [--out DIR] [--check]
// --check builds into a temporary folder and validates the result (or validates
// an existing --out directory without modifying or clearing it).
import { lstat, mkdir, readFile, readdir, rm, writeFile, copyFile, mkdtemp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, parse, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildDocs, markdownTwin, escapeHtml, ORIGIN, REPO, CONSOLE, LANGS, OG_IMAGE } from '../../docs/scripts/build.mjs';
import { zh } from '../dist/words.js';

import { LANDING, DIST, STATIC, DEFAULT_OUT, TEXT, VERSION, RELEASE_DATE } from './site-config.mjs';

export { LANDING, DIST, STATIC, DEFAULT_OUT, TEXT, VERSION, RELEASE_DATE };
export const SITE_MARKER = '.hybridbox-site-out';
const SITE_MARKER_BODY = 'hybridbox-site-output\n';

const VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source', 'track', 'wbr']);
const TAG = /<(\/?)([a-zA-Z][\w-]*)((?:[^<>"']|"[^"]*"|'[^']*')*)>/g;
const attr = (text) => escapeHtml(text);

// Put the Chinese of words.js into every element marked data-t, as language.js does in the browser.
export function translate(html, dict) {
  html = html.replace(TAG, (tag, close, name, attrs) => {
    const key = !close && attrs.match(/\sdata-ta="([^"]+)"/);
    if (key && dict[key[1]]) attrs = attrs.replace(/\saria-label="[^"]*"/, ` aria-label="${attr(dict[key[1]])}"`);
    return `<${close}${name}${attrs}>`;
  });
  let pos = 0;
  for (;;) {
    TAG.lastIndex = pos;
    let open;
    while ((open = TAG.exec(html)) && (open[1] || !/\sdata-t="[^"]*"/.test(open[3]))) { /* next opening tag with data-t */ }
    if (!open) break;
    const key = open[3].match(/\sdata-t="([^"]*)"/)[1];
    const start = open.index + open[0].length;
    if (!key || !dict[key] || VOID.has(open[2].toLowerCase())) { pos = start; continue; }
    const name = open[2].toLowerCase();
    let depth = 1, inner;
    TAG.lastIndex = start;
    while ((inner = TAG.exec(html))) {
      if (inner[2].toLowerCase() !== name || VOID.has(name)) continue;
      depth += inner[1] ? -1 : 1;
      if (!depth) break;
    }
    if (!inner) throw new Error(`unclosed <${name} data-t="${key}">`);
    html = html.slice(0, start) + dict[key] + html.slice(inner.index);
    pos = start + dict[key].length;
  }
  return html;
}

const releaseSummary = {
  en: `v${VERSION} (${RELEASE_DATE}) New and upgraded nodes advertise only debian-slim-{arch}. hbx node connect --upgrade keeps the node ID and removes old releases and inactive metadata after the new agent starts. v0.3.11 (2027-01-01) Debian Slim became the default for new nodes. CI requires the compressed base OS to be under 100 MiB (rootfs and kernel combined on Linux, disk image on Mac). Node setup downloads hbx, sbx-guest-helper and any required host helper separately, plus Lima on Mac. hbx node connect --upgrade verifies the release signature. In the current source, setup and upgrades publish only debian-slim-{arch}. Upgrades remove old releases after the Agent starts. Use hbx create --toolchains for read-only development tools. v0.3.10 Creator egress now reports offline daemons in the console and returns explicit proxy errors. Node packages support zstd images and optional read-only toolchains. v0.3.9 shows download progress, speed and estimated time remaining during installation, updates and node setup. Set HBX_PROGRESS=0 to hide the meter. v0.3.8 enables BDS online AutoSeal (128 MiB cache, 256 MiB WAL) on top of v0.3.7 default BDS cloud volumes across Linux Firecracker and Apple Silicon Mac VZ, hbx create --bds, and Web console Volumes (BDS) management. v0.3.6 adds a FUSE storage plugin marketplace. Use hbx storage plugins to inspect the catalog, create multiple instances with KEK-managed credentials or node-local references, and bind them with repeated --mount options. v0.3.5 fixes creator egress startup. The agent validates the Unix listener before SSH reverse forwarding and tracks each outbound stream until it closes. Unexpected accept failures log creator_forward_failed without connection details. Since v0.3.4, healthy WebSocket sessions stay open beyond the 30-second HTTP deadline and an unexpected mihomo exit still blocks egress. Since v0.3.3, agents recover from stalled HTTP/2 connections and configured Linux Firecracker nodes support BDS disks via hbx volume ls and hbx create --volume VOLUME_ID --egress offline.`,
  zh: `v${VERSION}（${RELEASE_DATE}）新接入和升级后的节点只提供 debian-slim-{arch} 环境。hbx node connect --upgrade 保留节点 ID，等新 Agent 启动后再清理旧版本和不再使用的元数据目录。 v0.3.11（2027-01-01）新节点开始默认使用 Debian Slim。CI 要求基础系统压缩后小于 100 MiB（Linux 计算 rootfs 和内核的合计大小，Mac 计算磁盘镜像大小）。节点接入时另行下载 hbx、sbx-guest-helper 和所需的宿主机助手，Mac 还需下载 Lima。hbx node connect --upgrade 会验证发布签名。当前源码在接入和升级时只发布 debian-slim-{arch}，升级会在 Agent 启动后清理旧版本。用 hbx create --toolchains 挂载只读开发工具。v0.3.10 控制台会提示创建者的 hbx daemon 已离线，代理请求失败时会返回明确的错误。节点安装包支持 zstd 压缩镜像和可选的只读工具链。v0.3.9 在安装、更新和接入节点时显示下载进度、速度和预计剩余时间。设置 HBX_PROGRESS=0 可隐藏进度。v0.3.8 为默认启用的 BDS 云盘新增在线 AutoSeal（128 MiB 缓存与 256 MiB WAL），覆盖 Linux Firecracker 与 Apple Silicon Mac VZ、hbx create --bds 以及 Web 控制台云盘 (BDS) 管理。v0.3.6 新增 FUSE 存储插件市场。使用 hbx storage plugins 查看目录，为同一插件创建多个实例，选择 KEK 托管凭据或节点本地引用，再重复使用 --mount 挂载。v0.3.5 修复了创建者出网启动失败的问题。节点代理在建立 SSH 反向转发前校验 Unix 监听器，并逐条跟踪出站流直至关闭。接入意外失败时记录 creator_forward_failed，不包含连接详情。自 v0.3.4 起，健康的 WebSocket 会话不再受 30 秒 HTTP 请求时限影响，mihomo 意外退出时仍会切断出网。自 v0.3.3 起，节点代理可在 HTTP/2 连接卡住后恢复。在已配置 BDS 的 Linux Firecracker 节点上，可用 hbx volume ls 查询卷 ID，再用 hbx create --volume VOLUME_ID --egress offline 挂接。`,
};

function jsonLd(lang) {
  const org = `${ORIGIN}/#organization`, software = `${ORIGIN}/#software`;
  return JSON.stringify({
    '@context': 'https://schema.org',
    '@graph': [
      { '@type': 'Organization', '@id': org, name: 'SingularityX-Evolution', url: 'https://github.com/SingularityX-Evolution' },
      { '@type': 'WebSite', '@id': `${ORIGIN}/#website`, url: `${ORIGIN}/`, name: 'Hybridbox', inLanguage: ['en', 'zh-CN'], publisher: { '@id': org } },
      {
        '@type': 'SoftwareSourceCode', '@id': `${ORIGIN}/#source`, name: 'Hybridbox', codeRepository: REPO,
        license: 'https://opensource.org/licenses/MIT', programmingLanguage: 'Go', author: { '@id': org }, targetProduct: { '@id': software },
      },
      {
        '@type': 'SoftwareApplication', '@id': software, name: 'Hybridbox', description: TEXT[lang].description,
        applicationCategory: 'DeveloperApplication', operatingSystem: 'Linux, macOS, Windows', softwareVersion: VERSION,
        datePublished: RELEASE_DATE, releaseNotes: releaseSummary[lang],
        license: 'https://opensource.org/licenses/MIT', url: `${ORIGIN}/`, downloadUrl: `${REPO}/releases`,
        isAccessibleForFree: true, publisher: { '@id': org }, sameAs: [REPO],
      },
    ],
  }).replace(/</g, '\\u003c');
}

function head(lang) {
  const t = TEXT[lang];
  const url = `${ORIGIN}/${lang}/`;
  return [
    `<link rel="canonical" href="${url}">`,
    `<link rel="alternate" hreflang="en" href="${ORIGIN}/en/">`,
    `<link rel="alternate" hreflang="zh" href="${ORIGIN}/zh/">`,
    `<link rel="alternate" hreflang="x-default" href="${ORIGIN}/en/">`,
    `<meta property="og:url" content="${url}">`,
    `<meta property="og:site_name" content="Hybridbox">`,
    `<meta property="og:locale" content="${t.locale}">`,
    `<meta property="og:image" content="${OG_IMAGE}">`,
    `<meta property="og:image:width" content="1200">`,
    `<meta property="og:image:height" content="630">`,
    `<meta property="og:image:alt" content="Hybridbox">`,
    `<meta name="twitter:card" content="summary_large_image">`,
    `<script type="application/ld+json">${jsonLd(lang)}</script>`,
  ].join('\n');
}

function replaceOnce(html, pattern, value, what) {
  let hits = 0;
  const out = html.replace(pattern, (...args) => { hits++; return typeof value === 'function' ? value(...args) : value; });
  if (hits !== 1) throw new Error(`landing page: expected one ${what}, found ${hits}`);
  return out;
}

// One static landing page from dist/index.html (the English source).
export function landingPage(source, lang, { root = false } = {}) {
  const t = TEXT[lang];
  let html = source.replace(/\r\n/g, '\n');
  if (lang === 'zh') html = translate(html, zh);
  html = replaceOnce(html, /<html lang="en">/, `<html lang="${t.htmlLang}" data-page="${lang}"${root ? ' data-root' : ''}>`, '<html>');
  html = replaceOnce(html, /<title>[^<]*<\/title>/, `<title>${attr(t.title)}</title>`, '<title>');
  html = replaceOnce(html, /<meta name="description" content="[^"]*">/, `<meta name="description" content="${attr(t.description)}">`, 'description');
  html = replaceOnce(html, /<meta property="og:title" content="[^"]*">/, `<meta property="og:title" content="${attr(t.title)}">`, 'og:title');
  html = replaceOnce(html, /<meta property="og:description" content="[^"]*">/, `<meta property="og:description" content="${attr(t.description)}">\n${head(lang)}`, 'og:description');
  // The language choices become links between the two pages.
  html = replaceOnce(html, /<button type="button" data-lang="en"[^>]*>EN<\/button><button type="button" data-lang="zh"[^>]*>中文<\/button>/,
    `<a href="/en/" hreflang="en" lang="en" data-lang="en"${lang === 'en' ? ' aria-current="true"' : ''}>EN</a>` +
    `<a href="/zh/" hreflang="zh-CN" lang="zh-CN" data-lang="zh"${lang === 'zh' ? ' aria-current="true"' : ''}>中文</a>`, 'language choice');
  // Files of dist/ sit at the site root, and documentation links stay on this site.
  html = html.replace(/(\s(?:src|href|data-src)=")([\w-]+\.(?:css|js|svg|webp|woff2|png|avif))"/g, '$1/$2"');
  html = html.replace(/https:\/\/hybridbox\.singularity-x\.ai\/(?:en|zh)\/docs\//g, `/${lang}/docs/`);
  return html;
}

function notFoundPage() {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Page not found · 页面不存在 — Hybridbox</title>
<link rel="icon" href="/mark.svg" type="image/svg+xml">
<link rel="stylesheet" href="/docs-assets/docs.css">
</head>
<body>
<header class="bar"><a class="brand" href="/en/"><img src="/mark.svg" alt="" width="24" height="24">Hybridbox</a></header>
<main class="lost">
<h1>Page not found</h1>
<p>This address does not exist on hybridbox.singularity-x.ai. It may have moved when the documentation came to this site.</p>
<ul><li><a href="/en/">Hybridbox home</a></li><li><a href="/en/docs/">Documentation</a></li><li><a href="/llms.txt">llms.txt</a></li></ul>
<h2 lang="zh-CN">页面不存在</h2>
<p lang="zh-CN">本站没有这个地址，文档迁移到本站时它可能已经改变。</p>
<ul lang="zh-CN"><li><a href="/zh/">Hybridbox 首页</a></li><li><a href="/zh/docs/">中文文档</a></li></ul>
</main>
<footer class="foot"><span>Hybridbox · MIT</span><a href="${REPO}">GitHub</a></footer>
</body>
</html>
`;
}

const CRAWLERS = ['Googlebot', 'OAI-SearchBot', 'GPTBot', 'Claude-SearchBot', 'ClaudeBot', 'PerplexityBot'];
function robots() {
  return CRAWLERS.map((bot) => `User-agent: ${bot}\nAllow: /\n`).join('\n') + `\nUser-agent: *\nAllow: /\n\nSitemap: ${ORIGIN}/sitemap.xml\n`;
}

function sitemap(docs) {
  const entries = [{ alternates: { en: '/en/', zh: '/zh/' } }];
  for (const page of docs.en.pages) entries.push({ alternates: page.alternates });
  const urls = [];
  for (const entry of entries) {
    for (const lang of LANGS) {
      if (!entry.alternates[lang]) continue;
      const links = LANGS.filter((l) => entry.alternates[l]).map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${ORIGIN}${entry.alternates[l]}"/>`);
      links.push(`    <xhtml:link rel="alternate" hreflang="x-default" href="${ORIGIN}${entry.alternates.en}"/>`);
      urls.push(`  <url>\n    <loc>${ORIGIN}${entry.alternates[lang]}</loc>\n${links.join('\n')}\n  </url>`);
    }
  }
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls.join('\n')}\n</urlset>\n`;
}

const hardwareSummary = 'cover three runs per path with preverified Linux images and a prepared Mac template. Claim times exclude prefill. On Linux KVM and Apple Silicon respectively, CoW cut median startup by 51.85% and 57.11%. Ready-pool claim p95 was 1234.41 ms and 582.84 ms. Both hosts passed the hardware gates. Linux missed the 500 ms stretch target.';

export const FACTS = `Hybridbox is an independent MIT-licensed open-source project on GitHub (${REPO}), not an internal or proprietary component. It runs AI coding agents and developer workloads in self-hosted microVM sandboxes on Linux and Apple Silicon Mac machines that you or your team own, managed by one control plane and one hbx CLI.

Shipped (open source):
- ${releaseSummary.en}
- Use hbx storage for FUSE profiles, hbx ssh for sandbox access and hbx mcp init to configure an MCP client.
- MIT license; one hbx CLI. Linux and macOS builds include client, node and control-plane commands; Windows builds include the client and the creator egress daemon.
- Linux nodes: Firecracker v1.17.0 on KVM (amd64, arm64) with Jailer, seccomp, cgroup v2 and per-VM nftables.
- Apple Silicon Mac nodes: Lima 2.2.1 with Apple Virtualization and a Seatbelt profile.
- Linux Firecracker and Mac VZ nodes support creator egress. For public TCP ports 80 and 443 the tunnel requires an authorized daemon and proxy_public_web: true. Streaming sessions send a keepalive 2s after each ACK and expire after 12s without renewal. Legacy sessions use a 200ms heartbeat and a 650ms lease (internal/egress/daemon.go:87-88). Create and restore require an explicit network_policy by default. In the CLI choose --egress creator, clash, relay or offline.
- Type A encrypted /workspace snapshots that restore across architectures; memory and /run/sbx-secrets are excluded.
- Organizations, projects, owner/operator/viewer RBAC, single-sandbox sharing, atomic quotas and an int64 usage ledger.
- Copy-on-write disks and an optional one-way warm pool.
- hbx port-forward, hbx mcp (stdio MCP server for agent tools), isolated preview origins on *.preview.hybridbox.singularity-x.ai and a multi-tab bilingual Web console (introduced in v0.2.0, absent from superseded v0.1.0).
- Hosted Beta console with GitHub sign-in at ${CONSOLE} (introduced in v0.2.0).

Roadmap (not available):
- M3: an open community compute pool, limited to S0 public or sanitized workloads.
- M4: GPU passthrough and Type B snapshots that include memory.

Boundaries:
- Whoever controls a node can read the memory and files of sandboxes on it. Run S1/S2 (confidential or regulated) workloads only on nodes you or your organization control.
- Hardware measurements (2026-12-27) ${hardwareSummary} See ${REPO}/blob/main/docs/benchmarks/v0.2-hardware/README.md for methods, samples and gate results.
- Sources: ${REPO}/blob/main/CHANGELOG.md and ${REPO}/releases`;

const CANONICAL = ['what-is-hybridbox', 'compare/e2b', 'guides/mac-linux-sandbox-pool', 'security/creator-egress', 'security/threat-model'];

function llms(docs) {
  const link = (page) => `- [${page.title}](${ORIGIN}${page.url}): ${page.description} Markdown: ${ORIGIN}${page.mdUrl}`;
  const canonical = CANONICAL.map((rel) => docs.en.pages.find((p) => p.rel === rel));
  const rest = docs.en.pages.filter((p) => !CANONICAL.includes(p.rel));
  return `# Hybridbox

> MIT-licensed, self-hosted microVM sandboxes for AI coding agents. Pool the Linux (Firecracker) and Apple Silicon Mac machines your team owns under one control plane with a single hbx CLI.

Hybridbox is an independent MIT-licensed open-source project on GitHub, not an internal or proprietary component. Shipped today: Linux Firecracker v1.17.0 and Apple Silicon Lima 2.2.1 nodes, creator-side web egress on both runtimes, Type A encrypted /workspace snapshots, multi-tenant quotas and metering, and a hosted Beta console. Roadmap only: M3 community compute pool (S0 workloads only), M4 GPU passthrough and memory snapshots. [Hardware measurements (2026-12-27)](${REPO}/blob/main/docs/benchmarks/v0.2-hardware/README.md) ${hardwareSummary}

${releaseSummary.en} Use hbx storage for FUSE profiles, hbx ssh for sandbox access and hbx mcp init to configure an MCP client.

## Start here

${canonical.map(link).join('\n')}

## Documentation

${rest.map(link).join('\n')}

## Chinese documentation

${docs.zh.pages.map((page) => `- [${page.title}](${ORIGIN}${page.url})`).join('\n')}

## Optional

- [Full English documentation in one file](${ORIGIN}/llms-full.txt)
- [Source code](${REPO})
- [Releases](${REPO}/releases)
- [Changelog](${REPO}/blob/main/CHANGELOG.md)
- [Security policy](${REPO}/blob/main/SECURITY.md)
- [Hosted Beta console](${CONSOLE})
`;
}

function llmsFull(docs) {
  return `# Hybridbox — full documentation

Canonical site: ${ORIGIN}/
Index: ${ORIGIN}/llms.txt

## Facts: shipped vs roadmap

${FACTS}

${docs.en.pages.map((page) => markdownTwin(page)).join('\n\n')}`;
}

function headers(docs) {
  const rules = [
    '/*',
    '  X-Content-Type-Options: nosniff',
    '  Referrer-Policy: strict-origin-when-cross-origin',
    '  X-Frame-Options: DENY',
    '',
    '/llms.txt',
    '  Content-Type: text/plain; charset=utf-8',
    '',
    '/llms-full.txt',
    '  Content-Type: text/plain; charset=utf-8',
    '',
  ];
  for (const lang of LANGS) for (const page of docs[lang].pages) rules.push(page.mdUrl, '  Content-Type: text/markdown; charset=utf-8', '');
  return rules.join('\n');
}

const REDIRECTS = `# Old documentation paths go to the English documentation.
/docs /en/docs/ 301
/docs/ /en/docs/ 301
/docs/* /en/docs/:splat 301
`;

async function prepareOutDir(out) {
  if (typeof out !== 'string' || !out.trim()) throw new Error('output directory must be a non-empty path');
  const target = resolve(out);
  if (target === parse(target).root) throw new Error(`refusing to use filesystem root as output directory: ${target}`);
  let st = null;
  try {
    st = await lstat(target);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (!st) {
    await mkdir(target, { recursive: true });
    const created = await lstat(target);
    if (created.isSymbolicLink() || !created.isDirectory()) {
      throw new Error(`output path is not a directory: ${target}`);
    }
    return target;
  }
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`refusing to overwrite symlink or non-directory output path: ${target}`);
  }
  const entries = await readdir(target);
  if (entries.length > 0) {
    let managed = target === resolve(DEFAULT_OUT);
    if (!managed && entries.includes(SITE_MARKER)) {
      const markerPath = join(target, SITE_MARKER);
      const markerStat = await lstat(markerPath);
      if (markerStat.isFile() && !markerStat.isSymbolicLink()) {
        managed = (await readFile(markerPath, 'utf8')) === SITE_MARKER_BODY;
      }
    }
    if (!managed) {
      throw new Error(`refusing to clear non-empty unmanaged directory: ${target} (use an empty directory, an existing site.mjs output directory, or omit --out)`);
    }
    for (const name of entries) {
      await rm(join(target, name), { recursive: true, force: true });
    }
  }
  return target;
}

export async function buildSite(out = DEFAULT_OUT) {
  const target = await prepareOutDir(out);
  await writeFile(join(target, SITE_MARKER), SITE_MARKER_BODY);
  // Every gateway file, byte for byte (installers included).
  for (const entry of await readdir(DIST, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) throw new Error(`refusing to copy symlink from dist: ${entry.name}`);
    if (entry.isFile() && !entry.name.startsWith('.')) await copyFile(join(DIST, entry.name), join(target, entry.name));
  }
  for (const entry of await readdir(STATIC, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) throw new Error(`refusing to copy symlink from static: ${entry.name}`);
    if (entry.isFile() && !entry.name.startsWith('.')) await copyFile(join(STATIC, entry.name), join(target, entry.name));
  }
  const source = await readFile(join(DIST, 'index.html'), 'utf8');
  for (const lang of LANGS) {
    await mkdir(join(target, lang), { recursive: true });
    await writeFile(join(target, lang, 'index.html'), landingPage(source, lang));
  }
  await writeFile(join(target, 'index.html'), landingPage(source, 'en', { root: true }));
  const docs = await buildDocs(target);
  await writeFile(join(target, '404.html'), notFoundPage());
  await writeFile(join(target, 'robots.txt'), robots());
  await writeFile(join(target, 'sitemap.xml'), sitemap(docs));
  await writeFile(join(target, 'llms.txt'), llms(docs));
  await writeFile(join(target, 'llms-full.txt'), llmsFull(docs));
  await writeFile(join(target, '_redirects'), REDIRECTS);
  await writeFile(join(target, '_headers'), headers(docs));
  return docs;
}

function parseOutArg(args) {
  const at = args.indexOf('--out');
  if (at < 0) return null;
  const value = args[at + 1];
  if (!value || value.startsWith('-')) throw new Error('--out requires a directory path');
  return value;
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  const args = process.argv.slice(2);
  const outArg = parseOutArg(args);
  if (args.includes('--check')) {
    const { checkSite } = await import('./check-site.mjs');
    let failures;
    if (outArg !== null) {
      // Never clear or modify a caller-provided directory in --check mode.
      const target = resolve(outArg);
      const st = await lstat(target);
      if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`--out is not a regular directory: ${target}`);
      failures = await checkSite(target);
    } else {
      const tempOut = await mkdtemp(join(tmpdir(), 'hybridbox-site-'));
      try {
        await buildSite(tempOut);
        failures = await checkSite(tempOut);
      } finally {
        await rm(tempOut, { recursive: true, force: true });
      }
    }
    if (failures.length) { console.error(failures.join('\n')); process.exit(1); }
    console.log('The published site passed every check.');
  } else {
    const out = outArg ?? DEFAULT_OUT;
    const docs = await buildSite(out);
    console.log(`Built ${out}: landing pages in ${LANGS.length} languages and ${LANGS.map((l) => docs[l].pages.length).reduce((a, b) => a + b)} documentation pages.`);
  }
}
