import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, parse, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { buildSite, SITE_MARKER, RELEASE_DATE, VERSION } from '../scripts/site.mjs';
import { checkSite } from '../scripts/check-site.mjs';
import { assertSafeHref, assertSafeSlug, buildDocs, inline, resolveInsideRoot } from '../../docs/scripts/build.mjs';

const execFileAsync = promisify(execFile);
const SITE_SCRIPT = fileURLToPath(new URL('../scripts/site.mjs', import.meta.url));

async function withTempDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'hybridbox-safety-test-'));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('buildSite refuses non-empty unmanaged directory and leaves its files intact', async () => {
  await withTempDir(async (dir) => {
    const sentinel = join(dir, 'important.txt');
    await writeFile(sentinel, 'do-not-delete\n');

    await assert.rejects(() => buildSite(dir), /unmanaged/i);
    assert.equal(await readFile(sentinel, 'utf8'), 'do-not-delete\n');

    await assert.rejects(
      () => execFileAsync(process.execPath, [SITE_SCRIPT, '--out', dir]),
      (err) => err.code !== 0 && /unmanaged/i.test(err.stderr),
    );
    assert.equal(await readFile(sentinel, 'utf8'), 'do-not-delete\n');
  });
});

test('buildSite refuses symlink and filesystem root output paths', async () => {
  await withTempDir(async (dir) => {
    const realTarget = join(dir, 'real');
    const linkPath = join(dir, 'link');
    await mkdir(realTarget);
    await writeFile(join(realTarget, 'keep.txt'), 'safe\n');
    await symlink(realTarget, linkPath);

    await assert.rejects(() => buildSite(linkPath), /symlink|non-directory/i);
    assert.equal(await readFile(join(realTarget, 'keep.txt'), 'utf8'), 'safe\n');

    const fsRoot = parse(resolve(dir)).root;
    await assert.rejects(() => buildSite(fsRoot), /root/i);
  });
});

test('buildSite succeeds for new, empty, and marker-managed directories and writes marker', async () => {
  await withTempDir(async (dir) => {
    const fresh = join(dir, 'new-out');
    await buildSite(fresh);
    assert.ok(existsSync(join(fresh, SITE_MARKER)));
    assert.ok(existsSync(join(fresh, 'en', 'docs', 'index.html')));

    // Add a stale file into the managed output dir; rebuilding must clean it.
    const stale = join(fresh, 'stale-file.txt');
    await writeFile(stale, 'old\n');
    await buildSite(fresh);
    assert.ok(!existsSync(stale));
    assert.ok(existsSync(join(fresh, SITE_MARKER)));

    // Empty pre-existing directory also works.
    const empty = join(dir, 'empty-out');
    await mkdir(empty);
    await buildSite(empty);
    assert.deepEqual(await checkSite(empty), []);

    // The root and localized pages describe the same release.
    for (const file of ['index.html', 'en/index.html', 'zh/index.html']) {
      const html = await readFile(join(empty, file), 'utf8');
      const match = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
      assert.ok(match, `${file} missing JSON-LD`);
      const app = JSON.parse(match[1])['@graph'].find((node) => node['@type'] === 'SoftwareApplication');
      assert.equal(app?.softwareVersion, VERSION);
      assert.equal(app?.datePublished, RELEASE_DATE);
      for (const term of ['Debian Slim', '100 MiB', 'hbx node connect --upgrade', 'zstd', 'HBX_PROGRESS=0', 'AutoSeal', 'hbx create --bds', 'FUSE', 'KEK', 'hbx storage plugins', '--mount', 'Unix', 'SSH', 'creator_forward_failed', 'WebSocket', 'mihomo', 'BDS', 'hbx volume', 'hbx create --volume', 'HTTP/2', file.startsWith('zh/') ? '30 秒' : '30-second']) {
        assert.ok(app?.releaseNotes?.includes(term), `${file} missing ${term}`);
      }
      assert.equal(/\p{Script=Han}/u.test(app.releaseNotes), file.startsWith('zh/'), file);
      for (const flag of ['--egress creator', '--egress clash', '--egress relay', '--egress offline', 'proxy_public_web: true']) {
        assert.ok(html.includes(flag), `${file} missing ${flag}`);
      }
      const creates = html.match(/hbx create [^<\n]+/g) || [];
      assert.ok(creates.length >= 2, `${file} missing sandbox demo or quickstart`);
      for (const command of creates) assert.match(command, /--egress offline\b/, file);
    }

    const pages = ['index', 'reference', 'what-is-hybridbox', 'guides/cli'];
    const docs = ['en', 'zh'].flatMap(lang => pages.map(page => `${lang}/docs/${page}.md`));
    for (const file of ['llms.txt', 'llms-full.txt', ...docs]) {
      const body = await readFile(join(empty, file), 'utf8');
      if (file.startsWith('llms')) {
        for (const term of ['Debian Slim', '100 MiB', 'hbx node connect --upgrade', 'zstd', 'HBX_PROGRESS=0', 'AutoSeal', 'hbx create --bds', 'FUSE', 'KEK', 'hbx storage plugins', '--mount', 'BDS', 'hbx volume', 'creator_forward_failed', 'WebSocket', 'HTTP/2', 'mihomo', '30-second', '2026-12-27']) assert.ok(body.includes(term), `${file} missing ${term}`);
      }
      for (const fact of [`v${VERSION}`, RELEASE_DATE, 'hbx create --volume', 'hbx ssh', 'hbx mcp init']) {
        assert.ok(body.includes(fact), `${file} missing ${fact}`);
      }
    }
  });
});

test('--check never clears caller --out directory and default --check cleans up its temp dir', async () => {
  await withTempDir(async (dir) => {
    const sentinel = join(dir, 'user-data.txt');
    await writeFile(sentinel, 'untouched\n');

    await assert.rejects(
      () => execFileAsync(process.execPath, [SITE_SCRIPT, '--check', '--out', dir]),
      (err) => err.code !== 0,
    );
    assert.equal(await readFile(sentinel, 'utf8'), 'untouched\n');
    assert.deepEqual(await readdir(dir), ['user-data.txt']);

    // Default --check uses an isolated temp directory and succeeds.
    const { stdout } = await execFileAsync(process.execPath, [SITE_SCRIPT, '--check']);
    assert.match(stdout, /passed every check/);
  });
});

test('checkSite validates real file mode on install.sh', async () => {
  if (process.platform === 'win32') return;
  await withTempDir(async (dir) => {
    await buildSite(dir);
    assert.deepEqual(await checkSite(dir), []);

    await chmod(join(dir, 'install.sh'), 0o644);
    const failures = await checkSite(dir);
    assert.ok(failures.some((msg) => /install\.sh mode/i.test(msg)), `expected mode failure, got: ${failures.join('; ')}`);
  });
});

test('checkSite rejects stale v0.2.0 wording in llms-full.txt including Markdown backticks', async () => {
  await withTempDir(async (dir) => {
    await buildSite(dir);
    const llmsPath = join(dir, 'llms-full.txt');
    const clean = await readFile(llmsPath, 'utf8');

    for (const stale of [
      'on `main` toward `v0.2.0`',
      'planned for `v0.2.0`',
      'implemented on `main` for `v0.2.0`',
      'v0.2.0 is in preparation',
    ]) {
      await writeFile(llmsPath, `${clean}\n${stale}\n`);
      const failures = await checkSite(dir);
      assert.ok(
        failures.some((msg) => /llms-full\.txt still describes v0\.2\.0 as in preparation/i.test(msg)),
        `expected stale wording failure for "${stale}", got: ${failures.join('; ')}`,
      );
    }
  });
});

test('build.mjs emits BreadcrumbList with at least 2 items on docs index pages', async () => {
  await withTempDir(async (dir) => {
    await buildDocs(dir);
    for (const lang of ['en', 'zh']) {
      const html = await readFile(join(dir, lang, 'docs', 'index.html'), 'utf8');
      const match = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/);
      assert.ok(match, `${lang}/docs/index.html missing JSON-LD`);
      const graph = JSON.parse(match[1])['@graph'];
      const crumbs = graph.find((node) => node['@type'] === 'BreadcrumbList');
      assert.ok(crumbs, `${lang}/docs/index.html missing BreadcrumbList`);
      assert.ok(crumbs.itemListElement.length >= 2, `${lang}/docs/index.html BreadcrumbList must have >= 2 items`);
      assert.equal(crumbs.itemListElement[0].item, `https://hybridbox.singularity-x.ai/${lang}/`);
      assert.equal(crumbs.itemListElement[1].item, `https://hybridbox.singularity-x.ai/${lang}/docs/`);
    }
  });
});

test('build.mjs enforces safe slugs, link protocols, output root boundary, and symlink rejection', async () => {
  assert.equal(assertSafeSlug('creator-egress'), 'creator-egress');
  for (const bad of ['', '..', '../escape', 'a/b', 'a\\b', 'BadCase', '.hidden', 'a_b']) {
    assert.throws(() => assertSafeSlug(bad), /invalid slug/i);
  }

  for (const ok of ['/en/docs/', '#section', 'https://example.org/a', 'http://127.0.0.1:8080', 'mailto:test@example.org']) {
    assert.equal(assertSafeHref(ok), ok);
  }
  for (const bad of ['javascript:alert(1)', 'JAVASCRIPT:alert(1)', 'data:text/html,hi', 'vbscript:msgbox(1)', '//evil.example/x', 'relative/path.html', 'file:///etc/passwd']) {
    assert.throws(() => assertSafeHref(bad));
    assert.throws(() => inline(`[x](${bad})`));
  }

  await withTempDir(async (dir) => {
    assert.throws(() => resolveInsideRoot(dir, '..', 'outside'), /escapes output root/i);
    assert.throws(() => resolveInsideRoot(dir, '/etc/passwd'), /escapes output root/i);

    const realOut = join(dir, 'real-out');
    const linkOut = join(dir, 'link-out');
    await mkdir(realOut);
    await symlink(realOut, linkOut);
    await assert.rejects(() => buildDocs(linkOut), /symlink/i);

    // Symlink nested inside output root must also be rejected.
    const nestedOut = join(dir, 'nested-out');
    const outside = join(dir, 'outside');
    await mkdir(nestedOut);
    await mkdir(outside);
    await symlink(outside, join(nestedOut, 'en'));
    await assert.rejects(() => buildDocs(nestedOut), /symlink/i);
  });
});
