#!/usr/bin/env node
// Validates Homebrew and Scoop package manifests for syntax, pinned release URLs,
// 64-hex SHA-256 digests, version alignment, and absence of auto-start/telemetry hooks.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(HERE, '..');
export const DEFAULT_BREW_PATH = join(HERE, 'homebrew', 'hbx.rb');
export const DEFAULT_SCOOP_PATH = join(HERE, 'scoop', 'hbx.json');
export const RELEASE_REPO = 'https://github.com/SingularityX-Evolution/hybridbox';
export const EXPECTED_HOMEPAGE = 'https://hybridbox.singularity-x.ai/';

const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const EXPECTED_BREW_ASSETS = ['hbx-darwin-arm64', 'hbx-linux-amd64', 'hbx-linux-arm64'];
const EXPECTED_SCOOP_ASSET = 'hbx-windows-amd64.exe';

export function checkRubySyntax(formulaPath) {
  try {
    execFileSync('ruby', ['-c', formulaPath], { stdio: 'pipe', encoding: 'utf8' });
    return { checked: true, error: null };
  } catch (err) {
    if (err.code === 'ENOENT') {
      return { checked: false, error: null };
    }
    const detail = (err.stderr || err.stdout || err.message || '').trim();
    return { checked: true, error: `ruby -c failed for ${formulaPath}: ${detail}` };
  }
}

export function validateScoopContent(raw, { expectedVersion = null, label = 'packaging/scoop/hbx.json' } = {}) {
  const failures = [];
  let manifest;
  try {
    manifest = JSON.parse(raw);
  } catch (err) {
    return { failures: [`${label}: invalid JSON: ${err.message}`], version: null };
  }

  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) {
    return { failures: [`${label}: top-level manifest must be a JSON object`], version: null };
  }

  const version = manifest.version;
  if (typeof version !== 'string' || !SEMVER_RE.test(version)) {
    failures.push(`${label}: invalid semver version "${version}"`);
  } else if (expectedVersion && version !== expectedVersion) {
    failures.push(`${label}: version "${version}" does not match expected "${expectedVersion}"`);
  }

  if (typeof manifest.description !== 'string' || manifest.description.trim().length < 10) {
    failures.push(`${label}: description must be a non-empty string`);
  }
  if (manifest.homepage !== EXPECTED_HOMEPAGE) {
    failures.push(`${label}: homepage must be "${EXPECTED_HOMEPAGE}"`);
  }
  if (manifest.license !== 'MIT') {
    failures.push(`${label}: license must be "MIT"`);
  }
  if (manifest.bin !== 'hbx.exe') {
    failures.push(`${label}: bin must be "hbx.exe"`);
  }

  for (const forbidden of ['installer', 'uninstaller', 'pre_install', 'post_install', 'pre_uninstall', 'post_uninstall', 'shortcuts']) {
    if (forbidden in manifest) {
      failures.push(`${label}: forbidden lifecycle hook "${forbidden}" present`);
    }
  }

  const arch64 = manifest.architecture && manifest.architecture['64bit'];
  if (!arch64 || typeof arch64 !== 'object') {
    failures.push(`${label}: missing architecture.64bit entry`);
  } else {
    const expectedUrl = `${RELEASE_REPO}/releases/download/v${version}/${EXPECTED_SCOOP_ASSET}#/hbx.exe`;
    if (arch64.url !== expectedUrl) {
      failures.push(`${label}: architecture.64bit.url must be "${expectedUrl}", got "${arch64.url}"`);
    }
    if (typeof arch64.hash !== 'string' || !SHA256_RE.test(arch64.hash)) {
      failures.push(`${label}: architecture.64bit.hash must be a 64-char lowercase hex SHA-256`);
    }
  }

  if (manifest.checkver?.github !== RELEASE_REPO) {
    failures.push(`${label}: checkver.github must be "${RELEASE_REPO}"`);
  }
  const auto64 = manifest.autoupdate?.architecture?.['64bit'];
  if (!auto64 || auto64.url !== `${RELEASE_REPO}/releases/download/v$version/${EXPECTED_SCOOP_ASSET}#/hbx.exe`) {
    failures.push(`${label}: autoupdate.architecture.64bit.url must match release artifact`);
  }
  if (!auto64?.hash || auto64.hash.url !== `${RELEASE_REPO}/releases/download/v$version/SHA256SUMS`) {
    failures.push(`${label}: autoupdate.architecture.64bit.hash.url must point to SHA256SUMS`);
  }

  return { failures, version: typeof version === 'string' ? version : null };
}

export function validateHomebrewContent(raw, { expectedVersion = null, label = 'packaging/homebrew/hbx.rb' } = {}) {
  const failures = [];

  if (!/^\s*class Hbx < Formula\s*$/m.test(raw)) {
    failures.push(`${label}: missing "class Hbx < Formula"`);
  }
  if (!/^\s*homepage\s+"https:\/\/hybridbox\.singularity-x\.ai\/"\s*$/m.test(raw)) {
    failures.push(`${label}: homepage must be "${EXPECTED_HOMEPAGE}"`);
  }
  if (!/^\s*license\s+"MIT"\s*$/m.test(raw)) {
    failures.push(`${label}: license must be "MIT"`);
  }

  const versionMatch = raw.match(/^\s*version\s+"([^"]+)"\s*$/m);
  const version = versionMatch ? versionMatch[1] : null;
  if (!version || !SEMVER_RE.test(version)) {
    failures.push(`${label}: invalid or missing semver version "${version}"`);
  } else if (expectedVersion && version !== expectedVersion) {
    failures.push(`${label}: version "${version}" does not match expected "${expectedVersion}"`);
  }

  for (const [pattern, name] of [
    [/^\s*service\s+do\b/m, 'service block'],
    [/^\s*def\s+plist\b/m, 'plist method'],
    [/^\s*def\s+post_install\b/m, 'post_install hook'],
    [/\b(?:launchctl|systemctl)\b/, 'system service manager invocation'],
  ]) {
    if (pattern.test(raw)) {
      failures.push(`${label}: disallowed ${name} present`);
    }
  }

  const entryRe = /url\s+"([^"]+)"(?:\s*,\s*using:\s*:nounzip)\s*\n\s*sha256\s+"([^"]+)"/g;
  const assets = new Map();
  for (const match of raw.matchAll(entryRe)) {
    const [, url, sha] = match;
    const prefix = `${RELEASE_REPO}/releases/download/v${version}/`;
    if (!url.startsWith(prefix)) {
      failures.push(`${label}: unexpected release URL "${url}" (expected prefix "${prefix}")`);
      continue;
    }
    const asset = url.slice(prefix.length);
    if (!SHA256_RE.test(sha)) {
      failures.push(`${label}: invalid 64-hex SHA-256 for ${asset}: "${sha}"`);
    }
    if (assets.has(asset)) {
      failures.push(`${label}: duplicate asset entry "${asset}"`);
    }
    assets.set(asset, sha);
  }

  for (const asset of EXPECTED_BREW_ASSETS) {
    if (!assets.has(asset)) {
      failures.push(`${label}: missing url/using: :nounzip/sha256 entry for ${asset}`);
    }
  }
  for (const asset of assets.keys()) {
    if (!EXPECTED_BREW_ASSETS.includes(asset)) {
      failures.push(`${label}: unexpected asset "${asset}"`);
    }
  }

  const distinctHashes = new Set(assets.values());
  if (assets.size === EXPECTED_BREW_ASSETS.length && distinctHashes.size !== EXPECTED_BREW_ASSETS.length) {
    failures.push(`${label}: distinct platform binaries must not share identical SHA-256 digests`);
  }

  if (!/def\s+install\b[\s\S]*bin\.install\s+binary\s*=>\s*"hbx"/.test(raw)) {
    failures.push(`${label}: install block must install binary as "hbx"`);
  }
  if (!/test\s+do\b[\s\S]*hbx version/.test(raw)) {
    failures.push(`${label}: test block must verify "hbx version"`);
  }

  return { failures, version };
}

export function validatePackaging({
  brewPath = DEFAULT_BREW_PATH,
  scoopPath = DEFAULT_SCOOP_PATH,
  expectedVersion = null,
  runRubyCheck = true,
} = {}) {
  const failures = [];
  const brewRaw = readFileSync(brewPath, 'utf8');
  const scoopRaw = readFileSync(scoopPath, 'utf8');

  let targetVersion = expectedVersion;
  if (!targetVersion) {
    const docsPkg = JSON.parse(readFileSync(join(REPO_ROOT, 'sites', 'docs', 'package.json'), 'utf8'));
    // Keep manifests pinned to published checksums while the next tag is being prepared.
    targetVersion = docsPkg.packagingVersion ?? docsPkg.version;
    if (typeof targetVersion !== 'string' || !SEMVER_RE.test(targetVersion)) {
      failures.push('Invalid packaging version in sites/docs/package.json');
    }
  }

  const brewResult = validateHomebrewContent(brewRaw, { expectedVersion: targetVersion, label: brewPath });
  const scoopResult = validateScoopContent(scoopRaw, { expectedVersion: targetVersion, label: scoopPath });
  failures.push(...brewResult.failures, ...scoopResult.failures);

  if (brewResult.version && scoopResult.version && brewResult.version !== scoopResult.version) {
    failures.push(`version mismatch between Homebrew (${brewResult.version}) and Scoop (${scoopResult.version})`);
  }

  let rubyChecked = false;
  if (runRubyCheck) {
    const ruby = checkRubySyntax(brewPath);
    rubyChecked = ruby.checked;
    if (ruby.error) failures.push(ruby.error);
  }

  return { failures, version: targetVersion, rubyChecked };
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  const result = validatePackaging();
  if (result.failures.length) {
    console.error(result.failures.join('\n'));
    process.exit(1);
  }
  const rubyNote = result.rubyChecked ? ', ruby -c syntax OK' : ', ruby not installed (syntax check skipped)';
  console.log(`Packaging manifests valid for v${result.version} (Homebrew 3 Unix targets + Scoop Windows x64, 64-hex SHA-256 OK${rubyNote}).`);
}
