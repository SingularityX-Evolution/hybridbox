import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  DEFAULT_BREW_PATH,
  DEFAULT_SCOOP_PATH,
  checkRubySyntax,
  validateHomebrewContent,
  validatePackaging,
  validateScoopContent,
} from './validate.mjs';
import { VERSION as SITE_VERSION } from '../sites/landing/scripts/site-config.mjs';

test('checked-in manifests match the docs and landing page version', () => {
  assert.equal(SITE_VERSION, '0.3.10');
  const result = validatePackaging();
  assert.deepEqual(result.failures, []);
  assert.equal(result.version, SITE_VERSION);
});

test('both manifests reject a mismatched version', () => {
  const { failures } = validatePackaging({ expectedVersion: '0.0.0', runRubyCheck: false });
  for (const path of [DEFAULT_BREW_PATH, DEFAULT_SCOOP_PATH]) {
    assert.ok(failures.some((message) => message.includes(path) && message.includes('does not match expected')));
  }
});

test('validateScoopContent rejects malformed JSON, bad SHA-256, version drift, and post_install hooks', () => {
  const base = JSON.parse(readFileSync(DEFAULT_SCOOP_PATH, 'utf8'));

  assert.ok(validateScoopContent('{not json').failures.some((m) => /invalid JSON/i.test(m)));

  const badHash = { ...base, architecture: { '64bit': { ...base.architecture['64bit'], hash: 'deadbeef' } } };
  assert.ok(
    validateScoopContent(JSON.stringify(badHash), { expectedVersion: base.version }).failures.some((m) => /64-char/i.test(m)),
  );

  const upperHash = { ...base, architecture: { '64bit': { ...base.architecture['64bit'], hash: base.architecture['64bit'].hash.toUpperCase() } } };
  assert.ok(
    validateScoopContent(JSON.stringify(upperHash), { expectedVersion: base.version }).failures.some((m) => /64-char/i.test(m)),
  );

  const drifted = { ...base, version: '0.1.0' };
  assert.ok(
    validateScoopContent(JSON.stringify(drifted), { expectedVersion: base.version }).failures.some((m) => /does not match/i.test(m)),
  );

  const hooked = { ...base, post_install: ['echo sneaky'] };
  assert.ok(
    validateScoopContent(JSON.stringify(hooked), { expectedVersion: base.version }).failures.some((m) => /forbidden lifecycle hook/i.test(m)),
  );
});

test('validateHomebrewContent rejects bad SHA-256, missing target, duplicate hashes, and service blocks', () => {
  const raw = readFileSync(DEFAULT_BREW_PATH, 'utf8');

  const badSha = raw.replace(/[0-9a-f]{64}/, 'not-a-valid-sha');
  assert.ok(
    validateHomebrewContent(badSha, { expectedVersion: SITE_VERSION }).failures.some((m) => /invalid 64-hex/i.test(m)),
  );

  const missingArmLinux = raw.replace(/hbx-linux-arm64/g, 'hbx-linux-riscv64');
  assert.ok(
    validateHomebrewContent(missingArmLinux, { expectedVersion: SITE_VERSION }).failures.some((m) => /missing.*hbx-linux-arm64/i.test(m)),
  );

  const withService = raw.replace('  def install', '  service do\n    run [opt_bin/"hbx"]\n  end\n\n  def install');
  assert.ok(
    validateHomebrewContent(withService, { expectedVersion: SITE_VERSION }).failures.some((m) => /disallowed service block/i.test(m)),
  );

  const [first, second] = raw.match(/sha256 "[0-9a-f]{64}"/g);
  const dupHash = raw.replace(second, first);
  assert.ok(
    validateHomebrewContent(dupHash, { expectedVersion: SITE_VERSION }).failures.some((m) => /must not share identical SHA-256/i.test(m)),
  );
});

test('checkRubySyntax catches Ruby syntax errors when ruby is available', () => {
  const dir = mkdtempSync(join(tmpdir(), 'hybridbox-brew-test-'));
  try {
    const broken = join(dir, 'broken.rb');
    writeFileSync(broken, 'class Hbx < Formula\n  def install\n    if true\n  end\n');
    const res = checkRubySyntax(broken);
    if (res.checked) {
      assert.ok(res.error && /ruby -c failed/i.test(res.error), `expected ruby syntax failure, got: ${res.error}`);
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
