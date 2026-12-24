'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {safeNext, loginNotice, resolveProviderName} = require('./app.js');

test('login retains console deep links and encoded query ordering', () => {
  for (const next of ['/console', '/console/', '/console/index.html', '/console/?instance=sbx-123&tab=files', '/console?view=nodes', '/console/?filter=a%26b', '/console/?filter=hello%20world', '/console/?invite=inv_abc-123_XYZ', '/console/?invite=tok_456&view=members']) assert.equal(safeNext(next), next);
});
test('login return destination rejects unsafe or malformed navigation', () => {
  for (const next of [null, '', 'https://evil.test/console/', '//evil.test/console/', '/\\evil.test', '/console/../login', '/console/%2e%2e/', '/console/#anything', '/console/?next=x%0d%0aLocation:bad', '/console/?x=%250a', '/console/?x=%255c', '/console/?x=%', '/console/?a=1;b=2', '/console/?x=' + 'a'.repeat(2050)]) assert.equal(safeNext(next), '/console/', String(next));
});
test('login feedback uses bounded messages and does not render provider text', () => {
  assert.equal(loginNotice(new URLSearchParams('error=expired')).error, true);
  assert.equal(loginNotice(new URLSearchParams('reason=signed-out')).message, '你已退出当前工作空间。');
  assert.match(loginNotice(new URLSearchParams('reason=expired')).message, /返回/);
  assert.doesNotMatch(loginNotice(new URLSearchParams('error=failed')).message, /企业/);
  assert.doesNotMatch(loginNotice(new URLSearchParams('error=denied')).message, /管理员/);
  for (const value of ['<script>alert(1)</script>', '__proto__', 'constructor', 'unknown']) assert.equal(loginNotice(new URLSearchParams({error: value})), null);
});
test('login provider label defaults to GitHub and validates server provider_name', () => {
  assert.equal(resolveProviderName(null), 'GitHub');
  assert.equal(resolveProviderName({}), 'GitHub');
  assert.equal(resolveProviderName({provider_name: 'GitLab'}), 'GitLab');
  assert.equal(resolveProviderName({provider_name: '  Google Workspace  '}), 'Google Workspace');
  assert.equal(resolveProviderName({provider_name: '<script>'}), 'GitHub');
  assert.equal(resolveProviderName({provider_name: 'a'.repeat(50)}), 'GitHub');
});
