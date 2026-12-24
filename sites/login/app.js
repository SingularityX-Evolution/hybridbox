'use strict';

function safeNext(value) {
  if (typeof value !== 'string' || value.length > 2048 || !/^\/console(?:\/(?:index\.html)?)?(?:\?[^#\\]*)?$/.test(value)) return '/console/';
  try {
    let decoded = value;
    for (let i = 0; i < 5; i++) {
      if (/[\x00-\x1f\x7f-\x9f\\]/.test(decoded)) return '/console/';
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    }
    if (/[\x00-\x1f\x7f-\x9f\\]/.test(decoded) || value.split('?')[1]?.includes(';')) return '/console/';
  } catch { return '/console/'; }
  return value;
}

function loginNotice(params) {
  const errors = {
    expired: '这次登录已过期，请重新开始。',
    failed: '未能完成登录，请重试。',
    denied: '当前账号尚未获得此工作空间访问权限。',
    unavailable: '登录服务暂时不可用，请稍后重试。',
  };
  const error = Object.hasOwn(errors, params.get('error')) ? errors[params.get('error')] : null;
  if (error) return {message: error, error: true};
  if (params.get('reason') === 'expired') return {message: '登录已过期，重新登录后将返回刚才的工作位置。', error: false};
  if (params.get('reason') === 'signed-out') return {message: '你已退出当前工作空间。', error: false};
  return null;
}

function resolveProviderName(config) {
  const raw = typeof config?.provider_name === 'string' ? config.provider_name.trim() : '';
  if (!raw || raw.length > 40 || /[\x00-\x1f\x7f<>]/.test(raw)) return 'GitHub';
  return raw;
}

if (typeof document !== 'undefined') {
  const params = new URLSearchParams(location.search);
  const next = safeNext(params.getAll('next').length === 1 ? params.get('next') : null);
  document.getElementById('login-submit').href = '/auth/login?' + new URLSearchParams({next});
  const notice = loginNotice(params);
  if (notice) {
    const node = document.getElementById('login-notice');
    node.textContent = notice.message;
    node.dataset.error = String(notice.error);
    node.hidden = false;
  }
  const action = document.getElementById('login-action');
  const button = document.getElementById('login-submit');
  const label = document.getElementById('login-label');
  const description = document.getElementById('login-description');
  const providerNote = document.getElementById('provider-note');
  const helpText = document.getElementById('login-help-text');
  const githubIcon = button.querySelector('.github-icon');
  let providerName = 'GitHub';
  let submitting = false;
  const applyProviderCopy = () => {
    const isGitHub = providerName.toLowerCase() === 'github';
    label.textContent = submitting ? `正在前往 ${providerName} 授权…` : `使用 ${providerName} 登录`;
    if (githubIcon) githubIcon.classList.toggle('is-hidden', !isGitHub);
    if (description) description.textContent = `使用 ${providerName} 账号进入你的工作空间，接入闲置计算节点或启动隔离沙箱。`;
    if (providerNote) providerNote.textContent = isGitHub
      ? '通过 OAuth 安全认证，仅读取基础资料与邮箱，不访问你的代码仓库。'
      : `通过 ${providerName} OAuth 安全认证，仅读取身份基础资料与邮箱。`;
    if (helpText) helpText.textContent = `首次使用 ${providerName} 登录即可进入工作空间；也可随时阅读文档自托管部署。`;
  };
  fetch('/auth/config', {credentials: 'same-origin', cache: 'no-store'})
    .then(res => (res.ok ? res.json() : null))
    .then(config => {
      if (!config || typeof config !== 'object') return;
      providerName = resolveProviderName(config);
      applyProviderCopy();
    })
    .catch(() => {});
  button.addEventListener('click', event => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
    if (submitting) { event.preventDefault(); return; }
    submitting = true;
    button.setAttribute('aria-disabled', 'true');
    action.setAttribute('aria-busy', 'true');
    applyProviderCopy();
  });
  window.addEventListener('pageshow', () => {
    submitting = false;
    button.removeAttribute('aria-disabled');
    action.removeAttribute('aria-busy');
    applyProviderCopy();
  });
}
if (typeof module !== 'undefined') module.exports = {safeNext, loginNotice, resolveProviderName};
