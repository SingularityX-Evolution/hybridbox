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

const errors = {
  expired: ['这次登录已过期，请重新开始。', 'This sign-in took too long. Start again.'],
  failed: ['没有登录成功，请重试。', 'You are not signed in. Try again.'],
  denied: ['你的账号还不能访问这个工作空间。请联系它的所有者。', 'Your account has no access to this workspace yet. Ask its owner.'],
  unavailable: ['登录服务暂时不可用，请稍后重试。', 'Sign-in is not available right now. Try again later.'],
};
const reasons = {
  expired: ['登录已过期。重新登录后，会回到刚才的位置。', 'Your sign-in has expired. Sign in again to return to where you were.'],
  'signed-out': ['你已退出登录。', 'You have signed out.'],
};
// Only our own sentences are shown, never text from the address or the provider.
function loginNotice(params) {
  const error = params.get('error'), reason = params.get('reason');
  const words = Object.hasOwn(errors, error) ? errors[error] : Object.hasOwn(reasons, reason) ? reasons[reason] : null;
  return words && {zh: words[0], en: words[1], error: Object.hasOwn(errors, error)};
}

function resolveProviderName(config) {
  const raw = typeof config?.provider_name === 'string' ? config.provider_name.trim() : '';
  if (!raw || raw.length > 40 || /[\x00-\x1f\x7f<>]/.test(raw)) return 'GitHub';
  return raw;
}

// Both languages stay in the page; the stylesheet shows the one of <html lang>.
function inBothLanguages(zh, en) {
  return [['zh', zh], ['en', en]].map(([language, words]) => {
    const node = document.createElement('span');
    node.dataset.in = language; node.textContent = words;
    return node;
  });
}
function warningMark() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'icon'); svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', 'M12 4 2.5 20h19L12 4Z M12 10v5 M12 17.5v.01');
  svg.append(path);
  return svg;
}

if (typeof document !== 'undefined') {
  const $ = id => document.getElementById(id);
  const params = new URLSearchParams(location.search);
  const next = safeNext(params.getAll('next').length === 1 ? params.get('next') : null);
  const button = $('login-submit'), action = $('login-action');
  button.href = '/auth/login?' + new URLSearchParams({next});

  const notice = loginNotice(params);
  if (notice) {
    const node = $('login-notice');
    node.replaceChildren(...(notice.error ? [warningMark()] : []), ...inBothLanguages(notice.zh, notice.en));
    node.dataset.error = String(notice.error);
    node.hidden = false;
  }

  let provider = 'GitHub', submitting = false;
  function showProvider() {
    const github = provider.toLowerCase() === 'github';
    $('github-mark').toggleAttribute('hidden', !github);
    $('login-label').replaceChildren(...(submitting
      ? inBothLanguages(`正在前往 ${provider}…`, `Going to ${provider}…`)
      : inBothLanguages(`使用 ${provider} 登录`, `Sign in with ${provider}`)));
    $('provider-note').replaceChildren(...(github
      ? inBothLanguages('只读取你的基本资料和邮箱，不访问代码。', 'Reads your profile and email, never code.')
      : inBothLanguages('只读取你的基本资料和邮箱。', 'Reads your profile and email.')));
  }
  fetch('/auth/config', {credentials: 'same-origin', cache: 'no-store'})
    .then(response => response.ok ? response.json() : null)
    .then(config => { if (config && typeof config === 'object') { provider = resolveProviderName(config); showProvider(); } })
    .catch(() => { /* GitHub stays the default; the link works either way. */ });

  button.addEventListener('click', event => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
    if (submitting) { event.preventDefault(); return; }
    submitting = true;
    button.setAttribute('aria-disabled', 'true');
    action.setAttribute('aria-busy', 'true');
    showProvider();
  });
  // The browser may bring this page back from its cache with the button still busy.
  window.addEventListener('pageshow', () => {
    submitting = false;
    button.removeAttribute('aria-disabled');
    action.removeAttribute('aria-busy');
    showProvider();
  });

  const prefs = window.hbxPrefs;
  if (prefs) {
    const showTitle = () => { document.title = prefs.lang === 'en' ? 'Sign in · Hybridbox' : '登录 · Hybridbox'; };
    showTitle();
    document.addEventListener('hbx:lang', showTitle);
    $('lang-toggle').addEventListener('click', () => prefs.setLang(prefs.lang === 'en' ? 'zh' : 'en'));
    $('theme-toggle').addEventListener('click', () => prefs.setTheme(prefs.theme === 'dark' ? 'light' : 'dark'));
    $('preferences').hidden = false;
  }
}
if (typeof module !== 'undefined') module.exports = {safeNext, loginNotice, resolveProviderName, errors, reasons};
