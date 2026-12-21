/* Small, dependency-free localization layer for the landing page. */
(() => {
  'use strict';
  const translations = new Map();
  const originals = new WeakMap();
  const storageKey = 'hybridbox.language';
  const supported = (value) => value === 'zh' || value === 'en';
  let saved;
  try { saved = localStorage.getItem(storageKey); } catch { /* Storage may be unavailable. */ }
  const requested = new URL(location.href).searchParams.get('lang');
  let language = supported(requested) ? requested : supported(saved) ? saved : 'zh';

  function t(source) {
    if (language !== 'en' || typeof source !== 'string') return source;
    const key = source.trim();
    if (!translations.has(key)) return source;
    return source.slice(0, source.indexOf(key)) + translations.get(key) + source.slice(source.indexOf(key) + key.length);
  }

  function localizeValue(node, key, value, write) {
    let record = originals.get(node);
    if (!record) { record = new Map(); originals.set(node, record); }
    let original = record.get(key);
    // Renderers can replace text between locale changes; remember that new source.
    if (!original || value !== original.rendered) original = { source: value };
    original.rendered = t(original.source);
    record.set(key, original);
    if (value !== original.rendered) write(original.rendered);
  }

  function apply(root = document.body) {
    if (!root) return;
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const node = walker.currentNode;
      if (node.parentElement?.closest('script, style, textarea, [data-i18n-ignore]')) continue;
      localizeValue(node, 'text', node.nodeValue, (value) => { node.nodeValue = value; });
    }
    const elements = [...root.querySelectorAll('[aria-label], [title], [alt], [placeholder], meta[content]')];
    if (root instanceof Element) elements.unshift(root);
    for (const element of elements) {
      if (element.closest('[data-i18n-ignore]')) continue;
      for (const attribute of ['aria-label', 'title', 'alt', 'placeholder', 'content']) {
        if (!element.hasAttribute(attribute)) continue;
        localizeValue(element, attribute, element.getAttribute(attribute), (value) => element.setAttribute(attribute, value));
      }
    }
  }

  function setLanguage(next, persist = true) {
    if (!supported(next)) return;
    language = next;
    document.documentElement.lang = next === 'en' ? 'en' : 'zh-CN';
    if (persist) {
      try { localStorage.setItem(storageKey, next); } catch { /* URL still preserves the choice. */ }
      const url = new URL(location.href);
      url.searchParams.set('lang', next);
      try { history.replaceState(history.state, '', url); } catch { /* Standalone file preview. */ }
    }
    apply(document.head);
    apply();
    document.querySelector('meta[property="og:locale"]')?.setAttribute('content', next === 'en' ? 'en_US' : 'zh_CN');
    for (const asset of document.querySelectorAll('[data-src-zh][data-src-en]')) {
      const attribute = asset.tagName === 'SOURCE' ? 'srcset' : 'src';
      asset.setAttribute(attribute, asset.dataset[next === 'en' ? 'srcEn' : 'srcZh']);
    }
    const button = document.querySelector('#language-toggle');
    if (button) {
      button.textContent = next === 'en' ? '中文' : 'EN';
      button.lang = next === 'en' ? 'zh-CN' : 'en';
      button.setAttribute('aria-label', next === 'en' ? '切换到中文' : 'Switch to English');
      button.title = next === 'en' ? '切换到中文' : 'Switch to English';
    }
    window.dispatchEvent(new CustomEvent('hybridbox:languagechange', { detail: { language } }));
  }

  window.HybridI18n = {
    get language() { return language; },
    register(entries) { for (const [source, translated] of Object.entries(entries)) translations.set(source, translated); },
    t, apply, setLanguage
  };
  document.addEventListener('DOMContentLoaded', () => {
    document.querySelector('#language-toggle')?.addEventListener('click', () => setLanguage(language === 'en' ? 'zh' : 'en'));
    setLanguage(language, false);
  }, { once: true });
})();
