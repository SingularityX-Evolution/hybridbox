'use strict';
// Runs in <head> before the first paint, for the console and the sign-in page:
// it sets the theme and the language on <html>. The page works without storage.
(() => {
  const root = document.documentElement;
  const read = key => { try { return localStorage.getItem(key); } catch { return null; } };
  const write = (key, value) => { try { localStorage.setItem(key, value); } catch { /* The choice still holds for this page. */ } };
  const dark = window.matchMedia('(prefers-color-scheme: dark)');
  const themes = ['light', 'dark'];
  const languages = ['zh', 'en'];
  const valid = (list, value) => list.includes(value) ? value : null;
  const prefs = {
    theme: valid(themes, read('hbx.theme')) || (dark.matches ? 'dark' : 'light'),
    lang: valid(languages, read('hbx.lang')) || (/^zh\b/i.test(navigator.language || '') ? 'zh' : 'en'),
    setTheme(value) { if (valid(themes, value)) { write('hbx.theme', value); show('theme', value); } },
    setLang(value) { if (valid(languages, value)) { write('hbx.lang', value); show('lang', value); } },
  };
  function apply() {
    root.dataset.theme = prefs.theme;
    root.lang = prefs.lang === 'zh' ? 'zh-CN' : 'en';
    document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', prefs.theme);
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', prefs.theme === 'dark' ? '#000000' : '#ffffff');
  }
  function show(key, value) {
    if (prefs[key] === value) return;
    prefs[key] = value; apply();
    document.dispatchEvent(new CustomEvent('hbx:' + key, {detail: value}));
  }
  // Follow the system until a theme was chosen, and follow a choice made in another tab.
  dark.addEventListener('change', event => { if (!valid(themes, read('hbx.theme'))) show('theme', event.matches ? 'dark' : 'light'); });
  window.addEventListener('storage', event => {
    if (event.key === 'hbx.theme' && valid(themes, event.newValue)) show('theme', event.newValue);
    if (event.key === 'hbx.lang' && valid(languages, event.newValue)) show('lang', event.newValue);
  });
  window.hbxPrefs = prefs;
  apply();
})();
