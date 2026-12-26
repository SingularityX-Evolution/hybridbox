// English lives in index.html; Chinese and all changing sentences live in words.js.
import { zh, live } from './words.js';

const listeners = [];
export const language = { now: 'en' };
const english = new Map();
const KEY = 'hybridbox-language';
const TITLE = 'Hybridbox — Self-hosted microVM sandboxes for AI coding agents · Share one computer, use a whole cluster';

// Chinese lines should only break between words: mark the word edges, then forbid other breaks in CSS.
const splitter = typeof Intl !== 'undefined' && Intl.Segmenter ? new Intl.Segmenter('zh', { granularity: 'word' }) : null;
const WHOLE = ['机密数据', '补丁', '管理员', '密钥', '快照', '编号', '网络', '节点', '磁盘', '关闭', '开源', '跑在', '编程', '上网', '领走', '隧道', '账本', '配额', '中继', '授权', '守护进程', '虚拟机', '智能体', '数据块', '笔记本', '写时复制', '第一个', '这一层', '不在里面', '控制面', '命令行', '工作盘', '根镜像', '可写层', '种子盘', '只读', '沙箱', '微虚拟机', '主机密钥', '预热池', '数据库', '看得到', '用不了', '计算集群', '共享算力', '算力池', '共享算力池', '工作空间', '托管控制台', '控制台', '贡献', '贡献者', '自托管', '团队池', '预热空机', '邀请链接', '创建者出口', '出网流量', '本机', '本地代理', '机主', '公网', '凭据', '工作区', '权威计量', '安全边界', '跨平台', '支持矩阵', '结构层', '生命周期', '交互演示', '在线体验', '零租户', '多租户', '快速上手', '环境清单', '直连公网', '受控代理', '上游代理', '节点代理', '公网出口', '运行时密钥', '外部挂载', '加密备份', '回落', '断连'];
function phrases(text) {
  if (!splitter || !/[\u4e00-\u9fff]/.test(text)) return text;
  let out = '', before = false;
  for (const part of splitter.segment(text)) {
    out += (before && part.isWordLike ? '\u200b' : '') + part.segment;
    before = part.isWordLike;
  }
  for (const word of WHOLE) out = out.replace(new RegExp([...word].join('\u200b?'), 'g'), word);
  return out;
}
const phraseHtml = (html) => html.split(/(<[^>]+>)/).map((s) => (s.startsWith('<') ? s : phrases(s))).join('');

export function say(key, values = {}) {
  const text = (language.now === 'zh' ? live.zh[key] : live.en[key]) ?? live.en[key] ?? key;
  const filled = text.replace(/\{(\w+)\}/g, (_, name) => values[name] ?? '');
  return language.now === 'zh' ? phrases(filled) : filled;
}
// put a changing sentence into an element, and keep it when the language changes
export function put(el, key, values) {
  el.removeAttribute('data-t');
  el.sentence = { key, values };
  el.textContent = say(key, values);
}
export function onLanguage(listener) { listeners.push(listener); }

export function setLanguage(next, remember = true) {
  language.now = next === 'zh' ? 'zh' : 'en';
  const chinese = language.now === 'zh';
  document.documentElement.lang = chinese ? 'zh-CN' : 'en';
  document.documentElement.classList.toggle('phrases', Boolean(splitter));
  for (const el of document.querySelectorAll('[data-t]')) {
    const key = el.dataset.t;
    if (!english.has(el)) english.set(el, el.innerHTML);
    if (key === '') continue;
    el.innerHTML = chinese && zh[key] ? phraseHtml(zh[key]) : english.get(el);
  }
  for (const el of document.querySelectorAll('[data-ta]')) {
    if (!el.dataset.english) el.dataset.english = el.getAttribute('aria-label');
    el.setAttribute('aria-label', chinese && zh[el.dataset.ta] ? zh[el.dataset.ta] : el.dataset.english);
  }
  for (const el of document.querySelectorAll('*')) if (el.sentence) el.textContent = say(el.sentence.key, el.sentence.values);
  for (const button of document.querySelectorAll('[data-lang]')) {
    // On the static /en/ and /zh/ pages the choices are links to the other page.
    if (button.tagName === 'A') {
      if (button.dataset.lang === language.now) button.setAttribute('aria-current', 'true');
      else button.removeAttribute('aria-current');
    } else button.setAttribute('aria-pressed', String(button.dataset.lang === language.now));
  }
  document.title = chinese ? zh.title : TITLE;
  if (remember) try { localStorage.setItem(KEY, language.now); } catch { /* private mode */ }
  listeners.forEach((listener) => listener());
}

export function startLanguage() {
  const asked = new URLSearchParams(location.search).get('lang');
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch { /* private mode */ }
  // The static site publishes one page per language (/en/, /zh/). There the page
  // decides the language and the choices are plain links; the root page sends a
  // reader who asked for Chinese to /zh/.
  const fixed = document.documentElement.dataset.page;
  if (fixed === 'en' || fixed === 'zh') {
    const wanted = /^(en|zh)/.test(asked || '') ? asked.slice(0, 2) : saved;
    if ('root' in document.documentElement.dataset && wanted === 'zh') {
      location.replace('/zh/' + location.hash);
      return;
    }
    setLanguage(fixed, false);
    for (const link of document.querySelectorAll('a[data-lang]')) link.addEventListener('click', () => {
      try { localStorage.setItem(KEY, link.dataset.lang); } catch { /* private mode */ }
    });
    return;
  }
  setLanguage(/^(en|zh)/.test(asked || '') ? asked.slice(0, 2) : saved || 'en', false);
  for (const button of document.querySelectorAll('[data-lang]')) button.addEventListener('click', () => setLanguage(button.dataset.lang));
}
