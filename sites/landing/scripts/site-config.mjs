// Paths and the landing page texts, shared by site.mjs and check-site.mjs.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const LANDING = join(here, '..');
export const DIST = join(LANDING, 'dist');
export const STATIC = join(LANDING, 'static');
export const DEFAULT_OUT = join(LANDING, 'out');

export const TEXT = {
  en: {
    title: 'Hybridbox — Self-hosted microVM sandboxes for AI coding agents · Share one computer, use a whole cluster',
    description: 'MIT-licensed, self-hosted microVM sandboxes for AI coding agents. Pool the Linux (Firecracker) and Apple Silicon Mac machines your team owns under one control plane with a single hbx CLI.',
    locale: 'en_US', htmlLang: 'en',
  },
  zh: {
    title: 'Hybridbox — 自托管的 AI 编程 Agent 微虚机沙箱 · 共享一台电脑，用上整个集群',
    description: 'MIT 开源、可自托管的 AI 编程 Agent 微虚机沙箱。用一个 hbx CLI 和一个控制面，把团队自有的 Linux（Firecracker）与 Apple Silicon Mac 机器组成沙箱池。',
    locale: 'zh_CN', htmlLang: 'zh-CN',
  },
};

const DOCS_PKG = JSON.parse(readFileSync(join(LANDING, '..', 'docs', 'package.json'), 'utf8'));
if (typeof DOCS_PKG.version !== 'string' || !/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(DOCS_PKG.version)) {
  throw new Error(`invalid version in sites/docs/package.json: ${DOCS_PKG.version}`);
}
export const VERSION = DOCS_PKG.version;
export const RELEASE_DATE = '2026-12-27';
