import type { BaseLayoutProps } from 'fumadocs-ui/layouts/shared';

export const layoutOptions: BaseLayoutProps = {
  nav: {
    title: <span className="docs-brand"><span aria-hidden="true">▱</span> hybridbox <small>DOCS</small></span>,
  },
  links: [
    { text: '快速开始', url: '/docs/quickstart', active: 'url' },
    { text: 'API 参考', url: '/docs/api', active: 'nested-url' },
    { text: '本地控制台 ↗', url: 'http://127.0.0.1:4180/', external: true },
  ],
};
