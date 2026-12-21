import { RootProvider } from 'fumadocs-ui/provider/next';
import type { ReactNode } from 'react';
import type { Metadata } from 'next';
import './global.css';

export const metadata: Metadata = {
  title: { default: 'Hybridbox 文档', template: '%s · Hybridbox' },
  description: '本地 Mac、Linux 与云端算力的统一 Sandbox：指南、CLI 和真实 API 契约。',
};

export default function Layout({ children }: { children: ReactNode }) {
  return <html lang="zh-CN" suppressHydrationWarning>
    <body className="flex min-h-screen flex-col">
      <RootProvider theme={{ defaultTheme: 'dark' }}>{children}</RootProvider>
    </body>
  </html>;
}
