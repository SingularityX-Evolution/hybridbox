import { DocsLayout } from 'fumadocs-ui/layouts/docs';
import { source } from '@/lib/source';
import { layoutOptions } from '@/lib/layout';
import type { ReactNode } from 'react';

export default function Layout({ children }: { children: ReactNode }) {
  return <DocsLayout {...layoutOptions} tree={source.getPageTree()} sidebar={{ defaultOpenLevel: 1 }}>{children}</DocsLayout>;
}
