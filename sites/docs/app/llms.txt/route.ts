import { listDocs, docUrl } from '@/lib/docs-text';
export const dynamic = 'force-static';
export async function GET() {
  const lines = (await listDocs()).map(page => {
    const title = page.raw.match(/^title: (.+)$/m)?.[1] || page.path;
    const description = page.raw.match(/^description: (.+)$/m)?.[1] || '';
    return `- [${title}](${docUrl(page.path)}): ${description}`;
  });
  return new Response('# Hybridbox\n\n> 自有 Mac、Linux 与云端节点的 Sandbox 文档。当前实现与待验能力分开说明。\n\n' + lines.join('\n') + '\n\n完整文本: /llms-full.txt\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}
