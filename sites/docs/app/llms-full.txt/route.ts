import { listDocs, docUrl } from '@/lib/docs-text';
export const dynamic = 'force-static';
export async function GET() {
  const pages = await listDocs();
  return new Response(pages.map(page => `Source: ${docUrl(page.path)}\n\n${page.raw}`).join('\n\n---\n\n'), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}
