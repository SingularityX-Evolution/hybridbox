import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function listDocs(dir = join(process.cwd(), 'content/docs'), prefix = ''): Promise<{ path: string; raw: string }[]> {
  const files = await readdir(dir, { withFileTypes: true });
  const pages = [];
  for (const file of files.sort((a, b) => a.name.localeCompare(b.name))) {
    if (file.isDirectory()) pages.push(...await listDocs(join(dir, file.name), `${prefix}${file.name}/`));
    else if (file.name.endsWith('.mdx')) pages.push({ path: prefix + file.name, raw: await readFile(join(dir, file.name), 'utf8') });
  }
  return pages;
}
export function docUrl(path: string) { return '/docs/' + path.replace(/(^|\/)index\.mdx$/, '').replace(/\.mdx$/, ''); }
