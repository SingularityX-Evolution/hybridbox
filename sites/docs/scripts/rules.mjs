// Content rules shared by the docs check and the published-site check.
import { createHash } from 'node:crypto';

// Stale or internal wording that must never be published again.
export const FORBIDDEN = [
  [/juicefs/i, 'stale storage product name'],
  [/公司\s*IdP/i, 'internal identity-provider wording'],
  [/研究员/, 'internal audience wording'],
  [/example\.com/i, 'placeholder domain'],
  [/验收另行完成/, 'stale runtime acceptance wording'],
  [/当前没有环境克隆接口/, 'stale roadmap wording'],
];

// SHA-256 digests of lower-case words that must not appear anywhere (private
// names). Only digests are stored, so this file does not contain the words.
const PRIVATE = new Set(['db14537cff3a9af81504d3ba27189838428af8cc4b0cf6823fc54194d437842c']);

// Benchmark thresholds are targets until hardware results are published. A line
// that quotes one must say so.
const THRESHOLD = /(≥\s*50\s*%|at least 50%|至少快 50%|1\.5\s*s\b|1\.5 秒|1,500\s*ms|under 15%|低于完整大小的 15%|<\s*15\s*%)/i;
const TARGET_WORD = /target|threshold|目标|阈值/i;

export function problems(text, file) {
  const found = [];
  for (const [pattern, why] of FORBIDDEN) {
    const match = text.match(pattern);
    if (match) found.push(`${file}: ${why}: "${match[0]}"`);
  }
  for (const word of new Set(text.toLowerCase().match(/[a-z][a-z0-9]{3,}/g) || [])) {
    if (PRIVATE.has(createHash('sha256').update(word).digest('hex'))) found.push(`${file}: private name`);
  }
  for (const line of text.split('\n')) {
    if (THRESHOLD.test(line) && !TARGET_WORD.test(line)) found.push(`${file}: benchmark threshold without "target": ${line.trim().slice(0, 120)}`);
  }
  return found;
}
