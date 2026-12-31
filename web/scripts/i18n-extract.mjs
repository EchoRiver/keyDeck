// 扫描 src 下的可翻译文案，生成待翻译清单与缺失词条报告：
//   node scripts/i18n-extract.mjs [--out <path>]
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { transformSource } from '../i18n-plugin.mjs';

const webRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const srcRoot = path.join(webRoot, 'src');
const outArgIndex = process.argv.indexOf('--out');
const outFile = outArgIndex > 0 ? process.argv[outArgIndex + 1] : '';

const files = fs.readdirSync(srcRoot)
  .filter((name) => /\.(tsx?|jsx?)$/.test(name) && name !== 'i18n.ts')
  .sort();

const keys = new Map();
for (const file of files) {
  const full = path.join(srcRoot, file);
  const code = fs.readFileSync(full, 'utf8');
  const { keys: found } = transformSource(code, full, { collectOnly: true });
  for (const item of found) {
    if (!keys.has(item.key)) keys.set(item.key, { key: item.key, file: item.file, line: item.line, refs: 0 });
    keys.get(item.key).refs += 1;
  }
}

const catalogPath = path.join(srcRoot, 'locales', 'en.json');
const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
const missing = [...keys.values()].filter((item) => !Object.prototype.hasOwnProperty.call(catalog, item.key));

console.log(`files=${files.length} keys=${keys.size} translated=${keys.size - missing.length} missing=${missing.length}`);
if (outFile) {
  fs.writeFileSync(outFile, JSON.stringify({ total: keys.size, keys: [...keys.values()].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line) }, null, 2));
  console.log(`written ${outFile}`);
}
if (process.argv.includes('--missing')) {
  for (const item of missing) console.log(`${item.file}:${item.line}\t${JSON.stringify(item.key)}`);
}
