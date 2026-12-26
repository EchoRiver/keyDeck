import { readFileSync, writeFileSync } from 'node:fs';

const tag = process.env.GITHUB_REF_NAME ?? '';
if (!/^v(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/.test(tag)
    || tag.slice(1).split('.').some(part => Number(part) > 65535)) {
  throw new Error('Expected a stable Windows version tag such as v0.1.1');
}
const path = 'src-tauri/tauri.conf.json';
const config = JSON.parse(readFileSync(path, 'utf8'));
config.version = tag.slice(1);
delete config.build.beforeBuildCommand;
writeFileSync(path, JSON.stringify(config, null, 2) + '\n');
console.log('KeyDeck', config.version);
