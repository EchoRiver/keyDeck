const stable = /^(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})$/;

export function newerRelease(current: string, release: {
  tag_name?: string; draft?: boolean; prerelease?: boolean; assets?: {name:string}[]
}) {
  const tag = release.tag_name;
  if (!stable.test(current) || typeof tag !== 'string' || !tag.startsWith('v')
    || !stable.test(tag.slice(1)) || release.draft || release.prerelease) {
    throw new Error('未找到可识别的正式版本');
  }
  const next = tag.slice(1).split('.').map(Number);
  const local = current.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if (next[i] < local[i]) return null;
    if (next[i] > local[i]) {
      if (!release.assets?.some(a => a.name === 'KeyDeck-' + tag + '-windows-x64-setup.exe')) {
        throw new Error('新版安装包尚未就绪，请稍后再试');
      }
      return tag;
    }
  }
  return null;
}

export async function checkRelease(current: string, signal: AbortSignal) {
  const response = await fetch('https://api.github.com/repos/EchoRiver/keyDeck/releases/latest', {
    signal, credentials: 'omit', referrerPolicy: 'no-referrer', cache: 'no-store',
  });
  if (response.status === 404) throw new Error('暂未找到公开的正式版本');
  if (response.status === 403 || response.status === 429) throw new Error('GitHub 暂时限制访问，请稍后再试');
  if (!response.ok) throw new Error('无法读取 GitHub 版本信息');
  return newerRelease(current, await response.json());
}
