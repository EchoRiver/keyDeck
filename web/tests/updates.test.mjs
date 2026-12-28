import { test } from 'node:test';
import assert from 'node:assert/strict';
import { newerRelease, newerReleaseFromChecksums, checkRelease } from '../src/updates.ts';

const item = tag => ({ tag_name: tag, assets: [{name:'KeyDeck-' + tag + '-windows-x64-setup.exe'}] });

test('compare numeric versions without offering downgrades', () => {
  assert.equal(newerRelease('0.9.9',item('v0.10.0')), 'v0.10.0');
  assert.equal(newerRelease('1.2.3',item('v1.2.3')), null);
  assert.equal(newerRelease('1.0.0',item('v0.99.99')), null);
});
test('ignore incomplete, draft and nonstable releases', () => {
  for (const release of [{tag_name:'v2.0.0'},item('v2.0.0-beta'),{...item('v2.0.0'),draft:true},{...item('v2.0.0'),prerelease:true}])
    assert.throws(() => newerRelease('1.0.0',release));
});
test('check only public release metadata, handle rate limits and missing releases', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(item('v1.1.0')));
  const signal = new AbortController().signal;
  assert.equal(await checkRelease('1.0.0',signal),'v1.1.0');
  const [url, opts] = fetch.mock.calls[0].arguments;
  assert.equal(url,'https://api.github.com/repos/EchoRiver/keyDeck/releases/latest');
  assert.equal(opts.credentials,'omit');
  assert.equal(opts.referrerPolicy,'no-referrer');
  for (const status of [403,404,429,503]) {
    fetch.mock.mockImplementation(async () => new Response(null,{status}));
    await assert.rejects(checkRelease('1.0.0',signal));
  }
});
test('prefer release checksums feed to bypass GitHub API rate limits', async t => {
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 403 }));
  const signal = new AbortController().signal;
  const sums = '8c42ff90  KeyDeck-v0.1.2-windows-x64-setup.exe\na2296cf0  KeyDeck-v0.1.2-windows-x64.exe\n';
  assert.equal(newerReleaseFromChecksums('0.1.1', sums), 'v0.1.2');
  assert.equal(newerReleaseFromChecksums('0.1.2', sums), null);
  assert.equal(await checkRelease('0.1.1', signal, async () => sums), 'v0.1.2');
  assert.equal(fetch.mock.callCount(), 0);
});
