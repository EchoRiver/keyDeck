import { useEffect, useRef, useState } from 'react';
import { getVersion } from '@tauri-apps/api/app';
import { invoke } from '@tauri-apps/api/core';
import { check as checkTauriUpdate, type Update } from '@tauri-apps/plugin-updater';
import { relaunch } from '@tauri-apps/plugin-process';
import { ArrowUpCircle, X } from 'lucide-react';
import { checkRelease } from './updates';

const day = 86400000;
const autoKey = 'kd.updates.enabled';

export default function UpdateNotice() {
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState<string | null>(null);
  const [message, setMessage] = useState('');
  const [visible, setVisible] = useState(false);
  const [busy, setBusy] = useState(false);
  const [installing, setInstalling] = useState(false);
  const [progress, setProgress] = useState<number | null>(null);
  const [canAutoInstall, setCanAutoInstall] = useState(false);
  const [auto, setAuto] = useState(() => localStorage.getItem(autoKey) !== 'off');
  const pending = useRef<AbortController | null>(null);
  const updateRef = useRef<Update | null>(null);

  function releasePendingUpdate() {
    const old = updateRef.current;
    updateRef.current = null;
    setCanAutoInstall(false);
    if (old) void old.close().catch(() => {});
  }

  async function check(version: string, manual: boolean) {
    if (!version || pending.current || installing) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setMessage('');
    setProgress(null);
    const timer = window.setTimeout(() => request.abort(), 15000);
    try {
      let tag: string | null = null;
      let signedUpdate: Update | null = null;

      try {
        signedUpdate = await checkTauriUpdate({ timeout: 12000 });
        if (signedUpdate) {
          tag = signedUpdate.version.startsWith('v') ? signedUpdate.version : 'v' + signedUpdate.version;
        }
      } catch {
        // Signed latest.json unavailable (e.g. older release); fall back to Release CDN checksums
        tag = await checkRelease(version, request.signal, () =>
          invoke<string>('fetch_latest_release_checksums'),
        );
      }

      releasePendingUpdate();
      if (signedUpdate) {
        updateRef.current = signedUpdate;
        setCanAutoInstall(true);
      }
      setNext(tag);
      setMessage(tag ? '' : '已是最新版本');
      localStorage.setItem('kd.updates.checked.' + version, String(Date.now()));
      if (tag && (manual || localStorage.getItem('kd.updates.skip') !== tag)) setVisible(true);
    } catch (error) {
      setMessage(error instanceof Error && error.name === 'Error' ? error.message : '检查失败，请确认网络连接后重试');
    } finally {
      clearTimeout(timer);
      pending.current = null;
      setBusy(false);
    }
  }

  async function installUpdate() {
    const upd = updateRef.current;
    if (!upd || installing) return;
    setInstalling(true);
    setProgress(0);
    setMessage('正在下载签名更新包…');
    try {
      let total = 0;
      let downloaded = 0;
      await upd.downloadAndInstall((event) => {
        if (event.event === 'Started') {
          total = event.data.contentLength || 0;
          downloaded = 0;
          setProgress(0);
        } else if (event.event === 'Progress') {
          downloaded += event.data.chunkLength;
          if (total > 0) {
            setProgress(Math.min(100, Math.round((downloaded / total) * 100)));
          }
        } else if (event.event === 'Finished') {
          setProgress(100);
          setMessage('签名校验通过，正在安装并重启…');
        }
      });
      await relaunch();
    } catch (error) {
      setInstalling(false);
      setProgress(null);
      setMessage(
        error instanceof Error && error.message
          ? `自动更新失败：${error.message}`
          : '自动更新失败，可点击「查看发布页」手动下载',
      );
    }
  }

  useEffect(() => {
    getVersion().then(setCurrent).catch(() => setMessage('无法读取本机版本'));
    return () => {
      pending.current?.abort();
      releasePendingUpdate();
    };
  }, []);

  useEffect(() => {
    if (!current || !auto) return;
    function due() {
      const last = Number(localStorage.getItem('kd.updates.checked.' + current));
      if (!last || Date.now() - last >= day || last > Date.now()) void check(current, false);
    }
    const timer = window.setTimeout(due, 5000);
    const interval = window.setInterval(due, day);
    return () => { clearTimeout(timer); clearInterval(interval); };
  }, [current, auto]);

  return <>
    <button type="button" title="检查更新" aria-expanded={visible}
      className="flex items-center gap-1 px-2 h-7 text-xs rounded hover:bg-slate-700"
      onClick={() => setVisible(!visible)}>
      <ArrowUpCircle size={15} className={next ? 'text-emerald-400' : 'text-slate-400'}/>
      {next || (current && 'v' + current)}
    </button>
    {visible && <section aria-label="软件更新" role="dialog" onKeyDown={e => {
      if (e.key === 'Escape' && !installing) setVisible(false);
    }} className="fixed z-[100] top-12 right-3 w-80 p-4 rounded-xl shadow-xl bg-white border text-slate-800 text-sm space-y-3">
      <div className="flex justify-between items-center">
        <strong>{next ? '发现新版本 ' + next : '软件更新'}</strong>
        <button aria-label="关闭更新提示" disabled={installing} onClick={() => setVisible(false)}><X size={16}/></button>
      </div>
      <p className="text-xs text-slate-500">当前版本 {current || '未知'} · Windows x64</p>
      <p role="status">{busy ? '正在检查更新…' : message || (next ? '请先保存工作并结束传输，确认后将自动校验签名并更新重启。' : '从 GitHub 获取最新正式版。')}</p>
      {installing && progress !== null && (
        <div className="space-y-1">
          <div className="h-1.5 w-full rounded-full bg-slate-100 overflow-hidden">
            <div className="h-full bg-blue-600 transition-all duration-150" style={{ width: `${progress}%` }} />
          </div>
          <div className="text-[11px] text-slate-400 text-right tabular-nums">{progress}%</div>
        </div>
      )}
      <label className="flex gap-2 items-center text-xs">
        <input type="checkbox" checked={auto} disabled={installing} onChange={e => {
          localStorage.setItem(autoKey, e.target.checked ? 'on' : 'off');
          setAuto(e.target.checked);
        }}/>每天自动检查更新
      </label>
      <div className="flex gap-2 justify-end">
        {next && !installing && <button className="kd-action" onClick={() => {
          localStorage.setItem('kd.updates.skip', next); setVisible(false);
        }}>跳过此版本</button>}
        {!next && <button className="kd-action" disabled={busy || !current} onClick={() => void check(current, true)}>检查更新</button>}
        {next && canAutoInstall ? (
          <button className="kd-action primary" disabled={installing} onClick={() => void installUpdate()}>
            {installing ? '更新中…' : '立即更新'}
          </button>
        ) : (
          <button className="kd-action primary" disabled={installing} onClick={() => invoke('open_releases')
            .catch(() => setMessage('无法打开浏览器，请在 GitHub 查看 EchoRiver/keyDeck 的 Releases'))}>查看发布页</button>
        )}
      </div>
    </section>}
  </>;
}
