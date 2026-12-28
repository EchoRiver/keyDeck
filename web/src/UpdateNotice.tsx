import { useEffect, useRef, useState } from 'react';
import { getVersion } from '@tauri-apps/api/app';
import { invoke } from '@tauri-apps/api/core';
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
  const [auto, setAuto] = useState(() => localStorage.getItem(autoKey) !== 'off');
  const pending = useRef<AbortController | null>(null);

  async function check(version: string, manual: boolean) {
    if (!version || pending.current) return;
    const request = new AbortController();
    pending.current = request;
    setBusy(true);
    setMessage('');
    const timer = window.setTimeout(() => request.abort(), 10000);
    try {
      const tag = await checkRelease(version, request.signal, () =>
        invoke<string>('fetch_latest_release_checksums'),
      );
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

  useEffect(() => {
    getVersion().then(setCurrent).catch(() => setMessage('无法读取本机版本'));
    return () => pending.current?.abort();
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
      if (e.key === 'Escape') setVisible(false);
    }} className="fixed z-[100] top-12 right-3 w-80 p-4 rounded-xl shadow-xl bg-white border text-slate-800 text-sm space-y-3">
      <div className="flex justify-between items-center">
        <strong>{next ? '发现新版本 ' + next : '软件更新'}</strong>
        <button aria-label="关闭更新提示" onClick={() => setVisible(false)}><X size={16}/></button>
      </div>
      <p className="text-xs text-slate-500">当前版本 {current || '未知'} · Windows x64</p>
      <p role="status">{busy ? '正在检查更新…' : message || (next ? '请先保存工作并结束传输，再运行新版安装包。' : '从 GitHub 获取最新正式版。')}</p>
      <label className="flex gap-2 items-center text-xs">
        <input type="checkbox" checked={auto} onChange={e => {
          localStorage.setItem(autoKey, e.target.checked ? 'on' : 'off');
          setAuto(e.target.checked);
        }}/>每天自动检查更新
      </label>
      <div className="flex gap-2 justify-end">
        {next && <button className="kd-action" onClick={() => {
          localStorage.setItem('kd.updates.skip', next); setVisible(false);
        }}>跳过此版本</button>}
        {!next && <button className="kd-action" disabled={busy || !current} onClick={() => void check(current, true)}>检查更新</button>}
        <button className="kd-action primary" onClick={() => invoke('open_releases')
          .catch(() => setMessage('无法打开浏览器，请在 GitHub 查看 EchoRiver/keyDeck 的 Releases'))}>查看发布页</button>
      </div>
    </section>}
  </>;
}
