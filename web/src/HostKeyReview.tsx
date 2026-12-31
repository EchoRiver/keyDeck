import React, { useEffect, useRef, useState } from 'react';
import { Clock, Fingerprint, ShieldAlert, ShieldCheck } from 'lucide-react';

export type TrustRequest = {
  id: string;
  key: { host: string; fingerprint: string; algorithm: string; other_keys: boolean };
  expiresAt: number;
};

export function parseRequest(message: unknown): TrustRequest | undefined {
  if (!message || typeof message !== 'object') return;
  const value = message as Record<string,unknown>;
  if (value.type !== 'host_key' || typeof value.id !== 'string' || !/^[a-f0-9]{36}$/.test(value.id)
      || typeof value.timeout !== 'number' || !Number.isInteger(value.timeout) || value.timeout < 1 || value.timeout > 90) return;
  const key = value.key as TrustRequest['key'];
  if (!key || typeof key.host !== 'string' || key.host.length > 512 || !key.host
      || typeof key.fingerprint !== 'string' || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(key.fingerprint)
      || typeof key.algorithm !== 'string' || !/^[a-z0-9-]{1,40}$/i.test(key.algorithm)
      || typeof key.other_keys !== 'boolean') return;
  return {id: value.id, key, expiresAt: Date.now() + value.timeout * 1000};
}

export function HostKeyReview({request, target, focused, decide}: {
  request: TrustRequest;
  target: string;
  focused: boolean;
  decide: (id: string, approve: boolean) => void;
}) {
  const [manual, setManual] = useState(false);
  const [expected, setExpected] = useState('');
  const [seconds, setSeconds] = useState(() => Math.ceil((request.expiresAt - Date.now()) / 1000));
  const cancel = useRef<HTMLButtonElement>(null);
  const key = request.key;
  const match = expected.trim() === key.fingerprint;
  const checked = expected.trim() ? match : manual;

  useEffect(() => {
    if (focused) cancel.current?.focus({ preventScroll: true });
  }, [focused]);
  useEffect(() => {
    const timer = window.setInterval(() => {
      setSeconds(Math.max(0, Math.ceil((request.expiresAt - Date.now()) / 1000)));
    }, 500);
    return () => window.clearInterval(timer);
  }, [request.expiresAt]);
  // 倒计时归零时自动按“取消”处理，避免指纹弹窗停留在 0 秒且无法继续
  const expiredNotified = useRef(false);
  useEffect(() => {
    if (seconds > 0 || expiredNotified.current) return;
    expiredNotified.current = true;
    decide(request.id, false);
  }, [seconds, request.id, decide]);

  return <div className="absolute inset-0 z-30 flex overflow-y-auto bg-slate-950/75 p-3">
    <section role="dialog" aria-label="核对主机指纹" className="m-auto w-full max-w-[490px] min-w-0 rounded-xl border border-slate-600 bg-[#102034] shadow-xl text-slate-200">
      <div className="flex flex-wrap gap-2 items-center px-5 py-4 border-b border-slate-700">
        <Fingerprint size={19} className="text-sky-400"/>
        <h2 className="text-sm font-semibold text-white">核对主机指纹</h2>
        <span className="flex ml-auto items-center gap-1 text-amber-300 tabular-nums"><Clock size={13}/>{seconds} 秒后取消</span>
      </div>
      <div className="p-5 space-y-4">
        <div className="space-y-1">
          <p className="text-slate-400 break-all">连接目标 · {target}</p>
          <p className="mono text-sm text-white break-all">{key.host}</p>
        </div>
        {key.other_keys && <p className="text-amber-300">此主机已有其他类型的密钥。请先向管理员核实新增密钥的原因。</p>}
        <div className="rounded-lg bg-[#081727] border border-slate-700 p-3 space-y-1.5">
          <span className="text-xs text-slate-400">{key.algorithm} 主机公钥</span>
          <p className="mono select-all break-all text-sky-200 text-[13px] leading-5">{key.fingerprint}</p>
        </div>
        <p className="leading-5">请与云控制台或管理员提供的指纹核对。确认后 OpenSSH 会尝试将这把主机密钥保存到本机 known_hosts。</p>
        <input className="w-full rounded-md border border-slate-600 bg-[#081727] text-white px-3 py-2 mono focus:border-sky-400 outline-none"
          aria-label="预期主机指纹" placeholder="粘贴独立获取的 SHA256 指纹比对（可选）"
          autoComplete="off" spellCheck={false} value={expected} maxLength={128}
          onChange={e => { setExpected(e.target.value); setManual(false); }}/>
        {expected.trim() ? <p role="status" className={'flex gap-2 items-center ' + (match ? 'text-emerald-300' : 'text-red-300')}>
          {match ? <ShieldCheck size={16}/> : <ShieldAlert size={16}/>}
          {match ? '指纹一致' : '指纹不一致，请取消并核实目标主机。'}
        </p> : <label className="flex items-center gap-2 cursor-pointer">
          <input type="checkbox" checked={manual} onChange={e=>setManual(e.target.checked)}/>我已通过独立渠道核对完整指纹
        </label>}
      </div>
      <div className="flex justify-end flex-wrap gap-2 px-5 py-3 border-t border-slate-700">
        <button ref={cancel} onClick={() => decide(request.id,false)} className="py-2 px-3 hover:bg-slate-700 border border-slate-600 rounded-md">取消连接</button>
        <button disabled={!checked || seconds <= 0} onClick={() => decide(request.id,true)} className="py-2 px-3 rounded-md bg-blue-600 text-white disabled:opacity-40 hover:bg-blue-500">信任并继续</button>
      </div>
    </section>
  </div>;
}
