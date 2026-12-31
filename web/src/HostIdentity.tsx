import React, { useState } from 'react';
import { AlertTriangle, Copy, Fingerprint, RefreshCw, Trash2 } from 'lucide-react';
import { apiFetch, type ServerItem } from './api';

type Entry = { marker:'host'|'authority'|'revoked'; algorithm:string; fingerprint:string };
type Lookup = { host:string; port:number; records:Entry[]; incomplete:boolean };

export function HostIdentity({server, copy, ask, notify}: {
  server:ServerItem;
  copy:(text:string, message:string) => void;
  ask:(options:{title:string;message:string;confirmText?:string;danger?:boolean;onConfirm:()=>void|Promise<void>})=>void;
  notify:(message:string)=>void;
}) {
  const label = { host: '主机公钥', authority: '证书颁发机构', revoked: '已撤销' };
  const [result, setResult] = useState<Lookup>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [removingKey, setRemovingKey] = useState<string | null>(null);

  async function load() {
    setBusy(true);
    setError('');
    setResult(undefined);
    try {
      const response = await apiFetch<Lookup>('/api/v1/servers/'+encodeURIComponent(server.id)+'/host-keys', {cache:'no-store'});
      if (server.host !== response.host || server.port !== response.port) throw new Error('主机地址或端口已变更，请刷新档案后重试。');
      setResult(response);
    } catch (err) {
      setError(err instanceof Error ? err.message : '无法读取本机指纹');
    } finally {
      setBusy(false);
    }
  }

  return <section aria-label="服务器身份" className="min-w-0 bg-white rounded-xl border border-slate-200 p-5 text-xs space-y-3">
    <div className="flex gap-2 items-center flex-wrap">
      <Fingerprint size={17} className="text-blue-600"/>
      <h3 className="font-semibold text-sm">服务器身份</h3>
      <button disabled={busy} onClick={load} className="ml-auto inline-flex gap-1.5 items-center rounded-md text-blue-600 hover:underline disabled:opacity-60">
        {result && <RefreshCw size={13}/>}
        {busy ? '正在读取…' : result ? '刷新指纹' : '查看本机指纹'}
      </button>
    </div>
    <p className="text-slate-500 leading-5">仅查询本机用户目录下的 <span className="mono">.ssh/known_hosts</span>，不会连接服务器。自定义路径、主机别名和系统级记录可能未包含在内。</p>
    {error && <p role="alert" className="text-red-700">{error}</p>}
    {result && <div aria-live="polite" className="space-y-2">
      {!result.records.length && <p className="px-3 py-2 rounded-lg bg-slate-50 text-slate-600">未找到与当前地址及端口匹配的可读记录。</p>}
      {result.records.map(item => {
        const revoked = item.marker === 'revoked';
        return <div key={item.marker+item.fingerprint} className={'border rounded-lg p-3 space-y-2 '+(revoked ? 'bg-red-50 border-red-200 text-red-700' : 'bg-slate-50 border-slate-200 text-slate-700')}>
          <div className="flex items-center gap-1.5 flex-wrap font-medium">
            {revoked && <AlertTriangle size={14}/>}
            {label[item.marker]} <span className="mono text-[11px] font-normal">{item.algorithm}</span>
            <button title="复制指纹" className="ml-auto hover:text-blue-600" onClick={()=>copy(item.fingerprint,'已复制主机指纹')}><Copy size={14}/></button>
            {!revoked && (
              <button title="移除本机记录" aria-label={'移除本机记录 '+item.fingerprint} disabled={removingKey!==null}
                className="hover:text-red-600 disabled:opacity-40"
                onClick={()=>ask({
                  title:'移除本机主机记录',
                  message:`从本机 known_hosts 移除这条记录？\n${server.host}:${server.port}\n${item.fingerprint}\n\n仅在确认服务器已更换密钥或不再使用该主机时移除。原文件会先备份为 known_hosts.keydeck.bak。`,
                  danger:true,
                  confirmText:'移除记录',
                  onConfirm:async()=>{
                    setRemovingKey(item.fingerprint);
                    try{
                      const res=await apiFetch<{message?:string}>(`/api/v1/servers/${encodeURIComponent(server.id)}/host-keys/remove`,{method:'POST',body:JSON.stringify({fingerprint:item.fingerprint})});
                      notify(res.message||'已移除本机主机记录');
                      await load();
                    }catch(err){
                      notify(err instanceof Error?err.message:'无法移除本机主机记录');
                    }finally{
                      setRemovingKey(null);
                    }
                  },
                })}>
                {removingKey===item.fingerprint?<RefreshCw size={13} className="animate-spin"/>:<Trash2 size={14}/>}
              </button>
            )}
          </div>
          <div className="mono break-all select-all">{item.fingerprint}</div>
        </div>;
      })}
      {result.incomplete && <p className="text-amber-700">部分记录无法显示，请核对本机原始文件。</p>}
    </div>}
    <div className="border-t border-slate-100 pt-3 text-slate-600 leading-5">
      首次连接请在内置终端核对指纹。如发现冲突，请通过独立渠道确认服务器是否更换了密钥，保留原有记录。
    </div>
  </section>;
}
