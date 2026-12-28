import { useState } from 'react';
import { ShieldCheck } from 'lucide-react';
import { apiFetch, type ServerItem } from './api';

type Usage = {count:number;last:number;address:string;sources:Record<string,number>};
type Report = {keys:Record<string,Usage>;unmatched:number;limited:boolean;lines:number};
type Entry = {fingerprint:string;name:string;status:string};
type Props = {
  server:ServerItem;
  scope:string;
  entries:Entry[];
  ask:(opts:{title:string;message:string;confirmText:string;onConfirm:()=>Promise<void>})=>void;
};

export function auditNote(scope:string, fp:string) {
  return localStorage.getItem('kd.key-owner.' + scope + '.' + fp) || '';
}

function Note({scope,fp}:{scope:string;fp:string}) {
  const [text,setText]=useState(()=>auditNote(scope,fp));
  const [status,setStatus]=useState('');
  return <div className="flex items-center gap-2 mt-2">
    <input className="border rounded px-2 py-1.5 min-w-0 flex-1 max-w-sm" aria-label="归属备注"
      placeholder="归属或用途，例如日志备份任务" maxLength={100} value={text}
      onChange={e=>{setText(e.target.value);setStatus('')}}/>
    <button className="text-blue-700" onClick={()=>{
      try {
        const key='kd.key-owner.'+scope+'.'+fp;
        if(text.trim()) localStorage.setItem(key,text.trim());
        else localStorage.removeItem(key);
        setStatus('已保存到本机');
      } catch {setStatus('无法写入本地存储')}
    }}>保存备注</button>
    <span role="status">{status}</span>
  </div>;
}

export default function KeyAudit({server,scope,entries,ask}:Props) {
  const [report,setReport]=useState<Report>();
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [checked,setChecked]=useState(0);
  const [query,setQuery]=useState('');
  const [days,setDays]=useState<7|30|90>(7);
  const target=server.username+'@'+server.host+':'+server.port;
  const authorized=new Map(entries.filter(k=>k.status!=='invalid').map(k=>[k.fingerprint,k.name]));
  const all=[...new Set([...authorized.keys(),...Object.keys(report?.keys||{})])];
  const shown=all.filter(fp=>[fp,authorized.get(fp),auditNote(scope,fp),...Object.keys(report?.keys[fp]?.sources||{})]
    .join(' ').toLowerCase().includes(query.trim().toLowerCase()));
  const read=()=>ask({
    title:'读取 SSH 登录日志',
    message:target+'\n将建立一次 SSH 连接，只读查询最近 '+days+' 天的 systemd 日志。此次连接本身可能产生登录记录。不会提权、修改授权或保存原始日志。',
    confirmText:'确认读取',
    onConfirm:async()=>{
      setBusy(true);setError('');setReport(undefined);
      try {
        const result=await apiFetch<Report>('/api/v1/servers/'+server.id+'/key-audit',{
          method:'POST',body:JSON.stringify({expected_target:target,days})
        });
        setReport(result);setChecked(Date.now());
      } catch(e) {setError(e instanceof Error?e.message:'日志读取失败')}
      finally {setBusy(false)}
    }
  });

  return <details className="border rounded-xl bg-white p-5 text-xs">
    <summary className="cursor-pointer font-semibold text-sm text-blue-800"><ShieldCheck size={15} className="inline mr-1"/>公钥安全审计</summary>
    <div className="mt-3 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="leading-5 text-slate-600">
          <strong>{target}</strong> · 最近 {days} 天，最多读取全机最近 10,000 条公钥成功记录。<br/>
          按账号和指纹匹配，来源 IP 不能证明人员身份。未匹配不代表从未使用或可安全撤销。
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <div className="inline-flex items-center bg-slate-100 rounded-lg p-0.5">
            {([7,30,90] as const).map(d=><button key={d} type="button" disabled={busy} onClick={()=>setDays(d)}
              className={'px-2 py-1 rounded-md transition-colors '+(days===d?'bg-white text-slate-900 font-medium shadow-sm':'text-slate-500 hover:text-slate-800')}>
              {d} 天
            </button>)}
          </div>
          <button className="kd-action primary shrink-0" disabled={busy} onClick={read}>{busy?'读取中…':'读取登录日志'}</button>
        </div>
      </div>
      {error && <div role="alert" className="text-red-700">{error}</div>}
      {!entries.length && <p>请使用「实时扫描服务器」核对当前授权列表。日志中的密钥不一定仍已授权。</p>}
      {entries.some(e=>e.status==='invalid') && <p className="text-amber-800">有无法解析的授权行，未纳入匹配。</p>}
      {report && <div role="status" className="text-slate-600 leading-5">
        {new Date(checked).toLocaleString()} · 本账号匹配 {Object.values(report.keys).reduce((n,k)=>n+k.count,0)} 次
        {report.lines===0 && ' · 没有可读取的匹配日志，请核对日志留存和权限'}
        {report.limited && ' · 达到记录上限，结果可能不完整'}
        {!!report.unmatched && ' · '+report.unmatched+' 条记录无法解析'}
      </div>}
      {!!all.length && <input aria-label="筛选审计记录" placeholder="搜索名称、指纹、备注或来源 IP" className="w-full rounded border px-3 py-2"
        value={query} onChange={e=>setQuery(e.target.value)}/>}
      <div className="max-h-96 overflow-auto space-y-2">
        {shown.slice(0,100).map(fp=>{
          const data=report?.keys[fp];
          return <article key={fp} className="bg-white border rounded-lg p-3 space-y-1.5">
            <div className="font-semibold">{authorized.get(fp)||'仅日志中出现 · 请核对授权列表'}</div>
            <div className="font-mono break-all text-slate-500 select-text">{fp}</div>
            {data ? <>
              <div>成功 {data.count} 次 · 最近 {new Date(data.last*1000).toLocaleString()} · {data.address}</div>
              {checked-data.last*1000>=30*86400000 && <div className="text-amber-700">最近一次可见记录距今至少 30 天，请复核用途</div>}
              <details><summary className="cursor-pointer text-blue-700">来源 IP（{Object.keys(data.sources).length}）</summary>
                {Object.entries(data.sources).map(([ip,n])=><div key={ip}>{ip} · {n} 次</div>)}
              </details>
            </> : <p>{report?'可见日志中未匹配':'尚无审计结果'}</p>}
            <Note scope={scope} fp={fp}/>
          </article>
        })}
        {shown.length>100 && <p>仅显示前 100 项，请进一步筛选。</p>}
        {!!all.length && !shown.length && <p>未找到匹配结果</p>}
      </div>
    </div>
  </details>;
}
