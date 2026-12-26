import React, {useState} from 'react';
import { X } from 'lucide-react';
import { apiFetch, type ServerItem, type SnippetItem } from './api';
import { endpoint } from './Hosts';

interface Result {
  ok: boolean;
  command: string;
  exit_code: number;
  duration_ms: number;
  output: string;
  history_saved: boolean;
}
interface Props {
  servers: ServerItem[];
  snippet: SnippetItem;
  close:()=>void;
  reload:()=>void;
  confirm:(opts:{title:string;message:string;confirmText:string;danger:boolean;onConfirm:()=>Promise<void>})=>void;
}
export function RunCommand({servers,snippet,close,reload,confirm}: Props) {
  const [id,setId]=useState('');
  const [values,setValues]=useState<Record<string,string>>({});
  const [busy,setBusy]=useState(false);
  const [result,setResult]=useState<Result>();
  const [error,setError]=useState('');
  const keys=Array.from(new Set(Array.from(snippet.command.matchAll(/\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g),m=>m[1])));
  const target=servers.find(s=>s.id===id);
  const command=snippet.command.replace(/\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g,(original,k)=>Object.prototype.hasOwnProperty.call(values,k)?values[k]:original);
  const valid=keys.every(k=>Object.prototype.hasOwnProperty.call(values,k) && /^[A-Za-z0-9][A-Za-z0-9_.@/:\+%=,-]*$/.test(values[k]));
  function reset() {setError(''); setResult(undefined);}
  async function execute() {
    if (!target || !valid || busy) return;
    setBusy(true); reset();
    try {
      const res=await apiFetch<Result>('/api/v1/snippets/'+snippet.id+'/run',{
        method:'POST',body:JSON.stringify({server_id:id, expected_target:target.username+'@'+target.host+':'+target.port, confirmed:true, expected_command:snippet.command, variables:values})
      });
      setResult(res);
      reload();
    }catch(e:any){setError(e.message || '未能确认执行结果，请核对远端状态后再重试。');}
    finally {setBusy(false);}
  }
  return <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
    <section role="dialog" aria-label="运行命令" className="w-full max-w-xl bg-white rounded-xl p-5 space-y-4 shadow-xl text-[13px] max-h-[90vh] overflow-auto">
      <header className="flex justify-between font-semibold text-base"><span>{snippet.name}</span>
        <button disabled={busy} title="关闭" onClick={close}><X size={16}/></button></header>
      <select className="w-full p-2 border rounded-lg" value={id} disabled={busy} onChange={e=>{setId(e.target.value);reset();}}>
        <option value="">选择目标主机和登录账号</option>
        {servers.map(s=><option key={s.id} value={s.id}>{s.name} · {endpoint(s)}</option>)}
      </select>
      {keys.map(k=><label className="block" key={k}>{k}<input disabled={busy} className="w-full p-2 border rounded-lg mt-1" autoComplete="off"
        value={Object.prototype.hasOwnProperty.call(values,k)?values[k]:''} onChange={e=>{setValues({...values,[k]:e.target.value});reset();}}/></label>)}
      {!valid && <p className="text-amber-700">变量值需以字母或数字开头，仅支持单个参数，不支持空格和引号。</p>}
      <pre className="mono text-xs bg-slate-900 text-white p-4 rounded-lg overflow-auto max-h-40">{command}</pre>
      <div className="flex gap-4 items-center justify-between">
        <p className="text-xs text-slate-500">使用独立 SSH 连接执行，命令模板将写入历史。请勿填写敏感信息。</p>
        <button className="kd-action primary" disabled={busy||!target||!valid} onClick={()=>target && confirm({
          title:snippet.risk_level==='danger'?'确认执行高风险命令':'确认远程执行',
          message:target.name+' · '+endpoint(target)+'\n\n'+command,confirmText:'确认执行',danger:true,onConfirm:execute
        })}>{busy?'正在执行…':'核对并执行'}</button>
      </div>
      {error && <div role="alert" className="text-red-700 break-words">{error}</div>}
      {result && <div role="status">
        <div className={result.ok?'text-emerald-700':'text-red-700'}>{result.ok?'执行成功':'执行失败'} · 退出码 {result.exit_code} · {result.duration_ms} ms</div>
        {!result.history_saved && <div className="text-amber-700">本次记录未保存</div>}
        <pre className="mt-2 mono p-3 bg-slate-100 rounded-lg max-h-60 overflow-auto">{result.output || '无输出'}</pre>
      </div>}
    </section>
  </div>;
}
