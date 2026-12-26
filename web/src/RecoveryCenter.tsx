import React,{useState} from 'react';
import {ArrowDownLeft,ArrowUpRight,FolderClock,HardDrive,Trash2,X} from 'lucide-react';
import type {ServerItem} from './api';
import {endpoint} from './Hosts';
import {dropCheckpoint,targetKey,type Checkpoint} from './checkpoints';
import {discardUpload} from './transfers';
import {readableError,type Ask} from './serviceChannel';

export function human(n:number|null){
  if(n==null)return '—';
  const i=Math.min(4,Math.floor(Math.log(Math.max(1,n))/Math.log(1024)));
  return (n/1024**i).toFixed(i?1:0)+' '+['B','KB','MB','GB','TB'][i];
}

export async function outputFile(name:string,size:number){
  const picker=window as Window & {showSaveFilePicker?:(o:{suggestedName:string})=>Promise<FileSystemFileHandle>};
  if(picker.showSaveFilePicker)return picker.showSaveFilePicker({suggestedName:name});
  if(size>128*1024*1024)throw new Error('当前环境不支持流式保存，浏览器下载上限为 128 MB。');
}

export function RecoveryCenter({saved,servers,owner,ask,close,notify,forget,restore}:{
  saved:Checkpoint[];servers:ServerItem[];owner:number;ask:Ask;close:()=>void;notify:(message:string)=>void;
  forget:(id:string)=>void;
  restore:(cp:Checkpoint,server:ServerItem,file?:File,sink?:FileSystemFileHandle)=>void;
}){
  const [removing,setRemoving]=useState('');
  const [error,setError]=useState('');
  async function resume(cp:Checkpoint,s:ServerItem,file?:File){
    try{
      setError('');
      const sink=cp.action==='download'?await outputFile(cp.path.split('/').pop()!,cp.size):undefined;
      if(cp.target!==await targetKey(s))throw new Error('主机、账号、端口或跳板机已改变，绑定不一致，请先核实档案。');
      if(cp.action==='upload'&&(!file||file.name!==cp.path.split('/').pop()||file.size!==cp.size||file.lastModified!==cp.localTime))
        throw new Error('本机文件名、大小或修改时间不一致，请选择上传时的原文件。');
      ask({title:cp.downloaded?'保存已下载文件':'确认恢复传输',message:endpoint(s)+'\n'+cp.path+'\n\n'+(cp.downloaded?'文件已完整缓存，将在本机校验后保存，不连接服务器。':
        '校验通过后从 '+human(cp.offset)+' 继续。'+(file?'上传会读取临时文件进行比对，原有目标不会被覆盖。':'源文件变化时会中止恢复。')),
        confirmText:cp.downloaded?'保存到本机':'校验并继续',onConfirm:()=>{restore(cp,s,file,sink);close();}});
    }catch(e){if((e as Error).name!=='AbortError')setError(readableError(e));}
  }
  function remove(cp:Checkpoint,remote?:ServerItem){
    ask({title:remote?'清理上传临时文件':'清除本机断点',danger:true,confirmText:remote?'连接并清理':'仅清除本机记录',
      message:(remote?endpoint(remote)+'\n'+cp.stage+'\n将连接主机，核对临时文件后清理该文件和本机记录。不会删除成品文件。':
        cp.path+'\n将删除本机记录及对应下载缓存，不连接主机。'+(cp.action==='upload'?'如有远程临时文件，需另行清理。':''))+'\n此操作不可撤销。',
      onConfirm:async()=>{
        setRemoving(cp.id);setError('');
        try{
          const clear=async()=>{
            if(remote)await discardUpload(cp,remote,owner,new AbortController().signal);
            await dropCheckpoint(cp.id);
          };
          if(navigator.locks)await navigator.locks.request('keydeck-transfer-'+cp.id,{ifAvailable:true},async lock=>{
            if(!lock)throw new Error('该任务仍在其他窗口中使用。');
            await clear();
          });else await clear();
          forget(cp.id);notify('已清除断点');
        }catch(e){setError(readableError(e));}
        finally{setRemoving('');}
      }});
  }
  return <div className="fixed inset-0 flex bg-slate-950/45 p-6 z-50 items-center justify-center text-xs">
    <section role="dialog" aria-label="传输恢复中心" className="w-full max-w-2xl max-h-full bg-white rounded-2xl shadow-xl overflow-hidden flex flex-col">
      <header className="px-5 py-4 flex items-center gap-2 border-b">
        <FolderClock size={20} className="text-blue-600"/><h2 className="text-base font-bold">传输恢复中心</h2>
        <span className="rounded-full bg-blue-50 text-blue-700 px-2 py-1">{saved.length}</span>
        <button title="关闭恢复中心" disabled={!!removing} className="ml-auto kd-toggle" onClick={close}><X size={17}/></button>
      </header>
      <p className="leading-5 text-slate-600 px-5 py-3 bg-slate-50">只列出本机未完成的传输。重新上传需要选择原文件，下载会重新选择保存位置。确认后才会连接主机。</p>
      {error&&<p role="alert" className="bg-red-50 px-5 py-3 text-red-700">{error}</p>}
      <div className="overflow-y-auto p-5 space-y-3">
        {!saved.length&&<p className="text-center text-slate-500 py-10">暂无待恢复任务</p>}
        {saved.map(cp=>{
          const s=servers.find(x=>x.id===cp.hostId);
          const upload=cp.action==='upload';
          const pct=cp.size?Math.min(cp.offset===cp.size?100:99.9,Math.round(cp.offset*1000/cp.size)/10):0;
          return <article key={cp.id} className="rounded-xl border border-slate-200 p-4 space-y-3">
            <div className="flex gap-2 min-w-0 items-center">
              <span className={'rounded-lg p-2 '+(upload?'text-blue-600 bg-blue-50':'text-emerald-600 bg-emerald-50')}>{upload?<ArrowUpRight size={16}/>:<ArrowDownLeft size={16}/>}</span>
              <div className="min-w-0 flex-1">
                <h3 className="truncate font-semibold text-sm" title={cp.path}>{cp.path.split('/').pop()}</h3>
                <p className="text-slate-500 truncate mt-1">{upload?'上传':'下载'} · {s?s.name+' · '+endpoint(s):'主机档案不可用'}</p>
              </div>
              <span className="text-slate-500">{new Date(cp.updated).toLocaleString()}</span>
            </div>
            <div className="flex items-center gap-3 tabular-nums">
              <div role="progressbar" aria-label="已保存进度" aria-valuenow={pct} className="min-w-0 flex-1 h-1.5 rounded-full bg-slate-100 overflow-hidden"><div className="h-full bg-blue-500 rounded-full" style={{width:pct+'%'}}/></div>
              {human(cp.offset)} / {human(cp.size)} · {pct}%
            </div>
            <div className="font-mono text-slate-500 break-all">{cp.path}</div>
            {cp.stage&&<details className="text-slate-500"><summary className="cursor-pointer">远程临时文件</summary><p className="mt-1 break-all font-mono">{cp.stage}</p></details>}
            <div className="flex items-center gap-2 flex-wrap">
              <button className="kd-toggle hover:text-red-600" disabled={!!removing} onClick={()=>remove(cp)}><Trash2 size={13}/>清除本机记录</button>
              {cp.stage&&s&&<button className="kd-toggle" disabled={!!removing} onClick={()=>remove(cp,s)}>清理远端临时文件</button>}
              <div className="ml-auto"/>
              {s&&(upload?<label className={'kd-action primary cursor-pointer '+(removing?'opacity-50':'')}>
                选择原文件续传<input type="file" aria-label="选择原文件续传" className="sr-only" disabled={!!removing}
                  onChange={e=>{const file=e.target.files?.[0];e.target.value='';if(file)void resume(cp,s,file);}}/>
              </label>:<button disabled={!!removing} className="kd-action primary" onClick={()=>resume(cp,s)}>{cp.downloaded?'保存本机缓存':'继续下载'}</button>)}
            </div>
          </article>;
        })}
      </div>
      <footer className="px-5 py-3 border-t text-slate-500 flex items-center gap-2"><HardDrive size={15}/>加密下载缓存占用约 {human(saved.reduce((n,c)=>n+(c.action==='download'?c.offset:0),0))} · 成功保存后自动清除</footer>
    </section>
  </div>;
}
