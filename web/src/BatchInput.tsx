import React,{useState} from 'react';
import {Send,X} from 'lucide-react';
import {canInsert} from './terminalModel';

export type Receiver={id:string;name:string;socket:WebSocket};
export function BatchInput({targets,channels,close,notify}:{
  targets:Receiver[];channels:Map<string,WebSocket>;close:()=>void;notify:(s:string)=>void;
}){
  const [selected,setSelected]=useState<string[]>([]);
  const [command,setCommand]=useState('');
  const [execute,setExecute]=useState(false);
  const [review,setReview]=useState(false);
  const [verified,setVerified]=useState(false);
  const picked=targets.filter(t=>selected.includes(t.id));
  const available=(t:Receiver)=>channels.get(t.id)===t.socket&&t.socket.readyState===WebSocket.OPEN;
  function send(){
    if(!verified||!review||!canInsert(command)||!picked.length)return;
    if(!picked.every(available)){notify('选中的会话已变更，本次未发送。');close();return;}
    let sent=0;
    for(const t of picked){
      try{t.socket.send(JSON.stringify({type:'input',data:command+(execute?'\r':'')}));sent++;}
      catch{break;}
    }
    notify('已向 '+sent+' / '+picked.length+' 个窗格发送，请分别核对终端输出。');close();
  }
  return <div className="absolute inset-0 z-40 bg-black/60 flex p-5 overflow-y-auto" onKeyDown={e=>{if(e.key==='Escape')close();}}>
    <section role="dialog" aria-label="多窗格输入" className="m-auto w-full max-w-lg bg-[#102034] border border-slate-600 rounded-xl text-slate-200 text-xs p-5 space-y-4">
      <div className="flex items-center gap-2"><Send size={16} className="text-blue-400"/><strong className="text-sm">{review?'核对目标与输入':'多窗格输入'}</strong><button title="关闭" className="ml-auto" onClick={close}><X size={16}/></button></div>
      <div className="space-y-1 overflow-y-auto max-h-52">
        {(review?picked:targets).map(t=><label key={t.id} className="flex gap-2 p-2.5 bg-slate-900/70 rounded items-center">
          {!review&&<input type="checkbox" checked={selected.includes(t.id)} disabled={!available(t)} onChange={e=>setSelected(e.target.checked?[...selected,t.id]:selected.filter(x=>x!==t.id))}/>}
          <span className="mono break-all">{t.name}</span>{!available(t)&&<span className="text-red-300">连接已变更</span>}
        </label>)}
      </div>
      <textarea aria-label="同步输入" rows={3} readOnly={review} value={command} placeholder="只接受单行输入，请勿输入密码或私钥" spellCheck={false} onChange={e=>setCommand(e.target.value)} className="p-3 rounded-lg text-sky-200 mono bg-slate-950 w-full border border-slate-600"/>
      {!!command&&!canInsert(command)&&<div className="text-red-300">请移除换行和控制字符</div>}
      {review?<label className="flex gap-2 items-start text-amber-200"><input type="checkbox" checked={verified} onChange={e=>setVerified(e.target.checked)}/>我已检查所有选中窗格均已登录、处于 Shell 提示符且输入行为空。</label>:
        <label className="flex items-center gap-2"><input type="checkbox" checked={execute} onChange={e=>setExecute(e.target.checked)}/>同时发送回车（可能立即执行）</label>}
      <div className="flex justify-end gap-2">
        <button className="px-3 py-2" onClick={()=>{if(review){setVerified(false);setReview(false);}else close();}}>{review?'返回修改':'取消'}</button>
        <button className={'px-3 py-2 text-white rounded-lg disabled:opacity-40 '+(execute?'bg-red-600':'bg-blue-600')}
          disabled={!picked.length||!canInsert(command)||!picked.every(available)||(review&&!verified)} onClick={()=>review?send():setReview(true)}>
          {review?(execute?'确认发送并回车':'确认仅填入'):'核对目标'} · {picked.length}
        </button>
      </div>
    </section>
  </div>;
}
