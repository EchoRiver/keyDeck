import React,{useState} from 'react';
import {ArrowUpRight,Clock,Layers,LayoutPanelLeft,Save,Trash2} from 'lucide-react';
import {layout,savedLayouts,type SessionLayout,type WorkspacePreset} from './terminalModel';
import {readLocal,saveLocal,readableError,type Ask} from './serviceChannel';
import type {ServerItem} from './api';

type Props={storage:string;servers:ServerItem[];current:SessionLayout[];temporary:Set<string>;restore:(tabs:SessionLayout[])=>void;ask:Ask;notify:(text:string)=>void;};
function Preview({tab}:{tab:SessionLayout}){
  return <div className="relative h-12 w-20 rounded bg-[#0f2034] overflow-hidden shrink-0">
    {layout(tab.tree).panes.map(({pane,box})=><div key={pane.id} className="absolute p-0.5" style={{top:box.top+'%',left:box.left+'%',height:box.height+'%',width:box.width+'%'}}>
      <div className={'h-full rounded-sm border '+(pane.id===tab.focusedId?'border-sky-400 bg-sky-500/30':'border-slate-500 bg-slate-700')}/>
    </div>)}
  </div>;
}

export function Workspaces({storage,servers,current,temporary,restore,notify,ask}:Props){
  const [name,setName]=useState('');
  const [items,setItems]=useState<WorkspacePreset[]>(()=>readLocal<WorkspacePreset>(storage,p=>
    typeof p.id==='string'&&typeof p.name==='string'&&Number.isFinite(p.updated)&&savedLayouts(p.tabs).length>0));
  function persist(next:WorkspacePreset[]){
    if(!saveLocal(storage,next,notify))return;
    setItems(next);setName('');
  }
  function save(){
    try{
      const tabs=savedLayouts(current,temporary);
      const existing=items.find(x=>x.name===name.trim());
      const update=()=>persist([{id:existing?.id||crypto.randomUUID(),name:name.trim(),tabs,updated:Date.now()},...items.filter(i=>i!==existing)]);
      if(existing)ask({title:'更新工作空间',message:'用当前布局替换「'+existing.name+'」？',confirmText:'更新',onConfirm:update});
      else update();
    }catch(e){notify(readableError(e));}
  }
  function describe(tab:SessionLayout){
    return layout(tab.tree).panes.map(({pane})=>{
      const s=pane.session;
      if(s.mode==='local')return '本地终端';
      if(s.mode==='picker'||temporary.has(s.serverId))return '空白窗格';
      return servers.find(x=>x.id===s.serverId)?.name||'主机已移除';
    }).join(' / ');
  }
  return <div className="overflow-y-auto flex-1 bg-slate-100 text-xs">
    <div className="bg-white px-6 py-5 border-b flex gap-3 items-center">
      <h1 className="text-xl font-bold">工作空间</h1><span className="text-slate-500">{items.length} 个已保存</span>
    </div>
    <div className="p-5 grid xl:grid-cols-[1fr_300px] gap-4 items-start">
      <div className="min-w-0 space-y-4">
        <section className="bg-white border rounded-xl p-5 space-y-4">
          <div className="flex gap-2 items-center"><LayoutPanelLeft size={17} className="text-blue-600"/><h2 className="font-semibold text-sm">当前布局</h2><span className="ml-auto text-slate-500">{current.length} 个终端标签</span></div>
          <div className="flex gap-4 overflow-x-auto pb-1">
            {current.map((tab,i)=><div key={i} className="max-w-36 shrink-0 space-y-1.5">
              <Preview tab={tab}/><div className="truncate text-slate-500" title={describe(tab)}>{describe(tab)}</div>
            </div>)}
            {!current.length&&<p className="text-slate-500">先打开终端并排列窗格，再回到这里保存布局。</p>}
          </div>
          <form onSubmit={e=>{e.preventDefault();if(current.length&&name.trim())save();}} className="flex gap-2">
            <input className="min-w-0 flex-1 py-2 px-3 border rounded-lg bg-slate-50" placeholder="工作空间名称" aria-label="工作空间名称" value={name} onChange={e=>setName(e.target.value)} maxLength={60}/>
            <button className="kd-action primary" disabled={!current.length||!name.trim()}><Save size={14}/>保存布局</button>
          </form>
          <p className="leading-5 text-slate-500">保存标签、分屏比例、焦点窗格和主机引用。临时连接将变为空白窗格。恢复时不自动登录，不保存终端内容或密码。</p>
        </section>
        <h2 className="font-semibold text-slate-600">已保存的布局</h2>
        {!items.length&&<div className="grid place-items-center gap-3 p-10 rounded-xl border border-dashed bg-white text-slate-400"><Layers size={26}/>暂无已保存布局</div>}
        {items.map(p=><article key={p.id} className="bg-white p-4 border rounded-xl flex gap-4 items-center">
          <Preview tab={p.tabs[0]}/><div className="min-w-0 flex-1 space-y-1.5">
            <div className="font-semibold text-sm truncate">{p.name}</div>
            <div className="truncate text-slate-500" title={p.tabs.map(describe).join(' · ')}>{p.tabs.map(describe).join(' · ')}</div>
            <div className="flex items-center text-[11px] gap-1 text-slate-400"><Clock size={12}/>{new Date(p.updated).toLocaleString()} · {p.tabs.length} 个标签</div>
          </div>
          <button className="kd-action" onClick={()=>restore(savedLayouts(p.tabs))}>恢复布局<ArrowUpRight size={14}/></button>
          <button className="kd-toggle hover:text-red-600" title="删除布局" onClick={()=>ask({title:'删除工作空间',message:'删除「'+p.name+'」保存的布局？已打开的标签不受影响。',confirmText:'删除',danger:true,onConfirm:()=>persist(items.filter(x=>x!==p))})}><Trash2 size={15}/></button>
        </article>)}
      </div>
      <section className="bg-white border rounded-xl p-5 space-y-4">
        <h2 className="font-semibold text-sm">快捷键</h2>
        {[['新建会话','Ctrl K'],['工作空间','Ctrl Alt W'],['切换标签','Ctrl Alt ← / →'],['切换窗格','Ctrl Alt ↑ / ↓'],['左右分屏','Ctrl Alt H'],['上下分屏','Ctrl Alt V'],['搜索终端','Ctrl F']].map(([title,key])=>
          <div key={title} className="flex gap-2 justify-between items-center text-slate-600">{title}<kbd className="border bg-slate-50 rounded-md py-1 px-2 text-[11px]">{key}</kbd></div>)}
        <p className="border-t pt-3 leading-5 text-slate-500">在同一标签下打开多个 SSH 窗格后，可选择窗格并核对要同步发送的命令。</p>
      </section>
    </div>
  </div>;
}
