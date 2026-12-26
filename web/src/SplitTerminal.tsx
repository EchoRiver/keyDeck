import React, { useLayoutEffect, useRef, useState } from 'react';
import { Search, Server, Terminal, X } from 'lucide-react';
import { TerminalPane, type TerminalStatus } from './TerminalPane';
import type { ServerItem, SnippetItem } from './api';
import {BatchInput,type Receiver} from './BatchInput';
import {endpoint} from './Hosts';
import { changeNode, layout, resizeSplit, copyLayout, type SessionLayout, type PaneSession, type SplitNode } from './terminalModel';

let nextId = 0;
const newId = () => `pane-${++nextId}`;

interface SplitTerminalProps {
  restored?:SessionLayout;
  snapshot?:(value:SessionLayout)=>void;
  initialSession: Exclude<PaneSession, { mode: 'picker' }>;
  servers: ServerItem[];
  snippets: SnippetItem[];
  hostColor: (name: string) => string;
  onNotify: (msg: string) => void;
  onOpenDetails: (s: ServerItem) => void;
  onOpenExternal: (s: ServerItem) => void;
  active?: boolean;
  onFocusSession?: (serverId: string | null, status: string) => void;
  onHostsChange?: (serverIds: string[]) => void;
}

function SessionPicker({ servers, hostColor, onSelect, onClose }: Pick<SplitTerminalProps, 'servers' | 'hostColor'> & {
  onSelect: (session: PaneSession) => void;
  onClose?: () => void;
}) {
  const [query, setQuery] = useState('');
  const matches = servers.filter(s => `${s.name} ${s.username}@${s.host}:${s.port} ${s.group_name}`.toLowerCase().includes(query.trim().toLowerCase()));
  return (
    <div className="flex-1 flex flex-col min-w-0 overflow-hidden bg-[#0B1726] text-slate-200 text-xs">
      <div className="h-10 px-3 bg-[#10243A] border-b border-slate-700/60 flex items-center justify-between shrink-0">
        <span className="font-medium text-white truncate">新建会话</span>
        {onClose && (
          <button type="button" onClick={onClose} className="p-1 rounded hover:bg-red-500/80" title="关闭此窗格">
            <X className="w-4 h-4" />
          </button>
        )}
      </div>
      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        <label className="flex items-center gap-2 px-3 py-2 bg-[#10243A] rounded-lg border border-slate-700 focus-within:border-blue-400">
          <Search size={14} />
          <input autoFocus value={query} onChange={e => setQuery(e.target.value)}
            onKeyDown={e => {
              if (e.key === 'Enter' && query.trim() && matches.length === 1 && !e.nativeEvent.isComposing)
                onSelect({ mode: 'ssh', serverId: matches[0].id });
              if (e.key === 'Escape') onClose?.();
            }}
            placeholder="搜索主机、账号或地址" className="flex-1 min-w-0 bg-transparent outline-none" />
        </label>
        {!query.trim() && (
          <button type="button" onClick={() => onSelect({ mode: 'local' })}
            className="w-full flex items-center gap-3 p-2 rounded-lg hover:bg-slate-800 text-left">
            <span className="p-2 bg-slate-700 rounded-lg"><Terminal size={16} /></span>
            本地终端 · PowerShell
          </button>
        )}
        {matches.map(s => (
          <button key={s.id} type="button" onClick={() => onSelect({ mode: 'ssh', serverId: s.id })}
            className="w-full flex items-center gap-3 p-2 rounded-lg hover:bg-slate-800 text-left">
            <span className="p-2 rounded-lg text-white" style={{ backgroundColor: hostColor(s.name) }}><Server size={16} /></span>
            <span className="min-w-0">
              <span className="block font-semibold text-white truncate">{s.name}</span>
              <span className="block mono text-slate-400 truncate">{s.username}@{s.host}:{s.port}</span>
            </span>
          </button>
        ))}
        {!matches.length && <p className="py-4 text-center text-slate-400">{query ? '没有匹配的主机' : '尚未添加主机'}</p>}
      </div>
    </div>
  );
}

export const SplitTerminal: React.FC<SplitTerminalProps> = ({
  initialSession, servers, snippets, hostColor, onNotify, onOpenDetails, onOpenExternal,
  active = true, onFocusSession, onHostsChange, restored, snapshot,
}) => {
  const [seed]=useState(()=>restored?copyLayout(restored,newId):undefined);
  const [tree,setTree]=useState<SplitNode>(()=>seed?.tree??{id:newId(),kind:'pane',session:initialSession});
  const [focusedId,setFocusedId]=useState(seed?.focusedId??tree.id);
  const [dormant,setDormant]=useState(()=>new Set(seed?layout(seed.tree).panes.filter(({pane})=>pane.session.mode!=='picker').map(({pane})=>pane.id):[]));
  const [batch,setBatch]=useState<Receiver[]>();
  const channels=useRef(new Map<string,WebSocket>());
  const wake=(id:string)=>setDormant(prev=>{const next=new Set(prev);next.delete(id);return next;});
  const [statuses, setStatuses] = useState<Record<string, TerminalStatus>>({});
  const { panes, dividers } = layout(tree);
  const focused = (panes.find(({ pane }) => pane.id === focusedId) ?? panes[0]).pane;
  const serverId = focused.session.mode === 'ssh' ? focused.session.serverId : null;
  const status = dormant.has(focused.id)?'dormant':focused.session.mode === 'picker' ? 'picker'
    : serverId && !servers.some(s => s.id === serverId) ? 'error' : statuses[focused.id] ?? 'connecting';
  const hostIds = JSON.stringify([...new Set(panes.flatMap(({ pane }) =>
    pane.session.mode === 'ssh' ? [pane.session.serverId] : []))].sort());
  const callbacks = useRef({ onFocusSession, onHostsChange });
  useLayoutEffect(() => { callbacks.current = { onFocusSession, onHostsChange }; });
  useLayoutEffect(() => { callbacks.current.onFocusSession?.(serverId, status); }, [serverId, status, focused.id, active]);
  useLayoutEffect(() => { callbacks.current.onHostsChange?.(JSON.parse(hostIds)); }, [hostIds]);

  useLayoutEffect(()=>{snapshot?.({tree,focusedId:focused.id});},[tree,focused.id]);
  const splitAt=(id:string,direction:'row'|'col')=>{
    if(panes.length>=16){onNotify('每个终端标签最多 16 个窗格');return;}
    const splitId=newId(),pickerId=newId();
    setTree(cur=>changeNode(cur,id,original=>({id:splitId,kind:'split',direction,ratio:50,
      children:[original,{id:pickerId,kind:'pane',session:{mode:'picker'}}]}))??cur);
    setFocusedId(pickerId);
  };
  useLayoutEffect(()=>{
    if(!active)return;
    const handler=(e:KeyboardEvent)=>{
      if(!e.ctrlKey||!e.altKey||e.repeat||e.isComposing||batch||document.querySelector('.fixed.inset-0, [role="dialog"]:not(.hidden)'))return;
      if(!['KeyH','KeyV','ArrowUp','ArrowDown'].includes(e.code))return;
      e.preventDefault();e.stopPropagation();
      if(e.code==='KeyH'||e.code==='KeyV')splitAt(focused.id,e.code==='KeyH'?'row':'col');
      else{
        const i=panes.findIndex(x=>x.pane.id===focused.id);
        setFocusedId(panes[(i+panes.length+(e.code==='ArrowDown'?1:-1))%panes.length].pane.id);
      }
    };
    window.addEventListener('keydown',handler,true);
    return ()=>window.removeEventListener('keydown',handler,true);
  });
  const openBatch=()=>{
    const targets:Receiver[]=[];
    panes.forEach(({pane},index)=>{
      const socket=channels.current.get(pane.id);
      const session=pane.session;
      if(!socket||socket.readyState!==WebSocket.OPEN||session.mode!=='ssh')return;
      const s=servers.find(x=>x.id===session.serverId);
      if(s)targets.push({id:pane.id,socket,name:'#'+(index+1)+' · '+s.name+' · '+endpoint(s)});
    });
    if(targets.length<2)return onNotify('需要至少两个可用 SSH 窗格。');
    setBatch(targets);
  };
  const resetStatus = (id: string) => setStatuses(prev => {
    const next = { ...prev };
    delete next[id];
    return next;
  });

  return (
    <div className="relative flex-1 min-w-0 min-h-0 overflow-hidden bg-[#0D1D2F]">
      {panes.map(({ pane, box }, index) => {
        const { id, session } = pane;
        const selected = id === focused.id;
        const target = session.mode === 'ssh' ? servers.find(s => s.id === session.serverId) : undefined;
        const choose = (newSession: PaneSession) => {
          wake(id);
          resetStatus(id);
          setTree(cur => changeNode(cur, id, () => ({ ...pane, session: newSession })) ?? cur);
          setFocusedId(id);
        };
        const split=(direction:'row'|'col'='row')=>splitAt(id,direction);
        const close = panes.length > 1 ? () => {
          resetStatus(id);
          setTree(cur => changeNode(cur, id, () => null) ?? cur);
          setFocusedId(panes[index - 1]?.pane.id ?? panes[index + 1].pane.id);
        } : undefined;
        return (
          <section key={id}
            data-pane-id={id}
            onFocusCapture={() => setFocusedId(id)}
            onPointerDownCapture={() => setFocusedId(id)}
            style={{ left: `${box.left}%`, top: `${box.top}%`, width: `${box.width}%`, height: `${box.height}%` }}
            className={`absolute flex overflow-hidden ${panes.length > 1 ? selected ? 'border-2 border-blue-400' : 'border-2 border-slate-700' : ''}`}>
            {session.mode === 'picker' ? (
              <SessionPicker servers={servers} hostColor={hostColor} onSelect={choose} onClose={close} />
            ) : session.mode === 'ssh' && !target ? (
              <div className="flex-1 flex items-center justify-center gap-3 text-xs text-slate-300">
                主机已移除
                <button type="button" onClick={() => choose({ mode: 'picker' })} className="text-blue-400">选择其他主机</button>
                {close && <button type="button" onClick={close}>关闭窗格</button>}
              </div>
            ) : dormant.has(id) ? (
              <div className="flex-1 grid place-content-center justify-items-center text-xs text-slate-400 gap-3 p-3 overflow-auto">
                <Terminal size={24} className="text-sky-400"/>
                <strong className="text-base text-white break-all">{target?.name||'本地终端'}</strong>
                <p className="mono break-all">{target?endpoint(target):'PowerShell'} · 尚未启动</p>
                {target?.proxy_jump&&<p>跳板机 · {target.proxy_jump}</p>}
                <button className="kd-action primary" onClick={()=>wake(id)}>{target?'连接此主机':'启动本地终端'}</button>
                <div className="flex gap-3">
                  <button onClick={()=>choose({mode:'picker'})}>选择其他会话</button>
                  {close&&<button onClick={close}>关闭窗格</button>}
                </div>
              </div>
            ) : (
              <TerminalPane
                onBatch={panes.filter(p=>p.pane.session.mode==='ssh').length>=2?openBatch:undefined}
                onChannel={socket=>{if(socket)channels.current.set(id,socket);else channels.current.delete(id);}}
                mode={session.mode}
                server={target}
                focused={active && selected}
                snippets={snippets}
                onNotify={onNotify}
                onOpenDetails={target && !target.temporary ? () => onOpenDetails(target) : undefined}
                onOpenExternal={target && !target.temporary ? () => onOpenExternal(target) : undefined}
                onToggleSplit={split}
                onSwitchSplitPane={() => choose({ mode: 'picker' })}
                onCloseSplitPane={close}
                onStatus={value => setStatuses(prev => prev[id] === value ? prev : { ...prev, [id]: value })}
              />
            )}
          </section>
        );
      })}
      {batch&&<BatchInput targets={batch} channels={channels.current} close={()=>setBatch(undefined)} notify={onNotify}/>}
      {dividers.map(({ split, box, at }) => {
        const vertical = split.direction === 'row';
        const resize = (ratio: number) => setTree(cur => resizeSplit(cur, split.id, ratio));
        return (
          <div key={split.id} role="separator" tabIndex={0} aria-label="调整分屏比例"
            aria-orientation={vertical ? 'vertical' : 'horizontal'} aria-valuenow={Math.round(split.ratio)}
            aria-valuemin={15} aria-valuemax={85}
            title="拖动调整比例，双击均分"
            className={`absolute z-20 touch-none hover:bg-blue-400/80 focus-visible:bg-blue-400/80 ${vertical ? 'cursor-col-resize' : 'cursor-row-resize'}`}
            style={vertical
              ? { left: `calc(${at}% - 3px)`, top: `${box.top}%`, height: `${box.height}%`, width: 6 }
              : { top: `calc(${at}% - 3px)`, left: `${box.left}%`, width: `${box.width}%`, height: 6 }}
            onDoubleClick={() => resize(50)}
            onKeyDown={e => {
              const keys = vertical ? ['ArrowLeft', 'ArrowRight'] : ['ArrowUp', 'ArrowDown'];
              if (!keys.includes(e.key)) return;
              e.preventDefault();
              resize(split.ratio + (e.key === keys[0] ? -5 : 5));
            }}
            onPointerDown={e => {
              e.preventDefault();
              e.currentTarget.setPointerCapture(e.pointerId);
            }}
            onPointerMove={e => {
              if (!e.currentTarget.hasPointerCapture(e.pointerId)) return;
              const root = e.currentTarget.parentElement!.getBoundingClientRect();
              resize(vertical
                ? ((e.clientX - root.left) * 100 / root.width - box.left) * 100 / box.width
                : ((e.clientY - root.top) * 100 / root.height - box.top) * 100 / box.height);
            }} />
        );
      })}
    </div>
  );
};
