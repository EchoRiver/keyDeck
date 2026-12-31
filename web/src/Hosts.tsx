import React, { useEffect, useState } from 'react';
import { t } from './i18n';
import { ArrowRight, Clock, Download, Folder, FolderOpen, KeyRound, LayoutGrid, List, Pencil, Pin, Plus, RefreshCw, Search, Server, Settings2, Star, Terminal, Trash2, X } from 'lucide-react';
import type { ServerItem, SnippetItem } from './api';

export function endpoint(s: ServerItem) {
  const host = s.host.includes(':') && !s.host.startsWith('[') ? '['+s.host+']' : s.host;
  return s.username+'@'+host+':'+s.port;
}
export function groupLabel(name: string): string {
  return name === '默认分组' ? t('默认分组') : name; // i18n-ignore
}

export const environmentKeys = ['prod', 'staging', 'test', 'dev', 'other'] as const;
export function environmentLabel(key: string): string {
  switch (key) {
    case 'prod': return '生产';
    case 'staging': return '预发布';
    case 'test': return '测试';
    case 'dev': return '开发';
    case 'other': return '其他';
    default: return '';
  }
}
export function matchesHost(s: ServerItem, q: string) {
  const values = [s.name, endpoint(s), s.group_name, s.note, s.env, environmentLabel(s.env)].join(' ').toLowerCase();
  return q.toLowerCase().trim().split(/\s+/).every(word => values.includes(word));
}

export interface Target { host:string; username: string; port:number }
export function parseTarget(q: string): Target | undefined {
  const m = /^(?:ssh\s+)?(?:([a-z_][a-z0-9_.-]*)@)?(\[[a-f0-9:]+\]|[a-z0-9][a-z0-9._-]*)(?::([0-9]{1,5}))?$/i.exec(q.trim());
  if (!m || !m[1] && !/[.:\[]|^ssh\s/i.test(q)) return;
  const port = Number(m[3] ?? 22);
  if (port > 0 && port < 65536) return {username:m[1] || '', host:m[2].replace(/^\[|\]$/g,''), port};
}

interface HostsProps {
  servers: ServerItem[];
  items: ServerItem[];
  group: string|null;
  groups:[string,number][];
  query:string;
  setQuery:(q:string)=>void;
  selectGroup:(g:string|null)=>void;
  rename:(g:string)=>void;
  add:(target?:Target)=>void;
  edit:(s:ServerItem)=>void;
  connect:(s:ServerItem)=>void;
  manage:(s:ServerItem)=>void;
  openSftp?:(s:ServerItem)=>void;
  openPubkeys?:(s:ServerItem)=>void;
  remove?:(s:ServerItem)=>void;
  pin:(s:ServerItem)=>void;
  local:()=>void;
  importConfig:()=>void;
  list:boolean;
  changeView:(mode:'grid'|'list')=>void;
  selected:string|null;
  select:(id:string)=>void;
  pinned:boolean;
  togglePin:()=>void;
  env:string;
  setEnv:(env:string)=>void;
  clear:()=>void;
  openPicker:()=>void;
  retry:()=>void;
  error:string;
  loading:boolean;
  recent:string[];
  color:(name:string)=>string;
  batchUpdate:(ids:string[],patch:{group_name?:string;env?:string})=>void;
  batchRemove:(ids:string[])=>void;
}

export function Hosts(p: HostsProps) {
  const [index, setIndex] = useState(-1);
  const [recentOnly,setRecentOnly] = useState(false);
  const [ctxMenu, setCtxMenu] = useState<{ server: ServerItem; x: number; y: number } | null>(null);
  const [picked,setPicked] = useState<Set<string>>(new Set());
  const [batchGroupOpen,setBatchGroupOpen] = useState(false);
  const [batchGroup,setBatchGroup] = useState('');
  const items = recentOnly ? p.recent.flatMap(id => p.items.filter(s => s.id === id)) : p.items;
  const pickedIds = items.filter(s => picked.has(s.id)).map(s => s.id);
  const togglePick = (id:string) => setPicked(prev => { const next = new Set(prev); if (next.has(id)) next.delete(id); else next.add(id); return next; });
  const candidate = parseTarget(p.query);
  const target = items[index] ?? (items.length === 1 ? items[0] : undefined);
  useEffect(() => {setIndex(-1);}, [p.group,p.env,p.pinned,p.list,recentOnly,p.query]);
  useEffect(() => {
    if (!ctxMenu) return;
    const dismiss = () => setCtxMenu(null);
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setCtxMenu(null); };
    window.addEventListener('click', dismiss);
    window.addEventListener('contextmenu', dismiss);
    window.addEventListener('scroll', dismiss, true);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', dismiss);
      window.removeEventListener('contextmenu', dismiss);
      window.removeEventListener('scroll', dismiss, true);
      window.removeEventListener('keydown', onKey);
    };
  }, [ctxMenu]);
  useEffect(() => {
    if (index >= 0) document.getElementById('kd-host-'+items[index]?.id)?.scrollIntoView({block:'nearest'});
  }, [index]);
  const all = !p.group && !p.pinned && !recentOnly && !p.env;
  function clear() {setRecentOnly(false); p.clear();}
  const toggle = (active:boolean) => 'kd-toggle '+(active?'selected':'');
  return <div className="flex flex-col min-h-0 h-full text-[13px] bg-[#f5f7fa]">
    <div className="px-5 py-3 bg-white border-b border-slate-200 space-y-2.5">
      <div className="flex justify-between items-center gap-3">
        <div className="flex gap-2 items-baseline">
          <h1 className="text-lg font-semibold tracking-tight">主机</h1>
          <button className="text-slate-500 text-xs hover:text-blue-600" onClick={()=>p.openPicker()}>快速连接 ↗</button>
        </div>
        <div className="flex gap-1.5">
          <button className="kd-action" title="刷新主机列表" onClick={p.retry}><RefreshCw size={15}/></button>
          <button className="kd-action" onClick={p.local}><Terminal size={15}/>本地终端</button>
          <button className="kd-action" onClick={p.importConfig}><Download size={15}/>导入 SSH 配置</button>
          <button className="kd-action primary" onClick={()=>p.add()}><Plus size={16}/>新增主机</button>
        </div>
      </div>
      <div className="flex gap-3">
        <div className="flex items-center gap-2.5 rounded-lg bg-slate-50 border border-slate-200 focus-within:border-blue-500 focus-within:bg-white focus-within:ring-2 focus-within:ring-blue-100 px-3 flex-1 min-w-0">
          <Search size={16} className="text-slate-500"/>
          <input className="min-w-0 flex-1 bg-transparent outline-none h-9" value={p.query} autoComplete="off" aria-label="搜索主机"
            placeholder="搜索名称、地址、账号、分组或备注" onChange={e=>p.setQuery(e.target.value)}
            onKeyDown={e=>{
              if(e.nativeEvent.isComposing) return;
              if(e.key==='Escape') p.setQuery('');
              if(['ArrowDown','ArrowUp'].includes(e.key)){
                e.preventDefault();setIndex(i=>Math.min(items.length-1, Math.max(0,i+(e.key==='ArrowDown'?1:-1))));
              }
              if(e.key==='Enter' && p.query.trim()) {
                if(target && (index>=0 || items.length===1)) p.connect(target);
                else if(!items.length && candidate) p.add(candidate);
              }
            }}/>
          {p.query && <button onClick={()=>p.setQuery('')} title="清除搜索"><X size={15}/></button>}
        </div>
        <select aria-label="按环境筛选" value={p.env} onChange={e=>p.setEnv(e.target.value)} className="rounded-lg border border-slate-200 px-3 bg-white">
          <option value="">所有环境</option>
          {Array.from(new Set(p.servers.map(s=>s.env))).map(k=><option key={k} value={k}>{environmentLabel(k)||k}</option>)}
        </select>
        <div className="flex items-center bg-slate-100 p-1 rounded-lg">
          <button title="卡片视图" className={toggle(!p.list)} onClick={()=>p.changeView('grid')}><LayoutGrid size={15}/></button>
          <button title="列表视图" className={toggle(p.list)} onClick={()=>p.changeView('list')}><List size={15}/></button>
        </div>
      </div>
      <div className="flex flex-wrap gap-1.5 items-center">
        <button className={toggle(all)} onClick={clear}>全部</button>
        <button className={toggle(p.pinned)} onClick={p.togglePin}><Star size={14}/>已置顶</button>
        <button className={toggle(recentOnly)} onClick={()=>setRecentOnly(!recentOnly)} title="最近打开过的主机（本机保存）"><Clock size={14}/>最近打开</button>
        {!!p.groups.length && <span className="h-4 border-l border-slate-200 mx-1"/>}
        {p.groups.map(([g,n])=><div key={g} className="flex items-center">
          <button className={toggle(p.group===g)} onClick={()=>p.selectGroup(p.group===g?null:g)}>
            <Folder size={14}/><span className="truncate max-w-36" title={g}>{groupLabel(g)}</span><span className="text-xs opacity-75">{n}</span>
          </button>
          {p.group===g && <button className="kd-toggle" title="重命名分组" onClick={()=>p.rename(g)}><Pencil size={13}/></button>}
        </div>)}
      </div>
    </div>
    <div className="p-5 overflow-y-auto flex-1">
      {p.error && <div role="alert" className="mb-4 p-3 rounded-lg bg-red-50 text-red-700">{p.error} <button className="underline" onClick={p.retry}>重试</button></div>}
      {p.loading ? <div className="text-slate-500">正在读取主机…</div> :
      !items.length ? !p.error && <div className="text-center py-16 border border-slate-200 bg-white rounded-xl">
        <Server className="mx-auto text-blue-600 bg-blue-50 rounded-2xl p-3" size={50}/>
        <h2 className="text-base font-semibold mt-4">{p.query ? '未找到匹配的主机' : !p.servers.length?'添加第一台主机':recentOnly?'本次还没有打开匹配的主机':'当前筛选下没有主机'}</h2>
        <p className="mt-2 mb-5 text-slate-500">{p.query || p.servers.length?'可以清除条件，或添加新的主机。':'输入 SSH 地址，或从本机的 ~/.ssh/config 导入已有配置。'}</p>
        <div className="flex justify-center gap-2">
          {p.query || p.servers.length ? <button className="kd-action" onClick={clear}>清除筛选</button>:<button className="kd-action" onClick={p.importConfig}>导入 SSH 配置</button>}
          <button className="kd-action primary" onClick={()=>p.add(candidate)}><Plus size={15}/>{candidate?'添加 '+candidate.host:'新增主机'}</button>
        </div>
      </div> : <>
        <div className="mb-3 flex items-center gap-2 text-xs text-slate-500">
          <span className="font-medium text-slate-700">{items.length} 台主机</span>
          {!all && <button className="text-blue-600" onClick={clear}>清除筛选</button>}
          <span className="ml-auto">{p.query && items.length>1?'↑ ↓ 选择目标，Enter 连接':'双击主机连接 · Ctrl + K 快速切换'}</span>
        </div>
        {pickedIds.length > 0 && (
          <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-blue-200 bg-blue-50 px-3 py-2 text-xs text-blue-900">
            <span className="font-semibold">已选 {pickedIds.length} 台</span>
            <span className="relative">
              <button type="button" className="kd-action" aria-expanded={batchGroupOpen} onClick={() => setBatchGroupOpen(v => !v)}>移动到分组…</button>
              {batchGroupOpen && (
                <form className="absolute left-0 top-full z-30 mt-1 w-56 rounded-xl border border-slate-200 bg-white p-2.5 shadow-xl space-y-2 text-slate-700"
                  onSubmit={e => {
                    e.preventDefault();
                    const group = batchGroup.trim();
                    if (!group) return;
                    p.batchUpdate(pickedIds, { group_name: group });
                    setPicked(new Set()); setBatchGroupOpen(false); setBatchGroup('');
                  }}>
                  <input autoFocus list="kd-batch-group-options" aria-label="批量移动分组" value={batchGroup}
                    onChange={e => setBatchGroup(e.target.value)} placeholder="选择或输入分组名"
                    className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs outline-none focus:border-[#1A85FF]" />
                  <datalist id="kd-batch-group-options">
                    {p.groups.map(([g]) => <option key={g} value={g} />)}
                  </datalist>
                  <div className="flex justify-end gap-1.5">
                    <button type="button" className="kd-toggle" onClick={() => setBatchGroupOpen(false)}>取消</button>
                    <button type="submit" className="kd-action primary" disabled={!batchGroup.trim()}>确定移动</button>
                  </div>
                </form>
              )}
            </span>
            <select aria-label="批量设置环境" value="" className="rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-xs text-slate-700"
              onChange={e => {
                if (!e.target.value) return;
                p.batchUpdate(pickedIds, { env: e.target.value });
                setPicked(new Set());
              }}>
              <option value="">设置环境…</option>
              {environmentKeys.map((k) => <option key={k} value={k}>{environmentLabel(k)}</option>)}
            </select>
            <button type="button" className="ml-auto text-slate-600 hover:text-slate-900" onClick={() => { setPicked(new Set()); setBatchGroupOpen(false); }}>取消选择</button>
            <button type="button" className="px-2.5 py-1.5 rounded-lg bg-red-600 text-white hover:bg-red-700"
              onClick={() => { p.batchRemove(pickedIds); setPicked(new Set()); }}>删除所选</button>
          </div>
        )}
        <div className={p.list?'bg-white rounded-xl border divide-y overflow-hidden':'grid gap-3 grid-cols-[repeat(auto-fill,minmax(270px,1fr))]'}>
          {items.map((s,i)=>{
            const selected=index>=0?index===i:p.selected===s.id;
            return <article key={s.id} id={'kd-host-'+s.id} onClick={()=>{p.select(s.id);setIndex(i);}}
              onDoubleClick={e=>{if(!(e.target as Element).closest('button'))p.connect(s);}}
              onContextMenu={e=>{e.preventDefault();e.stopPropagation();p.select(s.id);setIndex(i);setCtxMenu({server:s,x:e.clientX,y:e.clientY});}}
              className={'bg-white cursor-pointer transition '+(p.list?'flex items-center gap-3 py-2 px-4 hover:bg-slate-50 ':'border border-slate-200 rounded-xl p-4 hover:border-blue-300 hover:shadow-sm ')+(selected?'ring-2 ring-inset ring-blue-500':'')}>
              <div className="flex items-center gap-3 min-w-0 flex-1">
                <input type="checkbox" aria-label={'选择主机 '+s.name} checked={picked.has(s.id)}
                  onClick={e=>e.stopPropagation()} onDoubleClick={e=>e.stopPropagation()}
                  onChange={()=>togglePick(s.id)}
                  className="shrink-0 accent-blue-600 cursor-pointer" />
                <div style={{background:p.color(s.name)+'13',color:p.color(s.name)}} className="rounded-lg w-9 h-9 flex items-center justify-center shrink-0"><Server size={18}/></div>
                <div className="min-w-0 flex-1">
                  <h3 className="font-semibold truncate text-[14px]" title={s.name}>{s.name}</h3>
                  <div className="mono text-slate-600 text-xs truncate mt-0.5" title={endpoint(s)}>{endpoint(s)}</div>
                </div>
                <button className={'p-1 '+(s.is_pinned?'text-blue-600':'text-slate-400 hover:text-blue-600')} title={s.is_pinned?'取消置顶':'置顶主机'} onClick={e=>{e.stopPropagation();p.pin(s);}}><Pin size={15} fill={s.is_pinned?'currentColor':'none'}/></button>
              </div>
              {!p.list && <div className="truncate text-slate-500 text-xs h-4 mt-3" title={s.note}>{s.note}</div>}
              <div className={'flex items-center gap-1 '+(p.list?'':'mt-4 border-t border-slate-100 pt-3')}>
                <span className={'rounded px-1.5 py-0.5 text-[11px] '+(s.env==='prod'?'text-orange-800 bg-orange-50':'bg-slate-100 text-slate-600')}>{environmentLabel(s.env)||s.env}</span>
                <span className="min-w-0 truncate flex-1 text-xs text-slate-500 mx-1 max-w-32" title={s.group_name}>{groupLabel(s.group_name)}</span>
                <button className="kd-toggle ml-auto" title="编辑主机" onClick={()=>p.edit(s)}><Pencil size={14}/></button>
                <button className="kd-toggle" title="管理主机" onClick={()=>p.manage(s)}><Settings2 size={15}/></button>
                <button className="kd-toggle selected" title={'连接 '+endpoint(s)} onClick={()=>p.connect(s)}>连接<ArrowRight size={13}/></button>
              </div>
            </article>;
          })}
        </div>
      </>}
    </div>
    {ctxMenu && (
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          left: Math.min(ctxMenu.x, window.innerWidth - 176),
          top: Math.min(ctxMenu.y, window.innerHeight - 250),
        }}
        className="fixed z-50 w-40 bg-white border border-slate-200 rounded-xl shadow-xl py-1 text-xs text-slate-700"
      >
        <button
          type="button"
          onClick={() => { const s = ctxMenu.server; setCtxMenu(null); p.connect(s); }}
          className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
        >
          <Terminal size={14} className="text-slate-400" /> 打开终端
        </button>
        {p.openSftp && (
          <button
            type="button"
            onClick={() => { const s = ctxMenu.server; setCtxMenu(null); p.openSftp?.(s); }}
            className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          >
            <FolderOpen size={14} className="text-slate-400" /> 打开 SFTP
          </button>
        )}
        {p.openPubkeys && (
          <button
            type="button"
            onClick={() => { const s = ctxMenu.server; setCtxMenu(null); p.openPubkeys?.(s); }}
            className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          >
            <KeyRound size={14} className="text-slate-400" /> 公钥管理
          </button>
        )}
        <button
          type="button"
          onClick={() => { const s = ctxMenu.server; setCtxMenu(null); p.edit(s); }}
          className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
        >
          <Pencil size={14} className="text-slate-400" /> 编辑
        </button>
        {p.remove && (
          <>
            <div className="my-1 border-t border-slate-100" />
            <button
              type="button"
              onClick={() => { const s = ctxMenu.server; setCtxMenu(null); p.remove?.(s); }}
              className="w-full px-3 py-1.5 text-left hover:bg-red-50 text-red-600 flex items-center gap-2"
            >
              <Trash2 size={14} /> 删除
            </button>
          </>
        )}
      </div>
    )}
  </div>;
}
interface PickerProps {
  query:string;
  setQuery:(q:string)=>void;
  close:()=>void;
  hosts:ServerItem[];
  recent:string[];
  snippets:SnippetItem[];
  connect:(s:ServerItem)=>void;
  add:(t?:Target)=>void;
  quick:(t:Target)=>void;
  copy:(s:SnippetItem)=>void;
  actions:{label:string;keywords?:string[];run:()=>void}[];
}

export function SessionPicker(p:PickerProps) {
  const [index,setIndex]=useState(-1);
  const q=p.query.trim().toLowerCase();
  const draft=parseTarget(q ? p.query : '');
  const rows=[
    ...p.hosts.filter(s=>matchesHost(s,q)).sort((a,b)=> {
      const rank=(s:ServerItem)=>p.recent.includes(s.id)?p.recent.indexOf(s.id):s.is_pinned?10:11;
      return rank(a)-rank(b);
    }).map(s=>({title:s.name, detail:endpoint(s), badge:p.recent.includes(s.id)?'最近打开':'SSH',run:()=>p.connect(s)})),
    ...(draft?.username?[{title:'临时 SSH 连接',detail:draft.username+'@'+draft.host+':'+draft.port,badge:'不保存',run:()=>p.quick(draft)}]:[]),
    ...(draft?[{title:'添加主机', detail:p.query, badge:'预填', run:()=>p.add(draft)}]:[]),
    ...p.actions.filter(a=>[a.label,...(a.keywords||[])].join(' ').toLowerCase().includes(q)).map(a=>({title:a.label,detail:a.keywords?.slice(0,2).join(' · ')||'',badge:'操作',run:a.run})),
    ...p.snippets.filter(s=>q && (s.name+s.command).toLowerCase().includes(q)).map(s=>({title:s.name, detail:s.command,badge:'复制',run:()=>p.copy(s)}))
  ];
  const current=rows.length?Math.min(Math.max(index,0),rows.length-1):-1;
  function go(i:number){if(rows[i]) {p.close();rows[i].run();}}
  return <div className="fixed z-[90] inset-0 bg-slate-950/50 px-6 pt-[12vh]" onMouseDown={e=>{if(e.target===e.currentTarget)p.close();}}>
    <section role="dialog" aria-label="新建会话" className="max-w-xl bg-white rounded-2xl shadow-2xl mx-auto overflow-hidden">
      <div className="flex gap-3 items-center px-5 py-4 border-b text-slate-500">
        <Search size={18}/>
        <input autoFocus value={p.query} placeholder="搜索主机、操作、命令与设置，或输入 user@host:port"
          className="flex-1 outline-none text-sm text-slate-900" onChange={e=>{setIndex(-1);p.setQuery(e.target.value);}}
          onKeyDown={e=>{
            if(e.nativeEvent.isComposing)return;
            if(e.key==='Enter') go(current);
            if(e.key==='ArrowDown'||e.key==='ArrowUp'){
              e.preventDefault();
              const next=Math.max(0,Math.min(rows.length-1,current+(e.key==='ArrowDown'?1:-1)));
              setIndex(next);
              document.getElementById('kd-choice-'+next)?.scrollIntoView({block:'nearest'});
            }
          }}/>
        <button title="关闭" onClick={p.close}><X size={16}/></button>
      </div>
      <div className="p-2 max-h-[49vh] overflow-y-auto">
        {rows.map((r,i)=><button key={i} id={'kd-choice-'+i} onClick={()=>go(i)}
          className={'flex items-center gap-3 w-full p-3 text-left rounded-lg text-[13px] '+(current===i?'bg-blue-50 text-blue-700':'hover:bg-slate-50')}>
          <span className="truncate flex-1 font-medium">{r.title}</span><span className="truncate max-w-[52%] text-slate-500 mono text-xs">{r.detail}</span>
          <span className="rounded bg-slate-100 text-xs px-2 py-1 text-slate-600">{r.badge}</span>
        </button>)}
        {!rows.length && <div className="text-center p-6 text-slate-500 text-sm">未找到匹配项</div>}
      </div>
      <div className="border-t p-3 text-xs text-slate-500">↑ ↓ 选择 · Enter 打开选中项 · Esc 关闭</div>
    </section>
  </div>;
}
