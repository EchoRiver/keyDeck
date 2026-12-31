import React,{useEffect,useRef,useState} from 'react';
import {ArrowRight,ArrowLeftRight,Check,Clock,Copy,Globe,Network,Play,Square,Plus,Pencil,Trash2,X,ShieldCheck} from 'lucide-react';
import {endpoint} from './Hosts';
import {binding,identity,readableError,readLocal,saveLocal,serviceSocket,type ServiceProps} from './serviceChannel';
import {HostKeyReview,parseRequest,type TrustRequest} from './HostKeyReview';
import {promptSessionCredential,sessionCredentialNeeded} from './sessionCredential';

const TITLES = ['local', 'remote', 'dynamic'] as const;
type Mode = (typeof TITLES)[number];
type Rule={id:string;name:string;serverId:string;bound:string;action:Mode;listen:number;destination:string;target_port:number;autoStopMinutes?:number;autoStart?:boolean};
type Runtime={state:'starting'|'running'|'error'|'stopping';info?:string;expiresAt?:number};
const valid=(r:Rule)=>typeof r.id==='string'&&typeof r.name==='string'&&typeof r.serverId==='string'&&typeof r.bound==='string'&&
  (TITLES as readonly string[]).includes(r.action)&&Number.isInteger(r.listen)&&r.listen>0&&r.listen<=65535&&
  (r.autoStopMinutes===undefined||(Number.isInteger(r.autoStopMinutes)&&r.autoStopMinutes>=0&&r.autoStopMinutes<=1440))&&
  (r.autoStart===undefined||typeof r.autoStart==='boolean')&&
  (r.action==='dynamic'||(typeof r.destination==='string'&&!!r.destination.trim()&&Number.isInteger(r.target_port)&&r.target_port>0&&r.target_port<=65535));
const address=(r:Rule)=>'127.0.0.1:'+r.listen;
const entryUrl=(r:Rule)=>r.action==='dynamic'?'socks5://'+address(r):address(r);
const dest=(r:Rule)=>r.action==='dynamic'?'SOCKS 5':(r.destination.includes(':')?'['+r.destination+']':r.destination)+':'+r.target_port;
const field='mt-1.5 w-full min-w-0 px-3 py-2 border border-slate-200 rounded-lg text-[13px] font-normal bg-white';
type Props=ServiceProps&{visible:boolean;storage:string;autoStartFor?:{serverId:string;seq:number}|null};

function formatRemaining(expiresAt:number,now:number){
  const mins=Math.max(1,Math.ceil((expiresAt-now)/60000));
  if(mins>=60){
    const h=Math.floor(mins/60);
    const m=mins%60;
    return m?`${h}小时${m}分`:`${h}小时`;
  }
  return `${mins} 分钟`;
}

export function PortForwards({visible,servers,storage,notify,ask,onBusy,autoStartFor}:Props){
  const titles: Record<Mode, string> = { local: '本地转发', remote: '远程转发', dynamic: '动态代理' };
  const names: Record<Runtime['state'], string> = { starting: '正在启动', running: '监听中', error: '未建立', stopping: '停止中' };
  const autoStopChoices: [number, string][] = [[0, '手动关闭'], [30, '30 分钟'], [120, '2 小时'], [480, '8 小时']];
  const [rules,setRules]=useState<Rule[]>(()=>readLocal<Rule>(storage,valid));
  const [draft,setDraft]=useState<Rule>();
  const [status,setStatus]=useState<Record<string,Runtime>>({});
  const [filter,setFilter]=useState('');
  const [copiedKey,setCopiedKey]=useState<string|null>(null);
  const [hostKey,setHostKey]=useState<TrustRequest|null>(null);
  // 多条转发同时首次连接同一主机时排队核对，避免后到的指纹请求覆盖前者
  const hostKeyQueue=useRef<{request:TrustRequest;ws:WebSocket}[]>([]);
  const syncHostKey=()=>setHostKey(hostKeyQueue.current[0]?.request??null);
  function enqueueHostKey(request:TrustRequest,ws:WebSocket){
    const q=hostKeyQueue.current;
    if(q.some(item=>item.request.id===request.id))return;
    q.push({request,ws});
    syncHostKey();
  }
  function dropHostKeyFor(ws:WebSocket){
    hostKeyQueue.current=hostKeyQueue.current.filter(item=>item.ws!==ws);
    syncHostKey();
  }
  const [now,setNow]=useState(()=>Date.now());
  const sockets=useRef(new Map<string,WebSocket|null>());
  const timers=useRef(new Map<string,number>());
  const rulesRef=useRef(rules);
  rulesRef.current=rules;
  const statusRef=useRef(status);
  statusRef.current=status;

  function clearTimer(id:string){
    const t=timers.current.get(id);
    if(t!==undefined){window.clearTimeout(t);timers.current.delete(id);}
  }
  useEffect(()=>()=>{
    timers.current.forEach(t=>window.clearTimeout(t));
    timers.current.clear();
    sockets.current.forEach(ws=>ws?.close());
    sockets.current.clear();
  },[]);
  const live=(id:string)=>['starting','running','stopping'].includes(status[id]?.state);
  const activeIds=JSON.stringify(Array.from(new Set(rules.filter(r=>live(r.id)).map(r=>r.serverId))));
  useEffect(()=>onBusy(JSON.parse(activeIds)),[activeIds]);

  const hasTimed=Object.values(status).some(r=>r.state==='running'&&r.expiresAt);
  useEffect(()=>{
    if(!hasTimed)return;
    const tick=window.setInterval(()=>{
      const current=Date.now();
      setNow(current);
      for(const [id,run] of Object.entries(statusRef.current)){
        if(run.state==='running'&&run.expiresAt&&current>=run.expiresAt){
          const rule=rulesRef.current.find(x=>x.id===id);
          stop(id);
          notify(`转发「${rule?.name||id}」已到点自动停止`);
        }
      }
    },15000);
    return ()=>window.clearInterval(tick);
  },[hasTimed]);

  function update(id:string,value?:Runtime){
    setStatus(old=>{const next={...old};if(value)next[id]=value;else delete next[id];return next;});
  }
  function save(rows:Rule[]){
    if(!saveLocal(storage,rows,notify))return false;
    setRules(rows);return true;
  }
  function stop(id:string){
    clearTimer(id);
    const ws=sockets.current.get(id);
    if(!ws){sockets.current.delete(id);update(id);return;}
    update(id,{state:'stopping'});
    if(ws.readyState===WebSocket.OPEN)ws.send('stop');
    else {sockets.current.delete(id);ws.close();update(id);}
  }
  function scheduleAutoStop(ruleId:string,ruleName:string,expiresAt:number){
    clearTimer(ruleId);
    const delay=Math.max(0,expiresAt-Date.now());
    const t=window.setTimeout(()=>{
      timers.current.delete(ruleId);
      if(statusRef.current[ruleId]?.state==='running'){
        stop(ruleId);
        notify(`转发「${ruleName}」已到点自动停止`);
      }
    },delay);
    timers.current.set(ruleId,t);
  }
  function extendAutoStop(rule:Rule,extraMinutes=30){
    const cur=statusRef.current[rule.id];
    if(!cur||cur.state!=='running')return;
    const base=Math.max(Date.now(),cur.expiresAt||Date.now());
    const nextExp=base+extraMinutes*60000;
    setNow(Date.now());
    update(rule.id,{...cur,expiresAt:nextExp});
    scheduleAutoStop(rule.id,rule.name,nextExp);
    notify(`已为「${rule.name}」延长 ${extraMinutes} 分钟`);
  }
  async function copyText(key:string,text:string,msg:string){
    try{
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      notify(msg);
      window.setTimeout(()=>setCopiedKey(c=>c===key?null:c),1800);
    }catch{notify('无法写入剪贴板，请手动复制');}
  }
  function copyForAi(r:Rule){
    const s=servers.find(x=>x.id===r.serverId);
    const run=status[r.id];
    const remain=run?.state==='running'&&run.expiresAt?`（约 ${formatRemaining(run.expiresAt,Date.now())} 后自动断开）`:'';
    const stateText=run?.state==='running'?`监听中${remain}`:run?names[run.state]:'已停止（需先在 KeyDeck 启动）';
    const text=[
      `## SSH 端口转发入口（KeyDeck）`,
      `- 规则名称：${r.name}（${titles[r.action]}）`,
      `- ${r.action==='remote'?'远端监听':'本机访问地址'}：\`${entryUrl(r)}\``,
      `- 映射目标：\`${dest(r)}\``,
      s?`- 所属主机：${s.name} (${endpoint(s)})`:null,
      `- 当前状态：${stateText}`,
      `- 安全约束：仅用于只读分析与排查，请勿执行修改或删除操作。`,
    ].filter(Boolean).join('\n');
    void copyText('ai-'+r.id,text,'已复制转发信息（可直接粘贴给 AI）');
  }
  async function start(rule:Rule){
    const s=servers.find(x=>x.id===rule.serverId);
    if(!s||binding(s)!==rule.bound)return notify('主机已变更，请重新编辑规则。');
    if(sockets.current.has(rule.id))return;
    if(rules.some(x=>sockets.current.has(x.id)&&x.listen===rule.listen&&
      (rule.action==='remote'?x.action==='remote'&&x.serverId===s.id:x.action!=='remote')))return notify('该监听端口已有运行中的规则。');
    const id=rule.id;
    sockets.current.set(id,null);update(id,{state:'starting'});
    try{
      const ws=await serviceSocket(s,'forward');
      if(!sockets.current.has(id)){ws.close();return;}
      sockets.current.set(id,ws);
      const owns=()=>sockets.current.get(id)===ws;
      const end=(info?:string)=>{
        if(!owns())return;
        clearTimer(id);
        dropHostKeyFor(ws);
        sockets.current.delete(id);update(id,info?{state:'error',info}:undefined);ws.close();
      };
      ws.onopen=()=>{if(owns())ws.send(JSON.stringify({...identity(s),confirmed:true,action:rule.action,listen:rule.listen,destination:rule.destination,target_port:rule.target_port}));};
      ws.onmessage=e=>{
        if(!owns())return;
        try{
          const value=JSON.parse(e.data);
          if(value.type==='host_key'){
            const request=parseRequest(value);
            if(request)enqueueHostKey(request,ws);
            else end('主机指纹请求无效，请重试。');
          }
          else if(value.type==='error'){
            const message=value.message||'启动失败';
            if(sessionCredentialNeeded(s,message)){
              end();
              void promptSessionCredential(s,message).then(password=>{if(password!==null)void start(rule);});
            }else end(message);
          }
          else if(value.type==='done')end();
          else if(value.type==='listening'||value.type==='warning'){
            const mins=rule.autoStopMinutes||0;
            const prevExp=statusRef.current[id]?.expiresAt;
            const expiresAt=mins>0?(prevExp||Date.now()+mins*60000):undefined;
            if(expiresAt&&!prevExp){
              setNow(Date.now());
              scheduleAutoStop(id,rule.name,expiresAt);
            }
            update(id,{state:'running',info:value.message,expiresAt});
          }
        }catch{end('无法识别服务响应');}
      };
      ws.onclose=()=>end('转发通道已断开，检查网络后可手动启动。');
      ws.onerror=()=>end('无法连接本机转发服务。');
    }catch(e){clearTimer(id);sockets.current.delete(id);update(id,{state:'error',info:readableError(e)});}
  }
  function decideHostKey(id:string,allow:boolean){
    const q=hostKeyQueue.current;
    const index=q.findIndex(item=>item.request.id===id);
    if(index<0)return;
    const [item]=q.splice(index,1);
    syncHostKey();
    if(item.ws.readyState===WebSocket.OPEN)item.ws.send(JSON.stringify({type:allow?'host_key_accept':'host_key_reject',data:id}));
  }
  function confirmStart(r:Rule){
    const s=servers.find(x=>x.id===r.serverId);
    if(!s)return;
    const detail=r.action==='remote'?'远端监听 → 本机侧目标。服务器的 GatewayPorts 策略可能扩大监听范围，请先核对策略。':
      r.action==='local'?'本机监听 → 服务器侧目标。':'在本机开放 SOCKS 代理，本机其他进程也能使用该端口。';
    const timerHint=r.autoStopMinutes?`\n将在启动 ${r.autoStopMinutes>=60?(r.autoStopMinutes/60)+' 小时':r.autoStopMinutes+' 分钟'} 后自动断开。`:'\n退出 KeyDeck 时转发会停止。';
    ask({title:'启动'+titles[r.action],message:r.name+' · '+endpoint(s)+'\n'+address(r)+' → '+dest(r)+'\n\n'+detail+timerHint,confirmText:'确认启动',danger:r.action==='remote',onConfirm:()=>start(r)});
  }
  const lastAutoSeq=useRef(0);
  useEffect(()=>{
    if(!autoStartFor||lastAutoSeq.current===autoStartFor.seq)return;
    lastAutoSeq.current=autoStartFor.seq;
    const targetServer=servers.find(x=>x.id===autoStartFor.serverId);
    if(!targetServer)return;
    rulesRef.current.forEach(rule=>{
      if(!rule.autoStart||rule.serverId!==targetServer.id)return;
      if(binding(targetServer)!==rule.bound||live(rule.id)||sockets.current.has(rule.id))return;
      notify(`自动启动转发「${rule.name}」`);
      void start(rule);
    });
  },[autoStartFor,servers]);
  if(!visible)return null;
  const filtered=rules.filter(r=>[r.name,titles[r.action],address(r),dest(r),servers.find(s=>s.id===r.serverId)?.name].join(' ').toLowerCase().includes(filter.trim().toLowerCase()));
  const edit=(fields:Partial<Rule>)=>setDraft(d=>d&&{...d,...fields});
  return <div className="flex-1 min-w-0 overflow-y-auto bg-slate-100">
    <div className="bg-white px-6 py-5 border-b space-y-4">
      <div className="flex gap-3 items-center"><h1 className="text-xl font-bold">端口转发</h1>
        <span className="text-xs text-slate-500">{rules.filter(r=>status[r.id]?.state==='running').length} 个监听中</span>
        <button className="ml-auto kd-action primary" disabled={!servers.length} onClick={()=>setDraft({id:'',name:'',action:'local',serverId:servers[0]?.id||'',bound:'',listen:8080,destination:'127.0.0.1',target_port:80,autoStopMinutes:0})}><Plus size={15}/>新建规则</button>
      </div>
      <div className="flex items-center gap-4 text-xs text-slate-500"><input className="rounded-lg border bg-slate-50 px-3 py-2.5 flex-1 max-w-md" placeholder="搜索名称、主机、类型或端口" value={filter} onChange={e=>setFilter(e.target.value)}/>
        <ShieldCheck size={15} className="ml-auto text-emerald-600"/>规则保存在本机 · 仅手动启动</div>
    </div>
    <div className="p-5 space-y-3">
      {!filtered.length&&<div className="rounded-xl flex flex-col items-center gap-3 border bg-white py-16 text-sm">
        <Network size={32} className="text-blue-500"/><strong>{filter?'没有匹配的规则':'尚无转发规则'}</strong>
        <p className="text-xs text-slate-500">{!servers.length?'先添加主机，再创建转发规则。':'可创建本地转发、远程转发或动态 SOCKS 代理。'}</p>
      </div>}
      {filtered.map(r=>{
        const s=servers.find(x=>x.id===r.serverId);
        const stale=!s||binding(s)!==r.bound;
        const run=status[r.id];
        return <article key={r.id} className="bg-white rounded-xl border p-4 space-y-3 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-lg bg-blue-50 text-blue-600 p-2">{r.action==='dynamic'?<Globe size={17}/>:<ArrowLeftRight size={17}/>}</span>
            <div className="min-w-0">
              <strong className="text-sm block truncate">{r.name}</strong>
              <span className="text-slate-500">
                {titles[r.action]} · {s?.name||'主机已移除'}
                {!!r.autoStopMinutes && ` · 定时 ${r.autoStopMinutes>=60?(r.autoStopMinutes/60)+'小时':r.autoStopMinutes+'分钟'}`}
                {r.autoStart && ' · 打开主机时自动启动'}
              </span>
            </div>
            <span className={'ml-auto shrink-0 rounded px-2 py-1 '+(run?.state==='running'?'text-emerald-700 bg-emerald-50':run?.state==='error'?'text-red-700 bg-red-50':'text-slate-500 bg-slate-100')}>
              {run?names[run.state]:'已停止'}
              {run?.state==='running'&&run.expiresAt?` · 剩 ${formatRemaining(run.expiresAt,now)}`:''}
            </span>
            {run?.state==='running'&&run.expiresAt&&(
              <button type="button" title="延长 30 分钟" className="kd-toggle text-slate-600" onClick={()=>extendAutoStop(r,30)}>
                <Clock size={13}/>+30m
              </button>
            )}
            <button type="button" title={'复制 ' + entryUrl(r)} className="kd-toggle" onClick={()=>void copyText('addr-'+r.id,entryUrl(r),'已复制 ' + entryUrl(r))}>
              {copiedKey==='addr-'+r.id?<Check size={14} className="text-emerald-600"/>:<Copy size={14}/>}
            </button>
            <button type="button" title="复制转发说明给 AI" className="kd-toggle text-blue-700" onClick={()=>copyForAi(r)}>
              {copiedKey==='ai-'+r.id?'已复制':'复制给 AI'}
            </button>
            {live(r.id)?<button className="kd-action text-red-600" disabled={run?.state==='stopping'} onClick={()=>stop(r.id)}><Square size={13}/>停止</button>:
              <button className="kd-action" disabled={stale} onClick={()=>confirmStart(r)}><Play size={13}/>启动</button>}
            <button title="编辑规则" disabled={live(r.id)} className="kd-toggle disabled:opacity-30" onClick={()=>setDraft(r)}><Pencil size={14}/></button>
            <button title="删除规则" disabled={live(r.id)} className="kd-toggle disabled:opacity-30" onClick={()=>ask({title:'删除转发规则',message:r.name+' · '+address(r),danger:true,confirmText:'删除',onConfirm:()=>{save(rules.filter(x=>x.id!==r.id));}})}><Trash2 size={14}/></button>
          </div>
          <div className="bg-slate-50 border border-slate-100 rounded-lg p-3 flex gap-4 items-center">
            <div className="flex-1 min-w-0"><span className="block mb-1 text-slate-500">{r.action==='remote'?'远端监听':'本机监听'}</span><span className="mono">{address(r)}</span></div>
            <ArrowRight size={15} className="text-slate-400"/>
            <div className="flex-1 min-w-0"><span className="block mb-1 text-slate-500">SSH 主机</span><span className="mono break-all">{s?endpoint(s):'—'}</span></div>
            <ArrowRight size={15} className="text-slate-400"/>
            <div className="flex-1 min-w-0"><span className="block mb-1 text-slate-500">{r.action==='remote'?'本机侧目标':r.action==='dynamic'?'代理协议':'服务器侧目标'}</span><span className="mono break-all">{dest(r)}</span></div>
          </div>
          {(stale||run?.info)&&<p role="status" className="text-amber-700">{stale?'主机信息已更改，请编辑并重新确认。':run?.info}</p>}
        </article>;
      })}
      {!!rules.length&&<p className="text-xs text-slate-500 px-1">监听中表示 SSH 已建立转发，目标服务的可用性取决于实际请求。使用跳板机时请填写实际地址。</p>}
    </div>
    {draft&&<div className="fixed inset-0 z-40 bg-slate-950/40 flex items-center justify-center p-5">
      <form role="dialog" aria-label="转发规则" className="bg-white rounded-2xl p-6 w-full max-w-lg text-[13px] space-y-4 shadow-xl max-h-full overflow-auto"
        onSubmit={e=>{
          e.preventDefault();
          const s=servers.find(x=>x.id===draft.serverId);
          if(!s)return notify('请选择 SSH 主机。');
          const next={...draft,name:draft.name.trim(),destination:draft.action==='dynamic'?'':draft.destination.trim(),target_port:draft.action==='dynamic'?0:draft.target_port,bound:binding(s),id:draft.id||crypto.randomUUID()};
          if(!next.name||!valid(next)||(next.action!=='dynamic'&&!/^[a-z0-9:_.-]+$/i.test(next.destination)))return notify('请检查规则名称、目标地址和端口。');
          if(save(draft.id?rules.map(r=>r.id===draft.id?next:r):[...rules,next])){update(next.id);setDraft(undefined);setFilter('');}
        }}>
        <div className="flex justify-between"><h2 className="font-bold text-lg">{draft.id?'编辑转发规则':'新建转发规则'}</h2><button type="button" title="关闭" onClick={()=>setDraft(undefined)}><X size={17}/></button></div>
        <div className="grid grid-cols-3 gap-1 bg-slate-100 p-1 rounded-lg">
          {(Object.keys(titles) as Mode[]).map(m=><button key={m} type="button" onClick={()=>edit({action:m})} className={'py-2 rounded-md '+(m===draft.action?'bg-white text-blue-600 shadow-sm font-semibold':'text-slate-600')}>{titles[m]}</button>)}
        </div>
        <label className="block">规则名称<input className={field} maxLength={64} required autoFocus value={draft.name} onChange={e=>edit({name:e.target.value})}/></label>
        <label className="block">SSH 主机<select className={field} value={draft.serverId} onChange={e=>edit({serverId:e.target.value})}>
          {servers.map(s=><option key={s.id} value={s.id}>{s.name} · {endpoint(s)}</option>)}
        </select></label>
        <div className="grid grid-cols-3 gap-3">
          <label className="col-span-2">{draft.action==='remote'?'远端':'本机'}监听地址<input readOnly className={field+' text-slate-500'} value="127.0.0.1"/></label>
          <label>监听端口<input type="number" className={field} required min={1} max={65535} value={draft.listen||''} onChange={e=>edit({listen:+e.target.value})}/></label>
          {draft.action!=='dynamic'&&<><label className="col-span-2">{draft.action==='remote'?'本机侧':'服务器侧'}目标地址<input className={field} required value={draft.destination} onChange={e=>edit({destination:e.target.value})}/></label>
          <label>目标端口<input type="number" required min={1} max={65535} className={field} value={draft.target_port||''} onChange={e=>edit({target_port:+e.target.value})}/></label></>}
        </div>
        <div className="space-y-1.5">
          <span className="block text-slate-700">自动断开定时</span>
          <div className="grid grid-cols-4 gap-1 bg-slate-100 p-1 rounded-lg text-xs">
            {autoStopChoices.map(([mins,label])=>(
              <button
                key={mins}
                type="button"
                onClick={()=>edit({autoStopMinutes:mins})}
                className={'py-1.5 rounded-md transition ' + ((draft.autoStopMinutes||0)===mins?'bg-white text-blue-600 shadow-sm font-semibold':'text-slate-600 hover:text-slate-900')}
              >
                {label}
              </button>
            ))}
          </div>
        </div>
        <label className="flex items-center gap-2 text-xs text-slate-600">
          <input type="checkbox" checked={!!draft.autoStart} onChange={e=>edit({autoStart:e.target.checked})}/>
          打开该主机会话时自动启动此转发
        </label>
        <p className="text-xs bg-blue-50 text-blue-800 rounded-lg p-3 leading-5">{draft.action==='dynamic'?'应用可使用本机 SOCKS 代理，由 SSH 主机访问目标。':draft.action==='local'?'访问本机监听端口时，通过 SSH 主机连接目标服务。':'访问远端监听端口时，通过本机连接目标。请核实服务器的 GatewayPorts 策略。'}</p>
        <div className="flex justify-end gap-2"><button className="kd-action" type="button" onClick={()=>setDraft(undefined)}>取消</button><button className="kd-action primary">保存规则</button></div>
      </form>
      {hostKey&&(
        <div className="fixed inset-0 z-[95]">
          <HostKeyReview key={hostKey.id} request={hostKey} target={'端口转发 · '+hostKey.key.host} focused decide={decideHostKey}/>
        </div>
      )}
    </div>}
  </div>;
}
