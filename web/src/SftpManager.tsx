import React,{useEffect,useRef,useState} from 'react';
import {ArrowUp,ArrowUpRight,ArrowDownLeft,Eye,Folder,FolderOpen,FolderPlus,File as FileIcon,HardDrive,Server,RefreshCw,Upload,Download,Pause,Play,X,Search,Unlink,MoreHorizontal,Pencil,Trash2,Copy} from 'lucide-react';
import {endpoint} from './Hosts';
import {ServerPicker} from './ServerPicker';
import {binding,readableError,type ServiceProps} from './serviceChannel';
import {checkpoints,type Checkpoint} from './checkpoints';
import {RecoveryCenter,human,outputFile} from './RecoveryCenter';
import {listDirectory,transfer,remoteFileAction,type Directory,type Entry,type Task} from './transfers';
import {apiFetch,apiFetchBlob,type ServerItem} from './api';
import {HostKeyReview,type TrustRequest} from './HostKeyReview';
import {promptSessionCredential,sessionCredentialNeeded} from './sessionCredential';

const sorter=new Intl.Collator('zh',{numeric:true});
const compare=(a:Entry,b:Entry)=>Number(b.kind==='dir')-Number(a.kind==='dir')||sorter.compare(a.name,b.name);
const join=(parent:string,name:string)=>parent.replace(/\/+$/,'')+'/'+name;
const parent=(path:string)=>path.replace(/\/[^/]+\/?$/,'')||'/';
const busy=(t:Task)=>['queued','running','paused'].includes(t.state);
type Running={id:number;abort:AbortController;paused:boolean;wake?:()=>void};
type Local=Entry&{path?:string;file?:File;handle?:FileSystemFileHandle|FileSystemDirectoryHandle};
type LocalFsResp={
  path:string;
  parent:string|null;
  drives:string[];
  quick_places:Array<{name:string;path:string}>;
  entries:Array<{name:string;path:string;kind:Entry['kind'];size:number|null;modified?:number|null}>;
  omitted:number;
};
function shortTime(sec?:number){
  if(!sec)return '';
  const d=new Date(sec*1000);
  if(Number.isNaN(d.getTime()))return '';
  const mm=String(d.getMonth()+1).padStart(2,'0');
  const dd=String(d.getDate()).padStart(2,'0');
  const hh=String(d.getHours()).padStart(2,'0');
  const mi=String(d.getMinutes()).padStart(2,'0');
  return `${mm}-${dd} ${hh}:${mi}`;
}
type PickerWindow=Window & {showDirectoryPicker?:()=>Promise<FileSystemDirectoryHandle>;showSaveFilePicker?:(o:{suggestedName:string})=>Promise<FileSystemFileHandle>};
const picker=window as PickerWindow;
const icon='p-1.5 rounded-md hover:bg-slate-100 hover:text-blue-600 disabled:opacity-30';
const field='min-w-0 flex-1 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs focus:border-blue-400';
type Props=ServiceProps&{
  owner:number; recoveryOpen:boolean;showRecovery:(open:boolean)=>void;onCount:(n:number)=>void;focusFiles:(id:string)=>void;
  server?:ServerItem;hostColor:(n:string)=>string;change:(id:string)=>void;legacy:()=>void;onPreview?:(server:ServerItem,filePath:string)=>void;visible:boolean;};

function FileRows({items,remote,row}:{items:Local[];remote:boolean;row:(item:Local,remote:boolean,index:number)=>React.ReactNode}){
  const container=useRef<HTMLDivElement>(null);
  const [start,setStart]=useState(0);
  const [count,setCount]=useState(32);
  const height=36;
  React.useLayoutEffect(()=>{
    const node=container.current!;
    const observer=new ResizeObserver(()=>setCount(Math.ceil(node.clientHeight/height)+12));
    observer.observe(node);
    return ()=>observer.disconnect();
  },[]);
  const top=Math.min(start,Math.max(0,items.length-count));
  const end=Math.min(items.length,top+count);
  return <div ref={container} data-files={remote?'remote':'local'} className="overflow-auto h-full"
    onScroll={e=>setStart(Math.max(0,Math.floor(e.currentTarget.scrollTop/height)-6))}>
    <div style={{paddingTop:top*height,paddingBottom:(items.length-end)*height}}>
      {items.slice(top,end).map((item,i)=>row(item,remote,top+i))}
    </div>
  </div>;
}

export function SftpManager({owner,recoveryOpen,showRecovery,onCount,focusFiles,server,servers,change,hostColor,visible,legacy,onPreview,ask,notify,onBusy}:Props){
  const label: Record<Task['state'], string> = { queued: '等待中', running: '传输中', paused: '已暂停', failed: '失败', done: '已完成', cancelled: '已取消' };
  const [directory,setDirectory]=useState<Directory>();
  const [path,setPath]=useState('.');
  const [filter,setFilter]=useState('');
  const [error,setError]=useState('');
  const [loading,setLoading]=useState(false);
  const listing=useRef<AbortController>();
  const [local,setLocal]=useState<Local[]>([]);
  const [trail,setTrail]=useState<FileSystemDirectoryHandle[]>([]);
  const [localMode,setLocalMode]=useState<'native'|'handle'|'picked'>('picked');
  const [localDirPath,setLocalDirPath]=useState('');
  const [localPathInput,setLocalPathInput]=useState('');
  const [localParent,setLocalParent]=useState<string|null>(null);
  const [localDrives,setLocalDrives]=useState<string[]>([]);
  const [localQuickPlaces,setLocalQuickPlaces]=useState<Array<{name:string;path:string}>>([]);
  const [localOmitted,setLocalOmitted]=useState(0);
  const [localLoading,setLocalLoading]=useState(false);
  const [localError,setLocalError]=useState('');
  const [localReadingPath,setLocalReadingPath]=useState<string|null>(null);
  const localLoadedOnce=useRef(false);
  const [localFilter,setLocalFilter]=useState('');
  const [dragging,setDragging]=useState(false);
  const input=useRef<HTMLInputElement>(null);
  const [tasks,setTasks]=useState<Task[]>([]);
  const [saved,setSaved]=useState<Checkpoint[]>([]);
  const refreshId=useRef(0);
  const [storageError,setStorageError]=useState(false);
  const [ctxMenu,setCtxMenu]=useState<{item:Entry;x:number;y:number}|null>(null);
  const [renameDraft,setRenameDraft]=useState<{path:string;value:string}|null>(null);
  const [mkdirDraft,setMkdirDraft]=useState<string|null>(null);
  const [opBusy,setOpBusy]=useState(false);
  const [hostKeyRequest,setHostKeyRequest]=useState<TrustRequest|null>(null);
  // 多个并行操作（目录读取 / 多个传输）同时遇到未知主机时按队列逐个核对，避免后者覆盖前者
  const hostKeyQueue=useRef<{request:TrustRequest;resolve:(allow:boolean)=>void}[]>([]);
  const syncHostKey=()=>setHostKeyRequest(hostKeyQueue.current[0]?.request??null);
  const confirmHostKey=React.useCallback((request:TrustRequest)=>new Promise<boolean>(resolve=>{
    const q=hostKeyQueue.current;
    if(q.some(item=>item.request.id===request.id))return;
    q.push({request,resolve});
    setHostKeyRequest(q[0].request);
  }),[]);
  function decideHostKey(id:string,allow:boolean){
    const q=hostKeyQueue.current;
    const index=q.findIndex(item=>item.request.id===id);
    if(index<0)return;
    const [item]=q.splice(index,1);
    syncHostKey();
    item.resolve(allow);
  }
  useEffect(()=>{
    if(!ctxMenu)return;
    const dismiss=()=>setCtxMenu(null);
    const onKey=(e:KeyboardEvent)=>{if(e.key==='Escape')setCtxMenu(null);};
    window.addEventListener('click',dismiss);
    window.addEventListener('contextmenu',dismiss);
    window.addEventListener('scroll',dismiss,true);
    window.addEventListener('keydown',onKey);
    return ()=>{
      window.removeEventListener('click',dismiss);
      window.removeEventListener('contextmenu',dismiss);
      window.removeEventListener('scroll',dismiss,true);
      window.removeEventListener('keydown',onKey);
    };
  },[ctxMenu]);
  const refresh=React.useCallback(async()=>{
    const id=++refreshId.current;
    try{
      const items=await checkpoints(owner);
      if(id===refreshId.current){setSaved(items);setStorageError(false);}
    }catch{if(id===refreshId.current)setStorageError(true);}
  },[owner]);
  useEffect(()=>{void refresh();},[refresh,recoveryOpen]);
  const currentId=useRef('');
  const available=saved.filter(cp=>!tasks.some(t=>busy(t)&&t.checkpoint?.id===cp.id)&&currentId.current!==cp.id);
  useEffect(()=>onCount(available.length),[available.length,onCount]);
  const current=useRef<Running>();
  const serial=useRef(0);
  const localVersion=useRef(0);
  const target=server?binding(server):'';
  const activeIds=JSON.stringify(Array.from(new Set(tasks.filter(busy).map(t=>t.server.id))));
  useEffect(()=>{onBusy(JSON.parse(activeIds));},[activeIds]);
  const shown=useRef('');
  const remoteDirRef=useRef('');
  remoteDirRef.current=directory?.path||'';
  React.useLayoutEffect(()=>{
    if(!visible||!server||shown.current===target)return;
    shown.current=target;
    listing.current?.abort();
    setDirectory(undefined);setError('');setLoading(false);setFilter('');setPath(server?.default_dir||'.');
  },[target,visible]);
  useEffect(()=>()=>{listing.current?.abort();current.current?.abort.abort();current.current?.wake?.();},[]);
  async function read(value:string){
    if(!server)return;
    listing.current?.abort();
    const request=new AbortController();listing.current=request;
    setLoading(true);setError('');
    try{
      const result=await listDirectory(server,value||'.',request.signal,confirmHostKey);
      if(request.signal.aborted||shown.current!==target)return;
      setPath(result.path);setDirectory(result);setFilter('');
    }catch(e){
      if(request.signal.aborted)return;
      let message=readableError(e);
      if(server&&sessionCredentialNeeded(server,message)){
        setLoading(false);
        const password=await promptSessionCredential(server,message);
        if(request.signal.aborted)return;
        if(password!==null){void read(value);return;}
        message='未输入本次会话登录密码，已取消读取远程目录。';
      }
      if(!request.signal.aborted)setError(message);
    }
    finally{if(listing.current===request)setLoading(false);}
  }
  async function loadLocalDir(targetPath:string,silent=false){
    const id=++localVersion.current;
    setLocalLoading(true);
    if(!silent)setLocalError('');
    try{
      const qs=targetPath?`?path=${encodeURIComponent(targetPath)}`:'';
      const res=await apiFetch<LocalFsResp>(`/api/v1/local-fs/list${qs}`);
      if(id!==localVersion.current)return;
      setLocalMode('native');
      setTrail([]);
      setLocalDirPath(res.path);
      setLocalPathInput(res.path);
      setLocalParent(res.parent);
      setLocalDrives(res.drives||[]);
      setLocalQuickPlaces(res.quick_places||[]);
      setLocalOmitted(res.omitted||0);
      setLocal(
        (res.entries||[]).map(e=>({
          name:e.name,
          path:e.path,
          kind:e.kind,
          size:e.size,
          modified:e.modified??undefined,
        })).sort(compare)
      );
      setLocalFilter('');
      setLocalError('');
    }catch(e){
      if(id!==localVersion.current)return;
      if(!silent){
        setLocalError(readableError(e));
      }
    }finally{
      if(id===localVersion.current)setLocalLoading(false);
    }
  }
  useEffect(()=>{
    if(!visible||localLoadedOnce.current)return;
    localLoadedOnce.current=true;
    void loadLocalDir('',true);
  },[visible]);
  async function browse(stack:FileSystemDirectoryHandle[]){
    const id=++localVersion.current;
    const rows:Local[]=[];
    try{
      const root=stack[stack.length-1] as FileSystemDirectoryHandle & {values():AsyncIterableIterator<FileSystemFileHandle|FileSystemDirectoryHandle>};
      for await(const h of root.values()){
        if(id!==localVersion.current)return;
        rows.push({name:h.name,kind:h.kind==='directory'?'dir':'file',size:null,handle:h});
        if(rows.length>=5000){notify('本机目录只显示前 5000 项');break;}
      }
      if(id===localVersion.current){setLocalMode('handle');setLocal(rows.sort(compare));setTrail(stack);setLocalFilter('');setLocalError('');}
    }catch(e){notify(readableError(e));}
  }
  async function chooseDirectory(){
    try{if(picker.showDirectoryPicker)await browse([await picker.showDirectoryPicker()]);else input.current?.click();}
    catch(e){if((e as Error).name!=='AbortError')notify('无法打开文件夹，可改用选择文件或拖拽上传。');}
  }
  function addFiles(files:File[]){
    if(!files.length)return;
    ++localVersion.current;setLocalMode('picked');setTrail([]);setLocalFilter('');setLocalError('');
    setLocal(files.map(file=>({name:file.name,size:file.size,kind:'file' as const,file})).sort(compare));
  }
  function patch(id:number,change:Partial<Task>){
    setTasks(prev=>prev.map(t=>t.id===id?{...t,...change}:t));
  }
  async function runRemoteOp(action:'mkdir'|'rename'|'remove',itemPath:string,target='',successMsg=''){
    if(!server||opBusy)return;
    setOpBusy(true);
    try{
      for(let attempt=0;attempt<2;attempt++){
        try{
          await remoteFileAction(server,action,itemPath,target,new AbortController().signal,confirmHostKey);
          setCtxMenu(null);setRenameDraft(null);setMkdirDraft(null);
          if(successMsg)notify(successMsg);
          if(directory)await read(directory.path);
          return;
        }catch(e){
          const message=readableError(e);
          if(attempt===0&&sessionCredentialNeeded(server,message)){
            const password=await promptSessionCredential(server,message);
            if(password!==null)continue;
          }
          notify(message);
          return;
        }
      }
    }finally{
      setOpBusy(false);
    }
  }
  function cancel(t:Task){
    const running=current.current;
    if(running?.id===t.id){running.abort.abort();running.wake?.();}
    patch(t.id,{state:'cancelled',speed:0,message:t.state==='queued'?'':'取消请求已发出，请核对目标文件状态。'});
  }
  function pause(t:Task){
    const running=current.current;
    if(!running||running.id!==t.id)return;
    running.paused=!running.paused;
    if(!running.paused)running.wake?.();
    patch(t.id,{state:running.paused?'paused':'running'});
  }
  useEffect(()=>{
    if(current.current)return;
    const t=tasks.find(x=>x.state==='queued');
    if(!t)return;
    if(!servers.some(s=>binding(s)===binding(t.server))){patch(t.id,{state:'failed',message:'主机已变更，请重新选择目标。'});return;}
    const run:Running={id:t.id,abort:new AbortController(),paused:false};
    current.current=run;
    patch(t.id,{state:'running'});
    let last=0, then=performance.now(), base=t.checkpoint?.offset||0, speed=0;
    let cp=t.checkpoint;
    let phase='';
    transfer(t,{owner,onHostKey:confirmHostKey,checkpoint:value=>{cp=value;currentId.current=value.id;},signal:run.abort.signal,wait:async()=>{
      while(run.paused && !run.abort.signal.aborted)await new Promise<void>((resolve,reject)=>{
        const timer=window.setTimeout(()=>reject(new Error('暂停超过 10 分钟，已中止传输，请重新确认文件。')),600000);
        run.wake=()=>{window.clearTimeout(timer);run.wake=undefined;resolve();};
      });
      if(run.abort.signal.aborted)throw new Error('已取消');
    },progress:(value,stage='')=>{
      const now=performance.now();
      const elapsed=now-then;
      if(stage){then=now;base=value;speed=0;}
      else if(elapsed>=500){
        const latest=(value-base)*1000/elapsed;
        speed=speed?speed*0.6+latest*0.4:latest;
        then=now;base=value;
      }
      if(now-last>=150||(!stage&&value===t.size)||!!stage!==!!phase){
        patch(t.id,{progress:value,speed,message:stage});
        last=now;phase=stage;
      }
    }}).then(warning=>{
      patch(t.id,{state:'done',progress:t.size,speed:0,message:warning||(t.action==='download'&&!t.sink?'已交给浏览器保存':''),file:undefined,sink:undefined,checkpoint:undefined});
      if(t.action==='upload'&&binding(t.server)===shown.current){
        const name=t.path.split('/').pop()!;
        setDirectory(d=>{
          if(!d||d.path!==parent(t.path))return d;
          const rest=d.entries.filter(e=>e.name!==name);
          return {...d,entries:[...rest,{kind:'file',name,size:t.size}]};
        });
      }
    }).catch(async e=>{
      const cancelled=run.abort.signal.aborted;
      const message=cancelled?'已中止本次传输。':readableError(e);
      if(!cancelled&&sessionCredentialNeeded(t.server,message)){
        const password=await promptSessionCredential(t.server,message);
        if(password!==null){
          patch(t.id,{state:'queued',checkpoint:cp,speed:0,progress:cp?.offset||0,message:'已输入本次会话密码，正在重试…'});
          return;
        }
      }
      patch(t.id,{state:cancelled?'cancelled':'failed',checkpoint:cp,speed:0,progress:cp?.offset||0,
        message:message+(cp?' 已保留断点。':'')});
      if(!cancelled)notify('传输中断 · '+t.path.split('/').pop()+' · '+message);
    }).finally(()=>{
      current.current=undefined;currentId.current='';
      setTasks(prev=>[...prev]);
      void refresh();
    });
  },[tasks,servers]);
  function upload(files:File[]){
    if(!files.length||!server)return;
    if(storageError)return notify('断点存储不可用，请先重新检查本机存储。');
    if(shown.current!==target){notify('目标主机已变化，请重新选择文件。');return;}
    if(!directory||loading){notify('请先读取并确认远程目录。');return;}
    if(files.length>100){notify('一次最多添加 100 个文件');return;}
    if(path!==directory.path){notify('目录输入已更改，请按 Enter 读取新目录后再上传。');return;}
    const dirNames=new Set(directory.entries.filter(e=>e.kind==='dir').map(e=>e.name));
    const existingFiles=new Set(directory.entries.filter(e=>e.kind!=='dir').map(e=>e.name));
    for(const t of tasks)if(busy(t)&&t.action==='upload'&&t.server.id===server.id&&parent(t.path)===directory.path)
      existingFiles.add(t.path.split('/').pop()!);
    const seen=new Set<string>();
    for(const file of files){
      if(!file.name||file.name==='.'||file.name==='..'||/[\/\\\x00-\x1f]/.test(file.name)){notify('文件名无效，未加入队列 · '+file.name);return;}
      if(dirNames.has(file.name)){notify('远程目录中已有同名文件夹，请先重命名或删除 · '+file.name);return;}
      if(seen.has(file.name)){notify('一次上传中存在重名文件，未加入队列 · '+file.name);return;}
      seen.add(file.name);
    }
    const conflicts=files.filter(f=>existingFiles.has(f.name));
    const push=()=>{
      const batch=files.map(file=>({id:++serial.current,server,action:'upload' as const,file,path:join(path,file.name),size:file.size,state:'queued' as const,progress:0,overwrite:existingFiles.has(file.name)}));
      setTasks(prev=>[...prev,...batch]);
    };
    if(conflicts.length){
      ask({title:'覆盖 '+conflicts.length+' 个同名文件？',message:endpoint(server)+'\n'+path+'\n\n'+conflicts.map(f=>f.name+' · '+human(f.size)).join('\n')+'\n\n同名文件将被覆盖，原内容不可恢复。',danger:true,confirmText:'覆盖并上传',onConfirm:push});
    }else{
      ask({title:'确认上传 '+files.length+' 个文件',message:endpoint(server)+'\n'+path+'\n\n'+files.map(f=>f.name+' · '+human(f.size)).join('\n'),confirmText:'加入传输队列',onConfirm:push});
    }
  }
  async function download(item:Entry){
    if(directory&&path!==directory.path){notify('请先按 Enter 确认当前远程目录。');return;}
    if(!directory||!server||item.kind!=='file'||item.size==null)return;
    if(storageError)return notify('断点存储不可用，请先重新检查本机存储。');
    if(navigator.storage?.estimate){
      const storage=await navigator.storage.estimate().catch(()=>undefined);
      if(storage?.quota&&item.size*1.02>storage.quota-(storage.usage||0)){
        notify('本机缓存空间不足，预计需要 '+human(item.size)+'。请清除旧断点后重试。');return;
      }
    }
    const task:Task={id:++serial.current,server,action:'download',path:join(directory.path,item.name),size:item.size,state:'queued',progress:0};
    try{
      task.sink=await outputFile(item.name,task.size);
      task.modified=item.modified;
      setTasks(prev=>[...prev,task]);
    }catch(e){if((e as Error).name!=='AbortError')notify(readableError(e));}
  }
  async function pickLocal(item:Local){
    if(localMode==='native'&&item.kind==='dir'&&item.path){
      return loadLocalDir(item.path);
    }
    if(item.handle?.kind==='directory')return browse([...trail,item.handle]);
    if(localMode==='native'&&item.path&&item.kind==='file'){
      if(!directory||loading){notify('请先在右侧连接并读取远程目录，再点击上传。');return;}
      if(localReadingPath)return;
      const expectedTarget=shown.current;
      const expectedRemoteDir=directory.path;
      setLocalReadingPath(item.path);
      try{
        const blob=await apiFetchBlob(`/api/v1/local-fs/read?path=${encodeURIComponent(item.path)}`);
        if(shown.current!==expectedTarget||remoteDirRef.current!==expectedRemoteDir){
          notify('远程目标或目录已变化，已取消本次上传，请重试。');
          return;
        }
        const file=new File([blob],item.name,{lastModified:item.modified?item.modified*1000:Date.now()});
        upload([file]);
      }catch(e){notify(readableError(e));}
      finally{setLocalReadingPath(null);}
      return;
    }
    try{
      const f=item.file||(item.handle?.kind==='file'?await item.handle.getFile():undefined);
      if(f)upload([f]);
    }catch(e){notify(readableError(e));}
  }
  function row(item:Local,remote:boolean,index:number){
    const dir=item.kind==='dir';
    const reading=!remote&&Boolean(item.path&&localReadingPath===item.path);
    const disabled=reading||(!dir&&(item.kind!=='file'||(remote?item.size==null:!directory||loading)));
    const act=()=>{if(remote){if(dir)void read(join(directory!.path,item.name));else void download(item);}else void pickLocal(item);};
    return <div key={(item.path||item.name)+':'+index}
      onContextMenu={remote&&directory?e=>{e.preventDefault();e.stopPropagation();setCtxMenu({item,x:e.clientX,y:e.clientY});}:undefined}
      className="group flex items-center gap-2 h-[36px] border-b border-slate-100 text-xs px-3 hover:bg-blue-50/60">
      {dir?<Folder size={16} className="shrink-0 text-blue-500" fill="#dbeafe"/>:<FileIcon size={15} className="shrink-0 text-slate-400"/>}
      {dir?<button className="truncate text-left hover:text-blue-600 flex-1 min-w-0 font-medium text-slate-800" onClick={act}>{item.name}</button>:<span className="truncate flex-1 text-slate-700" title={item.path||item.name}>{item.name}</span>}
      {!dir&&item.modified&&<span className="text-slate-400 text-[11px] tabular-nums hidden xl:inline">{shortTime(item.modified)}</span>}
      <span className="text-slate-400 text-[11px] tabular-nums shrink-0">{dir?'文件夹':item.kind==='link'?'链接':human(item.size)}</span>
      {remote&&!dir&&item.kind==='file'&&onPreview&&server&&(
        <button className={icon} title={'只读预览 '+item.name} onClick={()=>onPreview(server,join(directory!.path,item.name))}>
          <Eye size={14}/>
        </button>
      )}
      {remote&&directory&&(
        <button className={icon} title={'更多操作 '+item.name}
          onClick={e=>{e.stopPropagation();const r=e.currentTarget.getBoundingClientRect();setCtxMenu({item,x:Math.min(r.left,window.innerWidth-190),y:r.bottom+4});}}>
          <MoreHorizontal size={14}/>
        </button>
      )}
      <button
        disabled={disabled}
        className={icon}
        title={dir?'打开 '+item.name:remote?'下载 '+item.name:!directory?'请先在右侧连接并读取远程目录后再上传':'上传 '+item.name}
        onClick={act}
      >
        {reading?<RefreshCw size={14} className="animate-spin text-blue-600"/>:dir?<FolderOpen size={14}/>:remote?<Download size={14}/>:<Upload size={14}/>}
      </button>
    </div>;
  }
  const remoteRows=React.useMemo(()=>{
    const q=filter.toLowerCase();
    return (directory?.entries||[]).filter(e=>e.name.toLowerCase().includes(q)).sort(compare);
  },[directory,filter]);
  const localRows=React.useMemo(()=>{
    const q=localFilter.toLowerCase();
    return local.filter(e=>e.name.toLowerCase().includes(q));
  },[local,localFilter]);
  const drawer=recoveryOpen?<RecoveryCenter saved={available} servers={servers} owner={owner} ask={ask} notify={notify}
    close={()=>showRecovery(false)}
    forget={id=>{
      setSaved(prev=>prev.filter(cp=>cp.id!==id));
      setTasks(prev=>prev.filter(t=>t.checkpoint?.id!==id));
    }}
    restore={(cp,s,file,sink)=>{
      const t:Task={id:++serial.current,server:s,file,sink,action:cp.action,path:cp.path,size:cp.size,state:'queued',progress:cp.offset,checkpoint:cp};
      setTasks(prev=>[...prev.filter(x=>x.checkpoint?.id!==cp.id),t]);
      focusFiles(s.id);
    }}/>:null;
  if(!visible||!server)return drawer;
  const active=tasks.filter(busy).length;
  return <div className="flex flex-col min-w-0 flex-1 bg-slate-100 overflow-auto text-xs">
    {drawer}
    {storageError&&<div role="alert" className="p-3 bg-amber-50 text-amber-800">断点存储不可用，请允许本机存储并确认剩余磁盘空间。<button className="underline ml-2" onClick={()=>void refresh()}>重新检查</button></div>}
    <div className="bg-white border-b px-5 py-3 flex items-center gap-3 flex-wrap">
      <FolderOpen className="text-blue-600" size={18}/><h2 className="text-sm font-semibold">远程文件</h2>
      <span className="text-blue-700 bg-blue-50 px-2 py-1 rounded">SFTP</span>
      <button className="text-slate-500 hover:text-blue-600" onClick={legacy}>SSH 文件预览</button>
      <div className="ml-auto"><ServerPicker servers={servers} value={server.id} onChange={change} hostColor={hostColor}/></div>
    </div>
    <div className="flex-1 grid grid-cols-2 gap-3 min-h-[300px] p-4 pb-3">
      <section className="bg-white border rounded-xl min-w-0 flex flex-col overflow-hidden">
        <div className="flex items-center gap-2 px-4 h-12 border-b shrink-0">
          <HardDrive size={16} className="text-slate-500 shrink-0"/>
          <strong className="shrink-0">本机</strong>
          {localDrives.length>1&&(
            <div className="flex items-center gap-1 overflow-x-auto no-scrollbar">
              {localDrives.map(d=>{
                const active=localMode==='native'&&localDirPath.toUpperCase().startsWith(d.toUpperCase());
                return (
                  <button
                    key={d}
                    type="button"
                    onClick={()=>void loadLocalDir(d)}
                    className={`px-2 py-0.5 rounded-md text-[11px] mono border transition shrink-0 ${
                      active
                        ?'bg-blue-50 border-blue-200 text-blue-700 font-semibold'
                        :'bg-slate-50 border-slate-200 text-slate-600 hover:bg-slate-100'
                    }`}
                  >
                    {d.replace(/\\$/,'')}
                  </button>
                );
              })}
            </div>
          )}
          <div className="ml-auto flex items-center gap-1 shrink-0">
            {localMode!=='native'&&localDirPath&&(
              <button className="kd-toggle text-blue-600" onClick={()=>void loadLocalDir(localDirPath)}>本机目录</button>
            )}
            {localMode!=='native'&&!localDirPath&&(
              <button className="kd-toggle" onClick={chooseDirectory}>打开文件夹</button>
            )}
            <button className="kd-toggle" onClick={()=>input.current?.click()}>选择文件</button>
          </div>
          <input ref={input} type="file" multiple hidden onChange={e=>{addFiles(Array.from(e.target.files||[]));e.target.value='';}}/>
        </div>

        {localQuickPlaces.length>0&&(
          <div className="flex items-center gap-1.5 px-3 py-1.5 bg-slate-50/70 border-b overflow-x-auto no-scrollbar shrink-0">
            {localQuickPlaces.map(qp=>{
              const active=localMode==='native'&&localDirPath.toLowerCase()===qp.path.toLowerCase();
              return (
                <button
                  key={qp.name}
                  type="button"
                  onClick={()=>void loadLocalDir(qp.path)}
                  className={`px-2 py-0.5 rounded-md text-[11px] transition shrink-0 ${
                    active
                      ?'bg-[#0F1E30] text-white font-medium'
                      :'text-slate-600 hover:bg-white hover:text-slate-900 border border-transparent hover:border-slate-200'
                  }`}
                >
                  {qp.name}
                </button>
              );
            })}
          </div>
        )}

        {localMode==='native'?(
          <form className="flex items-center px-3 gap-1.5 py-2 border-b shrink-0" onSubmit={e=>{e.preventDefault();void loadLocalDir(localPathInput);}}>
            <button type="button" className={icon} title="本机上级目录" disabled={!localParent||localLoading} onClick={()=>localParent&&void loadLocalDir(localParent)}><ArrowUp size={15}/></button>
            <input aria-label="本机目录" disabled={localLoading} className={field+' mono'} value={localPathInput} onChange={e=>{setLocalPathInput(e.target.value);if(localError)setLocalError('');}} placeholder="输入本机路径，按 Enter 打开"/>
            <button type="submit" className={icon} title="刷新本机目录" disabled={localLoading}><RefreshCw size={15} className={localLoading?'animate-spin':''}/></button>
          </form>
        ):(
          <div className="flex gap-1.5 items-center px-3 py-2 border-b shrink-0">
            <button className={icon} title="本机上级目录" disabled={trail.length<2} onClick={()=>browse(trail.slice(0,-1))}><ArrowUp size={15}/></button>
            <span className="truncate text-slate-500">{trail.map(t=>t.name).join('/')||'已选文件'}</span>
            <Search className="ml-auto text-slate-400 shrink-0" size={14}/><input className={field+' max-w-[45%]'} value={localFilter} onChange={e=>setLocalFilter(e.target.value)} placeholder="筛选本机文件"/>
          </div>
        )}

        {localError&&<p role="alert" className="bg-red-50 text-red-700 px-3 py-2 border-b text-xs break-all">{localError}</p>}

        <div className="flex-1 min-h-0 overflow-hidden">
          {localLoading&&!localRows.length?(
            <div className="h-full grid place-content-center text-center text-slate-400 gap-2">
              <RefreshCw size={24} className="mx-auto animate-spin text-blue-400"/>
              <span>正在读取本机目录…</span>
            </div>
          ):!localRows.length?(
            <div className="h-full grid place-content-center text-center text-slate-400 gap-2">
              <FolderOpen size={32} className="mx-auto text-slate-300"/>
              {localFilter?'无匹配项':localMode==='native'?'当前文件夹为空':'选择本机文件，或拖入右侧上传'}
            </div>
          ):<FileRows key={(localMode==='native'?localDirPath:trail.map(x=>x.name).join('/'))+localFilter} items={localRows} remote={false} row={row}/>}
        </div>

        <div className="flex items-center px-3 py-1.5 gap-2 border-t text-slate-500 shrink-0">
          <span className="truncate" title={localDirPath}>
            {localMode==='native'?`${localDirPath} · ${localRows.length} 项${localOmitted?` · 已略过 ${localOmitted} 项`:''}`:`${localRows.length} 项`}
          </span>
          {localMode==='picked'&&localRows.length>0&&(
            <button className="ml-auto text-blue-600 disabled:text-slate-400 shrink-0" disabled={!directory||loading} onClick={()=>upload(localRows.map(e=>e.file!))}>上传当前列表 →</button>
          )}
          {localMode==='native'&&(
            <input className={field+' ml-auto max-w-[42%]'} value={localFilter} onChange={e=>setLocalFilter(e.target.value)} placeholder="筛选本机文件"/>
          )}
        </div>
      </section>
      <section className={'bg-white border rounded-xl min-w-0 flex flex-col overflow-hidden '+(dragging?'ring-2 ring-blue-500':'')}
        onDragOver={e=>{e.preventDefault();setDragging(true);}} onDragLeave={()=>setDragging(false)}
        onDrop={e=>{e.preventDefault();setDragging(false);const files=Array.from(e.dataTransfer.files);if(localMode!=='native')addFiles(files);upload(files);}}>
        <div className="flex items-center gap-2 px-4 h-12 shrink-0 border-b">
          <Server size={16} className="text-blue-600 shrink-0"/><strong className="truncate">{server.name}</strong>
          <span className="mono text-slate-500 truncate">{endpoint(server)}</span>
          {(directory || loading) && (
            <button
              type="button"
              title="断开当前远程目录视图"
              className="ml-auto inline-flex items-center gap-1 px-2.5 py-1 rounded-lg border border-slate-200 text-slate-600 hover:text-red-600 hover:border-red-200 hover:bg-red-50 transition-colors shrink-0"
              onClick={() => { listing.current?.abort(); setDirectory(undefined); setError(''); }}
            >
              <Unlink size={13} /> 断开
            </button>
          )}
        </div>
        <form className="flex items-center px-3 gap-1.5 py-2 border-b" onSubmit={e=>{e.preventDefault();void read(path);}}>
          <button type="button" className={icon} title="新建文件夹" disabled={!directory||loading} onClick={()=>setMkdirDraft('')}><FolderPlus size={15}/></button>
          <button type="button" className={icon} title="远程上级目录" disabled={!directory||directory.path==='/'||loading} onClick={()=>read(parent(directory!.path))}><ArrowUp size={15}/></button>
          <input aria-label="远程目录" disabled={loading} className={field+' mono'} value={path} onChange={e=>setPath(e.target.value)} placeholder="输入远程目录，按 Enter 读取"/>
          <button className={icon} title="读取远程目录" disabled={loading}><RefreshCw size={15} className={loading?'animate-spin':''}/></button>
        </form>
        {error&&<p role="alert" className="bg-red-50 text-red-700 p-3 break-all">{error}</p>}
        <div className="flex-1 overflow-auto">
          {!directory?<div className="h-full grid place-content-center text-center text-slate-500 gap-3">
            <Server size={32} className="mx-auto text-blue-300"/>
            {loading?<button className="kd-toggle" onClick={()=>listing.current?.abort()}>取消读取</button>:<>
            <span>首次连接时会在此处核对主机指纹</span>
            <button className="kd-action primary justify-center" onClick={()=>read(path)}>连接并读取远程目录</button></>}
          </div>:remoteRows.length?<FileRows key={directory.path+filter} items={remoteRows} remote row={row}/>:<div className="py-12 text-center text-slate-400">{filter?'无匹配项':'目录为空，可将文件拖到这里'}</div>}
        </div>
        {directory&&<div className="flex items-center px-3 py-1.5 gap-2 text-slate-500 border-t">
          <span className="truncate" title={directory.path}>{directory.path} · {remoteRows.length} 项 {directory.omitted?' · 已略过 '+directory.omitted+' 项':''}</span>
          <input className={field+' ml-auto max-w-[42%]'} value={filter} onChange={e=>setFilter(e.target.value)} placeholder="筛选远程文件"/>
        </div>}
      </section>
    </div>
    <section className="mx-4 mb-4 rounded-xl border bg-white overflow-hidden min-h-[76px] max-h-[30%] flex flex-col">
      <div className="px-4 py-3 flex gap-2 items-center border-b"><strong>传输队列</strong><span className="text-slate-500">{active} 个待完成</span>
        <button className="ml-auto text-blue-600 kd-toggle" onClick={()=>showRecovery(true)}>恢复中心{available.length?' · '+available.length:''}</button>
        <button className="text-slate-500 hover:text-blue-600" onClick={()=>setTasks(prev=>prev.filter(busy))}>清除已结束</button>
      </div>
      <div className="overflow-auto">
        {!tasks.length&&<p className="text-slate-400 px-4 py-3">切换页面后传输会继续。中断后可在恢复中心手动续传，下载会占用本机缓存空间。</p>}
        {tasks.map(t=><div key={t.id} className="flex items-center gap-3 px-4 py-2 border-b last:border-0">
          {t.action==='upload'?<ArrowUpRight size={16} className="text-blue-600"/>:<ArrowDownLeft size={16} className="text-emerald-600"/>}
          <div className="min-w-0 flex-1"><div className="truncate" title={endpoint(t.server)+' · '+t.path}>{t.server.name} · {t.path}</div>
            {t.message&&<div className="text-[11px] text-slate-500 break-all">{t.message}</div>}
          </div>
          {t.state==='running'&&!!t.speed&&<span className="text-blue-600 tabular-nums">{human(t.speed)}/s</span>}
          <span className="text-slate-500 tabular-nums">{human(t.progress)} / {human(t.size)}</span>
          <progress className="w-24 h-1.5 accent-blue-600" value={t.state==='done'?1:t.progress/Math.max(1,t.size)} max={1}/>
          <span className={t.state==='failed'?'text-red-600':t.state==='done'?'text-emerald-600':'text-slate-600'}>{label[t.state]}</span>
          <div className="w-16 flex justify-end">
            {(t.state==='running'||t.state==='paused')&&<button className={icon} title={t.state==='paused'?'继续传输':'暂停传输（最多 10 分钟）'} onClick={()=>pause(t)}>{t.state==='paused'?<Play size={14}/>:<Pause size={14}/>}</button>}
            {busy(t)?<button title="取消传输" className={icon} onClick={()=>cancel(t)}><X size={14}/></button>:
              t.state!=='done'&&<button className="text-blue-600" disabled={current.current?.id===t.id} onClick={()=>ask({
                title:t.checkpoint?'断点续传':'重新传输',message:endpoint(t.server)+'\n'+t.path+'\n'+(t.checkpoint?.downloaded?'仅从本机缓存保存，不连接服务器。':t.checkpoint?'将校验已保存的 '+human(t.checkpoint.offset)+' 后继续。':'将从头开始传输。'),
                confirmText:t.checkpoint?'继续传输':'重试',onConfirm:()=>patch(t.id,{state:'queued',progress:t.checkpoint?.offset||0,message:''})})}>{t.checkpoint?'续传':'重试'}</button>}
          </div>
        </div>)}
      </div>
    </section>
    {ctxMenu&&server&&directory&&(()=>{
      const item=ctxMenu.item;
      const full=join(directory.path,item.name);
      const close=()=>setCtxMenu(null);
      const remove=()=>{close();ask({
        title:'删除'+(item.kind==='dir'?'远程文件夹':'远程文件'),
        message:endpoint(server)+'\n'+full+'\n\n'+(item.kind==='dir'?'仅空文件夹可删除；删除后不可恢复。':'删除后不可恢复。'),
        danger:true,confirmText:'删除',
        onConfirm:()=>runRemoteOp('remove',full,'','已删除 '+item.name),
      });};
      return <div role="menu" aria-label={'远程文件操作 '+item.name} onClick={e=>e.stopPropagation()}
        style={{left:Math.max(8,Math.min(ctxMenu.x,window.innerWidth-196)),top:Math.max(8,Math.min(ctxMenu.y,window.innerHeight-260))}}
        className="fixed z-50 w-44 bg-white border border-slate-200 rounded-xl shadow-xl py-1 text-xs text-slate-700">
        {item.kind==='file'&&onPreview&&(
          <button type="button" role="menuitem" className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2" onClick={()=>{close();onPreview(server,full);}}>
            <Eye size={14} className="text-slate-400"/>只读预览
          </button>
        )}
        {item.kind==='file'&&(
          <button type="button" role="menuitem" className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2" onClick={()=>{close();void download(item);}}>
            <Download size={14} className="text-slate-400"/>下载
          </button>
        )}
        <button type="button" role="menuitem" className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          onClick={()=>{close();void navigator.clipboard.writeText(full).then(()=>notify('已复制远程路径')).catch(()=>notify('无法写入剪贴板，请手动复制'));}}>
          <Copy size={14} className="text-slate-400"/>复制路径
        </button>
        <div className="my-1 border-t border-slate-100"/>
        <button type="button" role="menuitem" className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          onClick={()=>{close();setRenameDraft({path:full,value:item.name});}}>
          <Pencil size={14} className="text-slate-400"/>重命名
        </button>
        <button type="button" role="menuitem" className="w-full px-3 py-1.5 text-left hover:bg-red-50 text-red-600 flex items-center gap-2" onClick={remove}>
          <Trash2 size={14}/>删除
        </button>
      </div>;
    })()}
    {renameDraft&&(
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" onMouseDown={e=>{if(e.target===e.currentTarget&&!opBusy)setRenameDraft(null);}}>
        <form className="w-full max-w-sm bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs"
          onSubmit={e=>{
            e.preventDefault();
            const name=renameDraft.value.trim();
            if(!name||name==='.'||name==='..'||/[\/\\\x00-\x1f]/.test(name)){notify('名称不能为空，且不能包含斜杠或控制字符');return;}
            if(name===renameDraft.path.split('/').pop()){setRenameDraft(null);return;}
            void runRemoteOp('rename',renameDraft.path,join(parent(renameDraft.path),name),'已重命名为 '+name);
          }}>
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-900">重命名远程项目</span>
            <button type="button" title="关闭" disabled={opBusy} onClick={()=>setRenameDraft(null)} className="text-slate-400 hover:text-slate-600"><X size={15}/></button>
          </div>
          <p className="mono text-[11px] text-slate-500 break-all">{renameDraft.path}</p>
          <input autoFocus aria-label="新名称" disabled={opBusy} className={field} value={renameDraft.value}
            onChange={e=>setRenameDraft({...renameDraft,value:e.target.value})} placeholder="输入新的文件或文件夹名称"/>
          <p className="text-slate-400 leading-5">仅在当前目录内重命名，不会覆盖已有同名项目。</p>
          <div className="flex justify-end gap-2">
            <button type="button" className="kd-action" disabled={opBusy} onClick={()=>setRenameDraft(null)}>取消</button>
            <button type="submit" className="kd-action primary" disabled={opBusy}>{opBusy?'处理中…':'保存并重命名'}</button>
          </div>
        </form>
      </div>
    )}
    {mkdirDraft!==null&&directory&&(
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" onMouseDown={e=>{if(e.target===e.currentTarget&&!opBusy)setMkdirDraft(null);}}>
        <form className="w-full max-w-sm bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs"
          onSubmit={e=>{
            e.preventDefault();
            const name=mkdirDraft.trim();
            if(!name||name==='.'||name==='..'||/[\/\\\x00-\x1f]/.test(name)){notify('文件夹名称不能为空，且不能包含斜杠或控制字符');return;}
            void runRemoteOp('mkdir',join(directory.path,name),'','已创建文件夹 '+name);
          }}>
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-slate-900">新建远程文件夹</span>
            <button type="button" title="关闭" disabled={opBusy} onClick={()=>setMkdirDraft(null)} className="text-slate-400 hover:text-slate-600"><X size={15}/></button>
          </div>
          <p className="mono text-[11px] text-slate-500 break-all">位置：{directory.path}</p>
          <input autoFocus aria-label="文件夹名称" disabled={opBusy} className={field} value={mkdirDraft}
            onChange={e=>setMkdirDraft(e.target.value)} placeholder="例如：backup-2026"/>
          <div className="flex justify-end gap-2">
            <button type="button" className="kd-action" disabled={opBusy} onClick={()=>setMkdirDraft(null)}>取消</button>
            <button type="submit" className="kd-action primary" disabled={opBusy}>{opBusy?'处理中…':'创建文件夹'}</button>
          </div>
        </form>
      </div>
    )}
    {hostKeyRequest&&(
      <div className="fixed inset-0 z-[95]">
        <HostKeyReview key={hostKeyRequest.id} request={hostKeyRequest} target={'SFTP · '+hostKeyRequest.key.host} focused decide={decideHostKey}/>
      </div>
    )}
  </div>;
}
