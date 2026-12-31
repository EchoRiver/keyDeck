import { serviceSocket,identity } from './serviceChannel';
import {type Checkpoint,WINDOW,createCheckpoint,dropCheckpoint,commitBlock,readRecord,publish,samples,save,targetKey,verifyUpload,usable} from './checkpoints';
import type { ServerItem } from './api';
import { parseRequest, type TrustRequest } from './HostKeyReview';

export type HostKeyConfirm = (request: TrustRequest) => Promise<boolean>;

export interface Entry { name:string; kind:'file'|'dir'|'link'|'other'; size:number|null; modified?:number }
export interface Directory {path:string; entries:Entry[]; omitted:number}
export type Task = {
  id:number; action:'upload'|'download'; server:ServerItem; path:string; size:number; file?:File;
  sink?:FileSystemFileHandle; state:'queued'|'running'|'paused'|'failed'|'done'|'cancelled';
  progress:number; message?:string; checkpoint?:Checkpoint; modified?:number; speed?:number;
  overwrite?:boolean;
};

type Control = {
  owner:number; signal:AbortSignal;wait:()=>Promise<void>;
  progress:(bytes:number,stage?:string)=>void; checkpoint:(value:Checkpoint)=>void;
  onHostKey?:HostKeyConfirm;
};
export class Interrupted extends Error {}
const cancelled = () => new Error('已取消传输');
type Event = {type:string;offset?:number;modified?:number;stage?:string;transient?:boolean;message?:string;bytes?:number;size?:number} & Directory;

async function channel(server:ServerItem,params:object,signal:AbortSignal,onHostKey?:HostKeyConfirm){
  const ws=await serviceSocket(server,'sftp');
  let failed:Error|undefined;
  let notify:(()=>void)|undefined;
  const queue:(Event|ArrayBuffer)[]=[];
  function stop(error:Error) {failed??=error;notify?.();}
  const abort=()=>{stop(cancelled());ws.close();};
  if(signal.aborted){abort();throw cancelled();}
  signal.addEventListener('abort',abort,{once:true});
  ws.onopen=()=>{
    if(signal.aborted||failed||ws.readyState!==WebSocket.OPEN)return;
    ws.send(JSON.stringify({...identity(server),...params,confirmed:true}));
  };
  const answerHostKey=async(payload:unknown)=>{
    const request=parseRequest(payload);
    if(!request||!onHostKey){
      stop(new Error('主机指纹请求无效，或当前界面无法完成核对'));
      ws.close();
      return;
    }
    let allow=false;
    try{allow=await onHostKey(request);}catch{allow=false;}
    if(ws.readyState!==WebSocket.OPEN)return;
    ws.send(JSON.stringify({type:allow?'host_key_accept':'host_key_reject',data:request.id}));
  };
  ws.onmessage=e=>{
    try {
      if(e.data instanceof ArrayBuffer){
        if(queue.length>4) throw new Error();
        queue.push(e.data);
      }else{
        const parsed=JSON.parse(e.data);
        if(parsed&&parsed.type==='host_key'){void answerHostKey(parsed);return;}
        if(queue.length>4) throw new Error();
        queue.push(parsed);
      }
      notify?.();
    } catch{stop(new Error('无法解析传输响应'));ws.close();}
  };
  ws.onerror=()=>stop(new Interrupted('SFTP 通道异常，请检查本机服务与登录状态'));
  ws.onclose=()=>{if(!failed)stop(new Interrupted('通道已断开，未确认结果，请刷新后检查文件'));};
  return {
    send:(frame:string|ArrayBuffer)=>{if(signal.aborted)throw cancelled();if(failed)throw failed;ws.send(frame);},
    next:async():Promise<Event|ArrayBuffer>=>{
      if(!queue.length && !failed) {
        await new Promise<void>(resolve=>{
          const timer=window.setTimeout(()=>stop(new Interrupted('等待传输响应超时，请检查远端状态')),120000);
          notify=()=>{window.clearTimeout(timer);notify=undefined;resolve();};
        });
      }
      if(signal.aborted) throw cancelled();
      const msg=queue.shift();
      if(!msg) throw failed||new Error('没有传输响应');
      if(!(msg instanceof ArrayBuffer) && msg.type==='error'){
        if(msg.transient)throw new Interrupted(msg.message);
        throw new Error(msg.message||'服务器拒绝请求');
      }
      return msg;
    },
    close:()=>{signal.removeEventListener('abort',abort);ws.close();}
  };
}

export async function listDirectory(server:ServerItem,path:string,signal:AbortSignal,onHostKey?:HostKeyConfirm):Promise<Directory>{
  const io=await channel(server,{action:'list',path},signal,onHostKey);
  try{
    const msg=await io.next();
    if(msg instanceof ArrayBuffer||msg.type!=='directory'||!Array.isArray(msg.entries))throw new Error('目录响应异常');
    const done=await io.next();
    if(done instanceof ArrayBuffer||done.type!=='done')throw new Error('目录读取未完成');
    return msg;
  }finally{io.close();}
}

export async function remoteFileAction(
  server:ServerItem,
  action:'mkdir'|'rename'|'remove',
  path:string,
  target:string,
  signal:AbortSignal,
  onHostKey?:HostKeyConfirm,
){
  const io=await channel(server,{action,path,target},signal,onHostKey);
  try{
    const frame=await io.next();
    if(!(frame instanceof ArrayBuffer)&&frame.type==='done')return;
    throw new Error('服务器未确认完成该操作，请刷新目录核对');
  }finally{io.close();}
}


function resumeData(cp:Checkpoint,resume:boolean,fingerprint:string){
  return {id:cp.id,offset:cp.offset,modified:cp.modified,digest:cp.digest,samples:fingerprint,resume};
}
export async function discardUpload(cp:Checkpoint,server:ServerItem,owner:number,signal:AbortSignal,onHostKey?:HostKeyConfirm){
  if(cp.action!=='upload'||!usable(cp)||cp.owner!==owner||await targetKey(server)!==cp.target)
    throw new Error('主机或断点已变更，清理已停止。');
  const io=await channel(server,{action:'discard',path:cp.path,size:cp.size,checkpoint:resumeData(cp,true,'')},signal,onHostKey);
  try{
    while(true){
      const frame=await io.next();
      if(frame instanceof ArrayBuffer)throw new Error('清理响应无效');
      if(frame.type==='done')break;
      if(frame.type!=='checking')throw new Error('清理状态未知，请先核实远程目录。');
    }
  }finally{io.close();}
}

async function run(task:Task,c:Control,id:string) {
  const {signal,progress,wait}=c;
  const {server,path,size,action}=task;
  const resume=!!task.checkpoint;
  signal.throwIfAborted();
  const record=resume?await readRecord(id):undefined;
  if(resume&&(!record||record.offset!==task.checkpoint?.offset||record.digest!==task.checkpoint.digest))
    throw new Error('断点已更新或清除，请到恢复中心检查最新状态。');
  let cp=record??await createCheckpoint(c.owner,server,action,path,size,id,task.file?.lastModified);
  if(!usable(cp)||cp.owner!==c.owner||cp.action!==action||cp.size!==size||cp.path!==path||cp.target!==await targetKey(server))
    throw new Error('主机或任务信息已改变，已阻止连接。');
  c.checkpoint(cp);
  if(action==='upload'){
    if(!task.file)throw new Error('请重新选择本机源文件。');
    await verifyUpload(cp,task.file,signal,bytes=>progress(cp.offset,'校验本机文件 '+Math.round(bytes/cp.offset*100)+'%'));
  }
  if(!cp.downloaded){
    signal.throwIfAborted();
    const fingerprint=await samples(cp);
    progress(cp.offset,resume?'核对远程断点…':'正在连接…');
    const io=await channel(server,{action,path,size,overwrite:!!task.overwrite,checkpoint:resumeData({...cp,modified:cp.modified??task.modified},resume,fingerprint)},signal,c.onHostKey);
    try{
      let ready=await io.next();
      while(!(ready instanceof ArrayBuffer)&&ready.type==='checking'){
        progress(cp.offset,'校验远程文件 '+Math.min(100,Math.floor((ready.bytes||0)*100/(cp.offset||1)))+'%');
        ready=await io.next();
      }
      if(ready instanceof ArrayBuffer||ready.size!==size)throw new Error('未确认远程文件大小');
      if(ready.type==='published'){
        if(action!=='upload'||cp.offset!==size||!resume)throw new Error('最终文件校验响应不匹配');
      }else{
        if(ready.type!=='ready'||ready.offset!==cp.offset)throw new Error('断点位置不一致，传输已停止。');
        if(action==='download'&&cp.modified!=null&&ready.modified!==cp.modified)throw new Error('远程文件已变化，请重新下载。');
        cp={...cp,stage:ready.stage,modified:ready.modified,updated:Date.now()};
        await save(cp);c.checkpoint(cp);progress(cp.offset);
        while(cp.offset<size){
          await wait();
          let block:ArrayBuffer;
          if(action==='upload'){
            block=await task.file!.slice(cp.offset,cp.offset+WINDOW).arrayBuffer();
            if(block.byteLength!==Math.min(WINDOW,size-cp.offset))throw new Error('本机源文件读取不完整。');
            io.send(block);
            const ack=await io.next();
            if(ack instanceof ArrayBuffer||ack.type!=='progress'||ack.bytes!==cp.offset+block.byteLength)
              throw new Error('远程写入进度不一致，已停止传输。');
          }else{
            io.send('next');
            const bytes=await io.next();
            if(!(bytes instanceof ArrayBuffer))throw new Error('下载数据不完整');
            block=bytes;
          }
          cp=await commitBlock(cp,block);
          c.checkpoint(cp);
          progress(cp.offset);
        }
        if(action==='upload'){await wait();io.send('commit');}
      }
      const done=await io.next();
      if(done instanceof ArrayBuffer||done.type!=='done')throw new Error('未收到完成确认，已保留断点。');
    }finally{io.close();}
    if(action==='download'){
      cp={...cp,downloaded:true,updated:Date.now()};
      await save(cp);c.checkpoint(cp);
    }
  }
  if(action==='download'){
    progress(size,'正在校验并保存…');
    await publish(cp,task.sink,signal,n=>progress(size,'本机保存 '+Math.round(n*100/size)+'%'));
  }
  try{await dropCheckpoint(cp.id);}
  catch{return '文件已提交，本机断点清除失败。请在恢复中心清除记录。';}
}

export async function transfer(task:Task,c:Control){
  const name=task.checkpoint?.id??crypto.randomUUID().replace(/-/g,'');
  if(!navigator.locks)return run(task,c,name);
  return navigator.locks.request('keydeck-transfer-'+name,{ifAvailable:true},lock=>{
    if(!lock)throw new Error('任务已在其他窗口中运行。');
    return run(task,c,name);
  });
}
