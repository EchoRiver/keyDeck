import type {ServerItem} from './api';
import {binding} from './serviceChannel';

export const WINDOW = 256 * 1024;
const SAMPLE=32768;
const utf8=new TextEncoder();
export type Checkpoint={
  id:string; owner:number; hostId:string; target:string;
  action:'upload'|'download'; path:string; size:number;
  offset:number; digest:string; modified?:number; localTime?:number; updated:number;
  key?:CryptoKey; stage?:string; downloaded?:boolean;
};
type EncryptedPart={iv:Uint8Array;data:ArrayBuffer};
let opening:Promise<IDBDatabase>|undefined;

function database(){
  if(!opening){
    opening=new Promise<IDBDatabase>((resolve,reject)=>{
      const request=indexedDB.open('keydeck-transfers-v1',1);
      request.onupgradeneeded=()=>{
        const records=request.result.createObjectStore('records',{keyPath:'id'});
        records.createIndex('byOwner','owner');
        request.result.createObjectStore('parts');
      };
      request.onsuccess=()=>{
        const db=request.result;
        db.onversionchange=()=>{db.close();opening=undefined;};
        db.onclose=()=>{opening=undefined;};
        resolve(db);
      };
      request.onerror=()=>reject(request.error);
      request.onblocked=()=>reject(new Error('请关闭其他 KeyDeck 窗口后重试'));
    }).catch(e=>{opening=undefined;throw e;});
  }
  return opening;
}

async function transaction<T>(write:boolean,run:(tx:IDBTransaction)=>IDBRequest<T>):Promise<T>{
  const db=await database();
  return new Promise((resolve,reject)=>{
    const tx=db.transaction(['records','parts'],write?'readwrite':'readonly');
    try{
      const req=run(tx);
      tx.oncomplete=()=>resolve(req.result);
      tx.onabort=()=>reject(tx.error?.name==='QuotaExceededError'
        ?new Error('本机断点存储空间不足。请清理已废弃的断点后继续。')
        :new Error('本机断点读写失败，已停止传输。'));
    }catch(e){tx.abort();reject(e);}
  });
}

export function usable(cp:Checkpoint):boolean{
  return !!cp && /^[a-f0-9]{32}$/.test(cp.id) && typeof cp.hostId==='string'
    && (cp.action==='download'||cp.action==='upload') && typeof cp.path==='string' && cp.path.startsWith('/')
    && /^[a-f0-9]{64}$/.test(cp.target) && Number.isSafeInteger(cp.size) && cp.size>=0 && cp.size<=2**40
    && Number.isSafeInteger(cp.offset) && cp.offset>=0 && cp.offset<=cp.size
    && (cp.offset===cp.size||cp.offset%WINDOW===0) && (!cp.offset||/^[a-f0-9]{64}$/.test(cp.digest))
    && (!cp.downloaded||cp.offset===cp.size);
}

export async function checkpoints(owner:number){
  const saved:Checkpoint[]=await transaction(false,tx=>tx.objectStore('records').index('byOwner').getAll(owner));
  return saved.filter(usable).sort((a,b)=>b.updated-a.updated);
}
export async function readRecord(id:string):Promise<Checkpoint|undefined>{
  return transaction(false,tx=>tx.objectStore('records').get(id));
}
export async function dropCheckpoint(id:string){
  await transaction(true,tx=>{
    tx.objectStore('parts').delete(IDBKeyRange.bound([id,0],[id,Number.MAX_SAFE_INTEGER]));
    return tx.objectStore('records').delete(id);
  });
}

export async function save(cp:Checkpoint){
  await transaction(true,tx=>tx.objectStore('records').put(cp));
}

async function digest(bytes:Uint8Array){
  const hash=await crypto.subtle.digest('SHA-256',bytes as BufferSource);
  return Array.from(new Uint8Array(hash),v=>v.toString(16).padStart(2,'0')).join('');
}
export function targetKey(s:ServerItem){return digest(utf8.encode(binding(s)));}
async function advance(previous:string,block:ArrayBuffer){
  const data=new Uint8Array(32+block.byteLength);
  for(let i=0;i<previous.length;i+=2)data[i/2]=parseInt(previous.slice(i,i+2),16);
  data.set(new Uint8Array(block),32);
  return digest(data);
}

export async function createCheckpoint(owner:number,host:ServerItem,action:'download'|'upload',path:string,size:number,id:string,localTime?:number){
  const cp:Checkpoint={id,owner,hostId:host.id,target:await targetKey(host),
    action,path,size,localTime,offset:0,digest:'',updated:Date.now()};
  if(action==='download')cp.key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  await save(cp);
  return cp;
}

function context(cp:Checkpoint,offset:number){
  return utf8.encode(JSON.stringify([cp.owner,cp.target,cp.id,cp.path,cp.size,offset]));
}
export async function commitBlock(cp:Checkpoint,block:ArrayBuffer) {
  const start=cp.offset;
  if(!block.byteLength || block.byteLength!==Math.min(WINDOW,cp.size-start))throw new Error('传输块大小无效');
  const next={...cp,offset:start+block.byteLength,digest:await advance(cp.digest,block),updated:Date.now()};
  let part:EncryptedPart|undefined;
  if(cp.action==='download'){
    if(!cp.key)throw new Error('下载断点密钥不可用。');
    const iv=crypto.getRandomValues(new Uint8Array(12));
    const data=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:context(cp,start)},cp.key,block);
    part={iv,data};
  }
  await transaction(true,tx=>{
    if(part)tx.objectStore('parts').put(part,[cp.id,start]);
    return tx.objectStore('records').put(next);
  });
  return next;
}

async function partAt(cp:Checkpoint,pos:number):Promise<ArrayBuffer>{
  const part=await transaction<EncryptedPart|undefined>(false,tx=>tx.objectStore('parts').get([cp.id,pos]));
  if(!part||!cp.key)throw new Error('下载缓存不完整，请重新下载。');
  const bytes=await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(part.iv),additionalData:context(cp,pos)},cp.key,part.data)
    .catch(()=>{throw new Error('本机下载缓存校验失败，请清除断点后重新下载。');});
  if(bytes.byteLength!==Math.min(WINDOW,cp.size-pos))throw new Error('缓存长度不一致。');
  return bytes;
}

export async function verifyUpload(cp:Checkpoint,file:File,signal:AbortSignal,report:(bytes:number)=>void){
  if(file.name!==cp.path.split('/').pop()||file.size!==cp.size||file.lastModified!==cp.localTime)
    throw new Error('本机文件名、大小或修改时间不一致，请重新选择原文件。');
  let hash='';
  for(let pos=0;pos<cp.offset;pos+=WINDOW){
    signal.throwIfAborted();
    const end=Math.min(pos+WINDOW,cp.offset);
    hash=await advance(hash,await file.slice(pos,end).arrayBuffer());
    report(end);
  }
  if(hash!==cp.digest)throw new Error('本机文件内容已改变，未连接主机。');
}

export async function samples(cp:Checkpoint){
  if(cp.action!=='download'||cp.offset<=3*SAMPLE||cp.modified==null)return '';
  const joined=new Uint8Array(SAMPLE*3);
  const start=cp.offset-SAMPLE;
  let cursor=0;
  for(let pos of [0,Math.floor(start/2),start]){
    let left=SAMPLE;
    while(left){
      const base=pos-pos%WINDOW;
      const block=await partAt(cp,base);
      const count=Math.min(block.byteLength-(pos-base),left);
      if(count<=0)throw new Error('断点抽样范围无效。');
      joined.set(new Uint8Array(block,pos-base,count),cursor);
      left-=count;cursor+=count;pos+=count;
    }
  }
  return digest(joined);
}

export async function publish(cp:Checkpoint,sink:FileSystemFileHandle|undefined,signal:AbortSignal,report:(bytes:number)=>void){
  if(cp.offset!==cp.size||!cp.downloaded)throw new Error('远程传输尚未完整结束。');
  if(!sink&&cp.size>128*1024*1024)throw new Error('当前环境需要使用文件保存选择器才能保存大文件。');
  const output=await sink?.createWritable();
  const parts:ArrayBuffer[]=[];
  try{
    let hash='';
    for(let pos=0;pos<cp.size;pos+=WINDOW){
      signal.throwIfAborted();
      const bytes=await partAt(cp,pos);
      hash=await advance(hash,bytes);
      if(output)await output.write(bytes);else parts.push(bytes);
      report(pos+bytes.byteLength);
    }
    signal.throwIfAborted();
    if(hash!==cp.digest)throw new Error('下载缓存与断点不一致，未提交本机文件。');
    if(output)await output.close();
    else {
      const url=URL.createObjectURL(new Blob(parts));
      const link=document.createElement('a');
      link.href=url;link.download=cp.path.split('/').pop()!;link.click();
      window.setTimeout(()=>URL.revokeObjectURL(url),60000);
    }
  }catch(e){await output?.abort().catch(()=>{});throw e;}
}
