import { getStoredToken,resolveApiBase,type ServerItem } from './api';

export type Ask = (options:{title:string;message:string;confirmText?:string;danger?:boolean;onConfirm:()=>void|Promise<void>})=>void;
export type ServiceProps = {
  servers:ServerItem[];
  notify:(text:string)=>void;
  ask:Ask;
  onBusy:(ids:string[])=>void;
};
export function identity(s:ServerItem) {
  return {host:s.host,port:s.port,username:s.username,jump:s.proxy_jump||''};
}
export function binding(s:ServerItem) {return JSON.stringify([s.id,identity(s)]);}
export async function serviceSocket(s:ServerItem,kind:'sftp'|'forward'){
  const base = await resolveApiBase();
  const token=getStoredToken();
  if(!token) throw new Error('登录已失效，请重新登录');
  const url=(base||location.origin).replace(/^http/,'ws')+'/api/v1/services/'+encodeURIComponent(s.id)+'/'+kind+'/ws';
  const ws=new WebSocket(url,['keydeck','kd.'+token]);
  ws.binaryType='arraybuffer';
  return ws;
}
export const readableError=(err:unknown)=>err instanceof Error ? err.message : String(err);
export function readLocal<T>(key:string,validate:(obj:any)=>boolean):T[]{
  try{
    const value=JSON.parse(localStorage.getItem(key)||'[]');
    return Array.isArray(value)?value.filter(v=>{try{return validate(v);}catch{return false;}}):[];
  }catch{return [];}
}
export function saveLocal(key:string,value:unknown,notify:(s:string)=>void){
  try{localStorage.setItem(key,JSON.stringify(value));return true;}
  catch{notify('本机存储不可用，请检查可用空间。');return false;}
}
