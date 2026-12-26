import React, { useEffect, useState } from 'react';
import { ShieldCheck, X } from 'lucide-react';
import { apiFetch, setStoredToken, type UserInfo } from './api';

export const desktop = '__TAURI_INTERNALS__' in window;

export function AccessGate({ children }: { children: (user: UserInfo, logout: () => void) => React.ReactNode }) {
  const [user, setUser] = useState<UserInfo | null>(null);
  const [busy, setBusy] = useState(true);
  const [error, setError] = useState('');
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let active = true;
    const expire = () => {
      setStoredToken(null);
      setUser(null);
      setError('授权已失效，请重新登录。');
    };
    window.addEventListener('kd-session-expired', expire);
    setBusy(true);
    apiFetch<{user: UserInfo}>('/api/v1/auth/me').then(res => {
      if (active && res.user) setUser(res.user);
    }).catch(err => {
      if (active && desktop) setError(err.message || '本地服务未就绪，请重试。');
    }).finally(() => { if (active) setBusy(false); });
    return () => { active = false; window.removeEventListener('kd-session-expired', expire); };
  }, [retry]);

  async function login(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    try {
      const res = await apiFetch<{ user: UserInfo; token: string }>('/api/v1/auth/login', {
        method: 'POST', body: JSON.stringify(Object.fromEntries(form)),
      });
      if (!res.user || !res.token) throw new Error('登录服务响应异常');
      setStoredToken(res.token);
      setUser(res.user);
    } catch (e: any) {
      setError(e.message || '无法登录，请检查本地服务。');
    } finally { setBusy(false); }
  }
  function logout() {
    void apiFetch('/api/v1/auth/logout', {method: 'POST'})
      .catch(() => setError('已退出本机界面，未能确认服务端是否注销。'));
    setStoredToken(null);
    setUser(null);
  }
  if (user) return <>{children(user, logout)}</>;
  return <div data-tauri-drag-region className="h-screen bg-[#101e31] flex items-center justify-center text-sm">
    {desktop && <button title="关闭" className="absolute top-3 right-4 text-white" onClick={async () => (await import('@tauri-apps/api/window')).getCurrentWindow().close()}><X size={18}/></button>}
    <form onSubmit={login} className="bg-white p-8 shadow-xl rounded-2xl space-y-4 w-[360px]">
      <h1 className="text-xl font-semibold flex items-center gap-2"><ShieldCheck className="text-blue-600"/> KeyDeck</h1>
      {busy ? <div className="text-slate-500">正在验证本机授权…</div> : desktop ?
        <button type="button" className="text-blue-600" onClick={() => setRetry(r => r + 1)}>重新连接桌面服务</button> : <>
        <label className="block">用户名<input className="mt-1 w-full border rounded-lg px-3 py-2" name="username" defaultValue="admin" autoComplete="username" required/></label>
        <label className="block">密码<input className="mt-1 w-full border rounded-lg px-3 py-2" name="password" type="password" autoComplete="current-password" autoFocus required/></label>
        <button className="w-full bg-blue-600 hover:bg-blue-700 text-white rounded-lg py-2">登录</button>
        <p className="text-xs text-slate-500 leading-5">网页版使用管理员密码。首次使用可在启动本地服务前设置 KEY_MANAGER_ADMIN_PASSWORD。</p>
      </>}
      {error && <div role="alert" className="text-red-700 text-xs break-words">{error}</div>}
    </form>
  </div>;
}
