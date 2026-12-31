import React, { useEffect, useState } from 'react';
import { KeyRound, X } from 'lucide-react';
import { apiFetch, type ServerItem } from './api';
import { endpoint } from './Hosts';

type PendingCredential = {
  id: number;
  server: ServerItem;
  message: string;
  resolve: (password: string | null) => void;
};

// 多个并发操作（多主机命令执行、多条转发等）同时缺少凭据时按队列逐个询问
let queue: PendingCredential[] = [];
let serial = 0;
const listeners = new Set<() => void>();

function emit() {
  listeners.forEach((listener) => listener());
}

/**
 * 当后台操作（SFTP / 端口转发 / 命令执行）缺少可用的登录密码时，
 * 弹出仅本次运行有效的密码输入框。密码只保存在本机后端内存中，不写入数据库。
 */
export function promptSessionCredential(server: ServerItem, message: string): Promise<string | null> {
  return new Promise<string | null>((resolve) => {
    queue.push({ id: ++serial, server, message, resolve });
    emit();
  });
}

export function sessionCredentialNeeded(server: ServerItem | undefined, errorMessage: string): boolean {
  if (!server || server.temporary) return false;
  if (errorMessage.includes('后台操作需保存登录密码')) return true; // i18n-ignore
  if (errorMessage.includes('SSH 认证失败') && server.auth_type !== 'key' && !server.has_password) return true; // i18n-ignore
  return false;
}

function CredentialModal({ item, onClose }: { item: PendingCredential; onClose: (value: string | null) => void }) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (!password) {
      setError('请输入登录密码');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await apiFetch(`/api/v1/servers/${encodeURIComponent(item.server.id)}/session-auth`, {
        method: 'POST',
        body: JSON.stringify({ password }),
      });
      onClose(password);
    } catch (err) {
      setBusy(false);
      setError(err instanceof Error ? err.message : '无法保存本次会话凭据，请重试。');
    }
  };

  return (
    <div className="fixed inset-0 z-[110] flex items-center justify-center bg-black/45 p-4" role="dialog" aria-modal="true" aria-label="输入本次会话登录密码"
      onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onClose(null); }}>
      <form onSubmit={submit} className="w-full max-w-sm rounded-xl bg-white p-5 space-y-3.5 shadow-2xl text-xs">
        <div className="flex items-start gap-2.5">
          <span className="mt-0.5 rounded-lg bg-blue-50 text-blue-600 p-2"><KeyRound size={16} /></span>
          <div className="min-w-0 flex-1">
            <h2 className="text-sm font-semibold text-slate-900">输入本次会话登录密码</h2>
            <p className="mono text-[11px] text-slate-500 truncate mt-0.5" title={item.server.name}>{item.server.name} · {endpoint(item.server)}</p>
          </div>
          <button type="button" title="关闭" aria-label="关闭" disabled={busy} onClick={() => onClose(null)} className="text-slate-400 hover:text-slate-600">
            <X size={15} />
          </button>
        </div>
        <p className="leading-5 text-slate-600 rounded-lg bg-slate-50 border border-slate-100 px-3 py-2">
          <span className="block text-slate-500">后台操作需要可用的登录凭据：{item.message}</span>
        </p>
        <label className="block space-y-1">
          <span className="text-slate-600">登录密码</span>
          <input
            autoFocus
            type="password"
            aria-label="本次会话登录密码"
            value={password}
            disabled={busy}
            autoComplete="off"
            placeholder="仅本次运行使用，不会保存到主机配置"
            onChange={(e) => { setPassword(e.target.value); if (error) setError(''); }}
            className="w-full rounded-lg border border-slate-200 px-3 py-2 text-sm outline-none focus:border-[#1A85FF] focus:ring-2 focus:ring-[#1A85FF]/15"
          />
        </label>
        {error && <p role="alert" className="text-red-700">{error}</p>}
        <p className="text-[11px] leading-5 text-slate-400">
          密码仅保存在本机内存中（约 4 小时内有效），应用退出即失效；不写入数据库，也不会修改主机中已保存的密码。
        </p>
        <div className="flex justify-end gap-2 pt-1">
          <button type="button" className="kd-action" disabled={busy} onClick={() => onClose(null)}>取消</button>
          <button type="submit" className="kd-action primary" disabled={busy}>{busy ? '正在验证…' : '仅本次使用'}</button>
        </div>
      </form>
    </div>
  );
}

export function SessionCredentialGate() {
  const [, forceRender] = useState(0);
  useEffect(() => {
    const listener = () => forceRender((value) => value + 1);
    listeners.add(listener);
    return () => { listeners.delete(listener); };
  }, []);

  if (!queue.length) return null;
  const item = queue[0];
  const close = (value: string | null) => {
    if (queue[0] !== item) return;
    queue.shift();
    const extra: PendingCredential[] = [];
    if (value !== null && queue.some((entry) => entry.server.id === item.server.id)) {
      // 同一主机的密码已写入本次会话缓存，后续排队请求直接复用，不再重复输入
      const keep: PendingCredential[] = [];
      for (const entry of queue) {
        if (entry.server.id === item.server.id) extra.push(entry);
        else keep.push(entry);
      }
      queue = keep;
      extra.forEach((entry) => entry.resolve(value));
    }
    emit();
    item.resolve(value);
  };
  return <CredentialModal key={item.id} item={item} onClose={close} />;
}
