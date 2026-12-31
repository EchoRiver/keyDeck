import React, { useMemo, useState } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { apiFetch, type ServerItem, type SnippetItem } from './api';
import { endpoint, groupLabel } from './Hosts';
import { promptSessionCredential, sessionCredentialNeeded } from './sessionCredential';

interface Result {
  ok: boolean;
  command: string;
  exit_code: number;
  duration_ms: number;
  output: string;
  history_saved: boolean;
}
interface HostRunOutcome {
  server: ServerItem;
  result?: Result;
  error?: string;
}
interface Props {
  servers: ServerItem[];
  snippet: SnippetItem;
  close: () => void;
  reload: () => void;
  confirm: (opts: { title: string; message: string; confirmText: string; danger: boolean; onConfirm: () => Promise<void> }) => void;
}
export function RunCommand({ servers, snippet, close, reload, confirm }: Props) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [values, setValues] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [outcomes, setOutcomes] = useState<HostRunOutcome[]>([]);
  const [copyError, setCopyError] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const keys = Array.from(new Set(Array.from(snippet.command.matchAll(/\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g), m => m[1])));
  const selectedServers = useMemo(
    () => servers.filter(s => selectedIds.includes(s.id)),
    [servers, selectedIds],
  );
  const groups = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const s of servers) {
      const g = (s.group_name || '默认分组').trim() || '默认分组'; // i18n-ignore
      const list = map.get(g) || [];
      list.push(s.id);
      map.set(g, list);
    }
    return Array.from(map.entries());
  }, [servers]);

  const command = snippet.command.replace(/\{\{\s*([A-Za-z0-9_]+)\s*\}\}/g, (original, k) =>
    Object.prototype.hasOwnProperty.call(values, k) ? values[k] : original,
  );
  const valid = keys.every(
    k => Object.prototype.hasOwnProperty.call(values, k) && /^[A-Za-z0-9][A-Za-z0-9_.@/:\+%=,-]*$/.test(values[k]),
  );

  function reset() {
    setOutcomes([]);
    setCopyError('');
    setCopiedKey(null);
  }

  function toggleServer(id: string) {
    setSelectedIds(prev => (prev.includes(id) ? prev.filter(x => x !== id) : [...prev, id]));
    reset();
  }

  function toggleGroup(ids: string[]) {
    const allSelected = ids.every(id => selectedIds.includes(id));
    setSelectedIds(prev =>
      allSelected ? prev.filter(id => !ids.includes(id)) : Array.from(new Set([...prev, ...ids])),
    );
    reset();
  }

  async function writeClipboard(key: string, text: string) {
    setCopyError('');
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(cur => (cur === key ? null : cur)), 1800);
    } catch {
      setCopyError('无法写入剪贴板，请手动选中复制');
    }
  }

  function formatSingleForAi(o: HostRunOutcome): string {
    if (o.error) {
      return [
        `### ${o.server.name} (${endpoint(o.server)})`,
        `- 命令：\`${command}\``,
        `- 状态：执行异常`,
        `- 错误：${o.error}`,
      ].join('\n');
    }
    const r = o.result!;
    return [
      `### ${o.server.name} (${endpoint(o.server)})`,
      `- 命令：\`${r.command || command}\``,
      `- 状态：${r.ok ? '成功' : '失败'}（退出码 ${r.exit_code}，耗时 ${r.duration_ms} ms）`,
      '',
      '```text',
      (r.output || '无输出').trimEnd(),
      '```',
    ].join('\n');
  }

  function copyAllForAi() {
    if (!outcomes.length) return;
    const header = [
      `## 远程命令执行汇总（共 ${outcomes.length} 台主机）`,
      `- 命令模板：${snippet.name}`,
      `- 实际命令：\`${command}\``,
      '',
    ].join('\n');
    const body = outcomes.map(formatSingleForAi).join('\n\n');
    void writeClipboard('all-ai', header + body);
  }

  async function execute() {
    if (!selectedServers.length || !valid || busy) return;
    setBusy(true);
    reset();
    try {
      const call = (target: ServerItem) => apiFetch<Result>('/api/v1/snippets/' + snippet.id + '/run', {
        method: 'POST',
        body: JSON.stringify({
          server_id: target.id,
          expected_target: target.username + '@' + target.host + ':' + target.port,
          confirmed: true,
          expected_command: snippet.command,
          variables: values,
        }),
      });
      const results = await Promise.all(
        selectedServers.map(async (target): Promise<HostRunOutcome> => {
          try {
            return { server: target, result: await call(target) };
          } catch (e: any) {
            const message = e?.message || '未能确认执行结果，请核对远端状态后再重试。';
            if (sessionCredentialNeeded(target, message)) {
              const password = await promptSessionCredential(target, message);
              if (password !== null) {
                try {
                  return { server: target, result: await call(target) };
                } catch (retryError: any) {
                  return { server: target, error: retryError?.message || message };
                }
              }
            }
            return { server: target, error: message };
          }
        }),
      );
      setOutcomes(results);
      reload();
    } finally {
      setBusy(false);
    }
  }

  const okCount = outcomes.filter(o => o.result?.ok).length;
  const failCount = outcomes.length - okCount;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
      <section
        role="dialog"
        aria-label="运行命令"
        className="w-full max-w-2xl bg-white rounded-xl p-5 space-y-4 shadow-xl text-[13px] max-h-[90vh] overflow-auto"
      >
        <header className="flex justify-between font-semibold text-base">
          <span>{snippet.name}</span>
          <button disabled={busy} title="关闭" onClick={close}>
            <X size={16} />
          </button>
        </header>

        {/* 多选目标主机 + 按分组快捷选择 */}
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-600 font-medium">
              目标主机（已选 {selectedServers.length}/{servers.length}）
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={busy || !servers.length}
                onClick={() => {
                  setSelectedIds(selectedIds.length === servers.length ? [] : servers.map(s => s.id));
                  reset();
                }}
                className="px-2 py-0.5 rounded border border-slate-200 text-slate-600 hover:bg-slate-50"
              >
                {selectedIds.length === servers.length && servers.length > 0 ? '清空' : '全选'}
              </button>
              {groups.length > 1 &&
                groups.map(([g, ids]) => {
                  const allIn = ids.every(id => selectedIds.includes(id));
                  return (
                    <button
                      key={g}
                      type="button"
                      disabled={busy}
                      onClick={() => toggleGroup(ids)}
                      className={`px-2 py-0.5 rounded border transition-colors ${
                        allIn
                          ? 'bg-[#0F1E30] text-white border-[#0F1E30]'
                          : 'border-slate-200 text-slate-600 hover:bg-slate-50'
                      }`}
                    >
                      {g} ({ids.length})
                    </button>
                  );
                })}
            </div>
          </div>

          <div className="max-h-40 overflow-y-auto border border-slate-200 rounded-lg divide-y divide-slate-100">
            {servers.length === 0 ? (
              <div className="p-3 text-xs text-slate-400 text-center">暂无可用主机</div>
            ) : (
              servers.map(s => {
                const checked = selectedIds.includes(s.id);
                return (
                  <label
                    key={s.id}
                    className={`flex items-center gap-2.5 px-3 py-2 cursor-pointer text-xs transition-colors ${
                      checked ? 'bg-blue-50/60' : 'hover:bg-slate-50'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={busy}
                      onChange={() => toggleServer(s.id)}
                      className="rounded border-slate-300"
                    />
                    <span className="font-medium text-slate-900 truncate">{s.name}</span>
                    <span className="mono text-slate-500 truncate">{endpoint(s)}</span>
                    <span className="ml-auto text-[11px] text-slate-400 shrink-0">{groupLabel(s.group_name)}</span>
                  </label>
                );
              })
            )}
          </div>
        </div>

        {keys.map(k => (
          <label className="block" key={k}>
            {k}
            <input
              type="text"
              disabled={busy}
              className="w-full p-2 border rounded-lg mt-1"
              autoComplete="off"
              value={Object.prototype.hasOwnProperty.call(values, k) ? values[k] : ''}
              onChange={e => {
                setValues({ ...values, [k]: e.target.value });
                reset();
              }}
            />
          </label>
        ))}
        {!valid && (
          <p className="text-amber-700">变量值需以字母或数字开头，仅支持单个参数，不支持空格和引号。</p>
        )}

        <pre className="mono text-xs bg-slate-900 text-white p-4 rounded-lg overflow-auto max-h-40">{command}</pre>

        <div className="flex gap-4 items-center justify-between">
          <p className="text-xs text-slate-500">使用独立 SSH 连接并行执行，命令模板将写入历史。请勿填写敏感信息。</p>
          <button
            className="kd-action primary shrink-0"
            disabled={busy || !selectedServers.length || !valid}
            onClick={() => {
              if (!selectedServers.length) return;
              const previewHosts =
                selectedServers.length <= 8
                  ? selectedServers.map(s => `${s.name} · ${endpoint(s)}`).join('\n')
                  : selectedServers
                      .slice(0, 8)
                      .map(s => `${s.name} · ${endpoint(s)}`)
                      .join('\n') + `\n…等共 ${selectedServers.length} 台主机`;
              confirm({
                title: snippet.risk_level === 'danger' ? '确认执行高风险命令' : '确认远程执行',
                message: previewHosts + '\n\n' + command,
                confirmText: selectedServers.length > 1 ? `确认在 ${selectedServers.length} 台主机执行` : '确认执行',
                danger: true,
                onConfirm: execute,
              });
            }}
          >
            {busy ? `正在执行 (${selectedServers.length} 台)…` : '核对并执行'}
          </button>
        </div>

        {copyError && (
          <div role="alert" className="text-red-700 text-xs">
            {copyError}
          </div>
        )}

        {outcomes.length > 0 && (
          <div role="status" className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-100">
              <div className="text-xs font-medium text-slate-700">
                执行完成：
                <span className="text-emerald-700">成功 {okCount}</span>
                {failCount > 0 && <span className="text-red-700 ml-2">失败 {failCount}</span>}
              </div>
              <button
                type="button"
                onClick={copyAllForAi}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-blue-50 text-blue-700 hover:bg-blue-100 text-xs font-medium"
              >
                {copiedKey === 'all-ai' ? <Check size={13} className="text-emerald-600" /> : <Copy size={13} />}
                {copiedKey === 'all-ai'
                  ? '已复制汇总'
                  : outcomes.length > 1
                    ? '一键汇总复制给 AI'
                    : '复制给 AI'}
              </button>
            </div>

            <div className="space-y-2">
              {outcomes.map(o => {
                const rawKey = `raw-${o.server.id}`;
                const aiKey = `ai-${o.server.id}`;
                return (
                  <details
                    key={o.server.id}
                    open
                    className="border border-slate-200 rounded-lg overflow-hidden bg-white"
                  >
                    <summary className="px-3 py-2 bg-slate-50 cursor-pointer flex flex-wrap items-center justify-between gap-2 text-xs select-none">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-semibold text-slate-800 truncate">{o.server.name}</span>
                        {o.error ? (
                          <span className="text-red-700">执行异常</span>
                        ) : (
                          <span className={o.result!.ok ? 'text-emerald-700' : 'text-red-700'}>
                            {o.result!.ok ? '执行成功' : '执行失败'} · 退出码 {o.result!.exit_code} ·{' '}
                            {o.result!.duration_ms} ms
                          </span>
                        )}
                      </div>
                      <div className="flex items-center gap-1.5 shrink-0">
                        {o.result && (
                          <button
                            type="button"
                            onClick={e => {
                              e.preventDefault();
                              e.stopPropagation();
                              void writeClipboard(rawKey, o.result!.output || '无输出');
                            }}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 bg-white text-slate-600 hover:bg-slate-100"
                          >
                            {copiedKey === rawKey ? <Check size={12} className="text-emerald-600" /> : <Copy size={12} />}
                            {copiedKey === rawKey ? '已复制' : '复制输出'}
                          </button>
                        )}
                        {(outcomes.length > 1 || o.error) && (
                          <button
                            type="button"
                            onClick={e => {
                              e.preventDefault();
                              e.stopPropagation();
                              void writeClipboard(aiKey, formatSingleForAi(o));
                            }}
                            className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-blue-50 text-blue-700 hover:bg-blue-100"
                          >
                            {copiedKey === aiKey ? <Check size={12} className="text-emerald-600" /> : <Copy size={12} />}
                            {copiedKey === aiKey ? '已复制' : '复制给 AI'}
                          </button>
                        )}
                      </div>
                    </summary>
                    <div className="p-3">
                      {o.error ? (
                        <div role="alert" className="text-red-700 break-words text-xs">
                          {o.error}
                        </div>
                      ) : (
                        <>
                          {!o.result!.history_saved && (
                            <div className="text-amber-700 text-xs mb-1">本次记录未保存</div>
                          )}
                          <pre className="mono text-xs p-3 bg-slate-100 rounded-lg max-h-56 overflow-auto">
                            {o.result!.output || '无输出'}
                          </pre>
                        </>
                      )}
                    </div>
                  </details>
                );
              })}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
