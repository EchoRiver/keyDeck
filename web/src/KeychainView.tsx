import React, { useEffect, useMemo, useState } from 'react';
import {
  Copy,
  Eye,
  KeyRound,
  LayoutGrid,
  List,
  MoreHorizontal,
  PanelRightClose,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { apiFetch, type KeyItem, type LocalKeyItem, type ServerItem } from './api';

interface KeychainViewProps {
  keys: KeyItem[];
  localKeys: LocalKeyItem[];
  localKeysDir: string;
  localKeysRefreshing: boolean;
  servers: ServerItem[];
  joinLocalKeyPath: (dir: string, name: string) => string;
  onRefreshLocalKeys: () => void;
  onReload: () => void;
  onNotify: (msg: string) => void;
  onCopyText: (text: string, label: string) => Promise<void> | void;
  onRevealKey: (id: string, name: string) => void;
  onCopyForAi: (k: KeyItem) => void;
  onDeployManaged: (k: KeyItem) => void;
  onDeployLocal: (lk: LocalKeyItem) => void;
  onAskConfirm: (opts: {
    title: string;
    message: string;
    confirmText?: string;
    danger?: boolean;
    onConfirm: () => void | Promise<void>;
  }) => void;
}

type DrawerState =
  | { mode: 'closed' }
  | { mode: 'managed'; id: string }
  | { mode: 'local'; name: string }
  | { mode: 'create'; target: 'managed' | 'local' }
  | { mode: 'import' };

function keyAlgoLabel(keyType: string, name?: string): string {
  if (keyType === 'ssh_ed25519') return 'Ed25519';
  if (keyType === 'api_key') return 'API Key';
  if (keyType === 'secret') return 'Secret';
  if (name) {
    const low = name.toLowerCase();
    if (low.includes('ed25519')) return 'Ed25519';
    if (low.includes('rsa')) return 'RSA';
    if (low.includes('ecdsa')) return 'ECDSA';
  }
  return keyType.toUpperCase();
}

function formatTempRemaining(expiresAt: string | null | undefined, nowMs: number): { label: string; urgent: boolean; expired: boolean } | null {
  if (!expiresAt) return null;
  const diffMs = Date.parse(expiresAt) - nowMs;
  if (!Number.isFinite(diffMs)) return null;
  if (diffMs <= 0) return { label: '已过期', urgent: true, expired: true };
  const totalMin = Math.max(1, Math.ceil(diffMs / 60000));
  if (totalMin < 60) {
    return { label: `剩余 ${totalMin} 分钟`, urgent: totalMin <= 15, expired: false };
  }
  const totalHours = Math.floor(totalMin / 60);
  const remMin = totalMin % 60;
  if (totalHours < 24) {
    return {
      label: remMin > 0 ? `剩余 ${totalHours} 小时 ${remMin} 分` : `剩余 ${totalHours} 小时`,
      urgent: false,
      expired: false,
    };
  }
  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  return {
    label: remHours > 0 ? `剩余 ${days} 天 ${remHours} 小时` : `剩余 ${days} 天`,
    urgent: false,
    expired: false,
  };
}

export const KeychainView: React.FC<KeychainViewProps> = ({
  keys,
  localKeys,
  localKeysDir,
  localKeysRefreshing,
  servers,
  joinLocalKeyPath,
  onRefreshLocalKeys,
  onReload,
  onNotify,
  onCopyText,
  onRevealKey,
  onCopyForAi,
  onDeployManaged,
  onDeployLocal,
  onAskConfirm,
}) => {
  const [viewMode, setViewMode] = useState<'grid' | 'list'>('grid');
  const [query, setQuery] = useState('');
  const [localFilter, setLocalFilter] = useState<'all' | 'used' | 'unused'>('all');
  const [drawer, setDrawer] = useState<DrawerState>({ mode: 'closed' });
  const [moreOpen, setMoreOpen] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const hasActiveTempKey = useMemo(
    () => keys.some((k) => k.status === 'active' && Boolean(k.expires_at)),
    [keys],
  );
  useEffect(() => {
    if (!hasActiveTempKey) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 30000);
    return () => window.clearInterval(timer);
  }, [hasActiveTempKey]);

  // Edit managed key fields
  const [editName, setEditName] = useState('');
  const [editNote, setEditNote] = useState('');
  const [editBusy, setEditBusy] = useState(false);

  // Create managed key fields
  const [newKeyName, setNewKeyName] = useState('');
  const [newKeyType, setNewKeyType] = useState('ssh_ed25519');
  const [newKeyHours, setNewKeyHours] = useState('24');
  const [newKeyNote, setNewKeyNote] = useState('');
  const [createBusy, setCreateBusy] = useState(false);

  // Create local key fields
  const [genLocalName, setGenLocalName] = useState('');
  const [genLocalAlgo, setGenLocalAlgo] = useState('ed25519');
  const [genLocalComment, setGenLocalComment] = useState('');

  // Paste-import private key fields
  const [impName, setImpName] = useState('');
  const [impSecret, setImpSecret] = useState('');
  const [impHours, setImpHours] = useState('0');
  const [impNote, setImpNote] = useState('');
  const [impError, setImpError] = useState('');
  const [impBusy, setImpBusy] = useState(false);

  // Import local key into managed vault fields
  const [importLocalOpen, setImportLocalOpen] = useState(false);
  const [importLocalNote, setImportLocalNote] = useState('');
  const [importLocalBusy, setImportLocalBusy] = useState(false);

  // Local key remarks (fallback display notes for keys without .pub + editor state)
  const [localNotes, setLocalNotes] = useState<Record<string, string>>(() => {
    try {
      const raw = localStorage.getItem('kd_local_key_notes_v1');
      return raw ? JSON.parse(raw) : {};
    } catch {
      return {};
    }
  });
  const [localRemark, setLocalRemark] = useState('');
  const [localRemarkBusy, setLocalRemarkBusy] = useState(false);

  const resolveLocalRemark = (lk: LocalKeyItem) =>
    localNotes[lk.name]?.trim() || lk.comment?.trim() || '';

  const saveLocalNoteCache = (name: string, note: string | null) => {
    setLocalNotes((prev) => {
      const next = { ...prev };
      if (note && note.trim()) next[name] = note.trim();
      else delete next[name];
      try {
        localStorage.setItem('kd_local_key_notes_v1', JSON.stringify(next));
      } catch { /* ignore */ }
      return next;
    });
  };

  const selectedManaged = useMemo(
    () => (drawer.mode === 'managed' ? keys.find((k) => k.id === drawer.id) || null : null),
    [drawer, keys],
  );
  const selectedLocal = useMemo(
    () => (drawer.mode === 'local' ? localKeys.find((lk) => lk.name === drawer.name) || null : null),
    [drawer, localKeys],
  );

  // Sync edit form whenever selected managed key changes
  useEffect(() => {
    setMoreOpen(false);
    if (selectedManaged) {
      setEditName(selectedManaged.name);
      setEditNote(selectedManaged.note || '');
    }
  }, [selectedManaged?.id, selectedManaged?.name, selectedManaged?.note]);

  // Clear pasted private key from memory whenever leaving import mode
  useEffect(() => {
    if (drawer.mode !== 'import') {
      setImpSecret('');
      setImpError('');
    }
    setImportLocalOpen(false);
    setImportLocalNote('');
    setImportLocalBusy(false);
    if (selectedLocal) {
      setLocalRemark(localNotes[selectedLocal.name]?.trim() || selectedLocal.comment?.trim() || '');
      setLocalRemarkBusy(false);
    }
  }, [drawer.mode, selectedLocal?.name, selectedLocal?.comment]);

  // Dismiss more menu on outside click / Escape
  useEffect(() => {
    if (!moreOpen) return;
    const dismiss = () => setMoreOpen(false);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMoreOpen(false);
    };
    window.addEventListener('click', dismiss);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', dismiss);
      window.removeEventListener('keydown', onKey);
    };
  }, [moreOpen]);

  const closeDrawer = () => {
    setMoreOpen(false);
    setImpSecret('');
    setImpError('');
    setImportLocalOpen(false);
    setImportLocalNote('');
    setImportLocalBusy(false);
    setDrawer({ mode: 'closed' });
  };

  const localRows = useMemo(() => {
    return localKeys.map((lk) => {
      const fullPath = joinLocalKeyPath(localKeysDir, lk.name).toLowerCase();
      const usedBy = servers.filter(
        (s) => s.identity_file_path && s.identity_file_path.toLowerCase() === fullPath,
      );
      return { lk, usedBy };
    });
  }, [localKeys, localKeysDir, servers, joinLocalKeyPath]);

  const usedLocalCount = useMemo(() => localRows.filter((r) => r.usedBy.length > 0).length, [localRows]);
  const unusedLocalCount = localRows.length - usedLocalCount;

  const q = query.trim().toLowerCase();

  const filteredManaged = useMemo(() => {
    if (!q) return keys;
    return keys.filter((k) => {
      const refs = servers.filter((s) => s.key_id === k.id).map((s) => `${s.name} ${s.host}`);
      return [k.name, k.key_type, k.fingerprint, k.note, ...refs].join(' ').toLowerCase().includes(q);
    });
  }, [keys, q, servers]);

  const filteredLocal = useMemo(() => {
    return localRows.filter(({ lk, usedBy }) => {
      if (localFilter === 'used' && usedBy.length === 0) return false;
      if (localFilter === 'unused' && usedBy.length > 0) return false;
      if (!q) return true;
      return [
        lk.name,
        lk.fingerprint || '',
        lk.comment || '',
        localNotes[lk.name] || '',
        ...usedBy.map((s) => `${s.name} ${s.host}`),
      ]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [localRows, localFilter, q, localNotes]);

  const makeSmartLocalName = (purpose: string) => {
    const d = new Date();
    const ymd = `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`;
    const base = `id_${genLocalAlgo}_${purpose}_${ymd}`;
    const existing = new Set(localKeys.map((k) => k.name.toLowerCase()));
    let candidate = base;
    let idx = 2;
    while (existing.has(candidate.toLowerCase())) {
      candidate = `${base}_${idx}`;
      idx += 1;
    }
    return candidate;
  };

  const handleSaveEditManaged = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedManaged || editBusy) return;
    setEditBusy(true);
    try {
      const r = await apiFetch<{ name: string }>(`/api/v1/keys/${selectedManaged.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ name: editName.trim(), note: editNote.trim() }),
      });
      onNotify(`已更新密钥「${r.name}」`);
      onReload();
    } catch (err: any) {
      onNotify(err.message || '保存失败');
    } finally {
      setEditBusy(false);
    }
  };

  const handleCreateManaged = async (e: React.FormEvent) => {
    e.preventDefault();
    if (createBusy) return;
    if (!newKeyName.trim() || !newKeyNote.trim()) {
      onNotify('请填写密钥名称和备注');
      return;
    }
    setCreateBusy(true);
    try {
      const r = await apiFetch<{ id?: string; name?: string }>('/api/v1/keys', {
        method: 'POST',
        body: JSON.stringify({
          name: newKeyName.trim(),
          key_type: newKeyType,
          is_temporary: Number(newKeyHours) > 0,
          expires_in_hours: Number(newKeyHours) || null,
          note: newKeyNote.trim(),
        }),
      });
      setNewKeyName('');
      setNewKeyNote('');
      onNotify('已生成托管密钥');
      onReload();
      if (r?.id) setDrawer({ mode: 'managed', id: r.id });
      else closeDrawer();
    } catch (err: any) {
      onNotify(err.message || '生成密钥失败');
    } finally {
      setCreateBusy(false);
    }
  };

  const handleCreateLocal = async (e: React.FormEvent) => {
    e.preventDefault();
    if (createBusy) return;
    const cleanComment = genLocalComment.trim();
    if (!cleanComment) {
      onNotify('请填写公钥注释 / 备注');
      return;
    }
    setCreateBusy(true);
    try {
      const finalName = genLocalName.trim() || makeSmartLocalName('key');
      const r = await apiFetch<{ name: string }>('/api/v1/local-keys/generate', {
        method: 'POST',
        body: JSON.stringify({ name: finalName, algorithm: genLocalAlgo, comment: cleanComment }),
      });
      setGenLocalName('');
      setGenLocalComment('');
      onNotify(`已生成本机密钥 ${r.name}`);
      onReload();
      setDrawer({ mode: 'local', name: r.name });
    } catch (err: any) {
      onNotify(err.message || '生成失败');
    } finally {
      setCreateBusy(false);
    }
  };

  const handleImportPasted = async (e: React.FormEvent) => {
    e.preventDefault();
    if (impBusy) return;
    if (!impName.trim() || !impSecret.trim() || !impNote.trim()) {
      setImpError('请完整填写密钥名称、私钥原文和备注');
      return;
    }
    setImpError('');
    setImpBusy(true);
    try {
      const r = await apiFetch<{ id?: string; name: string }>('/api/v1/keys/import', {
        method: 'POST',
        body: JSON.stringify({
          name: impName.trim(),
          private_key: impSecret,
          expires_in_hours: Number(impHours) || 0,
          note: impNote.trim(),
        }),
      });
      setImpSecret('');
      setImpName('');
      setImpNote('');
      onNotify(`已加密导入托管密钥「${r.name}」`);
      onReload();
      if (r?.id) setDrawer({ mode: 'managed', id: r.id });
      else closeDrawer();
    } catch (err: any) {
      setImpError(err.message || '导入失败，请确认粘贴的是未加密的 OpenSSH Ed25519 私钥');
    } finally {
      setImpBusy(false);
    }
  };

  const drawerVisible =
    drawer.mode === 'create' ||
    drawer.mode === 'import' ||
    (drawer.mode === 'managed' && !!selectedManaged) ||
    (drawer.mode === 'local' && !!selectedLocal);

  return (
    <div className="flex-1 flex min-w-0 min-h-0 overflow-hidden bg-[#F1F5F9]">
      {/* 左侧主区域：顶部精简工具栏 + 卡片画布 */}
      <div className="flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden">
        {/* Termius 风格顶部精简工具栏 */}
        <div className="h-12 bg-white border-b border-slate-200 px-5 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-1.5 min-w-0">
            <button
              type="button"
              onClick={() => {
                setNewKeyName('');
                setNewKeyNote('');
                setDrawer({ mode: 'create', target: 'managed' });
              }}
              className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium transition shrink-0 ${
                drawer.mode === 'create' && drawer.target === 'managed'
                  ? 'bg-[#E8F2FF] text-[#0B5ED7]'
                  : 'bg-slate-100 hover:bg-slate-200 text-slate-800'
              }`}
            >
              <Plus className="w-3.5 h-3.5" /> 新建密钥
            </button>
            <button
              type="button"
              onClick={() => {
                setImpName('');
                setImpSecret('');
                setImpHours('0');
                setImpNote('');
                setImpError('');
                setDrawer({ mode: 'import' });
              }}
              className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium transition shrink-0 ${
                drawer.mode === 'import'
                  ? 'bg-[#E8F2FF] text-[#0B5ED7]'
                  : 'hover:bg-slate-100 text-slate-700'
              }`}
            >
              <Upload className="w-3.5 h-3.5" /> 粘贴导入私钥
            </button>
            <button
              type="button"
              onClick={() => {
                setGenLocalName('');
                setGenLocalComment('');
                setDrawer({ mode: 'create', target: 'local' });
              }}
              className={`inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-medium transition shrink-0 ${
                drawer.mode === 'create' && drawer.target === 'local'
                  ? 'bg-[#E8F2FF] text-[#0B5ED7]'
                  : 'hover:bg-slate-100 text-slate-700'
              }`}
            >
              <KeyRound className="w-3.5 h-3.5" /> 生成本机 .ssh 密钥
            </button>
            <button
              type="button"
              disabled={localKeysRefreshing}
              onClick={onRefreshLocalKeys}
              title="重新扫描本机 ~/.ssh 目录"
              className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 hover:text-slate-800 disabled:opacity-50 shrink-0"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${localKeysRefreshing ? 'animate-spin' : ''}`} />
            </button>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="搜索名称、指纹、主机..."
                className="w-44 focus:w-56 transition-all pl-7 pr-6 py-1.5 rounded-lg bg-slate-100 border border-transparent focus:bg-white focus:border-[#1A85FF] text-xs text-slate-800 outline-none"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  className="absolute right-1.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
            <div className="flex items-center bg-slate-100 p-0.5 rounded-lg text-slate-500">
              <button
                type="button"
                title="卡片视图"
                onClick={() => setViewMode('grid')}
                className={`p-1 rounded ${viewMode === 'grid' ? 'bg-white text-slate-900 shadow-sm' : 'hover:text-slate-800'}`}
              >
                <LayoutGrid className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                title="列表视图"
                onClick={() => setViewMode('list')}
                className={`p-1 rounded ${viewMode === 'list' ? 'bg-white text-slate-900 shadow-sm' : 'hover:text-slate-800'}`}
              >
                <List className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>

        {/* 干净的卡片画布 */}
        <div className="flex-1 overflow-y-auto p-6 space-y-7">
          {/* 分区 1：托管密钥 */}
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h2 className="text-xs font-semibold text-slate-700">托管密钥</h2>
                <span className="text-[11px] text-slate-400">({filteredManaged.length})</span>
              </div>
              <span className="text-[11px] text-slate-400">加密存在 KeyDeck 库中 · 点击卡片在右侧查看与编辑</span>
            </div>

            {filteredManaged.length === 0 ? (
              <div className="bg-white border border-dashed border-slate-300 rounded-xl p-8 text-center text-xs text-slate-400">
                {keys.length ? '没有匹配的托管密钥' : '暂无托管密钥。点击左上角「+ 新建密钥」或「粘贴导入私钥」。'}
              </div>
            ) : viewMode === 'grid' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                {filteredManaged.map((k) => {
                  const selected = drawer.mode === 'managed' && drawer.id === k.id;
                  const rem = formatTempRemaining(k.expires_at, nowMs);
                  const inactive = k.status !== 'active' || Boolean(rem?.expired);
                  const sub = `Type ${keyAlgoLabel(k.key_type)} · ${
                    inactive
                      ? k.status === 'revoked' ? '已撤销' : '已过期'
                      : rem ? rem.label : '长期有效'
                  }`;
                  return (
                    <div
                      key={k.id}
                      onClick={() => setDrawer({ mode: 'managed', id: k.id })}
                      className={`flex items-center gap-3 p-3.5 rounded-xl bg-white border cursor-pointer transition ${
                        selected
                          ? 'border-[#1A85FF] ring-2 ring-[#1A85FF]/20 shadow-sm'
                          : 'border-slate-200/90 hover:border-slate-300 hover:shadow-sm'
                      }`}
                    >
                      <div
                        className={`w-9 h-9 rounded-lg text-white flex items-center justify-center shrink-0 ${
                          inactive ? 'bg-slate-400' : 'bg-[#0B3D91]'
                        }`}
                      >
                        <KeyRound className="w-4 h-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="text-xs font-semibold text-slate-900 truncate">{k.name}</span>
                          {!inactive && rem && (
                            <span
                              className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium border ${
                                rem.urgent
                                  ? 'bg-red-50 text-red-700 border-red-200/80'
                                  : 'bg-amber-50 text-amber-700 border-amber-200/80'
                              }`}
                            >
                              {rem.urgent ? '即将到期' : '临时'}
                            </span>
                          )}
                          {!k.note?.trim() && (
                            <span className="shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-50 text-amber-700 border border-amber-200/80">
                              待补备注
                            </span>
                          )}
                        </div>
                        <div className={`text-[11px] truncate mt-0.5 ${inactive || rem?.urgent ? 'text-red-500 font-medium' : rem ? 'text-amber-700' : 'text-slate-400'}`}>
                          {sub}
                        </div>
                        {k.note?.trim() && (
                          <div className="text-[11px] text-slate-500 truncate mt-0.5" title={k.note}>
                            {k.note}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100 overflow-hidden text-xs">
                {filteredManaged.map((k) => {
                  const selected = drawer.mode === 'managed' && drawer.id === k.id;
                  const rem = formatTempRemaining(k.expires_at, nowMs);
                  const inactive = k.status !== 'active' || Boolean(rem?.expired);
                  return (
                    <div
                      key={k.id}
                      onClick={() => setDrawer({ mode: 'managed', id: k.id })}
                      className={`px-4 py-2.5 flex items-center justify-between gap-3 cursor-pointer transition ${
                        selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <div
                          className={`w-8 h-8 rounded-lg text-white flex items-center justify-center shrink-0 ${
                            inactive ? 'bg-slate-400' : 'bg-[#0B3D91]'
                          }`}
                        >
                          <KeyRound className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="font-semibold text-slate-900 truncate">{k.name}</span>
                            {!inactive && rem && (
                              <span
                                className={`shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium border ${
                                  rem.urgent
                                    ? 'bg-red-50 text-red-700 border-red-200/80'
                                    : 'bg-amber-50 text-amber-700 border-amber-200/80'
                                }`}
                              >
                                {rem.label}
                              </span>
                            )}
                            {!k.note?.trim() && (
                              <span className="shrink-0 px-1.5 py-0.5 rounded text-[10px] font-medium bg-amber-50 text-amber-700 border border-amber-200/80">
                                待补备注
                              </span>
                            )}
                          </div>
                          <div className="text-[11px] text-slate-400 truncate">
                            Type {keyAlgoLabel(k.key_type)} · {k.expires_at ? new Date(k.expires_at).toLocaleString() + ' 到期' : '长期有效'}
                            {k.note?.trim() ? ` · ${k.note}` : ''}
                          </div>
                        </div>
                      </div>
                      <span className="mono text-[11px] text-slate-400 truncate max-w-[220px] hidden sm:inline">
                        {k.fingerprint || k.masked_preview}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* 分区 2：本机密钥目录 */}
          <section className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <h2 className="text-xs font-semibold text-slate-700 shrink-0">本机密钥目录</h2>
                <span className="mono text-[11px] text-slate-400 truncate max-w-[240px]" title={localKeysDir}>
                  {localKeysDir}
                </span>
              </div>
              {localRows.length > 0 && (
                <div className="inline-flex items-center gap-1 text-[11px]">
                  {([
                    ['all', `全部 ${localRows.length}`],
                    ['used', `使用中 ${usedLocalCount}`],
                    ['unused', `未使用 ${unusedLocalCount}`],
                  ] as const).map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      onClick={() => setLocalFilter(val)}
                      className={`px-2 py-0.5 rounded-md transition-colors ${
                        localFilter === val
                          ? 'bg-[#0F1E30] text-white font-medium'
                          : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-50'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {filteredLocal.length === 0 ? (
              <div className="bg-white border border-dashed border-slate-300 rounded-xl p-8 text-center text-xs text-slate-400">
                {localRows.length ? '没有匹配的本机密钥' : '未扫描到本机 SSH 密钥'}
              </div>
            ) : viewMode === 'grid' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                {filteredLocal.map(({ lk, usedBy }) => {
                  const selected = drawer.mode === 'local' && drawer.name === lk.name;
                  const remark = resolveLocalRemark(lk);
                  const sub = `Type ${keyAlgoLabel('', lk.name)}${
                    usedBy.length ? ` · 用于 ${usedBy.map((s) => s.name).join('、')}` : ' · 暂无主机使用'
                  }`;
                  return (
                    <div
                      key={lk.name}
                      onClick={() => setDrawer({ mode: 'local', name: lk.name })}
                      className={`flex items-center gap-3 p-3.5 rounded-xl bg-white border cursor-pointer transition ${
                        selected
                          ? 'border-[#1A85FF] ring-2 ring-[#1A85FF]/20 shadow-sm'
                          : 'border-slate-200/90 hover:border-slate-300 hover:shadow-sm'
                      }`}
                    >
                      <div className="w-9 h-9 rounded-lg bg-[#334155] text-white flex items-center justify-center shrink-0">
                        <KeyRound className="w-4 h-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="mono text-xs font-semibold text-slate-900 truncate" title={lk.name}>
                          {lk.name}
                        </div>
                        <div
                          className={`text-[11px] truncate mt-0.5 ${
                            usedBy.length ? 'text-[#0B5ED7]' : 'text-slate-400'
                          }`}
                          title={sub}
                        >
                          {sub}
                        </div>
                        {remark && (
                          <div className="text-[11px] text-slate-500 truncate mt-0.5" title={remark}>
                            {remark}
                          </div>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100 overflow-hidden text-xs">
                {filteredLocal.map(({ lk, usedBy }) => {
                  const selected = drawer.mode === 'local' && drawer.name === lk.name;
                  const remark = resolveLocalRemark(lk);
                  return (
                    <div
                      key={lk.name}
                      onClick={() => setDrawer({ mode: 'local', name: lk.name })}
                      className={`px-4 py-2.5 flex items-center justify-between gap-3 cursor-pointer transition ${
                        selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                      }`}
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <div className="w-8 h-8 rounded-lg bg-[#334155] text-white flex items-center justify-center shrink-0">
                          <KeyRound className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-2 min-w-0">
                            <span className="mono font-semibold text-slate-900 truncate">{lk.name}</span>
                            {remark && (
                              <span className="text-[11px] text-slate-500 truncate" title={remark}>
                                · {remark}
                              </span>
                            )}
                          </div>
                          <div className={`text-[11px] truncate ${usedBy.length ? 'text-[#0B5ED7]' : 'text-slate-400'}`}>
                            {usedBy.length ? `用于：${usedBy.map((s) => s.name).join('、')}` : '暂无主机使用'}
                          </div>
                        </div>
                      </div>
                      <span className="mono text-[11px] text-slate-400 truncate max-w-[220px] hidden sm:inline">
                        {lk.fingerprint || '无公钥'}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </div>

      {/* 右侧滑出检查器抽屉（仿 Termius Edit Key） */}
      {drawerVisible && (
        <aside className="w-[340px] bg-white border-l border-slate-200 flex flex-col shrink-0 min-h-0">
          {/* 模式 1：新建托管 / 本机密钥 */}
          {drawer.mode === 'create' && (
            <>
              <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between shrink-0">
                <div>
                  <div className="text-sm font-semibold text-slate-900">
                    {drawer.target === 'local' ? '生成本机密钥' : '新建托管密钥'}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {drawer.target === 'local' ? `保存至 ${localKeysDir}` : '加密存入 KeyDeck 托管库'}
                  </div>
                </div>
                <button
                  type="button"
                  onClick={closeDrawer}
                  title="收起抽屉"
                  className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                >
                  <PanelRightClose className="w-4 h-4" />
                </button>
              </div>

              <form
                id="kd-create-key-form"
                onSubmit={drawer.target === 'local' ? handleCreateLocal : handleCreateManaged}
                className="flex-1 overflow-y-auto p-5 space-y-4 text-xs"
              >
                <div className="grid grid-cols-2 gap-1 bg-slate-100 p-0.5 rounded-lg">
                  <button
                    type="button"
                    onClick={() => setDrawer({ mode: 'create', target: 'managed' })}
                    className={`py-1.5 rounded-md transition ${
                      drawer.target === 'managed' ? 'bg-white shadow-sm font-medium text-slate-900' : 'text-slate-500'
                    }`}
                  >
                    托管密钥
                  </button>
                  <button
                    type="button"
                    onClick={() => setDrawer({ mode: 'create', target: 'local' })}
                    className={`py-1.5 rounded-md transition ${
                      drawer.target === 'local' ? 'bg-white shadow-sm font-medium text-slate-900' : 'text-slate-500'
                    }`}
                  >
                    本机 ~/.ssh
                  </button>
                </div>

                {drawer.target === 'managed' ? (
                  <>
                    <div className="space-y-1">
                      <label className="text-slate-500">名称 *</label>
                      <input
                        value={newKeyName}
                        onChange={(e) => setNewKeyName(e.target.value)}
                        required
                        autoFocus
                        placeholder="例如：AI 临时排查"
                        className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <div className="space-y-1">
                        <label className="text-slate-500">类型</label>
                        <select
                          value={newKeyType}
                          onChange={(e) => setNewKeyType(e.target.value)}
                          className="w-full px-2.5 py-2 rounded-lg border border-slate-200 bg-white"
                        >
                          <option value="ssh_ed25519">SSH Ed25519</option>
                          <option value="api_key">API Key</option>
                          <option value="secret">Secret</option>
                        </select>
                      </div>
                      <div className="space-y-1">
                        <label className="text-slate-500">本机有效期</label>
                        <select
                          value={newKeyHours}
                          onChange={(e) => setNewKeyHours(e.target.value)}
                          className="w-full px-2.5 py-2 rounded-lg border border-slate-200 bg-white"
                        >
                          <option value="24">24 小时</option>
                          <option value="168">7 天</option>
                          <option value="0">长期有效</option>
                        </select>
                      </div>
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-500">备注 *</label>
                      <input
                        value={newKeyNote}
                        onChange={(e) => setNewKeyNote(e.target.value)}
                        required
                        placeholder="例如：临时排查 Nginx 服务（写入公钥注释）"
                        className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                      />
                    </div>
                    <p className="text-[11px] text-slate-400 leading-5">
                      有效期只控制 KeyDeck 本机凭据；若已将公钥推送到服务器，用完请在「公钥管理」单独撤销。
                    </p>
                  </>
                ) : (
                  <>
                    <div className="space-y-1">
                      <label className="text-slate-500">文件名（留空自动生成）</label>
                      <input
                        value={genLocalName}
                        onChange={(e) => setGenLocalName(e.target.value)}
                        autoFocus
                        placeholder="例如：id_ed25519_server"
                        className="mono w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                      <span className="text-slate-400">按用途命名：</span>
                      {([
                        ['server', '服务器', '服务器 SSH 登录'],
                        ['github', 'GitHub', 'GitHub 代码拉取'],
                        ['deploy', '部署', '自动化部署发布'],
                        ['ai', 'AI 临时', 'AI 临时排查'],
                      ] as const).map(([slug, label, noteHint]) => (
                        <button
                          key={slug}
                          type="button"
                          onClick={() => {
                            setGenLocalName(makeSmartLocalName(slug));
                            if (!genLocalComment.trim()) setGenLocalComment(noteHint);
                          }}
                          className="px-2 py-0.5 rounded-md border border-slate-200 bg-slate-50 hover:border-[#1A85FF] hover:text-[#0B5ED7] text-slate-600 transition"
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-500">算法</label>
                      <select
                        value={genLocalAlgo}
                        onChange={(e) => setGenLocalAlgo(e.target.value)}
                        className="w-full px-2.5 py-2 rounded-lg border border-slate-200 bg-white"
                      >
                        <option value="ed25519">Ed25519（推荐）</option>
                        <option value="rsa">RSA</option>
                      </select>
                    </div>
                    <div className="space-y-1">
                      <label className="text-slate-500">公钥注释 / 备注 *</label>
                      <input
                        value={genLocalComment}
                        onChange={(e) => setGenLocalComment(e.target.value)}
                        required
                        placeholder="例如：服务器 SSH 登录（写入 .pub 公钥末尾）"
                        className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                      />
                    </div>
                  </>
                )}
              </form>

              <div className="p-4 border-t border-slate-100 shrink-0">
                <button
                  type="submit"
                  form="kd-create-key-form"
                  disabled={
                    createBusy ||
                    (drawer.target === 'managed'
                      ? !newKeyName.trim() || !newKeyNote.trim()
                      : !genLocalComment.trim())
                  }
                  className="w-full py-2.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                >
                  {createBusy ? '生成中…' : '立即生成'}
                </button>
              </div>
            </>
          )}

          {/* 模式 2：粘贴导入私钥 */}
          {drawer.mode === 'import' && (
            <>
              <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between shrink-0">
                <div>
                  <div className="text-sm font-semibold text-slate-900">粘贴导入私钥</div>
                  <div className="text-[11px] text-slate-400">加密存入托管密钥库</div>
                </div>
                <button
                  type="button"
                  disabled={impBusy}
                  onClick={closeDrawer}
                  title="收起抽屉"
                  className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                >
                  <PanelRightClose className="w-4 h-4" />
                </button>
              </div>

              <form
                id="kd-import-key-form"
                onSubmit={handleImportPasted}
                className="flex-1 overflow-y-auto p-5 space-y-4 text-xs"
              >
                {impError && (
                  <div className="px-3 py-2 rounded-lg bg-red-50 border border-red-200 text-red-700 leading-5">
                    {impError}
                  </div>
                )}
                <div className="space-y-1">
                  <label className="text-slate-500">密钥名称 *</label>
                  <input
                    value={impName}
                    onChange={(e) => setImpName(e.target.value)}
                    required
                    autoFocus
                    maxLength={64}
                    placeholder="例如：公司VPS"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-500">本机有效期</label>
                  <select
                    value={impHours}
                    onChange={(e) => setImpHours(e.target.value)}
                    className="w-full px-2.5 py-2 rounded-lg border border-slate-200 bg-white"
                  >
                    <option value="0">长期有效</option>
                    <option value="24">24 小时</option>
                    <option value="168">7 天</option>
                  </select>
                </div>
                <div className="space-y-1">
                  <label className="text-slate-500">OpenSSH 私钥原文 *</label>
                  <textarea
                    rows={8}
                    value={impSecret}
                    onChange={(e) => setImpSecret(e.target.value)}
                    required
                    placeholder={"-----BEGIN OPENSSH PRIVATE KEY-----\n...\n-----END OPENSSH PRIVATE KEY-----"}
                    className="mono w-full p-2.5 rounded-lg border border-slate-200 bg-slate-50 focus:bg-white focus:border-[#1A85FF] outline-none"
                  />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-500">备注 *</label>
                  <input
                    value={impNote}
                    onChange={(e) => setImpNote(e.target.value)}
                    required
                    placeholder="例如：从 Termius 导出（用途说明）"
                    className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                  />
                </div>
                <p className="text-[11px] text-slate-400 leading-5">
                  仅支持未加密的 OpenSSH Ed25519 私钥，导入后加密存于本机库，主机设置选用「托管密钥」即可直连。
                </p>
              </form>

              <div className="p-4 border-t border-slate-100 shrink-0">
                <button
                  type="submit"
                  form="kd-import-key-form"
                  disabled={impBusy || !impName.trim() || !impSecret.trim() || !impNote.trim()}
                  className="w-full py-2.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                >
                  {impBusy ? '导入中…' : '加密导入'}
                </button>
              </div>
            </>
          )}

          {/* 模式 3：查看 / 编辑托管密钥 */}
          {drawer.mode === 'managed' && selectedManaged && (() => {
            const k = selectedManaged;
            const inactive =
              k.status !== 'active' || Boolean(k.expires_at && Date.parse(k.expires_at) <= Date.now());
            const dirty = editName.trim() !== k.name || editNote.trim() !== (k.note || '');
            const refHosts = servers.filter((s) => s.key_id === k.id);

            return (
              <>
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between shrink-0">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900">编辑密钥</div>
                    {(() => {
                      const rem = formatTempRemaining(k.expires_at, nowMs);
                      return (
                        <div className={`text-[11px] truncate ${rem?.urgent ? 'text-red-600 font-medium' : rem ? 'text-amber-700' : 'text-slate-400'}`}>
                          托管密钥库 · {rem ? `${rem.label}（${new Date(k.expires_at!).toLocaleString()} 到期）` : '长期有效'}
                        </div>
                      );
                    })()}
                  </div>
                  <div className="flex items-center gap-1 relative shrink-0">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setMoreOpen((v) => !v);
                      }}
                      title="更多操作"
                      className={`p-1.5 rounded-lg transition ${
                        moreOpen ? 'bg-slate-200 text-slate-900' : 'text-slate-500 hover:bg-slate-100'
                      }`}
                    >
                      <MoreHorizontal className="w-4 h-4" />
                    </button>
                    <button
                      type="button"
                      onClick={closeDrawer}
                      title="收起抽屉"
                      className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                    >
                      <PanelRightClose className="w-4 h-4" />
                    </button>

                    {moreOpen && (
                      <div
                        onClick={(e) => e.stopPropagation()}
                        className="absolute right-0 top-full mt-1 z-30 w-40 bg-white border border-slate-200 rounded-lg shadow-lg p-1 text-xs text-slate-700"
                      >
                        {k.public_content && (
                          <button
                            type="button"
                            onClick={async () => {
                              setMoreOpen(false);
                              try {
                                const r = await apiFetch<{ message?: string }>(`/api/v1/keys/${k.id}/cleanup-temp`, {
                                  method: 'POST',
                                });
                                onNotify(r.message || '已完成清理');
                                onReload();
                              } catch (err: any) {
                                onNotify(err.message || '清理失败');
                              }
                            }}
                            className="w-full px-2.5 py-1.5 rounded-md text-left hover:bg-slate-100 flex items-center gap-2"
                          >
                            <RefreshCw className="w-3.5 h-3.5 text-slate-400" /> 清理临时文件
                          </button>
                        )}
                        <div className="my-1 border-t border-slate-100" />
                        <button
                          type="button"
                          onClick={() => {
                            setMoreOpen(false);
                            onAskConfirm({
                              title: `删除托管密钥「${k.name}」`,
                              message:
                                '将删除本机托管记录，并自动擦除本机临时目录下对应的 AI 临时私钥文件（不会碰 ~/.ssh 本机密钥；远程公钥仍需在「公钥管理」撤销）。',
                              confirmText: '确认删除',
                              danger: true,
                              onConfirm: async () => {
                                try {
                                  const r = await apiFetch<{ message?: string }>(`/api/v1/keys/${k.id}`, {
                                    method: 'DELETE',
                                  });
                                  closeDrawer();
                                  onNotify(r.message || `已删除「${k.name}」`);
                                  onReload();
                                } catch (err: any) {
                                  onNotify(err.message || '删除失败');
                                }
                              },
                            });
                          }}
                          className="w-full px-2.5 py-1.5 rounded-md text-left text-red-600 hover:bg-red-50 flex items-center gap-2"
                        >
                          <Trash2 className="w-3.5 h-3.5" /> 删除密钥
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                <form
                  id="kd-edit-managed-form"
                  onSubmit={handleSaveEditManaged}
                  className="flex-1 overflow-y-auto p-5 space-y-4 text-xs"
                >
                  <div className="space-y-1">
                    <label className="text-slate-500">名称 *</label>
                    <input
                      value={editName}
                      onChange={(e) => setEditName(e.target.value)}
                      required
                      maxLength={64}
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white focus:border-[#1A85FF] outline-none"
                    />
                  </div>

                  <div className="space-y-1">
                    <label className="text-slate-500">备注 *</label>
                    <input
                      value={editNote}
                      onChange={(e) => setEditNote(e.target.value)}
                      required
                      placeholder="填写用途说明（同步写入公钥注释）"
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white focus:border-[#1A85FF] outline-none"
                    />
                  </div>

                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between">
                      <label className="text-slate-500">{k.public_content ? '私钥（已加密托管）' : '凭据明文'}</label>
                      <div className="flex items-center gap-2.5">
                        <button
                          type="button"
                          disabled={inactive}
                          onClick={() => onRevealKey(k.id, k.name)}
                          className="inline-flex items-center gap-1 text-[#1A85FF] hover:underline disabled:opacity-40"
                        >
                          <Eye className="w-3 h-3" /> 查看 30s
                        </button>
                        {k.public_content && (
                          <button
                            type="button"
                            disabled={inactive}
                            onClick={() => onCopyForAi(k)}
                            className="inline-flex items-center gap-1 text-indigo-600 hover:underline font-medium disabled:opacity-40"
                          >
                            <Copy className="w-3 h-3" /> 复制给 AI
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="mono p-2.5 rounded-lg border border-slate-200 bg-slate-50 text-[11px] text-slate-500 leading-relaxed">
                      <div>{k.masked_preview}</div>
                      <div className="text-slate-400 mt-0.5">默认隐藏保护，仅在连接时临时解密</div>
                    </div>
                  </div>

                  {k.public_content && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <label className="text-slate-500">公钥</label>
                        <button
                          type="button"
                          onClick={() => onCopyText(k.public_content!, '公钥已复制')}
                          className="text-[#1A85FF] hover:underline font-medium"
                        >
                          复制公钥
                        </button>
                      </div>
                      <textarea
                        readOnly
                        rows={3}
                        value={k.public_content}
                        className="mono w-full p-2.5 rounded-lg border border-slate-200 bg-slate-50 text-[11px] text-slate-600 outline-none resize-none"
                      />
                    </div>
                  )}

                  {k.fingerprint && (
                    <div className="space-y-1">
                      <label className="text-slate-500">SHA256 指纹</label>
                      <div className="mono px-3 py-2 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] text-slate-600 break-all select-text">
                        {k.fingerprint}
                      </div>
                    </div>
                  )}

                  <div className="space-y-1.5">
                    <label className="text-slate-500">使用中的主机</label>
                    <div className="flex flex-wrap gap-1.5">
                      {refHosts.length > 0 ? (
                        refHosts.map((s) => (
                          <span key={s.id} className="px-2.5 py-1 rounded-md bg-blue-50 text-blue-700 font-medium">
                            {s.name}
                          </span>
                        ))
                      ) : (
                        <span className="text-slate-400">暂无主机使用</span>
                      )}
                    </div>
                  </div>
                </form>

                <div className="p-4 border-t border-slate-100 space-y-2 bg-white shrink-0">
                  {dirty && (
                    <button
                      type="submit"
                      form="kd-edit-managed-form"
                      disabled={editBusy || !editName.trim() || !editNote.trim()}
                      className="w-full py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-800 text-xs font-medium disabled:opacity-50"
                    >
                      {editBusy ? '保存中…' : '保存名称与备注'}
                    </button>
                  )}
                  {k.public_content && (
                    <button
                      type="button"
                      disabled={inactive}
                      onClick={() => onDeployManaged(k)}
                      className="w-full py-2.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                    >
                      推送公钥到服务器
                    </button>
                  )}
                </div>
              </>
            );
          })()}

          {/* 模式 4：查看本机密钥 */}
          {drawer.mode === 'local' && selectedLocal && (() => {
            const lk = selectedLocal;
            const fullPath = joinLocalKeyPath(localKeysDir, lk.name);
            const usedBy = servers.filter(
              (s) => s.identity_file_path && s.identity_file_path.toLowerCase() === fullPath.toLowerCase(),
            );
            const alreadyImported = Boolean(lk.fingerprint && keys.some((k) => k.fingerprint === lk.fingerprint));

            return (
              <>
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between shrink-0">
                  <div className="min-w-0">
                    <div className="text-sm font-semibold text-slate-900">本机密钥详情</div>
                    <div className="mono text-[11px] text-slate-400 truncate" title={localKeysDir}>
                      {localKeysDir}（私钥只读）
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={closeDrawer}
                    title="收起抽屉"
                    className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700 shrink-0"
                  >
                    <PanelRightClose className="w-4 h-4" />
                  </button>
                </div>

                <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
                  <div className="space-y-1">
                    <label className="text-slate-500">文件名</label>
                    <div className="mono px-3 py-2 rounded-lg bg-slate-50 border border-slate-200 text-slate-700 break-all select-text">
                      {lk.name}
                    </div>
                  </div>

                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      const next = localRemark.trim();
                      if (!next || localRemarkBusy) return;
                      if (lk.has_public) {
                        setLocalRemarkBusy(true);
                        try {
                          const r = await apiFetch<{ message?: string }>('/api/v1/local-keys/comment', {
                            method: 'PATCH',
                            body: JSON.stringify({ name: lk.name, comment: next }),
                          });
                          saveLocalNoteCache(lk.name, null);
                          onNotify(r.message || `已更新本机 ${lk.name}.pub 备注`);
                          onReload();
                        } catch (err: any) {
                          onNotify(err.message || '修改本机公钥备注失败');
                        } finally {
                          setLocalRemarkBusy(false);
                        }
                      } else {
                        saveLocalNoteCache(lk.name, next);
                        onNotify('已保存本机展示备注（未检测到 .pub 文件，未改动私钥文件）');
                      }
                    }}
                    className="space-y-1.5"
                  >
                    <label className="text-slate-500">
                      {lk.has_public ? '公钥注释 / 备注' : '备注（仅本地展示）'}
                    </label>
                    <div className="flex gap-1.5">
                      <input
                        value={localRemark}
                        onChange={(e) => setLocalRemark(e.target.value)}
                        maxLength={128}
                        placeholder="填写用途或归属人，如：公司生产机登录"
                        className="flex-1 min-w-0 px-3 py-2 rounded-lg border border-slate-200 bg-white focus:border-[#1A85FF] outline-none"
                      />
                      <button
                        type="submit"
                        disabled={
                          localRemarkBusy ||
                          !localRemark.trim() ||
                          localRemark.trim() === resolveLocalRemark(lk)
                        }
                        className="px-3 py-2 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white font-medium shrink-0 disabled:opacity-40"
                      >
                        {localRemarkBusy ? '保存中…' : '保存'}
                      </button>
                    </div>
                    <div className="text-[11px] text-slate-400 leading-4">
                      {lk.has_public
                        ? `将同步更新本机 ${lk.name}.pub 末尾注释（绝不改动私钥文件），复制或推送公钥自动生效。`
                        : '未找到 .pub 公钥文件，备注仅保存在 KeyDeck 展示（绝不改动私钥文件）。'}
                    </div>
                  </form>

                  <div className="space-y-1">
                    <label className="text-slate-500">完整路径</label>
                    <div className="mono px-3 py-2 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] text-slate-600 break-all select-text">
                      {fullPath}
                    </div>
                  </div>

                  {lk.public_content && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <label className="text-slate-500">公钥</label>
                        <button
                          type="button"
                          onClick={() => onCopyText(lk.public_content!, '已复制公钥')}
                          className="text-[#1A85FF] hover:underline font-medium"
                        >
                          复制公钥
                        </button>
                      </div>
                      <textarea
                        readOnly
                        rows={3}
                        value={lk.public_content}
                        className="mono w-full p-2.5 rounded-lg border border-slate-200 bg-slate-50 text-[11px] text-slate-600 outline-none resize-none"
                      />
                    </div>
                  )}

                  <div className="space-y-1">
                    <label className="text-slate-500">SHA256 指纹</label>
                    <div className="mono px-3 py-2 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] text-slate-600 break-all select-text">
                      {lk.fingerprint || '无公钥文件'}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label className="text-slate-500">使用中的主机</label>
                    <div className="flex flex-wrap gap-1.5">
                      {usedBy.length > 0 ? (
                        usedBy.map((s) => (
                          <span key={s.id} className="px-2.5 py-1 rounded-md bg-blue-50 text-blue-700 font-medium">
                            {s.name}
                          </span>
                        ))
                      ) : (
                        <span className="text-slate-400">暂无主机使用</span>
                      )}
                    </div>
                  </div>
                </div>

                <div className="p-4 border-t border-slate-100 space-y-2 bg-white shrink-0">
                  {lk.has_private && !alreadyImported && !importLocalOpen && (
                    <button
                      type="button"
                      onClick={() => {
                        setImportLocalOpen(true);
                        setImportLocalNote(resolveLocalRemark(lk));
                      }}
                      className="w-full py-2 rounded-lg border border-slate-200 hover:bg-slate-50 text-slate-700 text-xs font-medium"
                    >
                      存入托管密钥库
                    </button>
                  )}
                  {lk.has_private && !alreadyImported && importLocalOpen && (
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (importLocalBusy || !importLocalNote.trim()) return;
                        setImportLocalBusy(true);
                        try {
                          await apiFetch('/api/v1/local-keys/import', {
                            method: 'POST',
                            body: JSON.stringify({ name: lk.name, note: importLocalNote.trim() }),
                          });
                          setImportLocalOpen(false);
                          setImportLocalNote('');
                          onNotify('已加密存入托管密钥库');
                          onReload();
                        } catch (err: any) {
                          onNotify(err.message || '导入失败');
                        } finally {
                          setImportLocalBusy(false);
                        }
                      }}
                      className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-2 text-xs"
                    >
                      <div className="text-[11px] text-slate-500 leading-relaxed">
                        将复制一份并加密存入「托管密钥」（不会修改本机原文件，仅支持未设置口令的 Ed25519 私钥）。
                      </div>
                      <div className="space-y-1">
                        <label className="text-slate-600 font-medium">
                          备注 <span className="text-red-500">*</span>
                        </label>
                        <input
                          value={importLocalNote}
                          onChange={(e) => setImportLocalNote(e.target.value)}
                          required
                          autoFocus
                          placeholder="例如：公司生产机登录 / 个人 VPS"
                          className="w-full px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white outline-none focus:border-[#1A85FF]"
                        />
                      </div>
                      <div className="flex items-center justify-end gap-2">
                        <button
                          type="button"
                          disabled={importLocalBusy}
                          onClick={() => {
                            setImportLocalOpen(false);
                            setImportLocalNote('');
                          }}
                          className="px-2.5 py-1 rounded-md border border-slate-200 bg-white text-slate-600 hover:bg-slate-50"
                        >
                          取消
                        </button>
                        <button
                          type="submit"
                          disabled={importLocalBusy || !importLocalNote.trim()}
                          className="px-3 py-1 rounded-md bg-[#1A85FF] hover:bg-[#1474E6] text-white font-medium disabled:opacity-50"
                        >
                          {importLocalBusy ? '存入中…' : '确认存入'}
                        </button>
                      </div>
                    </form>
                  )}
                  {lk.public_content && (
                    <button
                      type="button"
                      onClick={() => onDeployLocal(lk)}
                      className="w-full py-2.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium"
                    >
                      推送公钥到服务器
                    </button>
                  )}
                </div>
              </>
            );
          })()}
        </aside>
      )}
    </div>
  );
};
