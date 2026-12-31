import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Copy,
  KeyRound,
  LayoutGrid,
  List,
  PanelRightClose,
  Plus,
  RefreshCw,
  Search,
  User as UserIcon,
} from 'lucide-react';
import KeyAudit from './KeyAudit';
import { ServerPicker } from './ServerPicker';
import { endpoint } from './Hosts';
import { apiFetch, type KeyItem, type LocalKeyItem, type ServerItem } from './api';

export interface RemoteAccountItem {
  username: string;
  uid: number;
  gid: number;
  home: string;
  shell: string;
  is_root: boolean;
}

export interface DeployTrigger {
  seq: number;
  source: 'managed' | 'local' | 'manual';
  managedKeyId?: string;
  localKeyName?: string;
}

interface ConfirmOptions {
  title: string;
  message: string;
  confirmText?: string;
  danger?: boolean;
  onConfirm: () => void | Promise<void>;
}

interface PubkeysViewProps {
  activeHost: ServerItem;
  servers: ServerItem[];
  hostColor: (name: string) => string;
  onSelectHost: (id: string) => void;
  auditScope: string;
  remoteKeysData: any;
  remoteKeysLoading: boolean;
  onScanRemoteKeys: () => void | Promise<void>;
  availableKeys: KeyItem[];
  localKeys: LocalKeyItem[];
  localKeysDir: string;
  joinLocalKeyPath: (dir: string, name: string) => string;
  remoteAccounts: RemoteAccountItem[];
  remoteAccountsLoading: boolean;
  remoteAccountsScanned: boolean;
  onScanRemoteAccounts: () => void | Promise<void>;
  onOpenAccountKeyModal: (acc: RemoteAccountItem) => void;
  onRevokeRemoteKey: (entry: any) => void;
  onNotify: (msg: string) => void;
  onCopyText: (text: string, label: string) => void | Promise<void>;
  onAskConfirm: (opts: ConfirmOptions) => void;
  deployTrigger: DeployTrigger | null;
  onConsumeDeployTrigger: () => void;
}

type SubTab = 'authorized' | 'audit' | 'accounts' | 'compare';
type DrawerMode = 'closed' | 'detail' | 'deploy';

function shortAlgoLabel(algo?: string): string {
  const a = (algo || '').toLowerCase();
  if (a.includes('ed25519')) return 'Ed25519';
  if (a.includes('rsa')) return 'RSA';
  if (a.includes('ecdsa')) return 'ECDSA';
  return algo ? algo.toUpperCase() : 'SSH';
}

function isLegacyDefaultComment(comment?: string | null): boolean {
  const t = (comment || '').trim().toLowerCase();
  return !t || t === 'keydeck';
}

export const PubkeysView: React.FC<PubkeysViewProps> = ({
  activeHost,
  servers,
  hostColor,
  onSelectHost,
  auditScope,
  remoteKeysData,
  remoteKeysLoading,
  onScanRemoteKeys,
  availableKeys,
  localKeys,
  localKeysDir,
  joinLocalKeyPath,
  remoteAccounts,
  remoteAccountsLoading,
  remoteAccountsScanned,
  onScanRemoteAccounts,
  onOpenAccountKeyModal,
  onRevokeRemoteKey,
  onNotify,
  onCopyText,
  onAskConfirm,
  deployTrigger,
  onConsumeDeployTrigger,
}) => {
  const [subTab, setSubTab] = useState<SubTab>('authorized');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'paired' | 'external'>('all');
  const [viewMode, setViewMode] = useState<'grid' | 'list'>('grid');
  const [drawerMode, setDrawerMode] = useState<DrawerMode>('closed');
  const [selectedKeyId, setSelectedKeyId] = useState<string | null>(null);

  // Edit remote remark form
  const [editComment, setEditComment] = useState('');
  const [editBusy, setEditBusy] = useState(false);
  const [editError, setEditError] = useState('');

  // Deploy drawer state
  const [deploySource, setDeploySource] = useState<'managed' | 'local' | 'manual'>('managed');
  const [deployManagedKeyId, setDeployManagedKeyId] = useState('');
  const [deployLocalKeyName, setDeployLocalKeyName] = useState('');
  const [deployManualPub, setDeployManualPub] = useState('');
  const [deployManualComment, setDeployManualComment] = useState('');
  const [deployBusy, setDeployBusy] = useState(false);
  const [deployResult, setDeployResult] = useState<{
    ok: boolean;
    message: string;
    fallbackCommand?: string;
  } | null>(null);
  const hostIdRef = React.useRef(activeHost.id);
  hostIdRef.current = activeHost.id;

  // Reset per-host local UI state when host changes
  useEffect(() => {
    setSelectedKeyId(null);
    setEditBusy(false);
    setEditError('');
    setDeployBusy(false);
    setDeployResult(null);
    setDeployManualPub('');
    setDeployManualComment('');
    if (drawerMode === 'detail') setDrawerMode('closed');
  }, [activeHost.id]);

  // Honor one-shot external deploy shortcut from KeychainView
  useEffect(() => {
    if (!deployTrigger) return;
    setSubTab('authorized');
    setDeploySource(deployTrigger.source);
    if (deployTrigger.managedKeyId !== undefined) setDeployManagedKeyId(deployTrigger.managedKeyId);
    if (deployTrigger.localKeyName !== undefined) setDeployLocalKeyName(deployTrigger.localKeyName);
    setDeployResult(null);
    setDrawerMode('deploy');
    onConsumeDeployTrigger();
  }, [deployTrigger?.seq]);

  const authorizedKeys: any[] = useMemo(
    () => remoteKeysData?.authorized_keys || [],
    [remoteKeysData],
  );
  const remoteDirKeys: any[] = useMemo(
    () => remoteKeysData?.remote_dir_keys || [],
    [remoteKeysData],
  );
  const managedLookup: any[] = useMemo(
    () => remoteKeysData?.managed_keys || [],
    [remoteKeysData],
  );

  const enrichedKeys = useMemo(() => {
    return authorizedKeys.map((k: any, idx: number) => {
      const uid = `${k.fingerprint || 'nofp'}::${idx}`;
      const matchedManaged = managedLookup.find(
        (mk: any) => mk.fingerprint && mk.fingerprint === k.fingerprint,
      );
      const matchedLocal = localKeys.find(
        (lk) => lk.fingerprint && lk.fingerprint === k.fingerprint,
      );
      const isExpired = Boolean(
        matchedManaged?.expires_at && new Date(matchedManaged.expires_at).getTime() < Date.now(),
      );
      const isTemp = Boolean(matchedManaged?.expires_at);
      const paired = Boolean(matchedLocal || matchedManaged);
      const needsRemark = Boolean(k.raw_line && k.algorithm !== '非标准行' && isLegacyDefaultComment(k.comment)); // i18n-ignore
      return {
        uid,
        entry: k,
        matchedManaged,
        matchedLocal,
        isExpired,
        isTemp,
        paired,
        needsRemark,
      };
    });
  }, [authorizedKeys, managedLookup, localKeys]);

  const expiredItems = useMemo(
    () => enrichedKeys.filter((item) => item.isExpired),
    [enrichedKeys],
  );

  const unnamedCount = useMemo(
    () => enrichedKeys.filter((item) => item.needsRemark).length,
    [enrichedKeys],
  );

  const filteredKeys = useMemo(() => {
    const q = query.trim().toLowerCase();
    return enrichedKeys.filter((item) => {
      if (filter === 'paired' && !item.paired) return false;
      if (filter === 'external' && item.paired) return false;
      if (!q) return true;
      return [
        item.entry.name,
        item.entry.comment,
        item.entry.fingerprint,
        item.entry.algorithm,
        item.matchedLocal?.name,
        item.matchedManaged?.name,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q);
    });
  }, [enrichedKeys, filter, query]);

  const selectedItem = useMemo(
    () => (drawerMode === 'detail' && selectedKeyId ? enrichedKeys.find((i) => i.uid === selectedKeyId) || null : null),
    [drawerMode, selectedKeyId, enrichedKeys],
  );

  // Keep edit input synced with selected key
  useEffect(() => {
    if (selectedItem) {
      setEditComment(selectedItem.entry.comment || '');
      setEditError('');
    }
  }, [selectedItem?.uid, selectedItem?.entry.comment]);

  // Deploy helpers
  const localPubKeys = useMemo(
    () => localKeys.filter((lk) => lk.has_public && Boolean(lk.public_content)),
    [localKeys],
  );
  const selectedManagedDeploy = availableKeys.find((k) => k.id === deployManagedKeyId);
  const selectedLocalDeploy = localPubKeys.find((k) => k.name === deployLocalKeyName);
  const authorizedFpSet = useMemo(
    () =>
      new Set(
        remoteKeysData?.live
          ? authorizedKeys.map((ak: any) => ak.fingerprint).filter(Boolean)
          : [],
      ),
    [remoteKeysData?.live, authorizedKeys],
  );
  const selectedDeployAlreadyAuthorized = Boolean(
    remoteKeysData?.live &&
      ((deploySource === 'managed' && selectedManagedDeploy?.fingerprint && authorizedFpSet.has(selectedManagedDeploy.fingerprint)) ||
        (deploySource === 'local' && selectedLocalDeploy?.fingerprint && authorizedFpSet.has(selectedLocalDeploy.fingerprint))),
  );
  const manualTrimmed = deployManualPub.trim();
  const manualTokens = manualTrimmed ? manualTrimmed.split(/\s+/) : [];
  const manualNeedsComment = deploySource === 'manual' && manualTokens.length === 2;
  const manualCleanComment = deployManualComment.trim().replace(/\s+/g, ' ');
  const effectiveManualPub =
    manualNeedsComment && manualCleanComment ? `${manualTrimmed} ${manualCleanComment}` : manualTrimmed;
  const previewPub =
    deploySource === 'managed'
      ? selectedManagedDeploy?.public_content || ''
      : deploySource === 'local'
        ? selectedLocalDeploy?.public_content || ''
        : effectiveManualPub;
  const showPub = Boolean(previewPub.trim()) && !/PRIVATE KEY/i.test(previewPub);
  const canDeploy = showPub && (!manualNeedsComment || Boolean(manualCleanComment));
  const deployFingerprint =
    deploySource === 'managed'
      ? selectedManagedDeploy?.fingerprint
      : deploySource === 'local'
        ? selectedLocalDeploy?.fingerprint
        : undefined;

  const handleSaveRemoteComment = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedItem || editBusy) return;
    const nextComment = editComment.trim();
    if (!nextComment) {
      setEditError('请填写备注内容');
      return;
    }
    const targetHostId = activeHost.id;
    setEditBusy(true);
    setEditError('');
    try {
      const res = await apiFetch<{ message?: string; updated?: boolean }>(
        `/api/v1/servers/${targetHostId}/update-key-comment`,
        {
          method: 'POST',
          body: JSON.stringify({
            raw_line: selectedItem.entry.raw_line,
            fingerprint: selectedItem.entry.fingerprint,
            comment: nextComment,
          }),
        },
      );
      if (hostIdRef.current !== targetHostId) return;
      onNotify(res.message || '已更新公钥备注');
      if (res.updated) {
        await onScanRemoteKeys();
      }
    } catch (err: any) {
      if (hostIdRef.current !== targetHostId) return;
      setEditError(err.message || '修改失败');
    } finally {
      if (hostIdRef.current === targetHostId) setEditBusy(false);
    }
  };

  const handleDeployPubKey = async () => {
    if (!showPub) return;
    setDeployResult(null);
    const body: Record<string, string> = {
      expected_target: `${activeHost.username}@${activeHost.host}:${activeHost.port}`,
      expected_jump: activeHost.proxy_jump || '',
      expected_public_key: previewPub.trim(),
    };
    if (deploySource === 'managed') {
      if (!deployManagedKeyId) {
        setDeployResult({ ok: false, message: '请先选择一条托管 SSH 密钥' });
        return;
      }
      body.key_id = deployManagedKeyId;
    } else if (deploySource === 'local') {
      if (!deployLocalKeyName) {
        setDeployResult({ ok: false, message: '请先选择一个本机公钥 (.pub)' });
        return;
      }
      body.local_key_name = deployLocalKeyName;
    } else {
      if (!effectiveManualPub) {
        setDeployResult({ ok: false, message: '请粘贴有效的公钥内容' });
        return;
      }
      if (manualNeedsComment && !manualCleanComment) {
        setDeployResult({ ok: false, message: '请填写公钥注释 / 备注后再部署，避免服务器出现无名公钥' });
        return;
      }
      body.public_key = effectiveManualPub;
    }

    const targetHostId = activeHost.id;
    setDeployBusy(true);
    try {
      const res = await apiFetch<{
        ok: boolean;
        message?: string;
        error?: string;
        fallback_command?: string;
      }>(`/api/v1/servers/${targetHostId}/deploy-key`, {
        method: 'POST',
        body: JSON.stringify(body),
      });
      if (hostIdRef.current !== targetHostId) return;
      if (res.ok) {
        setDeployResult({ ok: true, message: res.message || '已写入服务器 authorized_keys' });
        if (deploySource === 'manual') {
          setDeployManualPub('');
          setDeployManualComment('');
        }
        onNotify(res.message || '公钥推送成功');
        void onScanRemoteKeys();
      } else {
        setDeployResult({
          ok: false,
          message: res.error || '推送失败',
          fallbackCommand: res.fallback_command,
        });
      }
    } catch (err: any) {
      if (hostIdRef.current !== targetHostId) return;
      setDeployResult({ ok: false, message: err.message || '推送失败' });
    } finally {
      if (hostIdRef.current === targetHostId) setDeployBusy(false);
    }
  };

  const openDeployDrawer = (src: 'managed' | 'local' | 'manual', localName?: string) => {
    setSubTab('authorized');
    setDeploySource(src);
    if (localName !== undefined) setDeployLocalKeyName(localName);
    setDeployResult(null);
    setDrawerMode('deploy');
  };

  const drawerVisible = drawerMode === 'deploy' || (drawerMode === 'detail' && Boolean(selectedItem));
  const lastScanStr = remoteKeysData?.scannedAt
    ? new Date(remoteKeysData.scannedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    : '';

  return (
    <div className="flex-1 flex flex-col min-h-0 overflow-hidden bg-[#F1F5F9]">
      {/* 极简白色工具栏（对齐 KeychainView） */}
      <div className="h-12 shrink-0 bg-white border-b border-slate-200 px-5 flex items-center justify-between gap-3">
        <div className="flex items-center gap-1 min-w-0 overflow-x-auto">
          {([
            ['authorized', '已授权公钥', authorizedKeys.length],
            ['audit', '登录审计', null],
            ['accounts', '服务器账号', remoteAccountsScanned ? remoteAccounts.length : null],
            ['compare', '本机对照', null],
          ] as const).map(([key, label, count]) => {
            const active = subTab === key;
            return (
              <button
                key={key}
                type="button"
                onClick={() => setSubTab(key)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium whitespace-nowrap transition ${
                  active
                    ? 'bg-slate-100 text-slate-900'
                    : 'text-slate-500 hover:text-slate-800 hover:bg-slate-50'
                }`}
              >
                {label}
                {count !== null && (
                  <span className={`ml-1 font-normal ${active ? 'text-slate-600' : 'text-slate-400'}`}>
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <ServerPicker
            servers={servers}
            value={activeHost.id}
            hostColor={hostColor}
            onChange={onSelectHost}
          />
          <button
            type="button"
            disabled={remoteKeysLoading}
            onClick={() => void onScanRemoteKeys()}
            title="实时扫描服务器 ~/.ssh/authorized_keys"
            className="inline-flex items-center gap-1.5 px-2.5 h-8 rounded-lg text-xs font-medium text-slate-600 hover:bg-slate-100 transition disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${remoteKeysLoading ? 'animate-spin' : ''}`} />
            <span className="hidden sm:inline">{remoteKeysLoading ? '扫描中…' : '刷新'}</span>
          </button>
          <button
            type="button"
            onClick={() => openDeployDrawer(deploySource)}
            className="inline-flex items-center gap-1.5 px-3 h-8 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium shadow-sm transition"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>推送公钥</span>
          </button>
        </div>
      </div>

      {/* 主体：灰底画布 + 右侧滑出检查器抽屉 */}
      <div className="flex-1 flex min-h-0 overflow-hidden">
        <div className="flex-1 overflow-y-auto p-6 min-w-0">
          {/* Tab 1: 已授权公钥 */}
          {subTab === 'authorized' && (
            <div className="space-y-4 max-w-5xl">
              {expiredItems.length > 0 && (
                <div className="bg-red-50 border border-red-200 rounded-xl p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs text-red-900">
                  <div className="flex items-start gap-2 min-w-0">
                    <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                    <div className="leading-5">
                      <span className="font-semibold">
                        检测到 {expiredItems.length} 条本机已过期但服务器仍保留授权的公钥
                      </span>
                      <span className="text-red-700 ml-1">
                        — 撤销 authorized_keys 只会阻止新连接，请按需断开已有会话。
                      </span>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {expiredItems.map((item) => (
                      <button
                        key={item.uid}
                        type="button"
                        onClick={() => onRevokeRemoteKey(item.entry)}
                        className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-700 text-white font-medium"
                      >
                        撤销「{item.entry.name}」
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* 标题 + 筛选 + 视图切换 */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <h2 className="mono font-semibold text-slate-800">~/.ssh/authorized_keys</h2>
                  <span className="text-slate-400">
                    {remoteKeysData?.live
                      ? `共 ${authorizedKeys.length} 条${unnamedCount ? ` · ${unnamedCount} 条待补备注` : ''}${lastScanStr ? ` · ${lastScanStr} 扫描` : ''}`
                      : '点击右上角「刷新」读取服务器当前公钥'}
                  </span>
                </div>

                {authorizedKeys.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        placeholder="搜索备注、指纹、私钥…"
                        className="w-44 focus:w-56 transition-all pl-8 pr-3 py-1.5 rounded-lg bg-white border border-slate-200/90 focus:border-[#1A85FF] text-xs outline-none"
                      />
                    </div>

                    <div className="inline-flex bg-white border border-slate-200/90 p-0.5 rounded-lg text-xs">
                      {([
                        ['all', '全部'],
                        ['paired', '已配对'],
                        ['external', '外部'],
                      ] as const).map(([val, lbl]) => (
                        <button
                          key={val}
                          type="button"
                          onClick={() => setFilter(val)}
                          className={`px-2.5 py-1 rounded-md transition ${
                            filter === val
                              ? 'bg-[#0F1E30] text-white font-medium'
                              : 'text-slate-500 hover:text-slate-800'
                          }`}
                        >
                          {lbl}
                        </button>
                      ))}
                    </div>

                    <div className="inline-flex bg-white border border-slate-200/90 p-0.5 rounded-lg text-slate-500">
                      <button
                        type="button"
                        title="卡片视图"
                        onClick={() => setViewMode('grid')}
                        className={`p-1.5 rounded-md ${viewMode === 'grid' ? 'bg-slate-100 text-slate-900' : 'hover:text-slate-800'}`}
                      >
                        <LayoutGrid className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        title="列表视图"
                        onClick={() => setViewMode('list')}
                        className={`p-1.5 rounded-md ${viewMode === 'list' ? 'bg-slate-100 text-slate-900' : 'hover:text-slate-800'}`}
                      >
                        <List className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* 卡片 / 列表 */}
              {authorizedKeys.length === 0 ? (
                <div className="bg-white border border-dashed border-slate-300 rounded-xl p-10 text-center space-y-3">
                  <div className="text-xs text-slate-500">
                    {remoteKeysData?.live
                      ? '服务器 ~/.ssh/authorized_keys 当前为空。'
                      : '尚未实时扫描服务器公钥，点击下方按钮即可读取。'}
                  </div>
                  {!remoteKeysData?.live && (
                    <button
                      type="button"
                      disabled={remoteKeysLoading}
                      onClick={() => void onScanRemoteKeys()}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                    >
                      <RefreshCw className={`w-3.5 h-3.5 ${remoteKeysLoading ? 'animate-spin' : ''}`} />
                      {remoteKeysLoading ? '正在扫描…' : '实时扫描服务器'}
                    </button>
                  )}
                </div>
              ) : filteredKeys.length === 0 ? (
                <div className="bg-white border border-dashed border-slate-300 rounded-xl p-10 text-center text-xs text-slate-400">
                  没有匹配的公钥记录
                </div>
              ) : viewMode === 'grid' ? (
                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                  {filteredKeys.map((item) => {
                    const { uid, entry: k, matchedLocal, matchedManaged, isExpired, isTemp, needsRemark } = item;
                    const selected = drawerMode === 'detail' && selectedKeyId === uid;
                    const iconBg = isExpired
                      ? 'bg-red-600'
                      : matchedLocal || matchedManaged
                        ? 'bg-[#0B3D91]'
                        : 'bg-slate-500';
                    const subText = matchedLocal
                      ? `已配对本机 · ${matchedLocal.name}`
                      : matchedManaged
                        ? `已配对托管 · ${matchedManaged.name}`
                        : `Type ${shortAlgoLabel(k.algorithm)} · 外部公钥`;
                    const subClass = matchedLocal
                      ? 'text-[#0B5ED7]'
                      : matchedManaged
                        ? 'text-emerald-700'
                        : 'text-slate-400';

                    return (
                      <div
                        key={uid}
                        onClick={() => {
                          setSelectedKeyId(uid);
                          setDrawerMode('detail');
                        }}
                        className={`flex items-center gap-3 p-3.5 rounded-xl bg-white border cursor-pointer transition ${
                          selected
                            ? 'border-[#1A85FF] ring-2 ring-[#1A85FF]/20 shadow-sm'
                            : 'border-slate-200/90 hover:border-slate-300 hover:shadow-sm'
                        }`}
                      >
                        <div className={`w-9 h-9 rounded-lg ${iconBg} text-white flex items-center justify-center shrink-0`}>
                          <KeyRound className="w-4 h-4" />
                        </div>
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="text-xs font-semibold text-slate-900 truncate" title={k.name}>
                              {k.name}
                            </span>
                            {isExpired ? (
                              <span className="shrink-0 px-1.5 py-0.5 rounded bg-red-50 text-red-600 text-[10px] font-medium">
                                已过期
                              </span>
                            ) : isTemp ? (
                              <span className="shrink-0 px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px] font-medium">
                                临时
                              </span>
                            ) : needsRemark ? (
                              <span className="shrink-0 px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px] font-medium">
                                待补备注
                              </span>
                            ) : null}
                          </div>
                          <div className={`text-[11px] truncate mt-0.5 ${subClass}`} title={subText}>
                            {subText}
                          </div>
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <div className="bg-white border border-slate-200/90 rounded-xl divide-y divide-slate-100 overflow-hidden text-xs">
                  {filteredKeys.map((item) => {
                    const { uid, entry: k, matchedLocal, matchedManaged, isExpired, isTemp, needsRemark } = item;
                    const selected = drawerMode === 'detail' && selectedKeyId === uid;
                    const iconBg = isExpired
                      ? 'bg-red-600'
                      : matchedLocal || matchedManaged
                        ? 'bg-[#0B3D91]'
                        : 'bg-slate-500';
                    return (
                      <div
                        key={uid}
                        onClick={() => {
                          setSelectedKeyId(uid);
                          setDrawerMode('detail');
                        }}
                        className={`px-4 py-3 flex items-center justify-between gap-3 cursor-pointer transition ${
                          selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                        }`}
                      >
                        <div className="flex items-center gap-3 min-w-0">
                          <div className={`w-8 h-8 rounded-lg ${iconBg} text-white flex items-center justify-center shrink-0`}>
                            <KeyRound className="w-4 h-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="font-semibold text-slate-900 truncate">{k.name}</span>
                              <span className="mono text-[11px] text-slate-400">{shortAlgoLabel(k.algorithm)}</span>
                              {isExpired && (
                                <span className="px-1.5 py-0.5 rounded bg-red-50 text-red-600 text-[10px]">已过期</span>
                              )}
                              {!isExpired && isTemp && (
                                <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px]">临时</span>
                              )}
                              {!isExpired && !isTemp && needsRemark && (
                                <span className="px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 text-[10px]">待补备注</span>
                              )}
                            </div>
                            <div
                              className={`text-[11px] truncate mt-0.5 ${
                                matchedLocal
                                  ? 'text-[#0B5ED7]'
                                  : matchedManaged
                                    ? 'text-emerald-700'
                                    : 'text-slate-400'
                              }`}
                            >
                              {matchedLocal
                                ? `已配对本机：${matchedLocal.name}`
                                : matchedManaged
                                  ? `已配对托管：${matchedManaged.name}`
                                  : '外部公钥（未在本机匹配）'}
                            </div>
                          </div>
                        </div>
                        <span className="mono text-[11px] text-slate-400 truncate max-w-[220px] hidden md:inline">
                          {k.fingerprint}
                        </span>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Tab 2: 登录审计 */}
          {subTab === 'audit' && (
            <div className="max-w-5xl text-xs">
              <KeyAudit
                key={auditScope}
                scope={auditScope}
                server={activeHost}
                entries={authorizedKeys}
                ask={onAskConfirm}
              />
            </div>
          )}

          {/* Tab 3: 服务器账号 */}
          {subTab === 'accounts' && (
            <div className="max-w-5xl space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-xs font-semibold text-slate-800">服务器系统账号</h2>
                  <p className="mono text-[11px] text-slate-400 mt-0.5">/etc/passwd · 为指定账号生成独立密钥</p>
                </div>
                <button
                  type="button"
                  disabled={remoteAccountsLoading}
                  onClick={() => void onScanRemoteAccounts()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white border border-slate-200 hover:bg-slate-50 text-xs font-medium text-slate-700 disabled:opacity-50"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${remoteAccountsLoading ? 'animate-spin' : ''}`} />
                  {remoteAccountsLoading ? '扫描中…' : '扫描线上账号'}
                </button>
              </div>

              {remoteAccounts.length === 0 ? (
                <div className="bg-white border border-dashed border-slate-300 rounded-xl p-10 text-center text-xs text-slate-400">
                  {remoteAccountsScanned
                    ? '未识别到可登录账号。'
                    : '点击右上角「扫描线上账号」查看服务器账号列表（如 root、deploy、ai_reader 等）。'}
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                  {remoteAccounts.map((acc) => (
                    <div
                      key={acc.username}
                      className="p-4 rounded-xl bg-white border border-slate-200/90 flex items-center justify-between gap-3"
                    >
                      <div className="flex items-center gap-3 min-w-0">
                        <div
                          className={`w-9 h-9 rounded-lg flex items-center justify-center shrink-0 ${
                            acc.is_root ? 'bg-slate-800 text-white' : 'bg-slate-100 text-slate-600'
                          }`}
                        >
                          <UserIcon className="w-4 h-4" />
                        </div>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="mono text-xs font-semibold text-slate-900 truncate">
                              {acc.username}
                            </span>
                            {acc.is_root && (
                              <span className="px-1.5 py-0.5 rounded bg-red-50 text-red-600 text-[10px] font-medium">
                                管理员
                              </span>
                            )}
                          </div>
                          <div className="mono text-[11px] text-slate-400 truncate mt-0.5" title={`${acc.home} · ${acc.shell}`}>
                            {acc.home}
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onOpenAccountKeyModal(acc)}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-100 hover:bg-[#1A85FF] hover:text-white text-slate-700 text-xs font-medium transition shrink-0"
                      >
                        生成密钥
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {/* Tab 4: 本机对照 */}
          {subTab === 'compare' && (
            <div className="max-w-5xl space-y-6">
              <section className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <h2 className="text-xs font-semibold text-slate-800 shrink-0">本机密钥目录对照</h2>
                    <span className="mono text-[11px] text-slate-400 truncate max-w-[260px]" title={localKeysDir}>
                      {localKeysDir}
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-400">对照当前服务器是否已授权登录</span>
                </div>

                {localKeys.length === 0 ? (
                  <div className="bg-white border border-dashed border-slate-300 rounded-xl p-8 text-center text-xs text-slate-400">
                    未扫描到本机 SSH 密钥
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {localKeys.map((lk) => {
                      const authorizedHere = Boolean(
                        remoteKeysData?.live &&
                          lk.fingerprint &&
                          authorizedKeys.some((ak: any) => ak.fingerprint && ak.fingerprint === lk.fingerprint),
                      );
                      const fullPath = joinLocalKeyPath(localKeysDir, lk.name).toLowerCase();
                      const usedBy = servers.filter(
                        (s) => s.identity_file_path && s.identity_file_path.toLowerCase() === fullPath,
                      );
                      return (
                        <div
                          key={lk.name}
                          className="p-4 rounded-xl bg-white border border-slate-200/90 flex items-center justify-between gap-3"
                        >
                          <div className="flex items-center gap-3 min-w-0">
                            <div
                              className={`w-9 h-9 rounded-lg text-white flex items-center justify-center shrink-0 ${
                                authorizedHere ? 'bg-[#0B3D91]' : 'bg-slate-600'
                              }`}
                            >
                              <KeyRound className="w-4 h-4" />
                            </div>
                            <div className="min-w-0">
                              <div className="mono text-xs font-semibold text-slate-900 truncate" title={lk.name}>
                                {lk.name}
                              </div>
                              <div className="flex flex-wrap items-center gap-1.5 mt-1">
                                {remoteKeysData?.live ? (
                                  authorizedHere ? (
                                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-50 text-emerald-700 text-[11px] font-medium">
                                      <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                                      当前服务器已授权
                                    </span>
                                  ) : (
                                    <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-slate-100 text-slate-500 text-[11px]">
                                      未授权到当前服务器
                                    </span>
                                  )
                                ) : (
                                  <span className="text-[11px] text-slate-400">
                                    {lk.has_private ? '含私钥' : '仅公钥'} · 点击右上角「刷新」比对授权状态
                                  </span>
                                )}
                                {usedBy.length > 0 && (
                                  <span className="text-[11px] text-slate-400 truncate">
                                    · 用于：{usedBy.map((s) => s.name).join('、')}
                                  </span>
                                )}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0 text-xs">
                            {lk.public_content && !authorizedHere && (
                              <button
                                type="button"
                                onClick={() => openDeployDrawer('local', lk.name)}
                                className="text-[#1A85FF] hover:underline font-medium"
                              >
                                一键推送
                              </button>
                            )}
                            {lk.public_content && (
                              <button
                                type="button"
                                onClick={() => onCopyText(lk.public_content!, `已复制 ${lk.name}.pub`)}
                                className="text-slate-500 hover:text-slate-800 font-medium"
                              >
                                复制公钥
                              </button>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              <section className="space-y-3">
                <div className="flex items-center justify-between">
                  <h2 className="text-xs font-semibold text-slate-800">服务器 ~/.ssh 目录文件</h2>
                  <span className="text-[11px] text-slate-400">仅文件名元数据，绝不读取远程私钥</span>
                </div>
                {remoteDirKeys.length === 0 ? (
                  <div className="bg-white border border-dashed border-slate-300 rounded-xl p-8 text-center text-xs text-slate-400">
                    {remoteKeysData?.live
                      ? '线上 ~/.ssh 目录下暂无独立密钥文件。'
                      : '点击右上角「刷新」实时扫描服务器后自动列出。'}
                  </div>
                ) : (
                  <div className="bg-white border border-slate-200/90 rounded-xl divide-y divide-slate-100 text-xs">
                    {remoteDirKeys.map((rk: any) => (
                      <div key={rk.name} className="px-4 py-3 flex items-center justify-between gap-2">
                        <span className="mono font-medium text-slate-800 truncate">{rk.name}</span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span
                            className={`px-2 py-0.5 rounded-md text-[11px] ${
                              rk.has_private ? 'bg-slate-100 text-slate-600' : 'bg-slate-50 text-slate-400'
                            }`}
                          >
                            {rk.has_private ? '私钥' : '无私钥'}
                          </span>
                          <span
                            className={`px-2 py-0.5 rounded-md text-[11px] ${
                              rk.has_public ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-50 text-slate-400'
                            }`}
                          >
                            {rk.has_public ? '公钥' : '无公钥'}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </section>
            </div>
          )}
        </div>

        {/* 右侧 Termius 风格滑出抽屉（详情改备注 / 推送公钥） */}
        {drawerVisible && (
          <aside className="w-[340px] bg-white border-l border-slate-200 flex flex-col shrink-0 min-h-0">
            {drawerMode === 'detail' && selectedItem && (() => {
              const { entry: k, matchedLocal, matchedManaged, isExpired, isTemp } = selectedItem;
              const editable = Boolean(k.raw_line && k.algorithm !== '非标准行'); // i18n-ignore
              const commentDirty = editComment.trim() !== (k.comment || '').trim();

              return (
                <>
                  <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between gap-2 shrink-0">
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-900">编辑公钥备注</div>
                      <div className="text-[11px] text-slate-400 truncate">
                        Type {shortAlgoLabel(k.algorithm)} · authorized_keys
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={editBusy}
                      onClick={() => setDrawerMode('closed')}
                      title="收起抽屉"
                      className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700 shrink-0"
                    >
                      <PanelRightClose className="w-4 h-4" />
                    </button>
                  </div>

                  <form
                    id="kd-remote-remark-form"
                    onSubmit={handleSaveRemoteComment}
                    className="flex-1 overflow-y-auto p-5 space-y-4 text-xs"
                  >
                    {editable && (
                      <div className="space-y-1.5">
                        <label className="text-slate-500">备注 *</label>
                        <input
                          value={editComment}
                          onChange={(e) => {
                            setEditComment(e.target.value);
                            setEditError('');
                          }}
                          required
                          maxLength={128}
                          placeholder="例如：张三-运维电脑 / AI 临时排查"
                          className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white focus:border-[#1A85FF] outline-none"
                        />
                        {editError && (
                          <div className="rounded-lg bg-red-50 border border-red-200 px-2.5 py-1.5 text-red-700">
                            {editError}
                          </div>
                        )}
                        <p className="text-[11px] text-slate-400 leading-5">
                          仅修改末尾注释，不动密钥主体、不断开当前连接；保留 1 份 <span className="mono">.keydeck.bak</span>。
                        </p>
                      </div>
                    )}

                    <div className="space-y-1.5">
                      <label className="text-slate-500">归属配对</label>
                      {matchedLocal ? (
                        <div className="p-3 rounded-lg bg-blue-50/70 border border-blue-100 space-y-1">
                          <div className="font-medium text-[#0B5ED7]">✓ 已配对到本机私钥</div>
                          <div className="mono text-[11px] text-slate-600 break-all">
                            {joinLocalKeyPath(localKeysDir, matchedLocal.name)}
                          </div>
                        </div>
                      ) : matchedManaged ? (
                        <div className="p-3 rounded-lg bg-emerald-50/70 border border-emerald-100 space-y-1">
                          <div className="font-medium text-emerald-700">✓ 已配对托管密钥：{matchedManaged.name}</div>
                          <div className="text-[11px] text-slate-500">
                            {isExpired
                              ? '本机托管凭据已过期（建议下方撤销）'
                              : isTemp
                                ? `临时凭据 · ${matchedManaged.expires_at.slice(0, 16).replace('T', ' ')} 到期`
                                : '长期有效'}
                          </div>
                        </div>
                      ) : (
                        <div className="p-3 rounded-lg bg-slate-50 border border-slate-200/80 text-slate-500 leading-5">
                          外部公钥（未在本机 ~/.ssh 或 Keychain 中找到对应私钥）
                        </div>
                      )}
                    </div>

                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <label className="text-slate-500">SHA256 指纹</label>
                        <button
                          type="button"
                          onClick={() => onCopyText(k.fingerprint, '已复制 SHA256 指纹')}
                          className="text-[#1A85FF] hover:underline font-medium"
                        >
                          复制
                        </button>
                      </div>
                      <div className="mono px-3 py-2 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] text-slate-600 break-all select-text">
                        {k.fingerprint}
                      </div>
                    </div>

                    {k.raw_line && (
                      <div className="space-y-1.5">
                        <div className="flex items-center justify-between">
                          <label className="text-slate-500">公钥原文</label>
                          <button
                            type="button"
                            onClick={() => onCopyText(k.raw_line, '已复制公钥原文')}
                            className="text-[#1A85FF] hover:underline font-medium"
                          >
                            复制公钥
                          </button>
                        </div>
                        <textarea
                          readOnly
                          rows={3}
                          value={k.raw_line}
                          className="mono w-full p-2.5 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] text-slate-600 outline-none resize-none"
                        />
                      </div>
                    )}
                  </form>

                  <div className="p-4 border-t border-slate-100 space-y-2 bg-white shrink-0">
                    {editable && (
                      <button
                        type="submit"
                        form="kd-remote-remark-form"
                        disabled={editBusy || !editComment.trim() || !commentDirty}
                        className="w-full py-2.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                      >
                        {editBusy ? '写入中…' : '保存备注到服务器'}
                      </button>
                    )}
                    {k.raw_line && (
                      <button
                        type="button"
                        disabled={editBusy}
                        onClick={() => onRevokeRemoteKey(k)}
                        className="w-full py-2 rounded-lg border border-slate-200 hover:border-red-200 hover:bg-red-50 text-red-600 text-xs font-medium transition disabled:opacity-50"
                      >
                        从服务器撤销此公钥
                      </button>
                    )}
                  </div>
                </>
              );
            })()}

            {drawerMode === 'deploy' && (
              <>
                <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between gap-2 shrink-0">
                  <div>
                    <div className="text-sm font-semibold text-slate-900">推送公钥</div>
                    <div className="mono text-[11px] text-slate-400">~/.ssh/authorized_keys</div>
                  </div>
                  <button
                    type="button"
                    disabled={deployBusy}
                    onClick={() => setDrawerMode('closed')}
                    title="收起抽屉"
                    className="p-1.5 rounded-lg text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                  >
                    <PanelRightClose className="w-4 h-4" />
                  </button>
                </div>

                <div className="flex-1 overflow-y-auto p-5 space-y-4 text-xs">
                  <div className="grid grid-cols-3 gap-1 bg-slate-100 p-1 rounded-lg">
                    {([
                      ['managed', '托管密钥'],
                      ['local', '本机公钥'],
                      ['manual', '手动粘贴'],
                    ] as const).map(([src, lbl]) => (
                      <button
                        key={src}
                        type="button"
                        onClick={() => {
                          setDeploySource(src);
                          setDeployResult(null);
                        }}
                        className={`py-1.5 rounded-md font-medium transition ${
                          deploySource === src
                            ? 'bg-white text-slate-900 shadow-sm'
                            : 'text-slate-500 hover:text-slate-800'
                        }`}
                      >
                        {lbl}
                      </button>
                    ))}
                  </div>

                  {deploySource === 'managed' &&
                    (availableKeys.length > 0 ? (
                      <div className="space-y-1.5">
                        <label className="text-slate-500">选择托管 SSH 密钥</label>
                        <select
                          value={deployManagedKeyId}
                          onChange={(e) => {
                            setDeployManagedKeyId(e.target.value);
                            setDeployResult(null);
                          }}
                          className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white outline-none focus:border-[#1A85FF]"
                        >
                          <option value="">请选择要推送的托管密钥…</option>
                          {availableKeys.map((k) => {
                            const already = Boolean(k.fingerprint && authorizedFpSet.has(k.fingerprint));
                            return (
                              <option key={k.id} value={k.id}>
                                {k.name} ·{' '}
                                {k.is_temporary
                                  ? `临时${k.expires_at ? `（到期 ${k.expires_at.slice(0, 16).replace('T', ' ')}）` : ''}`
                                  : '永久'}
                                {already ? '（当前服务器已授权）' : ''}
                              </option>
                            );
                          })}
                        </select>
                      </div>
                    ) : (
                      <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 leading-5">
                        当前没有可用的托管 SSH 密钥，可先在 Keychain 新建，或切换「本机公钥 / 手动粘贴」。
                      </div>
                    ))}

                  {deploySource === 'local' &&
                    (localPubKeys.length > 0 ? (
                      <div className="space-y-1.5">
                        <label className="text-slate-500">选择本机 .pub 公钥</label>
                        <select
                          value={deployLocalKeyName}
                          onChange={(e) => {
                            setDeployLocalKeyName(e.target.value);
                            setDeployResult(null);
                          }}
                          className="w-full mono px-3 py-2 rounded-lg border border-slate-200 bg-white outline-none focus:border-[#1A85FF]"
                        >
                          <option value="">请选择本机公钥 (.pub)…</option>
                          {localPubKeys.map((lk) => {
                            const already = Boolean(lk.fingerprint && authorizedFpSet.has(lk.fingerprint));
                            return (
                              <option key={lk.name} value={lk.name}>
                                {lk.name}.pub{already ? '（当前服务器已授权）' : ''}
                              </option>
                            );
                          })}
                        </select>
                      </div>
                    ) : (
                      <div className="p-3 rounded-lg bg-amber-50 border border-amber-200 text-amber-800 leading-5">
                        本机 ~/.ssh 目录中未找到 .pub 公钥文件，请先在 Keychain 生成或切换手动粘贴。
                      </div>
                    ))}

                  {deploySource === 'manual' && (
                    <div className="space-y-2">
                      <label className="text-slate-500">公钥内容 *</label>
                      <textarea
                        rows={4}
                        value={deployManualPub}
                        onChange={(e) => {
                          const value = e.target.value;
                          if (/PRIVATE KEY/i.test(value)) {
                            setDeployManualPub('');
                            setDeployResult({ ok: false, message: '已拦截私钥，请粘贴 .pub 文件中的公钥。' });
                            return;
                          }
                          setDeployResult(null);
                          setDeployManualPub(value);
                        }}
                        placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... 备注"
                        className="mono w-full p-2.5 rounded-lg border border-slate-200 bg-slate-50 focus:bg-white focus:border-[#1A85FF] outline-none"
                      />
                      {manualNeedsComment && (
                        <div className="p-2.5 rounded-lg bg-amber-50/80 border border-amber-200/80 space-y-1.5">
                          <div className="text-amber-900 font-medium">
                            检测到缺少末尾注释，请补充备注 <span className="text-red-500">*</span>
                          </div>
                          <input
                            value={deployManualComment}
                            onChange={(e) => {
                              setDeployResult(null);
                              setDeployManualComment(e.target.value);
                            }}
                            placeholder="例如：张三-运维电脑 / AI 临时排查"
                            className="w-full px-2.5 py-1.5 rounded-lg border border-amber-300 bg-white text-slate-800 outline-none focus:border-[#1A85FF]"
                          />
                        </div>
                      )}
                      <p className="text-[11px] text-slate-400 leading-5">
                        只接受带注释的 <span className="mono">ssh-ed25519 / ssh-rsa / ecdsa-*</span> 公钥，误贴私钥会自动拦截。
                      </p>
                    </div>
                  )}

                  {selectedDeployAlreadyAuthorized && (
                    <div className="rounded-lg bg-blue-50 border border-blue-200 px-3 py-2 text-[11px] text-[#0B5ED7] leading-5">
                      该密钥已在当前服务器的 <span className="mono">authorized_keys</span> 中（已授权），重复推送会自动跳过不写入重复行。
                    </div>
                  )}

                  {showPub && (
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between">
                        <span className="text-slate-500">推送预览</span>
                        <button
                          type="button"
                          onClick={() => onCopyText(previewPub, '已复制公钥')}
                          className="inline-flex items-center gap-1 text-[#1A85FF] hover:underline font-medium"
                        >
                          <Copy className="w-3 h-3" /> 仅复制
                        </button>
                      </div>
                      <div className="mono p-2.5 rounded-lg bg-slate-50 border border-slate-200/80 text-[11px] text-slate-600 break-all max-h-24 overflow-y-auto">
                        {previewPub}
                      </div>
                    </div>
                  )}

                  <div className="rounded-lg bg-slate-50 border border-slate-200/80 p-3 text-[11px] text-slate-500 leading-5">
                    按公钥主体自动去重，同一把密钥改过备注也不会重复写入。
                  </div>

                  {deployResult && (
                    <div
                      className={`rounded-lg p-3 border space-y-2 ${
                        deployResult.ok
                          ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                          : 'bg-amber-50 border-amber-200 text-amber-900'
                      }`}
                    >
                      <div>{deployResult.message}</div>
                      {deployResult.fallbackCommand && (
                        <div className="space-y-1.5">
                          <pre className="mono text-[11px] bg-white/80 border border-amber-200 rounded p-2 overflow-x-auto m-0">
                            {deployResult.fallbackCommand}
                          </pre>
                          <button
                            type="button"
                            onClick={() => onCopyText(deployResult.fallbackCommand!, '已复制手动执行命令')}
                            className="px-2.5 py-1 rounded bg-amber-600 text-white font-medium"
                          >
                            复制手动命令
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div className="p-4 border-t border-slate-100 shrink-0">
                  <button
                    type="button"
                    disabled={deployBusy || !canDeploy}
                    onClick={() =>
                      onAskConfirm({
                        title: `授权登录 ${activeHost.name}`,
                        message: `${endpoint(activeHost)}${activeHost.proxy_jump ? `\n跳板机 ${activeHost.proxy_jump}` : ''}\n${deployFingerprint || previewPub.trim()}\n\n将公钥写入该账号的 authorized_keys。持有对应私钥的人将获得登录授权。`,
                        confirmText: '确认授权',
                        danger: true,
                        onConfirm: handleDeployPubKey,
                      })
                    }
                    className="w-full py-2.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                  >
                    {deployBusy ? '正在通过 SSH 推送…' : '推送到服务器'}
                  </button>
                </div>
              </>
            )}
          </aside>
        )}
      </div>
    </div>
  );
};
