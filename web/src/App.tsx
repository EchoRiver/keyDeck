import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Server,
  KeyRound,
  Braces,
  FolderOpen,
  Archive,
  Clock,
  Lock,
  Unlock,
  Plus,
  Terminal,
  X,
  Copy,
  Pin,
  LayoutGrid,
  List,
  RefreshCw,
  ShieldCheck,
  Search,
  Pencil,
  Trash2,
  Upload,
  FileText,
  ArrowUp,
  ArrowUpDown,
  Play,
  Settings2,
  Download,
  Eye,
  Menu,
  Minus,
  ChevronDown,
  Square,
  Save,
  CircleCheck,
  TriangleAlert,
  CircleAlert,
  Info,
} from 'lucide-react';
import { Network, PanelsTopLeft } from 'lucide-react';
import UpdateNotice from './UpdateNotice';
import { auditNote } from './KeyAudit';
import { PubkeysView, type DeployTrigger } from './PubkeysView';
import { PortForwards } from './PortForwards';
import { SftpManager } from './SftpManager';
import { RunCommand } from './RunCommand';
import { AccessGate, desktop } from './AccessGate';
import { HostIdentity } from './HostIdentity';
import { Hosts, SessionPicker, endpoint, matchesHost, parseTarget, environment, type Target } from './Hosts';
import { Workspaces } from './Workspaces';
import { KeychainView } from './KeychainView';
import { Settings as SettingsView } from './Settings';
import { SessionCredentialGate } from './sessionCredential';
import { savedLayouts, type SessionLayout, type WorkspacePreset } from './terminalModel';
import { readLocal, saveLocal, readableError } from './serviceChannel';
import { SplitTerminal } from './SplitTerminal';
import { ServerPicker } from './ServerPicker';
import {
  apiFetch,
  type AuditItem,
  type HistoryItem,
  type KeyItem,
  type LocalKeyItem,
  type ServerItem,
  type SnippetItem,
  type SshPolicy,
  type UserInfo,
} from './api';

type NavKey = 'forward' | 'workspaces' | 'hosts' | 'keychain' | 'snippets' | 'backup' | 'logs' | 'settings';
type ToastTone = 'info' | 'success' | 'warn' | 'error';
type ToastState = { id: number; msg: string; tone: ToastTone };

function toastToneFor(msg: string): ToastTone {
  if (/失败|错误|无法|不可用|异常|拒绝|超时|无效|未找到|不一致|冲突/.test(msg)) return 'error';
  if (/警告|注意|即将|已取消|请先|请检查|请确认|需要|仍/.test(msg)) return 'warn';
  if (/已复制|已保存|已添加|已删除|已完成|成功|已恢复|已导入|已打开|已更新|已清理/.test(msg)) return 'success';
  return 'info';
}
type AuthType = 'key' | 'password' | 'key_and_password';
type KeySource = 'local' | 'managed' | 'custom' | 'none';

function normalizeAuthType(raw?: string | null): AuthType {
  if (raw === 'password' || raw === 'password_only') return 'password';
  if (raw === 'key_and_password' || raw === 'both') return 'key_and_password';
  return 'key';
}

function authTypeLabel(raw?: string | null): string {
  const norm = normalizeAuthType(raw);
  if (norm === 'password') return '仅密码登录';
  if (norm === 'key_and_password') return '密钥优先，密码备用';
  return '仅密钥登录';
}

function joinLocalKeyPath(dir: string, name: string): string {
  const trimmed = dir.replace(/[\\/]+$/, '');
  if (!trimmed) return name;
  const sep = trimmed.includes('\\') ? '\\' : '/';
  return `${trimmed}${sep}${name}`;
}

interface OpenTab {
  id: string;
  kind: 'host' | 'terminal' | 'local-terminal' | 'sftp' | 'snippet';
  title: string;
  refId?: string;
  members?: string[];
  restored?:SessionLayout;
  snapshot?:SessionLayout;
  temporary?: ServerItem;
  focus?: string | null;
  status?: string;
}

const HOST_COLORS = ['#0B3D91', '#E85D04', '#D90429', '#1D3557', '#2D6A4F', '#4A4E69'];
function hostColor(name: string) {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return HOST_COLORS[h % HOST_COLORS.length];
}

const AUDIT_ACTION_LABELS: Record<string, string> = {
  'auth.login': '登录系统',
  'auth.logout': '退出登录',
  'sftp.discard': '清理 SFTP 临时文件',
  'sftp.list': '读取 SFTP 目录',
  'sftp.upload': 'SFTP 上传',
  'sftp.download': 'SFTP 下载',
  'forward.local': '本地转发',
  'forward.remote': '远程转发',
  'forward.dynamic': '动态代理',
  'server.terminal_ws': '连接终端',
  'server.open_terminal': '打开外部终端',
  'server.create': '新增主机',
  'server.update': '更新主机',
  'server.delete': '删除主机',
  'server.pin': '置顶主机',
  'server.test': '测试连通性',
  'server.import_ssh_config': '导入 SSH Config',
  'server.deploy_key': '推送公钥',
  'server.revoke_key': '撤销公钥',
  'server.update_key_comment': '修改公钥备注',
  'server.key_audit': '读取公钥登录日志',
  'server.key_generate': '生成远端密钥',
  'server.account_key_generate': '为账号生成密钥',
  'server.remote_upload': '上传远端文件',
  'server.ssh_policy_update': '修改 SSHD 策略',
  'server.ssh_policy_confirm': '确认 SSHD 策略',
  'server.ssh_policy_rollback': '回滚 SSHD 策略',
  'group.rename': '重命名分组',
  'server.session_auth': '设置本次会话临时密码',
  'server.known_host_remove': '移除本机主机指纹',
  'key.create': '创建托管密钥',
  'key.import': '粘贴导入托管密钥',
  'key.update': '编辑托管密钥',
  'key.delete': '删除托管密钥',
  'key.reveal': '查看托管密钥',
  'key.extend': '延长临时密钥',
  'key.revoke': '吊销托管密钥',
  'key.cleanup_temp': '清理临时私钥文件',
  'key.download': '下载托管密钥',
  'local_key.generate': '生成本机密钥',
  'local_key.import': '导入本机密钥',
  'local_key.update_comment': '修改本机公钥备注',
  'local_key.delete': '删除本机密钥',
  'snippet.create': '新建片段',
  'snippet.run': '执行片段',
  'file.unlock': '解锁文件编辑',
  'file.lock': '锁定文件编辑',
  'file.save': '保存文件',
  'file.rollback': '回滚文件',
  'backup.export': '导出加密备份',
  'backup.import': '导入加密备份',
};

function auditActionLabel(action: string): string {
  return AUDIT_ACTION_LABELS[action] || action;
}

function formatAuditDetail(raw?: string | null): string {
  const s = (raw || '').trim();
  if (!s || s === '{}') return '';
  try {
    const obj = JSON.parse(s);
    if (!obj || typeof obj !== 'object') return String(obj);
    const parts: string[] = [];
    if (obj.error) parts.push(`原因：${obj.error}`);
    else if (obj.reason) parts.push(`原因：${obj.reason}`);
    if (obj.message && !obj.error) parts.push(String(obj.message));
    if (obj.new_comment) parts.push(`备注：${obj.new_comment}`);
    if (obj.source) parts.push(`来源：${obj.source}`);
    if (obj.snippet) parts.push(`命令：${obj.snippet}`);
    if (obj.path) parts.push(`路径：${obj.path}`);
    if (typeof obj.imported_servers === 'number') {
      parts.push(`导入主机 ${obj.imported_servers} 台 / 跳过 ${obj.skipped_servers ?? 0} 台`);
    }
    if (typeof obj.servers === 'number' && obj.imported_servers === undefined) {
      parts.push(`主机 ${obj.servers} 台 · 命令 ${obj.snippets ?? 0} 条`);
    }
    if (typeof obj.duration_ms === 'number') parts.push(`${obj.duration_ms} ms`);
    if (obj.fingerprint && parts.length < 2) parts.push(String(obj.fingerprint).slice(0, 24) + '…');
    return parts.join(' · ');
  } catch {
    return s.length > 90 ? s.slice(0, 90) + '…' : s;
  }
}

function formatAuditDateParts(iso: string): { date: string; time: string } {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) {
    return { date: iso.slice(0, 10), time: iso.slice(11, 19) };
  }
  const pad = (n: number) => String(n).padStart(2, '0');
  return {
    date: `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`,
    time: `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`,
  };
}

export default function App() {
  return <AccessGate>{(user, logout) => <Workspace user={user} logout={logout} />}</AccessGate>;
}

function Workspace({ user, logout }: { user: UserInfo; logout: () => void }) {
  const [hostError, setHostError] = useState('');
  const [loadingHosts, setLoadingHosts] = useState(true);
  const [savingHost, setSavingHost] = useState(false);
  const [envFilter, setEnvFilter] = useState('');
  const [pinnedOnly, setPinnedOnly] = useState(false);
  const recentStorageKey = 'kd_recent_hosts_v1_' + user.id;
  const [recent, setRecent] = useState<string[]>(() => {
    try {
      const stored = JSON.parse(localStorage.getItem('kd_recent_hosts_v1_' + user.id) || '[]');
      return Array.isArray(stored) ? stored.filter((id: unknown) => typeof id === 'string').slice(0, 8) : [];
    } catch { return []; }
  });
  useEffect(() => {
    try { localStorage.setItem(recentStorageKey, JSON.stringify(recent.slice(0, 8))); } catch { /* 保留内存态 */ }
  }, [recent, recentStorageKey]);
  const [collapsed, setCollapsed] = useState(false);
  const tabCounter = React.useRef(0);

  // Termius Shell navigation
  const [activeTopTab, setActiveTopTab] = useState<string>('vaults');
  const [openTabs, setOpenTabs] = useState<OpenTab[]>([]);
  const [forwardIds,setForwardIds]=useState<string[]>([]);
  const [forwardAutoTrigger,setForwardAutoTrigger]=useState<{serverId:string;seq:number}|null>(null);
  const [transferIds,setTransferIds]=useState<string[]>([]);
  const [recoveryCount,setRecoveryCount]=useState(0);
  const [recoveryOpen,setRecoveryOpen]=useState(false);
  const [legacyFiles,setLegacyFiles]=useState(false);
  const [nav, setNav] = useState<NavKey>('hosts');
  const [viewMode, setViewMode] = useState<'grid' | 'list'>(() => {
    try {
      return localStorage.getItem('kd_hosts_view_mode') === 'list' ? 'list' : 'grid';
    } catch { return 'grid'; }
  });
  const [searchText, setSearchText] = useState('');
  const [selectedGroup, setSelectedGroup] = useState<string | null>(() => {
    try {
      return localStorage.getItem('kd_hosts_group') || null;
    } catch { return null; }
  });
  const [selectedHostId, setSelectedHostId] = useState<string | null>(null);
  const [showNewHostModal, setShowNewHostModal] = useState(false);
  const [toast, setToast] = useState<ToastState | null>(null);
  const toastTimer = React.useRef<number>();
  const [renamingGroup, setRenamingGroup] = useState<{ oldName: string; newName: string } | null>(null);
  const [tabMenu, setTabMenu] = useState<{ tabId: string; x: number; y: number } | null>(null);
  const [snippetMenu, setSnippetMenu] = useState<{ snippet: SnippetItem; x: number; y: number } | null>(null);
  const [selectedSnippetCategory, setSelectedSnippetCategory] = useState<string>('all');
  const [snCategoryOpen, setSnCategoryOpen] = useState(false);
  const restoreWorkspace=(layouts:SessionLayout[])=>{
    const extra=layouts.map((restored):OpenTab=>({id:'layout-'+ ++tabCounter.current,kind:'local-terminal',title:'已恢复的窗格',restored,status:'dormant'}));
    if(!extra.length)return;
    setOpenTabs(prev=>[...prev,...extra]);
    setSelectedHostId(null);setActiveTopTab(extra[0].id);
    notify('已恢复 '+extra.length+' 个标签，请在窗格中确认连接。');
  };
  useEffect(()=>{
    const key=(e:KeyboardEvent)=>{
      if(!e.ctrlKey||!e.altKey||e.repeat||e.isComposing||document.querySelector('.fixed.inset-0, [role="dialog"]'))return;
      if(e.code==='KeyW'){
        e.preventDefault();e.stopPropagation();setNav('workspaces');setActiveTopTab('vaults');return;
      }
      if(!openTabs.length||!['ArrowLeft','ArrowRight'].includes(e.code))return;
      e.preventDefault();e.stopPropagation();
      const i=openTabs.findIndex(t=>t.id===activeTopTab);
      const tab=openTabs[(i<0?(e.code==='ArrowLeft'?openTabs.length-1:0):(i+openTabs.length+(e.code==='ArrowRight'?1:-1))%openTabs.length)];
      setActiveTopTab(tab.id);
      setSelectedHostId(tab.focus===undefined?tab.refId??null:tab.focus);
    };
    window.addEventListener('keydown',key,true);
    return ()=>window.removeEventListener('keydown',key,true);
  },[openTabs,activeTopTab]);
  const [showPalette, setShowPalette] = useState(false);
  const [paletteQuery, setPaletteQuery] = useState('');
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (document.querySelector('.fixed.inset-0') && !showPalette) return;
        e.preventDefault();
        setPaletteQuery('');
        setShowPalette(v => !v);
      } else if (e.key === 'Escape' && showPalette) setShowPalette(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [showPalette]);

  const [confirmState, setConfirmState] = useState<{
    title: string;
    message: string;
    confirmText?: string;
    danger?: boolean;
    onConfirm: () => void | Promise<void>;
  } | null>(null);
  const askConfirm = (opts: {
    title: string;
    message: string;
    confirmText?: string;
    danger?: boolean;
    onConfirm: () => void | Promise<void>;
  }) => setConfirmState(opts);

  // Per-server in-memory caches for instant 0ms tab/server switching
  const remoteKeysCacheRef = React.useRef<Record<string, any>>({});
  const remoteAccountsCacheRef = React.useRef<Record<string, { accounts: Array<{ username: string; uid: number; gid: number; home: string; shell: string; is_root: boolean }>; scanned: boolean }>>({});
  const remoteDirCacheRef = React.useRef<Record<string, { current_path: string; parent_path: string | null; entries: Array<{ name: string; path: string; is_dir: boolean; is_symlink?: boolean; size: number; mode: string; modified_at: string }> }>>({});
  const remotePreviewCacheRef = React.useRef<Record<string, { path: string; content: string; size_bytes: number; tail_lines: number }>>({});

  // Data
  const [servers, setServers] = useState<ServerItem[]>([]);
  const [keys, setKeys] = useState<KeyItem[]>([]);
  const [localKeysDir, setLocalKeysDir] = useState('');
  const [localKeys, setLocalKeys] = useState<LocalKeyItem[]>([]);
  const [localKeysRefreshing, setLocalKeysRefreshing] = useState(false);
  const [snippets, setSnippets] = useState<SnippetItem[]>([]);
  const snippetCategories = useMemo(() => {
    const counts = new Map<string, number>();
    for (const sn of snippets) {
      const cat = (sn.category || '常规运维').trim() || '常规运维';
      counts.set(cat, (counts.get(cat) || 0) + 1);
    }
    return Array.from(counts.entries()).sort((a, b) => {
      if (a[0] === '常规运维') return -1;
      if (b[0] === '常规运维') return 1;
      return a[0].localeCompare(b[0], 'zh-CN');
    });
  }, [snippets]);
  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [audits, setAudits] = useState<AuditItem[]>([]);
  const [logsSortDesc, setLogsSortDesc] = useState(true);
  const [logsSearch, setLogsSearch] = useState('');
  const [logsCategory, setLogsCategory] = useState<'all' | 'terminal' | 'server' | 'key' | 'file' | 'policy' | 'other'>('all');
  const [logsStatus, setLogsStatus] = useState<'all' | 'success' | 'error'>('all');

  const filteredAudits = useMemo(() => {
    const q = logsSearch.trim().toLowerCase();
    const list = audits.filter((a) => {
      if (logsStatus === 'success' && !['success','stopped'].includes(a.status)) return false;
      if (logsStatus === 'error' && ['success','requested','noop','stopped'].includes(a.status)) return false;
      if (logsCategory !== 'all') {
        const isTerminal = a.action.startsWith('forward.') || a.action === 'server.terminal_ws' || a.action === 'server.open_terminal';
        const isKey =
          a.action.startsWith('key.') ||
          a.action.startsWith('local_key.') ||
          a.action === 'server.deploy_key' ||
          a.action === 'server.revoke_key' ||
          a.action === 'server.update_key_comment' ||
          a.action === 'server.key_generate' ||
          a.action === 'server.account_key_generate';
        const isFile = a.action.startsWith('sftp.') || a.action.startsWith('file.') || a.action === 'server.remote_upload';
        const isPolicy = a.action.startsWith('server.ssh_policy');
        const isServer = !isTerminal && !isKey && !isFile && !isPolicy && (a.action.startsWith('server.') || a.action.startsWith('group.'));
        const cat = isTerminal ? 'terminal' : isKey ? 'key' : isFile ? 'file' : isPolicy ? 'policy' : isServer ? 'server' : 'other';
        if (cat !== logsCategory) return false;
      }
      if (q) {
        const matched = servers.find((s) => s.name === a.target || s.id === a.target);
        const hay = [
          a.action,
          auditActionLabel(a.action),
          a.target,
          a.ip,
          matched?.name || '',
          matched?.username || '',
          matched?.group_name || '',
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
    return logsSortDesc ? list : [...list].reverse();
  }, [audits, logsCategory, logsSearch, logsSortDesc, logsStatus, servers]);

  // New / Edit host modal form
  const [editingHostId, setEditingHostId] = useState<string | null>(null);
  const [editingHostHasPw, setEditingHostHasPw] = useState(false);
  const [nhName, setNhName] = useState('');
  const [nhHost, setNhHost] = useState('');
  const [nhUser, setNhUser] = useState('root');
  const [nhPort, setNhPort] = useState('22');
  const [nhAuth, setNhAuth] = useState<AuthType>('key');
  const [nhKeySource, setNhKeySource] = useState<KeySource>('none');
  const [nhKeyId, setNhKeyId] = useState('');
  const [nhIdentityPath, setNhIdentityPath] = useState('');
  const [nhPw, setNhPw] = useState('');
  const [nhClearPw, setNhClearPw] = useState(false);
  const [nhGroup, setNhGroup] = useState('默认分组');
  const [nhEnv, setNhEnv] = useState('dev');
  const [nhProxyJump, setNhProxyJump] = useState('');
  const [nhDefaultDir, setNhDefaultDir] = useState('');
  const [nhNote, setNhNote] = useState('');
  const [nhGroupOpen, setNhGroupOpen] = useState(false);
  const [nhShowAdvanced, setNhShowAdvanced] = useState(false);
  const [nhError, setNhError] = useState('');

  // Keychain forms
  function revealKey(id:string, name:string) {
    askConfirm({title:'查看敏感凭据',message:'将显示「'+name+'」的明文内容。请确认周围环境安全，避免截屏和共享屏幕。',danger:true,confirmText:'显示 30 秒',onConfirm:async()=>{
      try {
        const result=await apiFetch<{name:string;secret:string}>('/api/v1/keys/'+id+'/reveal',{method:'POST'});
        if(document.visibilityState==='visible') setRevealedSecret(result);
      }catch(e:any){notify(e.message);}
    }});
  }
  const [exportedFilename, setExportedFilename] = useState('keydeck-backup.kdbak');
  const [revealedSecret, setRevealedSecret] = useState<{ name: string; secret: string } | null>(null);
  const [copyAiModal, setCopyAiModal] = useState<{
    key: KeyItem;
    serverId: string;
    busy: boolean;
    confirmLongTerm: boolean;
  } | null>(null);

  async function handleConfirmCopyForAi() {
    if (!copyAiModal || copyAiModal.busy) return;
    const { key, serverId } = copyAiModal;
    setCopyAiModal((prev) => (prev ? { ...prev, busy: true } : null));
    try {
      const result = await apiFetch<{ name: string; secret: string }>(`/api/v1/keys/${key.id}/reveal`, {
        method: 'POST',
      });
      const srv = servers.find((s) => s.id === serverId);
      const safeFile = 'keydeck_temp_' + (key.name.replace(/[^a-zA-Z0-9._-]/g, '_') || 'ai') + '.key';
      const unixKeyPath = `/tmp/${safeFile}`;
      const winKeyPath = `$env:TEMP\\${safeFile}`;
      const expiry = key.expires_at ? new Date(key.expires_at).toLocaleString() : '长期有效';
      const hostLine = srv ? srv.host : '<服务器IP或域名>';
      const portLine = srv ? String(srv.port) : '22';
      const userLine = srv ? srv.username : 'root';
      const portFlag = portLine === '22' ? '' : ` -p ${portLine}`;
      const priv = result.secret.trimEnd();
      const text = [
        `## SSH 连接信息（KeyDeck 临时密钥）`,
        srv ? `- 主机名称：${srv.name}` : null,
        `- 主机地址：${hostLine}`,
        `- 端口：${portLine}`,
        `- 用户名：${userLine}`,
        `- 密钥名称：${key.name}`,
        `- 本机有效期：${expiry}`,
        ``,
        `### 方式 A：Windows（PowerShell）`,
        '```powershell',
        `$key = "${winKeyPath}"`,
        `@'`,
        priv,
        `'@ | Set-Content -Path $key -Encoding ascii`,
        `icacls $key /inheritance:r /grant:r "$($env:USERNAME):(F)" | Out-Null`,
        `ssh -i $key${portFlag} ${userLine}@${hostLine}`,
        `# 用完删除临时私钥：Remove-Item $key -Force`,
        '```',
        ``,
        `### 方式 B：Linux / macOS（Bash）`,
        '```bash',
        `cat <<'EOF' > ${unixKeyPath}`,
        priv,
        `EOF`,
        `chmod 600 ${unixKeyPath}`,
        `ssh -i ${unixKeyPath}${portFlag} ${userLine}@${hostLine}`,
        `# 用完删除临时私钥：rm -f ${unixKeyPath}`,
        '```',
        ``,
        `> 用完请删除临时私钥文件，并在 KeyDeck「公钥管理」中撤销服务器上的对应公钥。`,
      ]
        .filter((line) => line !== null)
        .join('\n');
      await copyText(text, '已复制 SSH 连接信息（可直接粘贴给 AI，注意使用后在服务器撤销公钥）');
      setCopyAiModal(null);
    } catch (e: any) {
      notify(e.message || '获取私钥失败');
      setCopyAiModal((prev) => (prev ? { ...prev, busy: false } : null));
    }
  }
  useEffect(()=>{
    if(!revealedSecret) return;
    const hide=()=>setRevealedSecret(null);
    const key=(e:KeyboardEvent)=>{if(e.key==='Escape')hide();};
    const timer=window.setTimeout(hide,30000);
    window.addEventListener('blur',hide);
    window.addEventListener('keydown',key);
    return ()=>{window.clearTimeout(timer);window.removeEventListener('blur',hide);window.removeEventListener('keydown',key);};
  },[revealedSecret]);

  // Host detail tab state
  const [hostSubTab, setHostSubTab] = useState<'overview' | 'files' | 'snippets' | 'keys' | 'policy'>('overview');
  const [remotePath, setRemotePath] = useState('');
  const [remotePathInput, setRemotePathInput] = useState('');
  const [remotePathDropdownOpen, setRemotePathDropdownOpen] = useState(false);
  const [remoteParentPath, setRemoteParentPath] = useState<string | null>(null);
  const [remoteFiles, setRemoteFiles] = useState<Array<{ name: string; path: string; is_dir: boolean; is_symlink?: boolean; size: number; mode: string; modified_at: string }>>([]);
  const [remoteFilesLoading, setRemoteFilesLoading] = useState(false);
  const [remoteFilesError, setRemoteFilesError] = useState('');
  const [remoteReadOnly, setRemoteReadOnly] = useState(true);
  const [remoteUploading, setRemoteUploading] = useState(false);
  const [remoteDragOver, setRemoteDragOver] = useState(false);
  const [remotePreview, setRemotePreview] = useState<{ path: string; content: string; size_bytes: number; tail_lines: number } | null>(null);
  const [remotePreviewLines, setRemotePreviewLines] = useState(200);
  const [remotePreviewLoading, setRemotePreviewLoading] = useState(false);
  const [remoteDownloadingPath, setRemoteDownloadingPath] = useState<string | null>(null);
  const [bulkRevoking, setBulkRevoking] = useState(false);
  const [remoteUploads, setRemoteUploads] = useState<Array<{ id: string; filename: string; remote_path: string; size_bytes: number; sha256: string; status: string; error: string; created_at: string }>>([]);
  const uploadInputRef = React.useRef<HTMLInputElement | null>(null);

  // Termius-style Snippets state
  const [snippetQuery, setSnippetQuery] = useState('');
  const [snippetViewMode, setSnippetViewMode] = useState<'grid' | 'list'>('grid');
  const [showShellHistory, setShowShellHistory] = useState(false);
  const [showSnippetModal, setShowSnippetModal] = useState(false);
  const [editingSnippetId, setEditingSnippetId] = useState<string | null>(null);
  const [snName, setSnName] = useState('');
  const [snCommand, setSnCommand] = useState('');
  const [snCategory, setSnCategory] = useState('常规运维');
  const [snRisk, setSnRisk] = useState<'safe' | 'danger'>('safe');
  const [snDesc, setSnDesc] = useState('');
  const [runSnippetTarget, setRunSnippetTarget] = useState<SnippetItem | null>(null);
  const [remoteKeysData, setRemoteKeysData] = useState<any>(null);
  const [remoteKeysLoading, setRemoteKeysLoading] = useState(false);
  const [deployTrigger, setDeployTrigger] = useState<DeployTrigger | null>(null);
  const [remoteAccounts, setRemoteAccounts] = useState<Array<{ username: string; uid: number; gid: number; home: string; shell: string; is_root: boolean }>>([]);
  const [remoteAccountsLoading, setRemoteAccountsLoading] = useState(false);
  const [remoteAccountsScanned, setRemoteAccountsScanned] = useState(false);
  const [accountKeyTarget, setAccountKeyTarget] = useState<string | null>(null);
  const [accountKeyHours, setAccountKeyHours] = useState('24');
  const [accountKeyNote, setAccountKeyNote] = useState('');
  const [accountKeyDeployNow, setAccountKeyDeployNow] = useState(false);
  const [accountKeyBusy, setAccountKeyBusy] = useState(false);
  const [accountKeyResult, setAccountKeyResult] = useState<{
    keyId?: string;
    keyName?: string;
    account?: string;
    expiresAt?: string | null;
    deployed: boolean;
    message: string;
    fallbackCommand?: string;
    fingerprint?: string;
  } | null>(null);
  const [sshPolicy, setSshPolicy] = useState<SshPolicy>({
    auth_mode: 'key_only',
    permit_root_login: 'prohibit-password',
    port: 22,
    kbd_interactive: false,
  });
  const [liveSshdRaw, setLiveSshdRaw] = useState<string>('');
  const [liveSshdFilter, setLiveSshdFilter] = useState<string>('');
  const [liveSshdLoading, setLiveSshdLoading] = useState(false);
  const [verifyUntil, setVerifyUntil] = useState<string | null>(null);
  const [verifySecLeft, setVerifySecLeft] = useState(0);
  const [policyPreview, setPolicyPreview] = useState<string[]>([]);
  useEffect(()=>setPolicyPreview([]),[sshPolicy]);

  // Backup
  const [restoreReport,setRestoreReport] = useState('');
  const [restoreNeedsReload,setRestoreNeedsReload] = useState(false);
  const [backupPass, setBackupPass] = useState('');
  const [backupPassConfirm, setBackupPassConfirm] = useState('');
  const [lastBackupInfo, setLastBackupInfo] = useState<{ filename: string; at: string } | null>(() => {
    try {
      const raw = localStorage.getItem('kd_last_backup_v1');
      return raw ? JSON.parse(raw) : null;
    } catch { return null; }
  });
  const [exportedBundle, setExportedBundle] = useState('');
  const [importBundle, setImportBundle] = useState('');
  const [importPass, setImportPass] = useState('');
  const [importPreviewBusy, setImportPreviewBusy] = useState(false);
  const [saveLayoutModal, setSaveLayoutModal] = useState<{ name: string } | null>(null);

  const notify = useCallback((msg: string) => {
    const tone = toastToneFor(msg);
    const id = Date.now() + Math.random();
    setToast({ id, msg, tone });
    window.clearTimeout(toastTimer.current);
    const duration = tone === 'error' ? 6500 : tone === 'warn' ? 4200 : 2800;
    toastTimer.current = window.setTimeout(() => {
      setToast((cur) => (cur?.id === id ? null : cur));
    }, duration);
  }, []);
  useEffect(() => () => window.clearTimeout(toastTimer.current), []);

  useEffect(() => {
    if (!verifyUntil) { setVerifySecLeft(0); return; }
    const update = () => setVerifySecLeft(Math.max(0, Math.floor((new Date(verifyUntil).getTime() - Date.now()) / 1000)));
    update();
    const t = window.setInterval(update, 1000);
    return () => window.clearInterval(t);
  }, [verifyUntil]);

  const loadId = React.useRef(0);
  const loadAll = useCallback(async () => {
    const id = ++loadId.current;
    const failed: string[] = [];
    async function load<T>(name: string, path: string, apply: (data: T) => void) {
      try {
        const data = await apiFetch<T>('/api/v1/' + path);
        if (id === loadId.current) apply(data);
      } catch (e: any) {
        if (name === '主机' && id === loadId.current) setHostError(e.message || '主机加载失败');
        failed.push(name);
      }
    }
    await Promise.all([
      load<ServerItem[]>('主机', 'servers', data => {
        setServers(data);
        setHostError('');
        setSelectedGroup(g => g && data.some(s => s.group_name === g) ? g : null);
      }).finally(() => { if (id === loadId.current) setLoadingHosts(false); }),
      load<KeyItem[]>('密钥','keys',setKeys),
      load<{directory: string; keys: LocalKeyItem[]}>('本机密钥','local-keys', data => {
        setLocalKeysDir(data.directory); setLocalKeys(data.keys);
      }),
      load<SnippetItem[]>('常用命令','snippets',setSnippets),
      load<HistoryItem[]>('命令记录','command-history',setHistory),
      load<AuditItem[]>('操作审计','audit-logs?limit=80',setAudits),
    ]);
    if (failed.length && id === loadId.current) notify(failed.join('、') + '加载失败，可刷新重试');
  }, [notify]);
  useEffect(() => { void loadAll(); }, [loadAll]);

  const activeTabObj = useMemo(() => openTabs.find((t) => t.id === activeTopTab) || null, [openTabs, activeTopTab]);
  const tabLabels = useMemo(() => {
    const names = new Map(servers.map(s => [s.id, s.name]));
    const labels = openTabs.map(t => t.focus === null
      ? (t.status === 'picker' ? '选择会话' : '本地终端')
      : names.get(t.focus ?? t.refId ?? '') ?? t.title);
    const counts = new Map<string, number>();
    labels.forEach((name, i) => {
      if (openTabs[i].kind !== 'host') counts.set(name, (counts.get(name) ?? 0) + 1);
    });
    return labels.map((name, i) => ({
      name,
      number: openTabs[i].kind !== 'host' && (counts.get(name) ?? 0) > 1
        ? openTabs[i].id.split('-').pop() : undefined,
    }));
  }, [openTabs, servers]);
  const currentId = activeTabObj
    ? (activeTabObj.focus === undefined ? activeTabObj.refId : activeTabObj.focus)
    : selectedHostId;
  const activeHost = servers.find(s => s.id === currentId) ?? null;
  const targetGeneration = React.useRef(0);
  const dirRequest = React.useRef(0);
  const previewRequestRef = React.useRef(0);
  const generation = targetGeneration.current;
  const stillCurrent = () => generation === targetGeneration.current;
  const openPreviewForServer = async (serverId: string, filePath: string, lines = remotePreviewLines, force = false) => {
    const reqId = ++previewRequestRef.current;
    const cacheKey = `${serverId}::${filePath}::${lines}`;
    const cached = !force ? remotePreviewCacheRef.current[cacheKey] : undefined;
    if (cached) {
      setRemotePreview(cached);
      setRemotePreviewLoading(false);
      return;
    }
    setRemotePreviewLoading(true);
    setRemotePreview((cur) => cur && cur.path === filePath ? cur : { path: filePath, content: '读取中...', size_bytes: 0, tail_lines: lines });
    try {
      const res = await apiFetch<{ path: string; content: string; size_bytes: number; tail_lines: number }>(
        `/api/v1/servers/${serverId}/remote-file-preview?path=${encodeURIComponent(filePath)}&lines=${lines}`
      );
      const keys = Object.keys(remotePreviewCacheRef.current);
      if (keys.length >= 30) delete remotePreviewCacheRef.current[keys[0]];
      remotePreviewCacheRef.current[cacheKey] = res;
      if (previewRequestRef.current === reqId) setRemotePreview(res);
    } catch (err: any) {
      if (previewRequestRef.current === reqId) {
        setRemotePreview(null);
        notify(err.message || '预览文件失败');
      }
    } finally {
      if (previewRequestRef.current === reqId) setRemotePreviewLoading(false);
    }
  };

  const showRemote = (page: 'sftp' | 'pubkeys') => {
    if (activeTabObj?.temporary && currentId===activeTabObj.temporary.id) {
      const temp=activeTabObj.temporary;
      askConfirm({title:'先保存临时主机',message:'远程文件和公钥管理需要已保存的主机身份，是否预填主机配置？',confirmText:'填写配置',
        onConfirm:()=>openNewHostModal(temp)});
      return;
    }
    setSelectedHostId(activeHost?.id ?? null);
    setActiveTopTab(page);
    setHostSubTab(page === 'sftp' ? 'files' : 'keys');
  };
  const reportFocus = useCallback((tabId: string, focus: string | null, status: string) => {
    setOpenTabs(prev => {
      const tab = prev.find(t => t.id === tabId);
      if (!tab || (tab.focus === focus && tab.status === status)) return prev;
      return prev.map(t => t.id === tabId ? {...t, focus, status} : t);
    });
  }, []);
  const hostIdentity = activeHost && JSON.stringify([activeHost.id, activeHost.username, activeHost.host, activeHost.port, activeHost.proxy_jump]);
  React.useLayoutEffect(() => {
    const current = ++targetGeneration.current;
    ++dirRequest.current;
    setRemoteFilesLoading(false);
    setRemoteFilesError('');
    setRemotePreview(null);
    setRemotePreviewLoading(false);
    setRemoteKeysLoading(false);
    setRemoteAccountsLoading(false);
    setLiveSshdLoading(false);
    setRemoteReadOnly(true);
    setVerifyUntil(null);
    setPolicyPreview([]);
    setSshPolicy({port: activeHost?.port || 22,auth_mode:'both',permit_root_login:'prohibit-password',kbd_interactive:false});
    setRemoteDragOver(false);
    setRemoteUploads([]);
    setAccountKeyTarget(null);
    setAccountKeyResult(null);
    setRemoteKeysData(null);
    setRemoteKeysLoading(false);
    setRemoteAccountsLoading(false);
    setLiveSshdRaw('');
    setRemoteFiles([]);
    setRemoteParentPath(null);
    setRemotePath('');
    setRemotePathInput(activeHost?.default_dir || '');
    if (!activeHost) return;
    apiFetch<{ policy: SshPolicy; verify_until: string | null }>(`/api/v1/servers/${activeHost.id}/ssh-config`)
      .then(res => { if (current === targetGeneration.current) {
        setSshPolicy(res.policy); setVerifyUntil(res.verify_until);
      }}).catch(() => {});
    const cachedKeys = remoteKeysCacheRef.current[activeHost.id];
    if (cachedKeys) {
      setRemoteKeysData(cachedKeys);
    } else {
      apiFetch(`/api/v1/servers/${activeHost.id}/keys`)
        .then((d) => {
          if (current !== targetGeneration.current || remoteKeysCacheRef.current[activeHost.id]?.live) return;
          remoteKeysCacheRef.current[activeHost.id] = d;
          setRemoteKeysData(d);
        })
        .catch(() => {});
    }
    setLiveSshdRaw('');
    const cachedAcc = remoteAccountsCacheRef.current[activeHost.id];
    if (cachedAcc) {
      setRemoteAccounts(cachedAcc.accounts);
      setRemoteAccountsScanned(cachedAcc.scanned);
    } else {
      setRemoteAccounts([]);
      setRemoteAccountsScanned(false);
    }
    setAccountKeyResult(null);
    apiFetch<any[]>(`/api/v1/servers/${activeHost.id}/remote-uploads`)
      .then(data => { if (current === targetGeneration.current) setRemoteUploads(data); })
      .catch(() => {});
  }, [hostIdentity]);

  useEffect(() => {
    if (activeTopTab !== 'sftp') setRemoteReadOnly(true);
    if (activeTabObj?.kind === 'host') setHostSubTab('overview');
    document.querySelector('[data-active-tab="true"]')?.scrollIntoView({block:'nearest',inline:'nearest'});
  }, [activeTopTab]);

  useEffect(() => {
    try { localStorage.setItem('kd_hosts_view_mode', viewMode); } catch { /* ignore */ }
  }, [viewMode]);

  useEffect(() => {
    try {
      if (selectedGroup) localStorage.setItem('kd_hosts_group', selectedGroup);
      else localStorage.removeItem('kd_hosts_group');
    } catch { /* ignore */ }
  }, [selectedGroup]);

  const groups = useMemo(() => {
    const map = new Map<string, number>();
    servers.forEach((s) => map.set(s.group_name, (map.get(s.group_name) || 0) + 1));
    return Array.from(map.entries());
  }, [servers]);

  const availableKeys = keys.filter(k => k.key_type === 'ssh_ed25519' && k.status === 'active' && k.public_content?.trim() &&
    (!k.expires_at || Date.parse(k.expires_at) > Date.now()));
  const filteredServers = servers.filter(s => (!selectedGroup || s.group_name === selectedGroup) &&
    (!envFilter || s.env === envFilter) && (!pinnedOnly || s.is_pinned) && matchesHost(s, searchText))
    .sort((a,b) => Number(b.is_pinned) - Number(a.is_pinned));
  const clearFilters = () => {setSelectedGroup(null);setSearchText('');setPinnedOnly(false);setEnvFilter('');};
  function openLocalTerminalTab() {
    const tabId = 'local-' + ++tabCounter.current;
    setOpenTabs(prev => [...prev, { id: tabId, kind: 'local-terminal', title: '本地终端' }]);
    setActiveTopTab(tabId);
  }
  function openTerminalTab(s: Pick<ServerItem,'id'|'name'>) {
    const tabId = 'term-' + ++tabCounter.current;
    setOpenTabs(prev => [...prev, {id:tabId, kind:'terminal', title:s.name, refId:s.id, status:'connecting'}]);
    setActiveTopTab(tabId);
    setRecent(prev => [s.id, ...prev.filter(id => id !== s.id)].slice(0,8));
    setSelectedHostId(s.id);
    setForwardAutoTrigger({ serverId: s.id, seq: Date.now() });
  }

  function quickConnect(target: Target) {
    const label = target.username+'@'+target.host+':'+target.port;
    askConfirm({title:'临时 SSH 连接',message:label+'\n使用系统 SSH 默认身份或手动认证，不读取主机档案和托管凭据。首次连接需在终端核对指纹。不会保存主机档案，操作审计会记录连接请求。',
      confirmText:'连接',onConfirm:()=>{
        const id = 'quick-' + ++tabCounter.current;
        const temporary:ServerItem = {...target,id,name:'临时 · '+target.host,temporary:true,has_password:false,env:'other',
          auth_type:'key_and_password',group_name:'临时会话',is_pinned:false,note:'',created_at:new Date().toISOString()};
        setOpenTabs(prev=>[...prev,{id,kind:'terminal',title:temporary.name,refId:id,temporary}]);
        setSelectedHostId(null);
        setActiveTopTab(id);
      }});
  }

  const openExternalTerminal = async (s: ServerItem) => {
    try {
      const r = await apiFetch<{ launched?: boolean; command?: string; message?: string }>(
        `/api/v1/servers/${s.id}/open-terminal`,
        { method: 'POST' }
      );
      if (!r.launched && r.command) {
        copyText(r.command, '已复制终端启动命令');
      } else {
        notify(r.message || '已打开外部终端');
      }
    } catch (err: any) {
      notify(err.message || '打开终端失败');
    }
  };

  const openHostTab = (s: ServerItem) => {
    const tabId = `host-${s.id}`;
    setOpenTabs((prev) => (prev.some((t) => t.id === tabId) ? prev : [...prev, { id: tabId, kind: 'host', title: s.name, refId: s.id }]));
    setActiveTopTab(tabId);
    setSelectedHostId(s.id);
    setHostSubTab('overview');
  };

  const closeTabsByScope = (targetId:string, scope:'current'|'left'|'right'|'others'|'all') => {
    setTabMenu(null);
    const index=openTabs.findIndex(t=>t.id===targetId);
    if(index<0) return;
    const removing=openTabs.filter((_,i)=>scope==='all'|| (scope==='current'?i===index:
      scope==='others'?i!==index:scope==='left'?i<index:i>index));
    const removed=new Set(removing.map(t=>t.id));
    const close=()=>{
      setOpenTabs(prev=>prev.filter(t=>!removed.has(t.id)));
      if(removed.has(activeTopTab)){
        const next=openTabs.filter(t=>!removed.has(t.id));
        const tab=next[Math.min(index,next.length-1)];
        setActiveTopTab(tab?.id ?? 'vaults');
        if(tab)setSelectedHostId(tab.focus===undefined?tab.refId??null:tab.focus);
      }
    };
    const terminals=removing.filter(t=>t.kind!=='host' &&
      (t.status!=='closed'||(t.members?.length??0)>1));
    if(terminals.length) askConfirm({title:'关闭终端标签',message:'将关闭 '+terminals.length+' 个终端标签中的所有窗格，正在运行的任务可能中断。',danger:true,confirmText:'断开并关闭',onConfirm:close});
    else close();
  };
  const closeTopTab=(id:string,e:React.MouseEvent)=>{e.stopPropagation();closeTabsByScope(id,'current');};

  useEffect(() => {
    if (!tabMenu && !snippetMenu) return;
    const dismiss = () => { setTabMenu(null); setSnippetMenu(null); };
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setTabMenu(null); setSnippetMenu(null); } };
    window.addEventListener('click', dismiss);
    window.addEventListener('contextmenu', dismiss);
    window.addEventListener('scroll', dismiss, true);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', dismiss);
      window.removeEventListener('contextmenu', dismiss);
      window.removeEventListener('scroll', dismiss, true);
      window.removeEventListener('keydown', onKey);
    };
  }, [tabMenu, snippetMenu]);

  const openEditSnippet = (sn: SnippetItem) => {
    setEditingSnippetId(sn.id);
    setSnName(sn.name);
    setSnCommand(sn.command);
    setSnCategory(sn.category || '常规运维');
    setSnRisk(sn.risk_level === 'danger' ? 'danger' : 'safe');
    setSnDesc(sn.description || '');
    setShowSnippetModal(true);
  };

  const confirmDeleteSnippet = (sn: SnippetItem) => {
    askConfirm({
      title: `删除命令「${sn.name}」`,
      message: '确定删除这条常用命令模板吗？',
      confirmText: '确认删除',
      danger: true,
      onConfirm: async () => {
        try {
          await apiFetch(`/api/v1/snippets/${sn.id}`, { method: 'DELETE' });
          setShowSnippetModal(false);
          notify('已删除命令');
          loadAll();
        } catch (err: any) {
          notify(err.message || '删除失败');
        }
      },
    });
  };

  const copyText = async (text: string, label: string) => {
    try { await navigator.clipboard.writeText(text); }
    catch { notify('复制失败，请检查剪贴板权限'); return; }
    notify(label);
  };

  const resetHostForm = () => {
    setEditingHostId(null);
    setEditingHostHasPw(false);
    setNhName('');
    setNhHost('');
    setNhUser('root');
    setNhPort('22');
    setNhAuth('key');
    setNhKeySource('none');
    setNhKeyId('');
    setNhIdentityPath('');
    setNhPw('');
    setNhClearPw(false);
    setNhGroup(selectedGroup || '默认分组');
    setNhEnv('dev');
    setNhProxyJump('');
    setNhDefaultDir('');
    setNhNote('');
    setNhShowAdvanced(false);
    setNhError('');
  };

  const openNewHostModal = (draft?: Target) => {
    resetHostForm();
    if (draft) {
      setNhHost(draft.host);
      setNhPort(String(draft.port));
      setNhUser(draft.username);
    }
    setShowNewHostModal(true);
  };

  const openEditHostModal = (s: ServerItem) => {
    const auth = normalizeAuthType(s.auth_type);
    setEditingHostId(s.id);
    setEditingHostHasPw(Boolean(s.has_password));
    setNhName(s.name);
    setNhHost(s.host);
    setNhUser(s.username || 'root');
    setNhPort(String(s.port || 22));
    setNhAuth(auth);
    if (s.key_id) {
      setNhKeySource('managed');
      setNhKeyId(s.key_id);
      setNhIdentityPath('');
    } else if (s.identity_file_path) {
      const matchedLocal = localKeys.find(
        (lk) => joinLocalKeyPath(localKeysDir, lk.name).toLowerCase() === s.identity_file_path?.toLowerCase()
      );
      setNhKeySource(matchedLocal ? 'local' : 'custom');
      setNhKeyId('');
      setNhIdentityPath(s.identity_file_path);
    } else {
      setNhKeySource('none');
      setNhKeyId('');
      setNhIdentityPath('');
    }
    setNhPw('');
    setNhClearPw(false);
    setNhGroup(s.group_name || '默认分组');
    setNhEnv(s.env || 'dev');
    setNhProxyJump(s.proxy_jump || '');
    setNhDefaultDir(s.default_dir || '');
    setNhNote(s.note || '');
    setNhShowAdvanced(Boolean(s.proxy_jump || s.default_dir || s.note || (s.env && s.env !== 'dev')));
    setNhError('');
    setShowNewHostModal(true);
  };

  const closeHostModal = () => {
    setShowNewHostModal(false);
    setNhPw('');
    resetHostForm();
  };

  const savedHost = servers.find(s=>s.id===editingHostId);
  const targetChanged = savedHost && (savedHost.host!==nhHost.trim() || savedHost.username!==nhUser.trim() ||
    savedHost.port!==Number(nhPort) || (savedHost.proxy_jump || '')!==nhProxyJump.trim());
  const hasSession = (id:string) => forwardIds.includes(id) || transferIds.includes(id) || openTabs.some(t => t.kind !== 'host' && (t.refId === id || t.members?.includes(id)));
  const handleSaveHost = async (e: React.FormEvent) => {
    e.preventDefault();
    setNhError('');
    if (savingHost) return;
    const connectAfter = (e.nativeEvent as SubmitEvent).submitter?.getAttribute('value') === 'connect';
    const name = nhName.trim() || nhHost.trim();
    const host = nhHost.trim();
    const username = nhUser.trim();
    const portNum = Number(nhPort);

    if (!host) { setNhError('请填写服务器 IP 或域名'); return; }
    if (!username) { setNhError('请填写登录用户名'); return; }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setNhError('端口号必须是 1–65535 之间的整数');
      return;
    }

    const usesKey = nhAuth !== 'password';
    const usesPw = nhAuth !== 'key';
    let keyId: string | null = null;
    let identityPath: string | null = null;

    if (usesKey) {
      if (nhKeySource === 'managed') {
        if (!availableKeys.some(k=> k.id===nhKeyId)) { setNhError('请选择一个托管密钥，或切换密钥来源'); return; }
        keyId = nhKeyId;
      } else if (nhKeySource === 'local' || nhKeySource === 'custom') {
        const trimmedPath = nhIdentityPath.trim();
        if (!trimmedPath) {
          setNhError(nhKeySource === 'local' ? '请选择一个本机密钥，或切换为系统默认' : '请填写私钥文件路径');
          return;
        }
        if (/BEGIN\s+.*PRIVATE\s+KEY/i.test(trimmedPath) || /[\r\n]/.test(trimmedPath)) {
          setNhError('这里应填写本机私钥文件路径（如 C:\\Users\\...\\.ssh\\id_ed25519），不能直接粘贴私钥内容。如需直接粘贴私钥，请先到「密钥与身份 → 托管密钥 → 粘贴导入私钥」入库，再选择「托管密钥」。');
          return;
        }
        identityPath = trimmedPath;
      }
    }

    const payload = {
      name,
      host,
      username,
      port: portNum,
      auth_type: nhAuth,
      key_id: usesKey ? keyId : null,
      identity_file_path: usesKey ? identityPath : null,
      password: usesPw && !nhClearPw && nhPw ? nhPw : undefined,
      clear_password: usesPw ? nhClearPw : true,
      group_name: nhGroup.trim() || '默认分组',
      env: nhEnv || 'dev',
      is_pinned: servers.find(s=>s.id===editingHostId)?.is_pinned ?? false,
      proxy_jump: nhProxyJump.trim() || null,
      default_dir: nhDefaultDir.trim() || null,
      note: nhNote.trim(),
    };

    const previous = servers.find(s=>s.id === editingHostId);
    if (previous && hasSession(previous.id) &&
        (previous.host !== host || previous.username !== username || previous.port !== portNum ||
         previous.proxy_jump !== payload.proxy_jump)) {
      setNhError('请先关闭该主机的会话、转发和传输任务，再更改连接目标。');
      return;
    }
    setSavingHost(true);
    try {
      const res = await apiFetch<{id:string}>(editingHostId ? '/api/v1/servers/'+editingHostId : '/api/v1/servers', {
        method:editingHostId?'PUT':'POST', body:JSON.stringify(payload)
      });
      const id = editingHostId || res.id;
      delete remoteKeysCacheRef.current[id];
      delete remoteAccountsCacheRef.current[id];
      setOpenTabs(prev=>prev.map(t=>t.refId===id?{...t,title:name}:t));
      const {password,clear_password,...profile}=payload;
      const updated = {...profile, id, created_at:previous?.created_at || new Date().toISOString(),
        has_password:!clear_password && Boolean(password || (!targetChanged && previous?.has_password))};
      setServers(prev=>[updated,...prev.filter(s=>s.id!==id)]);
      clearFilters();
      setSelectedHostId(id);
      closeHostModal();
      notify(editingHostId ? '主机配置已保存' : '主机已添加');
      if (connectAfter) openTerminalTab(updated);
      void loadAll();
    } catch (err:any) {setNhError(err.message || '保存失败');}
    finally {setSavingHost(false);}
  };

  const handleBatchUpdateHosts = async (ids: string[], patch: { group_name?: string; env?: string }) => {
    try {
      const res = await apiFetch<{ updated: number; requested: number }>('/api/v1/servers/batch/update', {
        method: 'PATCH',
        body: JSON.stringify({ ids, ...patch }),
      });
      notify(`已更新 ${res.updated} 台主机${res.updated < ids.length ? '（部分主机已不存在）' : ''}`);
      await loadAll();
    } catch (err: any) {
      notify(err?.message || '批量更新主机失败');
    }
  };

  const handleBatchDeleteHosts = (ids: string[]) => {
    if (!ids.length) return;
    const blocked = ids.filter((id) => hasSession(id));
    const targets = ids.filter((id) => !hasSession(id));
    if (!targets.length) {
      notify('所选主机都有进行中的会话、转发或传输任务，请先关闭。');
      return;
    }
    askConfirm({
      title: `删除选中的 ${targets.length} 台主机？`,
      message:
        `将删除 ${targets.length} 台主机档案（不会影响服务器本身或本机密钥文件）。` +
        (blocked.length ? `\n其中 ${blocked.length} 台因存在进行中的会话或任务将被跳过。` : ''),
      confirmText: '删除',
      danger: true,
      onConfirm: async () => {
        const removed = new Set<string>();
        let failed = 0;
        for (const id of targets) {
          try {
            await apiFetch('/api/v1/servers/' + id, { method: 'DELETE' });
            removed.add(id);
            delete remoteKeysCacheRef.current[id];
            delete remoteAccountsCacheRef.current[id];
          } catch {
            failed++;
          }
        }
        if (removed.size) {
          setOpenTabs((prev) => prev.filter((t) => !(t.refId && removed.has(t.refId))));
          if (activeHost && removed.has(activeHost.id)) { setActiveTopTab('vaults'); setNav('hosts'); }
          setServers((prev) => prev.filter((h) => !removed.has(h.id)));
          setRecent((prev) => prev.filter((id) => !removed.has(id)));
          if (selectedHostId && removed.has(selectedHostId)) setSelectedHostId(null);
        }
        notify(failed ? `已删除 ${removed.size} 台，${failed} 台删除失败` : `已删除 ${removed.size} 台主机`);
        await loadAll();
      },
    });
  };

  const handleDeleteHost = (s: ServerItem) => {
    if (hasSession(s.id)) {
      notify('请先关闭该主机的会话、转发和传输任务。');
      return;
    }
    askConfirm({
      title: `移除服务器「${s.name}」`,
      message: '仅删除主机档案，不会移除服务器上已部署的公钥，也不会删除本机密钥文件。',
      confirmText: '确认移除',
      danger: true,
      onConfirm: async () => {
        try {
          await apiFetch(`/api/v1/servers/${s.id}`, { method: 'DELETE' });
          delete remoteKeysCacheRef.current[s.id];
          delete remoteAccountsCacheRef.current[s.id];
          const next = openTabs.filter(t => t.refId !== s.id);
        setOpenTabs(next);
        if (activeHost?.id === s.id) {setActiveTopTab('vaults'); setNav('hosts');}
        setServers(prev=>prev.filter(h=>h.id!==s.id));
        setRecent(prev=>prev.filter(id=>id!==s.id));
        closeHostModal();
        if (selectedHostId === s.id) setSelectedHostId(null);
          notify(`已移除服务器「${s.name}」`);
          loadAll();
        } catch (err: any) {
          notify(err.message || '删除失败');
        }
      },
    });
  };

  const refreshLocalKeys = async () => {
    setLocalKeysRefreshing(true);
    try {
      const lk = await apiFetch<{ directory: string; keys: LocalKeyItem[] }>('/api/v1/local-keys');
      setLocalKeysDir(lk.directory);
      setLocalKeys(lk.keys);
      notify(`已重新扫描本机密钥目录，共识别 ${lk.keys.length} 项（只读扫描，未修改任何文件）`);
    } catch (err: any) {
      notify(err.message || '扫描本机密钥目录失败');
    } finally {
      setLocalKeysRefreshing(false);
    }
  };

  const tabStatuses: Record<string,[string,string]> = {
    dormant:['等待手动连接','#94a3b8'],trust:['待核对主机指纹','#fbbf24'], connecting:['正在连接','#60a5fa'], auth:['认证中','#60a5fa'], connected:['已连接','#34d399'],
    closed:['已断开','#94a3b8'],error:['连接异常','#fb7185'],picker:['选择会话','#cbd5e1']
  };
  const sidebarItems: { key: NavKey; label: string; keywords: string[]; icon: React.ReactNode }[] = [
    { key: 'hosts', label: '主机', keywords: ['hosts', 'host', '服务器'], icon: <Server className="w-4 h-4" /> },
    { key: 'workspaces', label: '工作空间', keywords: ['workspaces', 'workspace', '布局'], icon: <PanelsTopLeft size={16}/> },
    { key: 'forward', label: '端口转发', keywords: ['port forwarding', 'forward', '转发', '隧道'], icon: <Network size={16}/> },
    { key: 'keychain', label: '密钥', keywords: ['keychain', 'keys', '密钥与身份', '凭据'], icon: <KeyRound className="w-4 h-4" /> },
    { key: 'snippets', label: '常用命令', keywords: ['snippets', 'snip', '命令', '片段'], icon: <Braces className="w-4 h-4" /> },
    { key: 'backup', label: '备份', keywords: ['backup', '备份与恢复', '导出', '恢复'], icon: <Archive className="w-4 h-4" /> },
    { key: 'logs', label: '日志', keywords: ['logs', 'audit', '审计', '操作日志'], icon: <Clock className="w-4 h-4" /> },
    { key: 'settings', label: '设置', keywords: ['settings', 'preferences', '偏好', '选项'], icon: <Settings2 className="w-4 h-4" /> },
  ];
  const sidebarGroups: { title: string; keys: NavKey[] }[] = [
    { title: '连接与工作区', keys: ['hosts', 'workspaces', 'forward'] },
    { title: '身份与命令', keys: ['keychain', 'snippets'] },
    { title: '数据与记录', keys: ['backup', 'logs'] },
  ];

  const openFixedModule = (key: 'vaults' | 'sftp' | 'pubkeys') => {
    if (key === 'sftp') showRemote('sftp');
    else if (key === 'pubkeys') showRemote('pubkeys');
    else setActiveTopTab('vaults');
  };

  const isTauriApp = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;

  const handleWindowAction = async (action: 'min' | 'max' | 'close') => {
    if (!isTauriApp) return;
    try {
      const { getCurrentWindow } = await import('@tauri-apps/api/window');
      const win = getCurrentWindow();
      if (action === 'min') await win.minimize();
      else if (action === 'max') await win.toggleMaximize();
      else await win.close();
    } catch { /* ignore */ }
  };

  const navButton = (it: (typeof sidebarItems)[number]) => (
    <button
      key={it.key}
      type="button"
      title={it.label}
      aria-current={nav === it.key ? 'page' : undefined}
      onClick={() => { setNav(it.key); if (it.key === 'logs') void loadAll(); }}
      className={'w-full flex items-center gap-2.5 rounded-lg py-2 px-3 text-[13px] transition-colors ' + (nav === it.key ? 'bg-slate-100 text-slate-900 font-semibold' : 'text-slate-600 font-medium hover:bg-slate-50 hover:text-slate-900')}
    >
      {it.icon}
      {!collapsed && <span className="truncate">{it.label}</span>}
      {it.key === 'forward' && forwardIds.length > 0 && <span aria-hidden="true" className="w-2 h-2 bg-emerald-500 rounded-full ml-auto" />}
    </button>
  );

  return (
    <div className="h-screen flex flex-col bg-[#F1F5F9] text-slate-900 overflow-hidden">
      {/* 1. Termius 风格一体化无边框顶部标题栏 + 标签栏 */}
      <header
        data-tauri-drag-region
        onDoubleClick={(e) => {
          if (e.target === e.currentTarget) handleWindowAction('max');
        }}
        className="h-11 shrink-0 bg-[#141824] text-slate-200 flex items-center pl-2.5 gap-1.5 border-b border-[#0B0E17] select-none"
      >
        <button
          type="button"
          onClick={() => {setCollapsed(v=>!v); setActiveTopTab('vaults');}}
          className="w-7 h-7 flex items-center justify-center rounded-lg text-slate-400 hover:bg-[#22283A] hover:text-white shrink-0"
          title="展开或收起侧栏"
        >
          <Menu className="w-4 h-4" />
        </button>

        {/* 固定模块区：Vaults / SFTP / Pubkeys。与会话标签区分：统一容器、无关闭按钮、选中态带指示线 */}
        <div className="flex items-center gap-0.5 p-0.5 rounded-lg bg-[#1B2131] border border-white/5 shrink-0">
          {([
            { key: 'vaults' as const, label: 'Vaults', title: 'Vaults · 主机与数据', icon: <ShieldCheck className="w-3.5 h-3.5" /> },
            { key: 'sftp' as const, label: 'SFTP', title: 'SFTP · 远程文件', icon: <FolderOpen className="w-3.5 h-3.5" /> },
            { key: 'pubkeys' as const, label: 'Pubkeys', title: 'Pubkeys · 公钥管理', icon: <KeyRound className="w-3.5 h-3.5" /> },
          ]).map((item) => {
            const active = activeTopTab === item.key;
            return (
              <button
                key={item.key}
                type="button"
                aria-label={item.label}
                aria-pressed={active}
                title={item.title}
                onClick={() => openFixedModule(item.key)}
                className={`relative flex items-center gap-1.5 px-2.5 h-7 rounded-md text-xs font-medium transition shrink-0 ${
                  active ? 'bg-[#2B3449] text-white shadow-sm' : 'text-slate-400 hover:bg-[#222A3C] hover:text-slate-200'
                }`}
              >
                {item.icon}
                <span className="hidden lg:inline">{item.label}</span>
                {item.key === 'sftp' && transferIds.length > 0 && (
                  <span aria-hidden="true" className="ml-0.5 min-w-4 h-4 px-1 rounded-full bg-emerald-400 text-slate-950 text-[10px] font-semibold inline-flex items-center justify-center">
                    {transferIds.length}
                  </span>
                )}
                {active && <span aria-hidden="true" className="absolute left-2 right-2 -bottom-[3px] h-[2px] rounded-full bg-sky-400" />}
              </button>
            );
          })}
        </div>
        {recoveryCount>0&&<button className="shrink-0 rounded-lg px-2 h-7 text-xs text-amber-200 bg-amber-400/10 hover:bg-amber-400/20 ml-1"
          onClick={()=>setRecoveryOpen(true)} title="传输恢复中心">断点 {recoveryCount}</button>}

        {/* 模块区 / 会话区分隔 */}
        <div className="flex items-center gap-2 mx-2 shrink-0" aria-hidden="true">
          <span className="w-px h-5 bg-slate-700/80" />
          <span className="hidden xl:inline text-[10px] tracking-wider text-slate-500 select-none">会话</span>
        </div>

        <div
          data-tauri-drag-region
          onDoubleClick={(e) => {
            if (e.target === e.currentTarget) handleWindowAction('max');
          }}
          className="no-scrollbar flex items-center gap-1.5 overflow-x-auto overflow-y-hidden flex-1 min-w-0 h-full"
        >
          {openTabs.map((t, index) => (
            <div
              key={t.id}
              data-active-tab={activeTopTab===t.id}
              onClick={() => {setActiveTopTab(t.id);setSelectedHostId(t.focus === undefined ? t.refId ?? null : t.focus);}}
              onContextMenu={(e) => {
                e.preventDefault();
                e.stopPropagation();
                setTabMenu({ tabId: t.id, x: e.clientX, y: e.clientY });
              }}
              title="右键可关闭左侧 / 右侧 / 全部标签页"
              className={`group flex items-center gap-2 px-3 h-7 rounded-lg text-xs cursor-pointer max-w-[180px] shrink-0 transition ${
                activeTopTab === t.id ? 'bg-[#252C3F] text-white' : 'text-slate-400 hover:bg-[#1D2333] hover:text-slate-200'
              }`}
            >
              {t.kind==='host'?<Settings2 size={13}/>:<span title={tabStatuses[t.status || 'connecting']?.[0]}
                className="w-2 h-2 rounded-full shrink-0" style={{background:tabStatuses[t.status || 'connecting']?.[1]}}/>}
              <span className="truncate">{tabLabels[index].name}</span>
              {tabLabels[index].number && <span className="shrink-0 text-[10px] opacity-80">#{tabLabels[index].number}</span>}
              <button title="关闭标签" onClick={(e) => closeTopTab(t.id, e)} className="opacity-60 hover:opacity-100">
                <X className="w-3 h-3" />
              </button>
            </div>
          ))}
          {!openTabs.length && (
            <span className="hidden md:inline text-[11px] text-slate-500 select-none truncate pr-2">
              尚未打开会话 · 点击 + 或 Ctrl+K 连接主机
            </span>
          )}
          <button
            onClick={() => {setPaletteQuery('');setShowPalette(true);}}
            title="新建会话"
            className="w-7 h-7 flex items-center justify-center rounded-lg text-slate-400 hover:bg-[#1D2333] hover:text-white shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
          </button>
        </div>
        <div className="flex items-center gap-1 shrink-0 mr-2">
          {(activeTabObj?.kind === 'terminal' || activeTabObj?.kind === 'local-terminal') &&
            openTabs.some((t) => t.snapshot) && (
              <button
                type="button"
                onClick={() => setSaveLayoutModal({ name: '' })}
                title="将当前终端标签与分屏布局保存到 Workspaces"
                className="hidden sm:inline-flex items-center gap-1 px-2 h-6 rounded bg-[#1D2333] border border-slate-700/70 text-[11px] text-slate-300 hover:text-white hover:border-slate-500 shrink-0"
              >
                <Save className="w-3 h-3" /> 保存布局
              </button>
            )}
          <button
            type="button"
            onClick={() => {
              setPaletteQuery('');
              setShowPalette(true);
              
            }}
            title="快速跳转 / 直连服务器 (Ctrl+K)"
            className="hidden sm:inline-flex items-center gap-1.5 px-2 h-6 ml-1 rounded bg-[#16273B] border border-slate-700/70 text-[10px] text-slate-400 hover:text-white hover:border-slate-500 shrink-0"
          >
            <Search className="w-2.5 h-2.5" /> Ctrl+K
          </button>
        </div>

        {/* 一体化窗口控制按钮（最小化 / 最大化 / 关闭） */}
        {isTauriApp && (
          <div className="flex items-center h-full shrink-0">
            <UpdateNotice />
            <button
              type="button"
              onClick={() => handleWindowAction('min')}
              title="最小化"
              className="w-11 h-full flex items-center justify-center text-slate-400 hover:bg-[#1E334D] hover:text-white transition"
            >
              <Minus className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handleWindowAction('max')}
              title="最大化 / 还原"
              className="w-11 h-full flex items-center justify-center text-slate-400 hover:bg-[#1E334D] hover:text-white transition"
            >
              <Square className="w-3 h-3" />
            </button>
            <button
              type="button"
              onClick={() => (forwardIds.length || transferIds.length || openTabs.some(t=>t.kind!=='host')) ?
                  askConfirm({title:'退出 KeyDeck',message:'终端、端口转发和传输任务都将中断。',confirmText:'退出',danger:true,onConfirm:()=>handleWindowAction('close')})
                  : handleWindowAction('close')}
              title="关闭"
              className="w-11 h-full flex items-center justify-center text-slate-400 hover:bg-red-600 hover:text-white transition"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}
      </header>

      {/* 2. 主体区域 */}
      <div className="flex-1 flex min-h-0 overflow-hidden relative">
        {/* 保持所有已打开的终端标签页在后台存活（切去管理/SFTP/Vaults绝不断开 SSH） */}
        {openTabs
          .filter((t) => t.kind === 'local-terminal' || t.kind === 'terminal')
          .map((t) => {
            const isTabActive = activeTopTab === t.id;
            const tabSrv = t.temporary ?? servers.find(s => s.id === t.refId);
            if (t.kind === 'terminal' && !tabSrv) return null;
            return (
              <div
                key={`keep-${t.id}`}
                className={
                  isTabActive
                    ? 'flex-1 flex min-w-0 min-h-0 overflow-hidden bg-[#0D1D2F]'
                    : 'hidden'
                }
              >
                <SplitTerminal
                  key={`split-root-${t.id}`}
                  active={isTabActive}
                  restored={t.restored}
                  snapshot={snapshot=>setOpenTabs(prev=>prev.map(x=>x.id===t.id?{...x,snapshot}:x))}
                onFocusSession={(id,status)=>reportFocus(t.id,id,status)}
                onHostsChange={members=>setOpenTabs(prev=>{
                  const old=prev.find(x=>x.id===t.id);
                  if(!old || old.members?.join()===members.join()) return prev;
                  return prev.map(x=>x.id===t.id?{...x,members}:x);
                })}
                initialSession={
                    t.kind === 'local-terminal'
                      ? { mode: 'local' }
                      : { mode: 'ssh', serverId: tabSrv!.id }
                  }
                  servers={t.temporary ? [t.temporary,...servers] : servers}
                  snippets={snippets}
                  hostColor={hostColor}
                  onNotify={notify}
                  onOpenDetails={openHostTab}
                  onOpenExternal={openExternalTerminal}
                />
              </div>
            );
          })}

        {/* 非终端页面视图 */}
        <div className={activeTopTab==='vaults'&&nav==='forward'?'absolute inset-y-0 right-0 flex bg-slate-100':'hidden'} style={{left:collapsed?64:192}}>
          <PortForwards visible={activeTopTab==='vaults'&&nav==='forward'} servers={servers} storage={'kd_forwards_v1_'+user.id} notify={notify} ask={askConfirm} onBusy={setForwardIds} autoStartFor={forwardAutoTrigger}/>
        </div>
        <SftpManager owner={user.id} recoveryOpen={recoveryOpen} showRecovery={setRecoveryOpen} onCount={setRecoveryCount}
          focusFiles={id=>{setSelectedHostId(id);setLegacyFiles(false);setActiveTopTab('sftp');}} visible={activeTopTab==='sftp'&&!legacyFiles} server={activeTopTab==='sftp'?activeHost??undefined:undefined}
          servers={servers} change={setSelectedHostId} notify={notify} hostColor={hostColor} ask={askConfirm} onBusy={setTransferIds} legacy={()=>setLegacyFiles(true)}
          onPreview={(srv, fp) => { setSelectedHostId(srv.id); void openPreviewForServer(srv.id, fp, remotePreviewLines, false); }}/>
        {activeTabObj?.kind === 'local-terminal' || activeTabObj?.kind === 'terminal' || (activeTopTab==='sftp' && activeHost && !legacyFiles) ? null : (activeTopTab === 'sftp' || activeTopTab === 'pubkeys') && !activeHost ? (
          <div className="flex-1 flex flex-col min-w-0 bg-[#F1F5F9] overflow-y-auto">
            <div className="bg-white border-b border-slate-200 px-6 py-3 flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {activeTopTab === 'sftp' ? (
                  <>
                    <FolderOpen className="w-4 h-4 text-[#1A85FF] shrink-0" />
                    <span className="text-sm font-semibold">远程文件</span>
                    <span className="text-xs text-slate-400">选择目标服务器</span>
                  </>
                ) : (
                  <>
                    <KeyRound className="w-4 h-4 text-[#1A85FF] shrink-0" />
                    <span className="text-sm font-semibold">公钥管理</span>
                    <span className="text-xs text-slate-400">选择目标服务器</span>
                  </>
                )}
              </div>
            </div>
            <div className="p-6 max-w-4xl w-full space-y-3">
              <div className="text-xs font-semibold text-slate-600">选择要操作的目标主机</div>
              {servers.length === 0 ? (
                <div className="bg-white border border-dashed border-slate-300 rounded-xl p-8 text-center text-xs text-slate-400">
                  暂无主机，请先到工作台添加主机。
                </div>
              ) : (
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                  {servers.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => {
                        setSelectedHostId(s.id);
                        setHostSubTab(activeTopTab === 'sftp' ? 'files' : 'keys');
                      }}
                      className="flex items-center gap-3 p-3.5 rounded-xl bg-white border border-slate-200 hover:border-[#1A85FF] hover:shadow-sm text-left transition"
                    >
                      <div className="w-9 h-9 rounded-lg text-white flex items-center justify-center shrink-0" style={{ backgroundColor: hostColor(s.name) }}>
                        <Server className="w-4 h-4" />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="text-xs font-semibold text-slate-900 truncate">{s.name}</div>
                        <div className="mono text-[11px] text-slate-400 truncate">{s.username}@{s.host}:{s.port}</div>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : activeTopTab === 'pubkeys' && activeHost ? (() => {
          const auditScope = JSON.stringify([user.id, activeHost.id, activeHost.username, activeHost.host, activeHost.port]);
          const scanLiveRemoteKeys = async () => {
            if (!stillCurrent()) return;
            setRemoteKeysLoading(true);
            try {
              const data = await apiFetch(`/api/v1/servers/${activeHost.id}/keys?live=1`);
              if (!stillCurrent()) return;
              data.scannedAt = Date.now();
              remoteKeysCacheRef.current[activeHost.id] = data;
              setRemoteKeysData(data);
              notify(data.note || '已完成服务器公钥扫描');
            } catch (err: any) {
              if (!stillCurrent()) return;
              notify(err.message || '扫描失败');
            } finally {
              if (stillCurrent()) setRemoteKeysLoading(false);
            }
          };
          const handleRevokeRemoteKey = (entry: any) => {
            const label = entry.comment || entry.name || entry.fingerprint;
            askConfirm({
              title: '撤销服务器公钥',
              message: `从 ${endpoint(activeHost)} 移除「${label}」？\n${entry.fingerprint}\n归属备注：${auditNote(auditScope, entry.fingerprint) || '尚未确认'}\n\n请先验证备用登录方式，核对部署和备份任务。缺少登录记录不能证明密钥已停用。撤销不会断开已有会话。原文件备份至 .keydeck.bak。`,
              confirmText: '确认撤销',
              danger: true,
              onConfirm: async () => {
                try {
                  const res = await apiFetch<{ message: string }>(`/api/v1/servers/${activeHost.id}/revoke-key`, {
                    method: 'POST',
                    body: JSON.stringify({ raw_line: entry.raw_line, fingerprint: entry.fingerprint }),
                  });
                  notify(res.message || '已撤销公钥');
                  void scanLiveRemoteKeys();
                } catch (err: any) {
                  notify(err.message || '撤销失败');
                }
              },
            });
          };
          const scanRemoteAccounts = async () => {
            setRemoteAccountsLoading(true);
            try {
              const data = await apiFetch<{ accounts: typeof remoteAccounts }>(`/api/v1/servers/${activeHost.id}/accounts`);
              const accs = data.accounts || [];
              remoteAccountsCacheRef.current[activeHost.id] = { accounts: accs, scanned: true };
              if (!stillCurrent()) return;
              setRemoteAccounts(accs);
              setRemoteAccountsScanned(true);
              notify(`已识别 ${accs.length} 个可登录账号`);
            } catch (err: any) {
              if (!stillCurrent()) return;
              notify(err.message || '扫描账号失败');
            } finally {
              if (stillCurrent()) setRemoteAccountsLoading(false);
            }
          };
          return (
            <PubkeysView
              activeHost={activeHost}
              servers={servers}
              hostColor={hostColor}
              onSelectHost={(id) => {
                setSelectedHostId(id);
                setHostSubTab('keys');
              }}
              auditScope={auditScope}
              remoteKeysData={remoteKeysData}
              remoteKeysLoading={remoteKeysLoading}
              onScanRemoteKeys={scanLiveRemoteKeys}
              availableKeys={availableKeys}
              localKeys={localKeys}
              localKeysDir={localKeysDir}
              joinLocalKeyPath={joinLocalKeyPath}
              remoteAccounts={remoteAccounts}
              remoteAccountsLoading={remoteAccountsLoading}
              remoteAccountsScanned={remoteAccountsScanned}
              onScanRemoteAccounts={scanRemoteAccounts}
              onOpenAccountKeyModal={(acc) => {
                setAccountKeyTarget(acc.username);
                setAccountKeyHours('24');
                setAccountKeyNote('');
                setAccountKeyDeployNow(false);
                setAccountKeyResult(null);
              }}
              onRevokeRemoteKey={handleRevokeRemoteKey}
              onNotify={notify}
              onCopyText={copyText}
              onAskConfirm={askConfirm}
              deployTrigger={deployTrigger}
              onConsumeDeployTrigger={() => setDeployTrigger(null)}
            />
          );
        })() : (activeTabObj?.kind === 'host' || (activeTopTab === 'sftp' && selectedHostId && servers.length > 0)) && activeHost ? (
          <div className="flex-1 flex flex-col min-w-0 bg-[#F1F5F9] overflow-y-auto">
            {activeTopTab === 'sftp' ? (
              <div className="bg-white border-b border-slate-200 px-6 py-3 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 min-w-0">
                  <FolderOpen className="w-4 h-4 text-[#1A85FF] shrink-0" />
                  <span className="text-sm font-semibold">SSH 文件预览</span>
                    <button className="kd-toggle selected" onClick={()=>setLegacyFiles(false)}>返回 SFTP</button>
                </div>
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500">目标服务器：</span>
                  <ServerPicker
                    servers={servers}
                    value={activeHost.id}
                    hostColor={hostColor}
                    onChange={(id) => {
                      setSelectedHostId(id);
                      setHostSubTab('files');
                    }}
                  />
                  {(remotePath || remoteFilesLoading) && (
                    <button
                      type="button"
                      onClick={() => {
                        dirRequest.current += 1;
                        previewRequestRef.current += 1;
                        Object.keys(remoteDirCacheRef.current).forEach((k) => {
                          if (k.startsWith(`${activeHost.id}::`)) delete remoteDirCacheRef.current[k];
                        });
                        Object.keys(remotePreviewCacheRef.current).forEach((k) => {
                          if (k.startsWith(`${activeHost.id}::`)) delete remotePreviewCacheRef.current[k];
                        });
                        setRemoteFilesLoading(false);
                        setRemotePath('');
                        setRemotePathInput('');
                        setRemoteParentPath(null);
                        setRemoteFiles([]);
                        setRemotePreview(null);
                        setRemoteReadOnly(true);
                        notify('已断开当前远程文件预览');
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white text-slate-600 hover:text-red-600 hover:border-red-200 hover:bg-red-50 font-medium transition-colors"
                      title="中止读取并断开当前远程目录"
                    >
                      <X className="w-3.5 h-3.5" /> 断开
                    </button>
                  )}
                </div>
              </div>
            ) : (
            <div className="bg-white border-b border-slate-200 px-6 py-3 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-lg flex items-center justify-center text-white shrink-0" style={{ backgroundColor: hostColor(activeHost.name) }}>
                  <Server className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-sm font-semibold truncate">{activeHost.name}</div>
                  <div className="text-xs text-slate-500 mono truncate">{endpoint(activeHost)}</div>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <button
                  onClick={() => openTerminalTab(activeHost)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#0D1D2F] text-white hover:bg-[#162C46] font-medium"
                >
                  <Terminal className="w-3.5 h-3.5 text-[#FACC15]" /> 内置终端
                </button>
                <button
                  onClick={() => {
                    setSelectedHostId(activeHost.id);
                    setLegacyFiles(false); setActiveTopTab('sftp');
                    setHostSubTab('files');
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 font-medium"
                >
                  <FolderOpen className="w-3.5 h-3.5 text-[#1A85FF]" /> 远程文件
                </button>
                <button
                  onClick={() => showRemote('pubkeys')} className="kd-action">公钥管理</button>
                <button onClick={() => openExternalTerminal(activeHost)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 font-medium"
                >
                  外部终端
                </button>
                <button
                  onClick={() => openEditHostModal(activeHost)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 font-medium"
                >
                  <Pencil className="w-3.5 h-3.5" /> 编辑
                </button>
                <button
                  onClick={async () => {
                    try { const r = await apiFetch<{ message: string }>(`/api/v1/servers/${activeHost.id}/test`, { method: 'POST' });
                    notify(activeHost.name+' · '+r.message); } catch(err:any){notify(err.message);}
                  }}
                  className="px-3 py-1.5 rounded-lg bg-[#1A85FF] text-white font-medium hover:bg-[#1474E6]"
                >
                  检查 TCP 端口
                </button>
              </div>
            </div>
            )}

            {activeTopTab !== 'pubkeys' && activeTopTab !== 'sftp' && (
            <div className="bg-white border-b border-slate-200 px-6 flex items-center gap-6 text-xs font-medium">
              {[
                ['overview', '连接信息'],
                ['policy', 'SSH 登录策略'],
              ].map(([k, label]) => (
                <button
                  key={k}
                  onClick={() => setHostSubTab(k as any)}
                  className={`py-2.5 border-b-2 transition ${hostSubTab === k ? 'border-[#1A85FF] text-[#1A85FF]' : 'border-transparent text-slate-500 hover:text-slate-800'}`}
                >
                  {label}
                </button>
              ))}
            </div>
            )}

            <div className="p-6 max-w-[1440px] mx-auto w-full space-y-5">
              {activeTopTab !== 'pubkeys' && activeTopTab !== 'sftp' && hostSubTab === 'overview' && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-start w-full">
                  <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-semibold">主机档案</span>
                      <span className="rounded bg-slate-100 text-slate-600 px-2 py-1">{environment[activeHost.env] || activeHost.env}</span>
                    </div>
                    <div className="flex justify-between"><span className="text-slate-500">分组</span><span>{activeHost.group_name}</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">主机</span><span className="mono">{activeHost.host}:{activeHost.port}</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">用户名</span><span className="mono">{activeHost.username}</span></div>
                    <div className="flex justify-between"><span className="text-slate-500">认证方式</span><span>{authTypeLabel(activeHost.auth_type)}{activeHost.has_password ? '（已存加密密码）' : ''}</span></div>
                    {normalizeAuthType(activeHost.auth_type) !== 'password' && (
                      <div className="flex justify-between gap-3">
                        <span className="text-slate-500 shrink-0">关联密钥</span>
                        <span className="mono text-right truncate text-slate-700">
                          {activeHost.key_id
                            ? `托管：${keys.find((k) => k.id === activeHost.key_id)?.name || activeHost.key_id}`
                            : activeHost.identity_file_path || '系统默认 SSH 密钥'}
                        </span>
                      </div>
                    )}
                    {activeHost.proxy_jump && (
                      <div className="flex justify-between"><span className="text-slate-500">跳板机</span><span className="mono">{activeHost.proxy_jump}</span></div>
                    )}
                    {activeHost.default_dir && (
                      <div className="flex justify-between"><span className="text-slate-500">远程文件起始目录</span><span className="mono">{activeHost.default_dir}</span></div>
                    )}
                    {activeHost.note && (
                      <div className="flex justify-between gap-3"><span className="text-slate-500 shrink-0">备注</span><span className="text-right text-slate-600">{activeHost.note}</span></div>
                    )}
                  </div>
                  <HostIdentity key={hostIdentity} server={activeHost} copy={copyText} ask={askConfirm} notify={notify}/>
                </div>
              )}

              {activeTopTab !== 'pubkeys' && (activeTopTab === 'sftp' || hostSubTab === 'files') && (() => {
                const loadRemoteDir = async (dir?: string, force = false) => {
                  if (!stillCurrent()) return;
                  const normDir = (dir || '').trim();
                  const cacheKey = `${activeHost.id}::${normDir || '__HOME__'}`;
                  if (!force && remoteDirCacheRef.current[cacheKey]) {
                    const hit = remoteDirCacheRef.current[cacheKey];
                    setRemoteReadOnly(true);
                    setRemoteFilesError('');
                    setRemotePath(hit.current_path);
                    setRemotePathInput(hit.current_path);
                    setRemoteParentPath(hit.parent_path);
                    setRemoteFiles(hit.entries);
                    return;
                  }
                  const request = ++dirRequest.current;
                  setRemoteReadOnly(true);
                  setRemoteFilesLoading(true);
                  setRemoteFilesError('');
                  try {
                    const q = normDir ? `?path=${encodeURIComponent(normDir)}` : '';
                    const res = await apiFetch<{
                      current_path: string;
                      parent_path: string | null;
                      entries: typeof remoteFiles;
                    }>(`/api/v1/servers/${activeHost.id}/remote-files${q}`);
                    if (!stillCurrent() || dirRequest.current !== request) return;
                    const entries = res.entries || [];
                    const entryObj = { current_path: res.current_path, parent_path: res.parent_path, entries };
                    remoteDirCacheRef.current[cacheKey] = entryObj;
                    remoteDirCacheRef.current[`${activeHost.id}::${res.current_path}`] = entryObj;
                    setRemotePath(res.current_path);
                    setRemotePathInput(res.current_path);
                    setRemoteParentPath(res.parent_path);
                    setRemoteFiles(entries);
                  } catch (err: any) {
                    if (stillCurrent() && request === dirRequest.current) setRemoteFilesError(err.message || '读取远程目录失败');
                  } finally {
                    if (stillCurrent() && request === dirRequest.current) setRemoteFilesLoading(false);
                  }
                };

                const loadUploadHistory = async () => {
                  try {
                    const list = await apiFetch<typeof remoteUploads>(`/api/v1/servers/${activeHost.id}/remote-uploads`);
                    if(stillCurrent()) setRemoteUploads(list || []);
                  } catch { /* ignore */ }
                };

                const fmtBytes = (n: number) => {
                  if (n < 1024) return `${n} B`;
                  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
                  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
                };

                const openRemoteFilePreview = async (filePath: string, lines = remotePreviewLines, force = false) => {
                  await openPreviewForServer(activeHost.id, filePath, lines, force);
                };

                const downloadRemoteFile = async (filePath: string) => {
                  setRemoteDownloadingPath(filePath);
                  try {
                    const res = await apiFetch<{ filename: string; content_base64: string; size_bytes: number }>(
                      `/api/v1/servers/${activeHost.id}/remote-file-download?path=${encodeURIComponent(filePath)}`
                    );
                    const binStr = atob(res.content_base64 || '');
                    const bytes = new Uint8Array(binStr.length);
                    for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
                    const blob = new Blob([bytes]);
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = res.filename || 'download.bin';
                    a.click();
                    URL.revokeObjectURL(url);
                    notify(`已下载 ${res.filename}（${fmtBytes(res.size_bytes)}）`);
                  } catch (err: any) {
                    notify(err.message || '下载失败');
                  } finally {
                    setRemoteDownloadingPath(null);
                  }
                };

                const uploadLocalFile = async (file: File) => {
                  if (remoteReadOnly) {
                    notify('当前目录为只读状态，请先点击「解锁上传」');
                    return;
                  }
                  if (file.size > 10 * 1024 * 1024) {
                    notify('单次上传文件大小上限为 10 MB');
                    return;
                  }
                  if (!stillCurrent() || !remotePath || remoteFilesLoading || remoteUploading) return;
                  const targetDir = remotePath;
                  setRemoteUploading(true);
                  try {
                    const buf = await file.arrayBuffer();
                    const bytes = new Uint8Array(buf);
                    let binary = '';
                    const chunk = 0x8000;
                    for (let i = 0; i < bytes.length; i += chunk) {
                      binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
                    }
                    if (!stillCurrent()) return;
                    const content_base64 = btoa(binary);
                    const res = await apiFetch<{ message: string }>(`/api/v1/servers/${activeHost.id}/remote-upload`, {
                      method: 'POST',
                      body: JSON.stringify({
                        remote_dir: targetDir,
                        filename: file.name,
                        content_base64,
                      }),
                    });
                    if (!stillCurrent()) return notify(activeHost.name + ' 上传完成，请查看该主机记录');
                    setRemoteReadOnly(true);
                    notify(res.message || '上传成功');
                    await Promise.all([loadRemoteDir(targetDir, true), loadUploadHistory()]);
                  } catch (err: any) {
                    if (!stillCurrent()) return notify(activeHost.name + ' 上传失败');
                    notify(err.message || '上传失败');
                    loadUploadHistory();
                  } finally {
                    setRemoteUploading(false);
                  }
                };

                const confirmUpload = (file: File) => {
                  if(!remotePath || remoteFilesLoading || remoteUploading || remoteReadOnly) return notify('请先读取目录并解锁上传');
                  if(remoteFiles.some(item=>item.name===file.name)) return notify('目标中已存在同名文件，请更名后上传');
                  askConfirm({title:'确认上传至 '+activeHost.name, message:endpoint(activeHost)+'\n'+remotePath+' / '+file.name+' · '+fmtBytes(file.size)+'\n同名文件将拒绝写入。',confirmText:'确认上传',onConfirm:()=>uploadLocalFile(file)});
                };
                const handleFilePicked = async (e: React.ChangeEvent<HTMLInputElement>) => {
                  const file = e.target.files?.[0];
                  e.target.value = '';
                  if (!file) return;
                  confirmUpload(file);
                };

                const quickDirs = Array.from(new Set([
                  ...(activeHost.default_dir ? [activeHost.default_dir] : []),
                  '~',
                  '/',
                  '/var/www',
                  '/etc/nginx',
                  '/tmp',
                ]));

                return (
                  <div className="space-y-4 text-xs">
                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        if (!remoteReadOnly && remotePath) setRemoteDragOver(true);
                      }}
                      onDragLeave={() => setRemoteDragOver(false)}
                      onDrop={async (e) => {
                        e.preventDefault();
                        setRemoteDragOver(false);
                        if (e.dataTransfer.files.length > 1) return notify('每次仅支持上传一个文件，本次未上传');
                        const file = e.dataTransfer.files?.[0];
                        if (!file) return;
                        if (remoteReadOnly) {
                          notify('当前目录为只读状态，请先解锁上传');
                          return;
                        }
                        if (!remotePath) {
                          notify('请先读取远程目录后再拖拽上传');
                          return;
                        }
                        confirmUpload(file);
                      }}
                      className={`bg-white border rounded-xl overflow-hidden transition ${
                        remoteDragOver ? 'border-[#1A85FF] ring-2 ring-[#1A85FF]/30' : 'border-slate-200'
                      }`}
                    >
                      {/* 快捷目录书签 */}
                      <div className="px-4 py-2 border-b border-slate-100 bg-white flex flex-wrap items-center gap-1.5 text-[11px]">
                        <span className="text-slate-400 mr-1">快捷跳转：</span>
                        {quickDirs.map((d) => (
                          <button
                            key={d}
                            type="button"
                            onClick={() => loadRemoteDir(d)}
                            className={`mono px-2 py-0.5 rounded border transition ${
                              remotePath === d
                                ? 'border-[#1A85FF] bg-[#E8F2FF] text-[#0B5ED7]'
                                : 'border-slate-200 bg-slate-50 text-slate-600 hover:bg-slate-100'
                            }`}
                          >
                            {d}
                          </button>
                        ))}
                        {!remoteReadOnly && remotePath && (
                          <span className="ml-auto text-emerald-600">支持拖拽文件到此区域上传</span>
                        )}
                      </div>
                      {/* 工具栏 */}
                      <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 bg-slate-50/70">
                        <div className="flex items-center gap-2 flex-1 min-w-[260px]">
                          <button
                            type="button"
                            disabled={!remoteParentPath || remoteFilesLoading}
                            onClick={() => remoteParentPath && loadRemoteDir(remoteParentPath)}
                            className="p-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40"
                            title="返回上级目录"
                          >
                            <ArrowUp className="w-3.5 h-3.5" />
                          </button>
                          <button
                            type="button"
                            disabled={remoteFilesLoading}
                            onClick={() => loadRemoteDir(remotePath || remotePathInput || undefined, true)}
                            className="p-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 disabled:opacity-40"
                            title="刷新当前目录"
                          >
                            <RefreshCw className={`w-3.5 h-3.5 ${remoteFilesLoading ? 'animate-spin' : ''}`} />
                          </button>
                          <form
                            onSubmit={(e) => {
                              e.preventDefault();
                              setRemotePathDropdownOpen(false);
                              loadRemoteDir(remotePathInput, remotePathInput.trim() === remotePath);
                            }}
                            className="relative flex items-center gap-1.5 flex-1 min-w-0"
                          >
                            <input
                              value={remotePathInput}
                              onFocus={() => setRemotePathDropdownOpen(true)}
                              onBlur={() => setTimeout(() => setRemotePathDropdownOpen(false), 160)}
                              onChange={(e) => {
                                setRemotePathInput(e.target.value);
                                setRemotePathDropdownOpen(true);
                              }}
                              placeholder="点击选择目录或输入远程路径..."
                              className="mono flex-1 min-w-0 px-2.5 py-1.5 rounded-lg border border-slate-200 bg-white focus:border-[#1A85FF] outline-none"
                            />
                            {remotePathDropdownOpen && (() => {
                              const kw = remotePathInput.trim().toLowerCase();
                              const baseDirs = Array.from(new Set([
                                ...(activeHost.default_dir ? [activeHost.default_dir] : []),
                                '~',
                                '/',
                                '/root',
                                '/www/wwwroot',
                                '/var/www',
                                '/etc/nginx',
                                '/tmp',
                              ]));
                              const subDirs = remoteFiles.filter((f) => f.is_dir).map((f) => f.path);
                              const filterList = (list: string[]) =>
                                !kw || list.some((d) => d.toLowerCase() === kw)
                                  ? list
                                  : list.filter((d) => d.toLowerCase().includes(kw));
                              const shownBase = filterList(baseDirs);
                              const shownSubs = filterList(subDirs).slice(0, 15);
                              if (!shownBase.length && !shownSubs.length) return null;
                              return (
                                <div className="absolute left-0 right-16 top-9 z-30 bg-white border border-slate-200 rounded-xl shadow-lg max-h-64 overflow-y-auto py-1 text-xs">
                                  {shownBase.length > 0 && (
                                    <div>
                                      <div className="px-3 py-1 text-[10px] font-semibold text-slate-400 uppercase">常用目录</div>
                                      {shownBase.map((d) => (
                                        <button
                                          key={`b-${d}`}
                                          type="button"
                                          onMouseDown={(e) => {
                                            e.preventDefault();
                                            setRemotePathInput(d);
                                            setRemotePathDropdownOpen(false);
                                            loadRemoteDir(d);
                                          }}
                                          className={`mono w-full text-left px-3 py-1.5 flex items-center gap-2 hover:bg-blue-50 hover:text-[#0B5ED7] ${remotePath === d ? 'bg-blue-50/60 text-[#0B5ED7] font-medium' : 'text-slate-700'}`}
                                        >
                                          <FolderOpen className="w-3.5 h-3.5 shrink-0 text-[#1A85FF]" />
                                          <span className="truncate">{d}</span>
                                        </button>
                                      ))}
                                    </div>
                                  )}
                                  {shownSubs.length > 0 && (
                                    <div className={shownBase.length > 0 ? 'mt-1 pt-1 border-t border-slate-100' : ''}>
                                      <div className="px-3 py-1 text-[10px] font-semibold text-slate-400 uppercase">当前子目录</div>
                                      {shownSubs.map((d) => (
                                        <button
                                          key={`s-${d}`}
                                          type="button"
                                          onMouseDown={(e) => {
                                            e.preventDefault();
                                            setRemotePathInput(d);
                                            setRemotePathDropdownOpen(false);
                                            loadRemoteDir(d);
                                          }}
                                          className="mono w-full text-left px-3 py-1.5 flex items-center gap-2 text-slate-700 hover:bg-blue-50 hover:text-[#0B5ED7]"
                                        >
                                          <FolderOpen className="w-3.5 h-3.5 shrink-0 text-slate-400" />
                                          <span className="truncate">{d}</span>
                                        </button>
                                      ))}
                                    </div>
                                  )}
                                </div>
                              );
                            })()}
                            <button
                              type="submit"
                              disabled={remoteFilesLoading}
                              className="px-3 py-1.5 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 font-medium shrink-0"
                            >
                              {remoteFilesLoading ? '读取中...' : '读取目录'}
                            </button>
                          </form>
                        </div>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              if(!remotePath || remoteFilesLoading) return notify('请先读取远程目录');
                          setRemoteReadOnly((cur) => {
                                const next = !cur;
                                notify(next ? '已切回只读保护状态' : '已解锁上传，可上传本地文件到当前目录');
                                return next;
                              });
                            }}
                            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border font-medium ${
                              remoteReadOnly
                                ? 'border-amber-300 bg-amber-50 text-amber-800 hover:bg-amber-100'
                                : 'border-emerald-300 bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
                            }`}
                          >
                            {remoteReadOnly ? <Lock className="w-3.5 h-3.5" /> : <Unlock className="w-3.5 h-3.5" />}
                            {remoteReadOnly ? '解锁上传' : '重新锁定'}
                          </button>

                          <input
                            ref={uploadInputRef}
                            type="file"
                            onChange={handleFilePicked}
                            className="hidden"
                          />
                          <button
                            type="button"
                            disabled={remoteReadOnly || remoteUploading || remoteFilesLoading || !remotePath}
                            onClick={() => uploadInputRef.current?.click()}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#1A85FF] text-white font-medium hover:bg-[#1474E6] disabled:opacity-40"
                            title={remoteReadOnly ? '请先解锁上传' : !remotePath ? '请先读取远程目录' : '选择本地文件上传到当前目录'}
                          >
                            <Upload className="w-3.5 h-3.5" />
                            {remoteUploading ? '上传中...' : '上传本地文件'}
                          </button>
                        </div>
                      </div>

                      {remoteFilesError && (
                        <div className="px-4 py-2.5 bg-red-50 border-b border-red-200 text-red-700">
                          {remoteFilesError}
                        </div>
                      )}

                      {remoteFilesLoading ? <div className="p-10 text-center text-slate-500">正在读取目录…</div> : !remotePath ? (
                        <div className="py-12 text-center text-slate-400 space-y-3">
                          <div>点击下方按钮后才会通过 SSH 读取目录。上传前需解锁，单个文件上限 10 MB。</div>
                          <button
                            type="button"
                            onClick={() => loadRemoteDir(remotePathInput || undefined)}
                            className="px-4 py-2 rounded-lg bg-[#1A85FF] text-white font-medium hover:bg-[#1474E6]"
                          >
                            连接并读取远程目录
                          </button>
                        </div>
                      ) : remoteFiles.length === 0 && !remoteFilesLoading ? (
                        <div className="py-10 text-center text-slate-400">当前目录为空。</div>
                      ) : (
                        <div className="divide-y divide-slate-100 max-h-[360px] overflow-y-auto">
                          {remoteFiles.map((f) => (
                            <div
                              key={f.path}
                              onClick={() => (f.is_dir ? loadRemoteDir(f.path) : openRemoteFilePreview(f.path))}
                              className="px-4 py-2 flex items-center justify-between gap-3 hover:bg-slate-50 cursor-pointer group"
                            >
                              <div className="flex items-center gap-2.5 min-w-0 flex-1">
                                {f.is_dir ? (
                                  <FolderOpen className="w-4 h-4 text-[#1A85FF] shrink-0" />
                                ) : (
                                  <FileText className="w-4 h-4 text-slate-400 shrink-0" />
                                )}
                                <span className={`mono truncate ${f.is_dir ? 'font-medium text-slate-900' : 'text-slate-700'}`}>
                                  {f.name}
                                </span>
                              </div>
                              <div className="flex items-center gap-3 shrink-0 mono text-[11px] text-slate-400">
                                {!f.is_dir && (
                                  <div className="flex items-center gap-1 font-sans">
                                    <button
                                      type="button"
                                      onClick={(e) => { e.stopPropagation(); openRemoteFilePreview(f.path); }}
                                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 bg-white text-slate-600 hover:text-[#1A85FF] hover:border-[#1A85FF]"
                                      title="只读预览文件/日志末尾"
                                    >
                                      <Eye className="w-3 h-3" /> 预览
                                    </button>
                                    <button
                                      type="button"
                                      disabled={remoteDownloadingPath === f.path}
                                      onClick={(e) => { e.stopPropagation(); downloadRemoteFile(f.path); }}
                                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-200 bg-white text-slate-600 hover:text-[#1A85FF] hover:border-[#1A85FF] disabled:opacity-40"
                                      title="下载到本地"
                                    >
                                      <Download className="w-3 h-3" /> {remoteDownloadingPath === f.path ? '下载中' : '下载'}
                                    </button>
                                  </div>
                                )}
                                <span className="hidden sm:inline">{f.mode}</span>
                                <span className="w-16 text-right">{f.is_dir ? '-' : fmtBytes(f.size)}</span>
                                <span className="hidden md:inline w-28 text-right">{f.modified_at}</span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>

                    {/* 上传记录 */}
                    <div className="bg-white border border-slate-200 rounded-xl p-4 space-y-3">
                      <div className="flex items-center justify-between">
                        <span className="text-sm font-semibold">上传记录</span>
                        <button
                          type="button"
                          onClick={loadUploadHistory}
                          className="inline-flex items-center gap-1 text-slate-500 hover:text-slate-800"
                        >
                          <RefreshCw className="w-3 h-3" /> 刷新
                        </button>
                      </div>
                      {remoteUploads.length === 0 ? (
                        <div className="text-slate-400 py-3 text-center border border-dashed border-slate-200 rounded-lg">
                          暂无上传记录
                        </div>
                      ) : (
                        <div className="divide-y divide-slate-100">
                          {remoteUploads.map((rec) => (
                            <div key={rec.id} className="py-2 flex flex-wrap items-center justify-between gap-2">
                              <div className="min-w-0 flex-1">
                                <div className="flex items-center gap-2">
                                  <span className="font-medium text-slate-900 truncate">{rec.filename}</span>
                                  <span className={`px-1.5 py-0.5 rounded text-[10px] font-medium ${rec.status === 'success' ? 'bg-emerald-50 text-emerald-700' : 'bg-red-50 text-red-700'}`}>
                                    {rec.status === 'success' ? '成功' : '失败'}
                                  </span>
                                  <span className="mono text-[11px] text-slate-400">{fmtBytes(rec.size_bytes)}</span>
                                </div>
                                <div className="mono text-[11px] text-slate-400 truncate">
                                  {rec.remote_path}{rec.sha256 ? ` · SHA256:${rec.sha256.slice(0, 12)}` : ''}
                                </div>
                                {rec.error && <div className="text-[11px] text-red-600 mt-0.5">{rec.error}</div>}
                              </div>
                              <span className="mono text-[11px] text-slate-400 shrink-0">
                                {rec.created_at.slice(0, 19).replace('T', ' ')}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })()}

              {activeTopTab !== 'pubkeys' && activeTopTab !== 'sftp' && hostSubTab === 'policy' && (() => {
                const authModeText =
                  sshPolicy.auth_mode === 'key_only'
                    ? '仅密钥登录'
                    : sshPolicy.auth_mode === 'password_only'
                      ? '仅密码登录'
                      : '密钥 + 密码';
                const authOk = sshPolicy.auth_mode === 'key_only';
                const rootText =
                  sshPolicy.permit_root_login === 'no'
                    ? '禁止 Root 登录 (no)'
                    : sshPolicy.permit_root_login === 'prohibit-password'
                      ? 'Root 仅密钥 (prohibit-password)'
                      : '允许 Root 密码登录 (yes)';
                const rootOk = sshPolicy.permit_root_login !== 'yes';
                const portOk = sshPolicy.port !== 22;
                const hardenCmd = `# 1. 备份配置\nsudo cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak\n# 2. 按需编辑（推荐 PasswordAuthentication no + PermitRootLogin prohibit-password）\nsudo nano /etc/ssh/sshd_config\n# 3. 校验语法无误后再重载（请保持当前终端不要关闭）\nsudo sshd -t && sudo systemctl reload sshd`;
                return (
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
                  <div className="lg:col-span-7 bg-white border border-slate-200 rounded-xl p-5 space-y-4 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-semibold text-slate-900">SSHD 安全基线核对</span>
                        <span className="px-2 py-0.5 rounded-full bg-slate-100 text-slate-600 text-[11px] font-medium">
                          只读核对 · 不修改服务器
                        </span>
                      </div>
                      <button
                        type="button"
                        disabled={liveSshdLoading}
                        onClick={async () => {
                          setLiveSshdLoading(true);
                          try {
                            const r = await apiFetch<{ policy: SshPolicy; raw_config?: string; message?: string }>(`/api/v1/servers/${activeHost.id}/ssh-config?live=1`);
                            if (!stillCurrent()) return;
                            setSshPolicy(r.policy);
                            setLiveSshdRaw(r.raw_config || '');
                            notify(r.message || '已读取服务器配置');
                          } catch (e: any) {
                            notify(e.message || '读取服务器配置失败');
                          } finally {
                            setLiveSshdLoading(false);
                          }
                        }}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white text-xs font-medium disabled:opacity-50"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${liveSshdLoading ? 'animate-spin' : ''}`} />
                        {liveSshdLoading ? '读取中…' : '读取服务器实时配置'}
                      </button>
                    </div>

                    <p className="text-slate-500 leading-5">
                      为防止误改 <span className="mono">sshd_config</span> 导致失联，本页为<strong>只读体检视图</strong>。点击右上角可读取服务器当前实际生效参数并与安全基线对比。
                    </p>

                    <div className="border border-slate-200/90 rounded-xl divide-y divide-slate-100 overflow-hidden">
                      <div className="px-4 py-3 flex items-center justify-between gap-3 bg-slate-50/70 text-[11px] font-medium text-slate-500">
                        <span>检查项</span>
                        <span>当前状态 / 推荐基线</span>
                      </div>
                      <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-medium text-slate-800">登录认证方式</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">推荐基线：仅密钥登录（关闭密码暴力破解面）</div>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-slate-800">{authModeText}</span>
                          <span className={`px-2 py-0.5 rounded-md text-[11px] font-medium ${authOk ? 'bg-emerald-50 text-emerald-700' : 'bg-amber-50 text-amber-700'}`}>
                            {authOk ? '符合基线' : '建议加固'}
                          </span>
                        </div>
                      </div>
                      <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-medium text-slate-800">Root 登录策略</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">推荐基线：禁止 Root 或仅允许密钥登录</div>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-slate-800">{rootText}</span>
                          <span className={`px-2 py-0.5 rounded-md text-[11px] font-medium ${rootOk ? 'bg-emerald-50 text-emerald-700' : 'bg-red-50 text-red-700'}`}>
                            {rootOk ? '符合基线' : '风险较高'}
                          </span>
                        </div>
                      </div>
                      <div className="px-4 py-3 flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <div className="font-medium text-slate-800">SSH 监听端口</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">使用非默认 22 端口可显著减少公网扫描日志</div>
                        </div>
                        <div className="flex items-center gap-2">
                          <span className="mono font-medium text-slate-800">{sshPolicy.port}</span>
                          <span className={`px-2 py-0.5 rounded-md text-[11px] font-medium ${portOk ? 'bg-emerald-50 text-emerald-700' : 'bg-slate-100 text-slate-600'}`}>
                            {portOk ? '非默认端口' : '默认 22'}
                          </span>
                        </div>
                      </div>
                    </div>

                    {sshPolicy.auth_mode === 'password_only' && sshPolicy.permit_root_login === 'prohibit-password' && (
                      <div className="bg-red-50 border border-red-200 text-red-700 rounded-lg p-3 text-xs">
                        <strong>策略冲突：</strong>「仅密码登录」与「Root 仅密钥」同时开启将导致 <span className="mono">root</span> 无法登录。
                      </div>
                    )}

                    <div className="rounded-xl bg-slate-50 border border-slate-200/80 p-3.5 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-700">如需调整：安全手动修改参考步骤</span>
                        <button
                          type="button"
                          onClick={() => copyText(hardenCmd, '已复制安全修改参考命令')}
                          className="inline-flex items-center gap-1 text-[#1A85FF] hover:underline font-medium"
                        >
                          <Copy className="w-3 h-3" /> 复制命令
                        </button>
                      </div>
                      <pre className="mono text-[11px] text-slate-600 leading-5 whitespace-pre-wrap m-0">{hardenCmd}</pre>
                    </div>
                  </div>

                  {/* 右侧：线上全部生效配置（只读） */}
                  <div className="lg:col-span-5 bg-white border border-slate-200 rounded-xl overflow-hidden text-xs flex flex-col">
                    <div className="px-4 py-2.5 border-b border-slate-200 flex items-center justify-between gap-2 bg-slate-50/70">
                      <span className="font-semibold text-slate-800 shrink-0">/etc/ssh/sshd_config（只读）</span>
                      {liveSshdRaw ? (
                        <input
                          value={liveSshdFilter}
                          onChange={(e) => setLiveSshdFilter(e.target.value)}
                          placeholder="搜索原文件..."
                          className="mono px-2 py-1 rounded border border-slate-200 bg-white text-[11px] outline-none focus:border-[#1A85FF] w-36"
                        />
                      ) : (
                        <span className="mono text-[11px] text-slate-400">原文件</span>
                      )}
                    </div>
                    {liveSshdRaw ? (() => {
                      const kw = liveSshdFilter.trim().toLowerCase();
                      const shown = kw
                        ? liveSshdRaw.split('\n').filter((l) => l.toLowerCase().includes(kw)).join('\n')
                        : liveSshdRaw;
                      return (
                        <pre className="mono text-[12px] leading-6 p-4 bg-[#0D1D2F] text-slate-100 m-0 overflow-auto max-h-[460px] whitespace-pre-wrap">
                          {shown || '（无匹配项）'}
                        </pre>
                      );
                    })() : (
                      <div className="p-6 text-center text-slate-400 min-h-[210px] flex flex-col items-center justify-center gap-2">
                        <span>点击左侧「读取服务器实时配置」查看全部生效参数</span>
                      </div>
                    )}
                  </div>
                </div>
                );
              })()}
            </div>
          </div>
        ) : (
          /* 默认 Vaults 视图：左侧白色导航 + 右侧浅灰蓝主工作区 */
          <>
            <aside className={(collapsed?'w-16':'w-48')+' shrink-0 bg-white border-r border-slate-200 px-2.5 py-2 flex flex-col gap-0.5'}>
            <div className="flex-1 min-h-0 overflow-y-auto -mx-1 px-1 flex flex-col gap-0.5">
              {sidebarGroups.map(group => (
                <div key={group.title} className="flex flex-col gap-0.5">
                  {!collapsed && <div className="px-3 pt-2.5 pb-1 text-[10px] font-semibold tracking-wider text-slate-400 select-none">{group.title}</div>}
                  {group.keys.map(key => {
                    const it = sidebarItems.find(item => item.key === key);
                    return it ? navButton(it) : null;
                  })}
                </div>
              ))}
            </div>
            <div className="border-t border-slate-100 pt-2 flex flex-col gap-0.5">
              {sidebarItems.filter(it => it.key === 'settings').map(it => navButton(it))}
            </div>
            <div className="border-t border-slate-100 pt-2 text-xs text-slate-400 px-3 flex items-center gap-2" title="数据保存在本机">
              <ShieldCheck size={15}/>{!collapsed && '数据保存在本机'}
            </div>
            {!desktop && <button className="kd-toggle" onClick={()=>askConfirm({title:'退出登录',message:'终端、端口转发和传输任务都将中断。',confirmText:'退出',onConfirm:logout})}>退出{!collapsed && '登录'}</button>}
          </aside>
          <main className="flex-1 min-w-0 flex flex-col overflow-hidden">

            {nav === 'settings' && (
              <SettingsView
                onOpenBackup={() => setNav('backup')}
                onOpenLogs={() => { setNav('logs'); void loadAll(); }}
              />
            )}
            {nav==='workspaces'&&<Workspaces storage={'kd_workspaces_v1_'+user.id} current={openTabs.flatMap(t=>t.snapshot?[t.snapshot]:[])}
                  temporary={new Set(openTabs.flatMap(t=>t.temporary?[t.temporary.id]:[]))} servers={servers}
                  restore={restoreWorkspace} ask={askConfirm} notify={notify}/>}
                {nav==='hosts' && <Hosts servers={servers} items={filteredServers} groups={groups} group={selectedGroup}
              selectGroup={setSelectedGroup} rename={g=>setRenamingGroup({oldName:g,newName:g})}
              add={openNewHostModal} edit={openEditHostModal} connect={openTerminalTab} manage={openHostTab}
              openSftp={s => { setSelectedHostId(s.id); setLegacyFiles(false); setActiveTopTab('sftp'); }}
              openPubkeys={s => { setSelectedHostId(s.id); setHostSubTab('keys'); setActiveTopTab('pubkeys'); }}
              remove={handleDeleteHost}
              pin={async s=>{
                try{
                  await apiFetch('/api/v1/servers/'+s.id+'/pin',{method:'PATCH',body:JSON.stringify({is_pinned:!s.is_pinned})});
                  setServers(prev=>prev.map(h=>h.id===s.id?{...h,is_pinned:!s.is_pinned}:h));
                }catch(e:any){notify(e.message);}
              }}
              local={openLocalTerminalTab} importConfig={async ()=>{
                try {
                  const r=await apiFetch<{imported:number;message?:string}>('/api/v1/servers/import-ssh-config',{method:'POST'});
                  notify(r.message || '已导入 '+r.imported+' 台主机');
                  if(r.imported){clearFilters();void loadAll();}
                }catch(e:any){notify(e.message);}
              }}
              list={viewMode==='list'} changeView={setViewMode} query={searchText} setQuery={setSearchText}
              selected={selectedHostId} select={setSelectedHostId} pinned={pinnedOnly} togglePin={()=>setPinnedOnly(v=>!v)}
              env={envFilter} setEnv={setEnvFilter} clear={clearFilters} retry={loadAll}
              openPicker={()=>{setPaletteQuery(searchText);setShowPalette(true);}} error={hostError} loading={loadingHosts} recent={recent} color={hostColor}
              batchUpdate={(ids,patch)=>{void handleBatchUpdateHosts(ids,patch);}} batchRemove={handleBatchDeleteHosts}/>}
            {nav === 'keychain' && (
              <KeychainView
                keys={keys}
                localKeys={localKeys}
                localKeysDir={localKeysDir}
                localKeysRefreshing={localKeysRefreshing}
                servers={servers}
                joinLocalKeyPath={joinLocalKeyPath}
                onRefreshLocalKeys={refreshLocalKeys}
                onReload={loadAll}
                onNotify={notify}
                onCopyText={copyText}
                onRevealKey={revealKey}
                onCopyForAi={(k) => {
                  const matched = servers.find((s) => s.key_id === k.id);
                  setCopyAiModal({ key: k, serverId: matched?.id || servers[0]?.id || '', busy: false, confirmLongTerm: false });
                }}
                onDeployManaged={(k) => {
                  setDeployTrigger({ seq: Date.now(), source: 'managed', managedKeyId: k.id });
                  showRemote('pubkeys');
                }}
                onDeployLocal={(lk) => {
                  setDeployTrigger({ seq: Date.now(), source: 'local', localKeyName: lk.name });
                  showRemote('pubkeys');
                }}
                onAskConfirm={askConfirm}
              />
            )}

              {nav === 'snippets' && (() => {
                const openNewSnippet = () => {
                  setEditingSnippetId(null);
                  setSnName('');
                  setSnCommand('');
                  setSnCategory(selectedSnippetCategory !== 'all' ? selectedSnippetCategory : '常规运维');
                  setSnCategoryOpen(false);
                  setSnRisk('safe');
                  setSnDesc('');
                  setShowSnippetModal(true);
                };
                const activeCat =
                  selectedSnippetCategory === 'all' ||
                  snippetCategories.some(([c]) => c === selectedSnippetCategory)
                    ? selectedSnippetCategory
                    : 'all';
                const filteredSnippets = snippets.filter((sn) => {
                  const cat = (sn.category || '常规运维').trim() || '常规运维';
                  if (activeCat !== 'all' && cat !== activeCat) return false;
                  const q = snippetQuery.trim().toLowerCase();
                  if (!q) return true;
                  return (
                    sn.name.toLowerCase().includes(q) ||
                    sn.command.toLowerCase().includes(q) ||
                    cat.toLowerCase().includes(q)
                  );
                });

                return (
                  <>
                    {/* Termius 风格顶部工具栏 */}
                    <div className="bg-white border-b border-slate-200 px-4 py-2 flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={openNewSnippet}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-xs font-medium text-slate-800"
                        >
                          <Plus className="w-3.5 h-3.5" /> 新建命令
                        </button>
                        <button
                          type="button"
                          onClick={() => setShowShellHistory((v) => !v)}
                          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                            showShellHistory ? 'bg-[#E8F2FF] text-[#0B5ED7]' : 'hover:bg-slate-100 text-slate-700'
                          }`}
                        >
                          <Clock className="w-3.5 h-3.5" /> 命令执行记录
                        </button>
                      </div>
                      <div className="flex items-center gap-2 text-slate-500">
                        <div className="relative">
                          <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-400" />
                          <input
                            value={snippetQuery}
                            onChange={(e) => setSnippetQuery(e.target.value)}
                            placeholder="搜索命令名称或内容"
                            className="pl-7 pr-2.5 py-1.5 rounded-lg bg-slate-100 border border-transparent focus:border-[#1A85FF] focus:bg-white text-xs text-slate-800 outline-none w-44"
                          />
                        </div>
                        <button
                          type="button"
                          onClick={() => setSnippetViewMode('grid')}
                          className={`p-1.5 rounded ${snippetViewMode === 'grid' ? 'bg-slate-200 text-slate-900' : 'hover:bg-slate-100'}`}
                        >
                          <LayoutGrid className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setSnippetViewMode('list')}
                          className={`p-1.5 rounded ${snippetViewMode === 'list' ? 'bg-slate-200 text-slate-900' : 'hover:bg-slate-100'}`}
                        >
                          <List className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>

                    <div className="flex-1 overflow-y-auto p-6 space-y-6">
                      <div className="space-y-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="text-xs font-semibold text-slate-700">常用命令</div>
                          {snippetCategories.length > 0 && (
                            <div className="flex flex-wrap items-center gap-1.5 text-xs">
                              <button
                                type="button"
                                onClick={() => setSelectedSnippetCategory('all')}
                                className={`px-2.5 py-1 rounded-lg transition-colors ${
                                  activeCat === 'all'
                                    ? 'bg-[#0F1E30] text-white font-medium'
                                    : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-50'
                                }`}
                              >
                                全部 <span className="opacity-70">{snippets.length}</span>
                              </button>
                              {snippetCategories.map(([cat, count]) => (
                                <button
                                  key={cat}
                                  type="button"
                                  onClick={() => setSelectedSnippetCategory(cat)}
                                  className={`px-2.5 py-1 rounded-lg transition-colors ${
                                    activeCat === cat
                                      ? 'bg-[#0F1E30] text-white font-medium'
                                      : 'bg-white border border-slate-200 text-slate-600 hover:bg-slate-50'
                                  }`}
                                >
                                  {cat} <span className="opacity-70">{count}</span>
                                </button>
                              ))}
                            </div>
                          )}
                        </div>
                        {filteredSnippets.length === 0 ? (
                          <div className="bg-white border border-dashed border-slate-300 rounded-xl p-8 text-center text-xs text-slate-400">
                            暂无匹配的命令。点击左上角「+ 新建命令」创建。
                          </div>
                        ) : snippetViewMode === 'grid' ? (
                          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
                            {filteredSnippets.map((sn) => (
                              <div
                                key={sn.id}
                                onClick={() => copyText(sn.command, `已复制「${sn.name}」`)}
                                onContextMenu={(e) => {
                                  e.preventDefault();
                                  e.stopPropagation();
                                  setSnippetMenu({ snippet: sn, x: e.clientX, y: e.clientY });
                                }}
                                title={`${sn.name}\n${sn.command}\n左键复制 · 右键菜单`}
                                className="group relative flex items-center gap-3 p-3 rounded-xl bg-white border border-slate-200 hover:border-slate-300 cursor-pointer transition"
                              >
                                <div className={`w-9 h-9 rounded-lg text-white flex items-center justify-center shrink-0 ${sn.risk_level === 'danger' ? 'bg-red-600' : 'bg-[#0B3D91]'}`}>
                                  <Braces className="w-4 h-4" />
                                </div>
                                <div className="min-w-0 flex-1">
                                  <div className="flex items-center gap-1.5 flex-wrap">
                                    <span className="text-xs font-semibold text-slate-900 break-words leading-snug">{sn.name}</span>
                                    {sn.risk_level === 'danger' && (
                                      <span className="shrink-0 px-1.5 py-0.5 rounded bg-red-50 border border-red-200 text-red-600 text-[10px] font-medium">
                                        高危
                                      </span>
                                    )}
                                  </div>
                                  <div className="mono text-[11px] text-slate-400 truncate mt-0.5">{sn.command}</div>
                                </div>
                                <div className="absolute right-2 top-1/2 -translate-y-1/2 flex items-center gap-0.5 bg-white/95 backdrop-blur-sm border border-slate-200/80 shadow-sm rounded-lg px-1 py-0.5 opacity-0 group-hover:opacity-100 transition">
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      setRunSnippetTarget(sn);
                                      }}
                                    className="p-1.5 rounded-lg text-slate-400 hover:text-[#1A85FF] hover:bg-blue-50"
                                    title="选择服务器运行"
                                  >
                                    <Play className="w-3.5 h-3.5" />
                                  </button>
                                  <button
                                    type="button"
                                    onClick={(e) => { e.stopPropagation(); openEditSnippet(sn); }}
                                    className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 hover:bg-slate-100"
                                    title="编辑命令"
                                  >
                                    <Pencil className="w-3.5 h-3.5" />
                                  </button>
                                </div>
                              </div>
                            ))}
                          </div>
                        ) : (
                          <div className="bg-white border border-slate-200 rounded-xl overflow-hidden divide-y divide-slate-100 text-xs">
                            {filteredSnippets.map((sn) => (
                              <div
                                key={sn.id}
                                onContextMenu={(e) => {
                                  e.preventDefault();
                                  e.stopPropagation();
                                  setSnippetMenu({ snippet: sn, x: e.clientX, y: e.clientY });
                                }}
                                className="px-4 py-2.5 flex items-center justify-between gap-3 hover:bg-slate-50"
                              >
                                <div className="flex items-center gap-3 min-w-0 flex-1">
                                  <div className={`w-7 h-7 rounded-md text-white flex items-center justify-center shrink-0 ${sn.risk_level === 'danger' ? 'bg-red-600' : 'bg-[#0B3D91]'}`}>
                                    <Braces className="w-3.5 h-3.5" />
                                  </div>
                                  <span className="font-semibold text-slate-900 shrink-0">{sn.name}</span>
                                  {sn.risk_level === 'danger' && (
                                    <span className="shrink-0 px-1.5 py-0.5 rounded bg-red-50 border border-red-200 text-red-600 text-[10px] font-medium">
                                      高危
                                    </span>
                                  )}
                                  <span className="mono text-slate-400 truncate">{sn.command}</span>
                                </div>
                                <div className="flex items-center gap-3 shrink-0">
                                  <button type="button" onClick={() => copyText(sn.command, `已复制「${sn.name}」`)} className="text-[#1A85FF] font-medium">复制</button>
                                  <button type="button" className="text-blue-600" onClick={()=>setRunSnippetTarget(sn)}>运行</button>
                            <button type="button" onClick={() => openEditSnippet(sn)} className="text-slate-500 hover:text-slate-900">编辑</button>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>

                      {showShellHistory && (
                        <div className="space-y-2.5">
                          <div className="text-xs font-semibold text-slate-700">命令执行记录</div>
                          <div className="bg-white border border-slate-200 rounded-xl divide-y divide-slate-100 text-xs">
                            {history.length === 0 ? (
                              <div className="p-6 text-center text-slate-400">暂无命令历史记录</div>
                            ) : (
                              history.slice(0, 30).map((h) => (
                                <div key={h.id} className="px-4 py-2.5 flex items-center justify-between gap-3 hover:bg-slate-50">
                                  <span title={new Date(h.created_at).toLocaleString()}>{h.server_name}</span>
                            <span className="mono text-slate-700 truncate flex-1">{h.command}</span>
                            <span className={h.exit_code===0?'text-emerald-700':'text-red-700'}>退出码 {h.exit_code} · {h.duration_ms} ms</span>
                                  <button type="button" onClick={() => copyText(h.command, '已复制历史命令')} className="text-[#1A85FF] shrink-0">复制</button>
                                </div>
                              ))
                            )}
                          </div>
                        </div>
                      )}
                    </div>
                  </>
                );
              })()}

              {nav === 'backup' && (
                <div className="flex-1 overflow-y-auto p-6 grid grid-cols-1 md:grid-cols-2 gap-5 items-start content-start w-full max-w-6xl">
                  <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="text-sm font-semibold">导出加密配置备份</div>
                      {lastBackupInfo && (
                        <span className="text-[11px] text-slate-400 truncate" title={lastBackupInfo.filename}>
                          上次导出：{new Date(lastBackupInfo.at).toLocaleString()}
                        </span>
                      )}
                    </div>
                  <p className="text-xs leading-5 text-slate-600">包含主机配置、密钥引用、命令模板，以及本机偏好（工作空间布局、端口转发规则、终端外观）。密码和私钥不会导出，请另行妥善保管；偏好恢复后需重启应用生效。</p>
                    <input type="password" value={backupPass} onChange={(e) => setBackupPass(e.target.value)} placeholder="备份口令（至少 8 个字符）" className="w-full px-3 py-2 rounded-lg border border-slate-200 text-xs" />
                    <input type="password" value={backupPassConfirm} onChange={(e) => setBackupPassConfirm(e.target.value)} placeholder="再次输入备份口令以确认" className="w-full px-3 py-2 rounded-lg border border-slate-200 text-xs" />
                    {backupPassConfirm && backupPass !== backupPassConfirm && (
                      <div className="text-[11px] text-red-600">两次输入的备份口令不一致</div>
                    )}
                    <button
                      disabled={!backupPass || backupPass.trim().length < 8 || backupPass !== backupPassConfirm}
                      onClick={async () => {
                        if (backupPass !== backupPassConfirm) return notify('两次输入的备份口令不一致');
                        try {
                          const readStored = (key: string) => { try { return JSON.parse(localStorage.getItem(key) || 'null'); } catch { return null; } };
                          const preferences = {
                            forwards: readStored('kd_forwards_v1_' + user.id),
                            workspaces: readStored('kd_workspaces_v1_' + user.id),
                            appearance: readStored('kd_terminal_appearance'),
                          };
                          const r = await apiFetch<{ filename: string; bundle: string }>('/api/v1/backup/export', { method: 'POST', body: JSON.stringify({ passphrase: backupPass, preferences }) });
                          setBackupPass(''); setBackupPassConfirm(''); setExportedBundle(r.bundle);
                          const fname = r.filename || 'keydeck-backup.kdbak';
                          setExportedFilename(fname);
                          const info = { filename: fname, at: new Date().toISOString() };
                          setLastBackupInfo(info);
                          try { localStorage.setItem('kd_last_backup_v1', JSON.stringify(info)); } catch {}
                          notify(`已生成 ${fname}`);
                        } catch (e: any) { notify(e.message); }
                      }}
                      className="px-4 py-2 rounded-lg bg-[#1A85FF] text-white text-xs font-medium disabled:opacity-50"
                    >
                      导出
                    </button>
                    {exportedBundle && (
                      <div className="space-y-2">
                        <textarea readOnly value={exportedBundle} className="mono w-full h-24 p-2 rounded border border-slate-200 text-xs" />
                        <div className="flex gap-2 text-xs">
                          <button
                            type="button"
                            onClick={() => copyText(exportedBundle, '已复制加密备份内容')}
                            className="px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50"
                          >
                            复制内容
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              const blob = new Blob([exportedBundle], { type: 'text/plain;charset=utf-8' });
                              const url = URL.createObjectURL(blob);
                              const a = document.createElement('a');
                              a.href = url;
                              a.download = exportedFilename;
                              a.click();
                              URL.revokeObjectURL(url);
                              notify(`已下载 ${exportedFilename}`);
                            }}
                            className="px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50"
                          >
                            下载文件
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                  <div className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
                    <div className="text-sm font-semibold">导入配置备份</div>
                  {restoreReport && (
                    <div role="status" className="flex flex-wrap items-center gap-2 text-xs p-3 text-blue-800 bg-blue-50 rounded-lg leading-5">
                      <span>{restoreReport}</span>
                      {restoreNeedsReload && (
                        <button type="button" className="kd-action" onClick={() => window.location.reload()}>重新加载以应用偏好</button>
                      )}
                    </div>
                  )}
                    <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 text-xs font-medium cursor-pointer w-fit">
                      <Upload className="w-3.5 h-3.5" /> 选择本地备份文件
                      <input
                        type="file"
                        accept=".kdbak,.json,.txt"
                        className="hidden"
                        onChange={async (e) => {
                          const file = e.target.files?.[0];
                          e.target.value = '';
                          if (!file) return;
                          setImportBundle(await file.text());
                          notify(`已读取备份文件：${file.name}`);
                        }}
                      />
                    </label>
                    <textarea value={importBundle} onChange={(e) => setImportBundle(e.target.value)} placeholder="或在此粘贴备份内容..." className="mono w-full h-24 p-2 rounded border border-slate-200 text-xs" />
                    <input type="password" value={importPass} onChange={(e) => setImportPass(e.target.value)} placeholder="解密口令" className="w-full px-3 py-2 rounded-lg border border-slate-200 text-xs" />
                    <button
                      disabled={importPreviewBusy || !importBundle.trim() || !importPass}
                      onClick={async () => {
                        setImportPreviewBusy(true);
                        setRestoreReport('');
                        try {
                          const p = await apiFetch<{
                            imported_servers: number;
                            skipped_servers: number;
                            missing_credentials: number;
                            imported_snippets: number;
                            skipped_snippets: number;
                            local_preferences?: { forwards?: unknown; workspaces?: unknown; appearance?: unknown } | null;
                          }>('/api/v1/backup/import', {
                            method: 'POST',
                            body: JSON.stringify({ bundle: importBundle, passphrase: importPass, preview: true }),
                          });
                          askConfirm({
                            title: '确认导入配置备份',
                            message:
                              `预览结果（仅新增不覆盖已有项）：\n` +
                              `• 主机：新增 ${p.imported_servers} 台，跳过同名 ${p.skipped_servers} 台${p.missing_credentials ? `（其中 ${p.missing_credentials} 台需后续补充登录凭据）` : ''}\n` +
                              `• 常用命令：新增 ${p.imported_snippets} 条，跳过重复 ${p.skipped_snippets} 条\n` +
                              (p.local_preferences ? `• 本地偏好：包含工作空间 / 转发规则 / 终端外观（恢复后重启应用生效）\n` : '') +
                              `\n确认写入当前配置库？`,
                            confirmText: '确认写入恢复',
                            onConfirm: async () => {
                              try {
                                const r = await apiFetch<{ imported_servers: number; skipped_servers: number; missing_credentials: number; imported_snippets: number; skipped_snippets: number; local_preferences?: { forwards?: unknown; workspaces?: unknown; appearance?: unknown } | null }>('/api/v1/backup/import', {
                                  method: 'POST',
                                  body: JSON.stringify({ bundle: importBundle, passphrase: importPass }),
                                });
                                setImportPass('');
                                let prefNote = '';
                                let restoredPrefs = 0;
                                if (r.local_preferences && typeof r.local_preferences === 'object') {
                                  try {
                                    if (r.local_preferences.forwards != null) { localStorage.setItem('kd_forwards_v1_' + user.id, JSON.stringify(r.local_preferences.forwards)); restoredPrefs++; }
                                    if (r.local_preferences.workspaces != null) { localStorage.setItem('kd_workspaces_v1_' + user.id, JSON.stringify(r.local_preferences.workspaces)); restoredPrefs++; }
                                    if (r.local_preferences.appearance != null) { localStorage.setItem('kd_terminal_appearance', JSON.stringify(r.local_preferences.appearance)); restoredPrefs++; }
                                  } catch { /* 偏好写入失败不影响主机恢复结果 */ }
                                  if (restoredPrefs) prefNote = ` 已恢复 ${restoredPrefs} 组本地偏好，重新加载后生效。`;
                                }
                                setRestoreNeedsReload(restoredPrefs > 0);
                                setRestoreReport(`主机导入 ${r.imported_servers} 台，跳过 ${r.skipped_servers} 台，${r.missing_credentials} 台需补充凭据。命令导入 ${r.imported_snippets} 条，跳过 ${r.skipped_snippets} 条。${prefNote}`);
                                loadAll();
                              } catch (e: any) { notify(e.message); }
                            },
                          });
                        } catch (e: any) {
                          notify(e.message);
                        } finally {
                          setImportPreviewBusy(false);
                        }
                      }}
                      className="px-4 py-2 rounded-lg border border-slate-200 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
                    >
                      {importPreviewBusy ? '正在解析预览…' : '预览并导入恢复'}
                    </button>
                  </div>
                </div>
              )}

              {nav === 'logs' && (
                <div className="flex-1 overflow-y-auto bg-[#F1F5F9] px-6 py-4">
                  {/* 顶部筛选栏 */}
                  <div className="flex flex-wrap items-center gap-2.5 mb-4">
                    <div className="relative w-60">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        value={logsSearch}
                        onChange={(e) => setLogsSearch(e.target.value)}
                        placeholder="在最近 80 条中搜索主机、操作、IP"
                        className="w-full h-8 pl-8 pr-7 rounded-lg bg-white border border-slate-200/90 text-xs text-slate-700 placeholder:text-slate-400 focus:outline-none focus:border-blue-400"
                      />
                      {logsSearch && (
                        <button
                          type="button"
                          onClick={() => setLogsSearch('')}
                          className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>

                    {/* 分类筛选 */}
                    <div className="inline-flex items-center bg-white border border-slate-200/90 rounded-lg p-0.5 text-xs">
                      {(
                        [
                          ['all', '全部'],
                          ['terminal', '终端'],
                          ['server', '主机'],
                          ['key', '密钥'],
                          ['file', '文件'],
                          ['policy', '策略'],
                          ['other', '其他'],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setLogsCategory(k)}
                          className={`px-2.5 py-1 rounded-md transition-colors ${
                            logsCategory === k
                              ? 'bg-[#0F1E30] text-white font-medium'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>

                    {/* 状态筛选 */}
                    <div className="inline-flex items-center bg-white border border-slate-200/90 rounded-lg p-0.5 text-xs">
                      {(
                        [
                          ['all', '全部状态'],
                          ['success', '成功'],
                          ['error', '异常'],
                        ] as const
                      ).map(([k, label]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setLogsStatus(k)}
                          className={`px-2.5 py-1 rounded-md transition-colors ${
                            logsStatus === k
                              ? 'bg-[#0F1E30] text-white font-medium'
                              : 'text-slate-600 hover:text-slate-900'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>

                    <div className="ml-auto flex items-center gap-2 text-xs text-slate-400">
                      <span>{filteredAudits.length} 条</span>
                      {(logsSearch || logsCategory !== 'all' || logsStatus !== 'all') && (
                        <button
                          type="button"
                          onClick={() => {
                            setLogsSearch('');
                            setLogsCategory('all');
                            setLogsStatus('all');
                          }}
                          className="text-blue-600 hover:text-blue-700 font-medium"
                        >
                          重置
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Termius 风格外部表头 */}
                  <div className="grid grid-cols-[150px_minmax(220px,1.2fr)_minmax(220px,1.2fr)_88px] items-center gap-4 px-5 pb-2.5 mb-3 border-b border-slate-200/80 text-[12px] font-medium text-slate-500 select-none">
                    <button
                      type="button"
                      onClick={() => setLogsSortDesc((v) => !v)}
                      className="inline-flex items-center gap-1.5 hover:text-slate-800 transition-colors text-left w-fit"
                      title={logsSortDesc ? '当前：最新在前，点击切换' : '当前：最早在前，点击切换'}
                    >
                      <span>日期</span>
                      <ArrowUpDown className="w-3.5 h-3.5 text-slate-400" />
                    </button>
                    <div>操作</div>
                    <div>主机 / 目标</div>
                    <div className="text-right">状态</div>
                  </div>

                  {/* 白色圆角卡片列表 */}
                  <div className="bg-white rounded-xl border border-slate-200/80 divide-y divide-slate-100 overflow-hidden">
                    {filteredAudits.length === 0 ? (
                      <div className="py-16 text-center text-xs text-slate-400">
                        {audits.length === 0 ? '暂无日志记录' : '没有符合筛选条件的日志'}
                      </div>
                    ) : (
                      filteredAudits.map((a) => {
                        const { date, time } = formatAuditDateParts(a.created_at);
                        const matchedServer = servers.find((s) => s.name === a.target || s.id === a.target);
                        const isKeyAction = a.action.startsWith('key.') || a.action.startsWith('local_key.');
                        const isGroupAction = a.action.startsWith('group.');
                        const isFileAction = a.action.startsWith('file.') || a.action === 'server.remote_upload';
                        const isPolicyAction = a.action.startsWith('server.ssh_policy');
                        const isBackupAction = a.action.startsWith('backup.');
                        const isSnippetAction = a.action.startsWith('snippet.');
                        const isAuthAction = a.action.startsWith('auth.');

                        const ActionIcon = isKeyAction
                          ? KeyRound
                          : isPolicyAction
                            ? ShieldCheck
                            : isFileAction || isGroupAction
                              ? FolderOpen
                              : isBackupAction
                                ? Archive
                                : isSnippetAction
                                  ? Braces
                                  : isAuthAction
                                    ? Lock
                                    : a.action.includes('terminal')
                                      ? Terminal
                                      : Server;

                        const TargetIcon = matchedServer
                          ? Terminal
                          : isGroupAction
                            ? FolderOpen
                            : isKeyAction
                              ? KeyRound
                              : isBackupAction
                                ? Archive
                                : Server;

                        const targetBg = matchedServer
                          ? hostColor(matchedServer.name)
                          : isGroupAction
                            ? '#475569'
                            : isKeyAction
                              ? '#4F46E5'
                              : isBackupAction
                                ? '#0F766E'
                                : hostColor(a.target || a.action);

                        const targetTitle = matchedServer ? matchedServer.name : a.target;
                        const targetSub = matchedServer
                          ? `ssh, ${matchedServer.username}${matchedServer.group_name ? `, ${matchedServer.group_name}` : ''}`
                          : isGroupAction
                            ? '分组'
                            : isKeyAction
                              ? a.action.startsWith('local_key.') ? '本机密钥' : '托管密钥'
                              : isBackupAction
                                ? '加密备份'
                                : isAuthAction
                                  ? '账号会话'
                                  : '';

                        return (
                          <div
                            key={a.id}
                            className="grid grid-cols-[150px_minmax(220px,1.2fr)_minmax(220px,1.2fr)_88px] items-center gap-4 px-5 py-3.5 hover:bg-slate-50/70 transition-colors"
                          >
                            {/* 日期两行 */}
                            <div className="min-w-0">
                              <div className="text-[13px] font-medium text-slate-800 tabular-nums">{date}</div>
                              <div className="text-[11px] text-slate-400 tabular-nums mt-0.5">{time}</div>
                            </div>

                            {/* 操作（圆形深色图标 + 两行） */}
                            <div className="flex items-center gap-3 min-w-0">
                              <div className="w-8 h-8 rounded-full bg-[#0F1E30] text-white flex items-center justify-center shrink-0">
                                <ActionIcon className="w-4 h-4" />
                              </div>
                              <div className="min-w-0">
                                <div className="text-[13px] font-medium text-slate-800 truncate" title={a.action}>
                                  {auditActionLabel(a.action)}
                                </div>
                                {(() => {
                                  const detailText = formatAuditDetail(a.detail);
                                  const isFail = !['success', 'stopped', 'requested', 'noop'].includes(a.status);
                                  return (
                                    <div
                                      className={`text-[11px] truncate mt-0.5 ${isFail && detailText ? 'text-red-600' : 'text-slate-400'}`}
                                      title={detailText || `${a.action}${a.ip ? ` · ${a.ip}` : ''}`}
                                    >
                                      {detailText || (a.ip ? `来源 ${a.ip}` : a.action)}
                                    </div>
                                  );
                                })()}
                              </div>
                            </div>

                            {/* 主机 / 目标（彩色圆角方标 + 两行） */}
                            <div className="flex items-center gap-3 min-w-0">
                              <div
                                className="w-8 h-8 rounded-lg text-white flex items-center justify-center shrink-0"
                                style={{ backgroundColor: targetBg }}
                              >
                                <TargetIcon className="w-4 h-4" />
                              </div>
                              <div className="min-w-0">
                                <div className="text-[13px] font-medium text-slate-800 truncate">{targetTitle}</div>
                                {targetSub && (
                                  <div className="text-[11px] text-slate-400 truncate mt-0.5">{targetSub}</div>
                                )}
                              </div>
                            </div>

                            {/* 状态 */}
                            <div className="flex justify-end">
                              {a.status==='stopped'?<span className="text-slate-600 text-xs">已停止</span>:a.status === 'requested' || a.status==='noop' ?
                            <span className="text-slate-600 text-xs">{a.status==='requested'?'已发起':'无变更'}</span> : a.status === 'success' ? (
                                <span className="inline-flex items-center px-2.5 py-0.5 rounded-md bg-emerald-50 text-emerald-700 text-[11px] font-medium">
                                  成功
                                </span>
                              ) : a.status === 'denied' ? (
                                <span className="inline-flex items-center px-2.5 py-0.5 rounded-md bg-amber-50 text-amber-700 text-[11px] font-medium">
                                  拒绝
                                </span>
                              ) : (
                                <span className="inline-flex items-center px-2.5 py-0.5 rounded-md bg-red-50 text-red-700 text-[11px] font-medium">
                                  失败
                                </span>
                              )}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              )}
            </main>
          </>
        )}
      </div>

      {/* 新增 / 编辑主机弹窗 */}
      {showNewHostModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <form onSubmit={handleSaveHost} className="w-full max-w-md bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs max-h-[90vh] overflow-y-auto">
            <div className="flex justify-between items-center">
              <span className="text-sm font-semibold">{editingHostId ? '编辑主机' : '新增主机'}</span>
              <button type="button" onClick={closeHostModal}><X className="w-4 h-4 text-slate-400" /></button>
            </div>

            {targetChanged && editingHostHasPw && !nhPw && <div className="rounded-lg bg-amber-50 text-amber-900 p-3">连接目标已更改，原登录密码将被清除。若需保存密码，请重新输入。</div>}
            {nhError && (
              <div className="px-3 py-2 rounded-lg bg-red-50 border border-red-200 text-red-700">{nhError}</div>
            )}

            <div className="space-y-1">
              <label className="text-slate-500">主机名称</label>
              <input value={nhName} onChange={(e) => setNhName(e.target.value)} placeholder="可选，留空使用主机地址" className="w-full px-3 py-2 rounded-lg border border-slate-200" />
            </div>

            <div className="grid grid-cols-3 gap-2">
              <div className="col-span-2 space-y-1">
                <label className="text-slate-500">IP / 域名</label>
                <input autoFocus value={nhHost} onChange={(e) => setNhHost(e.target.value)} required placeholder="例如：1.2.3.4" className="w-full mono px-3 py-2 rounded-lg border border-slate-200" />
              </div>
              <div className="space-y-1">
                <label className="text-slate-500">端口</label>
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={nhPort}
                  onChange={(e) => setNhPort(e.target.value)}
                  placeholder="22"
                  className="w-full mono px-3 py-2 rounded-lg border border-slate-200"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1">
                <label className="text-slate-500">登录用户名</label>
                <input value={nhUser} onChange={(e) => setNhUser(e.target.value)} required placeholder="root" className="w-full mono px-3 py-2 rounded-lg border border-slate-200" />
              </div>
              <div className="space-y-1 relative">
                <label className="text-slate-500">分组名</label>
                <input
                  value={nhGroup}
                  onFocus={() => setNhGroupOpen(true)}
                  onBlur={() => setTimeout(() => setNhGroupOpen(false), 150)}
                  onChange={(e) => {
                    setNhGroup(e.target.value);
                    setNhGroupOpen(true);
                  }}
                  placeholder="选择或输入新分组"
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] focus:ring-2 focus:ring-[#1A85FF]/15 outline-none"
                />
                {nhGroupOpen && groups.length > 0 && (() => {
                  const kw = nhGroup.trim().toLowerCase();
                  const filtered = !kw || groups.some(([g]) => g.toLowerCase() === kw)
                    ? groups
                    : groups.filter(([g]) => g.toLowerCase().includes(kw));
                  if (filtered.length === 0) return null;
                  return (
                    <div className="absolute left-0 right-0 top-[calc(100%+4px)] z-40 bg-white border border-slate-200 rounded-xl shadow-xl py-1 max-h-44 overflow-y-auto">
                      {filtered.map(([gName, count]) => (
                        <button
                          key={gName}
                          type="button"
                          onMouseDown={(e) => {
                            e.preventDefault();
                            setNhGroup(gName);
                            setNhGroupOpen(false);
                          }}
                          className={`w-full px-3 py-1.5 flex items-center justify-between text-left text-xs transition ${
                            nhGroup === gName ? 'bg-blue-50 text-[#0B5ED7] font-medium' : 'text-slate-700 hover:bg-slate-50'
                          }`}
                        >
                          <span className="truncate">{gName}</span>
                          <span className="text-[11px] text-slate-400 shrink-0">{count}</span>
                        </button>
                      ))}
                    </div>
                  );
                })()}
              </div>
            </div>

            <div className="space-y-1">
              <label className="text-slate-500">认证方式</label>
              <select
                value={nhAuth}
                onChange={(e) => {
                  const next = normalizeAuthType(e.target.value);
                  setNhAuth(next);
                  setNhError('');
                  if (next === 'key') {
                    setNhPw('');
                    setNhClearPw(false);
                  }
                }}
                className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
              >
                <option value="key">仅密钥登录</option>
                <option value="password">仅密码登录</option>
                <option value="key_and_password">优先使用密钥，失败后尝试密码</option>
              </select>
            </div>

            {nhAuth !== 'password' && (
              <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-slate-700">关联密钥</span>
                </div>
                <select
                  value={nhKeySource}
                  onChange={(e) => {
                    const src = e.target.value as KeySource;
                    setNhKeySource(src);
                    setNhKeyId('');
                    if (src !== 'custom' && src !== 'local') setNhIdentityPath('');
                    if (src === 'local') {
                      const firstWithPriv = localKeys.find((k) => k.has_private);
                      setNhIdentityPath(firstWithPriv ? joinLocalKeyPath(localKeysDir, firstWithPriv.name) : '');
                    } else if (src === 'managed') {
                      setNhKeyId('');
                    }
                    setNhError('');
                  }}
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
                >
                  <option value="none">不指定（使用系统默认 SSH 密钥）</option>
                  <option value="local">选择本机密钥（{localKeysDir || '~/.ssh'}）</option>
                  <option value="managed">选择托管密钥</option>
                  <option value="custom">手动输入私钥路径</option>
                </select>

                {nhKeySource === 'local' && (
                  localKeys.filter((k) => k.has_private).length > 0 ? (
                    <select
                      value={nhIdentityPath}
                      onChange={(e) => setNhIdentityPath(e.target.value)}
                      className="w-full mono px-3 py-2 rounded-lg border border-slate-200 bg-white"
                    >
                      <option value="">请选择本机私钥...</option>
                      {localKeys.filter((k) => k.has_private).map((lk) => {
                        const fullPath = joinLocalKeyPath(localKeysDir, lk.name);
                        return (
                          <option key={lk.name} value={fullPath}>
                            {lk.name}{lk.comment ? ` (${lk.comment})` : ''}
                          </option>
                        );
                      })}
                    </select>
                  ) : (
                    <div className="text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-2.5 py-2">
                      当前本机密钥目录未扫描到可用私钥，可改选「不指定」或「手动输入私钥路径」。
                    </div>
                  )
                )}

                {nhKeySource === 'managed' && (
                  availableKeys.length > 0 ? (
                    <select
                      value={nhKeyId}
                      onChange={(e) => setNhKeyId(e.target.value)}
                      className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
                    >
                      <option value="">请选择托管密钥...</option>
                      {availableKeys.map((k) => (
                        <option key={k.id} value={k.id}>{k.name} ({k.key_type})</option>
                      ))}
                    </select>
                  ) : (
                    <div className="text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-2.5 py-2">
                      没有可用的托管 SSH 密钥，请前往“密钥与身份”创建，或改用本机密钥。
                    </div>
                  )
                )}

                {nhKeySource === 'custom' && (
                  <input
                    value={nhIdentityPath}
                    onChange={(e) => setNhIdentityPath(e.target.value)}
                    placeholder="例如：C:\Users\你\.ssh\id_ed25519"
                    className="w-full mono px-3 py-2 rounded-lg border border-slate-200 bg-white"
                  />
                )}
              </div>
            )}

            {nhAuth !== 'key' && (
              <div className="space-y-1.5">
                <label className="text-slate-500">
                  {nhAuth === 'password' ? '登录密码（加密存储）' : '备用/回退密码（可选，加密存储）'}
                </label>
                <input
                  type="password"
                  value={nhPw}
                  disabled={nhClearPw}
                  onChange={(e) => setNhPw(e.target.value)}
                  placeholder={
                    editingHostHasPw && !nhClearPw
                      ? targetChanged ? '连接目标已更改，请重新输入密码' : '留空则保留已保存的加密密码'
                      : '请输入密码（也可留空，连接时手动输入）'
                  }
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 disabled:bg-slate-100"
                />
                {editingHostId && editingHostHasPw && (
                  <label className="inline-flex items-center gap-1.5 text-slate-500 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={nhClearPw}
                      onChange={(e) => {
                        setNhClearPw(e.target.checked);
                        if (e.target.checked) setNhPw('');
                      }}
                    />
                    清除已保存的密码
                  </label>
                )}
              </div>
            )}

            <button
              type="button"
              onClick={() => setNhShowAdvanced((v) => !v)}
              className="text-[#1A85FF] hover:underline font-medium"
            >
              {nhShowAdvanced ? '收起高级选项' : '展开高级选项（跳板机 / 目录 / 环境 / 备注）'}
            </button>

            {nhShowAdvanced && (
              <div className="space-y-2.5 pt-1 border-t border-slate-100">
                <div className="space-y-1">
                  <label className="text-slate-500">跳板机（可选）</label>
                  <input list="nh-jump-options" value={nhProxyJump} onChange={(e) => setNhProxyJump(e.target.value)} placeholder="user@bastion:22" className="w-full mono px-3 py-2 rounded-lg border border-slate-200" />
                  <datalist id="nh-jump-options">
                    {servers.filter((s) => s.id !== editingHostId).map((s) => {
                      const hop = `${s.username}@${s.host}:${s.port}`;
                      return <option key={s.id} value={hop}>{s.name}</option>;
                    })}
                  </datalist>
                  <p className="text-[11px] leading-5 text-slate-400">可从已保存主机中选择（使用该主机自身的认证配置），也支持手动填写。</p>
                </div>
                <div className="space-y-1">
                  <label className="text-slate-500">远程文件起始目录</label>
                  <input value={nhDefaultDir} onChange={(e) => setNhDefaultDir(e.target.value)} placeholder="/var/www/app" className="w-full mono px-3 py-2 rounded-lg border border-slate-200" />
                </div>
                <div className="space-y-1">
                  <label className="text-slate-500">环境</label>
                  <select value={nhEnv} onChange={e=>setNhEnv(e.target.value)} className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white">
                    {Object.entries(environment).map(([k,v])=><option key={k} value={k}>{v}</option>)}
                    {!environment[nhEnv] && <option value={nhEnv}>{nhEnv}</option>}
                  </select>
                  <label className="block text-slate-500 pt-2">备注（可选）</label>
                  <input value={nhNote} onChange={(e) => setNhNote(e.target.value)} placeholder="用途说明等" className="w-full px-3 py-2 rounded-lg border border-slate-200" />
                </div>
              </div>
            )}

            <div className="flex items-center justify-between gap-2 pt-2 border-t border-slate-100">
              {editingHostId ? (
                <button
                  type="button"
                  onClick={() => {
                    const target = servers.find((s) => s.id === editingHostId);
                    if (target) {
                      closeHostModal();
                      handleDeleteHost(target);
                    }
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-red-600 hover:bg-red-50"
                >
                  <Trash2 className="w-3.5 h-3.5" /> 删除主机
                </button>
              ) : (
                <span />
              )}
              <div className="flex gap-2">
                <button type="button" onClick={closeHostModal} className="px-3 py-1.5 rounded-lg border border-slate-200">取消</button>
                <button type="submit" className="kd-action" disabled={savingHost}>保存</button>
              <button type="submit" value="connect" className="kd-action primary" disabled={savingHost}>保存并连接</button>
              </div>
            </div>
          </form>
        </div>
      )}

      {/* 新增 / 编辑命令 弹窗 */}
      {showSnippetModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              if (!snName.trim() || !snCommand.trim()) return;
              try {
                if (editingSnippetId) {
                  await apiFetch(`/api/v1/snippets/${editingSnippetId}`, {
                    method: 'PUT',
                    body: JSON.stringify({
                      name: snName.trim(),
                      category: snCategory.trim() || '常规运维',
                      command: snCommand,
                      risk_level: snRisk,
                      description: snDesc.trim(),
                    }),
                  });
                  notify('命令已更新');
                } else {
                  await apiFetch('/api/v1/snippets', {
                    method: 'POST',
                    body: JSON.stringify({
                      name: snName.trim(),
                      category: snCategory.trim() || '常规运维',
                      command: snCommand,
                      risk_level: snRisk,
                      description: snDesc.trim(),
                    }),
                  });
                  notify('命令已添加');
                }
                setShowSnippetModal(false);
                loadAll();
              } catch (err: any) {
                notify(err.message || '保存失败');
              }
            }}
            className="w-full max-w-md bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs"
          >
            <div className="flex justify-between items-center">
              <span className="text-sm font-semibold">{editingSnippetId ? '编辑命令' : '新建命令'}</span>
              <button type="button" onClick={() => setShowSnippetModal(false)}><X className="w-4 h-4 text-slate-400" /></button>
            </div>
            <div className="space-y-1">
              <label className="text-slate-500">名称</label>
              <input value={snName} onChange={(e) => setSnName(e.target.value)} required placeholder="例如：KoalaPaper - 拉取并构建发布" className="w-full px-3 py-2 rounded-lg border border-slate-200" />
            </div>
            <div className="space-y-1">
              <label className="text-slate-500">命令内容</label>
              <textarea rows={4} value={snCommand} onChange={(e) => setSnCommand(e.target.value)} required placeholder="cd /www/wwwroot/app && git pull" className="w-full mono px-3 py-2 rounded-lg border border-slate-200" />
            </div>
            <div className="grid grid-cols-2 gap-2">
              <div className="space-y-1 relative">
                <label className="text-slate-500">分类</label>
                <input
                  value={snCategory}
                  onFocus={() => setSnCategoryOpen(true)}
                  onBlur={() => setTimeout(() => setSnCategoryOpen(false), 150)}
                  onChange={(e) => {
                    setSnCategory(e.target.value);
                    setSnCategoryOpen(true);
                  }}
                  placeholder="输入或选择分类"
                  className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
                />
                {snCategoryOpen && snippetCategories.length > 0 && (
                  <div className="absolute left-0 right-0 top-full mt-1 z-30 bg-white border border-slate-200 rounded-xl shadow-lg py-1 max-h-40 overflow-y-auto">
                    {snippetCategories.map(([cat, count]) => (
                      <button
                        key={cat}
                        type="button"
                        onMouseDown={(e) => {
                          e.preventDefault();
                          setSnCategory(cat);
                          setSnCategoryOpen(false);
                        }}
                        className={`w-full px-3 py-1.5 text-left flex items-center justify-between hover:bg-slate-50 ${
                          snCategory.trim() === cat ? 'text-[#1A85FF] font-medium bg-blue-50/50' : 'text-slate-700'
                        }`}
                      >
                        <span className="truncate">{cat}</span>
                        <span className="text-[11px] text-slate-400">{count}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
              <div className="space-y-1">
                <label className="text-slate-500">风险等级</label>
                <select value={snRisk} onChange={(e) => setSnRisk(e.target.value as 'safe' | 'danger')} className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white">
                  <option value="safe">普通命令</option>
                  <option value="danger">高危</option>
                </select>
              </div>
            </div>
            <div className="flex items-center justify-between pt-2 border-t border-slate-100">
              {editingSnippetId ? (
                <button
                  type="button"
                  onClick={() => {
                    askConfirm({
                      title: `删除命令「${snName}」`,
                      message: '确定删除这条常用命令模板吗？',
                      confirmText: '确认删除',
                      danger: true,
                      onConfirm: async () => {
                        try {
                          await apiFetch(`/api/v1/snippets/${editingSnippetId}`, { method: 'DELETE' });
                          setShowSnippetModal(false);
                          notify('已删除命令');
                          loadAll();
                        } catch (err: any) {
                          notify(err.message || '删除失败');
                        }
                      },
                    });
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-red-600 hover:bg-red-50"
                >
                  <Trash2 className="w-3.5 h-3.5" /> 删除
                </button>
              ) : <span />}
              <div className="flex gap-2">
                <button type="button" onClick={() => setShowSnippetModal(false)} className="px-3 py-1.5 rounded-lg border border-slate-200">取消</button>
                <button type="submit" className="px-4 py-1.5 rounded-lg bg-[#1A85FF] text-white font-medium">保存</button>
              </div>
            </div>
          </form>
        </div>
      )}

      {/* 运行 Snippet 弹窗 */}
      {runSnippetTarget && <RunCommand snippet={runSnippetTarget} servers={servers} close={()=>setRunSnippetTarget(null)}
        confirm={askConfirm} reload={loadAll}/>}
      {accountKeyTarget && activeHost && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <div className="w-full max-w-md bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs">
            <div className="flex justify-between items-center">
              <span className="text-sm font-semibold">为账号「{accountKeyTarget}」生成专属密钥</span>
              <button type="button" onClick={() => setAccountKeyTarget(null)}><X className="w-4 h-4 text-slate-400" /></button>
            </div>
            <div className="text-slate-500">
              服务器：<span className="mono text-slate-800">{activeHost.name}</span> · 算法：<span className="mono">Ed25519</span>
            </div>
            {accountKeyTarget === 'root' && (
              <div className="rounded-lg bg-red-50 border border-red-200 px-3 py-2 text-red-800 leading-5">
                <strong>高危提醒：</strong>正在为 <span className="mono">root</span> 超级管理员账号生成密钥。推荐优先给普通受限账号授权，或仅设置 24 小时临时有效期并在用完后立即撤销。
              </div>
            )}
            <div className="space-y-1">
              <label className="text-slate-500">有效期</label>
              <select
                value={accountKeyHours}
                onChange={(e) => setAccountKeyHours(e.target.value)}
                className="w-full px-3 py-2 rounded-lg border border-slate-200 bg-white"
              >
                <option value="24">24 小时（临时）</option>
                <option value="168">7d（临时）</option>
                <option value="0">长期有效</option>
              </select>
            </div>
            <div className="space-y-1">
              <label className="text-slate-600 font-medium">
                备注 <span className="text-red-500">*</span>
              </label>
              <input
                value={accountKeyNote}
                onChange={(e) => setAccountKeyNote(e.target.value)}
                required
                placeholder="例如：临时排查 Nginx 日志（必填，写入公钥注释）"
                className="w-full px-3 py-2 rounded-lg border border-slate-200 outline-none focus:border-[#1A85FF]"
              />
            </div>
            <label className="inline-flex items-center gap-2 text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={accountKeyDeployNow}
                onChange={(e) => setAccountKeyDeployNow(e.target.checked)}
              />
              同时将公钥部署到目标账号
              </label>
              <div className="bg-amber-50 text-amber-900 p-3 rounded-lg leading-5 break-all">
                {accountKeyTarget}@{activeHost.host}:{activeHost.port} · 本机过期不会移除服务器公钥，授权后请另行撤销。
              </div>
              

            {accountKeyResult && (
              <div className={`rounded-lg p-3 border space-y-2 ${accountKeyResult.deployed ? 'bg-emerald-50 border-emerald-200 text-emerald-800' : 'bg-amber-50 border-amber-200 text-amber-900'}`}>
                <div>{accountKeyResult.message}</div>
                {accountKeyResult.fingerprint && <div className="mono text-[11px]">{accountKeyResult.fingerprint}</div>}
                {accountKeyResult.keyId && <div className="flex gap-2">
                  <button type="button" className="kd-action" onClick={()=>revealKey(accountKeyResult.keyId!,accountKeyResult.keyName || accountKeyTarget)}>查看私钥</button>
                  <button type="button" className="kd-action" onClick={()=>copyText(accountKeyTarget+'@'+activeHost.host+':'+activeHost.port,'已复制登录地址，不含密钥')}>复制登录地址</button>
                </div>}
                {accountKeyResult.fallbackCommand && (
                  <div className="space-y-1.5">
                    <pre className="mono text-[11px] bg-white/80 border border-amber-200 rounded p-2 overflow-x-auto m-0">{accountKeyResult.fallbackCommand}</pre>
                    <button
                      type="button"
                      onClick={() => copyText(accountKeyResult.fallbackCommand!, '已复制部署命令')}
                      className="px-2.5 py-1 rounded bg-amber-600 text-white font-medium"
                    >
                      复制部署命令
                    </button>
                  </div>
                )}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button type="button" onClick={() => setAccountKeyTarget(null)} className="px-3 py-1.5 rounded-lg border border-slate-200">关闭</button>
              <button
                type="button"
                disabled={accountKeyBusy || !accountKeyNote.trim()}
                onClick={async () => {
                  if (!accountKeyNote.trim()) {
                    setAccountKeyResult({ deployed: false, message: '请填写备注（用途说明）' });
                    return;
                  }
                  setAccountKeyBusy(true);
                  setAccountKeyResult(null);
                  try {
                    const res = await apiFetch<{
                      key_id: string;
                      name: string;
                      account: string;
                      expires_at?: string | null;
                      deployed: boolean;
                      message: string;
                      fallback_command?: string;
                      fingerprint?: string;
                    }>(`/api/v1/servers/${activeHost.id}/accounts/${encodeURIComponent(accountKeyTarget)}/generate-key`, {
                      method: 'POST',
                      body: JSON.stringify({
                        expires_in_hours: Number(accountKeyHours) || null,
                        note: accountKeyNote.trim(),
                        deploy_now: accountKeyDeployNow,
                      }),
                    });
                    if(!stillCurrent()) return;
                   setAccountKeyResult({
                      keyId: res.key_id,
                      keyName: res.name,
                      account: res.account,
                      expiresAt: res.expires_at,
                      deployed: res.deployed,
                      message: res.message,
                      fallbackCommand: res.fallback_command,
                      fingerprint: res.fingerprint,
                    });
                    notify(res.deployed ? `已为 ${accountKeyTarget} 生成并部署公钥` : `已为 ${accountKeyTarget} 生成密钥`);
                    loadAll();
                  } catch (err: any) {
                    setAccountKeyResult({ deployed: false, message: err.message || '生成失败' });
                  } finally {
                    setAccountKeyBusy(false);
                  }
                }}
                className="px-4 py-1.5 rounded-lg bg-[#1A85FF] text-white font-medium hover:bg-[#1474E6] disabled:opacity-50"
              >
                {accountKeyBusy ? '生成中...' : accountKeyDeployNow?'生成并授权登录':'仅生成密钥'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 远程文件只读预览弹窗（配置 / 日志末尾） */}
      {remotePreview && activeHost && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/50">
          <div className="w-full max-w-4xl max-h-[85vh] bg-white rounded-xl overflow-hidden shadow-2xl flex flex-col text-xs">
            <div className="px-4 py-3 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2 bg-slate-50">
              <div className="min-w-0">
                <div className="mono font-semibold text-slate-900 truncate">{remotePreview.path}</div>
                <div className="text-[11px] text-slate-400">
                  只读预览（显示末尾 {remotePreview.tail_lines} 行 · 文件总大小 {remotePreview.size_bytes} B）
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <select
                  value={remotePreviewLines}
                  onChange={async (e) => {
                    const n = Number(e.target.value) || 200;
                    setRemotePreviewLines(n);
                    await openPreviewForServer(activeHost.id, remotePreview.path, n, false);
                  }}
                  className="px-2 py-1 rounded border border-slate-200 bg-white"
                >
                  <option value={200}>末尾 200 行</option>
                  <option value={500}>末尾 500 行</option>
                  <option value={1000}>末尾 1000 行</option>
                  <option value={2000}>末尾 2000 行</option>
                </select>
                <button
                  type="button"
                  disabled={remotePreviewLoading}
                  onClick={() => void openPreviewForServer(activeHost.id, remotePreview.path, remotePreviewLines, true)}
                  className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-100"
                >
                  {remotePreviewLoading ? '刷新中' : '刷新'}
                </button>
                <button
                  type="button"
                  onClick={() => copyText(remotePreview.content, '已复制预览内容')}
                  className="px-2.5 py-1 rounded border border-slate-200 bg-white hover:bg-slate-100"
                >
                  复制
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    try {
                      const res = await apiFetch<{ filename: string; content_base64: string; size_bytes: number }>(
                        `/api/v1/servers/${activeHost.id}/remote-file-download?path=${encodeURIComponent(remotePreview.path)}`
                      );
                      const binStr = atob(res.content_base64 || '');
                      const bytes = new Uint8Array(binStr.length);
                      for (let i = 0; i < binStr.length; i++) bytes[i] = binStr.charCodeAt(i);
                      const blob = new Blob([bytes]);
                      const url = URL.createObjectURL(blob);
                      const a = document.createElement('a');
                      a.href = url;
                      a.download = res.filename || 'download.bin';
                      a.click();
                      URL.revokeObjectURL(url);
                      notify(`已下载 ${res.filename}`);
                    } catch (err: any) {
                      notify(err.message || '下载失败');
                    }
                  }}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#1A85FF] text-white font-medium hover:bg-[#1474E6]"
                >
                  <Download className="w-3 h-3" /> 下载
                </button>
                <button
                  type="button"
                  onClick={() => {
                    previewRequestRef.current += 1;
                    setRemotePreviewLoading(false);
                    setRemotePreview(null);
                  }}
                  className="p-1 text-slate-400 hover:text-slate-700"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="mono flex-1 overflow-auto p-4 bg-[#0D1D2F] text-slate-100 m-0 text-[12px] leading-relaxed whitespace-pre-wrap break-all">
              {remotePreview.content || '（空文件）'}
            </pre>
          </div>
        </div>
      )}

      {/* 重命名分组弹窗 */}
      {renamingGroup && (
        <div className="fixed inset-0 z-[75] flex items-center justify-center p-4 bg-black/40">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const nextName = renamingGroup.newName.trim();
              if (!nextName) return;
              if (nextName === renamingGroup.oldName) {
                setRenamingGroup(null);
                return;
              }
              try {
                await apiFetch('/api/v1/groups/rename', {
                  method: 'PUT',
                  body: JSON.stringify({ old_name: renamingGroup.oldName, new_name: nextName }),
                });
                if (selectedGroup === renamingGroup.oldName) setSelectedGroup(nextName);
                setRenamingGroup(null);
                notify(`已重命名为「${nextName}」`);
                loadAll();
              } catch (err: any) {
                notify(err.message || '重命名失败');
              }
            }}
            className="w-full max-w-sm bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs"
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold">重命名分组</span>
              <button type="button" onClick={() => setRenamingGroup(null)}>
                <X className="w-4 h-4 text-slate-400" />
              </button>
            </div>
            <input
              autoFocus
              value={renamingGroup.newName}
              onChange={(e) => setRenamingGroup((cur) => (cur ? { ...cur, newName: e.target.value } : null))}
              placeholder="分组名称"
              className="w-full px-3 py-2 rounded-lg border border-slate-200 focus:border-[#1A85FF] outline-none"
            />
            <div className="flex justify-end gap-2 pt-1">
              <button type="button" onClick={() => setRenamingGroup(null)} className="px-3 py-1.5 rounded-lg border border-slate-200">
                取消
              </button>
              <button type="submit" className="px-4 py-1.5 rounded-lg bg-[#1A85FF] text-white font-medium">
                保存
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Ctrl+K 全局快速连接 / 跳转面板 */}
      {showPalette && <SessionPicker query={paletteQuery} setQuery={setPaletteQuery} close={()=>setShowPalette(false)}
        hosts={servers} recent={recent} snippets={snippets} quick={quickConnect} connect={openTerminalTab} add={openNewHostModal}
        copy={s=>copyText(s.command,'已复制命令')} actions={[
          {label:'Vaults 工作台', keywords:['vaults', '工作台', '保险库', '主页', 'home'], run:()=>setActiveTopTab('vaults')},
          {label:'新增主机', keywords:['host', 'add', 'new', '新建', '服务器'], run:()=>openNewHostModal()},
          {label:'本地终端', keywords:['local', 'terminal', 'powershell', '本地'], run:openLocalTerminalTab},
          {label:'远程文件', keywords:['sftp', 'files', '文件', '传输'], run:()=>showRemote('sftp')},
          {label:'公钥管理', keywords:['pubkeys', 'authorized_keys', 'keys', '公钥'], run:()=>showRemote('pubkeys')},
          ...sidebarItems.map(it=>({label:it.label, keywords:it.keywords, run:()=>{setActiveTopTab('vaults');setNav(it.key); if (it.key === 'logs') void loadAll();}}))
        ]}/>}

      {snippetMenu && (
        <div
          onClick={(e) => e.stopPropagation()}
          style={{
            left: Math.min(snippetMenu.x, window.innerWidth - 160),
            top: Math.min(snippetMenu.y, window.innerHeight - 170),
          }}
          className="fixed z-50 w-36 bg-white border border-slate-200 rounded-xl shadow-xl py-1 text-xs text-slate-700"
        >
          <button
            type="button"
            onClick={() => {
              const sn = snippetMenu.snippet;
              setSnippetMenu(null);
              void copyText(sn.command, `已复制「${sn.name}」`);
            }}
            className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          >
            <Copy className="w-3.5 h-3.5 text-slate-400" /> 复制命令
          </button>
          <button
            type="button"
            onClick={() => {
              const sn = snippetMenu.snippet;
              setSnippetMenu(null);
              setRunSnippetTarget(sn);
            }}
            className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          >
            <Play className="w-3.5 h-3.5 text-slate-400" /> 选择主机运行
          </button>
          <button
            type="button"
            onClick={() => {
              const sn = snippetMenu.snippet;
              setSnippetMenu(null);
              openEditSnippet(sn);
            }}
            className="w-full px-3 py-1.5 text-left hover:bg-slate-100 flex items-center gap-2"
          >
            <Pencil className="w-3.5 h-3.5 text-slate-400" /> 编辑
          </button>
          <div className="my-1 border-t border-slate-100" />
          <button
            type="button"
            onClick={() => {
              const sn = snippetMenu.snippet;
              setSnippetMenu(null);
              confirmDeleteSnippet(sn);
            }}
            className="w-full px-3 py-1.5 text-left hover:bg-red-50 text-red-600 flex items-center gap-2"
          >
            <Trash2 className="w-3.5 h-3.5" /> 删除
          </button>
        </div>
      )}

      {tabMenu && (() => {
        const idx = openTabs.findIndex((t) => t.id === tabMenu.tabId);
        const hasLeft = idx > 0;
        const hasRight = idx >= 0 && idx < openTabs.length - 1;
        const hasOthers = openTabs.length > 1;
        return (
          <div
            style={{ left: Math.min(tabMenu.x, window.innerWidth - 170), top: Math.min(tabMenu.y, window.innerHeight - 190) }}
            onClick={(e) => e.stopPropagation()}
            className="fixed z-[80] w-40 rounded-lg bg-[#16273B] border border-slate-600/70 shadow-2xl py-1 text-xs text-slate-200 select-none"
          >
            <button
              type="button"
              onClick={() => closeTabsByScope(tabMenu.tabId, 'current')}
              className="w-full text-left px-3 py-1.5 hover:bg-[#233B57]"
            >
              关闭当前
            </button>
            <button
              type="button"
              disabled={!hasLeft}
              onClick={() => closeTabsByScope(tabMenu.tabId, 'left')}
              className="w-full text-left px-3 py-1.5 hover:bg-[#233B57] disabled:opacity-35 disabled:hover:bg-transparent"
            >
              关闭左侧全部
            </button>
            <button
              type="button"
              disabled={!hasRight}
              onClick={() => closeTabsByScope(tabMenu.tabId, 'right')}
              className="w-full text-left px-3 py-1.5 hover:bg-[#233B57] disabled:opacity-35 disabled:hover:bg-transparent"
            >
              关闭右侧全部
            </button>
            <button
              type="button"
              disabled={!hasOthers}
              onClick={() => closeTabsByScope(tabMenu.tabId, 'others')}
              className="w-full text-left px-3 py-1.5 hover:bg-[#233B57] disabled:opacity-35 disabled:hover:bg-transparent"
            >
              关闭其他
            </button>
            <div className="my-1 border-t border-slate-600/60" />
            <button
              type="button"
              onClick={() => closeTabsByScope(tabMenu.tabId, 'all')}
              className="w-full text-left px-3 py-1.5 text-red-400 hover:bg-[#233B57]"
            >
              关闭全部
            </button>
          </div>
        );
      })()}

      {/* 应用内统一确认弹窗（替代浏览器原生 window.confirm） */}
      {confirmState && (
        <div className="fixed inset-0 z-[70] flex items-center justify-center p-4 bg-black/50">
          <div className="w-full max-w-md bg-white rounded-xl p-5 space-y-4 shadow-2xl text-xs">
            <div className="flex items-start justify-between gap-3">
              <div className="text-sm font-semibold text-slate-900">{confirmState.title}</div>
              <button type="button" onClick={() => setConfirmState(null)} className="text-slate-400 hover:text-slate-700">
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="text-slate-600 whitespace-pre-wrap break-words max-h-[50vh] overflow-y-auto leading-relaxed">{confirmState.message}</div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button
                type="button"
                onClick={() => setConfirmState(null)}
                className="px-3.5 py-1.5 rounded-lg border border-slate-200 hover:bg-slate-50 font-medium"
              >
                取消
              </button>
              <button
                type="button"
                onClick={async () => {
                  const fn = confirmState.onConfirm;
                  setConfirmState(null);
                  await fn();
                }}
                className={`px-4 py-1.5 rounded-lg text-white font-medium ${
                  confirmState.danger ? 'bg-red-600 hover:bg-red-700' : 'bg-[#1A85FF] hover:bg-[#1474E6]'
                }`}
              >
                {confirmState.confirmText || '确认'}
              </button>
            </div>
          </div>
        </div>
      )}

      {copyAiModal && (() => {
        const isLongTerm = !copyAiModal.key.expires_at;
        return (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <div className="w-full max-w-md bg-white rounded-xl p-5 space-y-4 shadow-xl text-xs">
            <div className="flex justify-between items-center">
              <span className="text-sm font-semibold text-slate-900">复制 SSH 连接信息给 AI</span>
              <button
                type="button"
                disabled={copyAiModal.busy}
                onClick={() => setCopyAiModal(null)}
                className="text-slate-400 hover:text-slate-600"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            {isLongTerm ? (
              <div className="rounded-lg bg-red-50 border border-red-200 px-3 py-2.5 text-red-800 leading-5 space-y-2">
                <div>
                  <strong>长期主力私钥风险提醒：</strong>「<strong>{copyAiModal.key.name}</strong>」为<strong>长期有效</strong>密钥。建议优先新建 24 小时临时密钥发给 AI 排查；若坚持发送，用完务必在服务器撤销或轮换。
                </div>
                <label className="flex items-center gap-2 cursor-pointer text-red-900 font-medium">
                  <input
                    type="checkbox"
                    checked={copyAiModal.confirmLongTerm}
                    onChange={(e) =>
                      setCopyAiModal((prev) => (prev ? { ...prev, confirmLongTerm: e.target.checked } : null))
                    }
                  />
                  我已知晓风险，确认将此长期私钥复制给 AI
                </label>
              </div>
            ) : (
              <div className="rounded-lg bg-amber-50 border border-amber-200/80 px-3 py-2 text-amber-900 leading-5">
                将解密临时密钥「<strong>{copyAiModal.key.name}</strong>」并拼装连接说明复制到剪贴板（本机到期：{new Date(copyAiModal.key.expires_at!).toLocaleString()}）。用完后请在「公钥管理」撤销服务器上的对应公钥。
              </div>
            )}
            <div className="space-y-1.5">
              <label className="block text-slate-600 font-medium">选择目标主机</label>
              <ServerPicker
                servers={servers}
                value={copyAiModal.serverId}
                onChange={(id) => setCopyAiModal((prev) => (prev ? { ...prev, serverId: id } : null))}
                hostColor={hostColor}
              />
            </div>
            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                disabled={copyAiModal.busy}
                onClick={() => setCopyAiModal(null)}
                className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50"
              >
                取消
              </button>
              <button
                type="button"
                disabled={copyAiModal.busy || (isLongTerm && !copyAiModal.confirmLongTerm)}
                onClick={() => void handleConfirmCopyForAi()}
                className="px-3.5 py-1.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white font-medium disabled:opacity-50"
              >
                {copyAiModal.busy ? '复制中…' : '确认并复制给 AI'}
              </button>
            </div>
          </div>
        </div>
        );
      })()}

      {saveLayoutModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <form
            onSubmit={(e) => {
              e.preventDefault();
              const name = saveLayoutModal.name.trim();
              if (!name) return;
              const storageKey = 'kd_workspaces_v1_' + user.id;
              const currentLayouts = openTabs.flatMap((t) => (t.snapshot ? [t.snapshot] : []));
              const temporaryIds = new Set(openTabs.flatMap((t) => (t.temporary ? [t.temporary.id] : [])));
              try {
                const tabs = savedLayouts(currentLayouts, temporaryIds);
                const items = readLocal<WorkspacePreset>(
                  storageKey,
                  (p) => typeof p.id === 'string' && typeof p.name === 'string' && Number.isFinite(p.updated) && savedLayouts(p.tabs).length > 0,
                );
                const existing = items.find((x) => x.name === name);
                const commitSave = () => {
                  const next: WorkspacePreset[] = [
                    { id: existing?.id || crypto.randomUUID(), name, tabs, updated: Date.now() },
                    ...items.filter((i) => i !== existing),
                  ];
                  if (saveLocal(storageKey, next, notify)) {
                    setSaveLayoutModal(null);
                    notify(`已保存工作空间「${name}」（${tabs.length} 个标签）`);
                  }
                };
                if (existing) {
                  askConfirm({
                    title: '更新工作空间',
                    message: `用当前终端布局替换「${existing.name}」？`,
                    confirmText: '更新',
                    onConfirm: commitSave,
                  });
                } else {
                  commitSave();
                }
              } catch (err) {
                notify(readableError(err));
              }
            }}
            className="w-full max-w-sm bg-white rounded-xl p-5 space-y-3 shadow-xl text-xs"
          >
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-slate-900">保存当前终端布局</span>
              <button type="button" onClick={() => setSaveLayoutModal(null)} className="text-slate-400 hover:text-slate-600">
                <X className="w-4 h-4" />
              </button>
            </div>
            <p className="text-slate-500 leading-5">
              保存当前已打开的 {openTabs.filter((t) => t.snapshot).length} 个终端标签与分屏比例，可在「Workspaces」随时一键恢复。
            </p>
            <div className="space-y-1">
              <label className="text-slate-600 font-medium">工作空间名称 *</label>
              <input
                value={saveLayoutModal.name}
                onChange={(e) => setSaveLayoutModal({ name: e.target.value })}
                required
                autoFocus
                maxLength={60}
                placeholder="例如：生产集群双分屏巡检"
                className="w-full px-3 py-2 rounded-lg border border-slate-200 outline-none focus:border-[#1A85FF]"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2 border-t border-slate-100">
              <button type="button" onClick={() => setSaveLayoutModal(null)} className="px-3 py-1.5 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50">
                取消
              </button>
              <button type="submit" disabled={!saveLayoutModal.name.trim()} className="px-4 py-1.5 rounded-lg bg-[#1A85FF] hover:bg-[#1474E6] text-white font-medium disabled:opacity-50">
                保存布局
              </button>
            </div>
          </form>
        </div>
      )}

      {revealedSecret && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/40">
          <div className="w-full max-w-lg bg-white rounded-xl p-5 space-y-3 shadow-xl">
            <div className="flex justify-between text-sm font-semibold">
              <span>{revealedSecret.name} · 30 秒后隐藏</span>
              <button onClick={() => setRevealedSecret(null)} className="text-xs text-slate-400">关闭</button>
            </div>
            <textarea readOnly value={revealedSecret.secret} aria-label="明文凭据，30 秒后隐藏" className="mono w-full h-32 p-3 rounded-lg border border-slate-200 text-xs bg-slate-50" />
            <div className="flex justify-end">
              <button onClick={() => {void copyText(revealedSecret.secret,'明文已复制，请注意剪贴板安全');setRevealedSecret(null);}} className="px-3 py-1.5 rounded-lg bg-[#1A85FF] text-white text-xs">复制</button>
            </div>
          </div>
        </div>
      )}

      <SessionCredentialGate />
      {toast && (() => {
        const toneStyle = toast.tone === 'error'
          ? 'bg-red-600 text-white'
          : toast.tone === 'warn'
            ? 'bg-amber-500 text-slate-950'
            : toast.tone === 'success'
              ? 'bg-emerald-600 text-white'
              : 'bg-[#1B1F27] text-white';
        const ToastIcon = toast.tone === 'error' ? CircleAlert : toast.tone === 'warn' ? TriangleAlert : toast.tone === 'success' ? CircleCheck : Info;
        return (
          <div role="status" aria-live="polite"
            className={`fixed top-14 left-1/2 -translate-x-1/2 z-[100] flex items-start gap-2 max-w-lg max-h-60 overflow-auto break-words px-3.5 py-2 rounded-lg shadow-lg text-xs font-medium ${toneStyle}`}>
            <ToastIcon size={15} className="mt-0.5 shrink-0" aria-hidden="true" />
            <span className="whitespace-pre-wrap">{toast.msg}</span>
            <button type="button" title="关闭提示" aria-label="关闭提示"
              onClick={() => { window.clearTimeout(toastTimer.current); setToast(null); }}
              className="shrink-0 -mr-1 p-0.5 rounded hover:bg-black/15">
              <X size={13} />
            </button>
          </div>
        );
      })()}
    </div>
  );
}
