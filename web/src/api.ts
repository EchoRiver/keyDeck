export interface UserInfo {
  id: number;
  username: string;
}

export interface ServerItem {
  temporary?: boolean;
  id: string;
  name: string;
  env: string;
  host: string;
  port: number;
  username: string;
  auth_type: string;
  key_id?: string | null;
  identity_file_path?: string | null;
  has_password: boolean;
  proxy_jump?: string | null;
  default_dir?: string | null;
  group_name: string;
  is_pinned: boolean;
  ssh_policy_verify_until?: string | null;
  note: string;
  created_at: string;
}

export interface KeyItem {
  id: string;
  name: string;
  key_type: string;
  is_temporary: boolean;
  public_content?: string | null;
  masked_preview: string;
  fingerprint: string;
  status: string;
  expires_at?: string | null;
  tags: string[];
  note: string;
  created_at: string;
}

export interface LocalKeyItem {
  name: string;
  has_private: boolean;
  has_public: boolean;
  public_content?: string | null;
  fingerprint?: string | null;
  comment?: string | null;
  modified_at: string;
}

export interface SnippetItem {
  id: string;
  name: string;
  category: string;
  command: string;
  risk_level: string;
  description: string;
  created_at: string;
}

export interface HistoryItem {
  id: number;
  server_id?: string | null;
  server_name?: string | null;
  command: string;
  exit_code: number;
  duration_ms: number;
  output_preview: string;
  created_at: string;
}

export interface FileRoot {
  name: string;
  path: string;
  read_only: boolean;
}

export interface FileNode {
  name: string;
  path: string;
  is_dir: boolean;
  size_bytes: number;
  modified_at: string;
}

export interface FileContent {
  path: string;
  name: string;
  content: string;
  size_bytes: number;
  sha256: string;
  modified_at: string;
  root_read_only: boolean;
  is_binary: boolean;
}

export interface FileBackup {
  id: string;
  file_path: string;
  sha256_before: string;
  sha256_after: string;
  size_bytes: number;
  operator_id: number;
  reason: string;
  created_at: string;
}

export interface AuditItem {
  id: number;
  user_id?: number | null;
  ip: string;
  action: string;
  target: string;
  status: string;
  detail: string;
  created_at: string;
}

export interface SshPolicy {
  auth_mode: string;
  permit_root_login: string;
  port: number;
  kbd_interactive: boolean;
}

const SESSION_KEY = 'kd_auth_token';

let desktopToken: string | null = null;
let desktopBase: Promise<string> | undefined;

export async function resolveApiBase(): Promise<string> {
  if (!('__TAURI_INTERNALS__' in window)) return '';
  desktopBase ??= import('@tauri-apps/api/core')
    .then(({ invoke }) => invoke<[string, string]>('get_api_base'))
    .then(([base, token]) => {
      if (!base || !token) throw new Error('无法获取桌面授权，请重新启动应用');
      desktopToken = token;
      return base;
    }).catch(error => { desktopBase = undefined; throw error; });
  return desktopBase;
}

export function getStoredToken(): string | null {
  return desktopToken ?? sessionStorage.getItem(SESSION_KEY);
}

export function setStoredToken(token: string | null) {
  if (token) sessionStorage.setItem(SESSION_KEY, token);
  else sessionStorage.removeItem(SESSION_KEY);
}

export async function apiFetch<T = any>(
  path: string,
  options: RequestInit & { editLockToken?: string | null } = {}
): Promise<T> {
  const base = await resolveApiBase();
  const headers = new Headers(options.headers || {});
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const authToken = getStoredToken();
  if (authToken) {
    headers.set('Authorization', `Bearer ${authToken}`);
  }
  if (options.editLockToken) {
    headers.set('X-Edit-Lock-Token', options.editLockToken);
  }
  const res = await fetch(`${base}${path}`, {
    ...options,
    headers,
    credentials: base ? 'omit' : 'same-origin',
  });
  const data = await res.json().catch(() => ({}));
    if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/v1/auth/')) {
      window.dispatchEvent(new Event('kd-session-expired'));
    }
    throw new Error(data.error || `请求失败 (${res.status})`);
  }
  return data as T;
}

export async function apiFetchBlob(path: string): Promise<Blob> {
  const base = await resolveApiBase();
  const headers = new Headers();
  const authToken = getStoredToken();
  if (authToken) {
    headers.set('Authorization', `Bearer ${authToken}`);
  }
  const res = await fetch(`${base}${path}`, {
    headers,
    credentials: base ? 'omit' : 'same-origin',
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    if (res.status === 401) {
      window.dispatchEvent(new Event('kd-session-expired'));
    }
    throw new Error(data.error || `读取文件失败 (${res.status})`);
  }
  return res.blob();
}
