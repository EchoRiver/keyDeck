import { useSyncExternalStore } from 'react';

export type ThemeMode = 'light' | 'dark' | 'system';

const STORAGE_KEY = 'kd_ui_theme';
const listeners = new Set<() => void>();
let currentMode: ThemeMode = 'light';
let systemWatcher: MediaQueryList | null = null;

function readStoredMode(): ThemeMode {
  try {
    const value = localStorage.getItem(STORAGE_KEY);
    if (value === 'light' || value === 'dark' || value === 'system') return value;
  } catch { /* 忽略本机存储不可用 */ }
  return 'light';
}

export function effectiveTheme(mode: ThemeMode): 'light' | 'dark' {
  if (mode === 'light') return 'light';
  if (mode === 'system' && typeof window !== 'undefined' && window.matchMedia) {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'dark';
}

function applyTheme() {
  if (typeof document === 'undefined') return;
  const resolved = effectiveTheme(currentMode);
  document.documentElement.dataset.theme = resolved;
  document.documentElement.style.colorScheme = resolved;
}

/** 在首屏渲染前调用：读取本机偏好并监听系统主题变化。 */
export function initTheme() {
  currentMode = readStoredMode();
  applyTheme();
  if (typeof window !== 'undefined' && window.matchMedia && !systemWatcher) {
    systemWatcher = window.matchMedia('(prefers-color-scheme: dark)');
    const onChange = () => {
      if (currentMode === 'system') applyTheme();
    };
    systemWatcher.addEventListener?.('change', onChange);
  }
}

export function setThemeMode(next: ThemeMode) {
  currentMode = next;
  try { localStorage.setItem(STORAGE_KEY, next); } catch { /* 保留内存态 */ }
  applyTheme();
  listeners.forEach((listener) => listener());
}

export function useThemeMode(): ThemeMode {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => { listeners.delete(listener); };
    },
    () => currentMode,
    () => currentMode,
  );
}
