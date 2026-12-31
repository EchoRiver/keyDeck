import { useSyncExternalStore } from 'react';
import en from './locales/en.json';

export type Language = 'zh' | 'en';

const STORAGE_KEY = 'kd_ui_language';
const catalog = en as Record<string, string>;
const listeners = new Set<() => void>();

function readStoredLanguage(): Language {
  try {
    return localStorage.getItem(STORAGE_KEY) === 'en' ? 'en' : 'zh';
  } catch {
    return 'zh';
  }
}

let current: Language = readStoredLanguage();

function applyDocumentLanguage() {
  if (typeof document === 'undefined') return;
  document.documentElement.lang = current === 'en' ? 'en' : 'zh-CN';
}

export function initLanguage() {
  applyDocumentLanguage();
}

export function getLanguage(): Language {
  return current;
}

export function setLanguage(next: Language) {
  if (next !== 'zh' && next !== 'en') return;
  current = next;
  try {
    localStorage.setItem(STORAGE_KEY, next);
  } catch {
    /* 保留内存态 */
  }
  applyDocumentLanguage();
  listeners.forEach((listener) => listener());
}

export function subscribeLanguage(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

export function useLanguage(): Language {
  return useSyncExternalStore(subscribeLanguage, () => current, () => current);
}

function interpolate(template: string, values?: unknown[]): string {
  if (!values || !values.length) return template;
  return template.replace(/\{(\d+)\}/g, (match, index) => {
    const value = values[Number(index)];
    return value === undefined || value === null ? '' : String(value);
  });
}

/**
 * 界面文案翻译：以中文原文作为词条键，英文模式下查 en.json，缺词条时回退中文。
 * 也用于翻译来自后端/服务端的整句中文消息（无动态值的消息可直接命中词条）。
 */
export function t(source: string, values?: unknown[]): string {
  const text = current === 'en' ? (catalog[source] ?? source) : source;
  return interpolate(text, values);
}
