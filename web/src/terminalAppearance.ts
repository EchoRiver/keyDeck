import { useSyncExternalStore } from 'react';
import type { ITheme } from '@xterm/xterm';

const palettes = {
  ocean: {
    background: '#0D1D2F', foreground: '#E6EDF3',
    cursor: '#FACC15', selectionBackground: '#255180',
    black: '#1E293B', red: '#F87171', green: '#4ADE80', yellow: '#FACC15',
    blue: '#60A5FA', magenta: '#C084FC', cyan: '#22D3EE', white: '#E2E8F0',
    brightBlack: '#71849D', brightRed: '#FCA5A5', brightGreen: '#86EFAC', brightYellow: '#FDE047',
    brightBlue: '#93C5FD', brightMagenta: '#D8B4FE', brightCyan: '#67E8F9', brightWhite: '#F8FAFC',
  },
  ink: {
    background: '#131415', foreground: '#ECECED',
    cursor: '#8AE5BC', selectionBackground: '#3A5255',
    black: '#353638', red: '#FF7676', green: '#70DBA8', yellow: '#F1CC79',
    blue: '#79AEF1', magenta: '#D7A8F5', cyan: '#75D2DD', white: '#ECECED',
  },
  paper: {
    background: '#F8FAFC', foreground: '#17283D',
    cursor: '#1A60BC', selectionBackground: '#BCD8FF',
    black: '#0F172A', red: '#B42318', green: '#166534', yellow: '#854D0E',
    blue: '#1D4ED8', magenta: '#8C28AC', cyan: '#0E7490', white: '#D1D5DB',
    brightBlack: '#64748B', brightRed: '#DC2626', brightGreen: '#15803D', brightYellow: '#A16207',
    brightBlue: '#2563EB', brightMagenta: '#9333EA', brightCyan: '#0E7490', brightWhite: '#E2E8F0',
  },
};
export type Appearance = {
  palette: keyof typeof palettes;
  fontSize: number;
  fontFamily: string;
  cursorStyle: 'block' | 'bar' | 'underline';
  cursorBlink: boolean;
};

const DEFAULT_FONT_FAMILY = '"Cascadia Code", "JetBrains Mono", Consolas, "Courier New", monospace';

export function fontChoices() {
  return [
    { id: DEFAULT_FONT_FAMILY, name: 'Cascadia Code（默认）' },
    { id: '"Cascadia Mono", Consolas, "Courier New", monospace', name: 'Cascadia Mono' },
    { id: 'Consolas, "Courier New", monospace', name: 'Consolas' },
    { id: '"JetBrains Mono", Consolas, monospace', name: 'JetBrains Mono' },
  ];
}

const storageKey = 'kd_terminal_appearance';
const defaults: Appearance = {
  palette: 'ocean',
  fontSize: 14,
  fontFamily: DEFAULT_FONT_FAMILY,
  cursorStyle: 'block',
  cursorBlink: true,
};

function parseAppearance(value: Partial<Appearance>): Appearance {
  return {
    palette: value.palette && Object.prototype.hasOwnProperty.call(palettes, value.palette) ? value.palette : defaults.palette,
    fontSize: Number.isInteger(value.fontSize) ? Math.max(10, Math.min(28, value.fontSize!)) : defaults.fontSize,
    fontFamily: fontChoices().some(choice => choice.id === value.fontFamily) ? value.fontFamily! : defaults.fontFamily,
    cursorStyle: value.cursorStyle === 'bar' || value.cursorStyle === 'underline' ? value.cursorStyle : 'block',
    cursorBlink: value.cursorBlink !== false,
  };
}

function readSettings() {
  try { return parseAppearance(JSON.parse(localStorage.getItem(storageKey) || '{}')); }
  catch { return defaults; }
}

let current = readSettings();
const listeners = new Set<() => void>();
function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useAppearance() {
  return useSyncExternalStore(subscribe, () => current);
}

export function changeAppearance(next: Partial<Appearance>) {
  current = parseAppearance({ ...current, ...next });
  try { localStorage.setItem(storageKey, JSON.stringify(current)); } catch { /* retain preferences for this window */ }
  listeners.forEach(listener => listener());
}

export function zoom(step: -1 | 0 | 1) {
  changeAppearance({ fontSize: step === 0 ? defaults.fontSize : current.fontSize + step });
}

export function paletteChoices() {
  return [
    { id: 'ocean' as const, name: '深海' },
    { id: 'ink' as const, name: '墨黑' },
    { id: 'paper' as const, name: '浅色' },
  ];
}

export function appearanceOptions(settings: Appearance) {
  const { palette, ...options } = settings;
  const colors = palettes[palette];
  const theme: ITheme = { ...colors, cursorAccent: colors.background };
  return { ...options, theme };
}
