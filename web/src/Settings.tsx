import React, { useEffect, useState } from 'react';
import { Archive, Clock, Globe, Keyboard, Monitor, MonitorCog, Moon, Palette, Settings as SettingsIcon, ShieldCheck, Sun, Terminal } from 'lucide-react';
import {
  changeAppearance,
  fontChoices,
  paletteChoices,
  useAppearance,
  zoom,
  type Appearance,
} from './terminalAppearance';
import { setThemeMode, useThemeMode, type ThemeMode } from './theme';
import { setLanguage, useLanguage, type Language } from './i18n';

interface SettingsProps {
  onOpenBackup: () => void;
  onOpenLogs: () => void;
}


const selectClass = 'rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-700 outline-none focus:border-[#1A85FF] focus:ring-2 focus:ring-[#1A85FF]/15';

export function Settings({ onOpenBackup, onOpenLogs }: SettingsProps) {
  const shortcuts: [string, string][] = [
  ['新建会话 / 快速查找', 'Ctrl K'],
  ['工作空间', 'Ctrl Alt W'],
  ['切换标签', 'Ctrl Alt ← / →'],
  ['切换窗格', 'Ctrl Alt ↑ / ↓'],
  ['左右分屏', 'Ctrl Alt H'],
  ['上下分屏', 'Ctrl Alt V'],
  ['搜索终端', 'Ctrl F'],
  ['终端字号', 'Ctrl + / - / 0'],
];
  const prefs = useAppearance();
  const themeMode = useThemeMode();
  const language = useLanguage();
  const [version, setVersion] = useState('');

  useEffect(() => {
    import('@tauri-apps/api/app')
      .then(({ getVersion }) => getVersion())
      .then(setVersion)
      .catch(() => setVersion(''));
  }, []);

  const patch = (next: Partial<Appearance>) => changeAppearance(next);

  return (
    <div className="flex-1 min-w-0 overflow-y-auto bg-slate-100 text-xs">
      <div className="bg-white border-b border-slate-200 px-6 py-4 flex items-center gap-2">
        <SettingsIcon size={17} className="text-[#1A85FF]" />
        <h1 className="text-base font-semibold text-slate-900">设置</h1>
        <span className="text-slate-400">偏好保存在本机，不上传云端</span>
      </div>

      <div className="p-6 max-w-3xl space-y-4">
        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Globe size={16} className="text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">语言</h2>
            <span className="text-slate-400">界面文案立即切换，偏好保存在本机</span>
          </div>
          <div className="grid gap-2 sm:grid-cols-2" role="group" aria-label="界面语言">
            {([['zh', '简体中文', '使用中文界面'], ['en', 'English', '切换到英文界面']] as [Language, string, string][]).map(([id, title, description]) => {
              const active = language === id;
              return (
                <button
                  key={id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setLanguage(id)}
                  className={'flex items-center justify-between gap-3 rounded-xl border px-3.5 py-3 text-left transition ' + (active ? 'border-[#1A85FF] bg-[#E8F2FF] text-[#0B5ED7]' : 'border-slate-200 text-slate-700 hover:bg-slate-50')}
                >
                  <span className="min-w-0">
                    <span className="block text-[13px] font-medium">{title}</span>
                    <span className="block text-[11px] opacity-70 leading-4">{description}</span>
                  </span>
                  <span className={'h-4 w-4 shrink-0 rounded-full border-2 ' + (active ? 'border-[#1A85FF] bg-[#1A85FF] shadow-[inset_0_0_0_2px_white]' : 'border-slate-300')} aria-hidden="true" />
                </button>
              );
            })}
          </div>
          <p className="text-[11px] leading-5 text-slate-400">仅切换界面文案与操作提示；终端输出、服务器返回内容和命令内容不会被翻译。</p>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Sun size={16} className="text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">界面外观</h2>
            <span className="text-slate-400">立即生效，偏好保存在本机</span>
          </div>
          <div className="grid gap-2 sm:grid-cols-3" role="group" aria-label="界面主题">
            {([
              ['light', '浅色', '明亮清晰（默认）', <Sun key="light" size={17} />],
              ['dark', '深色', '低光环境更舒适', <Moon key="dark" size={17} />],
              ['system', '跟随系统', '随 Windows 应用模式切换', <Monitor key="system" size={17} />],
            ] as [ThemeMode, string, string, React.ReactNode][]).map(([id, title, description, icon]) => {
              const active = themeMode === id;
              return (
                <button
                  key={id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setThemeMode(id)}
                  className={'flex items-center gap-3 rounded-xl border px-3.5 py-3 text-left transition ' + (active ? 'border-[#1A85FF] bg-[#E8F2FF] text-[#0B5ED7]' : 'border-slate-200 text-slate-700 hover:bg-slate-50')}
                >
                  <span className={'shrink-0 rounded-lg p-2 ' + (active ? 'bg-white/70' : 'bg-slate-100 text-slate-500')}>{icon}</span>
                  <span className="min-w-0">
                    <span className="block text-[13px] font-medium">{title}</span>
                    <span className="block text-[11px] opacity-70 leading-4">{description}</span>
                  </span>
                </button>
              );
            })}
          </div>
          <p className="text-[11px] leading-5 text-slate-400">仅调整界面外壳、侧栏、表格与表单的明暗配色；终端与日志代码块继续使用下方独立的终端配色方案。</p>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Terminal size={16} className="text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">终端外观</h2>
            <span className="text-slate-400">对所有终端窗格生效</span>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <label className="flex items-center justify-between gap-3">
              <span className="text-slate-600">配色方案</span>
              <select
                aria-label="终端配色方案"
                className={selectClass}
                value={prefs.palette}
                onChange={(e) => patch({ palette: e.target.value as Appearance['palette'] })}
              >
                {paletteChoices().map((choice) => (
                  <option key={choice.id} value={choice.id}>{choice.name}</option>
                ))}
              </select>
            </label>

            <label className="flex items-center justify-between gap-3">
              <span className="text-slate-600">字体</span>
              <select
                aria-label="终端字体"
                className={selectClass}
                value={prefs.fontFamily}
                onChange={(e) => patch({ fontFamily: e.target.value })}
              >
                {fontChoices().map((choice) => (
                  <option key={choice.id} value={choice.id}>{choice.name}</option>
                ))}
              </select>
            </label>

            <div className="flex items-center justify-between gap-3">
              <span className="text-slate-600">字号</span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  title="减小字号"
                  onClick={() => zoom(-1)}
                  className="w-8 h-8 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50"
                >
                  −
                </button>
                <button
                  type="button"
                  title="恢复默认字号"
                  onClick={() => zoom(0)}
                  className="mono min-w-14 h-8 rounded-lg border border-slate-200 text-slate-700 hover:bg-slate-50"
                >
                  {prefs.fontSize}px
                </button>
                <button
                  type="button"
                  title="增大字号"
                  onClick={() => zoom(1)}
                  className="w-8 h-8 rounded-lg border border-slate-200 text-slate-600 hover:bg-slate-50"
                >
                  +
                </button>
              </div>
            </div>

            <label className="flex items-center justify-between gap-3">
              <span className="text-slate-600">光标样式</span>
              <select
                aria-label="光标样式"
                className={selectClass}
                value={prefs.cursorStyle}
                onChange={(e) => patch({ cursorStyle: e.target.value as Appearance['cursorStyle'] })}
              >
                <option value="block">方块</option>
                <option value="bar">竖线</option>
                <option value="underline">下划线</option>
              </select>
            </label>

            <label className="flex items-center justify-between gap-3 sm:col-span-2">
              <span className="text-slate-600">光标闪烁</span>
              <input
                type="checkbox"
                checked={prefs.cursorBlink}
                onChange={(e) => patch({ cursorBlink: e.target.checked })}
              />
            </label>
          </div>

          <div className="rounded-lg bg-[#0D1D2F] border border-slate-700/60 px-3 py-2.5 mono text-[13px] leading-5 text-slate-100 overflow-hidden">
            <span style={{ color: '#4ADE80' }}>ops@keydeck</span>:<span style={{ color: '#60A5FA' }}>~</span>$
            <span className="ml-1">echo &quot;终端外观预览 · {prefs.fontSize}px&quot;</span>
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Keyboard size={16} className="text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">快捷键</h2>
            <span className="text-slate-400">只读速查</span>
          </div>
          <div className="grid gap-x-8 gap-y-2 sm:grid-cols-2">
            {shortcuts.map(([title, key]) => (
              <div key={title} className="flex items-center justify-between gap-3 text-slate-600">
                <span>{title}</span>
                <kbd className="mono rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 text-[11px] text-slate-700">{key}</kbd>
              </div>
            ))}
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Archive size={16} className="text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">数据与备份</h2>
          </div>
          <p className="leading-5 text-slate-500">
            主机档案、密钥引用、常用命令与操作审计保存在本机 SQLite；工作空间布局、端口转发规则与终端外观保存在本机浏览器存储中，并随加密备份一起导出/恢复（恢复后重启应用生效）。
            加密备份<strong className="font-medium text-slate-700">包含主机配置、命令模板与本机偏好，不包含密码与私钥</strong>。
          </p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className="kd-action" onClick={onOpenBackup}>
              <Archive size={14} /> 打开备份与恢复
            </button>
            <button type="button" className="kd-action" onClick={onOpenLogs}>
              <Clock size={14} /> 查看操作日志
            </button>
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <MonitorCog size={16} className="text-slate-500" />
            <h2 className="text-sm font-semibold text-slate-900">关于 KeyDeck</h2>
          </div>
          <div className="grid gap-2 sm:grid-cols-2 text-slate-600">
            <div className="flex justify-between gap-3">
              <span className="text-slate-500">版本</span>
              <span className="mono">{version ? 'v' + version : 'Windows 桌面端'}</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-500">更新</span>
              <span>点击标题栏右侧版本号检查更新</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-500">平台</span>
              <span>Windows x64</span>
            </div>
            <div className="flex justify-between gap-3">
              <span className="text-slate-500">数据位置</span>
              <span className="inline-flex items-center gap-1 text-slate-600"><ShieldCheck size={13} className="text-emerald-600" />本机（Local Vault）</span>
            </div>
          </div>
          <p className="text-slate-400 leading-5">软件默认每天从 GitHub Release CDN 检查一次正式版更新，不上传主机清单、凭据或会话内容。</p>
        </section>

        <p className="flex items-center gap-1.5 text-slate-400 px-1">
          <Palette size={13} /> 终端配色、字号、字体与光标样式会立即应用到所有已打开的终端窗格。
        </p>
      </div>
    </div>
  );
}
