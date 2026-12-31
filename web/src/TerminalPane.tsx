import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Terminal as XTerm, type IDecoration, type ILink, type ILinkProvider } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import '@xterm/xterm/css/xterm.css';
import {
  ArrowLeftRight, Braces, Check, ChevronDown, ChevronUp, Columns2, Copy, ExternalLink, Minus, MoreHorizontal,
  Palette, Plus, Power, RefreshCw, Rows2, Search, Send, Settings2, Trash2, X,
} from 'lucide-react';
import { getStoredToken, resolveApiBase, type ServerItem, type SnippetItem } from './api';
import { appearanceOptions, changeAppearance, fontChoices, paletteChoices, useAppearance, zoom, type Appearance } from './terminalAppearance';
import { HostKeyReview, parseRequest, type TrustRequest } from './HostKeyReview';
import { canInsert, hasUnsafeControls, reviewedInput } from './terminalModel';

export type TerminalStatus = 'trust' | 'connecting' | 'auth' | 'connected' | 'closed' | 'error';
type Review = { title: string; text: string; danger: boolean; fromSnippet: boolean };
type Action = 'disconnect' | 'reconnect' | 'close' | 'switch';
interface TerminalPaneProps {
  server?: ServerItem;
  mode?: 'ssh' | 'local';
  snippets?: SnippetItem[];
  onNotify?: (msg: string) => void;
  onOpenDetails?: () => void;
  onOpenExternal?: () => void;
  onToggleSplit?: (dir?: 'row' | 'col') => void;
  onSwitchSplitPane?: () => void;
  onCloseSplitPane?: () => void;
  focused?: boolean;
  onBatch?:()=>void;
  onChannel?:(ws:WebSocket|null)=>void;
  onStatus?: (status: TerminalStatus) => void;
}

const tool = 'shrink-0 inline-flex items-center justify-center rounded-md w-7 h-7 text-slate-300 hover:text-white hover:bg-white/10 focus-visible:ring-1 focus-visible:ring-blue-400';
const menuItem = 'w-full flex items-center gap-2 px-2 py-2 text-left hover:bg-slate-700 rounded';
const field = 'bg-[#10243A] text-slate-100 rounded-md border border-slate-600 focus:border-sky-400 outline-none';

export const TerminalPane: React.FC<TerminalPaneProps> = ({
  server, mode = 'ssh', snippets = [], onNotify, onOpenDetails, onOpenExternal,
  onToggleSplit, onSwitchSplitPane, onCloseSplitPane, focused = true, onStatus, onBatch, onChannel,
}) => {
  const isLocal = mode === 'local';
  const containerRef = useRef<HTMLDivElement | null>(null);
  const controlsRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<XTerm | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const resizeRef = useRef<(() => void) | null>(null);
  const disconnectRef = useRef<(() => void) | null>(null);
  const [status, setStatus] = useState<TerminalStatus>('connecting');
  const [trust, setTrust] = useState<TrustRequest | null>(null);
  const [diagnostic, setDiagnostic] = useState('');
  const answerRef = useRef<((id: string, approve: boolean) => void) | null>(null);
  const [nonce, setNonce] = useState(0);
  const [panel, setPanel] = useState<'snippets' | 'appearance' | 'more' | null>(null);
  const [copiedAi, setCopiedAi] = useState(false);
  const [snipFilter, setSnipFilter] = useState('');
  const [showSearch, setShowSearch] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [searchMatches, setSearchMatches] = useState<number[]>([]);
  const [searchIdx, setSearchIdx] = useState(0);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const decorationsRef = useRef<IDecoration[]>([]);
  const [review, setReview] = useState<Review | null>(null);
  const [confirm, setConfirm] = useState<Action | null>(null);
  const [authAsk, setAuthAsk] = useState<{ id: string; prompt: string; value: string } | null>(null);
  const [shellReady, setShellReady] = useState(isLocal);
  const prefs = useAppearance();
  const options = appearanceOptions(prefs);
  const states: Record<TerminalStatus, [string, string]> = {
    trust: ['待核对指纹', 'bg-amber-400'],
    connecting: ['正在连接', 'bg-amber-400 animate-pulse'],
    auth: ['认证中', 'bg-sky-400 animate-pulse'],
    connected: ['运行中', 'bg-emerald-400'],
    closed: ['已断开', 'bg-slate-400'],
    error: ['连接异常', 'bg-red-400'],
  };
  const actionNames: Record<Action, string> = {
    disconnect: '断开连接', reconnect: '重新连接', close: '关闭窗格', switch: '切换会话',
  };
  const endpoint = isLocal ? '本地 PowerShell' : server && `${server.username}@${server.host}:${server.port}`;
  const target = isLocal ? endpoint : `${server?.name} · ${endpoint}`;
  const closed = status === 'closed' || status === 'error';
  // 通道已打开即允许输入（认证阶段可能需要向终端输入密码或验证码）；已认证状态单独显示
  const online = status === 'auth' || status === 'connected';
  useLayoutEffect(()=>{
    if(!onChannel)return;
    onChannel(!isLocal && online && !review && !confirm && !trust ? wsRef.current : null);
    return ()=>onChannel(null);
  },[onChannel,online,isLocal,review,confirm,trust,nonce]);
  const statusHandler = useRef(onStatus);
  useLayoutEffect(() => { statusHandler.current = onStatus; });
  useLayoutEffect(() => { statusHandler.current?.(status); }, [status]);
  useLayoutEffect(() => {
    if (controlsRef.current) controlsRef.current.inert = Boolean(review || confirm || trust);
  }, [!!review, confirm, trust]);

  const copyRecentOutputForAi = async () => {
    const term = termRef.current;
    if (!term) return;
    const selected = term.getSelection().trim();
    const title = server?.name ?? (isLocal ? '本地终端' : endpoint);
    let body = '';
    let scopeLabel = '';
    let toastLabel = '';

    if (selected) {
      body = selected;
      const lineCount = selected.split(/\r?\n/).length;
      scopeLabel = `选中内容（${lineCount} 行）`;
      toastLabel = `已复制选中的 ${lineCount} 行终端输出（可直接粘贴给 AI）`;
    } else {
      const buf = term.buffer.active;
      const logicalLines: string[] = [];
      for (let i = 0; i < buf.length; i++) {
        const line = buf.getLine(i);
        if (!line) continue;
        const text = line.translateToString(true);
        if (line.isWrapped && logicalLines.length > 0) {
          logicalLines[logicalLines.length - 1] += text;
        } else {
          logicalLines.push(text);
        }
      }
      while (logicalLines.length > 0 && !logicalLines[logicalLines.length - 1].trim()) {
        logicalLines.pop();
      }
      const tail = logicalLines.slice(-200);
      body = tail.length ? tail.join('\n') : '(当前终端缓冲区无输出)';
      scopeLabel = `最近 ${tail.length} 行`;
      toastLabel = `已复制最近 ${tail.length} 行终端输出（可直接粘贴给 AI）`;
    }

    const payload = [
      `## 终端输出（KeyDeck）`,
      `- 会话：${title}${!isLocal ? ` (${endpoint})` : ''}`,
      `- 状态：${stateLabel}`,
      `- 范围：${scopeLabel}`,
      ``,
      '```text',
      body,
      '```',
    ].join('\n');
    try {
      await navigator.clipboard.writeText(payload);
      setCopiedAi(true);
      onNotify?.(toastLabel);
      window.setTimeout(() => setCopiedAi(false), 1800);
    } catch {
      onNotify?.('无法写入剪贴板，请手动选中终端文本复制');
    }
  };

  const clearSearchHighlights = () => {
    decorationsRef.current.forEach(decoration => decoration.dispose());
    decorationsRef.current = [];
  };

  const runBufferSearch = (kw: string, jumpTo = 0) => {
    const term = termRef.current;
    clearSearchHighlights();
    const q = kw.trim().toLowerCase();
    const hits: number[] = [];
    if (term && q) {
      const buf = term.buffer.active;
      for (let i = 0; i < buf.length; i++) {
        if (buf.getLine(i)?.translateToString(true).toLowerCase().includes(q)) hits.push(i);
      }
    }
    setSearchMatches(hits);
    const idx = hits.length ? ((jumpTo % hits.length) + hits.length) % hits.length : 0;
    setSearchIdx(idx);
    if (term && hits.length) {
      term.scrollToLine(Math.max(0, hits[idx] - Math.floor(term.rows / 3)));
      const active = term.buffer.active;
      const cursorLine = active.baseY + active.cursorY;
      hits.slice(0, 200).forEach((lineIndex, index) => {
        const line = active.getLine(lineIndex);
        if (!line || line.isWrapped) return;
        const text = line.translateToString(true).toLowerCase();
        const col = text.indexOf(q);
        if (col < 0) return;
        const marker = term.registerMarker(lineIndex - cursorLine);
        if (!marker) return;
        const decoration = term.registerDecoration({
          marker,
          x: col,
          width: Math.min(q.length, Math.max(1, term.cols - col)),
          height: 1,
          backgroundColor: index === idx ? '#B45309' : '#5B4600',
          foregroundColor: index === idx ? '#FFFFFF' : '#FFE58A',
        });
        if (decoration) {
          decoration.onRender(el => { el.style.pointerEvents = 'none'; });
          decorationsRef.current.push(decoration);
        } else {
          marker.dispose();
        }
      });
    }
  };

  const send = (data: string) => {
    const ws = wsRef.current;
    if (!online || ws?.readyState !== WebSocket.OPEN) {
      onNotify?.('终端通道尚未打开，请检查连接。');
      return;
    }
    ws.send(JSON.stringify({ type: 'input', data }));
    setReview(null);
    setPanel(null);
    termRef.current?.focus();
  };

  const requestSnippet = (sn: SnippetItem, execute: boolean) => {
    if (!online) return;
    const danger = sn.risk_level !== 'safe';
    if (danger || !canInsert(sn.command) || !shellReady) {
      setReview({ title: sn.name, text: sn.command, danger, fromSnippet: true });
      setPanel(null);
    } else {
      send(execute ? sn.command + '\r' : sn.command);
    }
  };

  const perform = (action: Action) => {
    setConfirm(null);
    if (action === 'close') onCloseSplitPane?.();
    if (action === 'switch') onSwitchSplitPane?.();
    if (action === 'disconnect') disconnectRef.current?.();
    if (action === 'reconnect') setNonce(n => n + 1);
  };
  const requestAction = (action: Action) => {
    setPanel(null);
    if (closed) perform(action);
    else setConfirm(action);
  };

  const answerAuth = (value: string) => {
    const ask = authAsk;
    setAuthAsk(null);
    if (!ask || !wsRef.current || wsRef.current.readyState !== WebSocket.OPEN) return;
    wsRef.current.send(JSON.stringify({ type: 'auth_answer', id: ask.id, data: value }));
    termRef.current?.focus();
  };

  useEffect(() => {
    const el = containerRef.current;
    if (!el || (!isLocal && !server)) return;

    let disposed = false;
    let stopped = false;
    let authenticated = isLocal;
    let waiting: TrustRequest | undefined;
    let deadline: number | undefined;
    const clearRequest = () => {
      window.clearTimeout(deadline);
      waiting = undefined;
      setTrust(null);
    };
    setTrust(null);
    setDiagnostic('');
    setStatus('connecting');
    setShellReady(isLocal);
    setReview(null);
    setAuthAsk(null);
    setShowSearch(false);
    setSearchTerm('');
    setSearchMatches([]);
    decorationsRef.current.forEach(decoration => decoration.dispose());
    decorationsRef.current = [];
    const term = new XTerm({
      ...options,
      lineHeight: 1.25,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(el);
    termRef.current = term;
    const openExternalLink = (url: string) => {
      const isDesktopApp = '__TAURI_INTERNALS__' in window;
      let opened: Window | null = null;
      if (!isDesktopApp) {
        try { opened = window.open(url, '_blank', 'noopener,noreferrer'); } catch { opened = null; }
      }
      if (!opened) {
        void navigator.clipboard.writeText(url)
          .then(() => onNotify?.('已复制链接，请在浏览器打开：' + url))
          .catch(() => onNotify?.('请手动复制链接：' + url));
      }
    };
    const linkProvider: ILinkProvider = {
      provideLinks(lineNumber, callback) {
        const line = term.buffer.active.getLine(lineNumber - 1);
        if (!line || line.isWrapped) { callback(undefined); return; }
        const text = line.translateToString(true);
        const pattern = /https?:\/\/[^\s"'<>]+/g;
        const links: ILink[] = [];
        let match: RegExpExecArray | null;
        while ((match = pattern.exec(text)) !== null) {
          const start = match.index;
          const length = match[0].length;
          links.push({
            range: { start: { x: start + 1, y: lineNumber }, end: { x: start + length, y: lineNumber } },
            text: match[0],
            activate: (_event: MouseEvent, uri: string) => openExternalLink(uri || match![0]),
          });
        }
        callback(links.length ? links : undefined);
      },
    };
    const linkDisposable = term.registerLinkProvider(linkProvider);
    const fitVisible = () => {
      if (!disposed && el.clientWidth > 0 && el.clientHeight > 0) fit.fit();
    };
    fitVisible();
    resizeRef.current = fitVisible;

    const sendSize = () => {
      const ws = wsRef.current;
      if (ws?.readyState === WebSocket.OPEN)
        ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
    };
    term.onResize(sendSize);
    term.onData(data => {
      if (waiting || stopped) return;
      const ws = wsRef.current;
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'input', data }));
    });

    const finish = (finalState: 'closed' | 'error', message: string) => {
      if (disposed || stopped) return;
      stopped = true;
      clearRequest();
      wsRef.current?.close();
      wsRef.current = null;
      setReview(null);
      setConfirm(null);
      setAuthAsk(null);
      setShellReady(false);
      setStatus(finalState);
      term.options.disableStdin = true;
      if (message) term.writeln(`\r\n\x1b[${finalState === 'error' ? '31' : '90'}m${message}\x1b[0m`);
    };
    disconnectRef.current = () => finish('closed', '已断开，终端输出已保留。');

    answerRef.current = (id, approve) => {
      const ws = wsRef.current;
      if (disposed || stopped || !waiting || waiting.id !== id || ws?.readyState !== WebSocket.OPEN) return;
      const expired = Date.now() >= waiting.expiresAt;
      const allow = approve && !expired;
      ws.send(JSON.stringify({type: allow ? 'host_key_accept' : 'host_key_reject', data:id}));
      clearRequest();
      if (!allow) {
        finish('closed', expired ? '指纹核对超时，已取消连接。' : '已取消连接，未信任新密钥。');
        return;
      }
      term.options.disableStdin = false;
      setStatus('auth');
      term.writeln('\r\n已确认主机指纹，正在继续 SSH 认证…');
    };

    const connect = async () => {
      const apiBase = await resolveApiBase();
      if (disposed || stopped) return;
      const token = getStoredToken();
      const wsBase = apiBase
        ? apiBase.replace(/^http/i, 'ws')
        : `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}`;
      const params = new URLSearchParams({ cols: String(term.cols), rows: String(term.rows) });
      if (server?.temporary) {
        params.set('host',server.host);
        params.set('username',server.username);
        params.set('port',String(server.port));
      }
      const wsUrl = isLocal
        ? `${wsBase}/api/v1/local-terminal/ws?${params}`
        : server?.temporary ? `${wsBase}/api/v1/quick-terminal/ws?${params}`
          : `${wsBase}/api/v1/servers/${encodeURIComponent(server!.id)}/terminal/ws?${params}`;
      term.writeln(`\x1b[90m正在${isLocal ? '启动' : '连接'} ${endpoint} …\x1b[0m`);
      const ws = token ? new WebSocket(wsUrl, ['keydeck', `kd.${token}`]) : new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      wsRef.current = ws;
      ws.onopen = () => {
        if (disposed || stopped) { ws.close(); return; }
        setStatus(isLocal ? 'connected' : 'auth');
        sendSize();
      };
      ws.onmessage = ev => {
        if (disposed || stopped) return;
        if (ev.data instanceof ArrayBuffer) term.write(new Uint8Array(ev.data));
        else if (typeof ev.data === 'string') {
          if (!isLocal && ev.data.startsWith('{')) {
            let frame;
            try { frame = JSON.parse(ev.data); } catch { finish('error', '无法识别终端控制消息。'); return; }
            if (frame?.type === 'auth_prompt' && typeof frame.id === 'string') {
              setAuthAsk({
                id: frame.id,
                prompt: typeof frame.prompt === 'string' && frame.prompt ? frame.prompt : '请输入验证码或密码',
                value: '',
              });
              return;
            }
            if (frame?.type === 'auth_state') {
              setAuthAsk(null);
              if (frame.state === 'authenticated') {
                authenticated = true;
                setStatus('connected');
              } else if (frame.state === 'failed') {
                const message = typeof frame.message === 'string' && frame.message
                  ? frame.message
                  : 'SSH 认证失败，请核对登录账号、密钥、密码和服务器允许的认证方式。';
                setDiagnostic(message);
                finish('error', '');
              }
              return;
            }
            if (frame?.type === 'ssh_diagnostic' && typeof frame.message === 'string') {
              setDiagnostic(frame.message);
              finish('error', '');
              return;
            }
            const request = parseRequest(frame);
            if (!request || waiting) {
              finish('error', '无法校验主机指纹请求，已停止连接。');
              return;
            }
            waiting = request;
            term.options.disableStdin = true;
            setStatus('trust');
            setReview(null);
            setConfirm(null);
            setPanel(null);
            setShowSearch(false);
            setTrust(request);
            deadline = window.setTimeout(() => answerRef.current?.(request.id, false), Math.max(0,request.expiresAt - Date.now()));
            return;
          }
          term.write(ev.data);
          if (ev.data.includes('[KeyDeck]')) finish('error', '终端启动失败，请核对上方提示。');
        }
      };
      ws.onerror = () => finish('error', '终端通道连接失败，请检查本地服务和应用授权后重试。');
      ws.onclose = () => finish('closed', authenticated ? '会话已结束，请查看终端输出或重新连接。' : 'SSH 会话未完成认证或已结束，请查看终端输出后重试。');
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (!event.ctrlKey && !event.metaKey) return;
      const key = event.key.toLowerCase();
      if (!['f', '+', '=', '-', '0'].includes(key)) return;
      event.preventDefault();
      event.stopPropagation();
      if (key === 'f') {
        setShowSearch(true);
        searchInputRef.current?.focus();
      } else zoom(key === '0' ? 0 : key === '-' ? -1 : 1);
    };
    const handlePaste = (event: ClipboardEvent) => {
      const text = event.clipboardData?.getData('text') ?? '';
      if (!text || canInsert(text)) return;
      event.preventDefault();
      event.stopPropagation();
      if (wsRef.current?.readyState !== WebSocket.OPEN) return;
      setPanel(null);
      setReview({ title: '核对粘贴内容', text, danger: false, fromSnippet: false });
    };
    el.addEventListener('keydown', handleKeyDown, true);
    el.addEventListener('paste', handlePaste, true);
    connect().catch(() => finish('error', '无法启动终端，请检查应用授权与本地服务。'));
    const observer = new ResizeObserver(fitVisible);
    observer.observe(el);
    return () => {
      disposed = true;
      window.clearTimeout(deadline);
      answerRef.current = null;
      el.removeEventListener('keydown', handleKeyDown, true);
      el.removeEventListener('paste', handlePaste, true);
      observer.disconnect();
      linkDisposable.dispose();
      decorationsRef.current.forEach(decoration => decoration.dispose());
      decorationsRef.current = [];
      wsRef.current?.close();
      wsRef.current = null;
      resizeRef.current = null;
      disconnectRef.current = null;
      term.dispose();
      termRef.current = null;
    };
  }, [server?.id, isLocal, nonce]);

  useEffect(() => {
    if (!termRef.current) return;
    termRef.current.options = appearanceOptions(prefs);
    resizeRef.current?.();
  }, [prefs]);

  useEffect(() => {
    if (!focused) { setPanel(null); return; }
    if (review || confirm || trust) return;
    if (showSearch) { searchInputRef.current?.focus(); return; }
    if (!panel) termRef.current?.focus();
  }, [focused, showSearch, nonce, !!review, confirm, panel, trust]);

  const matchingSnippets = snippets.filter(sn =>
    `${sn.name} ${sn.command}`.toLowerCase().includes(snipFilter.trim().toLowerCase()));
  const [stateLabel, dot] = states[status];
  const canSend = online && (isLocal || shellReady);
  const insertText = review && canSend && reviewedInput(review.text, 'insert');
  const confirmedText = review && canSend && reviewedInput(review.text, review.fromSnippet ? 'execute' : 'paste');

  return (
    <div className="relative flex-1 flex flex-col min-w-0 min-h-0 overflow-hidden text-xs text-slate-200" style={{ background: options.theme.background }}
      onKeyDown={e => {
        if (e.key !== 'Escape') return;
        if (authAsk) {
          e.preventDefault();
          e.stopPropagation();
          answerAuth('');
          return;
        }
        if (trust) {
        e.preventDefault();
        e.stopPropagation();
        answerRef.current?.(trust.id,false);
        return;
      }
      if (review || confirm || panel || showSearch) {
          e.preventDefault();
          e.stopPropagation();
          setReview(null);
          setConfirm(null);
          setPanel(null);
          clearSearchHighlights();
          setShowSearch(false);
        }
      }}>
      <div ref={controlsRef} className="contents">
        <div className="h-10 px-2 bg-[#10243A] border-b border-slate-700/60 flex items-center gap-2 shrink-0 overflow-x-auto no-scrollbar">
          <div className="flex-1 min-w-[100px] flex items-center gap-2" title={target}>
            <span title={status === 'auth' ? 'SSH 认证进行中，请在终端中完成登录' : stateLabel}
              className={`w-2 h-2 rounded-full shrink-0 ${dot}`} />
            <div className="min-w-0">
              <div className="text-xs font-medium text-white truncate">{server?.name ?? endpoint}</div>
              <div className="text-[11px] text-slate-300 truncate">
                {stateLabel}{!isLocal && <span className="mono text-slate-400"> · {endpoint}</span>}
              </div>
            </div>
          </div>
          <div className="flex items-center gap-0.5 shrink-0">
            {onBatch && <button type="button" title="多窗格输入" className={tool} onClick={onBatch}><Send size={14}/></button>}
          {onToggleSplit && <>
              <button type="button" className={tool} title="左右分屏" onClick={() => onToggleSplit('row')}><Columns2 size={15} /></button>
              <button type="button" className={tool} title="上下分屏" onClick={() => onToggleSplit('col')}><Rows2 size={15} /></button>
              <span className="h-4 w-px bg-slate-600 mx-1" />
            </>}
            <button type="button" className={tool} title="搜索终端输出 (Ctrl+F)" aria-pressed={showSearch}
              onClick={() => { setPanel(null); if (showSearch) { clearSearchHighlights(); setSearchTerm(''); setSearchMatches([]); } setShowSearch(v => !v); }}><Search size={15} /></button>
            <button type="button" className={tool} title="复制给 AI（优先选中内容，否则最近 200 行）"
              onMouseDown={e => e.preventDefault()}
              onClick={() => void copyRecentOutputForAi()}>
              {copiedAi ? <Check size={15} className="text-emerald-400" /> : <Copy size={15} />}
            </button>
            <button type="button" className={tool} title="常用命令" aria-pressed={panel === 'snippets'}
              onClick={() => setPanel(v => v === 'snippets' ? null : 'snippets')}><Braces size={16} /></button>
            <button type="button" className={tool} title="终端外观" aria-pressed={panel === 'appearance'}
              onClick={() => setPanel(v => v === 'appearance' ? null : 'appearance')}><Palette size={15} /></button>
            <button type="button" className={tool} title="更多操作" aria-expanded={panel === 'more'}
              onClick={() => setPanel(v => v === 'more' ? null : 'more')}><MoreHorizontal size={17} /></button>
            {closed ? (
              <button type="button" title="重新连接" className="flex items-center gap-1 text-sky-300 px-1.5 py-1 rounded hover:bg-white/10"
                onClick={() => requestAction('reconnect')}><RefreshCw size={14} />重连</button>
            ) : (
              <button type="button" className={tool + ' hover:text-red-300'} title="断开连接"
                onClick={() => requestAction('disconnect')}><Power size={15} /></button>
            )}
            {onCloseSplitPane && <button type="button" className={tool} title="关闭当前窗格"
              onClick={() => requestAction('close')}><X size={16} /></button>}
          </div>
        </div>

        {diagnostic && <div role="alert" className="flex items-center flex-wrap gap-2 px-3 py-2 border-b border-red-400/25 bg-red-950/80 text-red-100">
        <span className="flex-1 min-w-[140px] leading-5">{diagnostic}</span>
        {onOpenDetails && <button className="text-sky-200 underline" onClick={onOpenDetails}>查看主机详情</button>}
        <button type="button" title="关闭诊断提示" onClick={()=>setDiagnostic('')}><X size={15}/></button>
      </div>}
      {showSearch && (
          <div className="px-2 py-1 bg-[#0B1726] border-b border-slate-700/60 flex items-center gap-1 shrink-0">
            <input ref={searchInputRef} value={searchTerm}
              onChange={e => { setSearchTerm(e.target.value); runBufferSearch(e.target.value); }}
              onKeyDown={e => {
                if (e.key === 'Enter' && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  runBufferSearch(searchTerm, searchIdx + (e.shiftKey ? -1 : 1));
                }
              }}
              placeholder="搜索输出 · Enter 下一项，Shift+Enter 上一项" className={field + ' flex-1 min-w-0 px-2 py-1'} />
            <span className="mono text-slate-400 shrink-0">{searchMatches.length ? searchIdx + 1 : 0}/{searchMatches.length}</span>
            <button type="button" className={tool} onClick={() => runBufferSearch(searchTerm, searchIdx - 1)} title="上一项"><ChevronUp size={16} /></button>
            <button type="button" className={tool} onClick={() => runBufferSearch(searchTerm, searchIdx + 1)} title="下一项"><ChevronDown size={16} /></button>
            <button type="button" className={tool} onClick={() => { clearSearchHighlights(); setShowSearch(false); setSearchTerm(''); setSearchMatches([]); }} title="关闭搜索"><X size={15} /></button>
          </div>
        )}

        <div className="flex-1 flex min-h-0 overflow-hidden">
          <div ref={containerRef} onClick={() => termRef.current?.focus()} className="flex-1 min-w-0 min-h-0 p-2 overflow-hidden" />
        </div>

        {panel && <>
          <div className="absolute inset-x-0 top-10 bottom-0 z-10" onPointerDown={e => { e.preventDefault(); setPanel(null); }} />
          <aside className={`absolute z-10 right-1 top-10 max-h-[calc(100%-2.75rem)] overflow-y-auto p-2 border border-slate-600 bg-[#102034] shadow-xl rounded-lg max-w-[98%] ${panel === 'snippets' ? 'w-80' : 'w-56'}`}>
            {panel === 'more' && <>
              <button type="button" className={menuItem} onClick={() => { setPanel(null); termRef.current?.clear(); }}><Trash2 size={15} />清屏</button>
              <button type="button" className={menuItem} onClick={() => requestAction('reconnect')}><RefreshCw size={15} />重新连接</button>
              {onSwitchSplitPane && <button type="button" className={menuItem} onClick={() => requestAction('switch')}><ArrowLeftRight size={15} />切换会话</button>}
              {onOpenDetails && <button type="button" className={menuItem} onClick={() => { setPanel(null); onOpenDetails(); }}><Settings2 size={15} />打开主机详情</button>}
              {onOpenExternal && <button type="button" className={menuItem} onClick={() => { setPanel(null); onOpenExternal(); }}><ExternalLink size={15} />在外部 SSH 窗口打开</button>}
            </>}
            {panel === 'appearance' && <div className="px-1 py-1 space-y-3">
              <div className="font-semibold">终端外观 <span className="font-normal text-slate-400">· 适用于所有窗格</span></div>
              <label className="flex items-center justify-between">配色
                <select className={field + ' p-1 w-28'} value={prefs.palette}
                  onChange={e => changeAppearance({ palette: e.target.value as Appearance['palette'] })}>
                  {paletteChoices().map(choice => <option key={choice.id} value={choice.id}>{choice.name}</option>)}
                </select>
              </label>
              <label className="flex items-center justify-between">字体
                <select className={field + ' p-1 w-32'} value={prefs.fontFamily}
                  onChange={e => changeAppearance({ fontFamily: e.target.value })}>
                  {fontChoices().map(choice => <option key={choice.id} value={choice.id}>{choice.name}</option>)}
                </select>
              </label>
              <div className="flex items-center justify-between">字号
                <div className="flex items-center gap-1">
                  <button type="button" className={tool} title="减小字号 (Ctrl+−)" onClick={() => zoom(-1)}><Minus size={15} /></button>
                  <button type="button" title="恢复默认字号 (Ctrl+0)" className="mono w-12 p-1 border border-slate-600 rounded" onClick={() => zoom(0)}>{prefs.fontSize}px</button>
                  <button type="button" className={tool} title="增大字号 (Ctrl++)" onClick={() => zoom(1)}><Plus size={15} /></button>
                </div>
              </div>
              <label className="flex items-center justify-between">光标
                <select className={field + ' p-1 w-28'} value={prefs.cursorStyle}
                  onChange={e => changeAppearance({ cursorStyle: e.target.value as Appearance['cursorStyle'] })}>
                  <option value="block">方块</option><option value="bar">竖线</option><option value="underline">下划线</option>
                </select>
              </label>
              <label className="flex items-center justify-between">光标闪烁
                <input type="checkbox" checked={prefs.cursorBlink} onChange={e => changeAppearance({ cursorBlink: e.target.checked })} />
              </label>
            </div>}
            {panel === 'snippets' && <>
              <div className="flex items-center justify-between mb-2">
                <span className="font-semibold">常用命令</span>
                <button type="button" className={tool} onClick={() => setPanel(null)} title="关闭常用命令"><X size={15} /></button>
              </div>
              <input autoFocus value={snipFilter} onChange={e => setSnipFilter(e.target.value)} placeholder="搜索命令"
                className={field + ' w-full px-2 py-1.5'} />
              {!online && <p className="pt-2 text-amber-300">请先打开终端通道</p>}
              {matchingSnippets.map(sn => {
                const danger = sn.risk_level !== 'safe';
                const mustReview = !shellReady || danger || !canInsert(sn.command);
                return (
                  <div key={sn.id} className="mt-2 p-2.5 bg-slate-900 rounded-md space-y-1.5">
                    <div className="flex items-center justify-between gap-2"><strong className="truncate">{sn.name}</strong>
                      {danger && <span className="text-amber-300 shrink-0">高风险</span>}
                    </div>
                    <div className="mono text-slate-300 truncate">{sn.command}</div>
                    <div className="flex justify-end gap-3">
                      {!mustReview && <button type="button" disabled={!online} className="hover:underline disabled:opacity-50" onClick={() => requestSnippet(sn, false)}>仅填入</button>}
                      <button type="button" disabled={!online} className="flex items-center gap-1 text-sky-300 hover:underline disabled:opacity-50"
                        onClick={() => requestSnippet(sn, true)}><Send size={12} />{mustReview ? '预览命令' : '发送并回车'}</button>
                    </div>
                  </div>
                );
              })}
              {!matchingSnippets.length && <p className="text-center text-slate-400 py-5">{snippets.length ? '没有匹配的命令' : '暂无常用命令'}</p>}
            </>}
          </aside>
        </>}
      </div>
      {trust && <HostKeyReview key={trust.id} request={trust} focused={focused}
      target={target || ''} decide={(id, allow) => answerRef.current?.(id, allow)}/>}
    {(confirm || review) && (
        <div className="absolute inset-0 z-30 overflow-y-auto bg-black/65 p-2 flex">
          <div role="dialog" aria-label={confirm ? actionNames[confirm] : '预览命令'} className="m-auto min-w-0 w-full max-w-lg rounded-lg border border-slate-600 bg-[#102034] p-4 shadow-xl space-y-3">
            <div className="text-sm font-semibold text-white break-all">{confirm ? actionNames[confirm] : review?.title}</div>
            <div className="mono break-all text-sky-300">{target}</div>
            {confirm ? <>
              <p>{confirm === 'disconnect' ? '将断开当前会话，保留终端输出。' : '将结束当前会话，未保存的终端输出会丢失。'}</p>
              <div className="flex gap-2 justify-end">
                <button type="button" autoFocus onClick={() => setConfirm(null)} className="py-1.5 px-3 border border-slate-600 rounded">取消</button>
                <button type="button" onClick={() => perform(confirm)} className="py-1.5 px-3 bg-red-600 text-white rounded">{actionNames[confirm]}</button>
              </div>
            </> : review && <>
              <textarea autoFocus aria-label="待发送内容" spellCheck={false} value={review.text}
                onChange={e => setReview({ ...review, text: e.target.value })}
                className={field + ' w-full mono p-2 h-28 resize-y'} />
              <p className="text-amber-200">{review.danger ? '高风险命令。' : ''}
                {hasUnsafeControls(review.text) ? '含制表符或控制字符，请移除后再发送。' :
                  !canInsert(review.text) ? '换行可能立即执行命令。仅填入时会去掉末尾换行，含内部换行时不可仅填入。' : '请核对目标、当前目录及命令内容。'}</p>
              {!isLocal && <label className="flex items-center gap-2">
                <input type="checkbox" checked={shellReady} onChange={e => setShellReady(e.target.checked)} />
                我已在此会话中完成 SSH 登录并进入 Shell
              </label>}
              <div className="flex flex-wrap gap-2 justify-end">
                <button type="button" onClick={() => setReview(null)} className="py-1.5 px-3 hover:underline">取消</button>
                <button type="button" disabled={!insertText} onClick={() => insertText && send(insertText)}
                  className="py-1.5 px-3 border border-slate-500 rounded disabled:opacity-40">仅填入</button>
                <button type="button" disabled={!confirmedText} onClick={() => confirmedText && send(confirmedText)}
                  className="py-1.5 px-3 bg-red-600 text-white rounded disabled:opacity-40">
                  {review.fromSnippet ? '确认发送并回车' : '确认发送（可能执行）'}
                </button>
              </div>
            </>}
          </div>
        </div>
      )}
      {authAsk && (
        <div className="absolute inset-0 z-40 flex overflow-y-auto bg-black/65 p-3">
          <form
            onSubmit={(e) => { e.preventDefault(); answerAuth(authAsk.value); }}
            role="dialog"
            aria-label="需要完成额外认证"
            className="m-auto w-full max-w-sm rounded-lg border border-slate-600 bg-[#102034] p-4 shadow-xl space-y-3 text-xs text-slate-200"
          >
            <div className="text-sm font-semibold text-white">需要完成额外认证</div>
            <p className="mono text-slate-400 break-all">{target}</p>
            <div className="rounded-md bg-[#081727] border border-slate-700 px-3 py-2">
              <div className="text-[11px] text-slate-400 mb-1">服务器提示</div>
              <div className="text-sky-200 break-words">{authAsk.prompt}</div>
            </div>
            <input
              autoFocus
              type="password"
              aria-label="认证信息"
              autoComplete="one-time-code"
              spellCheck={false}
              value={authAsk.value}
              onChange={(e) => setAuthAsk({ ...authAsk, value: e.target.value })}
              placeholder="输入验证码 / 一次性密码 / 密码"
              className={field + ' w-full px-3 py-2'}
            />
            <p className="text-[11px] text-slate-400 leading-5">服务器通过 keyboard-interactive 发起的额外验证，输入内容只用于本次连接。</p>
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => answerAuth('')} className="py-1.5 px-3 hover:underline">取消</button>
              <button type="submit" className="py-1.5 px-3 rounded bg-sky-600 hover:bg-sky-500 text-white">提交</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
