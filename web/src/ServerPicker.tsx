import React, { useEffect, useRef, useState } from 'react';
import { Check, ChevronDown, Server } from 'lucide-react';
import { endpoint, matchesHost } from './Hosts';
import type { ServerItem } from './api';

interface ServerPickerProps {
  servers: ServerItem[];
  value: string;
  onChange: (serverId: string) => void;
  hostColor: (name: string) => string;
}

export const ServerPicker: React.FC<ServerPickerProps> = ({
  servers,
  value,
  onChange,
  hostColor,
}) => {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const active = servers.find((s) => s.id === value);
  const [query, setQuery] = useState('');
  const choices = servers.filter(s => matchesHost(s, query));

  useEffect(() => {
    if (!open) {setQuery('');return;}
    const onClick = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('mousedown', onClick);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onClick);
      window.removeEventListener('keydown', onKey);
    };
  }, [open]);

  if (!active) return null;

  return (
    <div ref={rootRef} className="relative text-xs">
      <button
        type="button"
      aria-label={"切换目标主机 "+active.name}
        onClick={() => setOpen((v) => !v)}
        className={`flex items-center gap-2 pl-2 pr-2.5 h-8 rounded-lg bg-white border transition ${
          open
            ? 'border-[#1A85FF] ring-2 ring-[#1A85FF]/15'
            : 'border-slate-200 hover:border-slate-300'
        }`}
      >
        <span
          className="w-4 h-4 rounded flex items-center justify-center text-white shrink-0"
          style={{ backgroundColor: hostColor(active.name) }}
        >
          <Server className="w-2.5 h-2.5" />
        </span>
        <span className="font-medium text-slate-900">{active.name}</span>
        <span className="mono text-xs text-slate-600">
          {endpoint(active)}
        </span>
        <ChevronDown
          className={`w-3.5 h-3.5 text-slate-400 transition-transform ${open ? 'rotate-180' : ''}`}
        />
      </button>

      {open && (
        <div className="absolute right-0 w-80 top-[calc(100%+4px)] z-40 bg-white border border-slate-200 rounded-xl shadow-xl py-1 overflow-hidden">
          <div className="p-2"><input className="bg-slate-50 p-2 w-full border rounded-lg" autoFocus value={query}
            onChange={e=>setQuery(e.target.value)} placeholder="按名称、账号、地址或分组筛选"/></div>
          <div className="overflow-y-auto max-h-64">
          {!choices.length && <p className="text-slate-500 px-3 py-2">未找到匹配的主机</p>}
          {choices.map((s) => {
            const selected = s.id === active.id;
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => {
                  onChange(s.id);
                  setOpen(false);
                }}
                className={`w-full px-3 py-2 flex items-center gap-2.5 text-left transition ${
                  selected ? 'bg-blue-50/70' : 'hover:bg-slate-50'
                }`}
              >
                <span
                  className="w-6 h-6 rounded-md flex items-center justify-center text-white shrink-0"
                  style={{ backgroundColor: hostColor(s.name) }}
                >
                  <Server className="w-3 h-3" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="font-medium text-slate-900 truncate">{s.name}</div>
                  <div className="mono text-xs text-slate-600 truncate">
                    {endpoint(s)}
                  </div>
                </div>
                {selected && <Check className="w-3.5 h-3.5 text-[#1A85FF] shrink-0" />}
              </button>
            );
          })}
          </div>
        </div>
      )}
    </div>
  );
};
