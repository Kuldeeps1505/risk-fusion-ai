import { useState, useEffect, useRef, useCallback } from 'react';
import { Terminal, Pause, Play, Trash2, Filter, RefreshCw, Wifi, WifiOff } from 'lucide-react';
import { getEvents, getApiBase } from '@/api/client';

interface LogEntry {
  id: string;
  timestamp: string;
  level: 'INFO' | 'WARN' | 'ERROR' | 'DEBUG' | 'CRITICAL';
  source: string;
  message: string;
}

const levelColors: Record<string, string> = {
  INFO:     'text-primary',
  WARN:     'text-severity-medium',
  ERROR:    'text-severity-high',
  DEBUG:    'text-muted-foreground',
  CRITICAL: 'text-severity-critical',
};

function severityToLevel(severity: string, action: string): LogEntry['level'] {
  const s = severity?.toUpperCase();
  if (s === 'CRITICAL') return 'CRITICAL';
  if (s === 'HIGH')     return 'ERROR';
  if (s === 'MEDIUM')   return 'WARN';
  if (action?.includes('failed') || action?.includes('error')) return 'WARN';
  return 'INFO';
}

function eventToLogEntry(ev: Record<string, unknown>, idx: number): LogEntry {
  const ts = ev.timestamp ? new Date(String(ev.timestamp)) : new Date();
  const action  = String(ev.action ?? 'event');
  const user    = ev.user     ? String(ev.user)     : null;
  const ip      = ev.source_ip ? String(ev.source_ip) : null;
  const hostname= ev.hostname ? String(ev.hostname) : null;
  const raw     = ev.raw_log  ? String(ev.raw_log)  : null;
  const verdict = ev.verdict  ? ` [${ev.verdict}]`  : '';

  const msg = raw ?? [
    action.replace(/_/g, ' '),
    user     && `user=${user}`,
    ip       && `src=${ip}`,
    hostname && `host=${hostname}`,
    verdict,
  ].filter(Boolean).join(' · ');

  return {
    id:        String(ev.event_id ?? idx),
    timestamp: ts.toISOString().slice(11, 23),
    level:     severityToLevel(String(ev.severity ?? ''), action),
    source:    String(ev.source_type ?? 'siem').toLowerCase(),
    message:   msg.slice(0, 200),
  };
}

/** Build WebSocket URL from the API base (handles dev proxy and prod nginx) */
function buildWsUrl(): string {
  const base = getApiBase();
  // If base is a relative path like '/api', use current host
  if (base.startsWith('/')) {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}${base}/ws/events`;
  }
  // Absolute URL — swap http(s) for ws(s)
  return base.replace(/^https?/, base.startsWith('https') ? 'wss' : 'ws') + '/ws/events';
}

type ConnState = 'connecting' | 'live' | 'polling' | 'error';

export function EventLog() {
  const [logs, setLogs]     = useState<LogEntry[]>([]);
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<string>('ALL');
  const [connState, setConnState] = useState<ConnState>('connecting');
  const [error, setError]   = useState<string | null>(null);

  const scrollRef  = useRef<HTMLDivElement>(null);
  const seenIds    = useRef(new Set<string>());
  const wsRef      = useRef<WebSocket | null>(null);
  const pollRef    = useRef<ReturnType<typeof setInterval> | null>(null);
  const pausedRef  = useRef(paused);
  pausedRef.current = paused;

  // ── Ingest new events (deduped) ──────────────────────────────────────────
  const ingestEvents = useCallback((evs: Record<string, unknown>[]) => {
    if (pausedRef.current) return;
    const newEntries: LogEntry[] = [];
    evs.forEach((ev, i) => {
      const entry = eventToLogEntry(ev, i);
      if (!seenIds.current.has(entry.id)) {
        seenIds.current.add(entry.id);
        newEntries.push(entry);
      }
    });
    if (newEntries.length > 0) {
      setLogs(prev => [...prev, ...newEntries].slice(-300));
      setError(null);
    }
  }, []);

  // ── Polling fallback ─────────────────────────────────────────────────────
  const startPolling = useCallback(() => {
    setConnState('polling');
    if (pollRef.current) clearInterval(pollRef.current);
    const poll = async () => {
      try {
        const res = await getEvents(30);
        ingestEvents(res.events);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'API error');
        setConnState('error');
      }
    };
    poll(); // immediate first fetch
    pollRef.current = setInterval(poll, 10_000);
  }, [ingestEvents]);

  // ── WebSocket connection ─────────────────────────────────────────────────
  const connectWs = useCallback(() => {
    if (wsRef.current?.readyState === WebSocket.OPEN) return;
    setConnState('connecting');

    const ws = new WebSocket(buildWsUrl());
    wsRef.current = ws;

    ws.onopen = () => {
      setConnState('live');
      setError(null);
      // Cancel polling if it was running
      if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null; }
    };

    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data) as { type: string; events?: Record<string, unknown>[]; count?: number };
        if (msg.type === 'events' && msg.events?.length) {
          ingestEvents(msg.events);
        } else if (msg.type === 'ping') {
          // Respond with pong so backend knows we're alive
          ws.send('pong');
        }
      } catch { /* malformed message */ }
    };

    ws.onerror = () => {
      setConnState('polling');
      setError('WS unavailable — polling');
    };

    ws.onclose = () => {
      wsRef.current = null;
      // Fall back to polling, retry WS after 15s
      startPolling();
      setTimeout(connectWs, 15_000);
    };
  }, [ingestEvents, startPolling]);

  // ── Mount: try WebSocket, fall back to polling ───────────────────────────
  useEffect(() => {
    connectWs();
    return () => {
      wsRef.current?.close();
      if (pollRef.current) clearInterval(pollRef.current);
    };
  }, [connectWs]);

  // ── Auto-scroll ──────────────────────────────────────────────────────────
  useEffect(() => {
    if (!paused && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [logs, paused]);

  const filtered = filter === 'ALL' ? logs : logs.filter(l => l.level === filter);

  const connIcon = connState === 'live'
    ? <Wifi className="h-3 w-3 text-severity-low" />
    : connState === 'polling'
    ? <RefreshCw className="h-3 w-3 text-severity-medium animate-spin" style={{ animationDuration: '3s' }} />
    : connState === 'connecting'
    ? <Wifi className="h-3 w-3 text-muted-foreground animate-pulse" />
    : <WifiOff className="h-3 w-3 text-severity-high" />;

  const connLabel = connState === 'live' ? 'LIVE' : connState === 'polling' ? 'POLL' : connState === 'connecting' ? '…' : 'ERR';
  const connColor = connState === 'live' ? 'text-severity-low' : connState === 'polling' ? 'text-severity-medium' : 'text-muted-foreground';

  return (
    <div className="cyber-card flex flex-col" style={{ height: 300 }}>
      {/* Header */}
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-border flex-shrink-0 bg-navy-hover">
        <div className="flex items-center gap-3">
          <Terminal className="h-4 w-4 text-primary" style={{ filter: 'drop-shadow(0 0 4px hsl(195,100%,50%))' }} />
          <span className="text-sm font-bold text-foreground uppercase tracking-widest">Event Stream</span>
          <span className="text-xs font-mono text-muted-foreground">{logs.length} entries</span>
          {/* Connection status badge */}
          <div className={`flex items-center gap-1.5 px-2 py-0.5 rounded border text-xs font-mono font-bold ${
            connState === 'live'
              ? 'bg-severity-low/10 border-severity-low/30 text-severity-low'
              : connState === 'polling'
              ? 'bg-severity-medium/10 border-severity-medium/30 text-severity-medium'
              : 'bg-muted border-border text-muted-foreground'
          }`}>
            {connIcon}
            {connLabel}
          </div>
          {error && <span className="text-xs text-severity-high">· {error}</span>}
        </div>

        <div className="flex items-center gap-2">
          {/* Level filters */}
          <div className="flex items-center gap-0.5">
            <Filter className="h-3 w-3 text-muted-foreground mr-1" />
            {['ALL', 'CRITICAL', 'ERROR', 'WARN', 'INFO'].map(l => (
              <button key={l} onClick={() => setFilter(l)}
                className={`text-xs font-mono px-2 py-1 rounded transition-colors ${
                  filter === l ? 'bg-primary/20 text-primary' : 'text-muted-foreground hover:text-foreground'
                }`}>
                {l}
              </button>
            ))}
          </div>
          {/* Reconnect */}
          <button onClick={connectWs} title="Reconnect WebSocket"
            className="p-1 rounded hover:bg-muted transition-colors">
            <RefreshCw className="h-3.5 w-3.5 text-muted-foreground" />
          </button>
          {/* Pause/Resume */}
          <button onClick={() => setPaused(p => !p)} title={paused ? 'Resume' : 'Pause'}
            className="p-1 rounded hover:bg-muted transition-colors">
            {paused
              ? <Play  className="h-3.5 w-3.5 text-severity-low" />
              : <Pause className="h-3.5 w-3.5 text-muted-foreground" />}
          </button>
          {/* Clear */}
          <button onClick={() => { setLogs([]); seenIds.current.clear(); }} title="Clear"
            className="p-1 rounded hover:bg-muted transition-colors">
            <Trash2 className="h-3.5 w-3.5 text-muted-foreground" />
          </button>
        </div>
      </div>

      {/* Log lines */}
      <div ref={scrollRef} className="flex-1 overflow-y-auto overflow-x-hidden font-mono text-xs leading-5 p-2 space-y-0.5">
        {filtered.length === 0 && (
          <div className="text-center text-xs text-muted-foreground py-6">
            {connState === 'connecting' ? 'Connecting to event stream…' :
             error ? 'Stream unavailable' :
             'No events — ingest logs to populate'}
          </div>
        )}
        {filtered.map(log => (
          <div key={log.id} className="flex gap-3 hover:bg-muted/30 px-2 py-0.5 rounded group">
            <span className="text-muted-foreground flex-shrink-0 w-[90px] tabular-nums">{log.timestamp}</span>
            <span className={`flex-shrink-0 w-[56px] font-bold ${levelColors[log.level]}`}>{log.level}</span>
            <span className="text-primary/70 flex-shrink-0 w-[56px] truncate">{log.source}</span>
            <span className="text-foreground/80 truncate">{log.message}</span>
          </div>
        ))}
        {paused && (
          <div className="text-center text-xs text-severity-medium py-1 font-mono">── stream paused ──</div>
        )}
      </div>
    </div>
  );
}
