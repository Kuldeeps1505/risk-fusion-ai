import { useEffect, useState, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import { getDeceptionStats, listHoneypots, addHoneypot, getHoneypotEvents } from '@/api/client';
import { Shield, Plus, RefreshCw, AlertTriangle, Trash2, Eye } from 'lucide-react';

type Honeypot = {
  asset_id: string; asset_type: string; asset_value: string;
  description: string; trigger_count: number; last_triggered?: string;
};

const TYPE_COLORS: Record<string, string> = {
  account:  'text-primary bg-primary/10 border-primary/30',
  ip:       'text-severity-medium bg-severity-medium/10 border-severity-medium/30',
  file:     'text-severity-high bg-severity-high/10 border-severity-high/30',
  hostname: 'text-severity-low bg-severity-low/10 border-severity-low/30',
  opencanary:'text-severity-critical bg-severity-critical/10 border-severity-critical/30',
};

export default function DeceptionManager() {
  const navigate = useNavigate();
  const [stats, setStats] = useState<{ total_honeypots: number; active_honeypots: number; by_type: Record<string, number>; total_triggers: number } | null>(null);
  const [honeypots, setHoneypots] = useState<Honeypot[]>([]);
  const [events, setEvents] = useState<Record<string, unknown>[]>([]);
  const [loading, setLoading] = useState(true);
  const [showAdd, setShowAdd] = useState(false);
  const [newType, setNewType] = useState('account');
  const [newValue, setNewValue] = useState('');
  const [newDesc, setNewDesc] = useState('');
  const [adding, setAdding] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [s, h, e] = await Promise.all([
        getDeceptionStats().catch(() => null),
        listHoneypots(true),
        getHoneypotEvents(20).catch(() => ({ events: [] })),
      ]);
      if (s) setStats(s);
      setHoneypots(h.honeypots);
      setEvents(e.events);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to load');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  const handleAdd = async () => {
    if (!newValue.trim()) return;
    setAdding(true);
    try {
      await addHoneypot(newType, newValue.trim(), newDesc.trim());
      toast.success(`Honeypot added: ${newType} "${newValue}"`);
      setNewValue(''); setNewDesc(''); setShowAdd(false);
      load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to add honeypot');
    } finally {
      setAdding(false);
    }
  };

  const inputCls = "bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground focus:outline-none focus:ring-1 focus:ring-primary";

  return (
    <div className="p-6 space-y-5">
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Deception Technology</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            Honeypot assets · Zero false positives · OpenCanary integration
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={() => setShowAdd(s => !s)}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors">
            <Plus className="h-3.5 w-3.5" /> Add Honeypot
          </button>
          <button onClick={load} disabled={loading} className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {/* Stats */}
      {stats && (
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {[
            { label: 'Active Honeypots', value: stats.active_honeypots, color: 'text-primary' },
            { label: 'Total Triggers',   value: stats.total_triggers,   color: stats.total_triggers > 0 ? 'text-severity-critical' : 'text-severity-low' },
            { label: 'Account traps',    value: stats.by_type?.account ?? 0,  color: 'text-primary' },
            { label: 'File traps',       value: stats.by_type?.file ?? 0,     color: 'text-severity-high' },
          ].map(s => (
            <div key={s.label} className="cyber-card p-4">
              <div className={`text-2xl font-bold font-mono ${s.color}`}>{s.value}</div>
              <div className="text-xs text-muted-foreground mt-1">{s.label}</div>
            </div>
          ))}
        </div>
      )}

      {/* Add honeypot form */}
      {showAdd && (
        <div className="cyber-card p-5 border-primary/20">
          <h2 className="section-label">Add Honeypot Asset</h2>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-3">
            <div>
              <label className="text-xs text-muted-foreground mb-1 block">Type</label>
              <select value={newType} onChange={e => setNewType(e.target.value)} className={inputCls}>
                <option value="account">Account</option>
                <option value="ip">IP Address</option>
                <option value="file">File Path</option>
                <option value="hostname">Hostname</option>
              </select>
            </div>
            <div className="lg:col-span-2">
              <label className="text-xs text-muted-foreground mb-1 block">Value</label>
              <input value={newValue} onChange={e => setNewValue(e.target.value)}
                placeholder={newType === 'account' ? 'svc-honeypot-01' : newType === 'file' ? '/honeypot/passwords.txt' : newType === 'ip' ? '192.0.2.100' : 'honeypot-db-01'}
                className={`${inputCls} w-full`} />
            </div>
            <div>
              <label className="text-xs text-muted-foreground mb-1 block">Description</label>
              <input value={newDesc} onChange={e => setNewDesc(e.target.value)}
                placeholder="Fake admin account" className={`${inputCls} w-full`} />
            </div>
          </div>
          <div className="flex gap-2">
            <button onClick={handleAdd} disabled={!newValue.trim() || adding}
              className="px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-50">
              {adding ? 'Adding…' : 'Add Honeypot'}
            </button>
            <button onClick={() => setShowAdd(false)} className="px-4 py-2 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
              Cancel
            </button>
          </div>
          <p className="text-xs text-muted-foreground mt-3">
            Any event touching this asset will be automatically flagged as CRITICAL with fidelity 100/100 — zero false positives.
          </p>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Honeypot list */}
        <div className="cyber-card p-5">
          <h2 className="section-label">Active Honeypots ({honeypots.length})</h2>
          {honeypots.length === 0 ? (
            <p className="text-sm text-muted-foreground">No honeypots configured</p>
          ) : (
            <div className="space-y-2">
              {honeypots.map(hp => (
                <div key={hp.asset_id} className="flex items-center gap-3 py-2.5 border-b border-border last:border-0 text-sm">
                  <span className={`px-2 py-0.5 rounded border text-xs font-mono font-bold flex-shrink-0 ${TYPE_COLORS[hp.asset_type] ?? 'text-muted-foreground border-border'}`}>
                    {hp.asset_type}
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="font-mono text-foreground truncate">{hp.asset_value}</div>
                    {hp.description && <div className="text-xs text-muted-foreground">{hp.description}</div>}
                  </div>
                  <div className="text-right flex-shrink-0">
                    {hp.trigger_count > 0 ? (
                      <span className="text-xs font-mono font-bold text-severity-critical">
                        ⚠ {hp.trigger_count} triggers
                      </span>
                    ) : (
                      <span className="text-xs text-severity-low font-mono">✓ clean</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Recent honeypot events */}
        <div className="cyber-card p-5">
          <h2 className="section-label">Recent Honeypot Triggers</h2>
          {events.length === 0 ? (
            <div className="text-center py-8">
              <Shield className="h-10 w-10 text-severity-low mx-auto mb-3" />
              <p className="text-sm text-severity-low font-semibold">No triggers detected</p>
              <p className="text-xs text-muted-foreground mt-1">Your honeypots are clean</p>
            </div>
          ) : (
            <div className="space-y-2">
              {events.map((ev, i) => (
                <div key={i}
                  className="flex items-start gap-3 px-3 py-2.5 rounded-lg bg-severity-critical/5 border border-severity-critical/20 cursor-pointer hover:bg-severity-critical/10 transition-colors"
                  onClick={() => navigate(`/incidents/${ev.event_id}`)}>
                  <AlertTriangle className="h-4 w-4 text-severity-critical flex-shrink-0 mt-0.5" />
                  <div className="flex-1 min-w-0">
                    <div className="text-sm font-semibold text-severity-critical">
                      {String(ev.honeypot_type ?? 'honeypot').toUpperCase()} TRIGGERED
                    </div>
                    <div className="text-xs text-muted-foreground font-mono">
                      {String(ev.honeypot_asset ?? '—')} · user={String(ev.user ?? '—')} · ip={String(ev.source_ip ?? '—')}
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {ev.timestamp ? new Date(String(ev.timestamp)).toLocaleString() : '—'}
                    </div>
                  </div>
                  <Eye className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* OpenCanary setup guide */}
      <div className="cyber-card p-5 border-primary/10">
        <h2 className="section-label">OpenCanary Integration</h2>
        <p className="text-sm text-muted-foreground mb-3">
          Deploy OpenCanary on any Linux machine to create real network honeypots. Configure it to send alerts to RiskFusion.
        </p>
        <div className="bg-navy-hover rounded-lg p-4 border border-border font-mono text-xs text-muted-foreground space-y-1">
          <p className="text-primary"># Install OpenCanary</p>
          <p>pip install opencanary</p>
          <p className="text-primary mt-2"># opencanary.conf — add webhook</p>
          <p>{`"webhooks": [{"url": "http://YOUR_SERVER:8000/deception/webhook"}]`}</p>
          <p className="text-primary mt-2"># Run</p>
          <p>opencanaryd --start</p>
        </div>
        <p className="text-xs text-muted-foreground mt-3">
          Any connection to OpenCanary (SSH, HTTP, FTP, SMB, RDP, etc.) will POST to <code className="font-mono text-primary">/deception/webhook</code> and appear here as a CRITICAL event.
        </p>
      </div>
    </div>
  );
}
