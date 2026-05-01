import { useState, useEffect, useCallback } from 'react';
import {
  listHunts, runHunt, runNlHunt, createHuntTemplate, deleteHuntTemplate,
  getHuntStats, addIoc, listIocs,
  type HuntTemplate, type HuntResult,
} from '@/api/client';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Search, Play, Plus, Trash2, Target, Shield, Clock, ChevronDown, ChevronUp, AlertTriangle, Database } from 'lucide-react';

// ── Category colors ───────────────────────────────────────────────────────────

const CATEGORY_COLORS: Record<string, string> = {
  'Credential Access':   'bg-red-500/15 text-red-400 border-red-500/30',
  'Lateral Movement':    'bg-orange-500/15 text-orange-400 border-orange-500/30',
  'Privilege Escalation':'bg-purple-500/15 text-purple-400 border-purple-500/30',
  'Exfiltration':        'bg-yellow-500/15 text-yellow-400 border-yellow-500/30',
  'Initial Access':      'bg-blue-500/15 text-blue-400 border-blue-500/30',
  'Insider Threat':      'bg-pink-500/15 text-pink-400 border-pink-500/30',
  'Threat Intelligence': 'bg-cyan-500/15 text-cyan-400 border-cyan-500/30',
  'Detection':           'bg-green-500/15 text-green-400 border-green-500/30',
  'Custom':              'bg-muted text-muted-foreground border-border',
};

function CategoryBadge({ category }: { category: string }) {
  const cls = CATEGORY_COLORS[category] || CATEGORY_COLORS.Custom;
  return <span className={`inline-flex items-center px-2 py-0.5 rounded text-[10px] font-medium border ${cls}`}>{category}</span>;
}

// ── Hunt card ─────────────────────────────────────────────────────────────────

function HuntCard({
  hunt,
  onRun,
  onDelete,
  running,
}: {
  hunt: HuntTemplate;
  onRun: (id: string) => void;
  onDelete: (id: string) => void;
  running: boolean;
}) {
  return (
    <Card className="bg-card border-border hover:border-primary/30 transition-colors">
      <CardContent className="p-4">
        <div className="flex items-start justify-between gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-medium text-sm text-foreground">{hunt.name}</span>
              {hunt.builtin && (
                <Badge variant="outline" className="text-[9px] px-1.5 py-0">built-in</Badge>
              )}
              <CategoryBadge category={hunt.category} />
            </div>
            <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{hunt.description}</p>
            <div className="flex items-center gap-3 mt-2 text-[10px] text-muted-foreground">
              {hunt.mitre.length > 0 && (
                <span className="font-mono">{hunt.mitre.join(', ')}</span>
              )}
              {hunt.run_count > 0 && (
                <span className="flex items-center gap-1">
                  <Clock className="h-3 w-3" />
                  {hunt.run_count} runs · {hunt.last_hits} last hits
                </span>
              )}
            </div>
            {hunt.tags.length > 0 && (
              <div className="flex flex-wrap gap-1 mt-2">
                {hunt.tags.map(t => (
                  <span key={t} className="text-[9px] px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                    {t}
                  </span>
                ))}
              </div>
            )}
          </div>
          <div className="flex flex-col gap-2 flex-shrink-0">
            <Button
              size="sm"
              onClick={() => onRun(hunt.hunt_id)}
              disabled={running}
              className="h-7 text-xs"
            >
              <Play className="h-3 w-3 mr-1" />
              {running ? 'Running...' : 'Run'}
            </Button>
            {!hunt.builtin && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => onDelete(hunt.hunt_id)}
                className="h-7 text-xs text-muted-foreground hover:text-red-400"
              >
                <Trash2 className="h-3 w-3" />
              </Button>
            )}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}

// ── Result panel ──────────────────────────────────────────────────────────────

function ResultPanel({ result }: { result: HuntResult }) {
  const [expanded, setExpanded] = useState(false);
  const verdictColor = result.summary.verdict.startsWith('HIGH')
    ? 'text-red-400' : result.summary.verdict.startsWith('INVESTIGATE')
    ? 'text-orange-400' : result.summary.verdict.startsWith('REVIEW')
    ? 'text-yellow-400' : 'text-green-400';

  return (
    <Card className="bg-card border-border">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="text-sm flex items-center gap-2">
            <Target className="h-4 w-4 text-primary" />
            {result.hunt_name || result.question || 'Hunt Results'}
          </CardTitle>
          <div className="flex items-center gap-2">
            <span className="text-xs font-mono text-primary">{result.hit_count} hits</span>
            <Button size="sm" variant="ghost" onClick={() => setExpanded(e => !e)} className="h-6 w-6 p-0">
              {expanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
            </Button>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        {/* Verdict */}
        <div className={`text-sm font-medium ${verdictColor}`}>
          {result.summary.verdict}
        </div>

        {/* Summary stats */}
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {Object.entries(result.summary.by_severity || {}).map(([sev, count]) => (
            <div key={sev} className="text-center">
              <div className="text-lg font-bold font-mono text-foreground">{count as number}</div>
              <div className="text-[10px] text-muted-foreground">{sev}</div>
            </div>
          ))}
        </div>

        {/* Top users and actions */}
        <div className="grid grid-cols-2 gap-4 text-xs">
          <div>
            <div className="text-muted-foreground mb-1">Top Users</div>
            {Object.entries(result.summary.by_user || {}).slice(0, 3).map(([user, count]) => (
              <div key={user} className="flex justify-between font-mono">
                <span className="text-foreground/80 truncate">{user}</span>
                <span className="text-muted-foreground ml-2">{count as number}</span>
              </div>
            ))}
          </div>
          <div>
            <div className="text-muted-foreground mb-1">Top Actions</div>
            {Object.entries(result.summary.by_action || {}).slice(0, 3).map(([action, count]) => (
              <div key={action} className="flex justify-between font-mono">
                <span className="text-foreground/80 truncate">{action}</span>
                <span className="text-muted-foreground ml-2">{count as number}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Expanded events table */}
        {expanded && result.events.length > 0 && (
          <div className="mt-3 border border-border rounded overflow-hidden">
            <table className="w-full text-[11px]">
              <thead>
                <tr className="bg-muted/50">
                  <th className="text-left px-3 py-2 text-muted-foreground font-medium">Time</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-medium">User</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-medium">Action</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-medium">Severity</th>
                  <th className="text-left px-3 py-2 text-muted-foreground font-medium">IP</th>
                </tr>
              </thead>
              <tbody>
                {result.events.slice(0, 50).map((ev, i) => (
                  <tr key={i} className="border-t border-border hover:bg-muted/20">
                    <td className="px-3 py-1.5 font-mono text-muted-foreground">
                      {ev.timestamp ? String(ev.timestamp).slice(0, 16).replace('T', ' ') : '—'}
                    </td>
                    <td className="px-3 py-1.5 font-mono">{String(ev.user || '—')}</td>
                    <td className="px-3 py-1.5 font-mono text-primary/80">{String(ev.action || '—')}</td>
                    <td className="px-3 py-1.5">
                      <span className={`font-mono ${
                        ev.severity === 'CRITICAL' ? 'text-red-400' :
                        ev.severity === 'HIGH' ? 'text-orange-400' :
                        ev.severity === 'MEDIUM' ? 'text-yellow-400' : 'text-muted-foreground'
                      }`}>{String(ev.severity || '—')}</span>
                    </td>
                    <td className="px-3 py-1.5 font-mono text-muted-foreground">{String(ev.source_ip || '—')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {result.events.length > 50 && (
              <div className="px-3 py-2 text-[10px] text-muted-foreground border-t border-border">
                Showing 50 of {result.events.length} events
              </div>
            )}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function ThreatHunting() {
  const [hunts, setHunts]           = useState<HuntTemplate[]>([]);
  const [results, setResults]       = useState<HuntResult[]>([]);
  const [stats, setStats]           = useState<{ total_hunts: number; total_runs: number; total_iocs: number } | null>(null);
  const [nlQuery, setNlQuery]       = useState('');
  const [runningId, setRunningId]   = useState<string | null>(null);
  const [nlRunning, setNlRunning]   = useState(false);
  const [activeTab, setActiveTab]   = useState<'hunts' | 'create' | 'iocs'>('hunts');
  const [filterCat, setFilterCat]   = useState('');
  const [iocs, setIocs]             = useState<Record<string, unknown>[]>([]);

  // Create form
  const [newName, setNewName]       = useState('');
  const [newDesc, setNewDesc]       = useState('');
  const [newQuery, setNewQuery]     = useState('');
  const [newCat, setNewCat]         = useState('Custom');
  const [newMitre, setNewMitre]     = useState('');
  const [newTags, setNewTags]       = useState('');
  const [creating, setCreating]     = useState(false);

  // IOC form
  const [iocType, setIocType]       = useState('ip');
  const [iocValue, setIocValue]     = useState('');
  const [iocDesc, setIocDesc]       = useState('');
  const [addingIoc, setAddingIoc]   = useState(false);

  const loadHunts = useCallback(async () => {
    try {
      const data = await listHunts(filterCat || undefined);
      setHunts(data.hunts);
    } catch (e) { console.error(e); }
  }, [filterCat]);

  useEffect(() => {
    loadHunts();
    getHuntStats().then(setStats).catch(() => {});
  }, [loadHunts]);

  useEffect(() => {
    if (activeTab === 'iocs') {
      listIocs().then(r => setIocs(r.iocs)).catch(() => {});
    }
  }, [activeTab]);

  const handleRun = async (huntId: string) => {
    setRunningId(huntId);
    try {
      const result = await runHunt(huntId);
      setResults(prev => [result, ...prev]);
    } catch (e) { console.error(e); }
    finally { setRunningId(null); }
  };

  const handleNlRun = async () => {
    if (!nlQuery.trim()) return;
    setNlRunning(true);
    try {
      const result = await runNlHunt(nlQuery);
      setResults(prev => [result, ...prev]);
    } catch (e) { console.error(e); }
    finally { setNlRunning(false); }
  };

  const handleDelete = async (huntId: string) => {
    try {
      await deleteHuntTemplate(huntId);
      setHunts(prev => prev.filter(h => h.hunt_id !== huntId));
    } catch (e: unknown) {
      alert(e instanceof Error ? e.message : 'Delete failed');
    }
  };

  const handleCreate = async () => {
    if (!newName.trim() || !newQuery.trim()) return;
    setCreating(true);
    try {
      const hunt = await createHuntTemplate({
        name: newName, description: newDesc, query_nl: newQuery,
        category: newCat, mitre: newMitre, tags: newTags,
      });
      setHunts(prev => [hunt, ...prev]);
      setNewName(''); setNewDesc(''); setNewQuery(''); setNewMitre(''); setNewTags('');
      setActiveTab('hunts');
    } catch (e) { console.error(e); }
    finally { setCreating(false); }
  };

  const handleAddIoc = async () => {
    if (!iocValue.trim()) return;
    setAddingIoc(true);
    try {
      await addIoc({ ioc_type: iocType, value: iocValue, description: iocDesc });
      setIocValue(''); setIocDesc('');
      const r = await listIocs();
      setIocs(r.iocs);
    } catch (e) { console.error(e); }
    finally { setAddingIoc(false); }
  };

  const categories = ['', 'Credential Access', 'Lateral Movement', 'Privilege Escalation',
    'Exfiltration', 'Initial Access', 'Insider Threat', 'Threat Intelligence', 'Detection', 'Custom'];

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-foreground flex items-center gap-2">
            <Search className="h-6 w-6 text-primary" />
            Threat Hunting Workbench
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            Write, save, and run threat hunting queries — NL or raw ES
          </p>
        </div>
        {stats && (
          <div className="flex items-center gap-4 text-xs text-muted-foreground">
            <span><span className="text-foreground font-mono">{stats.total_hunts}</span> hunts</span>
            <span><span className="text-foreground font-mono">{stats.total_runs}</span> runs</span>
            <span><span className="text-foreground font-mono">{stats.total_iocs}</span> IOCs</span>
          </div>
        )}
      </div>

      {/* NL Query bar */}
      <Card className="bg-card border-border">
        <CardContent className="p-4">
          <div className="flex gap-3">
            <div className="flex-1 relative">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder='Natural language hunt: "failed logins from Russia in the last 7 days"'
                value={nlQuery}
                onChange={e => setNlQuery(e.target.value)}
                onKeyDown={e => e.key === 'Enter' && handleNlRun()}
                className="pl-9 font-mono text-sm"
              />
            </div>
            <Button onClick={handleNlRun} disabled={nlRunning || !nlQuery.trim()}>
              <Play className="h-4 w-4 mr-2" />
              {nlRunning ? 'Hunting...' : 'Hunt'}
            </Button>
          </div>
          <p className="text-[10px] text-muted-foreground mt-2">
            Powered by NL Query Engine — translates natural language to Elasticsearch queries
          </p>
        </CardContent>
      </Card>

      {/* Results */}
      {results.length > 0 && (
        <div className="space-y-3">
          <h2 className="text-sm font-medium text-foreground flex items-center gap-2">
            <Target className="h-4 w-4 text-primary" />
            Hunt Results ({results.length})
          </h2>
          {results.map((r, i) => <ResultPanel key={i} result={r} />)}
        </div>
      )}

      {/* Tabs */}
      <div className="flex gap-1 border-b border-border">
        {(['hunts', 'create', 'iocs'] as const).map(tab => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px ${
              activeTab === tab
                ? 'border-primary text-primary'
                : 'border-transparent text-muted-foreground hover:text-foreground'
            }`}
          >
            {tab === 'hunts' ? 'Hunt Library' : tab === 'create' ? 'Create Hunt' : 'IOC Manager'}
          </button>
        ))}
      </div>

      {/* Hunt library */}
      {activeTab === 'hunts' && (
        <div className="space-y-4">
          {/* Category filter */}
          <div className="flex flex-wrap gap-2">
            {categories.map(cat => (
              <button
                key={cat || 'all'}
                onClick={() => setFilterCat(cat)}
                className={`text-xs px-3 py-1 rounded-full border transition-colors ${
                  filterCat === cat
                    ? 'border-primary text-primary bg-primary/10'
                    : 'border-border text-muted-foreground hover:border-primary/50'
                }`}
              >
                {cat || 'All'}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            {hunts.map(hunt => (
              <HuntCard
                key={hunt.hunt_id}
                hunt={hunt}
                onRun={handleRun}
                onDelete={handleDelete}
                running={runningId === hunt.hunt_id}
              />
            ))}
            {hunts.length === 0 && (
              <div className="col-span-2 text-center py-12 text-muted-foreground text-sm">
                No hunts found
              </div>
            )}
          </div>
        </div>
      )}

      {/* Create hunt */}
      {activeTab === 'create' && (
        <Card className="bg-card border-border max-w-2xl">
          <CardHeader>
            <CardTitle className="text-sm flex items-center gap-2">
              <Plus className="h-4 w-4 text-primary" />
              Create Hunt Template
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-2">
              <label className="text-xs text-muted-foreground">Name *</label>
              <Input value={newName} onChange={e => setNewName(e.target.value)} placeholder="e.g. Suspicious S3 Downloads" />
            </div>
            <div className="space-y-2">
              <label className="text-xs text-muted-foreground">Description</label>
              <Input value={newDesc} onChange={e => setNewDesc(e.target.value)} placeholder="What does this hunt look for?" />
            </div>
            <div className="space-y-2">
              <label className="text-xs text-muted-foreground">Natural Language Query *</label>
              <Input
                value={newQuery}
                onChange={e => setNewQuery(e.target.value)}
                placeholder='e.g. "bulk S3 downloads from external IPs in the last 7 days"'
                className="font-mono text-sm"
              />
              <p className="text-[10px] text-muted-foreground">
                This will be automatically translated to an Elasticsearch query
              </p>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <label className="text-xs text-muted-foreground">Category</label>
                <select
                  value={newCat}
                  onChange={e => setNewCat(e.target.value)}
                  className="w-full bg-card border border-border rounded px-3 py-2 text-sm text-foreground"
                >
                  {categories.slice(1).map(c => <option key={c} value={c}>{c}</option>)}
                </select>
              </div>
              <div className="space-y-2">
                <label className="text-xs text-muted-foreground">MITRE Techniques</label>
                <Input value={newMitre} onChange={e => setNewMitre(e.target.value)} placeholder="T1110, T1078" />
              </div>
            </div>
            <div className="space-y-2">
              <label className="text-xs text-muted-foreground">Tags (comma-separated)</label>
              <Input value={newTags} onChange={e => setNewTags(e.target.value)} placeholder="s3, exfiltration, cloud" />
            </div>
            <Button onClick={handleCreate} disabled={creating || !newName.trim() || !newQuery.trim()}>
              <Plus className="h-4 w-4 mr-2" />
              {creating ? 'Creating...' : 'Create Hunt'}
            </Button>
          </CardContent>
        </Card>
      )}

      {/* IOC Manager */}
      {activeTab === 'iocs' && (
        <div className="space-y-4">
          {/* Add IOC */}
          <Card className="bg-card border-border max-w-2xl">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm flex items-center gap-2">
                <Shield className="h-4 w-4 text-primary" />
                Add Indicator of Compromise
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <div className="space-y-1">
                  <label className="text-xs text-muted-foreground">Type</label>
                  <select
                    value={iocType}
                    onChange={e => setIocType(e.target.value)}
                    className="w-full bg-card border border-border rounded px-3 py-2 text-sm text-foreground"
                  >
                    {['ip', 'domain', 'hash', 'user', 'email'].map(t => <option key={t} value={t}>{t}</option>)}
                  </select>
                </div>
                <div className="space-y-1 col-span-2">
                  <label className="text-xs text-muted-foreground">Value *</label>
                  <Input value={iocValue} onChange={e => setIocValue(e.target.value)} placeholder="103.21.45.89" className="font-mono" />
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-xs text-muted-foreground">Description</label>
                <Input value={iocDesc} onChange={e => setIocDesc(e.target.value)} placeholder="Known C2 server" />
              </div>
              <Button onClick={handleAddIoc} disabled={addingIoc || !iocValue.trim()} size="sm">
                <Plus className="h-4 w-4 mr-2" />
                {addingIoc ? 'Adding...' : 'Add IOC'}
              </Button>
            </CardContent>
          </Card>

          {/* IOC list */}
          <Card className="bg-card border-border">
            <CardHeader className="pb-2">
              <CardTitle className="text-sm flex items-center gap-2">
                <Database className="h-4 w-4 text-primary" />
                Active IOCs ({iocs.length})
              </CardTitle>
            </CardHeader>
            <CardContent>
              {iocs.length === 0 ? (
                <p className="text-sm text-muted-foreground py-4 text-center">No IOCs added yet</p>
              ) : (
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-border">
                      <th className="text-left py-2 text-muted-foreground font-medium">Type</th>
                      <th className="text-left py-2 text-muted-foreground font-medium">Value</th>
                      <th className="text-left py-2 text-muted-foreground font-medium">Severity</th>
                      <th className="text-left py-2 text-muted-foreground font-medium">Description</th>
                      <th className="text-left py-2 text-muted-foreground font-medium">Added</th>
                    </tr>
                  </thead>
                  <tbody>
                    {iocs.map((ioc, i) => (
                      <tr key={i} className="border-b border-border/50 hover:bg-muted/20">
                        <td className="py-2">
                          <Badge variant="outline" className="text-[9px]">{String(ioc.ioc_type)}</Badge>
                        </td>
                        <td className="py-2 font-mono text-primary/80">{String(ioc.value)}</td>
                        <td className="py-2">
                          <span className={`font-mono ${
                            ioc.severity === 'CRITICAL' ? 'text-red-400' :
                            ioc.severity === 'HIGH' ? 'text-orange-400' : 'text-yellow-400'
                          }`}>{String(ioc.severity)}</span>
                        </td>
                        <td className="py-2 text-muted-foreground">{String(ioc.description || '—')}</td>
                        <td className="py-2 text-muted-foreground font-mono">
                          {ioc.created_at ? String(ioc.created_at).slice(0, 10) : '—'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </div>
  );
}
