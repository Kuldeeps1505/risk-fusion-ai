import { useState, useEffect, useCallback } from 'react';
import { useParams, useNavigate } from 'react-router-dom';
import { ArrowLeft, ChevronDown, ChevronRight, Copy, Download, Save, Clock, BookOpen, Trash2, Plus } from 'lucide-react';
import { toast } from 'sonner';
import { generatePlaybook, getEventById } from '@/api/client';
import { mapBackendEventToIncident } from '@/lib/mapBackendEvent';
import { mapApiPhasesToPlaybookPhases } from '@/lib/mapPlaybook';
import type { PlaybookPhase as PlaybookPhaseType, Incident, AnalystNote } from '@/types';
import { AnimatePresence, motion } from 'framer-motion';

// ─── localStorage keys ────────────────────────────────────────────────────────

const storageKey = (id: string, suffix: string) => `playbook:${id}:${suffix}`;

function loadJson<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    return JSON.parse(raw) as T;
  } catch { return fallback; }
}

function saveJson(key: string, value: unknown) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* quota */ }
}

// ─── Compliance items — derived from MITRE technique ─────────────────────────

const BASE_CHECKLIST = [
  { id: 'evidence',   text: 'Preserve all evidence (logs, memory dumps, disk images) before any remediation' },
  { id: 'chain',      text: 'Maintain chain of custody documentation for all collected evidence' },
  { id: 'timeline',   text: 'Document complete incident timeline with timestamps' },
  { id: 'notify_mgmt', text: 'Notify management / CISO within 1 hour of confirmed incident' },
];

const MITRE_CHECKLIST: Record<string, { id: string; text: string }[]> = {
  T1110: [
    { id: 'rbi_6h',    text: 'Notify RBI within 6 hours (banking regulation)' },
    { id: 'lockout',   text: 'Enforce account lockout policy review' },
    { id: 'mfa',       text: 'Verify MFA is enforced on all privileged accounts' },
  ],
  T1041: [
    { id: 'dpdp',      text: 'Assess PII breach scope under DPDP Act 2023' },
    { id: 'rbi_data',  text: 'Report data exfiltration to RBI within 6 hours' },
    { id: 'dlp',       text: 'Review DLP policy — identify what data left the network' },
  ],
  T1078: [
    { id: 'cred_reset', text: 'Force password reset for all affected accounts' },
    { id: 'session',    text: 'Invalidate all active sessions for compromised accounts' },
  ],
  T1021: [
    { id: 'lateral',   text: 'Map all systems accessed via lateral movement' },
    { id: 'smb',       text: 'Review SMB/RDP access logs for scope assessment' },
  ],
  T1068: [
    { id: 'privesc',   text: 'Audit all privilege escalation paths on affected systems' },
    { id: 'patch',     text: 'Apply emergency patch for exploited vulnerability' },
  ],
};

function buildChecklist(mitreIds: string[]): { id: string; text: string }[] {
  const items = [...BASE_CHECKLIST];
  const seen = new Set(items.map(i => i.id));
  for (const id of mitreIds) {
    for (const item of MITRE_CHECKLIST[id] ?? []) {
      if (!seen.has(item.id)) { items.push(item); seen.add(item.id); }
    }
  }
  return items;
}

// ─── Playbook history entry ───────────────────────────────────────────────────

interface HistoryEntry {
  incidentId: string;
  generatedAt: string;
  summary: string;
  genSec: number;
  phaseCount: number;
}

const HISTORY_KEY = 'playbook:history';

function addToHistory(entry: HistoryEntry) {
  const history = loadJson<HistoryEntry[]>(HISTORY_KEY, []);
  const updated = [entry, ...history.filter(h => h.incidentId !== entry.incidentId)].slice(0, 20);
  saveJson(HISTORY_KEY, updated);
}

// ─── Phase section ────────────────────────────────────────────────────────────

function PhaseSection({ phase, expanded, onToggle, onStepToggle }: {
  phase: PlaybookPhaseType;
  expanded: boolean;
  onToggle: () => void;
  onStepToggle: (id: string) => void;
}) {
  const completed = phase.steps.filter(s => s.completed).length;
  const total = phase.steps.length;
  const pct = total ? Math.round((completed / total) * 100) : 0;

  const phaseColor = phase.phaseNumber === 1 ? 'text-severity-critical' :
    phase.phaseNumber === 2 ? 'text-severity-high' :
    phase.phaseNumber === 3 ? 'text-severity-medium' :
    phase.phaseNumber === 4 ? 'text-primary' : 'text-severity-low';

  return (
    <div className="cyber-card overflow-hidden">
      <button type="button" onClick={onToggle}
        className="w-full flex items-center gap-3 px-5 py-4 hover:bg-navy-hover transition-colors text-left">
        <span className={`text-xs font-mono font-bold w-6 ${phaseColor}`}>{phase.phaseNumber}</span>
        {expanded
          ? <ChevronDown className="h-4 w-4 text-muted-foreground flex-shrink-0" />
          : <ChevronRight className="h-4 w-4 text-muted-foreground flex-shrink-0" />}
        <div className="flex-1">
          <span className="text-sm font-bold text-foreground">{phase.title}</span>
          <span className="text-xs text-muted-foreground ml-3">{phase.timeframe}</span>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-xs font-mono text-muted-foreground">{completed}/{total}</span>
          <div className="w-20 h-1.5 bg-border rounded-full overflow-hidden">
            <div className="h-full bg-primary rounded-full transition-all duration-500"
              style={{ width: `${pct}%` }} />
          </div>
          <span className="text-xs font-mono text-primary w-8 text-right">{pct}%</span>
        </div>
      </button>

      <AnimatePresence>
        {expanded && (
          <motion.div initial={{ height: 0 }} animate={{ height: 'auto' }} exit={{ height: 0 }} className="overflow-hidden">
            <div className="px-5 pb-4 space-y-2 border-t border-border">
              {phase.steps.map((step, i) => (
                <div key={step.id}
                  className={`flex items-start gap-3 px-3 py-3 rounded-lg text-sm transition-colors ${
                    step.completed ? 'opacity-50 bg-severity-low/5' : 'hover:bg-navy-hover'
                  }`}>
                  <button type="button" onClick={() => onStepToggle(step.id)}
                    className={`mt-0.5 h-5 w-5 rounded border-2 flex items-center justify-center flex-shrink-0 transition-all ${
                      step.completed
                        ? 'bg-severity-low border-severity-low'
                        : 'border-muted-foreground hover:border-primary'
                    }`}>
                    {step.completed && <span className="text-xs text-background font-bold">✓</span>}
                  </button>
                  <div className="flex-1 min-w-0">
                    <p className={`font-medium ${step.completed ? 'line-through text-muted-foreground' : 'text-foreground'}`}>
                      {i + 1}. {step.description}
                    </p>
                    
                    {/* Enhanced fields from new playbook generator */}
                    {step.command && (
                      <div className="mt-2 p-2 rounded bg-muted border border-border">
                        <div className="flex items-center justify-between mb-1">
                          <span className="text-xs font-mono text-muted-foreground">Command:</span>
                          <button onClick={() => navigator.clipboard.writeText(step.command || '')}
                            className="text-xs text-primary hover:underline">
                            Copy
                          </button>
                        </div>
                        <code className="text-xs text-foreground block whitespace-pre-wrap">{step.command}</code>
                      </div>
                    )}
                    
                    {step.expectedOutput && (
                      <div className="mt-2 flex items-start gap-2 text-xs">
                        <span className="text-severity-low">✓</span>
                        <div>
                          <span className="font-semibold text-severity-low">Expected: </span>
                          <span className="text-muted-foreground">{step.expectedOutput}</span>
                        </div>
                      </div>
                    )}
                    
                    {step.redFlag && (
                      <div className="mt-2 flex items-start gap-2 text-xs">
                        <span className="text-severity-high">⚠</span>
                        <div>
                          <span className="font-semibold text-severity-high">Red flag: </span>
                          <span className="text-muted-foreground">{step.redFlag}</span>
                        </div>
                      </div>
                    )}
                    
                    {step.escalationTrigger && (
                      <div className="mt-2 flex items-start gap-2 text-xs">
                        <span className="text-primary">⚡</span>
                        <div>
                          <span className="font-semibold text-primary">Escalate if: </span>
                          <span className="text-muted-foreground">{step.escalationTrigger}</span>
                        </div>
                      </div>
                    )}
                    
                    {step.estimatedTimeMinutes && (
                      <div className="mt-2 text-xs text-muted-foreground">
                        ⏱ Estimated time: ~{step.estimatedTimeMinutes} minutes
                      </div>
                    )}
                    
                    {step.details && !step.command && (
                      <p className="text-xs text-muted-foreground mt-1 pl-3 border-l border-primary/30">
                        {step.details}
                      </p>
                    )}
                    {step.completed && step.completedBy && (
                      <p className="text-xs text-severity-low mt-1">
                        ✓ {step.completedBy} · {step.completedAt?.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                      </p>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

// ─── Main component ───────────────────────────────────────────────────────────

export default function PlaybookViewer() {
  const { id } = useParams();
  const navigate = useNavigate();

  const [incident, setIncident] = useState<Incident | null>(null);
  const [phases, setPhases] = useState<PlaybookPhaseType[]>([]);
  const [expanded, setExpanded] = useState<Record<number, boolean>>({ 1: true, 2: true });
  const [loading, setLoading] = useState(true);
  const [meta, setMeta] = useState<{ summary?: string; generatedAt?: string; genSec?: number; jurisdiction?: Record<string, unknown> }>({});

  // Persisted state
  const [notes, setNotes] = useState<AnalystNote[]>([]);
  const [newNote, setNewNote] = useState('');
  const [checklist, setChecklist] = useState<{ id: string; text: string; checked: boolean }[]>([]);
  const [history, setHistory] = useState<HistoryEntry[]>([]);
  const [showHistory, setShowHistory] = useState(false);

  // Load persisted data on mount
  useEffect(() => {
    if (!id) return;
    const savedNotes = loadJson<{ author: string; timestamp: string; content: string }[]>(
      storageKey(id, 'notes'), []
    );
    setNotes(savedNotes.map(n => ({ ...n, timestamp: new Date(n.timestamp) })));
    setHistory(loadJson<HistoryEntry[]>(HISTORY_KEY, []));
  }, [id]);

  // Persist notes whenever they change
  useEffect(() => {
    if (!id || notes.length === 0) return;
    saveJson(storageKey(id, 'notes'), notes.map(n => ({ ...n, timestamp: n.timestamp.toISOString() })));
  }, [id, notes]);

  // Persist step progress whenever phases change
  useEffect(() => {
    if (!id || phases.length === 0) return;
    const progress = phases.flatMap(p => p.steps.filter(s => s.completed).map(s => s.id));
    saveJson(storageKey(id, 'progress'), progress);
  }, [id, phases]);

  // Persist checklist
  useEffect(() => {
    if (!id || checklist.length === 0) return;
    saveJson(storageKey(id, 'checklist'), checklist);
  }, [id, checklist]);

  // Load playbook
  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    (async () => {
      setLoading(true);
      try {
        const ev = await getEventById(id);
        if (!cancelled) setIncident(mapBackendEventToIncident(ev));
      } catch {
        if (!cancelled) setIncident(null);
      }

      try {
        const resp = await generatePlaybook(id, 25);
        if (cancelled) return;

        let mapped = mapApiPhasesToPlaybookPhases(resp.playbook?.phases ?? []);

        // Restore saved step progress
        const savedProgress = loadJson<string[]>(storageKey(id, 'progress'), []);
        if (savedProgress.length > 0) {
          mapped = mapped.map(p => ({
            ...p,
            steps: p.steps.map(s => savedProgress.includes(s.id)
              ? { ...s, completed: true, completedBy: 'You (restored)' }
              : s
            ),
          }));
        }

        setPhases(mapped);
        setMeta({
          summary: resp.playbook?.summary,
          generatedAt: resp.generated_at,
          genSec: resp.generation_time_seconds,
          jurisdiction: resp.jurisdiction as Record<string, unknown> | undefined,
        });

        // Build dynamic compliance checklist from MITRE techniques
        const mitreIds = resp.mitre_techniques ?? [];
        const savedChecklist = loadJson<{ id: string; text: string; checked: boolean }[]>(
          storageKey(id, 'checklist'), []
        );
        if (savedChecklist.length > 0) {
          setChecklist(savedChecklist);
        } else {
          setChecklist(buildChecklist(mitreIds).map(item => ({ ...item, checked: false })));
        }

        // Add to history
        const entry: HistoryEntry = {
          incidentId: id,
          generatedAt: resp.generated_at,
          summary: resp.playbook?.summary ?? '',
          genSec: resp.generation_time_seconds,
          phaseCount: mapped.length,
        };
        addToHistory(entry);
        setHistory(loadJson<HistoryEntry[]>(HISTORY_KEY, []));

      } catch (e) {
        toast.error(e instanceof Error ? e.message : 'Playbook generation failed');
        if (!cancelled) setPhases([]);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [id]);

  const incidentLabel = incident?.id ?? id ?? '—';

  const toggleStep = (phaseNum: number, stepId: string) => {
    setPhases(prev => prev.map(p =>
      p.phaseNumber === phaseNum ? {
        ...p,
        steps: p.steps.map(s => s.id === stepId ? {
          ...s,
          completed: !s.completed,
          completedBy: s.completed ? undefined : 'You',
          completedAt: s.completed ? undefined : new Date(),
        } : s),
      } : p
    ));
  };

  const addNote = () => {
    if (!newNote.trim()) return;
    setNotes(prev => [...prev, { author: 'You', timestamp: new Date(), content: newNote.trim() }]);
    setNewNote('');
    toast.success('Note saved');
  };

  const deleteNote = (i: number) => {
    setNotes(prev => prev.filter((_, idx) => idx !== i));
  };

  const saveTemplate = useCallback(() => {
    if (!id || phases.length === 0) return;
    const text = [
      `PLAYBOOK: ${incidentLabel}`,
      `Generated: ${meta.generatedAt ?? new Date().toISOString()}`,
      `Summary: ${meta.summary ?? '—'}`,
      '',
      ...phases.map(p =>
        `PHASE ${p.phaseNumber}: ${p.title} (${p.timeframe})\n` +
        p.steps.map((s, i) => `  ${i + 1}. ${s.description}`).join('\n')
      ),
      '',
      'COMPLIANCE CHECKLIST:',
      ...checklist.map(c => `  [${c.checked ? 'X' : ' '}] ${c.text}`),
      '',
      'ANALYST NOTES:',
      ...notes.map(n => `  [${n.timestamp.toLocaleString()}] ${n.author}: ${n.content}`),
    ].join('\n');

    const blob = new Blob([text], { type: 'text/plain' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `playbook-${id?.slice(0, 8)}-${new Date().toISOString().slice(0, 10)}.txt`;
    a.click();
    toast.success('Playbook template saved');
  }, [id, phases, checklist, notes, meta, incidentLabel]);

  const completedSteps = phases.flatMap(p => p.steps).filter(s => s.completed).length;
  const totalSteps = phases.flatMap(p => p.steps).length;
  const overallPct = totalSteps ? Math.round((completedSteps / totalSteps) * 100) : 0;

  return (
    <div className="p-6 space-y-5">

      {/* Back + header */}
      <div className="flex items-center justify-between">
        <button type="button" onClick={() => navigate(`/incidents/${incidentLabel}`)}
          className="flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground transition-colors">
          <ArrowLeft className="h-4 w-4" /> Back to Incident
        </button>
        <button type="button" onClick={() => setShowHistory(h => !h)}
          className={`flex items-center gap-2 text-sm border rounded-lg px-3 py-1.5 transition-colors ${
            showHistory ? 'bg-primary/10 text-primary border-primary/30' : 'text-muted-foreground border-border hover:bg-muted'
          }`}>
          <Clock className="h-4 w-4" />
          History ({history.length})
        </button>
      </div>

      {/* History panel */}
      {showHistory && (
        <div className="cyber-card p-5">
          <h2 className="section-label">Playbook History</h2>
          {history.length === 0 ? (
            <p className="text-sm text-muted-foreground">No playbooks generated yet</p>
          ) : (
            <div className="space-y-2">
              {history.map((h, i) => (
                <div key={i} className="flex items-center gap-3 py-2.5 border-b border-border last:border-0 text-sm">
                  <BookOpen className="h-4 w-4 text-muted-foreground flex-shrink-0" />
                  <div className="flex-1 min-w-0">
                    <span className="font-mono text-foreground truncate block">{h.incidentId.slice(0, 20)}…</span>
                    <span className="text-xs text-muted-foreground">{new Date(h.generatedAt).toLocaleString()} · {h.phaseCount} phases · {h.genSec}s</span>
                  </div>
                  <button onClick={() => navigate(`/playbooks/${h.incidentId}`)}
                    className="text-xs text-primary hover:underline flex-shrink-0">
                    Open
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Playbook header */}
      <div className="cyber-card p-5">
        <div className="flex items-start justify-between gap-4 mb-3">
          <div>
            <div className="flex items-center gap-3 mb-1">
              <span className="text-base font-bold text-foreground font-mono">{incidentLabel.slice(0, 24)}…</span>
              <span className="text-xs font-mono text-muted-foreground px-2 py-0.5 rounded bg-muted border border-border">NIST SP 800-61r2</span>
            </div>
            {meta.summary && <p className="text-sm text-muted-foreground">{meta.summary}</p>}
            {meta.genSec != null && (
              <p className="text-xs text-muted-foreground font-mono mt-1">
                Generated in {meta.genSec}s · {new Date(meta.generatedAt ?? '').toLocaleString()}
              </p>
            )}
            {/* Regulatory badges — Upgrade 7 */}
            {meta.jurisdiction && (() => {
              const j = meta.jurisdiction as { regulations?: Record<string, { name: string }>; has_pii?: boolean; has_financial?: boolean; is_india?: boolean; is_eu?: boolean };
              const regs = Object.entries(j.regulations ?? {}).filter(([k]) => k !== 'NIST_800_61');
              if (regs.length === 0) return null;
              return (
                <div className="flex flex-wrap gap-2 mt-2">
                  {regs.map(([key, reg]) => (
                    <span key={key} className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono font-bold bg-severity-high/10 text-severity-high border-severity-high/30">
                      ⚖ {key.replace(/_/g, ' ')}
                    </span>
                  ))}
                  {j.has_pii && <span className="px-2.5 py-1 rounded-lg border text-xs font-mono bg-severity-critical/10 text-severity-critical border-severity-critical/30">PII DETECTED</span>}
                  {j.has_financial && <span className="px-2.5 py-1 rounded-lg border text-xs font-mono bg-severity-medium/10 text-severity-medium border-severity-medium/30">FINANCIAL DATA</span>}
                </div>
              );
            })()}
          </div>
          {totalSteps > 0 && (
            <div className="text-right flex-shrink-0">
              <div className="text-2xl font-bold font-mono text-primary">{overallPct}%</div>
              <div className="text-xs text-muted-foreground">{completedSteps}/{totalSteps} steps</div>
              <div className="w-24 h-1.5 bg-border rounded-full mt-1 overflow-hidden">
                <div className="h-full bg-primary rounded-full transition-all duration-500" style={{ width: `${overallPct}%` }} />
              </div>
            </div>
          )}
        </div>

        {loading && (
          <div className="flex items-center gap-3 py-2">
            <div className="h-4 w-4 rounded-full border-2 border-primary border-t-transparent animate-spin flex-shrink-0" />
            <p className="text-sm text-muted-foreground animate-pulse">
              Generating playbook via Ollama (Mistral)… ~60-120s on CPU
            </p>
          </div>
        )}
        {!loading && phases.length === 0 && (
          <p className="text-sm text-muted-foreground">No phases returned — is Ollama running?</p>
        )}

        {/* Action buttons */}
        <div className="flex gap-2 mt-3 flex-wrap">
          <button type="button" onClick={() => {
            const text = phases.map(p => `Phase ${p.phaseNumber}: ${p.title}\n${p.steps.map((s, i) => `  ${i+1}. ${s.description}`).join('\n')}`).join('\n\n');
            navigator.clipboard.writeText(text);
            toast.success('Copied to clipboard');
          }} className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
            <Copy className="h-3.5 w-3.5" /> Copy
          </button>
          <button type="button" onClick={saveTemplate}
            className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
            <Download className="h-3.5 w-3.5" /> Export .txt
          </button>
          <button type="button" onClick={() => {
            if (!id) return;
            saveJson(storageKey(id, 'progress'), []);
            saveJson(storageKey(id, 'notes'), []);
            saveJson(storageKey(id, 'checklist'), []);
            setNotes([]);
            setPhases(prev => prev.map(p => ({ ...p, steps: p.steps.map(s => ({ ...s, completed: false, completedBy: undefined, completedAt: undefined })) })));
            setChecklist(prev => prev.map(c => ({ ...c, checked: false })));
            toast.success('Progress reset');
          }} className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-secondary text-secondary-foreground text-sm hover:bg-navy-elevated border border-border transition-colors">
            <Save className="h-3.5 w-3.5" /> Reset
          </button>
        </div>
      </div>

      {/* Phases */}
      <div className="space-y-3">
        {phases.map(phase => (
          <PhaseSection key={phase.phaseNumber} phase={phase}
            expanded={!!expanded[phase.phaseNumber]}
            onToggle={() => setExpanded(prev => ({ ...prev, [phase.phaseNumber]: !prev[phase.phaseNumber] }))}
            onStepToggle={stepId => toggleStep(phase.phaseNumber, stepId)} />
        ))}
      </div>

      {/* Compliance checklist — dynamic from MITRE */}
      {checklist.length > 0 && (
        <div className="cyber-card p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="section-label mb-0">Compliance Checklist</h2>
            <span className="text-xs font-mono text-muted-foreground">
              {checklist.filter(c => c.checked).length}/{checklist.length} complete
            </span>
          </div>
          <div className="space-y-2">
            {checklist.map(item => (
              <label key={item.id}
                className={`flex items-start gap-3 text-sm cursor-pointer px-3 py-2.5 rounded-lg transition-colors ${
                  item.checked ? 'opacity-60 bg-severity-low/5' : 'hover:bg-navy-hover'
                }`}>
                <input type="checkbox" checked={item.checked}
                  onChange={() => setChecklist(prev => prev.map(c => c.id === item.id ? { ...c, checked: !c.checked } : c))}
                  className="mt-0.5 h-4 w-4 rounded border-muted-foreground flex-shrink-0 accent-primary" />
                <span className={item.checked ? 'line-through text-muted-foreground' : 'text-foreground'}>
                  {item.text}
                </span>
              </label>
            ))}
          </div>
        </div>
      )}

      {/* Analyst Notes — persisted to localStorage */}
      <div className="cyber-card p-5">
        <div className="flex items-center justify-between mb-4">
          <h2 className="section-label mb-0">Analyst Notes</h2>
          <span className="text-xs font-mono text-muted-foreground">{notes.length} notes · auto-saved</span>
        </div>

        {notes.length === 0 && (
          <p className="text-sm text-muted-foreground mb-3">No notes yet — add observations, findings, or actions taken.</p>
        )}

        <div className="space-y-3 mb-4">
          {notes.map((note, i) => (
            <div key={i} className="border-l-2 border-primary/40 pl-3 py-1 group">
              <div className="flex items-center justify-between">
                <span className="text-xs text-muted-foreground font-mono">
                  {note.author} · {note.timestamp.toLocaleString()}
                </span>
                <button onClick={() => deleteNote(i)}
                  className="opacity-0 group-hover:opacity-100 transition-opacity p-1 rounded hover:bg-muted">
                  <Trash2 className="h-3 w-3 text-muted-foreground hover:text-severity-high" />
                </button>
              </div>
              <p className="text-sm text-foreground mt-1">{note.content}</p>
            </div>
          ))}
        </div>

        <div className="flex gap-2">
          <input value={newNote} onChange={e => setNewNote(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && !e.shiftKey && addNote()}
            placeholder="Add observation, finding, or action taken… (Enter to save)"
            className="flex-1 bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary" />
          <button type="button" onClick={addNote}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors">
            <Plus className="h-4 w-4" /> Add
          </button>
        </div>
      </div>
    </div>
  );
}
