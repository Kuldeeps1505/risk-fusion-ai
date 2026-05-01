import { useEffect, useState, useMemo, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { toast } from 'sonner';
import { getEvents, getStats, runDetection, searchEvents, naturalLanguageQuery } from '@/api/client';
import { mapBackendEventToIncident } from '@/lib/mapBackendEvent';
import { IncidentCard } from '@/components/shared/IncidentCard';
import { SeverityBadge } from '@/components/shared/SeverityBadge';
import type { Incident, Severity } from '@/types';
import {
  Search, SlidersHorizontal, ChevronLeft, ChevronRight,
  ChevronDown, X, RefreshCw, Zap, ArrowUpDown, ArrowUp, ArrowDown,
  LayoutList, LayoutGrid, Sparkles,
} from 'lucide-react';

const PAGE_SIZE = 10;
const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

type SortField = 'timestamp' | 'fidelityScore' | 'severity' | 'user';
type SortDir = 'asc' | 'desc';
type GroupBy = 'none' | 'severity' | 'action' | 'user';

const severityOrder: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, NORMAL: 4 };

function sortIncidents(list: Incident[], field: SortField, dir: SortDir): Incident[] {
  return [...list].sort((a, b) => {
    let cmp = 0;
    if (field === 'timestamp')    cmp = a.timestamp.getTime() - b.timestamp.getTime();
    if (field === 'fidelityScore') cmp = a.fidelityScore - b.fidelityScore;
    if (field === 'severity')     cmp = (severityOrder[a.severity] ?? 9) - (severityOrder[b.severity] ?? 9);
    if (field === 'user')         cmp = a.user.localeCompare(b.user);
    return dir === 'asc' ? cmp : -cmp;
  });
}

function groupIncidents(list: Incident[], by: GroupBy): Record<string, Incident[]> {
  if (by === 'none') return { 'All Events': list };
  const groups: Record<string, Incident[]> = {};
  for (const inc of list) {
    const key =
      by === 'severity' ? inc.severity :
      by === 'user'     ? (inc.user || 'unknown') :
      by === 'action'   ? (inc.title.split('·')[0].trim() || 'unknown') :
      'All';
    if (!groups[key]) groups[key] = [];
    groups[key].push(inc);
  }
  // Sort group keys
  if (by === 'severity') {
    return Object.fromEntries(
      Object.entries(groups).sort(([a], [b]) => (severityOrder[a] ?? 9) - (severityOrder[b] ?? 9))
    );
  }
  return Object.fromEntries(Object.entries(groups).sort(([a], [b]) => b.length - a.length));
}

export default function Incidents() {
  const navigate = useNavigate();

  // All loaded events (server-filtered)
  const [allEvents, setAllEvents] = useState<Incident[]>([]);
  const [loading, setLoading] = useState(true);
  const [detecting, setDetecting] = useState(false);
  const [totalCount, setTotalCount] = useState(0);

  // Filter state
  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [nlQuery, setNlQuery] = useState('');
  const [nlLoading, setNlLoading] = useState(false);
  const [nlExplanation, setNlExplanation] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | ''>('');
  const [actionFilter, setActionFilter] = useState('');
  const [userFilter, setUserFilter] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [showFilters, setShowFilters] = useState(false);

  // Sort & group
  const [sortField, setSortField] = useState<SortField>('timestamp');
  const [sortDir, setSortDir] = useState<SortDir>('desc');
  const [groupBy, setGroupBy] = useState<GroupBy>('none');

  // Pagination
  const [page, setPage] = useState(0);

  // Available filter options from stats
  const [availableActions, setAvailableActions] = useState<string[]>([]);
  const [availableUsers, setAvailableUsers] = useState<string[]>([]);

  // Debounce search
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => setDebouncedSearch(search), 400);
    return () => { if (debounceRef.current) clearTimeout(debounceRef.current); };
  }, [search]);

  // Load filter options once
  useEffect(() => {
    getStats().then(st => {
      setAvailableActions(st.by_action?.map(a => a.key).filter(Boolean) ?? []);
      setAvailableUsers(st.by_user?.map(u => u.key).filter(Boolean) ?? []);
    }).catch(() => {});
  }, []);

  // Main data fetch — server-side filtering via /search
  const fetchEvents = useCallback(async () => {
    setLoading(true);
    try {
      const params = {
        query: debouncedSearch || undefined,
        severity: severityFilter || undefined,
        action: actionFilter || undefined,
        user: userFilter || undefined,
        start_time: startDate || undefined,
        end_time: endDate || undefined,
        limit: 1000,
      };

      const hasFilters = Object.values(params).some(v => v !== undefined && v !== 1000);
      let events: Record<string, unknown>[];
      let count: number;

      if (hasFilters) {
        const res = await searchEvents(params);
        events = res.events;
        count = res.count;
      } else {
        // No filters — load all events
        const res = await getEvents(1000);
        events = res.events;
        count = res.count;
      }

      setAllEvents(events.map(e => mapBackendEventToIncident(e)));
      setTotalCount(count);
      setPage(0);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Failed to load events');
    } finally {
      setLoading(false);
    }
  }, [debouncedSearch, severityFilter, actionFilter, userFilter, startDate, endDate]);

  useEffect(() => { fetchEvents(); }, [fetchEvents]);

  const handleRunDetection = async () => {
    setDetecting(true);
    try {
      const result = await runDetection(1000) as { events_processed?: number };
      toast.success(`Detection complete — ${result.events_processed ?? 0} events scored`);
      await fetchEvents();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'Detection failed');
    } finally {
      setDetecting(false);
    }
  };

  const clearFilters = () => {
    setSearch(''); setSeverityFilter(''); setActionFilter('');
    setUserFilter(''); setStartDate(''); setEndDate('');
    setNlExplanation('');
  };

  const handleNlQuery = async () => {
    if (!nlQuery.trim()) return;
    setNlLoading(true);
    try {
      const result = await naturalLanguageQuery(nlQuery.trim(), 500);
      setAllEvents(result.events.map(e => mapBackendEventToIncident(e)));
      setTotalCount(result.count);
      setNlExplanation(result.explanation);
      setPage(0);
      toast.success(`Found ${result.count} events · ${result.method}`);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : 'NL query failed');
    } finally {
      setNlLoading(false);
    }
  };

  const hasActiveFilters = !!(search || severityFilter || actionFilter || userFilter || startDate || endDate);

  // Sort
  const sorted = useMemo(() => sortIncidents(allEvents, sortField, sortDir), [allEvents, sortField, sortDir]);

  // Group
  const grouped = useMemo(() => groupIncidents(sorted, groupBy), [sorted, groupBy]);

  // Flatten for pagination (when not grouping)
  const flatList = useMemo(() => Object.values(grouped).flat(), [grouped]);
  const totalPages = Math.ceil(flatList.length / PAGE_SIZE);
  const pagedFlat = flatList.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE);

  // For grouped view, paginate within each group
  const groupedPaged = useMemo(() => {
    if (groupBy === 'none') return null;
    return grouped;
  }, [grouped, groupBy]);

  const toggleSort = (field: SortField) => {
    if (sortField === field) setSortDir(d => d === 'asc' ? 'desc' : 'asc');
    else { setSortField(field); setSortDir('desc'); }
  };

  const SortIcon = ({ field }: { field: SortField }) => {
    if (sortField !== field) return <ArrowUpDown className="h-3 w-3 text-muted-foreground" />;
    return sortDir === 'desc'
      ? <ArrowDown className="h-3 w-3 text-primary" />
      : <ArrowUp className="h-3 w-3 text-primary" />;
  };

  const inputCls = "bg-muted border border-border rounded-lg px-3 py-2 text-sm text-foreground placeholder:text-muted-foreground focus:outline-none focus:ring-1 focus:ring-primary focus:border-primary transition-colors";
  const selectCls = inputCls + " cursor-pointer";

  return (
    <div className="p-6 space-y-5">

      {/* Header */}
      <div className="page-header">
        <div>
          <h1 className="text-xl font-bold text-foreground">Incidents</h1>
          <p className="text-xs text-muted-foreground font-mono mt-0.5">
            {loading ? 'Loading…' : `${totalCount.toLocaleString()} total · ${allEvents.length.toLocaleString()} loaded`}
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button onClick={fetchEvents} disabled={loading}
            className="p-2 rounded hover:bg-muted transition-colors disabled:opacity-40" title="Refresh">
            <RefreshCw className={`h-4 w-4 text-muted-foreground ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button type="button" onClick={handleRunDetection} disabled={detecting || loading}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-50">
            <Zap className="h-3.5 w-3.5" />
            {detecting ? 'Running…' : 'Run Detection'}
          </button>
        </div>
      </div>

      {/* NL Query bar — Upgrade 14 */}
      <div className="cyber-card p-4 border-primary/20">
        <div className="flex items-center gap-2 mb-2">
          <Sparkles className="h-4 w-4 text-primary" />
          <span className="text-xs font-bold text-primary uppercase tracking-widest">AI Query</span>
          <span className="text-xs text-muted-foreground">Ask in plain English</span>
        </div>
        <div className="flex gap-3">
          <input value={nlQuery} onChange={e => setNlQuery(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleNlQuery()}
            placeholder='e.g. "failed logins from Russia last 7 days" or "critical events by admin this week"'
            className={`${inputCls} flex-1`} />
          <button onClick={handleNlQuery} disabled={!nlQuery.trim() || nlLoading}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-primary/15 text-primary text-sm font-medium hover:bg-primary/25 border border-primary/20 transition-colors disabled:opacity-50 flex-shrink-0">
            {nlLoading ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
            {nlLoading ? 'Querying…' : 'Ask'}
          </button>
        </div>
        {nlExplanation && (
          <div className="flex items-center gap-2 mt-2">
            <span className="text-xs text-severity-low font-mono">✓ {nlExplanation}</span>
            <button onClick={() => { setNlExplanation(''); setNlQuery(''); fetchEvents(); }}
              className="text-xs text-muted-foreground hover:text-foreground ml-auto">
              Clear
            </button>
          </div>
        )}
      </div>

      {/* Search + Filter bar */}
      <div className="cyber-card p-4 space-y-3">
        <div className="flex items-center gap-3">
          {/* Search */}
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search events, IPs, users, raw logs…"
              className={`${inputCls} pl-9 w-full`}
            />
            {search && (
              <button onClick={() => setSearch('')} className="absolute right-3 top-1/2 -translate-y-1/2">
                <X className="h-3.5 w-3.5 text-muted-foreground hover:text-foreground" />
              </button>
            )}
          </div>

          {/* Severity quick filter */}
          <div className="flex items-center gap-1.5">
            {SEVERITIES.map(s => (
              <button key={s} onClick={() => setSeverityFilter(severityFilter === s ? '' : s)}
                className={`px-2.5 py-1.5 rounded-lg text-xs font-mono font-bold uppercase tracking-wider border transition-all ${
                  severityFilter === s
                    ? `bg-severity-${s.toLowerCase()}/20 text-severity-${s.toLowerCase()} border-severity-${s.toLowerCase()}/40`
                    : 'text-muted-foreground border-border hover:border-muted-foreground'
                }`}>
                {s}
              </button>
            ))}
          </div>

          {/* Toggle advanced filters */}
          <button onClick={() => setShowFilters(f => !f)}
            className={`flex items-center gap-2 px-3 py-2 rounded-lg text-sm border transition-colors ${
              showFilters || hasActiveFilters
                ? 'bg-primary/10 text-primary border-primary/30'
                : 'text-muted-foreground border-border hover:bg-muted'
            }`}>
            <SlidersHorizontal className="h-4 w-4" />
            Filters
            {hasActiveFilters && <span className="h-2 w-2 rounded-full bg-primary" />}
            <ChevronDown className={`h-3.5 w-3.5 transition-transform ${showFilters ? 'rotate-180' : ''}`} />
          </button>
        </div>

        {/* Advanced filters */}
        {showFilters && (
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-2 border-t border-border">
            <div>
              <label className="text-xs text-muted-foreground mb-1 block">Action</label>
              <select value={actionFilter} onChange={e => setActionFilter(e.target.value)} className={selectCls}>
                <option value="">All actions</option>
                {availableActions.map(a => <option key={a} value={a}>{a}</option>)}
              </select>
            </div>
            <div>
              <label className="text-xs text-muted-foreground mb-1 block">User</label>
              <select value={userFilter} onChange={e => setUserFilter(e.target.value)} className={selectCls}>
                <option value="">All users</option>
                {availableUsers.map(u => <option key={u} value={u}>{u}</option>)}
              </select>
            </div>
            <div>
              <label className="text-xs text-muted-foreground mb-1 block">From</label>
              <input type="datetime-local" value={startDate} onChange={e => setStartDate(e.target.value)} className={inputCls} />
            </div>
            <div>
              <label className="text-xs text-muted-foreground mb-1 block">To</label>
              <input type="datetime-local" value={endDate} onChange={e => setEndDate(e.target.value)} className={inputCls} />
            </div>
          </div>
        )}

        {/* Active filter chips + clear */}
        {hasActiveFilters && (
          <div className="flex items-center gap-2 flex-wrap pt-1">
            <span className="text-xs text-muted-foreground">Active:</span>
            {search && <Chip label={`"${search}"`} onRemove={() => setSearch('')} />}
            {severityFilter && <Chip label={severityFilter} onRemove={() => setSeverityFilter('')} />}
            {actionFilter && <Chip label={actionFilter} onRemove={() => setActionFilter('')} />}
            {userFilter && <Chip label={userFilter} onRemove={() => setUserFilter('')} />}
            {startDate && <Chip label={`from ${startDate.slice(0, 10)}`} onRemove={() => setStartDate('')} />}
            {endDate && <Chip label={`to ${endDate.slice(0, 10)}`} onRemove={() => setEndDate('')} />}
            <button onClick={clearFilters} className="text-xs text-severity-high hover:text-severity-critical ml-1 transition-colors">
              Clear all
            </button>
          </div>
        )}
      </div>

      {/* Sort + Group toolbar */}
      <div className="flex items-center gap-3 flex-wrap">
        <span className="text-xs text-muted-foreground">Sort by:</span>
        {(['timestamp', 'fidelityScore', 'severity', 'user'] as SortField[]).map(f => (
          <button key={f} onClick={() => toggleSort(f)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs border transition-colors ${
              sortField === f ? 'bg-primary/10 text-primary border-primary/30' : 'text-muted-foreground border-border hover:bg-muted'
            }`}>
            {f === 'fidelityScore' ? 'Fidelity' : f.charAt(0).toUpperCase() + f.slice(1)}
            <SortIcon field={f} />
          </button>
        ))}

        <div className="h-4 w-px bg-border mx-1" />

        <span className="text-xs text-muted-foreground">Group by:</span>
        {(['none', 'severity', 'action', 'user'] as GroupBy[]).map(g => (
          <button key={g} onClick={() => setGroupBy(g)}
            className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs border transition-colors ${
              groupBy === g ? 'bg-primary/10 text-primary border-primary/30' : 'text-muted-foreground border-border hover:bg-muted'
            }`}>
            {g === 'none' ? <LayoutList className="h-3.5 w-3.5" /> : <LayoutGrid className="h-3.5 w-3.5" />}
            {g === 'none' ? 'Flat' : g.charAt(0).toUpperCase() + g.slice(1)}
          </button>
        ))}

        <span className="ml-auto text-xs font-mono text-muted-foreground">
          {allEvents.length.toLocaleString()} results
        </span>
      </div>

      {/* Results */}
      {loading ? (
        <div className="cyber-card p-12 text-center">
          <p className="text-sm text-muted-foreground animate-pulse">Loading events…</p>
        </div>
      ) : allEvents.length === 0 ? (
        <div className="cyber-card p-12 text-center border-dashed">
          <p className="text-sm text-muted-foreground">
            {hasActiveFilters ? 'No events match your filters.' : 'No events found. Ingest logs first.'}
          </p>
          {hasActiveFilters && (
            <button onClick={clearFilters} className="mt-3 text-xs text-primary hover:underline">Clear filters</button>
          )}
        </div>
      ) : groupBy !== 'none' && groupedPaged ? (
        // Grouped view
        <div className="space-y-6">
          {Object.entries(groupedPaged).map(([groupKey, groupItems]) => (
            <div key={groupKey}>
              <div className="flex items-center gap-3 mb-3">
                {groupBy === 'severity' && SEVERITIES.includes(groupKey as Severity) ? (
                  <SeverityBadge severity={groupKey as Severity} />
                ) : (
                  <span className="text-sm font-bold text-foreground font-mono">{groupKey}</span>
                )}
                <span className="text-xs text-muted-foreground">{groupItems.length} events</span>
                <div className="flex-1 h-px bg-border" />
              </div>
              <div className="space-y-2">
                {groupItems.slice(0, 20).map(inc => (
                  <IncidentCard key={inc.id} incident={inc}
                    onViewDetails={() => navigate(`/incidents/${inc.id}`)}
                    onGeneratePlaybook={() => navigate(`/playbooks/${inc.id}`)} />
                ))}
                {groupItems.length > 20 && (
                  <p className="text-xs text-muted-foreground text-center py-2 font-mono">
                    +{groupItems.length - 20} more in this group — use flat view + filters to see all
                  </p>
                )}
              </div>
            </div>
          ))}
        </div>
      ) : (
        // Flat paginated view
        <div className="space-y-2">
          {pagedFlat.map(inc => (
            <IncidentCard key={inc.id} incident={inc}
              onViewDetails={() => navigate(`/incidents/${inc.id}`)}
              onGeneratePlaybook={() => navigate(`/playbooks/${inc.id}`)} />
          ))}
        </div>
      )}

      {/* Pagination (flat view only) */}
      {groupBy === 'none' && totalPages > 1 && (
        <div className="flex items-center justify-between pt-2">
          <span className="text-xs font-mono text-muted-foreground">
            Showing {page * PAGE_SIZE + 1}–{Math.min((page + 1) * PAGE_SIZE, flatList.length)} of {flatList.length.toLocaleString()}
          </span>
          <div className="flex items-center gap-2">
            <button onClick={() => setPage(0)} disabled={page === 0}
              className="px-2 py-1.5 rounded border border-border text-xs text-muted-foreground hover:bg-muted disabled:opacity-30 transition-colors">
              «
            </button>
            <button onClick={() => setPage(p => Math.max(0, p - 1))} disabled={page === 0}
              className="p-1.5 rounded border border-border hover:bg-navy-hover disabled:opacity-30 transition-colors">
              <ChevronLeft className="h-4 w-4 text-muted-foreground" />
            </button>

            {/* Page numbers */}
            <div className="flex gap-1">
              {getPageNumbers(page, totalPages).map((pg, i) =>
                pg === -1 ? (
                  <span key={`ellipsis-${i}`} className="w-8 text-center text-xs text-muted-foreground py-1.5">…</span>
                ) : (
                  <button key={pg} onClick={() => setPage(pg)}
                    className={`w-8 h-8 rounded text-xs font-mono transition-colors ${
                      pg === page
                        ? 'bg-primary/20 text-primary border border-primary/30'
                        : 'text-muted-foreground hover:bg-navy-hover border border-transparent'
                    }`}>
                    {pg + 1}
                  </button>
                )
              )}
            </div>

            <button onClick={() => setPage(p => Math.min(totalPages - 1, p + 1))} disabled={page >= totalPages - 1}
              className="p-1.5 rounded border border-border hover:bg-navy-hover disabled:opacity-30 transition-colors">
              <ChevronRight className="h-4 w-4 text-muted-foreground" />
            </button>
            <button onClick={() => setPage(totalPages - 1)} disabled={page >= totalPages - 1}
              className="px-2 py-1.5 rounded border border-border text-xs text-muted-foreground hover:bg-muted disabled:opacity-30 transition-colors">
              »
            </button>
          </div>
          <span className="text-xs font-mono text-muted-foreground">{PAGE_SIZE} per page</span>
        </div>
      )}
    </div>
  );
}

// Chip component for active filter tags
function Chip({ label, onRemove }: { label: string; onRemove: () => void }) {
  return (
    <span className="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-primary/10 text-primary text-xs border border-primary/20 font-mono">
      {label}
      <button onClick={onRemove} className="hover:text-severity-high transition-colors">
        <X className="h-3 w-3" />
      </button>
    </span>
  );
}

// Smart page number generator with ellipsis
function getPageNumbers(current: number, total: number): number[] {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i);
  const pages: number[] = [];
  pages.push(0);
  if (current > 3) pages.push(-1); // ellipsis
  for (let i = Math.max(1, current - 2); i <= Math.min(total - 2, current + 2); i++) pages.push(i);
  if (current < total - 4) pages.push(-1); // ellipsis
  pages.push(total - 1);
  return pages;
}
