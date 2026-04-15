import type { PlaybookPhase, PlaybookStep } from '@/types';

const PHASE_ICONS = ['🛡️', '🔍', '🧹', '🔄', '📊'];
const DEFAULT_TIMEFRAMES = [
  '0-15 minutes',
  '15-60 minutes',
  '1-4 hours',
  '4-24 hours',
  '24-48 hours',
];

type ApiPhase = { phase: string; actions: string[] };

/** Convert backend /playbook/generate response.playbook.phases into UI phases. */
export function mapApiPhasesToPlaybookPhases(apiPhases: ApiPhase[]): PlaybookPhase[] {
  return apiPhases.map((p, idx) => {
    const steps: PlaybookStep[] = (p.actions ?? []).map((text, i) => ({
      id: `api-${idx}-${i}`,
      description: text,
      completed: false,
    }));
    const completed = steps.filter((s) => s.completed).length;
    const status =
      steps.length === 0 ? 'not-started' : completed === steps.length ? 'completed' : 'in-progress';

    return {
      phaseNumber: idx + 1,
      title: p.phase.replace(/^\*\*|\*\*$/g, '').trim() || `Phase ${idx + 1}`,
      icon: PHASE_ICONS[idx] ?? '📌',
      timeframe: DEFAULT_TIMEFRAMES[idx] ?? 'as needed',
      steps,
      status,
    };
  });
}
