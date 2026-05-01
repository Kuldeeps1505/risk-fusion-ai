import type { PlaybookPhase, PlaybookStep } from '@/types';

const PHASE_ICONS = ['🛡️', '🔍', '🧹', '🔄', '📊'];
const DEFAULT_TIMEFRAMES = [
  '0-15 minutes',
  '15-60 minutes',
  '1-4 hours',
  '4-24 hours',
  '24-48 hours',
];

// Enhanced action object from backend (new format)
type EnhancedAction = {
  description: string;
  command?: string;
  expected_output?: string;
  red_flag?: string;
  escalation_trigger?: string;
  estimated_time_minutes?: number;
};

// Support both old (string[]) and new (EnhancedAction[]) formats
type ApiPhase = { 
  phase: string; 
  actions: (string | EnhancedAction)[] 
};

/** Convert backend /playbook/generate response.playbook.phases into UI phases. */
export function mapApiPhasesToPlaybookPhases(apiPhases: ApiPhase[]): PlaybookPhase[] {
  return apiPhases.map((p, idx) => {
    const steps: PlaybookStep[] = (p.actions ?? []).map((action, i) => {
      // Handle both string and object formats
      if (typeof action === 'string') {
        // Old format: simple string
        return {
          id: `api-${idx}-${i}`,
          description: action,
          completed: false,
        };
      } else {
        // New format: enriched object with command, red flags, etc.
        return {
          id: `api-${idx}-${i}`,
          description: action.description,
          command: action.command,
          expectedOutput: action.expected_output,
          redFlag: action.red_flag,
          escalationTrigger: action.escalation_trigger,
          estimatedTimeMinutes: action.estimated_time_minutes,
          completed: false,
        };
      }
    });
    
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
