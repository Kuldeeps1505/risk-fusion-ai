# Playbook Display Fix

## Issue
React error: "Objects are not valid as a React child" when displaying enhanced playbook steps.

## Root Cause
The enhanced playbook generator now returns enriched step objects with fields like:
- `command` (exact command to run)
- `expected_output` (what success looks like)
- `red_flag` (warning indicators)
- `escalation_trigger` (when to escalate)
- `estimated_time_minutes` (time estimate)

But the frontend was expecting simple string arrays.

## Fix Applied

### 1. Updated Type Definition (`types/index.ts`)
```typescript
export interface PlaybookStep {
  id: string;
  description: string;
  completed: boolean;
  // NEW: Enhanced fields
  command?: string;
  expectedOutput?: string;
  redFlag?: string;
  escalationTrigger?: string;
  estimatedTimeMinutes?: number;
}
```

### 2. Updated Mapper (`lib/mapPlaybook.ts`)
Now handles both formats:
- **Old format**: `actions: string[]` (backward compatible)
- **New format**: `actions: EnhancedAction[]` (with all enriched fields)

```typescript
// Detects format and maps accordingly
if (typeof action === 'string') {
  // Old format: simple string
  return { id, description: action, completed: false };
} else {
  // New format: enriched object
  return {
    id,
    description: action.description,
    command: action.command,
    expectedOutput: action.expected_output,
    // ... etc
  };
}
```

### 3. Updated UI (`PlaybookViewer.tsx`)
Now displays all enriched fields:

```tsx
{step.command && (
  <div className="command-block">
    <code>{step.command}</code>
    <button onClick={copyToClipboard}>Copy</button>
  </div>
)}

{step.expectedOutput && (
  <div className="expected">
    ✓ Expected: {step.expectedOutput}
  </div>
)}

{step.redFlag && (
  <div className="red-flag">
    ⚠ Red flag: {step.redFlag}
  </div>
)}

{step.escalationTrigger && (
  <div className="escalation">
    ⚡ Escalate if: {step.escalationTrigger}
  </div>
)}

{step.estimatedTimeMinutes && (
  <div className="time-estimate">
    ⏱ ~{step.estimatedTimeMinutes} minutes
  </div>
)}
```

## Result

Playbook steps now display like this:

```
1. Block 103.21.45.89 at perimeter firewall

   Command:
   iptables -I INPUT -s 103.21.45.89 -j DROP && iptables -I OUTPUT -d 103.21.45.89 -j DROP
   [Copy]

   ✓ Expected: Rule appears in iptables -L, no new connections from 103.21.45.89

   ⚠ Red flag: Connections continue after block → attacker has multiple IPs

   ⚡ Escalate if: If 3+ IPs from same /24 subnet, escalate immediately

   ⏱ Estimated time: ~5 minutes
```

## Testing
1. Navigate to any incident
2. Click "Generate Playbook"
3. Verify all enriched fields display correctly
4. Test "Copy" button for commands
5. Verify backward compatibility (old playbooks still work)

## Files Modified
- ✅ `frontend/src/types/index.ts` - Added optional enriched fields
- ✅ `frontend/src/lib/mapPlaybook.ts` - Handle both formats
- ✅ `frontend/src/pages/PlaybookViewer.tsx` - Display enriched fields

## Backward Compatibility
✅ Old playbooks (simple strings) still work
✅ New playbooks (enriched objects) display all fields
✅ No breaking changes to existing data
