import { useEffect, useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Alert, AlertDescription } from '@/components/ui/alert';
import {
  Bot,
  CheckCircle2,
  XCircle,
  Clock,
  AlertTriangle,
  Undo2,
  ThumbsUp,
  ThumbsDown,
  Info
} from 'lucide-react';
import {
  getAgentActions,
  getProposals,
  approveProposal,
  rejectProposal,
  undoAction,
  type AgentActionLog,
  type AgentProposal
} from '@/api/client';
import { formatDistanceToNow } from 'date-fns';

interface AgentStatusPanelProps {
  incidentId: string;
}

export function AgentStatusPanel({ incidentId }: AgentStatusPanelProps) {
  const [actions, setActions] = useState<AgentActionLog[]>([]);
  const [proposals, setProposals] = useState<AgentProposal[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [actionInProgress, setActionInProgress] = useState<string | null>(null);

  const loadData = async () => {
    try {
      setLoading(true);
      setError(null);

      const [actionsData, proposalsData] = await Promise.all([
        getAgentActions({ incident_id: incidentId, limit: 20 }).catch(() => ({ actions: [], count: 0 })),
        getProposals({ incident_id: incidentId, status: 'pending' }).catch(() => ({ proposals: [], count: 0, status_filter: 'pending' }))
      ]);

      setActions(actionsData.actions);
      setProposals(proposalsData.proposals);
    } catch (err) {
      // Silently fail — agent may not have acted on this incident yet
      setActions([]);
      setProposals([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    // Refresh every 10 seconds
    const interval = setInterval(loadData, 10000);
    return () => clearInterval(interval);
  }, [incidentId]);

  const handleApprove = async (proposalId: string) => {
    try {
      setActionInProgress(proposalId);
      await approveProposal(proposalId, 'analyst'); // TODO: Get actual analyst name
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to approve proposal');
    } finally {
      setActionInProgress(null);
    }
  };

  const handleReject = async (proposalId: string) => {
    const reason = prompt('Rejection reason:');
    if (!reason) return;

    try {
      setActionInProgress(proposalId);
      await rejectProposal(proposalId, 'analyst', reason); // TODO: Get actual analyst name
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reject proposal');
    } finally {
      setActionInProgress(null);
    }
  };

  const handleUndo = async (actionId: string) => {
    if (!confirm('Are you sure you want to undo this action?')) return;

    try {
      setActionInProgress(actionId);
      await undoAction(actionId);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to undo action');
    } finally {
      setActionInProgress(null);
    }
  };

  const getTimeRemaining = (expiresAt: string) => {
    const now = new Date();
    const expires = new Date(expiresAt);
    const diff = expires.getTime() - now.getTime();
    
    if (diff <= 0) return 'Expired';
    
    const minutes = Math.floor(diff / 60000);
    const seconds = Math.floor((diff % 60000) / 1000);
    
    return `${minutes}:${seconds.toString().padStart(2, '0')}`;
  };

  const getRiskBadgeColor = (risk: string) => {
    switch (risk.toLowerCase()) {
      case 'critical': return 'destructive';
      case 'high': return 'destructive';
      case 'medium': return 'default';
      case 'low': return 'secondary';
      default: return 'outline';
    }
  };

  if (loading && actions.length === 0 && proposals.length === 0) {
    return (
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Bot className="h-5 w-5" />
            Agent Status
          </CardTitle>
        </CardHeader>
        <CardContent>
          <p className="text-sm text-muted-foreground">Loading agent data...</p>
        </CardContent>
      </Card>
    );
  }

  const totalActions = actions.length;
  const successfulActions = actions.filter(a => a.success).length;
  const pendingProposals = proposals.length;

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bot className="h-5 w-5" />
          Agent Status
        </CardTitle>
        <CardDescription>
          {totalActions > 0 ? (
            <span className="flex items-center gap-2">
              <Badge variant="outline" className="text-green-600">
                ACTIVE
              </Badge>
              · {successfulActions} actions taken · {pendingProposals} pending approval
            </span>
          ) : (
            <span className="text-muted-foreground">No agent actions yet</span>
          )}
        </CardDescription>
      </CardHeader>

      <CardContent className="space-y-6">
        {error && (
          <Alert variant="destructive">
            <AlertTriangle className="h-4 w-4" />
            <AlertDescription>{error}</AlertDescription>
          </Alert>
        )}

        {/* Pending Proposals */}
        {proposals.length > 0 && (
          <div className="space-y-3">
            <h4 className="text-sm font-semibold flex items-center gap-2">
              <Clock className="h-4 w-4" />
              Pending Approval
            </h4>
            {proposals.map((proposal) => (
              <div
                key={proposal.proposal_id}
                className="border rounded-lg p-4 space-y-3 bg-amber-50 dark:bg-amber-950/20"
              >
                <div className="flex items-start justify-between">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm">
                        {proposal.action_type.replace(/_/g, ' ').toUpperCase()}
                      </span>
                      <Badge variant="outline">{proposal.target}</Badge>
                    </div>
                    <p className="text-sm text-muted-foreground">
                      {proposal.reasoning}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-4 text-xs text-muted-foreground">
                  <span className="flex items-center gap-1">
                    Risk: <Badge variant={getRiskBadgeColor(proposal.risk_level)}>{proposal.risk_level}</Badge>
                  </span>
                  <span>
                    Reversible: {proposal.reversible ? '✓ Yes' : '✗ No'}
                  </span>
                  <span>
                    Confidence: {(proposal.confidence * 100).toFixed(0)}%
                  </span>
                </div>

                <div className="flex items-center justify-between pt-2 border-t">
                  <div className="flex items-center gap-2 text-sm">
                    <Clock className="h-4 w-4 text-amber-600" />
                    <span className="font-mono text-amber-600">
                      {getTimeRemaining(proposal.expires_at)} remaining
                    </span>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="default"
                      onClick={() => handleApprove(proposal.proposal_id)}
                      disabled={actionInProgress === proposal.proposal_id}
                    >
                      <ThumbsUp className="h-4 w-4 mr-1" />
                      Approve
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => handleReject(proposal.proposal_id)}
                      disabled={actionInProgress === proposal.proposal_id}
                    >
                      <ThumbsDown className="h-4 w-4 mr-1" />
                      Reject
                    </Button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Actions Taken */}
        {actions.length > 0 && (
          <div className="space-y-3">
            <h4 className="text-sm font-semibold">Actions Taken</h4>
            <div className="space-y-2">
              {actions.slice(0, 5).map((action) => (
                <div
                  key={action.action_id}
                  className="flex items-center justify-between p-3 border rounded-lg text-sm"
                >
                  <div className="flex items-center gap-3 flex-1">
                    {action.success ? (
                      <CheckCircle2 className="h-4 w-4 text-green-600 flex-shrink-0" />
                    ) : (
                      <XCircle className="h-4 w-4 text-red-600 flex-shrink-0" />
                    )}
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="font-medium">
                          {action.action_type.replace(/_/g, ' ')}
                        </span>
                        <Badge variant="outline" className="text-xs">
                          {action.target}
                        </Badge>
                        {action.dry_run && (
                          <Badge variant="secondary" className="text-xs">
                            DRY-RUN
                          </Badge>
                        )}
                      </div>
                      <p className="text-xs text-muted-foreground truncate">
                        {action.result_message}
                      </p>
                    </div>
                    <span className="text-xs text-muted-foreground whitespace-nowrap">
                      {formatDistanceToNow(new Date(action.executed_at), { addSuffix: true })}
                    </span>
                  </div>
                  {action.undo_command && action.success && (
                    <Button
                      size="sm"
                      variant="ghost"
                      onClick={() => handleUndo(action.action_id)}
                      disabled={actionInProgress === action.action_id}
                      className="ml-2"
                    >
                      <Undo2 className="h-4 w-4" />
                    </Button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* No Activity */}
        {actions.length === 0 && proposals.length === 0 && (
          <div className="text-center py-8 text-muted-foreground">
            <Info className="h-8 w-8 mx-auto mb-2 opacity-50" />
            <p className="text-sm">No agent activity for this incident yet</p>
            <p className="text-xs mt-1">
              The agent will automatically assess and respond to high-confidence threats
            </p>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
