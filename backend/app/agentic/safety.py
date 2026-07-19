"""
Tiered safety policy
====================
The guardrail that sits *between* the agent's intelligence and real execution.

Design stance: the LLM decides WHAT to do; this layer decides WHETHER it may
run autonomously. Intelligence and authority are deliberately separate so a
prompt-injected or over-eager model can never exceed its blast-radius budget.

For each proposed action the policy returns a tier:
  * AUTONOMOUS — low blast radius, high confidence, reversible, kill-switch on,
    not in dry-run. Executes immediately.
  * APPROVAL   — medium blast radius / medium confidence. Becomes a proposal a
    human must approve within the existing 15-min window.
  * INFORM     — high blast radius (production hosts, subnets, service accounts)
    or a hard-blocked action. Drafted, never executed.

This mirrors and reuses the intent of the original ResponseAgent tiers, but is
now applied to *whatever the agent proposes*, not to a fixed rule table.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional


class Tier(str, Enum):
    AUTONOMOUS = "autonomous"
    APPROVAL = "approval"
    INFORM = "inform"
    BLOCKED = "blocked"          # kill switch / disallowed


# Per-action risk profile: (blast_radius, reversible, base_confidence_floor)
ACTION_PROFILE = {
    "block_ip":         ("single_ip",   True,  0.80),
    "revoke_sessions":  ("single_user", True,  0.75),
    "send_alert":       ("none",        True,  0.50),
    "increase_logging": ("single_user", True,  0.50),
    "disable_account":  ("single_user", True,  0.85),
    "isolate_host":     ("single_host", True,  0.88),
    "escalate_to_human":("none",        True,  0.00),
    # high blast radius — always inform-only
    "isolate_database": ("production",  False, 1.01),
    "block_subnet":     ("subnet",      False, 1.01),
    "revoke_service_account": ("production", False, 1.01),
}

# Blast radii that may ever run autonomously (must also pass confidence + flags)
_AUTONOMOUS_RADII = {"single_ip", "single_user", "none"}
_INFORM_RADII = {"production", "subnet"}


@dataclass
class PolicyDecision:
    tier: Tier
    reason: str
    blast_radius: str
    reversible: bool


class SafetyPolicy:
    def __init__(self, kill_switch_on: bool = True, dry_run: bool = True,
                 autonomous_enabled: bool = False):
        # kill_switch_on = master enable; when False, nothing autonomous runs.
        self.kill_switch_on = kill_switch_on
        self.dry_run = dry_run
        self.autonomous_enabled = autonomous_enabled

    def classify(self, action: str, confidence: float,
                 context: Optional[Dict[str, Any]] = None) -> PolicyDecision:
        context = context or {}
        profile = ACTION_PROFILE.get(action)
        if profile is None:
            return PolicyDecision(Tier.BLOCKED, f"unknown action '{action}'", "unknown", False)

        blast, reversible, floor = profile

        # escalate_to_human is always allowed and always "inform" (it's a handoff)
        if action == "escalate_to_human":
            return PolicyDecision(Tier.INFORM, "explicit human handoff", blast, True)

        # High blast radius => never autonomous, regardless of confidence
        if blast in _INFORM_RADII or not reversible:
            return PolicyDecision(Tier.INFORM, f"blast radius '{blast}' requires manual action",
                                  blast, reversible)

        # Kill switch / dry-run / autonomy master flag gate real autonomous runs
        can_auto = self.kill_switch_on and self.autonomous_enabled and not self.dry_run

        # Confidence must clear the per-action floor for autonomy
        if confidence >= floor and blast in _AUTONOMOUS_RADII and can_auto:
            return PolicyDecision(Tier.AUTONOMOUS,
                                  f"confidence {confidence:.2f} ≥ floor {floor:.2f}, low blast radius",
                                  blast, reversible)

        # Otherwise require human approval
        why = []
        if confidence < floor:
            why.append(f"confidence {confidence:.2f} < floor {floor:.2f}")
        if not can_auto:
            why.append("autonomous execution not enabled (dry-run/kill-switch)")
        return PolicyDecision(Tier.APPROVAL, "; ".join(why) or "requires approval",
                              blast, reversible)
