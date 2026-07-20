"""
Pluggable LLM client
====================
Wraps the LLM the agents use to plan and choose tools. Ollama (local Mistral)
today; swappable for Amazon Bedrock (Claude) on the AWS upgrade path — the rest
of the package only depends on the small interface below.

Two things make this robust enough for a real agent loop:

1. `plan(...)` asks the model to emit a single JSON object describing its next
   move ({"thought", "tool", "args"} or {"thought", "final"}) and parses it
   defensively — models wrap JSON in prose, fences, or trailing text.
2. `available()` lets callers detect an offline model and fall back to a
   deterministic policy, so the agent and the eval harness always complete.
"""

from __future__ import annotations

import json
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger(__name__)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "mistral")


@dataclass
class LLMResponse:
    text: str
    parsed: Optional[Dict[str, Any]]     # first JSON object found, if any
    tokens_estimated: int
    ok: bool                             # False => the call failed / model offline


class LLMClient:
    """Minimal LLM interface with JSON-planning + graceful failure."""

    def __init__(self, url: str = OLLAMA_URL, model: str = OLLAMA_MODEL,
                 timeout: int = int(os.getenv("OLLAMA_TIMEOUT", "120")),
                 enabled: bool = True):
        # Default 120s (not 30s): the FIRST call to a cold Ollama also pays the
        # model load (~3.4GB for mistral 7B), which alone can exceed 30s. A short
        # timeout there marks the client unavailable and silently degrades the
        # whole run to the deterministic path.
        self.url = url
        self.model = model
        self.timeout = timeout
        # enabled=False forces the deterministic path (used by CI/offline evals),
        # so a half-reachable Ollama can't stall or make runs non-reproducible.
        self.enabled = enabled
        self._available: Optional[bool] = None if enabled else False

    # ── health ────────────────────────────────────────────────────────────
    def available(self) -> bool:
        """Cheap reachability check, cached per client instance."""
        if not self.enabled:
            return False
        if self._available is not None:
            return self._available
        try:
            r = requests.get(f"{self.url}/api/tags", timeout=3)
            self._available = r.status_code == 200
        except Exception:
            self._available = False
        if not self._available:
            logger.info("LLM offline (%s) — agents will use deterministic fallback", self.url)
        return self._available

    # ── generation ────────────────────────────────────────────────────────
    def complete(self, prompt: str, system: str = "", temperature: float = 0.2) -> LLMResponse:
        """Raw completion (used for free-text reasoning, e.g. the critic)."""
        try:
            payload = {
                "model": self.model,
                "prompt": prompt,
                "system": system,
                "stream": False,
                # keep_alive holds the model in RAM between calls (a cold reload
                # costs ~17s for mistral 7B and dominates a multi-agent run).
                "keep_alive": "30m",
                "options": {
                    "temperature": temperature,
                    # The planner only needs a short JSON object. Uncapped
                    # generation on CPU is the single biggest cost in an agent
                    # run, so bound it.
                    "num_predict": int(os.getenv("OLLAMA_NUM_PREDICT", "160")),
                },
            }
            r = requests.post(f"{self.url}/api/generate", json=payload, timeout=self.timeout)
            if r.status_code == 200:
                data = r.json()
                # Ollama can return HTTP 200 with an {"error": ...} body (e.g. the
                # model failing to load for lack of RAM). Treat that as a failure
                # so callers fall back instead of silently seeing empty output.
                if data.get("error"):
                    logger.warning("LLM error: %s", str(data["error"])[:200])
                    self._available = False
                    return LLMResponse(text="", parsed=None, tokens_estimated=0, ok=False)

                text = (data.get("response") or "").strip()
                # Prefer the model's REAL token counts over a char/4 estimate, so
                # cost telemetry is measured rather than approximated.
                real = (data.get("prompt_eval_count"), data.get("eval_count"))
                if real[0] is not None or real[1] is not None:
                    tokens = int(real[0] or 0) + int(real[1] or 0)
                else:
                    tokens = _estimate_tokens(system + prompt + text)
                return LLMResponse(
                    text=text,
                    parsed=_extract_json(text),
                    tokens_estimated=tokens,
                    ok=True,
                )
        except Exception as e:
            logger.debug("LLM complete failed: %s", e)
        self._available = False
        return LLMResponse(text="", parsed=None, tokens_estimated=0, ok=False)

    def plan(
        self,
        system: str,
        user: str,
        tools: List[Dict[str, Any]],
        temperature: float = 0.1,
    ) -> LLMResponse:
        """
        Ask the model for its next move as a JSON object. `tools` is a list of
        tool schemas (name/description/args) that we render into the prompt.

        The model is instructed to return exactly one of:
          {"thought": "...", "tool": "<name>", "args": {...}}
          {"thought": "...", "final": "<summary>"}
        """
        tool_spec = "\n".join(
            f"- {t['name']}({', '.join(t.get('args', {}).keys())}): {t['description']}"
            for t in tools
        )
        planning_prompt = (
            f"{user}\n\n"
            f"Available tools:\n{tool_spec}\n\n"
            "Decide the SINGLE next action. Respond with ONLY a JSON object, no prose.\n"
            'To call a tool: {"thought": "why", "tool": "tool_name", "args": {"key": "value"}}\n'
            'When the incident is fully handled: {"thought": "why", "final": "one-line summary"}\n'
        )
        resp = self.complete(planning_prompt, system=system, temperature=temperature)
        return resp


# ── helpers ────────────────────────────────────────────────────────────────
_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    """
    Pull the first plausible JSON object out of a model response.
    Handles code fences and leading/trailing prose. Returns None on failure.
    """
    if not text:
        return None
    # Strip common ```json fences
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidate = fenced.group(1) if fenced else None
    if candidate is None:
        m = _JSON_RE.search(text)
        candidate = m.group(0) if m else None
    if candidate is None:
        return None
    # Try progressively shorter prefixes to survive trailing junk
    for end in range(len(candidate), max(len(candidate) - 400, 1), -1):
        try:
            obj = json.loads(candidate[:end])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            continue
    try:
        obj = json.loads(candidate)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def _estimate_tokens(text: str) -> int:
    """Rough token estimate (~4 chars/token) for cost telemetry without a tokenizer."""
    return max(1, len(text) // 4)
