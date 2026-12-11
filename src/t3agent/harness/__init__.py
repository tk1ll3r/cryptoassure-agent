"""CryptoAssure Agent Harness (inspired by deepseek-ai/deepseek-harness).

Separates:
  * SessionLog / SessionSurface : immutable append-only session events + live model-visible projection
  * Compaction                  : zero-LLM ToolResultPruner + prefix-cache-friendly PrefixCompactor
  * Steering                    : DoomLoopDetector, CoverageGateAdvisor, RetryPolicy
  * MCP Gateway                 : pure-Python stdio JSON-RPC 2.0 server bridging official account CLIs
                                  (claude, codex, gemini) through CryptoAssure's PolicyGuard & EvidenceStore
"""
from __future__ import annotations

from t3agent.harness.compaction import PrefixCompactor, ToolResultPruner
from t3agent.harness.session import SessionLog, SessionSurface
from t3agent.harness.steering import CoverageGateAdvisor, DoomLoopDetector, RetryPolicy

__all__ = [
    "SessionLog",
    "SessionSurface",
    "ToolResultPruner",
    "PrefixCompactor",
    "DoomLoopDetector",
    "CoverageGateAdvisor",
    "RetryPolicy",
]
