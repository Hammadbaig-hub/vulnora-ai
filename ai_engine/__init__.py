"""AI engine.

Pluggable model providers (none / Ollama / OpenAI-compatible) returning
schema-validated JSON, plus a built-in rule-based analyst so the platform
works with no model and no paid service.
"""

from ai_engine.analyzer import AnalysisOutcome, analyze_attack_surface
from ai_engine.providers import PROVIDERS, ProviderConfig, ProviderError, make_provider
from ai_engine.schemas import AttackSurfaceAnalysis, Hypothesis

__all__ = [
    "PROVIDERS",
    "AnalysisOutcome",
    "AttackSurfaceAnalysis",
    "Hypothesis",
    "ProviderConfig",
    "ProviderError",
    "analyze_attack_surface",
    "make_provider",
]
