"""Structured outputs the AI engine must return.

Model answers are parsed and validated against these Pydantic models. Anything
that does not validate is rejected, so a model can never inject free-form
instructions or unexpected fields into the platform.
"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from database.enums import Priority, Severity, VulnCategory


class Hypothesis(BaseModel):
    """Something worth testing. NOT a finding: nothing has been verified."""

    model_config = ConfigDict(extra="ignore")

    category: VulnCategory
    title: str = Field(min_length=3, max_length=200)
    target_url: str = Field(max_length=2000)
    rationale: str = Field(min_length=3, max_length=1500)
    safe_checks: list[str] = Field(default_factory=list, max_length=6)
    priority: Priority = Priority.LOW
    confidence: float = Field(default=0.2, ge=0.0, le=1.0)
    # Filled by the engine (a model may suggest a severity; it is capped at "high").
    suggested_severity: Severity | None = None
    fp_warnings: list[str] = Field(default_factory=list, max_length=6)
    evidence_refs: list[str] = Field(default_factory=list, max_length=8)


class AttackSurfaceAnalysis(BaseModel):
    model_config = ConfigDict(extra="ignore")

    summary: str = Field(max_length=4000)
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=40)


class RawAnalysis(BaseModel):
    """Lenient wrapper used to parse model output; each hypothesis is validated separately."""

    model_config = ConfigDict(extra="ignore")

    summary: str = ""
    hypotheses: list[dict] = Field(default_factory=list)


class PingResult(BaseModel):
    model_config = ConfigDict(extra="ignore")

    status: str = Field(max_length=50)
