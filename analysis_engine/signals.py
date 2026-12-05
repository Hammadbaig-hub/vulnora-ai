"""Signals: what an analysis module reports, and how evidence strength maps to a classification.

A signal is a claim with its evidence attached. Its *strength* says what the claim rests on:

    pattern        only the URL / parameter name / endpoint function suggests it   -> Hypothesis
    observed       an indicator was seen in real stored or supplied evidence        -> Potential
    strong         the evidence itself directly shows the issue                     -> Needs review
    verified_lab   an automated verifier reproduced it in the local lab             -> Verified in Local Lab

Confidence is capped by strength, so no rule and no model can make a URL pattern look like
a proven vulnerability.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from database.enums import FindingClassification as FC
from database.enums import Severity


class Strength(StrEnum):
    PATTERN = "pattern"
    OBSERVED = "observed"
    STRONG = "strong"
    VERIFIED_LAB = "verified_lab"


CONFIDENCE_CAP = {
    Strength.PATTERN: 0.3,
    Strength.OBSERVED: 0.6,
    Strength.STRONG: 0.8,
    Strength.VERIFIED_LAB: 0.95,
}
STRENGTH_RANK = {Strength.PATTERN: 0, Strength.OBSERVED: 1, Strength.STRONG: 2, Strength.VERIFIED_LAB: 3}
SEVERITY_WEIGHT = {"info": 0.5, "low": 1.0, "medium": 2.0, "high": 3.0, "critical": 4.0}


@dataclass
class Signal:
    module: str
    category: str
    title: str
    url: str
    strength: Strength
    confidence: float
    severity: str = Severity.LOW
    explanation: str = ""
    key: str = ""                                   # distinguishes several signals of one category on one URL
    evidence_refs: list[str] = field(default_factory=list)   # "evidence:12", "endpoint:3", "asset:1", "supplied:0"
    fp_warnings: list[str] = field(default_factory=list)
    reproducibility: str = ""
    informational: bool = False                     # real, but no security impact on its own
    negative: bool = False                          # evidence that the issue is NOT present
    variant: str = ""                               # e.g. "horizontal" / "vertical"
    exchanges: list[Any] = field(default_factory=list)   # lab Exchange objects (never serialised)
    # Filled by correlation.
    false_positive: bool = False
    fp_reason: str = ""
    contradicted: bool = False
    duplicates: int = 0
    priority: float = 0.0
    policy_note: str = ""

    def capped_confidence(self) -> float:
        return round(min(max(self.confidence, 0.0), CONFIDENCE_CAP[self.strength]), 2)

    @property
    def location(self) -> tuple[str, str, str]:
        from urllib.parse import urlsplit

        parts = urlsplit(self.url)
        path = (parts.path or "/").rstrip("/").lower() or "/"
        return (self.category, (parts.hostname or "").lower(), path)

    def classification(self) -> FC:
        if self.false_positive or self.negative:
            return FC.FALSE_POSITIVE
        if self.strength == Strength.VERIFIED_LAB:
            return FC.VERIFIED_LOCAL_LAB
        if self.informational or self.policy_note:
            return FC.INFORMATIONAL
        if self.contradicted or self.strength == Strength.STRONG:
            return FC.NEEDS_REVIEW
        if self.strength == Strength.OBSERVED:
            return FC.POTENTIAL
        return FC.HYPOTHESIS

    def as_dict(self) -> dict:
        return {
            "module": self.module, "category": self.category, "title": self.title, "url": self.url,
            "strength": str(self.strength), "confidence": self.capped_confidence(), "severity": str(self.severity),
            "explanation": self.explanation, "key": self.key, "evidence_refs": self.evidence_refs,
            "fp_warnings": self.fp_warnings, "reproducibility": self.reproducibility,
            "informational": self.informational, "negative": self.negative, "variant": self.variant,
            "false_positive": self.false_positive, "fp_reason": self.fp_reason, "contradicted": self.contradicted,
            "duplicates": self.duplicates, "priority": self.priority, "policy_note": self.policy_note,
            "classification": str(self.classification()),
        }

    @classmethod
    def from_dict(cls, data: dict) -> Signal:
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__ and k != "exchanges"}
        known["strength"] = Strength(known.get("strength", "pattern"))
        return cls(**known)
