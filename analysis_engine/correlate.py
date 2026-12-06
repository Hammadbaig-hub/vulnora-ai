"""Evidence correlation, duplicate detection, contradiction detection, false-positive
filtering, confidence calibration and prioritisation.

Every decision made here is explainable: a signal that is filtered gets a human-readable
`fp_reason`, a contradicted one lists the contradicting evidence. Nothing in this module can
raise a signal's strength; only the local-lab verifiers can produce VERIFIED_LAB signals.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from analysis_engine.signals import CONFIDENCE_CAP, SEVERITY_WEIGHT, STRENGTH_RANK, Signal, Strength
from scope_manager.policy import PolicyRestrictions

# Signals that are *based on* an error response: an error status does not make them false positives.
_ERROR_BASED_KEYS = {"sql-error", "debug", "template-error", "shell-error", "ldap-error", "xml-error", "denied",
                     "bypass-candidate", "file-content", "os-output"}


@dataclass
class CorrelationResult:
    signals: list[Signal]                       # positives (incl. ones marked false positive)
    secure_observations: list[Signal] = field(default_factory=list)   # negative evidence with nothing to contradict
    stats: dict = field(default_factory=dict)


def _merge(group: list[Signal]) -> Signal:
    group = sorted(group, key=lambda s: (STRENGTH_RANK[s.strength], s.confidence), reverse=True)
    best = group[0]
    for other in group[1:]:
        best.evidence_refs = list(dict.fromkeys([*best.evidence_refs, *other.evidence_refs]))
        for warning in other.fp_warnings:
            if warning not in best.fp_warnings and len(best.fp_warnings) < 8:
                best.fp_warnings.append(warning)
        if not best.reproducibility and other.reproducibility:
            best.reproducibility = other.reproducibility
        best.exchanges.extend(other.exchanges)
    best.duplicates = len(group) - 1
    # Independent corroboration raises confidence a little, never above the strength cap.
    independent = len({r for r in best.evidence_refs if not r.startswith(("endpoint:", "asset:"))})
    best.confidence = min(CONFIDENCE_CAP[best.strength], best.confidence + 0.05 * max(0, independent - 1))
    return best


def correlate(signals: list[Signal], policy: PolicyRestrictions | None = None,
              exchange_status: dict[str, int | None] | None = None,
              injection_refs: set[str] | None = None) -> CorrelationResult:
    exchange_status = exchange_status or {}
    injection_refs = injection_refs or set()
    positives: dict[tuple, list[Signal]] = defaultdict(list)
    negatives: dict[tuple, list[Signal]] = defaultdict(list)
    for s in signals:
        key = (*s.location, s.key)
        (negatives if s.negative else positives)[key].append(s)

    merged: list[Signal] = []
    used_negatives: set[tuple] = set()
    for key, group in positives.items():
        sig = _merge(group)
        contra = negatives.get(key, [])
        if contra:
            used_negatives.add(key)
            best_negative = max(contra, key=lambda s: STRENGTH_RANK[s.strength])
            sig.evidence_refs = list(dict.fromkeys([*sig.evidence_refs, *best_negative.evidence_refs]))
            sig.exchanges.extend(best_negative.exchanges)
            if STRENGTH_RANK[best_negative.strength] >= STRENGTH_RANK[sig.strength]:
                # Direct evidence that the protection works beats a weaker or equal indicator.
                sig.false_positive = True
                sig.fp_reason = f"Contradicted by direct evidence: {best_negative.title}. {best_negative.explanation}"
            else:
                sig.contradicted = True
                sig.confidence = max(0.05, sig.confidence - 0.15)
                sig.fp_warnings.insert(0, f"Conflicting evidence: {best_negative.title}.")
        merged.append(sig)

    for sig in merged:
        _filter(sig, exchange_status)
        if any(r in injection_refs for r in sig.evidence_refs):
            sig.fp_warnings.insert(0, "The evidence contains instruction-like text aimed at automated tools; "
                                      "it was treated as data only.")
        if policy is not None and not sig.false_positive:
            sentence = policy.excludes(sig.category)
            if sentence and sig.strength != Strength.VERIFIED_LAB:
                sig.policy_note = f"Program policy: \"{sentence}\""
        _calibrate(sig)

    merged.sort(key=lambda s: (not s.false_positive, s.priority), reverse=True)
    merged.sort(key=lambda s: s.false_positive)
    secure = [max(group, key=lambda s: STRENGTH_RANK[s.strength]) for key, group in negatives.items()
              if key not in used_negatives]
    stats = {
        "signals_in": len(signals), "after_merge": len(merged),
        "duplicates_merged": sum(s.duplicates for s in merged),
        "contradicted": sum(1 for s in merged if s.contradicted),
        "false_positives": sum(1 for s in merged if s.false_positive),
        "secure_observations": len(secure),
        "policy_downgraded": sum(1 for s in merged if s.policy_note),
    }
    return CorrelationResult(merged, secure, stats)


def _filter(sig: Signal, exchange_status: dict[str, int | None]) -> None:
    if sig.false_positive:
        return
    statuses = [exchange_status[r] for r in sig.evidence_refs if r in exchange_status]
    if (statuses and sig.strength in (Strength.OBSERVED, Strength.STRONG) and sig.key not in _ERROR_BASED_KEYS
            and all(st is not None and (st in (404, 410) or st >= 500) for st in statuses)):
        sig.false_positive = True
        sig.fp_reason = ("Every response in the evidence is an error page (404/410/5xx); the behaviour is most likely "
                         "a generic error handler, not the reported weakness.")
    if sig.strength == Strength.PATTERN and sig.category == "information_disclosure" and sig.key == "versions":
        sig.informational = True


def _calibrate(sig: Signal) -> None:
    cap = CONFIDENCE_CAP[sig.strength]
    if sig.informational or sig.policy_note:
        cap = min(cap, 0.5)
    if sig.false_positive:
        cap = min(cap, 0.1)
    sig.confidence = round(min(max(sig.confidence, 0.01), cap), 2)
    weight = SEVERITY_WEIGHT.get(str(sig.severity), 1.0)
    bonus = 1 + 0.35 * STRENGTH_RANK[sig.strength]
    penalty = 0.3 if (sig.informational or sig.policy_note) else 1.0
    sig.priority = 0.0 if sig.false_positive else round(weight * sig.confidence * bonus * penalty, 3)
