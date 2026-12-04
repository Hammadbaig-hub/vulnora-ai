"""False-positive analysis (Phase 6).

Re-checks potential findings, detects duplicates, assigns confidence scores and
never marks a finding as confirmed: only the researcher can do that.
"""

from false_positive_analyzer.analyzer import Assessment, assess, fingerprint, review, similar_findings

__all__ = ["Assessment", "assess", "fingerprint", "review", "similar_findings"]
