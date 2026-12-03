"""Reconnaissance engine.

Passive-first discovery (crt.sh, Wayback, subfinder) of subdomains and URLs,
then scope-guarded, rate-limited, read-only probing of in-scope hosts only.
"""

from reconnaissance.engine import ReconEngine, ReconOptions, mark_interrupted_scans

__all__ = ["ReconEngine", "ReconOptions", "mark_interrupted_scans"]
