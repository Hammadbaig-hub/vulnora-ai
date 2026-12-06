"""Vulnora analysis engine: one orchestrated, evidence-driven analysis per program.

    scope import -> scope registry -> asset/endpoint classification -> analysis modules
    -> evidence correlation -> false-positive filtering -> prioritisation -> findings -> reports

Public program assets are analysed PASSIVELY: from the supplied scope, stored recon data and
stored/supplied evidence. Active verification only ever runs against the local verification
lab (loopback / *.localhost targets explicitly in scope), see analysis_engine.verification.
"""
