"""Analysis orchestrator: runs one complete, resumable analysis of a program.

Stages (each one checkpointed, so an interrupted run resumes after the last finished stage):

  scope_validation   Scope Registry re-classifies every asset/endpoint (audited); unknown and
                     out-of-scope assets are rejected; program policy is parsed.
  classification     endpoints, parameters and technologies are classified (what each one does).
  modules            every applicable passive analysis module runs (progress per module).
  lab_verification   ONLY for local-lab programs: automated verifiers reproduce issues through
                     GuardedHttp (scope engine, method policy, rate limit, budget, emergency stop).
  correlation        duplicates merged, contradictions detected, false positives filtered,
                     confidence calibrated, results prioritised, policy exclusions applied.
  ai_review          optional: a model may only LOWER confidence / add warnings (fallback: rules).
  findings           results become findings with an evidence classification; human decisions
                     (false positive, confirmed) are never overwritten.
  report             summary statistics for the dashboard and reports.

Public program assets are never sent a single request by this orchestrator.
"""

from __future__ import annotations

import logging
import threading
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from ai_engine.providers import make_provider
from analysis_engine import ai_review
from analysis_engine.context import AnalysisContext, build_context
from analysis_engine.correlate import correlate
from analysis_engine.knowledge import info
from analysis_engine.modules import MODULES
from analysis_engine.signals import STRENGTH_RANK, Signal, Strength
from analysis_engine.verification import VERIFIERS, NotALabTarget, assert_lab_target, lab_accounts
from database import audit
from database.enums import HUMAN_CONFIRMED, AnalysisStatus, AuditDecision, FindingClassification as FC
from database.enums import FindingSource, FindingStatus, VulnCategory
from database.models import AnalysisRun, Asset, Endpoint, Evidence, Finding, Program
from database.session import Database
from evidence_collector import store as evidence_store
from evidence_collector.redaction import redact_text, redact_url
from false_positive_analyzer.analyzer import fingerprint, similar_findings
from reconnaissance.prober import BudgetExceeded, RequestBudget, ScanStopped
from reconnaissance.sources import USER_AGENT
from scope_manager.enforcer import ScopeEnforcer, ScopeViolation, load_rules, parse_methods
from scope_manager.registry import sync_program
from vulnerability_analyzer.http import GuardedHttp

logger = logging.getLogger("bughunter.analysis")

STAGES = ["scope_import", "scope_validation", "classification", "modules", "lab_verification", "correlation",
          "ai_review", "findings", "report"]
_STAGE_PROGRESS = {"scope_import": 3, "scope_validation": 10, "classification": 18, "modules": 60,
                   "lab_verification": 78, "correlation": 85, "ai_review": 90, "findings": 97, "report": 100}
DEFAULT_OPTIONS = {"include_hypotheses": True, "max_hypotheses": 25, "lab_verification": True, "ai_review": False,
                   "max_requests": 400, "modules": None}
_STATUS_FOR = {FC.FALSE_POSITIVE: FindingStatus.FALSE_POSITIVE, FC.POTENTIAL: FindingStatus.POTENTIAL,
               FC.VERIFIED_LOCAL_LAB: FindingStatus.POTENTIAL, FC.INFORMATIONAL: FindingStatus.NEW,
               FC.HYPOTHESIS: FindingStatus.NEEDS_REVIEW, FC.NEEDS_REVIEW: FindingStatus.NEEDS_REVIEW}
_CLASS_RANK = {FC.FALSE_POSITIVE: -1, FC.INFORMATIONAL: 0, FC.HYPOTHESIS: 1, FC.POTENTIAL: 2, FC.NEEDS_REVIEW: 3,
               FC.VERIFIED_LOCAL_LAB: 4}


def _now() -> datetime:
    return datetime.now(UTC)


class RunStopped(Exception):
    pass


def mark_interrupted_runs(database: Database) -> int:
    """On startup, runs left running by a crash/restart become INTERRUPTED (and can be resumed)."""
    with database.session() as db:
        stuck = list(db.scalars(select(AnalysisRun).where(
            AnalysisRun.status.in_([AnalysisStatus.RUNNING, AnalysisStatus.PENDING]))))
        for run in stuck:
            run.status = AnalysisStatus.INTERRUPTED
            run.log = [*(run.log or []), {"at": _now().isoformat(), "stage": run.stage,
                                          "message": "Interrupted: the backend restarted. Resume to continue."}][-200:]
        return len(stuck)


class AnalysisOrchestrator:
    def __init__(self, database: Database, enforcer: ScopeEnforcer, transport: httpx.BaseTransport | None = None,
                 ai_transport: httpx.BaseTransport | None = None) -> None:
        self.database = database
        self.enforcer = enforcer
        self.transport = transport
        self.ai_transport = ai_transport
        self._stop: set[int] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ control
    def request_stop(self, run_id: int) -> None:
        with self._lock:
            self._stop.add(run_id)

    def _stopping(self, run_id: int) -> bool:
        with self._lock:
            return run_id in self._stop

    def _check_stop(self, run_id: int) -> None:
        if self._stopping(run_id):
            raise RunStopped("Stopped by user.")
        if self.enforcer.is_stopped():
            raise RunStopped("Emergency stop is active.")

    # ------------------------------------------------------------------ progress
    def _update(self, run_id: int, *, stage: str | None = None, message: str | None = None,
                progress: float | None = None, **fields) -> None:
        with self.database.session() as db:
            run = db.get(AnalysisRun, run_id)
            if stage:
                run.stage = stage
            if progress is not None:
                run.progress = round(max(run.progress or 0, progress), 1)
            if message:
                run.log = [*(run.log or []), {"at": _now().isoformat(), "stage": stage or run.stage,
                                              "message": message[:1000]}][-200:]
            for key, value in fields.items():
                setattr(run, key, value)

    def _checkpoint(self, run_id: int, **changes) -> None:
        with self.database.session() as db:
            run = db.get(AnalysisRun, run_id)
            run.checkpoint = {**(run.checkpoint or {}), **changes}

    def _done(self, run_id: int, stage: str, message: str, **checkpoint) -> None:
        with self.database.session() as db:
            run = db.get(AnalysisRun, run_id)
            done = list(dict.fromkeys([*(run.checkpoint or {}).get("done", []), stage]))
            run.checkpoint = {**(run.checkpoint or {}), **checkpoint, "done": done}
        self._update(run_id, stage=stage, message=message, progress=_STAGE_PROGRESS[stage])

    # ----------------------------------------------------------------------- run
    def run(self, run_id: int) -> None:
        try:
            self._run(run_id)
        except RunStopped as exc:
            self._finish(run_id, AnalysisStatus.STOPPED, str(exc))
        except Exception as exc:  # never leave a run stuck in "running"
            logger.exception("analysis run %s crashed", run_id)
            self._finish(run_id, AnalysisStatus.FAILED, "Analysis failed; completed stages are kept and the run can "
                                                        "be resumed.", error=f"{exc.__class__.__name__}: {exc}"[:2000])
        finally:
            with self._lock:
                self._stop.discard(run_id)

    def _run(self, run_id: int) -> None:
        with self.database.session() as db:
            run = db.get(AnalysisRun, run_id)
            program_id = run.program_id
            options = {**DEFAULT_OPTIONS, **(run.options or {})}
            checkpoint = dict(run.checkpoint or {})
            resumed = any(stage != "scope_import" for stage in checkpoint.get("done", []))
            run.status = AnalysisStatus.RUNNING
            run.started_at = run.started_at or _now()
            run.error = None
            audit.record(db, "analysis.resumed" if resumed else "analysis.started", actor="analysis",
                         program_id=program_id, details={"run_id": run_id, "options": _public_options(options)})
        done: list[str] = checkpoint.get("done", [])
        self._update(run_id, stage="scope_validation",
                     message="Resuming after: " + ", ".join(done) if resumed else "Analysis started.")
        self._check_stop(run_id)

        # 1. Scope validation (always re-run: scope may have changed while interrupted).
        with self.database.session() as db:
            program = db.get(Program, program_id)
            if program is None or program.archived or not program.is_active:
                raise RunStopped("Program is archived, inactive or deleted; nothing was analysed.")
            try:
                rules = load_rules(db, program_id)
            except ValueError as exc:
                raise RunStopped("A stored out-of-scope rule is invalid; fix the scope first.") from exc
            if not any(not r.is_exclusion for r in rules):
                raise RunStopped("The program has no in-scope rules; authorization is unclear, nothing was analysed.")
            registry = sync_program(db, program_id, rules, actor="analysis")
        self._done(run_id, "scope_validation",
                   f"Scope registry: {registry.in_scope} in scope, {registry.out_of_scope} out of scope, "
                   f"{registry.unknown} unknown (rejected), {registry.invalid} invalid (rejected); "
                   f"{registry.endpoints_in_scope} endpoints in scope, {registry.endpoints_rejected} rejected.",
                   registry=registry.as_dict())
        self._check_stop(run_id)

        # 2. Context + classification (cheap and passive; rebuilt on resume).
        with self.database.session() as db:
            program = db.get(Program, program_id)
            ctx = build_context(db, program, rules, checkpoint.get("supplied"))
            self._persist_endpoint_classification(db, ctx)
        ctx_stats = ctx.stats()
        self._update(run_id, stats={"context": ctx_stats, "policy": ctx.policy.as_dict(), "lab_mode": ctx.lab_mode})
        self._done(run_id, "classification",
                   f"Classified {ctx_stats['endpoints']} URLs/endpoints ({ctx_stats['parameters']} parameters, "
                   f"{ctx_stats['sensitive_endpoints']} sensitive), {ctx_stats['assets']} assets, "
                   f"{ctx_stats['exchanges']} evidence exchanges. Rejected (not in scope): {ctx_stats['rejected']}."
                   + (f" {ctx_stats['prompt_injection_suspected']} evidence item(s) contain instruction-like text "
                      "(treated as data)." if ctx_stats["prompt_injection_suspected"] else ""))
        if not ctx.endpoints and not ctx.exchanges and not ctx.assets:
            self._finish(run_id, AnalysisStatus.COMPLETED,
                         "No in-scope assets, URLs or evidence to analyse. Add in-scope assets or evidence first.")
            return

        # 3. Modules.
        module_signals: dict[str, list[dict]] = dict(checkpoint.get("module_signals", {}))
        wanted = [m for m in MODULES.values() if not options.get("modules") or m.id in options["modules"]]
        module_state = {m.id: {"name": m.name, "status": "completed" if m.id in module_signals else "pending",
                               "signals": len(module_signals.get(m.id, []))} for m in wanted}
        self._update(run_id, modules=module_state, stage="modules")
        for index, module in enumerate(wanted, 1):
            if module.id in module_signals:
                continue
            self._check_stop(run_id)
            module_state[module.id]["status"] = "running"
            self._update(run_id, modules=dict(module_state))
            if not module.applies(ctx):
                found: list[Signal] = []
                module_state[module.id]["status"] = "not_applicable"
            else:
                try:
                    found = module.run(ctx)
                    module_state[module.id]["status"] = "completed"
                except Exception as exc:  # one broken module must not end the run
                    logger.exception("module %s failed", module.id)
                    found = []
                    module_state[module.id]["status"] = "failed"
                    module_state[module.id]["error"] = f"{exc.__class__.__name__}: {exc}"[:300]
            module_state[module.id]["signals"] = len(found)
            module_signals[module.id] = [s.as_dict() for s in found]
            self._checkpoint(run_id, module_signals=module_signals)
            progress = _STAGE_PROGRESS["classification"] + (
                (_STAGE_PROGRESS["modules"] - _STAGE_PROGRESS["classification"]) * index / max(1, len(wanted)))
            self._update(run_id, modules=dict(module_state), progress=progress,
                         message=f"Module '{module.name}': {len(found)} signal(s).")
        self._done(run_id, "modules", f"{len(wanted)} analysis module(s) finished.")

        # 4. Local lab verification.
        if "lab_verification" in done:
            lab_signals = [_signal_from_checkpoint(d) for d in checkpoint.get("lab_signals", [])]
        else:
            lab_signals, lab_note = self._lab_verification(run_id, program_id, ctx, options)
            self._done(run_id, "lab_verification", lab_note,
                       lab_signals=[_signal_to_checkpoint(s) for s in lab_signals])

        # 5. Correlation + false-positive filtering + calibration + prioritisation.
        self._check_stop(run_id)
        signals = [Signal.from_dict(d) for items in module_signals.values() for d in items] + lab_signals
        status_by_ref = {x.ref: x.status for x in ctx.exchanges}
        result = correlate(signals, ctx.policy, status_by_ref, set(ctx.injection_flags))
        self._done(run_id, "correlation",
                   f"{result.stats['signals_in']} signal(s) -> {result.stats['after_merge']} after de-duplication; "
                   f"{result.stats['false_positives']} filtered as false positive, {result.stats['contradicted']} "
                   f"with conflicting evidence, {result.stats['policy_downgraded']} excluded by program policy.",
                   correlation=result.stats)

        # 6. Optional AI review (can only lower confidence).
        ai_status = {"status": "skipped", "reason": "disabled"}
        if options.get("ai_review"):
            with self.database.session() as db:
                from ai_engine.service import load_config

                provider = make_provider(load_config(db), self.ai_transport)
            ai_status = ai_review.review(provider, result.signals)
        self._done(run_id, "ai_review", f"AI review: {ai_status['status']} "
                                        f"({ai_status.get('reason') or ai_status})", ai_review=ai_status)

        # 7. Findings.
        self._check_stop(run_id)
        with self.database.session() as db:
            counts = self._persist(db, run_id, program_id, result.signals, options, checkpoint.get("supplied") or [])
        self._done(run_id, "findings", f"Findings: {counts['created']} new, {counts['updated']} updated, "
                                       f"{counts['kept_human_decision']} left unchanged (human decision), "
                                       f"{counts['not_persisted']} low-value hypotheses kept in the run only.",
                   findings=counts)

        # 8. Report summary.
        results = _summarise(result.signals, result.secure_observations)
        self._update(run_id, stats={"context": ctx_stats, "policy": ctx.policy.as_dict(), "lab_mode": ctx.lab_mode,
                                    "correlation": result.stats, "findings": counts, "results": results,
                                    "ai_review": ai_status})
        self._done(run_id, "report", "Summary ready.")
        summary = (f"Analysed {ctx_stats['endpoints']} URLs and {ctx_stats['exchanges']} evidence items with "
                   f"{len(wanted)} modules. {results['by_classification'].get('verified_local_lab', 0)} verified in "
                   f"the local lab, {results['by_classification'].get('needs_review', 0)} need review, "
                   f"{results['by_classification'].get('potential', 0)} potential, "
                   f"{results['by_classification'].get('hypothesis', 0)} hypotheses, "
                   f"{results['by_classification'].get('false_positive', 0)} filtered as false positives.")
        self._finish(run_id, AnalysisStatus.COMPLETED, summary)

    # ----------------------------------------------------------- classification
    @staticmethod
    def _persist_endpoint_classification(db: Session, ctx: AnalysisContext) -> None:
        ids = {e.endpoint_id: e for e in ctx.endpoints if e.endpoint_id}
        if not ids:
            return
        for row in db.scalars(select(Endpoint).where(Endpoint.id.in_(list(ids)))):
            prof = ids[row.id].profile
            row.function = prof.function
            row.analysis = prof.as_dict()

    # ---------------------------------------------------------------- lab stage
    def _lab_verification(self, run_id: int, program_id: int, ctx: AnalysisContext,
                          options: dict) -> tuple[list[Signal], str]:
        if not options.get("lab_verification"):
            return [], "Local-lab verification disabled for this run."
        if not ctx.lab_mode:
            return [], ("Public program: analysis stayed passive. Active verification only runs against the local "
                        "verification lab (loopback / *.localhost scope).")
        if not ctx.policy.automated_testing_allowed:
            return [], "Program policy restricts automated testing; lab verification skipped."
        if not self.enforcer.network_enabled():
            return [], "Network features are disabled; lab verification skipped (enable them on Reconnaissance)."
        with self.database.session() as db:
            program = db.get(Program, program_id)
            post_allowed = "POST" in parse_methods(program.allowed_methods)
            headers = {**(program.extra_headers or {}), **ctx.policy.required_headers}
        guard = self.enforcer.guard(program_id, actor="lab-verifier")
        budget = RequestBudget(int(options.get("max_requests") or 400))
        accounts = lab_accounts()
        signals: list[Signal] = []
        skipped_post = 0
        halt = ""
        urls = list(dict.fromkeys(e.url for e in ctx.endpoints))
        profiles = {e.url: e.profile for e in ctx.endpoints}
        with httpx.Client(transport=self.transport, timeout=20, headers={"User-Agent": USER_AGENT}) as client:
            http = GuardedHttp(client, guard, ctx.rules, budget, lambda: self._stopping(run_id), headers)
            for index, url in enumerate(urls, 1):
                if halt:
                    break
                prof = profiles[url]
                for verifier in VERIFIERS:
                    if verifier.needs_post and not post_allowed:
                        skipped_post += 1
                        continue
                    for param in verifier.candidates(prof):
                        try:
                            assert_lab_target(url)
                            res = verifier.run(http, url, param, accounts)
                        except NotALabTarget as exc:
                            halt = str(exc)
                            break
                        except ScopeViolation as exc:
                            halt = f"Scope enforcement halted verification: {exc.decision.reason}"
                            break
                        except (ScanStopped, BudgetExceeded) as exc:
                            halt = f"Verification stopped: {exc or 'stop requested'}"
                            break
                        if res is not None and res.vulnerable is not None:
                            signals.append(_verify_signal(res, prof.is_api))
                    if halt:
                        break
                if index % 5 == 0 or index == len(urls):
                    self._update(run_id, progress=_STAGE_PROGRESS["modules"] + (
                        (_STAGE_PROGRESS["lab_verification"] - _STAGE_PROGRESS["modules"]) * index / len(urls)),
                        message=f"Lab verification: {index}/{len(urls)} URLs, {budget.used} requests.")
        if self._stopping(run_id):
            raise RunStopped("Stopped by user during lab verification.")
        vulnerable = sum(1 for s in signals if not s.negative)
        note = (f"Local-lab verification: {vulnerable} issue(s) reproduced, {len(signals) - vulnerable} protection(s) "
                f"confirmed, {budget.used} request(s) sent.")
        if skipped_post:
            note += " Verifiers that need POST were skipped (POST is not in the program's allowed methods)."
        if halt:
            note += f" {halt}"
        return signals, note

    # ----------------------------------------------------------------- findings
    def _persist(self, db: Session, run_id: int, program_id: int, signals: list[Signal], options: dict,
                 supplied: list[dict]) -> dict:
        counts = {"created": 0, "updated": 0, "kept_human_decision": 0, "not_persisted": 0}
        hypotheses = [s for s in signals if s.classification() == FC.HYPOTHESIS]
        keep_hyp = set(map(id, sorted(hypotheses, key=lambda s: s.priority, reverse=True)
                           [: int(options.get("max_hypotheses") or 0)] if options.get("include_hypotheses") else []))
        assets = {a.host: a.id for a in db.scalars(select(Asset).where(Asset.program_id == program_id))}
        fp_saved = 0
        for sig in signals:
            cls = sig.classification()
            if cls == FC.HYPOTHESIS and id(sig) not in keep_hyp:
                counts["not_persisted"] += 1
                continue
            if cls == FC.FALSE_POSITIVE and (sig.strength == Strength.PATTERN or fp_saved >= 50):
                counts["not_persisted"] += 1
                continue
            fp_saved += cls == FC.FALSE_POSITIVE
            fp = fingerprint(program_id, sig.category, sig.url, sig.key, f"analysis:{sig.module}")
            existing = db.scalar(select(Finding).where(Finding.program_id == program_id, Finding.fingerprint == fp))
            evidence = self._evidence_for(sig, supplied)
            if existing is not None:
                counts[self._update_finding(db, existing, sig, cls, run_id, evidence)] += 1
                continue
            kb = info(sig.category)
            finding = Finding(
                program_id=program_id, asset_id=assets.get((urlsplit(sig.url).hostname or "").lower()),
                title=redact_text(sig.title, 300), category=sig.category, severity=str(sig.severity),
                status=_STATUS_FOR[cls], confidence=sig.capped_confidence(),
                description=redact_text(_description(sig, cls), 10_000), impact=kb.impact,
                remediation=kb.remediation, steps_to_reproduce=redact_text(sig.reproducibility, 5000),
                affected_url=redact_url(sig.url)[:2000], cwe=kb.cwe, source=FindingSource.ANALYSIS,
                check_id=f"analysis:{sig.module}"[:60], fingerprint=fp, classification=str(cls),
                fp_warnings=[redact_text(w, 500) for w in sig.fp_warnings][:8],
                evidence_refs=sig.evidence_refs[:20], analysis_run_id=run_id,
                fp_reasoning=redact_text(sig.fp_reason or sig.policy_note, 2000) or None,
                details={"analysis": _details(sig, run_id), "analysis_fp": cls == FC.FALSE_POSITIVE},
            )
            finding.evidence.extend(evidence)
            db.add(finding)
            db.flush()
            related = [f.id for f in similar_findings(db, finding)][:10]
            if related:
                finding.details = {**finding.details, "related_findings": related}
            audit.record(db, "finding.created", actor="analysis", target=finding.affected_url, program_id=program_id,
                         details={"finding_id": finding.id, "classification": str(cls), "run_id": run_id,
                                  "module": sig.module})
            counts["created"] += 1
        return counts

    @staticmethod
    def _evidence_for(sig: Signal, supplied: list[dict]) -> list[Evidence]:
        out = [Evidence(**data) for data in sig.exchanges if isinstance(data, dict)]
        for ref in sig.evidence_refs:
            if ref.startswith("supplied:"):
                try:
                    item = supplied[int(ref.split(":", 1)[1])]
                except (ValueError, IndexError):
                    continue
                out.append(evidence_store.manual_http(
                    url=item.get("url", ""), method=item.get("method") or "GET", request_text=item.get("request"),
                    response_text=item.get("response"), status_code=None,
                    summary="Evidence supplied for analysis", reproduction_steps=None))
        return out

    @staticmethod
    def _update_finding(db: Session, finding: Finding, sig: Signal, cls: FC, run_id: int,
                        evidence: list[Evidence]) -> str:
        details = {**(finding.details or {}), "analysis": _details(sig, run_id)}
        if finding.status == FindingStatus.FALSE_POSITIVE and not (finding.details or {}).get("analysis_fp"):
            finding.details = details            # the researcher dismissed it: never re-open
            return "kept_human_decision"
        if finding.status in HUMAN_CONFIRMED:
            finding.details = details
            finding.evidence.extend(evidence)
            return "kept_human_decision"
        old = FC(finding.classification) if finding.classification in FC._value2member_map_ else FC.HYPOTHESIS
        if _CLASS_RANK[cls] >= _CLASS_RANK[old] or cls == FC.FALSE_POSITIVE or sig.contradicted:
            finding.classification = str(cls)
            finding.status = _STATUS_FOR[cls]
            finding.confidence = sig.capped_confidence()
            finding.fp_reasoning = redact_text(sig.fp_reason or sig.policy_note, 2000) or None
            details["analysis_fp"] = cls == FC.FALSE_POSITIVE
        finding.fp_warnings = [redact_text(w, 500) for w in sig.fp_warnings][:8]
        finding.evidence_refs = list(dict.fromkeys([*(finding.evidence_refs or []), *sig.evidence_refs]))[:30]
        finding.analysis_run_id = run_id
        finding.details = details
        finding.evidence.extend(evidence)
        audit.record(db, "finding.updated", actor="analysis", target=finding.affected_url,
                     program_id=finding.program_id,
                     details={"finding_id": finding.id, "classification": finding.classification, "run_id": run_id})
        return "updated"

    # -------------------------------------------------------------------- finish
    def _finish(self, run_id: int, status: AnalysisStatus, summary: str, error: str | None = None) -> None:
        with self.database.session() as db:
            run = db.get(AnalysisRun, run_id)
            if run is None:
                return
            run.status = status
            run.finished_at = _now()
            run.summary = summary[:5000]
            if error:
                run.error = error
            if status == AnalysisStatus.COMPLETED:
                run.progress = 100.0
                run.stage = "done"
            run.log = [*(run.log or []), {"at": _now().isoformat(), "stage": run.stage,
                                          "message": f"{status}: {summary}"[:1000]}][-200:]
            audit.record(db, f"analysis.{status}", actor="analysis", program_id=run.program_id,
                         decision=AuditDecision.BLOCKED if status == AnalysisStatus.STOPPED else AuditDecision.INFO,
                         details={"run_id": run_id, "summary": summary[:500], "error": (error or "")[:300]})
        logger.info("analysis run %s %s: %s", run_id, status, summary)


# ------------------------------------------------------------------------ helpers
def _public_options(options: dict) -> dict:
    return {k: v for k, v in options.items() if k != "supplied"}


def _verify_signal(res, is_api: bool) -> Signal:
    category = str(res.category)
    if category == VulnCategory.IDOR and is_api:
        category = str(VulnCategory.BOLA)
    kb = info(category)
    evidence = []
    for ex in res.exchanges:
        ev = evidence_store.from_exchange(ex, summary=f"Local lab: {res.title}")
        evidence.append({k: getattr(ev, k) for k in ("kind", "url", "method", "request_text", "response_text",
                                                     "status_code", "response_headers", "summary",
                                                     "reproduction_steps", "scope_check", "sha256", "redacted")})
    steps = "\n".join(f"{i}. {e['reproduction_steps']}" for i, e in enumerate(evidence, 1) if e["reproduction_steps"])
    return Signal(
        module="lab_verification", category=category, title=f"[Local lab] {res.title}", url=redact_url(res.url),
        strength=Strength.VERIFIED_LAB, confidence=0.9 if res.vulnerable else 0.9,
        severity=kb.severity, explanation=res.explanation, key=res.key,
        evidence_refs=[f"lab:{res.verifier}"], fp_warnings=[] if res.vulnerable else [],
        reproducibility=steps or "Re-run the analysis against the local verification lab.",
        negative=not res.vulnerable, variant=res.variant, exchanges=evidence,
    )


def _signal_to_checkpoint(sig: Signal) -> dict:
    return {"signal": sig.as_dict(), "evidence": sig.exchanges}


def _signal_from_checkpoint(data: dict) -> Signal:
    sig = Signal.from_dict(data["signal"])
    sig.exchanges = list(data.get("evidence") or [])
    return sig


def _description(sig: Signal, cls: FC) -> str:
    strength_text = {
        Strength.PATTERN: "Hypothesis: based only on URL, parameter or endpoint patterns. Nothing has been observed "
                          "or verified.",
        Strength.OBSERVED: "Potential: an indicator was observed in stored or supplied evidence. Not verified.",
        Strength.STRONG: "Needs review: the evidence directly shows the behaviour. A human must reproduce it before "
                         "it is reported.",
        Strength.VERIFIED_LAB: "Verified in the LOCAL verification lab by an automated verifier (synthetic data).",
    }[sig.strength]
    parts = [sig.explanation, "", f"Evidence strength: {strength_text}"]
    if sig.variant:
        parts.append(f"Authorization dimension: {sig.variant}.")
    if sig.contradicted:
        parts.append("Some evidence contradicts this result; review both sides.")
    if sig.fp_reason:
        parts.append(f"Filtered as false positive: {sig.fp_reason}")
    if sig.policy_note:
        parts.append(f"Downgraded to informational: {sig.policy_note}")
    return "\n".join(parts)


def _details(sig: Signal, run_id: int) -> dict:
    return {"run_id": run_id, "module": sig.module, "strength": str(sig.strength), "key": sig.key,
            "priority": sig.priority, "duplicates_merged": sig.duplicates, "contradicted": sig.contradicted,
            "variant": sig.variant, "policy_note": sig.policy_note, "explanation": sig.explanation[:2000]}


def _summarise(signals: list[Signal], secure: list[Signal]) -> dict:
    by_class: dict[str, int] = {}
    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    for s in signals:
        cls = str(s.classification())
        by_class[cls] = by_class.get(cls, 0) + 1
        if cls != FC.FALSE_POSITIVE:
            by_category[s.category] = by_category.get(s.category, 0) + 1
            by_severity[str(s.severity)] = by_severity.get(str(s.severity), 0) + 1
    top = [s.as_dict() for s in sorted((s for s in signals if not s.false_positive),
                                       key=lambda s: (STRENGTH_RANK[s.strength], s.priority), reverse=True)[:15]]
    return {"by_classification": by_class, "by_category": by_category, "by_severity": by_severity, "top": top,
            "secure_observations": [{"title": s.title, "url": s.url, "category": s.category} for s in secure[:30]]}
