"""Recon orchestration: seeds -> passive discovery -> scope filter -> active probing.

Stages
  1. Seeds      Hosts / URLs written directly in the in-scope rules.
  2. Passive    crt.sh, Wayback, subfinder (if installed) for each in-scope
                wildcard base domain. No traffic reaches the target.
  3. Classify   Every discovered host/URL is scope-checked and stored. Out-of-scope
                ones are stored as "out of scope" and are NEVER contacted.
  4. Active     Only in-scope hosts are probed through the ScanGuard
                (rate-limited, read-only GETs, budgeted, kill-switch aware).
"""

from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from database import audit
from database.enums import AssetVerification, AuditDecision, ScanStatus, TargetType
from database.models import Asset, Endpoint, Program, Scan
from database.session import Database
from integrations import ADAPTERS, ToolError
from reconnaissance.fingerprint import categorize_url, strip_fragment
from reconnaissance.inventory import record_changes
from reconnaissance.prober import BudgetExceeded, HostProber, HostResult, RequestBudget, ScanStopped
from reconnaissance.sources import DEFAULT_SOURCES, USER_AGENT
from scope_manager.enforcer import ScopeEnforcer, ScopeViolation, load_rules
from scope_manager.rules import Rule, evaluate, parse_target

logger = logging.getLogger("bughunter.recon")

MAX_ENDPOINTS_PER_SCAN = 10_000


@dataclass
class ReconOptions:
    passive: bool = True
    active: bool = True
    common_paths: bool = True
    use_subfinder: bool = True
    max_hosts: int = 50
    max_requests: int = 2000
    workers: int = 4

    @classmethod
    def from_dict(cls, data: dict) -> ReconOptions:
        known = {k: v for k, v in (data or {}).items() if k in cls.__dataclass_fields__}
        return cls(**known)


def _now() -> datetime:
    return datetime.now(UTC)


class ReconEngine:
    def __init__(
        self,
        database: Database,
        enforcer: ScopeEnforcer,
        transport: httpx.BaseTransport | None = None,
        sources=DEFAULT_SOURCES,
        adapters=None,
    ) -> None:
        self.database = database
        self.enforcer = enforcer
        self.transport = transport          # tests inject httpx.MockTransport
        self.sources = sources
        self.adapters = ADAPTERS if adapters is None else adapters
        self._stop_requested: set[int] = set()
        self._lock = threading.Lock()

    # ---------------------------------------------------------------- control
    def request_stop(self, scan_id: int) -> None:
        with self._lock:
            self._stop_requested.add(scan_id)

    def _stopping(self, scan_id: int) -> bool:
        with self._lock:
            return scan_id in self._stop_requested

    def _client(self, timeout: float = 20) -> httpx.Client:
        return httpx.Client(transport=self.transport, timeout=timeout, headers={"User-Agent": USER_AGENT})

    def _update_stats(self, scan_id: int, **changes) -> None:
        with self.database.session() as db:
            scan = db.get(Scan, scan_id)
            scan.stats = {**(scan.stats or {}), **changes}

    # ------------------------------------------------------------------- run
    def run(self, scan_id: int) -> None:
        try:
            self._run(scan_id)
        except Exception as exc:  # never leave a scan stuck in "running"
            logger.exception("recon scan %s crashed", scan_id)
            self._finish(scan_id, ScanStatus.FAILED, f"Internal error: {exc.__class__.__name__}: {exc}")
        finally:
            with self._lock:
                self._stop_requested.discard(scan_id)

    def _run(self, scan_id: int) -> None:
        with self.database.session() as db:
            scan = db.get(Scan, scan_id)
            program = db.get(Program, scan.program_id)
            program_id = program.id
            extra_headers = dict(program.extra_headers or {})
            options = ReconOptions.from_dict(scan.options)
            scan.status = ScanStatus.RUNNING
            scan.started_at = _now()
            scan.stats = {"stage": "seeds", "errors": []}
            rules = load_rules(db, program_id)

        if self.enforcer.is_stopped():
            self._finish(scan_id, ScanStatus.STOPPED, "Emergency stop is active; nothing was sent.")
            return
        if not self.enforcer.network_enabled():
            self._finish(scan_id, ScanStatus.STOPPED, "Network features are disabled; nothing was sent.")
            return

        errors: list[str] = []

        # 1. Seeds ---------------------------------------------------------------
        hosts: dict[str, set[str]] = {}       # host -> sources
        urls: dict[str, str] = {}             # url -> source
        bases: dict[str, list[str]] = {}      # host -> explicit base URLs (non-standard ports)
        passive_domains: list[tuple[str, bool]] = []  # (domain, include_subdomains)
        for rule in rules:
            if rule.is_exclusion:
                continue
            if rule.target_type == TargetType.DOMAIN:
                hosts.setdefault(rule.value, set()).add("scope")
                passive_domains.append((rule.value, False))
            elif rule.target_type == TargetType.WILDCARD:
                passive_domains.append((rule.value[2:], True))
            elif rule.target_type == TargetType.URL:
                target = parse_target(rule.value)
                hosts.setdefault(target.host, set()).add("scope")
                urls[rule.value if "://" in rule.value else "https://" + rule.value] = "scope"
                if target.port is not None:  # e.g. https://api.example.com:8443/ -> probe that port
                    netloc = f"[{target.host}]" if target.ip and target.ip.version == 6 else target.host
                    for scheme in [target.scheme] if target.scheme else ["https", "http"]:
                        bases.setdefault(target.host, []).append(f"{scheme}://{netloc}:{target.port}")
            elif rule.target_type == TargetType.IP:
                hosts.setdefault(rule.value, set()).add("scope")
            # CIDR ranges are never swept: add individual IPs as rules to test them.

        # 2. Passive -------------------------------------------------------------
        if options.passive and passive_domains:
            self._update_stats(scan_id, stage="passive")
            with self._client(timeout=120) as client:
                for domain, include_subs in passive_domains:
                    if self._stopping(scan_id):
                        break
                    for source in self.sources:
                        res = source.collect(client, domain, include_subdomains=include_subs)
                        if res.error:
                            errors.append(res.error)
                        for h in res.hosts:
                            hosts.setdefault(h, set()).add(source.name)
                        for u in res.urls:
                            urls.setdefault(u, source.name)
                    adapter = self.adapters.get("subfinder")
                    if options.use_subfinder and include_subs and adapter and adapter.available():
                        try:
                            for h in adapter.enumerate(domain):
                                hosts.setdefault(h, set()).add("subfinder")
                        except ToolError as exc:
                            errors.append(str(exc)[:500])

        # 3. Classify + store -------------------------------------------------------
        self._update_stats(scan_id, stage="classify", errors=errors[-20:])
        in_scope_hosts = self._store_hosts(program_id, hosts, rules, bases)
        endpoint_count = self._store_endpoints(
            program_id, [(u, src, None) for u, src in list(urls.items())[:MAX_ENDPOINTS_PER_SCAN]], rules
        )
        with self.database.session() as db:
            audit.record(
                db,
                "recon.passive_complete",
                actor="recon",
                program_id=program_id,
                details={"hosts": len(hosts), "in_scope_hosts": len(in_scope_hosts), "urls": len(urls)},
            )
        self._update_stats(
            scan_id,
            hosts_found=len(hosts),
            in_scope_hosts=len(in_scope_hosts),
            out_of_scope_hosts=len(hosts) - len(in_scope_hosts),
            urls_found=endpoint_count,
        )

        if self._stopping(scan_id):
            self._finish(scan_id, ScanStatus.STOPPED, "Stopped by user after passive stage.")
            return

        # 4. Active ---------------------------------------------------------------
        if not options.active:
            self._finish(scan_id, ScanStatus.COMPLETED, self._summary(scan_id))
            return

        guard = self.enforcer.guard(program_id, actor="recon")
        budget = RequestBudget(options.max_requests)
        halt_reason: str | None = None
        probed = live = 0
        done: set[str] = set()
        queue = sorted(in_scope_hosts)
        self._update_stats(scan_id, stage="active", hosts_total=min(len(queue), options.max_hosts),
                           hosts_probed=0, live_hosts=0)

        with self._client() as client:
            prober = HostProber(client, guard, rules, budget, lambda: self._stopping(scan_id), extra_headers)

            def work(host: str) -> HostResult | None:
                if halt_reason or self._stopping(scan_id) or guard.halted:
                    return None
                return prober.probe(host, check_common_paths=options.common_paths, bases=bases.get(host))

            # Up to 3 rounds: hosts discovered while probing (links, redirects)
            # are probed in the next round if they are in scope.
            for _round in range(3):
                room = options.max_hosts - len(done)
                targets = [h for h in queue if h not in done][: max(room, 0)]
                if not targets or halt_reason or self._stopping(scan_id):
                    break
                done.update(targets)
                discovered: set[str] = set()
                self._update_stats(scan_id, hosts_total=len(done))
                with ThreadPoolExecutor(max_workers=max(1, min(options.workers, 8))) as pool:
                    futures = {pool.submit(work, h): h for h in targets}
                    for future in as_completed(futures):
                        try:
                            result = future.result()
                        except ScopeViolation as exc:
                            halt_reason = halt_reason or (
                                f"Scope enforcement halted the scan: {exc.decision.reason} ({exc.decision.target})"
                            )
                            self.request_stop(scan_id)
                            continue
                        except ScanStopped:
                            continue
                        except BudgetExceeded as exc:
                            halt_reason = halt_reason or f"Stopped: {exc}"
                            self.request_stop(scan_id)
                            continue
                        if result is None:
                            continue
                        probed += 1
                        live += int(result.live)
                        self._store_host_result(program_id, result, rules)
                        discovered |= {h for h in result.new_hosts if evaluate(h, rules).allowed}
                        self._update_stats(scan_id, hosts_probed=probed, live_hosts=live, requests=budget.used)
                queue = sorted(discovered - done)

        not_probed = len(set(queue) - done) + max(len(in_scope_hosts - done), 0)
        if not_probed and not halt_reason:
            errors.append(f"{not_probed} in-scope hosts not probed (max_hosts={options.max_hosts})")
        self._update_stats(scan_id, requests=budget.used, errors=errors[-20:])
        if halt_reason:
            self._finish(scan_id, ScanStatus.STOPPED, halt_reason + "\n" + self._summary(scan_id))
        elif self._stopping(scan_id):
            self._finish(scan_id, ScanStatus.STOPPED, "Stopped by user.\n" + self._summary(scan_id))
        else:
            self._finish(scan_id, ScanStatus.COMPLETED, self._summary(scan_id))

    # --------------------------------------------------------------- storage
    def _store_hosts(self, program_id: int, hosts: dict[str, set[str]], rules: list[Rule],
                     bases: dict[str, list[str]] | None = None) -> set[str]:
        in_scope: set[str] = set()
        with self.database.session() as db:
            existing = {a.host: a for a in db.scalars(select(Asset).where(Asset.program_id == program_id))}
            for host, sources in hosts.items():
                decision = evaluate(host, rules)
                if not decision.allowed:
                    # A url rule with a port (https://host:8443/) covers the host on that port.
                    for base in (bases or {}).get(host, []):
                        base_decision = evaluate(base + "/", rules)
                        if base_decision.allowed:
                            decision = base_decision
                            break
                if decision.allowed:
                    in_scope.add(host)
                asset = existing.get(host)
                source = ",".join(sorted(sources))[:50]
                if asset is None:
                    db.add(
                        Asset(
                            history=[{"at": _now().isoformat(), "source": source[:50],
                                      "changes": {"created": [None, source]}}],
                            program_id=program_id,
                            host=host,
                            asset_type="ip" if host.replace(".", "").isdigit() or ":" in host else "web",
                            source=source,
                            in_scope=decision.allowed,
                            scope_reason=decision.reason,
                            scope_status=decision.scope_status,
                        )
                    )
                else:
                    asset.in_scope = decision.allowed
                    asset.scope_reason = decision.reason
                    asset.scope_status = decision.scope_status
        return in_scope

    def _store_endpoints(self, program_id: int, items: list[tuple[str, str, object]], rules: list[Rule],
                         asset_ids: dict[str, int] | None = None) -> int:
        count = 0
        with self.database.session() as db:
            existing = {
                e.url: e for e in db.scalars(select(Endpoint).where(Endpoint.program_id == program_id))
            }
            for url, source, record in items:
                url = strip_fragment(url)[:2000]
                parts = urlsplit(url)
                host = (parts.hostname or "").lower()
                if not host:
                    continue
                endpoint = existing.get(url)
                category = getattr(record, "category", None) or categorize_url(url)
                status = getattr(record, "status_code", None)
                ctype = getattr(record, "content_type", None)
                if endpoint is None:
                    decision = evaluate(url, rules)
                    endpoint = Endpoint(
                        program_id=program_id,
                        url=url,
                        host=host,
                        path=(parts.path or "/")[:2000],
                        category=category,
                        source=source[:50],
                        status_code=status,
                        content_type=ctype,
                        in_scope=decision.allowed,
                        scope_reason=decision.reason,
                    )
                    db.add(endpoint)
                    existing[url] = endpoint
                    count += 1
                else:
                    if status is not None:
                        endpoint.status_code = status
                        endpoint.content_type = ctype
                    if category not in ("page", "static", "script"):
                        endpoint.category = category
        return count

    def _store_host_result(self, program_id: int, result: HostResult, rules: list[Rule]) -> None:
        with self.database.session() as db:
            asset = db.scalar(select(Asset).where(Asset.program_id == program_id, Asset.host == result.host))
            if asset is not None:
                changes = {}
                for key, new in (("is_live", result.live), ("url", result.base_url), ("http_status", result.status),
                                 ("title", result.title), ("web_server", result.web_server),
                                 ("technologies", result.technologies)):
                    old = getattr(asset, key)
                    if old != new:
                        changes[key] = [old, new]
                    setattr(asset, key, new)
                asset.verification_status = (AssetVerification.VERIFIED if result.live
                                             else AssetVerification.UNREACHABLE)
                asset.last_checked_at = _now()
                record_changes(asset, changes, "recon")
        self._store_endpoints(program_id, [(e.url, e.source, e) for e in result.endpoints], rules)
        if result.new_hosts:
            self._store_hosts(program_id, {h: {"link"} for h in result.new_hosts}, rules)

    # --------------------------------------------------------------- finish
    def _summary(self, scan_id: int) -> str:
        with self.database.session() as db:
            s = db.get(Scan, scan_id).stats or {}
        return (
            f"Hosts found: {s.get('hosts_found', 0)} "
            f"(in scope {s.get('in_scope_hosts', 0)}, out of scope {s.get('out_of_scope_hosts', 0)}). "
            f"URLs: {s.get('urls_found', 0)}. Probed: {s.get('hosts_probed', 0)}, live: {s.get('live_hosts', 0)}. "
            f"Requests sent to targets: {s.get('requests', 0)}."
        )

    def _finish(self, scan_id: int, status: ScanStatus, summary: str) -> None:
        with self.database.session() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                return
            scan.status = status
            scan.finished_at = _now()
            scan.summary = summary[:5000]
            scan.stats = {**(scan.stats or {}), "stage": "done"}
            audit.record(
                db,
                f"recon.{status}",
                actor="recon",
                program_id=scan.program_id,
                decision=AuditDecision.BLOCKED if status == ScanStatus.STOPPED else AuditDecision.INFO,
                details={"scan_id": scan_id, "summary": summary[:500]},
            )
        logger.info("recon scan %s %s: %s", scan_id, status, summary)


def mark_interrupted_scans(database: Database) -> int:
    """On startup, scans left 'running' by a crash/restart are marked failed."""
    with database.session() as db:
        stuck = list(db.scalars(select(Scan).where(Scan.status.in_([ScanStatus.RUNNING, ScanStatus.PENDING]))))
        for scan in stuck:
            scan.status = ScanStatus.FAILED
            scan.finished_at = _now()
            scan.summary = "Interrupted: the backend restarted while this scan was running."
        return len(stuck)
