"""Import the scope the researcher supplies for "Start analysis".

Input: two plain lists (in scope / out of scope), one entry per line, exactly as a program
publishes them (hosts, *.wildcards, URLs, IPs, CIDRs; paths in the out-of-scope list).
Each line is validated and normalised; invalid or ambiguous lines are rejected with a reason,
never guessed. Wildcards are stored as rules but never enumerated (no silent scope expansion).
Concrete in-scope entries (hosts, URLs, IPs) become assets for the Scope Registry.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from database import audit
from database.enums import RuleType, TargetType
from database.models import Program, ScopeImport, ScopeRule
from reconnaissance.inventory import ImportRow, import_assets
from scope_manager.enforcer import load_rules
from scope_manager.rules import InvalidRule, InvalidTarget, classify, make_rule, parse_target

MAX_LINES = 2000


@dataclass
class ScopeEntry:
    line: int
    list: str                  # "in_scope" | "out_of_scope"
    raw: str
    status: str                # "valid" | "invalid" | "duplicate" | "exists"
    target_type: str | None = None
    value: str | None = None
    reason: str = ""

    def as_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class ScopeImportSummary:
    entries: list[ScopeEntry] = field(default_factory=list)
    added: int = 0
    existing: int = 0
    rejected: int = 0
    assets_created: int = 0
    endpoints_created: int = 0
    import_id: int | None = None

    def as_dict(self) -> dict:
        return {"entries": [e.as_dict() for e in self.entries], "added": self.added, "existing": self.existing,
                "rejected": self.rejected, "assets_created": self.assets_created,
                "endpoints_created": self.endpoints_created, "import_id": self.import_id}


def _lines(text: str) -> list[tuple[int, str]]:
    out = []
    for number, raw in enumerate((text or "").splitlines()[:MAX_LINES], 1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        # Programs often write "app.example.com - main application": keep the first token only.
        out.append((number, value.split()[0].lstrip("!").strip(",;")))
    return out


def parse_lists(in_scope: str, out_of_scope: str) -> list[ScopeEntry]:
    entries: list[ScopeEntry] = []
    seen: set[tuple[str, str, str]] = set()
    for list_name, text, rule_type in (("in_scope", in_scope, RuleType.IN_SCOPE),
                                       ("out_of_scope", out_of_scope, RuleType.OUT_OF_SCOPE)):
        for number, value in _lines(text):
            try:
                target_type, cleaned = classify(value)
                rule = make_rule(rule_type, target_type, cleaned)
                if rule.target_type == TargetType.DOMAIN and "." not in rule.value and rule.value != "localhost":
                    raise InvalidRule("single-label host name is ambiguous; write the full domain")
            except (InvalidRule, InvalidTarget, ValueError) as exc:
                entries.append(ScopeEntry(number, list_name, value, "invalid", reason=str(exc)[:300]))
                continue
            key = (str(rule.rule_type), str(rule.target_type), rule.value)
            if key in seen:
                entries.append(ScopeEntry(number, list_name, value, "duplicate", str(rule.target_type), rule.value,
                                          "listed twice"))
                continue
            seen.add(key)
            entries.append(ScopeEntry(number, list_name, value, "valid", str(rule.target_type), rule.value))
    return entries


def apply(db: Session, program: Program, in_scope: str, out_of_scope: str, *, replace: bool = False,
          actor: str = "user") -> ScopeImportSummary:
    summary = ScopeImportSummary(entries=parse_lists(in_scope, out_of_scope))
    summary.rejected = sum(1 for e in summary.entries if e.status == "invalid")
    if replace:
        db.execute(delete(ScopeRule).where(ScopeRule.program_id == program.id))
        db.flush()
    existing = {(r.rule_type, r.target_type, r.value)
                for r in db.scalars(select(ScopeRule).where(ScopeRule.program_id == program.id))}
    for entry in summary.entries:
        if entry.status != "valid":
            continue
        rule_type = RuleType.IN_SCOPE if entry.list == "in_scope" else RuleType.OUT_OF_SCOPE
        key = (str(rule_type), entry.target_type, entry.value)
        if key in existing:
            entry.status = "exists"
            summary.existing += 1
            continue
        db.add(ScopeRule(program_id=program.id, rule_type=rule_type, target_type=entry.target_type,
                         value=entry.value, notes="Start analysis import"))
        existing.add(key)
        summary.added += 1
    db.flush()

    raw = f"# In scope\n{in_scope or ''}\n\n# Out of scope\n{out_of_scope or ''}"
    record = ScopeImport(program_id=program.id, format="analysis_lists", source_name="Start analysis",
                         raw_content=raw[:1_000_000], added=summary.added, skipped=summary.existing,
                         warnings=[f"line {e.line} ({e.list}): {e.raw}: {e.reason}" for e in summary.entries
                                   if e.status == "invalid"][:200], replaced=replace)
    db.add(record)
    db.flush()
    summary.import_id = record.id

    # Concrete in-scope entries become assets (wildcards and CIDRs are never enumerated).
    rows: list[ImportRow] = []
    for entry in summary.entries:
        if entry.list != "in_scope" or entry.status not in ("valid", "exists"):
            continue
        if entry.target_type not in (TargetType.DOMAIN, TargetType.URL, TargetType.IP):
            continue
        target = parse_target(entry.value)
        # The rule is normalised (no query); the endpoint keeps the full URL so parameters can be analysed.
        url = entry.raw if "://" in entry.raw else (entry.value if "://" in entry.value else None)
        rows.append(ImportRow(host=target.host, url=url))
    if rows:
        result = import_assets(db, program.id, rows, load_rules(db, program.id), "scope", "analysis")
        summary.assets_created = result.assets_created
        summary.endpoints_created = result.endpoints_created
    audit.record(db, "scope.imported", actor=actor, target="Start analysis", program_id=program.id,
                 details={"import_id": record.id, "format": "analysis_lists", "added": summary.added,
                          "existing": summary.existing, "rejected": summary.rejected, "replace": replace,
                          "assets_created": summary.assets_created})
    return summary
