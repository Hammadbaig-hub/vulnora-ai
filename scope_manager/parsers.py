"""Turn program scope (HackerOne, Bugcrowd, plain text) into validated rules.

Supported formats
-----------------
text            One entry per line. Optional section headers "In scope:" / "Out of scope:".
                Prefix a line with "!" to mark it out of scope. "#" starts a comment.
                Text after the first whitespace is kept as a note.
hackerone_csv   The CSV from a HackerOne program's scope page ("Download CSV").
hackerone_json  HackerOne API structured_scopes ({"data": [{"attributes": {...}}]}).
json            {"in_scope": [...], "out_of_scope": [...]} with strings or
                {"target": "...", "type": "..."} objects (use this for Bugcrowd).
auto            Detects one of the above.

Anything that cannot be parsed is reported as a warning and NOT added; since
the engine is default-deny, an unparsed entry can never widen the scope.
"""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field

from database.enums import RuleType, TargetType
from scope_manager.rules import InvalidRule, Rule, classify, make_rule

FORMATS = ("auto", "text", "hackerone_csv", "hackerone_json", "json")

# HackerOne asset types that describe web targets we can enforce.
_H1_WEB_TYPES = {"URL", "WILDCARD", "CIDR", "IP_ADDRESS", "DOMAIN", "API"}

_IN_HEADER = re.compile(r"^(in[\s_-]*scope|targets?|in-scope targets?)\s*:?\s*$", re.I)
_OUT_HEADER = re.compile(r"^(out[\s_-]*of[\s_-]*scope|out-of-scope targets?|exclusions?)\s*:?\s*$", re.I)
_BULLET = re.compile(r"^(?:[-*•]\s+|\d+[.)]\s+)")


@dataclass
class ParsedRule:
    rule: Rule
    notes: str | None = None


@dataclass
class ParseResult:
    format: str
    rules: list[ParsedRule] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def add(self, rule_type: RuleType, entry: str, notes: str | None = None, target_type: str | None = None) -> None:
        try:
            if target_type:
                ttype, value = TargetType(target_type), entry
            else:
                ttype, value = classify(entry)
            rule = make_rule(rule_type, ttype, value)
        except (InvalidRule, ValueError) as exc:
            self.warnings.append(f"skipped '{entry}': {exc}")
            return
        if any(p.rule.label() == rule.label() for p in self.rules):
            return  # duplicate inside the same import
        self.rules.append(ParsedRule(rule, notes))

    def finish(self) -> ParseResult:
        ins = {p.rule.value for p in self.rules if p.rule.rule_type == RuleType.IN_SCOPE}
        outs = {p.rule.value for p in self.rules if p.rule.rule_type == RuleType.OUT_OF_SCOPE}
        for value in sorted(ins & outs):
            self.warnings.append(f"'{value}' is listed both in and out of scope; out-of-scope wins")
        if not ins:
            self.warnings.append("no in-scope entries found; every target will be blocked")
        return self


# --------------------------------------------------------------------------- #
def parse_text(content: str) -> ParseResult:
    result = ParseResult("text")
    mode = RuleType.IN_SCOPE
    for line_no, raw_line in enumerate(content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip() if not raw_line.strip().startswith("#") else ""
        if not line:
            continue
        if _OUT_HEADER.match(line):
            mode = RuleType.OUT_OF_SCOPE
            continue
        if _IN_HEADER.match(line):
            mode = RuleType.IN_SCOPE
            continue
        rule_type = mode
        if line.startswith("!"):
            rule_type, line = RuleType.OUT_OF_SCOPE, line[1:].strip()
        elif line.startswith("+"):
            rule_type, line = RuleType.IN_SCOPE, line[1:].strip()
        line = _BULLET.sub("", line)
        entry, _, notes = line.partition(" ")
        entry = entry.strip().rstrip(",")
        if not entry:
            continue
        before = len(result.warnings)
        result.add(rule_type, entry, notes.strip() or None)
        if len(result.warnings) > before:
            result.warnings[-1] = f"line {line_no}: {result.warnings[-1]}"
    return result.finish()


def _truthy(value) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def _add_h1_asset(result: ParseResult, identifier: str, asset_type: str, eligible, instruction: str | None) -> None:
    asset_type = (asset_type or "").strip().upper()
    if asset_type not in _H1_WEB_TYPES:
        result.warnings.append(f"skipped '{identifier}': asset type {asset_type or '?'} is not a web target")
        return
    rule_type = RuleType.IN_SCOPE if _truthy(eligible) else RuleType.OUT_OF_SCOPE
    notes = (instruction or "").strip()[:2000] or None
    for part in str(identifier).split(","):
        if part.strip():
            result.add(rule_type, part.strip(), notes)


def parse_hackerone_csv(content: str) -> ParseResult:
    result = ParseResult("hackerone_csv")
    reader = csv.DictReader(io.StringIO(content.lstrip("﻿")))
    if not reader.fieldnames or "identifier" not in reader.fieldnames:
        result.warnings.append("CSV has no 'identifier' column; is this a HackerOne scope export?")
        return result.finish()
    for row in reader:
        _add_h1_asset(
            result,
            row.get("identifier") or "",
            row.get("asset_type") or "",
            row.get("eligible_for_submission", "true"),
            row.get("instruction"),
        )
    return result.finish()


def parse_hackerone_json(data) -> ParseResult:
    result = ParseResult("hackerone_json")
    items = data.get("data", []) if isinstance(data, dict) else data
    for item in items or []:
        attrs = item.get("attributes", item) if isinstance(item, dict) else {}
        _add_h1_asset(
            result,
            attrs.get("asset_identifier") or attrs.get("identifier") or "",
            attrs.get("asset_type") or "",
            attrs.get("eligible_for_submission", True),
            attrs.get("instruction"),
        )
    return result.finish()


def parse_generic_json(data) -> ParseResult:
    result = ParseResult("json")
    for key, rule_type in (("in_scope", RuleType.IN_SCOPE), ("out_of_scope", RuleType.OUT_OF_SCOPE)):
        for item in data.get(key, []) or []:
            if isinstance(item, str):
                result.add(rule_type, item)
            elif isinstance(item, dict):
                entry = item.get("target") or item.get("uri") or item.get("name") or ""
                ttype = item.get("type") if item.get("type") in {t.value for t in TargetType} else None
                result.add(rule_type, entry, item.get("notes") or item.get("description"), ttype)
            else:
                result.warnings.append(f"skipped unsupported entry in {key}: {item!r}")
    return result.finish()


def parse_scope(content: str, fmt: str = "auto") -> ParseResult:
    """Parse `content` in format `fmt` (see module docstring)."""
    if fmt not in FORMATS:
        raise ValueError(f"unknown format '{fmt}', expected one of {FORMATS}")
    content = content or ""
    stripped = content.strip()

    if fmt in ("auto", "hackerone_json", "json") and stripped[:1] in "[{" and stripped:
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            if fmt != "auto":
                result = ParseResult(fmt)
                result.warnings.append(f"invalid JSON: {exc}")
                return result.finish()
        else:
            if fmt == "json" or (fmt == "auto" and isinstance(data, dict) and ("in_scope" in data or "out_of_scope" in data)):
                return parse_generic_json(data if isinstance(data, dict) else {})
            return parse_hackerone_json(data)

    first_line = stripped.splitlines()[0].lower() if stripped else ""
    if fmt == "hackerone_csv" or (fmt == "auto" and "identifier" in first_line and "asset_type" in first_line):
        return parse_hackerone_csv(content)
    return parse_text(content)
