"""Asset inventory: import approved host / URL lists, de-duplicate, track changes.

Importing sends NO traffic. Every asset and URL is scope-checked and stored with
its scope status; out-of-scope entries are kept (so you can see them) but are
never used for analysis or testing.

Accepted formats
  text  one host or URL per line ("#" comments allowed)
  csv   header with host/hostname/domain and/or url, plus optional title,
        technologies (separated by ; or |), status/http_status, web_server/server
  json  a list of strings or objects with the same keys, or {"assets": [...]}
"""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.enums import AssetVerification
from database.models import Asset, Endpoint
from evidence_collector.redaction import redact_text, redact_url
from reconnaissance.fingerprint import categorize_url, strip_fragment
from scope_manager.rules import InvalidTarget, Rule, evaluate, normalize_host

MAX_ROWS = 20_000
HISTORY_LIMIT = 50
TRACKED = ("url", "title", "http_status", "web_server", "technologies", "in_scope")


@dataclass
class ImportRow:
    host: str
    url: str | None = None
    title: str | None = None
    technologies: list[str] = field(default_factory=list)
    http_status: int | None = None
    web_server: str | None = None


@dataclass
class ImportResult:
    format: str
    assets_created: int = 0
    assets_updated: int = 0
    assets_unchanged: int = 0
    endpoints_created: int = 0
    in_scope: int = 0
    out_of_scope: int = 0
    errors: list[str] = field(default_factory=list)


def _now() -> datetime:
    return datetime.now(UTC)


def _row_from(value, line: int, errors: list[str]) -> ImportRow | None:
    if isinstance(value, str):
        value = {"url": value} if "://" in value else {"host": value}
    if not isinstance(value, dict):
        errors.append(f"row {line}: unsupported entry {str(value)[:60]!r}")
        return None
    get = lambda *names: next((value[n] for n in names if value.get(n) not in (None, "")), None)  # noqa: E731
    url = get("url", "uri", "link")
    host = get("host", "hostname", "domain", "name")
    if url:
        url = strip_fragment(str(url).strip())
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            errors.append(f"row {line}: invalid URL {str(url)[:100]!r}")
            return None
        host = host or parts.hostname
    if not host:
        errors.append(f"row {line}: no host or URL")
        return None
    try:
        host = normalize_host(str(host).split(":")[0] if str(host).count(":") == 1 else str(host))
    except InvalidTarget as exc:
        errors.append(f"row {line}: {exc}")
        return None
    techs = get("technologies", "tech", "tags") or []
    if isinstance(techs, str):
        techs = [t.strip() for t in techs.replace("|", ";").split(";")]
    status = get("http_status", "status", "status_code")
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    return ImportRow(
        host=host,
        url=url,
        title=redact_text(str(get("title") or ""), 300) or None,
        technologies=[redact_text(str(t), 60) for t in techs if str(t).strip()][:30],
        http_status=status if status and 100 <= status <= 599 else None,
        web_server=redact_text(str(get("web_server", "server", "webserver") or ""), 200) or None,
    )


def parse_assets(content: str, fmt: str = "auto") -> tuple[str, list[ImportRow], list[str]]:
    errors: list[str] = []
    stripped = (content or "").strip().lstrip("﻿")
    if fmt == "auto":
        if stripped[:1] in "[{":
            fmt = "json"
        elif "," in stripped.splitlines()[0] if stripped else False:
            fmt = "csv"
        else:
            fmt = "text"
    rows: list[ImportRow] = []
    if fmt == "json":
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return fmt, [], [f"invalid JSON: {exc}"]
        items = data.get("assets", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            return fmt, [], ["JSON must be a list or {\"assets\": [...]}"]
        for i, item in enumerate(items[:MAX_ROWS], 1):
            row = _row_from(item, i, errors)
            if row:
                rows.append(row)
    elif fmt == "csv":
        reader = csv.DictReader(io.StringIO(stripped))
        names = {(n or "").strip().lower() for n in reader.fieldnames or []}
        if not names & {"host", "hostname", "domain", "url", "uri", "name"}:
            return fmt, [], ["CSV needs a host/hostname/domain or url column"]
        for i, raw in enumerate(reader, 2):
            if i > MAX_ROWS + 1:
                errors.append(f"only the first {MAX_ROWS} rows were read")
                break
            row = _row_from({(k or "").strip().lower(): (v or "").strip() for k, v in raw.items()}, i, errors)
            if row:
                rows.append(row)
    elif fmt == "text":
        for i, line in enumerate(stripped.splitlines()[:MAX_ROWS], 1):
            line = line.split("#", 1)[0].strip()
            if line:
                row = _row_from(line.split()[0], i, errors)
                if row:
                    rows.append(row)
    else:
        return fmt, [], [f"unknown format {fmt!r}"]
    return fmt, rows, errors[:200]


def _base_url(url: str | None) -> str | None:
    if not url:
        return None
    p = urlsplit(url)
    return urlunsplit((p.scheme, p.netloc, "", "", ""))


def record_changes(asset: Asset, changes: dict, source: str) -> None:
    """Append an entry to the asset's change history (newest last, capped)."""
    if not changes:
        return
    entry = {"at": _now().isoformat(), "source": source[:50], "changes": changes}
    asset.history = (list(asset.history or []) + [entry])[-HISTORY_LIMIT:]


def apply_fields(asset: Asset, values: dict, source: str) -> dict:
    """Set fields that changed and record them. Returns the changes."""
    changes = {}
    for key, new in values.items():
        if new is None or (key == "technologies" and not new):
            continue
        old = getattr(asset, key)
        if old != new:
            changes[key] = [old, new]
            setattr(asset, key, new)
    record_changes(asset, changes, source)
    return changes


def import_assets(db: Session, program_id: int, rows: list[ImportRow], rules: list[Rule], label: str,
                  fmt: str) -> ImportResult:
    result = ImportResult(format=fmt)
    source = f"import:{label}"[:50]
    existing = {a.host: a for a in db.scalars(select(Asset).where(Asset.program_id == program_id))}
    endpoints = set(db.scalars(select(Endpoint.url).where(Endpoint.program_id == program_id)))
    seen: set[str] = set()
    for row in rows:
        target = row.url or row.host
        decision = evaluate(target, rules)
        asset = existing.get(row.host)
        values = {"url": _base_url(row.url), "title": row.title, "http_status": row.http_status,
                  "web_server": row.web_server, "technologies": row.technologies or None}
        if asset is None:
            asset = Asset(program_id=program_id, host=row.host, source=source, in_scope=decision.allowed,
                          scope_reason=decision.reason, scope_status=decision.scope_status, verification_status=AssetVerification.UNVERIFIED,
                          asset_type="ip" if row.host.replace(".", "").isdigit() or ":" in row.host else "web",
                          technologies=[], history=[])
            for key, value in values.items():
                if value is not None:
                    setattr(asset, key, value)
            record_changes(asset, {"created": [None, source]}, source)
            db.add(asset)
            existing[row.host] = asset
            result.assets_created += 1
        elif row.host not in seen:
            changes = apply_fields(asset, values, source)
            if source not in (asset.source or "").split(","):
                asset.source = ((asset.source or "") + "," + source).strip(",")[:50]
            if changes:
                result.assets_updated += 1
            else:
                result.assets_unchanged += 1
        seen.add(row.host)
        if decision.allowed:
            result.in_scope += 1
        else:
            result.out_of_scope += 1
        if row.url and row.url not in endpoints:
            ep_decision = evaluate(row.url, rules)
            parts = urlsplit(row.url)
            db.add(Endpoint(program_id=program_id, url=redact_url(row.url)[:2000], host=row.host,
                            path=(parts.path or "/")[:2000], category=categorize_url(row.url), source=source,
                            status_code=row.http_status, in_scope=ep_decision.allowed,
                            scope_reason=ep_decision.reason))
            endpoints.add(row.url)
            result.endpoints_created += 1
    db.flush()
    return result
