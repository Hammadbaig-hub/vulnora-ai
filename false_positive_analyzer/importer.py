"""Parse imported findings (JSON list or CSV) into plain rows for validation."""

from __future__ import annotations

import csv
import io
import json

MAX_ROWS = 2000
FIELDS = ("title", "category", "severity", "affected_url", "description", "impact", "steps_to_reproduce",
          "remediation", "references", "confidence")
ALIASES = {"url": "affected_url", "asset": "affected_url", "steps": "steps_to_reproduce", "summary": "description",
           "fix": "remediation", "vulnerability": "category", "type": "category"}


def _clean(row: dict) -> dict:
    out: dict = {}
    for key, value in row.items():
        key = ALIASES.get(str(key).strip().lower(), str(key).strip().lower())
        if key in FIELDS and value not in (None, ""):
            out[key] = value.strip() if isinstance(value, str) else value
    if isinstance(out.get("category"), str):
        out["category"] = out["category"].lower().replace(" ", "_").replace("-", "_")
    if isinstance(out.get("severity"), str):
        out["severity"] = out["severity"].lower()
    return out


def parse_finding_rows(content: str, fmt: str) -> tuple[list[tuple[int, dict]], list[str]]:
    errors: list[str] = []
    rows: list[tuple[int, dict]] = []
    content = (content or "").lstrip("﻿")
    if fmt == "json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            return [], [f"invalid JSON: {exc}"]
        items = data.get("findings", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            return [], ['JSON must be a list or {"findings": [...]}']
        for i, item in enumerate(items[:MAX_ROWS], 1):
            if isinstance(item, dict):
                rows.append((i, _clean(item)))
            else:
                errors.append(f"row {i}: not an object")
    else:
        reader = csv.DictReader(io.StringIO(content))
        for i, item in enumerate(reader, 2):
            if i > MAX_ROWS + 1:
                errors.append(f"only the first {MAX_ROWS} rows were read")
                break
            rows.append((i, _clean(item)))
    return rows, errors
