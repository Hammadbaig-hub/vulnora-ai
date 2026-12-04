"""Evidence storage.

Security rules:
  * Text is ALWAYS redacted before it is stored (tokens, cookies, keys, emails, card numbers).
  * Every evidence item gets a SHA-256 over what was stored, so later tampering is detectable.
  * Attachments: allow-listed types only (no HTML/SVG/scripts), size-limited, stored under the
    evidence folder with a name derived from their hash: user-supplied names never touch the
    file system. Text attachments are redacted; images cannot be, so they are flagged.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from database.enums import EvidenceKind
from database.models import Evidence
from evidence_collector.redaction import redact_headers, redact_text, redact_url

MAX_TEXT = 20_000

# content type -> (file extension, is text)
ALLOWED_TYPES: dict[str, tuple[str, bool]] = {
    "image/png": (".png", False),
    "image/jpeg": (".jpg", False),
    "image/gif": (".gif", False),
    "image/webp": (".webp", False),
    "text/plain": (".txt", True),
    "application/json": (".json", True),
    "application/pdf": (".pdf", False),
    "video/mp4": (".mp4", False),
}

# Magic numbers, so a file cannot claim to be a PNG while being something else.
_MAGIC = {
    "image/png": (b"\x89PNG\r\n\x1a\n",),
    "image/jpeg": (b"\xff\xd8\xff",),
    "image/gif": (b"GIF87a", b"GIF89a"),
    "application/pdf": (b"%PDF-",),
}


class EvidenceError(ValueError):
    pass


def sha256_text(*parts: str | None) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update((p or "").encode("utf-8", "replace"))
        h.update(b"\x00")
    return h.hexdigest()


def from_exchange(exchange, summary: str = "", steps: str | None = None) -> Evidence:
    """Build (unsaved) redacted HTTP evidence from a vulnerability_analyzer Exchange."""
    request_text = redact_text(_redact_header_block(exchange.request_text()), MAX_TEXT)
    response_text = redact_text(_redact_header_block(exchange.response_text()), MAX_TEXT)
    headers = redact_headers(list(exchange.headers.multi_items())) if exchange.status is not None else {}
    curl = redact_text(_redact_curl(exchange.curl()))
    return Evidence(
        kind=EvidenceKind.HTTP,
        url=redact_url(exchange.url)[:2000],
        method=exchange.method,
        request_text=request_text,
        response_text=response_text,
        status_code=exchange.status,
        response_headers=headers,
        summary=redact_text(summary, 2000),
        reproduction_steps=redact_text(steps or curl, 5000),
        scope_check=exchange.scope_check[:1000],
        sha256=sha256_text(request_text, response_text),
        redacted=True,
    )


def _redact_header_block(text: str) -> str:
    """Mask values of sensitive header lines inside a raw request/response block."""
    out = []
    in_headers = True
    for line in text.split("\n"):
        if not line.strip():
            in_headers = False      # the body starts after the first blank line
        name, sep, value = line.partition(":")
        if in_headers and sep and " " not in name and name:
            masked = redact_headers({name: value.strip()})
            out.append(f"{name}: {masked[name]}")
        else:
            out.append(line)
    return "\n".join(out)


def _redact_curl(cmd: str) -> str:
    return re.sub(r"-H '(Cookie|Authorization|X-Api-Key|X-Auth-Token)\s*:[^']*'", r"-H '\1: [REDACTED]'", cmd, flags=re.I)


def manual_http(*, url: str, method: str, request_text: str | None, response_text: str | None,
                status_code: int | None, summary: str | None, reproduction_steps: str | None) -> Evidence:
    req = redact_text(_redact_header_block(request_text or ""), MAX_TEXT)
    res = redact_text(_redact_header_block(response_text or ""), MAX_TEXT)
    return Evidence(
        kind=EvidenceKind.HTTP, url=redact_url(url)[:2000], method=method.upper()[:10],
        request_text=req, response_text=res, status_code=status_code, response_headers={},
        summary=redact_text(summary, 2000), reproduction_steps=redact_text(reproduction_steps, 5000),
        scope_check=None, sha256=sha256_text(req, res), redacted=True,
    )


def note(*, summary: str, text: str | None) -> Evidence:
    body = redact_text(text or "", MAX_TEXT)
    return Evidence(kind=EvidenceKind.NOTE, url="", method="", summary=redact_text(summary, 2000),
                    response_text=body, response_headers={}, sha256=sha256_text(summary, body), redacted=True)


def store_file(evidence_dir: Path, *, file_name: str, content_type: str, content_base64: str,
               max_bytes: int, summary: str | None) -> Evidence:
    content_type = content_type.split(";")[0].strip().lower()
    if content_type not in ALLOWED_TYPES:
        raise EvidenceError(f"file type {content_type!r} is not allowed (allowed: {', '.join(ALLOWED_TYPES)})")
    if len(content_base64) > (max_bytes * 4) // 3 + 8:
        raise EvidenceError(f"file is larger than {max_bytes // (1024 * 1024)} MB")
    try:
        data = base64.b64decode(content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EvidenceError("file content is not valid base64") from exc
    if not data:
        raise EvidenceError("file is empty")
    if len(data) > max_bytes:
        raise EvidenceError(f"file is larger than {max_bytes // (1024 * 1024)} MB")
    ext, is_text = ALLOWED_TYPES[content_type]
    magic = _MAGIC.get(content_type)
    if magic and not data.startswith(magic):
        raise EvidenceError(f"file content does not match type {content_type}")
    if content_type == "image/webp" and not (data[:4] == b"RIFF" and data[8:12] == b"WEBP"):
        raise EvidenceError("file content does not match type image/webp")
    if is_text:
        try:
            decoded = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise EvidenceError("text file must be UTF-8") from exc
        if content_type == "application/json":
            try:
                json.loads(decoded)
            except ValueError as exc:
                raise EvidenceError("JSON file is not valid JSON") from exc
        data = redact_text(decoded).encode("utf-8")

    digest = hashlib.sha256(data).hexdigest()
    relative = f"{digest[:2]}/{digest}{ext}"
    path = (evidence_dir / relative).resolve()
    if evidence_dir.resolve() not in path.parents:  # defence in depth; the name is a hash
        raise EvidenceError("invalid storage path")
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o600)
        tmp.replace(path)
    safe_name = re.sub(r"[^A-Za-z0-9._ -]", "_", Path(file_name).name)[:200] or f"evidence{ext}"
    return Evidence(
        kind=EvidenceKind.FILE, url="", method="", summary=redact_text(summary, 2000), response_headers={},
        sha256=digest, file_name=safe_name, content_type=content_type, file_size=len(data),
        storage_path=relative, redacted=is_text,
    )


def file_path(evidence_dir: Path, evidence: Evidence) -> Path | None:
    if not evidence.storage_path:
        return None
    path = (evidence_dir / evidence.storage_path).resolve()
    if evidence_dir.resolve() not in path.parents or not path.is_file():
        return None
    return path


def verify(evidence_dir: Path, evidence: Evidence) -> bool:
    """True when the stored content still matches its SHA-256."""
    if evidence.kind == EvidenceKind.FILE:
        path = file_path(evidence_dir, evidence)
        return bool(path) and hashlib.sha256(path.read_bytes()).hexdigest() == evidence.sha256
    if evidence.kind == EvidenceKind.NOTE:
        return sha256_text(evidence.summary, evidence.response_text) == evidence.sha256
    return sha256_text(evidence.request_text, evidence.response_text) == evidence.sha256


def delete_unused_files(db: Session, evidence_dir: Path, storage_paths: set[str]) -> int:
    """Remove stored files no remaining evidence row points to (files are shared by hash)."""
    removed = 0
    for relative in storage_paths:
        if not relative:
            continue
        still_used = db.scalar(select(func.count()).select_from(Evidence).where(Evidence.storage_path == relative))
        if still_used:
            continue
        path = (evidence_dir / relative).resolve()
        if evidence_dir.resolve() in path.parents and path.is_file():
            path.unlink()
            removed += 1
    return removed
