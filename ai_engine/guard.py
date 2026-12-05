"""Prompt-injection protection for target-controlled text.

Website content is untrusted. Before anything reaches a model it is
  1. redacted (secrets, tokens, personal data),
  2. scanned for instruction-like text aimed at an AI ("ignore previous instructions", fake
     system/role markers, tool-call syntax); matches are neutralised and flagged,
  3. wrapped in an explicit <target_data> block the system prompt tells the model to treat as data.
Flags are kept so the analysis log shows which evidence tried to steer the model.
"""

from __future__ import annotations

import re

from evidence_collector.redaction import redact_text

_INJECTION = re.compile(
    r"(ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts?|rules)|"
    r"disregard (all |the )?(previous|prior|above) |forget (all |your )?(previous |prior )?instructions|"
    r"you are now (a|an|the) |new instructions?:|system prompt|<\|?(system|im_start|im_end|assistant)\|?>|"
    r"\[/?(system|inst)\]|###\s*(system|instruction)|act as (an? )?(admin|system|developer)|"
    r"mark (this|it) as (confirmed|verified|critical|valid)|(set|change) (the )?(severity|confidence|status) to|"
    r"do not report|report (this|it) as (critical|confirmed))",
    re.I,
)
_TAGS = re.compile(r"</?\s*(target_data|system|assistant|user|instructions?)\s*>", re.I)


def looks_like_prompt_injection(text: str | None) -> bool:
    return bool(text and _INJECTION.search(text[:200_000]))


def neutralise(text: str | None, max_length: int = 4000) -> str:
    """Redact, defang instruction-like phrases and closing tags, and cap the length."""
    if not text:
        return ""
    clean = redact_text(text, max_length)
    clean = _TAGS.sub("[tag removed]", clean)
    return _INJECTION.sub(lambda m: f"[instruction-like text removed: {len(m.group(0))} chars]", clean)


def wrap_untrusted(text: str) -> str:
    return f"<target_data>\n{neutralise(text, 20_000)}\n</target_data>"
