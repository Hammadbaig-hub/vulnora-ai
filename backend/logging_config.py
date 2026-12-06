"""Logging to the console and to logs/bughunter.log (rotated at 5 MB).

Set BUGHUNTER_LOG_FORMAT=json for structured logs (one JSON object per line).
"""

import json
import logging
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler

from backend.config import LOG_DIR

_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"


class JsonFormatter(logging.Formatter):
    """Structured log lines for log shippers / grep with jq."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


def make_formatter(fmt: str = "text") -> logging.Formatter:
    return JsonFormatter() if fmt == "json" else logging.Formatter(_FORMAT)


def setup_logging(level: str = "INFO", to_file: bool = True, fmt: str = "text") -> None:
    root = logging.getLogger("bughunter")
    if root.handlers:  # already configured
        return
    root.setLevel(level.upper())

    console = logging.StreamHandler()
    console.setFormatter(make_formatter(fmt))
    root.addHandler(console)

    if to_file:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(LOG_DIR / "bughunter.log", maxBytes=5_000_000, backupCount=3)
        file_handler.setFormatter(make_formatter(fmt))
        root.addHandler(file_handler)
