"""Logging to the console and to logs/bughunter.log (rotated at 5 MB)."""

import logging
from logging.handlers import RotatingFileHandler

from backend.config import LOG_DIR

_FORMAT = "%(asctime)s %(levelname)-7s %(name)s: %(message)s"


def setup_logging(level: str = "INFO", to_file: bool = True) -> None:
    root = logging.getLogger("bughunter")
    if root.handlers:  # already configured
        return
    root.setLevel(level.upper())

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter(_FORMAT))
    root.addHandler(console)

    if to_file:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        file_handler = RotatingFileHandler(LOG_DIR / "bughunter.log", maxBytes=5_000_000, backupCount=3)
        file_handler.setFormatter(logging.Formatter(_FORMAT))
        root.addHandler(file_handler)
