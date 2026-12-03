"""Base class for controlled adapters around external open-source tools.

Rules every adapter follows:
  * The binary is called directly (no shell), so input can never inject commands.
  * Every argument that names a target is validated before the call.
  * A hard timeout and an output size cap apply.
  * Adapters never decide scope: callers pass only scope-approved inputs and
    must scope-check every result.
"""

from __future__ import annotations

import logging
import shutil
import subprocess
from dataclasses import dataclass

logger = logging.getLogger("bughunter.integrations")

MAX_OUTPUT_BYTES = 20_000_000


class ToolError(RuntimeError):
    pass


@dataclass
class ToolInfo:
    name: str
    available: bool
    path: str | None
    passive: bool
    description: str
    install_hint: str


class ToolAdapter:
    name = "tool"
    binary = "tool"
    passive = True
    description = ""
    install_hint = ""

    def path(self) -> str | None:
        return shutil.which(self.binary)

    def available(self) -> bool:
        return self.path() is not None

    def info(self) -> ToolInfo:
        path = self.path()
        return ToolInfo(self.name, path is not None, path, self.passive, self.description, self.install_hint)

    def _run(self, args: list[str], timeout: int) -> str:
        path = self.path()
        if path is None:
            raise ToolError(f"{self.binary} is not installed ({self.install_hint})")
        logger.info("running %s %s", self.binary, " ".join(args))
        try:
            proc = subprocess.run(  # noqa: S603 - fixed binary, list args, no shell
                [path, *args],
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ToolError(f"{self.binary} timed out after {timeout}s") from exc
        if proc.returncode != 0:
            raise ToolError(f"{self.binary} exited with {proc.returncode}: {proc.stderr[-500:].decode(errors='replace')}")
        return proc.stdout[:MAX_OUTPUT_BYTES].decode(errors="replace")
