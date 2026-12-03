"""Controlled adapters for open-source security tools.

Each adapter validates its inputs; callers scope-check every input and result.
"""

from integrations.base import ToolAdapter, ToolError, ToolInfo
from integrations.subfinder import SubfinderAdapter

ADAPTERS: dict[str, ToolAdapter] = {
    "subfinder": SubfinderAdapter(),
}

__all__ = ["ADAPTERS", "SubfinderAdapter", "ToolAdapter", "ToolError", "ToolInfo"]
