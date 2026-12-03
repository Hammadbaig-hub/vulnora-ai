"""Adapter for ProjectDiscovery subfinder (passive subdomain enumeration).

Install on Kali:  sudo apt install -y subfinder
subfinder only queries public data sources; it does not contact the target.
"""

from __future__ import annotations

from integrations.base import ToolAdapter, ToolError
from scope_manager.rules import InvalidTarget, normalize_host


class SubfinderAdapter(ToolAdapter):
    name = "subfinder"
    binary = "subfinder"
    passive = True
    description = "Passive subdomain enumeration from public sources"
    install_hint = "sudo apt install -y subfinder"

    def enumerate(self, domain: str, timeout: int = 300) -> set[str]:
        try:
            domain = normalize_host(domain)
        except InvalidTarget as exc:
            raise ToolError(f"refusing invalid domain: {exc}") from exc
        output = self._run(["-d", domain, "-silent"], timeout=timeout)
        hosts: set[str] = set()
        for line in output.splitlines():
            try:
                host = normalize_host(line.strip())
            except InvalidTarget:
                continue
            if host == domain or host.endswith("." + domain):
                hosts.add(host)
        return hosts
