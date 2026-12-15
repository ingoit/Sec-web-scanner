"""Plugin contract. Every check is a standalone module in this package:
add a new file here and it is picked up automatically, no core changes needed."""
from dataclasses import dataclass, field


@dataclass
class Finding:
    plugin: str
    severity: str  # critical | high | medium | low | info
    title: str
    url: str
    parameter: str = ""
    evidence: str = ""
    remediation: str = ""


@dataclass
class ScanContext:
    client: object          # ScopedClient (scope + rate limit enforced)
    scope: object           # Scope
    target_url: str
    pages: list = field(default_factory=list)
    options: dict = field(default_factory=dict)


class Plugin:
    name = "base"

    async def run(self, ctx: ScanContext) -> list:
        raise NotImplementedError
