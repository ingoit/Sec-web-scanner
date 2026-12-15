import secrets
from urllib.parse import urlsplit

from .base import Plugin, Finding, ScanContext
from ..crawler import extract_params, with_param

REDIRECT_PARAMS = ("url", "redirect", "redirect_uri", "return", "returnto", "next", "redir", "target", "link", "dest", "out")


class OpenRedirectPlugin(Plugin):
    name = "open_redirect"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        marker = f"https://example.com/{secrets.token_hex(8)}"
        checked = set()
        for page in ctx.pages:
            for param in extract_params(page.url):
                if param.lower() not in REDIRECT_PARAMS or (page.url, param) in checked:
                    continue
                checked.add((page.url, param))
                test_url = with_param(page.url, param, marker)
                try:
                    resp = await ctx.client.get(test_url)
                except Exception:
                    continue
                location = resp.headers.get("location", "")
                if resp.is_redirect and marker in location:
                    findings.append(Finding(
                        plugin=self.name,
                        severity="Middel",
                        title=f"Open redirect in parameter '{param}'",
                        url=page.url,
                        parameter=param,
                        evidence=f"HTTP {resp.status_code} -> Location: {location}",
                        remediation="Valideer redirect-doelen tegen een allowlist van interne paden; gebruik relatieve paden.",
                    ))
        return findings
