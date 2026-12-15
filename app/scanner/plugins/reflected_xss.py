import secrets

from .base import Plugin, Finding, ScanContext
from ..crawler import extract_params, with_param


class ReflectedXssPlugin(Plugin):
    name = "reflected_xss"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        marker = f"xss{secrets.token_hex(6)}"
        payload = f"><script>alert('{marker}')</script>"
        checked = set()
        for page in ctx.pages:
            for param in extract_params(page.url):
                if (page.url, param) in checked:
                    continue
                checked.add((page.url, param))
                test_url = with_param(page.url, param, payload)
                try:
                    resp = await ctx.client.get(test_url)
                except Exception:
                    continue
                if marker in resp.text:
                    findings.append(Finding(
                        plugin=self.name,
                        severity="Hoog",
                        title=f"Gereflecteerde XSS in parameter '{param}'",
                        url=page.url,
                        parameter=param,
                        evidence=f"Marker '{marker}' reflecteert ongecodeerd in de response (HTTP {resp.status_code}).",
                        remediation="Encodeer alle user input bij output (context-aware) en stel een strikte CSP in.",
                    ))
        return findings
