from .base import Plugin, Finding, ScanContext


class ClickjackingPlugin(Plugin):
    name = "clickjacking"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        for page in ctx.pages[:20]:
            try:
                resp = await ctx.client.get(page.url)
            except Exception:
                continue
            xfo = resp.headers.get("x-frame-options", "").upper()
            csp = resp.headers.get("content-security-policy", "")
            framed_ok = xfo in ("DENY", "SAMEORIGIN") or "frame-ancestors" in csp.lower()
            if not framed_ok:
                findings.append(Finding(
                    plugin=self.name,
                    severity="Middel",
                    title="Pagina kan worden inge frame (clickjacking-risico)",
                    url=page.url,
                    evidence="Geen X-Frame-Options en geen CSP frame-ancestors aanwezig.",
                    remediation="Stel 'X-Frame-Options: DENY/SAMEORIGIN' en/of 'Content-Security-Policy: frame-ancestors ...' in.",
                ))
                if len(findings) >= 5:
                    break
        return findings
