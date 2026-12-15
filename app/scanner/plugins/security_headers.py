from .base import Plugin, Finding, ScanContext

REQUIRED = {
    "content-security-policy": ("Middel", "Stel een Content-Security-Policy header in om XSS en data-injectie te beperken."),
    "strict-transport-security": ("Hoog", "Voeg 'Strict-Transport-Security: max-age=31536000; includeSubDomains' toe (alleen via HTTPS)."),
    "x-frame-options": ("Middel", "Stel 'X-Frame-Options: DENY' of 'SAMEORIGIN' in om clickjacking te voorkomen."),
    "x-content-type-options": ("Laag", "Stel 'X-Content-Type-Options: nosniff' in."),
    "referrer-policy": ("Laag", "Stel een 'Referrer-Policy' header in (bijv. 'strict-origin-when-cross-origin')."),
}


class SecurityHeadersPlugin(Plugin):
    name = "security_headers"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        try:
            resp = await ctx.client.get(ctx.target_url)
        except Exception:
            return findings
        for header, (severity, remediation) in REQUIRED.items():
            if header not in {k.lower() for k in resp.headers.keys()}:
                findings.append(Finding(
                    plugin=self.name,
                    severity=severity,
                    title=f"Ontbrekende security header: {header}",
                    url=ctx.target_url,
                    evidence=f"Header '{header}' niet aanwezig in response.",
                    remediation=remediation,
                ))
        return findings
