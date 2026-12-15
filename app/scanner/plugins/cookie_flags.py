from .base import Plugin, Finding, ScanContext


class CookieFlagsPlugin(Plugin):
    name = "cookie_flags"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        seen = set()
        urls = [ctx.target_url] + [p.url for p in ctx.pages[:10]]
        for url in urls:
            try:
                resp = await ctx.client.get(url)
            except Exception:
                continue
            for raw in resp.headers.get_list("set-cookie"):
                if raw in seen:
                    continue
                seen.add(raw)
                name = raw.split("=", 1)[0].strip()
                lower = raw.lower()
                missing = []
                if "secure" not in lower:
                    missing.append("Secure")
                if "httponly" not in lower:
                    missing.append("HttpOnly")
                if "samesite" not in lower:
                    missing.append("SameSite")
                if missing:
                    sev = "Hoog" if "Secure" in missing else "Middel"
                    findings.append(Finding(
                        plugin=self.name,
                        severity=sev,
                        title=f"Cookie '{name}' mist flags: {', '.join(missing)}",
                        url=url,
                        evidence=raw[:300],
                        remediation="Zet Secure, HttpOnly en SameSite (Lax of Strict) op alle cookies.",
                    ))
        return findings
