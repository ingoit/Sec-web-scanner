import re

from .base import Plugin, Finding, ScanContext

JS_LIBS = [
    (r"jquery[-/]?(\d+\.\d+\.\d+)", "jQuery", {"1.": "Hoog", "2.": "Middel", "3.": "Laag"}),
    (r"angular(?:\.js)?[-/]?(\d+\.\d+)", "AngularJS", {"1.": "Hoog"}),
    (r"react[-/]?(\d+\.\d+\.\d+)", "React", {}),
    (r"bootstrap[-/]?(\d+\.\d+\.\d+)", "Bootstrap", {"3.": "Middel", "4.": "Laag"}),
]


class FingerprintPlugin(Plugin):
    name = "fingerprint"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        try:
            resp = await ctx.client.get(ctx.target_url)
        except Exception:
            return findings
        server = resp.headers.get("server", "")
        powered = resp.headers.get("x-powered-by", "")
        if server:
            findings.append(Finding(
                plugin=self.name, severity="Laag",
                title=f"Server header lekt technologie: {server}",
                url=ctx.target_url, evidence=f"Server: {server}",
                remediation="Verwijder of generaliseer de Server-header (bijv. server_tokens Off in nginx).",
            ))
        if powered:
            findings.append(Finding(
                plugin=self.name, severity="Laag",
                title=f"X-Powered-By lekt technologie: {powered}",
                url=ctx.target_url, evidence=f"X-Powered-By: {powered}",
                remediation="Schakel X-Powered-By uit (expose_php=Off, of verwijder de header).",
            ))
        html = resp.text if "text/html" in resp.headers.get("content-type", "") else ""
        for pattern, lib, sev_map in JS_LIBS:
            m = re.search(pattern, html, re.IGNORECASE)
            if m:
                major = m.group(1).split(".")[0] + "."
                sev = sev_map.get(major, "Info")
                findings.append(Finding(
                    plugin=self.name, severity=sev,
                    title=f"Verouderde JS-library gedetecteerd: {lib} {m.group(1)}",
                    url=ctx.target_url, evidence=m.group(0)[:200],
                    remediation=f"Update {lib} naar de nieuwste stabiele versie.",
                ))
        return findings
