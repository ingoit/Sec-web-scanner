import asyncio
import datetime
import ssl
import socket

from .base import Plugin, Finding, ScanContext

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


class TlsCheckPlugin(Plugin):
    name = "tls_check"

    async def run(self, ctx: ScanContext) -> list:
        from urllib.parse import urlsplit
        findings = []
        host = urlsplit(ctx.target_url).hostname
        port = 443
        loop = asyncio.get_running_loop()

        def probe():
            results = {}
            try:
                ctx_raw = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=10) as sock:
                    with ctx_raw.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        results["verified"] = True
                        results["protocol"] = ssock.version()
                        results["cert"] = cert
            except ssl.SSLCertVerificationError as exc:
                results["verified"] = False
                results["verify_error"] = str(exc)
                try:
                    ctx_unv = ssl._create_unverified_context()
                    with socket.create_connection((host, port), timeout=10) as sock:
                        with ctx_unv.wrap_socket(sock, server_hostname=host) as ssock:
                            results["protocol"] = ssock.version()
                            results["cert"] = ssock.getpeercert(binary_form=False)
                except Exception:
                    pass
            except Exception as exc:
                results["error"] = str(exc)
            return results

        try:
            r = await loop.run_in_executor(None, probe)
        except Exception as exc:
            return [Finding(
                plugin=self.name, severity="Info",
                title="TLS-verbinding niet mogelijk", url=ctx.target_url,
                evidence=str(exc),
                remediation="Controleer of poort 443 bereikbaar is en een geldig certificaat serveert.",
            )]

        if r.get("error"):
            findings.append(Finding(
                plugin=self.name, severity="Info", title="TLS-check niet uitvoerbaar",
                url=ctx.target_url, evidence=r["error"],
                remediation="Controleer handmatig de TLS-configuratie van het doel.",
            ))
            return findings

        if not r.get("verified"):
            findings.append(Finding(
                plugin=self.name, severity="Kritiek",
                title="Certificaat niet valide (self-signed of ongeldige keten)",
                url=f"https://{host}:{port}", evidence=r.get("verify_error", ""),
                remediation="Installeer een geldig, door een vertrouwde CA ondertekend certificaat.",
            ))
        proto = r.get("protocol", "")
        if proto in WEAK_PROTOCOLS:
            findings.append(Finding(
                plugin=self.name, severity="Hoog",
                title=f"Zwak TLS-protocol toegestaan: {proto}",
                url=f"https://{host}:{port}", evidence=f"Negotiated protocol: {proto}",
                remediation="Schakel protocollen ouder dan TLS 1.2 uit.",
            ))
        cert = r.get("cert") or {}
        if cert.get("notAfter"):
            try:
                exp = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                if exp < datetime.datetime.utcnow():
                    findings.append(Finding(
                        plugin=self.name, severity="Kritiek",
                        title="Certificaat verlopen",
                        url=f"https://{host}:{port}", evidence=f"notAfter: {cert['notAfter']}",
                        remediation="Vernieuw het certificaat direct.",
                    ))
            except ValueError:
                pass
        return findings
