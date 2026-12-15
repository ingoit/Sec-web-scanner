from .base import Plugin, Finding, ScanContext

PATHS = [
    ("/.git/HEAD", "Git-repository bloodgesteld", "Verwijder de .git-map uit de webroot of blokkeer toegang via de webserver."),
    ("/.env", "Omgevingsvariabelen-bestand bloodgesteld", "Verplaats .env buiten de webroot en blokkeer het pad; draai gelekte secrets onmiddellijk opnieuw."),
    ("/robots.txt", "robots.txt aanwezig", "Controleer of robots.txt geen gevoelige paden lekt; dit is informatief, geen zwakte op zich."),
    ("/backup.zip", "Backup-bestand bloodgesteld", "Verwijder backupbestanden uit de webroot."),
    ("/backup.sql", "SQL-backup bloodgesteld", "Verwijder database-backups uit de webroot."),
    ("/test.php", "Testpagina bloodgesteld", "Verwijder testpagina's uit productie."),
    ("/phpinfo.php", "phpinfo-pagina bloodgesteld", "Verwijder phpinfo.php; het lekt serverconfiguratie."),
    ("/.DS_Store", "macOS metadata-bestand bloodgesteld", "Voeg .DS_Store toe aan .gitignore en blokkeer het pad."),
    ("/server-status", "Apache server-status bloodgesteld", "Beperk /server-status tot interne IP's."),
]


class ExposedFilesPlugin(Plugin):
    name = "exposed_files"

    async def run(self, ctx: ScanContext) -> list:
        from urllib.parse import urlsplit
        base = f"{urlsplit(ctx.target_url).scheme}://{urlsplit(ctx.target_url).netloc}"
        findings = []
        for path, title, remediation in PATHS:
            url = base + path
            try:
                resp = await ctx.client.get(url)
            except Exception:
                continue
            if resp.status_code == 200:
                sev = "Info" if path == "/robots.txt" else ("Kritiek" if path in ("/.git/HEAD", "/.env", "/backup.sql") else "Hoog")
                findings.append(Finding(
                    plugin=self.name,
                    severity=sev,
                    title=title,
                    url=url,
                    evidence=f"HTTP {resp.status_code}, {len(resp.content)} bytes",
                    remediation=remediation,
                ))
        return findings
