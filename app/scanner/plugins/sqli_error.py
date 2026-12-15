from .base import Plugin, Finding, ScanContext
from ..crawler import extract_params, with_param

DB_ERRORS = [
    "SQL syntax", "mysql_fetch", "mysqli", "pg_query", "pg_exec", "PostgreSQL",
    "sqlite_", "SQLite3", "ORA-", "Oracle error", "Microsoft OLE DB",
    "ODBC", "JDBC", "SQLSTATE", "Unclosed quotation mark", "quoted string not properly terminated",
    "syntax error at or near", "Warning: mysql", "sqlite error", "database error",
    "sql error", "db error", "database query failed",
]


class SqliErrorPlugin(Plugin):
    name = "sqli_error"

    async def run(self, ctx: ScanContext) -> list:
        findings = []
        checked = set()
        for page in ctx.pages:
            for param in extract_params(page.url):
                if (page.url, param) in checked:
                    continue
                checked.add((page.url, param))
                test_url = with_param(page.url, param, "'")
                try:
                    resp = await ctx.client.get(test_url)
                except Exception:
                    continue
                body = resp.text
                hit = next((e for e in DB_ERRORS if e.lower() in body.lower()), None)
                if hit:
                    findings.append(Finding(
                        plugin=self.name,
                        severity="Kritiek",
                        title=f"Mogelijke SQL-injectie (error-based) in parameter '{param}'",
                        url=page.url,
                        parameter=param,
                        evidence=f"Enkele quote leverde een database-fout op met match '{hit}' (HTTP {resp.status_code}).",
                        remediation="Gebruik geparameteriseerde queries (prepared statements); valideer en escape input nooit via string-concatenatie.",
                    ))
        return findings
