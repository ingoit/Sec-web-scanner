"""Scan engine: runs crawler + all plugins for one scan, stores findings."""
import asyncio
import traceback

from .. import config, database
from .crawler import crawl
from .http_client import ScopedClient
from .plugins import load_plugins
from .plugins.base import ScanContext
from .scope import Scope


async def run_scan(scan_id: int):
    scan = database.query("SELECT * FROM scans WHERE id = ?", (scan_id,), one=True)
    if not scan:
        return
    target = scan["target_url"]
    include_sub = bool(scan["include_subdomains"])
    allow_private = bool(scan["allow_private"])

    database.execute("UPDATE scans SET status = 'running' WHERE id = ?", (scan_id,))
    try:
        scope = Scope(target, include_subdomains=include_sub)
        client = ScopedClient(scope, rate_limit=scan["rate_limit"], allow_private=allow_private)
        try:
            pages = await crawl(client, scope, target)
            database.execute(
                "UPDATE scans SET pages_crawled = ? WHERE id = ?", (len(pages), scan_id))
            ctx = ScanContext(client=client, scope=scope, target_url=target, pages=pages)
            for plugin in load_plugins():
                try:
                    findings = await plugin.run(ctx)
                except Exception:
                    findings = []
                    database.execute(
                        "UPDATE scans SET error = ? WHERE id = ?",
                        (f"Plugin {plugin.name} faalde: {traceback.format_exc(limit=2)}", scan_id))
                for f in findings:
                    database.execute(
                        "INSERT INTO findings (scan_id, plugin, severity, title, url, parameter, evidence, remediation, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (scan_id, f.plugin, f.severity, f.title, f.url, f.parameter, f.evidence, f.remediation, database.now()))
        finally:
            await client.close()
        database.execute(
            "UPDATE scans SET status = 'done', finished_at = ? WHERE id = ?",
            (database.now(), scan_id))
    except Exception as exc:
        database.execute(
            "UPDATE scans SET status = 'error', error = ?, finished_at = ? WHERE id = ?",
            (f"{type(exc).__name__}: {exc}", database.now(), scan_id))


def run_scan_sync(scan_id: int):
    asyncio.run(run_scan(scan_id))


def resume_stale_scans():
    """Crash-recovery: scans die 'queued'/'running' waren toen het proces stopte, opnieuw inplannen."""
    stale = database.query("SELECT id FROM scans WHERE status IN ('queued', 'running')")
    for row in stale:
        database.execute("UPDATE scans SET status = 'queued' WHERE id = ?", (row["id"],))
    return [row["id"] for row in stale]
