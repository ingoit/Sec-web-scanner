"""Rapportage: exporteer findings als Markdown of HTML."""
import html

SEV_ORDER = {"Kritiek": 0, "Hoog": 1, "Middel": 2, "Laag": 3, "Info": 4}


def sorted_findings(findings):
    return sorted(findings, key=lambda f: (SEV_ORDER.get(f["severity"], 9), f["plugin"]))


def render_markdown(scan, findings, ai_analysis=None) -> str:
    lines = [
        f"# Security scan rapport — {scan['target_url']}",
        "",
        f"- Scan ID: {scan['id']}",
        f"- Status: {scan['status']}",
        f"- Gestart: {scan['created_at']}",
        f"- Pagina's gecrawld: {scan['pages_crawled']}",
        f"- Rate limit: {scan['rate_limit']} req/s",
        "",
        "## Samenvatting per ernst",
        "",
        "| Ernst | Aantal |",
        "|---|---|",
    ]
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    for sev in ("Kritiek", "Hoog", "Middel", "Laag", "Info"):
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines += ["", "## Findings", ""]
    for f in sorted_findings(findings):
        lines += [
            f"### [{f['severity']}] {f['title']}",
            "",
            f"- **Plugin:** {f['plugin']}",
            f"- **URL:** {f['url']}",
        ]
        if f["parameter"]:
            lines.append(f"- **Parameter:** {f['parameter']}")
        if f["evidence"]:
            lines.append(f"- **Evidence:** {f['evidence']}")
        lines += [f"- **Remediation:** {f['remediation']}", ""]
    if ai_analysis:
        lines += ["## AI-analyse", "", ai_analysis, ""]
    return "\n".join(lines)


CSS = """
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
h1{border-bottom:2px solid #444;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;margin:1rem 0}
th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;vertical-align:top}
.sev-Kritiek{background:#f8d7da;font-weight:bold}.sev-Hoog{background:#fde2c8}.sev-Middel{background:#fff3cd}
.sev-Laag{background:#e2f0d9}.sev-Info{background:#d1ecf1}
code{background:#f4f4f4;padding:.1rem .3rem;border-radius:3px}
.disclaimer{background:#fff3cd;border:1px solid #e0a800;padding:.6rem 1rem;border-radius:4px}
"""


def render_html(scan, findings, ai_analysis=None) -> str:
    e = html.escape
    rows = []
    for f in sorted_findings(findings):
        rows.append(
            "<tr>"
            f"<td class='sev-{e(f['severity'])}'>{e(f['severity'])}</td>"
            f"<td>{e(f['title'])}<br><small>{e(f['plugin'])}</small></td>"
            f"<td><code>{e(f['url'])}</code></td>"
            f"<td>{e(f['parameter'] or '-')}</td>"
            f"<td>{e(f['evidence'] or '-')}</td>"
            f"<td>{e(f['remediation'])}</td>"
            "</tr>"
        )
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = " ".join(
        f"<span class='sev-{sev}' style='padding:.1rem .4rem'>{sev}: {counts.get(sev, 0)}</span>"
        for sev in ("Kritiek", "Hoog", "Middel", "Laag", "Info"))
    ai_section = ""
    if ai_analysis:
        ai_section = (
            "<h2>AI-analyse</h2><pre style='white-space:pre-wrap;background:#f4f4f4;"
            f"padding:1rem;border-radius:4px'>{e(ai_analysis)}</pre>"
        )
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Scan rapport {scan['id']} - {e(scan['target_url'])}</title><style>{CSS}</style></head><body>
<h1>Security scan rapport</h1>
<p><strong>Target:</strong> {e(scan['target_url'])}<br>
<strong>Scan ID:</strong> {scan['id']} &middot; <strong>Status:</strong> {e(scan['status'])} &middot;
<strong>Pagina's:</strong> {scan['pages_crawled']} &middot; <strong>Rate limit:</strong> {scan['rate_limit']} req/s</p>
<p class="disclaimer">Alleen te gebruiken op systemen met schriftelijke toestemming.</p>
<p>{summary}</p>
<table><tr><th>Ernst</th><th>Finding</th><th>URL</th><th>Parameter</th><th>Evidence</th><th>Remediation</th></tr>
{''.join(rows)}
</table>
{ai_section}</body></html>"""
