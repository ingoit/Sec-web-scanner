"""AI-analyse: laat een LLM de scan-findings samenvatten en prioriteren.

Optioneel: zonder AI_API_KEY in de omgeving is de functie uitgeschakeld.
De LLM ontvangt alleen de findings van de eigen scan (geen ruwe response bodies).
"""
import json

import httpx

from . import config, database
from .reporting import sorted_findings

SYSTEM_PROMPT = (
    "Je bent een security-analist. Je analyseert de findings van een webapp-security scan "
    "en schrijft een helder, Nederlandstalig rapport voor zowel technische als "
    "niet-technische lezers. Wees concreet, noem de top-3 prioriteiten met echte "
    "remediation-stappen, en licht elk finding kort toe. Geen vaag advies."
)


def ai_enabled() -> bool:
    return bool(config.AI_API_KEY)


def _build_user_prompt(scan, findings) -> str:
    lines = [
        f"Scan van target: {scan['target_url']}",
        f"Status: {scan['status']}, pagina's gecrawld: {scan['pages_crawled']}",
        "",
        f"Aantal findings: {len(findings)}",
        "",
    ]
    for f in sorted_findings(findings):
        lines += [
            f"- [{f['severity']}] {f['title']} (plugin: {f['plugin']})",
            f"  URL: {f['url']}" + (f" | parameter: {f['parameter']}" if f["parameter"] else ""),
            f"  Evidence: {f['evidence'] or '-'}",
            f"  Remediation: {f['remediation']}",
        ]
    lines += [
        "",
        "Schrijf het rapport in Markdown met deze secties:",
        "1. Managementsamenvatting (2-4 zinnen, plain language)",
        "2. Top-3 prioriteiten om als eerste op te lossen",
        "3. Overzicht per ernst (Kritiek/Hoog/Middel/Laag/Info) met korte duiding",
        "4. Aandachtspunten en limitations",
    ]
    return "\n".join(lines)


async def analyze_scan(scan_id: int) -> str:
    scan = database.query("SELECT * FROM scans WHERE id = ?", (scan_id,), one=True)
    if not scan:
        raise ValueError("Scan niet gevonden")
    if not ai_enabled():
        raise RuntimeError("AI-analyse is uitgeschakeld: stel AI_API_KEY in.")
    findings = database.query("SELECT * FROM findings WHERE scan_id = ?", (scan_id,))
    payload = {
        "model": config.AI_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": _build_user_prompt(scan, findings)},
        ],
        "temperature": 0.3,
    }
    headers = {
        "Authorization": f"Bearer {config.AI_API_KEY}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=config.AI_TIMEOUT) as client:
        resp = await client.post(config.AI_API_URL, headers=headers, json=payload)
        if resp.status_code != 200:
            raise RuntimeError(f"AI API-fout {resp.status_code}: {resp.text[:200]}")
        data = resp.json()
    text = data["choices"][0]["message"]["content"]
    database.execute(
        "UPDATE scans SET ai_analysis = ? WHERE id = ?", (text, scan_id))
    return text


def get_analysis(scan_id: int):
    scan = database.query("SELECT ai_analysis FROM scans WHERE id = ?", (scan_id,), one=True)
    return scan["ai_analysis"] if scan else None
