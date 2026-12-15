# Sec-web-scanner (MVP)

Eigen webapp-security scanner (vergelijkbaar met OWASP ZAP): dashboard, modulaire
scanner-plug-ins, asynchrone scan-queue en exporteerbare rapporten.

> **Waarschuwing:** alleen te gebruiken op systemen waarvoor je **schriftelijke
> toestemming** hebt. Misbruik is strafbaar. De tool forceert per scan een
> toestemmings-checkbox (`consent`) — zonder geen scan. Scans raken bovendien nooit
> een ander domein dan het opgegeven target (scope-controle + privé-IP-blokkering).

## Tech stack

- Backend: Python 3.12 + FastAPI + Uvicorn
- HTTP-client: httpx (async) met scope-check, rate limiting en timeout per request
- Database: SQLite (gebruikers, sessies, scans, findings)
- Frontend: server-rendered HTML (Jinja2)
- Queue: in-process worker-thread met crash-recovery (bij herstart gaan
  `queued`/`running` scans opnieuw in de wachtrij)

## Installatie & runnen

```bash
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Open http://localhost:8000, registreer een account en log in.

### Met Docker

```bash
docker compose up --build
# scanner: http://localhost:8000   (demo-doelwit: http://localhost:8899)
```

## Gebruik

1. Log in op het dashboard.
2. Vul de **target URL** in, vink **"Ik heb schriftelijke toestemming om dit doel
   te testen"** aan en klik *Start scan*. Zonder de checkbox retourneert de API
   `403`.
3. Volg de scan op het dashboard (`queued` → `running` → `done`).
4. Bekijk findings per scan, gesorteerd op ernst (Kritiek/Hoog/Middel/Laag/Info)
   met URL, parameter, evidence en remediation-advies.
5. Exporteer het rapport als [Markdown](API) of HTML:
   `GET /api/scans/{id}/report?format=md|html`

### API

| Endpoint | Beschrijving |
|---|---|
| `POST /api/scans` | Nieuwe scan: `{target_url, consent, include_subdomains?, rate_limit?, allow_private?}` |
| `GET /api/scans` | Lijst van scans van de ingelogde gebruiker |
| `GET /api/scans/{id}` | Scan-status en metadata |
| `GET /api/scans/{id}/findings` | Findings gesorteerd op ernst |
| `GET /api/scans/{id}/report?format=md\|html\|json` | Exporteerbaar rapport (incl. AI-analyse indien beschikbaar); `json` geeft alle data (scan + findings + AI-analyse) om te kopiëren |
| `POST /api/scans/{id}/ai-analysis` | Genereer AI-analyse van de findings (vereist `AI_API_KEY`) |
| `GET /api/scans/{id}/ai-analysis` | Opgeslagen AI-analyse opvragen |

### AI-analyse (optioneel)

Met een LLM-koppeling kan de scanner de findings automatisch laten samenvatten en
prioriteren in een Nederlandstalig rapport (managementsamenvatting, top-3
prioriteiten, ernst-overzicht). Zet hiervoor omgevingsvariabelen:

```bash
AI_API_KEY=...                                    # verplicht om de functie in te schakelen
AI_API_URL=https://api.mistral.ai/v1/chat/completions  # default: Mistral (OpenAI-compatible)
AI_MODEL=mistral-small-latest                      # default model
```

Zonder `AI_API_KEY` is de AI-functie uitgeschakeld (`POST .../ai-analysis` geeft
`503`). De analyse wordt opgeslagen bij de scan, verschijnt op de scan-detailpagina
en in de Markdown/HTML-rapporten. De LLM ontvangt alleen de findings van de eigen
scan (geen ruwe response bodies).

Authenticatie: sessie-cookie na `POST /register` / `POST /login` (UI) — rapporten
en scans zijn afgeschermd per gebruiker.

## Scanner-plug-ins

Elke check is een los bestand in `app/scanner/plugins/` en wordt automatisch
gedetecteerd (klasse die `Plugin` subclass). Nieuwe check = nieuw bestand, geen
aanpassing van de core nodig.

- `security_headers` — missende CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy
- `cookie_flags` — Secure / HttpOnly / SameSite op Set-Cookie
- `exposed_files` — robots.txt, .git/, .env, backups, testfiles
- `fingerprint` — Server / X-Powered-By headers en verouderde JS-libraries
- `tls_check` — certificaat (verlopen/self-signed) en zwakke protocollen
- `reflected_xss` — marker-injectie in parameters, check op reflectie
- `sqli_error` — enkele quote in parameter, check op database-fouten
- `open_redirect` — redirect-parameters met externe marker-URL
- `clickjacking` — X-Frame-Options / CSP frame-ancestors

## Harde veiligheidsmaatregelen

- **Scope-controle:** crawler, scanner én redirect-hops checken elke URL tegen het
  target-domein (`app/scanner/scope.py`); subdomeinen optioneel aan/uit.
- **SSRF-bescherming:** targets die resolven naar private/loopback/reserved IP's
  worden geweigerd, tenzij `ALLOW_PRIVATE_TARGETS=true` (alleen voor lokale
  testdoelen zoals de meegeleverde testapp).
- **Geen destructieve payloads:** alleen read-only GET-requests met markers.
- **Rate limiting:** standaard 5 req/s instelbaar per scan (max 20), plus timeout
  per request.
- **Autorisatie-gate:** `consent` verplicht per scan; alle data per gebruiker.

## Voorbeeldscan

Zie `examples/voorbeeld-scan-rapport.md` (en `.html`): een scan tegen de
meegeleverde expres-kwetbare testapp (`test_target/app.py`, draait op
`127.0.0.1:8899`) met `ALLOW_PRIVATE_TARGETS=true`:

```bash
python -m test_target.app                       # doelwit
ALLOW_PRIVATE_TARGETS=true python -m uvicorn app.main:app --port 8000
# scan starten: POST /api/scans {"target_url":"http://127.0.0.1:8899/","consent":true,"allow_private":true}
```

Tegen een publiek testdoel zoals `http://testphp.vulnweb.com` kan met
`ALLOW_PRIVATE_TARGETS=false` (standaard).

## Bekende beperkingen van de MVP

- Geen PDF-export (alleen Markdown/HTML); geen inplanbare/recurrente scans.
- Worker is een in-process thread (geen Celery/RQ); bij scale-out dupliceer je
  de queue niet automatisch.
- Crawler volgt geen JavaScript-rendered pagina's (alleen HTML-links/formulieren).
- Actieve checks zijn read-only en lichtgewicht (error-based SQLi, reflected XSS);
  geen blind SQLi, geen auth-bypass, geen fuzzing.
- TLS-check richt zich op poort 443 van de host; geen volledige cipher-suite audit.
- Sessies/cookies: geen CSRF-token check, geen login-formulier brute-force ( expres
  niet gedaan: geen destructieve checks).
